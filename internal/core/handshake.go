package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"io"
	"slices"
)

// The obfuscated2 handshake is adapted from 9seconds/mtg, commit
// 9a2e120618d0ec651e3fe7b34ac0e2d343ccddc6, MIT licensed.
// See LICENSE-MTG and https://core.telegram.org/mtproto/mtproto-transports#transport-obfuscation.
const handshakeSize = 64

var paddedIntermediate = [4]byte{0xdd, 0xdd, 0xdd, 0xdd}

// intermediateTag is the classic (unpadded) transport tag. Clients that use a plain 32-hex
// secret, such as links issued by the Telegram MTProxy bot, announce this tag instead of the
// padded one. The secret check that follows is identical for both.
var intermediateTag = [4]byte{0xee, 0xee, 0xee, 0xee}

func readHandshake(header *[handshakeSize]byte, secret *[16]byte) (dc int16, send, receive cipher.Stream, ok bool) {
	if !validHandshakePrefix(header) {
		return 0, nil, nil, false
	}

	var material [48]byte
	copy(material[:], header[8:56])
	receive = transportCipher(&material, secret)
	var plaintext [handshakeSize]byte
	receive.XORKeyStream(plaintext[:], header[:])
	tag := plaintext[56:60]
	if subtle.ConstantTimeCompare(tag, paddedIntermediate[:]) != 1 &&
		subtle.ConstantTimeCompare(tag, intermediateTag[:]) != 1 {
		return 0, nil, nil, false
	}

	dc = int16(binary.LittleEndian.Uint16(plaintext[60:62]))
	if dc == 0 {
		dc = 2
	}
	slices.Reverse(material[:])
	return dc, transportCipher(&material, secret), receive, true
}

func writeHandshake(w io.Writer, dc int16, secret *[16]byte) (send, receive cipher.Stream, err error) {
	var header [handshakeSize]byte
	for {
		if _, err := rand.Read(header[:]); err != nil {
			return nil, nil, err
		}
		if validHandshakePrefix(&header) {
			break
		}
	}

	copy(header[56:60], paddedIntermediate[:])
	binary.LittleEndian.PutUint16(header[60:62], uint16(dc))
	var material [48]byte
	copy(material[:], header[8:56])
	send = transportCipher(&material, secret)
	slices.Reverse(material[:])
	receive = transportCipher(&material, secret)

	var ciphertext [handshakeSize]byte
	send.XORKeyStream(ciphertext[:], header[:])
	copy(header[56:], ciphertext[56:])
	if n, err := w.Write(header[:]); err != nil {
		return nil, nil, err
	} else if n != len(header) {
		return nil, nil, io.ErrShortWrite
	}
	return send, receive, nil
}

func transportCipher(material *[48]byte, secret *[16]byte) cipher.Stream {
	key := material[:32]
	if secret != nil {
		var input [48]byte
		copy(input[:32], key)
		copy(input[32:], secret[:])
		keyHash := sha256.Sum256(input[:])
		key = keyHash[:]
	}
	block, _ := aes.NewCipher(key) // Key is always 32 bytes.
	return cipher.NewCTR(block, material[32:])
}

func validHandshakePrefix(header *[handshakeSize]byte) bool {
	if header[0] == 0xef || binary.LittleEndian.Uint32(header[4:8]) == 0 {
		return false
	}
	switch binary.LittleEndian.Uint32(header[:4]) {
	case 0x44414548, // HEAD
		0x54534f50, // POST
		0x20544547, // GET
		0x4954504f, // OPTI
		0x02010316, // TLS record prefix reserved by clients
		0xdddddddd, // Padded intermediate
		0xeeeeeeee: // Intermediate
		return false
	}
	return true
}
