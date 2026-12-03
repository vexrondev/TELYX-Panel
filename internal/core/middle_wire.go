package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// The Middle Proxy wire format follows alexbers/mtprotoproxy (MIT), pinned at
// bd5b03cd998eee5e916c5fcea8519d6d2c331d4d, and Telegram's MTProxy protocol.
const (
	middleNonce       = 0x7acb87aa
	middleHandshake   = 0x7682eef5
	middlePing        = 0x5730a2df
	middlePong        = 0x8430eaa7
	middleProxyReq    = 0x36cef1ee
	middleProxyAns    = 0x4403da0d
	middleCloseExt    = 0x5eb634a2
	middleSimpleAck   = 0x3bac409b
	middleProxyTag    = 0xdb1e26ae
	middleAES         = 1
	middleInitialSeq  = ^uint32(1) // The nonce uses -2 and the handshake uses -1.
	middleMaxFrame    = 1 << 24
	middleRequestSize = 84
	middlePID         = "IPIPPRPDTIME"
)

var errMiddleProtocol = errors.New("invalid Telegram Middle Proxy frame")

type middleWire struct {
	conn    net.Conn
	reader  io.Reader
	readSeq uint32

	writeMu  sync.Mutex
	writeSeq uint32
	encrypt  cipher.BlockMode
}

// newMiddleWire negotiates the upstream nonce and then the encrypted RPC handshake.
// The caller bounds this exchange with a connection deadline.
func newMiddleWire(conn net.Conn, secret []byte, publicIP netip.Addr) (*middleWire, error) {
	local, localOK := conn.LocalAddr().(*net.TCPAddr)
	remote, remoteOK := conn.RemoteAddr().(*net.TCPAddr)
	if !localOK || !remoteOK || len(secret) < 4 || len(secret) > 256 {
		return nil, errMiddleProtocol
	}
	localAddr, remoteAddr := local.AddrPort(), remote.AddrPort()
	localIP, remoteIP := localAddr.Addr().Unmap(), remoteAddr.Addr().Unmap()
	if publicIP.IsValid() {
		localIP = publicIP.Unmap()
	}
	if !localIP.IsValid() || !remoteIP.IsValid() || localIP.Is4() != remoteIP.Is4() {
		return nil, errMiddleProtocol
	}
	localAddr = netip.AddrPortFrom(localIP, localAddr.Port())
	remoteAddr = netip.AddrPortFrom(remoteIP, remoteAddr.Port())

	wire := &middleWire{conn: conn, reader: conn, readSeq: middleInitialSeq, writeSeq: middleInitialSeq}
	var nonce [32]byte
	binary.LittleEndian.PutUint32(nonce[:4], middleNonce)
	copy(nonce[4:8], secret[:4])
	binary.LittleEndian.PutUint32(nonce[8:12], middleAES)
	binary.LittleEndian.PutUint32(nonce[12:16], uint32(time.Now().Unix()))
	if _, err := rand.Read(nonce[16:]); err != nil {
		return nil, err
	}
	if err := wire.writeFrame(nonce[:]); err != nil {
		return nil, err
	}
	answer, err := wire.readFrame(32)
	if err != nil {
		return nil, err
	}
	if len(answer) != len(nonce) || !bytes.Equal(answer[:12], nonce[:12]) {
		return nil, errMiddleProtocol
	}
	clientKey, clientIV := middleKey(answer[16:], nonce[16:], nonce[12:16], localAddr, remoteAddr, "CLIENT", secret)
	serverKey, serverIV := middleKey(answer[16:], nonce[16:], nonce[12:16], localAddr, remoteAddr, "SERVER", secret)
	clientAES, _ := aes.NewCipher(clientKey[:]) // middleKey always returns an AES-256 key.
	serverAES, _ := aes.NewCipher(serverKey[:])
	wire.encrypt = cipher.NewCBCEncrypter(clientAES, clientIV[:])
	wire.reader = &middleCBCReader{source: conn, decrypt: cipher.NewCBCDecrypter(serverAES, serverIV[:])}

	var handshake [32]byte
	binary.LittleEndian.PutUint32(handshake[:4], middleHandshake)
	copy(handshake[8:20], middlePID)
	copy(handshake[20:], middlePID)
	if err := wire.writeFrame(handshake[:]); err != nil {
		return nil, err
	}
	answer, err = wire.readFrame(32)
	if err != nil {
		return nil, err
	}
	if len(answer) != len(handshake) || binary.LittleEndian.Uint32(answer[:4]) != middleHandshake || string(answer[20:]) != middlePID {
		return nil, errMiddleProtocol
	}
	return wire, nil
}

func middleKey(serverNonce, clientNonce, timestamp []byte, local, remote netip.AddrPort, purpose string, secret []byte) ([32]byte, [16]byte) {
	localIP, remoteIP := local.Addr(), remote.Addr()
	var localV4, remoteV4 [4]byte
	if localIP.Is4() {
		localV4, remoteV4 = localIP.As4(), remoteIP.As4()
		for i := 0; i < len(localV4)/2; i++ {
			localV4[i], localV4[len(localV4)-1-i] = localV4[len(localV4)-1-i], localV4[i]
			remoteV4[i], remoteV4[len(remoteV4)-1-i] = remoteV4[len(remoteV4)-1-i], remoteV4[i]
		}
	}
	material := make([]byte, 0, len(secret)+112)
	material = append(material, serverNonce...)
	material = append(material, clientNonce...)
	material = append(material, timestamp...)
	material = append(material, remoteV4[:]...)
	material = binary.LittleEndian.AppendUint16(material, local.Port())
	material = append(material, purpose...)
	material = append(material, localV4[:]...)
	material = binary.LittleEndian.AppendUint16(material, remote.Port())
	material = append(material, secret...)
	material = append(material, serverNonce...)
	if localIP.Is6() {
		localV6, remoteV6 := localIP.As16(), remoteIP.As16()
		material = append(material, localV6[:]...)
		material = append(material, remoteV6[:]...)
	}
	material = append(material, clientNonce...)
	// This is Telegram's fixed on-wire key derivation, including its legacy hashes.
	md5Sum := md5.Sum(material[1:])
	sha1Sum := sha1.Sum(material)
	var key [32]byte
	copy(key[:12], md5Sum[:12])
	copy(key[12:], sha1Sum[:])
	return key, md5.Sum(material[2:])
}

type middleCBCReader struct {
	source  io.Reader
	decrypt cipher.BlockMode
	buffer  [aes.BlockSize]byte
	pending []byte
}

func (r *middleCBCReader) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if len(r.pending) > 0 {
		n := copy(dst, r.pending)
		r.pending = r.pending[n:]
		return n, nil
	}
	if aligned := len(dst) - len(dst)%aes.BlockSize; aligned > 0 {
		if _, err := io.ReadFull(r.source, dst[:aligned]); err != nil {
			return 0, err
		}
		r.decrypt.CryptBlocks(dst[:aligned], dst[:aligned])
		return aligned, nil
	}
	if _, err := io.ReadFull(r.source, r.buffer[:]); err != nil {
		return 0, err
	}
	r.decrypt.CryptBlocks(r.buffer[:], r.buffer[:])
	n := copy(dst, r.buffer[:])
	r.pending = r.buffer[n:]
	return n, nil
}

func (w *middleWire) readFrame(maxPayload int) ([]byte, error) {
	var header [8]byte
	var length uint32
	for {
		if _, err := io.ReadFull(w.reader, header[:4]); err != nil {
			return nil, err
		}
		length = binary.LittleEndian.Uint32(header[:4])
		if length != 4 {
			break
		}
	}
	if length < 12 || length > uint32(maxPayload+12) || length%4 != 0 {
		return nil, errMiddleProtocol
	}
	if _, err := io.ReadFull(w.reader, header[4:]); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(header[4:]) != w.readSeq {
		return nil, errMiddleProtocol
	}
	body := make([]byte, int(length)-8)
	if _, err := io.ReadFull(w.reader, body); err != nil {
		return nil, err
	}
	payload := body[:len(body)-4]
	checksum := crc32.Update(crc32.ChecksumIEEE(header[:]), crc32.IEEETable, payload)
	if checksum != binary.LittleEndian.Uint32(body[len(payload):]) {
		return nil, errMiddleProtocol
	}
	w.readSeq++
	return payload, nil
}

func (w *middleWire) writeFrame(payload []byte) error {
	length := len(payload) + 12
	if length%4 != 0 || length > middleMaxFrame {
		return errMiddleProtocol
	}
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	frame := make([]byte, (length+aes.BlockSize-1)&^(aes.BlockSize-1))
	binary.LittleEndian.PutUint32(frame[:4], uint32(length))
	binary.LittleEndian.PutUint32(frame[4:8], w.writeSeq)
	copy(frame[8:], payload)
	binary.LittleEndian.PutUint32(frame[length-4:length], crc32.ChecksumIEEE(frame[:length-4]))
	for i := length; i < len(frame); i += 4 {
		binary.LittleEndian.PutUint32(frame[i:i+4], 4)
	}
	if w.encrypt != nil {
		w.encrypt.CryptBlocks(frame, frame)
	}
	n, err := w.conn.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	if err == nil {
		w.writeSeq++
	}
	return err
}

func (w *middleWire) writeRequest(connID [8]byte, client, local netip.AddrPort, tag [16]byte, packet []byte, quickAck bool) error {
	if len(packet) < 8 || len(packet)%4 != 0 || len(packet) > middleMaxFrame-middleRequestSize-12 || !client.IsValid() || !local.IsValid() {
		return errMiddleProtocol
	}
	const (
		flagUnencrypted  = 0x2
		flagProxyTag     = 0x8
		flagProxy        = 0x1000
		flagExternal     = 0x20000
		flagPadding      = 0x8000000
		flagIntermediate = 0x20000000
		flagQuickAck     = 0x80000000
	)
	flags := uint32(flagProxyTag | flagProxy | flagExternal | flagPadding | flagIntermediate)
	if binary.LittleEndian.Uint64(packet[:8]) == 0 {
		flags |= flagUnencrypted
	}
	if quickAck {
		flags |= flagQuickAck
	}
	payload := make([]byte, middleRequestSize+len(packet))
	binary.LittleEndian.PutUint32(payload[:4], middleProxyReq)
	binary.LittleEndian.PutUint32(payload[4:8], flags)
	copy(payload[8:16], connID[:])
	putMiddleEndpoint(payload[16:36], client)
	putMiddleEndpoint(payload[36:56], local)
	binary.LittleEndian.PutUint32(payload[56:60], 24)
	binary.LittleEndian.PutUint32(payload[60:64], middleProxyTag)
	payload[64] = byte(len(tag))
	copy(payload[65:81], tag[:])
	copy(payload[middleRequestSize:], packet)
	return w.writeFrame(payload)
}

func putMiddleEndpoint(dst []byte, endpoint netip.AddrPort) {
	address := endpoint.Addr().As16() // IPv4 is encoded as an IPv4-mapped IPv6 address.
	copy(dst[:16], address[:])
	binary.LittleEndian.PutUint32(dst[16:20], uint32(endpoint.Port()))
}

func (w *middleWire) readResponse(connID [8]byte) (packet []byte, quickAck bool, err error) {
	for {
		body, err := w.readFrame(middleMaxFrame - 12)
		if err != nil {
			return nil, false, err
		}
		if len(body) < 4 {
			return nil, false, errMiddleProtocol
		}
		switch binary.LittleEndian.Uint32(body[:4]) {
		case middleProxyAns:
			if len(body) <= 16 || !bytes.Equal(body[8:16], connID[:]) {
				return nil, false, errMiddleProtocol
			}
			return body[16:], false, nil
		case middleSimpleAck:
			if len(body) != 16 || !bytes.Equal(body[4:12], connID[:]) {
				return nil, false, errMiddleProtocol
			}
			return body[12:], true, nil
		case middleCloseExt:
			if len(body) != 12 || !bytes.Equal(body[4:12], connID[:]) {
				return nil, false, errMiddleProtocol
			}
			return nil, false, io.EOF
		case middlePing:
			if len(body) != 12 {
				return nil, false, errMiddleProtocol
			}
			binary.LittleEndian.PutUint32(body[:4], middlePong)
			if err := w.writeFrame(body); err != nil {
				return nil, false, err
			}
		case middlePong:
			if len(body) != 12 {
				return nil, false, errMiddleProtocol
			}
		default:
			// Telegram may add connection-level operations. No unknown bytes reach the client.
		}
	}
}
