package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestMiddleKeyReferenceVectors(t *testing.T) {
	secret := make([]byte, 128)
	for i := range secret {
		secret[i] = byte(i)
	}
	timestamp := binary.LittleEndian.AppendUint32(nil, 1712345000)
	tests := []struct {
		local, remote string
		purpose       string
		key, iv       string
	}{
		{"192.0.2.6:23456", "198.51.100.9:8888", "CLIENT", "577295adc9a04cb6f54231259c8bfd551bc8db20d66d141cddf9f75d31965f9c", "d9ea2779c8dda309f67542f45f6a9f78"},
		{"[2001:db8::1]:23456", "[2001:db8::2]:8888", "SERVER", "c491fdc53acd9a5a12b5cc88d731f2b99e9d51b2317be4c2d4e456c09db81a2e", "44d433900cc6e8c68f9cabf880873195"},
	}
	for _, test := range tests {
		key, iv := middleKey(secret[:16], secret[16:32], timestamp, netip.MustParseAddrPort(test.local), netip.MustParseAddrPort(test.remote), test.purpose, secret)
		if hex.EncodeToString(key[:]) != test.key || hex.EncodeToString(iv[:]) != test.iv {
			t.Fatalf("%s KDF result %x / %x does not match the independent reference vector", test.local, key, iv)
		}
	}
}

func TestMiddleWireTaggedRequestAndResponses(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	secret := bytes.Repeat([]byte{42}, 128)
	connectionID := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	tag := [16]byte{81, 5, 4, 3, 2, 1}
	client := netip.MustParseAddrPort("192.0.2.5:43210")
	listenerPublic := netip.MustParseAddrPort("[2001:db8::42]:443")
	packet := make([]byte, 28)
	copy(packet[8:], "fixture plaintext TL")
	reply := []byte{2, 4, 6, 8, 10, 12, 14, 16}
	ack := []byte{21, 22, 23, 24}
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		serverDone <- middleFixture(conn, secret, connectionID, tag, packet, ack, reply)
	}()
	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	wire, err := newMiddleWire(conn, secret, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	if err = wire.writeRequest(connectionID, client, listenerPublic, tag, packet, true); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []struct {
		packet []byte
		ack    bool
	}{{ack, true}, {reply, false}} {
		got, isAck, err := wire.readResponse(connectionID)
		if err != nil || isAck != expected.ack || !bytes.Equal(got, expected.packet) {
			t.Fatalf("response %x ack=%v err=%v, want %x ack=%v", got, isAck, err, expected.packet, expected.ack)
		}
	}
	if _, _, err = wire.readResponse(connectionID); !errors.Is(err, io.EOF) {
		t.Fatalf("close response = %v", err)
	}
	if err = <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func middleFixture(conn net.Conn, secret []byte, connectionID [8]byte, tag [16]byte, packet, ack, reply []byte) error {
	nonce, err := fixtureReadFrame(conn, 32, -2, nil)
	if err != nil {
		return err
	}
	if !bytes.Equal(nonce[:12], []byte{0xaa, 0x87, 0xcb, 0x7a, 42, 42, 42, 42, 1, 0, 0, 0}) {
		return fmt.Errorf("incorrect initial nonce %x", nonce[:12])
	}
	serverNonce := bytes.Repeat([]byte{0x31}, 16)
	answer := append(append([]byte(nil), nonce[:16]...), serverNonce...)
	if err = fixtureWriteFrame(conn, answer, -2, nil); err != nil {
		return err
	}
	clientAddr := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	serverAddr := conn.LocalAddr().(*net.TCPAddr).AddrPort()
	clientKey, clientIV := middleKey(serverNonce, nonce[16:], nonce[12:16], clientAddr, serverAddr, "CLIENT", secret)
	serverKey, serverIV := middleKey(serverNonce, nonce[16:], nonce[12:16], clientAddr, serverAddr, "SERVER", secret)
	clientAES, _ := aes.NewCipher(clientKey[:])
	serverAES, _ := aes.NewCipher(serverKey[:])
	decrypt := cipher.NewCBCDecrypter(clientAES, clientIV[:])
	encrypt := cipher.NewCBCEncrypter(serverAES, serverIV[:])
	handshake, err := fixtureReadFrame(conn, 32, -1, decrypt)
	if err != nil {
		return err
	}
	if string(handshake[:8]) != "\xf5\xee\x82\x76\x00\x00\x00\x00" || string(handshake[8:]) != "IPIPPRPDTIMEIPIPPRPDTIME" {
		return fmt.Errorf("incorrect encrypted handshake %x", handshake)
	}
	if err = fixtureWriteFrame(conn, handshake, -1, encrypt); err != nil {
		return err
	}
	request, err := fixtureReadFrame(conn, 84+len(packet), 0, decrypt)
	if err != nil {
		return err
	}
	if !bytes.Equal(request[:8], []byte{0xee, 0xf1, 0xce, 0x36, 0x0a, 0x10, 0x02, 0xa8}) || !bytes.Equal(request[8:16], connectionID[:]) {
		return fmt.Errorf("incorrect RPC request header %x", request[:16])
	}
	wantClient := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 192, 0, 2, 5, 0xca, 0xa8, 0, 0}
	wantListener := []byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42, 0xbb, 1, 0, 0}
	if !bytes.Equal(request[16:36], wantClient) || !bytes.Equal(request[36:56], wantListener) {
		return fmt.Errorf("incorrect RPC request addresses %x", request[16:56])
	}
	if !bytes.Equal(request[56:65], []byte{24, 0, 0, 0, 0xae, 0x26, 0x1e, 0xdb, 16}) || !bytes.Equal(request[65:81], tag[:]) || !bytes.Equal(request[81:84], []byte{0, 0, 0}) || !bytes.Equal(request[84:], packet) {
		return fmt.Errorf("incorrect RPC tag or packet %x", request[56:])
	}
	ping := []byte{0xdf, 0xa2, 0x30, 0x57, 34, 45, 50, 56, 1, 2, 3, 4}
	if err = fixtureWriteFrame(conn, ping, 0, encrypt); err != nil {
		return err
	}
	pong, err := fixtureReadFrame(conn, len(ping), 1, decrypt)
	if err != nil {
		return err
	}
	if !bytes.Equal(pong[:4], []byte{0xa7, 0xea, 0x30, 0x84}) || !bytes.Equal(pong[4:], ping[4:]) {
		return fmt.Errorf("incorrect ping response %x", pong)
	}
	ackFrame := append(append([]byte{0x9b, 0x40, 0xac, 0x3b}, connectionID[:]...), ack...)
	if err = fixtureWriteFrame(conn, ackFrame, 1, encrypt); err != nil {
		return err
	}
	data := append(append([]byte{0x0d, 0xda, 0x03, 0x44, 0, 0, 0, 0}, connectionID[:]...), reply...)
	if err = fixtureWriteFrame(conn, data, 2, encrypt); err != nil {
		return err
	}
	closeFrame := append([]byte{0xa2, 0x34, 0xb6, 0x5e}, connectionID[:]...)
	return fixtureWriteFrame(conn, closeFrame, 3, encrypt)
}

func fixtureReadFrame(conn net.Conn, payloadSize int, sequence int32, decrypt cipher.BlockMode) ([]byte, error) {
	length := payloadSize + 12
	paddedLength := ((length + 15) / 16) * 16
	frame := make([]byte, paddedLength)
	if _, err := io.ReadFull(conn, frame); err != nil {
		return nil, err
	}
	if decrypt != nil {
		decrypt.CryptBlocks(frame, frame)
	}
	if int(binary.LittleEndian.Uint32(frame[:4])) != length || int32(binary.LittleEndian.Uint32(frame[4:8])) != sequence {
		return nil, fmt.Errorf("incorrect full frame header %x", frame[:8])
	}
	if check := crc32.ChecksumIEEE(frame[:length-4]); check != binary.LittleEndian.Uint32(frame[length-4:length]) {
		return nil, errors.New("incorrect full frame checksum")
	}
	for rest := frame[length:]; len(rest) > 0; rest = rest[4:] {
		if !bytes.Equal(rest[:4], []byte{4, 0, 0, 0}) {
			return nil, fmt.Errorf("incorrect full frame filler %x", rest)
		}
	}
	return frame[8 : length-4], nil
}

func fixtureWriteFrame(conn net.Conn, payload []byte, sequence int32, encrypt cipher.BlockMode) error {
	frame := binary.LittleEndian.AppendUint32(nil, uint32(len(payload)+12))
	frame = binary.LittleEndian.AppendUint32(frame, uint32(sequence))
	frame = append(frame, payload...)
	frame = binary.LittleEndian.AppendUint32(frame, crc32.ChecksumIEEE(frame))
	if encrypt != nil {
		for len(frame)%16 != 0 {
			frame = append(frame, 4, 0, 0, 0)
		}
		encrypt.CryptBlocks(frame, frame)
	}
	_, err := conn.Write(frame)
	return err
}
