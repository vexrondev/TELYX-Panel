package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestSponsoredRelayFallsBackAfterInvalidMiddleHandshake(t *testing.T) {
	const dc int16 = -2
	middle, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = middle.Close() })
	middleAttempt := make(chan struct{})
	go func() {
		conn, err := middle.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(relayTestTimeout))
		_, _ = io.ReadFull(conn, make([]byte, 48)) // Read the nonce, then close without answering.
		close(middleAttempt)
	}()
	r := NewRelay()
	r.middle.routing = middleRouting{
		v4:     middleDestinations{dc: {middle.Addr().(*net.TCPAddr).AddrPort()}},
		secret: bytes.Repeat([]byte{42}, middleKeySize),
	}
	r.middle.refreshAt = time.Now().Add(time.Hour)
	credential := Credential{ID: 2, Secret: [16]byte{0x41}}
	state := make(chan string, 1)
	tag := [16]byte{0x42}
	accounts := &relayTestAccounts{
		credential: credential, admitted: make(chan netip.Addr, 1),
		session: &Session{SponsorTag: &tag, SponsorRoute: func(route string) { state <- route }},
	}
	upstream, fakeDC := net.Pipe()
	t.Cleanup(func() { _ = fakeDC.Close(); _ = upstream.Close() })
	_ = fakeDC.SetDeadline(time.Now().Add(relayTestTimeout))
	fixture := startTestRelay(t, r, accounts, func(_ context.Context, id int16) (net.Conn, error) {
		if id != dc {
			t.Errorf("unexpected DC %d", id)
		}
		return upstream, nil
	})
	send, receive, err := writeHandshake(fixture.client, dc, &credential.Secret)
	if err != nil {
		t.Fatal(err)
	}
	var header [handshakeSize]byte
	if _, err := io.ReadFull(fakeDC, header[:]); err != nil {
		t.Fatal(err)
	}
	if id, directSend, directReceive, ok := readHandshake(&header, nil); !ok || id != dc {
		t.Fatalf("invalid fallback handshake %d, valid %t", id, ok)
	} else {
		payload := []byte{4, 0, 0, 0, 2, 4, 5, 6}
		writeRelayTestPayload(t, fixture.client, send, payload)
		readRelayTestPayload(t, fakeDC, directReceive, payload)
		writeRelayTestPayload(t, fakeDC, directSend, payload)
		readRelayTestPayload(t, fixture.client, receive, payload)
	}
	select {
	case <-middleAttempt:
	default:
		t.Fatal("direct fallback skipped the configured middle-proxy attempt")
	}
	select {
	case route := <-state:
		if route != "fallback" {
			t.Fatalf("sponsor route = %q, want fallback", route)
		}
	case <-time.After(relayTestTimeout):
		t.Fatal("sponsor fallback did not report status")
	}
}

func TestTaggedPacketPaddedIntermediate(t *testing.T) {
	r := NewRelay()
	unencrypted := make([]byte, 28)
	binary.LittleEndian.PutUint32(unencrypted[16:20], 8)
	encrypted := bytes.Repeat([]byte{5}, 56)
	for _, packet := range [][]byte{unencrypted, encrypted} {
		for pad := 0; pad <= 15; pad++ {
			frame := binary.LittleEndian.AppendUint32(nil, uint32(len(packet)+pad)|quickAckBit)
			frame = append(frame, packet...)
			frame = append(frame, bytes.Repeat([]byte{6}, pad)...)
			got, ack, size, err := r.readTaggedPacket(bytes.NewReader(frame))
			if err != nil || !bytes.Equal(got, packet) || !ack || size != len(frame) {
				t.Fatalf("pad %d, packet size %d: got bytes %d, ack %t, count %d, err %v", pad, len(packet), len(got), ack, size, err)
			}
			r.releaseTaggedBytes(size)
		}
	}
	if _, _, _, err := r.readTaggedPacket(bytes.NewReader([]byte{20, 0, 0, 0, 1})); err == nil {
		t.Fatal("truncated packet accepted")
	}
	if got := r.taggedBytes.Load(); got != 0 {
		t.Fatalf("buffer reservations not released: %d bytes", got)
	}
	wire := encodeTaggedPacket([]byte{3, 5, 7, 0xba}, true)
	if !bytes.Equal(wire, []byte{8, 0, 0, 0, 255, 255, 255, 255, 3, 5, 7, 0xba}) {
		t.Fatalf("invalid padded quick ACK envelope %x", wire)
	}
}
