package core

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

const relayTestTimeout = 5 * time.Second

type relayTestAccounts struct {
	credential Credential
	session    *Session
	admissions atomic.Int64
	admitted   chan netip.Addr
}

func (a *relayTestAccounts) Credentials() []Credential {
	return []Credential{a.credential}
}

func (a *relayTestAccounts) Admit(credential Credential, source netip.Addr) (*Session, error) {
	a.admissions.Add(1)
	if credential != a.credential || a.session == nil {
		return nil, errors.New("test account not admitted")
	}
	a.admitted <- source
	return a.session, nil
}

type relayTestFixture struct {
	client   net.Conn
	cancel   context.CancelFunc
	done     chan struct{}
	serveErr error
}

func startRelayTest(t *testing.T, accounts Accounts, dial func(context.Context, int16) (net.Conn, error)) *relayTestFixture {
	return startTestRelay(t, NewRelay(), accounts, dial)
}

func startTestRelay(t *testing.T, relay *Relay, accounts Accounts, dial func(context.Context, int16) (net.Conn, error)) *relayTestFixture {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	f := &relayTestFixture{cancel: cancel, done: make(chan struct{})}
	go func() {
		f.serveErr = relay.serve(ctx, listener, accounts, dial)
		close(f.done)
	}()
	t.Cleanup(func() {
		cancel()
		if f.client != nil {
			_ = f.client.Close()
		}
		_ = listener.Close()
		f.wait(t)
	})
	f.client, err = net.DialTimeout("tcp4", listener.Addr().String(), relayTestTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.client.SetDeadline(time.Now().Add(relayTestTimeout)); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *relayTestFixture) wait(t *testing.T) {
	t.Helper()
	select {
	case <-f.done:
		if f.serveErr != nil && !errors.Is(f.serveErr, context.Canceled) {
			t.Errorf("relay stopped with %v", f.serveErr)
		}
	case <-time.After(relayTestTimeout):
		t.Error("relay did not stop after cancellation")
	}
}

func writeRelayTestPayload(t *testing.T, w io.Writer, stream cipher.Stream, plaintext []byte) {
	t.Helper()
	wire := make([]byte, len(plaintext))
	stream.XORKeyStream(wire, plaintext)
	if n, err := w.Write(wire); n != len(wire) || err != nil {
		t.Fatalf("write of %d bytes returned %d, %v", len(wire), n, err)
	}
}

func readRelayTestPayload(t *testing.T, r io.Reader, stream cipher.Stream, want []byte) {
	t.Helper()
	wire := make([]byte, len(want))
	if _, err := io.ReadFull(r, wire); err != nil {
		t.Fatal(err)
	}
	stream.XORKeyStream(wire, wire)
	if !bytes.Equal(wire, want) {
		t.Fatalf("received payload %x, want %x", wire, want)
	}
}

func TestReadHandshakeMatchesMTGFixture(t *testing.T) {
	// This fixed interoperability vector is from 9seconds/mtg's MIT-licensed
	// obfuscation test data. It verifies both streams against an independent peer.
	decode := func(s string) []byte {
		data, err := base64.RawStdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	secret := [16]byte(decode("NnoYmu4Y+jHBkAVO/UqOlQ"))
	header := [64]byte(decode("gDcXwaMY4RwlR+nJw+ILDr123UJHHjjE/U5pF4m/Y04AmH7lEpEL6UYRnIYDbDlOHSDxc1ToziPvNlJJh8RMow"))
	dc, send, receive, ok := readHandshake(&header, &secret)
	if !ok || dc != 2 {
		t.Fatalf("fixture handshake returned DC %d, valid %t", dc, ok)
	}
	var result bytes.Buffer
	plaintext := decode("AQIDBAUGBwgJCg")
	writeRelayTestPayload(t, &result, send, plaintext)
	if want := decode("wZV3TR39l9nRoQ"); !bytes.Equal(result.Bytes(), want) {
		t.Fatalf("encoded %x, want %x", result.Bytes(), want)
	}
	readRelayTestPayload(t, bytes.NewReader(decode("YWJjZGVmZw")), receive, decode("4wZj6mUUew"))
}

func TestReplayCacheKeysOnTransportMaterial(t *testing.T) {
	cache := newReplayCache()
	var first, sameMaterial, differentMaterial [handshakeSize]byte
	first[8] = 1
	sameMaterial[0], sameMaterial[8] = 2, 1
	differentMaterial[8] = 2
	if cache.repeated(&first) {
		t.Fatal("fresh transport material was marked as a replay")
	}
	if !cache.repeated(&sameMaterial) {
		t.Fatal("identical transport material was accepted twice")
	}
	if cache.repeated(&differentMaterial) {
		t.Fatal("distinct transport material was marked as a replay")
	}
}

func TestRelayForwardsBidirectionallyAndAccountsForPayload(t *testing.T) {
	const dcID int16 = 2
	credential := Credential{ID: 31, Secret: [16]byte{0x0b, 0x7d, 0xd6}}
	var uploaded, downloaded, releases atomic.Int64
	accounts := &relayTestAccounts{
		credential: credential,
		admitted:   make(chan netip.Addr, 1),
		session: &Session{
			Context: context.Background(),
			Charge: func(up, down int64) bool {
				uploaded.Add(up)
				downloaded.Add(down)
				return true
			},
			Release: func() { releases.Add(1) },
		},
	}
	relayDC, fakeDC := net.Pipe()
	t.Cleanup(func() {
		_ = fakeDC.Close()
		_ = relayDC.Close()
	})
	if err := fakeDC.SetDeadline(time.Now().Add(relayTestTimeout)); err != nil {
		t.Fatal(err)
	}
	dialed := make(chan int16, 1)
	f := startRelayTest(t, accounts, func(_ context.Context, dc int16) (net.Conn, error) {
		dialed <- dc
		return relayDC, nil
	})
	clientSend, clientReceive, err := writeHandshake(f.client, dcID, &credential.Secret)
	if err != nil {
		t.Fatal(err)
	}
	var header [64]byte
	if _, err := io.ReadFull(fakeDC, header[:]); err != nil {
		t.Fatalf("inbound client did not establish the fake DC connection: %v", err)
	}
	gotDC, dcSend, dcReceive, ok := readHandshake(&header, nil)
	if !ok || gotDC != dcID {
		t.Fatalf("fake DC handshake returned DC %d, valid %t", gotDC, ok)
	}
	if got := <-dialed; got != dcID {
		t.Fatalf("dialed DC %d, want %d", got, dcID)
	}
	select {
	case got := <-accounts.admitted:
		if got != netip.MustParseAddr("127.0.0.1") {
			t.Fatalf("admitted source %s, want loopback client", got)
		}
	case <-time.After(relayTestTimeout):
		t.Fatal("relay did not admit the account")
	}

	upload := []byte{4, 0, 0, 0, 0x23, 0x70, 0x5d, 0xbb}
	download := []byte{8, 0, 0, 0, 0x81, 0xeb, 0xa2, 0x0a, 0x39, 0x04, 0x25, 0x71}
	writeRelayTestPayload(t, f.client, clientSend, upload)
	readRelayTestPayload(t, fakeDC, dcReceive, upload)
	writeRelayTestPayload(t, fakeDC, dcSend, download)
	readRelayTestPayload(t, f.client, clientReceive, download)

	f.cancel()
	f.wait(t)
	if got := uploaded.Load(); got != int64(len(upload)) {
		t.Errorf("charged upload %d bytes, want %d", got, len(upload))
	}
	if got := downloaded.Load(); got != int64(len(download)) {
		t.Errorf("charged download %d bytes, want %d", got, len(download))
	}
	if got := releases.Load(); got != 1 {
		t.Errorf("released session %d times, want once", got)
	}
	var tail [1]byte
	if _, err := f.client.Read(tail[:]); err == nil {
		t.Error("client connection remained readable after shutdown")
	} else if err, ok := err.(net.Error); ok && err.Timeout() {
		t.Error("client connection remained open after shutdown")
	}
}

func TestRelayRejectsUnknownSecretBeforeDial(t *testing.T) {
	credential := Credential{ID: 42, Secret: [16]byte{0x22, 0x47, 0x11}}
	accounts := &relayTestAccounts{credential: credential}
	var dials atomic.Int64
	f := startRelayTest(t, accounts, func(context.Context, int16) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("unexpected upstream dial")
	})
	unknown := [16]byte{0xaf, 0x50, 0x16}
	for {
		var wire bytes.Buffer
		if _, _, err := writeHandshake(&wire, 2, &unknown); err != nil {
			t.Fatal(err)
		}
		var header [64]byte
		copy(header[:], wire.Bytes())
		if _, _, _, ok := readHandshake(&header, &credential.Secret); ok {
			continue
		}
		if n, err := f.client.Write(wire.Bytes()); n != wire.Len() || err != nil {
			t.Fatalf("write of handshake returned %d, %v", n, err)
		}
		break
	}

	var tail [1]byte
	if _, err := f.client.Read(tail[:]); err == nil {
		t.Fatal("unauthenticated client received a payload")
	} else if err, ok := err.(net.Error); ok && err.Timeout() {
		t.Fatal("unauthenticated client connection was not closed")
	}
	if got := accounts.admissions.Load(); got != 0 {
		t.Errorf("unknown credential attempted %d admissions", got)
	}
	if got := dials.Load(); got != 0 {
		t.Errorf("unknown credential attempted %d upstream dials", got)
	}
}

func TestRelayDoesNotForwardWhenQuotaChargeFails(t *testing.T) {
	credential := Credential{ID: 47, Secret: [16]byte{0x5a, 0x41, 0xc3}}
	charge := make(chan [2]int64, 1)
	accounts := &relayTestAccounts{
		credential: credential,
		admitted:   make(chan netip.Addr, 1),
		session: &Session{
			Context: context.Background(),
			Charge: func(up, down int64) bool {
				charge <- [2]int64{up, down}
				return false
			},
			Release: func() {},
		},
	}
	relayDC, fakeDC := net.Pipe()
	t.Cleanup(func() {
		_ = fakeDC.Close()
		_ = relayDC.Close()
	})
	if err := fakeDC.SetDeadline(time.Now().Add(relayTestTimeout)); err != nil {
		t.Fatal(err)
	}
	f := startRelayTest(t, accounts, func(context.Context, int16) (net.Conn, error) {
		return relayDC, nil
	})
	clientSend, _, err := writeHandshake(f.client, 2, &credential.Secret)
	if err != nil {
		t.Fatal(err)
	}
	var header [64]byte
	if _, err := io.ReadFull(fakeDC, header[:]); err != nil {
		t.Fatal(err)
	}
	// An intermediate transport packet with four bytes of data.
	writeRelayTestPayload(t, f.client, clientSend, []byte{4, 0, 0, 0, 1, 2, 3, 4})
	var tail [1]byte
	if n, err := fakeDC.Read(tail[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("DC read %d bytes with %v after quota refusal, want EOF without payload", n, err)
	}
	select {
	case got := <-charge:
		if got[0] <= 0 || got[1] != 0 {
			t.Errorf("quota charged %v, want upstream bytes only", got)
		}
	default:
		t.Error("quota was not consulted before closing the session")
	}
}
