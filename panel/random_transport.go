package main

// Random Tunnel transports: twelve independent paths between the Iran and
// the foreign server. Every path is authenticated with the shared tunnel
// secret before any data flows; there is no unauthenticated data path.
//
// Port layout from the base port B (foreign side listens, Iran dials). The
// offsets are fixed wire layout and must never change for existing paths;
// randomTransports order is only router preference / UI order:
//   B+0 tcp-mux (TCP)        B+1 wss (TCP/TLS)      B+2 quic (UDP)
//   B+3 noise   (TCP)        B+4 rudp (UDP)         B+5 tcp  (TCP, survival)
//   B+6 h2      (TCP/TLS)    B+7 grpc (TCP/TLS)     B+8 trojan (TCP/TLS)
//   B+9 shadowsocks (TCP)    B+10 noise-udp (UDP)   B+11 ssh (TCP)

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/chacha20poly1305"
)

// randomTransports is the preference/UI order, best first. It is NOT the
// port layout; see randomTransportOffsets.
var randomTransports = []string{
	"tcp-mux", "h2", "wss", "grpc", "quic", "trojan",
	"noise", "ssh", "rudp", "shadowsocks", "noise-udp", "tcp",
}

// randomTransportOffsets maps each path to its fixed offset from the base
// port. Existing offsets are unchanged from the six-path layout; the six
// newer paths are appended at B+6..B+11.
var randomTransportOffsets = map[string]int{
	"tcp-mux": 0, "wss": 1, "quic": 2, "noise": 3, "rudp": 4, "tcp": 5,
	"h2": 6, "grpc": 7, "trojan": 8, "shadowsocks": 9, "noise-udp": 10, "ssh": 11,
}

func randomTransportPort(base int, name string) int {
	if off, ok := randomTransportOffsets[name]; ok {
		return base + off
	}
	return 0
}

// randomTransportNameAtOffset returns the path name for a port offset, for
// validation messages that walk the contiguous base..base+11 range.
func randomTransportNameAtOffset(off int) string {
	for name, o := range randomTransportOffsets {
		if o == off {
			return name
		}
	}
	return ""
}

func randomTransportUDP(name string) bool {
	return name == "quic" || name == "rudp" || name == "noise-udp"
}

// randomPortList renders the TCP or UDP path ports for log lines, in
// preference order.
func randomPortList(base int, udp bool) string {
	var parts []string
	for _, name := range randomTransports {
		if randomTransportUDP(name) == udp {
			parts = append(parts, fmt.Sprint(randomTransportPort(base, name)))
		}
	}
	return strings.Join(parts, ",")
}

// rSession is one established path to the peer (client side).
type rSession interface {
	OpenStream(target int) (net.Conn, error)
	Ping() (time.Duration, error)
	Close() error
	Done() <-chan struct{}
}

// streamHandler receives streams opened by the peer (foreign side).
// target 0 is the control stream; target >0 is a service port to forward.
type streamHandler func(stream net.Conn, target int)

func hkdfSHA256(secret, salt, info []byte, length int) []byte {
	if salt == nil {
		salt = make([]byte, sha256.Size)
	}
	ext := hmac.New(sha256.New, salt)
	ext.Write(secret)
	prk := ext.Sum(nil)
	var out, t []byte
	for i := byte(1); len(out) < length; i++ {
		m := hmac.New(sha256.New, prk)
		m.Write(t)
		m.Write(info)
		m.Write([]byte{i})
		t = m.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

func randomKey(secret, label string) []byte {
	return hkdfSHA256([]byte(secret), []byte("hakhamaneh-random-v1"), []byte(label), 32)
}

// derivedCert builds the same self-signed certificate on both servers from
// the shared secret, so the Iran side can pin the exact public key and a
// man in the middle without the secret cannot impersonate the peer.
func derivedCert(secret string) (tls.Certificate, ed25519.PublicKey, error) {
	seed := randomKey(secret, "tls-cert")
	priv := ed25519.NewKeyFromSeed(seed)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hakhamaneh-random"},
		DNSNames:     []string{"hakhamaneh-random"},
		NotBefore:    time.Unix(1700000000, 0),
		NotAfter:     time.Unix(2000000000, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, priv.Public().(ed25519.PublicKey), nil
}

func pinnedTLSConfig(secret, alpn string) (*tls.Config, error) {
	_, pub, err := derivedCert(secret)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // verified manually against the secret-derived key below
		ServerName:         "hakhamaneh-random",
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("peer presented no certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			peerPub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok || subtle.ConstantTimeCompare(peerPub, pub) != 1 {
				return errors.New("peer certificate does not match the tunnel secret")
			}
			return nil
		},
	}
	if alpn != "" {
		cfg.NextProtos = []string{alpn}
	}
	return cfg, nil
}

func serverTLSConfig(secret, alpn string) (*tls.Config, error) {
	cert, _, err := derivedCert(secret)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	if alpn != "" {
		cfg.NextProtos = []string{alpn}
	}
	return cfg, nil
}

// --- secret authentication handshake (inside every transport) ---

const randomAuthTimeout = 8 * time.Second

func randomAuthClient(c net.Conn, secret, transport string) error {
	_ = c.SetDeadline(time.Now().Add(randomAuthTimeout))
	defer c.SetDeadline(time.Time{})
	nonce := make([]byte, 16)
	if _, err := io.ReadFull(c, nonce); err != nil {
		return err
	}
	if _, err := c.Write(engineAuthMAC(secret, "random-"+transport, "proof", nonce)); err != nil {
		return err
	}
	ack := make([]byte, sha256.Size)
	if _, err := io.ReadFull(c, ack); err != nil {
		return fmt.Errorf("no authentication acknowledgement from the foreign server: %w", err)
	}
	if subtle.ConstantTimeCompare(ack, engineAuthMAC(secret, "random-"+transport, "ack", nonce)) != 1 {
		return errors.New("tunnel secret mismatch: set the same secret on both servers")
	}
	return nil
}

// randomAuthServer returns (authenticated, countedFailure). A clean close
// with zero proof bytes is a probe, not a guessing attempt.
func randomAuthServer(c net.Conn, secret, transport string) (bool, bool) {
	_ = c.SetDeadline(time.Now().Add(randomAuthTimeout))
	defer c.SetDeadline(time.Time{})
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return false, false
	}
	if _, err := c.Write(nonce); err != nil {
		return false, false
	}
	got := make([]byte, sha256.Size)
	if n, err := io.ReadFull(c, got); err != nil {
		return false, n > 0
	}
	ok := subtle.ConstantTimeCompare(got, engineAuthMAC(secret, "random-"+transport, "proof", nonce)) == 1
	ack := make([]byte, sha256.Size)
	if ok {
		ack = engineAuthMAC(secret, "random-"+transport, "ack", nonce)
	} else {
		_, _ = rand.Read(ack)
	}
	_, _ = c.Write(ack)
	return ok, !ok
}

// ---------------------------------------------------------------------------
// Multiplexer: many streams over one ordered byte stream.
// Frame: type(1) stream(4) len(2) payload. Types: open, data, close,
// window, ping, pong. Open payload is the 2-byte target port.
// ---------------------------------------------------------------------------

const (
	muxOpen   = 1
	muxData   = 2
	muxClose  = 3
	muxWindow = 4
	muxPing   = 5
	muxPong   = 6

	muxMaxFrame    = 32 << 10
	muxInitWindow  = 256 << 10
	muxMaxStreams  = 1024
	muxPingTimeout = 6 * time.Second
)

type muxStream struct {
	id     uint32
	sess   *muxSession
	mu     sync.Mutex
	cond   chan struct{}
	buf    []byte
	closed bool
	credit int
	rdead  time.Time
	wdead  time.Time
}

func (s *muxStream) signal() {
	select {
	case s.cond <- struct{}{}:
	default:
	}
}

func (s *muxStream) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		if len(s.buf) > 0 {
			n := copy(p, s.buf)
			s.buf = s.buf[n:]
			s.mu.Unlock()
			// Return credit for what the application consumed.
			s.sess.writeFrame(muxWindow, s.id, uint32Bytes(uint32(n)))
			return n, nil
		}
		if s.closed {
			s.mu.Unlock()
			return 0, io.EOF
		}
		dead := s.rdead
		s.mu.Unlock()
		var timer <-chan time.Time
		if !dead.IsZero() {
			d := time.Until(dead)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			t := time.NewTimer(d)
			defer t.Stop()
			timer = t.C
		}
		select {
		case <-s.cond:
		case <-timer:
			return 0, os.ErrDeadlineExceeded
		case <-s.sess.done:
			s.mu.Lock()
			s.closed = true
			s.mu.Unlock()
		}
	}
}

func (s *muxStream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return total, io.ErrClosedPipe
		}
		if s.credit <= 0 {
			dead := s.wdead
			s.mu.Unlock()
			var timer <-chan time.Time
			if !dead.IsZero() {
				d := time.Until(dead)
				if d <= 0 {
					return total, os.ErrDeadlineExceeded
				}
				t := time.NewTimer(d)
				defer t.Stop()
				timer = t.C
			}
			select {
			case <-s.cond:
			case <-timer:
				return total, os.ErrDeadlineExceeded
			case <-s.sess.done:
				return total, io.ErrClosedPipe
			}
			continue
		}
		n := min(len(p), muxMaxFrame, s.credit)
		s.credit -= n
		chunk := make([]byte, n)
		copy(chunk, p[:n])
		s.mu.Unlock()
		if err := s.sess.writeFrame(muxData, s.id, chunk); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (s *muxStream) Close() error {
	s.mu.Lock()
	already := s.closed
	s.closed = true
	s.mu.Unlock()
	s.signal()
	if !already {
		s.sess.writeFrame(muxClose, s.id, nil)
		s.sess.removeStream(s.id)
	}
	return nil
}

func (s *muxStream) LocalAddr() net.Addr           { return s.sess.conn.LocalAddr() }
func (s *muxStream) RemoteAddr() net.Addr          { return s.sess.conn.RemoteAddr() }
func (s *muxStream) SetDeadline(t time.Time) error { s.rdead, s.wdead = t, t; s.signal(); return nil }
func (s *muxStream) SetReadDeadline(t time.Time) error {
	s.rdead = t
	s.signal()
	return nil
}
func (s *muxStream) SetWriteDeadline(t time.Time) error {
	s.wdead = t
	s.signal()
	return nil
}

func uint32Bytes(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

type muxSession struct {
	conn    net.Conn
	handler streamHandler // server side; nil on client
	wmu     sync.Mutex
	mu      sync.Mutex
	streams map[uint32]*muxStream
	nextID  atomic.Uint32
	pings   map[uint32]chan struct{}
	done    chan struct{}
	once    sync.Once
}

func newMuxSession(conn net.Conn, handler streamHandler) *muxSession {
	m := &muxSession{conn: conn, handler: handler, streams: map[uint32]*muxStream{},
		pings: map[uint32]chan struct{}{}, done: make(chan struct{})}
	m.nextID.Store(1)
	go m.readLoop()
	return m
}

func (m *muxSession) Done() <-chan struct{} { return m.done }

func (m *muxSession) Close() error {
	m.once.Do(func() {
		close(m.done)
		m.conn.Close()
	})
	return nil
}

func (m *muxSession) removeStream(id uint32) {
	m.mu.Lock()
	delete(m.streams, id)
	m.mu.Unlock()
}

func (m *muxSession) writeFrame(typ byte, id uint32, payload []byte) error {
	m.wmu.Lock()
	defer m.wmu.Unlock()
	var hdr [7]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], id)
	binary.BigEndian.PutUint16(hdr[5:], uint16(len(payload)))
	if _, err := m.conn.Write(hdr[:]); err != nil {
		m.Close()
		return err
	}
	if len(payload) > 0 {
		if _, err := m.conn.Write(payload); err != nil {
			m.Close()
			return err
		}
	}
	return nil
}

func (m *muxSession) OpenStream(target int) (net.Conn, error) {
	select {
	case <-m.done:
		return nil, io.ErrClosedPipe
	default:
	}
	m.mu.Lock()
	if len(m.streams) >= muxMaxStreams {
		m.mu.Unlock()
		return nil, errors.New("too many open streams on this path")
	}
	id := m.nextID.Add(2)
	st := &muxStream{id: id, sess: m, cond: make(chan struct{}, 1), credit: muxInitWindow}
	m.streams[id] = st
	m.mu.Unlock()
	var tb [2]byte
	binary.BigEndian.PutUint16(tb[:], uint16(target))
	if err := m.writeFrame(muxOpen, id, tb[:]); err != nil {
		m.removeStream(id)
		return nil, err
	}
	return st, nil
}

func (m *muxSession) Ping() (time.Duration, error) {
	id := m.nextID.Add(2)
	ch := make(chan struct{}, 1)
	m.mu.Lock()
	m.pings[id] = ch
	m.mu.Unlock()
	start := time.Now()
	if err := m.writeFrame(muxPing, id, nil); err != nil {
		return 0, err
	}
	select {
	case <-ch:
		return time.Since(start), nil
	case <-m.done:
		return 0, io.ErrClosedPipe
	case <-time.After(muxPingTimeout):
		m.mu.Lock()
		delete(m.pings, id)
		m.mu.Unlock()
		return 0, errors.New("path ping timed out")
	}
}

func (m *muxSession) readLoop() {
	defer m.Close()
	r := bufio.NewReaderSize(m.conn, 64<<10)
	hdr := make([]byte, 7)
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			return
		}
		typ := hdr[0]
		id := binary.BigEndian.Uint32(hdr[1:])
		n := int(binary.BigEndian.Uint16(hdr[5:]))
		if n > muxMaxFrame {
			return
		}
		var payload []byte
		if n > 0 {
			payload = make([]byte, n)
			if _, err := io.ReadFull(r, payload); err != nil {
				return
			}
		}
		switch typ {
		case muxOpen:
			if m.handler == nil || n != 2 {
				continue
			}
			target := int(binary.BigEndian.Uint16(payload))
			m.mu.Lock()
			if len(m.streams) >= muxMaxStreams {
				m.mu.Unlock()
				m.writeFrame(muxClose, id, nil)
				continue
			}
			st := &muxStream{id: id, sess: m, cond: make(chan struct{}, 1), credit: muxInitWindow}
			m.streams[id] = st
			m.mu.Unlock()
			go m.handler(st, target)
		case muxData:
			m.mu.Lock()
			st := m.streams[id]
			m.mu.Unlock()
			if st == nil {
				continue
			}
			st.mu.Lock()
			st.buf = append(st.buf, payload...)
			st.mu.Unlock()
			st.signal()
		case muxClose:
			m.mu.Lock()
			st := m.streams[id]
			delete(m.streams, id)
			m.mu.Unlock()
			if st != nil {
				st.mu.Lock()
				st.closed = true
				st.mu.Unlock()
				st.signal()
			}
		case muxWindow:
			if n != 4 {
				continue
			}
			m.mu.Lock()
			st := m.streams[id]
			m.mu.Unlock()
			if st != nil {
				st.mu.Lock()
				st.credit += int(binary.BigEndian.Uint32(payload))
				if st.credit > 4*muxInitWindow {
					st.credit = 4 * muxInitWindow
				}
				st.mu.Unlock()
				st.signal()
			}
		case muxPing:
			m.writeFrame(muxPong, id, nil)
		case muxPong:
			m.mu.Lock()
			ch := m.pings[id]
			delete(m.pings, id)
			m.mu.Unlock()
			if ch != nil {
				ch <- struct{}{}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// WebSocket (RFC 6455) byte-stream adapter for the wss path.
// ---------------------------------------------------------------------------

type wsConn struct {
	c       net.Conn
	r       *bufio.Reader
	wmu     sync.Mutex
	mu      sync.Mutex
	buf     []byte
	masked  bool // client masks its frames
	closed  bool
	rdead   time.Time
	wdead   time.Time
	fragOp  byte
	fragBuf []byte
}

func wsAcceptKey(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

// wsClientHandshake upgrades a TLS connection to WebSocket.
func wsClientHandshake(c net.Conn, host string) (*wsConn, error) {
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	_ = c.SetDeadline(time.Now().Add(randomAuthTimeout))
	defer c.SetDeadline(time.Time{})
	req := "GET /random HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: hakhamaneh-random\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		return nil, err
	}
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, &http.Request{Method: "GET"})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols ||
		resp.Header.Get("Sec-Websocket-Accept") != wsAcceptKey(key) {
		return nil, fmt.Errorf("websocket upgrade refused (%s)", resp.Status)
	}
	return &wsConn{c: c, r: r, masked: true}, nil
}

// wsServerHandshake accepts a WebSocket upgrade on a TLS connection.
func wsServerHandshake(c net.Conn) (*wsConn, error) {
	_ = c.SetDeadline(time.Now().Add(randomAuthTimeout))
	defer c.SetDeadline(time.Time{})
	r := bufio.NewReader(c)
	req, err := http.ReadRequest(r)
	if err != nil {
		return nil, err
	}
	key := req.Header.Get("Sec-Websocket-Key")
	if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") || key == "" {
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return nil, errors.New("not a websocket upgrade")
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\nSec-WebSocket-Protocol: hakhamaneh-random\r\n\r\n"
	if _, err := io.WriteString(c, resp); err != nil {
		return nil, err
	}
	return &wsConn{c: c, r: r}, nil
}

func (w *wsConn) writeFrame(op byte, payload []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if !w.wdead.IsZero() {
		_ = w.c.SetWriteDeadline(w.wdead)
	}
	var hdr []byte
	b0 := 0x80 | op
	n := len(payload)
	switch {
	case n < 126:
		hdr = []byte{b0, byte(n)}
	case n <= 0xffff:
		hdr = []byte{b0, 126, byte(n >> 8), byte(n)}
	default:
		hdr = make([]byte, 10)
		hdr[0], hdr[1] = b0, 127
		binary.BigEndian.PutUint64(hdr[2:], uint64(n))
	}
	if w.masked {
		hdr[1] |= 0x80
		var mask [4]byte
		if _, err := rand.Read(mask[:]); err != nil {
			return err
		}
		hdr = append(hdr, mask[:]...)
		masked := make([]byte, n)
		for i := range payload {
			masked[i] = payload[i] ^ mask[i%4]
		}
		payload = masked
	}
	if _, err := w.c.Write(hdr); err != nil {
		return err
	}
	_, err := w.c.Write(payload)
	return err
}

// readMessage returns one complete binary/text message payload.
func (w *wsConn) readMessage() ([]byte, error) {
	for {
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(w.r, hdr); err != nil {
			return nil, err
		}
		fin := hdr[0]&0x80 != 0
		op := hdr[0] & 0x0f
		masked := hdr[1]&0x80 != 0
		n := uint64(hdr[1] & 0x7f)
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(w.r, b[:]); err != nil {
				return nil, err
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(w.r, b[:]); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		if n > 4<<20 {
			return nil, errors.New("websocket frame too large")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.r, mask[:]); err != nil {
				return nil, err
			}
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(w.r, payload); err != nil {
			return nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
		switch op {
		case 0x8: // close
			_ = w.writeFrame(0x8, nil)
			return nil, io.EOF
		case 0x9: // ping
			_ = w.writeFrame(0xA, payload)
			continue
		case 0xA: // pong
			continue
		case 0x0: // continuation
			w.fragBuf = append(w.fragBuf, payload...)
			if fin {
				msg := w.fragBuf
				w.fragBuf = nil
				return msg, nil
			}
		case 0x1, 0x2:
			if fin {
				return payload, nil
			}
			w.fragOp = op
			w.fragBuf = append(w.fragBuf[:0], payload...)
		default:
			return nil, fmt.Errorf("unsupported websocket opcode %d", op)
		}
	}
}

func (w *wsConn) Read(p []byte) (int, error) {
	// mu only guards buf/closed; it must not be held while blocked in
	// readMessage or Close would deadlock behind a pending read.
	for {
		w.mu.Lock()
		if len(w.buf) > 0 {
			n := copy(p, w.buf)
			w.buf = w.buf[n:]
			w.mu.Unlock()
			return n, nil
		}
		if w.closed {
			w.mu.Unlock()
			return 0, io.EOF
		}
		w.mu.Unlock()
		if !w.rdead.IsZero() {
			_ = w.c.SetReadDeadline(w.rdead)
		}
		msg, err := w.readMessage()
		if err != nil {
			w.mu.Lock()
			w.closed = true
			w.mu.Unlock()
			return 0, err
		}
		w.mu.Lock()
		w.buf = msg
		w.mu.Unlock()
	}
}

func (w *wsConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := min(len(p), 64<<10)
		if err := w.writeFrame(0x2, p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (w *wsConn) Close() error {
	w.mu.Lock()
	already := w.closed
	w.closed = true
	w.mu.Unlock()
	if !already {
		_ = w.c.SetWriteDeadline(time.Now().Add(time.Second))
		_ = w.writeFrame(0x8, nil)
	}
	return w.c.Close()
}
func (w *wsConn) LocalAddr() net.Addr  { return w.c.LocalAddr() }
func (w *wsConn) RemoteAddr() net.Addr { return w.c.RemoteAddr() }
func (w *wsConn) SetDeadline(t time.Time) error {
	w.rdead, w.wdead = t, t
	return w.c.SetDeadline(t)
}
func (w *wsConn) SetReadDeadline(t time.Time) error  { w.rdead = t; return w.c.SetReadDeadline(t) }
func (w *wsConn) SetWriteDeadline(t time.Time) error { w.wdead = t; return w.c.SetWriteDeadline(t) }

// ---------------------------------------------------------------------------
// Noise-style authenticated encrypted channel over TCP.
// Static keys are derived from the shared secret; ephemeral X25519 gives
// forward secrecy. Records are ChaCha20-Poly1305 with counter nonces.
// ---------------------------------------------------------------------------

type noiseConn struct {
	c    net.Conn
	r    *bufio.Reader
	send interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
	}
	recv interface {
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	}
	sNonce uint64
	rNonce uint64
	wmu    sync.Mutex
	mu     sync.Mutex
	buf    []byte
	closed bool
}

func noiseStatic(secret string) (*ecdh.PrivateKey, error) {
	return ecdh.X25519().NewPrivateKey(randomKey(secret, "noise-static"))
}

// noiseHandshake runs a Noise_IK-flavoured exchange: initiator and responder
// both know the secret-derived static key, so authentication is mutual.
func noiseHandshake(c net.Conn, secret string, initiator bool) (*noiseConn, error) {
	_ = c.SetDeadline(time.Now().Add(randomAuthTimeout))
	defer c.SetDeadline(time.Time{})
	static, err := noiseStatic(secret)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(c)
	var peerEphPub []byte
	if initiator {
		if _, err := c.Write(eph.PublicKey().Bytes()); err != nil {
			return nil, err
		}
		peerEphPub = make([]byte, 32)
		if _, err := io.ReadFull(r, peerEphPub); err != nil {
			return nil, err
		}
	} else {
		peerEphPub = make([]byte, 32)
		if _, err := io.ReadFull(r, peerEphPub); err != nil {
			return nil, err
		}
		if _, err := c.Write(eph.PublicKey().Bytes()); err != nil {
			return nil, err
		}
	}
	peerEph, err := ecdh.X25519().NewPublicKey(peerEphPub)
	if err != nil {
		return nil, err
	}
	ee, err := eph.ECDH(peerEph)
	if err != nil {
		return nil, err
	}
	es, err := eph.ECDH(static.PublicKey())
	if err != nil {
		return nil, err
	}
	se, err := static.ECDH(peerEph)
	if err != nil {
		return nil, err
	}
	// Transcript-bound key material; direction keys differ per role.
	// es/se swap between roles so both sides derive identical material:
	// initiator es == responder se and initiator se == responder es.
	var ikm []byte
	if initiator {
		ikm = append(append(append([]byte{}, ee...), es...), se...)
	} else {
		ikm = append(append(append([]byte{}, ee...), se...), es...)
	}
	keys := hkdfSHA256(ikm, []byte("hakhamaneh-noise-v1"), []byte(secret), 64)
	var sendKey, recvKey []byte
	if initiator {
		sendKey, recvKey = keys[:32], keys[32:]
	} else {
		sendKey, recvKey = keys[32:], keys[:32]
	}
	sendAEAD, err := chacha20poly1305.New(sendKey)
	if err != nil {
		return nil, err
	}
	recvAEAD, err := chacha20poly1305.New(recvKey)
	if err != nil {
		return nil, err
	}
	nc := &noiseConn{c: c, r: r, send: sendAEAD, recv: recvAEAD}
	// Prove the derived keys match (same secret) before any data path.
	if initiator {
		if _, err := nc.Write([]byte("hakhamaneh-noise-hello")); err != nil {
			return nil, err
		}
		buf := make([]byte, 64)
		n, err := nc.Read(buf)
		if err != nil || string(buf[:n]) != "hakhamaneh-noise-hello-ack" {
			return nil, errors.New("noise handshake failed: tunnel secret mismatch")
		}
	} else {
		buf := make([]byte, 64)
		n, err := nc.Read(buf)
		if err != nil || string(buf[:n]) != "hakhamaneh-noise-hello" {
			return nil, errors.New("noise handshake failed: tunnel secret mismatch")
		}
		if _, err := nc.Write([]byte("hakhamaneh-noise-hello-ack")); err != nil {
			return nil, err
		}
	}
	return nc, nil
}

func (n *noiseConn) Write(p []byte) (int, error) {
	n.wmu.Lock()
	defer n.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 32<<10 {
			chunk = chunk[:32<<10]
		}
		var nonce [12]byte
		binary.BigEndian.PutUint64(nonce[4:], n.sNonce)
		n.sNonce++
		sealed := n.send.Seal(nil, nonce[:], chunk, nil)
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(sealed)))
		if _, err := n.c.Write(hdr[:]); err != nil {
			return total, err
		}
		if _, err := n.c.Write(sealed); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (n *noiseConn) Read(p []byte) (int, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for len(n.buf) == 0 {
		if n.closed {
			return 0, io.EOF
		}
		var hdr [4]byte
		if _, err := io.ReadFull(n.r, hdr[:]); err != nil {
			n.closed = true
			return 0, err
		}
		length := binary.BigEndian.Uint32(hdr[:])
		if length > 64<<10 {
			n.closed = true
			return 0, errors.New("noise record too large")
		}
		sealed := make([]byte, length)
		if _, err := io.ReadFull(n.r, sealed); err != nil {
			n.closed = true
			return 0, err
		}
		var nonce [12]byte
		binary.BigEndian.PutUint64(nonce[4:], n.rNonce)
		n.rNonce++
		plain, err := n.recv.Open(nil, nonce[:], sealed, nil)
		if err != nil {
			n.closed = true
			return 0, errors.New("noise record authentication failed")
		}
		n.buf = plain
	}
	m := copy(p, n.buf)
	n.buf = n.buf[m:]
	return m, nil
}

func (n *noiseConn) Close() error                       { return n.c.Close() }
func (n *noiseConn) LocalAddr() net.Addr                { return n.c.LocalAddr() }
func (n *noiseConn) RemoteAddr() net.Addr               { return n.c.RemoteAddr() }
func (n *noiseConn) SetDeadline(t time.Time) error      { return n.c.SetDeadline(t) }
func (n *noiseConn) SetReadDeadline(t time.Time) error  { return n.c.SetReadDeadline(t) }
func (n *noiseConn) SetWriteDeadline(t time.Time) error { return n.c.SetWriteDeadline(t) }

// ---------------------------------------------------------------------------
// RUDP: reliable ordered byte stream over UDP, AEAD-encrypted per packet.
// Sequencing, cumulative ACK + SACK bitmap, retransmission with backoff and
// a bounded send window. Packet: salt(8) + ChaCha20-Poly1305(plaintext),
// plaintext: type(1) seq(4) ack(4) sack(8) payload.
// ---------------------------------------------------------------------------

const (
	rudpSYN    = 1
	rudpSYNACK = 2
	rudpData   = 3
	rudpACK    = 4
	rudpFIN    = 5

	rudpMaxPayload = 1100
	rudpWindow     = 32
	rudpRTO        = 350 * time.Millisecond
)

type rudpPacket struct {
	typ     byte
	seq     uint32
	ack     uint32
	sack    uint64
	payload []byte
}

type rudpSent struct {
	pkt  rudpPacket
	sent time.Time
}

// rudpPacketConn is satisfied by *net.UDPConn; tests substitute an
// in-memory lossy link (this sandbox blocks real UDP sends).
type rudpPacketConn interface {
	WriteToUDP([]byte, *net.UDPAddr) (int, error)
	ReadFromUDP([]byte) (int, *net.UDPAddr, error)
	LocalAddr() net.Addr
	Close() error
}

type rudpConn struct {
	udp    rudpPacketConn
	remote *net.UDPAddr
	salt   [8]byte
	send   interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
	}
	recv interface {
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	}
	client bool
	onPkt  func(*rudpConn, rudpPacket) // endpoint demux hook (server side)
	own    bool                        // owns the UDP socket (client)

	mu        sync.Mutex
	cond      chan struct{}
	nextSeq   uint32
	unacked   map[uint32]*rudpSent
	expectSeq uint32
	reorder   map[uint32][]byte
	readBuf   []byte
	closed    bool
	peerFIN   bool
	estab     bool
	rdead     time.Time
	done      chan struct{}
	once      sync.Once
}

func rudpKeys(secret string, salt [8]byte, client bool) (send, recv interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}, err error) {
	keys := hkdfSHA256([]byte(secret), salt[:], []byte("hakhamaneh-rudp-v1"), 64)
	var sk, rk []byte
	if client {
		sk, rk = keys[:32], keys[32:]
	} else {
		sk, rk = keys[32:], keys[:32]
	}
	s, err := chacha20poly1305.New(sk)
	if err != nil {
		return nil, nil, err
	}
	r, err := chacha20poly1305.New(rk)
	if err != nil {
		return nil, nil, err
	}
	return s, r, nil
}

func (c *rudpConn) signal() {
	select {
	case c.cond <- struct{}{}:
	default:
	}
}

// Packet wire format: salt(8) seq(4) type(1) + AEAD(ack(4) sack(8) payload).
// seq/type are cleartext routing data authenticated as AEAD additional data.
func (c *rudpConn) sendPacket(pkt rudpPacket) error {
	plain := make([]byte, 12+len(pkt.payload))
	binary.BigEndian.PutUint32(plain[0:], pkt.ack)
	binary.BigEndian.PutUint64(plain[4:], pkt.sack)
	copy(plain[12:], pkt.payload)
	hdr := make([]byte, 13)
	copy(hdr[:8], c.salt[:])
	binary.BigEndian.PutUint32(hdr[8:], pkt.seq)
	hdr[12] = pkt.typ
	var nonce [12]byte
	copy(nonce[:4], c.salt[:4])
	binary.BigEndian.PutUint32(nonce[4:], pkt.seq)
	nonce[8] = pkt.typ
	if c.client {
		nonce[9] = 1
	}
	sealed := c.send.Seal(nil, nonce[:], plain, hdr)
	_, err := c.udp.WriteToUDP(append(hdr, sealed...), c.remote)
	return err
}

func rudpDecode(secret string, data []byte, serverSide bool) ([8]byte, rudpPacket, error) {
	var salt [8]byte
	var pkt rudpPacket
	if len(data) < 13+12+16 {
		return salt, pkt, errors.New("rudp packet too short")
	}
	copy(salt[:], data[:8])
	pkt.seq = binary.BigEndian.Uint32(data[8:])
	pkt.typ = data[12]
	_, recv, err := rudpKeys(secret, salt, !serverSide)
	if err != nil {
		return salt, pkt, err
	}
	var nonce [12]byte
	copy(nonce[:4], salt[:4])
	binary.BigEndian.PutUint32(nonce[4:], pkt.seq)
	nonce[8] = pkt.typ
	if serverSide {
		nonce[9] = 1 // packet came from the client
	}
	plain, err := recv.Open(nil, nonce[:], data[13:], data[:13])
	if err != nil {
		return salt, pkt, errors.New("rudp authentication failed")
	}
	pkt.ack = binary.BigEndian.Uint32(plain[0:])
	pkt.sack = binary.BigEndian.Uint64(plain[4:])
	pkt.payload = plain[12:]
	return salt, pkt, nil
}

func (c *rudpConn) ackState() (uint32, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var sack uint64
	for i := uint32(0); i < 64; i++ {
		if _, ok := c.reorder[c.expectSeq+1+i]; ok {
			sack |= 1 << i
		}
	}
	return c.expectSeq, sack
}

func (c *rudpConn) sendACK() {
	ack, sack := c.ackState()
	_ = c.sendPacket(rudpPacket{typ: rudpACK, ack: ack, sack: sack})
}

// handlePacket processes one decoded packet for this connection.
func (c *rudpConn) handlePacket(pkt rudpPacket) {
	c.mu.Lock()
	// Process ACK/SACK for our sent data.
	for seq := range c.unacked {
		if seq < pkt.ack {
			delete(c.unacked, seq)
		}
	}
	for i := uint32(0); i < 64; i++ {
		if pkt.sack&(1<<i) != 0 {
			delete(c.unacked, pkt.ack+1+i)
		}
	}
	switch pkt.typ {
	case rudpSYNACK:
		c.estab = true
	case rudpData:
		if pkt.seq == c.expectSeq {
			c.readBuf = append(c.readBuf, pkt.payload...)
			c.expectSeq++
			for {
				next, ok := c.reorder[c.expectSeq]
				if !ok {
					break
				}
				delete(c.reorder, c.expectSeq)
				c.readBuf = append(c.readBuf, next...)
				c.expectSeq++
			}
		} else if pkt.seq > c.expectSeq && pkt.seq < c.expectSeq+256 {
			if _, dup := c.reorder[pkt.seq]; !dup {
				cp := make([]byte, len(pkt.payload))
				copy(cp, pkt.payload)
				c.reorder[pkt.seq] = cp
			}
		}
	case rudpFIN:
		c.peerFIN = true
	}
	c.mu.Unlock()
	c.signal()
	if pkt.typ == rudpData || pkt.typ == rudpFIN {
		c.sendACK()
	}
}

func (c *rudpConn) retransmitLoop() {
	t := time.NewTicker(90 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case now := <-t.C:
			c.mu.Lock()
			var resend []rudpPacket
			for _, s := range c.unacked {
				if now.Sub(s.sent) >= rudpRTO {
					s.sent = now
					resend = append(resend, s.pkt)
				}
			}
			c.mu.Unlock()
			ack, sack := c.ackState()
			for _, pkt := range resend {
				pkt.ack, pkt.sack = ack, sack
				_ = c.sendPacket(pkt)
			}
		}
	}
}

func (c *rudpConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return total, io.ErrClosedPipe
		}
		if len(c.unacked) >= rudpWindow {
			c.mu.Unlock()
			select {
			case <-c.cond:
			case <-c.done:
				return total, io.ErrClosedPipe
			case <-time.After(5 * time.Second):
				return total, errors.New("rudp send window stalled (peer unreachable)")
			}
			continue
		}
		n := min(len(p), rudpMaxPayload)
		payload := make([]byte, n)
		copy(payload, p[:n])
		seq := c.nextSeq
		c.nextSeq++
		ack, sack := c.expectSeq, uint64(0)
		pkt := rudpPacket{typ: rudpData, seq: seq, ack: ack, sack: sack, payload: payload}
		c.unacked[seq] = &rudpSent{pkt: pkt, sent: time.Now()}
		c.mu.Unlock()
		if err := c.sendPacket(pkt); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *rudpConn) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.readBuf) > 0 {
			n := copy(p, c.readBuf)
			c.readBuf = c.readBuf[n:]
			c.mu.Unlock()
			return n, nil
		}
		if c.peerFIN || c.closed {
			c.mu.Unlock()
			return 0, io.EOF
		}
		dead := c.rdead
		c.mu.Unlock()
		var timer <-chan time.Time
		if !dead.IsZero() {
			d := time.Until(dead)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			t := time.NewTimer(d)
			defer t.Stop()
			timer = t.C
		}
		select {
		case <-c.cond:
		case <-timer:
			return 0, os.ErrDeadlineExceeded
		case <-c.done:
		}
	}
}

func (c *rudpConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		ack, sack := c.ackState()
		_ = c.sendPacket(rudpPacket{typ: rudpFIN, ack: ack, sack: sack})
		close(c.done)
		c.signal()
		if c.own {
			c.udp.Close()
		}
	})
	return nil
}

func (c *rudpConn) LocalAddr() net.Addr  { return c.udp.LocalAddr() }
func (c *rudpConn) RemoteAddr() net.Addr { return c.remote }
func (c *rudpConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdead = t
	c.mu.Unlock()
	c.signal()
	return nil
}
func (c *rudpConn) SetReadDeadline(t time.Time) error { return c.SetDeadline(t) }
func (c *rudpConn) SetWriteDeadline(time.Time) error  { return nil }

// rudpDial establishes a client RUDP connection (secret-authenticated SYN).
func rudpDial(host string, port int, secret string, timeout time.Duration) (*rudpConn, error) {
	remote, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return nil, err
	}
	return rudpDialWith(udp, remote, secret, timeout)
}

func rudpDialWith(udp rudpPacketConn, remote *net.UDPAddr, secret string, timeout time.Duration) (*rudpConn, error) {
	c := &rudpConn{udp: udp, remote: remote, client: true, own: true,
		cond: make(chan struct{}, 1), unacked: map[uint32]*rudpSent{},
		reorder: map[uint32][]byte{}, done: make(chan struct{})}
	if _, err := rand.Read(c.salt[:]); err != nil {
		udp.Close()
		return nil, err
	}
	send, recv, err := rudpKeys(secret, c.salt, true)
	if err != nil {
		udp.Close()
		return nil, err
	}
	c.send, c.recv = send, recv
	go c.retransmitLoop()
	go func() { // receive loop
		buf := make([]byte, 2048)
		for {
			n, _, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, pkt, err := rudpDecode(secret, buf[:n], false)
			if err != nil {
				continue
			}
			c.handlePacket(pkt)
		}
	}()
	deadline := time.Now().Add(timeout)
	for {
		_ = c.sendPacket(rudpPacket{typ: rudpSYN})
		select {
		case <-c.cond:
			c.mu.Lock()
			ok := c.estab
			c.mu.Unlock()
			if ok {
				return c, nil
			}
		case <-time.After(400 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			c.Close()
			return nil, errors.New("rudp handshake timed out (UDP path unreachable or secret mismatch)")
		}
	}
}

// rudpServer demultiplexes client connections on one UDP socket.
type rudpServer struct {
	udp     rudpPacketConn
	secret  string
	guard   *authGuard
	handler func(net.Conn)
	mu      sync.Mutex
	conns   map[string]*rudpConn
}

func rudpListen(port int, secret string, guard *authGuard, handler func(net.Conn)) (*rudpServer, error) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
	if err != nil {
		return nil, err
	}
	return rudpListenWith(udp, secret, guard, handler), nil
}

func rudpListenWith(udp rudpPacketConn, secret string, guard *authGuard, handler func(net.Conn)) *rudpServer {
	s := &rudpServer{udp: udp, secret: secret, guard: guard, handler: handler, conns: map[string]*rudpConn{}}
	go s.loop()
	return s
}

func (s *rudpServer) Close() error { return s.udp.Close() }

func (s *rudpServer) loop() {
	buf := make([]byte, 2048)
	for {
		n, remote, err := s.udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		salt, pkt, err := rudpDecode(s.secret, data, true)
		if err != nil {
			if s.guard != nil {
				s.guard.fail(remote.IP.String())
			}
			continue
		}
		if s.guard != nil && !s.guard.allow(remote.IP.String()) {
			continue
		}
		key := remote.String() + "/" + string(salt[:])
		s.mu.Lock()
		c := s.conns[key]
		if c == nil {
			if pkt.typ != rudpSYN {
				s.mu.Unlock()
				continue
			}
			send, recv, kerr := rudpKeys(s.secret, salt, false)
			if kerr != nil {
				s.mu.Unlock()
				continue
			}
			c = &rudpConn{udp: s.udp, remote: remote, salt: salt, send: send, recv: recv,
				cond: make(chan struct{}, 1), unacked: map[uint32]*rudpSent{},
				reorder: map[uint32][]byte{}, done: make(chan struct{}), estab: true}
			s.conns[key] = c
			s.mu.Unlock()
			if s.guard != nil {
				s.guard.success(remote.IP.String())
			}
			go c.retransmitLoop()
			go func(conn *rudpConn, k string) {
				s.handler(conn)
				s.mu.Lock()
				delete(s.conns, k)
				s.mu.Unlock()
				conn.Close()
			}(c, key)
			_ = c.sendPacket(rudpPacket{typ: rudpSYNACK})
			continue
		}
		s.mu.Unlock()
		if pkt.typ == rudpSYN {
			_ = c.sendPacket(rudpPacket{typ: rudpSYNACK})
			continue
		}
		c.handlePacket(pkt)
	}
}

// ---------------------------------------------------------------------------
// TCP survival session: one fresh TCP connection per stream, with retries.
// ---------------------------------------------------------------------------

type tcpSession struct {
	host   string
	port   int
	secret string
	done   chan struct{}
	once   sync.Once
}

func (s *tcpSession) Done() <-chan struct{} { return s.done }
func (s *tcpSession) Close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}

func (s *tcpSession) dialOnce(timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.Dial("tcp4", net.JoinHostPort(s.host, fmt.Sprint(s.port)))
	if err != nil {
		return nil, err
	}
	if err := randomAuthClient(c, s.secret, "tcp"); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (s *tcpSession) OpenStream(target int) (net.Conn, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		select {
		case <-s.done:
			return nil, io.ErrClosedPipe
		default:
		}
		c, err := s.dialOnce(6 * time.Second)
		if err != nil {
			lastErr = err
			time.Sleep(time.Duration(attempt+1) * 250 * time.Millisecond)
			continue
		}
		var tb [2]byte
		binary.BigEndian.PutUint16(tb[:], uint16(target))
		if _, err := c.Write(tb[:]); err != nil {
			c.Close()
			lastErr = err
			continue
		}
		return c, nil
	}
	return nil, lastErr
}

func (s *tcpSession) Ping() (time.Duration, error) {
	start := time.Now()
	c, err := s.OpenStream(0)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(muxPingTimeout))
	if _, err := c.Write([]byte("ping\n")); err != nil {
		return 0, err
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

// ---------------------------------------------------------------------------
// Dial / listen per transport
// ---------------------------------------------------------------------------

func dialTCP(host string, port int, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.Dial("tcp4", net.JoinHostPort(host, fmt.Sprint(port)))
}

// dialTransport establishes one authenticated path session to the peer.
func dialTransport(name, host string, basePort int, secret string, timeout time.Duration) (rSession, error) {
	port := randomTransportPort(basePort, name)
	switch name {
	case "tcp-mux":
		c, err := dialTCP(host, port, timeout)
		if err != nil {
			return nil, err
		}
		if err := randomAuthClient(c, secret, name); err != nil {
			c.Close()
			return nil, err
		}
		return newMuxSession(c, nil), nil
	case "wss":
		tlsCfg, err := pinnedTLSConfig(secret, "")
		if err != nil {
			return nil, err
		}
		d := &net.Dialer{Timeout: timeout}
		c, err := tls.DialWithDialer(d, "tcp4", net.JoinHostPort(host, fmt.Sprint(port)), tlsCfg)
		if err != nil {
			return nil, err
		}
		ws, err := wsClientHandshake(c, host)
		if err != nil {
			c.Close()
			return nil, err
		}
		if err := randomAuthClient(ws, secret, name); err != nil {
			ws.Close()
			return nil, err
		}
		return newMuxSession(ws, nil), nil
	case "noise":
		c, err := dialTCP(host, port, timeout)
		if err != nil {
			return nil, err
		}
		nc, err := noiseHandshake(c, secret, true)
		if err != nil {
			c.Close()
			return nil, err
		}
		if err := randomAuthClient(nc, secret, name); err != nil {
			nc.Close()
			return nil, err
		}
		return newMuxSession(nc, nil), nil
	case "rudp":
		rc, err := rudpDial(host, port, secret, timeout)
		if err != nil {
			return nil, err
		}
		if err := randomAuthClient(rc, secret, name); err != nil {
			rc.Close()
			return nil, err
		}
		return newMuxSession(rc, nil), nil
	case "quic":
		tlsCfg, err := pinnedTLSConfig(secret, "hakhamaneh-random")
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		conn, err := quic.DialAddr(ctx, net.JoinHostPort(host, fmt.Sprint(port)), tlsCfg,
			randomQUICConfig())
		if err != nil {
			return nil, err
		}
		return quicSession(conn, secret)
	case "h2":
		return dialH2(host, port, secret, timeout)
	case "grpc":
		return dialGRPC(host, port, secret, timeout)
	case "trojan":
		return dialTrojan(host, port, secret, timeout)
	case "shadowsocks":
		c, err := dialTCP(host, port, timeout)
		if err != nil {
			return nil, err
		}
		sc, err := shadowsocksHandshake(c, secret, true)
		if err != nil {
			c.Close()
			return nil, err
		}
		if err := randomAuthClient(sc, secret, name); err != nil {
			sc.Close()
			return nil, err
		}
		return newMuxSession(sc, nil), nil
	case "noise-udp":
		rc, err := rudpDial(host, port, secret, timeout)
		if err != nil {
			return nil, err
		}
		nc, err := noiseHandshake(rc, secret, true)
		if err != nil {
			rc.Close()
			return nil, err
		}
		if err := randomAuthClient(nc, secret, name); err != nil {
			nc.Close()
			return nil, err
		}
		return newMuxSession(nc, nil), nil
	case "ssh":
		return dialSSH(host, port, secret, timeout)
	case "tcp":
		s := &tcpSession{host: host, port: port, secret: secret, done: make(chan struct{})}
		// Prove reachability + secret now so probing is honest.
		if _, err := s.Ping(); err != nil {
			return nil, err
		}
		return s, nil
	}
	return nil, fmt.Errorf("unknown transport %q", name)
}

type quicStreamConn struct {
	quic.Stream
	conn quic.Connection
}

func (q *quicStreamConn) LocalAddr() net.Addr  { return q.conn.LocalAddr() }
func (q *quicStreamConn) RemoteAddr() net.Addr { return q.conn.RemoteAddr() }

// listenTransports starts all twelve path listeners on the foreign side.
// handler receives authenticated streams. Returns a close function.
func listenTransports(basePort int, secret string, guard *authGuard, handler streamHandler, logf func(string, ...any)) (func(), error) {
	byName, err := listenTransportsMap(basePort, secret, guard, handler, logf)
	if err != nil {
		return nil, err
	}
	return func() {
		for _, fn := range byName {
			fn()
		}
	}, nil
}

// listenTransportsMap is listenTransports with a closer per path (used by
// failover tests to drop one path at a time).
func listenTransportsMap(basePort int, secret string, guard *authGuard, handler streamHandler, logf func(string, ...any)) (map[string]func(), error) {
	byName := map[string]func(){}
	var closers []func()
	addCloser := func(name string, fn func()) {
		byName[name] = fn
		closers = append(closers, fn)
	}
	closeAll := func() {
		for _, fn := range closers {
			fn()
		}
	}
	acceptLoop := func(ln net.Listener, name string, wrap func(net.Conn) (net.Conn, error)) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				ip := remoteIP(c)
				if guard != nil && !guard.allow(ip) {
					c.Close()
					return
				}
				conn := c
				if wrap != nil {
					wrapped, err := wrap(c)
					if err != nil {
						if guard != nil {
							guard.fail(ip)
						}
						c.Close()
						return
					}
					conn = wrapped
				}
				ok, counted := randomAuthServer(conn, secret, name)
				if !ok {
					if counted && guard != nil {
						guard.fail(ip)
					}
					conn.Close()
					return
				}
				if guard != nil {
					guard.success(ip)
				}
				if name == "tcp" {
					// Survival path: one stream per connection.
					_ = conn.SetDeadline(time.Now().Add(randomAuthTimeout))
					var tb [2]byte
					if _, err := io.ReadFull(conn, tb[:]); err != nil {
						conn.Close()
						return
					}
					_ = conn.SetDeadline(time.Time{})
					handler(conn, int(binary.BigEndian.Uint16(tb[:])))
					return
				}
				newMuxSession(conn, handler)
			}(c)
		}
	}

	// tcp-mux
	ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", randomTransportPort(basePort, "tcp-mux")))
	if err != nil {
		return nil, fmt.Errorf("tcp-mux port %d: %w", randomTransportPort(basePort, "tcp-mux"), err)
	}
	{
		l := ln
		addCloser("tcp-mux", func() { l.Close() })
	}
	go acceptLoop(ln, "tcp-mux", nil)

	// wss
	tlsCfg, err := serverTLSConfig(secret, "")
	if err != nil {
		closeAll()
		return nil, err
	}
	ln, err = tls.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", randomTransportPort(basePort, "wss")), tlsCfg)
	if err != nil {
		closeAll()
		return nil, fmt.Errorf("wss port %d: %w", randomTransportPort(basePort, "wss"), err)
	}
	{
		l := ln
		addCloser("wss", func() { l.Close() })
	}
	go acceptLoop(ln, "wss", func(c net.Conn) (net.Conn, error) { return wsServerHandshake(c) })

	// noise
	ln, err = net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", randomTransportPort(basePort, "noise")))
	if err != nil {
		closeAll()
		return nil, fmt.Errorf("noise port %d: %w", randomTransportPort(basePort, "noise"), err)
	}
	{
		l := ln
		addCloser("noise", func() { l.Close() })
	}
	go acceptLoop(ln, "noise", func(c net.Conn) (net.Conn, error) { return noiseHandshake(c, secret, false) })

	// tcp survival
	ln, err = net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", randomTransportPort(basePort, "tcp")))
	if err != nil {
		closeAll()
		return nil, fmt.Errorf("tcp port %d: %w", randomTransportPort(basePort, "tcp"), err)
	}
	{
		l := ln
		addCloser("tcp", func() { l.Close() })
	}
	go acceptLoop(ln, "tcp", nil)

	// rudp and noise-udp (both reliable streams over UDP)
	for _, name := range []string{"rudp", "noise-udp"} {
		name := name
		rs, err := rudpListen(randomTransportPort(basePort, name), secret, guard,
			rudpMuxHandler(name, secret, guard, handler))
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("%s port %d: %w", name, randomTransportPort(basePort, name), err)
		}
		addCloser(name, func() { rs.Close() })
	}

	// quic
	qtls, err := serverTLSConfig(secret, "hakhamaneh-random")
	if err != nil {
		closeAll()
		return nil, err
	}
	qln, err := quic.ListenAddr(fmt.Sprintf("0.0.0.0:%d", randomTransportPort(basePort, "quic")), qtls,
		randomQUICConfig())
	if err != nil {
		closeAll()
		return nil, fmt.Errorf("quic port %d: %w", randomTransportPort(basePort, "quic"), err)
	}
	addCloser("quic", func() { qln.Close() })
	go func() {
		for {
			conn, err := qln.Accept(context.Background())
			if err != nil {
				return
			}
			go serveQUICConn(conn, secret, guard, handler)
		}
	}()

	// h2 and grpc (HTTP/2 over pinned TLS; grpc adds message framing)
	for _, name := range []string{"h2", "grpc"} {
		name := name
		h2tls, err := serverTLSConfig(secret, "h2")
		if err != nil {
			closeAll()
			return nil, err
		}
		ln, err = tls.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", randomTransportPort(basePort, name)), h2tls)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("%s port %d: %w", name, randomTransportPort(basePort, name), err)
		}
		l := ln
		addCloser(name, func() { l.Close() })
		go serveH2Listener(ln, name, secret, guard, handler)
	}

	// trojan (pinned TLS + trojan-style password hash line, then auth+mux)
	trojanTLS, err := serverTLSConfig(secret, "http/1.1")
	if err != nil {
		closeAll()
		return nil, err
	}
	ln, err = tls.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", randomTransportPort(basePort, "trojan")), trojanTLS)
	if err != nil {
		closeAll()
		return nil, fmt.Errorf("trojan port %d: %w", randomTransportPort(basePort, "trojan"), err)
	}
	{
		l := ln
		addCloser("trojan", func() { l.Close() })
	}
	go acceptLoop(ln, "trojan", func(c net.Conn) (net.Conn, error) { return trojanServerWrap(c, secret) })

	// shadowsocks (AEAD stream, then auth+mux)
	ln, err = net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", randomTransportPort(basePort, "shadowsocks")))
	if err != nil {
		closeAll()
		return nil, fmt.Errorf("shadowsocks port %d: %w", randomTransportPort(basePort, "shadowsocks"), err)
	}
	{
		l := ln
		addCloser("shadowsocks", func() { l.Close() })
	}
	go acceptLoop(ln, "shadowsocks", func(c net.Conn) (net.Conn, error) {
		return shadowsocksHandshake(c, secret, false)
	})

	// ssh (secret-derived host key + password, one channel per stream)
	ln, err = net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", randomTransportPort(basePort, "ssh")))
	if err != nil {
		closeAll()
		return nil, fmt.Errorf("ssh port %d: %w", randomTransportPort(basePort, "ssh"), err)
	}
	{
		l := ln
		addCloser("ssh", func() { l.Close() })
	}
	go serveSSHListener(ln, secret, guard, handler)

	if logf != nil {
		logf("random tunnel listening on ports %d-%d (TCP %s UDP %s)",
			basePort, basePort+len(randomTransports)-1,
			randomPortList(basePort, false), randomPortList(basePort, true))
	}
	return byName, nil
}

// quicSession opens the mux stream on an established QUIC connection and
// authenticates with the tunnel secret.
func quicSession(conn quic.Connection, secret string) (rSession, error) {
	ctx, cancel := context.WithTimeout(context.Background(), randomAuthTimeout)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		conn.CloseWithError(0, "open failed")
		return nil, err
	}
	qs := &quicStreamConn{Stream: stream, conn: conn}
	// A QUIC stream only becomes visible to the peer once data is sent;
	// the auth handshake starts with the server nonce, so send a hello
	// byte first to create the stream.
	if _, err := qs.Write([]byte{1}); err != nil {
		conn.CloseWithError(0, "hello failed")
		return nil, err
	}
	if err := randomAuthClient(qs, secret, "quic"); err != nil {
		conn.CloseWithError(0, "auth failed")
		return nil, err
	}
	return newMuxSession(qs, nil), nil
}

// serveQUICConn authenticates one QUIC connection and serves its streams.
func serveQUICConn(conn quic.Connection, secret string, guard *authGuard, handler streamHandler) {
	ip := remoteIP(&quicStreamConn{conn: conn})
	if guard != nil && !guard.allow(ip) {
		conn.CloseWithError(0, "paused")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), randomAuthTimeout)
	defer cancel()
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		conn.CloseWithError(0, "no stream")
		return
	}
	qs := &quicStreamConn{Stream: stream, conn: conn}
	hello := make([]byte, 1)
	_ = qs.SetReadDeadline(time.Now().Add(randomAuthTimeout))
	if _, err := io.ReadFull(qs, hello); err != nil {
		conn.CloseWithError(0, "no hello")
		return
	}
	_ = qs.SetReadDeadline(time.Time{})
	ok, counted := randomAuthServer(qs, secret, "quic")
	if !ok {
		if counted && guard != nil {
			guard.fail(ip)
		}
		conn.CloseWithError(0, "auth failed")
		return
	}
	if guard != nil {
		guard.success(ip)
	}
	newMuxSession(qs, handler)
}

func randomQUICConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:        45 * time.Second,
		KeepAlivePeriod:       10 * time.Second,
		MaxIncomingStreams:    1024,
		MaxIncomingUniStreams: -1,
	}
}
