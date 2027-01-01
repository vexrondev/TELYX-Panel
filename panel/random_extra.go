package main

// Additional Random Tunnel transports (appended at base+6..base+11):
// h2, grpc, trojan, shadowsocks, noise-udp and ssh. Like the original six,
// every path is authenticated with the shared tunnel secret (pinned TLS
// and/or the randomAuth handshake) before any forwarded data flows.

import (
	"context"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/http2"
)

// ---------------------------------------------------------------------------
// HTTP/2 stream as net.Conn (client request body/response body, or server
// request body/response writer). Deadlines cancel/reset the stream.
// ---------------------------------------------------------------------------

type h2StreamConn struct {
	r      io.Reader
	w      io.Writer
	close  func() error
	cancel context.CancelFunc // client side only
	rc     *http.ResponseController
	local  net.Addr
	remote net.Addr

	mu     sync.Mutex
	rTimer *time.Timer
	wTimer *time.Timer
	rdead  time.Time
	wdead  time.Time
	closed bool
}

func (s *h2StreamConn) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil {
		s.mu.Lock()
		dead := s.rdead
		s.mu.Unlock()
		if !dead.IsZero() && !time.Now().Before(dead) {
			return n, os.ErrDeadlineExceeded
		}
	}
	return n, err
}

func (s *h2StreamConn) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if err != nil {
		s.mu.Lock()
		dead := s.wdead
		s.mu.Unlock()
		if !dead.IsZero() && !time.Now().Before(dead) {
			return n, os.ErrDeadlineExceeded
		}
	}
	return n, err
}

func (s *h2StreamConn) Close() error {
	s.mu.Lock()
	already := s.closed
	s.closed = true
	if s.rTimer != nil {
		s.rTimer.Stop()
	}
	if s.wTimer != nil {
		s.wTimer.Stop()
	}
	s.mu.Unlock()
	if already {
		return nil
	}
	if s.close != nil {
		return s.close()
	}
	return nil
}

func (s *h2StreamConn) LocalAddr() net.Addr  { return s.local }
func (s *h2StreamConn) RemoteAddr() net.Addr { return s.remote }

func (s *h2StreamConn) armTimerLocked(timer **time.Timer, t time.Time) {
	if *timer != nil {
		(*timer).Stop()
		*timer = nil
	}
	if t.IsZero() || s.cancel == nil {
		return
	}
	d := time.Until(t)
	if d < 0 {
		d = 0
	}
	*timer = time.AfterFunc(d, s.cancel)
}

func (s *h2StreamConn) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.rdead = t
	s.armTimerLocked(&s.rTimer, t)
	s.mu.Unlock()
	if s.rc != nil {
		return s.rc.SetReadDeadline(t)
	}
	return nil
}

func (s *h2StreamConn) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.wdead = t
	s.armTimerLocked(&s.wTimer, t)
	s.mu.Unlock()
	if s.rc != nil {
		return s.rc.SetWriteDeadline(t)
	}
	return nil
}

func (s *h2StreamConn) SetDeadline(t time.Time) error {
	if err := s.SetReadDeadline(t); err != nil {
		return err
	}
	return s.SetWriteDeadline(t)
}

// flushWriter flushes after every write so auth nonces and small control
// messages are never held back by HTTP/2 response buffering.
type flushWriter struct{ w http.ResponseWriter }

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err
}

func newH2ServerStream(w http.ResponseWriter, r *http.Request) *h2StreamConn {
	local, _ := net.ResolveTCPAddr("tcp", r.Host)
	remote, _ := net.ResolveTCPAddr("tcp", r.RemoteAddr)
	return &h2StreamConn{
		r: r.Body, w: flushWriter{w},
		close:  func() error { return r.Body.Close() },
		rc:     http.NewResponseController(w),
		local:  local,
		remote: remote,
	}
}

// ---------------------------------------------------------------------------
// h2 client/session
// ---------------------------------------------------------------------------

type h2Client struct {
	cc     *http2.ClientConn
	conn   net.Conn
	secret string
}

func dialH2Conn(host string, port int, secret string, timeout time.Duration) (*h2Client, error) {
	tlsCfg, err := pinnedTLSConfig(secret, "h2")
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: timeout}
	c, err := tls.DialWithDialer(d, "tcp4", net.JoinHostPort(host, fmt.Sprint(port)), tlsCfg)
	if err != nil {
		return nil, err
	}
	if proto := c.ConnectionState().NegotiatedProtocol; proto != "h2" {
		c.Close()
		return nil, fmt.Errorf("peer did not negotiate HTTP/2 (ALPN %q)", proto)
	}
	tr := &http2.Transport{
		MaxReadFrameSize: 1 << 20,
		PingTimeout:      muxPingTimeout,
	}
	cc, err := tr.NewClientConn(c)
	if err != nil {
		c.Close()
		return nil, err
	}
	return &h2Client{cc: cc, conn: c, secret: secret}, nil
}

func (h *h2Client) close() {
	_ = h.cc.Close()
	_ = h.conn.Close()
}

// openRequest starts one bidirectional POST stream. Response headers are
// awaited with a timeout so a silent peer cannot hang OpenStream forever.
func (h *h2Client) openRequest(path string, header http.Header) (*h2StreamConn, error) {
	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://hakhamaneh-random"+path, pr)
	if err != nil {
		cancel()
		return nil, err
	}
	req.ContentLength = -1
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	type result struct {
		resp *http.Response
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		resp, err := h.cc.RoundTrip(req)
		ch <- result{resp, err}
	}()
	var resp *http.Response
	select {
	case res := <-ch:
		if res.err != nil {
			_ = pw.Close()
			cancel()
			return nil, res.err
		}
		resp = res.resp
	case <-time.After(randomAuthTimeout):
		cancel()
		_ = pw.Close()
		return nil, errors.New("http/2 stream open timed out")
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pw.Close()
		cancel()
		return nil, fmt.Errorf("http/2 stream refused (%s)", resp.Status)
	}
	return &h2StreamConn{
		r: resp.Body, w: pw, cancel: cancel,
		close: func() error {
			_ = pw.Close()
			err := resp.Body.Close()
			cancel()
			return err
		},
		local: h.conn.LocalAddr(), remote: h.conn.RemoteAddr(),
	}, nil
}

type h2Session struct {
	cli  *h2Client
	done chan struct{}
	once sync.Once
}

func dialH2(host string, port int, secret string, timeout time.Duration) (rSession, error) {
	cli, err := dialH2Conn(host, port, secret, timeout)
	if err != nil {
		return nil, err
	}
	s := &h2Session{cli: cli, done: make(chan struct{})}
	// Prove reachability + secret now so probing is honest.
	if _, err := s.Ping(); err != nil {
		cli.close()
		return nil, err
	}
	go func() {
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-s.done:
				return
			case <-t.C:
				if cli.cc.State().Closed {
					s.signalDone()
					return
				}
			}
		}
	}()
	return s, nil
}

func (s *h2Session) signalDone() { s.once.Do(func() { close(s.done) }) }
func (s *h2Session) Done() <-chan struct{} {
	return s.done
}
func (s *h2Session) Close() error {
	s.cli.close()
	s.signalDone()
	return nil
}

func (s *h2Session) OpenStream(target int) (net.Conn, error) {
	select {
	case <-s.done:
		return nil, io.ErrClosedPipe
	default:
	}
	stream, err := s.cli.openRequest(fmt.Sprintf("/stream/%d", target), nil)
	if err != nil {
		return nil, err
	}
	if err := randomAuthClient(stream, s.cli.secret, "h2"); err != nil {
		stream.Close()
		return nil, err
	}
	return stream, nil
}

// Ping uses a dedicated /ping stream (authenticated, one echoed byte) so it
// never consumes or confuses the target-0 control stream.
func (s *h2Session) Ping() (time.Duration, error) {
	start := time.Now()
	stream, err := s.cli.openRequest("/ping", nil)
	if err != nil {
		return 0, err
	}
	defer stream.Close()
	if err := randomAuthClient(stream, s.cli.secret, "h2"); err != nil {
		return 0, err
	}
	_ = stream.SetDeadline(time.Now().Add(muxPingTimeout))
	if _, err := stream.Write([]byte{1}); err != nil {
		return 0, err
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(stream, buf); err != nil {
		return 0, err
	}
	if buf[0] != 1 {
		return 0, errors.New("h2 ping echo mismatch")
	}
	return time.Since(start), nil
}

// ---------------------------------------------------------------------------
// gRPC message framing over one h2 stream (session-style, like wss):
// 1-byte compressed flag + 4-byte big-endian length + payload, both ways.
// ---------------------------------------------------------------------------

const grpcMaxMessage = 4 << 20

type grpcConn struct {
	c    net.Conn
	wmu  sync.Mutex
	mu   sync.Mutex
	buf  []byte
	dead bool
}

func newGRPCConn(c net.Conn) *grpcConn { return &grpcConn{c: c} }

func (g *grpcConn) Write(p []byte) (int, error) {
	g.wmu.Lock()
	defer g.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		n := min(len(p), 32<<10)
		frame := make([]byte, 5+n)
		// frame[0] = 0: uncompressed
		binary.BigEndian.PutUint32(frame[1:], uint32(n))
		copy(frame[5:], p[:n])
		if _, err := g.c.Write(frame); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (g *grpcConn) Read(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for len(g.buf) == 0 {
		if g.dead {
			return 0, io.EOF
		}
		var hdr [5]byte
		if _, err := io.ReadFull(g.c, hdr[:]); err != nil {
			g.dead = true
			return 0, err
		}
		if hdr[0] != 0 {
			g.dead = true
			return 0, fmt.Errorf("grpc compressed flag %d not supported", hdr[0])
		}
		n := binary.BigEndian.Uint32(hdr[1:])
		if n > grpcMaxMessage {
			g.dead = true
			return 0, errors.New("grpc message too large")
		}
		if n == 0 {
			continue
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(g.c, msg); err != nil {
			g.dead = true
			return 0, err
		}
		g.buf = msg
	}
	n := copy(p, g.buf)
	g.buf = g.buf[n:]
	return n, nil
}

func (g *grpcConn) Close() error                       { return g.c.Close() }
func (g *grpcConn) LocalAddr() net.Addr                { return g.c.LocalAddr() }
func (g *grpcConn) RemoteAddr() net.Addr               { return g.c.RemoteAddr() }
func (g *grpcConn) SetDeadline(t time.Time) error      { return g.c.SetDeadline(t) }
func (g *grpcConn) SetReadDeadline(t time.Time) error  { return g.c.SetReadDeadline(t) }
func (g *grpcConn) SetWriteDeadline(t time.Time) error { return g.c.SetWriteDeadline(t) }

type grpcSession struct {
	*muxSession
	cli *h2Client
}

func (s *grpcSession) Close() error {
	_ = s.muxSession.Close()
	s.cli.close()
	return nil
}

func dialGRPC(host string, port int, secret string, timeout time.Duration) (rSession, error) {
	cli, err := dialH2Conn(host, port, secret, timeout)
	if err != nil {
		return nil, err
	}
	header := http.Header{
		"Content-Type": []string{"application/grpc"},
		"Te":           []string{"trailers"},
		"User-Agent":   []string{"grpc-go/1.64.0"},
	}
	stream, err := cli.openRequest("/hakhamaneh.RandomTunnel/Stream", header)
	if err != nil {
		cli.close()
		return nil, err
	}
	framed := newGRPCConn(stream)
	if err := randomAuthClient(framed, secret, "grpc"); err != nil {
		cli.close()
		return nil, err
	}
	return &grpcSession{muxSession: newMuxSession(framed, nil), cli: cli}, nil
}

// ---------------------------------------------------------------------------
// h2 / grpc server
// ---------------------------------------------------------------------------

func serveH2Listener(ln net.Listener, name, secret string, guard *authGuard, handler streamHandler) {
	srv := &http2.Server{
		MaxConcurrentStreams:         256,
		MaxUploadBufferPerConnection: 4 << 20,
		MaxUploadBufferPerStream:     1 << 20,
	}
	h := h2Handler(name, secret, guard, handler)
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
			if tc, ok := c.(*tls.Conn); ok {
				ctx, cancel := context.WithTimeout(context.Background(), randomAuthTimeout)
				err := tc.HandshakeContext(ctx)
				cancel()
				if err != nil {
					// Includes wrong-secret clients aborting on the
					// pinned-certificate check.
					if guard != nil {
						guard.fail(ip)
					}
					c.Close()
					return
				}
			}
			srv.ServeConn(c, &http2.ServeConnOpts{Handler: h})
		}(c)
	}
}

func h2Handler(name, secret string, guard *authGuard, handler streamHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := r.RemoteAddr
		if host, _, err := net.SplitHostPort(ip); err == nil {
			ip = host
		}
		if guard != nil && !guard.allow(ip) {
			http.Error(w, "paused", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if name == "grpc" {
			if r.URL.Path != "/hakhamaneh.RandomTunnel/Stream" {
				http.Error(w, "unknown method", http.StatusNotFound)
				return
			}
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
				http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
				return
			}
			w.Header().Set("Content-Type", "application/grpc")
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			framed := newGRPCConn(newH2ServerStream(w, r))
			ok, counted := randomAuthServer(framed, secret, "grpc")
			if !ok {
				if counted && guard != nil {
					guard.fail(ip)
				}
				return
			}
			if guard != nil {
				guard.success(ip)
			}
			m := newMuxSession(framed, handler)
			<-m.Done()
			return
		}
		// h2: /ping or /stream/<target>
		ping := r.URL.Path == "/ping"
		target := -1
		if !ping {
			rest, found := strings.CutPrefix(r.URL.Path, "/stream/")
			if !found {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			n, err := strconv.Atoi(rest)
			if err != nil || n < 0 || n > 65535 {
				http.Error(w, "bad target", http.StatusBadRequest)
				return
			}
			target = n
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		stream := newH2ServerStream(w, r)
		ok, counted := randomAuthServer(stream, secret, "h2")
		if !ok {
			if counted && guard != nil {
				guard.fail(ip)
			}
			return
		}
		if guard != nil {
			guard.success(ip)
		}
		if ping {
			_ = stream.SetDeadline(time.Now().Add(randomAuthTimeout))
			buf := make([]byte, 1)
			if _, err := io.ReadFull(stream, buf); err == nil {
				_, _ = stream.Write(buf)
			}
			return
		}
		handler(stream, target)
	})
}

// ---------------------------------------------------------------------------
// Trojan: pinned TLS, then the trojan-style hex(sha224(password)) line,
// then the usual secret auth and mux.
// ---------------------------------------------------------------------------

func trojanHashLine(secret string) string {
	password := hex.EncodeToString(randomKey(secret, "trojan-password"))
	sum := sha256.Sum224([]byte(password))
	return hex.EncodeToString(sum[:]) + "\r\n"
}

func dialTrojan(host string, port int, secret string, timeout time.Duration) (rSession, error) {
	tlsCfg, err := pinnedTLSConfig(secret, "http/1.1")
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: timeout}
	c, err := tls.DialWithDialer(d, "tcp4", net.JoinHostPort(host, fmt.Sprint(port)), tlsCfg)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(randomAuthTimeout))
	if _, err := io.WriteString(c, trojanHashLine(secret)); err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	if err := randomAuthClient(c, secret, "trojan"); err != nil {
		c.Close()
		return nil, err
	}
	return newMuxSession(c, nil), nil
}

func trojanServerWrap(c net.Conn, secret string) (net.Conn, error) {
	_ = c.SetDeadline(time.Now().Add(randomAuthTimeout))
	defer c.SetDeadline(time.Time{})
	want := trojanHashLine(secret)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(got, []byte(want)) != 1 {
		return nil, errors.New("trojan password hash mismatch")
	}
	return c, nil
}

// ---------------------------------------------------------------------------
// Shadowsocks AEAD stream: salt handshake both ways, ChaCha20-Poly1305
// chunks (encrypted 2-byte length + payload, payload <= 0x3FFF, nonce
// counter per AEAD operation), then secret auth and mux inside.
// ---------------------------------------------------------------------------

const (
	ssSaltLen    = 16
	ssMaxPayload = 0x3FFF
)

type ssConn struct {
	c      net.Conn
	send   cipher.AEAD
	recv   cipher.AEAD
	sNonce uint64
	rNonce uint64
	wmu    sync.Mutex
	mu     sync.Mutex
	buf    []byte
	dead   bool
}

func ssNonce(counter uint64) []byte {
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[:8], counter)
	return nonce[:]
}

func shadowsocksHandshake(c net.Conn, secret string, initiator bool) (net.Conn, error) {
	_ = c.SetDeadline(time.Now().Add(randomAuthTimeout))
	defer c.SetDeadline(time.Time{})
	mySalt := make([]byte, ssSaltLen)
	if _, err := rand.Read(mySalt); err != nil {
		return nil, err
	}
	// Initiator sends its salt first; responder reads before replying, so
	// the exchange never depends on socket buffering.
	peerSalt := make([]byte, ssSaltLen)
	if initiator {
		if _, err := c.Write(mySalt); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(c, peerSalt); err != nil {
			return nil, err
		}
	} else {
		if _, err := io.ReadFull(c, peerSalt); err != nil {
			return nil, err
		}
		if _, err := c.Write(mySalt); err != nil {
			return nil, err
		}
	}
	sendKey := hkdfSHA256([]byte(secret), mySalt, []byte("hakhamaneh-shadowsocks-v1"), 32)
	recvKey := hkdfSHA256([]byte(secret), peerSalt, []byte("hakhamaneh-shadowsocks-v1"), 32)
	sendAEAD, err := chacha20poly1305.New(sendKey)
	if err != nil {
		return nil, err
	}
	recvAEAD, err := chacha20poly1305.New(recvKey)
	if err != nil {
		return nil, err
	}
	sc := &ssConn{c: c, send: sendAEAD, recv: recvAEAD}
	// Prove both sides derived the same keys (same secret) before any data
	// path, so a wrong secret fails here and feeds the auth guard.
	hello := []byte("hakhamaneh-ss-hello")
	ack := []byte("hakhamaneh-ss-hello-ack")
	if initiator {
		if _, err := sc.Write(hello); err != nil {
			return nil, err
		}
		buf := make([]byte, len(ack))
		if _, err := io.ReadFull(sc, buf); err != nil {
			return nil, fmt.Errorf("shadowsocks handshake failed (secret mismatch?): %w", err)
		}
		if subtle.ConstantTimeCompare(buf, ack) != 1 {
			return nil, errors.New("shadowsocks handshake failed: tunnel secret mismatch")
		}
	} else {
		buf := make([]byte, len(hello))
		if _, err := io.ReadFull(sc, buf); err != nil {
			return nil, fmt.Errorf("shadowsocks handshake failed (secret mismatch?): %w", err)
		}
		if subtle.ConstantTimeCompare(buf, hello) != 1 {
			return nil, errors.New("shadowsocks handshake failed: tunnel secret mismatch")
		}
		if _, err := sc.Write(ack); err != nil {
			return nil, err
		}
	}
	return sc, nil
}

func (s *ssConn) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		n := min(len(p), ssMaxPayload)
		var lenPlain [2]byte
		binary.BigEndian.PutUint16(lenPlain[:], uint16(n))
		sealedLen := s.send.Seal(nil, ssNonce(s.sNonce), lenPlain[:], nil)
		s.sNonce++
		sealed := s.send.Seal(nil, ssNonce(s.sNonce), p[:n], nil)
		s.sNonce++
		if _, err := s.c.Write(append(sealedLen, sealed...)); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (s *ssConn) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.buf) == 0 {
		if s.dead {
			return 0, io.EOF
		}
		sealedLen := make([]byte, 2+s.recv.Overhead())
		if _, err := io.ReadFull(s.c, sealedLen); err != nil {
			s.dead = true
			return 0, err
		}
		lenPlain, err := s.recv.Open(nil, ssNonce(s.rNonce), sealedLen, nil)
		s.rNonce++
		if err != nil {
			s.dead = true
			return 0, errors.New("shadowsocks chunk authentication failed")
		}
		n := int(binary.BigEndian.Uint16(lenPlain) & ssMaxPayload)
		if n == 0 {
			s.dead = true
			return 0, errors.New("shadowsocks empty chunk")
		}
		sealed := make([]byte, n+s.recv.Overhead())
		if _, err := io.ReadFull(s.c, sealed); err != nil {
			s.dead = true
			return 0, err
		}
		plain, err := s.recv.Open(nil, ssNonce(s.rNonce), sealed, nil)
		s.rNonce++
		if err != nil {
			s.dead = true
			return 0, errors.New("shadowsocks chunk authentication failed")
		}
		s.buf = plain
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

func (s *ssConn) Close() error                       { return s.c.Close() }
func (s *ssConn) LocalAddr() net.Addr                { return s.c.LocalAddr() }
func (s *ssConn) RemoteAddr() net.Addr               { return s.c.RemoteAddr() }
func (s *ssConn) SetDeadline(t time.Time) error      { return s.c.SetDeadline(t) }
func (s *ssConn) SetReadDeadline(t time.Time) error  { return s.c.SetReadDeadline(t) }
func (s *ssConn) SetWriteDeadline(t time.Time) error { return s.c.SetWriteDeadline(t) }

// ---------------------------------------------------------------------------
// SSH: host key and password both derived from the shared secret, client
// pins the derived host key, one channel per stream (target in the channel
// request extra data), keepalive global request as Ping.
// ---------------------------------------------------------------------------

const (
	sshUser        = "hakhamaneh"
	sshChannelType = "hakhamaneh-stream"
	sshKeepalive   = "keepalive@hakhamaneh"
)

func sshSigner(secret string) (ssh.Signer, error) {
	priv := ed25519.NewKeyFromSeed(randomKey(secret, "ssh-host-key"))
	return ssh.NewSignerFromKey(priv)
}

func sshPassword(secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("hakhamaneh-ssh-password"))
	return hex.EncodeToString(mac.Sum(nil))
}

// sshChannelConn adapts ssh.Channel to net.Conn; deadlines close the
// channel when they expire (channels have no native deadline support).
type sshChannelConn struct {
	ch     ssh.Channel
	local  net.Addr
	remote net.Addr
	mu     sync.Mutex
	rTimer *time.Timer
	wTimer *time.Timer
	rdead  time.Time
	wdead  time.Time
	closed bool
}

func (s *sshChannelConn) Read(p []byte) (int, error) {
	n, err := s.ch.Read(p)
	if err != nil {
		s.mu.Lock()
		dead := s.rdead
		s.mu.Unlock()
		if !dead.IsZero() && !time.Now().Before(dead) {
			return n, os.ErrDeadlineExceeded
		}
	}
	return n, err
}

func (s *sshChannelConn) Write(p []byte) (int, error) {
	n, err := s.ch.Write(p)
	if err != nil {
		s.mu.Lock()
		dead := s.wdead
		s.mu.Unlock()
		if !dead.IsZero() && !time.Now().Before(dead) {
			return n, os.ErrDeadlineExceeded
		}
	}
	return n, err
}

func (s *sshChannelConn) Close() error {
	s.mu.Lock()
	already := s.closed
	s.closed = true
	if s.rTimer != nil {
		s.rTimer.Stop()
	}
	if s.wTimer != nil {
		s.wTimer.Stop()
	}
	s.mu.Unlock()
	if already {
		return nil
	}
	return s.ch.Close()
}

func (s *sshChannelConn) LocalAddr() net.Addr  { return s.local }
func (s *sshChannelConn) RemoteAddr() net.Addr { return s.remote }

func (s *sshChannelConn) armLocked(timer **time.Timer, t time.Time) {
	if *timer != nil {
		(*timer).Stop()
		*timer = nil
	}
	if t.IsZero() {
		return
	}
	d := time.Until(t)
	if d < 0 {
		d = 0
	}
	*timer = time.AfterFunc(d, func() { _ = s.ch.Close() })
}

func (s *sshChannelConn) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.rdead = t
	s.armLocked(&s.rTimer, t)
	s.mu.Unlock()
	return nil
}

func (s *sshChannelConn) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.wdead = t
	s.armLocked(&s.wTimer, t)
	s.mu.Unlock()
	return nil
}

func (s *sshChannelConn) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

type sshSession struct {
	client *ssh.Client
	conn   net.Conn
	done   chan struct{}
	once   sync.Once
}

func dialSSH(host string, port int, secret string, timeout time.Duration) (rSession, error) {
	signer, err := sshSigner(secret)
	if err != nil {
		return nil, err
	}
	wantHostKey := signer.PublicKey().Marshal()
	cfg := &ssh.ClientConfig{
		User: sshUser,
		Auth: []ssh.AuthMethod{ssh.Password(sshPassword(secret))},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if subtle.ConstantTimeCompare(key.Marshal(), wantHostKey) != 1 {
				return errors.New("ssh host key does not match the tunnel secret")
			}
			return nil
		},
		Timeout:       timeout,
		ClientVersion: "SSH-2.0-hakhamaneh",
	}
	c, err := dialTCP(host, port, timeout)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(timeout + randomAuthTimeout))
	sc, chans, reqs, err := ssh.NewClientConn(c, net.JoinHostPort(host, fmt.Sprint(port)), cfg)
	if err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	s := &sshSession{client: ssh.NewClient(sc, chans, reqs), conn: c, done: make(chan struct{})}
	go func() {
		_ = s.client.Wait()
		s.signalDone()
	}()
	// Prove the keepalive path now so probing is honest.
	if _, err := s.Ping(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *sshSession) signalDone() { s.once.Do(func() { close(s.done) }) }
func (s *sshSession) Done() <-chan struct{} {
	return s.done
}
func (s *sshSession) Close() error {
	err := s.client.Close()
	s.signalDone()
	return err
}

func (s *sshSession) OpenStream(target int) (net.Conn, error) {
	select {
	case <-s.done:
		return nil, io.ErrClosedPipe
	default:
	}
	var tb [2]byte
	binary.BigEndian.PutUint16(tb[:], uint16(target))
	type result struct {
		ch  ssh.Channel
		err error
	}
	ch := make(chan result, 1)
	go func() {
		channel, reqs, err := s.client.OpenChannel(sshChannelType, tb[:])
		if err == nil {
			go ssh.DiscardRequests(reqs)
		}
		ch <- result{channel, err}
	}()
	select {
	case res := <-ch:
		if res.err != nil {
			return nil, res.err
		}
		return &sshChannelConn{ch: res.ch, local: s.conn.LocalAddr(), remote: s.conn.RemoteAddr()}, nil
	case <-time.After(randomAuthTimeout):
		s.Close()
		return nil, errors.New("ssh channel open timed out")
	case <-s.done:
		return nil, io.ErrClosedPipe
	}
}

func (s *sshSession) Ping() (time.Duration, error) {
	start := time.Now()
	type result struct {
		ok  bool
		err error
	}
	ch := make(chan result, 1)
	go func() {
		ok, _, err := s.client.SendRequest(sshKeepalive, true, nil)
		ch <- result{ok, err}
	}()
	select {
	case res := <-ch:
		if res.err != nil {
			return 0, res.err
		}
		if !res.ok {
			return 0, errors.New("ssh keepalive refused")
		}
		return time.Since(start), nil
	case <-time.After(muxPingTimeout):
		s.Close()
		return 0, errors.New("ssh keepalive timed out")
	case <-s.done:
		return 0, io.ErrClosedPipe
	}
}

func serveSSHListener(ln net.Listener, secret string, guard *authGuard, handler streamHandler) {
	signer, err := sshSigner(secret)
	if err != nil {
		return
	}
	wantPassword := sshPassword(secret)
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
			var attempted atomic.Bool
			cfg := &ssh.ServerConfig{
				ServerVersion: "SSH-2.0-hakhamaneh",
				MaxAuthTries:  3,
				PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
					attempted.Store(true)
					userOK := subtle.ConstantTimeCompare([]byte(meta.User()), []byte(sshUser)) == 1
					passOK := subtle.ConstantTimeCompare(password, []byte(wantPassword)) == 1
					if userOK && passOK {
						return nil, nil
					}
					return nil, errors.New("password rejected")
				},
			}
			cfg.AddHostKey(signer)
			_ = c.SetDeadline(time.Now().Add(randomAuthTimeout))
			sconn, chans, reqs, err := ssh.NewServerConn(c, cfg)
			_ = c.SetDeadline(time.Time{})
			if err != nil {
				// Only count real password guessing, not bare probes
				// that disconnect before attempting authentication.
				if attempted.Load() && guard != nil {
					guard.fail(ip)
				}
				c.Close()
				return
			}
			if guard != nil {
				guard.success(ip)
			}
			go func() {
				for req := range reqs {
					if req.Type == sshKeepalive && req.WantReply {
						_ = req.Reply(true, nil)
					} else if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
			}()
			for chReq := range chans {
				if chReq.ChannelType() != sshChannelType {
					_ = chReq.Reject(ssh.UnknownChannelType, "unknown channel type")
					continue
				}
				extra := chReq.ExtraData()
				if len(extra) != 2 {
					_ = chReq.Reject(ssh.Prohibited, "bad target")
					continue
				}
				target := int(binary.BigEndian.Uint16(extra))
				channel, channelReqs, err := chReq.Accept()
				if err != nil {
					continue
				}
				go ssh.DiscardRequests(channelReqs)
				stream := &sshChannelConn{ch: channel,
					local: sconn.LocalAddr(), remote: sconn.RemoteAddr()}
				go handler(stream, target)
			}
		}(c)
	}
}

// ---------------------------------------------------------------------------
// RUDP-based paths (rudp, noise-udp): auth inside the reliable stream,
// then mux. noise-udp adds the Noise handshake over the RUDP stream first.
// ---------------------------------------------------------------------------

func rudpMuxHandler(name, secret string, guard *authGuard, handler streamHandler) func(net.Conn) {
	return func(conn net.Conn) {
		c := conn
		if name == "noise-udp" {
			nc, err := noiseHandshake(conn, secret, false)
			if err != nil {
				if guard != nil {
					guard.fail(remoteIP(conn))
				}
				conn.Close()
				return
			}
			c = nc
		}
		ok, counted := randomAuthServer(c, secret, name)
		if !ok {
			if counted && guard != nil {
				guard.fail(remoteIP(conn))
			}
			c.Close()
			return
		}
		if guard != nil {
			guard.success(remoteIP(conn))
		}
		m := newMuxSession(c, handler)
		<-m.Done()
	}
}
