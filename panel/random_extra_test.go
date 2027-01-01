package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

var newTCPTransports = []string{"h2", "grpc", "trojan", "shadowsocks", "ssh"}

func TestRandomTransportLayout(t *testing.T) {
	wantOrder := []string{"tcp-mux", "h2", "wss", "grpc", "quic", "trojan",
		"noise", "ssh", "rudp", "shadowsocks", "noise-udp", "tcp"}
	if fmt.Sprint(randomTransports) != fmt.Sprint(wantOrder) {
		t.Fatalf("preference order = %v, want %v", randomTransports, wantOrder)
	}
	wantOffsets := map[string]int{
		"tcp-mux": 0, "wss": 1, "quic": 2, "noise": 3, "rudp": 4, "tcp": 5,
		"h2": 6, "grpc": 7, "trojan": 8, "shadowsocks": 9, "noise-udp": 10, "ssh": 11,
	}
	wantScores := map[string]float64{
		"tcp-mux": 100, "h2": 96, "wss": 92, "grpc": 90, "quic": 88, "trojan": 86,
		"noise": 84, "ssh": 82, "rudp": 80, "shadowsocks": 78, "noise-udp": 76, "tcp": 70,
	}
	for name, off := range wantOffsets {
		if got := randomTransportPort(9000, name); got != 9000+off {
			t.Fatalf("%s port = %d, want %d", name, got, 9000+off)
		}
		if got := randomTransportNameAtOffset(off); got != name {
			t.Fatalf("offset %d name = %q, want %q", off, got, name)
		}
		if pathBaseScore[name] != wantScores[name] {
			t.Fatalf("%s score = %v, want %v", name, pathBaseScore[name], wantScores[name])
		}
	}
	for _, name := range []string{"quic", "rudp", "noise-udp"} {
		if !randomTransportUDP(name) {
			t.Fatalf("%s must be UDP", name)
		}
	}
	for _, name := range []string{"tcp-mux", "h2", "wss", "grpc", "trojan", "noise", "ssh", "shadowsocks", "tcp"} {
		if randomTransportUDP(name) {
			t.Fatalf("%s must be TCP", name)
		}
	}
}

func TestRandomExtraTransportsEchoAndAuth(t *testing.T) {
	base := freeBasePort(t)
	closers, err := listenTransportsMap(base, testSecret, newAuthGuard(), echoHandler, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, fn := range closers {
			fn()
		}
	}()
	if len(closers) != len(randomTransports) {
		t.Fatalf("closers = %d, want one per path (%d)", len(closers), len(randomTransports))
	}
	for _, name := range randomTransports {
		if closers[name] == nil {
			t.Fatalf("no closer for path %s", name)
		}
	}
	for _, name := range newTCPTransports {
		t.Run(name, func(t *testing.T) {
			sess, err := dialTransport(name, "127.0.0.1", base, testSecret, 8*time.Second)
			if err != nil {
				t.Fatalf("dial %s: %v", name, err)
			}
			defer sess.Close()
			echoThrough(t, sess, 200000)
			// A second stream on the same session (control target 0).
			ctrl, err := sess.OpenStream(0)
			if err != nil {
				t.Fatalf("open control stream %s: %v", name, err)
			}
			defer ctrl.Close()
			_ = ctrl.SetDeadline(time.Now().Add(8 * time.Second))
			if _, err := ctrl.Write([]byte("ping\n")); err != nil {
				t.Fatalf("control write %s: %v", name, err)
			}
			buf := make([]byte, 5)
			if _, err := io.ReadFull(ctrl, buf); err != nil || string(buf) != "pong\n" {
				t.Fatalf("control echo %s: %q %v", name, buf, err)
			}
		})
		t.Run(name+"-wrong-secret", func(t *testing.T) {
			sess, err := dialTransport(name, "127.0.0.1", base, "wrong-secret-0123456789abcde", 6*time.Second)
			if err == nil {
				sess.Close()
				t.Fatalf("wrong secret accepted on %s", name)
			}
		})
	}
}

// h2 Ping must use its own stream: the target-0 control stream stays usable
// across pings.
func TestH2PingDoesNotConsumeControl(t *testing.T) {
	base := freeBasePort(t)
	handler := func(stream net.Conn, target int) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	}
	closers, err := listenTransportsMap(base, testSecret, newAuthGuard(), handler, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, fn := range closers {
			fn()
		}
	}()
	sess, err := dialTransport("h2", "127.0.0.1", base, testSecret, 8*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	ctrl, err := sess.OpenStream(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(time.Now().Add(8 * time.Second))
	for _, msg := range []string{"hello", "world"} {
		if _, err := ctrl.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(ctrl, buf); err != nil || string(buf) != msg {
			t.Fatalf("control echo %q: %q %v", msg, buf, err)
		}
		if _, err := sess.Ping(); err != nil {
			t.Fatalf("ping between control messages: %v", err)
		}
	}
}

func TestGRPCFraming(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ga, gb := newGRPCConn(a), newGRPCConn(b)

	payload := make([]byte, 100000) // spans several 32KiB messages
	for i := range payload {
		payload[i] = byte(i % 241)
	}
	go func() {
		_, _ = ga.Write(nil) // empty write: no frame
		_, _ = ga.Write([]byte("x"))
		_, _ = ga.Write(payload)
	}()
	got := make([]byte, 0, len(payload)+1)
	buf := make([]byte, 7) // odd read size forces reassembly
	for len(got) < len(payload)+1 {
		n, err := gb.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, buf[:n]...)
	}
	if got[0] != 'x' || !bytes.Equal(got[1:], payload) {
		t.Fatal("grpc framing round-trip mismatch")
	}

	// Raw peer: empty message, then a message split across writes.
	go func() {
		_, _ = a.Write([]byte{0, 0, 0, 0, 0}) // empty message
		frame := []byte{0, 0, 0, 0, 3, 'a', 'b', 'c'}
		_, _ = a.Write(frame[:3])
		_, _ = a.Write(frame[3:])
	}()
	small := make([]byte, 3)
	if _, err := io.ReadFull(gb, small); err != nil || string(small) != "abc" {
		t.Fatalf("split frame read: %q %v", small, err)
	}

	// Compressed flag and oversize length are rejected.
	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	gd := newGRPCConn(d)
	go func() { _, _ = c.Write([]byte{1, 0, 0, 0, 1, 'z'}) }()
	if _, err := gd.Read(make([]byte, 8)); err == nil {
		t.Fatal("compressed grpc frame accepted")
	}
	e, f := net.Pipe()
	defer e.Close()
	defer f.Close()
	gf := newGRPCConn(f)
	go func() {
		var hdr [5]byte
		binary.BigEndian.PutUint32(hdr[1:], grpcMaxMessage+1)
		_, _ = e.Write(hdr[:])
	}()
	if _, err := gf.Read(make([]byte, 8)); err == nil {
		t.Fatal("oversize grpc frame accepted")
	}
}

func TestShadowsocksFraming(t *testing.T) {
	// Wire format: encrypted 2-byte length chunk + encrypted payload chunk,
	// payload <= 0x3FFF, nonce counter per AEAD operation.
	key := hkdfSHA256([]byte(testSecret), []byte("salt"), []byte("test"), 32)
	sendAEAD, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	recvAEAD, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	sc := &ssConn{c: a, send: sendAEAD, recv: sendAEAD}
	payload := make([]byte, 40000) // 0x3FFF + 0x3FFF + remainder
	for i := range payload {
		payload[i] = byte(i % 239)
	}
	go func() { _, _ = sc.Write(payload) }()
	var got []byte
	var nonce uint64
	for len(got) < len(payload) {
		sealedLen := make([]byte, 2+recvAEAD.Overhead())
		if _, err := io.ReadFull(b, sealedLen); err != nil {
			t.Fatal(err)
		}
		lenPlain, err := recvAEAD.Open(nil, ssNonce(nonce), sealedLen, nil)
		nonce++
		if err != nil {
			t.Fatalf("length chunk decrypt: %v", err)
		}
		n := int(binary.BigEndian.Uint16(lenPlain))
		if n == 0 || n > ssMaxPayload {
			t.Fatalf("chunk payload length %d out of bounds", n)
		}
		sealed := make([]byte, n+recvAEAD.Overhead())
		if _, err := io.ReadFull(b, sealed); err != nil {
			t.Fatal(err)
		}
		plain, err := recvAEAD.Open(nil, ssNonce(nonce), sealed, nil)
		nonce++
		if err != nil {
			t.Fatalf("payload chunk decrypt: %v", err)
		}
		got = append(got, plain...)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("shadowsocks framing round-trip mismatch")
	}

	// Full handshake over a pipe, chunk-boundary payload sizes, wrong secret.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	serverDone := make(chan net.Conn, 1)
	go func() {
		conn, err := shadowsocksHandshake(c2, testSecret, false)
		if err != nil {
			serverDone <- nil
			return
		}
		serverDone <- conn
	}()
	client, err := shadowsocksHandshake(c1, testSecret, true)
	if err != nil {
		t.Fatal(err)
	}
	server := <-serverDone
	if server == nil {
		t.Fatal("shadowsocks server handshake failed")
	}
	for _, size := range []int{1, ssMaxPayload - 1, ssMaxPayload, ssMaxPayload + 1, 70000} {
		data := bytes.Repeat([]byte{byte(size % 251)}, size)
		go func() { _, _ = client.Write(data) }()
		read := make([]byte, size)
		if _, err := io.ReadFull(server, read); err != nil {
			t.Fatalf("size %d read: %v", size, err)
		}
		if !bytes.Equal(read, data) {
			t.Fatalf("size %d mismatch", size)
		}
	}

	w1, w2 := net.Pipe()
	defer w1.Close()
	defer w2.Close()
	go func() {
		conn, _ := shadowsocksHandshake(w2, testSecret, false)
		if conn != nil {
			conn.Close()
		}
		w2.Close()
	}()
	if _, err := shadowsocksHandshake(w1, "wrong-secret-0123456789abcde", true); err == nil {
		t.Fatal("shadowsocks wrong secret accepted")
	}
}

// noise-udp over the in-memory UDP link (real UDP sends are blocked in this
// sandbox): RUDP stream + Noise handshake + auth + mux.
func TestNoiseUDPOverMemLink(t *testing.T) {
	hub := newMemHub(0.1)
	serverPC := hub.endpoint("127.0.0.1", 31010)
	srv := rudpListenWith(serverPC, testSecret, newAuthGuard(),
		rudpMuxHandler("noise-udp", testSecret, newAuthGuard(), echoHandler))
	defer srv.Close()

	clientPC := hub.endpoint("127.0.0.1", 41010)
	rc, err := rudpDialWith(clientPC, serverPC.addr, testSecret, 10*time.Second)
	if err != nil {
		t.Fatalf("noise-udp rudp dial: %v", err)
	}
	nc, err := noiseHandshake(rc, testSecret, true)
	if err != nil {
		t.Fatalf("noise-udp noise handshake: %v", err)
	}
	if err := randomAuthClient(nc, testSecret, "noise-udp"); err != nil {
		t.Fatalf("noise-udp auth: %v", err)
	}
	sess := newMuxSession(nc, nil)
	defer sess.Close()
	echoThrough(t, sess, 120000)

	// Wrong secret at the Noise layer must be rejected even over a
	// correctly-keyed RUDP stream.
	badPC := hub.endpoint("127.0.0.1", 41011)
	badRC, err := rudpDialWith(badPC, serverPC.addr, testSecret, 10*time.Second)
	if err != nil {
		t.Fatalf("noise-udp bad rudp dial: %v", err)
	}
	defer badRC.Close()
	if _, err := noiseHandshake(badRC, "wrong-secret-0123456789abcde", true); err == nil {
		t.Fatal("noise-udp wrong secret accepted")
	}
}

func TestRandomValidationTwelvePorts(t *testing.T) {
	dir := t.TempDir()
	profiles := filepath.Join(dir, "profiles")
	_ = os.MkdirAll(profiles, 0o700)
	tunnels := newManager(profiles, func() int { return 8443 })
	rm := newRandomManager(profiles, tunnels, func() int { return 8443 })
	base := RandomConfig{Name: "x", Role: "iran", Peer: "203.0.113.7",
		Secret: testSecret, AutoSync: true}

	edge := base
	edge.BasePort = 65535 - len(randomTransports) + 1 // base+11 == 65535
	if _, err := rm.validate(edge, ""); err != nil {
		t.Fatalf("edge base port rejected: %v", err)
	}
	over := base
	over.BasePort = edge.BasePort + 1
	if _, err := rm.validate(over, ""); err == nil ||
		!strings.Contains(err.Error(), "12 ports") {
		t.Fatalf("overflowing base port: err = %v, want 12-ports message", err)
	}
	manual := base
	manual.BasePort = 9100
	manual.ManualPorts = []int{9100 + len(randomTransports) - 1} // ssh path port
	if _, err := rm.validate(manual, ""); err == nil {
		t.Fatal("manual port on own ssh path port accepted")
	}
	// Old pairing codes still parse; a code whose 12-port range overflows
	// is rejected.
	code := encodePairingCode(RandomConfig{Name: "x", Peer: "203.0.113.7",
		BasePort: 9100, Secret: testSecret})
	if _, err := decodePairingCode(code); err != nil {
		t.Fatalf("pairing code round-trip: %v", err)
	}
	bad := encodePairingCode(RandomConfig{Name: "x", Peer: "203.0.113.7",
		BasePort: 65530, Secret: testSecret})
	if _, err := decodePairingCode(bad); err == nil {
		t.Fatal("pairing code with overflowing 12-port range accepted")
	}
}

// Three successive failovers across different transports: kill the active
// path, traffic must recover on the next best, repeat three times.
func TestRandomFailoverChain(t *testing.T) {
	t.Setenv("HAKHAMANEH_RUN_DIR", t.TempDir())
	base := freeBasePort(t)
	echoPort := base + 100
	foreignCfg := RandomConfig{ID: "r1", Role: "eu", BasePort: base, Secret: testSecret}
	handler := func(stream net.Conn, target int) {
		defer stream.Close()
		if target == 0 {
			serveRandomControl(stream, foreignCfg)
			return
		}
		_, _ = io.Copy(stream, stream)
	}
	closers, err := listenTransportsMap(base, testSecret, nil, handler, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, fn := range closers {
			fn()
		}
	}()
	iranCfg := RandomConfig{ID: "r1", Name: "chain", Role: "iran", Peer: "127.0.0.1",
		BasePort: base, Secret: testSecret, ManualPorts: []int{echoPort}, AutoSync: false}
	r := &randomIran{cfg: iranCfg, registry: newPortRegistry(engineRunDir(), "random-r1"),
		state: "probing", ports: map[int]net.Listener{}, wanted: map[int]bool{echoPort: true},
		conflict: map[int]string{}}
	for _, name := range randomTransports {
		r.paths = append(r.paths, &pathState{name: name, pingMS: -1})
	}
	r.probeAll()
	r.reconcilePorts()
	defer func() {
		for _, ln := range r.ports {
			ln.Close()
		}
		for _, p := range r.paths {
			if p.session != nil {
				p.session.Close()
			}
		}
	}()
	echoVia := func() error {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", echoPort), 5*time.Second)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		msg := []byte("chain-echo")
		if _, err := c.Write(msg); err != nil {
			return err
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		if string(buf) != string(msg) {
			return fmt.Errorf("bad echo %q", buf)
		}
		return nil
	}
	seen := map[string]bool{}
	for step := 0; step < 4; step++ {
		r.mu.Lock()
		active := r.active
		r.mu.Unlock()
		if active == "" {
			t.Fatalf("step %d: no active path", step)
		}
		if seen[active] {
			t.Fatalf("step %d: active path %s repeated (chain %v)", step, active, seen)
		}
		seen[active] = true
		t.Logf("step %d active=%s", step, active)
		if err := echoVia(); err != nil {
			t.Fatalf("step %d echo via %s: %v", step, active, err)
		}
		if step == 3 {
			break
		}
		closers[active]()
		r.mu.Lock()
		if p := r.pathByName(active); p != nil && p.session != nil {
			p.session.Close()
			p.session = nil
			p.failures++
		}
		r.mu.Unlock()
		r.healthCheck()
	}
	if len(seen) != 4 {
		t.Fatalf("expected 4 distinct active paths, got %v", seen)
	}
}
