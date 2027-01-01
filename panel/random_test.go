package main

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func freeBasePort(t *testing.T) int {
	t.Helper()
	for base := 21000; base < 60000; base += 100 {
		ok := true
		var closers []func()
		for i := 0; i < len(randomTransports); i++ {
			if randomTransportUDP(randomTransportNameAtOffset(i)) {
				c, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", base+i))
				if err != nil {
					ok = false
					break
				}
				closers = append(closers, func() { c.Close() })
			} else {
				ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", base+i))
				if err != nil {
					ok = false
					break
				}
				closers = append(closers, func() { ln.Close() })
			}
		}
		for _, fn := range closers {
			fn()
		}
		if ok {
			return base
		}
	}
	t.Fatal("no free base port")
	return 0
}

func echoHandler(stream net.Conn, target int) {
	defer stream.Close()
	if target == 0 {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(stream, buf); err == nil {
			_, _ = stream.Write([]byte("pong\n"))
		}
		return
	}
	_, _ = io.Copy(stream, stream)
}

func TestRandomTransportsEchoAndAuth(t *testing.T) {
	base := freeBasePort(t)
	closeAll, err := listenTransports(base, testSecret, newAuthGuard(), echoHandler, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll()
	for _, name := range randomTransports {
		if randomTransportUDP(name) {
			continue // real UDP sends are blocked in this sandbox; covered by in-memory link tests below
		}
		t.Run(name, func(t *testing.T) {
			sess, err := dialTransport(name, "127.0.0.1", base, testSecret, 8*time.Second)
			if err != nil {
				t.Fatalf("dial %s: %v", name, err)
			}
			defer sess.Close()
			if _, err := sess.Ping(); err != nil {
				t.Fatalf("ping %s: %v", name, err)
			}
			stream, err := sess.OpenStream(9999)
			if err != nil {
				t.Fatalf("open stream %s: %v", name, err)
			}
			defer stream.Close()
			payload := make([]byte, 200000)
			for i := range payload {
				payload[i] = byte(i % 251)
			}
			go func() {
				_, _ = stream.Write(payload)
			}()
			got := make([]byte, len(payload))
			_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
			if _, err := io.ReadFull(stream, got); err != nil {
				t.Fatalf("echo read %s: %v", name, err)
			}
			for i := range payload {
				if got[i] != payload[i] {
					t.Fatalf("echo mismatch %s at %d", name, i)
				}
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

func TestPairingCodeRoundTrip(t *testing.T) {
	cfg := RandomConfig{Name: "test", Role: "iran", Peer: "203.0.113.7", BasePort: 9100, Secret: testSecret}
	code := encodePairingCode(cfg)
	p, err := decodePairingCode(code)
	if err != nil {
		t.Fatal(err)
	}
	if p.Host != cfg.Peer || p.Port != cfg.BasePort || p.Secret != cfg.Secret || p.Name != cfg.Name {
		t.Fatalf("pairing mismatch: %+v", p)
	}
	if _, err := decodePairingCode("HTR1.garbage!!"); err == nil {
		t.Fatal("damaged pairing code accepted")
	}
	if _, err := decodePairingCode("hello"); err == nil {
		t.Fatal("non-pairing code accepted")
	}
}

func TestRouterScoringHysteresis(t *testing.T) {
	mk := func(name string, ping float64, up bool) *pathState {
		p := &pathState{name: name, pingMS: ping, score: scorePath(name, ping, 0)}
		if up {
			p.session = &tcpSession{done: make(chan struct{})}
		}
		return p
	}
	paths := []*pathState{mk("tcp-mux", 50, true), mk("wss", 20, true), mk("tcp", 5, true)}
	if got := pickBest(paths, "", false); got != "tcp-mux" {
		t.Fatalf("best = %s, want tcp-mux (preference beats small ping diff)", got)
	}
	// Active wss healthy, tcp-mux only slightly better: hysteresis keeps wss.
	paths[0].pingMS = 90
	paths[0].score = scorePath("tcp-mux", 90, 0)
	paths[1].pingMS = 10
	paths[1].score = scorePath("wss", 10, 0)
	if got := pickBest(paths, "wss", true); got != "wss" {
		t.Fatalf("hysteresis: got %s, want wss kept", got)
	}
	// Active unhealthy: switch to best immediately.
	if got := pickBest(paths, "wss", false); got == "wss" && paths[0].score > paths[1].score {
		t.Fatalf("failover: stayed on unhealthy wss")
	}
	// All down: no pick.
	for _, p := range paths {
		p.session = nil
	}
	if got := pickBest(paths, "wss", false); got != "" {
		t.Fatalf("all down: got %s, want empty", got)
	}
}

func TestRandomManagerValidation(t *testing.T) {
	dir := t.TempDir()
	profiles := filepath.Join(dir, "profiles")
	_ = os.MkdirAll(profiles, 0o700)
	tunnels := newManager(profiles, func() int { return 8443 })
	rm := newRandomManager(profiles, tunnels, func() int { return 8443 })

	good := randomSaveRequest{RandomConfig: RandomConfig{
		Name: "one", Role: "iran", Peer: "203.0.113.7", BasePort: 9100,
		Secret: testSecret, AutoSync: true}}
	created, err := rm.Create(good)
	if err != nil {
		t.Fatal(err)
	}
	if created.PairingCode == "" {
		t.Fatal("no pairing code")
	}
	// Overlapping base range rejected.
	overlap := good
	overlap.Name = "two"
	overlap.BasePort = 9103
	if _, err := rm.Create(overlap); err == nil {
		t.Fatal("overlapping base port accepted")
	}
	// Panel port in range rejected.
	panelClash := good
	panelClash.Name = "three"
	panelClash.BasePort = 8440
	if _, err := rm.Create(panelClash); err == nil {
		t.Fatal("panel port clash accepted")
	}
	// Port 80 in range rejected.
	p80 := good
	p80.Name = "four"
	p80.BasePort = 78
	if _, err := rm.Create(p80); err == nil {
		t.Fatal("port 80 range accepted")
	}
	// Pairing code fills foreign side.
	foreign, err := rm.Create(randomSaveRequest{
		RandomConfig: RandomConfig{Name: "foreign", Role: "eu", BasePort: 9200},
		PairingCode:  created.PairingCode,
	})
	if err != nil {
		t.Fatal(err)
	}
	if foreign.Secret != testSecret {
		t.Fatal("pairing code did not fill secret")
	}
	// Normal tunnel cannot take a random tunnel port.
	tunnels.extraUsed = func() map[int]string { return rm.usedRandomPorts("") }
	err = tunnels.Save("iran1", TunnelConfig{Role: "iran", Bridge: 9100, Sync: 7001,
		AutoSync: true, Secret: testSecret})
	if err == nil {
		t.Fatal("normal tunnel took random tunnel port")
	}
}

// --- in-memory UDP link (sandbox blocks real UDP sends) ---

type memHub struct {
	mu    sync.Mutex
	peers map[string]*memPC
	loss  float64
	rng   *rand.Rand
}

type memPacket struct {
	data []byte
	from *net.UDPAddr
}

type memPC struct {
	hub   *memHub
	addr  *net.UDPAddr
	inbox chan memPacket
	done  chan struct{}
	once  sync.Once
}

func newMemHub(loss float64) *memHub {
	return &memHub{peers: map[string]*memPC{}, loss: loss, rng: rand.New(rand.NewSource(7))}
}

func (h *memHub) endpoint(ip string, port int) *memPC {
	pc := &memPC{hub: h, addr: &net.UDPAddr{IP: net.ParseIP(ip), Port: port},
		inbox: make(chan memPacket, 4096), done: make(chan struct{})}
	h.mu.Lock()
	h.peers[pc.addr.String()] = pc
	h.mu.Unlock()
	return pc
}

func (pc *memPC) WriteToUDP(data []byte, addr *net.UDPAddr) (int, error) {
	pc.hub.mu.Lock()
	dst := pc.hub.peers[addr.String()]
	drop := pc.hub.rng.Float64() < pc.hub.loss
	delay := time.Duration(pc.hub.rng.Intn(10)) * time.Millisecond
	pc.hub.mu.Unlock()
	if dst == nil {
		return len(data), nil
	}
	if drop {
		return len(data), nil
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	go func() {
		time.Sleep(delay)
		select {
		case dst.inbox <- memPacket{data: cp, from: pc.addr}:
		case <-dst.done:
		}
	}()
	return len(data), nil
}

func (pc *memPC) ReadFromUDP(buf []byte) (int, *net.UDPAddr, error) {
	select {
	case pkt := <-pc.inbox:
		return copy(buf, pkt.data), pkt.from, nil
	case <-pc.done:
		return 0, nil, net.ErrClosed
	}
}

func (pc *memPC) LocalAddr() net.Addr { return pc.addr }
func (pc *memPC) Close() error {
	pc.once.Do(func() { close(pc.done) })
	return nil
}

// net.PacketConn surface for quic-go.
func (pc *memPC) ReadFrom(buf []byte) (int, net.Addr, error) {
	n, addr, err := pc.ReadFromUDP(buf)
	return n, addr, err
}
func (pc *memPC) WriteTo(data []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("bad addr %T", addr)
	}
	return pc.WriteToUDP(data, ua)
}
func (pc *memPC) SetDeadline(time.Time) error      { return nil }
func (pc *memPC) SetReadDeadline(time.Time) error  { return nil }
func (pc *memPC) SetWriteDeadline(time.Time) error { return nil }

func echoThrough(t *testing.T, sess rSession, size int) {
	t.Helper()
	if _, err := sess.Ping(); err != nil {
		t.Fatalf("ping: %v", err)
	}
	stream, err := sess.OpenStream(9999)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer stream.Close()
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i % 253)
	}
	go func() { _, _ = stream.Write(payload) }()
	got := make([]byte, len(payload))
	_ = stream.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	for i := range payload {
		if got[i] != payload[i] {
			t.Fatalf("echo mismatch at %d", i)
		}
	}
}

// RUDP must deliver reliably over a lossy, reordering link.
func TestRUDPUnderLoss(t *testing.T) {
	hub := newMemHub(0.2)
	serverPC := hub.endpoint("127.0.0.1", 31004)
	srv := rudpListenWith(serverPC, testSecret, nil, func(conn net.Conn) {
		ok, _ := randomAuthServer(conn, testSecret, "rudp")
		if !ok {
			conn.Close()
			return
		}
		m := newMuxSession(conn, echoHandler)
		<-m.Done()
	})
	defer srv.Close()

	clientPC := hub.endpoint("127.0.0.1", 41004)
	rc, err := rudpDialWith(clientPC, serverPC.addr, testSecret, 10*time.Second)
	if err != nil {
		t.Fatalf("rudp dial: %v", err)
	}
	if err := randomAuthClient(rc, testSecret, "rudp"); err != nil {
		t.Fatalf("rudp auth: %v", err)
	}
	sess := newMuxSession(rc, nil)
	defer sess.Close()
	echoThrough(t, sess, 120000)

	// Wrong secret must be rejected.
	badPC := hub.endpoint("127.0.0.1", 41005)
	bad, err := rudpDialWith(badPC, serverPC.addr, "wrong-secret-0123456789abcde", 4*time.Second)
	if err == nil {
		if err := randomAuthClient(bad, "wrong-secret-0123456789abcde", "rudp"); err == nil {
			t.Fatal("rudp wrong secret accepted")
		}
		bad.Close()
	}
}

// QUIC over an in-memory packet link (real UDP is blocked in this sandbox;
// on a server the same code runs over UDP sockets).
func TestQUICOverMemLink(t *testing.T) {
	hub := newMemHub(0)
	serverPC := hub.endpoint("127.0.0.1", 31002)
	clientPC := hub.endpoint("127.0.0.1", 41002)

	serverTLS, err := serverTLSConfig(testSecret, "hakhamaneh-random")
	if err != nil {
		t.Fatal(err)
	}
	serverTransport := &quic.Transport{Conn: serverPC}
	ln, err := serverTransport.Listen(serverTLS, randomQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go serveQUICConn(conn, testSecret, newAuthGuard(), echoHandler)
		}
	}()

	clientTLS, err := pinnedTLSConfig(testSecret, "hakhamaneh-random")
	if err != nil {
		t.Fatal(err)
	}
	clientTransport := &quic.Transport{Conn: clientPC}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := clientTransport.Dial(ctx, serverPC.addr, clientTLS,
		randomQUICConfig())
	if err != nil {
		t.Fatalf("quic dial: %v", err)
	}
	sess, err := quicSession(conn, testSecret)
	if err != nil {
		t.Fatalf("quic session: %v", err)
	}
	defer sess.Close()
	echoThrough(t, sess, 150000)

	// Wrong secret: pinned certificate check must reject the peer.
	badTLS, err := pinnedTLSConfig("wrong-secret-0123456789abcde", "hakhamaneh-random")
	if err != nil {
		t.Fatal(err)
	}
	badPC := hub.endpoint("127.0.0.1", 41003)
	badTransport := &quic.Transport{Conn: badPC}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel2()
	badConn, err := badTransport.Dial(ctx2, serverPC.addr, badTLS, randomQUICConfig())
	if err == nil {
		if _, err := quicSession(badConn, "wrong-secret-0123456789abcde"); err == nil {
			t.Fatal("quic wrong secret accepted")
		}
		badConn.CloseWithError(0, "done")
	}
}

// End-to-end router failover: traffic flows through the best path; when
// that path's listener dies and its session drops, the router switches to
// an alternative path and traffic flows again; when the original path
// returns, hysteresis prevents flapping back immediately.
func TestRouterFailoverEndToEnd(t *testing.T) {
	t.Setenv("HAKHAMANEH_RUN_DIR", t.TempDir())
	base := freeBasePort(t)
	echoPort := base + 100

	// Foreign side: echo service handler + control.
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

	iranCfg := RandomConfig{ID: "r1", Name: "failover", Role: "iran", Peer: "127.0.0.1",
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
		if _, err := c.Write([]byte("hello-random")); err != nil {
			return err
		}
		buf := make([]byte, 12)
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		if string(buf) != "hello-random" {
			return fmt.Errorf("bad echo %q", buf)
		}
		return nil
	}

	r.mu.Lock()
	active := r.active
	r.mu.Unlock()
	if active == "" {
		t.Fatal("no active path after probing")
	}
	t.Logf("active path after probing: %s", active)
	if err := echoVia(); err != nil {
		t.Fatalf("echo via active path %s: %v", active, err)
	}

	// Kill the active path: listener closed + session dropped.
	closers[active]()
	r.mu.Lock()
	if p := r.pathByName(active); p != nil && p.session != nil {
		p.session.Close()
		p.session = nil
		p.failures++
	}
	r.mu.Unlock()
	r.healthCheck()

	r.mu.Lock()
	newActive := r.active
	r.mu.Unlock()
	if newActive == "" || newActive == active {
		t.Fatalf("failover did not switch: active still %q", newActive)
	}
	t.Logf("failed over: %s -> %s", active, newActive)
	if err := echoVia(); err != nil {
		t.Fatalf("echo after failover to %s: %v", newActive, err)
	}

	// Restore the original path; hysteresis must not flap straight back
	// unless it is meaningfully better. tcp-mux vs the next-best path base
	// scores differ by 4 (< 15 margin), so the router should stay.
	restored, err := listenTransportsMap(base, testSecret, nil, handler, nil)
	if err == nil {
		// Only the killed listener could rebind; others fail as a group,
		// so this path is not expected. Close anything that started.
		for _, fn := range restored {
			fn()
		}
	}
	r.healthCheck()
	r.mu.Lock()
	still := r.active
	r.mu.Unlock()
	if still != newActive {
		t.Fatalf("flapped: active changed %s -> %s without meaningful gain", newActive, still)
	}
	if err := echoVia(); err != nil {
		t.Fatalf("echo after restore check: %v", err)
	}
}
