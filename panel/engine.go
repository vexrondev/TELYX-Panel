package main

// Hakhamaneh Tunnel core, written in Go and compiled into the panel binary.
//
// The shell wrapper starts it as `hakhamaneh-panel engine` with its answers on
// stdin:
//
//	EU side : 1 / IRAN_IP / BRIDGE / SYNC / SECRET
//	IR side : 2 / BRIDGE / SYNC / y|n / [PORTS when n] / SECRET
//
// Bridge and sync connections must prove they know the shared tunnel secret
// (HMAC challenge) before they are accepted, so strangers who find the ports
// cannot join the pool or open ports.
//
// Environment:
//
//	HAKHAMANEH_POOL           positive integer; overrides the automatic pool size
//	HAKHAMANEH_EXCLUDE_PORTS  comma-separated ports the EU side must never advertise
//	                     (port 22 is always excluded)

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	engineDialTimeout  = 5 * time.Second
	engineKeepAlive    = 20 * time.Second
	engineCopyBuf      = 256 << 10
	enginePoolWait     = 5 * time.Second
	engineSyncInterval = 3 * time.Second
	engineIOTimeout    = 2 * time.Second
	engineMaxBackoff   = 5 * time.Second
	engineAuthTimeout  = 5 * time.Second
	engineIdleTimeout  = 15 * time.Minute
	engineParkTimeout  = 30 * time.Minute
)

// engineBuffers recycles the copy buffers used by bridge().
var engineBuffers = sync.Pool{New: func() any {
	b := make([]byte, engineCopyBuf)
	return &b
}}

var portSuffixRe = regexp.MustCompile(`:(\d+)$`)

// logThrottler suppresses repeats of the same log line for an interval, so a
// persistent error (a taken port, a failing accept) cannot flood the log file.
type logThrottler struct {
	mu   sync.Mutex
	last map[string]time.Time
}

var engineLog = &logThrottler{last: map[string]time.Time{}}

func (t *logThrottler) logf(key string, interval time.Duration, format string, args ...any) {
	now := time.Now()
	t.mu.Lock()
	if prev, ok := t.last[key]; ok && now.Sub(prev) < interval {
		t.mu.Unlock()
		return
	}
	if len(t.last) > 4096 {
		for k, v := range t.last {
			if now.Sub(v) >= interval {
				delete(t.last, k)
			}
		}
	}
	t.last[key] = now
	t.mu.Unlock()
	log.Printf(format, args...)
}

// authGuard rate-limits failed bridge/sync authentications per source IP:
// after authMaxFails failures the address is refused for authLockDuration.
const (
	authMaxFails     = 10
	authLockDuration = time.Minute
	authFailWindow   = 10 * time.Minute
)

type authFailRecord struct {
	count       int
	last        time.Time
	lockedUntil time.Time
}

type authGuard struct {
	mu    sync.Mutex
	fails map[string]*authFailRecord
}

func newAuthGuard() *authGuard { return &authGuard{fails: map[string]*authFailRecord{}} }

func (g *authGuard) allow(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	f, ok := g.fails[ip]
	return !ok || !time.Now().Before(f.lockedUntil)
}

func (g *authGuard) fail(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if len(g.fails) >= 10000 {
		for k, f := range g.fails {
			if now.Sub(f.last) > authFailWindow && now.After(f.lockedUntil) {
				delete(g.fails, k)
			}
		}
	}
	f := g.fails[ip]
	if f == nil {
		f = &authFailRecord{}
		g.fails[ip] = f
	}
	if now.Sub(f.last) > authFailWindow {
		f.count = 0
	}
	f.count++
	f.last = now
	if f.count >= authMaxFails {
		f.count = 0
		f.lockedUntil = now.Add(authLockDuration)
		engineLog.logf("auth-lock:"+ip, authLockDuration,
			"[IR] authentication from %s paused for %v after repeated failures", ip, authLockDuration)
	}
}

func (g *authGuard) success(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.fails, ip)
}

func remoteIP(c net.Conn) string {
	if c == nil || c.RemoteAddr() == nil {
		return "?"
	}
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return host
}

// runEngine reads the answers from stdin and runs the requested mode.
// It only returns on error, because both modes run until the process is stopped.
func runEngine(in io.Reader) error {
	r := bufio.NewReader(in)
	switch choice := engineReadLine(r); choice {
	case "1":
		iranIP := engineReadLine(r)
		if iranIP == "" {
			return errors.New("the Iran IP address is required")
		}
		bridgePort := engineReadPort(r, 7000)
		syncPort := engineReadPort(r, 7001)
		secret := engineReadLine(r)
		if !secretRe.MatchString(secret) {
			return errors.New("a tunnel secret of 16 to 128 characters is required (set the same secret on both servers)")
		}
		pool := engineAutoPool("eu")
		log.Printf("[AUTO] role=EU nofile=%d pool=%d (override: HAKHAMANEH_POOL)", engineNofile(), pool)
		return engineEU(iranIP, bridgePort, syncPort, pool, secret)
	case "2":
		bridgePort := engineReadPort(r, 7000)
		syncPort := engineReadPort(r, 7001)
		answer := strings.ToLower(engineReadLine(r))
		autoSync := answer == "" || answer == "y"
		ports := ""
		if !autoSync {
			ports = engineReadLine(r)
		}
		secret := engineReadLine(r)
		if !secretRe.MatchString(secret) {
			return errors.New("a tunnel secret of 16 to 128 characters is required (set the same secret on both servers)")
		}
		pool := engineAutoPool("ir")
		log.Printf("[AUTO] role=IR nofile=%d pool=%d (override: HAKHAMANEH_POOL)", engineNofile(), pool)
		return engineIR(bridgePort, syncPort, pool, autoSync, ports, secret)
	default:
		return fmt.Errorf("invalid mode selection %q", choice)
	}
}

func engineReadLine(r *bufio.Reader) string {
	s, _ := r.ReadString('\n')
	return strings.TrimSpace(s)
}

func engineReadPort(r *bufio.Reader, def int) int {
	raw := engineReadLine(r)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		log.Printf("[!] Invalid port %q, using %d", raw, def)
		return def
	}
	return n
}

// ---------------------------------------------------------------------------
// Sizing
// ---------------------------------------------------------------------------

func engineNofile() int {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil || rl.Cur == 0 {
		return 1024
	}
	if rl.Cur > 1<<30 {
		return 1 << 20
	}
	return int(rl.Cur)
}

func engineMemMB() int {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kb, err := strconv.Atoi(fields[1])
		if err != nil {
			return 0
		}
		return kb / 1024
	}
	return 0
}

// engineAutoPool chooses a pool size from the file-descriptor limit and RAM.
// HAKHAMANEH_POOL overrides the calculation.
func engineAutoPool(role string) int {
	if v, err := strconv.Atoi(os.Getenv("HAKHAMANEH_POOL")); err == nil && v > 0 {
		return min(v, 5000)
	}
	budget := engineNofile() - 500
	if budget < 0 {
		budget = 0
	}
	frac := 0.30
	if strings.HasPrefix(strings.ToLower(role), "ir") {
		frac = 0.22
	}
	fdBased := int(float64(budget) * frac)

	// Parked pool connections are not free: each one holds sockets and
	// buffers on both servers, and every tunnel keeps its own pool. With
	// several EU servers pointing at one Iran server, a pool of several
	// hundred per tunnel meant thousands of parked connections, constant
	// reconnect churn for the workers that did not fit, and all tunnels
	// degrading together. 128 parked connections per tunnel is far more
	// than the user-connection demand of a typical panel.
	ramBased := 128
	if mem := engineMemMB(); mem > 0 {
		ramBased = mem / 16 // 1 GB -> 64, 2 GB and up -> 128 (capped below)
	}
	pool := min(fdBased, ramBased)
	return max(32, min(pool, 128))
}

// ---------------------------------------------------------------------------
// Socket helpers
// ---------------------------------------------------------------------------

// engineTune applies the socket options used for every tunnel connection.
func engineTune(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(engineKeepAlive)
}

func engineDial(host string, port int) (*net.TCPConn, error) {
	d := net.Dialer{Timeout: engineDialTimeout}
	c, err := d.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	tc, ok := c.(*net.TCPConn)
	if !ok {
		c.Close()
		return nil, errors.New("unexpected connection type")
	}
	engineTune(tc)
	return tc, nil
}

// engineAuthMAC binds the proof to the connection role ("bridge" or "sync")
// and, for the server acknowledgement, to a distinct label, so a proof made
// for one purpose can never be replayed for another.
func engineAuthMAC(secret, role, label string, nonce []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("hakhamaneh-auth-v2\x00" + label + "\x00" + role + "\x00"))
	mac.Write(nonce)
	return mac.Sum(nil)
}

// engineAuthClient proves knowledge of the secret for the given role, then
// verifies the server's acknowledgement. A wrong acknowledgement means the
// two servers do not share the same secret, which is reported explicitly
// instead of looking like a dropped connection.
func engineAuthClient(c *net.TCPConn, secret, role string) error {
	_ = c.SetDeadline(time.Now().Add(engineAuthTimeout))
	defer c.SetDeadline(time.Time{})
	nonce := make([]byte, 16)
	if _, err := io.ReadFull(c, nonce); err != nil {
		return err
	}
	if _, err := c.Write(engineAuthMAC(secret, role, "proof", nonce)); err != nil {
		return err
	}
	ack := make([]byte, sha256.Size)
	if _, err := io.ReadFull(c, ack); err != nil {
		return fmt.Errorf("no authentication acknowledgement from the Iran server: %w", err)
	}
	if subtle.ConstantTimeCompare(ack, engineAuthMAC(secret, role, "ack", nonce)) != 1 {
		return errors.New("tunnel secret mismatch: the secret on this server does not match the Iran server (set the same secret on both servers)")
	}
	return nil
}

// engineAuthServer challenges a connecting EU side for the given role and
// verifies the answer. It always replies with 32 bytes: the real
// acknowledgement on success, random bytes on failure, so the EU side can
// tell a secret mismatch apart from a network drop.
// engineAuthServer returns (authenticated, countedFailure). A clean EOF
// with zero proof bytes is a reachability probe (the EU panel's own status
// check does exactly this), not a guessing attempt, so it must not feed
// the per-IP lockout — otherwise the EU server locks itself out.
func engineAuthServer(c *net.TCPConn, secret, role string) (bool, bool) {
	_ = c.SetDeadline(time.Now().Add(engineAuthTimeout))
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
		// Zero proof bytes (clean close or reset) is a probe, not a guess.
		return false, n > 0
	}
	ok := subtle.ConstantTimeCompare(got, engineAuthMAC(secret, role, "proof", nonce)) == 1
	ack := make([]byte, sha256.Size)
	if ok {
		ack = engineAuthMAC(secret, role, "ack", nonce)
	} else {
		_, _ = rand.Read(ack)
	}
	_, _ = c.Write(ack)
	return ok, !ok
}

func engineListen(port int) (net.Listener, error) {
	return net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", port))
}

// engineAlive reports whether a pooled connection is still open. It peeks at
// the socket without consuming data, so nothing is lost.
func engineAlive(c *net.TCPConn) bool {
	rc, err := c.SyscallConn()
	if err != nil {
		return false
	}
	alive := true
	err = rc.Read(func(fd uintptr) bool {
		var b [1]byte
		n, _, rerr := syscall.Recvfrom(int(fd), b[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		switch {
		case rerr == syscall.EAGAIN || rerr == syscall.EWOULDBLOCK:
			alive = true
		case rerr != nil:
			alive = false
		case n == 0:
			alive = false
		}
		return true
	})
	return err == nil && alive
}

// enginePipe copies src to dst until src ends, then half-closes both sides.
func enginePipe(dst, src *net.TCPConn) {
	bufp := engineBuffers.Get().(*[]byte)
	defer engineBuffers.Put(bufp)
	buf := *bufp
	for {
		_ = src.SetReadDeadline(time.Now().Add(engineIdleTimeout))
		n, err := src.Read(buf)
		if n > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(engineIdleTimeout))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	_ = dst.CloseWrite()
	_ = src.CloseRead()
}

// engineBridge relays traffic both ways until both directions are finished.
func engineBridge(a, b *net.TCPConn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		enginePipe(b, a)
	}()
	go func() {
		defer wg.Done()
		enginePipe(a, b)
	}()
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

// ---------------------------------------------------------------------------
// Port discovery (EU side)
// ---------------------------------------------------------------------------

func engineExcludedPorts() map[int]bool {
	skip := map[int]bool{22: true}
	for _, part := range strings.Split(os.Getenv("HAKHAMANEH_EXCLUDE_PORTS"), ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(part)); err == nil {
			skip[n] = true
		}
	}
	return skip
}

// parseSSListeningPorts extracts the wildcard-bound TCP listening ports from
// `ss -lnt` output. Only services bound to every interface (0.0.0.0, [::] or
// *) are advertised: a service bound to loopback or one private address was
// not meant to be reachable from outside and must not be auto-forwarded.
func parseSSListeningPorts(out []byte, skip map[int]bool) []int {
	seen := map[int]bool{}
	var ports []int
	for i, line := range strings.Split(string(out), "\n") {
		if i == 0 {
			continue // header
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		local := fields[3]
		m := portSuffixRe.FindStringSubmatch(local)
		if m == nil {
			continue
		}
		host := strings.TrimSuffix(local, ":"+m[1])
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
		if strings.Contains(host, "%") {
			continue // zone-bound (e.g. [::%lo]) is not a wildcard bind
		}
		if host != "*" && host != "0.0.0.0" && host != "::" {
			continue
		}
		p, err := strconv.Atoi(m[1])
		if err != nil || p < 1 || p > 65535 || skip[p] || seen[p] {
			continue
		}
		seen[p] = true
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports
}

// engineListeningPorts returns the wildcard-bound TCP ports this server
// listens on, without the tunnel's own ports and the excluded ports. An
// error means discovery failed; the caller must not report an empty list,
// which would close every forwarded port on the Iran side.
func engineListeningPorts(bridgePort, syncPort int) ([]int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ss", "-lnt").Output()
	if err != nil {
		return nil, fmt.Errorf("port discovery (ss) failed: %w", err)
	}
	skip := engineExcludedPorts()
	skip[bridgePort] = true
	skip[syncPort] = true
	return parseSSListeningPorts(out, skip), nil
}

// ---------------------------------------------------------------------------
// EU mode
// ---------------------------------------------------------------------------

func engineEU(iranIP string, bridgePort, syncPort, poolSize int, secret string) error {
	go engineSyncLoop(iranIP, bridgePort, syncPort, secret)
	for i := 0; i < poolSize; i++ {
		// Stagger the first dials so several tunnels starting together do
		// not hit the Iran bridge with one connection burst.
		go func(i int) {
			time.Sleep(time.Duration(i) * 15 * time.Millisecond)
			engineReverseWorker(iranIP, bridgePort, secret)
		}(i)
	}
	log.Printf("[EU] Running | IRAN=%s bridge=%d sync=%d pool=%d", iranIP, bridgePort, syncPort, poolSize)
	select {}
}

// engineSyncLoop keeps a session open to the Iran side and reports the EU
// server's listening ports every few seconds.
func engineSyncLoop(iranIP string, bridgePort, syncPort int, secret string) {
	for {
		c, err := engineDial(iranIP, syncPort)
		if err != nil {
			time.Sleep(engineSyncInterval)
			continue
		}
		if err := engineAuthClient(c, secret, "sync"); err != nil {
			log.Printf("[EU] sync authentication failed (is the tunnel secret the same on both servers?): %v", err)
			_ = c.Close()
			time.Sleep(engineSyncInterval)
			continue
		}
		if err := engineSyncSession(c, bridgePort, syncPort); err != nil {
			log.Printf("[EU] sync session ended: %v", err)
		}
		_ = c.Close()
		time.Sleep(engineSyncInterval)
	}
}

func engineSyncSession(c *net.TCPConn, bridgePort, syncPort int) error {
	ssFailures := 0
	for {
		ports, err := engineListeningPorts(bridgePort, syncPort)
		if err != nil {
			// Skip this report: sending an empty list would close every
			// forwarded port on the Iran side. After repeated failures,
			// reconnect so a dead session is not kept forever.
			ssFailures++
			engineLog.logf("ss-failed", time.Minute, "[EU] %v; keeping the previous port report", err)
			if ssFailures >= 20 {
				return err
			}
			time.Sleep(engineSyncInterval)
			continue
		}
		ssFailures = 0
		if len(ports) > 255 {
			ports = ports[:255]
		}
		payload := make([]byte, 1+2*len(ports))
		payload[0] = byte(len(ports))
		for i, p := range ports {
			binary.BigEndian.PutUint16(payload[1+2*i:], uint16(p))
		}
		_ = c.SetWriteDeadline(time.Now().Add(engineIOTimeout))
		if _, err := c.Write(payload); err != nil {
			return err
		}
		_ = c.SetWriteDeadline(time.Time{})
		time.Sleep(engineSyncInterval)
	}
}

// engineReverseWorker keeps one connection parked at the Iran bridge. When a
// user arrives there, it receives the target port and relays to localhost.
// engineJitter spreads reconnect attempts so hundreds of workers (or
// several tunnels) do not retry in lockstep after an outage.
func engineJitter(d time.Duration) time.Duration {
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return d
	}
	return d + time.Duration(b[0])*2*time.Millisecond
}

func engineReverseWorker(iranIP string, bridgePort int, secret string) {
	delay := 200 * time.Millisecond
	for {
		conn, err := engineDial(iranIP, bridgePort)
		if err != nil {
			time.Sleep(engineJitter(delay))
			delay = min(delay*2, engineMaxBackoff)
			continue
		}
		if err := engineAuthClient(conn, secret, "bridge"); err != nil {
			engineLog.logf("eu-bridge-auth", time.Minute, "[EU] bridge authentication failed: %v", err)
			_ = conn.Close()
			time.Sleep(engineJitter(delay))
			delay = min(delay*2, engineMaxBackoff)
			continue
		}
		header := make([]byte, 2)
		// Parked connections are refreshed periodically so half-open ones
		// do not sit in the pool forever.
		_ = conn.SetReadDeadline(time.Now().Add(engineParkTimeout))
		_, err = io.ReadFull(conn, header)
		_ = conn.SetReadDeadline(time.Time{})
		if err != nil {
			_ = conn.Close()
			time.Sleep(engineJitter(delay))
			delay = min(delay*2, engineMaxBackoff)
			continue
		}
		target := int(binary.BigEndian.Uint16(header))
		local, err := engineDial("127.0.0.1", target)
		if err != nil {
			// Tell the Iran side this attempt failed so it can try another
			// pooled connection instead of dropping the user at once.
			_ = conn.SetWriteDeadline(time.Now().Add(engineIOTimeout))
			_, _ = conn.Write([]byte{0})
			_ = conn.Close()
			time.Sleep(engineJitter(delay))
			delay = min(delay*2, engineMaxBackoff)
			continue
		}
		_ = conn.SetWriteDeadline(time.Now().Add(engineIOTimeout))
		if _, err := conn.Write([]byte{1}); err != nil {
			_ = local.Close()
			_ = conn.Close()
			continue
		}
		_ = conn.SetWriteDeadline(time.Time{})
		engineBridge(conn, local)
		delay = 200 * time.Millisecond
	}
}

// ---------------------------------------------------------------------------
// IR mode
// ---------------------------------------------------------------------------

type engineIRServer struct {
	id         string // tunnel id (iran1, iran2, ...) for port ownership/status
	pool       chan *net.TCPConn
	secret     string
	bridgePort int
	syncPort   int
	excluded   map[int]bool
	registry   *portRegistry // cross-process public-port ownership

	mu           sync.Mutex
	listeners    map[int]net.Listener // public port -> listener
	manual       map[int]bool         // ports from the manual list (never auto-closed)
	synced       map[int]bool         // ports currently reported by the EU side
	conflicts    map[int]string       // wanted port -> owner tunnel id ("" = other service)
	syncSessions int                  // authenticated sync sessions right now
	syncPeerIP   string               // IP of the authenticated sync peer
	syncGen      int                  // increments on every sync report/session
	authSlots    chan struct{}        // caps concurrent bridge+sync authentications
	auth         *authGuard           // per-IP authentication failure limiting

	userSlots chan struct{} // caps concurrent user connections (global)
	userMu    sync.Mutex
	userPerIP map[string]int // concurrent user connections per source IP
}

const (
	maxUserConns      = 256
	maxUserConnsPerIP = 64
)

// acquireUserSlot reserves a user-connection slot (global and per-IP).
// The returned release function must be called when the connection ends.
func (s *engineIRServer) acquireUserSlot(ip string) (func(), bool) {
	s.mu.Lock()
	if s.userSlots == nil {
		s.userSlots = make(chan struct{}, maxUserConns)
	}
	slots := s.userSlots
	s.mu.Unlock()
	select {
	case slots <- struct{}{}:
	default:
		return nil, false
	}
	s.userMu.Lock()
	if s.userPerIP == nil {
		s.userPerIP = map[string]int{}
	}
	if s.userPerIP[ip] >= maxUserConnsPerIP {
		s.userMu.Unlock()
		<-slots
		return nil, false
	}
	s.userPerIP[ip]++
	s.userMu.Unlock()
	return func() {
		s.userMu.Lock()
		if s.userPerIP[ip] <= 1 {
			delete(s.userPerIP, ip)
		} else {
			s.userPerIP[ip]--
		}
		s.userMu.Unlock()
		<-slots
	}, true
}

func (s *engineIRServer) authSlotChan() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.authSlots == nil {
		s.authSlots = make(chan struct{}, 128)
	}
	return s.authSlots
}

func (s *engineIRServer) authGuard() *authGuard {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.auth == nil {
		s.auth = newAuthGuard()
	}
	return s.auth
}

func engineIR(bridgePort, syncPort, poolSize int, autoSync bool, manualCSV, secret string) error {
	tunnelID := os.Getenv("HAKHAMANEH_TUNNEL_ID")
	if tunnelID == "" {
		tunnelID = fmt.Sprintf("bridge-%d", bridgePort)
	}
	s := &engineIRServer{
		id:         tunnelID,
		registry:   newPortRegistry(engineRunDir(), tunnelID),
		conflicts:  map[int]string{},
		pool:       make(chan *net.TCPConn, poolSize*2),
		secret:     secret,
		bridgePort: bridgePort,
		syncPort:   syncPort,
		excluded:   engineExcludedPorts(),
		listeners:  map[int]net.Listener{},
		manual:     map[int]bool{},
		synced:     map[int]bool{},
		authSlots:  make(chan struct{}, 128),
		auth:       newAuthGuard(),
		userSlots:  make(chan struct{}, maxUserConns),
		userPerIP:  map[string]int{},
	}
	delete(s.excluded, 22) // forwarding SSH is a legitimate manual choice
	s.excluded[80] = true  // reserved for certificate issuance/renewal

	// Claim the bridge/sync ports in the shared registry so another
	// tunnel that is told to forward the same number reports a clear
	// conflict (naming this tunnel) instead of a bare bind failure.
	if owner, ok := s.registry.claim(bridgePort, "bridge"); !ok {
		return fmt.Errorf("bridge port %d is already used by tunnel %s; give each tunnel its own bridge/sync ports", bridgePort, owner)
	}
	bridgeLn, err := engineListen(bridgePort)
	if err != nil {
		s.registry.release(bridgePort)
		return fmt.Errorf("cannot open the bridge port %d: %w", bridgePort, err)
	}
	go s.acceptBridge(bridgeLn)
	log.Printf("[IR] Bridge listening on %d", bridgePort)

	if autoSync {
		if owner, ok := s.registry.claim(syncPort, "sync"); !ok {
			return fmt.Errorf("sync port %d is already used by tunnel %s; give each tunnel its own bridge/sync ports", syncPort, owner)
		}
		syncLn, err := engineListen(syncPort)
		if err != nil {
			s.registry.release(syncPort)
			return fmt.Errorf("cannot open the sync port %d: %w", syncPort, err)
		}
		go s.syncListener(syncLn)
		log.Printf("[IR] Sync listening on %d (AutoSync)", syncPort)
	} else {
		var ports []int
		seen := map[int]bool{}
		for _, part := range strings.Split(manualCSV, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(part))
			if err == nil && n >= 1 && n <= 65535 && !seen[n] {
				seen[n] = true
				ports = append(ports, n)
				s.mu.Lock()
				s.manual[n] = true
				s.mu.Unlock()
			}
		}
		if len(ports) == 0 {
			return errors.New("no valid manual ports were given")
		}
		openManual := func() int {
			opened := 0
			for _, n := range ports {
				if s.openPort(n) {
					opened++
				}
			}
			return opened
		}
		if opened := openManual(); opened == 0 {
			log.Printf("[IR] WARNING: none of the %d manual ports could be opened yet (they may be in use); retrying every 10 seconds", len(ports))
		} else if opened < len(ports) {
			log.Printf("[IR] Manual ports: %d of %d opened; retrying the rest every 10 seconds", opened, len(ports))
		} else {
			log.Printf("[IR] Manual ports opened: %d of %d", opened, len(ports))
		}
		// A manual port can be taken briefly (old process, another service
		// restarting). Keep retrying the ones that failed instead of giving up.
		go func() {
			for {
				time.Sleep(10 * time.Second)
				if opened := openManual(); opened < len(ports) {
					engineLog.logf("manual-retry", time.Minute,
						"[IR] Manual ports: %d of %d open; still retrying the rest", opened, len(ports))
				}
			}
		}()
	}

	log.Printf("[IR] Running | bridge=%d sync=%d pool=%d autoSync=%t", bridgePort, syncPort, poolSize, autoSync)
	s.writeStatus()
	go func() {
		for {
			time.Sleep(5 * time.Second)
			s.writeStatus()
		}
	}()
	select {}
}

// acceptBridge authenticates each parked EU connection before pooling it.
func (s *engineIRServer) acceptBridge(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			engineLog.logf("bridge-accept", time.Minute, "[IR] bridge accept error: %v", err)
			time.Sleep(200 * time.Millisecond)
			continue
		}
		tc, ok := c.(*net.TCPConn)
		if !ok {
			_ = c.Close()
			continue
		}
		engineTune(tc)
		ip := remoteIP(tc)
		if !s.authGuard().allow(ip) {
			engineLog.logf("auth-refused:"+ip, time.Minute,
				"[IR] bridge connection from %s refused: too many failed authentications", ip)
			_ = tc.Close()
			continue
		}
		slots := s.authSlotChan()
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				if ok, counted := engineAuthServer(tc, s.secret, "bridge"); !ok {
					if counted {
						s.authGuard().fail(ip)
					}
					engineLog.logf("bridge-auth-fail:"+ip, time.Minute,
						"[IR] bridge authentication failed from %s (secret mismatch?)", ip)
					_ = tc.Close()
					return
				}
				s.authGuard().success(ip)
				select {
				case s.pool <- tc:
				default:
					_ = tc.Close()
				}
			}()
		default:
			_ = tc.Close()
		}
	}
}

// takeAlive returns a live connection from the pool, waiting up to wait.
func (s *engineIRServer) takeAlive(wait time.Duration) *net.TCPConn {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case c := <-s.pool:
			if engineAlive(c) {
				return c
			}
			_ = c.Close()
		case <-timer.C:
			return nil
		}
	}
}

func (s *engineIRServer) handleUser(user *net.TCPConn, target int) {
	engineTune(user)
	// Try a few pooled connections: one may be stale, or the EU side may
	// fail to reach the target service on the first attempt.
	for attempt := 0; attempt < 3; attempt++ {
		wait := enginePoolWait
		if attempt > 0 {
			wait = time.Second
		}
		europe := s.takeAlive(wait)
		if europe == nil {
			break
		}
		header := make([]byte, 2)
		binary.BigEndian.PutUint16(header, uint16(target))
		_ = europe.SetDeadline(time.Now().Add(engineIOTimeout))
		_, err := europe.Write(header)
		var status [1]byte
		if err == nil {
			_, err = io.ReadFull(europe, status[:])
		}
		_ = europe.SetDeadline(time.Time{})
		if err != nil || status[0] != 1 {
			_ = europe.Close()
			continue
		}
		engineBridge(user, europe)
		return
	}
	_ = user.Close()
}

// openPort starts listening for users on a public port, once, and reports
// whether the port is open afterwards. The bridge, sync and excluded
// (panel) ports are never opened as public ports.
func (s *engineIRServer) openPort(p int) bool {
	return s.openPortGen(p, -1)
}

// openPortGen is openPort with a sync-generation check: a report that has
// already been superseded (gen != current) must not reopen a port the newer
// report closed. gen < 0 means no check (manual ports). The mutex is held
// across listen+insert so closePort cannot interleave and leak a listener.
func (s *engineIRServer) openPortGen(p, gen int) bool {
	if p < 1 || p > 65535 || p == s.bridgePort || p == s.syncPort || s.excluded[p] {
		return false
	}
	s.mu.Lock()
	if gen >= 0 && gen != s.syncGen {
		s.mu.Unlock()
		return false
	}
	if _, ok := s.listeners[p]; ok {
		s.mu.Unlock()
		s.registry.claim(p, "public") // re-assert ownership after registry loss
		return true
	}
	s.mu.Unlock()

	// A public port can only be forwarded by one tunnel. When several EU
	// servers report the same service port (for example 443 on each of
	// them), the first tunnel owns it and the others record a clear
	// conflict instead of silently appearing to run while forwarding
	// nothing. Ownership is retried on every sync report, so a tunnel
	// takes the port over as soon as the owner stops or disconnects.
	if owner, ok := s.registry.claim(p, "public"); !ok {
		s.setConflict(p, owner)
		engineLog.logf(fmt.Sprintf("port-conflict-%d", p), time.Minute,
			"[IR] Port %d is already forwarded by tunnel %s, so this tunnel cannot forward it. "+
				"Give each EU server a different service port, or stop the other tunnel.", p, owner)
		return false
	}
	ln, err := engineListen(p)
	if err != nil {
		s.registry.release(p)
		s.setConflict(p, "")
		engineLog.logf(fmt.Sprintf("open-port-%d", p), time.Minute,
			"[IR] Cannot open port %d (another service on this server is using it): %v", p, err)
		return false
	}
	s.mu.Lock()
	if gen >= 0 && gen != s.syncGen {
		// Superseded while binding: do not leak the listener or the claim.
		s.mu.Unlock()
		_ = ln.Close()
		s.registry.release(p)
		return false
	}
	s.listeners[p] = ln
	delete(s.conflicts, p)
	s.mu.Unlock()
	log.Printf("[IR] Port Active: %d", p)
	s.writeStatus()
	go s.acceptUsers(ln, p)
	return true
}

// closePort stops listening on a public port (manual ports, and ports a
// newer sync report has re-added, are kept).
func (s *engineIRServer) closePort(p int) {
	s.mu.Lock()
	if s.manual[p] || s.synced[p] {
		s.mu.Unlock()
		return
	}
	ln, ok := s.listeners[p]
	if ok {
		delete(s.listeners, p)
	}
	s.mu.Unlock()
	if ok {
		_ = ln.Close()
		s.registry.release(p)
		log.Printf("[IR] Port Closed: %d", p)
		s.writeStatus()
	}
}

// setConflict records (or clears, with owner == nil via clearConflict) why a
// wanted public port is not being forwarded by this tunnel.
func (s *engineIRServer) setConflict(p int, owner string) {
	s.mu.Lock()
	if s.conflicts == nil {
		s.conflicts = map[int]string{}
	}
	if prev, seen := s.conflicts[p]; !seen || prev != owner {
		s.conflicts[p] = owner
		s.mu.Unlock()
		s.writeStatus()
		return
	}
	s.mu.Unlock()
}

func (s *engineIRServer) clearConflicts(keep map[int]bool) {
	s.mu.Lock()
	changed := false
	for p := range s.conflicts {
		if !keep[p] {
			delete(s.conflicts, p)
			changed = true
		}
	}
	s.mu.Unlock()
	if changed {
		s.writeStatus()
	}
}

// writeStatus publishes this tunnel's runtime state (peer connected, pool
// size, forwarded ports, port conflicts) for the panel dashboard. It is a
// best-effort side channel: failures never affect forwarding.
func (s *engineIRServer) writeStatus() {
	if _, _, ok := parseID(s.id); !ok {
		return // only panel-launched tunnels publish status
	}
	s.mu.Lock()
	ports := make([]int, 0, len(s.listeners))
	for p := range s.listeners {
		ports = append(ports, p)
	}
	conflicts := make([]PortConflict, 0, len(s.conflicts))
	for p, owner := range s.conflicts {
		conflicts = append(conflicts, PortConflict{Port: p, Owner: owner})
	}
	st := TunnelRuntime{
		PeerConnected: s.syncSessions > 0 || len(s.pool) > 0,
		PoolConns:     len(s.pool),
		PublicPorts:   ports,
		Conflicts:     conflicts,
		UpdatedAt:     time.Now().Unix(),
	}
	s.mu.Unlock()
	sort.Ints(st.PublicPorts)
	sort.Slice(st.Conflicts, func(i, j int) bool { return st.Conflicts[i].Port < st.Conflicts[j].Port })
	data, err := json.Marshal(st)
	if err != nil {
		return
	}
	dir := engineRunDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	tmp := filepath.Join(dir, fmt.Sprintf("%s.status.json.tmp.%d", s.id, os.Getpid()))
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, filepath.Join(dir, s.id+".status.json"))
}

func (s *engineIRServer) acceptUsers(ln net.Listener, p int) {
	for {
		c, err := ln.Accept()
		if err != nil {
			// Listener closed on purpose or replaced: stop silently.
			s.mu.Lock()
			current, still := s.listeners[p]
			s.mu.Unlock()
			if !still || current != ln || errors.Is(err, net.ErrClosed) {
				return
			}
			engineLog.logf(fmt.Sprintf("accept-%d", p), time.Minute, "[IR] accept on port %d error: %v", p, err)
			time.Sleep(200 * time.Millisecond)
			continue
		}
		tc, ok := c.(*net.TCPConn)
		if !ok {
			_ = c.Close()
			continue
		}
		release, ok := s.acquireUserSlot(remoteIP(tc))
		if !ok {
			engineLog.logf(fmt.Sprintf("user-cap-%d", p), time.Minute,
				"[IR] user connection on port %d refused: connection limit reached", p)
			_ = tc.Close()
			continue
		}
		go func() {
			defer release()
			s.handleUser(tc, p)
		}()
	}
}

func (s *engineIRServer) syncListener(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			engineLog.logf("sync-accept", time.Minute, "[IR] sync accept error: %v", err)
			time.Sleep(200 * time.Millisecond)
			continue
		}
		tc, ok := c.(*net.TCPConn)
		if !ok {
			_ = c.Close()
			continue
		}
		engineTune(tc)
		ip := remoteIP(tc)
		if !s.authGuard().allow(ip) {
			engineLog.logf("auth-refused:"+ip, time.Minute,
				"[IR] sync connection from %s refused: too many failed authentications", ip)
			_ = tc.Close()
			continue
		}
		// Cap concurrent sync authentications with the same semaphore as
		// the bridge, so a flood cannot spawn unbounded goroutines.
		slots := s.authSlotChan()
		select {
		case slots <- struct{}{}:
			go func() {
				// The slot caps concurrent authentications only; it is
				// released as soon as auth succeeds, not held for the
				// whole sync session.
				if s.authSync(tc) {
					<-slots
					s.syncSession(tc)
				} else {
					<-slots
				}
			}()
		default:
			_ = tc.Close()
		}
	}
}

// applySyncReport opens newly reported ports and closes synced ports the EU
// side no longer reports, so stale ports do not stay open forever.
func (s *engineIRServer) applySyncReport(ports []int) {
	reported := map[int]bool{}
	for _, p := range ports {
		reported[p] = true
	}
	s.mu.Lock()
	s.syncGen++
	gen := s.syncGen
	var stale []int
	for p := range s.synced {
		if !reported[p] {
			stale = append(stale, p)
		}
	}
	s.synced = reported
	s.mu.Unlock()
	s.clearConflicts(reported)
	for _, p := range ports {
		s.openPortGen(p, gen)
	}
	for _, p := range stale {
		s.closePort(p)
	}
}

// scheduleSyncExpiry closes synced ports if no new sync report arrives
// within the grace period after a sync session ends.
func (s *engineIRServer) scheduleSyncExpiry() {
	s.mu.Lock()
	gen := s.syncGen
	s.mu.Unlock()
	go func() {
		time.Sleep(20 * time.Second)
		s.mu.Lock()
		if s.syncGen != gen {
			s.mu.Unlock()
			return
		}
		stale := make([]int, 0, len(s.synced))
		for p := range s.synced {
			stale = append(stale, p)
		}
		s.synced = map[int]bool{}
		s.mu.Unlock()
		s.clearConflicts(map[int]bool{})
		for _, p := range stale {
			s.closePort(p)
		}
	}()
}

// authSync authenticates one sync connection. On failure it closes it.
func (s *engineIRServer) authSync(conn *net.TCPConn) bool {
	ip := remoteIP(conn)
	if ok, counted := engineAuthServer(conn, s.secret, "sync"); !ok {
		if counted {
			s.authGuard().fail(ip)
			engineLog.logf("sync-auth-fail:"+ip, time.Minute,
				"[IR] sync authentication failed from %s (secret mismatch?)", ip)
		}
		_ = conn.Close()
		return false
	}
	s.authGuard().success(ip)
	// One peer per tunnel: a second EU server pointed at the same tunnel
	// would mix traffic and flap the forwarded ports. Refuse it loudly.
	s.mu.Lock()
	if s.syncPeerIP != "" && s.syncPeerIP != ip && s.syncSessions > 0 {
		peer := s.syncPeerIP
		s.mu.Unlock()
		engineLog.logf("sync-duplicate:"+ip, time.Minute,
			"[IR] sync connection from %s refused: this tunnel already has a peer at %s. Give each EU server its own tunnel.", ip, peer)
		_ = conn.Close()
		return false
	}
	s.syncPeerIP = ip
	s.mu.Unlock()
	return true
}

// syncSession reads port reports from an authenticated sync connection.
func (s *engineIRServer) syncSession(conn *net.TCPConn) {
	defer conn.Close()
	s.mu.Lock()
	s.syncSessions++
	s.mu.Unlock()
	s.writeStatus()
	defer func() {
		s.mu.Lock()
		s.syncSessions--
		if s.syncSessions <= 0 {
			s.syncSessions = 0
			s.syncPeerIP = ""
		}
		s.mu.Unlock()
		s.writeStatus()
		s.scheduleSyncExpiry()
	}()
	head := make([]byte, 1)
	var lastReport string
	var lastApply time.Time
	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.ReadFull(conn, head); err != nil {
			return
		}
		ports := make([]int, 0, int(head[0]))
		pair := make([]byte, 2)
		for i := 0; i < int(head[0]); i++ {
			if _, err := io.ReadFull(conn, pair); err != nil {
				return
			}
			ports = append(ports, int(binary.BigEndian.Uint16(pair)))
		}
		key := fmt.Sprint(ports)
		if key == lastReport && time.Since(lastApply) < time.Second {
			continue // coalesce report floods; unchanged sets are no-ops
		}
		lastReport = key
		lastApply = time.Now()
		s.applySyncReport(ports)
	}
}
