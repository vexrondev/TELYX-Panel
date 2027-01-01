package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testSecret = "test-secret-1234567890"

func TestPasswordHashAndValidate(t *testing.T) {
	h, err := hashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !validPasswordHash(h) {
		t.Fatal("fresh hash should be valid")
	}
	if !verifyPassword("correct horse battery", h) {
		t.Fatal("correct password rejected")
	}
	if verifyPassword("wrong password here", h) {
		t.Fatal("wrong password accepted")
	}
	if validPasswordHash("pbkdf2_sha256$999999999$AAAA$AAAA") {
		t.Fatal("absurd iteration count accepted")
	}
	// 12 Persian characters count as 12 characters, not 24 bytes.
	if err := validatePassword(strings.Repeat("ر", 12)); err != nil {
		t.Fatalf("12-rune password rejected: %v", err)
	}
	if err := validatePassword(strings.Repeat("ر", 6)); err == nil {
		t.Fatal("6-rune password accepted")
	}
}

func TestConfigValidate(t *testing.T) {
	h, _ := hashPassword("correct horse battery")
	good := &Config{Address: "127.0.0.1", Port: 8443, Username: "admin", PasswordHash: h, CertFile: "c", KeyFile: "k"}
	if err := good.validate(); err != nil {
		t.Fatalf("good config rejected: %v", err)
	}
	for _, bad := range []*Config{
		{Address: "127.0.0.1", Port: 0, Username: "admin", PasswordHash: h, CertFile: "c", KeyFile: "k"},
		{Address: "not a host!", Port: 8443, Username: "admin", PasswordHash: h, CertFile: "c", KeyFile: "k"},
		{Address: "127.0.0.1", Port: 8443, Username: "", PasswordHash: h, CertFile: "c", KeyFile: "k"},
		{Address: "127.0.0.1", Port: 8443, Username: "admin", PasswordHash: "", CertFile: "c", KeyFile: "k"},
	} {
		if err := bad.validate(); err == nil {
			t.Fatalf("bad config accepted: %+v", bad)
		}
	}
}

func TestValidateTunnel(t *testing.T) {
	used := map[int]string{8443: "the panel", 7000: "EU 1"}
	base := TunnelConfig{Role: "iran", Bridge: 7100, Sync: 7101, AutoSync: true, Ports: []int{443}, Secret: testSecret}
	out, err := validateTunnel("iran1", base, used)
	if err != nil {
		t.Fatalf("valid tunnel rejected: %v", err)
	}
	if len(out.Ports) != 1 || out.Ports[0] != 443 {
		t.Fatalf("manual ports not preserved under auto-sync: %v", out.Ports)
	}
	cases := []TunnelConfig{
		{Role: "iran", Bridge: 8443, Sync: 7101, AutoSync: true, Secret: testSecret},    // panel port
		{Role: "iran", Bridge: 7000, Sync: 7101, AutoSync: true, Secret: testSecret},    // used port
		{Role: "iran", Bridge: 7100, Sync: 7100, AutoSync: true, Secret: testSecret},    // bridge == sync
		{Role: "iran", Bridge: 7100, Sync: 7101, AutoSync: true, Secret: "short"},       // secret
		{Role: "iran", Bridge: 7100, Sync: 7101, AutoSync: false, Secret: testSecret},   // no ports
		{Role: "eu", IranIP: "999.1.1.1", Bridge: 7100, Sync: 7101, Secret: testSecret}, // bad IP
	}
	ids := []string{"iran1", "iran1", "iran1", "iran1", "iran1", "eu1"}
	for i, c := range cases {
		if _, err := validateTunnel(ids[i], c, used); err == nil {
			t.Fatalf("case %d accepted: %+v", i, c)
		}
	}
}

func TestProfileRoundTripAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	m := newManager(dir, func() int { return 8443 })
	cfg := TunnelConfig{Role: "iran", Bridge: 7100, Sync: 7101, AutoSync: true, Ports: []int{443, 80}, Secret: testSecret}
	if err := m.writeConfig("iran1", cfg); err != nil {
		t.Fatal(err)
	}
	got, err := m.readConfig("iran1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Secret != testSecret || len(got.Ports) != 2 {
		t.Fatalf("round trip lost data: %+v", got)
	}
	// Corrupt profile is listed with an error, not silently dropped.
	if err := os.WriteFile(filepath.Join(dir, "eu1.env"), []byte("ROLE=iran\nBRIDGE=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := m.List()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tun := range list {
		if tun.ID == "eu1" && tun.Error != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("corrupt profile not surfaced: %+v", list)
	}
}

func TestEngineAuth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type attempt struct{ secret, role string }
	attempts := []attempt{
		{testSecret, "bridge"},             // correct
		{"wrong-secret-1234567", "bridge"}, // wrong secret: ack must say so
		{testSecret, "sync"},               // proof for the wrong role
	}
	results := make(chan bool, len(attempts))
	go func() {
		for range attempts {
			c, err := ln.Accept()
			if err != nil {
				results <- false
				continue
			}
			ok, _ := engineAuthServer(c.(*net.TCPConn), testSecret, "bridge")
			results <- ok
			c.Close()
		}
	}()
	for i, a := range attempts {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		err = engineAuthClient(c.(*net.TCPConn), a.secret, a.role)
		ok := <-results
		if i == 0 && (err != nil || !ok) {
			t.Fatalf("correct secret/role rejected: err=%v ok=%v", err, ok)
		}
		if i > 0 {
			if ok {
				t.Fatalf("attempt %d accepted by server", i)
			}
			if err == nil || !strings.Contains(err.Error(), "secret mismatch") {
				t.Fatalf("attempt %d: client should report secret mismatch, got %v", i, err)
			}
		}
		c.Close()
	}
}

func TestSyncReportOpensAndClosesPorts(t *testing.T) {
	s := &engineIRServer{
		bridgePort: 17000, syncPort: 17001, excluded: map[int]bool{18443: true},
		listeners: map[int]net.Listener{}, manual: map[int]bool{}, synced: map[int]bool{},
	}
	// Find two free ports.
	free := func() int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		return ln.Addr().(*net.TCPAddr).Port
	}
	p1, p2 := free(), free()
	s.applySyncReport([]int{p1, p2, 17000, 18443})
	s.mu.Lock()
	_, has1 := s.listeners[p1]
	_, hasBridge := s.listeners[17000]
	_, hasPanel := s.listeners[18443]
	s.mu.Unlock()
	if !has1 || hasBridge || hasPanel {
		t.Fatalf("sync open wrong: p1=%v bridge=%v panel=%v", has1, hasBridge, hasPanel)
	}
	s.applySyncReport([]int{p1})
	s.mu.Lock()
	_, has2 := s.listeners[p2]
	s.mu.Unlock()
	if has2 {
		t.Fatal("stale synced port stayed open")
	}
	s.mu.Lock()
	s.synced = map[int]bool{}
	s.mu.Unlock()
	s.closePort(p1)
}

func TestGlobalGuardClearOnSuccess(t *testing.T) {
	var g globalGuard
	for i := 0; i < globalMaxFails; i++ {
		g.fail()
	}
	if ok, _ := g.allow(); ok {
		t.Fatal("guard should pause after repeated failures")
	}
	g.clear()
	if ok, _ := g.allow(); !ok {
		t.Fatal("guard should allow after clear")
	}
	_ = time.Now()
}

func TestResumeMigratedConsumesFile(t *testing.T) {
	dir := t.TempDir()
	profiles := filepath.Join(dir, "profiles")
	if err := os.MkdirAll(profiles, 0o700); err != nil {
		t.Fatal(err)
	}
	m := newManager(profiles, func() int { return 8443 })
	// No marker file: a no-op.
	m.ResumeMigrated(dir)
	// Invalid and unknown ids are ignored, and the marker is consumed so
	// the migration resume can never run twice.
	marker := filepath.Join(dir, ".migrated-running")
	if err := os.WriteFile(marker, []byte("bogus\niran9\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.ResumeMigrated(dir)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("migration marker should be removed after reading")
	}
}

func TestParseSSListeningPortsWildcardOnly(t *testing.T) {
	out := []byte("State Recv-Q Send-Q Local Address:Port Peer Address:Port\n" +
		"LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*\n" +
		"LISTEN 0 4096 [::]:8443 [::]:*\n" +
		"LISTEN 0 4096 *:8080 *:*\n" +
		"LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*\n" + // loopback: not forwarded
		"LISTEN 0 4096 192.168.1.5:9000 0.0.0.0:*\n" + // private bind: not forwarded
		"LISTEN 0 4096 [::1]:6379 [::]:*\n" + // IPv6 loopback
		"LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n" + // excluded
		"LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*\n") // duplicate
	got := parseSSListeningPorts(out, map[int]bool{22: true})
	want := []int{443, 8080, 8443}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("wildcard-only parse: got %v want %v", got, want)
	}
}

func TestReadJSONRejectsTrailingTokens(t *testing.T) {
	for _, body := range []string{`{"a":1} {"b":2}`, `{"a":1} garbage`, `{"a":1} 42`} {
		req := httptest.NewRequest("POST", "/", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		var dst struct {
			A int `json:"a"`
		}
		if readJSON(rec, req, &dst) {
			t.Fatalf("trailing tokens accepted: %q", body)
		}
	}
	req := httptest.NewRequest("POST", "/", strings.NewReader("{\"a\":1}\n"))
	req.Header.Set("Content-Type", "application/json")
	var dst struct {
		A int `json:"a"`
	}
	if !readJSON(httptest.NewRecorder(), req, &dst) || dst.A != 1 {
		t.Fatal("clean JSON rejected")
	}
}

func TestPasswordHashCaps(t *testing.T) {
	salt := base64.RawStdEncoding.EncodeToString(make([]byte, 16))
	key := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	bigSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 512))
	bigKey := base64.RawStdEncoding.EncodeToString(make([]byte, 512))
	for _, h := range []string{
		fmt.Sprintf("pbkdf2_sha256$%d$%s$%s", maxHashIterations+1, salt, key),
		fmt.Sprintf("pbkdf2_sha256$1000$%s$%s", bigSalt, key),
		fmt.Sprintf("pbkdf2_sha256$1000$%s$%s", salt, bigKey),
	} {
		if validPasswordHash(h) {
			t.Fatalf("oversized hash parameters accepted: %.40s...", h)
		}
		if verifyPassword("whatever-password", h) {
			t.Fatalf("oversized hash verified: %.40s...", h)
		}
	}
	// Port 80 is reserved for certificate renewal.
	h, _ := hashPassword("correct horse battery")
	cfg := &Config{Address: "127.0.0.1", Port: 80, Username: "admin", PasswordHash: h, CertFile: "c", KeyFile: "k"}
	if err := cfg.validate(); err == nil {
		t.Fatal("config port 80 accepted")
	}
}

func TestTailFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	var b strings.Builder
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&b, "line-%04d\n", i)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	data, truncated, err := tailFile(path, 100)
	if err != nil || !truncated || len(data) > 100 {
		t.Fatalf("tail: len=%d truncated=%v err=%v", len(data), truncated, err)
	}
	if !strings.HasSuffix(string(data), "line-0999\n") {
		t.Fatalf("tail missing last line: %q", data)
	}
	data, truncated, err = tailFile(path, 1<<20)
	if err != nil || truncated || len(data) != b.Len() {
		t.Fatalf("full read: len=%d truncated=%v err=%v", len(data), truncated, err)
	}
}

// fastHash builds a valid-format hash with 1 iteration for handler tests.
func fastHash(password string) string {
	salt := []byte("0123456789abcdef")
	key := pbkdf2SHA256([]byte(password), salt, 1, 32)
	return fmt.Sprintf("pbkdf2_sha256$1$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
}

func TestLoginRechecksLockoutAfterQueue(t *testing.T) {
	s := &server{
		cfg:       &Config{Username: "admin", PasswordHash: fastHash("correct horse battery")},
		sessions:  map[string]*session{},
		fails:     map[string]*failRecord{},
		verifySem: make(chan struct{}, 1),
	}
	s.verifySem <- struct{}{} // occupy the only hashing slot
	req := httptest.NewRequest("POST", "/api/login",
		strings.NewReader(`{"username":"admin","password":"correct horse battery"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.7:1234"
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s.handleLogin(rec, req); close(done) }()
	time.Sleep(150 * time.Millisecond) // request is queued on the semaphore
	// Lockout engages while the (correct-password) attempt waits.
	s.mu.Lock()
	s.fails["203.0.113.7"] = &failRecord{lockedUntil: time.Now().Add(time.Minute)}
	s.mu.Unlock()
	<-s.verifySem // free the slot
	<-done
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("queued attempt bypassed lockout: status %d", rec.Code)
	}
	if len(s.sessions) != 0 {
		t.Fatal("session created despite lockout")
	}
}

func TestAccountWrongCurrentPasswordAccounting(t *testing.T) {
	s := &server{
		cfg:       &Config{Username: "admin", PasswordHash: fastHash("correct horse battery")},
		sessions:  map[string]*session{},
		fails:     map[string]*failRecord{},
		verifySem: make(chan struct{}, 4),
	}
	for i := 0; i < maxFailures; i++ {
		req := httptest.NewRequest("POST", "/api/account",
			strings.NewReader(`{"current":"wrong password here","username":"admin"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.8:1234"
		rec := httptest.NewRecorder()
		s.handleAccount(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status %d", i, rec.Code)
		}
	}
	if !s.locked("203.0.113.8") {
		t.Fatal("repeated wrong current password did not lock the address")
	}
}

func TestMarkerKeptOnFailedStartAndDeleteFailure(t *testing.T) {
	dir := t.TempDir()
	m := newManager(dir, func() int { return 8443 })
	// Corrupt profile: Start fails, stopped marker must survive.
	if err := os.WriteFile(filepath.Join(dir, "iran1.env"), []byte("ROLE=iran\nBRIDGE=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.stopMarker("iran1"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Start("iran1"); err == nil {
		t.Fatal("corrupt tunnel started")
	}
	if !m.stoppedByUser("iran1") {
		t.Fatal("stopped marker removed after failed start")
	}
	// Delete failure (profile is a non-empty directory): marker restored.
	envDir := filepath.Join(dir, "iran2.env")
	if err := os.MkdirAll(envDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(envDir, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.stopMarker("iran2"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete("iran2"); err == nil {
		t.Fatal("delete of non-empty profile dir succeeded")
	}
	if !m.stoppedByUser("iran2") {
		t.Fatal("stopped marker not restored after failed delete")
	}
}

func TestResumeMigratedKeepsFailuresBounded(t *testing.T) {
	dir := t.TempDir()
	profiles := filepath.Join(dir, "profiles")
	if err := os.MkdirAll(profiles, 0o700); err != nil {
		t.Fatal(err)
	}
	m := newManager(profiles, func() int { return 8443 })
	// Exists but corrupt: Start always fails.
	if err := os.WriteFile(filepath.Join(profiles, "iran3.env"), []byte("ROLE=iran\nBRIDGE=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, ".migrated-running")
	if err := os.WriteFile(marker, []byte("iran3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.ResumeMigrated(dir)
	data, err := os.ReadFile(marker)
	if err != nil || !strings.Contains(string(data), "iran3") {
		t.Fatalf("failed migration id not kept for retry: %q err=%v", data, err)
	}
	for i := 0; i < 10; i++ {
		m.ResumeMigrated(dir)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("migration marker not dropped after bounded attempts")
	}
}

func TestCorruptProfileReservesPortsAndManualCap(t *testing.T) {
	dir := t.TempDir()
	m := newManager(dir, func() int { return 8443 })
	// BRIDGE parseable, SYNC corrupt, one manual port parseable.
	profile := "ROLE=iran\nBRIDGE=7100\nSYNC=x\nAUTO_SYNC=false\nPORTS=443,bad,8444\nSECRET=" + testSecret + "\n"
	if err := os.WriteFile(filepath.Join(dir, "iran1.env"), []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	used := m.usedPorts("iran2")
	for _, p := range []int{7100, 443, 8444} {
		if _, ok := used[p]; !ok {
			t.Fatalf("corrupt profile port %d not reserved: %v", p, used)
		}
	}
	ports := make([]int, maxManualPorts+1)
	for i := range ports {
		ports[i] = 10000 + i
	}
	in := TunnelConfig{Role: "iran", Bridge: 7100, Sync: 7101, AutoSync: false, Ports: ports, Secret: testSecret}
	if _, err := validateTunnel("iran1", in, map[int]string{}); err == nil {
		t.Fatal("manual port list above cap accepted")
	}
}

func TestRunCombinedCapsOutputAndKillsGroup(t *testing.T) {
	out, err := runCombined(10*time.Second, "sh", "-c", "printf '%300000s' x")
	if err != nil {
		t.Fatal(err)
	}
	if len(out) > maxCommandOutput {
		t.Fatalf("command output not capped: %d bytes", len(out))
	}
	start := time.Now()
	_, err = runCombined(200*time.Millisecond, "sh", "-c", "sleep 30 & wait")
	if err == nil {
		t.Fatal("timed-out command reported success")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("process group not killed on timeout: %v", time.Since(start))
	}
}

func TestHealthcheckMissingEnabledRejected(t *testing.T) {
	s := &server{cfg: &Config{Healthcheck: Healthcheck{Enabled: true, Interval: 1}}}
	req := httptest.NewRequest("POST", "/api/healthcheck", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleHealthcheck(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing enabled accepted: status %d", rec.Code)
	}
	if !s.cfg.Healthcheck.Enabled {
		t.Fatal("healthcheck silently disabled by missing field")
	}
}

// Three EU servers reporting the same public port to one Iran server: the
// first tunnel owns it, the others record a named conflict, and when the
// owner releases it the next tunnel takes it over. One tunnel must never
// close another tunnel's port.
func TestMultiTunnelSamePublicPortOwnership(t *testing.T) {
	dir := t.TempDir()
	mk := func(id string, bridge int) *engineIRServer {
		return &engineIRServer{
			id: id, bridgePort: bridge, syncPort: bridge + 1, excluded: map[int]bool{},
			listeners: map[int]net.Listener{}, manual: map[int]bool{}, synced: map[int]bool{},
			conflicts: map[int]string{}, registry: newPortRegistry(dir, id),
			pool: make(chan *net.TCPConn, 4),
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pub := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	a, b, c := mk("iran1", 17000), mk("iran2", 17010), mk("iran3", 17020)
	a.applySyncReport([]int{pub})
	b.applySyncReport([]int{pub})
	c.applySyncReport([]int{pub})
	if _, ok := a.listeners[pub]; !ok {
		t.Fatal("first tunnel should own the shared public port")
	}
	for _, s := range []*engineIRServer{b, c} {
		if _, ok := s.listeners[pub]; ok {
			t.Fatalf("%s must not also bind the shared port", s.id)
		}
		if owner := s.conflicts[pub]; owner != "iran1" {
			t.Fatalf("%s conflict owner = %q, want iran1", s.id, owner)
		}
	}
	// b dropping the port must not close a's listener.
	b.applySyncReport([]int{})
	if _, ok := a.listeners[pub]; !ok {
		t.Fatal("one tunnel closed another tunnel's public port")
	}
	// Owner stops reporting: port closes, ownership released, c takes over
	// on its next report and its conflict clears.
	a.applySyncReport([]int{})
	if _, ok := a.listeners[pub]; ok {
		t.Fatal("owner kept the port after it stopped being reported")
	}
	c.applySyncReport([]int{pub})
	if _, ok := c.listeners[pub]; !ok {
		t.Fatal("third tunnel did not take over the released port")
	}
	if _, bad := c.conflicts[pub]; bad {
		t.Fatal("conflict not cleared after takeover")
	}
	c.applySyncReport([]int{})
}

func TestRegistryPrunesDeadOwner(t *testing.T) {
	dir := t.TempDir()
	dead := newPortRegistry(dir, "iran9")
	// Claim as a process that does not exist by writing the entry directly.
	dead.withLock(func(entries map[string]registryEntry) bool {
		entries["18443"] = registryEntry{Tunnel: "iran9", PID: 999999, Kind: "public"}
		return true
	})
	mine := newPortRegistry(dir, "iran1")
	if owner, ok := mine.claim(18443, "public"); !ok {
		t.Fatalf("dead owner's claim not pruned (owner=%s)", owner)
	}
	other := newPortRegistry(dir, "iran2")
	if owner, ok := other.claim(18443, "public"); ok || owner != "iran1" {
		t.Fatalf("live owner not respected: owner=%s ok=%v", owner, ok)
	}
	mine.release(18443)
	if _, ok := other.claim(18443, "public"); !ok {
		t.Fatal("claim after release failed")
	}
	other.release(18443)
}

func TestAutoPoolCappedForMultiTunnel(t *testing.T) {
	t.Setenv("HAKHAMANEH_POOL", "")
	for _, role := range []string{"eu", "ir"} {
		if p := engineAutoPool(role); p < 32 || p > 128 {
			t.Fatalf("auto pool for %s = %d, want 32..128", role, p)
		}
	}
}

func TestRuntimeStatusRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HAKHAMANEH_RUN_DIR", dir)
	s := &engineIRServer{
		id: "iran2", bridgePort: 17010, syncPort: 17011, excluded: map[int]bool{},
		listeners: map[int]net.Listener{}, manual: map[int]bool{}, synced: map[int]bool{},
		conflicts: map[int]string{443: "iran1"}, syncSessions: 1,
		pool: make(chan *net.TCPConn, 4),
	}
	s.writeStatus()
	rt := readRuntime("iran2")
	if rt == nil || !rt.PeerConnected || len(rt.Conflicts) != 1 || rt.Conflicts[0].Owner != "iran1" {
		t.Fatalf("runtime round trip wrong: %+v", rt)
	}
	if readRuntime("iran3") != nil {
		t.Fatal("missing status file should read as nil")
	}
}

// A clean connect-and-close (the EU panel's status probe) must not count
// as an auth failure, or the EU server locks itself out of its own tunnel.
func TestProbeDoesNotCountAsAuthFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan [2]bool, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- [2]bool{}
			return
		}
		ok, counted := engineAuthServer(c.(*net.TCPConn), testSecret, "bridge")
		done <- [2]bool{ok, counted}
		c.Close()
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close() // probe: connect and close without sending a proof
	r := <-done
	if r[0] || r[1] {
		t.Fatalf("probe: ok=%v counted=%v, want false/false", r[0], r[1])
	}
}

func TestPort80ReservedForCertificates(t *testing.T) {
	base := TunnelConfig{Role: "iran", Bridge: 7000, Sync: 7001, AutoSync: false,
		Ports: []int{80}, Secret: testSecret}
	if _, err := validateTunnel("iran1", base, map[int]string{}); err == nil {
		t.Fatal("manual port 80 accepted")
	}
	base.Ports = []int{8443}
	base.Bridge = 80
	if _, err := validateTunnel("iran1", base, map[int]string{}); err == nil {
		t.Fatal("bridge port 80 accepted")
	}
	s := &engineIRServer{
		bridgePort: 17020, syncPort: 17021, excluded: map[int]bool{80: true},
		listeners: map[int]net.Listener{}, manual: map[int]bool{}, synced: map[int]bool{},
		conflicts: map[int]string{},
	}
	if s.openPort(80) {
		t.Fatal("engine opened public port 80")
	}
}

func TestRegistryCorruptFileAndPIDReuse(t *testing.T) {
	dir := t.TempDir()
	mine := newPortRegistry(dir, "iran1")
	if _, ok := mine.claim(18444, "public"); !ok {
		t.Fatal("initial claim failed")
	}
	// Corrupt the registry: the next claim must rename it aside, not
	// silently overwrite live claims without a trace.
	if err := os.WriteFile(dir+"/ports.json", []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := newPortRegistry(dir, "iran2")
	if _, ok := other.claim(18445, "public"); !ok {
		t.Fatal("claim after corruption failed")
	}
	matches, _ := filepath.Glob(dir + "/ports.json.corrupt.*")
	if len(matches) != 1 {
		t.Fatalf("corrupt registry not kept aside: %v", matches)
	}
	// PID reuse: an entry naming a live PID with a different start time
	// is a dead owner's claim and must be pruned.
	entries := map[string]registryEntry{
		"18446": {Tunnel: "iran9", PID: os.Getpid(), Kind: "public", Start: procStart(os.Getpid()) + 99999},
	}
	data, _ := json.Marshal(entries)
	if err := os.WriteFile(dir+"/ports.json", data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := other.claim(18446, "public"); !ok {
		t.Fatal("reused-PID claim not pruned")
	}
}

func TestParseIRPeersWithoutRTT(t *testing.T) {
	out := "tcp ESTAB 0 0 127.0.0.1:7000 203.0.113.5:51000\n" +
		"\t cubic wscale:7,7 rto:204 mss:1448\n" +
		"tcp ESTAB 0 0 127.0.0.1:7200 203.0.113.6:51001\n" +
		"\t cubic rtt:46.2/1.5 mss:1448\n" +
		"tcp ESTAB 0 0 127.0.0.1:9999 203.0.113.7:51002\n" +
		"\t cubic rtt:9.0/1.0\n"
	got := parseIRPeers(out, map[int]string{7000: "iran1", 7200: "iran2"})
	if len(got) != 2 {
		t.Fatalf("want 2 peers, got %+v", got)
	}
	if got[0].TunnelID != "iran1" || !got[0].Up || got[0].LatencyMS != nil || got[0].Address != "203.0.113.5" {
		t.Fatalf("peer without rtt must still be reported up with no latency: %+v", got[0])
	}
	if got[1].TunnelID != "iran2" || got[1].LatencyMS == nil || *got[1].LatencyMS != 46 {
		t.Fatalf("peer with rtt must carry latency: %+v", got[1])
	}
}
