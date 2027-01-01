package main

// Random Tunnel: a separate core with twelve transport paths and a scoring
// router. It shares nothing with the bridge/sync engine except the public
// port ownership registry, so the two cores cannot silently collide.

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxRandomTunnels = 20

var randomIDRe = regexp.MustCompile(`^r([1-9]|1[0-9]|20)$`)

type RandomConfig struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Role        string `json:"role"` // iran | eu
	Peer        string `json:"peer"` // foreign address (iran role)
	BasePort    int    `json:"base_port"`
	Secret      string `json:"secret"`
	ManualPorts []int  `json:"manual_ports"`
	AutoSync    bool   `json:"auto_sync"`
}

type RandomPathStatus struct {
	Name   string  `json:"name"`
	State  string  `json:"state"` // testing|up|down|active|standby
	PingMS float64 `json:"ping_ms"`
	Score  float64 `json:"score"`
	Error  string  `json:"error"`
}

type RandomRuntime struct {
	State         string             `json:"state"` // probing|connected|failover|backoff|listening|stopped
	Active        string             `json:"active"`
	PeerConnected bool               `json:"peer_connected"`
	PublicPorts   []int              `json:"public_ports"`
	Conflicts     []PortConflict     `json:"conflicts"`
	Paths         []RandomPathStatus `json:"paths"`
	UpdatedAt     int64              `json:"updated_at"`
}

type RandomTunnel struct {
	RandomConfig
	PairingCode string         `json:"pairing_code"`
	Running     bool           `json:"running"`
	Runtime     *RandomRuntime `json:"runtime,omitempty"`
	Error       string         `json:"error,omitempty"`
}

// --- pairing code: HTR1.<base64url JSON {v,host,port,secret,name}> ---

type pairingPayload struct {
	V      int    `json:"v"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Secret string `json:"secret"`
	Name   string `json:"name"`
}

func encodePairingCode(cfg RandomConfig) string {
	data, _ := json.Marshal(pairingPayload{V: 1, Host: cfg.Peer, Port: cfg.BasePort, Secret: cfg.Secret, Name: cfg.Name})
	return "HTR1." + base64.RawURLEncoding.EncodeToString(data)
}

func decodePairingCode(code string) (pairingPayload, error) {
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, "HTR1.") {
		return pairingPayload{}, errors.New("pairing code must start with HTR1.")
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, "HTR1."))
	if err != nil {
		return pairingPayload{}, errors.New("pairing code is damaged")
	}
	var p pairingPayload
	if err := json.Unmarshal(data, &p); err != nil || p.V != 1 {
		return pairingPayload{}, errors.New("pairing code is damaged")
	}
	if p.Port < 1 || p.Port+len(randomTransports)-1 > 65535 || !secretRe.MatchString(p.Secret) {
		return pairingPayload{}, errors.New("pairing code has an invalid port or secret")
	}
	return p, nil
}

// --- manager ---

type RandomManager struct {
	dir       string
	tunnels   *Manager
	panelPort func() int
	mu        sync.Mutex
	started   map[string]time.Time
	failures  map[string]int
	nextRetry map[string]time.Time
}

func newRandomManager(profilesDir string, tunnels *Manager, panelPort func() int) *RandomManager {
	dir := filepath.Join(filepath.Dir(profilesDir), "random")
	if filepath.Base(profilesDir) != "profiles" {
		dir = profilesDir + "-random"
	}
	return &RandomManager{dir: dir, tunnels: tunnels, panelPort: panelPort,
		started: map[string]time.Time{}, failures: map[string]int{}, nextRetry: map[string]time.Time{}}
}

func randomSessionName(id string) string { return "hrandom_" + id }

func (m *RandomManager) path(id string) string { return filepath.Join(m.dir, id+".json") }
func (m *RandomManager) exists(id string) bool {
	_, err := os.Stat(m.path(id))
	return err == nil
}
func (m *RandomManager) stopMarker(id string) string { return filepath.Join(m.dir, id+".stopped") }
func (m *RandomManager) logPath(id string) string {
	return filepath.Join(engineRunDir(), "random-"+id+".log")
}

func (m *RandomManager) read(id string) (RandomConfig, error) {
	data, err := os.ReadFile(m.path(id))
	if err != nil {
		return RandomConfig{}, err
	}
	var cfg RandomConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return RandomConfig{}, fmt.Errorf("random tunnel %s settings are damaged", id)
	}
	cfg.ID = id
	if cfg.ManualPorts == nil {
		cfg.ManualPorts = []int{}
	}
	return cfg, nil
}

func (m *RandomManager) all() []RandomConfig {
	var out []RandomConfig
	for i := 1; i <= maxRandomTunnels; i++ {
		id := fmt.Sprintf("r%d", i)
		if cfg, err := m.read(id); err == nil {
			out = append(out, cfg)
		}
	}
	return out
}

// usedRandomPorts maps ports reserved by random tunnels (base ranges and
// manual ports) to a display label.
func (m *RandomManager) usedRandomPorts(except string) map[int]string {
	used := map[int]string{}
	for _, cfg := range m.all() {
		if cfg.ID == except {
			continue
		}
		label := "Random Tunnel " + cfg.Name
		for i := 0; i < len(randomTransports); i++ {
			used[cfg.BasePort+i] = label
		}
		for _, p := range cfg.ManualPorts {
			used[p] = label
		}
	}
	return used
}

func (m *RandomManager) validate(in RandomConfig, except string) (RandomConfig, error) {
	out := in
	out.Name = strings.TrimSpace(in.Name)
	if out.Name == "" || len([]rune(out.Name)) > 48 {
		return out, apiErr(400, "Give the random tunnel a name (up to 48 characters).")
	}
	if out.Role != "iran" && out.Role != "eu" {
		return out, apiErr(400, "Choose the server role: Iran or foreign.")
	}
	if out.Role == "iran" {
		host := strings.TrimSpace(in.Peer)
		if ip := net.ParseIP(host); ip != nil {
			if ip.To4() == nil {
				return out, apiErr(400, "Enter the foreign server IPv4 address or domain.")
			}
			host = ip.To4().String()
		} else if !hostnameRe.MatchString(strings.ToLower(host)) {
			return out, apiErr(400, "Enter the foreign server IPv4 address or domain.")
		}
		out.Peer = host
	} else {
		out.Peer = strings.TrimSpace(in.Peer)
	}
	if out.BasePort < 1 || out.BasePort+len(randomTransports)-1 > 65535 {
		return out, apiErr(400, fmt.Sprintf("Base port must leave room for %d ports (base to base+%d, within 1-65535).", len(randomTransports), len(randomTransports)-1))
	}
	if !secretRe.MatchString(strings.TrimSpace(in.Secret)) {
		return out, apiErr(400, "Set a tunnel secret of 16 to 128 characters (letters, digits and . _ ~ + / = : -). Use the same secret on both servers, or paste the pairing code.")
	}
	out.Secret = strings.TrimSpace(in.Secret)

	used := m.usedRandomPorts(except)
	if m.tunnels != nil {
		for p, label := range m.tunnels.usedPorts("") {
			// usedPorts also reports Random Tunnel ports via extraUsed;
			// those are already in used with the right except handling.
			if strings.HasPrefix(label, "Random Tunnel ") {
				continue
			}
			if _, taken := used[p]; !taken {
				used[p] = label
			}
		}
	}
	if m.panelPort != nil && m.panelPort() > 0 {
		used[m.panelPort()] = "the panel"
	}
	for i := 0; i < len(randomTransports); i++ {
		p := out.BasePort + i
		if p == 80 {
			return out, apiErr(400, fmt.Sprintf("Port 80 is reserved for certificate issuance and renewal. Choose a base port whose %d-port range avoids 80.", len(randomTransports)))
		}
		if label, taken := used[p]; taken {
			return out, apiErr(400, fmt.Sprintf("Port %d (%s path) is already used by %s. Choose another base port.", p, randomTransportNameAtOffset(i), label))
		}
	}
	if len(in.ManualPorts) > maxManualPorts {
		return out, apiErr(400, fmt.Sprintf("Too many manual ports (maximum %d).", maxManualPorts))
	}
	seen := map[int]bool{}
	out.ManualPorts = []int{}
	for _, p := range in.ManualPorts {
		if p < 1 || p > 65535 {
			return out, apiErr(400, fmt.Sprintf("Port %d is out of range (1-65535).", p))
		}
		if p == 80 {
			return out, apiErr(400, "Port 80 is reserved for certificate issuance and renewal.")
		}
		if p >= out.BasePort && p <= out.BasePort+len(randomTransports)-1 {
			return out, apiErr(400, fmt.Sprintf("Manual port %d conflicts with this tunnel's own path ports (%d-%d).", p, out.BasePort, out.BasePort+len(randomTransports)-1))
		}
		if label, taken := used[p]; taken {
			return out, apiErr(400, fmt.Sprintf("Port %d is already used by %s.", p, label))
		}
		if !seen[p] {
			seen[p] = true
			out.ManualPorts = append(out.ManualPorts, p)
		}
	}
	sort.Ints(out.ManualPorts)
	if out.Role == "iran" && !out.AutoSync && len(out.ManualPorts) == 0 {
		return out, apiErr(400, "Enable auto-sync or enter at least one manual port to forward.")
	}
	return out, nil
}

func (m *RandomManager) List() []RandomTunnel {
	running := runningSessions()
	list := []RandomTunnel{}
	for i := 1; i <= maxRandomTunnels; i++ {
		id := fmt.Sprintf("r%d", i)
		cfg, err := m.read(id)
		if os.IsNotExist(err) {
			continue
		}
		t := RandomTunnel{RandomConfig: cfg, Running: running[randomSessionName(id)]}
		if err != nil {
			t.Error = "This random tunnel's saved settings are damaged. Edit it to repair them, or delete it."
		} else {
			t.PairingCode = encodePairingCode(cfg)
		}
		if t.Running {
			t.Runtime = readRandomRuntime(id)
		}
		list = append(list, t)
	}
	return list
}

func readRandomRuntime(id string) *RandomRuntime {
	data, err := os.ReadFile(filepath.Join(engineRunDir(), "random-"+id+".status.json"))
	if err != nil {
		return nil
	}
	var rt RandomRuntime
	if err := json.Unmarshal(data, &rt); err != nil {
		return nil
	}
	if rt.UpdatedAt == 0 || time.Since(time.Unix(rt.UpdatedAt, 0)) > 30*time.Second {
		return nil
	}
	if rt.PublicPorts == nil {
		rt.PublicPorts = []int{}
	}
	if rt.Conflicts == nil {
		rt.Conflicts = []PortConflict{}
	}
	if rt.Paths == nil {
		rt.Paths = []RandomPathStatus{}
	}
	return &rt
}

type randomSaveRequest struct {
	RandomConfig
	PairingCode string `json:"pairing_code"`
}

func (m *RandomManager) Create(in randomSaveRequest) (RandomTunnel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, err := m.prepare(in, "")
	if err != nil {
		return RandomTunnel{}, err
	}
	for i := 1; i <= maxRandomTunnels; i++ {
		id := fmt.Sprintf("r%d", i)
		if !m.exists(id) {
			cfg.ID = id
			if err := m.write(cfg); err != nil {
				return RandomTunnel{}, err
			}
			return RandomTunnel{RandomConfig: cfg, PairingCode: encodePairingCode(cfg)}, nil
		}
	}
	return RandomTunnel{}, apiErr(400, fmt.Sprintf("At most %d random tunnels can be configured.", maxRandomTunnels))
}

func (m *RandomManager) prepare(in randomSaveRequest, except string) (RandomConfig, error) {
	cfg := in.RandomConfig
	if strings.TrimSpace(in.PairingCode) != "" {
		p, err := decodePairingCode(in.PairingCode)
		if err != nil {
			return cfg, apiErr(400, "Invalid pairing code: "+err.Error()+".")
		}
		if cfg.Secret == "" {
			cfg.Secret = p.Secret
		}
		if cfg.BasePort == 0 {
			cfg.BasePort = p.Port
		}
		if cfg.Role == "iran" && cfg.Peer == "" {
			cfg.Peer = p.Host
		}
		if cfg.Name == "" {
			cfg.Name = p.Name
		}
	}
	return m.validate(cfg, except)
}

func (m *RandomManager) write(cfg RandomConfig) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(m.path(cfg.ID), append(data, '\n'))
}

func (m *RandomManager) Save(id string, in randomSaveRequest) (RandomTunnel, error) {
	if !randomIDRe.MatchString(id) || !m.exists(id) {
		return RandomTunnel{}, apiErr(404, "Random tunnel not found.")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, err := m.prepare(in, id)
	if err != nil {
		return RandomTunnel{}, err
	}
	cfg.ID = id
	if err := m.write(cfg); err != nil {
		return RandomTunnel{}, err
	}
	if runningSessions()[randomSessionName(id)] {
		if err := m.restartLocked(id); err != nil {
			return RandomTunnel{}, apiErr(500, "Settings saved, but the random tunnel could not be restarted: "+err.Error())
		}
		_ = os.Remove(m.stopMarker(id))
	}
	return RandomTunnel{RandomConfig: cfg, PairingCode: encodePairingCode(cfg),
		Running: runningSessions()[randomSessionName(id)]}, nil
}

func stopRandomSessionVerified(id string) bool {
	name := randomSessionName(id)
	sessions, err := runningSessionsErr(2 * time.Second)
	if err != nil {
		return false
	}
	if !sessions[name] {
		return true
	}
	_, _ = runCmd(3*time.Second, "screen", "-S", name, "-X", "quit")
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		sessions, err = runningSessionsErr(2 * time.Second)
		if err == nil && !sessions[name] {
			return true
		}
	}
	return false
}

func (m *RandomManager) Start(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.failures, id)
	delete(m.nextRetry, id)
	if runningSessions()[randomSessionName(id)] {
		_ = os.Remove(m.stopMarker(id))
		return nil // already running: Start is idempotent, Restart restarts
	}
	if err := m.startLocked(id); err != nil {
		return err
	}
	_ = os.Remove(m.stopMarker(id))
	return nil
}

func (m *RandomManager) Stop(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.exists(id) {
		return apiErr(404, "Random tunnel not found.")
	}
	if !stopRandomSessionVerified(id) {
		return apiErr(500, "The random tunnel session could not be stopped. Check the logs and try again.")
	}
	delete(m.started, id)
	if err := os.MkdirAll(m.dir, 0o700); err == nil {
		_ = os.WriteFile(m.stopMarker(id), nil, 0o600)
	}
	if reg := newPortRegistry(engineRunDir(), "random-"+id); reg != nil {
		reg.releaseAll()
	}
	return nil
}

func (m *RandomManager) Restart(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.failures, id)
	delete(m.nextRetry, id)
	if err := m.restartLocked(id); err != nil {
		return err
	}
	_ = os.Remove(m.stopMarker(id))
	return nil
}

func (m *RandomManager) restartLocked(id string) error {
	if !m.exists(id) {
		return apiErr(404, "Random tunnel not found.")
	}
	if !stopRandomSessionVerified(id) {
		return apiErr(500, "The previous random tunnel session could not be stopped.")
	}
	return m.startLocked(id)
}

func (m *RandomManager) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.exists(id) {
		return apiErr(404, "Random tunnel not found.")
	}
	if !stopRandomSessionVerified(id) {
		return apiErr(500, "The random tunnel session could not be stopped, so it was not deleted.")
	}
	if err := os.Remove(m.path(id)); err != nil {
		return err
	}
	delete(m.started, id)
	delete(m.failures, id)
	delete(m.nextRetry, id)
	_ = os.Remove(m.stopMarker(id))
	_ = os.Remove(m.logPath(id))
	_ = os.Remove(filepath.Join(engineRunDir(), "random-"+id+".status.json"))
	if reg := newPortRegistry(engineRunDir(), "random-"+id); reg != nil {
		reg.releaseAll()
	}
	return nil
}

func (m *RandomManager) Logs(id string) (string, error) {
	if !m.exists(id) {
		return "", apiErr(404, "Random tunnel not found.")
	}
	data, truncated, err := tailFile(m.logPath(id), logTailBytes)
	if err != nil || len(data) == 0 {
		if runningSessions()[randomSessionName(id)] {
			return "No output yet.", nil
		}
		return "This random tunnel is stopped. Start it to see live output.", nil
	}
	text := strings.TrimRight(string(data), "\n")
	if truncated {
		if i := strings.Index(text, "\n"); i >= 0 {
			text = text[i+1:]
		}
	}
	lines := strings.Split(text, "\n")
	if len(lines) > 300 {
		lines = lines[len(lines)-300:]
	}
	return strings.Join(lines, "\n"), nil
}

// Maintain auto-reconnects random tunnels that died (same watchdog rules).
func (m *RandomManager) Maintain(autoReconnect bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	running := runningSessions()
	for _, cfg := range m.all() {
		id := cfg.ID
		if info, err := os.Stat(m.logPath(id)); err == nil && info.Size() > maxLogBytes {
			_ = os.Truncate(m.logPath(id), 0)
		}
		if running[randomSessionName(id)] || !autoReconnect {
			continue
		}
		if _, err := os.Stat(m.stopMarker(id)); err == nil {
			continue
		}
		if until, ok := m.nextRetry[id]; ok && time.Now().Before(until) {
			continue
		}
		if err := m.startLocked(id); err != nil {
			m.failures[id]++
			backoff := 20 * time.Second << min(m.failures[id]-1, 4)
			m.nextRetry[id] = time.Now().Add(backoff)
			log.Printf("random reconnect %s failed (attempt %d): %v", id, m.failures[id], err)
			continue
		}
		delete(m.failures, id)
		delete(m.nextRetry, id)
		log.Printf("random tunnel %s reconnected", id)
	}
}

func (m *RandomManager) startLocked(id string) error {
	cfg, err := m.read(id)
	if os.IsNotExist(err) {
		return apiErr(404, "Random tunnel not found.")
	}
	if err != nil {
		return apiErr(400, "This random tunnel's saved settings are damaged. Edit it to repair them.")
	}
	if _, err := m.validate(cfg, id); err != nil {
		return err
	}
	if _, err := exec.LookPath("screen"); err != nil {
		return apiErr(500, "screen is not installed (apt install screen).")
	}
	self, err := os.Executable()
	if err != nil || strings.HasSuffix(self, " (deleted)") {
		return apiErr(500, "The panel program was replaced. Restart the panel service, then start the tunnel.")
	}
	if err := os.MkdirAll(engineRunDir(), 0o700); err != nil {
		return err
	}
	if !stopRandomSessionVerified(id) {
		return apiErr(500, "The previous random tunnel session could not be stopped.")
	}
	// Excluded ports for foreign-side discovery: panel + normal tunnels +
	// other random tunnels' ranges/manual ports + own range.
	excluded := map[int]bool{}
	for p := range m.usedRandomPorts(id) {
		excluded[p] = true
	}
	if m.tunnels != nil {
		for p := range m.tunnels.usedPorts("") {
			excluded[p] = true
		}
	}
	for i := 0; i < len(randomTransports); i++ {
		excluded[cfg.BasePort+i] = true
	}
	for _, p := range cfg.ManualPorts {
		excluded[p] = true
	}
	var excl []int
	for p := range excluded {
		excl = append(excl, p)
	}
	sort.Ints(excl)

	cfgJSON, _ := json.Marshal(cfg)
	inFile := filepath.Join(engineRunDir(), "random-"+id+".in")
	if err := os.WriteFile(inFile, append(cfgJSON, '\n'), 0o600); err != nil {
		return err
	}
	logFile := m.logPath(id)
	if err := os.WriteFile(logFile, nil, 0o600); err != nil {
		os.Remove(inFile)
		return err
	}
	script := fmt.Sprintf(
		"ulimit -Hn %[1]s >/dev/null 2>&1 || true; ulimit -Sn %[1]s >/dev/null 2>&1 || true; HAKHAMANEH_EXCLUDE_PORTS=%[4]s %[2]s random-engine < %[3]s >> %[5]s 2>&1; rm -f %[3]s",
		ulimitNOFILE, shellQuote(self), shellQuote(inFile), shellQuote(joinInts(excl)), shellQuote(logFile))
	out, err := runCmd(15*time.Second, "screen", "-dmS", randomSessionName(id), "bash", "-lc", script)
	if err != nil {
		os.Remove(inFile)
		return fmt.Errorf("could not start random tunnel %s: %s", id, strings.TrimSpace(string(out)))
	}
	time.Sleep(900 * time.Millisecond)
	if !runningSessions()[randomSessionName(id)] {
		tail := ""
		if data, rerr := readTail(logFile, 8192); rerr == nil {
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) > 0 {
				tail = lines[len(lines)-1]
			}
		}
		if tail != "" {
			return apiErr(500, "The random tunnel stopped right after starting: "+tail)
		}
		return apiErr(500, "The random tunnel stopped right after starting. Open its logs for details.")
	}
	m.started[id] = time.Now()
	return nil
}

// ---------------------------------------------------------------------------
// Engine (runs in its own screen session as `random-engine`)
// ---------------------------------------------------------------------------

func runRandomEngine(in io.Reader) error {
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return errors.New("random tunnel configuration missing")
	}
	var cfg RandomConfig
	if err := json.Unmarshal([]byte(line), &cfg); err != nil {
		return fmt.Errorf("random tunnel configuration invalid: %w", err)
	}
	if cfg.Role == "eu" {
		return runRandomForeign(cfg)
	}
	return runRandomIran(cfg)
}

func writeRandomStatus(id string, rt RandomRuntime) {
	rt.UpdatedAt = time.Now().Unix()
	if rt.PublicPorts == nil {
		rt.PublicPorts = []int{}
	}
	if rt.Conflicts == nil {
		rt.Conflicts = []PortConflict{}
	}
	data, err := json.Marshal(rt)
	if err != nil {
		return
	}
	dir := engineRunDir()
	_ = os.MkdirAll(dir, 0o700)
	tmp := filepath.Join(dir, fmt.Sprintf("random-%s.status.json.tmp.%d", id, os.Getpid()))
	if err := os.WriteFile(tmp, data, 0o600); err == nil {
		_ = os.Rename(tmp, filepath.Join(dir, "random-"+id+".status.json"))
	}
}

func proxyConns(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	a.Close()
	b.Close()
	<-done
}

// foreign side: listen on all twelve paths, forward streams to local services.
func runRandomForeign(cfg RandomConfig) error {
	guard := newAuthGuard()
	var mu sync.Mutex
	peerConns := 0
	paths := make([]RandomPathStatus, len(randomTransports))
	for i, name := range randomTransports {
		paths[i] = RandomPathStatus{Name: name, State: "standby", PingMS: -1}
	}
	status := func() {
		mu.Lock()
		connected := peerConns > 0
		mu.Unlock()
		writeRandomStatus(cfg.ID, RandomRuntime{State: "listening", PeerConnected: connected, Paths: paths})
	}
	handler := func(stream net.Conn, target int) {
		mu.Lock()
		peerConns++
		mu.Unlock()
		status()
		defer func() {
			mu.Lock()
			peerConns--
			mu.Unlock()
			status()
			stream.Close()
		}()
		if target == 0 {
			serveRandomControl(stream, cfg)
			return
		}
		local, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(target)), 5*time.Second)
		if err != nil {
			return
		}
		defer local.Close()
		proxyConns(stream, local)
	}
	closeAll, err := listenTransports(cfg.BasePort, cfg.Secret, guard, handler,
		func(format string, args ...any) { log.Printf("[random %s] "+format, append([]any{cfg.ID}, args...)...) })
	if err != nil {
		return err
	}
	defer closeAll()
	log.Printf("[random %s] foreign side ready: open TCP %s and UDP %s in the firewall",
		cfg.ID, randomPortList(cfg.BasePort, false), randomPortList(cfg.BasePort, true))
	for {
		status()
		time.Sleep(5 * time.Second)
	}
}

// control stream: foreign pushes discovered service ports, answers pings.
func serveRandomControl(stream net.Conn, cfg RandomConfig) {
	enc := json.NewEncoder(stream)
	var wmu sync.Mutex
	send := func(v any) {
		wmu.Lock()
		_ = enc.Encode(v)
		wmu.Unlock()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(stream)
		sc.Buffer(make([]byte, 0, 4096), 64<<10)
		for sc.Scan() {
			var msg map[string]any
			if json.Unmarshal(sc.Bytes(), &msg) == nil && msg["type"] == "ping" {
				send(map[string]any{"type": "pong"})
			}
		}
	}()
	skip := engineExcludedPorts()
	for i := 0; i < len(randomTransports); i++ {
		skip[cfg.BasePort+i] = true
	}
	for {
		ports, err := engineListeningPorts(0, 0)
		if err == nil {
			filtered := []int{}
			for _, p := range ports {
				if !skip[p] {
					filtered = append(filtered, p)
				}
			}
			send(map[string]any{"type": "ports", "ports": filtered})
		} else {
			log.Printf("[random %s] port discovery failed: %v", cfg.ID, err)
		}
		select {
		case <-done:
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// --- Iran side router ---

type pathState struct {
	name     string
	session  rSession
	pingMS   float64
	score    float64
	err      string
	failures int
	nextDial time.Time
}

var pathBaseScore = map[string]float64{
	"tcp-mux": 100, "h2": 96, "wss": 92, "grpc": 90, "quic": 88, "trojan": 86,
	"noise": 84, "ssh": 82, "rudp": 80, "shadowsocks": 78, "noise-udp": 76, "tcp": 70,
}

// scorePath ranks a path: transport preference minus latency penalty minus
// recent-failure penalty. Higher is better.
func scorePath(name string, pingMS float64, failures int) float64 {
	score := pathBaseScore[name]
	if pingMS >= 0 {
		penalty := pingMS / 10
		if penalty > 40 {
			penalty = 40
		}
		score -= penalty
	}
	score -= float64(min(failures, 5)) * 6
	return score
}

// pickBest returns the best up path name, applying hysteresis: a challenger
// must beat the active path by a margin to take over while it is healthy.
func pickBest(paths []*pathState, active string, activeHealthy bool) string {
	best, bestScore := "", -1e9
	var activeScore float64
	for _, p := range paths {
		if p.session == nil {
			continue
		}
		if p.name == active {
			activeScore = p.score
		}
		if p.score > bestScore {
			best, bestScore = p.name, p.score
		}
	}
	if best == "" {
		return ""
	}
	if active != "" && activeHealthy && best != active && bestScore < activeScore+15 {
		return active
	}
	return best
}

type randomIran struct {
	cfg      RandomConfig
	registry *portRegistry
	mu       sync.Mutex
	paths    []*pathState
	active   string
	state    string
	ports    map[int]net.Listener // forwarded public ports
	wanted   map[int]bool
	conflict map[int]string
}

func runRandomIran(cfg RandomConfig) error {
	r := &randomIran{cfg: cfg, registry: newPortRegistry(engineRunDir(), "random-"+cfg.ID),
		state: "probing", ports: map[int]net.Listener{}, wanted: map[int]bool{}, conflict: map[int]string{}}
	for _, name := range randomTransports {
		r.paths = append(r.paths, &pathState{name: name, pingMS: -1})
	}
	for _, p := range cfg.ManualPorts {
		r.wanted[p] = true
	}
	log.Printf("[random %s] probing %d paths to %s (base port %d)", cfg.ID, len(randomTransports), cfg.Peer, cfg.BasePort)
	r.probeAll()
	r.reconcilePorts()
	r.publish()
	go r.controlLoop()
	backoff := 2 * time.Second
	for {
		time.Sleep(4 * time.Second)
		r.healthCheck()
		r.mu.Lock()
		anyUp := false
		for _, p := range r.paths {
			if p.session != nil {
				anyUp = true
			}
		}
		if anyUp {
			backoff = 2 * time.Second
			if r.state == "backoff" || r.state == "probing" {
				r.state = "connected"
			}
		} else {
			r.state = "backoff"
			log.Printf("[random %s] all paths down; retrying in %v", cfg.ID, backoff)
		}
		r.mu.Unlock()
		r.reconcilePorts()
		r.publish()
		if !anyUp {
			jitter := time.Duration(rand.Int63n(int64(backoff / 2)))
			time.Sleep(backoff + jitter)
			if backoff < 30*time.Second {
				backoff *= 2
			}
			r.probeAll()
		}
	}
}

func (r *randomIran) pathByName(name string) *pathState {
	for _, p := range r.paths {
		if p.name == name {
			return p
		}
	}
	return nil
}

// probeAll dials every down path in parallel and pings the up ones.
func (r *randomIran) probeAll() {
	var wg sync.WaitGroup
	for _, p := range r.paths {
		wg.Add(1)
		go func(p *pathState) {
			defer wg.Done()
			r.probePath(p, true)
		}(p)
	}
	wg.Wait()
	r.chooseActive(true)
}

func (r *randomIran) probePath(p *pathState, force bool) {
	r.mu.Lock()
	sess := p.session
	next := p.nextDial
	r.mu.Unlock()
	if sess == nil {
		if !force && time.Now().Before(next) {
			return
		}
		newSess, err := dialTransport(p.name, r.cfg.Peer, r.cfg.BasePort, r.cfg.Secret, 5*time.Second)
		r.mu.Lock()
		if err != nil {
			p.failures++
			p.err = err.Error()
			p.pingMS = -1
			backoff := time.Duration(min(1<<min(p.failures, 5), 30)) * time.Second
			p.nextDial = time.Now().Add(backoff)
			log.Printf("[random %s] path %s down: %v", r.cfg.ID, p.name, err)
		} else {
			p.session = newSess
			p.err = ""
			log.Printf("[random %s] path %s connected", r.cfg.ID, p.name)
		}
		r.mu.Unlock()
		if err != nil {
			return
		}
		sess = newSess
	}
	ping, err := sess.Ping()
	r.mu.Lock()
	if err != nil {
		p.failures++
		p.err = err.Error()
		p.pingMS = -1
		if p.session == sess {
			p.session = nil
		}
		sess.Close()
		log.Printf("[random %s] path %s ping failed: %v", r.cfg.ID, p.name, err)
	} else {
		p.pingMS = float64(ping.Microseconds()) / 1000
		p.failures = 0
		p.err = ""
	}
	p.score = scorePath(p.name, p.pingMS, p.failures)
	r.mu.Unlock()
}

func (r *randomIran) healthCheck() {
	var wg sync.WaitGroup
	for _, p := range r.paths {
		wg.Add(1)
		go func(p *pathState) {
			defer wg.Done()
			r.probePath(p, false)
		}(p)
	}
	wg.Wait()
	r.chooseActive(false)
}

// chooseActive applies scoring + hysteresis and fails over when needed.
func (r *randomIran) chooseActive(initial bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	activePath := r.pathByName(r.active)
	activeHealthy := activePath != nil && activePath.session != nil && activePath.failures == 0
	best := pickBest(r.paths, r.active, activeHealthy)
	if best != r.active {
		if r.active != "" && best != "" {
			log.Printf("[random %s] switching active path %s -> %s", r.cfg.ID, r.active, best)
			r.state = "failover"
		}
		r.active = best
		if best != "" {
			r.state = "connected"
			log.Printf("[random %s] active path: %s", r.cfg.ID, best)
		}
	} else if best != "" && r.state != "connected" {
		r.state = "connected"
	}
	_ = initial
}

// openStream tries the active path first, then other up paths (failover on
// demand so a user connection is not dropped when the active path dies).
func (r *randomIran) openStream(target int) (net.Conn, error) {
	r.mu.Lock()
	order := []*pathState{}
	if ap := r.pathByName(r.active); ap != nil && ap.session != nil {
		order = append(order, ap)
	}
	rest := []*pathState{}
	for _, p := range r.paths {
		if p.name != r.active && p.session != nil {
			rest = append(rest, p)
		}
	}
	sort.Slice(rest, func(i, j int) bool { return rest[i].score > rest[j].score })
	order = append(order, rest...)
	sessions := make([]struct {
		name string
		sess rSession
	}, 0, len(order))
	for _, p := range order {
		sessions = append(sessions, struct {
			name string
			sess rSession
		}{p.name, p.session})
	}
	r.mu.Unlock()

	var lastErr error
	for _, s := range sessions {
		stream, err := s.sess.OpenStream(target)
		if err == nil {
			r.mu.Lock()
			if r.active != s.name {
				log.Printf("[random %s] failover: active path %s -> %s", r.cfg.ID, r.active, s.name)
				r.active = s.name
				r.state = "connected"
			}
			r.mu.Unlock()
			return stream, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no path to the foreign server is up")
	}
	return nil, lastErr
}

// controlLoop keeps a control stream on the active path to learn which
// service ports the foreign side offers (auto-sync).
func (r *randomIran) controlLoop() {
	for {
		stream, err := r.openStream(0)
		if err != nil {
			time.Sleep(3 * time.Second)
			continue
		}
		enc := json.NewEncoder(stream)
		_ = enc.Encode(map[string]any{"type": "hello"})
		sc := bufio.NewScanner(stream)
		sc.Buffer(make([]byte, 0, 4096), 64<<10)
		for sc.Scan() {
			var msg struct {
				Type  string `json:"type"`
				Ports []int  `json:"ports"`
			}
			if json.Unmarshal(sc.Bytes(), &msg) != nil || msg.Type != "ports" {
				continue
			}
			if !r.cfg.AutoSync {
				continue
			}
			r.mu.Lock()
			wanted := map[int]bool{}
			for _, p := range r.cfg.ManualPorts {
				wanted[p] = true
			}
			for _, p := range msg.Ports {
				if p >= r.cfg.BasePort && p <= r.cfg.BasePort+len(randomTransports)-1 {
					continue
				}
				wanted[p] = true
			}
			r.wanted = wanted
			r.mu.Unlock()
			r.reconcilePorts()
			r.publish()
		}
		stream.Close()
		time.Sleep(2 * time.Second)
	}
}

// reconcilePorts opens wanted public ports (registry-owned) and closes
// ports that are no longer wanted.
func (r *randomIran) reconcilePorts() {
	r.mu.Lock()
	wanted := map[int]bool{}
	for p := range r.wanted {
		wanted[p] = true
	}
	// Close unwanted.
	for p, ln := range r.ports {
		if !wanted[p] {
			ln.Close()
			delete(r.ports, p)
			r.registry.release(p)
			log.Printf("[random %s] closed public port %d", r.cfg.ID, p)
		}
	}
	r.mu.Unlock()

	for p := range wanted {
		r.mu.Lock()
		_, already := r.ports[p]
		r.mu.Unlock()
		if already {
			continue
		}
		owner, ok := r.registry.claim(p, "public")
		if !ok {
			r.mu.Lock()
			if r.conflict[p] != owner {
				r.conflict[p] = owner
				log.Printf("[random %s] public port %d is already forwarded by %s; waiting for handover", r.cfg.ID, p, owner)
			}
			r.mu.Unlock()
			continue
		}
		ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", p))
		if err != nil {
			r.registry.release(p)
			r.mu.Lock()
			r.conflict[p] = ""
			r.mu.Unlock()
			log.Printf("[random %s] cannot open public port %d: %v", r.cfg.ID, p, err)
			continue
		}
		r.mu.Lock()
		r.ports[p] = ln
		delete(r.conflict, p)
		r.mu.Unlock()
		log.Printf("[random %s] forwarding public port %d", r.cfg.ID, p)
		go r.acceptPublic(ln, p)
	}
}

func (r *randomIran) acceptPublic(ln net.Listener, port int) {
	for {
		user, err := ln.Accept()
		if err != nil {
			return
		}
		go func(user net.Conn) {
			defer user.Close()
			// Brief retry window so a failover in progress does not drop
			// the user connection.
			var stream net.Conn
			var lastErr error
			for attempt := 0; attempt < 6; attempt++ {
				stream, lastErr = r.openStream(port)
				if lastErr == nil {
					break
				}
				time.Sleep(700 * time.Millisecond)
			}
			if lastErr != nil {
				log.Printf("[random %s] user connection to port %d failed: %v", r.cfg.ID, port, lastErr)
				return
			}
			defer stream.Close()
			proxyConns(user, stream)
		}(user)
	}
}

func (r *randomIran) publish() {
	r.mu.Lock()
	defer r.mu.Unlock()
	rt := RandomRuntime{State: r.state, Active: r.active}
	for _, p := range r.paths {
		st := "down"
		if p.session != nil {
			st = "standby"
			if p.name == r.active {
				st = "active"
			}
			rt.PeerConnected = true
		} else if r.state == "probing" {
			st = "testing"
		}
		rt.Paths = append(rt.Paths, RandomPathStatus{
			Name: p.name, State: st, PingMS: p.pingMS, Score: p.score, Error: p.err})
	}
	for p := range r.ports {
		rt.PublicPorts = append(rt.PublicPorts, p)
	}
	sort.Ints(rt.PublicPorts)
	for p, owner := range r.conflict {
		rt.Conflicts = append(rt.Conflicts, PortConflict{Port: p, Owner: owner})
	}
	sort.Slice(rt.Conflicts, func(i, j int) bool { return rt.Conflicts[i].Port < rt.Conflicts[j].Port })
	writeRandomStatus(r.cfg.ID, rt)
}

// ---------------------------------------------------------------------------
// API handlers
// ---------------------------------------------------------------------------

func (s *server) handleRandomList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"tunnels": s.random.List()})
}

func (s *server) handleRandomCreate(w http.ResponseWriter, r *http.Request) {
	var in randomSaveRequest
	if !readJSON(w, r, &in) {
		return
	}
	t, err := s.random.Create(in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": t.ID, "pairing_code": t.PairingCode, "tunnel": t})
}

func (s *server) handleRandomSave(w http.ResponseWriter, r *http.Request) {
	var in randomSaveRequest
	if !readJSON(w, r, &in) {
		return
	}
	t, err := s.random.Save(r.PathValue("id"), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": t.ID, "pairing_code": t.PairingCode, "tunnel": t})
}

func (s *server) handleRandomDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.random.Delete(r.PathValue("id")); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) handleRandomAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var err error
	switch r.PathValue("action") {
	case "start":
		err = s.random.Start(id)
	case "stop":
		err = s.random.Stop(id)
	case "restart":
		err = s.random.Restart(id)
	default:
		writeError(w, http.StatusNotFound, "Unknown action.")
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) handleRandomLogs(w http.ResponseWriter, r *http.Request) {
	text, err := s.random.Logs(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"text": text})
}
