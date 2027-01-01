package main

import (
	"bufio"
	"context"
	"encoding/json"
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
	"time"
)

const (
	maxSlots       = 10
	runDir         = "/run/hakhamaneh-tunnel"
	ulimitNOFILE   = "1048576"
	maxManualPorts = 256
	maxLogBytes    = 5 << 20 // tunnel logs are truncated past this size
	logTailBytes   = 256 << 10
)

var slotRe = regexp.MustCompile(`^(eu|iran)([1-9]|10)$`)

// TunnelConfig is the saved configuration of one slot. The on-disk format
// (ROLE=, IRAN_IP=, BRIDGE=, ...) is the same format used by earlier versions,
// so existing profiles keep working.
type TunnelConfig struct {
	Role           string `json:"role"`
	IranIP         string `json:"iran_ip"`
	Bridge         int    `json:"bridge"`
	Sync           int    `json:"sync"`
	AutoSync       bool   `json:"auto_sync"`
	Ports          []int  `json:"ports"`
	RestartMinutes int    `json:"restart_minutes"` // 0 = no scheduled restart
	// Secret is the shared tunnel secret. The same value must be set on the
	// EU and Iran sides; bridge and sync connections must prove they know it
	// before they are accepted.
	Secret string `json:"secret"`
}

var secretRe = regexp.MustCompile(`^[A-Za-z0-9._~+/=:-]{16,128}$`)

// PortConflict is a public port this tunnel wants to forward but cannot,
// because another tunnel (Owner, empty when a different service on the
// server holds it) already forwards it.
type PortConflict struct {
	Port  int    `json:"port"`
	Owner string `json:"owner"`
}

// TunnelRuntime is the live state an Iran-role engine publishes for the
// dashboard: whether the EU side is connected, how many pooled connections
// are parked, which public ports are really forwarded, and which wanted
// ports are blocked by a conflict.
type TunnelRuntime struct {
	PeerConnected bool           `json:"peer_connected"`
	PoolConns     int            `json:"pool_conns"`
	PublicPorts   []int          `json:"public_ports"`
	Conflicts     []PortConflict `json:"conflicts"`
	UpdatedAt     int64          `json:"updated_at"`
}

// Tunnel is a configured slot together with its runtime state.
type Tunnel struct {
	ID      string         `json:"id"`
	Role    string         `json:"role"`
	Slot    int            `json:"slot"`
	Running bool           `json:"running"`
	Config  TunnelConfig   `json:"config"`
	Runtime *TunnelRuntime `json:"runtime,omitempty"`
	// Error is set when the saved profile cannot be read. The tunnel is
	// still listed so it can be fixed or deleted from the panel.
	Error string `json:"error,omitempty"`
}

// Manager serialises all tunnel file and screen operations.
type Manager struct {
	dir       string
	mu        sync.Mutex
	started   map[string]time.Time  // when each tunnel was last launched by the panel
	panelPort func() int            // current panel port, forbidden for tunnels
	extraUsed func() map[int]string // ports reserved by Random Tunnels
	failures  map[string]int        // consecutive watchdog start failures
	nextRetry map[string]time.Time  // watchdog backoff deadline per tunnel
}

func newManager(dir string, panelPort func() int) *Manager {
	return &Manager{
		dir: dir, panelPort: panelPort,
		started: map[string]time.Time{}, failures: map[string]int{},
		nextRetry: map[string]time.Time{},
	}
}

// parseID splits "eu3" or "iran10" into role and slot.
func parseID(id string) (string, int, bool) {
	m := slotRe.FindStringSubmatch(id)
	if m == nil {
		return "", 0, false
	}
	slot, _ := strconv.Atoi(m[2])
	return m[1], slot, true
}

func sessionName(id string) string {
	return "htunnel_" + id
}

func roleLabel(role string) string {
	if role == "eu" {
		return "EU"
	}
	return "Iran"
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func joinInts(v []int) string {
	parts := make([]string, 0, len(v))
	for _, n := range v {
		parts = append(parts, strconv.Itoa(n))
	}
	return strings.Join(parts, ",")
}

// stopMarker is the file that records a tunnel the user stopped by hand.
// The automatic reconnect must not start such a tunnel again.
// ResumeMigrated restarts tunnels that were running before the installer
// migrated an install from the previous product name. The installer records
// their ids in .migrated-running next to the panel config. The file is only
// removed once every listed tunnel started; failures stay listed (with a
// bounded attempt count) so the next panel start retries them.
func (m *Manager) ResumeMigrated(configDir string) {
	const maxAttempts = 5
	path := filepath.Join(configDir, ".migrated-running")
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	attempts := 0
	var ids []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#attempts=") {
			attempts, _ = strconv.Atoi(strings.TrimPrefix(line, "#attempts="))
			continue
		}
		if line != "" {
			ids = append(ids, line)
		}
	}
	var failed []string
	for _, id := range ids {
		if _, _, ok := parseID(id); !ok || !m.exists(id) || m.stoppedByUser(id) {
			continue
		}
		if err := m.Start(id); err != nil {
			log.Printf("migration: could not restart tunnel %s: %v", id, err)
			failed = append(failed, id)
		} else {
			log.Printf("migration: tunnel %s restarted under the new name", id)
		}
	}
	if len(failed) == 0 || attempts+1 >= maxAttempts {
		if len(failed) > 0 {
			log.Printf("migration: giving up on tunnels %s after %d attempts", strings.Join(failed, ", "), attempts+1)
		}
		_ = os.Remove(path)
		return
	}
	content := fmt.Sprintf("#attempts=%d\n%s\n", attempts+1, strings.Join(failed, "\n"))
	if err := writeFileAtomic(path, []byte(content)); err != nil {
		log.Printf("migration: could not save the retry list: %v", err)
	}
}

func (m *Manager) stopMarker(id string) string {
	return filepath.Join(m.dir, id+".stopped")
}

func (m *Manager) stoppedByUser(id string) bool {
	_, err := os.Stat(m.stopMarker(id))
	return err == nil
}

// runCmd runs an external command with a hard time limit, so a stuck screen
// process cannot hold the manager lock forever.
func runCmd(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func (m *Manager) envPath(id string) string {
	return filepath.Join(m.dir, id+".env")
}

func (m *Manager) exists(id string) bool {
	_, err := os.Stat(m.envPath(id))
	return err == nil
}

// readConfig parses a profile file. A missing file returns an error for which
// os.IsNotExist is true. A corrupt profile still returns every field that
// could be parsed (notably its ports), so usedPorts can reserve them and no
// other tunnel is handed a port the damaged profile claims.
func (m *Manager) readConfig(id string) (TunnelConfig, error) {
	f, err := os.Open(m.envPath(id))
	if err != nil {
		return TunnelConfig{}, err
	}
	defer f.Close()

	kv := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		i := strings.Index(line, "=")
		if line == "" || strings.HasPrefix(line, "#") || i < 0 {
			continue
		}
		kv[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
	}
	if err := sc.Err(); err != nil {
		return TunnelConfig{}, err
	}

	corrupt := false
	cfg := TunnelConfig{Role: kv["ROLE"], IranIP: kv["IRAN_IP"], Ports: []int{}, Secret: kv["SECRET"]}
	wantRole, _, _ := parseID(id)
	if cfg.Role != wantRole {
		corrupt = true
	}
	if cfg.Role == "eu" {
		if ip := net.ParseIP(cfg.IranIP); ip == nil || ip.To4() == nil {
			corrupt = true
		}
	}
	if n, perr := strconv.Atoi(kv["BRIDGE"]); perr != nil || n < 1 || n > 65535 {
		corrupt = true
	} else {
		cfg.Bridge = n
	}
	if n, perr := strconv.Atoi(kv["SYNC"]); perr != nil || n < 1 || n > 65535 {
		corrupt = true
	} else {
		cfg.Sync = n
	}
	cfg.AutoSync = strings.EqualFold(kv["AUTO_SYNC"], "true")
	if raw := strings.TrimSpace(kv["RESTART_MINUTES"]); raw != "" {
		if n, perr := strconv.Atoi(raw); perr != nil || n < 0 || n > 10080 {
			corrupt = true
		} else {
			cfg.RestartMinutes = n
		}
	}
	if raw := strings.TrimSpace(kv["PORTS"]); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			n, perr := strconv.Atoi(strings.TrimSpace(part))
			if perr != nil || n < 1 || n > 65535 {
				corrupt = true
				continue
			}
			if len(cfg.Ports) < 4096 {
				cfg.Ports = append(cfg.Ports, n)
			} else {
				corrupt = true // never silently drop configured ports
			}
		}
	}
	if corrupt {
		return cfg, fmt.Errorf("profile %s is corrupt", id)
	}
	return cfg, nil
}

// writeConfig writes the profile file in the original script's format.
func (m *Manager) writeConfig(id string, cfg TunnelConfig) error {
	var b strings.Builder
	if cfg.Role == "eu" {
		fmt.Fprintf(&b, "ROLE=eu\nIRAN_IP=%s\nBRIDGE=%d\nSYNC=%d\nRESTART_MINUTES=%d\nSECRET=%s\n", cfg.IranIP, cfg.Bridge, cfg.Sync, cfg.RestartMinutes, cfg.Secret)
	} else {
		fmt.Fprintf(&b, "ROLE=iran\nBRIDGE=%d\nSYNC=%d\nAUTO_SYNC=%t\nPORTS=%s\nRESTART_MINUTES=%d\nSECRET=%s\n",
			cfg.Bridge, cfg.Sync, cfg.AutoSync, joinInts(cfg.Ports), cfg.RestartMinutes, cfg.Secret)
	}
	return writeFileAtomic(m.envPath(id), []byte(b.String()))
}

// runningSessions returns the set of live screen session names.
// Dead sessions are ignored.
func runningSessions() map[string]bool {
	return runningSessionsTimeout(5 * time.Second)
}

func runningSessionsTimeout(timeout time.Duration) map[string]bool {
	running, _ := runningSessionsErr(timeout)
	return running
}

// runningSessionsErr distinguishes "no sessions" from "screen failed":
// treating a screen failure/timeout as "everything stopped" would let
// Stop/Delete report success while an engine keeps forwarding invisibly.
func runningSessionsErr(timeout time.Duration) (map[string]bool, error) {
	running := map[string]bool{}
	out, err := runCmd(timeout, "screen", "-ls")
	if err != nil && !strings.Contains(string(out), "No Sockets found") {
		if len(out) == 0 {
			return running, err
		}
		// screen exits 1 when sessions exist in some builds; output with
		// session lines is still usable.
		if !strings.Contains(string(out), "htunnel_") && !strings.Contains(string(out), "Socket") {
			return running, err
		}
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "Dead") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		dot := strings.Index(fields[0], ".")
		if dot < 0 {
			continue
		}
		running[fields[0][dot+1:]] = true
	}
	return running, nil
}

// List returns every configured tunnel, EU first, then Iran, by slot.
func (m *Manager) List() ([]Tunnel, error) {
	running := runningSessions()
	list := []Tunnel{}
	for _, role := range []string{"eu", "iran"} {
		for slot := 1; slot <= maxSlots; slot++ {
			id := fmt.Sprintf("%s%d", role, slot)
			cfg, err := m.readConfig(id)
			if os.IsNotExist(err) {
				continue
			}
			t := Tunnel{
				ID:      id,
				Role:    role,
				Slot:    slot,
				Running: running[sessionName(id)],
				Config:  cfg,
			}
			if t.Running {
				t.Runtime = readRuntime(id)
			}
			if err != nil {
				log.Printf("tunnel %s: %v", id, err)
				t.Error = "This tunnel's saved settings are damaged. Edit it to repair them, or delete it."
			} else if !secretRe.MatchString(cfg.Secret) {
				t.Error = "Set a tunnel secret (the same on both servers), then save and start the tunnel."
			}
			list = append(list, t)
		}
	}
	return list, nil
}

// readRuntime loads the status file an Iran-role engine publishes. A
// missing or stale file (engine stopped, older build) returns nil so the
// panel simply shows no runtime details instead of wrong ones.
func readRuntime(id string) *TunnelRuntime {
	data, err := os.ReadFile(filepath.Join(engineRunDir(), id+".status.json"))
	if err != nil {
		return nil
	}
	var rt TunnelRuntime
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
	return &rt
}

// usedPorts maps every port used by the other tunnels to a label.
func (m *Manager) usedPorts(except string) map[int]string {
	used := map[int]string{}
	if m.extraUsed != nil {
		for p, label := range m.extraUsed() {
			used[p] = label
		}
	}
	if m.panelPort != nil {
		if p := m.panelPort(); p > 0 {
			used[p] = "the panel"
		}
	}
	for _, role := range []string{"eu", "iran"} {
		for slot := 1; slot <= maxSlots; slot++ {
			id := fmt.Sprintf("%s%d", role, slot)
			if id == except {
				continue
			}
			cfg, err := m.readConfig(id)
			if os.IsNotExist(err) {
				continue
			}
			label := fmt.Sprintf("%s %d", roleLabel(role), slot)
			if cfg.Bridge > 0 {
				used[cfg.Bridge] = label
			}
			if cfg.Sync > 0 {
				used[cfg.Sync] = label
			}
			for _, p := range cfg.Ports {
				used[p] = label
			}
		}
	}
	return used
}

// PortConflict reports whether a tunnel profile (running or stopped,
// including a corrupt profile's parseable ports) already reserves the port.
func (m *Manager) PortConflict(port int) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	label, taken := m.usedPorts("")[port]
	if !taken || label == "the panel" {
		return "", false
	}
	return label, true
}

// RestartRunning restarts every running tunnel, e.g. after the panel port
// changed so the tunnels' excluded-port list is refreshed. It returns the
// failures by tunnel id.
func (m *Manager) RestartRunning() map[string]error {
	m.mu.Lock()
	defer m.mu.Unlock()
	running := runningSessions()
	failures := map[string]error{}
	for _, role := range []string{"eu", "iran"} {
		for slot := 1; slot <= maxSlots; slot++ {
			id := fmt.Sprintf("%s%d", role, slot)
			if !m.exists(id) || !running[sessionName(id)] {
				continue
			}
			if err := m.restartLocked(id); err != nil {
				failures[id] = err
				continue
			}
			_ = os.Remove(m.stopMarker(id))
		}
	}
	return failures
}

// validateTunnel checks a submitted configuration and returns the normalised form.
func validateTunnel(id string, in TunnelConfig, used map[int]string) (TunnelConfig, error) {
	role, _, ok := parseID(id)
	if !ok {
		return TunnelConfig{}, apiErr(404, "Unknown tunnel.")
	}
	if in.Role != role {
		return TunnelConfig{}, apiErr(400, "The role does not match this tunnel slot.")
	}

	out := TunnelConfig{Role: role, Ports: []int{}}
	if role == "eu" {
		ip := net.ParseIP(strings.TrimSpace(in.IranIP))
		if ip == nil || ip.To4() == nil {
			return TunnelConfig{}, apiErr(400, "Enter a valid IPv4 address for the Iran server.")
		}
		out.IranIP = ip.To4().String()
	}

	portOK := func(n int) error {
		if n == 80 {
			return apiErr(400, "Port 80 is reserved for certificate issuance and renewal. Choose another port.")
		}
		if n < 1 || n > 65535 {
			return apiErr(400, fmt.Sprintf("Port %d is out of range (1-65535).", n))
		}
		if label, taken := used[n]; taken {
			return apiErr(400, fmt.Sprintf("Port %d is already used by %s.", n, label))
		}
		return nil
	}
	if err := portOK(in.Bridge); err != nil {
		return TunnelConfig{}, err
	}
	if err := portOK(in.Sync); err != nil {
		return TunnelConfig{}, err
	}
	if in.Bridge == in.Sync {
		return TunnelConfig{}, apiErr(400, "Sync port must differ from the bridge port.")
	}
	out.Bridge = in.Bridge
	out.Sync = in.Sync
	if in.RestartMinutes < 0 || in.RestartMinutes > 10080 {
		return TunnelConfig{}, apiErr(400, "The restart interval must be between 0 and 10080 minutes (0 = off).")
	}
	out.RestartMinutes = in.RestartMinutes
	if !secretRe.MatchString(strings.TrimSpace(in.Secret)) {
		return TunnelConfig{}, apiErr(400, "Set a tunnel secret of 16 to 128 characters (letters, digits and . _ ~ + / = : -). Use the same secret on both servers.")
	}
	out.Secret = strings.TrimSpace(in.Secret)

	if role == "iran" {
		if len(in.Ports) > maxManualPorts {
			return TunnelConfig{}, apiErr(400, fmt.Sprintf("Too many manual ports (maximum %d).", maxManualPorts))
		}
		out.AutoSync = in.AutoSync
		// Manual ports are kept even while auto-sync is on, so switching
		// back does not lose them.
		if !in.AutoSync && len(in.Ports) == 0 {
			return TunnelConfig{}, apiErr(400, "Enter at least one port.")
		}
		seen := map[int]bool{}
		for _, p := range in.Ports {
			if err := portOK(p); err != nil {
				return TunnelConfig{}, err
			}
			if p == in.Bridge || p == in.Sync {
				return TunnelConfig{}, apiErr(400, fmt.Sprintf("Port %d conflicts with the bridge or sync port.", p))
			}
			if !seen[p] {
				seen[p] = true
				out.Ports = append(out.Ports, p)
			}
		}
		sort.Ints(out.Ports)
	}
	return out, nil
}

// Save validates and stores a tunnel. A running tunnel is restarted so the new
// settings take effect.
func (m *Manager) Save(id string, in TunnelConfig) error {
	if _, _, ok := parseID(id); !ok {
		return apiErr(404, "Unknown tunnel.")
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg, err := validateTunnel(id, in, m.usedPorts(id))
	if err != nil {
		return err
	}
	if err := m.writeConfig(id, cfg); err != nil {
		return err
	}
	if runningSessions()[sessionName(id)] {
		if err := m.restartLocked(id); err != nil {
			return apiErr(500, "Settings saved, but the tunnel could not be restarted: "+err.Error())
		}
		_ = os.Remove(m.stopMarker(id))
	}
	return nil
}

func (m *Manager) Start(id string) error {
	if _, _, ok := parseID(id); !ok {
		return apiErr(404, "Unknown tunnel.")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.failures, id)
	delete(m.nextRetry, id)
	if runningSessions()[sessionName(id)] {
		_ = os.Remove(m.stopMarker(id))
		return nil // already running: Start is idempotent, Restart restarts
	}
	if err := m.startLocked(id); err != nil {
		return err // keep the stopped marker: the tunnel did not start
	}
	_ = os.Remove(m.stopMarker(id))
	return nil
}

func (m *Manager) Stop(id string) error {
	if _, _, ok := parseID(id); !ok {
		return apiErr(404, "Unknown tunnel.")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.exists(id) {
		return apiErr(404, "Tunnel not found.")
	}
	if !stopSessionVerified(id) {
		return apiErr(500, "The tunnel session could not be stopped. Check the logs and try again.")
	}
	scrubInput(id)
	delete(m.started, id)
	if err := os.WriteFile(m.stopMarker(id), nil, 0o600); err != nil {
		return apiErr(500, "The tunnel stopped, but the stopped state could not be saved, so auto-reconnect may start it again.")
	}
	return nil
}

func (m *Manager) Restart(id string) error {
	if _, _, ok := parseID(id); !ok {
		return apiErr(404, "Unknown tunnel.")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.failures, id)
	delete(m.nextRetry, id)
	if err := m.restartLocked(id); err != nil {
		return err // keep the stopped marker: the tunnel did not start
	}
	_ = os.Remove(m.stopMarker(id))
	return nil
}

func (m *Manager) Delete(id string) error {
	if _, _, ok := parseID(id); !ok {
		return apiErr(404, "Unknown tunnel.")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.exists(id) {
		return apiErr(404, "Tunnel not found.")
	}
	if !stopSessionVerified(id) {
		return apiErr(500, "The tunnel session could not be stopped, so it was not deleted.")
	}
	wasStopped := m.stoppedByUser(id)
	// Remove the profile before the stopped marker: if the profile cannot
	// be removed, the tunnel still exists and its stopped state must be
	// restored so auto-reconnect does not revive it.
	if err := os.Remove(m.envPath(id)); err != nil {
		if wasStopped {
			_ = os.WriteFile(m.stopMarker(id), nil, 0o600)
		}
		return err
	}
	delete(m.started, id)
	delete(m.failures, id)
	delete(m.nextRetry, id)
	scrubInput(id)
	_ = os.Remove(m.stopMarker(id))
	_ = os.Remove(m.logPath(id))
	_ = os.Remove(filepath.Join(engineRunDir(), id+".status.json"))
	if reg := newPortRegistry(engineRunDir(), id); reg != nil {
		reg.releaseAll()
	}
	return nil
}

// scrubInput overwrites and removes the launch input file, which contains
// the tunnel secret, once the engine no longer needs it.
func scrubInput(id string) {
	path := filepath.Join(engineRunDir(), id+".in")
	if info, err := os.Stat(path); err == nil && info.Size() > 0 {
		if f, err := os.OpenFile(path, os.O_WRONLY, 0o600); err == nil {
			_, _ = f.Write(make([]byte, info.Size()))
			_ = f.Sync()
			_ = f.Close()
		}
	}
	_ = os.Remove(path)
}

func (m *Manager) logPath(id string) string {
	return filepath.Join(engineRunDir(), id+".log")
}

// tailFile reads at most the last maxBytes of a file. The second result
// reports whether the file was truncated (its first line may be partial).
func tailFile(path string, maxBytes int64) ([]byte, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	start := info.Size() - maxBytes
	truncated := start > 0
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, false, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	return data, truncated, err
}

// Logs returns the last lines of a tunnel's output. The output is kept in a
// file, so it stays available after the tunnel stops or crashes. Only the
// tail of the file is read, and not under the manager lock.
func (m *Manager) Logs(id string) (string, error) {
	if _, _, ok := parseID(id); !ok {
		return "", apiErr(404, "Unknown tunnel.")
	}
	if !m.exists(id) {
		return "", apiErr(404, "Tunnel not found.")
	}
	data, truncated, err := tailFile(m.logPath(id), logTailBytes)
	if err != nil || len(data) == 0 {
		if runningSessions()[sessionName(id)] {
			return "No output yet.", nil
		}
		return "This tunnel is stopped. Start it to see live output.", nil
	}
	text := strings.TrimRight(string(data), "\n")
	if truncated {
		if i := strings.Index(text, "\n"); i >= 0 {
			text = text[i+1:] // drop the partial first line
		}
	}
	lines := strings.Split(text, "\n")
	if len(lines) > 300 {
		lines = lines[len(lines)-300:]
	}
	return strings.Join(lines, "\n"), nil
}

// truncateLogIfLarge bounds a tunnel log file. Truncating in place is safe
// with the engine's append-mode output: its next write lands at the new end
// of file instead of following a renamed inode.
func (m *Manager) truncateLogIfLarge(id string) {
	path := m.logPath(id)
	if info, err := os.Stat(path); err == nil && info.Size() > maxLogBytes {
		if err := os.Truncate(path, 0); err != nil {
			log.Printf("tunnel %s: could not truncate oversized log: %v", id, err)
		}
	}
}

// Maintain runs one pass of the watchdog.
//
// If autoReconnect is on, every configured tunnel that is not running is started
// again. A running tunnel with a scheduled restart interval is restarted once
// that many minutes have passed since it started. The restart briefly stops the
// tunnel, then starts it again. It returns the IDs that were started or restarted.
func (m *Manager) Maintain(autoReconnect bool) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	running := runningSessions()
	acted := []string{}
	for _, role := range []string{"eu", "iran"} {
		for slot := 1; slot <= maxSlots; slot++ {
			id := fmt.Sprintf("%s%d", role, slot)
			if !m.exists(id) {
				continue
			}
			m.truncateLogIfLarge(id)
			cfg, err := m.readConfig(id)
			if err != nil {
				continue
			}
			if !running[sessionName(id)] {
				if !autoReconnect || m.stoppedByUser(id) {
					continue
				}
				if until, ok := m.nextRetry[id]; ok && time.Now().Before(until) {
					continue
				}
				if err := m.startLocked(id); err != nil {
					m.failures[id]++
					backoff := 20 * time.Second << min(m.failures[id]-1, 4)
					m.nextRetry[id] = time.Now().Add(backoff)
					log.Printf("reconnect %s failed (attempt %d, next try in %v): %v", id, m.failures[id], backoff, err)
					continue
				}
				delete(m.failures, id)
				delete(m.nextRetry, id)
				log.Printf("reconnected %s", id)
				acted = append(acted, id)
				continue
			}
			last, known := m.started[id]
			if !known {
				m.started[id] = time.Now()
				continue
			}
			if cfg.RestartMinutes > 0 && time.Since(last) >= time.Duration(cfg.RestartMinutes)*time.Minute {
				if err := m.restartLocked(id); err != nil {
					log.Printf("scheduled restart %s failed: %v", id, err)
					continue
				}
				log.Printf("scheduled restart %s", id)
				acted = append(acted, id)
			}
		}
	}
	return acted
}

func (m *Manager) startLocked(id string) error {
	cfg, err := m.readConfig(id)
	if os.IsNotExist(err) {
		return apiErr(404, "Tunnel not found.")
	}
	if err != nil {
		return apiErr(400, "This tunnel's saved settings are damaged. Edit it to repair them.")
	}
	if !secretRe.MatchString(cfg.Secret) {
		return apiErr(400, "Set a tunnel secret first (the same on both servers), then start the tunnel.")
	}
	if err := m.validateAtStart(id, cfg); err != nil {
		return err
	}
	return m.launch(id, cfg)
}

// validateAtStart re-checks a saved profile before launching, so a
// hand-edited or stale profile cannot claim the panel port, another
// tunnel's ports, or use the same port for bridge and sync.
func (m *Manager) validateAtStart(id string, cfg TunnelConfig) error {
	if cfg.Bridge == cfg.Sync {
		return apiErr(400, "The bridge and sync ports must differ. Edit the tunnel to fix them.")
	}
	if len(cfg.Ports) > maxManualPorts {
		return apiErr(400, fmt.Sprintf("Too many manual ports (maximum %d). Edit the tunnel to fix them.", maxManualPorts))
	}
	used := m.usedPorts(id)
	for _, p := range []int{cfg.Bridge, cfg.Sync} {
		if p == 80 {
			return apiErr(400, "Port 80 is reserved for certificate issuance and renewal. Edit the tunnel to fix it.")
		}
		if label, taken := used[p]; taken {
			return apiErr(400, fmt.Sprintf("Port %d is already used by %s. Edit the tunnel to fix it.", p, label))
		}
	}
	if cfg.Role == "iran" && !cfg.AutoSync {
		for _, p := range cfg.Ports {
			if p == 80 {
				return apiErr(400, "Manual port 80 is reserved for certificate issuance and renewal. Edit the tunnel to fix it.")
			}
			if p == cfg.Bridge || p == cfg.Sync {
				return apiErr(400, fmt.Sprintf("Manual port %d conflicts with the bridge or sync port. Edit the tunnel to fix it.", p))
			}
			if label, taken := used[p]; taken {
				return apiErr(400, fmt.Sprintf("Manual port %d is already used by %s. Edit the tunnel to fix it.", p, label))
			}
		}
	}
	return nil
}

func (m *Manager) restartLocked(id string) error {
	if !m.exists(id) {
		return apiErr(404, "Tunnel not found.")
	}
	if !stopSessionVerified(id) {
		return apiErr(500, "The previous tunnel session could not be stopped.")
	}
	return m.startLocked(id)
}

func stopSession(id string) {
	_, _ = runCmd(3*time.Second, "screen", "-S", sessionName(id), "-X", "quit")
}

// stopSessionVerified quits the screen session and waits until it is gone.
// The total wait is bounded (about 15 seconds) so a stuck screen cannot
// hold the manager lock for minutes.
func stopSessionVerified(id string) bool {
	sessions, err := runningSessionsErr(2 * time.Second)
	if err != nil {
		return false // unknown state is not "stopped"
	}
	if !sessions[sessionName(id)] {
		return true
	}
	stopSession(id)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		sessions, err = runningSessionsErr(2 * time.Second)
		if err == nil && !sessions[sessionName(id)] {
			return true
		}
	}
	return false
}

// launch starts the tunnel core in a detached screen session. The answers the
// core expects on stdin are written to a file that is removed after use, and
// its output goes to a log file the panel can show at any time.
func (m *Manager) launch(id string, cfg TunnelConfig) error {
	if _, err := exec.LookPath("screen"); err != nil {
		return apiErr(500, "screen is not installed (apt install screen).")
	}
	self, err := os.Executable()
	if err != nil {
		return apiErr(500, "The panel program path could not be determined.")
	}
	if strings.HasSuffix(self, " (deleted)") {
		return apiErr(500, "The panel program was replaced. Restart the panel service, then start the tunnel.")
	}

	var input string
	switch {
	case cfg.Role == "eu":
		input = fmt.Sprintf("1\n%s\n%d\n%d\n%s\n", cfg.IranIP, cfg.Bridge, cfg.Sync, cfg.Secret)
	case cfg.AutoSync:
		input = fmt.Sprintf("2\n%d\n%d\ny\n%s\n", cfg.Bridge, cfg.Sync, cfg.Secret)
	default:
		input = fmt.Sprintf("2\n%d\n%d\nn\n%s\n%s\n", cfg.Bridge, cfg.Sync, joinInts(cfg.Ports), cfg.Secret)
	}

	if err := os.MkdirAll(engineRunDir(), 0o700); err != nil {
		return err
	}
	if !stopSessionVerified(id) {
		return apiErr(500, "The previous tunnel session could not be stopped.")
	}
	inFile := filepath.Join(engineRunDir(), id+".in")
	if err := os.WriteFile(inFile, []byte(input), 0o600); err != nil {
		return err
	}
	logFile := m.logPath(id)
	if err := os.WriteFile(logFile, nil, 0o600); err != nil {
		os.Remove(inFile)
		return err
	}

	// Exclude the panel port and every other tunnel's bridge/sync/manual
	// ports: an EU engine must never advertise them (they belong to a
	// sibling tunnel), and an Iran engine must never try to forward them.
	used := m.usedPorts(id)
	excluded := make([]int, 0, len(used))
	for p := range used {
		excluded = append(excluded, p)
	}
	sort.Ints(excluded)
	exclude := joinInts(excluded)
	script := fmt.Sprintf(
		"ulimit -Hn %[1]s >/dev/null 2>&1 || true; ulimit -Sn %[1]s >/dev/null 2>&1 || true; HAKHAMANEH_TUNNEL_ID=%[6]s HAKHAMANEH_EXCLUDE_PORTS=%[4]s %[2]s engine < %[3]s >> %[5]s 2>&1; rm -f %[3]s",
		ulimitNOFILE, shellQuote(self), shellQuote(inFile), shellQuote(exclude), shellQuote(logFile), shellQuote(id))

	out, err := runCmd(15*time.Second, "screen", "-dmS", sessionName(id), "bash", "-lc", script)
	if err != nil {
		os.Remove(inFile)
		return fmt.Errorf("could not start %s: %s", id, strings.TrimSpace(string(out)))
	}
	// screen forking is not proof the engine runs: it can exit at once when
	// a port is taken. Give it a moment and check the session is still up.
	time.Sleep(900 * time.Millisecond)
	if !runningSessions()[sessionName(id)] {
		tail := ""
		if data, rerr := readTail(logFile, 8192); rerr == nil {
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) > 0 {
				tail = lines[len(lines)-1]
			}
		}
		if tail != "" {
			return apiErr(500, "The tunnel stopped right after starting: "+tail)
		}
		return apiErr(500, "The tunnel stopped right after starting. Open its logs for details.")
	}
	m.started[id] = time.Now()
	return nil
}

// readTail returns at most the last max bytes of a file.
func readTail(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	off := info.Size() - max
	if off < 0 {
		off = 0
	}
	buf := make([]byte, info.Size()-off)
	_, err = f.ReadAt(buf, off)
	return buf, err
}
