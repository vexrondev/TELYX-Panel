package main

// Cross-process public-port ownership for Iran-role tunnels.
//
// Every tunnel runs as its own engine process, but they all bind public
// ports on the same Iran server. When several EU servers report the same
// service port (443 on each of them is the common case), only one tunnel
// can forward it. Without coordination the others failed with a bare
// "address already in use" in their logs while the panel showed them as
// running, so adding a third EU server looked like it broke everything.
//
// The registry is a small JSON file in the run directory, guarded by an
// flock. A tunnel claims a port before binding it; a live owner's claim is
// respected and reported as a named conflict, a dead owner's claim is
// pruned, and releasing a port lets the next tunnel take it over on its
// next sync report.

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// engineRunDir is where engines keep logs, input files, the port registry
// and per-tunnel status files. Tests override it with HAKHAMANEH_RUN_DIR.
func engineRunDir() string {
	if d := os.Getenv("HAKHAMANEH_RUN_DIR"); d != "" {
		return d
	}
	return runDir
}

type registryEntry struct {
	Tunnel string `json:"tunnel"`
	PID    int    `json:"pid"`
	Kind   string `json:"kind"` // bridge, sync or public
	Since  int64  `json:"since"`
	// Start is the owner process start time (/proc/<pid>/stat field 22).
	// It distinguishes the real owner from an unrelated process that later
	// reuses the same PID, whose claim would otherwise block the port
	// forever.
	Start uint64 `json:"start,omitempty"`
}

func procStart(pid int) uint64 {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0
	}
	// Field 22 overall; comm (field 2) may contain spaces/parens, so parse
	// the fields after the closing paren: starttime is the 20th of those.
	i := len(data) - 1
	for i >= 0 && data[i] != ')' {
		i--
	}
	if i < 0 {
		return 0
	}
	fields := strings.Fields(string(data[i+1:]))
	if len(fields) < 20 {
		return 0
	}
	v, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func ownerAlive(e registryEntry) bool {
	if !pidAlive(e.PID) {
		return false
	}
	if e.Start == 0 {
		return true // legacy entry without identity: trust the PID
	}
	return procStart(e.PID) == e.Start
}

type portRegistry struct {
	dir string
	id  string
}

func newPortRegistry(dir, id string) *portRegistry {
	if dir == "" {
		dir = engineRunDir()
	}
	return &portRegistry{dir: dir, id: id}
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

// withLock runs fn against the registry contents under an exclusive flock
// and persists the result when fn reports a change. Registry failures are
// never fatal: fn receives an empty map and claims succeed, which degrades
// to the old bind-and-see behaviour instead of breaking forwarding.
func (r *portRegistry) withLock(fn func(map[string]registryEntry) bool) {
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		fn(map[string]registryEntry{})
		return
	}
	lockFile, err := os.OpenFile(filepath.Join(r.dir, "ports.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		fn(map[string]registryEntry{})
		return
	}
	defer lockFile.Close()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		fn(map[string]registryEntry{})
		return
	}
	defer syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)

	entries := map[string]registryEntry{}
	if data, err := os.ReadFile(filepath.Join(r.dir, "ports.json")); err == nil && len(data) > 0 {
		if err := json.Unmarshal(data, &entries); err != nil {
			// Never silently drop live claims: keep the corrupt file for
			// inspection and rebuild from re-claims on the next reports.
			aside := filepath.Join(r.dir, fmt.Sprintf("ports.json.corrupt.%d", time.Now().Unix()))
			_ = os.Rename(filepath.Join(r.dir, "ports.json"), aside)
			log.Printf("port registry was corrupt; moved to %s and rebuilt", aside)
			entries = map[string]registryEntry{}
		}
	}
	// Prune claims whose owner process is gone (stopped/crashed tunnel).
	changed := false
	for port, e := range entries {
		if e.Tunnel != r.id && !ownerAlive(e) {
			delete(entries, port)
			changed = true
		}
	}
	if fn(entries) {
		changed = true
	}
	if !changed {
		return
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return
	}
	tmp := filepath.Join(r.dir, fmt.Sprintf("ports.json.tmp.%d", os.Getpid()))
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, filepath.Join(r.dir, "ports.json"))
}

// claim reserves a port for this tunnel. It returns the owning tunnel id
// and false when a different live tunnel already owns the port.
func (r *portRegistry) claim(port int, kind string) (string, bool) {
	if r == nil {
		return "", true
	}
	owner, ok := "", true
	r.withLock(func(entries map[string]registryEntry) bool {
		key := strconv.Itoa(port)
		if e, taken := entries[key]; taken && e.Tunnel != r.id {
			owner, ok = e.Tunnel, false
			return false
		}
		entries[key] = registryEntry{Tunnel: r.id, PID: os.Getpid(), Kind: kind, Since: time.Now().Unix(), Start: procStart(os.Getpid())}
		return true
	})
	return owner, ok
}

// release drops this tunnel's claim on a port (other tunnels' claims are
// never touched).
func (r *portRegistry) release(port int) {
	if r == nil {
		return
	}
	r.withLock(func(entries map[string]registryEntry) bool {
		key := strconv.Itoa(port)
		if e, taken := entries[key]; taken && e.Tunnel == r.id {
			delete(entries, key)
			return true
		}
		return false
	})
}

// releaseAll drops every claim held by this tunnel (used on delete).
func (r *portRegistry) releaseAll() {
	if r == nil {
		return
	}
	r.withLock(func(entries map[string]registryEntry) bool {
		changed := false
		for port, e := range entries {
			if e.Tunnel == r.id {
				delete(entries, port)
				changed = true
			}
		}
		return changed
	})
}
