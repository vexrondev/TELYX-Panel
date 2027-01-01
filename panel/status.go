package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Usage is a used/total pair. Memory and disk values are in GB.
type Usage struct {
	Used  float64 `json:"used"`
	Total float64 `json:"total"`
}

// ServerStatus describes one server shown on the dashboard. Pointer fields are
// null in JSON when the value is unknown.
type ServerStatus struct {
	ID        string   `json:"id"`
	TunnelID  string   `json:"tunnel_id,omitempty"` // tunnel this peer belongs to
	Name      string   `json:"name"`
	Address   string   `json:"address"`
	Up        bool     `json:"up"`
	LatencyMS *int64   `json:"latency_ms"`
	CPU       *float64 `json:"cpu"`
	RAM       *Usage   `json:"ram"`
	Disk      *Usage   `json:"disk"`
}

// localStatus collects metrics for the machine running the panel.
func localStatus(address string) ServerStatus {
	st := ServerStatus{ID: "panel", Name: "This server", Address: address, Up: true}
	if cpu, err := cpuPercent(); err == nil {
		st.CPU = &cpu
	}
	if ram, err := memUsage(); err == nil {
		st.RAM = &ram
	}
	if disk, err := diskUsage("/"); err == nil {
		st.Disk = &disk
	}
	return st
}

// cpuTimes returns idle (idle+iowait) and total jiffies from /proc/stat.
func cpuTimes() (uint64, uint64, error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, err
	}
	first := strings.SplitN(string(data), "\n", 2)[0]
	fields := strings.Fields(first)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, fmt.Errorf("unexpected /proc/stat format")
	}
	var idle, total uint64
	for i, f := range fields[1:] {
		v, err := strconv.ParseUint(f, 10, 64)
		if err != nil {
			return 0, 0, err
		}
		total += v
		if i == 3 || i == 4 {
			idle += v
		}
	}
	return idle, total, nil
}

// cpuPercent samples /proc/stat twice over 300 ms.
func cpuPercent() (float64, error) {
	i1, t1, err := cpuTimes()
	if err != nil {
		return 0, err
	}
	time.Sleep(300 * time.Millisecond)
	i2, t2, err := cpuTimes()
	if err != nil {
		return 0, err
	}
	if t2 <= t1 || i2 < i1 {
		return 0, nil
	}
	dt := float64(t2 - t1)
	di := float64(i2 - i1)
	p := (1 - di/dt) * 100
	if p < 0 {
		p = 0
	}
	if p > 100 {
		p = 100
	}
	return p, nil
}

func memUsage() (Usage, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return Usage{}, err
	}
	var total, avail float64
	var gotTotal, gotAvail bool
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, perr := strconv.ParseFloat(f[1], 64)
		if perr != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total, gotTotal = v, true
		case "MemAvailable:":
			avail, gotAvail = v, true
		}
	}
	if !gotTotal || !gotAvail {
		return Usage{}, fmt.Errorf("meminfo is unavailable")
	}
	const gb = 1024.0 * 1024.0 // meminfo is in kB
	return Usage{Used: (total - avail) / gb, Total: total / gb}, nil
}

func diskUsage(path string) (Usage, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return Usage{}, err
	}
	bs := uint64(st.Bsize)
	total := uint64(st.Blocks) * bs
	free := uint64(st.Bfree) * bs
	const gb = 1024.0 * 1024.0 * 1024.0
	return Usage{Used: float64(total-free) / gb, Total: float64(total) / gb}, nil
}

// kernelBBR reports whether the kernel offers BBR and whether it is active.
func kernelBBR() (bool, bool) {
	avail, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
	cur, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	return containsWord(string(avail), "bbr"), strings.TrimSpace(string(cur)) == "bbr"
}

func containsWord(s, w string) bool {
	for _, f := range strings.Fields(s) {
		if f == w {
			return true
		}
	}
	return false
}

// peerStatuses checks, per EU tunnel, the Iran server it points to, by
// opening a TCP connection to that tunnel's bridge port. Each tunnel gets
// its own entry so one unreachable tunnel never masks the others.
// Checks run in parallel.
func peerStatuses(list []Tunnel) []ServerStatus {
	type target struct {
		id   string
		ip   string
		port int
	}
	var targets []target
	for _, t := range list {
		if t.Role != "eu" || t.Config.IranIP == "" {
			continue
		}
		targets = append(targets, target{id: t.ID, ip: t.Config.IranIP, port: t.Config.Bridge})
	}

	results := make([]ServerStatus, len(targets))
	var wg sync.WaitGroup
	for i, tg := range targets {
		wg.Add(1)
		go func(i int, tg target) {
			defer wg.Done()
			st := probe(tg.ip, tg.port)
			st.ID = "peer-" + tg.id
			st.TunnelID = tg.id
			results[i] = st
		}(i, tg)
	}
	wg.Wait()
	return results
}

func probe(ip string, port int) ServerStatus {
	st := ServerStatus{ID: "peer-iran-" + ip, Name: "Iran server", Address: ip}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		return st
	}
	conn.Close()
	ms := time.Since(start).Milliseconds()
	st.Up = true
	st.LatencyMS = &ms
	return st
}

var rttRe = regexp.MustCompile(`rtt:([0-9.]+)/`)

// irPeerStatuses reports the EU servers connected to this Iran server. The
// round-trip time comes from the kernel's measurement on each established
// tunnel connection (ss -i), so the latency is the real path to the EU server.
func irPeerStatuses(list []Tunnel) []ServerStatus {
	portTunnel := map[int]string{} // bridge/sync port -> tunnel id
	for _, t := range list {
		if t.Role != "iran" {
			continue
		}
		if t.Config.Bridge > 0 {
			portTunnel[t.Config.Bridge] = t.ID
		}
		if t.Config.Sync > 0 {
			portTunnel[t.Config.Sync] = t.ID
		}
	}
	if len(portTunnel) == 0 {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ss", "-tin", "state", "established").Output()
	if err != nil {
		return nil
	}
	return parseIRPeers(string(out), portTunnel)
}

// parseIRPeers reads `ss -tin` output. A connected peer is recorded from the
// socket line itself; the rtt: info line only refines latency when present
// (loopback and some kernels omit it, and that must not hide a live peer).
func parseIRPeers(out string, portTunnel map[int]string) []ServerStatus {

	type peerInfo struct {
		addr string
		rtt  int64
	}
	best := map[string]peerInfo{} // tunnel id -> connected EU server + lowest RTT
	curPeer := ""                 // EU address while reading a matching socket's info line
	curTunnel := ""               // tunnel that socket belongs to
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			// Socket line: "... LOCAL:PORT PEER:PORT ...". Keep it only if the
			// local port is one of this server's tunnel ports.
			curPeer, curTunnel = "", ""
			var endpoints []string
			for _, f := range strings.Fields(line) {
				if strings.Contains(f, ":") {
					endpoints = append(endpoints, f)
				}
			}
			if len(endpoints) < 2 {
				continue
			}
			_, lp, err := net.SplitHostPort(endpoints[0])
			if err != nil {
				continue
			}
			localPort, err := strconv.Atoi(lp)
			if err != nil || portTunnel[localPort] == "" {
				continue
			}
			peerHost, _, err := net.SplitHostPort(endpoints[1])
			if err != nil {
				continue
			}
			curPeer, curTunnel = peerHost, portTunnel[localPort]
			if _, ok := best[curTunnel]; !ok {
				best[curTunnel] = peerInfo{addr: curPeer, rtt: -1}
			}
			continue
		}
		if curPeer == "" || curTunnel == "" {
			continue
		}
		m := rttRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		rtt, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			curPeer, curTunnel = "", ""
			continue
		}
		ms := int64(rtt + 0.5)
		if prev, ok := best[curTunnel]; !ok || prev.rtt < 0 || ms < prev.rtt {
			best[curTunnel] = peerInfo{addr: curPeer, rtt: ms}
		}
		curPeer, curTunnel = "", ""
	}

	ids := make([]string, 0, len(best))
	for id := range best {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	result := make([]ServerStatus, 0, len(ids))
	for _, id := range ids {
		info := best[id]
		st := ServerStatus{
			ID: "peer-" + id, TunnelID: id, Name: "EU server", Address: info.addr, Up: true,
		}
		if info.rtt >= 0 {
			ms := info.rtt
			st.LatencyMS = &ms
		}
		result = append(result, st)
	}
	return result
}
