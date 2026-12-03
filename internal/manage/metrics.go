package manage

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
)

const (
	hostSampleInterval     = 4 * time.Second
	hostSampleMaxGap       = 2*hostSampleInterval + time.Second
	hostHistoryWindow      = 2 * time.Minute
	hostHistoryLimit       = int(hostHistoryWindow/hostSampleInterval) + 1
	hostCheckpointInterval = 20 * time.Second
	hostCheckpointMaxSize  = 64 * 1024
)

type hostDetails struct {
	Host   string `json:"host"`
	OS     string `json:"os"`
	Kernel string `json:"kernel"`
	Arch   string `json:"arch"`
	Model  string `json:"model"`
}

type hostReading struct {
	Time float64    `json:"ts"`
	CPU  *float64   `json:"cpu"`
	RAM  *[2]uint64 `json:"ram"`
	Swap *[2]uint64 `json:"swap"`
	Disk *[2]uint64 `json:"disk"`
	RX   *float64   `json:"rx"`
	TX   *float64   `json:"tx"`
}

type hostMetrics struct {
	hostDetails
	hostReading
	Threads *int     `json:"threads"`
	Uptime  *float64 `json:"uptime"`
}

type hostMetricsView struct {
	hostMetrics
	History []hostReading `json:"history"`
}

type hostCheckpoint struct {
	Host    string        `json:"host"`
	History []hostReading `json:"history"`
}

type cpuTicks struct {
	total uint64
	idle  uint64
}

type interfaceBytes struct {
	rx uint64
	tx uint64
}

type hostCounters struct {
	cpu        *cpuTicks
	interfaces map[string]interfaceBytes
}

type hostMonitor struct {
	directory string
	details   hostDetails
	done      chan struct{}

	mu        sync.Mutex
	sampledAt time.Time
	sample    hostMetrics
	previous  hostCounters
	history   []hostReading
}

func newHostMonitor(directory string) *hostMonitor {
	m := &hostMonitor{
		directory: directory,
		details:   hostDetails{OS: runtime.GOOS, Arch: runtime.GOARCH},
		done:      make(chan struct{}),
	}
	m.details.Host, _ = os.Hostname()
	readHostDetails(&m.details)
	m.restoreCheckpoint()
	m.collect()
	return m
}

func (m *hostMonitor) collect() {
	now := time.Now()
	sample, counters := readHostMetrics()
	sample.hostDetails = m.details
	sample.Time = float64(now.UnixMilli()) / 1000

	m.mu.Lock()
	defer m.mu.Unlock()
	if elapsed := now.Sub(m.sampledAt); !m.sampledAt.IsZero() && elapsed > 0 && elapsed <= hostSampleMaxGap {
		sample.CPU = cpuPercent(m.previous.cpu, counters.cpu)
		sample.RX, sample.TX = networkRates(m.previous.interfaces, counters.interfaces, elapsed.Seconds())
	}
	m.sampledAt, m.sample, m.previous = now, sample, counters

	cutoff := sample.Time - hostHistoryWindow.Seconds()
	recent := m.history[:0]
	for _, reading := range m.history {
		if reading.Time >= cutoff && reading.Time < sample.Time {
			recent = append(recent, reading)
		}
	}
	if len(recent) >= hostHistoryLimit {
		recent = recent[len(recent)-hostHistoryLimit+1:]
	}
	m.history = append(recent, sample.hostReading)
}

func (m *hostMonitor) snapshot() hostMetricsView {
	m.mu.Lock()
	defer m.mu.Unlock()
	return hostMetricsView{
		hostMetrics: m.sample,
		History:     append([]hostReading{}, m.history...),
	}
}

func (m *hostMonitor) run(stop <-chan struct{}) {
	defer close(m.done)
	samples := time.NewTicker(hostSampleInterval)
	defer samples.Stop()
	lastCheckpoint := time.Now()
	for {
		select {
		case <-samples.C:
			m.collect()
			if time.Since(lastCheckpoint) >= hostCheckpointInterval {
				m.writeCheckpoint()
				lastCheckpoint = time.Now()
			}
		case <-stop:
			m.writeCheckpoint()
			return
		}
	}
}

func (m *hostMonitor) checkpointPath() string {
	return filepath.Join(m.directory, "host-metrics.json")
}

func (m *hostMonitor) restoreCheckpoint() {
	f, err := os.OpenFile(m.checkpointPath(), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > hostCheckpointMaxSize {
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, hostCheckpointMaxSize+1))
	if err != nil || len(data) > hostCheckpointMaxSize {
		return
	}
	var checkpoint hostCheckpoint
	if json.Unmarshal(data, &checkpoint) != nil || checkpoint.Host != m.details.Host || len(checkpoint.History) > hostHistoryLimit {
		return
	}
	var last float64
	for _, sample := range checkpoint.History {
		if sample.Time <= last {
			return
		}
		last = sample.Time
	}
	m.history = checkpoint.History
}

func (m *hostMonitor) writeCheckpoint() {
	tmp, err := os.CreateTemp(m.directory, ".host-metrics-*")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	checkpoint := hostCheckpoint{Host: m.details.Host, History: m.snapshot().History}
	err = json.NewEncoder(tmp).Encode(checkpoint)
	if err == nil {
		err = tmp.Sync()
	}
	if tmp.Close() != nil || err != nil {
		return
	}
	if os.Rename(tmp.Name(), m.checkpointPath()) == nil {
		if dir, err := os.Open(m.directory); err == nil {
			_ = dir.Sync()
			_ = dir.Close()
		}
	}
}

func cpuPercent(previous, current *cpuTicks) *float64 {
	if previous == nil || current == nil || current.total <= previous.total || current.idle < previous.idle {
		return nil
	}
	total, idle := current.total-previous.total, current.idle-previous.idle
	if idle > total {
		return nil
	}
	percent := 100 * float64(total-idle) / float64(total)
	return &percent
}

// Match counters by interface so newly added devices and counter resets do not appear as bursts.
func networkRates(previous, current map[string]interfaceBytes, seconds float64) (*float64, *float64) {
	if previous == nil || current == nil {
		return nil, nil
	}
	var rx, tx float64
	noInterfaces := len(previous) == 0 && len(current) == 0
	hasRX, hasTX := noInterfaces, noInterfaces
	for name, next := range current {
		old, ok := previous[name]
		if !ok {
			continue
		}
		if next.rx >= old.rx {
			rx += float64(next.rx - old.rx)
			hasRX = true
		}
		if next.tx >= old.tx {
			tx += float64(next.tx - old.tx)
			hasTX = true
		}
	}
	var rxRate, txRate *float64
	if hasRX {
		rx /= seconds
		rxRate = &rx
	}
	if hasTX {
		tx /= seconds
		txRate = &tx
	}
	return rxRate, txRate
}
