package manage

import (
	"os"
	"runtime"
	"sync"
	"time"
)

const (
	hostSampleInterval = time.Second
	hostSampleMaxGap   = 15 * time.Second
)

type hostDetails struct {
	Host   string `json:"host"`
	OS     string `json:"os"`
	Kernel string `json:"kernel"`
	Arch   string `json:"arch"`
	Model  string `json:"model"`
}

type hostMetrics struct {
	hostDetails
	Time    float64    `json:"ts"`
	CPU     *float64   `json:"cpu"`
	Threads *int       `json:"threads"`
	RAM     *[2]uint64 `json:"ram"`
	Swap    *[2]uint64 `json:"swap"`
	Disk    *[2]uint64 `json:"disk"`
	RX      *float64   `json:"rx"`
	TX      *float64   `json:"tx"`
	Uptime  *float64   `json:"uptime"`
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
	mu        sync.Mutex
	sampledAt time.Time
	sample    hostMetrics
	previous  hostCounters
}

func (m *hostMonitor) snapshot() hostMetrics {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.sampledAt.IsZero() && time.Since(m.sampledAt) < hostSampleInterval {
		return m.sample
	}

	details := m.sample.hostDetails
	if m.sampledAt.IsZero() {
		details.Host, _ = os.Hostname()
		details.OS, details.Arch = runtime.GOOS, runtime.GOARCH
		readHostDetails(&details)
	}
	now := time.Now()
	sample, counters := readHostMetrics()
	sample.hostDetails = details
	sample.Time = float64(now.UnixMilli()) / 1000
	if elapsed := now.Sub(m.sampledAt); elapsed > 0 && elapsed <= hostSampleMaxGap {
		sample.CPU = cpuPercent(m.previous.cpu, counters.cpu)
		sample.RX, sample.TX = networkRates(m.previous.interfaces, counters.interfaces, elapsed.Seconds())
	}
	m.sampledAt, m.sample, m.previous = now, sample, counters
	return sample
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
