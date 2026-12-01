package manage

import "testing"

func TestCPUMetrics(t *testing.T) {
	previous, threads := parseCPU("cpu  100 20 30 400 50 6 8 2 9 10\ncpu0 60 10 15 200\ncpu2 40 10 15 200\n")
	if previous == nil || *previous != (cpuTicks{total: 616, idle: 450}) || threads == nil || *threads != 2 {
		t.Fatalf("CPU ticks = %v, logical CPUs = %v", previous, threads)
	}
	current := &cpuTicks{total: 716, idle: 520}
	if percent := cpuPercent(previous, current); percent == nil || *percent != 30 {
		t.Fatalf("CPU usage = %v, want 30%%", percent)
	}
	if cpuPercent(nil, current) != nil || cpuPercent(current, previous) != nil {
		t.Fatal("CPU usage reported without a valid baseline")
	}
}

func TestMemoryMetrics(t *testing.T) {
	ram, swap := parseMemory("MemTotal: 1024 kB\nMemAvailable: 256 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
	if ram == nil || *ram != [2]uint64{786432, 1048576} || swap == nil || *swap != [2]uint64{0, 0} {
		t.Fatalf("RAM = %v, swap = %v", ram, swap)
	}
	ram, swap = parseMemory("MemTotal: 1024 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
	if ram != nil || swap == nil {
		t.Fatalf("RAM = %v, swap = %v with missing RAM data", ram, swap)
	}
}

func TestNetworkMetrics(t *testing.T) {
	previous := parseInterfaces("lo: 100 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0\neth0: 200 0 0 0 0 0 0 0 400 0 0 0 0 0 0 0\n")
	current := parseInterfaces("lo: 900 0 0 0 0 0 0 0 900 0 0 0 0 0 0 0\neth0: 300 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\neth1: 1000 0 0 0 0 0 0 0 1200 0 0 0 0 0 0 0\n")
	rx, tx := networkRates(previous, current, 2)
	if rx == nil || *rx != 50 || tx != nil {
		t.Fatalf("network rates = %v RX, %v TX, want 50 RX and unavailable TX", rx, tx)
	}
}
