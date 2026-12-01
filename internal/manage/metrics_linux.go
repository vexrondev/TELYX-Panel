package manage

import (
	"bufio"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func readHostDetails(details *hostDetails) {
	for _, path := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if value, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				if decoded, err := strconv.Unquote(value); err == nil {
					value = decoded
				}
				if name := strings.Trim(strings.TrimSpace(value), "\"'"); name != "" {
					details.OS = name
				}
				break
			}
		}
		break
	}
	var uts syscall.Utsname
	if syscall.Uname(&uts) == nil {
		details.Kernel = utsString(uts.Release[:])
		if machine := utsString(uts.Machine[:]); machine != "" {
			details.Arch = machine
		}
	}
	file, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		name, value, _ := strings.Cut(scanner.Text(), ":")
		switch strings.TrimSpace(name) {
		case "model name", "Processor", "Hardware", "uarch":
			if model := strings.TrimSpace(value); model != "" {
				details.Model = model
				return
			}
		}
	}
}

func utsString[T ~int8 | ~uint8](chars []T) string {
	data := make([]byte, 0, len(chars))
	for _, char := range chars {
		if char == 0 {
			break
		}
		data = append(data, byte(char))
	}
	return string(data)
}

func readHostMetrics() (hostMetrics, hostCounters) {
	var metrics hostMetrics
	var counters hostCounters
	if data, err := os.ReadFile("/proc/stat"); err == nil {
		counters.cpu, metrics.Threads = parseCPU(string(data))
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		metrics.RAM, metrics.Swap = parseMemory(string(data))
	}
	if data, err := os.ReadFile("/proc/net/dev"); err == nil {
		counters.interfaces = parseInterfaces(string(data))
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if seconds, err := strconv.ParseFloat(fields[0], 64); err == nil && seconds >= 0 && !math.IsInf(seconds, 0) {
				metrics.Uptime = &seconds
			}
		}
	}
	var disk syscall.Statfs_t
	if syscall.Statfs("/", &disk) == nil && disk.Blocks > 0 && disk.Bfree <= disk.Blocks {
		blockSize := disk.Frsize
		if blockSize <= 0 {
			blockSize = disk.Bsize
		}
		if blockSize > 0 && disk.Blocks <= math.MaxUint64/uint64(blockSize) {
			metrics.Disk = &[2]uint64{(disk.Blocks - disk.Bfree) * uint64(blockSize), disk.Blocks * uint64(blockSize)}
		}
	}
	return metrics, counters
}

func parseCPU(data string) (*cpuTicks, *int) {
	var ticks *cpuTicks
	var threads int
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if fields[0] == "cpu" {
			var all cpuTicks
			valid := true
			// Linux already includes guest ticks in user and nice.
			for i, word := range fields[1:min(len(fields), 9)] {
				value, err := strconv.ParseUint(word, 10, 64)
				if err != nil || value > math.MaxUint64-all.total {
					valid = false
					break
				}
				all.total += value
				if i == 3 || i == 4 { // idle and I/O wait
					all.idle += value
				}
			}
			if valid {
				ticks = &all
			}
		} else if core, ok := strings.CutPrefix(fields[0], "cpu"); ok {
			if _, err := strconv.ParseUint(core, 10, 64); err == nil {
				threads++
			}
		}
	}
	if threads == 0 {
		return ticks, nil
	}
	return ticks, &threads
}

func parseMemory(data string) (ram, swap *[2]uint64) {
	values := make(map[string]uint64, 4)
	for _, line := range strings.Split(data, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch key {
		case "MemTotal", "MemAvailable", "SwapTotal", "SwapFree":
			fields := strings.Fields(value)
			if len(fields) == 2 && fields[1] == "kB" {
				if count, err := strconv.ParseUint(fields[0], 10, 64); err == nil && count <= math.MaxUint64/1024 {
					values[key] = count * 1024
				}
			}
		}
	}
	total, hasTotal := values["MemTotal"]
	available, hasAvailable := values["MemAvailable"]
	if hasTotal && hasAvailable && total > 0 {
		ram = &[2]uint64{total - min(total, available), total}
	}
	total, hasTotal = values["SwapTotal"]
	free, hasFree := values["SwapFree"]
	if hasTotal && hasFree {
		swap = &[2]uint64{total - min(total, free), total}
	}
	return ram, swap
}

func parseInterfaces(data string) map[string]interfaceBytes {
	interfaces := make(map[string]interfaceBytes)
	valid := false
	for _, line := range strings.Split(data, "\n") {
		name, stats, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(stats)
		if len(fields) < 16 {
			continue
		}
		rx, rxErr := strconv.ParseUint(fields[0], 10, 64)
		tx, txErr := strconv.ParseUint(fields[8], 10, 64)
		if rxErr != nil || txErr != nil {
			continue
		}
		valid = true
		if name = strings.TrimSpace(name); name != "lo" {
			interfaces[name] = interfaceBytes{rx: rx, tx: tx}
		}
	}
	if !valid {
		return nil
	}
	return interfaces
}
