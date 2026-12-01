//go:build !linux

package manage

func readHostDetails(*hostDetails) {}

func readHostMetrics() (hostMetrics, hostCounters) {
	return hostMetrics{}, hostCounters{}
}
