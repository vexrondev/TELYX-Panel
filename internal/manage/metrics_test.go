package manage

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestServerMetricsSamplesAndRestoresHistory(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, "127.0.0.1", 443)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	// No request is made before the background sampler has at least two readings.
	deadline := time.Now().Add(2 * hostSampleInterval)
	for len(s.metrics.snapshot().History) < 2 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	first := serverMetrics(t, s)
	if len(first.History) < 2 || first.Host == "" || first.Time != first.History[len(first.History)-1].Time {
		t.Fatalf("unexpected first metrics response: %#v", first)
	}
	for i := 1; i < len(first.History); i++ {
		if first.History[i].Time <= first.History[i-1].Time {
			t.Fatal("server metrics history is out of order")
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(filepath.Join(dir, "host-metrics.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !stat.Mode().IsRegular() || stat.Mode().Perm() != 0600 || stat.Size() > hostCheckpointMaxSize {
		t.Fatalf("unexpected metrics checkpoint: %s (%d bytes)", stat.Mode(), stat.Size())
	}

	reopened, err := Open(dir, "127.0.0.1", 443)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restored := serverMetrics(t, reopened)
	if len(restored.History) <= len(first.History) || !reflect.DeepEqual(restored.History[:len(first.History)], first.History) {
		t.Fatalf("reopened metrics did not restore the original history: %#v", restored.History)
	}
	if restored.CPU != nil || restored.RX != nil || restored.TX != nil {
		t.Fatal("first sample after restarting calculated rates without a baseline")
	}
}

func TestServerMetricsDiscardsExpiredAndFutureSamples(t *testing.T) {
	dir := t.TempDir()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	old := hostReading{Time: float64(now.Add(-2 * hostHistoryWindow).Unix())}
	recent := hostReading{Time: float64(now.Add(-hostSampleInterval).Unix())}
	future := hostReading{Time: float64(now.Add(time.Hour).Unix())}
	data, err := json.Marshal(hostCheckpoint{Host: host, History: []hostReading{old, recent, future}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "host-metrics.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	m := newHostMonitor(dir)
	state := m.snapshot()
	if len(state.History) != 2 || state.History[0].Time != recent.Time || state.History[1].Time != state.Time {
		t.Fatalf("unexpected bounded metrics history: %#v", state.History)
	}
}

func serverMetrics(t *testing.T, s *Store) hostMetricsView {
	t.Helper()
	response := httptest.NewRecorder()
	s.api.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/server-metrics", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("server metrics returned %d: %s", response.Code, response.Body.String())
	}
	var result hostMetricsView
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}
