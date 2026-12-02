package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"telyx/web"
)

func TestHealthReportsEmbeddedPanelRevision(t *testing.T) {
	recorder := httptest.NewRecorder()
	healthResponse(recorder, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if got := recorder.Header().Get("X-TELYX-Panel-Revision"); got != web.PanelRevision() {
		t.Fatalf("panel revision header = %q, want %q", got, web.PanelRevision())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("cache policy = %q, want no-store", got)
	}
	server := httptest.NewServer(http.HandlerFunc(healthResponse))
	t.Cleanup(server.Close)
	var output strings.Builder
	if err := probe(t.Context(), []string{"--panel-addr", strings.TrimPrefix(server.URL, "http://")}, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), web.PanelRevision()) {
		t.Fatalf("health output is missing the panel revision: %s", output.String())
	}
}

func TestHealthRejectsOldPanelWithSuccessfulStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"service":"telyx","status":"ok"}`)
	}))
	t.Cleanup(server.Close)
	err := probe(t.Context(), []string{"--panel-addr", strings.TrimPrefix(server.URL, "http://")}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "does not match the installed UI build") {
		t.Fatalf("health probe accepted a different UI build: %v", err)
	}
}
