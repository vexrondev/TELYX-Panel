package manage

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func loopbackListener(t *testing.T, port int) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func checkInboundTCP(t *testing.T, port int, listening bool) {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 500*time.Millisecond)
	if conn != nil {
		_ = conn.Close()
	}
	if (err == nil) != listening {
		t.Fatalf("TCP port %d, want listening=%v, got %v", port, listening, err)
	}
}

func requireInboundError(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil || err.Error() != code {
		t.Fatalf("inbound error = %v, want %s", err, code)
	}
}

func TestInboundPersistenceAndListenerRollback(t *testing.T) {
	directory := t.TempDir()
	primary := loopbackListener(t, 0).Addr().(*net.TCPAddr)
	open := func() *Store {
		t.Helper()
		store, err := Open(directory, "proxy.example.com", primary.Port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		store.SetProxyOnline(true)
		store.StartInbounds(context.Background(), primary)
		return store
	}
	snapshot := func(store *Store) []inboundView {
		store.mu.Lock()
		defer store.mu.Unlock()
		return store.inboundViewsLocked()
	}
	store := open()
	if views := snapshot(store); len(views) != 1 || !views[0].Primary || !views[0].Online || views[0].Listen != "127.0.0.1" {
		t.Fatalf("bad primary view: %+v", views)
	}
	name, listen := "Additional", "127.0.0.1"
	reserved := loopbackListener(t, 0)
	port := reserved.Addr().(*net.TCPAddr).Port
	input := inboundPatch{Name: &name, Listen: &listen, Port: &port}
	_, err := store.changeInbound("admin", "", input, false)
	requireInboundError(t, err, "inbound_port_in_use")
	_ = reserved.Close()
	created, err := store.changeInbound("admin", "", input, false)
	if err != nil || !created.Online || !created.Enabled || created.PublicHost != "proxy.example.com" || created.Mode != "dd" {
		t.Fatalf("create = %+v, %v", created, err)
	}
	checkInboundTCP(t, port, true)
	_, err = store.changeInbound("admin", "", input, false)
	requireInboundError(t, err, "inbound_port_in_use")
	_, err = store.changeInbound("admin", primaryInboundID, inboundPatch{}, true)
	requireInboundError(t, err, "inbound_primary_readonly")

	replacement := loopbackListener(t, 0)
	newPort := replacement.Addr().(*net.TCPAddr).Port
	_, err = store.changeInbound("admin", created.ID, inboundPatch{Port: &newPort}, false)
	requireInboundError(t, err, "inbound_port_in_use")
	checkInboundTCP(t, port, true)
	_ = replacement.Close()
	store.mu.Lock()
	store.directory = filepath.Join(directory, "missing")
	store.mu.Unlock()
	_, err = store.changeInbound("admin", created.ID, inboundPatch{Port: &newPort}, false)
	store.mu.Lock()
	store.directory = directory
	store.mu.Unlock()
	requireInboundError(t, err, "state_write_failed")
	checkInboundTCP(t, port, true)
	checkInboundTCP(t, newPort, false)

	updated, err := store.changeInbound("admin", created.ID, inboundPatch{Port: &newPort}, false)
	if err != nil || !updated.Online || updated.Port != newPort {
		t.Fatalf("update = %+v, %v", updated, err)
	}
	checkInboundTCP(t, port, false)
	checkInboundTCP(t, newPort, true)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	checkInboundTCP(t, newPort, false)
	blocker := loopbackListener(t, newPort)
	reopened := open()
	if views := snapshot(reopened); len(views) != 2 || !views[0].Online || views[1].Online || views[1].Error != "inbound_port_in_use" || !views[1].Enabled {
		t.Fatalf("restore with busy port = %+v", views)
	}
	_ = blocker.Close()
	restored, err := reopened.changeInbound("admin", created.ID, inboundPatch{}, false)
	if err != nil || !restored.Online || restored.Error != "" {
		t.Fatalf("retry = %+v, %v", restored, err)
	}
	checkInboundTCP(t, newPort, true)
	disabled := false
	updated, err = reopened.changeInbound("admin", created.ID, inboundPatch{Enabled: &disabled}, false)
	if err != nil || updated.Online || updated.Enabled {
		t.Fatalf("disable = %+v, %v", updated, err)
	}
	checkInboundTCP(t, newPort, false)
	if _, err := reopened.changeInbound("admin", created.ID, inboundPatch{}, true); err != nil {
		t.Fatal(err)
	}
	if views := snapshot(reopened); len(views) != 1 {
		t.Fatalf("delete left extra records: %+v", views)
	}
}

func TestInboundTrafficUsesSharedAccountLimits(t *testing.T) {
	primary := loopbackListener(t, 0).Addr().(*net.TCPAddr)
	store, err := Open(t.TempDir(), "localhost", primary.Port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.SetProxyOnline(true)
	store.StartInbounds(context.Background(), primary)
	quota := 0.000000010 // Ten bytes.
	createAccount(t, store, Account{Name: "alice", MaxTCP: 2, Quota: &quota})
	credential := store.Credentials()[0]
	source := netip.MustParseAddr("192.0.2.1")
	primarySession, err := store.Admit(credential, source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(primarySession.Release)

	probe := loopbackListener(t, 0)
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	name, listen := "Additional", "127.0.0.1"
	created, err := store.changeInbound("admin", "", inboundPatch{Name: &name, Listen: &listen, Port: &port}, false)
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	additional := inboundAccounts{Store: store, id: created.ID, listener: store.inbounds.running[created.ID]}
	store.mu.Unlock()
	additionalSession, err := additional.Admit(credential, source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(additionalSession.Release)
	if _, err := store.Admit(credential, source); !errors.Is(err, errAdmission) {
		t.Fatalf("connection limit did not span inbounds: %v", err)
	}
	if !primarySession.Charge(2, 1) || !additionalSession.Charge(5, 1) || additionalSession.Charge(0, 2) {
		t.Fatal("traffic quota did not span inbounds")
	}
	store.mu.Lock()
	views := store.inboundViewsLocked()
	store.mu.Unlock()
	if views[0].UpBytes != 2 || views[0].DownBytes != 1 || views[0].Connections != 1 || views[0].ActiveUsers != 1 ||
		views[1].UpBytes != 5 || views[1].DownBytes != 1 || views[1].Connections != 1 || views[1].ActiveUsers != 1 {
		t.Fatalf("traffic view has incorrect accounting: %+v", views)
	}
	enabled := false
	updated, err := store.changeInbound("admin", created.ID, inboundPatch{Enabled: &enabled}, false)
	if err != nil || updated.Connections != 0 || updated.ActiveUsers != 0 || updated.UpBytes != 5 {
		t.Fatalf("disabled inbound view = %+v, %v", updated, err)
	}
	if additionalSession.Context.Err() == nil || primarySession.Context.Err() != nil || additionalSession.Charge(1, 0) {
		t.Fatal("disable must cancel only sessions on that inbound")
	}
}
