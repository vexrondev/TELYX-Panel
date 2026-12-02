package manage

import (
	"net/netip"
	"reflect"
	"testing"

	"telyx/internal/core"
)

func TestPresenceTracksTrafficOnLiveSessions(t *testing.T) {
	store, err := Open(t.TempDir(), "127.0.0.1", 443)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	quota := 0.000000010 // Ten bytes.
	createAccount(t, store, Account{Name: "alice", Quota: &quota})
	createAccount(t, store, Account{Name: "bob"})
	alice, bob := store.Credentials()[0], store.Credentials()[1]

	check := func(online bool, users ...accountPresence) {
		t.Helper()
		if users == nil {
			users = []accountPresence{}
		}
		want := presenceView{Online: online, Users: users}
		if got := store.presence(); !reflect.DeepEqual(got, want) {
			t.Fatalf("presence = %+v, want %+v", got, want)
		}
	}
	admit := func(credential core.Credential, ip string) *core.Session {
		t.Helper()
		session, err := store.Admit(credential, netip.MustParseAddr(ip))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(session.Release)
		return session
	}

	check(false)
	store.SetProxyOnline(true)
	first := admit(alice, "192.0.2.1")
	second := admit(alice, "192.0.2.1")
	third := admit(alice, "192.0.2.2")
	other := admit(bob, "2001:db8::1")
	if !first.Charge(0, 0) || first.Charge(11, 0) {
		t.Fatal("unexpected charge outcomes")
	}
	check(true)
	if !first.Charge(1, 0) || !second.Charge(0, 1) || !third.Charge(1, 1) || !other.Charge(1, 0) {
		t.Fatal("positive traffic charge failed")
	}
	activeBob := accountPresence{ID: bob.ID, Connections: 1, IPs: []string{"2001:db8::1"}}
	check(true, accountPresence{ID: alice.ID, Connections: 3, IPs: []string{"192.0.2.1", "192.0.2.2"}}, activeBob)
	third.Release()
	check(true, accountPresence{ID: alice.ID, Connections: 2, IPs: []string{"192.0.2.1"}}, activeBob)
	if err := store.change("admin", func(db *database) (string, string, []int64, error) {
		name, disconnect, err := applyUserAction(db, alice.ID, "disable", "")
		return "ev.disable", name, disconnect, err
	}); err != nil {
		t.Fatal(err)
	}
	check(true, activeBob)
	other.Release()
	check(true)

	reconnected := admit(bob, "2001:db8::1")
	check(true)
	if !reconnected.Charge(1, 0) {
		t.Fatal("traffic charge failed after reconnect")
	}
	check(true, activeBob)
	store.SetProxyOnline(false)
	check(false)
}
