package manage

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

func TestSponsorRoutingUsesAccountOrDefaultWithoutChangingLink(t *testing.T) {
	store, err := Open(t.TempDir(), "198.51.100.40", 443)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	defaultSponsor := sponsor{ID: "default", Tag: "0123456789abcdef0123456789abcdef"}
	override := sponsor{ID: "override", Tag: "fedcba9876543210fedcba9876543210"}
	if err := store.change("admin", func(db *database) (string, string, []int64, error) {
		db.Sponsors = []sponsor{defaultSponsor, override}
		return "ev.sponsor", "test", nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	createAccount(t, store, Account{Name: "untagged"})
	createAccount(t, store, Account{Name: "specific", Sponsor: override.ID})
	credentials := store.Credentials()
	before := store.snapshot()
	source := netip.MustParseAddr("192.0.2.10")
	initial, err := store.Admit(credentials[0], source)
	if err != nil || initial.SponsorTag != nil {
		t.Fatalf("untagged session = %+v, %v", initial, err)
	}
	t.Cleanup(initial.Release)
	if err := store.change("admin", func(db *database) (string, string, []int64, error) {
		db.Settings.DefaultSponsor = defaultSponsor.ID
		return "ev.sponsorDefault", "test", nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if initial.Context.Err() != nil {
		t.Fatal("changing the default disconnected a live session")
	}
	for i, assigned := range []sponsor{defaultSponsor, override} {
		session, err := store.Admit(credentials[i], source)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(session.Release)
		expected, _ := decodeSecret(assigned.Tag)
		if session.SponsorTag == nil || *session.SponsorTag != expected || session.SponsorPublicIP.String() != "198.51.100.40" {
			t.Fatal("wrong sponsor or public address for admitted account")
		}
		if store.snapshot().Users[i].Link != before.Users[i].Link {
			t.Fatal("tagging changed the existing proxy link")
		}
		session.SponsorRoute("routed")
		state := store.snapshot().Sponsors[i]
		if state.RouteState != "routed" || state.RouteAt == 0 {
			t.Fatalf("sponsor view missing route observation: %+v", state)
		}
	}
	persisted, err := json.Marshal(store.state)
	if err != nil || bytes.Contains(persisted, []byte("routeState")) {
		t.Fatal("runtime observations leaked into persistent data")
	}
}

func TestUserEditEnabledIsAtomicAndOptional(t *testing.T) {
	store, err := Open(t.TempDir(), "127.0.0.1", 443)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	enabled := false
	if err := store.change("admin", func(db *database) (string, string, []int64, error) {
		return applyUserEdit(db, Account{Name: "tester"}, 0, true, time.Now(), &enabled)
	}); err != nil {
		t.Fatal(err)
	}
	if got := store.Credentials(); len(got) != 0 {
		t.Fatal("create enabled=false admitted an account")
	}
	id := store.snapshot().Users[0].ID
	update := func(flag *bool) {
		t.Helper()
		if err := store.change("admin", func(db *database) (string, string, []int64, error) {
			return applyUserEdit(db, Account{Name: "tester"}, id, false, time.Now(), flag)
		}); err != nil {
			t.Fatal(err)
		}
	}
	update(nil)
	if got := store.Credentials(); len(got) != 0 {
		t.Fatal("omitted enabled changed an existing account's state")
	}
	enabled = true
	update(&enabled)
	credential := store.Credentials()[0]
	session, err := store.Admit(credential, netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(session.Release)
	enabled = false
	update(&enabled)
	if session.Context.Err() == nil || len(store.Credentials()) != 0 {
		t.Fatal("disabling an account did not cancel its active lease")
	}
}
