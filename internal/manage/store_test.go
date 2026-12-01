package manage

import (
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func createAccount(t *testing.T, s *Store, user Account) {
	t.Helper()
	if err := s.change("admin", func(db *database) (string, string, []int64, error) {
		return applyUser(db, user, 0, true, time.Now())
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRelayAccountLimitsRotationAndPersistence(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir, "127.0.0.1", 443)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := Open(dir, "127.0.0.1", 443); err == nil {
		t.Fatal("second process could open the same state")
	}
	quota := 0.000000010 // Ten bytes.
	createAccount(t, store, Account{Name: "alice", Quota: &quota, MaxIPs: 1, MaxTCP: 2})
	credential := store.Credentials()[0]
	source := netip.MustParseAddr("192.0.2.1")
	session, err := store.Admit(credential, source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Admit(credential, netip.MustParseAddr("192.0.2.2")); !errors.Is(err, errAdmission) {
		t.Fatalf("IP limit result: %v", err)
	}
	parallel, err := store.Admit(credential, source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Admit(credential, source); !errors.Is(err, errAdmission) {
		t.Fatalf("session limit result: %v", err)
	}
	if !session.Charge(4, 3) || parallel.Charge(0, 4) || !parallel.Charge(0, 3) {
		t.Fatal("shared quota did not handle simultaneous sessions")
	}
	if err := store.change("admin", func(db *database) (string, string, []int64, error) {
		name, disconnect, err := applyUserAction(db, credential.ID, "rotate", "")
		return "ev.rotate", name, disconnect, err
	}); err != nil {
		t.Fatal(err)
	}
	if session.Context.Err() == nil || parallel.Context.Err() == nil {
		t.Fatal("rotation did not cancel both sessions")
	}
	session.Release()
	parallel.Release()
	if _, err := store.Admit(credential, source); !errors.Is(err, errAdmission) {
		t.Fatalf("old key was admitted: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, "127.0.0.1", 443)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	result := reopened.snapshot()
	if len(result.Users) != 1 || result.Users[0].Used != quota || len(result.Traffic) != 1 ||
		len(result.Events) != 2 || result.Events[0].Actor != "admin" {
		t.Fatalf("manager state did not survive close and reopen")
	}
}

func TestStateMutationFailsAtomically(t *testing.T) {
	store, err := Open(t.TempDir(), "127.0.0.1", 443)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	createAccount(t, store, Account{Name: "alice"})
	store.mu.Lock()
	validDirectory := store.directory
	store.directory = filepath.Join(store.directory, "not-created")
	store.mu.Unlock()
	defer func() {
		store.mu.Lock()
		store.directory = validDirectory
		store.mu.Unlock()
	}()
	if err := store.change("admin", func(db *database) (string, string, []int64, error) {
		return applyUser(db, Account{Name: "bob"}, 0, true, time.Now())
	}); err == nil {
		t.Fatal("mutation reported success without writing its state")
	}
	if got := store.Credentials(); len(got) != 1 {
		t.Fatalf("failed write changed in-memory state: %d accounts", len(got))
	}
}
