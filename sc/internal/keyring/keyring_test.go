package keyring

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenCreatesAPrivateStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "keyring.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set(SecretNodeKey, "sc-abc"); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("keyring mode = %04o, want 0600", st.Mode().Perm())
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dir.Mode().Perm() != 0o700 {
		t.Fatalf("keyring dir mode = %04o, want 0700", dir.Mode().Perm())
	}
}

func TestSecretsRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keyring.json")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Set(SecretNodeKey, "sc-secret"); err != nil {
		t.Fatal(err)
	}
	if err := a.Set(SecretControlTok, "tok"); err != nil {
		t.Fatal(err)
	}

	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.GetDefault(SecretNodeKey, ""); got != "sc-secret" {
		t.Fatalf("node key = %q", got)
	}
	if got := b.GetDefault(SecretControlTok, ""); got != "tok" {
		t.Fatalf("control token = %q", got)
	}
	if got := b.GetDefault(SecretGatewayURL, "ws://default"); got != "ws://default" {
		t.Fatalf("GetDefault = %q", got)
	}
}

func TestGetMissingReturnsErrNotFound(t *testing.T) {
	s := NewMemory()
	_, err := s.Get("nothing")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestOpenRefusesAWorldReadableStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keyring.json")
	if err := os.WriteFile(path, []byte(`{"node_key":{"value":"x"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Open(path)
	if err == nil {
		t.Fatal("a group/world-readable secret store must be refused")
	}
	if !strings.Contains(err.Error(), "0600") {
		t.Fatalf("error should say what is wrong: %v", err)
	}
}

func TestDeleteIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keyring.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(SecretNodeKey); err != nil {
		t.Fatalf("deleting an absent secret should be a no-op: %v", err)
	}
	if err := s.Set(SecretNodeKey, "x"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(SecretNodeKey); err != nil {
		t.Fatal(err)
	}
	if s.Has(SecretNodeKey) {
		t.Fatal("the key should be gone")
	}
}

func TestCreatedAtIsStableAcrossUpdates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keyring.json")
	s, _ := Open(path)
	_ = s.Set(SecretNodeKey, "first")
	created, ok := s.CreatedAt(SecretNodeKey)
	if !ok {
		t.Fatal("created_at should be recorded")
	}
	_ = s.Set(SecretNodeKey, "second")
	again, _ := s.CreatedAt(SecretNodeKey)
	if again != created {
		t.Fatalf("created_at changed on update: %q → %q", created, again)
	}
}

func TestRedactedNeverReturnsValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keyring.json")
	s, _ := Open(path)
	_ = s.Set(SecretNodeKey, "super-secret-value")
	for _, row := range s.Redacted() {
		for k, v := range row {
			if strings.Contains(v, "super-secret-value") {
				t.Fatalf("Redacted leaked the value in %q: %s", k, v)
			}
		}
		if row["name"] != SecretNodeKey {
			t.Fatalf("row = %v", row)
		}
	}
}

func TestNamesAreSortedAndDoNotIncludeValues(t *testing.T) {
	s := NewMemory()
	_ = s.Set("b", "1")
	_ = s.Set("a", "2")
	names := s.Names()
	if len(names) != 2 || names[0] != "a" || names[1] != "b" {
		t.Fatalf("names = %v", names)
	}
}

func TestSetRejectsAnEmptyName(t *testing.T) {
	if err := NewMemory().Set("", "v"); err == nil {
		t.Fatal("an empty secret name must be rejected")
	}
}

func TestOpenRejectsACorruptStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keyring.json")
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("a corrupt store must fail loudly rather than silently reset")
	}
}

// `sc pair` and the daemon hold the same file open. Without a reload on write,
// whichever saved last would erase the other's change.
func TestTwoProcessesDoNotOverwriteEachOther(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keyring.json")
	a, _ := Open(path)
	b, _ := Open(path)
	if err := a.Set(SecretNodeKey, "k"); err != nil {
		t.Fatal(err)
	}
	if err := b.Set(SecretGatewayKey, "g"); err != nil {
		t.Fatal(err)
	}
	if err := a.Reload(); err != nil {
		t.Fatal(err)
	}
	if !a.Has(SecretNodeKey) || !a.Has(SecretGatewayKey) {
		t.Fatalf("names after both writes = %v", a.Names())
	}
}
