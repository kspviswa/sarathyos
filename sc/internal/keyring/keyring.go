// Package keyring stores the node's own secrets on the node.
//
// Spec section 11 lists the SC keyring as the home for the node's private key and
// any job-spawn credentials. Nothing secret here ever leaves the host: the gateway
// sees the public half of the key and signatures made with it.
//
// v1 is a file store. The interface is deliberately the shape an OS keychain
// backend (Keychain / libsecret / DPAPI) will implement later, so swapping the
// backing store is a constructor change and nothing else.
package keyring

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Secret names. A closed set, because every one of these is a credential the
// node is trusted to hold and nobody else.
const (
	// SecretNodeKey is the node's Ed25519 private key.
	SecretNodeKey = "node_key"
	// SecretGatewayKey is the public key of the gateway this node paired with.
	SecretGatewayKey = "gateway_key"
	SecretGatewayURL = "gateway_url"
	SecretControlTok = "control_token"
	// ToolKeyPrefix precedes a tool name. The value is NAME=secret, where NAME is
	// the environment variable the tool reads it from.
	ToolKeyPrefix = "tool_key:"
)

// ErrNotFound is returned by Get when the name is absent.
var ErrNotFound = errors.New("keyring: secret not found")

// TimeLayout matches the protocol envelope timestamp encoding.
const TimeLayout = time.RFC3339

// entry is the on-disk record. Values are stored as plain strings for v1; the
// field exists so a keychain backend (which needs a binary-safe value) can be
// dropped in without a migration.
type entry struct {
	Value     string `json:"value"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// Store is the local secret store.
type Store struct {
	mu   sync.RWMutex
	path string
	data map[string]entry
}

// Open loads (or creates) the file-backed store at path. The file is 0600 and
// its directory 0700; a store readable by another user is a store we refuse to
// keep using.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("keyring: empty path")
	}
	s := &Store{path: path, data: map[string]entry{}}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// Reload picks up what another process wrote: `sc pair` runs beside the daemon.
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

// load replaces the contents with what is on disk. Caller holds s.mu, or owns s.
func (s *Store) load() error {
	if s.path == "" {
		return nil
	}
	path := s.path
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		data := map[string]entry{}
		if err := json.Unmarshal(raw, &data); err != nil {
			return fmt.Errorf("keyring: parse %s: %w", path, err)
		}
		if err := checkPerms(path); err != nil {
			return err
		}
		s.data = data
	case errors.Is(err, os.ErrNotExist):
		s.data = map[string]entry{}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("keyring: create dir: %w", err)
		}
	default:
		return fmt.Errorf("keyring: read %s: %w", path, err)
	}
	return nil
}

// NewMemory returns a store with no backing file. Used by tests and by
// `scctl pair --print-only` style dry runs.
func NewMemory() *Store { return &Store{data: map[string]entry{}} }

func checkPerms(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("keyring: stat: %w", err)
	}
	if mode := st.Mode().Perm(); mode&0o077 != 0 {
		return fmt.Errorf(
			"keyring: %s is mode %04o; secrets must not be group/world readable (want 0600)",
			path, mode)
	}
	return nil
}

// Path returns the backing file, or "" for a memory store.
func (s *Store) Path() string { return s.path }

// Close is a no-op for the file store (every write is flushed atomically), but it
// keeps the caller's shutdown path uniform across keyring backends.
func (s *Store) Close() error { return nil }

// Set stores (or replaces) a secret and flushes to disk atomically.
func (s *Store) Set(name, value string) error {
	if name == "" {
		return errors.New("keyring: empty secret name")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return err
	}
	now := time.Now().UTC().Format(TimeLayout)
	created := now
	if prev, ok := s.data[name]; ok && prev.CreatedAt != "" {
		created = prev.CreatedAt
	}
	s.data[name] = entry{Value: value, CreatedAt: created, UpdatedAt: now}
	return s.flushLocked()
}

// Get returns a secret value.
func (s *Store) Get(name string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.data[name]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	return e.Value, nil
}

// GetDefault returns a secret value, or def when absent.
func (s *Store) GetDefault(name, def string) string {
	v, err := s.Get(name)
	if err != nil {
		return def
	}
	return v
}

// Has reports whether a secret exists.
func (s *Store) Has(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.data[name]
	return ok
}

// Delete removes a secret. Deleting an absent name is not an error.
func (s *Store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return err
	}
	if _, ok := s.data[name]; !ok {
		return nil
	}
	delete(s.data, name)
	return s.flushLocked()
}

// Names lists stored secret names, sorted. Values are never returned.
func (s *Store) Names() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.data))
	for n := range s.data {
		out = append(out, n)
	}
	sortStrings(out)
	return out
}

// CreatedAt reports when a secret was first written.
func (s *Store) CreatedAt(name string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.data[name]
	return e.CreatedAt, ok
}

// flushLocked writes the store via a temp file + rename so a crash can never
// leave a truncated secret file. Caller holds s.mu.
func (s *Store) flushLocked() error {
	if s.path == "" {
		return nil
	}
	body, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("keyring: encode: %w", err)
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("keyring: create dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".keyring-*.tmp")
	if err != nil {
		return fmt.Errorf("keyring: temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("keyring: write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("keyring: sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("keyring: close: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("keyring: chmod: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("keyring: rename: %w", err)
	}
	return nil
}

// Redacted returns a human-safe description of the store: names only, never
// values. Used by `scctl status` and the shell UI Status screen.
func (s *Store) Redacted() []map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]map[string]string, 0, len(s.data))
	for name, e := range s.data {
		out = append(out, map[string]string{
			"name":       name,
			"present":    "true",
			"created_at": e.CreatedAt,
			"updated_at": e.UpdatedAt,
		})
	}
	sortByName(out)
	return out
}

func sortByName(in []map[string]string) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && strings.Compare(in[j]["name"], in[j-1]["name"]) < 0; j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}

func sortStrings(in []string) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && in[j] < in[j-1]; j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}
