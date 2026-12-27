// Package audit implements the SC's append-only local audit log
// (SARATHY_CLIENTS_SPEC.md section 8.1: "audit log (append-only, local)").
//
// Every enforcement decision — allow, deny, needs_approval, grant created,
// grant revoked — lands here before the caller is answered. The log is the
// node's only tamper-evident-by-construction artefact: records are append-only
// JSONL and never rewritten or deleted by the daemon.
package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Action names. Kept as constants so the shell UI and tests can rely on a
// closed set rather than free-text.
const (
	ActionPairRequest  = "pair.request"
	ActionPairResult   = "pair.result"
	ActionCapability   = "capability.call"
	ActionAllow        = "allow"
	ActionDeny         = "deny"
	ActionNeedsApprove = "needs_approval"
	ActionGrantCreate  = "grant.create"
	ActionGrantRevoke  = "grant.revoke"
	ActionJobEvent     = "job.event"
	ActionSvcEvent     = "svc.event"
	ActionConnection   = "connection"
	ActionFolder       = "folder.change"
)

// Outcome of a recorded decision.
const (
	OutcomeOK      = "ok"
	OutcomeBlocked = "blocked"
	OutcomeError   = "error"
)

// Entry is one audit record. Field names are the stable contract consumed by
// the shell UI Logs screen and by `scctl logs --json`.
type Entry struct {
	TS         string         `json:"ts"`
	Action     string         `json:"action"`
	Outcome    string         `json:"outcome"`
	Capability string         `json:"capability,omitempty"`
	Node       string         `json:"node,omitempty"`
	Scope      string         `json:"scope,omitempty"`
	CallID     string         `json:"call_id,omitempty"`
	JobID      string         `json:"job_id,omitempty"`
	Actor      string         `json:"actor,omitempty"`
	Detail     string         `json:"detail,omitempty"`
	Fields     map[string]any `json:"fields,omitempty"`
}

// TimeLayout matches the protocol envelope timestamp encoding.
const TimeLayout = time.RFC3339

// Log is an append-only audit log backed by a JSONL file.
type Log struct {
	mu   sync.Mutex
	path string
	f    *os.File
	// node is stamped onto entries so a shared log is still attributable.
	node string
	// maxBytes is the soft cap used by Tail's read window; the file itself is
	// never truncated by the daemon.
	maxBytes int64
}

// Options configures Open.
type Options struct {
	// Node is this SC's id, stamped on every entry.
	Node string
	// MaxBytes bounds how far back Tail reads. 0 selects the default.
	MaxBytes int64
}

// Open opens (creating if needed) the audit log at path.
//
// The file is opened O_APPEND so concurrent writers can never interleave a
// partial record, and chmod 0600 because entries name filesystem paths.
func Open(path string, opts Options) (*Log, error) {
	if path == "" {
		return nil, errors.New("audit: empty path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: create dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open: %w", err)
	}
	max := opts.MaxBytes
	if max <= 0 {
		max = 4 << 20
	}
	return &Log{path: path, f: f, node: opts.Node, maxBytes: max}, nil
}

// Path returns the log file path.
func (l *Log) Path() string { return l.path }

// Close releases the file handle.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Record appends one entry. A failure to write is returned to the caller: the
// SC must never silently answer "allow" when the decision could not be
// recorded. Callers that prefer availability over auditability are expected to
// log and continue explicitly, never to ignore this error.
func (l *Log) Record(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return errors.New("audit: log is closed")
	}
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(TimeLayout)
	}
	if e.Node == "" {
		e.Node = l.node
	}
	if e.Outcome == "" {
		e.Outcome = OutcomeOK
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit: marshal: %w", err)
	}
	raw = append(raw, '\n')
	if _, err := l.f.Write(raw); err != nil {
		return fmt.Errorf("audit: write: %w", err)
	}
	return nil
}

// Decision is the shorthand for the three policy outcomes. Keeping them in one
// place means the audit vocabulary and the enforcement vocabulary cannot drift.
func (l *Log) Decision(action, outcome, capability, scope, callID, detail string) error {
	return l.Record(Entry{
		Action:     action,
		Outcome:    outcome,
		Capability: capability,
		Scope:      scope,
		CallID:     callID,
		Detail:     detail,
	})
}

// Tail returns up to n of the most recent entries, oldest first.
//
// Malformed lines are skipped rather than fatal: a half-written final record
// (crash mid-append) must not make the log unreadable forever.
func (l *Log) Tail(n int) ([]Entry, error) {
	raw, err := l.readWindow()
	if err != nil {
		return nil, err
	}
	var all []Entry
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue
		}
		all = append(all, e)
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].TS < all[j].TS })
	if n > 0 && len(all) > n {
		all = all[len(all)-n:]
	}
	return all, nil
}

// readWindow reads at most maxBytes from the end of the log.
func (l *Log) readWindow() (string, error) {
	f, err := os.Open(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("audit: read: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("audit: stat: %w", err)
	}
	start := int64(0)
	if st.Size() > l.maxBytes {
		start = st.Size() - l.maxBytes
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return "", fmt.Errorf("audit: seek: %w", err)
	}
	// Drop the partial first line produced by seeking mid-record.
	if start > 0 {
		br := bufio.NewReader(f)
		if _, err := br.ReadString('\n'); err != nil && err != io.EOF {
			return "", fmt.Errorf("audit: skip partial: %w", err)
		}
		return readAll(br)
	}
	return readAll(bufio.NewReader(f))
}

func readAll(r io.Reader) (string, error) {
	var sb strings.Builder
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		sb.Write(buf[:n])
		if err == io.EOF {
			return sb.String(), nil
		}
		if err != nil {
			return "", fmt.Errorf("audit: read: %w", err)
		}
	}
}

// EntriesFromPath tails an arbitrary audit file. Used by `scctl logs` when the
// caller points at a log other than the running daemon's.
func EntriesFromPath(path string, n int) ([]Entry, error) {
	l, err := Open(path, Options{MaxBytes: 4 << 20})
	if err != nil {
		return nil, err
	}
	defer l.Close()
	return l.Tail(n)
}
