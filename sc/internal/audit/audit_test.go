package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newLog(t *testing.T) *Log {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nested", "audit.log")
	l, err := Open(path, Options{Node: "node-a"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestRecordStampsTimestampAndNode(t *testing.T) {
	l := newLog(t)
	if err := l.Record(Entry{Action: ActionAllow, Outcome: OutcomeOK}); err != nil {
		t.Fatal(err)
	}
	entries, err := l.Tail(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %d", len(entries))
	}
	if entries[0].Node != "node-a" {
		t.Errorf("node = %q, want node-a", entries[0].Node)
	}
	if entries[0].TS == "" {
		t.Error("ts must be stamped")
	}
}

func TestLogFileIsPrivate(t *testing.T) {
	l := newLog(t)
	_ = l.Record(Entry{Action: ActionAllow})
	st, err := os.Stat(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("audit log mode = %04o, want 0600", st.Mode().Perm())
	}
}

func TestTailReturnsOldestFirstAndRespectsLimit(t *testing.T) {
	l := newLog(t)
	for i := 0; i < 10; i++ {
		if err := l.Record(Entry{Action: ActionAllow, Detail: string(rune('a' + i))}); err != nil {
			t.Fatal(err)
		}
	}
	all, err := l.Tail(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 10 {
		t.Fatalf("all = %d, want 10", len(all))
	}
	if all[0].Detail != "a" || all[9].Detail != "j" {
		t.Fatalf("ordering wrong: %q..%q", all[0].Detail, all[9].Detail)
	}
	last, err := l.Tail(3)
	if err != nil {
		t.Fatal(err)
	}
	if len(last) != 3 || last[0].Detail != "h" {
		t.Fatalf("tail(3) = %v", last)
	}
}

func TestTailSkipsAMalformedTrailingRecord(t *testing.T) {
	l := newLog(t)
	_ = l.Record(Entry{Action: ActionAllow, Detail: "good"})
	f, err := os.OpenFile(l.Path(), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	// A half-written record, as a crash mid-append would leave.
	if _, err := f.WriteString(`{"ts":"2026-10-02T00:00`); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	entries, err := l.Tail(10)
	if err != nil {
		t.Fatalf("a truncated final record must not make the log unreadable: %v", err)
	}
	if len(entries) != 1 || entries[0].Detail != "good" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestRecordOnAClosedLogIsAnError(t *testing.T) {
	l := newLog(t)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Record(Entry{Action: ActionAllow}); err == nil {
		t.Fatal("recording to a closed log must be an error, never a silent success")
	}
}

func TestOpenRejectsAnEmptyPath(t *testing.T) {
	if _, err := Open("", Options{}); err == nil {
		t.Fatal("an empty path must be rejected")
	}
}

func TestEntriesFromPathWorksOnAnArbitraryFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path, Options{Node: "n"})
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Record(Entry{Action: ActionGrantCreate, Capability: "files.write"})
	_ = l.Close()

	entries, err := EntriesFromPath(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Capability != "files.write" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestTailOnAMissingFileIsEmptyNotAnError(t *testing.T) {
	l := newLog(t)
	// No records yet: the file exists but is empty.
	entries, err := l.Tail(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if !strings.HasSuffix(l.Path(), "audit.log") {
		t.Fatalf("path = %q", l.Path())
	}
}

func TestMaxBytesWindowDropsPartialFirstLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path, Options{Node: "n", MaxBytes: 200})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		if err := l.Record(Entry{
			Action: ActionAllow, Detail: strings.Repeat("x", 40) + string(rune('a'+i%26)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.Close()
	entries, err := EntriesFromPath(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("the windowed read should still return complete records")
	}
	for _, e := range entries {
		if e.Action == "" {
			t.Fatalf("a partial record leaked through: %+v", e)
		}
	}
}
