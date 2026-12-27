package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/folders"
	"sarathyos/sc/internal/jobs"
	"sarathyos/sc/internal/protocol"
)

func (h *harness) put(rel, body string) {
	h.t.Helper()
	path := filepath.Join(h.ws, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) exclude(rel string) {
	ws, _, _ := h.core.folders()
	h.core.SetFolders(ws, []string{folders.Real(filepath.Join(h.ws, rel))})
}

func TestExcludedPathsAreOutOfReach(t *testing.T) {
	h := newHarness(t)
	h.put("src/keys/id", "secret")
	h.put("src/main.go", "ok")
	h.put(".git/objects/x", "a copy of the secret")
	if err := os.Symlink(filepath.Join(h.ws, "src", "keys"), filepath.Join(h.ws, "shortcut")); err != nil {
		t.Fatal(err)
	}
	h.on("files.read", "files.write", "t.auto")
	h.exclude("src/keys")

	for i, path := range []string{"src/keys/id", "src/KEYS/id", "src/x/../keys/id", "shortcut/id", ".git/objects/x"} {
		id := string(rune('a' + i))
		h.call(id, "files.read", "app", map[string]any{"path": path})
		// On a disk that tells case apart there is no src/KEYS, which is as good.
		if got := h.codes(id); got != protocol.CodeScopeViolation && got != protocol.CodeNotFound {
			t.Errorf("reading %s: %s", path, got)
		}
	}
	h.call("w", "files.write", "app", map[string]any{"path": "src/keys/new", "content": "x"})
	if got := h.codes("w"); got != protocol.CodeScopeViolation {
		t.Errorf("a write into an excluded folder was answered %s, so the owner would be asked about it", got)
	}
	h.call("ok", "files.read", "app", map[string]any{"path": "src/main.go"})
	if got := h.codes("ok"); got != "ok" {
		t.Errorf("the rest of the folder stopped working: %s", got)
	}

	// t.auto is not confined, so nothing keeps it out of src/keys.
	h.submit("j", "t.auto", "app", nil)
	h.ended("j")
	if last := h.last("j"); last.State != jobs.StateFailed || last.Code != protocol.CodeDisabled {
		t.Errorf("a tool that cannot be held back ran: %+v", last)
	}
	for _, offer := range h.core.Offer() {
		if offer["name"] == "t.auto" {
			t.Error("the gateway is still offered a tool that will be refused")
		}
	}
}

func TestFolderChangesStopWhatBeganUnderTheOldRules(t *testing.T) {
	for name, change := range map[string]func(h *harness){
		"removed":  func(h *harness) { h.core.SetFolders(map[string]string{"other": h.core.workspaces["other"]}, nil) },
		"excluded": func(h *harness) { h.exclude("keys") },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.on("t.slow", "t.ask")
			h.submit("running", "t.slow", "app", nil)
			h.submit("waiting", "t.ask", "app", nil)
			h.waitFor("the job", func() bool { return strings.Contains(h.states("running"), "running") })
			h.pendingID()
			change(h)
			h.ended("running")
			h.ended("waiting")
			if n := len(h.core.PendingApprovals()); n != 0 {
				t.Errorf("%d requests still wait; a late yes would act in the old folder", n)
			}
		})
	}
}

func TestAnUnrelatedFolderChangeStopsNothing(t *testing.T) {
	h := newHarness(t)
	h.on("t.slow")
	h.submit("running", "t.slow", "app", nil)
	h.waitFor("the job", func() bool { return strings.Contains(h.states("running"), "running") })
	h.core.SetFolders(map[string]string{"app": h.ws}, nil)
	if got := h.states("running"); strings.Contains(got, jobs.StateCanceled) {
		t.Errorf("a job in another folder was stopped: %s", got)
	}
}

// A job is planned, then started. A change in between must win.
func TestAJobPlannedUnderOldFoldersDoesNotStart(t *testing.T) {
	h := newHarness(t)
	h.on("t.auto")
	req := jobRequest{JobID: "late", Capability: "t.auto", Workspace: "app", Arguments: map[string]any{"word": "a"}}
	if _, err := h.core.jb.Submit(req.JobID, req.Capability, req.Workspace); err != nil {
		t.Fatal(err)
	}
	cmd, loc, err := h.core.planJob(req)
	if err != nil {
		t.Fatal(err)
	}
	h.exclude("keys")
	h.core.startJob(req, cmd, loc.folderRev, allowlist.Decision{Code: allowlist.CodeAllow})
	h.ended("late")
	if last := h.last("late"); last.State != jobs.StateFailed || last.Code != protocol.CodeDenied {
		t.Errorf("it ran: %+v", last)
	}
}
