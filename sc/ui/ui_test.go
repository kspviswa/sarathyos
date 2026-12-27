package ui

import (
	"io/fs"
	"strings"
	"testing"
)

func read(t *testing.T, name string) string {
	t.Helper()
	body, err := fs.ReadFile(FS(), name)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestAllShellAssetsAreEmbedded(t *testing.T) {
	names := Names()
	if len(names) != 3 {
		t.Fatalf("embedded assets = %v, want index.html + app.js + styles.css", names)
	}
	for _, want := range []string{"index.html", "app.js", "styles.css"} {
		if len(read(t, want)) < 200 {
			t.Errorf("%s looks like a stub (%d bytes)", want, len(read(t, want)))
		}
	}
}

func TestShellHasEverySpecScreen(t *testing.T) {
	js := read(t, "app.js")
	// Approvals are answered here, so losing that screen would leave requests stuck.
	for _, screen := range []string{
		"Status", "Approvals", "Folders", "Tools", "Grants", "Jobs", "Logs",
	} {
		if !strings.Contains(js, screen) {
			t.Errorf("shell is missing the %q screen", screen)
		}
	}
	for _, id := range []string{"status", "approvals", "folders", "tools", "grants", "jobs", "logs"} {
		if !strings.Contains(js, `id: "`+id+`"`) {
			t.Errorf("no route for screen %q", id)
		}
	}
}

func TestShellOnlyTalksToTheLocalDaemon(t *testing.T) {
	js := read(t, "app.js")
	// The shell must never reach the gateway. A hard-coded ws:// or wss:// host,
	// or an absolute external URL, would break that guarantee.
	for _, forbidden := range []string{"ws://", "wss://", "https://", "http://"} {
		if strings.Contains(js, forbidden) {
			t.Errorf("app.js references %q — the shell talks only to the local daemon", forbidden)
		}
	}
	if !strings.Contains(js, `API_BASE = "./api"`) {
		t.Error("the shell must use a relative API base so it works under any host")
	}
}

func TestShellLoadsNoExternalAssets(t *testing.T) {
	html := read(t, "index.html")
	for _, forbidden := range []string{"//cdn", "http://", "https://", "integrity="} {
		if strings.Contains(html, forbidden) {
			t.Errorf("index.html references %q — the shell must be self-contained for Tauri", forbidden)
		}
	}
	if !strings.Contains(html, `href="./styles.css"`) || !strings.Contains(html, `src="./app.js"`) {
		t.Error("index.html must reference its sibling assets relatively")
	}
}

func TestShellRendersEmptyStates(t *testing.T) {
	js := read(t, "app.js")
	if !strings.Contains(js, "emptyState") {
		t.Error("the shell must have a first-class empty state, not a spinner that never resolves")
	}
	// One per screen that can legitimately be empty.
	uses := strings.Count(js, "emptyState(")
	if uses < 6 {
		t.Errorf("only %d emptyState() uses; each screen needs one", uses)
	}
}

func TestStylesAreSelfContained(t *testing.T) {
	css := read(t, "styles.css")
	if strings.Contains(css, "@import") {
		t.Error("styles.css must not import anything")
	}
	if !strings.Contains(css, ":root") {
		t.Error("styles.css should define its palette as custom properties")
	}
}
