package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFolderEditsLeaveTheRestOfTheFileAlone(t *testing.T) {
	dir := t.TempDir()
	path, app := filepath.Join(dir, "conf", "config.yaml"), filepath.Join(dir, "app")
	if err := os.MkdirAll(filepath.Join(app, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	const mine = "# my machine\nnode:\n  name: desk # the old one\nworkspaces: {}\n"
	if err := os.WriteFile(path, []byte(mine), 0o600); err != nil {
		t.Fatal(err)
	}
	steps := []error{
		AddWorkspace(path, "app", app),
		AddWorkspace(path, "yes", app), // would be a boolean if written bare
		SetExcluded(path, filepath.Join(app, "keys"), true),
	}
	for i, err := range steps {
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	if err := AddWorkspace(path, "app", dir); err == nil {
		t.Error("an existing name was silently pointed at another folder")
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "# my machine") || !strings.Contains(string(raw), "# the old one") {
		t.Errorf("the owner's comments are gone:\n%s", raw)
	}
	if strings.Contains(string(raw), "heartbeat") {
		t.Errorf("defaults were frozen into the file:\n%s", raw)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	if cfg.Workspaces["app"] != app || cfg.Workspaces["yes"] != app || len(cfg.Excluded) != 1 {
		t.Errorf("read back %v, excluded %v", cfg.Workspaces, cfg.Excluded)
	}
	if err := RemoveWorkspace(path, "app"); err != nil {
		t.Fatal(err)
	}
	if err := SetExcluded(path, filepath.Join(app, "KEYS", "..", "keys"), false); err != nil {
		t.Fatal(err)
	}
	if cfg, _ = Load(path); len(cfg.Workspaces) != 1 || len(cfg.Excluded) != 0 {
		t.Errorf("after removal: %v, excluded %v", cfg.Workspaces, cfg.Excluded)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v; the file can hold a token", st.Mode())
	}
}

func TestFolderEditsWithoutAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "config.yaml")
	folder := t.TempDir()
	if err := AddWorkspace(path, "app", folder); err != nil {
		t.Fatal(err)
	}
	if cfg, err := Load(path); err != nil || cfg.Workspaces["app"] != folder {
		t.Errorf("read back %v, %v", cfg.Workspaces, err)
	}
}

func TestExcludingAWholeWorkspaceIsRefused(t *testing.T) {
	dir := t.TempDir()
	c := Default()
	c.Paths.DataDir = t.TempDir()
	c.Workspaces = map[string]string{"app": filepath.Join(dir, "app")}
	c.Excluded = []string{dir}
	if err := c.Normalize(); err == nil {
		t.Error("a workspace nothing can use was accepted")
	}
}
