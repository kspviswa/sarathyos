package main

import (
	"path/filepath"
	"testing"
)

// A client started for a trial must not use the owner's real keys, permissions or log.
func TestDataDirFromTheEnvironmentMovesEverything(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SC_DATA_DIR", dir)
	t.Setenv("SC_CONFIG", "")
	cfg, path, err := loadConfig(commonFlags{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, cfg.Paths.Keyring, cfg.Paths.State, cfg.Paths.AuditLog, cfg.Paths.Tools} {
		if filepath.Dir(p) != dir {
			t.Errorf("%s is outside %s", p, dir)
		}
	}
}
