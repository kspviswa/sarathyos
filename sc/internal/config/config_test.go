package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMissingFileYieldsUsableDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if err != nil {
		t.Fatalf("a missing config must not be fatal: %v", err)
	}
	if cfg.Node.ID == "" {
		t.Error("a node id must always be derived")
	}
	if cfg.Control.Host != DefaultControlHost {
		t.Errorf("control host = %q, want the loopback default", cfg.Control.Host)
	}
	if !cfg.Control.Enabled {
		t.Error("the control surface should be on by default: it is the only management path")
	}
	if len(cfg.Workspaces) != 0 {
		t.Errorf("a fresh node must expose no folder, got %v", cfg.Workspaces)
	}
}

func TestFullFileParses(t *testing.T) {
	path := writeConfig(t, `
node:
  id: home-mac
  name: home mac
gateway:
  url: wss://gw.example/ws/sc
  heartbeat_interval: 15s
  watchdog_grace: 1m
control:
  enabled: true
  host: 127.0.0.1
  port: 9999
  token: local-token
workspaces:
  app: ~/ws/app
  shared: /tmp/shared
services:
  - name: searxng
    port: 8888
    type: http
paths:
  data_dir: "~/.sarathyos"
logging:
  level: DEBUG
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Node.ID != "home-mac" || cfg.Node.Name != "home mac" {
		t.Errorf("node = %+v", cfg.Node)
	}
	if cfg.Gateway.HeartbeatInterval.D() != 15*time.Second {
		t.Errorf("heartbeat = %v", cfg.Gateway.HeartbeatInterval)
	}
	if cfg.Gateway.WatchdogGrace.D() != time.Minute {
		t.Errorf("grace = %v", cfg.Gateway.WatchdogGrace)
	}
	if cfg.Control.Port != 9999 || cfg.Control.Token != "local-token" {
		t.Errorf("control = %+v", cfg.Control)
	}
	if app := cfg.Workspaces["app"]; !filepath.IsAbs(app) || !strings.HasSuffix(app, "/ws/app") {
		t.Errorf("workspaces = %v (~ must be expanded)", cfg.Workspaces)
	}
	if len(cfg.Services) != 1 || cfg.Services[0].Name != "searxng" {
		t.Errorf("services = %+v", cfg.Services)
	}
	if !strings.HasPrefix(cfg.Paths.AuditLog, os.Getenv("HOME")) {
		t.Errorf("audit log path not expanded: %q", cfg.Paths.AuditLog)
	}
	if cfg.Logging.Level != "DEBUG" {
		t.Errorf("level = %q", cfg.Logging.Level)
	}
}

func TestDurationAcceptsSecondsAsANumber(t *testing.T) {
	path := writeConfig(t, "gateway:\n  heartbeat_interval: 45\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Gateway.HeartbeatInterval.D() != 45*time.Second {
		t.Fatalf("heartbeat = %v, want 45s", cfg.Gateway.HeartbeatInterval)
	}
}

func TestGatewayURLMustBeWebSocket(t *testing.T) {
	for _, url := range []string{"http://gw/sc", "tcp://gw:1", "gw.example/sc", "wss://"} {
		path := writeConfig(t, "gateway:\n  url: \""+url+"\"\n")
		if _, err := Load(path); err == nil {
			t.Errorf("gateway.url %q must be rejected: the SC dials out over ws/wss only", url)
		}
	}
}

func TestControlHostMustBeLoopback(t *testing.T) {
	path := writeConfig(t, "control:\n  host: 0.0.0.0\n  port: 17871\n")
	_, err := Load(path)
	if err == nil {
		t.Fatal("binding the control surface off-loopback must be rejected (spec 8.5)")
	}
	if !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("error should explain: %v", err)
	}
	for _, host := range []string{"127.0.0.1", "127.0.0.5", "localhost", "::1"} {
		path := writeConfig(t, "control:\n  host: \""+host+"\"\n  port: 17871\n")
		if _, err := Load(path); err != nil {
			t.Errorf("loopback host %q should be accepted: %v", host, err)
		}
	}
}

func TestBadPortIsRejected(t *testing.T) {
	path := writeConfig(t, "control:\n  port: 99999\n")
	if _, err := Load(path); err == nil {
		t.Fatal("an out-of-range port must be rejected")
	}
}

func TestSaveAndReloadRoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := Default()
	cfg.Node.ID = "n1"
	cfg.Control.Token = "tok"
	cfg.Gateway.HeartbeatInterval = Duration(12 * time.Second)
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("saved config mode = %04o, want 0600 (it can hold a token)", st.Mode().Perm())
	}
	back, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if back.Node.ID != "n1" || back.Control.Token != "tok" {
		t.Fatalf("round trip lost data: %+v", back)
	}
	if back.Gateway.HeartbeatInterval.D() != 12*time.Second {
		t.Fatalf("duration round trip = %v", back.Gateway.HeartbeatInterval)
	}
}

func TestControlAddr(t *testing.T) {
	cfg := Default()
	cfg.Control.Port = 1234
	if got := cfg.ControlAddr(); got != "127.0.0.1:1234" {
		t.Fatalf("ControlAddr = %q", got)
	}
}

func TestParseErrorIsReported(t *testing.T) {
	path := writeConfig(t, "node:\n\tid: oops\n  name: broken\n")
	if _, err := Load(path); err == nil {
		t.Fatal("malformed YAML must be an error, not a silent default")
	}
}

// A workspace that reaches the daemon's own folder would let a remote file tool
// read the node's key or rewrite its policy.
func TestWorkspaceMayNotReachTheClientsOwnFiles(t *testing.T) {
	root := t.TempDir()
	data, project := filepath.Join(root, "home", "data"), filepath.Join(root, "home", "project")
	for _, d := range []string{data, project} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(filepath.Join(root, "home"), link); err != nil {
		t.Fatal(err)
	}
	for path, ok := range map[string]bool{
		project: true, data: false, filepath.Join(data, "sub"): false, filepath.Join(root, "home"): false,
		link: false, "/": false, "relative/dir": false,
	} {
		_, err := Load(writeConfig(t, "paths: {data_dir: \""+data+"\"}\nworkspaces: {app: \""+path+"\"}\n"))
		if (err == nil) != ok {
			t.Errorf("workspace %s: err = %v, want ok=%v", path, err, ok)
		}
	}
}

func TestUnencryptedGatewayNeedsAnExplicitChoice(t *testing.T) {
	for body, ok := range map[string]bool{
		"{url: \"ws://127.0.0.1:1/sc\"}":                          true,
		"{url: \"ws://localhost:1/sc\"}":                          true,
		"{url: \"wss://gw.example/sc\"}":                          true,
		"{url: \"ws://100.64.0.1:1/sc\"}":                         false,
		"{url: \"ws://localhost.evil.example/sc\"}":               false,
		"{url: \"ws://100.64.0.1:1/sc\", allow_insecure: true}":   true,
		"{url: \"http://100.64.0.1:1/sc\", allow_insecure: true}": false,
	} {
		if _, err := Load(writeConfig(t, "gateway: "+body+"\n")); (err == nil) != ok {
			t.Errorf("%s: err = %v, want ok=%v", body, err, ok)
		}
	}
}

func TestMisspelledSettingsAreRefused(t *testing.T) {
	if _, err := Load(writeConfig(t, "scopes: [/tmp]\n")); err == nil || !strings.Contains(err.Error(), "scopes") {
		t.Fatalf("an unknown setting must be named, not ignored: %v", err)
	}
}
