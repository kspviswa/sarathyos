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
	if len(cfg.Scopes) != 0 {
		t.Errorf("a fresh node must have no scopes, got %v", cfg.Scopes)
	}
}

func TestFullFileParses(t *testing.T) {
	path := writeConfig(t, `
node:
  id: home-mac
  name: home mac
gateway:
  url: wss://gw.example/sc
  heartbeat_interval: 15s
  watchdog_grace: 1m
control:
  enabled: true
  host: 127.0.0.1
  port: 9999
  token: local-token
scopes:
  - ~/ws
  - /tmp/shared
services:
  - name: searxng
    port: 8888
    type: http
policy:
  default_risk: ask
  auto_grant_on_pair:
    - files.read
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
	scopes, err := cfg.ScopeList()
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 2 || !strings.HasSuffix(scopes[0], "/ws") || scopes[0] == "~/ws" {
		t.Errorf("scopes = %v (must be expanded)", scopes)
	}
	if len(cfg.Services) != 1 || cfg.Services[0].Name != "searxng" {
		t.Errorf("services = %+v", cfg.Services)
	}
	if len(cfg.Policy.AutoGrantOnPair) != 1 {
		t.Errorf("auto_grant_on_pair = %v", cfg.Policy.AutoGrantOnPair)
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

func TestInvalidRiskIsRejected(t *testing.T) {
	path := writeConfig(t, "policy:\n  default_risk: whatever\n")
	if _, err := Load(path); err == nil {
		t.Fatal("an unknown risk class must be rejected")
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
