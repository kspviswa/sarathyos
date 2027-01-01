// Package config loads the SC's config.yaml.
//
// The shape mirrors the sarathyos seed (server/paths/services/logging sections)
// with SC-specific additions: the gateway URL the node dials OUT to, the local
// control surface the shells talk to (spec section 8.5), and the workspaces
// tools may work in.
//
// Every field has a working default so a bare `sc run` with no config file
// still produces a well-formed, local-only daemon. That matters because the
// control surface must never be silently absent: `scctl` and the shell UI are
// the only management surfaces the node has.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"sarathyos/sc/internal/folders"
)

// Default values. Chosen so the daemon is safe on a fresh host: loopback only,
// no scopes (nothing readable), no capabilities auto-enabled beyond what the
// registry ships as `auto`.
const (
	DefaultGatewayURL     = "ws://127.0.0.1:18790/ws/sc"
	DefaultNodeName       = "sc-node"
	DefaultControlHost    = "127.0.0.1"
	DefaultControlPort    = 17871
	DefaultHeartbeat      = 30 * time.Second
	DefaultWatchdogGrace  = 90 * time.Second
	DefaultDataDir        = "~/.sarathyos"
	DefaultConfigFileName = "config.yaml"
)

// Config is the whole file. Sections are pointers only where "unset" and
// "empty" must be distinguishable; everything else is a value with defaults
// applied by Default().
type Config struct {
	// Node identity. NodeID is derived (host-scoped) when left empty so two
	// daemons on one host cannot collide.
	Node    NodeConfig    `yaml:"node"`
	Gateway GatewayConfig `yaml:"gateway"`
	Control ControlConfig `yaml:"control"`
	// Workspaces maps a name to a folder. The gateway only ever sees the name.
	Workspaces map[string]string `yaml:"workspaces"`
	// Excluded lists folders and files no tool may touch, although a workspace
	// contains them.
	Excluded []string `yaml:"excluded"`
	// Agents says how each coding agent signs in: "login" uses the owner's own setup
	// on this machine, "key" a separate key from 'sc key set'.
	Agents   map[string]string `yaml:"agents"`
	Services []ServiceConfig   `yaml:"services"`
	Paths    PathsConfig       `yaml:"paths"`
	Logging  LoggingConfig     `yaml:"logging"`
}

// NodeConfig is this node's identity as presented to the gateway.
type NodeConfig struct {
	ID      string `yaml:"id"`
	Name    string `yaml:"name"`
	Version string `yaml:"version"`
}

// GatewayConfig is the dial-out target (spec section 5.1). Only ws:// and
// wss:// are accepted: the node must never be configured to listen.
type GatewayConfig struct {
	URL string `yaml:"url"`
	// HeartbeatInterval is the 30s cadence from spec section 5.3.
	HeartbeatInterval Duration `yaml:"heartbeat_interval"`
	// WatchdogGrace is how long the gateway tolerates a missing heartbeat
	// before marking the node offline. Echoed so the two clocks agree.
	WatchdogGrace Duration `yaml:"watchdog_grace"`
	DialTimeout   Duration `yaml:"dial_timeout"`
	// AllowInsecure permits ws:// to another machine. Login proves who is at each
	// end, but only TLS or an encrypted network such as a tailnet stops someone in
	// between from altering what follows.
	AllowInsecure bool `yaml:"allow_insecure"`
}

// ControlConfig is the local control surface shared by scctl and the shell UI
// (spec section 8.5). The bind address is validated: only loopback is allowed.
type ControlConfig struct {
	Enabled bool   `yaml:"enabled"`
	Host    string `yaml:"host"`
	Port    int    `yaml:"port"`
	// Token, when set, must be presented as `Authorization: Bearer <token>`
	// or `?token=`. Empty means OS-local access only (same-user on loopback).
	Token string `yaml:"token"`
}

// ServiceConfig declares a node-local service the SC is willing to expose
// (spec section 9: the node's svc registry, mirrored on the gateway). Declaring
// it here is what makes the node the authority — the gateway can only advertise
// a service that already appears in this list.
type ServiceConfig struct {
	Name      string `yaml:"name"`
	Port      int    `yaml:"port"`
	Host      string `yaml:"host"`
	Type      string `yaml:"type"`
	SchemaURI string `yaml:"schema_uri"`
}

// PathsConfig is local filesystem layout. All default under the data dir.
type PathsConfig struct {
	DataDir  string `yaml:"data_dir"`
	AuditLog string `yaml:"audit_log"`
	Keyring  string `yaml:"keyring"`
	State    string `yaml:"state"`
	// Tools is the folder holding the owner's own tool definitions.
	Tools string `yaml:"tools"`
}

// LoggingConfig mirrors the sarathyos seed.
type LoggingConfig struct {
	Level string `yaml:"level"`
	File  string `yaml:"file"`
}

// Duration is a YAML-friendly time.Duration: accepts "30s" or a plain integer
// count of seconds. Configuration files are written by humans, and both spellings
// are natural in one.
type Duration time.Duration

// D converts back to time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// UnmarshalYAML accepts either a duration string ("30s") or seconds (30).
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw any
	if err := value.Decode(&raw); err != nil {
		return fmt.Errorf("duration must be a string like \"30s\" or a number of seconds: %w", err)
	}
	switch v := raw.(type) {
	case nil:
		*d = 0
		return nil
	case string:
		if v == "" {
			*d = 0
			return nil
		}
		parsed, err := time.ParseDuration(v)
		if err != nil {
			// A bare number in quotes is still a human writing "30" meaning
			// 30 seconds; accept it rather than making them add a unit.
			if secs, serr := strconv.ParseInt(v, 10, 64); serr == nil {
				*d = Duration(time.Duration(secs) * time.Second)
				return nil
			}
			return fmt.Errorf("invalid duration %q: %w", v, err)
		}
		*d = Duration(parsed)
		return nil
	case int:
		*d = Duration(time.Duration(v) * time.Second)
		return nil
	case int64:
		*d = Duration(time.Duration(v) * time.Second)
		return nil
	case float64:
		*d = Duration(time.Duration(v * float64(time.Second)))
		return nil
	default:
		return fmt.Errorf("duration must be a string like \"30s\" or a number of seconds, got %T", raw)
	}
}

// MarshalYAML renders the duration in string form so saved config round-trips.
func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

// Default returns a fully populated Config. It never returns an error: every
// value is safe on its own.
func Default() Config {
	return Config{
		Node: NodeConfig{
			Name:    DefaultNodeName,
			Version: "0.1.0",
		},
		Gateway: GatewayConfig{
			URL:               DefaultGatewayURL,
			HeartbeatInterval: Duration(DefaultHeartbeat),
			WatchdogGrace:     Duration(DefaultWatchdogGrace),
			DialTimeout:       Duration(10 * time.Second),
		},
		Control: ControlConfig{
			Enabled: true,
			Host:    DefaultControlHost,
			Port:    DefaultControlPort,
		},
		Paths: PathsConfig{
			DataDir: DefaultDataDir,
		},
		Logging: LoggingConfig{
			Level: "INFO",
			File:  "~/.sarathyos/logs/sc.log",
		},
	}
}

// Load reads path and applies defaults for anything the file omits.
// A missing file is not an error: the defaults are a valid configuration.
func Load(path string) (Config, error) {
	cfg := Default()
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, cfg.Normalize()
		}
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	// Unknown keys are refused: a misspelled setting in a file that decides what
	// this machine exposes must not be ignored quietly.
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := cfg.Normalize(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Save writes the config back to path with 0600 permissions: it can carry a
// control-surface token.
func (c Config) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	body, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return fmt.Errorf("write config %s: %w", path, err)
	}
	return nil
}

// Normalize fills derived values and rejects unsafe settings.
func (c *Config) Normalize() error {
	if c.Node.Name == "" {
		c.Node.Name = DefaultNodeName
	}
	if c.Node.Version == "" {
		c.Node.Version = "0.1.0"
	}
	if c.Node.ID == "" {
		// Host-scoped default: same host, two daemons would collide, which is
		// exactly what we want to hear about loudly rather than silently pair.
		host, err := os.Hostname()
		if err != nil || strings.TrimSpace(host) == "" {
			host = "localhost"
		}
		c.Node.ID = sanitizeID(host)
	}
	if c.Gateway.URL == "" {
		c.Gateway.URL = DefaultGatewayURL
	}
	if !nodeID.MatchString(c.Node.ID) {
		return fmt.Errorf("node.id %q must be letters, digits, '.', '_' or '-', at most 128", c.Node.ID)
	}
	if err := c.CheckGateway(); err != nil {
		return err
	}
	if c.Gateway.HeartbeatInterval <= 0 {
		c.Gateway.HeartbeatInterval = Duration(DefaultHeartbeat)
	}
	if c.Gateway.WatchdogGrace <= 0 {
		c.Gateway.WatchdogGrace = Duration(DefaultWatchdogGrace)
	}
	if c.Gateway.DialTimeout <= 0 {
		c.Gateway.DialTimeout = Duration(10 * time.Second)
	}
	if c.Paths.DataDir == "" {
		c.Paths.DataDir = DefaultDataDir
	}
	dataDir, err := Expand(c.Paths.DataDir)
	if err != nil {
		return err
	}
	c.Paths.DataDir = dataDir
	if c.Paths.AuditLog == "" {
		c.Paths.AuditLog = filepath.Join(dataDir, "audit.log")
	} else if expanded, err := Expand(c.Paths.AuditLog); err == nil {
		c.Paths.AuditLog = expanded
	}
	if c.Paths.Keyring == "" {
		c.Paths.Keyring = filepath.Join(dataDir, "keyring.json")
	} else if expanded, err := Expand(c.Paths.Keyring); err == nil {
		c.Paths.Keyring = expanded
	}
	if c.Paths.State == "" {
		c.Paths.State = filepath.Join(dataDir, "state.json")
	} else if expanded, err := Expand(c.Paths.State); err == nil {
		c.Paths.State = expanded
	}
	if c.Logging.Level == "" {
		c.Logging.Level = "INFO"
	}
	if c.Logging.File != "" {
		if expanded, err := Expand(c.Logging.File); err == nil {
			c.Logging.File = expanded
		}
	}

	if c.Control.Enabled {
		if c.Control.Host == "" {
			c.Control.Host = DefaultControlHost
		}
		if !isLoopback(c.Control.Host) {
			return fmt.Errorf(
				"control.host %q is not loopback: the control surface is local-only by design (spec 8.5)",
				c.Control.Host)
		}
		if c.Control.Port <= 0 || c.Control.Port > 65535 {
			return fmt.Errorf("control.port %d out of range", c.Control.Port)
		}
	}
	if c.Paths.Tools == "" {
		c.Paths.Tools = filepath.Join(dataDir, "tools.d")
	} else if expanded, err := Expand(c.Paths.Tools); err == nil {
		c.Paths.Tools = expanded
	}
	for name, how := range c.Agents {
		if how != AgentLogin && how != AgentKey {
			return fmt.Errorf("agents.%s: %q must be %s or %s", name, how, AgentLogin, AgentKey)
		}
	}
	return c.resolveWorkspaces()
}

// How a coding agent signs in.
const (
	AgentLogin = "login"
	AgentKey   = "key"
)

var (
	nodeID        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	workspaceName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

// resolveWorkspaces turns every workspace into an absolute path and refuses one
// that would expose the daemon's own files. That also rules out the home folder
// in the usual layout, and with it SSH keys and shell startup files.
func (c *Config) resolveWorkspaces() error {
	out := make(map[string]string, len(c.Workspaces))
	for name, raw := range c.Workspaces {
		if !workspaceName.MatchString(name) {
			return fmt.Errorf("workspace name %q must be lower case letters, digits, '-' or '_'", name)
		}
		path, err := Expand(raw)
		if err != nil {
			return err
		}
		if !filepath.IsAbs(path) {
			return fmt.Errorf("workspace %s: %q must be an absolute path or start with ~/", name, raw)
		}
		path = filepath.Clean(path)
		for _, private := range []string{c.Paths.DataDir, c.Paths.Tools, filepath.Dir(c.Paths.Keyring), filepath.Dir(c.Paths.State)} {
			if folders.Overlap(path, private) {
				return fmt.Errorf("workspace %s: %s overlaps the client's own files in %s; choose a project folder",
					name, path, private)
			}
		}
		out[name] = path
	}
	c.Workspaces = out

	excluded := make([]string, 0, len(c.Excluded))
	for _, raw := range c.Excluded {
		path, err := Expand(raw)
		if err != nil {
			return err
		}
		if !filepath.IsAbs(path) {
			return fmt.Errorf("excluded: %q must be an absolute path or start with ~/", raw)
		}
		path = folders.Real(path)
		for name, ws := range out {
			if folders.Inside(path, ws) {
				return fmt.Errorf("excluded: %s contains the whole workspace %s; remove the workspace instead", path, name)
			}
		}
		if !slices.Contains(excluded, path) {
			excluded = append(excluded, path)
		}
	}
	c.Excluded = excluded
	return nil
}

// ControlAddr is the host:port the control surface binds.
func (c Config) ControlAddr() string {
	return fmt.Sprintf("%s:%d", c.Control.Host, c.Control.Port)
}

// Expand resolves a leading ~ against the current user's home directory.
func Expand(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home for %q: %w", path, err)
		}
		if path == "~" {
			return home, nil
		}
		return filepath.Join(home, strings.TrimPrefix(path, "~/")), nil
	}
	return path, nil
}

func isLoopback(host string) bool {
	switch strings.ToLower(strings.Trim(host, "[]")) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return strings.HasPrefix(host, "127.")
}

// CheckGateway enforces that the node is a client, always, and that what it says
// after login cannot be altered on the way.
func (c Config) CheckGateway() error {
	u, err := url.Parse(c.Gateway.URL)
	if err != nil {
		return fmt.Errorf("gateway.url %q: %w", c.Gateway.URL, err)
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return fmt.Errorf("gateway.url %q must use ws:// or wss:// (the SC dials out only)", c.Gateway.URL)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("gateway.url %q has no host", c.Gateway.URL)
	}
	ip := net.ParseIP(u.Hostname())
	local := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
	if u.Scheme == "ws" && !local && !c.Gateway.AllowInsecure {
		return fmt.Errorf("gateway.url %q is not encrypted; use wss://, or set gateway.allow_insecure: true "+
			"if the connection already runs inside an encrypted network such as a tailnet", c.Gateway.URL)
	}
	return nil
}

// sanitizeID coerces a hostname into a node id safe for the schema's
// capability/grant fields and for use as a map key.
func sanitizeID(in string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(in) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == '.':
			b.WriteRune('-')
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "sc-node"
	}
	return out
}
