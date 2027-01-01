// Command sc is the Sarathy Client: the daemon, pairing, and the owner's commands.
//
// The daemon dials OUT to the gateway, serves the local control surface on
// 127.0.0.1, and enforces the owner's policy on every call (docs/DESIGN.md).
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/audit"
	"sarathyos/sc/internal/capabilities"
	"sarathyos/sc/internal/config"
	"sarathyos/sc/internal/control"
	"sarathyos/sc/internal/core"
	"sarathyos/sc/internal/ctl"
	"sarathyos/sc/internal/identity"
	"sarathyos/sc/internal/jobs"
	"sarathyos/sc/internal/keyring"
	"sarathyos/sc/internal/protocol"
	"sarathyos/sc/internal/registry"
	"sarathyos/sc/internal/svcproxy"
)

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = runCommand(os.Args[2:])
	case "pair":
		err = pairCommand(os.Args[2:])
	case "unpair":
		err = unpairCommand(os.Args[2:])
	case "key":
		err = keyCommand(os.Args[2:])
	case "address":
		err = addressCommand(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("sc %s (envelope v%d, schema registry v%d)\n",
			core.Version, protocol.Version, protocol.RegistryVersion)
	case "help", "--help", "-h":
		usage(os.Stdout)
	default:
		// Everything else manages the running daemon.
		err = ctl.Run("sc", os.Args[1:])
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "sc: %v\n", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `sc: Sarathy Client

  sc pair    [--gateway URL] [--wait 1h]   join a gateway
  sc run                                   run the client
  sc unpair                                forget the gateway
  sc key set <tool> [--as NAME]            give a coding agent a separate key
  sc key remove <tool>
  sc version

  These also take --config, --data-dir.

`)
	fmt.Fprint(w, ctl.Commands)
}

type commonFlags struct {
	configPath string
	gateway    string
	dataDir    string
}

func addCommon(fs *flag.FlagSet, f *commonFlags) {
	fs.StringVar(&f.configPath, "config", "", "path to config.yaml (default: <data-dir>/config.yaml)")
	fs.StringVar(&f.gateway, "gateway", "", "override gateway.url")
	fs.StringVar(&f.dataDir, "data-dir", "", "override paths.data_dir")
}

// loadConfig resolves the config path, applying flag overrides on top.
func loadConfig(f commonFlags) (config.Config, string, error) {
	// Treated like --data-dir from here on. If it chose only the config file, a second
	// client would run with the first one's keys, permissions and log.
	if f.dataDir == "" {
		f.dataDir = os.Getenv("SC_DATA_DIR")
	}
	dir := f.dataDir
	if dir == "" {
		dir = config.DefaultDataDir
	}
	expanded, err := config.Expand(dir)
	if err != nil {
		return config.Config{}, "", err
	}
	path := f.configPath
	if path == "" {
		if fromEnv := os.Getenv("SC_CONFIG"); fromEnv != "" {
			path = fromEnv
		} else {
			path = filepath.Join(expanded, config.DefaultConfigFileName)
		}
	}
	cfg, err := config.Load(path)
	if err != nil {
		return config.Config{}, path, err
	}
	if f.dataDir != "" {
		expanded, err := config.Expand(f.dataDir)
		if err != nil {
			return config.Config{}, path, err
		}
		cfg.Paths.DataDir = expanded
		cfg.Paths.AuditLog = filepath.Join(expanded, "audit.log")
		cfg.Paths.Keyring = filepath.Join(expanded, "keyring.json")
		cfg.Paths.State = filepath.Join(expanded, "state.json")
		cfg.Paths.Tools = filepath.Join(expanded, "tools.d")
	}
	if f.gateway != "" {
		cfg.Gateway.URL = f.gateway
	}
	if env := os.Getenv("SC_GATEWAY_URL"); env != "" && f.gateway == "" {
		cfg.Gateway.URL = env
	}
	if env := os.Getenv("SC_CONTROL_TOKEN"); env != "" {
		cfg.Control.Token = env
	}
	// Overrides were applied after Load checked the file, so check them too.
	if err := cfg.Normalize(); err != nil {
		return config.Config{}, path, err
	}
	return cfg, path, nil
}

// ------------------------------------------------------------------ the daemon

// daemon owns every long-lived component and implements control.Backend, so the
// control surface reads and mutates the same state the engine enforces on.
type daemon struct {
	cfg config.Config
	log *slog.Logger

	reg        *registry.Registry
	pol        *allowlist.Engine
	aud        *audit.Log
	jobs       *jobs.Manager
	svc        *svcproxy.Registry
	keys       *keyring.Store
	id         *identity.Identity
	core       *core.Core
	codec      *protocol.Codec
	ctl        *control.Server
	toolErrors []string
	custom     map[string]bool
	templates  *jobs.Templates
	cfgPath    string

	// changeMu makes one folder change at a time; foldMu guards cfg.Workspaces and
	// cfg.Excluded, the only parts of cfg that change while running.
	changeMu sync.Mutex
	foldMu   sync.RWMutex

	mu       sync.Mutex
	stopLink context.CancelFunc
	pairing  pairing
}

func (d *daemon) Logs(limit int) ([]audit.Entry, error) { return d.aud.Tail(limit) }
func (d *daemon) PendingApprovals() []map[string]any    { return d.core.PendingApprovals() }
func (d *daemon) ProtocolVersion() int                  { return protocol.Version }
func (d *daemon) ToolErrors() []string                  { return d.toolErrors }

func (d *daemon) Decide(id string, dec core.Decision) error { return d.core.Decide(id, dec) }

func (d *daemon) Snapshot() map[string]any {
	snap := d.core.Snapshot()
	// The app's copy is not on PATH, so the page needs this to name a command that works.
	if program, err := os.Executable(); err == nil {
		snap["program"] = program
	}
	return snap
}

func (d *daemon) Workspaces() []string {
	workspaces, _ := d.folderConfig()
	out := make([]string, 0, len(workspaces))
	for name := range workspaces {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (d *daemon) Tools() []map[string]any {
	list := d.reg.List()
	out := make([]map[string]any, 0, len(list))
	for _, c := range list {
		entry, _ := d.pol.AllowlistFor(c.Name)
		on := d.core.WorkspaceNames(entry.Scopes)
		tool := map[string]any{
			"name": c.Name, "title": c.Title, "description": c.Description, "risk": c.Risk,
			"missing": d.missing(c), "on": entry.Enabled,
			"needs_workspace": c.NeedsWorkspace, "workspaces": on,
			"blocked": d.blockedIn(c, on), "keeps_out": c.KeepsOut,
			"software": c.Provider, "software_version": c.ProviderVersion, "custom": d.custom[c.Name],
			"modes": d.modes(c, entry, on),
		}
		if t, ok := d.templates.Get(c.Name); ok && len(t.Keys) > 0 {
			_, _, stored := d.toolKey(c.Name)
			tool["sign_in"], tool["has_key"] = d.agentLogin(c.Name), stored
		}
		out = append(out, tool)
	}
	return out
}

// modes says, for each folder a tool is on in, whether it asks. The key is empty for
// a tool that needs no folder.
func (d *daemon) modes(c registry.Capability, entry allowlist.Entry, on []string) map[string]any {
	out := map[string]any{}
	if !entry.Enabled {
		return out
	}
	paths, _ := d.folderConfig()
	mode := func(name, path string) {
		m := map[string]any{"mode": allowlist.ConsentFree}
		if d.pol.Asks(c.Name, path) {
			if g, ok := d.pol.StandingGrant(c.Name, path); !ok {
				m["mode"] = allowlist.ConsentAsk
			} else if g.Expires != nil {
				m["until"] = *g.Expires
			}
		}
		out[name] = m
	}
	if !c.NeedsWorkspace {
		mode("", "")
	}
	for _, name := range on {
		mode(name, paths[name])
	}
	return out
}

// missing says why a tool cannot be used on this machine, or is empty.
func (d *daemon) missing(c registry.Capability) string {
	if c.State != registry.StateEnabled {
		return "not installed"
	}
	t, ok := d.templates.Get(c.Name)
	if !ok {
		return ""
	}
	if t.Sandbox != nil && jobs.SandboxAvailable() != nil {
		return "needs a sandbox"
	}
	if len(t.Keys) > 0 && d.agentLogin(c.Name) == config.AgentKey {
		if _, _, ok := d.toolKey(c.Name); !ok {
			return "needs a key"
		}
	}
	return ""
}

// agentLogin is how a coding agent signs in. A key stored before this was a choice
// stays in use until the owner says otherwise.
func (d *daemon) agentLogin(tool string) string {
	if how := d.config().Agents[tool]; how != "" {
		return how
	}
	if _, _, ok := d.toolKey(tool); ok {
		return config.AgentKey
	}
	return config.AgentLogin
}

// SetAgentLogin is the owner's choice between their own setup and a separate key.
func (d *daemon) SetAgentLogin(tool, how string) error {
	if t, ok := d.templates.Get(tool); !ok || len(t.Keys) == 0 {
		return fmt.Errorf("%s does not sign in to anything", tool)
	}
	if how != config.AgentLogin && how != config.AgentKey {
		return fmt.Errorf("sign_in must be %s or %s", config.AgentLogin, config.AgentKey)
	}
	d.changeMu.Lock()
	defer d.changeMu.Unlock()
	if err := config.SetAgent(d.cfgPath, tool, how); err != nil {
		return err
	}
	d.foldMu.Lock()
	next := maps.Clone(d.cfg.Agents)
	if next == nil {
		next = map[string]string{}
	}
	next[tool] = how
	d.cfg.Agents = next
	d.foldMu.Unlock()
	return d.aud.Record(audit.Entry{
		Action: audit.ActionCapability, Outcome: audit.OutcomeOK, Actor: "owner",
		Capability: tool, Detail: "signs in with: " + how,
	})
}

// toolKey reads the store again each time: 'sc key' runs beside the daemon.
func (d *daemon) toolKey(tool string) (name, value string, ok bool) {
	if err := d.keys.Reload(); err != nil {
		d.log.Error("the keyring could not be read", "err", err)
		return "", "", false
	}
	return strings.Cut(d.keys.GetDefault(keyring.ToolKeyPrefix+tool, ""), "=")
}

// SetTool turns a tool on in the named workspaces, or off, and tells the gateway.
func (d *daemon) SetTool(name string, on bool, workspaces []string) error {
	d.changeMu.Lock()
	defer d.changeMu.Unlock()
	c, ok := d.reg.Get(name)
	if !ok {
		return fmt.Errorf("no tool named %q", name)
	}
	detail := "tool turned off"
	if !on {
		if entry, _ := d.pol.AllowlistFor(name); !entry.Enabled {
			return nil
		}
		if err := d.pol.RemoveAllowlist(name); err != nil {
			return err
		}
	} else {
		if err := d.ready(c); err != nil {
			return err
		}
		if !c.NeedsWorkspace && len(workspaces) > 0 {
			return fmt.Errorf("%s does not take a workspace", name)
		}
		// Written out even for "all of them", so a workspace added to the config
		// later is not opened to tools turned on before it existed.
		folderPaths, _ := d.folderConfig()
		if c.NeedsWorkspace {
			if len(workspaces) == 0 {
				workspaces = d.core.UsableIn(c, d.Workspaces())
			}
			if blocked := d.blockedIn(c, workspaces); len(blocked) > 0 {
				return fmt.Errorf("%s cannot be kept out of what you excluded in %s, so it stays off there",
					name, strings.Join(blocked, ", "))
			}
			if len(workspaces) == 0 && len(folderPaths) > 0 {
				return fmt.Errorf("%s cannot be kept out of excluded folders, and every shared folder has some", name)
			}
		}
		paths := make([]string, 0, len(workspaces))
		for _, w := range workspaces {
			path, ok := folderPaths[w]
			if !ok {
				return fmt.Errorf("no workspace named %q", w)
			}
			paths = append(paths, path)
		}
		if err := d.pol.SetAllowlist(allowlist.Entry{
			Capability: name, Scopes: paths, Enabled: true, Source: allowlist.SourceUI,
		}); err != nil {
			return err
		}
		detail = "tool turned on"
	}
	_ = d.aud.Record(audit.Entry{
		Action: audit.ActionCapability, Outcome: audit.OutcomeOK, Actor: "owner",
		Capability: name, Scope: strings.Join(workspaces, ","), Detail: detail,
	})
	return d.announce()
}

// ready refuses to turn on a tool that could not run.
func (d *daemon) ready(c registry.Capability) error {
	switch d.missing(c) {
	case "":
		return nil
	case "needs a key":
		return fmt.Errorf("%s is set to use a separate key and has none: run 'sc key set %s', or let it use your own login",
			c.Name, c.Name)
	case "needs a sandbox":
		return fmt.Errorf("%s runs only in a sandbox, which this machine cannot provide yet", c.Name)
	}
	return fmt.Errorf("%s needs software that was not found on this machine", c.Name)
}

// SetToolMode is the owner's choice for one tool in one folder. Other folders keep
// theirs.
func (d *daemon) SetToolMode(name, workspace, mode string) error {
	d.changeMu.Lock()
	defer d.changeMu.Unlock()
	c, ok := d.reg.Get(name)
	if !ok {
		return fmt.Errorf("no tool named %q", name)
	}
	if mode != "off" && mode != allowlist.ConsentAsk && mode != allowlist.ConsentFree {
		return fmt.Errorf("mode must be off, %s or %s", allowlist.ConsentAsk, allowlist.ConsentFree)
	}
	path := ""
	if c.NeedsWorkspace {
		paths, _ := d.folderConfig()
		if path, ok = paths[workspace]; !ok {
			return fmt.Errorf("%s works inside a shared folder; %q is not one", name, workspace)
		}
	} else if workspace != "" {
		return fmt.Errorf("%s does not take a folder", name)
	}
	entry, _ := d.pol.AllowlistFor(name)
	scopes := slices.DeleteFunc(slices.Clone(entry.Scopes), func(s string) bool { return s == path })
	if mode == "off" {
		if !entry.Enabled {
			return nil
		}
		// A row with no folder left would mean every folder.
		if len(scopes) == 0 {
			if err := d.pol.RemoveAllowlist(name); err != nil {
				return err
			}
		} else if err := d.pol.SetAllowlist(allowlist.Entry{
			Capability: name, Scopes: scopes, Enabled: true, Source: allowlist.SourceUI,
		}); err != nil {
			return err
		}
	} else {
		if err := d.ready(c); err != nil {
			return err
		}
		if c.NeedsWorkspace {
			if !entry.Enabled {
				scopes = nil // what a switched-off row lists was not chosen now
			}
			if len(d.blockedIn(c, []string{workspace})) > 0 {
				return fmt.Errorf("%s cannot be kept out of what you excluded in %s, so it stays off there", name, workspace)
			}
			scopes = append(scopes, path)
		}
		if mode == allowlist.ConsentAsk {
			if err := d.pol.RevokeCovering(name, path); err != nil {
				return err
			}
		}
		// The choice goes in with the row: a tool must not run freely for the moment
		// between turning it on and telling it to ask.
		if err := d.pol.SetAllowlist(allowlist.Entry{
			Capability: name, Scopes: scopes, Enabled: true, Source: allowlist.SourceUI,
			Consent: map[string]string{path: mode},
		}); err != nil {
			return err
		}
	}
	_ = d.aud.Record(audit.Entry{
		Action: audit.ActionCapability, Outcome: audit.OutcomeOK, Actor: "owner",
		Capability: name, Scope: workspace, Detail: map[string]string{
			"off": "tool turned off", allowlist.ConsentAsk: "asks the owner", allowlist.ConsentFree: "runs without asking",
		}[mode],
	})
	return d.announce()
}

func (d *daemon) Grants() []map[string]any {
	views := d.pol.GrantViews()
	for _, g := range views {
		g["tool"] = g["capability"]
		g["workspace"] = ""
		if scope, ok := g["scope"].(*string); ok && scope != nil {
			g["workspace"] = strings.Join(d.core.WorkspaceNames([]string{*scope}), ",")
		}
		delete(g, "capability")
		delete(g, "scope")
	}
	return views
}

func (d *daemon) AddGrant(tool, workspace string, dec core.Decision) error {
	d.changeMu.Lock()
	defer d.changeMu.Unlock()
	_, err := d.core.Grant(tool, workspace, dec)
	return err
}

func (d *daemon) RevokeGrant(id string) error {
	g, err := d.pol.RevokeGrant(id)
	if err != nil {
		return err
	}
	return d.aud.Record(audit.Entry{
		Action: audit.ActionGrantRevoke, Outcome: audit.OutcomeOK, Actor: "owner",
		Capability: g.Capability, Detail: "grant " + id + " revoked",
	})
}

func (d *daemon) Jobs(state string) []map[string]any {
	list := d.jobs.List(state)
	out := make([]map[string]any, 0, len(list))
	for _, j := range list {
		out = append(out, j.Document())
	}
	return out
}

// Services returns what services: declares. They are shown to the owner only;
// offering them to the gateway is ToDo.md T3.
func (d *daemon) Services() []map[string]any {
	known := d.svc.Known()
	out := make([]map[string]any, 0, len(known))
	for _, s := range known {
		out = append(out, s.Document())
	}
	return out
}

func (d *daemon) Unpair() error {
	d.CancelPairing()
	if err := d.id.Forget(); err != nil {
		return err
	}
	d.dropLink()
	d.core.NoteUnpaired()
	return nil
}

// RotateKey replaces the node key and reconnects, which is when the gateway
// learns the new one.
func (d *daemon) RotateKey() error {
	if err := d.id.Rotate(); err != nil {
		return err
	}
	d.dropLink()
	return d.aud.Record(audit.Entry{
		Action: audit.ActionConnection, Outcome: audit.OutcomeOK, Actor: "owner", Detail: "node key replaced",
	})
}

func (d *daemon) dropLink() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopLink != nil {
		d.stopLink()
	}
}

// runCommand boots the daemon.
func runCommand(args []string) error {
	fs := flag.NewFlagSet("sc run", flag.ContinueOnError)
	var f commonFlags
	var stopWithStdin bool
	fs.BoolVar(&stopWithStdin, "stop-with-stdin", false, "stop when standard input closes")
	addCommon(fs, &f)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, cfgPath, err := loadConfig(f)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if stopWithStdin {
		// Whoever started the client holds the other end, so it cannot be left
		// running behind the back of a program that crashed.
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			stop()
		}()
	}
	d, err := newDaemon(ctx, cfg, cfgPath)
	if err != nil {
		return err
	}
	defer d.close()

	// The link has its own lifetime so it is still up when running jobs are
	// stopped below; otherwise the gateway would show them running forever.
	linkCtx, closeLink := context.WithCancel(context.Background())
	defer closeLink()
	if err := d.start(linkCtx); err != nil {
		return err
	}
	d.logStartup()

	<-ctx.Done()
	d.log.Info("shutting down")
	d.core.StopJobs(5 * time.Second)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if d.ctl != nil {
		_ = d.ctl.Shutdown(shutdownCtx)
	}
	return nil
}

func newDaemon(ctx context.Context, cfg config.Config, cfgPath string) (*daemon, error) {
	logger := newLogger(cfg)
	d := &daemon{cfg: cfg, cfgPath: cfgPath, log: logger, custom: map[string]bool{}, toolErrors: []string{}}

	scopes := make([]string, 0, len(cfg.Workspaces))
	for _, name := range d.Workspaces() {
		scopes = append(scopes, cfg.Workspaces[name])
	}
	reg := registry.New()
	if err := capabilities.RegisterAll(reg, scopes); err != nil {
		return nil, fmt.Errorf("register capabilities: %w", err)
	}
	custom, customErrs := jobs.LoadCustom(cfg.Paths.Tools)
	templates, regErrs := jobs.RegisterTemplates(reg, scopes,
		append(jobs.DefaultTemplates(), custom...), jobs.Detect(ctx, jobs.KnownSoftware))
	for _, err := range append(customErrs, regErrs...) {
		logger.Error("a tool was left out", "err", err)
		d.toolErrors = append(d.toolErrors, err.Error())
	}
	for _, t := range custom {
		d.custom[t.Name] = true
	}
	d.reg, d.templates = reg, templates

	var err error
	if d.keys, err = keyring.Open(cfg.Paths.Keyring); err != nil {
		return nil, err
	}
	d.id = identity.New(cfg.Node.ID, d.keys)
	if d.aud, err = audit.Open(cfg.Paths.AuditLog, audit.Options{Node: cfg.Node.ID}); err != nil {
		return nil, err
	}
	// Nothing is turned on for the owner: an empty policy is the only default that
	// exposes nothing they did not choose.
	d.pol = allowlist.New(reg, allowlist.Options{
		Node: cfg.Node.ID, StatePath: cfg.Paths.State, RegistryVersion: protocol.RegistryVersion,
	})
	if err := d.pol.LoadError(); err != nil {
		return nil, fmt.Errorf("policy state is unreadable; refusing to start: %w", err)
	}

	d.jobs = jobs.NewManager(cfg.Node.ID, 0)
	d.svc = svcproxy.New()
	if err := declareServices(cfg, d.svc); err != nil {
		return nil, err
	}
	protoReg, err := protocol.DefaultRegistry()
	if err != nil {
		return nil, fmt.Errorf("load schema registry: %w", err)
	}
	d.codec = protocol.NewCodec(protoReg, cfg.Node.ID)

	neutral := filepath.Join(cfg.Paths.DataDir, "run")
	if err := os.MkdirAll(neutral, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", neutral, err)
	}
	d.core, err = core.New(core.Options{
		Node: cfg.Node.ID, Name: cfg.Node.Name, GatewayURL: cfg.Gateway.URL,
		Registry: reg, Policy: d.pol, Audit: d.aud, Jobs: d.jobs, Templates: templates,
		Workspaces: cfg.Workspaces, Excluded: cfg.Excluded, NeutralDir: neutral, Logger: logger, Paired: d.id.Paired(),
		HeartbeatInterval: cfg.Gateway.HeartbeatInterval.D(),
		ControlPort:       cfg.Control.Port, ToolKey: d.toolKey,
		OwnLogin: func(tool string) bool { return d.agentLogin(tool) == config.AgentLogin },
		Private:  []string{cfg.Paths.DataDir, cfg.Paths.Keyring, cfg.Paths.State, cfg.Paths.AuditLog, cfg.Paths.Tools},
	})
	return d, err
}

// addressCommand prints where the local page is, for the Mac app.
func addressCommand(args []string) error {
	fs := flag.NewFlagSet("sc address", flag.ContinueOnError)
	var f commonFlags
	addCommon(fs, &f)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, path, err := loadConfig(f)
	if err != nil {
		return err
	}
	if !cfg.Control.Enabled {
		return fmt.Errorf("the local page is turned off; set control.enabled: true in %s", path)
	}
	fmt.Println(cfg.ControlAddr())
	return nil
}

func newLogger(cfg config.Config) *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToUpper(cfg.Logging.Level) {
	case "DEBUG":
		level = slog.LevelDebug
	case "WARN", "WARNING":
		level = slog.LevelWarn
	case "ERROR":
		level = slog.LevelError
	}
	var w io.Writer = os.Stderr
	if cfg.Logging.File != "" {
		if f, err := os.OpenFile(cfg.Logging.File, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			w = io.MultiWriter(os.Stderr, f)
		}
	}
	h := slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})
	l := slog.New(h)
	slog.SetDefault(l)
	return l
}

// declareServices reads services: from config into the node's service registry.
// Only this path can create a descriptor.
func declareServices(cfg config.Config, reg *svcproxy.Registry) error {
	for _, s := range cfg.Services {
		if err := reg.Declare(svcproxy.Descriptor{
			Name: s.Name, Port: s.Port, Host: s.Host, Type: s.Type, SchemaURI: s.SchemaURI,
		}); err != nil {
			return fmt.Errorf("declare service %s: %w", s.Name, err)
		}
	}
	return nil
}

// transport adapts protocol.Client to core.Transport.
type transport struct {
	c *protocol.Client
}

func (t transport) Send(ctx context.Context, mt protocol.MessageType, id string, payload any) error {
	return t.c.SendPayload(ctx, mt, id, payload)
}

func (t transport) Connected() bool { return t.c.Connected() }

// start brings up the control surface and the outbound link.
func (d *daemon) start(ctx context.Context) error {
	if d.cfg.Control.Enabled {
		ctl, err := control.New(d, control.Options{
			Addr:    d.cfg.ControlAddr(),
			Token:   d.cfg.Control.Token,
			Version: core.Version,
			Logger:  slogAdapter{d.log},
		})
		if err != nil {
			return err
		}
		if err := ctl.Start(); err != nil {
			return err
		}
		d.ctl = ctl
	}

	go d.linkLoop(ctx)
	return nil
}

// pairingPoll is how often an idle daemon looks for a pairing made by `sc pair`,
// and a linked one for its removal.
const pairingPoll = 2 * time.Second

// linkLoop keeps one link up for as long as the node is paired.
func (d *daemon) linkLoop(ctx context.Context) {
	for ctx.Err() == nil {
		if err := d.id.Reload(); err != nil {
			d.log.Error("cannot read the keyring", "err", err)
		} else if d.id.Paired() {
			if d.core.State() == core.StateUnpaired {
				d.core.NotePaired()
			}
			d.runLink(ctx)
		}
		select {
		case <-ctx.Done():
		case <-time.After(pairingPoll):
		}
	}
}

// runLink stays connected until the node is unpaired, its key changes or ctx ends.
func (d *daemon) runLink(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	d.mu.Lock()
	d.stopLink = cancel
	d.mu.Unlock()

	cfg := d.config()
	cfg.Gateway.URL = gatewayURL(cfg, d.id)
	if err := cfg.CheckGateway(); err != nil {
		d.core.NoteError(err)
		d.log.Error("cannot connect", "err", err)
		return
	}
	client := protocol.NewClient(d.codec, protocol.ClientOptions{
		URL:               cfg.Gateway.URL,
		HeartbeatInterval: cfg.Gateway.HeartbeatInterval.D(),
		DialTimeout:       cfg.Gateway.DialTimeout.D(),
		Logger:            d.log,
		Login: func(ctx context.Context, io protocol.FrameIO) error {
			err := d.id.Login(ctx, io, hello(cfg, d.core.BootID()))
			if refused := (protocol.ErrRefused{}); errors.As(err, &refused) {
				d.core.NoteRefused(refused.Error())
			} else if err != nil {
				d.core.NoteError(err)
			}
			return err
		},
		OnRefused:      func(r protocol.ErrRefused) { d.core.NoteRefused(r.Error()) },
		OnConnected:    d.core.OnConnected,
		OnDisconnected: d.core.NoteDisconnected,
	})
	d.core.Attach(transport{c: client}, cfg.Gateway.URL)

	go client.PingPong(ctx, cfg.Gateway.HeartbeatInterval.D())
	go d.heartbeatLoop(ctx, client)
	go func() {
		// `sc unpair` can also run while the control surface is off.
		t := time.NewTicker(pairingPoll)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if d.id.Reload() == nil && !d.id.Paired() {
					cancel()
					d.core.NoteUnpaired()
					return
				}
			}
		}
	}()
	client.Run(ctx, d.core.Handle)
}

// gatewayURL prefers an address the owner set explicitly, then the one the node
// was paired at.
func gatewayURL(cfg config.Config, id *identity.Identity) string {
	if pinned := id.GatewayURL(); pinned != "" && cfg.Gateway.URL == config.DefaultGatewayURL {
		return pinned
	}
	return cfg.Gateway.URL
}

func hello(cfg config.Config, bootID string) protocol.AuthHelloPayload {
	return protocol.AuthHelloPayload{
		BootID: bootID, Version: core.Version, Name: cfg.Node.Name, Platform: runtime.GOOS, Arch: runtime.GOARCH,
	}
}

// heartbeatLoop paces the 30s health frame (spec section 5.3).
func (d *daemon) heartbeatLoop(ctx context.Context, client *protocol.Client) {
	interval := d.cfg.Gateway.HeartbeatInterval.D()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !client.Connected() {
				continue
			}
			if err := d.core.Heartbeat(ctx); err != nil {
				d.log.Debug("heartbeat not sent", "err", err)
			}
		}
	}
}

func (d *daemon) logStartup() {
	d.log.Info("sc daemon started",
		"node", d.cfg.Node.ID,
		"name", d.cfg.Node.Name,
		"version", core.Version,
		"gateway", gatewayURL(d.config(), d.id),
		"heartbeat", d.cfg.Gateway.HeartbeatInterval.D(),
	)
	if d.ctl != nil {
		d.log.Info("shell UI + control surface ready",
			"url", "http://"+d.ctl.Addr()+"/",
			"assets", strings.Join(d.ctl.AssetNames(), ", "),
		)
	} else {
		d.log.Warn("control surface disabled; scctl and the shell UI are unavailable")
	}
	on := len(d.core.Offer())
	d.log.Info("policy loaded", "tools_on", on, "workspaces", strings.Join(d.Workspaces(), ", "))
	if on == 0 {
		d.log.Warn("no tool is turned on yet; see 'sc tools'")
	}
	if !d.id.Paired() {
		d.log.Warn("not paired with a gateway yet; run 'sc pair'")
	}
}

func (d *daemon) close() {
	if d.core != nil {
		d.core.StopJobs(2 * time.Second)
	}
	if d.ctl != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = d.ctl.Shutdown(ctx)
		cancel()
	}
	if d.aud != nil {
		_ = d.aud.Close()
	}
	if d.keys != nil {
		_ = d.keys.Close()
	}
}

type slogAdapter struct{ l *slog.Logger }

func (s slogAdapter) Printf(format string, args ...any) { s.l.Info(fmt.Sprintf(format, args...)) }

// ------------------------------------------------------------------- pairing

// keyCommand stores or removes the credential a coding agent needs. It writes the
// keyring directly, so the value never passes through the local page's API, and it
// is read from standard input, so it never lands in shell history.
func keyCommand(args []string) error {
	usage := errors.New("usage: sc key set <tool> [--as NAME] | sc key remove <tool>")
	if len(args) < 2 || (args[0] != "set" && args[0] != "remove") {
		return usage
	}
	fs := flag.NewFlagSet("sc key", flag.ContinueOnError)
	var f commonFlags
	var as string
	fs.StringVar(&as, "as", "", "the environment variable the tool reads the key from")
	addCommon(fs, &f)
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	tool := args[1]
	var allowed []string
	for _, t := range jobs.DefaultTemplates() {
		if t.Name == tool {
			allowed = t.Keys
		}
	}
	if fs.NArg() > 0 {
		return usage
	}
	if len(allowed) == 0 {
		return fmt.Errorf("%s does not use a key", tool)
	}
	cfg, _, err := loadConfig(f)
	if err != nil {
		return err
	}
	keys, err := keyring.Open(cfg.Paths.Keyring)
	if err != nil {
		return err
	}
	if args[0] == "remove" {
		if err := keys.Delete(keyring.ToolKeyPrefix + tool); err != nil {
			return err
		}
		fmt.Printf("Removed the key for %s.\n", tool)
		return nil
	}
	if as == "" {
		as = allowed[0]
	}
	if !slices.Contains(allowed, as) {
		return fmt.Errorf("--as must be one of %s", strings.Join(allowed, ", "))
	}
	value, err := readSecret(fmt.Sprintf("%s for %s: ", as, tool))
	if err != nil {
		return err
	}
	if err := keys.Set(keyring.ToolKeyPrefix+tool, as+"="+value); err != nil {
		return err
	}
	fmt.Printf("Stored on this machine for %s.\n", tool)
	if cfg.Agents[tool] == config.AgentLogin {
		fmt.Println("It is set to use your own login; choose \"Separate key\" in the app to use this instead.")
	}
	return nil
}

// readSecret reads one line, without showing it when typed at a terminal.
func readSecret(prompt string) (string, error) {
	if st, err := os.Stdin.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
		fmt.Fprint(os.Stderr, prompt)
		echo := func(mode string) error {
			cmd := exec.Command("stty", mode)
			cmd.Stdin = os.Stdin
			return cmd.Run()
		}
		if err := echo("-echo"); err != nil {
			return "", fmt.Errorf("cannot hide typing here; pipe the key in instead: %w", err)
		}
		defer func() { _ = echo("echo"); fmt.Fprintln(os.Stderr) }()
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	line = strings.TrimSpace(line)
	// Short values would be blanked out all over ordinary output.
	if len(line) < 16 || strings.ContainsFunc(line, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", errors.New("that does not look like a key; nothing was stored")
	}
	return line, nil
}

// pairCommand joins a gateway (docs/PROTOCOL.md section 3.3). It runs beside the
// daemon, which notices the result by itself.
func pairCommand(args []string) error {
	fs := flag.NewFlagSet("sc pair", flag.ContinueOnError)
	var f commonFlags
	var wait time.Duration
	fs.DurationVar(&wait, "wait", time.Hour, "how long to wait to be accepted")
	addCommon(fs, &f)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, _, err := loadConfig(f)
	if err != nil {
		return err
	}
	keys, err := keyring.Open(cfg.Paths.Keyring)
	if err != nil {
		return err
	}
	id := identity.New(cfg.Node.ID, keys)
	if id.Paired() {
		return errors.New("already paired; run 'sc unpair' first")
	}
	protoReg, err := protocol.DefaultRegistry()
	if err != nil {
		return err
	}
	codec := protocol.NewCodec(protoReg, cfg.Node.ID)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()

	fmt.Printf("node     %s\ngateway  %s\n", cfg.Node.ID, cfg.Gateway.URL)
	shown := ""
	key, code, err := joinGateway(ctx, id, codec, cfg, func(c string) {
		if c != shown {
			fmt.Printf("code     %s\n\nWaiting. Accept this node in the gateway's dashboard if it shows the same code.\n", c)
			shown = c
		}
	}, func(err error) { fmt.Fprintf(os.Stderr, "retrying: %v\n", err) })
	if ctx.Err() != nil && key == "" {
		return errors.New("not accepted yet; run 'sc pair' again to keep waiting")
	}
	if err != nil {
		return err
	}

	// The gateway accepting this node does not show that it is the right gateway.
	// Only a person who has seen both codes can say that.
	fmt.Printf("\nThe gateway accepted this node.\ncode     %s\nDid the dashboard show exactly this code? [y/N] ", code)
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		return errors.New("not paired. If the codes differed, something is between this machine and the gateway; " +
			"remove this node in the dashboard")
	}
	if err := id.Trust(key, cfg.Gateway.URL); err != nil {
		return err
	}
	fmt.Println("Paired. Start the client with 'sc run' if it is not running, then choose tools with 'sc tools'.")
	return nil
}

// unpairCommand asks the daemon to forget the gateway, or does it directly when
// no daemon is running.
func unpairCommand(args []string) error {
	fs := flag.NewFlagSet("sc unpair", flag.ContinueOnError)
	var f commonFlags
	addCommon(fs, &f)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, _, err := loadConfig(f)
	if err != nil {
		return err
	}
	keys, err := keyring.Open(cfg.Paths.Keyring)
	if err != nil {
		return err
	}
	// A running daemon sees the change within a few seconds and disconnects.
	if err := identity.New(cfg.Node.ID, keys).Forget(); err != nil {
		return err
	}
	fmt.Println("Unpaired. Remove this node in the gateway's dashboard as well.")
	return nil
}
