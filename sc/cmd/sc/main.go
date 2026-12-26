// Command sc is the Sarathy Client daemon.
//
// It dials OUT to the gateway, holds the local control surface for scctl and the
// shell UI, and enforces the allowlist/grant policy on every capability call
// (SARATHY_CLIENTS_SPEC.md sections 5, 6, 8).
//
// Subcommands:
//
//	sc pair [--gateway ws://...]   run the pairing handshake and print the key
//	sc run [--config path]         run the daemon
//	sc version                     print build and schema versions
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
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
	case "version", "--version", "-v":
		fmt.Printf("sc %s (envelope v%d, schema registry v%d)\n",
			core.Version, protocol.Version, protocol.RegistryVersion)
	case "help", "--help", "-h":
		usage(os.Stdout)
	default:
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "sc: %v\n", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `sc — Sarathy Client daemon

usage:
  sc run    [--config path] [--gateway URL] [--foreground]   run the daemon
  sc pair   [--config path] [--gateway URL] [--code KEY]     pair with a gateway
  sc version

The daemon listens only on 127.0.0.1 for scctl and the shell UI, and only ever
dials out to the gateway.
`)
}

type commonFlags struct {
	configPath string
	gateway    string
	dataDir    string
	printJSON  bool
}

func addCommon(fs *flag.FlagSet, f *commonFlags) {
	fs.StringVar(&f.configPath, "config", "", "path to config.yaml (default: <data-dir>/config.yaml)")
	fs.StringVar(&f.gateway, "gateway", "", "override gateway.url")
	fs.StringVar(&f.dataDir, "data-dir", "", "override paths.data_dir")
	fs.BoolVar(&f.printJSON, "json", false, "print machine-readable output")
}

// loadConfig resolves the config path, applying flag overrides on top.
func loadConfig(f commonFlags) (config.Config, string, error) {
	dir := f.dataDir
	if dir == "" {
		if fromEnv := os.Getenv("SC_DATA_DIR"); fromEnv != "" {
			dir = fromEnv
		} else {
			dir = config.DefaultDataDir
		}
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
	return cfg, path, nil
}

// ------------------------------------------------------------------ the daemon

// daemon owns every long-lived component and implements control.Backend, so the
// control surface reads and mutates the same state the engine enforces on.
type daemon struct {
	cfg     config.Config
	cfgPath string
	log     *slog.Logger

	reg   *registry.Registry
	pol   *allowlist.Engine
	aud   *audit.Log
	jobs  *jobs.Manager
	svc   *svcproxy.Registry
	keys  *keyring.Store
	core  *core.Core
	codec *protocol.Codec
	ctl   *control.Server

	mu        sync.Mutex
	unpairing bool
}

func (d *daemon) Snapshot() map[string]any                  { return d.core.Snapshot() }
func (d *daemon) Capabilities() []map[string]any            { return d.reg.Documents() }
func (d *daemon) Allowlist() []allowlist.Entry              { return d.pol.Allowlist() }
func (d *daemon) GrantViews() []map[string]any              { return d.pol.GrantViews() }
func (d *daemon) Logs(limit int) ([]audit.Entry, error)     { return d.aud.Tail(limit) }
func (d *daemon) PendingApprovals() []map[string]any        { return d.core.PendingApprovals() }
func (d *daemon) ScopeOf(c string, a map[string]any) string { return core.ScopeOf(c, a) }
func (d *daemon) ProtocolVersion() int                      { return protocol.Version }

func (d *daemon) AddAllowlist(entry allowlist.Entry) error {
	if entry.Enabled {
		entry.Source = allowlist.SourceUI
	}
	if err := d.pol.SetAllowlist(entry); err != nil {
		return err
	}
	d.recordPolicy("allowlist.add", entry.Capability, "", entry.Note)
	return nil
}

func (d *daemon) RemoveAllowlist(capability string) error {
	if err := d.pol.RemoveAllowlist(capability); err != nil {
		return err
	}
	d.recordPolicy("allowlist.remove", capability, "", "")
	return nil
}

func (d *daemon) AddGrant(g allowlist.Grant) (allowlist.Grant, error) {
	if g.Source == "" {
		g.Source = allowlist.SourceUI
	}
	created, err := d.pol.AddGrant(g)
	if err != nil {
		return allowlist.Grant{}, err
	}
	scope := ""
	if created.Scope != nil {
		scope = *created.Scope
	}
	_ = d.aud.Record(audit.Entry{
		Action: audit.ActionGrantCreate, Outcome: audit.OutcomeOK, Actor: "local",
		Capability: created.Capability, Scope: scope,
		Detail: fmt.Sprintf("grant %s created via the local control surface (mode=%s)",
			created.ID, created.Mode),
	})
	return created, nil
}

func (d *daemon) RevokeGrant(id string) (allowlist.Grant, error) {
	g, err := d.pol.RevokeGrant(id)
	if err != nil {
		return allowlist.Grant{}, err
	}
	scope := ""
	if g.Scope != nil {
		scope = *g.Scope
	}
	_ = d.aud.Record(audit.Entry{
		Action: audit.ActionGrantRevoke, Outcome: audit.OutcomeOK, Actor: "local",
		Capability: g.Capability, Scope: scope,
		Detail: fmt.Sprintf("grant %s revoked via the local control surface", id),
	})
	return g, nil
}

func (d *daemon) Jobs(state string) []map[string]any {
	list := d.jobs.List(state)
	out := make([]map[string]any, 0, len(list))
	for _, j := range list {
		out = append(out, j.Document())
	}
	return out
}

func (d *daemon) JobTypes() map[string]string { return d.jobs.Types() }

// Services returns every node-local service the config declares, plus its
// exposed and running flags.
//
// Declared-but-not-exposed services are included on purpose: "this node has a
// searxng it has not advertised" is exactly what an operator needs to see, and
// hiding it would make the fleet view lie by omission.
func (d *daemon) Services() []map[string]any {
	exposed := map[string]svcproxy.Descriptor{}
	for _, s := range d.svc.Refresh() {
		exposed[s.Name] = s
	}
	known := d.svc.Known()
	out := make([]map[string]any, 0, len(known))
	for _, s := range known {
		doc := s.Document()
		doc["registered"] = false
		doc["running"] = false
		if live, ok := exposed[s.Name]; ok {
			doc["registered"] = live.Registered
			doc["running"] = live.Running
		}
		out = append(out, doc)
	}
	return out
}

func (d *daemon) StartPairing(ctx context.Context) error {
	d.mu.Lock()
	d.unpairing = true
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.unpairing = false
		d.mu.Unlock()
	}()
	if err := d.keys.Delete(keyring.SecretPairingKey); err != nil {
		return err
	}
	d.core.SetPairKey("")
	d.core.SetPaired(false)
	return d.core.StartPairing(ctx)
}

func (d *daemon) Unpair() error {
	d.mu.Lock()
	d.unpairing = false
	d.mu.Unlock()
	if err := d.keys.Delete(keyring.SecretPairingKey); err != nil {
		return err
	}
	d.core.SetPairKey("")
	d.core.SetPaired(false)
	return d.aud.Record(audit.Entry{
		Action: audit.ActionPairResult, Outcome: audit.OutcomeBlocked, Actor: "local",
		Detail: "pairing credential removed from the local keyring",
	})
}

func (d *daemon) recordPolicy(action, capability, scope, note string) {
	_ = d.aud.Record(audit.Entry{
		Action: audit.ActionDeny, Outcome: audit.OutcomeOK, Actor: "local",
		Capability: capability, Scope: scope,
		Detail: action + " via the local control surface" + orNote(note),
	})
}

func orNote(note string) string {
	if strings.TrimSpace(note) == "" {
		return ""
	}
	return ": " + note
}

// runCommand boots the daemon.
func runCommand(args []string) error {
	fs := flag.NewFlagSet("sc run", flag.ContinueOnError)
	var f commonFlags
	addCommon(fs, &f)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, cfgPath, err := loadConfig(f)
	if err != nil {
		return err
	}
	d, err := newDaemon(cfg, cfgPath)
	if err != nil {
		return err
	}
	defer d.close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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

func newDaemon(cfg config.Config, cfgPath string) (*daemon, error) {
	logger := newLogger(cfg)
	d := &daemon{cfg: cfg, cfgPath: cfgPath, log: logger}

	scopes, err := cfg.ScopeList()
	if err != nil {
		return nil, err
	}

	reg := registry.New()
	if err := capabilities.RegisterAll(reg, scopes); err != nil {
		return nil, fmt.Errorf("register capabilities: %w", err)
	}
	templates, err := jobs.RegisterTemplates(reg, scopes, jobs.DefaultTemplates())
	if err != nil {
		return nil, err
	}
	if err := capabilities.EnableAll(reg); err != nil {
		return nil, fmt.Errorf("enable capabilities: %w", err)
	}
	d.reg = reg

	keys, err := keyring.Open(cfg.Paths.Keyring)
	if err != nil {
		return nil, err
	}
	d.keys = keys

	aud, err := audit.Open(cfg.Paths.AuditLog, audit.Options{Node: cfg.Node.ID})
	if err != nil {
		return nil, err
	}
	d.aud = aud

	pol := allowlist.New(reg, allowlist.Options{
		Node:            cfg.Node.ID,
		StatePath:       cfg.Paths.State,
		RegistryVersion: protocol.RegistryVersion,
	})
	if err := pol.LoadError(); err != nil {
		return nil, fmt.Errorf(
			"policy state is unreadable; refusing to start: %w", err)
	}
	// Seed the allowlist from config on first boot only: a persisted state file
	// is the node owner's later word and must win over the config file.
	if !pol.Loaded() {
		// Seed only the read-only surface, and only with scopes for capabilities
		// that actually take one: a scoped allowlist row for an unscoped
		// capability (sys.info) is meaningless, and the engine rejects it for
		// exactly that reason. A default allowlist is itself a privilege grant,
		// so it is deliberately the smallest useful one.
		for _, capName := range []string{"files.read", "sys.info"} {
			entry := allowlist.Entry{
				Capability: capName,
				Enabled:    true,
				Source:     allowlist.SourcePolicy,
				Note:       "seeded from config.yaml at first boot",
			}
			if declared, ok := reg.Get(capName); ok && len(declared.Scopes) > 0 {
				entry.Scopes = scopes
			}
			if err := pol.SetAllowlist(entry); err != nil {
				return nil, fmt.Errorf("seed allowlist: %w", err)
			}
		}
	}
	d.pol = pol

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

	paired := keys.Paired()
	c, err := core.New(core.Options{
		Node:              cfg.Node.ID,
		Name:              cfg.Node.Name,
		GatewayURL:        cfg.Gateway.URL,
		Registry:          reg,
		Policy:            pol,
		Audit:             aud,
		Jobs:              d.jobs,
		Templates:         templates,
		Services:          d.svc,
		Logger:            logger,
		PairingKey:        keys.PairingKey(),
		Paired:            paired,
		AutoGrant:         cfg.Policy.AutoGrantOnPair,
		MaxCallTimeout:    cfg.Gateway.HeartbeatInterval.D() * 4,
		HeartbeatInterval: cfg.Gateway.HeartbeatInterval.D(),
	})
	if err != nil {
		return nil, err
	}
	d.core = c
	return d, nil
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

	client := protocol.NewClient(d.codec, protocol.ClientOptions{
		URL:               d.cfg.Gateway.URL,
		HeartbeatInterval: d.cfg.Gateway.HeartbeatInterval.D(),
		DialTimeout:       d.cfg.Gateway.DialTimeout.D(),
		Logger:            d.log,
		OnConnected: func(ctx context.Context) error {
			d.core.NoteConnected()
			return d.core.OnConnected(ctx)
		},
		OnDisconnected: func() {
			d.core.NoteDisconnected("gateway link closed")
		},
	})
	d.core.Attach(transport{c: client})

	go client.PingPong(ctx, d.cfg.Gateway.HeartbeatInterval.D())
	go d.heartbeatLoop(ctx, client)
	go client.Run(ctx, d.core.Handle)
	return nil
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
		"gateway", d.cfg.Gateway.URL,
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
	grants := d.pol.Summary()
	d.log.Info("policy loaded",
		"allowlist_rows", grants["allowlist"],
		"grants_active", grants["grants_active"],
		"scopes", d.cfg.Scopes,
	)
	if !d.core.Paired() {
		d.log.Warn("node is not paired; run 'sc pair' or POST /api/pair when a gateway is reachable")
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

// pairCommand runs the pairing handshake as a one-shot foreground command, so an
// operator can see the outcome without attaching a log tail. It mints the
// pairing key, prints it, and waits briefly for pair.confirm.
func pairCommand(args []string) error {
	fs := flag.NewFlagSet("sc pair", flag.ContinueOnError)
	var f commonFlags
	var code string
	var waitFor time.Duration
	fs.StringVar(&code, "code", "", "pairing key to use (default: mint a new one)")
	fs.DurationVar(&waitFor, "wait", 30*time.Second, "how long to wait for pair.confirm")
	addCommon(fs, &f)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, cfgPath, err := loadConfig(f)
	if err != nil {
		return err
	}

	d, err := newDaemon(cfg, cfgPath)
	if err != nil {
		return err
	}
	defer d.close()

	if d.keys.Paired() && code == "" {
		return fmt.Errorf(
			"already paired; pass --code to re-pair or run 'scctl unpair' first")
	}
	if code == "" {
		code = "sc-" + protocol.RandomToken(12)
	}
	if err := d.keys.SetPairingKey(code); err != nil {
		return err
	}
	d.core.SetPairKey(code)

	if f.printJSON {
		fmt.Printf("{\"node\":%q,\"gateway\":%q,\"keyring\":%q}\n",
			cfg.Node.ID, cfg.Gateway.URL, cfg.Paths.Keyring)
	} else {
		fmt.Printf("node     %s\n", cfg.Node.ID)
		fmt.Printf("gateway  %s\n", cfg.Gateway.URL)
		fmt.Printf("keyring  %s\n", cfg.Paths.Keyring)
		fmt.Printf("pair key %s\n", code)
		fmt.Printf("%s\n", strings.Repeat("-", 60))
	}
	fmt.Fprintf(os.Stderr, "pairing with %s (waiting up to %s)...\n", cfg.Gateway.URL, waitFor)

	ctx, cancel := context.WithTimeout(context.Background(), waitFor)
	defer cancel()

	if d.cfg.Control.Enabled {
		ctl, cerr := control.New(d, control.Options{
			Addr: d.cfg.ControlAddr(), Token: d.cfg.Control.Token,
			Version: core.Version, Logger: slogAdapter{d.log},
		})
		if cerr == nil {
			if err := ctl.Start(); err == nil {
				d.ctl = ctl
			}
		}
	}
	client := protocol.NewClient(d.codec, protocol.ClientOptions{
		URL:               cfg.Gateway.URL,
		DialTimeout:       cfg.Gateway.DialTimeout.D(),
		Logger:            d.log,
		ReconnectDisabled: true,
	})
	d.core.Attach(transport{c: client})

	done := make(chan error, 1)
	go func() { done <- client.Run(ctx, d.core.Handle) }()

	deadline := time.NewTimer(waitFor)
	defer deadline.Stop()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			if d.core.Paired() {
				return nil
			}
			return errors.New("timed out waiting for pair.confirm")
		case err := <-done:
			if d.core.Paired() {
				return nil
			}
			return err
		case <-tick.C:
			if d.core.Paired() {
				return nil
			}
		}
	}
}
