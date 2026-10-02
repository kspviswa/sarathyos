// Package control implements the SC daemon's local control surface
// (SARATHY_CLIENTS_SPEC.md section 8.5): a typed local HTTP API on 127.0.0.1
// shared by `scctl` and the shell UI.
//
// Three rules this package enforces rather than documents:
//
//  1. **Loopback only.** The listener is bound to 127.0.0.1 and config refuses
//     any other bind address. There is no "remote management" mode to misconfigure.
//  2. **No bypass.** Grant and allowlist mutations go through the same
//     allowlist.Engine the gateway's tool calls do. The shell is a management UI,
//     not a backdoor (spec section 8.4).
//  3. **No gateway credentials.** Nothing served or accepted here is a gateway
//     token. The daemon is the only process that holds one.
package control

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/audit"
	"sarathyos/sc/ui"
)

// MaxTail bounds ?limit= so a caller cannot ask the daemon to read its whole
// audit log into memory.
const MaxTail = 1000

// Options configures the control surface.
type Options struct {
	Addr    string
	Token   string
	Version string
	Logger  Logger
}

// Logger is the minimal logging surface the control surface needs, so the
// daemon can pass its slog handler without this package importing slog.
type Logger interface {
	Printf(format string, args ...any)
}

// Backend is the daemon state the control surface exposes and mutates. It is an
// interface so the surface can be tested against a fake and so the daemon keeps
// ownership of the engine.
type Backend interface {
	// Snapshot returns the whole local state (core.Snapshot).
	Snapshot() map[string]any
	// Capabilities returns the registry's capability documents.
	Capabilities() []map[string]any
	// Allowlist returns the policy rows.
	Allowlist() []allowlist.Entry
	// AddAllowlist creates or replaces a row.
	AddAllowlist(entry allowlist.Entry) error
	// RemoveAllowlist drops a row.
	RemoveAllowlist(capability string) error
	// GrantViews returns every grant for display: the wire document plus the
	// local state (active/spent/expired/revoked) the schema cannot carry.
	GrantViews() []map[string]any
	// AddGrant creates a grant.
	AddGrant(g allowlist.Grant) (allowlist.Grant, error)
	// RevokeGrant revokes a grant by id.
	RevokeGrant(id string) (allowlist.Grant, error)
	// Jobs returns the local job table.
	Jobs(state string) []map[string]any
	// JobTypes returns the registered job types.
	JobTypes() map[string]string
	// Logs tails the audit log.
	Logs(limit int) ([]audit.Entry, error)
	// Services returns node-local service descriptors.
	Services() []map[string]any
	// PendingApprovals returns in-flight elevation requests.
	PendingApprovals() []map[string]any
	// ScopeOf derives the scope a capability call touches.
	ScopeOf(capability string, args map[string]any) string
	// StartPairing begins the pairing handshake.
	StartPairing(ctx context.Context) error
	// Unpair drops the stored pairing credential.
	Unpair() error
	// ProtocolVersion is the envelope version the daemon speaks.
	ProtocolVersion() int
}

// Server is the control surface.
type Server struct {
	opts    Options
	backend Backend
	http    *http.Server
	ln      net.Listener

	mu     sync.RWMutex
	assets fs.FS
}

// New builds the control surface.
func New(backend Backend, opts Options) (*Server, error) {
	if backend == nil {
		return nil, errors.New("control: nil backend")
	}
	if opts.Addr == "" {
		return nil, errors.New("control: no bind address")
	}
	host, _, err := net.SplitHostPort(opts.Addr)
	if err != nil {
		return nil, fmt.Errorf("control: bad address %q: %w", opts.Addr, err)
	}
	if !isLoopback(host) {
		return nil, fmt.Errorf(
			"control: refusing to bind %q; the control surface is loopback-only (spec 8.5)", opts.Addr)
	}
	s := &Server{
		opts:    opts,
		backend: backend,
		assets:  ui.FS(),
	}
	mux := http.NewServeMux()
	s.routes(mux)
	s.http = &http.Server{
		Handler:           s.withAuth(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s, nil
}

func isLoopback(host string) bool {
	switch strings.ToLower(strings.Trim(host, "[]")) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return strings.HasPrefix(host, "127.")
}

// withAuth checks the optional local token. With no token configured, access
// control is the loopback bind plus OS-user file permissions on the data dir:
// same-host, same-user only.
func (s *Server) withAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opts.Token == "" {
			next.ServeHTTP(w, r)
			return
		}
		if tokenMatches(r, s.opts.Token) {
			next.ServeHTTP(w, r)
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
	})
}

func tokenMatches(r *http.Request, want string) bool {
	got := ""
	if header := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(header), "bearer ") {
		got = strings.TrimSpace(header[7:])
	}
	if got == "" {
		got = r.Header.Get("X-Auth-Token")
	}
	if got == "" {
		got = r.URL.Query().Get("token")
	}
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (s *Server) routes(mux *http.ServeMux) {
	// Shell assets. Served from the embedded FS so the binary is self-contained.
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/capabilities", s.handleCapabilities)
	mux.HandleFunc("/api/allowlist", s.handleAllowlist)
	mux.HandleFunc("/api/allowlist/remove", s.handleAllowlistRemove)
	mux.HandleFunc("/api/grants", s.handleGrants)
	mux.HandleFunc("/api/grants/revoke", s.handleGrantRevoke)
	mux.HandleFunc("/api/jobs", s.handleJobs)
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/services", s.handleServices)
	mux.HandleFunc("/api/approvals", s.handleApprovals)
	mux.HandleFunc("/api/pair", s.handlePair)
	mux.HandleFunc("/api/unpair", s.handleUnpair)
	mux.HandleFunc("/api/scope", s.handleScope)
	mux.HandleFunc("/assets/", s.handleAsset)
	mux.HandleFunc("/", s.handleShell)
}

// Start binds the listener and serves in the background.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.opts.Addr)
	if err != nil {
		return fmt.Errorf("control: listen %s: %w", s.opts.Addr, err)
	}
	s.ln = ln
	go func() {
		if err := s.http.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logf("control surface stopped: %v", err)
		}
	}()
	return nil
}

// Addr returns the bound address, useful when the config asked for port 0.
func (s *Server) Addr() string {
	if s.ln == nil {
		return s.opts.Addr
	}
	return s.ln.Addr().String()
}

// Shutdown stops serving.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.http == nil {
		return nil
	}
	return s.http.Shutdown(ctx)
}

func (s *Server) logf(format string, args ...any) {
	if s.opts.Logger != nil {
		s.opts.Logger.Printf(format, args...)
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(body); err != nil {
		// The status line is already sent; nothing useful left to say.
		return
	}
}

func writeErr(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]any{"error": err.Error()})
}

func decodeJSON(r *http.Request, out any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("invalid request body: %w", err)
	}
	return nil
}

// ------------------------------------------------------------------- handlers

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"service": "sc-control",
		"version": s.opts.Version,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	snap := s.backend.Snapshot()
	snap["protocol_version"] = s.backend.ProtocolVersion()
	snap["control_addr"] = s.Addr()
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"capabilities": s.backend.Capabilities(),
	})
}

func (s *Server) handleAllowlist(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		entries := s.backend.Allowlist()
		docs := make([]map[string]any, 0, len(entries))
		for _, e := range entries {
			docs = append(docs, e.Document())
		}
		writeJSON(w, http.StatusOK, map[string]any{"allowlist": docs})
	case http.MethodPost:
		var req struct {
			Capability string   `json:"capability"`
			Scopes     []string `json:"scopes"`
			Enabled    *bool    `json:"enabled"`
			Note       string   `json:"note"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		entry := allowlist.Entry{
			Capability: req.Capability,
			Scopes:     req.Scopes,
			Enabled:    true,
			Source:     allowlist.SourceUI,
			Note:       req.Note,
		}
		if req.Enabled != nil {
			entry.Enabled = *req.Enabled
		}
		if err := s.backend.AddAllowlist(entry); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, errors.New("use GET or POST"))
	}
}

func (s *Server) handleAllowlistRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, errors.New("use POST"))
		return
	}
	var req struct {
		Capability string `json:"capability"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.backend.RemoveAllowlist(req.Capability); err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGrants(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"grants": s.backend.GrantViews()})
	case http.MethodPost:
		var req struct {
			Capability string `json:"capability"`
			Scope      string `json:"scope"`
			Mode       string `json:"mode"`
			TTL        *int   `json:"ttl"`
			Source     string `json:"source"`
			Note       string `json:"note"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		source := req.Source
		if source == "" {
			source = allowlist.SourceUI
		}
		g := allowlist.Grant{
			Capability: req.Capability,
			Mode:       req.Mode,
			TTL:        req.TTL,
			Source:     source,
		}
		if req.Scope != "" {
			sc := req.Scope
			g.Scope = &sc
		}
		created, err := s.backend.AddGrant(g)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "grant": created.Document()})
	default:
		writeErr(w, http.StatusMethodNotAllowed, errors.New("use GET or POST"))
	}
}

func (s *Server) handleGrantRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, errors.New("use POST"))
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	g, err := s.backend.RevokeGrant(req.ID)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "grant": g.Document()})
}

func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"jobs":  s.backend.Jobs(r.URL.Query().Get("state")),
		"types": s.backend.JobTypes(),
	})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("limit %q must be a non-negative integer", raw))
			return
		}
		if n > MaxTail {
			n = MaxTail
		}
		limit = n
	}
	entries, err := s.backend.Logs(limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if entries == nil {
		entries = []audit.Entry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) handleServices(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"services": s.backend.Services()})
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"approvals": s.backend.PendingApprovals()})
}

func (s *Server) handlePair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, errors.New("use POST"))
		return
	}
	if err := s.backend.StartPairing(r.Context()); err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "pairing"})
}

func (s *Server) handleUnpair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, errors.New("use POST"))
		return
	}
	if err := s.backend.Unpair(); err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleScope answers "which scope would this call need". The shell UI and
// scctl use it to explain a needs_approval before it is raised.
func (s *Server) handleScope(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Capability string         `json:"capability"`
		Arguments  map[string]any `json:"arguments"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"capability": req.Capability,
		"scope":      s.backend.ScopeOf(req.Capability, req.Arguments),
	})
}

func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/assets/")
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}
	body, err := fs.ReadFile(s.assets, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch {
	case strings.HasSuffix(name, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case strings.HasSuffix(name, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(name, ".js"):
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}

// handleShell serves index.html for "/" and for the app's own asset paths, so
// the shell works from the root without a build step.
func (s *Server) handleShell(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name != "" {
		body, err := fs.ReadFile(s.assets, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		contentType := "application/octet-stream"
		switch {
		case strings.HasSuffix(name, ".html"):
			contentType = "text/html; charset=utf-8"
		case strings.HasSuffix(name, ".css"):
			contentType = "text/css; charset=utf-8"
		case strings.HasSuffix(name, ".js"):
			contentType = "text/javascript; charset=utf-8"
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(body)
		return
	}
	body, err := fs.ReadFile(s.assets, "index.html")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, errors.New("shell assets missing from binary"))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}

// AssetNames lists the embedded shell assets, used by the daemon's startup log
// so an operator can see the shell is present.
func (s *Server) AssetNames() []string {
	out := ui.Names()
	sort.Strings(out)
	return out
}
