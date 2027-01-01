// Package control implements the SC daemon's local control surface
// (SARATHY_CLIENTS_SPEC.md section 8.5): a typed local HTTP API on 127.0.0.1
// shared by `scctl` and the shell UI.
//
// Four rules this package enforces rather than documents:
//
//  1. **Loopback only.** The listener is bound to 127.0.0.1 and config refuses
//     any other bind address. There is no "remote management" mode to misconfigure.
//  2. **No bypass.** Grant and allowlist mutations go through the same
//     allowlist.Engine the gateway's tool calls do. The shell is a management UI,
//     not a backdoor (spec section 8.4).
//  3. **No gateway credentials.** Nothing served or accepted here is a gateway
//     token. The daemon is the only process that holds one.
//  4. **No other website.** Loopback keeps other machines out, but any page open
//     in the owner's browser can send requests to 127.0.0.1. Approvals are given
//     here, so those are refused (see sameOrigin).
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
	"sarathyos/sc/internal/core"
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
	// Tools returns every tool this node knows, on or off.
	Tools() []map[string]any
	// ToolErrors lists the owner's tool files that could not be used.
	ToolErrors() []string
	// Workspaces lists the configured workspace names.
	Workspaces() []string
	// SetTool turns a tool on in the named workspaces, or off.
	SetTool(name string, on bool, workspaces []string) error
	// SetToolMode is the owner's choice for one tool in one folder: off, ask or free.
	SetToolMode(name, workspace, mode string) error
	// SetAgentLogin chooses between the owner's own setup and a separate key.
	SetAgentLogin(name, how string) error
	// Tree lists one level of a shared folder, with what is kept out.
	Tree(workspace, rel string) (map[string]any, error)
	// PendingApprovals returns requests waiting for the owner.
	PendingApprovals() []map[string]any
	// Decide answers one of them.
	Decide(id string, d core.Decision) error
	// Grants returns every standing permission and its state.
	Grants() []map[string]any
	// AddGrant lets a tool run without asking.
	AddGrant(tool, workspace string, d core.Decision) error
	// RevokeGrant ends one.
	RevokeGrant(id string) error
	// Jobs returns the local job table.
	Jobs(state string) []map[string]any
	// Logs tails the audit log.
	Logs(limit int) ([]audit.Entry, error)
	// Services returns node-local service descriptors.
	Services() []map[string]any
	// Folders lists shared folders and what is excluded inside them.
	Folders() map[string]any
	// AddFolder, RemoveFolder, Exclude and Include change that.
	AddFolder(path, name string) error
	RemoveFolder(name string) error
	Exclude(path string) error
	Include(path string) error
	// Pairing says how joining a gateway is going.
	Pairing() map[string]any
	// StartPairing asks a gateway to accept this node.
	StartPairing(gateway string) error
	// ConfirmPairing is the owner's answer to "did the dashboard show this code?".
	ConfirmPairing(code string, same bool) error
	// CancelPairing stops asking.
	CancelPairing()
	// Unpair forgets the gateway.
	Unpair() error
	// RotateKey replaces the node's key.
	RotateKey() error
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
		Handler:           sameOrigin(s.withAuth(mux)),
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
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// sameOrigin refuses requests a browser makes on behalf of another site. The Host
// check defeats DNS rebinding, where a hostile name resolves to 127.0.0.1 and the
// page is then "same origin" with itself. Command-line clients send neither
// header and are unaffected.
func sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		origin, site := r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site")
		foreign := (origin != "" && origin != "http://"+r.Host) ||
			(strings.HasPrefix(r.URL.Path, "/api/") && site != "" && site != "same-origin" && site != "none")
		if !isLoopback(host) || foreign {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "requests from other sites are refused"})
			return
		}
		// Without this another site could frame the page and trick a click onto Approve.
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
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
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/tools", s.handleTools)
	mux.HandleFunc("POST /api/tools", s.handleSetTool)
	mux.HandleFunc("POST /api/tools/mode", s.handleToolMode)
	mux.HandleFunc("POST /api/agents", s.handleAgent)
	mux.HandleFunc("GET /api/folders/tree", s.handleTree)
	mux.HandleFunc("GET /api/approvals", s.handleApprovals)
	mux.HandleFunc("POST /api/approvals/decide", s.handleDecide)
	mux.HandleFunc("GET /api/grants", s.handleGrants)
	mux.HandleFunc("POST /api/grants", s.handleAddGrant)
	mux.HandleFunc("POST /api/grants/revoke", s.handleGrantRevoke)
	mux.HandleFunc("GET /api/jobs", s.handleJobs)
	mux.HandleFunc("GET /api/logs", s.handleLogs)
	mux.HandleFunc("GET /api/services", s.handleServices)
	mux.HandleFunc("GET /api/folders", s.handleFolders)
	mux.HandleFunc("POST /api/folders", s.handleAddFolder)
	mux.HandleFunc("POST /api/folders/remove", s.handleRemoveFolder)
	mux.HandleFunc("POST /api/folders/exclude", s.handleExclude)
	mux.HandleFunc("POST /api/folders/include", s.handleInclude)
	mux.HandleFunc("GET /api/pairing", s.handlePairing)
	mux.HandleFunc("POST /api/pairing", s.handleStartPairing)
	mux.HandleFunc("POST /api/pairing/confirm", s.handleConfirmPairing)
	mux.HandleFunc("POST /api/pairing/cancel", s.handleCancelPairing)
	mux.HandleFunc("POST /api/unpair", s.handleUnpair)
	mux.HandleFunc("POST /api/rotate-key", s.handleRotateKey)
	mux.HandleFunc("GET /assets/", s.handleAsset)
	mux.HandleFunc("GET /", s.handleShell)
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

func (s *Server) handleTools(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"tools": s.backend.Tools(), "workspaces": s.backend.Workspaces(), "errors": s.backend.ToolErrors(),
	})
}

func (s *Server) handleSetTool(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string   `json:"name"`
		On         bool     `json:"on"`
		Workspaces []string `json:"workspaces"`
	}
	s.apply(w, r, &req, func() error { return s.backend.SetTool(req.Name, req.On, req.Workspaces) })
}

func (s *Server) handleToolMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		Workspace string `json:"workspace"`
		Mode      string `json:"mode"`
	}
	s.apply(w, r, &req, func() error { return s.backend.SetToolMode(req.Name, req.Workspace, req.Mode) })
}

func (s *Server) handleAgent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		SignIn string `json:"sign_in"`
	}
	s.apply(w, r, &req, func() error { return s.backend.SetAgentLogin(req.Name, req.SignIn) })
}

func (s *Server) handleTree(w http.ResponseWriter, r *http.Request) {
	tree, err := s.backend.Tree(r.URL.Query().Get("folder"), r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, tree)
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"approvals": s.backend.PendingApprovals()})
}

// lasting is how long a permission outlives the request in front of the owner.
type lasting struct {
	ForSeconds int64 `json:"for_seconds"`
	Always     bool  `json:"always"`
}

const maxGrant = 365 * 24 * time.Hour

func (l lasting) decision(source string) (core.Decision, error) {
	if source != allowlist.SourceCLI {
		source = allowlist.SourceUI
	}
	d := core.Decision{Approve: true, Always: l.Always, For: time.Duration(l.ForSeconds) * time.Second, Source: source}
	if l.ForSeconds < 0 || l.ForSeconds > int64(maxGrant/time.Second) {
		return d, errors.New("for_seconds must be between 0 and one year")
	}
	if l.Always && l.ForSeconds > 0 {
		return d, errors.New("choose a duration or always, not both")
	}
	return d, nil
}

func (s *Server) handleDecide(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      string `json:"id"`
		Approve *bool  `json:"approve"`
		Source  string `json:"source"`
		lasting
	}
	s.apply(w, r, &req, func() error {
		if req.Approve == nil {
			return errors.New("approve must be true or false")
		}
		d, err := req.decision(req.Source)
		if err != nil {
			return err
		}
		d.Approve = *req.Approve
		return s.backend.Decide(req.ID, d)
	})
}

func (s *Server) handleGrants(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"grants": s.backend.Grants()})
}

func (s *Server) handleAddGrant(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tool      string `json:"tool"`
		Workspace string `json:"workspace"`
		Source    string `json:"source"`
		lasting
	}
	s.apply(w, r, &req, func() error {
		d, err := req.decision(req.Source)
		if err != nil {
			return err
		}
		if !d.Always && d.For == 0 {
			return errors.New("say how long: a duration or always")
		}
		return s.backend.AddGrant(req.Tool, req.Workspace, d)
	})
}

func (s *Server) handleGrantRevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	s.apply(w, r, &req, func() error { return s.backend.RevokeGrant(req.ID) })
}

func (s *Server) handleFolders(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.backend.Folders())
}

func (s *Server) handleAddFolder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
		Name string `json:"name"`
	}
	s.apply(w, r, &req, func() error { return s.backend.AddFolder(req.Path, req.Name) })
}

func (s *Server) handleRemoveFolder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	s.apply(w, r, &req, func() error { return s.backend.RemoveFolder(req.Name) })
}

type pathRequest struct {
	Path string `json:"path"`
}

func (s *Server) handleExclude(w http.ResponseWriter, r *http.Request) {
	var req pathRequest
	s.apply(w, r, &req, func() error { return s.backend.Exclude(req.Path) })
}

func (s *Server) handleInclude(w http.ResponseWriter, r *http.Request) {
	var req pathRequest
	s.apply(w, r, &req, func() error { return s.backend.Include(req.Path) })
}

func (s *Server) handlePairing(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.backend.Pairing())
}

func (s *Server) handleStartPairing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Gateway string `json:"gateway"`
	}
	s.apply(w, r, &req, func() error { return s.backend.StartPairing(req.Gateway) })
}

func (s *Server) handleConfirmPairing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
		Same *bool  `json:"same"`
	}
	s.apply(w, r, &req, func() error {
		if req.Same == nil {
			return errors.New("same must be true or false")
		}
		return s.backend.ConfirmPairing(req.Code, *req.Same)
	})
}

func (s *Server) handleCancelPairing(w http.ResponseWriter, r *http.Request) {
	s.apply(w, r, &struct{}{}, func() error { s.backend.CancelPairing(); return nil })
}

func (s *Server) handleUnpair(w http.ResponseWriter, r *http.Request) {
	s.apply(w, r, &struct{}{}, s.backend.Unpair)
}

func (s *Server) handleRotateKey(w http.ResponseWriter, r *http.Request) {
	s.apply(w, r, &struct{}{}, s.backend.RotateKey)
}

// apply decodes a request, performs one change and answers.
func (s *Server) apply(w http.ResponseWriter, r *http.Request, req any, change func() error) {
	err := decodeJSON(r, req)
	if err == nil {
		err = change()
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"jobs": s.backend.Jobs(r.URL.Query().Get("state"))})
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
