// Package capabilities holds the compiled-in capability adapters.
//
// Spec section 6.3 / section 13 open question 1: capabilities are compiled-in
// for v1. Each adapter declares its own argument schema and risk class, and the
// registry refuses to start if the schema does not compile — so a capability
// cannot ship with a malformed contract.
//
// Every adapter here is scoped and re-verifies its scope locally even though the
// allowlist engine has already checked it. That is deliberate defence in depth:
// the engine decides *whether*, the adapter decides *where*, and a bug in one
// must not be sufficient to escape the other.
package capabilities

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"sarathyos/sc/internal/registry"
)

// MaxReadBytes bounds a files.read reply so a 2GB file cannot exhaust the
// daemon's memory or blow the 64KiB WS read limit on the way back.
const MaxReadBytes = 64 << 10

// FilesRead returns the files.read capability definition.
func FilesRead(scopes []string) registry.Capability {
	return registry.Capability{
		Name:        "files.read",
		Version:     "1.0.0",
		Kind:        registry.KindTool,
		Risk:        registry.RiskAuto,
		Title:       "Read a file",
		Description: "Read the contents of a file inside one of this node's configured workspace scopes.",
		Scopes:      scopes,
		Schema: map[string]any{
			"properties": map[string]any{
				"path": map[string]any{
					"type":        "string",
					"minLength":   1,
					"description": "Absolute or ~-relative path inside an allowlisted scope.",
				},
				"max_bytes": map[string]any{
					"type":        "integer",
					"minimum":     1,
					"maximum":     MaxReadBytes,
					"default":     MaxReadBytes,
					"description": "Read at most this many bytes; the reply reports truncation.",
				},
			},
			"required": []any{"path"},
		},
	}
}

// FilesWrite returns the files.write capability definition. It is risk=ask:
// writing is an effect, so it needs a grant or an approval (spec section 6.1).
func FilesWrite(scopes []string) registry.Capability {
	return registry.Capability{
		Name:        "files.write",
		Version:     "1.0.0",
		Kind:        registry.KindTool,
		Risk:        registry.RiskAsk,
		Title:       "Write a file",
		Description: "Create or overwrite a file inside one of this node's configured workspace scopes. Requires a grant or an approval.",
		Scopes:      scopes,
		Schema: map[string]any{
			"properties": map[string]any{
				"path": map[string]any{
					"type":      "string",
					"minLength": 1,
				},
				"content": map[string]any{
					"type": "string",
				},
				"append": map[string]any{
					"type":        "boolean",
					"default":     false,
					"description": "Append instead of overwriting.",
				},
				"mode": map[string]any{
					"type":    "string",
					"enum":    []any{"0644", "0600"},
					"default": "0644",
				},
			},
			"required": []any{"path", "content"},
		},
	}
}

// SysInfo returns the sys.info capability definition.
func SysInfo() registry.Capability {
	return registry.Capability{
		Name:        "sys.info",
		Version:     "1.0.0",
		Kind:        registry.KindTool,
		Risk:        registry.RiskAuto,
		Title:       "Host information",
		Description: "Typed host facts (platform, arch, Go version, uptime). Read-only, no arguments.",
		Scopes:      []string{},
		Schema: map[string]any{
			"properties": map[string]any{
				"include_env": map[string]any{
					"type":        "boolean",
					"default":     false,
					"description": "Include environment variable NAMES only, never values.",
				},
			},
		},
	}
}

// FilesReadAdapter implements files.read.
type FilesReadAdapter struct{ started time.Time }

// NewFilesRead builds the files.read adapter.
func NewFilesRead() *FilesReadAdapter { return &FilesReadAdapter{started: time.Now()} }

// Invoke reads the file. Returns a document the gateway can render directly.
func (a *FilesReadAdapter) Invoke(_ context.Context, ctx registry.Context, args map[string]any) (any, error) {
	path, err := requireString(args, "path")
	if err != nil {
		return nil, err
	}
	limit := MaxReadBytes
	if v, ok := argsInt(args, "max_bytes"); ok {
		if v < 1 || v > MaxReadBytes {
			return nil, fmt.Errorf("%w: max_bytes must be 1..%d", registry.ErrInvalidArgument, MaxReadBytes)
		}
		limit = v
	}
	target, err := a.resolve(ctx, path)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", registry.ErrNotFound, path)
		}
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%w: %s is a directory; this capability reads files only",
			registry.ErrInvalidArgument, path)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", registry.ErrInvalidArgument, path)
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	buf := make([]byte, limit)
	n, err := f.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) {
		// A read that fails for any reason other than "we hit the end" is real:
		// a truncated reply would look like a short file.
		return nil, err
	}
	truncated := int64(n) < st.Size()
	return map[string]any{
		"path":       target,
		"size_bytes": st.Size(),
		"bytes_read": n,
		"truncated":  truncated,
		"encoding":   "utf-8",
		"content":    string(buf[:n]),
		"modified":   st.ModTime().UTC().Format(time.RFC3339),
	}, nil
}

// resolve applies the local scope check. It uses ctx.Scope — the scope the
// engine authorised — plus, when the capability declares scopes, the same
// containment test the engine already ran. Both are re-done here so a future
// adapter cannot accidentally skip the check.
func (a *FilesReadAdapter) resolve(ctx registry.Context, path string) (string, error) {
	return resolveScoped(ctx, path)
}

// FilesWriteAdapter implements files.write.
type FilesWriteAdapter struct{}

// NewFilesWrite builds the files.write adapter.
func NewFilesWrite() *FilesWriteAdapter { return &FilesWriteAdapter{} }

// Invoke writes the file.
func (a *FilesWriteAdapter) Invoke(_ context.Context, ctx registry.Context, args map[string]any) (any, error) {
	path, err := requireString(args, "path")
	if err != nil {
		return nil, err
	}
	content, err := requireString(args, "content")
	if err != nil {
		return nil, err
	}
	appendMode := false
	if v, ok := argsBool(args, "append"); ok {
		appendMode = v
	}
	mode := os.FileMode(0o644)
	if v, err := requireString(args, "mode"); err == nil {
		switch v {
		case "0644":
			mode = 0o644
		case "0600":
			mode = 0o600
		default:
			return nil, fmt.Errorf("%w: mode %q is not one of 0644, 0600", registry.ErrInvalidArgument, v)
		}
	}
	target, err := resolveScoped(ctx, path)
	if err != nil {
		return nil, err
	}
	flags := os.O_WRONLY | os.O_CREATE
	if appendMode {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(target, flags, mode)
	if err != nil {
		return nil, err
	}
	written, err := f.WriteString(content)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"path":          target,
		"bytes_written": written,
		"append":        appendMode,
		"mode":          fmt.Sprintf("%04o", mode),
	}, nil
}

// SysInfoAdapter implements sys.info.
type SysInfoAdapter struct{ started time.Time }

// NewSysInfo builds the sys.info adapter.
func NewSysInfo() *SysInfoAdapter { return &SysInfoAdapter{started: time.Now()} }

// Invoke returns typed host facts. Environment *names* are available but values
// never are: a capability that dumps the environment is a credential exfiltration
// primitive, and this one is risk=auto.
func (a *SysInfoAdapter) Invoke(_ context.Context, ctx registry.Context, args map[string]any) (any, error) {
	host, _ := os.Hostname()
	doc := map[string]any{
		"node":       ctx.Node,
		"hostname":   host,
		"platform":   runtime.GOOS,
		"arch":       runtime.GOARCH,
		"go_version": runtime.Version(),
		"num_cpu":    runtime.NumCPU(),
		"uptime_s":   int64(time.Since(a.started).Seconds()),
		"checked_at": time.Now().UTC().Format(time.RFC3339),
	}
	if v, ok := argsBool(args, "include_env"); ok && v {
		names := []string{}
		for _, kv := range os.Environ() {
			if i := strings.IndexByte(kv, '='); i > 0 {
				names = append(names, kv[:i])
			}
		}
		sort.Strings(names)
		doc["env_names"] = names
	}
	return doc, nil
}

// resolveScoped expands and verifies a caller-supplied path against the scope
// the engine authorised for this call.
func resolveScoped(ctx registry.Context, path string) (string, error) {
	expanded, err := expandHome(path)
	if err != nil {
		return "", fmt.Errorf("%w: %v", registry.ErrInvalidArgument, err)
	}
	abs, err := filepath.Abs(expanded)
	if err != nil {
		return "", fmt.Errorf("%w: %v", registry.ErrInvalidArgument, err)
	}
	// Symlink-resolve the deepest existing ancestor: writing through a symlink
	// that points out of scope must fail, and lstat-only checks miss it.
	resolved, err := resolveDeepest(abs)
	if err != nil {
		return "", err
	}
	if ctx.Scope != "" {
		scope, err := resolveDeepest(ctx.Scope)
		if err != nil {
			return "", fmt.Errorf("%w: %v", registry.ErrScopeViolation, err)
		}
		if resolved != scope && !strings.HasPrefix(resolved, scope+string(filepath.Separator)) {
			return "", fmt.Errorf("%w: %s is outside the authorised scope %s",
				registry.ErrScopeViolation, path, ctx.Scope)
		}
	}
	return resolved, nil
}

func resolveDeepest(abs string) (string, error) {
	probe := abs
	for {
		if resolved, err := filepath.EvalSymlinks(probe); err == nil {
			rest := strings.TrimPrefix(abs, probe)
			return filepath.Clean(filepath.Join(resolved, rest)), nil
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return filepath.Clean(abs), nil
		}
		probe = parent
	}
}

func expandHome(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, strings.TrimPrefix(p, "~/")), nil
	}
	return p, nil
}

func requireString(args map[string]any, key string) (string, error) {
	v, ok := args[key]
	if !ok {
		return "", fmt.Errorf("%w: missing %q", registry.ErrInvalidArgument, key)
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", fmt.Errorf("%w: %q must be a non-empty string", registry.ErrInvalidArgument, key)
	}
	return s, nil
}

func argsInt(args map[string]any, key string) (int, bool) {
	switch v := args[key].(type) {
	case float64:
		return int(v), true
	case int:
		return v, true
	case json.Number:
		i, err := v.Int64()
		return int(i), err == nil
	}
	return 0, false
}

func argsBool(args map[string]any, key string) (bool, bool) {
	v, ok := args[key].(bool)
	return v, ok
}

// RegisterAll registers the compiled-in capability set with adapters attached.
// Scopes become the declared ceiling for every filesystem capability; passing
// none means the filesystem capabilities are scoped to nothing, i.e. a grant can
// never authorise a path until the owner names a workspace.
func RegisterAll(reg *registry.Registry, scopes []string) error {
	if reg == nil {
		return errors.New("capabilities: nil registry")
	}
	clean := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if strings.TrimSpace(s) != "" {
			clean = append(clean, s)
		}
	}
	for _, c := range []registry.Capability{FilesRead(clean), FilesWrite(clean), SysInfo()} {
		if err := reg.Register(c); err != nil {
			return err
		}
	}
	for _, binding := range []struct {
		name    string
		adapter registry.Adapter
	}{
		{"files.read", NewFilesRead()},
		{"files.write", NewFilesWrite()},
		{"sys.info", NewSysInfo()},
	} {
		if err := reg.Attach(binding.name, binding.adapter); err != nil {
			return err
		}
	}
	return nil
}

// EnableAll enables every capability that is not risk=deny. deny is not present
// in the compiled-in set today; the branch exists so that adding one later
// cannot accidentally make it callable.
func EnableAll(reg *registry.Registry) error {
	for _, c := range reg.List() {
		if c.Risk == registry.RiskDeny {
			continue
		}
		if err := reg.SetState(c.Name, registry.StateEnabled); err != nil {
			return err
		}
	}
	return nil
}
