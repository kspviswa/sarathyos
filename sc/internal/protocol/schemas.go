package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

// RegistryVersion must match protos/registry.json. A mismatch means the SC
// binary and the checked-out schemas disagree; refusing to start is safer than
// speaking a protocol we cannot validate.
const RegistryVersion = 1

// Direction of a message relative to the SC.
const (
	DirInbound  = "gateway->sc" // gateway → SC
	DirOutbound = "sc->gateway" // SC → gateway
	DirBoth     = "both"
)

type registryFile struct {
	RegistryVersion int              `json:"registry_version"`
	Envelope        string           `json:"envelope"`
	Dispatch        string           `json:"dispatch"`
	Capability      string           `json:"capability"`
	Grant           string           `json:"grant"`
	Messages        map[string]entry `json:"messages"`
}

type entry struct {
	Schema    string `json:"schema"`
	Direction string `json:"direction"`
}

// Registry is the loaded protos/ directory. It is the SC's only source of
// truth for message shape: validation never re-implements these rules.
type Registry struct {
	dir        string
	version    int
	dispatch   *jsonschema.Schema
	capability *jsonschema.Schema
	grant      *jsonschema.Schema

	mu       sync.RWMutex
	types    map[MessageType]entry
	compiled *jsonschema.Schema
}

// FindProtosDir locates protos/ without hardcoding a deployment path.
// Order: SC_PROTOS_DIR, upward walk from CWD, upward walk from the executable.
func FindProtosDir() (string, error) {
	if d := os.Getenv("SC_PROTOS_DIR"); d != "" {
		if ok, err := protosAt(d); err == nil && ok {
			return d, nil
		}
		return "", fmt.Errorf("SC_PROTOS_DIR=%q does not contain registry.json", d)
	}
	var starts []string
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		starts = append(starts, filepath.Dir(exe))
	}
	for _, start := range starts {
		dir := start
		for {
			candidate := filepath.Join(dir, "protos")
			if ok, _ := protosAt(candidate); ok {
				abs, err := filepath.Abs(candidate)
				if err != nil {
					return candidate, nil
				}
				return abs, nil
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "", errors.New(
		"protos/ not found: set SC_PROTOS_DIR or run from inside the sarathy_clients_workspace tree")
}

func protosAt(dir string) (bool, error) {
	st, err := os.Stat(filepath.Join(dir, "registry.json"))
	if err != nil {
		return false, err
	}
	return !st.IsDir(), nil
}

// LoadRegistry reads and compiles the schema registry rooted at dir.
func LoadRegistry(dir string) (*Registry, error) {
	reg := &Registry{dir: dir, types: map[MessageType]entry{}}

	raw, err := os.ReadFile(filepath.Join(dir, "registry.json"))
	if err != nil {
		return nil, fmt.Errorf("read registry.json: %w", err)
	}
	var rf registryFile
	if err := json.Unmarshal(raw, &rf); err != nil {
		return nil, fmt.Errorf("parse registry.json: %w", err)
	}
	if rf.RegistryVersion != RegistryVersion {
		return nil, fmt.Errorf("schema registry version mismatch: protos=%d sc=%d",
			rf.RegistryVersion, RegistryVersion)
	}
	reg.version = rf.RegistryVersion

	compiler := jsonschema.NewCompiler()
	// "ts", "created", "expires" are declared format: date-time. Assert them so
	// a malformed timestamp is a protocol error, not a silent parse failure.
	compiler.AssertFormat()
	// Refuse network loads: every schema must already be in protos/. A missing
	// ref is a registry bug and must fail loudly rather than hang on DNS.
	compiler.UseLoader(strictLoader{})
	// Register every schema file under both its on-disk path and its declared
	// $id so cross-file $ref (messages.schema.json → messages/*.payload...json)
	// resolves without ever touching the network.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read protos dir: %w", err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			files = append(files, e.Name())
		}
	}
	msgs, err := os.ReadDir(filepath.Join(dir, "messages"))
	if err != nil {
		return nil, fmt.Errorf("read protos/messages: %w", err)
	}
	for _, e := range msgs {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			files = append(files, filepath.Join("messages", e.Name()))
		}
	}
	for _, f := range files {
		u, err := loadJSON(filepath.Join(dir, f))
		if err != nil {
			return nil, fmt.Errorf("load %s: %w", f, err)
		}
		if err := compiler.AddResource(f, u); err != nil {
			return nil, fmt.Errorf("register %s: %w", f, err)
		}
		if id, ok := docID(u); ok {
			if err := compiler.AddResource(id, u); err != nil {
				return nil, fmt.Errorf("register %s (as %s): %w", f, id, err)
			}
		}
	}

	if reg.dispatch, err = compiler.Compile(rf.Dispatch); err != nil {
		return nil, fmt.Errorf("compile %s: %w", rf.Dispatch, err)
	}
	if reg.capability, err = compiler.Compile(rf.Capability); err != nil {
		return nil, fmt.Errorf("compile %s: %w", rf.Capability, err)
	}
	if reg.grant, err = compiler.Compile(rf.Grant); err != nil {
		return nil, fmt.Errorf("compile %s: %w", rf.Grant, err)
	}

	for name, e := range rf.Messages {
		if _, err := compiler.Compile(e.Schema); err != nil {
			return nil, fmt.Errorf("compile %s: %w", e.Schema, err)
		}
		reg.types[MessageType(name)] = e
	}

	reg.compiled = reg.dispatch
	return reg, nil
}

func loadJSON(path string) (any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// docID pulls the "$id" out of a loaded schema document, if it has one.
func docID(doc any) (string, bool) {
	m, ok := doc.(map[string]any)
	if !ok {
		return "", false
	}
	id, ok := m["$id"].(string)
	return id, ok && id != ""
}

// strictLoader fails every load attempt. All schemas are pre-registered by
// path and by $id, so a fetch means a dangling $ref — a registry bug we want to
// surface at load time, not paper over with a network round trip.
type strictLoader struct{}

func (strictLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("refusing to load %q: not present in protos/", url)
}

// DefaultRegistry resolves protos/ from the environment. Call once at startup.
func DefaultRegistry() (*Registry, error) {
	dir, err := FindProtosDir()
	if err != nil {
		return nil, err
	}
	return LoadRegistry(dir)
}

// Version returns the schema registry version.
func (r *Registry) Version() int { return r.version }

// Dir returns the resolved protos/ directory.
func (r *Registry) Dir() string { return r.dir }

// Known reports whether t is in the dispatch table.
func (r *Registry) Known(t MessageType) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.types[t]
	return ok
}

// Types lists every dispatchable message type, sorted.
func (r *Registry) Types() []MessageType {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]MessageType, 0, len(r.types))
	for t := range r.types {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Direction returns the registry-declared direction for t.
func (r *Registry) Direction(t MessageType) (string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.types[t]
	return e.Direction, ok
}

// AcceptsInbound reports whether the SC should process t arriving from the gateway.
func (r *Registry) AcceptsInbound(t MessageType) bool {
	d, ok := r.Direction(t)
	return ok && (d == DirInbound || d == DirBoth)
}

// ValidateBytes validates a raw frame against the dispatch table. The type is
// read first so the error can name it.
func (r *Registry) ValidateBytes(raw []byte) error {
	var probe struct {
		Type MessageType `json:"type"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return fmt.Errorf("frame is not JSON: %w", err)
	}
	if !r.Known(probe.Type) {
		return ErrUnknownType{Type: probe.Type}
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("frame is not JSON: %w", err)
	}
	if err := r.compiled.Validate(doc); err != nil {
		return ErrInvalidEnvelope{Type: probe.Type, Reason: flatten(err)}
	}
	return nil
}

// Validate validates a decoded envelope, re-marshalling it so the payload is
// checked against its per-type schema too.
func (r *Registry) Validate(e Envelope) error {
	if e.V != Version {
		return ErrInvalidEnvelope{Type: e.Type, Reason: fmt.Sprintf("unsupported v=%d", e.V)}
	}
	if !r.Known(e.Type) {
		return ErrUnknownType{Type: e.Type}
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("re-encode envelope: %w", err)
	}
	return r.ValidateBytes(raw)
}

// ValidatePayloadObject validates a bare capability or grant document.
func (r *Registry) ValidateCapability(doc any) error {
	if err := r.capability.Validate(doc); err != nil {
		return fmt.Errorf("invalid capability: %s", flatten(err))
	}
	return nil
}

// ValidateGrantObject validates a bare grant document.
func (r *Registry) ValidateGrant(doc any) error {
	if err := r.grant.Validate(doc); err != nil {
		return fmt.Errorf("invalid grant: %s", flatten(err))
	}
	return nil
}

// flatten renders a jsonschema error tree as one readable line.
//
// jsonschema's own LocalizedString needs a golang.org/x/text message.Printer;
// we deliberately do not pull in message catalogues for diagnostics, so the
// leaf text is rebuilt here from the concrete kind. The walk is recursive: the
// dispatch table nests payload schemas under allOf/if-then, so a one-level peek
// would report "allOf failed" and lose the actual field at fault.
func flatten(err error) string {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return err.Error()
	}
	leaves := collectLeaves(ve, 0)
	if len(leaves) == 0 {
		leaves = []string{instancePath(ve) + ": " + describe(ve.ErrorKind)}
	}
	sort.Strings(leaves)
	return strings.Join(leaves, "; ")
}

// maxLeafDepth bounds the walk so a pathological schema cannot spin forever.
const maxLeafDepth = 32

func collectLeaves(ve *jsonschema.ValidationError, depth int) []string {
	if ve == nil || depth > maxLeafDepth {
		return nil
	}
	// Group-like kinds (allOf/anyOf/oneOf/not + the envelope's own "schema"
	// node) carry no information of their own; report their children instead.
	if len(ve.Causes) > 0 {
		var out []string
		for _, c := range ve.Causes {
			out = append(out, collectLeaves(c, depth+1)...)
		}
		if len(out) > 0 {
			return out
		}
	}
	// A oneOf that matched nothing reports the branch errors as children; if we
	// got here there are none, so surface the keyword itself.
	return []string{instancePath(ve) + ": " + describe(ve.ErrorKind)}
}

func instancePath(ve *jsonschema.ValidationError) string {
	if len(ve.InstanceLocation) == 0 {
		return "/"
	}
	return "/" + strings.Join(ve.InstanceLocation, "/")
}

// describe renders a single ErrorKind. Unknown kinds fall back to their keyword
// path so a future jsonschema release degrades instead of losing the message.
func describe(k jsonschema.ErrorKind) string {
	switch t := k.(type) {
	case *kind.Type:
		return fmt.Sprintf("expected type %s, got %s", strings.Join(t.Want, "|"), t.Got)
	case *kind.Enum:
		return fmt.Sprintf("value %v is not one of %v", t.Got, t.Want)
	case *kind.Const:
		return fmt.Sprintf("value must be %v, got %v", t.Want, t.Got)
	case *kind.Format:
		if t.Err != nil {
			return fmt.Sprintf("%q is not a valid %s (%v)", t.Got, t.Want, t.Err)
		}
		return fmt.Sprintf("%v is not a valid %s", t.Got, t.Want)
	case *kind.Required:
		return fmt.Sprintf("missing required propert%s %s",
			plural(len(t.Missing), "y", "ies"), strings.Join(t.Missing, ", "))
	case *kind.AdditionalProperties:
		return fmt.Sprintf("unexpected propert%s %s",
			plural(len(t.Properties), "y", "ies"), strings.Join(t.Properties, ", "))
	case *kind.PropertyNames:
		return fmt.Sprintf("property name %q is not allowed", t.Property)
	case *kind.Pattern:
		return fmt.Sprintf("%q does not match %s", t.Got, t.Want)
	case *kind.MinLength:
		return fmt.Sprintf("length %d is below minimum %d", t.Got, t.Want)
	case *kind.MaxLength:
		return fmt.Sprintf("length %d exceeds maximum %d", t.Got, t.Want)
	case *kind.MinItems:
		return fmt.Sprintf("has %d items, minimum %d", t.Got, t.Want)
	case *kind.MaxItems:
		return fmt.Sprintf("has %d items, maximum %d", t.Got, t.Want)
	case *kind.MinProperties:
		return fmt.Sprintf("has %d properties, minimum %d", t.Got, t.Want)
	case *kind.MaxProperties:
		return fmt.Sprintf("has %d properties, maximum %d", t.Got, t.Want)
	case *kind.DependentRequired:
		return fmt.Sprintf("%q requires %s", t.Prop, strings.Join(t.Missing, ", "))
	case *kind.Dependency:
		return fmt.Sprintf("%q requires %s", t.Prop, strings.Join(t.Missing, ", "))
	case *kind.Reference:
		return fmt.Sprintf("cannot resolve %s %q", t.Keyword, t.URL)
	case *kind.RefCycle:
		return fmt.Sprintf("reference cycle: %s", t.URL)
	case *kind.FalseSchema:
		return "value is not permitted here"
	case *kind.InvalidJsonValue:
		return fmt.Sprintf("value %v is not valid JSON", t.Value)
	case *kind.UniqueItems:
		return fmt.Sprintf("items %d and %d are duplicates", t.Duplicates[0], t.Duplicates[1])
	case *kind.Schema:
		return "does not match schema"
	}
	if kp := k.KeywordPath(); len(kp) > 0 {
		return fmt.Sprintf("%s failed", strings.Join(kp, "/"))
	}
	return "validation failed"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
