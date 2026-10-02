// Package svcproxy is the node-side half of the service proxy.
//
// Spec section 9 puts the consumer on the gateway (`sc/mcp_bridge.py`: a node's
// registered services appear as tools to Sarathy). This package is the producer:
// the SC's local view of which node-local services exist, what type they are,
// and whether one is currently running.
//
// Scope note (spec section 12, Phase 3): proxying a call through to a node port
// is not wired in this slice. What ships is the registry + typed descriptors
// (port, type, schema URI) that `scctl svc` and the shell UI display, plus the
// invariant that the SC is what declares the binding. A `svc.register` from the
// gateway can therefore *describe* a service but never invent one the node does
// not already know about.
package svcproxy

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TimeLayout matches the protocol envelope timestamp encoding.
const TimeLayout = time.RFC3339

// Service types (spec section 5.3, svc.register).
const (
	TypeMCP  = "mcp"
	TypeHTTP = "http"
)

// Descriptor is a node-local service the node has declared.
type Descriptor struct {
	Name       string `json:"name"`
	Port       int    `json:"port"`
	Host       string `json:"host"`
	Type       string `json:"type"`
	SchemaURI  string `json:"schema_uri,omitempty"`
	Running    bool   `json:"running"`
	Registered bool   `json:"registered"`
	Updated    string `json:"updated_at"`
	Note       string `json:"note,omitempty"`
}

// Document renders the descriptor for svc.register payloads and the shell UI.
func (d Descriptor) Document() map[string]any {
	doc := map[string]any{
		"name": d.Name,
		"port": d.Port,
		"type": d.Type,
		"host": d.Host,
	}
	if d.SchemaURI != "" {
		doc["schema_uri"] = d.SchemaURI
	}
	return doc
}

// Address is the local address the service listens on.
func (d Descriptor) Address() string {
	return net.JoinHostPort(d.Host, strconv.Itoa(d.Port))
}

// Registry holds the node's service descriptors.
type Registry struct {
	mu      sync.RWMutex
	known   map[string]Descriptor
	exposed map[string]Descriptor
	now     func() time.Time
}

// New builds an empty registry. known holds services the node itself declares
// (from config); exposed holds the subset advertised to the gateway.
func New() *Registry {
	return &Registry{
		known:   map[string]Descriptor{},
		exposed: map[string]Descriptor{},
		now:     func() time.Time { return time.Now().UTC() },
	}
}

// Declare registers a service the node knows about. Called from config load; it
// is the only path that can create a descriptor from nothing.
func (r *Registry) Declare(d Descriptor) error {
	if err := r.validate(d); err != nil {
		return err
	}
	if d.Host == "" {
		d.Host = "127.0.0.1"
	}
	d.Updated = r.now().Format(TimeLayout)
	d.Registered = false
	r.mu.Lock()
	defer r.mu.Unlock()
	r.known[d.Name] = d
	return nil
}

// Expose advertises a declared service to the gateway. It fails if the node does
// not declare it: the gateway may not invent a service on the node.
func (r *Registry) Expose(name string) (Descriptor, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.known[name]
	if !ok {
		return Descriptor{}, fmt.Errorf(
			"svc: %q is not declared on this node; add it under services: in config.yaml first", name)
	}
	d.Registered = true
	d.Running = portOpen(d)
	d.Updated = r.now().Format(TimeLayout)
	r.exposed[name] = d
	return d, nil
}

// Unexpose stops advertising a service without forgetting it.
func (r *Registry) Unexpose(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.exposed[name]; !ok {
		return fmt.Errorf("svc: %q is not exposed", name)
	}
	delete(r.exposed, name)
	return nil
}

// Exposed lists advertised services, sorted by name.
func (r *Registry) Exposed() []Descriptor {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return sortedDescriptors(r.exposed)
}

// Known lists declared services, sorted by name.
func (r *Registry) Known() []Descriptor {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return sortedDescriptors(r.known)
}

// Get returns one descriptor, preferring the exposed view.
func (r *Registry) Get(name string) (Descriptor, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if d, ok := r.exposed[name]; ok {
		return d, true
	}
	d, ok := r.known[name]
	return d, ok
}

// Refresh probes every exposed service and updates its running flag.
func (r *Registry) Refresh() []Descriptor {
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, d := range r.exposed {
		d.Running = portOpen(d)
		d.Updated = r.now().Format(TimeLayout)
		r.exposed[name] = d
	}
	return sortedDescriptors(r.exposed)
}

// ProxyPlan describes how a proxied call would be routed. It is deliberately a
// plan, not a request: Phase 3 performs the actual proxied HTTP/MCP round trip.
func (r *Registry) ProxyPlan(name, target string) (map[string]any, error) {
	d, ok := r.Get(name)
	if !ok {
		return nil, fmt.Errorf("svc: no service named %q", name)
	}
	if !d.Registered {
		return nil, fmt.Errorf("svc: %q is declared but not exposed to the gateway", name)
	}
	if target == "" {
		target = "/"
	}
	return map[string]any{
		"service":  d.Name,
		"type":     d.Type,
		"endpoint": "http://" + d.Address() + target,
		"ready":    portOpen(d),
		"note":     "service proxy routing is Phase 3; this build reports the route only",
	}, nil
}

func (r *Registry) validate(d Descriptor) error {
	switch {
	case d.Name == "":
		return errors.New("svc: descriptor needs a name")
	case d.Port <= 0 || d.Port > 65535:
		return fmt.Errorf("svc: %s port %d out of range", d.Name, d.Port)
	case d.Type != TypeMCP && d.Type != TypeHTTP:
		return fmt.Errorf("svc: %s type %q must be mcp or http", d.Name, d.Type)
	case strings.ContainsAny(d.Name, " \t/\\"):
		return fmt.Errorf("svc: name %q must not contain whitespace or path separators", d.Name)
	}
	return nil
}

// portOpen probes the service with a short TCP connect. Loopback only: the SC
// probes its own services, and a probe is not an inbound exposure.
func portOpen(d Descriptor) bool {
	conn, err := net.DialTimeout("tcp", d.Address(), 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func sortedDescriptors(m map[string]Descriptor) []Descriptor {
	out := make([]Descriptor, 0, len(m))
	for _, d := range m {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
