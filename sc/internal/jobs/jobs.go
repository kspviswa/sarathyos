// Package jobs is the SC-side job manager.
//
// It implements spec section 7 and docs/DESIGN.md section 2: the local job table,
// the A2A state machine the SC reports against, the fixed commands a node offers,
// and the executor that runs them.
package jobs

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// TimeLayout matches the protocol envelope timestamp encoding.
const TimeLayout = time.RFC3339

// A2A states (spec section 5.4).
const (
	StateSubmitted     = "submitted"
	StateRunning       = "running"
	StateInputRequired = "input-required"
	StateCompleted     = "completed"
	StateFailed        = "failed"
	StateCanceled      = "canceled"
)

// transitions is the A2A state machine. Terminal states have no outbound edge.
var transitions = map[string][]string{
	StateSubmitted:     {StateRunning, StateInputRequired, StateCanceled, StateFailed},
	StateRunning:       {StateInputRequired, StateCompleted, StateFailed, StateCanceled},
	StateInputRequired: {StateRunning, StateCanceled, StateFailed},
	StateCompleted:     {},
	StateFailed:        {},
	StateCanceled:      {},
}

// Terminal reports whether a state is final.
func Terminal(state string) bool {
	next, ok := transitions[state]
	return ok && len(next) == 0
}

// CanTransition reports whether from → to is legal.
func CanTransition(from, to string) bool {
	for _, s := range transitions[from] {
		if s == to {
			return true
		}
	}
	return false
}

// Job is a local job record.
type Job struct {
	ID        string
	Tool      string
	Node      string
	Workspace string
	State     string
	Message   string
	// Code and Output are the machine-readable half of a terminal state. They are
	// kept so a repeated request can be answered without running anything again.
	Code    string
	Output  map[string]any
	Created string
	Updated string
}

// Document renders the job for the shell UI Jobs table and `scctl jobs --json`.
func (j Job) Document() map[string]any {
	return map[string]any{
		"id":         j.ID,
		"tool":       j.Tool,
		"node":       j.Node,
		"workspace":  j.Workspace,
		"state":      j.State,
		"message":    j.Message,
		"code":       j.Code,
		"output":     j.Output,
		"created_at": j.Created,
		"updated_at": j.Updated,
	}
}

// Manager is the in-memory job table.
//
// It is not persisted in this slice: jobs are owned by the gateway ledger and
// are short-lived. A restart legitimately shows an empty table, and the ledger
// remains the record of truth.
type Manager struct {
	mu    sync.RWMutex
	node  string
	jobs  map[string]Job
	order []string
	limit int
	now   func() time.Time
}

// NewManager builds the table. limit bounds retained history (0 = default 1000).
func NewManager(node string, limit int) *Manager {
	if limit <= 0 {
		limit = 1000
	}
	return &Manager{
		node:  node,
		jobs:  map[string]Job{},
		limit: limit,
		now:   func() time.Time { return time.Now().UTC() },
	}
}

// Submit accepts a job into `submitted`.
func (m *Manager) Submit(id, tool, workspace string) (Job, error) {
	if id == "" {
		return Job{}, errors.New("jobs: submit needs a job_id")
	}
	now := m.now().Format(TimeLayout)
	j := Job{
		ID: id, Tool: tool, Node: m.node, Workspace: workspace,
		State: StateSubmitted, Created: now, Updated: now,
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, dup := m.jobs[id]; dup {
		return Job{}, fmt.Errorf("jobs: job %s already exists", id)
	}
	m.jobs[id] = j
	m.order = append(m.order, id)
	m.evictLocked()
	return j, nil
}

// Advance moves a job to a new state, rejecting illegal transitions.
func (m *Manager) Advance(id, state, message, code string, output map[string]any) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return Job{}, fmt.Errorf("jobs: no job with id %q", id)
	}
	if !CanTransition(j.State, state) {
		return Job{}, fmt.Errorf("jobs: %s cannot go %s → %s", id, j.State, state)
	}
	j.State, j.Message, j.Code = state, message, code
	if output != nil {
		j.Output = output
	}
	j.Updated = m.now().Format(TimeLayout)
	m.jobs[id] = j
	return j, nil
}

// Get returns one job.
func (m *Manager) Get(id string) (Job, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j, ok := m.jobs[id]
	return j, ok
}

// List returns jobs newest-first, optionally filtered by state.
func (m *Manager) List(state string) []Job {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []Job{}
	for i := len(m.order) - 1; i >= 0; i-- {
		j, ok := m.jobs[m.order[i]]
		if !ok {
			continue
		}
		if state != "" && j.State != state {
			continue
		}
		out = append(out, j)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Updated > out[j].Updated })
	return out
}

// evictLocked drops the oldest finished jobs past the retention limit. Unfinished
// ones always stay: forgetting one would let a repeated job_id run it twice.
func (m *Manager) evictLocked() {
	excess := len(m.order) - m.limit
	if excess <= 0 {
		return
	}
	keep := m.order[:0]
	for _, id := range m.order {
		if excess > 0 && Terminal(m.jobs[id].State) {
			delete(m.jobs, id)
			excess--
			continue
		}
		keep = append(keep, id)
	}
	m.order = keep
}
