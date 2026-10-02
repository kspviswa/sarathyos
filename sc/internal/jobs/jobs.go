// Package jobs is the SC-side job manager.
//
// Scope note (spec section 12, Phase 4): job *execution* is a later phase. This
// slice ships the part that Phase 1/3 need and Phase 4 builds on — the local
// job table and the A2A state machine the SC reports against. The SC never
// decides a job's final state; it records the transition it observed and the
// gateway ledger owns the outcome (spec section 5.4).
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

// Job types registered for this slice (spec section 7.1). They are *registered*
// but not yet executed: a submit for a registered type is accepted and moved to
// `submitted`, and the daemon reports that no runner is bound yet. That is
// honest — pretending to run `sdd` would be the worst possible outcome for a
// node that is supposed to be a deterministic executor.
const (
	TypeSDD = "sdd"
	TypeRun = "run"
	TypeSvc = "svc"
)

// knownTypes is the closed set. An unknown job type is a protocol error, not a
// free-form shell invocation.
var knownTypes = map[string]string{
	TypeSDD: "SDD job (opencode headless in a workspace) — runner not bound in this build",
	TypeRun: "Typed job template — runner not bound in this build",
	TypeSvc: "Service bring-up — handled by svcproxy in this build",
}

// transitions is the A2A state machine. Terminal states have no outbound edge.
var transitions = map[string][]string{
	StateSubmitted:     {StateRunning, StateCanceled, StateFailed},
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
	ID        string `json:"id"`
	Type      string `json:"type"`
	Node      string `json:"node"`
	Workspace string `json:"workspace,omitempty"`
	State     string `json:"state"`
	Progress  int    `json:"progress"`
	Message   string `json:"message,omitempty"`
	Created   string `json:"created_at"`
	Updated   string `json:"updated_at"`
	// Runner reports whether an executor is bound for this job type.
	Runner string `json:"runner"`
}

// Document renders the job for the shell UI Jobs table and `scctl jobs --json`.
func (j Job) Document() map[string]any {
	return map[string]any{
		"id":         j.ID,
		"type":       j.Type,
		"node":       j.Node,
		"workspace":  j.Workspace,
		"state":      j.State,
		"progress":   j.Progress,
		"message":    j.Message,
		"created_at": j.Created,
		"updated_at": j.Updated,
		"runner":     j.Runner,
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

// NewManager builds the table. limit bounds retained history (0 = default 200).
func NewManager(node string, limit int) *Manager {
	if limit <= 0 {
		limit = 200
	}
	return &Manager{
		node:  node,
		jobs:  map[string]Job{},
		limit: limit,
		now:   func() time.Time { return time.Now().UTC() },
	}
}

// Types lists the registered job types with their one-line description.
func (m *Manager) Types() map[string]string {
	out := make(map[string]string, len(knownTypes))
	for k, v := range knownTypes {
		out[k] = v
	}
	return out
}

// Submit accepts a job into `submitted`.
func (m *Manager) Submit(id, jobType, workspace string) (Job, error) {
	if id == "" {
		return Job{}, errors.New("jobs: submit needs a job_id")
	}
	desc, known := knownTypes[jobType]
	if !known {
		return Job{}, fmt.Errorf("jobs: unknown job type %q (registered: %s)", jobType, typeList())
	}
	now := m.now().Format(TimeLayout)
	j := Job{
		ID:        id,
		Type:      jobType,
		Node:      m.node,
		Workspace: workspace,
		State:     StateSubmitted,
		// Message carries the runner status from the moment the job exists, so the
		// local table and the job.status frame the gateway receives say the same
		// thing. A job whose message is only populated on the first transition
		// shows an empty cell in `scctl jobs` and the shell until it moves.
		Message: desc,
		Created: now,
		Updated: now,
		Runner:  desc,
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

// Advance moves a job to a new state, rejecting illegal transitions. The SC
// records evidence; the ledger decides. An illegal transition is returned as an
// error so the caller can report it rather than silently corrupting the table.
func (m *Manager) Advance(id, state string, progress int, message string) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return Job{}, fmt.Errorf("jobs: no job with id %q", id)
	}
	if !CanTransition(j.State, state) {
		return Job{}, fmt.Errorf("jobs: %s cannot go %s → %s", id, j.State, state)
	}
	j.State = state
	if progress >= 0 {
		j.Progress = progress
	}
	if message != "" {
		j.Message = message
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

// Counts summarises the table by state, for the shell UI header.
func (m *Manager) Counts() map[string]int {
	out := map[string]int{}
	for _, s := range []string{
		StateSubmitted, StateRunning, StateInputRequired,
		StateCompleted, StateFailed, StateCanceled,
	} {
		out[s] = 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, j := range m.jobs {
		out[j.State]++
	}
	return out
}

// RunnerBound reports whether a job type has an executor in this build.
func RunnerBound(jobType string) bool {
	_, known := knownTypes[jobType]
	return known && jobType != TypeSDD && jobType != TypeRun
}

// evictLocked trims the oldest entries past the retention limit. Caller holds
// the write lock.
func (m *Manager) evictLocked() {
	for len(m.order) > m.limit {
		oldest := m.order[0]
		m.order = m.order[1:]
		if j, ok := m.jobs[oldest]; ok && Terminal(j.State) {
			delete(m.jobs, oldest)
		}
	}
}

func typeList() string {
	keys := make([]string, 0, len(knownTypes))
	for k := range knownTypes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := ""
	for i, k := range keys {
		if i > 0 {
			out += ", "
		}
		out += k
	}
	return out
}
