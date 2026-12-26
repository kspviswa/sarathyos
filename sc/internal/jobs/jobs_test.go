package jobs

import "testing"

func TestRegisteredTypesAreAClosedSet(t *testing.T) {
	m := NewManager("node-a", 0)
	types := m.Types()
	if len(types) != 3 {
		t.Fatalf("registered types = %v", types)
	}
	for _, want := range []string{TypeSDD, TypeRun, TypeSvc} {
		if _, ok := types[want]; !ok {
			t.Errorf("%s should be registered", want)
		}
	}
	// A job type outside the set is a protocol error, never a free-form shell.
	if _, err := m.Submit("j1", "shell", "/ws"); err == nil {
		t.Fatal("an unregistered job type must be rejected")
	}
}

func TestSubmitAndAdvance(t *testing.T) {
	m := NewManager("node-a", 0)
	j, err := m.Submit("job-1", TypeSDD, "/ws/decode")
	if err != nil {
		t.Fatal(err)
	}
	if j.State != StateSubmitted {
		t.Fatalf("state = %q", j.State)
	}
	if j.Runner == "" {
		t.Fatal("the runner status must be reported, even when nothing is bound")
	}
	j, err = m.Advance("job-1", StateRunning, 10, "spawning")
	if err != nil {
		t.Fatal(err)
	}
	if j.State != StateRunning || j.Progress != 10 {
		t.Fatalf("job = %+v", j)
	}
	if _, err := m.Advance("job-1", StateCompleted, 100, "done"); err != nil {
		t.Fatal(err)
	}
	got, ok := m.Get("job-1")
	if !ok || !Terminal(got.State) {
		t.Fatalf("job = %+v", got)
	}
}

func TestStateMachineTransitions(t *testing.T) {
	m := NewManager("node-a", 0)
	if _, err := m.Submit("j", TypeRun, "/ws"); err != nil {
		t.Fatal(err)
	}
	// submitted → completed is not a legal edge (spec 5.4).
	if err := m.Advance2(t, "j", StateCompleted); err == nil {
		t.Fatal("submitted → completed must be rejected")
	}
	for _, step := range []string{StateRunning, StateInputRequired, StateRunning, StateCompleted} {
		if _, err := m.Advance("j", step, 0, ""); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
	}
	// Terminal states have no outbound edge.
	for _, term := range []string{StateCompleted, StateFailed, StateCanceled} {
		if !Terminal(term) {
			t.Errorf("%s should be terminal", term)
		}
	}
	if _, err := m.Advance("j", StateRunning, 0, ""); err == nil {
		t.Fatal("completed → running must be rejected")
	}
}

func TestIllegalTransitionIsRejected(t *testing.T) {
	m := NewManager("node-a", 0)
	_, _ = m.Submit("j", TypeSDD, "/ws")
	if _, err := m.Advance("j", StateCanceled, -1, "user cancelled"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Advance("j", StateRunning, -1, ""); err == nil {
		t.Fatal("canceled is terminal")
	}
}

func TestDuplicateJobIDIsRejected(t *testing.T) {
	m := NewManager("node-a", 0)
	if _, err := m.Submit("j", TypeSDD, "/ws"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Submit("j", TypeSDD, "/ws"); err == nil {
		t.Fatal("a duplicate job id must be rejected")
	}
}

func TestListAndFilterAndCounts(t *testing.T) {
	m := NewManager("node-a", 0)
	_, _ = m.Submit("a", TypeSDD, "/ws")
	_, _ = m.Submit("b", TypeRun, "/ws")
	_, _ = m.Advance("b", StateRunning, 5, "")
	if len(m.List("")) != 2 {
		t.Fatalf("list = %d", len(m.List("")))
	}
	if len(m.List(StateRunning)) != 1 {
		t.Fatalf("filtered list = %d", len(m.List(StateRunning)))
	}
	counts := m.Counts()
	if counts[StateSubmitted] != 1 || counts[StateRunning] != 1 {
		t.Fatalf("counts = %v", counts)
	}
	for _, s := range []string{
		StateSubmitted, StateRunning, StateInputRequired,
		StateCompleted, StateFailed, StateCanceled,
	} {
		if _, ok := counts[s]; !ok {
			t.Errorf("counts should always carry every state key, missing %q", s)
		}
	}
}

func TestSubmitNeedsAJobID(t *testing.T) {
	m := NewManager("node-a", 0)
	if _, err := m.Submit("", TypeSDD, "/ws"); err == nil {
		t.Fatal("an empty job_id must be rejected")
	}
}

func TestRunnerBoundReflectsWhatActuallyRuns(t *testing.T) {
	if RunnerBound(TypeSDD) {
		t.Error("sdd has no runner in this build and must not claim one")
	}
	if !RunnerBound(TypeRun) {
		t.Error("run templates execute in this build and must say so")
	}
	if RunnerBound("nonsense") {
		t.Error("an unregistered type has no runner")
	}
}

// Advance2 keeps the state-machine test readable without leaking a test helper
// into the API.
func (m *Manager) Advance2(t *testing.T, id, state string) error {
	t.Helper()
	_, err := m.Advance(id, state, 0, "")
	return err
}
