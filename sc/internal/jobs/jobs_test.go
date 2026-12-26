package jobs

import (
	"fmt"
	"testing"
)

func TestStateMachineTransitions(t *testing.T) {
	m := NewManager("node-a", 0)
	if _, err := m.Submit("j", "git.status", "app"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Advance("j", StateCompleted, "", "", nil); err == nil {
		t.Fatal("submitted to completed skips running and must be refused")
	}
	for _, step := range []string{StateInputRequired, StateRunning, StateCompleted} {
		if _, err := m.Advance("j", step, step, "", map[string]any{"at": step}); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
	}
	for _, next := range []string{StateRunning, StateCanceled, StateFailed} {
		if _, err := m.Advance("j", next, "", "", nil); err == nil {
			t.Fatalf("completed to %s: a finished job must stay finished", next)
		}
	}
	if j, _ := m.Get("j"); j.State != StateCompleted || j.Output["at"] != StateCompleted {
		t.Fatalf("job = %+v", j)
	}
}

func TestJobIDsAreRequiredAndUnique(t *testing.T) {
	m := NewManager("node-a", 0)
	if _, err := m.Submit("", "git.status", "app"); err == nil {
		t.Fatal("an empty job_id was accepted")
	}
	if _, err := m.Submit("j", "git.status", "app"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Submit("j", "git.status", "app"); err == nil {
		t.Fatal("a job_id was accepted twice")
	}
	if len(m.List("")) != 1 || len(m.List(StateRunning)) != 0 {
		t.Fatalf("list = %v", m.List(""))
	}
}

// Forgetting an unfinished job would let a resent job_id run it a second time.
func TestRetentionDropsOnlyFinishedJobs(t *testing.T) {
	m := NewManager("node-a", 3)
	_, _ = m.Submit("live", "slow.wait", "app")
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("j%d", i)
		_, _ = m.Submit(id, "git.status", "app")
		_, _ = m.Advance(id, StateFailed, "", "", nil)
	}
	if _, ok := m.Get("live"); !ok {
		t.Fatal("an unfinished job was forgotten")
	}
	if n := len(m.List("")); n > 4 {
		t.Fatalf("%d jobs kept with a limit of 3", n)
	}
}
