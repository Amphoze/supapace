package main

import (
	"context"
	"slices"
	"testing"

	"github.com/Amphoze/supapace/internal/agent"
)

// countRunner counts the specifications read.
type countRunner struct {
	runner
	n *int
}

func (r countRunner) SpecFor(ctx context.Context, ref string) (agent.Spec, error) {
	*r.n++
	return r.runner.SpecFor(ctx, ref)
}

// A sleeping project costs the round no read of its settings; the control:
// a project whose REST container is down with its route active costs one.
func TestRepair_SleepingProjectCostsNoSettingsRead(t *testing.T) {
	w, f, _ := wakeWorld(t)
	for _, r := range []string{wkA, wkB} {
		w.st.add(r, "active")
		f.setUp(clusterOf(r), true)
	}
	f.setRoute(wkA, "asleep")
	f.setRoute(wkB, "active")
	var n int
	w.d.rn = countRunner{w.rn, &n}
	running := map[string]bool{clusterOf(wkA): true, clusterOf(wkB): true}
	if got := w.d.repairs(context.Background(), running); !slices.Equal(got, []string{wkB}) || n != 1 {
		t.Fatalf("repairs %q after %d reads, want B alone after one", got, n)
	}
}

// A stopped project's absent REST container is its desired state: the
// repair round leaves it alone, round after round. The control: the same
// container down for a project that is not stopped is started.
func TestRepair_StoppedProjectsRESTStaysAbsent(t *testing.T) {
	w := adoptedWorld(t, 2)
	w.d.rn = stoppedRunner{w.rn, map[string]bool{refN(1): true}}
	w.ag.setUp("postgrest-"+refN(1), false)
	for range 2 {
		if calls := w.round(); has(calls, "TryLockRef:"+refN(1)) || has(calls, "EnsurePostgREST:"+refN(1)) {
			t.Fatalf("a stopped project was repaired: %q", calls)
		}
	}
	w.ag.setUp("postgrest-"+refN(2), false)
	if calls := w.round(); !has(calls, "EnsurePostgREST:"+refN(2)) || has(calls, "EnsurePostgREST:"+refN(1)) {
		t.Fatalf("control: %q", calls)
	}
	// A stopped project whose cluster is down is still repaired.
	w.ag.setUp("pg-"+refN(1), false)
	if calls := w.round(); !has(calls, "EnsureCluster:"+refN(1)) {
		t.Fatalf("a stopped project's cluster was not started: %q", calls)
	}
}
