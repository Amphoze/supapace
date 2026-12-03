package saga

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/store"
)

// A restore of a project this node owns in a fleet ends only through the
// gate: while the gate waits the project stays restoring, its route is not
// written active and it is not marked as admitted. Control: once the gate
// passes, the same restore ends done through every step, the project is
// active and marked as admitted in the store's epoch.
func TestRestore_EndsOnlyThroughTheFleetGate(t *testing.T) {
	x := newRx(t)
	ctx := context.Background()
	must(t, x.e.st.SetOwnerEpoch(ctx, x.ref, 1))
	var asked atomic.Int64
	f := &fakeFleet{self: "node-a", gate: func(string, uint64) fleet.GateResult {
		asked.Add(1)
		return fleet.GateResult{State: fleet.GateWait, Cause: fleet.ProjectKey(fleet.TypeRelease, x.ref, 1)}
	}}
	x.r.SetFleet(f)
	id := x.mustSubmit(x.base.Add(90*time.Minute).Format(time.RFC3339), 0, "")
	x.stopWorker = x.e.start(x.r)
	op := x.e.wait(id, "waiting at the gate", func(op store.Operation) bool { return op.Step == "T10s" && asked.Load() >= 3 })
	if op.State == "done" || op.State == "failed" {
		t.Fatalf("the restore ended while the gate waits: %+v", op)
	}
	if p := x.e.project(x.ref); p.State != "restoring" {
		t.Fatalf("project %s while the gate waits", p.State)
	}
	for _, c := range x.e.ag.callsOf(x.ref, "SetRoute") {
		if c.State == "active" {
			t.Fatal("the route was written active before the gate passed")
		}
	}
	if at, err := x.e.st.AdmittedEpoch(ctx, x.ref); err != nil || at != 0 {
		t.Fatalf("admitted in epoch %d while the gate waits (%v)", at, err)
	}

	f.set(func() { f.gate = nil }) // the gate passes
	if op := x.finish(id); op.State != "done" {
		t.Fatalf("control: %+v", op)
	}
	wantSeq(t, x.e.steps(id), restoreIDs)
	epoch, err := x.e.st.Epoch(ctx)
	must(t, err)
	if at, err := x.e.st.AdmittedEpoch(ctx, x.ref); err != nil || at != epoch || x.e.project(x.ref).State != "active" {
		t.Fatalf("control: admitted in epoch %d, want %d (%v); project %s", at, epoch, err, x.e.project(x.ref).State)
	}
}

// A wait the operator's mark lets through is not the gate's pass: the
// restore ends, and the project is not marked as admitted.
func TestRestore_RecheckMarkAdmitsNothing(t *testing.T) {
	x := newRx(t)
	ctx := context.Background()
	must(t, x.e.st.SetOwnerEpoch(ctx, x.ref, 1))
	must(t, x.e.st.PutFleetToken(ctx, store.FleetToken{Ref: x.ref, Epoch: 1, Kind: "recheck", Body: []byte("1")}))
	x.r.SetFleet(&fakeFleet{self: "node-a", gate: func(string, uint64) fleet.GateResult {
		return fleet.GateResult{State: fleet.GateWait, Cause: fleet.ProjectKey(fleet.TypeRelease, x.ref, 1)}
	}})
	if op := x.run(x.base.Add(90*time.Minute).Format(time.RFC3339), 0, ""); op.State != "done" {
		t.Fatalf("%+v", op)
	}
	if at, err := x.e.st.AdmittedEpoch(ctx, x.ref); err != nil || at != 0 {
		t.Fatalf("admitted in epoch %d on the operator's mark (%v)", at, err)
	}
}

// An operation queued before its project was fenced runs no step once the
// project is fenced: the fence is taken first and stops the project, and the
// earlier operation ends failed without touching the route or the cluster.
// Control: without the fence the same operation runs to its end.
func TestFence_EarlierOperationRunsNoStep(t *testing.T) {
	for _, fenced := range []bool{true, false} {
		name := map[bool]string{true: "fenced", false: "control"}[fenced]
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			ctx := context.Background()
			ref := e.active()
			r := e.runner()
			restart := e.restart(r, ref, defaultConfig)
			var fence int64
			if fenced {
				var err error
				fence, err = e.st.SetFenced(ctx, ref, "owners/"+ref+"/2.claim")
				must(t, err)
			}
			e.start(r)
			if !fenced {
				e.waitState(restart, "done")
				if len(e.steps(restart)) == 0 || e.project(ref).State != "active" {
					t.Fatalf("control: steps %v, project %s", e.steps(restart), e.project(ref).State)
				}
				return
			}
			e.waitState(fence, "done")
			op := e.waitState(restart, "failed")
			if !strings.HasPrefix(op.LastError, "fenced:") {
				t.Fatalf("last_error %q", op.LastError)
			}
			if got := e.steps(restart); len(got) != 0 {
				t.Fatalf("the earlier operation ran steps %v on a fenced project", got)
			}
			wantSeq(t, e.steps(fence), []string{"X1", "X2", "X3"})
			routes := e.ag.callsOf(ref, "SetRoute")
			if len(routes) != 1 || routes[0].State != "draining" {
				t.Fatalf("route writes %+v", routes)
			}
			if n := len(e.ag.callsOf(ref, "EnsureCluster")); n != 0 {
				t.Fatalf("%d cluster starts on a fenced project", n)
			}
			if e.project(ref).State != "fenced" {
				t.Fatalf("project %s", e.project(ref).State)
			}
		})
	}
}

// A create whose ref another node claimed first is aborted by the worker,
// under the worker's own time: a compensation that takes longer than what
// the claim step had left of its deadline runs once, to its end, and the
// operation keeps its code.
func TestFleetClaim_RefTakenCompensatesOnce(t *testing.T) {
	e := newEnv(t)
	r, f := e.fleetRunner()
	r.stepDeadline = 800 * time.Millisecond
	// The ledger's answer takes most of the claim step's deadline.
	f.set(func() {
		f.judge = func(string) fleet.Verdict {
			time.Sleep(600 * time.Millisecond)
			return validBy("node-b", []byte("theirs"))
		}
	})
	ref, id := e.create()
	e.ag.setHook(func(ctx context.Context, c call) {
		// The compensation's cluster stop: longer than what the step has left,
		// shorter than a step's own deadline.
		if c.Method == "StopCluster" {
			select {
			case <-ctx.Done():
			case <-time.After(400 * time.Millisecond):
			}
		}
	})
	e.start(r)
	op := e.waitState(id, "aborted")
	if !strings.HasPrefix(op.LastError, "ref_taken:") {
		t.Fatalf("last_error %q", op.LastError)
	}
	if n := len(e.ag.callsOf(ref, "StopCluster")); n != 1 {
		t.Fatalf("the compensation list ran %d times", n)
	}
	if _, ok := e.token(ref, 1, "claim"); ok || e.project(ref).State != "aborted" {
		t.Fatalf("claim left %v, project %s", ok, e.project(ref).State)
	}
}

// A project's route can be written draining from the store alone, outside
// any operation: once its keys are gone the full spec cannot be built, and
// the spec without secrets stands in. Control: with the keys, the spec is
// SpecFor's. A project that is not there is an error.
func TestDrainSpec_NeedsNoSecret(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.active()
	r := e.runner()
	full, err := r.SpecFor(ctx, ref)
	must(t, err)
	if s, err := r.DrainSpec(ctx, ref); err != nil || s.Ref != ref || len(s.Keys) == 0 || len(s.Keys) != len(full.Keys) {
		t.Fatalf("control: %v", err)
	}
	must(t, e.st.DestroyKeys(ctx, ref))
	if _, err := r.SpecFor(ctx, ref); err == nil {
		t.Fatal("the full spec was built without the project's keys")
	}
	s, err := r.DrainSpec(ctx, ref)
	if err != nil || s.Ref != ref || s.UID != full.UID || s.SubnetIndex != full.SubnetIndex || len(s.Keys) != 0 {
		t.Fatalf("without the keys: %+v %v", s.Ref, err)
	}
	if rt := e.ag.RouteFor(s, "draining"); rt.State != "draining" {
		t.Fatalf("its route: %+v", rt)
	}
	if _, err := r.DrainSpec(ctx, "zzzzzzzzzzzzzzzzzzzz"); err == nil {
		t.Fatal("a spec for a project that is not there")
	}
}

// A promotion that passes the gate marks the project as admitted in the
// store's epoch, with the row active. Control: one the gate refuses as
// another's claim marks nothing.
func TestPromote_MarksTheProjectAdmitted(t *testing.T) {
	ctx := context.Background()
	for _, pass := range []bool{true, false} {
		x := newIx(t)
		x.imported()
		x.release(selfNode, x.record, finalLSN)
		g := fleet.GateResult{State: fleet.GateForeign}
		if pass {
			g = fleet.GateResult{State: fleet.GatePass}
		}
		x.fl.set(func() { x.fl.published, x.fl.gate = true, g })
		op := x.finish(x.submitPromote())
		at, err := x.e.st.AdmittedEpoch(ctx, x.ref)
		must(t, err)
		if !pass {
			if op.State != "failed" || at != 0 {
				t.Fatalf("control: %+v, admitted in epoch %d", op, at)
			}
			continue
		}
		epoch, err := x.e.st.Epoch(ctx)
		must(t, err)
		if op.State != "done" || x.e.project(x.ref).State != "active" || at != epoch || epoch == 0 {
			t.Fatalf("%+v, project %s, admitted in epoch %d, want %d", op, x.e.project(x.ref).State, at, epoch)
		}
	}
}

// A set with a row the target could not fetch ends the move-out at its seal
// with a code of its own. Control: another failure of the record does not
// carry that code.
func TestMoveOut_UnpinnedSetIsFinal(t *testing.T) {
	m := newMoveEnv(t)
	ref := m.claimed()
	m.rec.mu.Lock()
	m.rec.err = fmt.Errorf("%w (a/key)", store.ErrRecordUnhashed)
	m.rec.mu.Unlock()
	id := m.moveOut(ref)
	stop := m.start(m.runner())
	wantCode(t, m.waitState(id, "failed"), "failed", "set_unpinned")
	stop()

	m = newMoveEnv(t)
	ref = m.claimed()
	m.rec.mu.Lock()
	m.rec.err = errors.New("the store did not answer")
	m.rec.mu.Unlock()
	id = m.moveOut(ref)
	m.start(m.runner())
	if op := m.waitState(id, "failed"); strings.HasPrefix(op.LastError, "set_unpinned:") {
		t.Fatalf("control: %+v", op)
	}
}

// The step an operator's resume looks for on a restore that waits at its
// gate is the one the restore's list has directly before the gate.
func TestRestore_GateFollowsTheNamedStep(t *testing.T) {
	ss := tables["restore"]
	for i, s := range ss {
		if s.id == "T10g" {
			if i == 0 || ss[i-1].id != RestoreBeforeGate {
				t.Fatalf("the gate follows %q, RestoreBeforeGate is %q", ss[max(i-1, 0)].id, RestoreBeforeGate)
			}
			return
		}
	}
	t.Fatal("the restore has no gate step")
}

// A resume that passes the gate marks the project as admitted in the store's
// epoch. Control: one that goes on by the operator's mark, the ledger unread,
// ends served and marks nothing.
func TestMoveResume_MarksTheProjectAdmitted(t *testing.T) {
	ctx := context.Background()
	for _, pass := range []bool{true, false} {
		t.Run(fmt.Sprint(pass), func(t *testing.T) {
			m := newMoveEnv(t)
			ref := m.claimed()
			m.parked(ref)
			if !pass {
				m.fl.gate = fleet.GateResult{State: fleet.GateWait, Cause: fleet.ProjectKey(fleet.TypeRelease, ref, 1)}
				must(t, m.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 1, Kind: "recheck", Body: []byte("1")}))
			}
			id, err := m.st.SubmitMoveResume(ctx, ref, 1)
			must(t, err)
			m.start(m.runner())
			m.waitState(id, "done")
			at, err := m.st.AdmittedEpoch(ctx, ref)
			must(t, err)
			epoch, err := m.st.Epoch(ctx)
			must(t, err)
			if want := map[bool]int64{true: epoch, false: 0}[pass]; at != want || epoch == 0 || m.project(ref).State != "active" {
				t.Fatalf("pass %v: admitted in epoch %d, want %d; project %s", pass, at, want, m.project(ref).State)
			}
		})
	}
}

// On a node that stores its own valid loss declaration a restart ends before
// its first step, as node_lost: nothing of the project is stopped or started.
// Control: the same restart on a node not declared lost is done.
func TestRestart_OnANodeDeclaredLostStartsNothing(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprint("lost=", lost), func(t *testing.T) {
			e := newEnv(t)
			r, f := e.fleetRunner()
			f.set(func() { f.lost = lost })
			ref := e.active()
			before := len(e.ag.callsOf(ref, "EnsureCluster"))
			id := e.restart(r, ref, quota(16384))
			e.start(r)
			if !lost {
				e.waitState(id, "done")
				return
			}
			op := e.waitState(id, "failed")
			if !strings.HasPrefix(op.LastError, "node_lost:") || len(e.ag.callsOf(ref, "EnsureCluster")) != before || len(e.ag.callsOf(ref, "StopCluster")) != 0 {
				t.Fatalf("op %s; cluster calls %d → %d, stops %d", brief(op), before, len(e.ag.callsOf(ref, "EnsureCluster")), len(e.ag.callsOf(ref, "StopCluster")))
			}
		})
	}
}

// A restore that reaches its end on a node declared lost does not end
// through the gate, whatever the project's owner epoch: it fails as
// node_lost, and the gate is not asked. Control: not lost, epoch 0 passes.
func TestFleetGate_OnANodeDeclaredLostNothingPasses(t *testing.T) {
	e := newEnv(t)
	r, f := e.fleetRunner()
	ref := e.active()
	ctx := context.Background()
	x := &job{r: r, op: store.Operation{Ref: ref, Kind: "restore"}}
	f.set(func() { f.gate = func(string, uint64) fleet.GateResult { panic("the gate was asked") } })
	must(t, x.fleetGate(ctx))
	for _, epoch := range []int64{0, 2} {
		must(t, e.st.SetOwnerEpoch(ctx, ref, epoch))
		f.set(func() { f.lost = true })
		if err := x.fleetGate(ctx); code(err) != "node_lost" {
			t.Fatalf("epoch %d: %v", epoch, err)
		}
		f.set(func() { f.lost = false })
	}
}
