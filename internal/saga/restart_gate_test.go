package saga

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/store"
)

// recoveredStranded leaves a claimed project restarting after a failed
// restart, admitted in the store's epoch E, then moves the store to epoch E+1
// (a recovery of the control plane): the row is of E and was not admitted in
// E+1. It returns the failed restart, E+1, and the gate's ask count; the
// gate answers g (nil: pass) from then on.
func recoveredStranded(t *testing.T, g func() fleet.GateResult) (e *env, r *Runner, ref string, failed, epoch int64, asked *atomic.Int64) {
	t.Helper()
	e = newEnv(t)
	r, f := e.fleetRunner()
	ref = e.active()
	ctx := context.Background()
	must(t, e.st.SetOwnerEpoch(ctx, ref, 1))
	old, err := e.st.Epoch(ctx)
	must(t, err)
	must(t, e.st.SetAdmittedEpoch(ctx, ref, old))
	asked = new(atomic.Int64)
	f.set(func() {
		f.gate = func(string, uint64) fleet.GateResult {
			asked.Add(1)
			if g == nil {
				return fleet.GateResult{State: fleet.GatePass}
			}
			return g()
		}
	})
	e.start(r)
	failed, repair := strand(t, e, r, ref)
	repair()
	if n := asked.Load(); n != 0 {
		t.Fatalf("a restart of a row of the store's epoch asked the gate %d times", n)
	}
	sql(t, "update cp_meta set epoch = epoch + 1")
	epoch, err = e.st.Epoch(ctx)
	must(t, err)
	e.ag.reset()
	return e, r, ref, failed, epoch, asked
}

// ended waits for a restart that ran to its end: done, or, for the retry of a
// rollback, aborted as rolled_back (the project serves its previous
// configuration).
func ended(e *env, id int64) {
	e.t.Helper()
	e.wait(id, "ended", func(op store.Operation) bool { return op.State == "done" || op.State == "aborted" })
}

// A project claimed in a fleet, left restarting from before a recovery of the
// control plane, is started again by neither `op retry` nor a new restart
// until the gate passes: a fence answer fences it and starts nothing; an
// unanswered read starts nothing and the restart waits; a pass starts it and
// records the admission in the store's epoch.
func TestRestart_RowFromBeforeARecoveryGoesThroughTheGate(t *testing.T) {
	ctx := context.Background()
	again := map[string]func(e *env, r *Runner, ref string, failed int64) int64{
		"retry": func(e *env, r *Runner, ref string, failed int64) int64 {
			must(e.t, e.st.RetryOperation(ctx, failed))
			return failed
		},
		"restart": func(e *env, r *Runner, ref string, failed int64) int64 {
			return e.restart(r, ref, withGUC("max_connections", "200"))
		},
	}
	for how, do := range again {
		t.Run("fence/"+how, func(t *testing.T) {
			e, r, ref, failed, _, _ := recoveredStranded(t, func() fleet.GateResult {
				return fleet.GateResult{State: fleet.GateFence, Cause: "release"}
			})
			op := e.waitState(do(e, r, ref, failed), "failed")
			if !strings.HasPrefix(op.LastError, "fenced:") || len(e.ag.callsOf(ref, "EnsureCluster")) != 0 {
				t.Fatalf("op %s; cluster starts %d", brief(op), len(e.ag.callsOf(ref, "EnsureCluster")))
			}
			if p := e.project(ref); p.State != "fenced" {
				t.Fatalf("project %s", p.State)
			}
		})
		t.Run("wait/"+how, func(t *testing.T) {
			e, r, ref, failed, _, asked := recoveredStranded(t, func() fleet.GateResult {
				return fleet.GateResult{State: fleet.GateWait, Cause: "unread"}
			})
			id := do(e, r, ref, failed)
			op := e.wait(id, "waiting at the gate", func(op store.Operation) bool { return asked.Load() >= 3 && op.State == "pending" })
			if len(e.ag.callsOf(ref, "EnsureCluster")) != 0 || e.routed(ref) {
				t.Fatalf("op %s; started %v", brief(op), e.ag.methods(ref))
			}
			if p := e.project(ref); p.State != "restarting" {
				t.Fatalf("project %s", p.State)
			}
		})
		t.Run("pass/"+how, func(t *testing.T) {
			e, r, ref, failed, epoch, asked := recoveredStranded(t, nil)
			ended(e, do(e, r, ref, failed))
			at, err := e.st.AdmittedEpoch(ctx, ref)
			if err != nil || at != epoch || asked.Load() == 0 || len(e.ag.callsOf(ref, "EnsureCluster")) == 0 || e.project(ref).State != "active" {
				t.Fatalf("admitted in %d (want %d, %v), asked %d, project %s", at, epoch, err, asked.Load(), e.project(ref).State)
			}
		})
	}
}

// A restart asks the gate nothing for a row admitted in the store's epoch
// (it works with the ledger unread, as before a recovery), nor for a row with
// no claim, nor on a node in no fleet.
func TestRestart_AdmittedOrUnclaimedRowAsksNoGate(t *testing.T) {
	ctx := context.Background()
	t.Run("admitted", func(t *testing.T) {
		e, _, ref, failed, epoch, asked := recoveredStranded(t, func() fleet.GateResult {
			return fleet.GateResult{State: fleet.GateWait, Cause: "unread"}
		})
		must(t, e.st.SetAdmittedEpoch(ctx, ref, epoch))
		must(t, e.st.RetryOperation(ctx, failed))
		ended(e, failed)
		if asked.Load() != 0 {
			t.Fatalf("asked %d", asked.Load())
		}
	})
	for _, inFleet := range []bool{true, false} {
		t.Run("unclaimed", func(t *testing.T) {
			e := newEnv(t)
			r, f := e.fleetRunner()
			if !inFleet {
				r = e.runner()
			}
			var asked atomic.Int64
			f.set(func() {
				f.gate = func(string, uint64) fleet.GateResult { asked.Add(1); return fleet.GateResult{State: fleet.GateWait} }
			})
			ref := e.active()
			sql(t, "update cp_meta set epoch = epoch + 1")
			e.start(r)
			e.waitState(e.restart(r, ref, quota(16384)), "done")
			if asked.Load() != 0 {
				t.Fatalf("asked %d", asked.Load())
			}
		})
	}
}

// The services' list leaves out a claimed project whose row is of an earlier
// control-plane epoch, that has not passed the gate in this one and whose
// route drains (held back at the daemon's start): nothing of its services is
// kept by the round. Control: the same project once admitted in this epoch,
// and a project with no claim, are listed.
func TestLiveServices_RowNotAdmittedInThisEpochLeftOut(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	r, _ := e.fleetRunner()
	claimed, free := e.active(), e.active()
	must(t, e.st.SetOwnerEpoch(ctx, claimed, 1))
	sql(t, "update cp_meta set epoch = epoch + 1")
	e.setRouteState(claimed, "draining")
	listed := func() map[string]bool {
		l, err := r.LiveServices(ctx)
		must(t, err)
		out := map[string]bool{}
		for _, s := range l {
			out[s.Ref] = true
		}
		return out
	}
	if l := listed(); l[claimed] || !l[free] {
		t.Fatalf("not admitted: listed %v", l)
	}
	epoch, err := e.st.Epoch(ctx)
	must(t, err)
	must(t, e.st.SetAdmittedEpoch(ctx, claimed, epoch))
	if l := listed(); !l[claimed] || !l[free] {
		t.Fatalf("admitted: listed %v", l)
	}
}

// Two projects not admitted in this epoch stay in the services' list, or the
// round would remove the shared container and the proxy allowance a step of
// their own needs: one being restored (its restore enables its services
// before its own gate, the only step that can admit it), and one served on
// the operator's word with the ledger unread (its route active, written by
// the gated path that passed on the mark). Control: the same project held
// back, its route draining, is left out.
func TestLiveServices_RestoredOrServedRowStaysListedBeforeItsGate(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	r, _ := e.fleetRunner()
	ref := e.active()
	must(t, e.st.SetOwnerEpoch(ctx, ref, 1))
	sql(t, "update cp_meta set epoch = epoch + 1")
	listed := func() bool {
		l, err := r.LiveServices(ctx)
		must(t, err)
		return slices.ContainsFunc(l, func(s agent.Spec) bool { return s.Ref == ref })
	}
	if !listed() {
		t.Fatal("not admitted, its route active: left out of the services' list")
	}
	e.setRouteState(ref, "draining")
	if listed() {
		t.Fatal("control: not admitted, its route draining: listed")
	}
	must(t, e.st.SetProjectState(ctx, ref, "restoring"))
	if !listed() {
		t.Fatal("restoring and not admitted: left out of the services' list")
	}
}

// A service change and a password change on a claimed project held back at
// start (its row of an earlier control-plane epoch, not admitted in this
// one, its route drained) start nothing and leave its route draining: the
// service change waits at the gate before its first step, and the route
// state a writer would use stays draining (the second line). Control: the
// same sequence on a project admitted in this epoch runs and writes it
// active, as before.
func TestServiceChange_KeepsTheRouteOfANotAdmittedProjectDraining(t *testing.T) {
	ctx := context.Background()
	for _, admitted := range []bool{false, true} {
		t.Run(fmt.Sprint("admitted=", admitted), func(t *testing.T) {
			e := newSvcEnv(t)
			ref := e.active()
			must(t, e.st.SetOwnerEpoch(ctx, ref, 1))
			sql(t, "update cp_meta set epoch = epoch + 1")
			if admitted {
				epoch, err := e.st.Epoch(ctx)
				must(t, err)
				must(t, e.st.SetAdmittedEpoch(ctx, ref, epoch))
			}
			e.setRouteState(ref, "draining") // drained at the daemon's start
			r, _ := e.rekeyRunner(time.Millisecond)
			var asked atomic.Int64
			r.SetFleet(&fakeFleet{self: "node-a", gate: func(string, uint64) fleet.GateResult {
				asked.Add(1)
				return fleet.GateResult{State: fleet.GateWait, Cause: "unread"}
			}})
			if st, err := r.routeState(ctx, ref); err != nil || st != map[bool]string{false: "draining", true: "active"}[admitted] {
				t.Fatalf("route state %q, %v", st, err)
			}
			e.start(r)
			if !admitted {
				id := e.svcSubmit(ref, "storage", true)
				op := e.wait(id, "waiting at the gate", func(op store.Operation) bool { return asked.Load() >= 3 && op.State == "pending" })
				if len(e.ag.callsOf(ref, "EnableStorage")) != 0 || e.routeState(ref) != "draining" {
					t.Fatalf("op %s; calls %v, route %s", brief(op), e.ag.methods(ref), e.routeState(ref))
				}
				return
			}
			for _, enable := range []bool{true, false} {
				if op := e.waitState(e.svcSubmit(ref, "storage", enable), "done"); e.routeState(ref) != "active" || asked.Load() != 0 {
					t.Fatalf("route %s after the service change %s, asked %d", e.routeState(ref), brief(op), asked.Load())
				}
			}
			e.waitState(e.submitRekey(ref, "postgres"), "done")
			if e.routeState(ref) != "active" {
				t.Fatalf("route %s after the password change", e.routeState(ref))
			}
		})
	}
}

// A settings change of a claimed project not admitted in this control-plane
// epoch (a retry of one the recovery failed takes the same path) goes
// through the gate first: a fence answer fences the project and the change
// writes no route and starts no PostgREST. Control: admitted in this epoch,
// the change runs and asks nothing.
func TestSettings_NotAdmittedProjectGoesThroughTheGate(t *testing.T) {
	ctx := context.Background()
	for _, admitted := range []bool{false, true} {
		t.Run(fmt.Sprint("admitted=", admitted), func(t *testing.T) {
			e := newEnv(t)
			r, f := e.fleetRunner()
			var asked atomic.Int64
			f.set(func() {
				f.gate = func(string, uint64) fleet.GateResult {
					asked.Add(1)
					return fleet.GateResult{State: fleet.GateFence, Cause: "release"}
				}
			})
			ref := e.active()
			must(t, e.st.SetOwnerEpoch(ctx, ref, 1))
			sql(t, "update cp_meta set epoch = epoch + 1")
			if admitted {
				epoch, err := e.st.Epoch(ctx)
				must(t, err)
				must(t, e.st.SetAdmittedEpoch(ctx, ref, epoch))
			}
			e.start(r)
			op := e.settings(r, ref, sdoc(t, `{"api":{"max_rows":4}}`))
			if admitted {
				if op.State != "done" || asked.Load() != 0 {
					t.Fatalf("op %s, asked %d", brief(op), asked.Load())
				}
				return
			}
			if !strings.HasPrefix(op.LastError, "fenced:") || e.project(ref).State != "fenced" ||
				len(e.ag.callsOf(ref, "EnsurePostgREST")) != 0 || slices.ContainsFunc(e.ag.callsOf(ref, "SetRoute"), func(c call) bool { return c.State == "active" }) {
				t.Fatalf("op %s, project %s, calls %v", brief(op), e.project(ref).State, e.ag.methods(ref))
			}
		})
	}
}
