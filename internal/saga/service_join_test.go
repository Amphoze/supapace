package saga

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/store"
)

func (e *env) setRouteState(ref, state string) {
	e.ag.locked(func() {
		r := e.ag.route[ref]
		r.State = state
		e.ag.route[ref] = r
	})
}

func (e *env) routeOf(ref string) (state string, storage bool) {
	e.ag.locked(func() {
		r := e.ag.route[ref]
		state, storage = r.State, r.Storage != nil
	})
	return state, storage
}

// A sleeping project (its REST stopped for idleness) keeps its entry asleep
// through an enable, a disable and a route writer: none writes active over
// it. Control: an awake project's entry stays active.
func TestService_SleepingProjectStaysAsleep(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	asleep, awake := e.active(), e.active()
	e.setRouteState(asleep, "asleep")
	r := e.runner()
	stop := e.start(r)
	for _, ref := range []string{asleep, awake} {
		e.waitState(e.svcSubmit(ref, "storage", true), "done")
	}
	if st, member := e.routeOf(asleep); st != "asleep" || !member {
		t.Errorf("after the enable: %s, member %v", st, member)
	}
	if st, member := e.routeOf(awake); st != "active" || !member {
		t.Errorf("control after the enable: %s, member %v", st, member)
	}
	stop()
	if ok, err := r.RewriteRoute(ctx, asleep); !ok || err != nil {
		t.Errorf("route writer on a sleeping project: %v, %v", ok, err)
	}
	if st, _ := e.routeOf(asleep); st != "asleep" {
		t.Errorf("after the route writer: %s", st)
	}
	e.start(r)
	e.waitState(e.svcSubmit(asleep, "storage", false), "done")
	if st, member := e.routeOf(asleep); st != "asleep" || member {
		t.Errorf("after the disable: %s, member %v", st, member)
	}
}

// Functions cannot be enabled until their node side is complete: an enable
// is refused at once (not_built) and leaves nothing — no call to the agent,
// no route member, no admission. The table is pinned; storage and realtime
// are open (control: TestService_StepsInOrder… enables storage).
func TestService_FunctionsEnableClosed(t *testing.T) {
	if want := map[string]bool{"storage": true, "realtime": true, "functions": false}; !maps.Equal(svcOpen, want) {
		t.Fatalf("svcOpen %v, want %v", svcOpen, want)
	}
	e := newSvcEnv(t)
	ref := e.active()
	e.start(e.runner())
	op := e.waitState(e.svcSubmit(ref, "functions", true), "failed")
	if !strings.HasPrefix(op.LastError, "not_built: ") || op.Attempts != 1 || op.Step != "" {
		t.Errorf("op %+v", op)
	}
	for _, m := range e.ag.methods("") {
		if slices.Contains([]string{"ServiceImage", "EnsureServices", "EnableFunctions", "SetRoute"}, m) {
			t.Errorf("the agent was called: %s", m)
		}
	}
	e.ag.locked(func() {
		if e.ag.route[ref].Functions != nil {
			t.Error("a functions member")
		}
	})
	if n := sqlInt(t, "select count(*) from project where svc_admit <> '{}'"); n != 0 {
		t.Error("admitted")
	}
}

// A delete, and the purge after it, undo what a project's services left:
// every Disable with its member present (also of services the settings show
// off), the node side made without the project, then no admission, no
// recorded fact and no services in the store.
func TestDelete_ServiceLeftoversGo(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	ref := e.active()
	r := e.runner()
	e.start(r)
	e.waitState(e.svcSubmit(ref, "storage", true), "done")
	must(t, e.st.SetStorageReadOnly(ctx, ref, true))
	must(t, e.st.SetStorageSignKID(ctx, ref, "kid"))
	must(t, e.st.SetFunctionsAsleep(ctx, ref, true))
	e.ag.reset()
	del := e.deleteOf(r, ref)
	if !slices.Contains(e.steps(del), "Ds") {
		t.Fatalf("delete steps %v", e.steps(del))
	}
	var disabled []string
	e.ag.locked(func() {
		for i, c := range e.ag.calls {
			_ = i
			if strings.HasPrefix(c.Method, "Disable") {
				disabled = append(disabled, c.Method)
			}
		}
		for _, s := range e.ag.specs {
			if s.Ref == ref && (s.Storage == nil || s.Realtime == nil || s.Functions == nil) {
				t.Errorf("a Disable without every member: %+v", s.SvcSpec)
			}
		}
	})
	if len(disabled) < 3 || !slices.Equal(disabled[:3], []string{"DisableStorage", "DisableRealtime", "DisableFunctions"}) { // then Ps, once the purge runs
		t.Errorf("disabled %v", disabled)
	}
	if calls := e.svcCalls(); !slices.Contains(calls, "EnsureServices") {
		t.Errorf("no node side: %v", calls)
	}
	if _, present := e.member(ref); present {
		t.Error("route entry left")
	}
	st, err := e.st.GetServiceState(ctx, ref)
	must(t, err)
	set, err := e.st.GetSettings(ctx, ref)
	must(t, err)
	if st != (store.ServiceState{}) || set.Services != (store.ServiceSettings{}) ||
		sqlInt(t, "select count(*) from project where svc_admit <> '{}'") != 0 {
		t.Errorf("left in the store: %+v %+v", st, set.Services)
	}
}

// With every service a stub, a delete has nothing to undo: it does not fail
// on not_built, and ends done.
func TestDelete_ServiceStubsAreNothingToUndo(t *testing.T) {
	e := newSvcEnv(t)
	ref := e.active()
	e.ag.setErr(func(c call) error {
		if strings.HasPrefix(c.Method, "Disable") || c.Method == "EnsureServices" {
			return agent.ErrNotBuilt
		}
		return nil
	})
	r := e.runner()
	e.start(r)
	del := e.deleteOf(r, ref)
	if got := e.steps(del); !slices.Equal(got, []string{"D1", "Ds", "D2", "D3", "D4", "D5"}) {
		t.Errorf("steps %v", got)
	}
}

// stop marks ref stopped as the settings operation leaves it: the document
// says so and the entry is stopped.
func (e *env) stop(ref string) {
	sql(e.t, `update project set settings = settings || '{"stopped":true}' where ref = $1`, ref)
	e.setRouteState(ref, "stopped")
}

// A stopped project: an enable is refused with a plain answer (nothing is
// queued); a disable runs and its entry stays stopped; a route writer keeps
// it stopped; a delete still undoes the services and clears the store.
// Control: the same enable on a started project (TestService_StepsInOrder…).
func TestService_StoppedProject(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	ref := e.active()
	r := e.runner()
	e.start(r)
	e.waitState(e.svcSubmit(ref, "storage", true), "done")
	e.stop(ref)
	live, err := r.LiveServices(ctx)
	must(t, err)
	if len(live) != 1 || !live[0].Stopped || live[0].Storage == nil {
		t.Fatalf("the round's list does not say the project is stopped: %+v", live)
	}
	base, err := e.st.GetSettings(ctx, ref)
	must(t, err)
	target := base
	target.Services.Realtime = &store.RealtimeSettings{}
	if _, err := e.st.SubmitService(ctx, ref, "realtime", base, target); err == nil || !strings.Contains(err.Error(), "stopped; start it first") {
		t.Fatalf("enable on a stopped project: %v", err)
	}
	e.waitState(e.svcSubmit(ref, "storage", false), "done")
	if st, member := e.routeOf(ref); st != "stopped" || member {
		t.Errorf("after the disable: %s, member %v", st, member)
	}
	must(t, e.st.SetStorageReadOnly(ctx, ref, true))
	if ok, err := r.RewriteRoute(ctx, ref); !ok || err != nil {
		t.Errorf("route writer on a stopped project: %v, %v", ok, err)
	}
	if st, _ := e.routeOf(ref); st != "stopped" {
		t.Errorf("after the route writer: %s", st)
	}
	e.ag.reset()
	e.deleteOf(r, ref)
	var disabled int
	for _, m := range e.ag.methods(ref) {
		if strings.HasPrefix(m, "Disable") {
			disabled++
		}
	}
	st, err := e.st.GetServiceState(ctx, ref)
	must(t, err)
	// Ds disables the three, and Ps again when the purge has run.
	if disabled < 3 || st != (store.ServiceState{}) || sqlInt(t, "select count(*) from project where svc_admit <> '{}'") != 0 {
		t.Errorf("delete of a stopped project: %d disables, facts %+v", disabled, st)
	}
}

// An enable of a sleeping project that fails after its route write takes
// the member out and leaves the entry asleep: the undo writes no active
// entry over a stopped REST either.
func TestService_FailedEnableOfASleepingProjectStaysAsleep(t *testing.T) {
	e := newSvcEnv(t)
	ref := e.active()
	e.setRouteState(ref, "asleep")
	var wrote, member atomic.Bool
	e.ag.setErr(func(c call) error {
		if c.Method == "SetRoute" && c.Ref == ref {
			wrote.Store(true)
		}
		if c.Method == "GatewayGeneration" && wrote.Load() {
			if _, m := e.routeOf(ref); m {
				member.Store(true)
			}
			return errors.New("gateway: no answer")
		}
		return nil
	})
	r := e.runner()
	r.stepDeadline = 100 * time.Millisecond
	e.start(r)
	e.waitState(e.svcSubmit(ref, "storage", true), "failed")
	e.ag.setErr(nil)
	if !member.Load() {
		t.Error("control: the member was never written")
	}
	if st, m := e.routeOf(ref); st != "asleep" || m {
		t.Errorf("after the failed enable: %s, member %v", st, m)
	}
}

// A failed service operation retried after a later one changed the
// project's services changes nothing: it ends refused, and the later
// operation's service keeps its settings, its admission and its route
// member. Control: the retry of a failed operation whose document is still
// its own (TestService_RetriedDisableLeavesNoMember).
func TestService_RetryAfterALaterChangeIsRefused(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	ref := e.active()
	e.ag.setErr(func(c call) error {
		if c.Method == "ProbeService" {
			return errors.New("probe: status 404")
		}
		return nil
	})
	e.start(e.runner())
	first := e.svcSubmit(ref, "storage", true)
	e.waitState(first, "failed")
	e.ag.setErr(nil)
	base, err := e.st.GetSettings(ctx, ref)
	must(t, err)
	target := base
	target.Services.Realtime = &store.RealtimeSettings{}
	later, err := e.st.SubmitService(ctx, ref, "realtime", base, target)
	must(t, err)
	e.waitState(later, "done")
	// The failed enable keeps its admission through the other service's
	// operation: its shared container still counts as used.
	if adm, err := e.st.AdmittedServices(ctx, ref); err != nil || !slices.Equal(adm, []string{"realtime", "storage"}) {
		t.Fatalf("after the later operation: admitted %v, %v", adm, err)
	}
	must(t, e.st.RetryOperation(ctx, first))
	op := e.wait(first, "ended", func(op store.Operation) bool { return op.State == "done" || op.State == "failed" })
	if op.State != "failed" || !strings.HasPrefix(op.LastError, "conflict: ") {
		t.Errorf("retry %+v", op)
	}
	set, err := e.st.GetSettings(ctx, ref)
	must(t, err)
	adm, err := e.st.AdmittedServices(ctx, ref)
	must(t, err)
	var routed bool
	e.ag.locked(func() { routed = e.ag.route[ref].Realtime != nil })
	if set.Services.Realtime == nil || set.Services.Storage != nil || !slices.Contains(adm, "realtime") || !routed {
		t.Errorf("after the refused retry: services %+v, admitted %v, realtime routed %v", set.Services, adm, routed)
	}
}

// A delete whose undo of the services meets a real error fails at that
// step and clears nothing from the store; its retry runs every part again
// and ends done, the node side made from the projects that stay. Control:
// a service not built is nothing to undo
// (TestDelete_ServiceStubsAreNothingToUndo).
func TestDelete_ServiceUndoErrorFailsTheStep(t *testing.T) {
	for _, method := range []string{"DisableRealtime", "EnsureServices"} {
		t.Run(method, func(t *testing.T) {
			e := newSvcEnv(t)
			ctx := context.Background()
			ref, stays := e.active(), e.active()
			r := e.runner()
			e.start(r)
			for _, p := range []string{ref, stays} {
				e.waitState(e.svcSubmit(p, "storage", true), "done")
			}
			e.ag.setErr(func(c call) error {
				if c.Method == method {
					return final("internal", errors.New("undo failed"))
				}
				return nil
			})
			id, err := r.Submit(ctx, "delete", ref, nil)
			must(t, err)
			if op := e.waitState(id, "failed"); op.Step != "D1" {
				t.Errorf("op %+v", op)
			}
			set, err := e.st.GetSettings(ctx, ref)
			must(t, err)
			if adm, err := e.st.AdmittedServices(ctx, ref); err != nil || !slices.Equal(adm, []string{"storage"}) || set.Services.Storage == nil {
				t.Errorf("cleared although the undo failed: admitted %v (%v), services %+v", adm, err, set.Services)
			}
			e.ag.setErr(nil)
			e.ag.reset()
			must(t, e.st.RetryOperation(ctx, id))
			e.waitState(id, "done")
			var disabled []string
			var node string
			e.ag.locked(func() {
				for _, c := range e.ag.calls {
					if strings.HasPrefix(c.Method, "Disable") {
						disabled = append(disabled, c.Method)
					}
					if c.Method == "EnsureServices" {
						node = c.Token
					}
				}
			})
			// The first three are the delete's; the purge's follow once it runs.
			if len(disabled) < 3 || !slices.Equal(disabled[:3], []string{"DisableStorage", "DisableRealtime", "DisableFunctions"}) || node != stays {
				t.Errorf("retry: disabled %v, node side made for %q, want %q", disabled, node, stays)
			}
			set, err = e.st.GetSettings(ctx, ref)
			must(t, err)
			if adm, err := e.st.AdmittedServices(ctx, ref); err != nil || len(adm) != 0 || set.Services != (store.ServiceSettings{}) {
				t.Errorf("after the retry: admitted %v (%v), services %+v", adm, err, set.Services)
			}
		})
	}
}
