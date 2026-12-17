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

// Functions enable is open: admission holds the runtime's memory and
// processes for the project, and an operation's spec carries what is
// deployed — the functions, the environment at its generation and the two
// tokens — so its Disable (and every operation's render) sees them. Control:
// a node without room refuses the enable at admission (node_full), with no
// agent call and nothing admitted.
func TestService_FunctionsEnableAdmitsAndCarriesTheDeployment(t *testing.T) {
	if want := map[string]bool{"storage": true, "realtime": true, "functions": true, "auth": true}; !maps.Equal(svcOpen, want) {
		t.Fatalf("svcOpen %v, want %v", svcOpen, want)
	}
	e := newSvcEnv(t)
	ctx := context.Background()
	ref, other := e.active(), e.active()
	r := e.runner()
	// The shared services' node side is not built: functions do not wait for
	// it; control: Storage, on the same path, fails not_built.
	e.ag.setErr(func(c call) error {
		if c.Method == "EnsureServices" {
			return agent.ErrNotBuilt
		}
		return nil
	})
	stop := e.start(r)
	e.waitState(e.svcSubmit(ref, "functions", true), "done")
	if op := e.waitState(e.svcSubmit(other, "storage", true), "failed"); !strings.HasPrefix(op.LastError, "not_built: ") {
		t.Errorf("control, storage: %+v", op)
	}
	stop()
	e.ag.setErr(nil)
	if mem := sqlInt(t, "select (svc_admit->'functions'->>'mem_mb')::int from project where ref = $1", ref); mem != 512 {
		t.Errorf("admitted %d MiB, want 512", mem)
	}
	files := &fakeFiles{}
	if _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("x")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.SetFunctionEnv(ctx, files, ref, map[string]string{"MY_VAR": "v"}, nil); err != nil {
		t.Fatal(err)
	}
	e.ag.reset()
	e.start(r)
	op, err := e.st.SubmitService(ctx, ref, "functions", mustSettings(t, e, ref), withoutFunctions(mustSettings(t, e, ref)))
	must(t, err)
	e.waitState(op, "done")
	var got *agent.FunctionsSpec
	e.ag.locked(func() {
		for _, s := range e.ag.specs {
			if s.Functions != nil {
				got = s.Functions
			}
		}
	})
	if got == nil {
		t.Fatal("no functions spec reached the agent")
	}
	if len(got.Fns) != 1 || got.Fns[0].Slug != "hello" || got.EnvGen != 1 || got.Env["MY_VAR"] != "v" ||
		got.Env["SUPABASE_ANON_KEY"] != e.secret(ref, "token.anon") {
		t.Fatalf("the operation's functions spec: gen %d, fns %+v", got.EnvGen, got.Fns)
	}

	e2 := newSvcEnv(t)
	ref2 := e2.active()
	sql(t, "update node set mem_alloc_mb = (select sum(mem_mb) + 511 from project where uid is not null)") // one MiB short of a runtime
	e2.start(e2.runner())
	op2 := e2.waitState(e2.svcSubmit(ref2, "functions", true), "failed")
	if !strings.HasPrefix(op2.LastError, "node_full: ") {
		t.Errorf("no room: %+v", op2)
	}
	for _, m := range e2.ag.methods("") {
		if slices.Contains([]string{"EnsureServices", "EnableFunctions"}, m) {
			t.Errorf("the agent was called: %s", m)
		}
	}
	if n := sqlInt(t, "select count(*) from project where svc_admit <> '{}'"); n != 0 {
		t.Error("admitted without room")
	}
}

func mustSettings(t *testing.T, e *env, ref string) store.ProjectSettings {
	s, err := e.st.GetSettings(context.Background(), ref)
	must(t, err)
	return s
}

func withoutFunctions(s store.ProjectSettings) store.ProjectSettings {
	s.Services.Functions = nil
	return s
}

// A delete, and the purge after it, undo what a project's services left:
// every Disable with its member present (also of services the settings show
// off), the node side made without the project, then no admission, no
// recorded fact and no services in the store. The purge is queued at the
// delete's end and runs on its own: it is waited for before anything is
// read, so that its calls (Ps's Disables, and calls that carry no service
// member, such as PurgeDir) are all there or, before, none.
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
	del, purge := e.deleted(r, ref)
	if !slices.Contains(e.steps(del), "Ds") {
		t.Fatalf("delete steps %v", e.steps(del))
	}
	e.waitState(purge, "done")
	var disabled []string
	e.ag.locked(func() {
		for i, s := range e.ag.specs {
			if m := e.ag.specOf[i]; s.Ref == ref && strings.HasPrefix(m, "Disable") {
				disabled = append(disabled, m)
				if s.Storage == nil || s.Realtime == nil || s.Functions == nil {
					t.Errorf("%s without every member: %+v", m, s.SvcSpec)
				}
			}
		}
	})
	// Ds, then Ps; no Realtime call for a project that never had it.
	if !slices.Equal(disabled, []string{"DisableStorage", "DisableFunctions", "DisableStorage", "DisableFunctions"}) || len(e.ag.callsOf(ref, "RemoveAuth")) != 2 || slices.Contains(e.ag.methods(ref), "RemoveRealtimeTenant") {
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
	if got := e.steps(del); !slices.Equal(got, []string{"D1", "D1p", "Ds", "D2", "D3", "D4", "D5"}) {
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
	stop := e.start(r)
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
	stop() // "done" is written before the worker lets go of the project's lock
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
	e.start(r)
	e.deleteOf(r, ref)
	var disabled int
	for _, m := range e.ag.methods(ref) {
		if strings.HasPrefix(m, "Disable") {
			disabled++
		}
	}
	st, err := e.st.GetServiceState(ctx, ref)
	must(t, err)
	// Ds disables Storage and Functions (Realtime never on), and Ps again when the purge has run.
	if disabled < 2 || st != (store.ServiceState{}) || sqlInt(t, "select count(*) from project where svc_admit <> '{}'") != 0 {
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
	// The store refuses the retry: a newer operation exists for the project.
	if err := e.st.RetryOperation(ctx, first); !errors.Is(err, store.ErrConflict) {
		t.Errorf("retry after a later change: %v", err)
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
	for _, method := range []string{"RemoveRealtimeTenant", "EnsureServices"} {
		t.Run(method, func(t *testing.T) {
			e := newSvcEnv(t)
			ctx := context.Background()
			ref, stays := e.active(), e.active()
			r := e.runner()
			e.start(r)
			for _, p := range []string{ref, stays} {
				e.waitState(e.svcSubmit(p, "storage", true), "done")
			}
			// Realtime once on for ref: the delete asks Realtime to remove its row.
			base, err := e.st.GetSettings(ctx, ref)
			must(t, err)
			rt := base
			rt.Services.Realtime = &store.RealtimeSettings{}
			id, err := e.st.SubmitService(ctx, ref, "realtime", base, rt)
			must(t, err)
			e.waitState(id, "done")
			e.ag.setErr(func(c call) error {
				if c.Method == method {
					return final("internal", errors.New("undo failed"))
				}
				return nil
			})
			id, err = r.Submit(ctx, "delete", ref, nil)
			must(t, err)
			if op := e.waitState(id, "failed"); op.Step != "D1p" {
				t.Errorf("op %+v", op)
			}
			set, err := e.st.GetSettings(ctx, ref)
			must(t, err)
			if adm, err := e.st.AdmittedServices(ctx, ref); err != nil || !slices.Equal(adm, []string{"realtime", "storage"}) || set.Services.Storage == nil {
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
					if strings.HasPrefix(c.Method, "Disable") || c.Method == "RemoveRealtimeTenant" {
						disabled = append(disabled, c.Method)
					}
					if c.Method == "EnsureServices" {
						node = c.Token
					}
				}
			})
			// The first three are the delete's; the purge's follow once it runs.
			if len(disabled) < 3 || !slices.Equal(disabled[:3], []string{"DisableStorage", "RemoveRealtimeTenant", "DisableFunctions"}) || node != stays {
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
