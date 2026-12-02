package saga

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/store"
)

// rxServicesOn enables Realtime (with the opt-in) and Functions on the
// restore fixture's project through the service operation.
func (x *rx) servicesOn(t *testing.T) {
	t.Helper()
	x.r.cfg.StudioDomain = "studio.test" // a node whose wire proxy is wanted
	ctx := context.Background()
	stop := x.e.start(x.r)
	defer stop()
	for _, svc := range []string{"realtime", "functions"} {
		base, err := x.e.st.GetSettings(ctx, x.ref)
		must(t, err)
		target := base
		switch svc {
		case "realtime":
			target.Services.Realtime = &store.RealtimeSettings{ServiceRole: true}
		case "functions":
			target.Services.Functions = &store.FunctionsSettings{}
		}
		id, err := x.e.st.SubmitService(ctx, x.ref, svc, base, target)
		must(t, err)
		if op := x.e.waitState(id, "done"); op.State != "done" {
			t.Fatalf("enable %s: %+v", svc, op)
		}
	}
	x.e.ag.reset()
}

// TestRestore_ServicesEnabledAgainBeforeTheRoute: with Realtime and Functions
// on, the restore enables both again after the restored cluster runs and
// before the route is written; the Realtime login's verifier is in the
// re-key's specification only because Realtime is on (control: a project
// that never had it — TestRestore_LocalTimeTarget_StepOrder — has none, and
// no service call at all).
func TestRestore_ServicesEnabledAgainBeforeTheRoute(t *testing.T) {
	x := newRx(t)
	x.servicesOn(t)
	var rtPassword string
	x.set(func() {
		x.rekey = func(_ context.Context, s agent.Spec, pending int) (int, error) {
			rtPassword = s.Secrets.RealtimePassword
			return pending, nil
		}
	})
	op := x.run("latest", 0, "")
	if op.State != "done" {
		t.Fatalf("%+v", op)
	}
	seq := x.calls()
	verify, rt, fn, route := slices.Index(seq, "VerifyCluster"), slices.Index(seq, "EnableRealtime"), slices.Index(seq, "EnableFunctions"),
		slices.Index(seq, "EnsurePostgREST")
	if !(verify >= 0 && verify < rt && rt < fn && fn < route) || slices.Contains(seq, "DisableRealtime") {
		t.Fatalf("order %q", seq)
	}
	if rtPassword == "" {
		t.Fatal("the re-key was not given Realtime's login password")
	}
}

// TestRestore_AFailedServiceEnableLeavesTheRouteWithoutIt: an enable that
// fails ends the restore at T9s, before the route is written (no member in
// front of a service that is not there); one Realtime refuses is final
// (conflict) at once.
func TestRestore_AFailedServiceEnableLeavesTheRouteWithoutIt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		prefix string
	}{{"refused", fmt.Errorf("%w: schema", agent.ErrRealtimeRefused), "conflict: "}, {"failed", errors.New("no answer"), "internal: "}} {
		t.Run(tc.name, func(t *testing.T) {
			x := newRx(t)
			x.servicesOn(t)
			x.ag.setErr(func(c call) error {
				if c.Method == "EnableRealtime" {
					return tc.err
				}
				return nil
			})
			id := x.mustSubmit("latest", 0, "")
			op := x.finish(id)
			if op.State != "failed" || op.Step != "T9" || !strings.HasPrefix(op.LastError, tc.prefix) {
				t.Fatalf("%+v", op)
			}
			if seq := x.calls(); slices.Contains(seq, "EnsurePostgREST") || slices.Contains(seq, "EnableFunctions") {
				t.Fatalf("went on past the failed enable: %q", seq)
			}
		})
	}
}

// TestRehydrate_OnlyProjectsWithRealtimeOn: of two active projects whose rows
// the registry lacks, only the one whose settings have Realtime on is written
// again (control: the other, with Realtime off, is not); a second call with
// the row present writes nothing; a failure is counted and the call returns it.
func TestRehydrate_OnlyProjectsWithRealtimeOn(t *testing.T) {
	e := newSvcEnv(t)
	on, off := e.active(), e.active()
	stop := e.start(e.runner())
	ctx := context.Background()
	base, err := e.st.GetSettings(ctx, on)
	must(t, err)
	target := base
	target.Services.Realtime = &store.RealtimeSettings{}
	id, err := e.st.SubmitService(ctx, on, "realtime", base, target)
	must(t, err)
	e.waitState(id, "done")
	stop()
	r := e.runner()
	e.ag.reset()
	n, err := r.RehydrateRealtime(ctx)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if got := e.ag.methods(on); !slices.Equal(got, []string{"RegisterRealtime"}) {
		t.Fatalf("calls of the project with Realtime on: %q", got)
	}
	if got := e.ag.methods(off); len(got) != 0 {
		t.Fatalf("control: the project with Realtime off was registered: %q", got)
	}
	e.ag.locked(func() { e.ag.rtPresent = map[string]bool{on: true} })
	if n, err := r.RehydrateRealtime(ctx); err != nil || n != 0 {
		t.Fatalf("with the row present: n=%d err=%v", n, err)
	}
	e.ag.locked(func() { e.ag.rtPresent = nil })
	e.ag.setErr(func(c call) error {
		if c.Method == "RegisterRealtime" {
			return errors.New("no answer")
		}
		return nil
	})
	if n, err := r.RehydrateRealtime(ctx); err == nil || n != 0 {
		t.Fatalf("a failure: n=%d err=%v", n, err)
	}
}

// TestRehydrate_EmptyWhenNoProjectHasRealtime: no project with Realtime on,
// nothing written (the registry stays empty).
func TestRehydrate_EmptyWhenNoProjectHasRealtime(t *testing.T) {
	e := newSvcEnv(t)
	e.active()
	e.ag.reset()
	if n, err := e.runner().RehydrateRealtime(context.Background()); err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if got := e.ag.methods(""); slices.Contains(got, "RegisterRealtime") {
		t.Fatalf("%q", got)
	}
}

// realtimeOff disables Realtime on the restore fixture's project through the
// service operation.
func (x *rx) realtimeOff(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	stop := x.e.start(x.r)
	defer stop()
	base, err := x.e.st.GetSettings(ctx, x.ref)
	must(t, err)
	target := base
	target.Services.Realtime = nil
	id, err := x.e.st.SubmitService(ctx, x.ref, "realtime", base, target)
	must(t, err)
	if op := x.e.waitState(id, "done"); op.State != "done" {
		t.Fatalf("disable realtime: %+v", op)
	}
	x.e.ag.reset()
}

// TestRestore_RealtimeOffIsUndoneOnlyWhereItOnceWasOn: a project whose
// Realtime is off now but once was on has it disabled on the restored
// database (whatever the restored point held), after the cluster runs and
// before the route, and the re-key is given no Realtime password. Control: a
// project that never had it gets no Realtime call at all
// (TestRestore_LocalTimeTarget_StepOrder), so its restore does not depend on
// the shared Realtime.
func TestRestore_RealtimeOffIsUndoneOnlyWhereItOnceWasOn(t *testing.T) {
	x := newRx(t)
	x.servicesOn(t)
	x.realtimeOff(t)
	rtPassword := "unset"
	x.set(func() {
		x.rekey = func(_ context.Context, s agent.Spec, pending int) (int, error) {
			rtPassword = s.Secrets.RealtimePassword
			return pending, nil
		}
	})
	if op := x.run("latest", 0, ""); op.State != "done" {
		t.Fatalf("%+v", op)
	}
	seq := x.calls()
	verify, off, route := slices.Index(seq, "VerifyCluster"), slices.Index(seq, "DisableRealtime"), slices.Index(seq, "EnsurePostgREST")
	if !(verify >= 0 && verify < off && off < route) || slices.Contains(seq, "EnableRealtime") {
		t.Fatalf("order %q", seq)
	}
	if rtPassword != "" {
		t.Fatalf("the re-key was given Realtime's password with Realtime off: %q", rtPassword)
	}
	// A disable that fails ends the restore before the route, as an enable does.
	y := newRx(t)
	y.servicesOn(t)
	y.realtimeOff(t)
	y.ag.setErr(func(c call) error {
		if c.Method == "DisableRealtime" {
			return errors.New("no answer")
		}
		return nil
	})
	if op := y.finish(y.mustSubmit("latest", 0, "")); op.State != "failed" || slices.Contains(y.calls(), "EnsurePostgREST") {
		t.Fatalf("a failed disable: %+v, calls %q", op, y.calls())
	}
}

// rtOn enables Realtime on ref through the service operation.
func (e *env) rtOn(t *testing.T, ref string) {
	t.Helper()
	ctx := context.Background()
	base, err := e.st.GetSettings(ctx, ref)
	must(t, err)
	target := base
	target.Services.Realtime = &store.RealtimeSettings{}
	id, err := e.st.SubmitService(ctx, ref, "realtime", base, target)
	must(t, err)
	stop := e.start(e.runner())
	defer stop()
	if op := e.waitState(id, "done"); op.State != "done" {
		t.Fatalf("enable realtime on %s: %+v", ref, op)
	}
}

// TestRehydrate_AsksOnlyAboutProjectsWithRealtimeOn: the agent is asked
// about the projects whose settings have Realtime on and no other — every
// project without Realtime lacks a row, and none of them is to be taken
// through its lock and its secrets each round.
func TestRehydrate_AsksOnlyAboutProjectsWithRealtimeOn(t *testing.T) {
	e := newSvcEnv(t)
	on, off := e.active(), e.active()
	e.rtOn(t, on)
	e.ag.reset()
	e.ag.locked(func() { e.ag.rtAsked = nil })
	if n, err := e.runner().RehydrateRealtime(context.Background()); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	var asked []string
	e.ag.locked(func() { asked = slices.Clone(e.ag.rtAsked) })
	if !slices.Equal(asked, []string{on}) {
		t.Fatalf("asked about %q, want only %s (not %s, whose Realtime is off)", asked, on, off)
	}
}

// TestRehydrate_TheSettingsUnderTheLockDecide: a project the agent names
// missing whose settings, read under its lock, have Realtime off is not
// registered and is no failure (a disable ended between the list and the
// lock). Control: the project with Realtime on is, in the same call.
func TestRehydrate_TheSettingsUnderTheLockDecide(t *testing.T) {
	e := newSvcEnv(t)
	on, off := e.active(), e.active()
	e.rtOn(t, on)
	e.ag.reset()
	e.ag.locked(func() { e.ag.rtAlso = []string{off} })
	n, err := e.runner().RehydrateRealtime(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if got := e.ag.methods(off); len(got) != 0 {
		t.Fatalf("the project with Realtime off was registered: %q", got)
	}
	if got := e.ag.methods(on); !slices.Equal(got, []string{"RegisterRealtime"}) {
		t.Fatalf("control: the project with Realtime on: %q", got)
	}
}

// TestRehydrate_NotWhileAnOperationIsOpen: a project with an operation that
// has not ended is left to it (an enable or a disable in flight owns the
// row); once none is open it is registered.
func TestRehydrate_NotWhileAnOperationIsOpen(t *testing.T) {
	e := newSvcEnv(t)
	ref := e.active()
	e.rtOn(t, ref)
	ctx := context.Background()
	base, err := e.st.GetSettings(ctx, ref)
	must(t, err)
	target := base
	target.Services.Realtime = nil
	id, err := e.st.SubmitService(ctx, ref, "realtime", base, target) // pending: no runner takes it
	must(t, err)
	e.ag.reset()
	r := e.runner()
	if n, err := r.RehydrateRealtime(ctx); err != nil || n != 0 || len(e.ag.methods(ref)) != 0 {
		t.Fatalf("with an open operation: n=%d err=%v calls %q", n, err, e.ag.methods(ref))
	}
	stop := e.start(r)
	e.waitState(id, "done")
	stop()
	// Realtime is off now: still nothing. On again: registered.
	e.ag.reset()
	if n, err := r.RehydrateRealtime(ctx); err != nil || n != 0 {
		t.Fatalf("after the disable: n=%d err=%v", n, err)
	}
	e.rtOn(t, ref)
	e.ag.reset()
	if n, err := r.RehydrateRealtime(ctx); err != nil || n != 1 {
		t.Fatalf("control: with no operation open: n=%d err=%v", n, err)
	}
}

// TestRehydrate_AtMostEightARound: of ten projects whose rows are missing a
// call writes eight, the next the other two; a project that fails counts
// against the bound.
func TestRehydrate_AtMostEightARound(t *testing.T) {
	e := newSvcEnv(t)
	var refs []string
	for range rehydrateBound + 2 {
		ref := e.active()
		e.rtOn(t, ref)
		refs = append(refs, ref)
	}
	e.ag.reset()
	ctx := context.Background()
	r := e.runner()
	if n, err := r.RehydrateRealtime(ctx); err != nil || n != rehydrateBound {
		t.Fatalf("first call: n=%d err=%v", n, err)
	}
	written := map[string]bool{}
	for _, ref := range refs {
		if slices.Contains(e.ag.methods(ref), "RegisterRealtime") {
			written[ref] = true
		}
	}
	if len(written) != rehydrateBound {
		t.Fatalf("%d projects written in one call", len(written))
	}
	e.ag.locked(func() { e.ag.rtPresent = written })
	if n, err := r.RehydrateRealtime(ctx); err != nil || n != 2 {
		t.Fatalf("second call: n=%d err=%v", n, err)
	}
	e.ag.locked(func() { e.ag.rtPresent = nil })
	e.ag.reset()
	e.ag.setErr(func(c call) error {
		if c.Method == "RegisterRealtime" {
			return errors.New("no answer")
		}
		return nil
	})
	if n, err := r.RehydrateRealtime(ctx); err == nil || n != 0 || len(e.ag.methods("")) != rehydrateBound {
		t.Fatalf("failures: n=%d err=%v, %d calls", n, err, len(e.ag.methods("")))
	}
}

// TestRehydrate_NotAProjectThatIsNotActive: a project left restoring by a
// restore that failed (no operation open) is not registered: its restore
// writes the row when it is retried. Control: the same call registers it
// once the restore is done.
func TestRehydrate_NotAProjectThatIsNotActive(t *testing.T) {
	x := newRx(t)
	x.servicesOn(t)
	fail := true
	x.ag.setErr(func(c call) error {
		if c.Method == "EnableRealtime" && fail {
			return errors.New("no answer")
		}
		return nil
	})
	id := x.mustSubmit("latest", 0, "")
	if op := x.finish(id); op.State != "failed" || x.e.project(x.ref).State != "restoring" {
		t.Fatalf("%+v, project %s", op, x.e.project(x.ref).State)
	}
	x.e.ag.reset()
	ctx := context.Background()
	if n, err := x.r.RehydrateRealtime(ctx); err != nil || n != 0 || slices.Contains(x.calls(), "RegisterRealtime") {
		t.Fatalf("a restoring project: n=%d err=%v calls %q", n, err, x.calls())
	}
	fail = false
	must(t, x.e.st.RetryOperation(ctx, id))
	if op := x.finish(id); op.State != "done" {
		t.Fatalf("the retried restore: %+v", op)
	}
	x.e.ag.reset()
	if n, err := x.r.RehydrateRealtime(ctx); err != nil || n != 1 {
		t.Fatalf("control: once active: n=%d err=%v", n, err)
	}
}
