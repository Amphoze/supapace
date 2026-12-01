package saga

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/agent"
)

// fakeRuntime records a runtime's calls, beside the agent's route calls,
// in one log; each call checks the store's fact first when check is set.
type fakeRuntime struct {
	*fakeFiles
	mu      sync.Mutex
	log     []string
	route   string // RouteState's answer
	healthy int    // health probes that fail before one passes; -1: never
	asleep  func() bool
	after   func(n int) // with the number of entries, after each
}

func (f *fakeRuntime) add(s string) {
	f.mu.Lock()
	f.log = append(f.log, s)
	n, after := len(f.log), f.after
	f.mu.Unlock()
	if after != nil {
		after(n)
	}
}

func (f *fakeRuntime) StartRuntime(ctx context.Context, s agent.Spec) error {
	f.add("start asleep=" + map[bool]string{true: "yes", false: "no"}[f.asleep()])
	return nil
}

func (f *fakeRuntime) StopRuntime(ctx context.Context, ref string) error {
	f.add("stop asleep=" + map[bool]string{true: "yes", false: "no"}[f.asleep()])
	return nil
}

func (f *fakeRuntime) RuntimeHealthy(ctx context.Context, s agent.Spec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.healthy != 0 {
		f.healthy--
		f.mu.Unlock()
		f.add("health no")
		f.mu.Lock()
		return errors.New("not yet")
	}
	f.mu.Unlock()
	f.add("health ok")
	f.mu.Lock()
	return nil
}

func (f *fakeRuntime) RouteState(string) (string, error) { return f.route, nil }

func (f *fakeRuntime) entries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.log)
}

func fnRuntimeEnv(t *testing.T) (*env, *Runner, *fakeRuntime, string) {
	e := newEnv(t)
	ref := e.fnActive()
	r := e.runner()
	rt := &fakeRuntime{fakeFiles: &fakeFiles{}, route: "active"}
	rt.asleep = func() bool {
		st, err := e.st.GetServiceState(context.Background(), ref)
		must(t, err)
		return st.FunctionsAsleep
	}
	e.ag.setHook(func(_ context.Context, c call) {
		if c.Method == "ReplaceRoute" || c.Method == "GatewayGeneration" {
			rt.add(c.Method + " asleep=" + map[bool]string{true: "yes", false: "no"}[rt.asleep()])
		}
	})
	return e, r, rt, ref
}

// The idle stop: the fact recorded, the route member asleep, the gateway's
// generation awaited, and only then the runtime stopped. A gateway that
// never reaches the generation leaves the runtime running.
func TestFn_IdleStopOrder(t *testing.T) {
	_, r, rt, ref := fnRuntimeEnv(t)
	ctx := context.Background()
	if err := r.SleepFunctionsLocked(ctx, rt, ref); err != nil {
		t.Fatal(err)
	}
	want := []string{"ReplaceRoute asleep=yes", "GatewayGeneration asleep=yes", "stop asleep=yes"}
	if got := rt.entries(); !slices.Equal(got, want) {
		t.Errorf("order %q, want %q", got, want)
	}
	s, err := r.FunctionsSpecFor(ctx, ref)
	if err != nil || !s.Functions.Asleep {
		t.Fatalf("spec after the stop: %+v %v", s.Functions, err)
	}
	// Asleep already: nothing.
	if err := r.SleepFunctionsLocked(ctx, rt, ref); err != nil || len(rt.entries()) != 3 {
		t.Errorf("a second stop: %v, %q", err, rt.entries())
	}
}

func TestFn_IdleStopWaitsForTheGateway(t *testing.T) {
	e, r, rt, ref := fnRuntimeEnv(t)
	e.ag.mu.Lock()
	e.ag.gwLag = 1 << 30 // the gateway never reads the new file
	e.ag.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	r.probeEvery = 0
	rt.after = func(n int) {
		if n >= 4 {
			cancel()
		}
	}
	if err := r.SleepFunctionsLocked(ctx, rt, ref); err == nil {
		t.Fatal("stopped without the gateway's generation")
	}
	if slices.ContainsFunc(rt.entries(), func(s string) bool { return s[:4] == "stop" }) {
		t.Errorf("the runtime was stopped: %q", rt.entries())
	}
}

// The wake: files rendered, the runtime started behind its gate, its health
// awaited, then the fact recorded and the member made active. A start whose
// health never comes stops the runtime again and leaves the member asleep.
func TestFn_WakeOrderAndFailureStopsAgain(t *testing.T) {
	e, r, rt, ref := fnRuntimeEnv(t)
	ctx := context.Background()
	must(t, e.st.SetFunctionsAsleep(ctx, ref, true))
	rt.healthy = 2
	if err := r.WakeFunctionsLocked(ctx, rt, ref); err != nil {
		t.Fatal(err)
	}
	want := []string{"start asleep=yes", "health no", "health no", "health ok", "ReplaceRoute asleep=no"}
	if got := rt.entries(); !slices.Equal(got, want) || len(rt.rendered) != 1 || !rt.rendered[0].Functions.Asleep {
		t.Errorf("order %q, want %q; rendered %d", got, want, len(rt.rendered))
	}
	// Awake already: nothing started.
	if err := r.WakeFunctionsLocked(ctx, rt, ref); err != nil || len(rt.entries()) != len(want) {
		t.Errorf("an active member woken again: %v %q", err, rt.entries())
	}
	// Never healthy: stopped again, still asleep, no route written.
	must(t, e.st.SetFunctionsAsleep(ctx, ref, true))
	rt.mu.Lock()
	rt.log, rt.healthy = nil, -1
	rt.mu.Unlock()
	wctx, cancel := context.WithCancel(ctx)
	rt.after = func(n int) {
		if n >= 3 {
			cancel()
		}
	}
	if err := r.WakeFunctionsLocked(wctx, rt, ref); err == nil {
		t.Fatal("woken without health")
	}
	got := rt.entries()
	if got[len(got)-1] != "stop asleep=yes" || slices.ContainsFunc(got, func(s string) bool { return s[:4] == "Repl" }) {
		t.Errorf("failed wake: %q", got)
	}
}

func (f *fakeAgent) StopRuntime(ctx context.Context, ref string) error {
	return f.enter(ctx, call{Method: "StopRuntime", Ref: ref}, nil)
}

func (f *fakeAgent) StartRuntime(ctx context.Context, s agent.Spec) error {
	return f.enter(ctx, call{Method: "StartRuntime", Ref: s.Ref}, nil)
}

// A stop removes a project's function runtime after its route says
// stopped, and a start starts it before the route is active, without
// waiting for the round; control: a project without
// functions is stopped with no runtime call.
func TestSettings_StopRemovesTheRuntime(t *testing.T) {
	e := newEnv(t)
	plain, fns := e.active(), e.fnActive()
	r := e.runner()
	e.start(r)
	for _, ref := range []string{plain, fns} {
		doc := mustSettings(t, e, ref)
		doc.Stopped = true
		if op := e.settings(r, ref, doc); op.State != "done" {
			t.Fatalf("stop %s: %+v", ref, op)
		}
	}
	if m := e.ag.methods(fns); len(m) < 2 || m[len(m)-1] != "StopRuntime" || m[len(m)-2] != "SetRoute" {
		t.Errorf("functions project: %v", m)
	}
	if slices.Contains(e.ag.methods(plain), "StopRuntime") {
		t.Error("a project without functions had its runtime stopped")
	}
	// The start starts it again before the route turns active.
	doc := mustSettings(t, e, fns)
	doc.Stopped = false
	if op := e.settings(r, fns, doc); op.State != "done" {
		t.Fatalf("start: %+v", op)
	}
	m := e.ag.methods(fns)
	if i := slices.Index(m, "StartRuntime"); i < 0 || !slices.Contains(m[i:], "SetRoute") {
		t.Errorf("start: %v", m)
	}
	// A runtime stopped for idleness stays so across a stop and a start: its
	// next request starts it.
	must(t, e.st.SetFunctionsAsleep(context.Background(), fns, true))
	before := len(e.ag.methods(fns))
	for _, stopped := range []bool{true, false} {
		doc := mustSettings(t, e, fns)
		doc.Stopped = stopped
		if op := e.settings(r, fns, doc); op.State != "done" {
			t.Fatalf("stopped=%v with an asleep runtime: %+v", stopped, op)
		}
	}
	if m := e.ag.methods(fns)[before:]; slices.Contains(m, "StartRuntime") {
		t.Errorf("a start started a runtime that is asleep: %v", m)
	}
}
