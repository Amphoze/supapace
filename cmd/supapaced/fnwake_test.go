package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/wakesock"
)

var (
	_ saga.FnRuntime     = (*agent.Agent)(nil)
	_ saga.FnFiles       = (*agent.Agent)(nil)
	_ fnWakeRunner       = (*saga.Runner)(nil)
	_ fnRunner           = (*saga.Runner)(nil)
	_ wakesock.FnHandler = (*fnWaker)(nil)
	_ wakesock.Handler   = (*fnWaker)(nil)
)

// fnRuntimeFake is the wake fake with a runtime's calls.
type fnRuntimeFake struct {
	*wakeFake
}

func (fnRuntimeFake) RenderFunctionFiles(agent.Spec) error             { return nil }
func (fnRuntimeFake) StartRuntime(context.Context, agent.Spec) error   { return nil }
func (fnRuntimeFake) StopRuntime(context.Context, string) error        { return nil }
func (fnRuntimeFake) RuntimeHealthy(context.Context, agent.Spec) error { return nil }

// fnRecRunner records the runtime wakes and stops it is asked for.
type fnRecRunner struct {
	runner
	c *calls
}

func (r fnRecRunner) WakeFunctionsLocked(_ context.Context, _ saga.FnRuntime, ref string) error {
	r.c.add("WakeFn:" + ref)
	return nil
}

func (r fnRecRunner) SleepFunctionsLocked(_ context.Context, _ saga.FnRuntime, ref string) error {
	r.c.add("SleepFn:" + ref)
	return nil
}

// A runtime's wake shares the REST wake's claim: a held lock or an open
// operation is busy and asks nothing; control: free, the runner is asked.
// Its idle stop runs under the same claim, from its own sleeper.
func TestFnWake_SharesTheClaim(t *testing.T) {
	w, f, h := wakeWorld(t)
	w.d.ag = fnRuntimeFake{f}
	w.d.rn = fnRecRunner{w.d.rn, w.c}
	fw := newFnWaker(h)
	w.st.add(wkA, "active")
	ctx := context.Background()

	w.st.lock(wkA, true)
	if err := fw.WakeFn(ctx, wkA); !errors.Is(err, wakesock.ErrBusy) {
		t.Fatalf("held lock: %v", err)
	}
	fw.sleepFn(ctx, wkA)
	if n := w.c.count("WakeFn") + w.c.count("SleepFn"); n != 0 {
		t.Fatalf("asked %d times under a held lock", n)
	}
	w.st.lock(wkA, false)
	if err := fw.WakeFn(ctx, wkA); err != nil || w.c.count("WakeFn:"+wkA) != 1 {
		t.Fatalf("control: %v, %d", err, w.c.count("WakeFn:"+wkA))
	}
	fw.sleepFn(ctx, wkA)
	if w.c.count("SleepFn:"+wkA) != 1 {
		t.Fatal("control: no stop asked")
	}
	// A daemon whose runner has no runtime calls refuses the wake.
	w.d.rn = fnRecRunner{}.runner
	if err := fw.WakeFn(ctx, wkA); err == nil {
		t.Error("woken without the runner's calls")
	}
}

type fnRoundFake struct {
	*wakeFake
	specs [][]agent.Spec
	err   error
}

func (f *fnRoundFake) RoundFunctions(_ context.Context, specs []agent.Spec) error {
	f.specs = append(f.specs, specs)
	return f.err
}

type fnSpecFake struct {
	runner
	fail map[string]bool
	off  map[string]bool
}

func (r fnSpecFake) FunctionsSpecFor(_ context.Context, ref string) (agent.Spec, error) {
	if r.fail[ref] {
		return agent.Spec{}, errors.New("unreadable")
	}
	s := agent.Spec{Ref: ref}
	if !r.off[ref] {
		s.Functions = &agent.FunctionsSpec{}
	}
	return s, nil
}

type alertStore struct {
	refStore
	alerts []string
}

func (s *alertStore) RaiseAlert(_ context.Context, subject, code, _ string, _ map[string]int64) error {
	s.alerts = append(s.alerts, subject+" "+code)
	return nil
}

// The round passes the live projects with functions on; a project whose
// specification cannot be read is passed as one to leave alone (nothing of
// it is removed or started) and the others are kept as usual; a runtime
// reported failing raises one alert.
func TestFunctionsRound_LiveProjectsNoPartialViewOneAlert(t *testing.T) {
	w, f, _ := wakeWorld(t)
	rf := &fnRoundFake{wakeFake: f}
	w.d.ag = rf
	st := &alertStore{refStore: w.d.st}
	w.d.st = st
	idx := 1
	for _, c := range []struct{ ref, state string }{{wkA, "active"}, {wkB, "active"}, {wkC, "deleting"}, {wkD, "active"}} {
		w.st.add(c.ref, c.state)
		w.st.mu.Lock()
		p := w.st.projects[c.ref]
		p.SubnetIndex = &idx
		w.st.projects[c.ref] = p
		w.st.mu.Unlock()
	}
	sr := fnSpecFake{runner: w.d.rn, fail: map[string]bool{}, off: map[string]bool{wkD: true}}
	w.d.rn = sr
	ctx := context.Background()
	w.d.roundFunctions(ctx)
	if len(rf.specs) != 1 || len(rf.specs[0]) != 2 || rf.specs[0][0].Ref == wkC || rf.specs[0][1].Ref == wkC {
		t.Fatalf("round given %v", rf.specs)
	}
	sr.fail[wkB] = true
	w.d.roundFunctions(ctx)
	if len(rf.specs) != 2 || len(rf.specs[1]) != 2 {
		t.Fatalf("one unreadable project stopped the others' upkeep: %v", rf.specs)
	}
	for _, s := range rf.specs[1] {
		if held := s.Functions != nil && s.Functions.Asleep; held != (s.Ref == wkB) {
			t.Errorf("%s passed as held %v", s.Ref, held)
		}
	}
	delete(sr.fail, wkB)
	// A project with an open operation is held too: its steps start and
	// remove its runtime before or after the settings say so. Control: an
	// operation that ended holds nothing.
	for _, c := range []struct {
		state string
		held  bool
	}{{"pending", true}, {"running", true}, {"waiting_job", true}, {"aborting", true}, {"failed", false}, {"done", false}} {
		w.st.ops[wkA] = []store.Operation{{ID: 1, Ref: wkA, Kind: "service", State: c.state}}
		w.d.roundFunctions(ctx)
		passed := false
		for _, s := range rf.specs[len(rf.specs)-1] {
			passed = passed || s.Ref == wkA
			if held := s.Functions != nil && s.Functions.Asleep; held != (c.held && s.Ref == wkA) {
				t.Errorf("operation %s: %s passed as held %v", c.state, s.Ref, held)
			}
		}
		if !passed {
			t.Errorf("operation %s: the project was not passed: its runtime would be removed", c.state)
		}
	}
	delete(w.st.ops, wkA)
	rf.err = errors.Join(&agent.RuntimeFailing{Ref: wkA}, errors.New("another"))
	w.d.roundFunctions(ctx)
	if len(st.alerts) != 1 || st.alerts[0] != wkA+" fn-runtime-failing" {
		t.Errorf("alerts %v", st.alerts)
	}
}

// The round's step for the function runtimes, for the order test.
func (a *opsAgent) RoundFunctions(context.Context, []agent.Spec) error {
	a.c.add("RoundFunctions")
	return nil
}

func (r *fakeRunner) FunctionsSpecFor(_ context.Context, ref string) (agent.Spec, error) {
	return agent.Spec{Ref: ref}, nil
}

// The idle stop's refusals: nothing is stopped while containment has
// failed; a report older than idleFresh by its turn is passed over; at most
// MaxIdleRefs refs wait. Control: a fresh report on a contained node stops.
func TestFnSleeper_ContainmentStaleReportAndCap(t *testing.T) {
	w, f, h := wakeWorld(t)
	w.d.ag = fnRuntimeFake{f}
	w.d.rn = fnRecRunner{w.d.rn, w.c}
	fw := newFnWaker(h)
	w.st.add(wkA, "active")
	w.st.add(wkB, "active")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	f.failed.Store(true)
	fw.sleepFn(ctx, wkA)
	if n := w.c.count("SleepFn"); n != 0 {
		t.Fatalf("stopped %d runtimes while containment had failed", n)
	}
	f.failed.Store(false)

	var mu sync.Mutex
	now := time.Unix(1_000_000, 0)
	w.d.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	fw.IdleFn(ctx, []string{wkB})
	mu.Lock()
	now = now.Add(idleFresh + time.Second) // the sleeper reaches it too late
	mu.Unlock()
	done := make(chan struct{})
	go func() { fw.fnSleeper(ctx); close(done) }()
	waitUntil(t, "the stale report taken", func() bool { fw.mu.Lock(); defer fw.mu.Unlock(); return len(fw.due) == 0 })
	fw.IdleFn(ctx, []string{wkA}) // control: fresh
	waitUntil(t, "the fresh report's stop", func() bool { return w.c.count("SleepFn:"+wkA) == 1 })
	if n := w.c.count("SleepFn:" + wkB); n != 0 { // taken before the fresh one
		t.Errorf("a report older than its freshness stopped the runtime (%d)", n)
	}
	cancel()
	<-done

	refs := make([]string, wakesock.MaxIdleRefs+10)
	for i := range refs {
		refs[i] = fmt.Sprintf("r%019d", i)
	}
	fw.IdleFn(context.Background(), refs)
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if len(fw.due) != wakesock.MaxIdleRefs {
		t.Errorf("%d refs wait, at most %d", len(fw.due), wakesock.MaxIdleRefs)
	}
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within 10 s: %s", what)
		}
	}
}

// The daemon's round keeps the function runtimes, after the gateway, and
// never while the node is not contained.
func TestEnsureActive_RoundsTheRuntimesOnlyWhileContained(t *testing.T) {
	w, f, _ := wakeWorld(t)
	rf := &fnRoundFake{wakeFake: f}
	w.d.ag = rf
	w.d.rn = fnSpecFake{runner: w.d.rn, fail: map[string]bool{}, off: map[string]bool{}}
	ctx := context.Background()
	f.failed.Store(true)
	w.d.ensureActive(ctx)
	if len(rf.specs) != 0 {
		t.Fatalf("the runtimes' round ran on a node that is not contained")
	}
	f.failed.Store(false)
	w.d.ensureActive(ctx)
	if len(rf.specs) != 1 {
		t.Fatalf("control: %d rounds of the runtimes on a contained node", len(rf.specs))
	}
	if w.c.index("EnsureGateway") < 0 {
		t.Fatalf("the gateway was not ensured in the round: %q", w.c.all())
	}
}
