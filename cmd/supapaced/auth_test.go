package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/store"
)

// A rotation's Auth step runs after the function files, only for a project
// with Auth; an Auth server that was not given the new key makes the
// rotation's answer one that is not in force, with Auth named. A rotation
// that failed before it runs no Auth step.
func TestRotate_AuthStep(t *testing.T) {
	k := newKeyWorld(t)
	ref := k.project(1, "active", true)
	k.setRoute(ref, "active")
	fn := func(context.Context, string) (string, error) { k.c.add("fn"); return saga.FnKeysDone, nil }
	step := func(out string, err error) func(context.Context, string) (string, error) {
		return func(_ context.Context, r string) (string, error) { k.c.add("auth:" + r); return out, err }
	}
	for _, c := range []struct {
		out     string
		err     error
		want    string
		inForce bool
	}{
		{saga.AuthReapplied, nil, "done", true},
		{saga.AuthUnchanged, nil, "unchanged", true},
		{saga.AuthStopped, nil, "skipped: the project is stopped", true},
		{saga.AuthOwed, nil, "owed", false},
		{"", errors.New("the node refused"), "owed: the node refused", false},
	} {
		resetCalls(k.c)
		got := rotateSteps(context.Background(), k.kag, k.krn, ref, fn, step(c.out, c.err))
		if got.Gateway != "done" || got.Functions != saga.FnKeysDone || got.Auth != c.want || (got.Err == nil) != c.inForce {
			t.Errorf("%q: %+v", c.want, got)
		}
		if got.Err != nil && !strings.HasPrefix(got.Err.Error(), "auth: ") {
			t.Errorf("%q: the failure does not name Auth: %v", c.want, got.Err)
		}
		before(t, k.c, "SyncKeySet:"+ref, "fn", "auth:"+ref)
	}
	// Both steps are given a context under which a project's lock held
	// elsewhere is waited for, within the rotation's bound.
	var waits []bool
	seen := func(out string) func(context.Context, string) (string, error) {
		return func(ctx context.Context, _ string) (string, error) {
			_, bound := ctx.Deadline()
			waits = append(waits, saga.WaitsForLock(ctx) && bound)
			return out, nil
		}
	}
	if got := rotateSteps(context.Background(), k.kag, k.krn, ref, seen(saga.FnKeysDone), seen(saga.AuthReapplied)); got.Err != nil || !slices.Equal(waits, []bool{true, true}) {
		t.Errorf("the steps' context waits for the lock: %v; %+v", waits, got)
	}
	// No step: nothing is said of Auth.
	if got := rotateSteps(context.Background(), k.kag, k.krn, ref, fn, nil); got.Auth != "" || got.Err != nil {
		t.Errorf("a project without Auth: %+v", got)
	}
	// A failed key set: the Auth step is not run, and is owed beside the
	// failure that is reported.
	k.kag.set(func() { k.kag.syncErr = errors.New("render failed") })
	resetCalls(k.c)
	got := rotateSteps(context.Background(), k.kag, k.krn, ref, fn, step(saga.AuthReapplied, nil))
	if got.Err == nil || !strings.HasPrefix(got.Err.Error(), "key set") || got.Auth != saga.AuthOwed || k.c.count("auth:") != 0 {
		t.Errorf("after a failed key set: %+v, %d Auth steps", got, k.c.count("auth:"))
	}
	k.kag.set(func() { k.kag.syncErr = nil })
	// An Auth step that has not returned at the bound is owed and named.
	saved := rotateMax
	rotateMax = 300 * time.Millisecond
	t.Cleanup(func() { rotateMax = saved })
	got = rotateSteps(context.Background(), k.kag, k.krn, ref, fn, func(ctx context.Context, _ string) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	})
	if got.Err == nil || !strings.HasPrefix(got.Err.Error(), "auth: ") || !strings.HasPrefix(got.Auth, saga.AuthOwed) {
		t.Errorf("at the bound: %+v", got)
	}
}

// authWorker is a worker with the Auth capability; its specifications
// carry Auth and Stopped as the store's settings have them.
type authWorker struct {
	runner
	c   *calls
	st  *fakeStore
	n   int
	err error
}

func (r authWorker) ReapplyAuth(_ context.Context, ref string) (string, error) {
	r.c.add("ReapplyAuth:" + ref)
	return saga.AuthReapplied, nil
}
func (r authWorker) ReapplyAuthAll(context.Context) (int, error) {
	r.c.add("ReapplyAuthAll")
	return r.n, r.err
}
func (r authWorker) SpecFor(ctx context.Context, ref string) (agent.Spec, error) {
	s, err := r.runner.SpecFor(ctx, ref)
	set, _ := r.st.GetSettings(ctx, ref)
	if set.Services.Auth != nil {
		s.Auth = &agent.AuthSpec{}
	}
	s.Stopped = set.Stopped
	return s, err
}

// authRounder is an agent with the Auth round: got is what each round was
// handed, "<ref>" for a server to keep, "<ref>:stopped", "<ref>:held".
type authRounder struct {
	*fakeAgent
	got     *[][]string
	err     error
	onCall  func()   // run at each call, before it is recorded
	servers []string // the refs with an Auth container on the node
}

func (a authRounder) AuthServers(context.Context) ([]string, error) { return a.servers, nil }

func (a authRounder) RoundAuth(_ context.Context, specs []agent.Spec) error {
	if a.onCall != nil {
		a.onCall()
	}
	var refs []string
	for _, s := range specs {
		switch {
		case s.Auth == nil:
			refs = append(refs, s.Ref+":no Auth")
		case s.Auth.Held:
			refs = append(refs, s.Ref+":held")
		case s.Stopped:
			refs = append(refs, s.Ref+":stopped")
		default:
			refs = append(refs, s.Ref)
		}
	}
	slices.Sort(refs)
	*a.got = append(*a.got, refs)
	return a.err
}

// The rotation's Auth step exists only for a project with Auth on a daemon
// whose worker has the capability. The round applies the settings in force,
// then hands the agent every live project with Auth: one to keep, a stopped
// one (the agent removes its server), and — held, neither started nor
// removed — one with an open operation. A project without Auth and one that
// is being deleted are not handed: the agent removes their servers. A server
// that ends after each start raises one alert.
func TestAuthRound(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	const on, off, stopped, busy, going = "aaaaaaaaaaaaaaaaaaa1", "aaaaaaaaaaaaaaaaaaa2", "aaaaaaaaaaaaaaaaaaa3", "aaaaaaaaaaaaaaaaaaa4", "aaaaaaaaaaaaaaaaaaa5"
	idx := 1
	for ref, state := range map[string]string{on: "active", off: "active", stopped: "active", busy: "restoring", going: "deleting"} {
		w.st.add(ref, state)
		w.st.mu.Lock()
		p := w.st.projects[ref]
		p.SubnetIndex = &idx
		w.st.projects[ref] = p
		w.st.mu.Unlock()
	}
	auth := store.ServiceSettings{Auth: &store.AuthSettings{}}
	w.st.settings = map[string]store.ProjectSettings{on: {Services: auth}, off: {}, stopped: {Services: auth, Stopped: true},
		busy: {Services: auth}, going: {Services: auth}}
	w.st.ops[busy] = []store.Operation{{ID: 1, Ref: busy, Kind: "restore", State: "running"}}

	// Without the capability: no step and no round.
	if w.d.authStep(ctx, on) != nil {
		t.Error("an Auth step on a worker without Auth")
	}
	w.d.roundAuth(ctx)
	var rounds [][]string
	as := &alertStore{refStore: w.d.st}
	w.d.st = as
	w.d.rn, w.d.ag = authWorker{runner: w.d.rn, c: w.c, st: w.st, n: 1}, authRounder{fakeAgent: w.ag, got: &rounds}
	if w.d.authStep(ctx, off) != nil {
		t.Error("an Auth step for a project without Auth")
	}
	step := w.d.authStep(ctx, on)
	if step == nil {
		t.Fatal("no Auth step for a project with Auth")
	}
	if out, err := step(ctx, on); err != nil || out != saga.AuthReapplied || w.c.count("ReapplyAuth:"+on) != 1 {
		t.Errorf("step: %q %v", out, err)
	}
	w.d.roundAuth(ctx)
	// One agent round for each live project with Auth (not the one being
	// deleted, not the one without Auth), every other live project held in it.
	if w.c.count("ReapplyAuthAll") != 1 || len(rounds) != 3 || !slices.Equal(decided(rounds), []string{on, stopped + ":stopped"}) {
		t.Errorf("round: %d re-applications, handed %v", w.c.count("ReapplyAuthAll"), rounds)
	}
	for _, r := range rounds {
		if !slices.Contains(r, busy+":held") || slices.Contains(r, going+":held") {
			t.Errorf("a call of the round: %v", r)
		}
	}
	// A re-application that failed does not stop the upkeep; the operation
	// that ended holds its project no longer; the agent's report of a server
	// that ends after each start is one alert, beside its other errors.
	w.d.rn = authWorker{runner: w.rn, c: w.c, st: w.st, err: errors.New("one project failed")}
	w.d.ag = authRounder{fakeAgent: w.ag, got: &rounds, err: errors.Join(&agent.AuthFailing{Ref: on}, errors.New("another"))}
	w.st.ops[busy] = []store.Operation{{ID: 1, Ref: busy, Kind: "restore", State: "done"}}
	rounds = nil
	w.d.roundAuth(ctx)
	if len(rounds) != 3 || !slices.Equal(decided(rounds), []string{on, stopped + ":stopped", busy}) {
		t.Errorf("round after a failed re-application: %v", rounds)
	}
	if n := len(as.alerts); n != 3 || as.alerts[0] != on+" auth-server-failing" {
		t.Errorf("alerts %v", as.alerts) // the stand-in reports the same failure at each call
	}

	// An operation that starts while the round works on another project:
	// the project is read under its own lock when its turn comes, so the
	// round never hands the agent a specification the operation has made
	// stale (it would render the server's file from it, start a server a
	// disable has just removed, or remove one an enable has just started).
	// (The projects are taken in the order of their refs: busy is the last.)
	rounds = nil
	w.d.ag = authRounder{fakeAgent: w.ag, got: &rounds, onCall: func() {
		w.st.mu.Lock()
		w.st.ops[busy] = []store.Operation{{ID: 2, Ref: busy, Kind: "service", State: "running"}}
		w.st.mu.Unlock()
	}}
	w.d.roundAuth(ctx)
	if slices.Contains(decided(rounds), busy) {
		t.Errorf("a project whose operation started during the round was handed as it was read before: %v", rounds)
	}
	// A project whose lock is taken (an operation runs) is held.
	rounds = nil
	w.d.ag = authRounder{fakeAgent: w.ag, got: &rounds}
	w.st.lock(on, true)
	w.d.roundAuth(ctx)
	w.st.lock(on, false)
	if slices.Contains(decided(rounds), on) {
		t.Errorf("a locked project was handed: %v", rounds)
	}
	// A project that becomes live while the round works (created, its Auth
	// enabled) is named — held — in every call that follows: the agent removes
	// the server of a project a call does not name.
	const fresh = "aaaaaaaaaaaaaaaaaaa6"
	rounds = nil
	w.d.ag = authRounder{fakeAgent: w.ag, got: &rounds, onCall: func() {
		w.st.add(fresh, "active")
		w.st.mu.Lock()
		p := w.st.projects[fresh]
		p.SubnetIndex = &idx
		w.st.projects[fresh] = p
		w.st.settings[fresh] = store.ProjectSettings{Services: auth}
		w.st.mu.Unlock()
	}}
	w.d.roundAuth(ctx)
	if len(rounds) != 3 { // one call for each live project with Auth: the one without gets none
		t.Fatalf("calls %v", rounds)
	}
	for _, r := range rounds[1:] {
		if !slices.Contains(r, fresh+":held") {
			t.Errorf("a call after the project became live does not name it: %v", r)
		}
	}
}

// decided is every entry the calls of a round handed that is not held,
// sorted, each once: what the round decided.
func decided(rounds [][]string) []string {
	var out []string
	for _, r := range rounds {
		for _, e := range r {
			if !strings.HasSuffix(e, ":held") && !slices.Contains(out, e) {
				out = append(out, e)
			}
		}
	}
	slices.Sort(out)
	return out
}

// The round takes a project's lock only where it has something to check: a
// project without Auth in the store and without an Auth container on the
// node is not locked and gets no agent round of its own (a rotation's steps
// find its lock free). A project with Auth is read under its lock, and so is
// one without Auth that has a container: its round hands the agent no
// specification for it, and the agent removes the container. Containers of
// projects that are no longer live go in a round that takes no lock.
func TestAuthRound_LocksOnlyWhereThereIsWork(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	const a, b, c = "bbbbbbbbbbbbbbbbbbb1", "bbbbbbbbbbbbbbbbbbb2", "bbbbbbbbbbbbbbbbbbb3"
	idx := 1
	for _, ref := range []string{a, b, c} {
		w.st.add(ref, "active")
		w.st.mu.Lock()
		p := w.st.projects[ref]
		p.SubnetIndex = &idx
		w.st.projects[ref] = p
		w.st.mu.Unlock()
	}
	w.st.settings = map[string]store.ProjectSettings{a: {}, b: {}, c: {}}
	var rounds [][]string
	w.d.rn = authWorker{runner: w.d.rn, c: w.c, st: w.st}
	run := func(servers ...string) {
		t.Helper()
		rounds = nil
		resetCalls(w.c)
		w.d.ag = authRounder{fakeAgent: w.ag, got: &rounds, servers: servers}
		w.d.roundAuth(ctx)
	}
	locks := func() []string {
		var out []string
		for _, ref := range []string{a, b, c} {
			for range w.c.count("TryLockRef:" + ref) {
				out = append(out, ref)
			}
		}
		return out
	}
	// Three projects without Auth, no container: no lock, no agent round.
	if run(); len(locks()) != 0 || len(rounds) != 0 {
		t.Fatalf("no Auth anywhere: locks %v, rounds %v", locks(), rounds)
	}
	// A container of a project that is gone: one round, no lock, every live project held.
	if run("gggggggggggggggggggg"); len(locks()) != 0 || len(rounds) != 1 || !slices.Equal(rounds[0], []string{a + ":held", b + ":held", c + ":held"}) {
		t.Fatalf("a stray container of no live project: locks %v, rounds %v", locks(), rounds)
	}
	// Auth on for b: b alone is locked and handed.
	w.st.mu.Lock()
	w.st.settings[b] = store.ProjectSettings{Services: store.ServiceSettings{Auth: &store.AuthSettings{}}}
	w.st.mu.Unlock()
	if run(b); !slices.Equal(locks(), []string{b}) || len(rounds) != 1 || !slices.Equal(rounds[0], []string{a + ":held", b, c + ":held"}) {
		t.Fatalf("Auth on for one: locks %v, rounds %v", locks(), rounds)
	}
	// A container of c, which has no Auth: c is locked too, and its round
	// hands the agent nothing for it — the agent removes what it is not handed.
	if run(b, c); !slices.Equal(locks(), []string{b, c}) || len(rounds) != 2 || !slices.Equal(rounds[1], []string{a + ":held", b + ":held"}) {
		t.Fatalf("a stray container of a project without Auth: locks %v, rounds %v", locks(), rounds)
	}
	// Its lock taken elsewhere: held, the container left for the next round.
	w.st.lock(c, true)
	if run(b, c); len(rounds) != 2 || !slices.Equal(rounds[1], []string{a + ":held", b + ":held", c + ":held"}) {
		t.Fatalf("the stray's project locked elsewhere: rounds %v", rounds)
	}
	w.st.lock(c, false)
}
