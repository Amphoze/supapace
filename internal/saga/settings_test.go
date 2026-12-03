package saga

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/store"
)

// poolAgent is the fake agent with the pooler capability. Its registry
// models the agent's comparison: a registration whose row equals the
// registered one makes no call to the pooler; a stopped project's is a
// removal. regs records every call of the step, puts and removes what
// reached the pooler.
type poolAgent struct {
	*fakeAgent
	mu        sync.Mutex
	regs      []agent.Spec
	registry  map[string][2]int // ref -> pool size, max clients
	puts, rms int
}

func (p *poolAgent) RegisterPoolerTenant(_ context.Context, s agent.Spec) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.regs = append(p.regs, s)
	row, had := p.registry[s.Ref]
	want := [2]int{s.PoolSize, s.MaxClients}
	if want[0] == 0 {
		want[0] = 5
	}
	if want[1] == 0 {
		want[1] = 100
	}
	switch {
	case s.Stopped && had:
		delete(p.registry, s.Ref)
		p.rms++
	case s.Stopped:
	case !had || row != want:
		p.registry[s.Ref] = want
		p.puts++
	}
	return nil
}

func (p *poolAgent) counts() (regs, puts, rms int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.regs), p.puts, p.rms
}

func sdoc(t *testing.T, s string) store.ProjectSettings {
	t.Helper()
	var p store.ProjectSettings
	must(t, strictJSON([]byte(s), &p))
	return p
}

// settings submits target onto the stored document through Submit, as the
// admin API does, and waits for the operation to end.
func (e *env) settings(r *Runner, ref string, target store.ProjectSettings) store.Operation {
	e.t.Helper()
	base, err := e.st.GetSettings(context.Background(), ref)
	must(e.t, err)
	params, err := json.Marshal(settingsParams{base, target})
	must(e.t, err)
	id, err := r.Submit(context.Background(), "settings", ref, params)
	must(e.t, err)
	return e.wait(id, "ended", func(op store.Operation) bool { return op.State == "done" || op.State == "failed" })
}

func (e *env) poolRunner() (*Runner, *poolAgent) {
	pa := &poolAgent{fakeAgent: e.ag, registry: map[string][2]int{}}
	r := e.runner()
	r.ag = pa
	r.cfg.PoolerLabel = "db" // a pooler node: the step calls the capability
	return r, pa
}

func (e *env) stored(ref string) store.ProjectSettings {
	e.t.Helper()
	p, err := e.st.GetSettings(context.Background(), ref)
	must(e.t, err)
	return p
}

func (e *env) routeState(ref string) (s string) {
	e.ag.locked(func() { s = e.ag.route[ref].State })
	return s
}

// The steps run G1 to G4 in order; a step repeated after its effect (the
// worker gone before the step was recorded) leaves the same state.
func TestSettings_StepsInOrderAndIdempotent(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, pa := e.poolRunner()
	pa.registry[ref] = [2]int{5, 100} // registered at create
	stop := e.start(r)
	target := sdoc(t, `{"api":{"schemas":["public","api"],"max_rows":50},"pooler":{"pool_size":3},"rate":{"rps":5,"burst":10},"aud":["app"]}`)
	op := e.settings(r, ref, target)
	if op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	wantSeq(t, e.steps(op.ID), []string{"G1", "G2", "G3", "G4"})
	if got := e.stored(ref); !reflect.DeepEqual(got, target) {
		t.Fatalf("stored %+v", got)
	}
	wantSeq(t, e.ag.methods(ref), []string{"SetRoute", "EnsurePostgREST", "SetRoute", "ProbeREST"})
	if st := e.routeState(ref); st != "active" {
		t.Fatalf("route %s", st)
	}
	// The project has no manager password (nothing gives one yet): no tenant
	// call, the registered row stays.
	if regs, _, _ := pa.counts(); regs != 0 || pa.registry[ref] != [2]int{5, 100} {
		t.Fatalf("pooler calls %d registry %v", regs, pa.registry)
	}
	// Every spec the steps used carries the target.
	e.ag.locked(func() {
		for _, s := range e.ag.specs {
			if s.Ref == ref && (s.API.MaxRows != 50 || s.Rate == nil || s.Rate.RPS != 5 || !slices.Equal(s.Aud, []string{"app"})) {
				t.Errorf("spec %+v", s.OpsSpec)
			}
		}
	})

	// Each step again after its effect: the worker ends before the next step
	// is recorded, and the operation resumes at the one before.
	stop()
	for i, at := range []string{"G2", "G3", "G4"} {
		target := sdoc(t, `{"api":{"max_rows":7},"pooler":{"pool_size":2},"rate":{"rps":3,"burst":3}}`)
		target.API.MaxRows = 100 + i
		params, err := json.Marshal(settingsParams{e.stored(ref), target})
		must(t, err)
		rr, pa2 := e.poolRunner()
		pa2.registry = pa.registry
		e.failpoint("settings:" + at)
		id, err := rr.Submit(context.Background(), "settings", ref, params)
		must(t, err)
		<-e.run(rr)
		prev := map[string]string{"G2": "G1", "G3": "G2", "G4": "G3"}[at]
		back := map[string]string{"G2": "", "G3": "G1", "G4": "G2"}[at]
		if o := e.op(id); o.Step != prev {
			t.Fatalf("%s: stopped at %q", at, o.Step)
		}
		sql(t, "update operation set step = $2 where id = $1", id, back)
		halt := e.start(rr)
		if o := e.waitState(id, "done"); o.LastError != "" {
			t.Fatalf("%s: op %+v", at, o)
		}
		halt()
		if got := e.stored(ref); !reflect.DeepEqual(got, target) || e.routeState(ref) != "active" || pa.registry[ref] != [2]int{5, 100} {
			t.Fatalf("%s: stored %+v route %s registry %v", at, got, e.routeState(ref), pa.registry)
		}
	}
}

// G2 replaces the REST container only when its rendered configuration (the
// API settings) or the stop changes; a rate, audience or pooler change
// leaves it, and the route is rewritten in place, never drained.
func TestSettings_RESTRecreatedOnlyWhenItsConfigurationDiffers(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, _ := e.poolRunner()
	e.start(r)
	for _, c := range []struct {
		doc      string
		drained  bool
		calls    []string
		wantRows int
	}{
		{`{"api":{"max_rows":10}}`, true, []string{"SetRoute", "EnsurePostgREST", "SetRoute", "ProbeREST"}, 10},
		{`{"api":{"max_rows":10},"rate":{"rps":2,"burst":4}}`, false, []string{"EnsurePostgREST", "SetRoute", "ProbeREST"}, 10},
		{`{"api":{"max_rows":10},"rate":{"rps":2,"burst":4},"aud":["x"]}`, false, []string{"EnsurePostgREST", "SetRoute", "ProbeREST"}, 10},
		{`{"api":{"max_rows":10},"rate":{"rps":2,"burst":4},"aud":["x"],"pooler":{"max_clients":9}}`, false, nil, 10},
		{`{"api":{"max_rows":10,"schemas":["public"]},"rate":{"rps":2,"burst":4},"aud":["x"],"pooler":{"max_clients":9}}`, true,
			[]string{"SetRoute", "EnsurePostgREST", "SetRoute", "ProbeREST"}, 10},
		// The same document, written as the API writes "as built" members.
		{`{"api":{"max_rows":10,"schemas":["public"],"extra_search_path":[]},"rate":{"rps":2,"burst":4},"aud":["x"],"pooler":{"max_clients":9}}`, false, nil, 10},
	} {
		e.ag.reset()
		var states []string
		e.ag.setHook(func(_ context.Context, cl call) {
			if cl.Method == "SetRoute" {
				states = append(states, cl.State)
			}
		})
		if op := e.settings(r, ref, sdoc(t, c.doc)); op.State != "done" {
			t.Fatalf("%s: %+v", c.doc, op)
		}
		e.ag.setHook(nil)
		if got := e.ag.methods(ref); !slices.Equal(got, c.calls) {
			t.Errorf("%s: calls %v, want %v", c.doc, got, c.calls)
		}
		if slices.Contains(states, "draining") != c.drained {
			t.Errorf("%s: route states %v", c.doc, states)
		}
		e.ag.locked(func() {
			for _, s := range e.ag.specs {
				if s.API.MaxRows != c.wantRows {
					t.Errorf("%s: spec max_rows %d", c.doc, s.API.MaxRows)
				}
			}
		})
	}
}

// The default role is the REST service's rendered configuration and a member
// of the route at once: setting, changing and removing it each drain the
// route, replace the container and write the route again from the new
// document — never the route alone, which would let the gateway admit a
// token the service still runs as another role. An unchanged role touches
// neither.
func TestSettings_DefaultRole_DrainsRendersThenRoutes(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, _ := e.poolRunner()
	e.start(r)
	full := []string{"SetRoute", "EnsurePostgREST", "SetRoute", "ProbeREST"}
	for _, c := range []struct {
		doc   string
		calls []string
		role  string
	}{
		{`{"default_role":"authenticated"}`, full, "authenticated"},
		{`{"default_role":"authenticated","aud":["x"]}`, []string{"EnsurePostgREST", "SetRoute", "ProbeREST"}, "authenticated"}, // the route's own member alone
		{`{"default_role":"authenticated","aud":["x"]}`, nil, "authenticated"},
		{`{"aud":["x"]}`, full, ""},
	} {
		e.ag.reset()
		var states []string
		e.ag.setHook(func(_ context.Context, cl call) {
			if cl.Method == "SetRoute" {
				states = append(states, cl.State)
			}
		})
		if op := e.settings(r, ref, sdoc(t, c.doc)); op.State != "done" {
			t.Fatalf("%s: %+v", c.doc, op)
		}
		e.ag.setHook(nil)
		if got := e.ag.methods(ref); !slices.Equal(got, c.calls) {
			t.Errorf("%s: calls %v, want %v", c.doc, got, c.calls)
		}
		if len(c.calls) == len(full) && (len(states) != 2 || states[0] != "draining" || states[1] != "active") {
			t.Errorf("%s: route states %v, want draining then active", c.doc, states)
		}
		e.ag.locked(func() {
			for _, s := range e.ag.specs {
				if s.DefaultRole != c.role {
					t.Errorf("%s: a specification with default role %q", c.doc, s.DefaultRole)
				}
			}
		})
	}
	for _, c := range []struct {
		base, target      string
		rest, route, both bool
	}{
		{`{}`, `{"default_role":"a"}`, true, true, true},
		{`{"default_role":"a"}`, `{"default_role":"b"}`, true, true, true},
		{`{"default_role":"a"}`, `{}`, true, true, true},
		{`{"default_role":"a"}`, `{"default_role":"a"}`, false, false, false},
		{`{"default_role":"a"}`, `{"default_role":"a","aud":["x"]}`, false, true, false},
	} {
		rest, _, route := settingsDelta(sdoc(t, c.base), sdoc(t, c.target))
		if rest != c.rest || route != c.route {
			t.Errorf("%s -> %s: rest %v route %v", c.base, c.target, rest, route)
		}
	}
}

// G2 renders through EnsurePostgREST alone: no path of its own writes a
// file or signals a container — the only agent calls of the operation are
// the route, EnsurePostgREST and the probe.
func TestSettings_G2RendersThroughEnsureOnly(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r := e.runner()
	e.start(r)
	if op := e.settings(r, ref, sdoc(t, `{"api":{"schemas":["public","api"],"extra_search_path":["extensions"],"max_rows":3}}`)); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	allowed := map[string]bool{"SetRoute": true, "GatewayGeneration": true, "EnsurePostgREST": true, "ProbeREST": true}
	for _, m := range e.ag.methods("") {
		if !allowed[m] {
			t.Errorf("call %s", m)
		}
	}
	if n := len(e.ag.callsOf(ref, "EnsurePostgREST")); n != 1 {
		t.Fatalf("EnsurePostgREST %d times", n)
	}
	e.ag.locked(func() {
		s := e.ag.specs[len(e.ag.specs)-1]
		if !slices.Equal(s.API.Schemas, []string{"public", "api"}) || !slices.Equal(s.API.ExtraSearchPath, []string{"extensions"}) || s.API.MaxRows != 3 {
			t.Fatalf("rendered from %+v", s.API)
		}
	})
}

// The stop: the route stopped, the tenant removed, PostgREST ensured with the
// stop (which stops it); nothing touches the cluster. An unchanged document
// — a second stop — makes no call at all.
func TestSettings_StopRemovesTheTenantAndStopsREST_NothingSentToTheCluster(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, pa := e.poolRunner()
	pa.registry[ref] = [2]int{5, 100}
	e.start(r)
	doc := sdoc(t, `{"aud":["app"]}`)
	if op := e.settings(r, ref, doc); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	e.ag.reset()
	stop := doc
	stop.Stopped = true
	if op := e.settings(r, ref, stop); op.State != "done" {
		t.Fatalf("stop %+v", op)
	}
	wantSeq(t, e.ag.methods(ref), []string{"SetRoute", "EnsurePostgREST", "SetRoute"})
	if st := e.routeState(ref); st != "stopped" {
		t.Fatalf("route %s", st)
	}
	e.ag.locked(func() {
		if s := e.ag.specs[len(e.ag.specs)-1]; !s.Stopped {
			t.Fatal("PostgREST ensured without the stop")
		}
	})
	if _, _, rms := pa.counts(); rms != 1 || len(pa.registry) != 0 {
		t.Fatalf("tenant not removed: %d %v", rms, pa.registry)
	}
	for _, m := range e.ag.methods("") {
		if strings.Contains(m, "Cluster") || m == "ProbeREST" {
			t.Errorf("the stop called %s", m)
		}
	}
	// A second stop, and an empty change: no call of any kind.
	regs, _, _ := pa.counts()
	e.ag.reset()
	for range 2 {
		if op := e.settings(r, ref, stop); op.State != "done" {
			t.Fatalf("second stop %+v", op)
		}
	}
	if got := e.ag.methods(""); len(got) != 0 {
		t.Fatalf("an unchanged document called %v", got)
	}
	if n, _, _ := pa.counts(); n != regs {
		t.Fatal("an unchanged document called the pooler step")
	}
	// The control: a change on the same path does call.
	changed := stop
	changed.Aud = []string{"other"}
	if op := e.settings(r, ref, changed); op.State != "done" || len(e.ag.methods(ref)) == 0 {
		t.Fatalf("a changed document called nothing: %+v", op)
	}
}

// The start: PostgREST ensured without the stop, the tenant registered, the
// route active after the probe; a stopped project stays stopped through a
// specification read elsewhere (SpecFor).
func TestSettings_StartRegistersAgain(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, pa := e.poolRunner()
	stopR := e.start(r)
	if op := e.settings(r, ref, store.ProjectSettings{Stopped: true}); op.State != "done" {
		t.Fatalf("stop %+v", op)
	}
	s, err := r.SpecFor(context.Background(), ref)
	must(t, err)
	if !s.Stopped {
		t.Fatal("SpecFor of a stopped project without the stop")
	}
	e.ag.reset()
	if op := e.settings(r, ref, store.ProjectSettings{}); op.State != "done" {
		t.Fatalf("start %+v", op)
	}
	wantSeq(t, e.ag.methods(ref), []string{"SetRoute", "EnsurePostgREST", "SetRoute", "ProbeREST"})
	if st := e.routeState(ref); st != "active" {
		t.Fatalf("route %s", st)
	}
	// No manager password yet: the start registers nothing (the tenant comes
	// with the restart that gives the password); the stop before it was a
	// removal, which needs none, and found no tenant.
	if regs, puts, rms := pa.counts(); regs != 1 || puts != 0 || rms != 0 || len(pa.registry) != 0 {
		t.Fatalf("tenant calls %d puts %d removals %d %v", regs, puts, rms, pa.registry)
	}
	// The pooler step on a node without a pooler label: nothing, said once.
	stopR()
	plain := e.runner()
	e.start(plain)
	if op := e.settings(plain, ref, store.ProjectSettings{Pooler: &store.PoolerSettings{PoolSize: 4}}); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	if n := len(e.logs.records("settings: no pooler tenant on this node; step G3 does nothing")); n != 1 {
		t.Fatalf("%d notes", n)
	}
}

// A step that keeps failing fails the operation with the project active and
// its column at the target; a retry converges the rest.
func TestSettings_FailedStepLeavesTheColumnAtTheTarget(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r := e.runner()
	e.start(r)
	boom := errors.New("docker: unavailable")
	e.ag.setErr(func(c call) error {
		if c.Method == "EnsurePostgREST" {
			return boom
		}
		return nil
	})
	target := sdoc(t, `{"api":{"max_rows":9}}`)
	op := e.settings(r, ref, target)
	if op.State != "failed" || op.Step != "G1" {
		t.Fatalf("op %+v", op)
	}
	if p := e.project(ref); p.State != "active" || !reflect.DeepEqual(e.stored(ref), target) {
		t.Fatalf("project %s, stored %+v", p.State, e.stored(ref))
	}
	e.ag.setErr(nil)
	must(t, e.st.RetryOperation(context.Background(), op.ID))
	if o := e.waitState(op.ID, "done"); o.LastError != "" {
		t.Fatalf("retry %+v", o)
	}
	if st := e.routeState(ref); st != "active" {
		t.Fatalf("route %s", st)
	}
	// Submitting is refused beside an open operation and on a stale base.
	params, _ := json.Marshal(settingsParams{store.ProjectSettings{}, target})
	if _, err := r.Submit(context.Background(), "settings", ref, params); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale base: %v", err)
	}
	if _, err := r.Submit(context.Background(), "settings", ref, []byte(`{"base":{},"target":{},"x":1}`)); err == nil {
		t.Fatal("unknown member accepted")
	}
}

// A stopped project stays stopped across a restart: PostgREST is ensured
// with the stop, the route is written stopped and nothing is probed. The
// control: the same restart of a project that is not stopped probes.
func TestSettings_RestartKeepsAStoppedProjectStopped(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r := e.runner()
	e.start(r)
	if op := e.settings(r, ref, store.ProjectSettings{Stopped: true}); op.State != "done" {
		t.Fatalf("stop %+v", op)
	}
	e.ag.reset()
	id := e.restart(r, ref, defaultConfig)
	if op := e.waitState(id, "done"); op.LastError != "" {
		t.Fatalf("restart %+v", op)
	}
	if n := len(e.ag.callsOf(ref, "ProbeREST")); n != 0 {
		t.Fatalf("a stopped project was probed %d times", n)
	}
	e.ag.locked(func() {
		for _, s := range e.ag.specs {
			if s.Ref == ref && !s.Stopped {
				t.Errorf("a spec without the stop: %v", s)
			}
		}
	})
	if op := e.settings(r, ref, store.ProjectSettings{}); op.State != "done" {
		t.Fatalf("start %+v", op)
	}
	e.ag.reset()
	id = e.restart(r, ref, defaultConfig)
	if op := e.waitState(id, "done"); op.LastError != "" || len(e.ag.callsOf(ref, "ProbeREST")) == 0 {
		t.Fatalf("control restart %+v", op)
	}
}

// sleepAgent is the fake agent that reads its route file, as the agent's
// RouteState does.
type sleepAgent struct{ *fakeAgent }

func (a sleepAgent) RouteState(ref string) (s string, err error) {
	a.locked(func() { s = a.route[ref].State })
	return s, nil
}

// A sleeping project: a change stores the document and leaves it asleep —
// no container started, no route made active; a change of the route's own
// members rewrites it asleep; the stop makes it stopped; the start of a
// stopped project makes it active after the probe. The control: the same
// change of an awake project replaces its container.
func TestSettings_SleepingProjectStaysAsleep(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r := e.runner()
	r.ag = sleepAgent{e.ag}
	e.start(r)
	sleep := func() {
		e.ag.locked(func() {
			rt := e.ag.route[ref]
			rt.State = "asleep"
			e.ag.route[ref] = rt
			delete(e.ag.pgrest, ref)
		})
		e.ag.reset()
	}
	sleep()
	api := sdoc(t, `{"api":{"max_rows":4}}`)
	if op := e.settings(r, ref, api); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	if got := e.ag.methods(ref); len(got) != 0 || e.routeState(ref) != "asleep" || !reflect.DeepEqual(e.stored(ref), api) {
		t.Fatalf("asleep, API change: calls %v, route %s, stored %+v", got, e.routeState(ref), e.stored(ref))
	}
	s, err := r.SpecFor(context.Background(), ref)
	must(t, err)
	if s.API.MaxRows != 4 {
		t.Fatal("the wake's specification lacks the stored configuration")
	}
	rated := sdoc(t, `{"api":{"max_rows":4},"rate":{"rps":2,"burst":2}}`)
	if op := e.settings(r, ref, rated); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	wantSeq(t, e.ag.methods(ref), []string{"SetRoute"})
	if e.routeState(ref) != "asleep" {
		t.Fatalf("route %s", e.routeState(ref))
	}
	e.ag.reset()
	stopped := rated
	stopped.Stopped = true
	if op := e.settings(r, ref, stopped); op.State != "done" || e.routeState(ref) != "stopped" {
		t.Fatalf("stop of a sleeping project: %+v, route %s", op, e.routeState(ref))
	}
	e.ag.reset()
	if op := e.settings(r, ref, rated); op.State != "done" || e.routeState(ref) != "active" || len(e.ag.callsOf(ref, "ProbeREST")) == 0 {
		t.Fatalf("start: %+v, route %s", op, e.routeState(ref))
	}
	// The control: awake, the same kind of change replaces the container.
	e.ag.reset()
	if op := e.settings(r, ref, sdoc(t, `{"api":{"max_rows":5},"rate":{"rps":2,"burst":2}}`)); op.State != "done" ||
		len(e.ag.callsOf(ref, "EnsurePostgREST")) != 1 {
		t.Fatalf("awake: %+v %v", op, e.ag.methods(ref))
	}
}

// On a node without a pooler label the pooler step makes no call and builds
// no specification, whatever the agent offers: the agent's own method does
// nothing there (its contract, checked on the real method below, with a
// control on a labelled node, where it reaches for the registry).
func TestSettings_NoPoolerLabelNoCall(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, pa := e.poolRunner()
	r.cfg.PoolerLabel = ""
	e.start(r)
	for _, doc := range []string{`{"pooler":{"pool_size":3}}`, `{"pooler":{"pool_size":3},"stopped":true}`} {
		if op := e.settings(r, ref, sdoc(t, doc)); op.State != "done" {
			t.Fatalf("%s: %+v", doc, op)
		}
	}
	if n, _, _ := pa.counts(); n != 0 {
		t.Fatalf("the pooler step called the agent %d times on a node without a label", n)
	}
	if n := len(e.logs.records("settings: no pooler tenant on this node; step G3 does nothing")); n != 2 {
		t.Fatalf("%d notes, want one an operation", n)
	}

	ctx := context.Background()
	s := agent.Spec{Ref: ref, SubnetIndex: 0}
	plain := agent.New(e.cfg, e.p)
	for _, stopped := range []bool{false, true} {
		s.Stopped = stopped
		if err := plain.RegisterPoolerTenant(ctx, s); err != nil {
			t.Fatalf("without a label (stopped %v): %v", stopped, err)
		}
	}
	labelled := e.cfg
	labelled.PoolerLabel = "db"
	s.Stopped = false
	if err := agent.New(labelled, e.p).RegisterPoolerTenant(ctx, s); err == nil {
		t.Fatal("control: a labelled node's registration reached nothing and still answered nil")
	}
}

// A failed operation whose first step never ran is retried after a later
// operation changed the document: its first step refuses, and the column
// keeps the later document. The control is the retry in
// TestSettings_FailedStepLeavesTheColumnAtTheTarget, where the column is
// still the operation's own.
func TestSettings_RetryAfterALaterChangeIsRefused(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r := e.runner()
	params, err := json.Marshal(settingsParams{e.stored(ref), sdoc(t, `{"api":{"max_rows":9}}`)})
	must(t, err)
	e.failpoint("settings:G1")
	first, err := r.Submit(context.Background(), "settings", ref, params)
	must(t, err)
	<-e.run(r) // the worker ends before the first step
	sql(t, "update operation set state = 'failed' where id = $1", first)
	e.start(r)
	later := sdoc(t, `{"api":{"max_rows":3},"aud":["app"]}`)
	if op := e.settings(r, ref, later); op.State != "done" {
		t.Fatalf("later %+v", op)
	}
	e.ag.reset()
	must(t, e.st.RetryOperation(context.Background(), first))
	o := e.wait(first, "ended", func(op store.Operation) bool { return op.State == "done" || op.State == "failed" })
	if o.State != "failed" || !strings.Contains(o.LastError, "conflict") {
		t.Fatalf("retry %+v", o)
	}
	if got := e.stored(ref); !reflect.DeepEqual(got, later) {
		t.Fatalf("the retry wrote the column: %+v", got)
	}
	if got := e.ag.methods(ref); len(got) != 0 || e.routeState(ref) != "active" {
		t.Fatalf("the refused retry called %v, route %s", got, e.routeState(ref))
	}
}

// After a failed operation the same command again finishes what it left:
// the documents are equal, yet every part is applied. The control: once an
// operation has ended done, the same document again calls nothing.
func TestSettings_SameCommandAfterAFailureFinishesIt(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, pa := e.poolRunner()
	pa.registry[ref] = [2]int{5, 100}
	e.start(r)
	e.ag.setErr(failOn("EnsurePostgREST"))
	stop := store.ProjectSettings{Stopped: true}
	if op := e.settings(r, ref, stop); op.State != "failed" || !e.stored(ref).Stopped {
		t.Fatalf("op %+v", op)
	}
	if st := e.routeState(ref); st == "stopped" {
		t.Fatalf("control: the failed stop left the route %s", st)
	}
	e.ag.setErr(nil)
	e.ag.reset()
	if op := e.settings(r, ref, stop); op.State != "done" {
		t.Fatalf("second stop %+v", op)
	}
	if got := e.ag.methods(ref); !slices.Contains(got, "EnsurePostgREST") || e.routeState(ref) != "stopped" {
		t.Fatalf("the second stop called %v, route %s", got, e.routeState(ref))
	}
	if _, _, rms := pa.counts(); rms != 1 {
		t.Fatalf("tenant removals %d", rms)
	}
	e.ag.reset()
	regs, _, _ := pa.counts()
	if op := e.settings(r, ref, stop); op.State != "done" || len(e.ag.methods("")) != 0 {
		t.Fatalf("control: a third stop called %v", e.ag.methods(""))
	}
	if n, _, _ := pa.counts(); n != regs {
		t.Fatal("control: a third stop called the pooler step")
	}
}

// A project without a manager password has no tenant: on a labelled node the
// pooler step registers nothing for a start or a size change (it would fail
// after the REST step had drained the route), and still removes for a stop.
// The control: with the password the real agent goes on to its registry.
func TestSettings_NoManagerPasswordNoTenant(t *testing.T) {
	if hasTenant(agent.Spec{}) || !hasTenant(agent.Spec{OpsSpec: agent.OpsSpec{Stopped: true}}) {
		t.Fatal("hasTenant without a password")
	}
	withPw := agent.Spec{}
	withPw.Secrets.PoolerPassword = "x"
	if !hasTenant(withPw) {
		t.Fatal("hasTenant with a password")
	}
	e := newEnv(t)
	ref := e.active()
	r, pa := e.poolRunner() // labelled
	e.start(r)
	for _, doc := range []string{`{"pooler":{"pool_size":3}}`, `{"pooler":{"pool_size":3},"stopped":true}`, `{"pooler":{"pool_size":3}}`} {
		if op := e.settings(r, ref, sdoc(t, doc)); op.State != "done" {
			t.Fatalf("%s: %+v", doc, op)
		}
	}
	if regs, _, _ := pa.counts(); regs != 1 || !pa.regs[0].Stopped {
		t.Fatalf("pooler calls %d (%v): want the stop's removal alone", regs, pa.regs)
	}
	labelled := e.cfg
	labelled.PoolerLabel = "db"
	s := agent.Spec{Ref: ref}
	s.Secrets.PoolerPassword = "a-manager-password"
	err := agent.New(labelled, e.p).RegisterPoolerTenant(context.Background(), s)
	if err == nil || strings.Contains(err.Error(), "no manager password") {
		t.Fatalf("control: with the password the registration should reach the registry, got %v", err)
	}
}
