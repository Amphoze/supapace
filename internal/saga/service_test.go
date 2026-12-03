package saga

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/routes"
)

// The service calls of the fake: recorded, each succeeding unless the
// fake's error function fails it. live is called as the agent's would, and
// the projects it returns are recorded.
func (f *fakeAgent) EnsureServices(ctx context.Context, live func(context.Context) ([]agent.Spec, error)) error {
	specs, err := live(ctx)
	if err != nil {
		return err
	}
	var refs []string
	for _, s := range specs {
		if s.SvcSpec != (agent.SvcSpec{}) {
			refs = append(refs, s.Ref)
		}
	}
	if err := f.enter(ctx, call{Method: "EnsureServices", Token: strings.Join(refs, ",")}, nil); err != nil {
		return err
	}
	return nil
}

func (f *fakeAgent) svc(ctx context.Context, method string, s agent.Spec) error {
	return f.enter(ctx, sc(method, s), &s)
}

func (f *fakeAgent) EnableStorage(ctx context.Context, s agent.Spec) error {
	return f.svc(ctx, "EnableStorage", s)
}
func (f *fakeAgent) DisableStorage(ctx context.Context, s agent.Spec) error {
	return f.svc(ctx, "DisableStorage", s)
}
func (f *fakeAgent) EnableRealtime(ctx context.Context, s agent.Spec) error {
	c := sc("EnableRealtime", s)
	if s.Realtime != nil {
		c.Token, c.TakeBack = s.Realtime.AnonToken, s.Realtime.TakeBack
	}
	return f.enter(ctx, c, &s)
}
func (f *fakeAgent) DisableRealtime(ctx context.Context, s agent.Spec) error {
	return f.svc(ctx, "DisableRealtime", s)
}
func (f *fakeAgent) RegisterRealtime(ctx context.Context, s agent.Spec) error {
	return f.svc(ctx, "RegisterRealtime", s)
}
func (f *fakeAgent) RemoveRealtimeTenant(ctx context.Context, ref string) error {
	return f.enter(ctx, call{Method: "RemoveRealtimeTenant", Ref: ref}, nil)
}

// RealtimeMissing answers every ref as missing unless f.rtPresent lists it,
// and f.rtAlso besides, asked or not; f.rtAsked keeps what it was asked.
func (f *fakeAgent) RealtimeMissing(_ context.Context, refs []string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rtAsked = append(f.rtAsked, refs...)
	return append(slices.DeleteFunc(slices.Clone(refs), func(r string) bool { return f.rtPresent[r] }), f.rtAlso...), nil
}
func (f *fakeAgent) EnableFunctions(ctx context.Context, s agent.Spec) error {
	return f.svc(ctx, "EnableFunctions", s)
}
func (f *fakeAgent) DisableFunctions(ctx context.Context, s agent.Spec) error {
	return f.svc(ctx, "DisableFunctions", s)
}

func (f *fakeAgent) ProbeService(ctx context.Context, ref, service, anonToken string) error {
	return f.enter(ctx, call{Method: "ProbeService", Ref: ref, State: service}, nil)
}

func (f *fakeAgent) ServiceImage(ctx context.Context, service string) error {
	return f.enter(ctx, call{Method: "ServiceImage", State: service}, nil)
}

// ReplaceRoute, as the agent's: only over an entry that is there, not
// draining and in r's state.
func (f *fakeAgent) ReplaceRoute(ctx context.Context, ref string, r routes.Project) (int64, bool, error) {
	if err := f.enter(ctx, call{Method: "ReplaceRoute", Ref: ref, State: r.State}, nil); err != nil {
		return 0, false, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if cur, ok := f.route[ref]; !ok || cur.State == "draining" || cur.State != r.State {
		return 0, false, nil
	}
	f.routeGen++
	f.route[ref] = r
	f.effects["replace "+ref]++
	return f.routeGen, true, nil
}

// A route writer outside an operation writes only under the project's
// lock, with no operation open, over an entry that is there and not
// draining: an open operation, a lock held elsewhere, a draining entry and
// a removed one each leave the route as it is. Control: the same call on
// the same project, with none of these, writes the entry.
func TestRouteWriters_NeverUndoADrainOrARemoval(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.active()
	r := e.runner()
	replaced := func() int {
		e.ag.mu.Lock()
		defer e.ag.mu.Unlock()
		return e.ag.effects["replace "+ref]
	}

	// Control: active entry, no operation, lock free.
	if ok, err := r.RewriteRoute(ctx, ref); !ok || err != nil || replaced() != 1 {
		t.Fatalf("control: written %v, %v, %d writes", ok, err, replaced())
	}

	// The lock held elsewhere (an operation's step): busy, nothing read.
	unlock, err := e.st.LockRef(ctx, ref)
	must(t, err)
	if ok, err := r.RewriteRoute(ctx, ref); ok || err != nil {
		t.Errorf("lock held: written %v, %v", ok, err)
	}
	unlock()

	// A draining entry, then a removed one.
	e.ag.mu.Lock()
	p := e.ag.route[ref]
	p.State = "draining"
	e.ag.route[ref] = p
	e.ag.mu.Unlock()
	if ok, err := r.RewriteRoute(ctx, ref); ok || err != nil || e.ag.route[ref].State != "draining" {
		t.Errorf("draining entry: written %v, %v, state %q", ok, err, e.ag.route[ref].State)
	}
	e.ag.mu.Lock()
	delete(e.ag.route, ref)
	e.ag.mu.Unlock()
	if ok, err := r.RewriteRoute(ctx, ref); ok || err != nil {
		t.Errorf("removed entry: written %v, %v", ok, err)
	}
	e.ag.mu.Lock()
	_, back := e.ag.route[ref]
	e.ag.mu.Unlock()
	if back || replaced() != 1 {
		t.Errorf("a route was written back: present %v, %d writes", back, replaced())
	}

	// The entry back, the project not active (left restarting by a failed
	// restart): nothing written.
	e.ag.mu.Lock()
	p.State = "active"
	e.ag.route[ref] = p
	e.ag.mu.Unlock()
	sql(t, "update project set state = 'restarting' where ref = $1", ref)
	if ok, err := r.RewriteRoute(ctx, ref); ok || err != nil || replaced() != 1 {
		t.Errorf("project not active: written %v, %v, %d writes", ok, err, replaced())
	}
	sql(t, "update project set state = 'active' where ref = $1", ref)

	// Control on the same path again: the write happens.
	if ok, err := r.RewriteRoute(ctx, ref); !ok || err != nil || replaced() != 2 {
		t.Errorf("control after: written %v, %v, %d writes", ok, err, replaced())
	}

	// An open operation (a restart queued, not yet taken).
	e.restart(r, ref, defaultConfig)
	if ok, err := r.RewriteRoute(ctx, ref); ok || err != nil || replaced() != 2 {
		t.Errorf("open operation: written %v, %v, %d writes", ok, err, replaced())
	}
}

// RouteState, as the agent's: the entry's state, "" when there is none.
func (f *fakeAgent) RouteState(ref string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.route[ref].State, nil
}
