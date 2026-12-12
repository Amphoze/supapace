package saga

import (
	"context"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
)

// A fenced project: its route is drained (the host answers 503), its
// PostgREST and cluster are stopped, the row stays fenced and nothing is
// deleted. A step that fails is retried, never failed: the operation ends
// done. Control: the same project before the fence is served and running.
func TestFence_StopsRouteAndCluster(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	// Control: served and running before the fence.
	e.ag.mu.Lock()
	rt, running, rest := e.ag.route[ref].State, e.ag.cluster[ref] != 0, e.ag.pgrest[ref] != 0
	e.ag.mu.Unlock()
	if rt != "active" || !running || !rest {
		t.Fatalf("before the fence: route %q, cluster %v, PostgREST %v", rt, running, rest)
	}

	ctx := context.Background()
	// Stored services and an admission: a fence keeps both.
	sql(t, `update project set svc_admit = '{"realtime":{"mem_mb":64,"pids":32}}',
		settings = settings || '{"services":{"realtime":{"max_sockets":10}}}' where ref = $1`, ref)
	setBefore, err := e.st.GetSettings(ctx, ref)
	must(t, err)
	admBefore, err := e.st.AdmittedServices(ctx, ref)
	must(t, err)
	if setBefore.Services.Realtime == nil || len(admBefore) != 1 {
		t.Fatalf("set-up: services %+v, admissions %q", setBefore.Services, admBefore)
	}
	id, err := e.st.SetFenced(ctx, ref, "owners/"+ref+"/1.release")
	must(t, err)
	// The cluster's stop fails more often than a step's attempts allow.
	var stops atomic.Int32
	e.ag.setErr(func(c call) error {
		if c.Method == "StopCluster" && stops.Add(1) <= maxAttempts+2 {
			return errBoom
		}
		return nil
	})
	e.start(e.runner())
	op := e.waitState(id, "done")
	if op.Kind != "fence" || op.Step != stepFenceStop {
		t.Fatalf("fence operation: %+v", op)
	}
	if n := stops.Load(); n <= maxAttempts+2 {
		t.Fatalf("StopCluster called %d times, want past the failures", n)
	}
	e.ag.mu.Lock()
	rt, running, rest = e.ag.route[ref].State, e.ag.cluster[ref] != 0, e.ag.pgrest[ref] != 0
	data := e.ag.dir[ref]
	e.ag.mu.Unlock()
	if rt != "draining" || running || rest {
		t.Fatalf("after the fence: route %q, cluster %v, PostgREST %v", rt, running, rest)
	}
	if !data {
		t.Fatal("the fence removed the project's directory")
	}
	setAfter, err := e.st.GetSettings(ctx, ref)
	must(t, err)
	admAfter, err := e.st.AdmittedServices(ctx, ref)
	must(t, err)
	if !reflect.DeepEqual(setAfter.Services, setBefore.Services) || !slices.Equal(admAfter, admBefore) {
		t.Fatalf("the fence changed the stored services %+v -> %+v, admissions %q -> %q",
			setBefore.Services, setAfter.Services, admBefore, admAfter)
	}
	// X2: the tenant, the runtime, the shared services without the project, PostgREST; nothing disabled.
	ms := e.ag.methods(ref)
	for _, m := range []string{"RemovePoolerTenant", "StopRuntime", "StopPostgREST", "StopCluster"} {
		if !slices.Contains(ms, m) {
			t.Fatalf("fence calls %q: no %s", ms, m)
		}
	}
	for _, m := range []string{"DisableRealtime", "DisableStorage", "DisableFunctions", "RemoveRealtimeTenant"} {
		if slices.Contains(ms, m) {
			t.Fatalf("fence calls %q: %s", ms, m)
		}
	}
	if p := e.project(ref); p.State != "fenced" {
		t.Fatalf("project state %q, want fenced", p.State)
	}
	// Again on the fenced row: the ended fence leaves nothing open.
	again, err := e.st.SetFenced(ctx, ref, "owners/"+ref+"/1.release")
	must(t, err)
	if again != 0 {
		t.Fatalf("SetFenced again: operation %d, want 0 (the fence has ended)", again)
	}
}

// A route the fence cannot write may still be served as it stands: the
// cluster is stopped before X1 is retried. Control: once the route is
// written the fence ends done.
func TestFence_RouteUnwritableStopsCluster(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	id, err := e.st.SetFenced(context.Background(), ref, "owners/"+ref+"/1.release")
	must(t, err)
	var routes atomic.Int32
	e.ag.setErr(func(c call) error {
		if c.Ref == ref && c.Method == "SetRoute" && routes.Add(1) <= 2 {
			return errBoom
		}
		return nil
	})
	e.start(e.runner())
	e.waitState(id, "done")
	ms := e.ag.methods(ref)
	route := slices.IndexFunc(e.ag.callsOf(ref, "SetRoute"), func(c call) bool { return c.State == "draining" })
	if first := slices.Index(ms, "StopCluster"); first < 0 || first > slices.Index(ms, "StopPostgREST") || route < 0 {
		t.Fatalf("a failed X1 did not stop the cluster before X2: %q", ms)
	}
}
