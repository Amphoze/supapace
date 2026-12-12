package saga

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
)

// The cluster is stopped whatever else of the fence fails.

// waitCall waits until ref has a call of method, or fails after 5s.
func (e *env) waitCall(ref, method string) {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(e.ag.callsOf(ref, method)) == 0 {
		if time.Now().After(deadline) {
			ms := e.ag.methods(ref)
			e.t.Fatalf("no %s in %d calls (last %q)", method, len(ms), ms[max(0, len(ms)-3):])
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The route can never be written (the gateway is down for good): X1 retries
// forever, and the cluster must still be stopped.
func TestFence_RouteNeverWritableStillStops(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	_, err := e.st.SetFenced(context.Background(), ref, "owners/"+ref+"/1.release")
	must(t, err)
	e.ag.setErr(func(c call) error {
		if c.Ref == ref && c.Method == "SetRoute" {
			return errBoom
		}
		return nil
	})
	e.start(e.runner())
	e.waitCall(ref, "StopCluster")
}

// Every part of X2 fails for good: the cluster is stopped anyway, every part
// is tried each time, and the shared services are made without the fenced
// project (which keeps its stored Realtime settings).
func TestFence_EveryX2PartFailsStillStops(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	sql(t, `update project set svc_admit = '{"realtime":{"mem_mb":64,"pids":32}}',
		settings = settings || '{"services":{"realtime":{"max_sockets":10}}}' where ref = $1`, ref)
	_, err := e.st.SetFenced(context.Background(), ref, "owners/"+ref+"/1.release")
	must(t, err)
	var ensures atomic.Int32
	e.ag.setErr(func(c call) error {
		switch {
		case c.Ref == ref && (c.Method == "RemovePoolerTenant" || c.Method == "StopRuntime" || c.Method == "StopPostgREST"):
			return errBoom
		case c.Method == "EnsureServices":
			ensures.Add(1)
			if strings.Contains(c.Token, ref) {
				t.Errorf("shared services made with the fenced project: %q", c.Token)
			}
			return errBoom
		}
		return nil
	})
	e.start(e.runner())
	e.waitCall(ref, "StopCluster")
	for _, m := range []string{"RemovePoolerTenant", "StopRuntime", "StopPostgREST"} {
		e.waitCall(ref, m)
	}
	if ensures.Load() == 0 {
		t.Fatal("the shared services were not made again")
	}
}

// Shared services not built on this node (ErrNotBuilt) are no failure of the
// fence: it ends done.
func TestFence_ServicesNotBuiltIsDone(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	id, err := e.st.SetFenced(context.Background(), ref, "owners/"+ref+"/1.release")
	must(t, err)
	e.ag.setErr(func(c call) error {
		if c.Method == "EnsureServices" {
			return agent.ErrNotBuilt
		}
		return nil
	})
	e.start(e.runner())
	e.waitState(id, "done")
}
