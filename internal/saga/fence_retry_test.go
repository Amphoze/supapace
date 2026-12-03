package saga

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/store"
)

// The fence operation step by step: X1 route
// draining, X2 pooler/services/PostgREST, X3 cluster stopped, each retried
// until done; the row stays fenced; nothing is deleted.

// Every step is retried past the attempts an ordinary step gets, in order:
// the route drained before anything is stopped, the cluster last.
func TestFence_EveryStepRetriedInOrder(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	id, err := e.st.SetFenced(context.Background(), ref, "owners/"+ref+"/1.release")
	must(t, err)
	var n atomic.Int32
	fails := map[string]int32{"SetRoute": maxAttempts + 1, "RemovePoolerTenant": maxAttempts + 1, "StopPostgREST": maxAttempts + 1}
	seen := map[string]*atomic.Int32{"SetRoute": {}, "RemovePoolerTenant": {}, "StopPostgREST": {}}
	e.ag.setErr(func(c call) error {
		if c.Ref != ref {
			return nil
		}
		if s, ok := seen[c.Method]; ok && s.Add(1) <= fails[c.Method] {
			n.Add(1)
			return errBoom
		}
		return nil
	})
	e.start(e.runner())
	op := e.waitState(id, "done")
	if op.Step != stepFenceStop || n.Load() < 3*(maxAttempts+1) {
		t.Fatalf("op %+v after %d failures", op, n.Load())
	}
	ms := e.ag.methods(ref)
	// The runtime stopped; the stored services are not disabled (a fence keeps them).
	if !slices.Contains(ms, "StopRuntime") || slices.Contains(ms, "DisableFunctions") || slices.Contains(ms, "DisableStorage") {
		t.Fatalf("the services' part of the fence: %q", ms)
	}
	route := slices.Index(ms, "SetRoute")
	pgr := slices.Index(ms, "StopPostgREST")
	stop := lastIndexOf(ms, "StopCluster") // X3's stop is last; a failed X1 or X2 also stops it before its retry
	if route < 0 || pgr < route || stop < pgr {
		t.Fatalf("order: %q", ms)
	}
	for _, c := range e.ag.callsOf(ref, "SetRoute") {
		if c.State != "draining" {
			t.Fatalf("the fence wrote route %q", c.State)
		}
	}
	if p := e.project(ref); p.State != "fenced" {
		t.Fatalf("state %s", p.State)
	}
}

// Nothing is deleted: the keys stay readable after the fence.
func TestFence_KeepsKeys(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	before := e.secret(ref, "pg.postgres.password")
	id, err := e.st.SetFenced(context.Background(), ref, "lost/node-a")
	must(t, err)
	e.start(e.runner())
	e.waitState(id, "done")
	if got := e.secret(ref, "pg.postgres.password"); got != before || got == "" {
		t.Fatal("the fence changed or removed a project secret")
	}
	for _, m := range e.ag.methods(ref) {
		if m == "RemoveCluster" || m == "RemoveData" || m == "DeleteRole" {
			t.Fatalf("the fence called %s", m)
		}
	}
}

// A fence raced by a running restart: while the restart holds the project
// (state restarting) the fence is refused — the periodic check retries it —
// and once the restart has ended the fence goes through and the row stays
// fenced with the cluster stopped. A restart's end can therefore never put a
// fenced row back to active.
func TestFence_RacedByRunningRestart(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r := e.runner()
	inStep, release := make(chan struct{}), make(chan struct{})
	var once, closed atomic.Bool
	free := func() {
		if closed.CompareAndSwap(false, true) {
			close(release)
		}
	}
	t.Cleanup(free)
	e.ag.setErr(func(c call) error {
		if c.Ref == ref && c.Method == "EnsurePostgREST" && once.CompareAndSwap(false, true) {
			close(inStep)
			<-release
		}
		return nil
	})
	rid := e.restart(r, ref, e.project(ref).Config)
	e.start(r)
	select {
	case <-inStep:
	case <-time.After(10 * time.Second):
		t.Fatalf("restart never reached PostgREST: %+v", e.op(rid))
	}
	_, err := e.st.SetFenced(context.Background(), ref, "owners/"+ref+"/1.release")
	free()
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("fence during a running restart: %v, want a conflict", err)
	}
	e.waitState(rid, "done")
	fid, err := e.st.SetFenced(context.Background(), ref, "owners/"+ref+"/1.release")
	must(t, err)
	e.waitState(fid, "done")
	if p := e.project(ref); p.State != "fenced" {
		t.Fatalf("state %q, want fenced", p.State)
	}
	if len(e.ag.callsOf(ref, "StopCluster")) == 0 {
		t.Fatal("cluster not stopped")
	}
}

// The fence stops the cluster even when the project's spec cannot be built
// (a secret it needs is unreadable): a project another node owns must not
// keep running because of an unrelated read. X1 builds the full spec, with
// every secret, only to write a draining route; while that fails, X2 and X3
// never run.
func TestFence_StopsWithASecretUnreadable(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	sql(t, "delete from secret where ref = $1 and name = 'pg.postgres.password'", ref)
	_, err := e.st.SetFenced(context.Background(), ref, "owners/"+ref+"/1.release")
	must(t, err)
	e.start(e.runner())
	deadline := time.Now().Add(3 * time.Second)
	for len(e.ag.callsOf(ref, "StopCluster")) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("cluster never stopped; calls %q", e.ag.methods(ref))
		}
		time.Sleep(5 * time.Millisecond)
	}
}
