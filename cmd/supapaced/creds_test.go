package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/pooler"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// settlingOp is a re-key waiting for its second termination.
func settlingOp(ref string) store.Operation {
	return store.Operation{ID: 7, Ref: ref, Kind: "rekey-login", State: "pending", Step: "L4",
		Params: json.RawMessage(`{"login":"postgres","settle_after":"2026-01-01T00:00:00Z","settle_generation":1}`)}
}

func TestWake_ASettlingRekeyIsNotBusy(t *testing.T) {
	w, f, h := wakeWorld(t)
	w.st.add(wkA, "active")
	f.setRoute(wkA, "asleep")
	ctx := context.Background()
	// Control: the re-key running owns the project.
	running := settlingOp(wkA)
	running.State = "running"
	w.st.ops[wkA] = []store.Operation{running}
	if err := h.Wake(ctx, wkA); !errors.Is(err, wakesock.ErrBusy) {
		t.Fatalf("a running re-key: %v", err)
	}
	w.st.ops[wkA] = []store.Operation{settlingOp(wkA)}
	if err := h.Wake(ctx, wkA); err != nil || w.c.count("WakePostgREST:"+wkA) != 1 {
		t.Fatalf("a settling re-key: %v, %d wakes", err, w.c.count("WakePostgREST:"+wkA))
	}
}

func TestAdopt_ASettlingRekeyDoesNotDeferAdoption(t *testing.T) {
	running := settlingOp(refN(1))
	running.State = "running"
	for _, c := range []struct {
		op      store.Operation
		ensured bool
	}{{settlingOp(refN(1)), true}, {running, false}} {
		w := newWorld(t)
		w.st.addL2(refN(1), "active")
		w.fill()
		w.st.setOps(refN(1), c.op)
		w.d.ensureActive(context.Background())
		w.d.bg.Wait()
		calls := w.c.all()
		if got := has(calls, "EnsureCluster:"+refN(1)) && has(calls, "EnsurePostgREST:"+refN(1)); got != c.ensured {
			t.Fatalf("%s: ensured %v, want %v; calls %q", c.op.State, got, c.ensured, calls)
		}
	}
}

func (s *dashStore) RequeueReadOnlyCleanup(_ context.Context, ref string) error {
	s.c.add("RequeueReadOnlyCleanup:" + ref)
	s.cmu.Lock()
	defer s.cmu.Unlock()
	if r, ok := s.recs[ref]; ok {
		r.next = s.clock
	}
	return nil
}

// TestConverge_ReadOnlyCleanup_ProgressErrorGoesBehindTheOthers: two records
// due; the first run is cut after it deleted rows: no failure is counted,
// the record is due at once, and the next round runs the other first.
func TestConverge_ReadOnlyCleanup_ProgressErrorGoesBehindTheOthers(t *testing.T) {
	x := newDashWorld(t)
	x.d.retryEvery = time.Minute
	x.d.cleanBudget, x.d.cleanRun = 150*time.Millisecond, 100*time.Millisecond
	var mu sync.Mutex
	var order []string
	x.withDrop(func(_ context.Context, s agent.Spec) error {
		mu.Lock()
		order = append(order, s.Ref)
		n := len(order)
		mu.Unlock()
		if s.Ref == refN(1) && n == 1 {
			time.Sleep(60 * time.Millisecond) // the round has no room for a second run
			return fmt.Errorf("last pass: %w", bootstrap.ErrCleanupProgress)
		}
		return nil
	})
	x.dst.owe(x.active(1))
	x.dst.advance(time.Second)
	x.dst.owe(x.active(2))
	x.dst.advance(2 * time.Minute)
	x.push.set(true)
	x.push.gen = 1
	if err := x.cleanupRound(); err != nil {
		t.Fatalf("a run that made progress is not an error of the round: %v", err)
	}
	if r, ok := x.dst.rec(refN(1)); !ok || r.failures != 0 || !r.next.Equal(x.dst.now()) {
		t.Fatalf("after progress: %+v %v", r, ok)
	}
	x.dst.advance(time.Second)
	x.d.cleanBudget = time.Second
	x.cleanupRound()
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(order[:2], []string{refN(1), refN(2)}) || len(order) != 3 || order[2] != refN(1) {
		t.Fatalf("runs %v", order)
	}
}

type unbanAgent struct {
	*fakeAgent
	err error
}

func (a unbanAgent) ClearPoolerBans(context.Context, string) error { return a.err }

// TestPoolerUnban_RefusalsComeUpUnchanged: the agent's refusal and its
// over-bound error reach the admin API as they are; without the agent's
// capability the call is a conflict.
func TestPoolerUnban_RefusalsComeUpUnchanged(t *testing.T) {
	w := newWorld(t)
	for _, want := range []error{pooler.ErrRefused, pooler.ErrTooLarge, nil} {
		w.d.ag = unbanAgent{w.ag, want}
		if err := (ops{w.d}).PoolerUnban(context.Background(), refN(1)); err != want {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	w.d.ag = w.ag
	if err := (ops{w.d}).PoolerUnban(context.Background(), refN(1)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("without the capability: %v", err)
	}
}
