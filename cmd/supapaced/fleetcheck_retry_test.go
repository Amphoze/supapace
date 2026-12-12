package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/store"
)

// The fence's retries, a node without its identity, alerts cleared on a
// pass, the admitted-epoch mark.

// hangFleet's gate answers nothing until its context ends, as a ledger read
// that hangs (or queues behind the other projects' reads) does.
type hangFleet struct{ fakeFleet }

func (h hangFleet) Gate(ctx context.Context, ref string, epoch uint64) (fleet.GateResult, error) {
	h.s.fmu.Lock()
	h.s.reads[ref]++
	h.s.fmu.Unlock()
	<-ctx.Done()
	return fleet.GateResult{}, ctx.Err()
}

// A ledger that hangs is an unanswered ledger, not a local failure:
// the gate's own time limit (gateMax) ending the read must serve an active
// row of the store's epoch with the unread alert, as a ledger that refused
// at once does. The engine's Judge answers the context's error when its
// context ends, so the daemon sees an error here. Slow: gateMax.
func TestFleetAdmit_HangingLedgerIsUnread(t *testing.T) {
	if testing.Short() {
		t.Skip("waits gateMax")
	}
	w, fs := memberWorld(t)
	w.d.fleet = hangFleet{fakeFleet{fs}}
	w.d.budget = 2 * gateMax // the production budget (180s) is past gateMax too
	fs.claimed(refN(1), 2, fleet.GateResult{}, nil)
	started, _ := adopt(w, refN(1))
	fenced, alerts, _ := fs.snapshot()
	if len(fenced) != 0 {
		t.Fatalf("a hanging ledger fenced %q", fenced)
	}
	if !started || !slices.Contains(alerts, refN(1)+":"+alertLedgerUnread) {
		t.Errorf("ledger hanging past gateMax: started %v, alerts %q; want served with %s", started, alerts, alertLedgerUnread)
	}
}

// A fence the store refused stays on the retry list while nothing is
// decided: a gate error or an unanswered ledger at the retry must not drop
// it (else the project is read again only at the next period, an hour).
func TestFleetRetry_UndecidedKeepsRefused(t *testing.T) {
	ctx := context.Background()
	for name, ans := range map[string]struct {
		g   fleet.GateResult
		err error
	}{
		"gate error": {err: errors.New("store down")},
		"unread":     {g: fleet.GateResult{State: fleet.GateWait, Cause: "unread"}},
	} {
		t.Run(name, func(t *testing.T) {
			w, fs := memberWorld(t)
			fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/2.claim"}, nil)
			fs.refuse[refN(1)] = 1
			refused := w.d.fleetRecheck(ctx)
			fs.answer(refN(1), ans.g, ans.err)
			if still := w.d.fleetRetryFences(ctx, refused); !slices.Contains(still, refN(1)) {
				t.Errorf("%s at the retry dropped the refused fence: still %q", name, still)
			}
			if fs.state(refN(1)) != "active" {
				t.Errorf("state %s", fs.state(refN(1)))
			}
		})
	}
}

// A refused fence is kept while the store refuses, through several rounds,
// and fenced (route drained) once it accepts; a refused ref whose row left
// (deleting) is dropped without a read.
func TestFleetRetry_RefusedRounds(t *testing.T) {
	ctx := context.Background()
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/2.claim"}, nil)
	fs.claimed(refN(2), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/b/2.claim"}, nil)
	fs.refuse[refN(1)], fs.refuse[refN(2)] = 4, 1
	refused := w.d.fleetRecheck(ctx)
	fs.setProjectState(refN(2), "deleting")
	reads2 := fs.reads[refN(2)]
	for range 3 {
		refused = w.d.fleetRetryFences(ctx, refused)
		if !slices.Equal(refused, []string{refN(1)}) {
			t.Fatalf("still %q, want only %s", refused, refN(1))
		}
	}
	if fs.reads[refN(2)] != reads2 {
		t.Error("a deleting row was read by the retry")
	}
	if refused = w.d.fleetRetryFences(ctx, refused); len(refused) != 0 || fs.state(refN(1)) != "fenced" || w.ag.route(refN(1)) != "draining" {
		t.Fatalf("store accepts: still %q, state %s, route %q", refused, fs.state(refN(1)), w.ag.route(refN(1)))
	}
	// The membership unreadable: nothing decided, the list is kept as it is.
	fs.claimed(refN(3), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/c/2.claim"}, nil)
	must(t, os.Remove(w.d.p.FleetSealed()))
	if still := w.d.fleetRetryFences(ctx, []string{refN(3)}); !slices.Equal(still, []string{refN(3)}) || fs.reads[refN(3)] != 0 {
		t.Fatalf("no key: still %q, reads %d", still, fs.reads[refN(3)])
	}
}

// requeueFence: only the newest fence operation counts, only when it failed,
// only with nothing open, only on a valid fence answer now.
func TestRequeueFence_Edges(t *testing.T) {
	ctx := context.Background()
	fence := fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/2.claim"}
	for _, c := range []struct {
		name  string
		ops   []store.Operation
		g     fleet.GateResult
		err   error
		retry []int64
	}{
		{"newest done, older failed", []store.Operation{{ID: 2, Kind: "fence", State: "failed"}, {ID: 7, Kind: "fence", State: "done"}}, fence, nil, nil},
		{"newest failed, listed first", []store.Operation{{ID: 9, Kind: "fence", State: "failed"}, {ID: 4, Kind: "fence", State: "done"}}, fence, nil, []int64{9}},
		{"aborting open", []store.Operation{{ID: 2, Kind: "fence", State: "failed"}, {ID: 3, Kind: "restart", State: "aborting"}}, fence, nil, nil},
		{"waiting_job open", []store.Operation{{ID: 2, Kind: "fence", State: "failed"}, {ID: 3, Kind: "backup", State: "waiting_job"}}, fence, nil, nil},
		{"gate error", []store.Operation{{ID: 2, Kind: "fence", State: "failed"}}, fleet.GateResult{State: fleet.GateFence}, errors.New("local"), []int64{2}},
		{"gate unread", []store.Operation{{ID: 2, Kind: "fence", State: "failed"}}, fleet.GateResult{State: fleet.GateWait, Cause: "unread"}, nil, []int64{2}},
		{"gate foreign", []store.Operation{{ID: 2, Kind: "fence", State: "failed"}}, fleet.GateResult{State: fleet.GateForeign}, nil, []int64{2}},
		{"no fence op", []store.Operation{{ID: 2, Kind: "restart", State: "failed"}}, fence, nil, nil},
		{"aborted fence", []store.Operation{{ID: 2, Kind: "fence", State: "aborted"}}, fence, nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, fs := memberWorld(t)
			fs.claimed(refN(1), 2, c.g, c.err)
			fs.setProjectState(refN(1), "fenced")
			for i := range c.ops {
				c.ops[i].Ref = refN(1)
			}
			fs.mu.Lock()
			fs.ops[refN(1)] = c.ops
			fs.mu.Unlock()
			w.d.fleetRetryFences(ctx, nil)
			if !slices.Equal(fs.retried, c.retry) {
				t.Errorf("retried %v, want %v", fs.retried, c.retry)
			}
		})
	}
}

// admittedRec records every SetAdmittedEpoch and can fail AdmittedEpoch.
type admittedRec struct {
	*fleetFakeStore
	mu      sync.Mutex
	sets    []int64
	readErr error
}

func (a *admittedRec) SetAdmittedEpoch(ctx context.Context, ref string, epoch int64) error {
	a.mu.Lock()
	a.sets = append(a.sets, epoch)
	a.mu.Unlock()
	return a.fleetFakeStore.SetAdmittedEpoch(ctx, ref, epoch)
}
func (a *admittedRec) AdmittedEpoch(ctx context.Context, ref string) (int64, error) {
	if a.readErr != nil {
		at, _ := a.fleetFakeStore.AdmittedEpoch(ctx, ref)
		return at, a.readErr // an answer beside the error must not count
	}
	return a.fleetFakeStore.AdmittedEpoch(ctx, ref)
}

// The admitted-epoch marker: set only after a pass, at the store's epoch
// (not the row's); a wait that serves a row of the store's epoch sets
// nothing; a row of an older epoch with no marker, or a marker of another
// epoch, or a marker that cannot be read, waits; a marker set by the
// periodic check's pass serves across a restart on an unread ledger.
func TestAdmittedMarker(t *testing.T) {
	ctx := context.Background()
	unread := fleet.GateResult{State: fleet.GateWait, Cause: "unread"}
	pass := fleet.GateResult{State: fleet.GatePass}
	w, fs := memberWorld(t)
	rec := &admittedRec{fleetFakeStore: fs}
	w.d.st = rec

	fs.claimed(refN(1), 2, unread, nil) // the store's epoch: served, no marker
	if started, _ := adopt(w, refN(1)); !started || len(rec.sets) != 0 {
		t.Fatalf("wait-served: started %v, marker writes %v", started, rec.sets)
	}
	fs.claimed(refN(2), 1, unread, nil) // older, no marker: waits
	if started, _ := adopt(w, refN(2)); started {
		t.Fatal("older row with no marker served on an unread ledger")
	}
	fs.admitted[refN(2)] = 1 // a marker of another epoch: waits
	if started, _ := adopt(w, refN(2)); started {
		t.Fatal("older row marked in an earlier epoch served on an unread ledger")
	}
	fs.admitted[refN(2)] = 3 // a marker ahead of the store: waits
	if started, _ := adopt(w, refN(2)); started {
		t.Fatal("a marker of a later epoch served the row")
	}
	fs.admitted[refN(2)] = 0
	// The periodic check passes it: the marker is the store's epoch (2), not the row's (1).
	fs.answer(refN(2), pass, nil)
	w.d.fleetRecheck(ctx)
	if !slices.Equal(rec.sets, []int64{2}) || fs.admitted[refN(2)] != 2 {
		t.Fatalf("marker writes %v, marker %d; want [2]", rec.sets, fs.admitted[refN(2)])
	}
	// The daemon restarts in epoch 2, ledger unread: served.
	fs.answer(refN(2), unread, nil)
	if started, _ := adopt(w, refN(2)); !started {
		t.Fatal("row admitted in this epoch not served across the restart")
	}
	// The marker cannot be read: held back.
	rec.readErr = errors.New("store down")
	before := w.c.count("EnsureCluster:" + refN(2))
	if adopt(w, refN(2)); w.c.count("EnsureCluster:"+refN(2)) != before {
		t.Fatal("an unreadable marker served an older row")
	}
	rec.readErr = nil
	// Fence, foreign and an error set no marker.
	n := len(rec.sets)
	for _, c := range []struct {
		g   fleet.GateResult
		err error
	}{{fleet.GateResult{State: fleet.GateForeign}, nil}, {pass, errors.New("local")}, {fleet.GateResult{State: fleet.GateWait, Cause: causeOwnClaim}, nil}} {
		fs.claimed(refN(3), 1, c.g, c.err)
		adopt(w, refN(3))
		w.d.fleetRecheck(ctx)
	}
	if len(rec.sets) != n {
		t.Fatalf("a non-pass wrote the marker: %v", rec.sets[n:])
	}
	// The store's epoch unreadable at a pass: no marker written.
	w2, fs2 := memberWorld(t)
	rec2 := &admittedRec{fleetFakeStore: fs2}
	w2.d.st = &epochDownAdm{rec2}
	fs2.claimed(refN(1), 2, pass, nil)
	adopt(w2, refN(1))
	if len(rec2.sets) != 0 {
		t.Fatalf("marker written with the epoch unreadable: %v", rec2.sets)
	}
}

type epochDownAdm struct{ *admittedRec }

func (epochDownAdm) Epoch(context.Context) (int64, error) { return 0, errors.New("store down") }

// Alerts are cleared on a pass only: a wait, a fence, a foreign answer and
// an error clear nothing; a pass in the marked round clears too.
func TestAlertsClearedOnPassOnly(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		g   fleet.GateResult
		err error
	}{
		{fleet.GateResult{State: fleet.GateWait, Cause: "unread"}, nil},
		{fleet.GateResult{State: fleet.GateWait, Cause: causeOwnClaim}, nil},
		{fleet.GateResult{State: fleet.GateForeign}, nil},
		{fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/2.claim"}, nil},
		{fleet.GateResult{State: fleet.GatePass}, errors.New("local")},
	} {
		w, fs := memberWorld(t)
		fs.claimed(refN(1), 2, c.g, c.err)
		adopt(w, refN(1))
		w.d.fleetRecheck(ctx)
		if _, _, cleared := fs.snapshot(); len(cleared) != 0 {
			t.Errorf("answer %+v (err %v) cleared %q", c.g, c.err, cleared)
		}
	}
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GatePass}, nil)
	fs.tokens[tokenKey(refN(1), 1, tokenRecheck)] = true
	w.d.fleetRecheckMarked(ctx)
	if _, _, cleared := fs.snapshot(); !slices.Contains(cleared, refN(1)+":"+alertLedgerUnread) {
		t.Errorf("a pass in the marked round cleared %q", cleared)
	}
}

// A sealed key that is a symlink or a directory holds a claimed row
// back without a gate read, on start and in the periodic check.
func TestFleetAdmit_SealedNotAFile(t *testing.T) {
	for name, set := range map[string]func(p string){
		"directory": func(p string) { must(t, os.Remove(p)); must(t, os.Mkdir(p, 0o700)) },
		"symlink": func(p string) {
			tgt := filepath.Join(t.TempDir(), "k")
			must(t, os.WriteFile(tgt, []byte("sealed"), 0o600))
			must(t, os.Remove(p))
			must(t, os.Symlink(tgt, p))
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, fs := memberWorld(t)
			fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GatePass}, nil)
			set(w.d.p.FleetSealed())
			if started, _ := adopt(w, refN(1)); started || fs.reads[refN(1)] != 0 {
				t.Fatalf("started %v, reads %d", started, fs.reads[refN(1)])
			}
			w.d.fleetRecheck(context.Background())
			if fs.reads[refN(1)] != 0 {
				t.Fatal("periodic check read the gate without a key")
			}
		})
	}
}

// vanishFleet's gate removes the sealed key during the read and fails: the
// node's identity went away under the gate.
type vanishFleet struct{ fakeFleet }

func (v vanishFleet) Gate(ctx context.Context, ref string, epoch uint64) (fleet.GateResult, error) {
	v.s.fmu.Lock()
	v.s.reads[ref]++
	v.s.fmu.Unlock()
	os.Remove(sealedOf[v.s])
	return fleet.GateResult{}, fmt.Errorf("%w: the node's fleet key", fleet.ErrNoIdentity)
}

var sealedOf = map[*fleetFakeStore]string{}

// A gate error while the identity goes away raises fleet-node-key on the
// project, at start and in the periodic check; an error with the identity
// in place raises none. Neither serves nor fences.
func TestGateErrorIdentityGoneAlerts(t *testing.T) {
	for _, path := range []string{"start", "periodic"} {
		w, fs := memberWorld(t)
		sealedOf[fs] = w.d.p.FleetSealed()
		w.d.fleet = vanishFleet{fakeFleet{fs}}
		fs.claimed(refN(1), 2, fleet.GateResult{}, nil)
		if path == "start" {
			if started, _ := adopt(w, refN(1)); started {
				t.Fatal("served")
			}
		} else {
			w.d.fleetRecheck(context.Background())
		}
		fenced, alerts, _ := fs.snapshot()
		if len(fenced) != 0 || !slices.Contains(alerts, refN(1)+":"+alertNodeKey) {
			t.Errorf("%s: fenced %q, alerts %q; want %s", path, fenced, alerts, alertNodeKey)
		}
		// Control: the identity stays; a plain error raises nothing.
		w2, fs2 := memberWorld(t)
		fs2.claimed(refN(1), 2, fleet.GateResult{}, errors.New("store down"))
		adopt(w2, refN(1))
		w2.d.fleetRecheck(context.Background())
		if _, alerts, _ := fs2.snapshot(); slices.Contains(alerts, refN(1)+":"+alertNodeKey) {
			t.Errorf("%s control: alerts %q", path, alerts)
		}
	}
}

// A context ended during the retry keeps every refused ref for the next
// round.
func TestFleetRetry_CancelledKeepsAll(t *testing.T) {
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/2.claim"}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if still := w.d.fleetRetryFences(ctx, []string{refN(1), refN(2)}); len(still) != 2 {
		t.Fatalf("cancelled: still %q, want both", still)
	}
}

// A marked project whose fence the store refuses keeps its mark, and is
// fenced and cleared at a later round.
func TestMarkedRefusedFenceKeepsMark(t *testing.T) {
	ctx := context.Background()
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/1.release"}, nil)
	fs.tokens[tokenKey(refN(1), 1, tokenRecheck)] = true
	fs.refuse[refN(1)] = 1
	w.d.fleetRecheckMarked(ctx)
	if !fs.tokens[tokenKey(refN(1), 1, tokenRecheck)] || fs.state(refN(1)) != "active" {
		t.Fatalf("refused: mark %v, state %s", fs.tokens[tokenKey(refN(1), 1, tokenRecheck)], fs.state(refN(1)))
	}
	w.d.fleetRecheckMarked(ctx)
	if fs.tokens[tokenKey(refN(1), 1, tokenRecheck)] || fs.state(refN(1)) != "fenced" {
		t.Fatalf("accepted: mark %v, state %s", fs.tokens[tokenKey(refN(1), 1, tokenRecheck)], fs.state(refN(1)))
	}
}

// The loop carries a fence refused at its full check into the next rounds'
// retry, well before the next period.
func TestFleetCheckLoop_RetriesRefusedFence(t *testing.T) {
	w, fs := memberWorld(t)
	w.d.retryEvery = 2 * time.Millisecond
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/2.claim"}, nil)
	fs.refuse[refN(1)] = 2
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.d.fleetCheckLoop(ctx) }()
	deadline := time.Now().Add(3 * time.Second)
	for fs.state(refN(1)) != "fenced" && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	<-done
	if got := fs.state(refN(1)); got != "fenced" {
		t.Fatalf("refused fence not retried by the loop: %s", got)
	}
}
