package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/store"
)

// The start and periodic ledger checks against objects that are not valid
// and reads that do not answer: an invalid object or an unanswered read is "unknown" and never
// fences, never serves a row the gate must hold back, never passes a mark.

// nonMember is a node whose fleet is configured but not a member (no key).
type nonMember struct{ fakeFleet }

func (nonMember) Member() bool { return false }

// epochDown is a store whose control-plane epoch cannot be read.
type epochDown struct{ *fleetFakeStore }

func (epochDown) Epoch(context.Context) (int64, error) { return 0, errors.New("store down") }

// tokenDown is a store whose recheck marks cannot be read.
type tokenDown struct{ *fleetFakeStore }

func (tokenDown) GetFleetToken(context.Context, string, int64, string) (store.FleetToken, error) {
	return store.FleetToken{}, errors.New("store down")
}

// A claimed row on a node that holds no fleet key (a store moved to another
// machine, a node initialised again) is never served: a store without
// its key serves no ledger project. Control: an unclaimed row is served.
func TestFleetAdmit_StoreWithoutItsKey(t *testing.T) {
	for name, set := range map[string]func(w *world, fs *fleetFakeStore){
		"no fleet":   func(w *world, fs *fleetFakeStore) { w.d.fleet = nil },
		"not member": func(w *world, fs *fleetFakeStore) { w.d.fleet = nonMember{fakeFleet{fs}} },
	} {
		t.Run(name, func(t *testing.T) {
			w, fs := memberWorld(t)
			fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GatePass}, nil)
			fs.add(refN(2), "active") // control: unclaimed
			set(w, fs)
			if started, served := adopt(w, refN(1)); started || served {
				t.Errorf("claimed row on a node without its key: started %v, served %v", started, served)
			}
			if started, served := adopt(w, refN(2)); !started || !served {
				t.Errorf("control, unclaimed: started %v, served %v", started, served)
			}
		})
	}
}

// Whatever the gate answers beside an error decides nothing: the error is
// local, so no row is fenced and none is adopted.
func TestFleetAdmit_ErrorBeatsAnswer(t *testing.T) {
	for _, st := range []fleet.GateState{fleet.GatePass, fleet.GateFence, fleet.GateForeign, fleet.GateWait} {
		w, fs := memberWorld(t)
		fs.claimed(refN(1), 1, fleet.GateResult{State: st, Cause: "owners/x/1.release"}, errors.New("half read"))
		fs.claimed(refN(2), 2, fleet.GateResult{State: st, Cause: "owners/x/1.release"}, errors.New("half read"))
		if started, served := adopt(w, refN(1)); started || served {
			t.Errorf("state %d with error, older epoch: started %v, served %v", st, started, served)
		}
		if started, served := adopt(w, refN(2)); started || served {
			t.Errorf("state %d with error, store's epoch: started %v, served %v", st, started, served)
		}
		if fenced, _, _ := fs.snapshot(); len(fenced) != 0 {
			t.Errorf("state %d with error fenced %q", st, fenced)
		}
		w.d.fleetRecheck(context.Background())
		if fenced, _, _ := fs.snapshot(); len(fenced) != 0 {
			t.Errorf("recheck: state %d with error fenced %q", st, fenced)
		}
	}
}

// An answer outside the four states is unknown: never a pass of an older
// row, never a fence.
func TestFleetAdmit_UnknownState(t *testing.T) {
	for _, st := range []fleet.GateState{0, 5, -1} {
		w, fs := memberWorld(t)
		fs.claimed(refN(1), 1, fleet.GateResult{State: st}, nil)
		if started, served := adopt(w, refN(1)); started || served {
			t.Errorf("state %d, older epoch: started %v, served %v", st, started, served)
		}
		fs.claimed(refN(2), 2, fleet.GateResult{State: st}, nil)
		w.d.fleetRecheck(context.Background())
		fs.tokens[tokenKey(refN(2), 1, tokenRecheck)] = true
		w.d.fleetRecheckMarked(context.Background())
		if fenced, _, _ := fs.snapshot(); len(fenced) != 0 {
			t.Errorf("state %d fenced %q", st, fenced)
		}
		if !fs.tokens[tokenKey(refN(2), 1, tokenRecheck)] {
			t.Errorf("state %d cleared a recheck mark", st)
		}
	}
}

// The store's epoch unreadable: the row's epoch cannot be compared, so a
// wait holds it back (a pass still serves; a fence still fences).
func TestFleetAdmit_EpochUnreadable(t *testing.T) {
	w, fs := memberWorld(t)
	w.d.st = epochDown{fs}
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateWait, Cause: "lost/node-a"}, nil)
	fs.claimed(refN(2), 2, fleet.GateResult{State: fleet.GatePass}, nil)
	if started, served := adopt(w, refN(1)); started || served {
		t.Errorf("wait with the epoch unreadable: started %v, served %v", started, served)
	}
	if started, served := adopt(w, refN(2)); !started || !served {
		t.Errorf("pass with the epoch unreadable: started %v, served %v", started, served)
	}
}

// A wait on the own claim at an older epoch is held back too (the first
// start of a new epoch); at the store's epoch it serves with fleet-own-claim
// and never fleet-ledger-unreadable.
func TestFleetAdmit_OwnClaimWait(t *testing.T) {
	w, fs := memberWorld(t)
	own := fleet.GateResult{State: fleet.GateWait, Cause: causeOwnClaim}
	fs.claimed(refN(1), 1, own, nil)
	fs.claimed(refN(2), 2, own, nil)
	if started, _ := adopt(w, refN(1)); started {
		t.Error("own claim not valid, older epoch: started")
	}
	if started, _ := adopt(w, refN(2)); !started {
		t.Error("own claim not valid, store's epoch: not started")
	}
	_, alerts, _ := fs.snapshot()
	if !slices.Contains(alerts, refN(2)+":"+alertOwnClaim) || slices.Contains(alerts, refN(2)+":"+alertLedgerUnread) {
		t.Errorf("alerts %q", alerts)
	}
	if fenced, _, _ := fs.snapshot(); len(fenced) != 0 {
		t.Errorf("fenced %q", fenced)
	}
}

// A foreign claim is never served, not even once the ledger answers nothing
// (repair rounds included), and its state never changes.
func TestFleetAdmit_ForeignOnRepair(t *testing.T) {
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateForeign}, nil)
	w.d.adoptOne(context.Background(), refN(1), true)
	if w.c.count("EnsureCluster:"+refN(1)) != 0 {
		t.Fatal("a repair started a foreign row")
	}
	if fs.state(refN(1)) != "active" {
		t.Fatalf("state %s", fs.state(refN(1)))
	}
}

// A node keeps serving an active row with the ledger unreadable, across a
// daemon restart in the same control-plane epoch too.
// A row created in epoch 1 on a node recovered into epoch 2 passed the gate
// at the first start of epoch 2; at a later restart in epoch 2 with the
// ledger unreadable it must still be served. The row's epoch column is the
// one it was created in and nothing raises it, so it is held back forever.
func TestFleetAdmit_SecondStartSameEpochServes(t *testing.T) {
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 1, fleet.GateResult{State: fleet.GatePass}, nil)
	if started, _ := adopt(w, refN(1)); !started {
		t.Fatal("first start of epoch 2, gate passed: not started")
	}
	// The daemon restarts in the same epoch 2; the ledger does not answer.
	before := w.c.count("EnsureCluster:" + refN(1))
	fs.answer(refN(1), fleet.GateResult{State: fleet.GateWait, Cause: "unread"}, nil)
	adopt(w, refN(1))
	if w.c.count("EnsureCluster:"+refN(1)) == before {
		t.Error("restart in the same control-plane epoch, ledger unreadable: an active row the epoch already served is not served")
	}
}

// The periodic check: only active rows, only a valid object fences; a foreign
// claim and an own claim not valid alert and change nothing.
func TestFleetRecheck_Answers(t *testing.T) {
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateForeign}, nil)
	fs.claimed(refN(2), 2, fleet.GateResult{State: fleet.GateWait, Cause: causeOwnClaim}, nil)
	fs.claimed(refN(3), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/c/1.tomb"}, nil)
	fs.setProjectState(refN(3), "deleting")
	w.d.fleetRecheck(context.Background())
	fenced, alerts, _ := fs.snapshot()
	if len(fenced) != 0 {
		t.Fatalf("fenced %q", fenced)
	}
	for _, want := range []string{refN(1) + ":" + alertForeignClaim, refN(2) + ":" + alertOwnClaim} {
		if !slices.Contains(alerts, want) {
			t.Errorf("alerts %q, want %s", alerts, want)
		}
	}
	if fs.reads[refN(3)] != 0 {
		t.Error("a deleting row was read")
	}
	for _, r := range []string{refN(1), refN(2)} {
		if fs.state(r) != "active" {
			t.Errorf("%s: state %s", r, fs.state(r))
		}
	}
}

// Marked projects: a mark is read only at the row's own owner epoch and only
// in the states a fence applies to; a mark that cannot be read is kept and
// nothing is decided; foreign and pass clear it; an unread answer of any
// cause but own-claim keeps it, round after round.
func TestFleetRecheckMarked_Edges(t *testing.T) {
	ctx := context.Background()
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/2.claim"}, nil)
	fs.tokens[tokenKey(refN(1), 2, tokenRecheck)] = true // another epoch's mark
	fs.claimed(refN(2), 2, fleet.GateResult{State: fleet.GateForeign}, nil)
	fs.tokens[tokenKey(refN(2), 1, tokenRecheck)] = true
	fs.claimed(refN(3), 2, fleet.GateResult{State: fleet.GatePass}, nil)
	fs.tokens[tokenKey(refN(3), 1, tokenRecheck)] = true
	fs.claimed(refN(4), 2, fleet.GateResult{State: fleet.GateWait}, nil) // no cause
	fs.tokens[tokenKey(refN(4), 1, tokenRecheck)] = true
	fs.claimed(refN(5), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/e/1.release"}, nil)
	fs.setProjectState(refN(5), "deleting")
	fs.tokens[tokenKey(refN(5), 1, tokenRecheck)] = true
	fs.claimed(refN(6), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/f/1.release"}, nil)
	fs.setProjectState(refN(6), "parked")
	fs.tokens[tokenKey(refN(6), 1, tokenRecheck)] = true
	fs.claimed(refN(7), 2, fleet.GateResult{}, errors.New("ledger down"))
	fs.tokens[tokenKey(refN(7), 1, tokenRecheck)] = true
	for range 3 {
		w.d.fleetRecheckMarked(ctx)
	}
	fenced, alerts, _ := fs.snapshot()
	if fs.reads[refN(1)] != 0 {
		t.Error("a mark of another epoch was read")
	}
	if fs.tokens[tokenKey(refN(2), 1, tokenRecheck)] || !slices.Contains(alerts, refN(2)+":"+alertForeignClaim) || fs.state(refN(2)) != "active" {
		t.Errorf("foreign: mark %v, alerts %q, state %s", fs.tokens[tokenKey(refN(2), 1, tokenRecheck)], alerts, fs.state(refN(2)))
	}
	if fs.tokens[tokenKey(refN(3), 1, tokenRecheck)] || fs.reads[refN(3)] != 1 {
		t.Errorf("pass: mark %v, reads %d", fs.tokens[tokenKey(refN(3), 1, tokenRecheck)], fs.reads[refN(3)])
	}
	if !fs.tokens[tokenKey(refN(4), 1, tokenRecheck)] || fs.reads[refN(4)] != 3 {
		t.Errorf("unread without a cause: mark %v, reads %d", fs.tokens[tokenKey(refN(4), 1, tokenRecheck)], fs.reads[refN(4)])
	}
	if !fs.tokens[tokenKey(refN(7), 1, tokenRecheck)] || fs.reads[refN(7)] != 3 {
		t.Errorf("read error: mark %v, reads %d", fs.tokens[tokenKey(refN(7), 1, tokenRecheck)], fs.reads[refN(7)])
	}
	if fs.reads[refN(5)] != 0 {
		t.Error("a deleting row's mark was read")
	}
	if !slices.Contains(fenced, refN(6)+":owners/f/1.release") {
		t.Errorf("a parked marked row with a valid release was not fenced: %q", fenced)
	}
	if slices.ContainsFunc(fenced, func(s string) bool { return s != refN(6)+":owners/f/1.release" }) {
		t.Errorf("fenced %q, want only %s", fenced, refN(6))
	}

	// A mark that cannot be read decides nothing and is kept.
	w2, fs2 := memberWorld(t)
	w2.d.st = tokenDown{fs2}
	fs2.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/1.release"}, nil)
	fs2.tokens[tokenKey(refN(1), 1, tokenRecheck)] = true
	w2.d.fleetRecheckMarked(ctx)
	if fs2.reads[refN(1)] != 0 || !fs2.tokens[tokenKey(refN(1), 1, tokenRecheck)] {
		t.Errorf("unreadable mark: reads %d, mark %v", fs2.reads[refN(1)], fs2.tokens[tokenKey(refN(1), 1, tokenRecheck)])
	}
}

// A fence raced by a start, by the periodic check and by the marked round of
// the same project: the gate flips from pass to a valid release mid-way; at
// the end the row is fenced, every SetFenced named the release, and nothing
// started after the fence was recorded. Run with -race, repeated.
func TestFence_RacedByStart(t *testing.T) {
	for i := range 20 {
		w, fs := memberWorld(t)
		ref := refN(1)
		fs.claimed(ref, 2, fleet.GateResult{State: fleet.GatePass}, nil)
		fs.tokens[tokenKey(ref, 1, tokenRecheck)] = true
		rel := fleet.GateResult{State: fleet.GateFence, Cause: "owners/" + ref + "/1.release"}
		var wg sync.WaitGroup
		ctx := context.Background()
		wg.Add(4)
		go func() { defer wg.Done(); adopt(w, ref) }()
		go func() { defer wg.Done(); fs.answer(ref, rel, nil) }()
		go func() { defer wg.Done(); w.d.fleetRecheck(ctx) }()
		go func() { defer wg.Done(); w.d.fleetRecheckMarked(ctx) }()
		wg.Wait()
		w.d.fleetRecheck(ctx) // the next period
		w.d.adoptOne(ctx, ref, true)
		fenced, _, _ := fs.snapshot()
		if fs.state(ref) != "fenced" || len(fenced) == 0 {
			t.Fatalf("round %d: state %s, fenced %q", i, fs.state(ref), fenced)
		}
		for _, f := range fenced {
			if f != ref+":"+rel.Cause {
				t.Fatalf("round %d: fenced with %q", i, f)
			}
		}
	}
}

// fleet_recheck: honoured on a development node only, within its bounds;
// anything unparsable or not positive is the hour.
func TestFleetRecheckEvery_Values(t *testing.T) {
	w := newWorld(t)
	must(t, os.WriteFile(filepath.Join(filepath.Dir(w.d.p.NodeJSON()), "dev-mode"), nil, 0o600))
	for v, want := range map[string]time.Duration{
		"": time.Hour, "0s": time.Hour, "-1s": time.Hour, "hourly": time.Hour,
		"1s": time.Second, "90m": 90 * time.Minute, "24h": 24 * time.Hour,
	} {
		w.d.cfg.FleetRecheck = v
		if got := w.d.fleetRecheckEvery(); got != want {
			t.Errorf("dev node, %q: %v, want %v", v, got, want)
		}
	}
}

// The loop: marked projects at every round, the full check only once the
// period has passed; it ends with its context.
func TestFleetCheckLoop_Rounds(t *testing.T) {
	w, fs := memberWorld(t)
	w.d.retryEvery = 2 * time.Millisecond
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateWait, Cause: "owners/a/1.release"}, nil)
	fs.tokens[tokenKey(refN(1), 1, tokenRecheck)] = true
	fs.claimed(refN(2), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/b/2.claim"}, nil) // unmarked
	fs.claimed(refN(3), 2, fleet.GateResult{State: fleet.GatePass}, nil)                             // unmarked, stays active
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.d.fleetCheckLoop(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		fs.fmu.Lock()
		n := fs.reads[refN(1)]
		fs.fmu.Unlock()
		if n >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("marked project read %d times", n)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not end with its context")
	}
	fs.fmu.Lock()
	defer fs.fmu.Unlock()
	// The full check runs at the first round, then not again before its period.
	if fs.reads[refN(2)] != 1 || fs.reads[refN(3)] != 1 || len(fs.fenced) != 1 {
		t.Fatalf("the full check: reads %d and %d, fenced %q; want once, at the first round", fs.reads[refN(2)], fs.reads[refN(3)], fs.fenced)
	}
}

// A store that cannot record a fence: a claimed row is not served (control:
// unclaimed is). The unread alert is cleared once the gate passes. A row of
// epoch 0 with the store's epoch unreadable is held back too.
func TestFleetAdmit_StoreAndAlertEdges(t *testing.T) {
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GatePass}, nil)
	fs.add(refN(2), "active")
	w.d.st = w.st // the plain fake: no fleet calls
	if started, _ := adopt(w, refN(1)); started {
		t.Error("a claimed row was served by a store that cannot record a fence")
	}
	if started, _ := adopt(w, refN(2)); !started {
		t.Error("control, unclaimed: not served")
	}

	w2, fs2 := memberWorld(t)
	fs2.claimed(refN(1), 2, fleet.GateResult{}, errors.New("ledger down"))
	adopt(w2, refN(1))
	fs2.answer(refN(1), fleet.GateResult{State: fleet.GatePass}, nil)
	adopt(w2, refN(1))
	if _, _, cleared := fs2.snapshot(); !slices.Contains(cleared, refN(1)+":"+alertLedgerUnread) {
		t.Errorf("a pass did not clear %s: %q", alertLedgerUnread, cleared)
	}

	w3, fs3 := memberWorld(t)
	w3.d.st = epochDown{fs3}
	fs3.claimed(refN(1), 0, fleet.GateResult{State: fleet.GateWait, Cause: "lost/node-a"}, nil)
	if started, _ := adopt(w3, refN(1)); started {
		t.Error("row of epoch 0, store's epoch unreadable, gate waiting: served")
	}
}

// A node that is not a member reads no gate: its answers carry no authority.
func TestFleetChecks_NonMemberReadsNothing(t *testing.T) {
	w, fs := memberWorld(t)
	w.d.fleet = nonMember{fakeFleet{fs}}
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/1.release"}, nil)
	fs.tokens[tokenKey(refN(1), 1, tokenRecheck)] = true
	w.d.fleetRecheck(context.Background())
	w.d.fleetRecheckMarked(context.Background())
	if fs.reads[refN(1)] != 0 {
		t.Fatalf("a non-member read the gate %d times", fs.reads[refN(1)])
	}
}
