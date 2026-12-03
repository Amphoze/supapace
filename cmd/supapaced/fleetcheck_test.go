package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/store"
)

// fleetFakeStore is the fake store with the fleet's calls of the checks.
type fleetFakeStore struct {
	*fakeStore
	fmu      sync.Mutex
	epoch    int64
	fenced   []string        // ref:cause of every SetFenced
	alerts   []string        // ref:code of every RaiseAlert
	cleared  []string        // ref:code of every ClearAlert
	tokens   map[string]bool // ref:epoch:kind
	reads    map[string]int  // gate reads by ref
	gates    map[string]func() (fleet.GateResult, error)
	refuse   map[string]int   // ref → SetFenced calls still refused
	admitted map[string]int64 // ref → the epoch it last passed the gate in (the store's marker)
	retried  []int64          // every RetryOperation
	lost     atomic.Bool      // the node stores its own valid loss declaration
	p        nodecfg.Paths    // the node's files, which the fake engine's identity is read from
}

func (s *fleetFakeStore) AdmittedEpoch(_ context.Context, ref string) (int64, error) {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	return s.admitted[ref], nil
}
func (s *fleetFakeStore) SetAdmittedEpoch(_ context.Context, ref string, epoch int64) error {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	s.admitted[ref] = max(s.admitted[ref], epoch)
	return nil
}
func (s *fleetFakeStore) RetryOperation(_ context.Context, id int64) error {
	s.fmu.Lock()
	s.retried = append(s.retried, id)
	s.fmu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	for ref, ops := range s.ops {
		for i := range ops {
			if ops[i].ID == id {
				ops[i].State = "pending"
				s.ops[ref] = ops
			}
		}
	}
	return nil
}

func (s *fleetFakeStore) Epoch(context.Context) (int64, error) { return s.epoch, nil }
func (s *fleetFakeStore) SetFenced(_ context.Context, ref, cause string) (int64, error) {
	s.fmu.Lock()
	if s.refuse[ref] > 0 {
		s.refuse[ref]--
		s.fmu.Unlock()
		return 0, store.ErrConflict
	}
	s.fenced = append(s.fenced, ref+":"+cause)
	s.fmu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.projects[ref]
	if p.State != "active" && p.State != "fenced" {
		return 0, store.ErrConflict
	}
	p.State = "fenced"
	s.projects[ref] = p
	return 9, nil
}
func (s *fleetFakeStore) RaiseAlert(_ context.Context, ref, code, _ string, _ map[string]int64) error {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	s.alerts = append(s.alerts, ref+":"+code)
	return nil
}
func (s *fleetFakeStore) ClearAlert(_ context.Context, ref, code string) error {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	s.cleared = append(s.cleared, ref+":"+code)
	return nil
}
func tokenKey(ref string, epoch int64, kind string) string {
	return fmt.Sprintf("%s:%d:%s", ref, epoch, kind)
}
func (s *fleetFakeStore) GetFleetToken(_ context.Context, ref string, epoch int64, kind string) (store.FleetToken, error) {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	if !s.tokens[tokenKey(ref, epoch, kind)] {
		return store.FleetToken{}, store.ErrNotFound
	}
	return store.FleetToken{Ref: ref, Epoch: epoch, Kind: kind, Body: []byte{1}}, nil
}
func (s *fleetFakeStore) DeleteFleetToken(_ context.Context, ref string, epoch int64, kind string) error {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	delete(s.tokens, tokenKey(ref, epoch, kind))
	return nil
}
func (s *fleetFakeStore) snapshot() (fenced, alerts, cleared []string) {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	return slices.Clone(s.fenced), slices.Clone(s.alerts), slices.Clone(s.cleared)
}

// fakeFleet is a member node whose gate answers from the store fake's table.
type fakeFleet struct{ s *fleetFakeStore }

// identity is the engine's own check before any read, as far as these tests
// take the node's files apart: a membership file that does not parse, or a
// sealed key that is not a regular, non-empty file, is fleet.ErrNoIdentity.
func (f fakeFleet) identity() error {
	if _, _, err := offsite.LoadFleetMember(f.s.p); err != nil {
		return fmt.Errorf("%w: %v", fleet.ErrNoIdentity, err)
	}
	if fi, err := os.Lstat(f.s.p.FleetSealed()); err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return fmt.Errorf("%w: %s", fleet.ErrNoIdentity, f.s.p.FleetSealed())
	}
	return nil
}

func (f fakeFleet) Member() bool                       { return true }
func (f fakeFleet) Lost(context.Context) (bool, error) { return f.s.lost.Load(), nil }
func (f fakeFleet) Self() string                       { return "node-a" }
func (f fakeFleet) Sign(context.Context, fleet.Object) ([]byte, error) {
	return nil, errors.New("not in these tests")
}
func (f fakeFleet) Judge(context.Context, ...string) (map[string]fleet.Verdict, error) {
	return nil, errors.New("not in these tests")
}
func (f fakeFleet) Gate(_ context.Context, ref string, epoch uint64) (fleet.GateResult, error) {
	if err := f.identity(); err != nil {
		return fleet.GateResult{}, err
	}
	f.s.fmu.Lock()
	f.s.reads[ref]++
	g := f.s.gates[ref]
	f.s.fmu.Unlock()
	if g == nil {
		return fleet.GateResult{}, errors.New("no answer")
	}
	return g()
}

// memberWorld is a world whose daemon is a fleet member, with its store's
// epoch at 2 and each project claimed at epoch 1.
func memberWorld(t *testing.T) (*world, *fleetFakeStore) {
	w := newWorld(t)
	fs := &fleetFakeStore{fakeStore: w.st, epoch: 2, tokens: map[string]bool{}, reads: map[string]int{},
		gates: map[string]func() (fleet.GateResult, error){}, refuse: map[string]int{}, admitted: map[string]int64{}, p: w.d.p}
	// The node's sealed key is present (its content is the gate's to open).
	must(t, os.MkdirAll(filepath.Dir(w.d.p.FleetSealed()), 0o700))
	must(t, os.WriteFile(w.d.p.FleetSealed(), []byte("sealed"), 0o600))
	w.d.st = fs
	w.d.fleet = fakeFleet{fs}
	return w, fs
}

// claimed adds an active project claimed at owner epoch 1, of control-plane
// epoch rowEpoch, whose gate answers g.
func (fs *fleetFakeStore) claimed(ref string, rowEpoch int64, g fleet.GateResult, err error) {
	fs.add(ref, "active")
	fs.mu.Lock()
	p := fs.projects[ref]
	p.OwnerEpoch, p.Epoch = 1, rowEpoch
	fs.projects[ref] = p
	fs.mu.Unlock()
	fs.answer(ref, g, err)
}

func (fs *fleetFakeStore) answer(ref string, g fleet.GateResult, err error) {
	fs.fmu.Lock()
	fs.gates[ref] = func() (fleet.GateResult, error) { return g, err }
	fs.fmu.Unlock()
}

func (fs *fleetFakeStore) state(ref string) string {
	p, _ := fs.GetProject(context.Background(), ref)
	return p.State
}

// adopt runs one pending adoption of ref and reports whether its cluster
// was started and its route made active.
func adopt(w *world, ref string) (started, served bool) {
	w.d.mu.Lock()
	w.d.pending[ref] = true
	w.d.mu.Unlock()
	w.d.adoptOne(context.Background(), ref, false)
	return w.c.count("EnsureCluster:"+ref) > 0, w.ag.route(ref) == "active"
}

func TestFleetAdmit_Table(t *testing.T) {
	release := "owners/r/1.release"
	for _, c := range []struct {
		name            string
		ownerEpoch      int64
		g               fleet.GateResult
		err             error
		served, fenced  bool
		alert, notAlert string
	}{
		{name: "unclaimed", ownerEpoch: 0, served: true},
		{name: "pass", ownerEpoch: 1, g: fleet.GateResult{State: fleet.GatePass}, served: true, notAlert: alertLedgerUnread + "!"},
		// A valid release at start fences before the route opens.
		{name: "valid release", ownerEpoch: 1, g: fleet.GateResult{State: fleet.GateFence, Cause: release}, fenced: true},
		// Garbage at that key is reported and decides nothing.
		{name: "garbage release", ownerEpoch: 1, g: fleet.GateResult{State: fleet.GatePass, Reported: []string{release}}, served: true, alert: alertReported},
		{name: "foreign", ownerEpoch: 1, g: fleet.GateResult{State: fleet.GateForeign}, alert: alertForeignClaim},
		// Unreadable at start: a row of the store's epoch is served and nothing is fenced.
		{name: "unread", ownerEpoch: 1, g: fleet.GateResult{State: fleet.GateWait, Cause: "lost/node-a"}, served: true, alert: alertLedgerUnread},
		// An error is local, never an unread ledger: nothing adopted, nothing fenced.
		{name: "local error", ownerEpoch: 1, g: fleet.GateResult{State: fleet.GatePass}, err: errors.New("store down")},
		{name: "own claim not valid", ownerEpoch: 1, g: fleet.GateResult{State: fleet.GateWait, Cause: causeOwnClaim}, served: true, alert: alertOwnClaim},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, fs := memberWorld(t)
			ref := refN(1)
			fs.claimed(ref, 2, c.g, c.err)
			fs.mu.Lock()
			p := fs.projects[ref]
			p.OwnerEpoch = c.ownerEpoch
			fs.projects[ref] = p
			fs.mu.Unlock()
			started, served := adopt(w, ref)
			fenced, alerts, _ := fs.snapshot()
			if started != c.served || served != c.served {
				t.Fatalf("started %v, served %v, want %v; calls %q", started, served, c.served, w.c.all())
			}
			if (len(fenced) > 0) != c.fenced || c.fenced && (fs.state(ref) != "fenced" || fenced[0] != ref+":"+release) {
				t.Fatalf("fenced %q, state %s, want fenced %v", fenced, fs.state(ref), c.fenced)
			}
			if c.alert != "" && !slices.Contains(alerts, ref+":"+c.alert) {
				t.Fatalf("alerts %q, want %s", alerts, c.alert)
			}
			if c.ownerEpoch == 0 && fs.reads[ref] != 0 {
				t.Fatal("an unclaimed project's gate was read")
			}
			if !c.served && !w.d.isPending(ref) && !c.fenced {
				t.Fatal("a project held back left the pending set")
			}
		})
	}
	// A node in no fleet: no gate, served.
	w := newWorld(t)
	w.st.add(refN(1), "active")
	if started, served := adopt(w, refN(1)); !started || !served {
		t.Fatalf("no fleet: started %v, served %v", started, served)
	}
}

// A row whose claim another key signed is never adopted (its own key's: adopted).
func TestFleetAdmit_ForeignKey(t *testing.T) {
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateForeign}, nil)
	fs.claimed(refN(2), 2, fleet.GateResult{State: fleet.GatePass}, nil)
	for range 2 { // and again at the next round
		if started, served := adopt(w, refN(1)); started || served {
			t.Fatalf("foreign claim adopted: started %v, served %v", started, served)
		}
	}
	if fs.state(refN(1)) != "active" {
		t.Fatalf("a foreign row's state changed to %s", fs.state(refN(1)))
	}
	if started, served := adopt(w, refN(2)); !started || !served {
		t.Fatalf("own claim: started %v, served %v", started, served)
	}
	_, alerts, _ := fs.snapshot()
	if !slices.Contains(alerts, refN(1)+":"+alertForeignClaim) || slices.Contains(alerts, refN(2)+":"+alertForeignClaim) {
		t.Fatalf("alerts %q", alerts)
	}
}

// A row of an earlier control-plane epoch is not served while the ledger is
// unreadable; it is retried and served once the gate passes. Control: a row
// of the store's epoch is served with the ledger unreadable.
func TestFleetAdmit_NewEpochWaits(t *testing.T) {
	w, fs := memberWorld(t)
	unread := fleet.GateResult{State: fleet.GateWait, Cause: "owners/x/1.release"}
	fs.claimed(refN(1), 1, unread, nil)
	fs.claimed(refN(2), 2, unread, nil)
	if started, served := adopt(w, refN(1)); started || served || !w.d.isPending(refN(1)) {
		t.Fatalf("older epoch, unreadable: started %v, served %v, pending %v", started, served, w.d.isPending(refN(1)))
	}
	if started, served := adopt(w, refN(2)); !started || !served {
		t.Fatalf("store's epoch, unreadable: started %v, served %v", started, served)
	}
	fs.answer(refN(1), fleet.GateResult{State: fleet.GatePass}, nil)
	if started, served := adopt(w, refN(1)); !started || !served || w.d.isPending(refN(1)) {
		t.Fatalf("older epoch, gate passed: started %v, served %v", started, served)
	}
	if fenced, _, _ := fs.snapshot(); len(fenced) != 0 {
		t.Fatalf("an unreadable ledger fenced %q", fenced)
	}
}

// The periodic check fences on a valid object only: garbage at the key and
// an unanswered read leave the project served.
func TestFleetRecheck_FencesOnValidOnly(t *testing.T) {
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/2.claim"}, nil)
	fs.claimed(refN(2), 2, fleet.GateResult{State: fleet.GatePass, Reported: []string{"owners/b/2.claim"}}, nil)
	fs.claimed(refN(3), 2, fleet.GateResult{State: fleet.GateWait, Cause: "owners/c/2.claim"}, nil)
	fs.claimed(refN(4), 2, fleet.GateResult{}, errors.New("no answer"))
	fs.add(refN(5), "active") // unclaimed: not read
	w.d.fleetRecheck(context.Background())
	fenced, alerts, _ := fs.snapshot()
	if !slices.Equal(fenced, []string{refN(1) + ":owners/a/2.claim"}) {
		t.Fatalf("fenced %q, want only %s", fenced, refN(1))
	}
	for i, want := range []string{"fenced", "active", "active", "active", "active"} {
		if got := fs.state(refN(i + 1)); got != want {
			t.Fatalf("%s: %s, want %s", refN(i+1), got, want)
		}
	}
	if !slices.Contains(alerts, refN(2)+":"+alertReported) {
		t.Fatalf("alerts %q, want the reported key", alerts)
	}
	if fs.reads[refN(5)] != 0 {
		t.Fatal("an unclaimed project was read")
	}
	// The fenced row is not read again: it is no longer active.
	w.d.fleetRecheck(context.Background())
	if fenced, _, _ := fs.snapshot(); len(fenced) != 1 || fs.reads[refN(1)] != 1 {
		t.Fatalf("second check: fenced %q, reads %d", fenced, fs.reads[refN(1)])
	}
}

// A marked project is read at every round until the gate answers anything
// but an unread key; the mark is then cleared, and an own claim that is not
// valid raises fleet-own-claim. An unmarked project is not read by the round.
func TestFleetRecheck_MarkedProjectsEveryRound(t *testing.T) {
	w, fs := memberWorld(t)
	ctx := context.Background()
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateWait, Cause: "owners/a/1.release"}, nil)
	fs.claimed(refN(2), 2, fleet.GateResult{State: fleet.GatePass}, nil) // unmarked
	fs.claimed(refN(3), 2, fleet.GateResult{State: fleet.GateFence, Cause: "lost/node-a"}, nil)
	fs.tokens[tokenKey(refN(1), 1, tokenRecheck)] = true
	fs.tokens[tokenKey(refN(3), 1, tokenRecheck)] = true
	for range 3 {
		w.d.fleetRecheckMarked(ctx)
	}
	if fs.reads[refN(1)] != 3 || !fs.tokens[tokenKey(refN(1), 1, tokenRecheck)] {
		t.Fatalf("unread: %d reads, mark kept %v; want 3 and kept", fs.reads[refN(1)], fs.tokens[tokenKey(refN(1), 1, tokenRecheck)])
	}
	if fs.reads[refN(2)] != 0 {
		t.Fatal("an unmarked project was read by the round")
	}
	if fs.reads[refN(3)] != 1 || fs.tokens[tokenKey(refN(3), 1, tokenRecheck)] || fs.state(refN(3)) != "fenced" {
		t.Fatalf("valid declaration: %d reads, mark %v, state %s", fs.reads[refN(3)], fs.tokens[tokenKey(refN(3), 1, tokenRecheck)], fs.state(refN(3)))
	}
	fs.answer(refN(1), fleet.GateResult{State: fleet.GateWait, Cause: causeOwnClaim}, nil)
	w.d.fleetRecheckMarked(ctx)
	w.d.fleetRecheckMarked(ctx)
	_, alerts, _ := fs.snapshot()
	if fs.reads[refN(1)] != 4 || fs.tokens[tokenKey(refN(1), 1, tokenRecheck)] || !slices.Contains(alerts, refN(1)+":"+alertOwnClaim) {
		t.Fatalf("own claim: %d reads, mark %v, alerts %q", fs.reads[refN(1)], fs.tokens[tokenKey(refN(1), 1, tokenRecheck)], alerts)
	}
	if fs.state(refN(1)) != "active" {
		t.Fatalf("an own-claim answer changed the state to %s", fs.state(refN(1)))
	}
}

// fleet_recheck applies on a development node only.
func TestFleetRecheckEvery(t *testing.T) {
	w := newWorld(t)
	w.d.cfg.FleetRecheck = "2s"
	if got := w.d.fleetRecheckEvery(); got != defaultFleetRecheck {
		t.Fatalf("production node: %v, want %v", got, defaultFleetRecheck)
	}
	must(t, os.WriteFile(filepath.Join(filepath.Dir(w.d.p.NodeJSON()), "dev-mode"), nil, 0o600))
	if got := w.d.fleetRecheckEvery(); got.Seconds() != 2 {
		t.Fatalf("development node: %v, want 2s", got)
	}
}

// A claimed row on a node in no fleet does not hold the key of its
// claim and is never adopted (control: an unclaimed row is).
func TestFleetAdmit_ClaimedWithoutFleet(t *testing.T) {
	w, fs := memberWorld(t)
	w.d.fleet = notMember{fakeFleet{fs}}
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GatePass}, nil)
	fs.add(refN(2), "active")
	if started, served := adopt(w, refN(1)); started || served {
		t.Fatalf("claimed row in no fleet: started %v, served %v", started, served)
	}
	if _, alerts, _ := fs.snapshot(); !slices.Contains(alerts, refN(1)+":"+alertForeignClaim) {
		t.Fatalf("alerts %q, want %s", alerts, alertForeignClaim)
	}
	if started, served := adopt(w, refN(2)); !started || !served {
		t.Fatalf("unclaimed row in no fleet: started %v, served %v", started, served)
	}
}

type notMember struct{ fakeFleet }

func (notMember) Member() bool { return false }

// The loop's first round runs the full check, not one period later: a
// project served at the start without the adoption's gate is read at once.
func TestFleetCheckLoop_FirstRoundIsFull(t *testing.T) {
	w, fs := memberWorld(t)
	w.d.retryEvery = 5 * time.Millisecond
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/2.claim"}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.d.fleetCheckLoop(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for fs.state(refN(1)) != "fenced" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if got := fs.state(refN(1)); got != "fenced" {
		t.Fatalf("after the first rounds: %s, want fenced", got)
	}
}

// A store without its key: the sealed key absent or the membership file
// garbage holds a claimed row back with a page alert and no gate read,
// never "wait and serve". Control: with both readable it is served.
func TestFleetAdmit_LocalFailureHeldBack(t *testing.T) {
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateWait, Cause: "unread"}, nil)
	must(t, os.Remove(w.d.p.FleetSealed()))
	if started, served := adopt(w, refN(1)); started || served || fs.reads[refN(1)] != 0 {
		t.Fatalf("no key: started %v, served %v, reads %d", started, served, fs.reads[refN(1)])
	}
	must(t, os.WriteFile(w.d.p.FleetSealed(), []byte("sealed"), 0o600))
	must(t, os.WriteFile(w.d.p.FleetJSON(), []byte("{garbage"), 0o600))
	if started, served := adopt(w, refN(1)); started || served || fs.reads[refN(1)] != 0 {
		t.Fatalf("garbage membership: started %v, served %v, reads %d", started, served, fs.reads[refN(1)])
	}
	if _, alerts, _ := fs.snapshot(); !slices.Contains(alerts, refN(1)+":"+alertNodeKey) {
		t.Fatalf("alerts %q, want %s", alerts, alertNodeKey)
	}
	// The periodic check decides nothing and pages for the project again.
	fs.answer(refN(1), fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/2.claim"}, nil)
	_, before, _ := fs.snapshot()
	w.d.fleetRecheck(context.Background())
	if fenced, alerts, _ := fs.snapshot(); len(fenced) != 0 || len(alerts) != len(before)+1 || alerts[len(alerts)-1] != refN(1)+":"+alertNodeKey {
		t.Fatalf("periodic check with no key: fenced %q, alerts %q", fenced, alerts)
	}
	must(t, os.Remove(w.d.p.FleetJSON()))
	fs.answer(refN(1), fleet.GateResult{State: fleet.GateWait, Cause: "unread"}, nil)
	if started, served := adopt(w, refN(1)); !started || !served {
		t.Fatalf("control: started %v, served %v", started, served)
	}
}

// A fence the store refused in the periodic check is retried at the next
// round, re-reading only that project; a row an operation holds in another
// state is kept without a read until it is back. Control: a project that
// passed is not read by the retry.
func TestFleetRecheck_RefusedFenceRetriedNextRound(t *testing.T) {
	w, fs := memberWorld(t)
	ctx := context.Background()
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/2.claim"}, nil)
	fs.claimed(refN(2), 2, fleet.GateResult{State: fleet.GatePass}, nil)
	fs.refuse[refN(1)] = 1
	refused := w.d.fleetRecheck(ctx)
	if !slices.Equal(refused, []string{refN(1)}) || fs.state(refN(1)) != "active" {
		t.Fatalf("refused %q, state %s", refused, fs.state(refN(1)))
	}
	// An operation holds it in restarting: kept, not read.
	fs.mu.Lock()
	p := fs.projects[refN(1)]
	p.State = "restarting"
	fs.projects[refN(1)] = p
	fs.mu.Unlock()
	if refused = w.d.fleetRetryFences(ctx, refused); !slices.Equal(refused, []string{refN(1)}) || fs.reads[refN(1)] != 1 {
		t.Fatalf("restarting: still %q, reads %d", refused, fs.reads[refN(1)])
	}
	fs.mu.Lock()
	p.State = "active"
	fs.projects[refN(1)] = p
	fs.mu.Unlock()
	if refused = w.d.fleetRetryFences(ctx, refused); len(refused) != 0 || fs.state(refN(1)) != "fenced" || fs.reads[refN(1)] != 2 {
		t.Fatalf("back active: still %q, state %s, reads %d", refused, fs.state(refN(1)), fs.reads[refN(1)])
	}
	if fs.reads[refN(2)] != 1 {
		t.Fatalf("the retry read a project that had passed: %d reads", fs.reads[refN(2)])
	}
	if w.ag.route(refN(1)) != "draining" {
		t.Fatalf("a fenced project's route %q, want draining at once", w.ag.route(refN(1)))
	}
}

// A fenced row whose fence operation ended failed, with nothing open, has
// it queued again, without a ledger read (the fence was decided on a valid
// object). Control: another operation is open: nothing queued.
func TestFleetRetry_FailedFenceQueuedAgain(t *testing.T) {
	w, fs := memberWorld(t)
	ctx := context.Background()
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateWait, Cause: "unread"}, nil)
	fs.mu.Lock()
	p := fs.projects[refN(1)]
	p.State = "fenced"
	fs.projects[refN(1)] = p
	fs.ops[refN(1)] = []store.Operation{{ID: 3, Ref: refN(1), Kind: "restart", State: "done"}, {ID: 5, Ref: refN(1), Kind: "fence", State: "failed"}}
	fs.mu.Unlock()
	fs.mu.Lock()
	fs.ops[refN(1)] = append(fs.ops[refN(1)], store.Operation{ID: 6, Ref: refN(1), Kind: "settings", State: "pending"})
	fs.mu.Unlock()
	w.d.fleetRetryFences(ctx, nil)
	if len(fs.retried) != 0 {
		t.Fatalf("another operation open: retried %v", fs.retried)
	}
	fs.mu.Lock()
	fs.ops[refN(1)] = fs.ops[refN(1)][:2]
	fs.mu.Unlock()
	w.d.fleetRetryFences(ctx, nil)
	w.d.fleetRetryFences(ctx, nil) // the fence is open now: not twice
	if !slices.Equal(fs.retried, []int64{5}) || fs.reads[refN(1)] != 0 {
		t.Fatalf("retried %v, want [5]; gate reads %d, want 0", fs.retried, fs.reads[refN(1)])
	}
}

// A later Pass clears the project's earlier fleet alerts (fleet-reported
// only when that read reported nothing).
func TestFleetAdmit_PassClearsStaleAlerts(t *testing.T) {
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GatePass, Reported: []string{"owners/a/2.claim"}}, nil)
	adopt(w, refN(1))
	_, _, cleared := fs.snapshot()
	for _, code := range []string{alertForeignClaim, alertLedgerUnread, alertOwnClaim, alertNodeKey} {
		if !slices.Contains(cleared, refN(1)+":"+code) {
			t.Fatalf("cleared %q: no %s", cleared, code)
		}
	}
	if slices.Contains(cleared, refN(1)+":"+alertReported) {
		t.Fatal("a pass that reported keys cleared fleet-reported")
	}
	fs.answer(refN(1), fleet.GateResult{State: fleet.GatePass}, nil)
	w.d.fleetRecheck(context.Background())
	if _, _, cleared = fs.snapshot(); !slices.Contains(cleared, refN(1)+":"+alertReported) {
		t.Fatalf("a clean pass did not clear fleet-reported: %q", cleared)
	}
}

// The periodic check on a node whose membership file is gone: every claimed
// running row is paged as foreign, no state changes and no gate is read.
func TestFleetCheck_NotMemberHoldsClaimedBack(t *testing.T) {
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/x/1.release"}, nil)
	fs.add(refN(2), "active") // control: unclaimed
	w.d.fleet = nonMember{fakeFleet{fs}}
	if f, _, ps := w.d.fleetCheckInputs(context.Background()); f != nil || len(ps) != 0 {
		t.Fatalf("not a member: fleet %v, rows %d", f, len(ps))
	}
	fenced, alerts, _ := fs.snapshot()
	if len(fenced) != 0 || fs.reads[refN(1)] != 0 || fs.state(refN(1)) != "active" {
		t.Fatalf("fenced %q, reads %d, state %s", fenced, fs.reads[refN(1)], fs.state(refN(1)))
	}
	if !slices.Contains(alerts, refN(1)+":"+alertForeignClaim) || slices.Contains(alerts, refN(2)+":"+alertForeignClaim) {
		t.Fatalf("alerts %q", alerts)
	}
}

// A gate read that does not end within gateMax is an unanswered ledger, not
// a local failure: a row of the store's epoch is served, nothing is
// fenced. Control: a row of an older epoch is held back.
func TestFleetAdmit_GateBoundIsUnread(t *testing.T) {
	old := gateMax
	gateMax = 20 * time.Millisecond
	t.Cleanup(func() { gateMax = old })
	w, fs := memberWorld(t)
	w.d.fleet = hangingFleet{fakeFleet{fs}}
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "never"}, nil)
	fs.claimed(refN(2), 1, fleet.GateResult{State: fleet.GateFence, Cause: "never"}, nil)
	if started, served := adopt(w, refN(1)); !started || !served {
		t.Fatalf("store's epoch, ledger hangs: started %v, served %v", started, served)
	}
	if started, served := adopt(w, refN(2)); started || served {
		t.Fatalf("older epoch, ledger hangs: started %v, served %v", started, served)
	}
	w.d.fleetRecheck(context.Background())
	if fenced, alerts, _ := fs.snapshot(); len(fenced) != 0 || !slices.Contains(alerts, refN(1)+":"+alertLedgerUnread) {
		t.Fatalf("fenced %q, alerts %q", fenced, alerts)
	}
}

// hangingFleet's reads end only with their context, as the engine's
// judgement does (it answers the context's error).
type hangingFleet struct{ fakeFleet }

func (hangingFleet) Gate(ctx context.Context, _ string, _ uint64) (fleet.GateResult, error) {
	<-ctx.Done()
	return fleet.GateResult{}, ctx.Err()
}

// A refused fence stays on the retry list while the re-read decides nothing
// (an unread ledger, a gate error); it leaves once a read decides.
func TestFleetRetry_UndecidedReadKeepsRefused(t *testing.T) {
	w, fs := memberWorld(t)
	ctx := context.Background()
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/2.claim"}, nil)
	fs.refuse[refN(1)] = 1
	refused := w.d.fleetRecheck(ctx)
	fs.answer(refN(1), fleet.GateResult{State: fleet.GateWait, Cause: "unread"}, nil)
	if refused = w.d.fleetRetryFences(ctx, refused); !slices.Equal(refused, []string{refN(1)}) {
		t.Fatalf("unread: still %q", refused)
	}
	fs.answer(refN(1), fleet.GateResult{}, errors.New("store down"))
	if refused = w.d.fleetRetryFences(ctx, refused); !slices.Equal(refused, []string{refN(1)}) {
		t.Fatalf("gate error: still %q", refused)
	}
	fs.answer(refN(1), fleet.GateResult{State: fleet.GateFence, Cause: "owners/a/2.claim"}, nil)
	if refused = w.d.fleetRetryFences(ctx, refused); len(refused) != 0 || fs.state(refN(1)) != "fenced" {
		t.Fatalf("decided: still %q, state %s", refused, fs.state(refN(1)))
	}
}
