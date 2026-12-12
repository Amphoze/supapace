package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/alert"
	"github.com/Amphoze/supapace/internal/fleet"
)

// A node that stores its own valid loss declaration stops every tenant at
// each round of its check, whatever the rows' states: also a row being
// restored, imported or parked for a move, whose cluster an operation under
// way may have started. Control: the same rows without the declaration.
func TestFleetCheckLoop_LostStopsWhateverTheRowStates(t *testing.T) {
	for _, state := range []string{"restoring", "importing", "parked", "moved", "fenced", "active", "provisioning"} {
		for _, lost := range []bool{true, false} {
			w, fs := memberWorld(t)
			fs.add("r1", state)
			fs.lost.Store(lost)
			w.d.retryEvery = time.Millisecond
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); w.d.fleetCheckLoop(ctx) }()
			if lost {
				eventually(t, 5*time.Second, state+": the tenants stopped", func() bool { return w.c.count("StopAllTenants") >= 2 })
			} else {
				time.Sleep(30 * time.Millisecond)
			}
			cancel()
			<-done
			if n := w.c.count("StopAllTenants"); !lost && n != 0 {
				t.Errorf("control, %s: the tenants were stopped %d times", state, n)
			}
		}
	}
}

// lostEngine is a member whose Lost answers as set.
type lostEngine struct {
	fakeFleet
	lost   bool
	err    error
	member bool
}

func (l lostEngine) Lost(context.Context) (bool, error) { return l.lost, l.err }
func (l lostEngine) Member() bool                       { return l.member }

// A declaration that cannot be checked stops nothing, and a node in no
// fleet stops nothing whatever its engine says. Control: a member whose
// declaration is checked valid stops its tenants.
func TestStopIfLost_OnlyAMemberWithAValidDeclaration(t *testing.T) {
	for _, c := range []struct {
		name string
		e    lostEngine
		stop bool
	}{
		{"the declaration cannot be checked", lostEngine{lost: true, err: errors.New("store down"), member: true}, false},
		{"no declaration", lostEngine{member: true}, false},
		{"a node in no fleet", lostEngine{lost: true}, false},
		{"control: a member, declared lost", lostEngine{lost: true, member: true}, true},
	} {
		w, fs := memberWorld(t)
		c.e.fakeFleet = fakeFleet{fs}
		w.d.fleet = c.e
		w.d.stopIfLost(context.Background())
		if got := w.c.count("StopAllTenants") > 0; got != c.stop {
			t.Errorf("%s: stopped %v", c.name, got)
		}
	}
}

// The engine holds the node lost only on a stored declaration that checks
// valid under the root for the enrolment the node stores: one with a
// changed byte, one signed by a key that is not the root's, and one for an
// earlier enrolment of the node are not. Control: the declaration as the
// root signed it.
func TestFleetEngine_LostNeedsTheRootsDeclarationOfThisEnrolment(t *testing.T) {
	ctx := context.Background()
	for name, body := range map[string]func(e *engineNode) []byte{
		"a changed byte": func(e *engineNode) []byte {
			b := e.declaration()
			b[len(b)/2] ^= 1
			return b
		},
		"signed by a key that is not the root's": func(e *engineNode) []byte {
			return e.sign(e.other("node-z"), fleet.Object{Type: fleet.TypeLost, Fleet: e.m.Fleet, Node: e.m.Node, Enrol: fleet.HashOf(e.enrol)})
		},
		"for another enrolment of this node": func(e *engineNode) []byte {
			return e.sign(e.root, fleet.Object{Type: fleet.TypeLost, Fleet: e.m.Fleet, Node: e.m.Node, Enrol: fleet.Hash{1}})
		},
		"of another fleet": func(e *engineNode) []byte {
			return e.sign(e.root, fleet.Object{Type: fleet.TypeLost, Fleet: "f2", Node: e.m.Node, Enrol: fleet.HashOf(e.enrol)})
		},
	} {
		e := newEngineNode(t)
		e.token("", 0, "enrol", e.enrol)
		e.token("", 0, "lost", body(e))
		if lost, err := e.f.Lost(ctx); err != nil || lost {
			t.Errorf("%s: lost %v, %v", name, lost, err)
		}
	}
	e := newEngineNode(t)
	e.token("", 0, "enrol", e.enrol)
	e.token("", 0, "lost", e.declaration())
	if lost, err := e.f.Lost(ctx); err != nil || !lost {
		t.Fatalf("control: lost %v, %v", lost, err)
	}
	// Without its enrolment stored the declaration cannot be checked: unknown
	// while the ledger does not answer, never "not lost"; once a read brings
	// the enrolment, the declaration stands.
	e = newEngineNode(t)
	e.token("", 0, "lost", e.declaration())
	e.down = errors.New("the store did not answer")
	if lost, err := e.f.Lost(ctx); !errors.Is(err, fleet.ErrLostUnknown) || lost {
		t.Errorf("no enrolment stored, the ledger down: lost %v, %v", lost, err)
	}
	e.down = nil
	if lost, err := e.f.Lost(ctx); err != nil || !lost {
		t.Errorf("no enrolment stored, the ledger read: lost %v, %v", lost, err)
	}
}

// A node that stores its own valid loss declaration starts no project, also
// one that has no claim yet (a project it served before it joined, whose
// first claim is not published): the periodic stop would otherwise be
// undone by the next adoption or repair. Control: a node not declared lost
// starts it.
func TestAdopt_LostNodeStartsNoUnclaimedProject(t *testing.T) {
	for _, lost := range []bool{false, true} {
		w, fs := memberWorld(t)
		fs.add("r1", "active") // owner epoch 0
		fs.lost.Store(lost)
		started, served := adopt(w, "r1")
		if !lost && !started {
			t.Fatalf("control: not started")
		}
		if lost && (started || served) {
			t.Fatalf("a node declared lost started the project (started %v, served %v)", started, served)
		}
	}
}

// sevStore records the severity of every alert raised.
type sevStore struct {
	*fleetFakeStore
	smu sync.Mutex
	got []string // code:severity
}

func (s *sevStore) RaiseAlert(ctx context.Context, ref, code, severity string, f map[string]int64) error {
	s.smu.Lock()
	s.got = append(s.got, code+":"+severity)
	s.smu.Unlock()
	return s.fleetFakeStore.RaiseAlert(ctx, ref, code, severity, f)
}

// Every alert the checks raise — at an adoption, in the periodic check, and
// on a node in no fleet — is raised with the severity the sender's list
// gives its code, including the codes chosen at run time.
func TestFleetChecks_RaiseEachCodeAtItsListedSeverity(t *testing.T) {
	ctx := context.Background()
	noKey := fmt.Errorf("%w: the node's fleet key does not open", fleet.ErrNoIdentity)
	gates := []struct {
		g   fleet.GateResult
		err error
	}{
		{g: fleet.GateResult{State: fleet.GateWait, Cause: "lost/node-a.lost: unread"}},
		{g: fleet.GateResult{State: fleet.GateWait, Cause: causeOwnClaim}},
		{g: fleet.GateResult{State: fleet.GateForeign}},
		{g: fleet.GateResult{State: fleet.GatePass, Reported: []string{"owners/r/1.release"}}},
		{err: noKey},
	}
	var raised []string
	for i, c := range gates {
		for _, path := range []string{"start", "periodic"} {
			w, fs := memberWorld(t)
			ss := &sevStore{fleetFakeStore: fs}
			w.d.st = ss
			ref := refN(i + 1)
			fs.claimed(ref, 2, c.g, c.err)
			if path == "start" {
				p, _ := fs.GetProject(ctx, ref)
				w.d.fleetAdmit(ctx, p)
			} else {
				w.d.fleetRecheck(ctx)
			}
			raised = append(raised, ss.got...)
		}
	}
	// A claimed row on a node in no fleet.
	w, fs := memberWorld(t)
	ss := &sevStore{fleetFakeStore: fs}
	w.d.st = ss
	w.d.fleet = lostEngine{fakeFleet: fakeFleet{fs}}
	fs.claimed(refN(9), 2, fleet.GateResult{}, nil)
	p, _ := fs.GetProject(ctx, refN(9))
	w.d.fleetAdmit(ctx, p)
	w.d.holdClaimedOffFleet(ctx, ss)
	raised = append(raised, ss.got...)

	codes := map[string]bool{}
	for _, r := range raised {
		code, sev, _ := strings.Cut(r, ":")
		codes[code] = true
		if want, known := alert.Severity(code); !known || want != sev {
			t.Errorf("%s raised as %s; listed %q (%v)", code, sev, want, known)
		}
	}
	for _, c := range append(slices.Clone(fleetAlerts), alertReported) {
		if !codes[c] {
			t.Errorf("control: %s was not raised by these cases (raised: %q)", c, slices.Sorted(maps.Keys(codes)))
		}
	}
}

// On a node that stores its own valid loss declaration nothing starts an
// unclaimed project: not the repair pass, not a wake, and a restart or a
// restore asked of the node is refused as node_lost, and so is a delete.
// Control: the same on a node not declared lost.
func TestLostNode_StartsNothing(t *testing.T) {
	ctx := context.Background()
	for _, lost := range []bool{false, true} {
		w, fs := memberWorld(t)
		f := &wakeFake{fakeAgent: w.ag}
		w.d.ag = f
		h := newWaker(w.d, f)
		fs.add(wkA, "active") // owner epoch 0
		fs.lost.Store(lost)

		w.d.mu.Lock()
		w.d.pending[wkA] = true
		w.d.mu.Unlock()
		w.d.adoptOne(ctx, wkA, true) // the repair pass
		if started := w.c.count("EnsureCluster:"+wkA) > 0; started == lost {
			t.Fatalf("lost %v: the repair pass started the project: %v", lost, started)
		}
		w.d.mu.Lock()
		delete(w.d.pending, wkA)
		w.d.mu.Unlock()

		f.setRoute(wkA, "asleep")
		err := h.Wake(ctx, wkA)
		if woken := w.c.count("WakePostgREST") > 0; woken == lost || (err == nil) == lost {
			t.Fatalf("lost %v: wake %v, woken %v", lost, err, woken)
		}

		for _, kind := range []string{"restart", "restore"} {
			if _, err := (ops{w.d}).Submit(ctx, kind, wkA, json.RawMessage(`{}`)); errors.Is(err, adminapi.ErrNodeLost) != lost {
				t.Fatalf("lost %v: a %s was answered %v", lost, kind, err)
			}
		}
		if _, err := (ops{w.d}).Submit(ctx, "delete", wkA, nil); errors.Is(err, adminapi.ErrNodeLost) != lost {
			t.Fatalf("lost %v: a delete was answered %v", lost, err)
		}
		if got, err := (ops{w.d}).NodeLost(ctx); got != lost || err != nil {
			t.Fatalf("lost %v: NodeLost %v, %v", lost, got, err)
		}
	}
}

// A node that stores its own valid loss declaration signs nothing: no
// tombstone, release or claim of a project it holds, so nothing it signs
// can undo the claim of the node that adopts the project. Control: the same
// tombstone before the declaration is stored.
func TestFleetEngine_LostNodeSignsNothing(t *testing.T) {
	ctx := context.Background()
	e := newEngineNode(t)
	e.token("", 0, "enrol", e.enrol)
	c := e.claimed(fleetRefA)
	tomb := fleet.Object{Type: fleet.TypeTomb, Key: fleet.ProjectKey(fleet.TypeTomb, fleetRefA, 1), Ref: fleetRefA, Epoch: 1, Auth: fleet.HashOf(c)}
	if _, err := e.f.Sign(ctx, tomb); err != nil {
		t.Fatalf("control: %v", err)
	}
	e.token("", 0, "lost", e.declaration())
	for _, o := range []fleet.Object{tomb,
		{Type: fleet.TypeRelease, Ref: fleetRefA, Epoch: 1, Target: "node-b", Auth: fleet.HashOf(c), LSN: "0/1"},
		{Type: fleet.TypeClaim, Ref: fleetRefB, Epoch: 1, Kind: fleet.KindCreate},
	} {
		if _, err := e.f.Sign(ctx, o); !errors.Is(err, adminapi.ErrNodeLost) || !strings.Contains(err.Error(), "declared lost") {
			t.Errorf("%s signed on a lost node: %v", o.Type, err)
		}
	}
}

// The functions round starts no runtime on a node declared lost (it passes
// none, so every runtime is removed), and holds the runtime of a claimed
// project the gate has not admitted yet: neither started nor removed.
// Control: an admitted project's runtime, on a node not declared lost.
func TestFunctionsRound_LostOrUnadmittedStartsNoRuntime(t *testing.T) {
	ctx := context.Background()
	for _, lost := range []bool{false, true} {
		w, fs := memberWorld(t)
		rf := &fnRoundFake{wakeFake: &wakeFake{fakeAgent: w.ag}}
		w.d.ag = rf
		w.d.rn = fnSpecFake{runner: w.d.rn}
		idx := 1
		for _, ref := range []string{wkA, wkB} {
			fs.claimed(ref, 2, fleet.GateResult{State: fleet.GatePass}, nil)
			fs.mu.Lock()
			p := fs.projects[ref]
			p.SubnetIndex = &idx
			fs.projects[ref] = p
			fs.mu.Unlock()
		}
		w.d.mu.Lock()
		w.d.pending[wkB] = true
		w.d.mu.Unlock()
		fs.lost.Store(lost)
		w.d.roundFunctions(ctx)
		if len(rf.specs) != 1 {
			t.Fatalf("lost %v: rounds %d", lost, len(rf.specs))
		}
		started := map[string]bool{}
		for _, s := range rf.specs[0] {
			started[s.Ref] = s.Functions != nil && !s.Functions.Asleep && !s.Stopped
		}
		if lost && len(rf.specs[0]) != 0 {
			t.Errorf("lost: runtimes passed %v", rf.specs[0])
		}
		if !lost && (!started[wkA] || started[wkB]) {
			t.Errorf("not lost: started %v; want the admitted one only", started)
		}
	}
}

// The functions round holds the runtime of a claimed project whose row is
// of an earlier control-plane epoch and that has not passed the gate in this
// one, whatever its state (a restarting row is never pending adoption): it is
// neither started nor removed. Control: the same row admitted in this epoch,
// and a row of this epoch, are started.
func TestFunctionsRound_RowNotAdmittedInThisEpochIsHeld(t *testing.T) {
	for _, c := range []struct {
		name               string
		rowEpoch, admitted int64
		started            bool
	}{
		{"earlier epoch, not admitted", 1, 1, false},
		{"earlier epoch, admitted in this one", 1, 2, true},
		{"this epoch", 2, 0, true},
	} {
		w, fs := memberWorld(t)
		rf := &fnRoundFake{wakeFake: &wakeFake{fakeAgent: w.ag}}
		w.d.ag = rf
		w.d.rn = fnSpecFake{runner: w.d.rn}
		idx := 1
		fs.claimed(wkA, c.rowEpoch, fleet.GateResult{State: fleet.GatePass}, nil)
		fs.mu.Lock()
		p := fs.projects[wkA]
		p.SubnetIndex, p.State = &idx, "restarting"
		fs.projects[wkA] = p
		fs.mu.Unlock()
		fs.admitted[wkA] = c.admitted
		w.d.roundFunctions(context.Background())
		if len(rf.specs) != 1 || len(rf.specs[0]) != 1 {
			t.Fatalf("%s: specs %v", c.name, rf.specs)
		}
		s := rf.specs[0][0]
		if started := s.Functions != nil && !s.Functions.Asleep; started != c.started {
			t.Errorf("%s: started %v, want %v", c.name, started, c.started)
		}
	}
}

// A pending project with no claim (owner epoch 0: a single node, or a project
// from before the fleet) is not held back by the ownership gate: it starts.
func TestFunctionsRound_ProjectWithoutAClaimStillStarts(t *testing.T) {
	w, fs := memberWorld(t)
	rf := &fnRoundFake{wakeFake: &wakeFake{fakeAgent: w.ag}}
	w.d.ag = rf
	w.d.rn = fnSpecFake{runner: w.d.rn}
	fs.add(wkA, "active") // owner epoch 0
	idx := 1
	fs.mu.Lock()
	p := fs.projects[wkA]
	p.SubnetIndex = &idx
	fs.projects[wkA] = p
	fs.mu.Unlock()
	w.d.mu.Lock()
	w.d.pending[wkA] = true
	w.d.mu.Unlock()
	w.d.roundFunctions(context.Background())
	if len(rf.specs) != 1 || len(rf.specs[0]) != 1 {
		t.Fatalf("specs %v; want the project's runtime passed", rf.specs)
	}
	if s := rf.specs[0][0]; s.Ref != wkA || s.Functions == nil || s.Functions.Asleep || s.Stopped {
		t.Errorf("not started: %+v", s)
	}
}

// Whether the node is declared lost has three answers. A node in no fleet is
// not lost, whatever its engine would say, and reads nothing for it. A read
// that worked is the answer. A read that failed (the store, a membership
// that does not load) is unknown: an ask is refused with fleet.ErrLostUnknown,
// the adoption starts nothing and the functions round is skipped.
func TestNodeLost_NoFleetReadOrUnknown(t *testing.T) {
	ctx := context.Background()
	down := errors.New("store down")
	for _, c := range []struct {
		name          string
		e             lostEngine
		lost, unknown bool
	}{
		{"a node in no fleet", lostEngine{lost: true, err: down}, false, false},
		{"read: not lost", lostEngine{member: true}, false, false},
		{"read: lost", lostEngine{lost: true, member: true}, true, false},
		{"unknown", lostEngine{lost: true, err: down, member: true}, false, true},
	} {
		w, fs := memberWorld(t)
		c.e.fakeFleet = fakeFleet{fs}
		w.d.fleet = c.e
		rf := &fnRoundFake{wakeFake: &wakeFake{fakeAgent: w.ag}}
		w.d.ag = rf
		w.d.rn = fnSpecFake{runner: w.d.rn}
		fs.add(wkA, "active") // owner epoch 0
		idx := 1
		fs.mu.Lock()
		p := fs.projects[wkA]
		p.SubnetIndex = &idx
		fs.projects[wkA] = p
		fs.mu.Unlock()

		lost, err := (ops{w.d}).NodeLost(ctx)
		if lost != c.lost || errors.Is(err, fleet.ErrLostUnknown) != c.unknown || (err != nil) != c.unknown {
			t.Errorf("%s: NodeLost %v, %v", c.name, lost, err)
		}
		_, err = (ops{w.d}).Submit(ctx, "restart", wkA, json.RawMessage(`{}`))
		if errors.Is(err, adminapi.ErrNodeLost) != c.lost || errors.Is(err, fleet.ErrLostUnknown) != c.unknown {
			t.Errorf("%s: a restart was answered %v", c.name, err)
		}
		w.d.mu.Lock()
		w.d.pending[wkB] = true
		w.d.mu.Unlock()
		fs.add(wkB, "active")
		w.d.adoptOne(ctx, wkB, false)
		if started := w.c.count("EnsureCluster:"+wkB) > 0; started != (!c.lost && !c.unknown) {
			t.Errorf("%s: the adoption started the project: %v", c.name, started)
		}
		w.d.roundFunctions(ctx)
		switch {
		case c.unknown && len(rf.specs) != 0:
			t.Errorf("%s: the functions round ran: %v", c.name, rf.specs)
		case !c.unknown && len(rf.specs) != 1:
			t.Errorf("%s: functions rounds %d", c.name, len(rf.specs))
		case c.lost && len(rf.specs[0]) != 0:
			t.Errorf("%s: runtimes passed %v", c.name, rf.specs[0])
		}
	}
}
