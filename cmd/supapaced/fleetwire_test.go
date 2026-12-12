package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/store"
)

// The daemon's store is the one the checks record an admission in.
var _ admittedStore = (*store.Store)(nil)

// A node whose identity does not load — its sealed key is there and does not
// open — serves no claimed project and pages for each, at a start and in the
// periodic check; nothing is fenced. Control: any other failure of the gate
// decides nothing and pages nothing.
func TestFleetCheck_KeyThatDoesNotOpenPagesAndHoldsBack(t *testing.T) {
	noKey := fmt.Errorf("%w: the node's fleet key: it does not open", fleet.ErrNoIdentity)
	for _, c := range []struct {
		name string
		err  error
		page bool
	}{{"the key does not open", noKey, true}, {"control: the store is down", errors.New("store down"), false}} {
		for _, path := range []string{"start", "periodic"} {
			w, fs := memberWorld(t) // the membership and the sealed key are in place
			fs.claimed(refN(1), 2, fleet.GateResult{}, c.err)
			if path == "start" {
				if started, served := adopt(w, refN(1)); started || served {
					t.Errorf("%s, %s: started %v, served %v", c.name, path, started, served)
				}
			} else {
				w.d.fleetRecheck(context.Background())
			}
			fenced, alerts, _ := fs.snapshot()
			if len(fenced) != 0 || slices.Contains(alerts, refN(1)+":"+alertNodeKey) != c.page {
				t.Errorf("%s, %s: fenced %q, alerts %q", c.name, path, fenced, alerts)
			}
		}
	}
}

// A fence drains the project's route when it is decided, from the spec that
// needs no secret: a project whose full spec cannot be built is closed all
// the same.
func TestFence_DrainsAtDecisionWithoutTheFullSpec(t *testing.T) {
	w, fs := memberWorld(t)
	ref := refN(1)
	fs.claimed(ref, 2, fleet.GateResult{State: fleet.GateFence, Cause: "owners/" + ref + "/1.release"}, nil)
	w.ag.mu.Lock()
	w.ag.routes[ref] = "active"
	w.ag.mu.Unlock()
	w.rn.specErr = errors.New("the project's keys are gone")
	w.d.fleetRecheck(context.Background())
	if fs.state(ref) != "fenced" || w.ag.route(ref) != "draining" {
		t.Fatalf("state %s, route %q", fs.state(ref), w.ag.route(ref))
	}
}

// A project fenced while its adoption runs is not made active by that
// adoption. Control: without the fence the same adoption serves it.
func TestAdopt_FencedMeanwhileIsNotExposed(t *testing.T) {
	for _, fenced := range []bool{true, false} {
		w, fs := memberWorld(t)
		ref := refN(1)
		fs.claimed(ref, 2, fleet.GateResult{State: fleet.GatePass}, nil)
		w.ag.ensurePostgREST = func(ctx context.Context, _ agent.Spec) error {
			if fenced { // the periodic check's decision, between the adoption's gate and its route
				w.d.fence(ctx, fs, ref, "owners/"+ref+"/1.release")
			}
			return nil
		}
		_, served := adopt(w, ref)
		if served == fenced {
			t.Errorf("fenced %v: served %v, route %q", fenced, served, w.ag.route(ref))
		}
		if fenced && w.c.count("SetRoute:"+ref+":active") != 0 {
			t.Error("the adoption wrote the route active after the fence")
		}
	}
}

// The projects a node served before it was in a fleet are brought into the
// ledger by the node's periodic round: it signs their first claims, for the
// coordinator to publish. Control: a node in no fleet signs nothing.
func TestFleetCheckLoop_SignsTheClaimsOfExistingProjects(t *testing.T) {
	for _, member := range []bool{true, false} {
		e := newEngineNode(t)
		e.st.project(fleetRefA, "active", 0)
		d := e.f.d
		d.retryEvery = time.Millisecond
		if member {
			d.fleet = e.f
		}
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		d.fleetCheckLoop(ctx)
		cancel()
		if _, err := e.st.GetFleetToken(context.Background(), fleetRefA, 1, "claim"); (err == nil) != member {
			t.Errorf("member %v: the project's first claim: %v", member, err)
		}
	}
}

// Once the coordinator has published a first claim and tells the node, the
// node takes the project into the fleet at once: the published route ends by
// reading its own claims back.
func TestFleetPublished_TakesExistingProjectsIn(t *testing.T) {
	ctx := context.Background()
	e := newEngineNode(t)
	e.st.project(fleetRefA, "active", 0)
	d := e.f.d
	d.fleet = e.f
	d.fleetClaimExisting(ctx) // the round: signs the claim
	tok, err := e.st.GetFleetToken(ctx, fleetRefA, 1, "claim")
	if err != nil {
		t.Fatalf("the first claim: %v", err)
	}
	if p := e.st.projects[fleetRefA]; p.OwnerEpoch != 0 {
		t.Fatalf("control: owned at epoch %d before the claim is in the ledger", p.OwnerEpoch)
	}
	e.put(tok.Body) // the coordinator publishes it
	st := &ownStore{pending: []store.FleetToken{tok}}
	d.st = st
	key := fleet.ProjectKey(fleet.TypeClaim, fleetRefA, 1)
	rows, err := (ops{d}).FleetPublished(ctx, []string{key})
	if err != nil || len(rows) != 1 || rows[0].State != "valid" || !slices.Contains(st.marked, key) {
		t.Fatalf("published: %+v %v, marked %q", rows, err, st.marked)
	}
	if p := e.st.projects[fleetRefA]; p.OwnerEpoch != 1 {
		t.Fatalf("after the published route the project is owned at epoch %d, want 1", p.OwnerEpoch)
	}
}

// The worker has the node's fleet membership and its sealer before it
// resumes an operation, with or without backup jobs, and the project records; the periodic check runs
// beside the other loops: a served project is read once at its adoption and
// once more by the check's first round.
func TestServe_FleetWiredBeforeTheWorker(t *testing.T) {
	w, fs := memberWorld(t)
	fs.claimed(refN(1), 2, fleet.GateResult{State: fleet.GatePass}, nil)
	inner := w.d.connect
	w.d.connect = func(ctx context.Context) (*backend, error) {
		be, err := inner(ctx)
		if err == nil {
			be.st = fs
		}
		return be, err
	}
	w.d.retryEvery = 5 * time.Millisecond
	w.start()
	reads := func() int {
		fs.fmu.Lock()
		defer fs.fmu.Unlock()
		return fs.reads[refN(1)]
	}
	eventually(t, 5*time.Second, "the adoption's read and the periodic check's", func() bool {
		return w.c.index("Run") >= 0 && w.ag.route(refN(1)) == "active" && reads() >= 2
	})
	w.c.before(t, "SetFleet:true", "SetSealer:false", "SetRecords:false", "ResumeAll", "Run")
}

// sweptStore counts the import sweep's reads of the stale imports.
type sweptStore struct {
	*fleetFakeStore
	swept atomic.Int64
}

func (s *sweptStore) StaleImports(context.Context, time.Duration) ([]string, error) {
	s.swept.Add(1)
	return nil, nil
}
func (s *sweptStore) GetOperation(context.Context, int64) (store.Operation, error) {
	return store.Operation{}, store.ErrNotFound
}
func (s *sweptStore) PutFleetToken(context.Context, store.FleetToken) error { return store.ErrConflict }
func (s *sweptStore) GetFleetToken(context.Context, string, int64, string) (store.FleetToken, error) {
	return store.FleetToken{}, store.ErrNotFound
}
func (s *sweptStore) DeleteFleetToken(context.Context, string, int64, string) error { return nil }
func (s *sweptStore) ImportEpoch(context.Context, string) (int64, error)            { return 0, store.ErrNotFound }
func (s *sweptStore) SubmitImport(context.Context, string, store.ImportOptions) (int64, error) {
	return 0, store.ErrConflict
}
func (s *sweptStore) SubmitImportPromote(context.Context, string, string) (int64, error) {
	return 0, store.ErrConflict
}
func (s *sweptStore) GiveBack(context.Context, string, store.FleetToken, store.FleetToken) error {
	return store.ErrConflict
}
func (s *sweptStore) GiveBackWiped(context.Context, string, store.FleetToken, store.FleetToken) error {
	return store.ErrConflict
}
func (s *sweptStore) PutImportClaim(context.Context, store.FleetToken) error {
	return store.ErrConflict
}
func (s *sweptStore) SubmitImportWipe(context.Context, string) (int64, error) {
	return 0, store.ErrConflict
}

var _ importStore = (*sweptStore)(nil)
var _ importStore = (*store.Store)(nil)

// A member node sweeps its stale imports from its start, beside the other
// loops.
func TestServe_ImportSweepRuns(t *testing.T) {
	w, fs := memberWorld(t)
	ss := &sweptStore{fleetFakeStore: fs}
	inner := w.d.connect
	w.d.connect = func(ctx context.Context) (*backend, error) {
		be, err := inner(ctx)
		if err == nil {
			be.st = ss
		}
		return be, err
	}
	w.d.sealer, w.d.records = &impSealer{}, &impRecords{}
	w.start()
	eventually(t, 5*time.Second, "the sweep's first round", func() bool { return ss.swept.Load() >= 1 })
}

// What the move's routes need, the daemon's operations and the store have.
var (
	_ adminapi.FleetMoveOutOps = ops{}
	_ moveStore                = (*store.Store)(nil)
)

// The engine says the node is lost only while the node stores its own
// declaration and that declaration is valid: none stored, or another node's
// stored in its place, is not lost.
func TestFleetEngine_LostOnlyOnItsOwnValidDeclaration(t *testing.T) {
	ctx := context.Background()
	e := newEngineNode(t)
	if lost, err := e.f.Lost(ctx); err != nil || lost {
		t.Fatalf("no declaration stored: %v %v", lost, err)
	}
	e.token("", 0, "lost", e.sign(e.root, fleet.Object{Type: fleet.TypeLost, Fleet: e.m.Fleet, Node: "node-b", Enrol: fleet.HashOf(e.enrol)}))
	if lost, err := e.f.Lost(ctx); err != nil || lost {
		t.Fatalf("another node's declaration stored: %v %v", lost, err)
	}
	// A read that finds the node's own declaration valid stores it.
	e = newEngineNode(t)
	e.put(e.declaration())
	lk := fleet.LostKey(e.m.Node)
	if v, err := e.f.Judge(ctx, lk); err != nil || v[lk].State != fleet.Valid {
		t.Fatalf("judged: %+v %v", v, err)
	}
	if lost, err := e.f.Lost(ctx); err != nil || !lost {
		t.Fatalf("its own declaration read as valid: %v %v", lost, err)
	}
}

// A node that stores its own valid loss declaration stops every tenant
// container at each round of its check, whatever state the rows are in: a
// row moved to another node is read by no check and taken by no fence.
// Control: without the declaration nothing is stopped.
func TestFleetCheckLoop_LostNodeStopsEveryTenant(t *testing.T) {
	for _, lost := range []bool{true, false} {
		w, fs := memberWorld(t)
		fs.add("r1", "moved")
		fs.lost.Store(lost)
		w.d.retryEvery = time.Millisecond
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); w.d.fleetCheckLoop(ctx) }()
		if lost {
			eventually(t, 5*time.Second, "the tenants stopped", func() bool { return w.c.count("StopAllTenants") >= 2 })
		} else {
			time.Sleep(50 * time.Millisecond)
		}
		cancel()
		<-done
		if n := w.c.count("StopAllTenants"); !lost && n != 0 {
			t.Fatalf("control: the tenants were stopped %d times", n)
		}
	}
}
