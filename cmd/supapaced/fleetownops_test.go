package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/store"
)

const ownRef = "abcdefghij0123456789"

type ownStore struct {
	refStore
	pending []store.FleetToken
	marked  []string
	issuer  *store.DashboardIssuer
	adm     store.FleetAdmission
	node    string
}

func (s *ownStore) PendingFleetTokens(context.Context) ([]store.FleetToken, error) {
	return s.pending, nil
}

func (s *ownStore) MarkFleetTokenPublished(_ context.Context, ref string, epoch int64, kind string) error {
	s.marked = append(s.marked, fleet.ProjectKey(fleet.Type(kind), ref, uint64(epoch)))
	return nil
}

func (s *ownStore) FleetAdmission(_ context.Context, node string) (store.FleetAdmission, error) {
	s.node = node
	return s.adm, nil
}

func (s *ownStore) GetDashboardIssuer(context.Context) (store.DashboardIssuer, error) {
	if s.issuer == nil {
		return store.DashboardIssuer{}, store.ErrNotFound
	}
	return *s.issuer, nil
}

type ownFleet struct {
	verdicts map[string]fleet.Verdict
	asked    []string
	err      error
}

func (f *ownFleet) Member() bool { return true }
func (f *ownFleet) Self() string { return "a" }
func (f *ownFleet) Sign(context.Context, fleet.Object) ([]byte, error) {
	return nil, fleet.ErrNotBuilt
}
func (f *ownFleet) Gate(context.Context, string, uint64) (fleet.GateResult, error) {
	return fleet.GateResult{}, fleet.ErrNotBuilt
}
func (f *ownFleet) Judge(_ context.Context, keys ...string) (map[string]fleet.Verdict, error) {
	f.asked = keys
	return f.verdicts, f.err
}

// ownDaemon is a daemon on a temporary root that is in a fleet.
func ownDaemon(t *testing.T, member bool) (*daemon, *ownStore, *ownFleet) {
	t.Helper()
	p := nodecfg.Paths{Root: t.TempDir()}
	if member {
		m := offsite.FleetMember{Fleet: "f1", Node: "a", RootPub: string(make([]byte, 0)) + "00000000000000000000000000000000000000000000000000000000000000aa",
			Ledger: offsite.LedgerLocation{Endpoint: "https://l.example.test:9000", Region: "us-east-1", PathStyle: true, Bucket: "ledger"},
			Addrs:  []string{"192.0.2.1"}}
		b, _ := json.Marshal(m)
		if err := os.MkdirAll(filepath.Dir(p.FleetJSON()), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.FleetJSON(), b, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	st, fl := &ownStore{}, &ownFleet{verdicts: map[string]fleet.Verdict{}}
	return &daemon{p: p, cfg: nodecfg.Config{NodeID: "local", PoolerLabel: "pool", DashboardMCP: true}, st: st, fleet: fl}, st, fl
}

func TestFleetOwnOps_Self(t *testing.T) {
	d, st, _ := ownDaemon(t, true)
	st.adm = store.FleetAdmission{MemAllocMB: 100, MemUsedMB: 40, PidsAlloc: 9, PidsUsed: 3, ConnAlloc: 50, ConnUsed: 20, FreeSlices: 7}
	st.issuer = &store.DashboardIssuer{Issuer: "https://idp.example.test"}
	s, err := (ops{d}).FleetSelf(context.Background())
	if err != nil || s.Node != "a" || s.Fleet != "f1" || s.Schema != store.SchemaVersion() || s.Arch == "" || s.Image == "" ||
		s.Admission.FreeSlices != 7 || s.Admission.MemUsedMB != 40 || s.Admission.ConnUsed != 20 || s.Admission.PidsAlloc != 9 ||
		!s.Services.Pooler || !s.Services.MCP || s.Services.Issuer != "https://idp.example.test" || st.node != "local" {
		t.Fatalf("%+v %v (store asked for node %q)", s, err, st.node)
	}
	// An unset issuer is "", not an error; a node with no pooler label offers none.
	st.issuer, d.cfg.PoolerLabel = nil, ""
	if s, err = (ops{d}).FleetSelf(context.Background()); err != nil || s.Services.Issuer != "" || s.Services.Pooler {
		t.Fatalf("%+v %v", s, err)
	}
	// Outside a fleet: the typed error the API turns into 409.
	d2, _, _ := ownDaemon(t, false)
	if _, err = (ops{d2}).FleetSelf(context.Background()); !errors.Is(err, adminapi.ErrNotInFleet) {
		t.Fatalf("not in a fleet: %v", err)
	}
}

func ownToken(kind string, epoch int64, body string) store.FleetToken {
	return store.FleetToken{Ref: ownRef, Epoch: epoch, Kind: kind, Body: []byte(body)}
}

func TestFleetOwnOps_Pending(t *testing.T) {
	d, st, _ := ownDaemon(t, true)
	st.pending = []store.FleetToken{ownToken("claim", 1, "c1"), ownToken("release", 1, "r1"), ownToken("offer", 2, "o")}
	got, err := (ops{d}).FleetPending(context.Background())
	if err != nil || len(got) != 2 || got[0].Key != "owners/"+ownRef+"/1.claim" || got[1].Key != "owners/"+ownRef+"/1.release" ||
		got[0].Hash != fleet.HashOf([]byte("c1")).String() || string(got[0].Body) != "c1" {
		t.Fatalf("%+v %v (an offer is never listed, the order is the store's)", got, err)
	}
	d2, _, _ := ownDaemon(t, false)
	if _, err = (ops{d2}).FleetPending(context.Background()); !errors.Is(err, adminapi.ErrNotInFleet) {
		t.Fatalf("not in a fleet: %v", err)
	}
}

// Only a key judged valid, holding this node's own bytes, is marked
// published. Controls: the valid one is marked; the others, each by its own
// reason, are not.
func TestFleetPublished_MarksOnlyValid(t *testing.T) {
	ctx := context.Background()
	d, st, fl := ownDaemon(t, true)
	mine, other, wrong, unread := ownToken("claim", 1, "mine"), ownToken("release", 1, "other"), ownToken("claim", 2, "wrong"), ownToken("tomb", 1, "unread")
	st.pending = []store.FleetToken{mine, other, wrong, unread}
	key := func(t store.FleetToken) string { k, _ := pendingKey(t); return k }
	fl.verdicts = map[string]fleet.Verdict{
		key(mine):   {State: fleet.Valid, Hash: fleet.HashOf(mine.Body)},
		key(other):  {State: fleet.Invalid, Reason: fleet.ReasonNotOwner, Hash: fleet.HashOf(other.Body)},
		key(wrong):  {State: fleet.Valid, Hash: fleet.HashOf([]byte("another node's"))},
		key(unread): {State: fleet.Unknown, Reason: fleet.ReasonUnreadable},
	}
	keys := []string{key(mine), key(other), key(wrong), key(unread), "nodes/a.enrol"} // the last: the engine answers nothing
	rows, err := (ops{d}).FleetPublished(ctx, keys)
	if err != nil || len(rows) != 5 {
		t.Fatalf("%+v %v", rows, err)
	}
	for i, w := range []string{"valid", "invalid", "valid", "unknown", "unknown"} {
		if rows[i].State != w || rows[i].Key != keys[i] {
			t.Errorf("row %d: %+v, want %s", i, rows[i], w)
		}
	}
	if rows[1].Reason != string(fleet.ReasonNotOwner) {
		t.Errorf("reason lost: %+v", rows[1])
	}
	if !slices.Equal(st.marked, []string{key(mine)}) {
		t.Errorf("marked %v, want only %s", st.marked, key(mine))
	}
	if !slices.Equal(fl.asked, keys) {
		t.Errorf("judged %v", fl.asked)
	}
	// A key valid and not pending (already published) marks nothing and is no error.
	st.marked, st.pending = nil, nil
	if _, err = (ops{d}).FleetPublished(ctx, keys[:1]); err != nil || len(st.marked) != 0 {
		t.Errorf("%v %v", err, st.marked)
	}
	// A verdict of no known state is unknown and marks nothing (no panic).
	st.pending, fl.verdicts = []store.FleetToken{mine}, map[string]fleet.Verdict{key(mine): {State: fleet.State(9), Hash: fleet.HashOf(mine.Body)}}
	if rows, err := (ops{d}).FleetPublished(ctx, keys[:1]); err != nil || len(rows) != 1 || rows[0].State != "unknown" || len(st.marked) != 0 {
		t.Errorf("%+v %v %v", rows, err, st.marked)
	}
	// An engine that cannot read answers an error, and nothing is marked.
	st.pending, fl.err = []store.FleetToken{mine}, errors.New("no read")
	if _, err = (ops{d}).FleetPublished(ctx, keys[:1]); err == nil || len(st.marked) != 0 {
		t.Errorf("%v %v", err, st.marked)
	}
	// No engine, or a node that is no member: not in a fleet.
	d.fleet = nil
	if _, err = (ops{d}).FleetPublished(ctx, keys[:1]); !errors.Is(err, adminapi.ErrNotInFleet) {
		t.Errorf("no engine: %v", err)
	}
}
