package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/store"
)

const mvRef = "abcdefghij0123456789"

// mvStore is the store as the move's routes use it, in memory. The embedded
// refStore is nil: the routes call none of it beyond what is defined here.
type mvStore struct {
	refStore
	mu       sync.Mutex
	project  store.Project
	settings store.ProjectSettings
	opsOf    []store.Operation // newest first
	tokens   map[string][]byte
	duties   []store.MoveDuty
	fns      int
	mcp      bool
	issuer   string

	lastID     int64
	lastTarget string
	last       store.MoveOutResult
	lastErr    error

	calls     []string // every write, in order
	submitErr error
}

func mvKey(ref string, epoch int64, kind string) string {
	return fmt.Sprintf("%s/%d/%s", ref, epoch, kind)
}

func (s *mvStore) GetProject(_ context.Context, ref string) (store.Project, error) {
	if ref != s.project.Ref {
		return store.Project{}, store.ErrNotFound
	}
	return s.project, nil
}
func (s *mvStore) ListOperations(context.Context, string) ([]store.Operation, error) {
	return s.opsOf, nil
}
func (s *mvStore) GetSettings(context.Context, string) (store.ProjectSettings, error) {
	return s.settings, nil
}
func (s *mvStore) ListFunctions(context.Context, string) ([]store.Function, error) {
	return make([]store.Function, s.fns), nil
}
func (s *mvStore) MCPOn(context.Context, string) (bool, error) { return s.mcp, nil }
func (s *mvStore) GetDashboardIssuer(context.Context) (store.DashboardIssuer, error) {
	if s.issuer == "" {
		return store.DashboardIssuer{}, store.ErrNotFound
	}
	return store.DashboardIssuer{Issuer: s.issuer}, nil
}
func (s *mvStore) MoveDuties(context.Context, string) ([]store.MoveDuty, error) { return s.duties, nil }
func (s *mvStore) write(format string, args ...any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, fmt.Sprintf(format, args...))
	return s.submitErr
}
func (s *mvStore) SubmitMoveOut(_ context.Context, ref, target string, offer []byte) (int64, error) {
	return 41, s.write("move-out %s %s %s", ref, target, offer)
}
func (s *mvStore) LastMoveOut(context.Context, string) (int64, string, store.MoveOutResult, error) {
	return s.lastID, s.lastTarget, s.last, s.lastErr
}
func (s *mvStore) CommitRelease(_ context.Context, ref, target string, t store.FleetToken) error {
	if err := s.write("commit %s %s", ref, target); err != nil {
		return err
	}
	s.tokens[mvKey(ref, t.Epoch, t.Kind)] = t.Body
	s.project.State, s.project.MovedTo = "moved", target
	return nil
}
func (s *mvStore) SubmitMoveResume(_ context.Context, ref string, epoch int64) (int64, error) {
	return 42, s.write("move-resume %s %d", ref, epoch)
}
func (s *mvStore) SubmitMoveCleanup(_ context.Context, ref string) (int64, error) {
	return 43, s.write("move-cleanup %s", ref)
}
func (s *mvStore) GetFleetToken(_ context.Context, ref string, epoch int64, kind string) (store.FleetToken, error) {
	b, ok := s.tokens[mvKey(ref, epoch, kind)]
	if !ok {
		return store.FleetToken{}, store.ErrNotFound
	}
	return store.FleetToken{Ref: ref, Epoch: epoch, Kind: kind, Body: b}, nil
}
func (s *mvStore) PutFleetToken(_ context.Context, t store.FleetToken) error {
	if err := s.write("token %s", mvKey(t.Ref, t.Epoch, t.Kind)); err != nil {
		return err
	}
	s.tokens[mvKey(t.Ref, t.Epoch, t.Kind)] = t.Body
	return nil
}
func (s *mvStore) RaiseAlert(_ context.Context, subject, code, severity string, _ map[string]int64) error {
	return s.write("alert %s %s %s", subject, code, severity)
}

// mvFleet is the node's membership: it signs with its own key and answers
// the gate as set.
type mvFleet struct {
	member bool
	key    ed25519.PrivateKey
	gate   fleet.GateResult
	gated  int
}

func (f *mvFleet) Member() bool { return f.member }
func (f *mvFleet) Self() string { return "node-a" }
func (f *mvFleet) Sign(_ context.Context, o fleet.Object) ([]byte, error) {
	o.Fleet, o.Signer, o.SignerEnrol = "testfleet", "node-a", fleet.Hash{1}
	return fleet.Sign(f.key, o)
}
func (f *mvFleet) Gate(context.Context, string, uint64) (fleet.GateResult, error) {
	f.gated++
	return f.gate, nil
}
func (f *mvFleet) Judge(context.Context, ...string) (map[string]fleet.Verdict, error) {
	return nil, errors.New("not asked by these routes")
}

// mvRecords exports a body naming set and writes a record of rows.
type mvRecords struct {
	checkErr  error    // what CheckRecord answers
	checked   []string // the set of each CheckRecord
	set       string
	rows      int
	hash      fleet.Hash
	exportErr error
	asked     []string // the set of each WriteRecord
}

func (r *mvRecords) ExportBody(context.Context, string) ([]byte, error) {
	return []byte(`{"set":"` + r.set + `"}`), r.exportErr
}
func (r *mvRecords) ImportBody(context.Context, string, []byte, store.ImportOptions) error {
	return nil
}
func (r *mvRecords) WriteRecord(_ context.Context, _, set string, w io.Writer) (fleet.Hash, int, error) {
	r.asked = append(r.asked, set)
	io.WriteString(w, "the record\n")
	return r.hash, r.rows, nil
}
func (r *mvRecords) CheckRecord(_ context.Context, _, set string) error {
	r.checked = append(r.checked, set)
	return r.checkErr
}
func (r *mvRecords) LoadRecord(context.Context, string, string, io.Reader, fleet.Hash) (int, error) {
	return 0, nil
}

type mvEnv struct {
	st  *mvStore
	fl  *mvFleet
	rec *mvRecords
	bk  *fakeJobs
	d   *daemon
	o   ops
}

// newMvEnv is a fleet node whose off-site store is declared, with one
// active project with backups, claimed at epoch 1 by this node.
func newMvEnv(t *testing.T) *mvEnv {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &mvEnv{fl: &mvFleet{member: true, key: key, gate: fleet.GateResult{State: fleet.GatePass}},
		rec: &mvRecords{set: "20261118-104332F", rows: 3, hash: fleet.Hash{0xab}}, bk: &fakeJobs{c: &calls{}, state: offsite.StateDeclared}}
	e.st = &mvStore{tokens: map[string][]byte{},
		project: store.Project{Ref: mvRef, State: "active", OwnerEpoch: 1, Config: store.ProjectConfig{Layout: 2}}}
	claim, err := e.fl.Sign(context.Background(), fleet.Object{Type: fleet.TypeClaim, Ref: mvRef, Epoch: 1, Kind: fleet.KindCreate})
	if err != nil {
		t.Fatal(err)
	}
	e.st.tokens[mvKey(mvRef, 1, "claim")] = claim
	e.d = &daemon{cfg: nodecfg.Config{}, be: &backend{bk: e.bk}, st: e.st, fleet: e.fl, records: e.rec, pending: map[string]bool{}}
	e.o = ops{e.d}
	return e
}

// parked makes the project parked with a finished move-out to node-b.
func (e *mvEnv) parked() {
	e.st.project.State = "parked"
	e.st.lastID, e.st.lastTarget = 40, "node-b"
	e.st.last = store.MoveOutResult{Epoch: 1, LSN: "0/6000028", Set: "20261118-104332F", BundleBytes: 6}
	e.st.last.Record.Hash, e.st.last.Record.Rows = fleet.Hash{0xab}.String(), 3
	e.st.tokens[mvKey(mvRef, 1, "bundle")] = []byte("bundle")
}

func codes(p adminapi.MovePreflight) string {
	var out []string
	for _, r := range p.Refusals {
		out = append(out, r.Code)
	}
	return strings.Join(out, ",")
}

// The preflight changes nothing and names every reason a project stays:
// each beside the project that may move.
func TestMovePreflight(t *testing.T) {
	ctx := context.Background()
	e := newMvEnv(t)
	e.st.settings.Services.Realtime = &store.RealtimeSettings{}
	e.st.fns, e.st.mcp, e.st.issuer = 2, true, "https://issuer.test"
	p, err := e.o.MovePreflight(ctx, mvRef)
	want := adminapi.MoveUses{Realtime: true, MCP: true, Functions: 2, Issuer: "https://issuer.test"}
	if err != nil || len(p.Refusals) != 0 || p.Refusals == nil || p.State != "active" || p.OwnerEpoch != 1 || p.Uses != want ||
		p.Set != "20261118-104332F" || p.RecordRows != 3 || strings.Join(e.rec.asked, ",") != "20261118-104332F" {
		t.Fatalf("%+v %v, record asked for %v", p, err, e.rec.asked)
	}
	if len(e.st.calls) != 0 {
		t.Fatalf("the preflight wrote: %v", e.st.calls)
	}
	for name, c := range map[string]struct {
		spoil func(e *mvEnv)
		code  string
	}{
		"parked":              {func(e *mvEnv) { e.st.project.State = "parked" }, "not_active"},
		"not adopted":         {func(e *mvEnv) { e.d.pending[mvRef] = true }, "not_adopted"},
		"no claim":            {func(e *mvEnv) { e.st.project.OwnerEpoch = 0 }, "not_claimed"},
		"a duty":              {func(e *mvEnv) { e.st.duties = []store.MoveDuty{{Code: "read_only", Detail: "x"}} }, "read_only"},
		"storage":             {func(e *mvEnv) { e.st.settings.Services.Storage = &store.StorageSettings{} }, "storage"},
		"no backups":          {func(e *mvEnv) { e.st.project.Config.Layout = 1 }, "no_backups"},
		"off-site undeclared": {func(e *mvEnv) { e.bk.state = offsite.StatePartial }, "offsite_partial"},
		"no export":           {func(e *mvEnv) { e.d.records = nil }, "not_built"},
		"no set to carry":     {func(e *mvEnv) { e.rec.exportErr = errors.New("no backup set is listed") }, "no_set"},
		"a record too large":  {func(e *mvEnv) { e.rec.rows = fleet.MaxRecordRows + 1 }, "record_too_large"},
		// A row the node it moves to would not fetch; a check that fails for
		// another reason says nothing of the rows.
		"a row that pins nothing":     {func(e *mvEnv) { e.rec.checkErr = fmt.Errorf("%w (a/key)", store.ErrRecordUnhashed) }, "set_unpinned"},
		"rows that cannot be checked": {func(e *mvEnv) { e.rec.checkErr = errors.New("the store did not answer") }, "no_set"},
	} {
		e := newMvEnv(t)
		c.spoil(e)
		if p, err := e.o.MovePreflight(ctx, mvRef); err != nil || codes(p) != c.code {
			t.Errorf("%s: refusals %q (%v), want %s", name, codes(p), err, c.code)
		}
	}
	e = newMvEnv(t)
	e.rec.checkErr = fmt.Errorf("%w (a/key)", store.ErrRecordUnhashed)
	if p, err := e.o.MovePreflight(ctx, mvRef); err != nil || len(p.Refusals) != 1 || !strings.Contains(p.Refusals[0].Detail, "new full backup") ||
		strings.Join(e.rec.checked, ",") != "20261118-104332F" {
		t.Errorf("unpinned rows: %+v %v, checked %v", p, err, e.rec.checked)
	}
	e = newMvEnv(t)
	e.rec.rows = fleet.MaxRecordRows
	if p, err := e.o.MovePreflight(ctx, mvRef); err != nil || len(p.Refusals) != 0 {
		t.Errorf("a record at its bound: %+v %v", p, err)
	}
	e.fl.member = false
	if _, err := e.o.MovePreflight(ctx, mvRef); !errors.Is(err, adminapi.ErrNotInFleet) {
		t.Errorf("outside a fleet: %v", err)
	}
	e.fl.member = true
	if _, err := e.o.MovePreflight(ctx, "zzzzzzzzzzzzzzzzzzzz"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an unknown project: %v", err)
	}
}

// A move-out is queued for another node's offer; this node itself, a project
// that uses Storage and one not yet adopted are refused before the store.
func TestMoveOut_Op(t *testing.T) {
	ctx := context.Background()
	e := newMvEnv(t)
	id, err := e.o.MoveOut(ctx, mvRef, "node-b", []byte("offer"))
	if err != nil || id != 41 || strings.Join(e.st.calls, "|") != "move-out "+mvRef+" node-b offer" {
		t.Fatalf("%d %v %v", id, err, e.st.calls)
	}
	for name, spoil := range map[string]func(e *mvEnv) string{
		"this node":     func(*mvEnv) string { return "node-a" },
		"storage":       func(e *mvEnv) string { e.st.settings.Services.Storage = &store.StorageSettings{}; return "node-b" },
		"not adopted":   func(e *mvEnv) string { e.d.pending[mvRef] = true; return "node-b" },
		"not in fleet":  func(e *mvEnv) string { e.fl.member = false; return "node-b" },
		"no membership": func(e *mvEnv) string { e.d.fleet = nil; return "node-b" },
	} {
		e := newMvEnv(t)
		target := spoil(e)
		if _, err := e.o.MoveOut(ctx, mvRef, target, []byte("offer")); err == nil || len(e.st.calls) != 0 {
			t.Errorf("%s: %v, store calls %v", name, err, e.st.calls)
		}
	}
}

// The release signs what the finished move-out recorded, authorised by this
// node's claim, and commits it; asked again it answers the stored release.
func TestMoveRelease_Op(t *testing.T) {
	ctx := context.Background()
	e := newMvEnv(t)
	e.st.lastErr = fmt.Errorf("%w: the project has no move-out", store.ErrConflict)
	if _, err := e.o.MoveRelease(ctx, mvRef, "node-b"); !errors.Is(err, store.ErrConflict) || len(e.st.calls) != 0 {
		t.Fatalf("without a finished move-out: %v %v", err, e.st.calls)
	}
	e.st.lastErr = nil
	e.parked()
	if _, err := e.o.MoveRelease(ctx, mvRef, "node-c"); !errors.Is(err, store.ErrConflict) || len(e.st.calls) != 0 {
		t.Fatalf("another target than the move-out's: %v %v", err, e.st.calls)
	}
	rel, err := e.o.MoveRelease(ctx, mvRef, "node-b")
	if err != nil {
		t.Fatal(err)
	}
	o, err := fleet.Decode(rel.Body)
	if err != nil {
		t.Fatal(err)
	}
	if o.Type != fleet.TypeRelease || o.Ref != mvRef || o.Epoch != 1 || o.Target != "node-b" || o.LSN != "0/6000028" || o.Record != (fleet.Hash{0xab}) ||
		o.Auth != fleet.HashOf(e.st.tokens[mvKey(mvRef, 1, "claim")]) || o.Signer != "node-a" {
		t.Fatalf("release %+v", o)
	}
	if rel.Key != "owners/"+mvRef+"/1.release" || rel.Hash != fleet.HashOf(rel.Body).String() || rel.Operation != 40 ||
		strings.Join(e.st.calls, "|") != "commit "+mvRef+" node-b" || !bytes.Equal(e.st.tokens[mvKey(mvRef, 1, "release")], rel.Body) {
		t.Fatalf("answer %+v, calls %v", rel, e.st.calls)
	}
	// Moved: the same answer again, nothing signed or written; another target is refused.
	again, err := e.o.MoveRelease(ctx, mvRef, "node-b")
	if err != nil || !bytes.Equal(again.Body, rel.Body) || again.Key != rel.Key || len(e.st.calls) != 1 {
		t.Fatalf("again: %v, calls %v", err, e.st.calls)
	}
	if _, err := e.o.MoveRelease(ctx, mvRef, "node-c"); !errors.Is(err, store.ErrReleased) {
		t.Fatalf("a second target: %v", err)
	}
	// A commit the store refuses is the answer, and nothing is handed out.
	e = newMvEnv(t)
	e.parked()
	e.st.submitErr = fmt.Errorf("%w: operation 44 (move-resume) is pending", store.ErrConflict)
	if rel, err := e.o.MoveRelease(ctx, mvRef, "node-b"); !errors.Is(err, store.ErrConflict) || rel.Body != nil {
		t.Fatalf("a refused commit: %+v %v", rel, err)
	}
}

// The bundle and the record are those of the finished move-out: a bundle
// that is gone or another's, and a record that no longer hashes to what was
// signed, are refused.
func TestMoveBundleAndRecord(t *testing.T) {
	ctx := context.Background()
	e := newMvEnv(t)
	e.parked()
	var b bytes.Buffer
	if err := e.o.MoveBundle(ctx, mvRef, &b); err != nil || b.String() != "bundle" {
		t.Fatalf("bundle %q %v", b.String(), err)
	}
	b.Reset()
	if err := e.o.MoveRecord(ctx, mvRef, &b); err != nil || b.String() != "the record\n" || e.rec.asked[0] != "20261118-104332F" {
		t.Fatalf("record %q %v, set %v", b.String(), err, e.rec.asked)
	}
	e.st.tokens[mvKey(mvRef, 1, "bundle")] = []byte("another bundle")
	if err := e.o.MoveBundle(ctx, mvRef, io.Discard); !errors.Is(err, store.ErrConflict) {
		t.Errorf("a bundle of another size: %v", err)
	}
	delete(e.st.tokens, mvKey(mvRef, 1, "bundle"))
	if err := e.o.MoveBundle(ctx, mvRef, io.Discard); !errors.Is(err, store.ErrConflict) {
		t.Errorf("no bundle: %v", err)
	}
	e.rec.hash = fleet.Hash{0xcd}
	if err := e.o.MoveRecord(ctx, mvRef, io.Discard); !errors.Is(err, store.ErrConflict) {
		t.Errorf("a record that changed: %v", err)
	}
	e.rec.hash, e.rec.rows = fleet.Hash{0xab}, 4
	if err := e.o.MoveRecord(ctx, mvRef, io.Discard); !errors.Is(err, store.ErrConflict) {
		t.Errorf("a record of other rows: %v", err)
	}
	e.st.lastErr = fmt.Errorf("%w: the project's newest operation is not a finished move-out", store.ErrConflict)
	if err := e.o.MoveBundle(ctx, mvRef, io.Discard); !errors.Is(err, store.ErrConflict) {
		t.Errorf("no finished move-out: %v", err)
	}
}

// A resume is asked at the project's owner epoch, a take-back two above it.
func TestMoveResumeCleanupTakeBack_Ops(t *testing.T) {
	ctx := context.Background()
	e := newMvEnv(t)
	e.st.project.OwnerEpoch = 5
	for _, c := range []struct {
		call func(context.Context, string) (int64, error)
		id   int64
		want string
	}{{e.o.MoveResume, 42, "move-resume " + mvRef + " 5"}, {e.o.MoveTakeBack, 42, "move-resume " + mvRef + " 7"}, {e.o.MoveCleanup, 43, "move-cleanup " + mvRef}} {
		e.st.calls = nil
		if id, err := c.call(ctx, mvRef); err != nil || id != c.id || strings.Join(e.st.calls, "|") != c.want {
			t.Errorf("%s: %d %v %v", c.want, id, err, e.st.calls)
		}
	}
	e.st.calls, e.st.submitErr = nil, fmt.Errorf("%w: it is active at epoch 5", store.ErrNotParked)
	if _, err := e.o.MoveResume(ctx, mvRef); !errors.Is(err, store.ErrNotParked) {
		t.Errorf("the store's refusal: %v", err)
	}
	e.fl.member = false
	for _, call := range []func(context.Context, string) (int64, error){e.o.MoveResume, e.o.MoveTakeBack, e.o.MoveCleanup} {
		if _, err := call(ctx, mvRef); !errors.Is(err, adminapi.ErrNotInFleet) {
			t.Errorf("outside a fleet: %v", err)
		}
	}
}
