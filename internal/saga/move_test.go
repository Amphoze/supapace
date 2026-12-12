package saga

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/store"
)

// ───────── fakes of the fleet engine ─────────

// moveFleet is saga.Fleet: it signs with a key of its own and answers the
// gate and the ledger as the test sets them. A key no test has set is absent;
// with unread set, every key is unknown (the ledger did not answer).
type moveFleet struct {
	self string
	key  ed25519.PrivateKey

	mu       sync.Mutex
	verdicts map[string]fleet.Verdict
	unread   bool
	gate     fleet.GateResult
	gated    []uint64 // the epoch of every Gate call
}

func newFakeFleet(t *testing.T, self string) *moveFleet {
	_, key, err := ed25519.GenerateKey(nil)
	must(t, err)
	return &moveFleet{self: self, key: key, verdicts: map[string]fleet.Verdict{}, gate: fleet.GateResult{State: fleet.GatePass}}
}

func (f *moveFleet) Member() bool { return true }
func (f *moveFleet) Self() string { return f.self }
func (f *moveFleet) Sign(_ context.Context, o fleet.Object) ([]byte, error) {
	o.Fleet, o.Signer, o.SignerEnrol = "testfleet", f.self, fleet.Hash{1}
	return fleet.Sign(f.key, o)
}

func (f *moveFleet) Gate(_ context.Context, _ string, epoch uint64) (fleet.GateResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gated = append(f.gated, epoch)
	return f.gate, nil
}

func (f *moveFleet) Judge(_ context.Context, keys ...string) (map[string]fleet.Verdict, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]fleet.Verdict{}
	for _, k := range keys {
		v, ok := f.verdicts[k]
		switch {
		case f.unread:
			v = fleet.Verdict{State: fleet.Unknown, Reason: fleet.ReasonUnreadable}
		case !ok:
			v = fleet.Verdict{State: fleet.Absent}
		}
		out[k] = v
	}
	return out, nil
}

func (f *moveFleet) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

// publish makes b the valid object of its key in the fake ledger.
func (f *moveFleet) publish(t *testing.T, b []byte) {
	t.Helper()
	o, err := fleet.Decode(b)
	must(t, err)
	f.set(func() { f.verdicts[o.Key] = fleet.Verdict{State: fleet.Valid, Obj: o, Hash: fleet.HashOf(b)} })
}

// signAs signs o as another node of the fleet would.
func signAs(t *testing.T, node string, o fleet.Object) []byte {
	t.Helper()
	b, err := newFakeFleet(t, node).Sign(context.Background(), o)
	must(t, err)
	return b
}

// moveSealer is saga.Sealer: its bundle is the header and a mark, never the
// body; it keeps what it was handed.
type moveSealer struct {
	mu     sync.Mutex
	header fleet.BundleHeader
	offer  []byte
	body   string // a copy of the body as handed over
	seals  int
	err    error
}

func (s *moveSealer) Seal(_ context.Context, h fleet.BundleHeader, body, offer []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	s.header, s.offer, s.body = h, bytes.Clone(offer), string(body)
	s.seals++
	hb, _ := json.Marshal(h)
	return append([]byte("sealed "+strings.Repeat("#", s.seals)+" "), hb...), nil
}
func (s *moveSealer) Offer(context.Context, string, uint64, offsite.ImportSecrets) ([]byte, error) {
	return nil, fleet.ErrNotBuilt
}
func (s *moveSealer) Open(context.Context, []byte) (fleet.BundleHeader, []byte, error) {
	return fleet.BundleHeader{}, nil, fleet.ErrNotBuilt
}
func (s *moveSealer) Forget(context.Context, string) error { return nil }

const (
	moveSet    = "20261118-104332F"
	moveSecret = "DATA-KEY-IN-CLEAR-0123456789"
)

// moveRecords is saga.Records: the exported body names the set and carries a
// secret; the record is three rows.
type moveRecords struct {
	mu   sync.Mutex
	err  error    // what WriteRecord answers
	sets []string // the set of every WriteRecord
	rows int
}

func (r *moveRecords) ExportBody(context.Context, string) ([]byte, error) {
	return []byte(`{"set":"` + moveSet + `","dek":"` + moveSecret + `"}`), nil
}
func (r *moveRecords) CheckRecord(context.Context, string, string) error { return nil }
func (r *moveRecords) ImportBody(context.Context, string, []byte, store.ImportOptions) error {
	return fleet.ErrNotBuilt
}
func (r *moveRecords) WriteRecord(_ context.Context, _, set string, w io.Writer) (fleet.Hash, int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sets = append(r.sets, set)
	if r.err != nil {
		return fleet.Hash{}, 0, r.err
	}
	io.WriteString(w, "three rows\n")
	return fleet.Hash{0xab}, r.rows, nil
}
func (r *moveRecords) LoadRecord(context.Context, string, string, io.Reader, fleet.Hash) (int, error) {
	return 0, fleet.ErrNotBuilt
}

// moveAgent is the fake agent with a stopped cluster's control data.
type moveAgent struct {
	*fakeAgent
	mu   sync.Mutex
	cd   agent.ControlData
	prev string
}

func (a *moveAgent) CheckpointPrev(ctx context.Context, ref string, timeline int, lsn string) (string, error) {
	if err := a.enter(ctx, call{Method: "CheckpointPrev", Ref: ref}, nil); err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if timeline != a.cd.Timeline || lsn != a.cd.CheckpointLSN {
		return "", fmt.Errorf("asked for the record at (%d, %s), the cluster stopped at (%d, %s)", timeline, lsn, a.cd.Timeline, a.cd.CheckpointLSN)
	}
	return a.prev, nil
}

func (a *moveAgent) ControlData(ctx context.Context, ref string) (agent.ControlData, error) {
	if err := a.enter(ctx, call{Method: "ControlData", Ref: ref}, nil); err != nil {
		return agent.ControlData{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cd, nil
}

// ───────── environment ─────────

// The stopped cluster's checkpoint opens segment 6: segment 5 is the last
// its archive holds.
const (
	moveCheckpoint = "0/6000028"
	movePrev       = "0/5354E20" // the switch that ends segment 5
	moveFinalSeg   = "000000010000000000000005"
)

type moveEnv struct {
	*env
	fl  *moveFleet
	sl  *moveSealer
	rec *moveRecords
	mag *moveAgent
}

// newMoveEnv is a fleet node "node-a" with services and a declared off-site
// store, whose purges wait an hour.
func newMoveEnv(t *testing.T) *moveEnv {
	c := testConfig()
	c.StudioDomain, c.Retention = "studio.test", "1h"
	e := newEnvWith(t, c)
	e.declared()
	e.lanes(nil)
	m := &moveEnv{env: e, fl: newFakeFleet(t, "node-a"), sl: &moveSealer{}, rec: &moveRecords{rows: 3}}
	m.mag = &moveAgent{fakeAgent: e.ag, cd: agent.ControlData{State: "shut down", CheckpointLSN: moveCheckpoint, Timeline: 1, SystemID: "7412345678901234567"}, prev: movePrev}
	return m
}

func (m *moveEnv) runner() *Runner {
	r := m.env.runner()
	r.ag = m.mag
	r.SetFleet(m.fl)
	r.SetSealer(m.sl)
	r.SetRecords(m.rec)
	return r
}

// claimed is an active project with backups, claimed by this node at epoch 1
// (its claim token stored and valid in the ledger), Realtime on, and its
// final segment in the off-site record.
func (m *moveEnv) claimed() string {
	m.t.Helper()
	ctx := context.Background()
	ref := m.activeWith(layout2)
	m.rtOn(m.t, ref)
	m.ag.reset()
	claim, err := m.fl.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 1, Kind: fleet.KindCreate})
	must(m.t, err)
	must(m.t, m.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 1, Kind: "claim", Body: claim}))
	must(m.t, m.st.SetOwnerEpoch(ctx, ref, 1))
	m.fl.publish(m.t, claim)
	m.recordSegment(ref, moveFinalSeg, "v1")
	return ref
}

// recordSegment puts seg into ref's off-site record, replicated, with a
// version id ("" for none).
func (m *moveEnv) recordSegment(ref, seg, version string) {
	m.t.Helper()
	bs, err := m.st.GetBackupState(context.Background(), ref)
	must(m.t, err)
	key := "archive/" + ref + "-" + bs.Incarnation + "/17-1/" + seg[:16] + "/" + seg + "-" + strings.Repeat("a", 40) + ".zst"
	sql(m.t, `insert into offsite_object (subject, key, size, version_id, uploaded_at, launch)
		values ($1, $2, 1, nullif($3, ''), now() - interval '1 second', 0)`, ref, key, version)
	sql(m.t, "update backup_state set last_repl_ok = now() where subject = $1", ref)
}

func (m *moveEnv) moveOut(ref string) int64 {
	m.t.Helper()
	id, err := m.st.SubmitMoveOut(context.Background(), ref, "node-b", []byte("the offer of node-b"))
	must(m.t, err)
	return id
}

// parked carries ref's move-out to its end.
func (m *moveEnv) parked(ref string) int64 {
	m.t.Helper()
	id := m.moveOut(ref)
	stop := m.start(m.runner())
	m.waitState(id, "done")
	stop()
	m.ag.reset()
	return id
}

// moved commits the release of a parked ref to node-b.
func (m *moveEnv) moved(ref string) []byte {
	m.t.Helper()
	ctx := context.Background()
	m.parked(ref)
	_, _, res, err := m.st.LastMoveOut(ctx, ref)
	must(m.t, err)
	claim, err := m.st.GetFleetToken(ctx, ref, 1, "claim")
	must(m.t, err)
	var rec fleet.Hash
	rec[0] = 0xab
	rel, err := m.fl.Sign(ctx, fleet.Object{Type: fleet.TypeRelease, Ref: ref, Epoch: 1, Auth: fleet.HashOf(claim.Body), Target: "node-b",
		Record: rec, LSN: res.LSN})
	must(m.t, err)
	must(m.t, m.st.CommitRelease(ctx, ref, "node-b", store.FleetToken{Ref: ref, Epoch: 1, Kind: "release", Body: rel}))
	m.fl.publish(m.t, rel)
	return rel
}

func (m *moveEnv) hasToken(ref string, epoch int64, kind string) bool {
	m.t.Helper()
	_, err := m.st.GetFleetToken(context.Background(), ref, epoch, kind)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		m.t.Fatal(err)
	}
	return err == nil
}

func (m *moveEnv) routeOf(ref string) (state string, present bool) {
	m.ag.locked(func() {
		r, ok := m.ag.route[ref]
		state, present = r.State, ok
	})
	return state, present
}

// waitingAt waits until operation id waits for the ledger at step.
func (m *moveEnv) waitingAt(id int64, step string) {
	m.t.Helper()
	m.wait(id, "waiting at "+step, func(op store.Operation) bool { return paramOf(op, "ledger_wait") == step && op.State == "pending" })
}

// ───────── move-out ─────────

func TestFinalSegment(t *testing.T) {
	for _, c := range []struct {
		tli       int
		lsn, want string
	}{
		{1, "0/6000028", "000000010000000000000005"},  // the checkpoint opens its segment: the one before
		{1, "0/6000060", "000000010000000000000006"},  // records before it in its own segment
		{3, "1/28", "0000000300000000000000FF"},       // across a log file boundary
		{1, "2/FF000028", "0000000100000002000000FE"}, // the last segment of a log file
		{1, "0/1000028", "000000010000000000000000"},  // segment 1's first record
	} {
		if got, err := finalSegment(c.tli, c.lsn); err != nil || got != c.want {
			t.Errorf("finalSegment(%d, %s) = %q, %v; want %q", c.tli, c.lsn, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "0", "0/", "x/y", "0/28", "0/FFFFFFFFF"} {
		if got, err := finalSegment(1, bad); err == nil {
			t.Errorf("finalSegment(1, %q) = %q", bad, got)
		}
	}
	if _, err := finalSegment(0, "0/6000028"); err == nil {
		t.Error("timeline 0 named a segment")
	}
}

// The move-out's steps, in order, with what each leaves: parked before the
// stop, the stop before the push, the push and one replication before the
// record is read and the bundle sealed; nothing signed for the ledger.
func TestMoveOut_Steps(t *testing.T) {
	m := newMoveEnv(t)
	ctx := context.Background()
	ref := m.claimed()
	before, err := m.st.GetSettings(ctx, ref)
	must(t, err)
	// What the project's state is when its cluster is stopped and when each job runs.
	var stateAt sync.Map
	m.ag.setHook(func(ctx context.Context, c call) {
		if c.Method == "StopCluster" || c.Method == "ControlData" || c.Method == "CheckpointPrev" {
			stateAt.Store(c.Method, m.project(ref).State)
		}
	})
	id := m.moveOut(ref)
	m.start(m.runner())
	op := m.waitState(id, "done")

	wantSeq(t, m.steps(id), []string{"M1", "M2", "M3", "M4", "M5", "M6", "M7"})
	wantSeq(t, m.jobSteps(id), []string{"M4/push", "M5/replicate"})
	wantSeq(t, m.ag.methods(ref), []string{"Jobs.CancelSubject", "SetRoute", "RemoveRealtimeTenant", "TerminatePoolerTenant",
		"RemovePoolerTenant", "StopPostgREST", "StopCluster", "ControlData", "CheckpointPrev"})
	for _, method := range []string{"StopCluster", "ControlData", "CheckpointPrev"} {
		if v, _ := stateAt.Load(method); v != "parked" {
			t.Errorf("%s ran with the project %v, want parked", method, v)
		}
	}
	if st, ok := m.routeOf(ref); !ok || st != "draining" {
		t.Errorf("route %q present %v, want draining", st, ok)
	}
	p := m.project(ref)
	if p.State != "parked" || p.MovedTo != "" || p.SubnetIndex == nil {
		t.Fatalf("project %+v", p)
	}
	// The settings travel and a resume starts from them: nothing is cleared.
	if after, err := m.st.GetSettings(ctx, ref); err != nil || after.Services.Realtime == nil || before.Services.Realtime == nil {
		t.Fatalf("services before %+v, after %+v (%v)", before.Services, after.Services, err)
	}
	if adm, err := m.st.AdmittedServices(ctx, ref); err != nil || !slices.Contains(adm, "realtime") {
		t.Fatalf("admissions after the move-out: %v %v", adm, err)
	}

	// The result, the header and the stored bundle agree, and name the set
	// the exported rows name.
	var res store.MoveOutResult
	must(t, json.Unmarshal(op.Result, &res))
	bs, err := m.st.GetBackupState(ctx, ref)
	must(t, err)
	want := store.MoveOutResult{Epoch: 1, Stanza: ref + "-" + bs.Incarnation, Timeline: 1, LSN: moveCheckpoint, Prev: movePrev, Segment: moveFinalSeg, Set: moveSet}
	given := sha256.Sum256([]byte("the offer of node-b")) // the offer's bytes as the move-out was given them
	want.Offer = hex.EncodeToString(given[:])
	want.Record.Hash, want.Record.Rows = fleet.Hash{0xab}.String(), 3
	bundle, err := m.st.GetFleetToken(ctx, ref, 1, "bundle")
	must(t, err)
	want.BundleBytes = len(bundle.Body)
	if res != want {
		t.Fatalf("result %+v\n  want %+v", res, want)
	}
	h := m.sl.header
	if h.Format != fleet.BundleFormat || h.Schema != store.SchemaVersion() || h.Fleet != "testfleet" || h.Ref != ref || h.Epoch != 1 ||
		h.Source != "node-a" || h.Target != "node-b" || h.Stanza != want.Stanza || h.Timeline != 1 || h.LSN != moveCheckpoint ||
		h.Prev != movePrev || h.Segment != moveFinalSeg || h.Set != moveSet || h.Record != (fleet.Hash{0xab}) || h.RecordRows != 3 ||
		!strings.HasPrefix(h.Image, "sha256:") || h.Arch == "" {
		t.Fatalf("header %+v", h)
	}
	if string(m.sl.offer) != "the offer of node-b" || !strings.Contains(m.sl.body, moveSecret) || !slices.Equal(m.rec.sets, []string{moveSet}) {
		t.Fatalf("sealed offer %q, record sets %v", m.sl.offer, m.rec.sets)
	}
	if !bytes.HasPrefix(bundle.Body, []byte("sealed # ")) {
		t.Fatalf("stored bundle %.40q", bundle.Body)
	}
	// The data key is in the sealed body and nowhere else.
	for name, text := range map[string]string{"log": m.logs.String(), "parameters": string(op.Params), "result": string(op.Result), "bundle": string(bundle.Body)} {
		if strings.Contains(text, moveSecret) {
			t.Errorf("the exported body is in the %s", name)
		}
	}
	// Nothing for the ledger is signed by a move-out.
	if m.hasToken(ref, 1, "release") {
		t.Fatal("a move-out stored a release")
	}
	if pend, err := m.st.PendingFleetTokens(ctx); err != nil || len(pend) != 1 || pend[0].Kind != "claim" {
		t.Fatalf("pending tokens %+v %v", pend, err)
	}
}

// A cluster whose control data does not say "shut down" ends the move at M3,
// parked, with nothing pushed, sealed or signed. Control: TestMoveOut_Steps.
func TestMoveOut_RefusedUnlessShutDown(t *testing.T) {
	m := newMoveEnv(t)
	ref := m.claimed()
	m.mag.cd.State = "in production"
	id := m.moveOut(ref)
	m.start(m.runner())
	op := m.waitState(id, "failed")
	if op.Step != "M2" || !strings.HasPrefix(op.LastError, "not_shut_down:") || op.Attempts != 1 {
		t.Fatalf("%+v", op)
	}
	if len(m.jobsOf(id)) != 0 || m.sl.seals != 0 || m.hasToken(ref, 1, "bundle") || m.project(ref).State != "parked" {
		t.Fatalf("jobs %v, seals %d, project %s", m.jobSteps(id), m.sl.seals, m.project(ref).State)
	}
}

// A clean stop is signed only when its checkpoint is the first record of a
// segment and the record before it lies in an earlier segment: anything else
// has records the archive does not hold. Each refusal is final at M3, the
// project parked and nothing sealed; the record before is not asked for when
// the checkpoint itself is out of place. Controls: the last earlier location
// passes here, and TestMoveOut_Steps.
func TestMoveOut_RefusedUnlessStoppedAtASegmentStart(t *testing.T) {
	for name, c := range map[string]struct {
		lsn, prev string
		asked     int // reads of the record before
	}{
		"a checkpoint after other records of its segment": {"0/6000060", movePrev, 0},
		"a checkpoint at a segment's first byte":          {"0/6000000", movePrev, 0},
		"the record before in the same segment":           {moveCheckpoint, "0/6000000", 1},
		"the record before after the checkpoint":          {moveCheckpoint, "0/6000028", 1},
		"a record before that is no location":             {moveCheckpoint, "5354E20", 1},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMoveEnv(t)
			ref := m.claimed()
			m.mag.cd.CheckpointLSN, m.mag.prev = c.lsn, c.prev
			id := m.moveOut(ref)
			m.start(m.runner())
			op := m.waitState(id, "failed")
			if op.Step != "M2" || !strings.HasPrefix(op.LastError, "stop_position:") || !strings.Contains(op.LastError, "move it again") || op.Attempts != 1 {
				t.Fatalf("%+v", op)
			}
			if n := len(m.ag.callsOf(ref, "CheckpointPrev")); n != c.asked {
				t.Errorf("the record before was read %d times, want %d", n, c.asked)
			}
			if len(m.jobsOf(id)) != 0 || m.sl.seals != 0 || m.hasToken(ref, 1, "bundle") || m.project(ref).State != "parked" {
				t.Fatalf("jobs %v, seals %d, project %s", m.jobSteps(id), m.sl.seals, m.project(ref).State)
			}
			if strings.Contains(string(op.Params), `"prev"`) || strings.Contains(string(op.Params), `"segment"`) {
				t.Errorf("a refused position was recorded: %s", op.Params)
			}
		})
	}
	// The control: the last location of the segment before.
	m := newMoveEnv(t)
	ref := m.claimed()
	m.mag.prev = "0/5FFFFF8"
	id := m.moveOut(ref)
	m.start(m.runner())
	op := m.waitState(id, "done")
	if m.sl.header.Prev != "0/5FFFFF8" || m.sl.header.LSN != moveCheckpoint {
		t.Fatalf("header %+v of %+v", m.sl.header, op)
	}
}

// The final segment must be in this node's own record, replicated and with a
// version id, before anything is sealed: without the row, and with a row
// that has no version id, the move pushes and replicates again and then ends
// at M6. Control: TestMoveOut_Steps, where the row has both.
func TestMoveOut_FinalSegmentMustBeRecorded(t *testing.T) {
	for name, version := range map[string]*string{"no row": nil, "no version id": new(string)} {
		t.Run(name, func(t *testing.T) {
			m := newMoveEnv(t)
			ref := m.claimed()
			// The cluster stopped a segment later: segment 6 is its archive's last.
			m.mag.cd.CheckpointLSN, m.mag.prev = "0/7000028", "0/6000100"
			if version != nil {
				m.recordSegment(ref, "000000010000000000000006", *version)
			}
			id := m.moveOut(ref)
			m.start(m.runner())
			op := m.waitState(id, "failed")
			if !strings.HasPrefix(op.LastError, "segment_missing:") || !strings.Contains(op.LastError, "000000010000000000000006") {
				t.Fatalf("%+v", op)
			}
			if n := len(m.jobsOf(id)); n < 4 { // each pass pushed and replicated again
				t.Errorf("%d jobs: %v", n, m.jobSteps(id))
			}
			if m.sl.seals != 0 || m.hasToken(ref, 1, "bundle") || len(m.rec.sets) != 0 {
				t.Fatalf("sealed %d, record read %v", m.sl.seals, m.rec.sets)
			}
		})
	}
}

// What a move needs is checked before anything is touched: each refusal ends
// the move-out at once with the project active and no agent call.
func TestMoveOut_RefusedBeforeParking(t *testing.T) {
	m := newMoveEnv(t)
	for name, c := range map[string]struct {
		code  string
		spoil func(r *Runner, ref string)
	}{
		"a node in no fleet": {"not_in_fleet", func(r *Runner, _ string) { r.SetFleet(nil) }},
		"no seal":            {"internal", func(r *Runner, _ string) { r.SetSealer(nil) }},
		"the node itself": {"bad_target", func(_ *Runner, ref string) {
			sql(t, `update operation set params = params || '{"target":"node-a"}' where ref = $1 and kind = 'move-out'`, ref)
		}},
		"no off-site store": {"conflict", func(*Runner, string) { m.jobs.offsite.Store("partial") }},
		"another node's claim": {"foreign_claim", func(_ *Runner, ref string) {
			sql(t, "update fleet_token set body = $2 where ref = $1 and kind = 'claim'", ref, signAs(t, "node-c", fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 1, Kind: fleet.KindCreate}))
		}},
		"no claim token at all": {"foreign_claim", func(_ *Runner, ref string) { sql(t, "delete from fleet_token where ref = $1", ref) }},
	} {
		ref := m.claimed()
		id := m.moveOut(ref)
		r := m.runner()
		c.spoil(r, ref)
		stop := m.start(r)
		op := m.waitState(id, "failed")
		stop()
		m.jobs.offsite.Store("declared")
		if op.Step != "" || !strings.HasPrefix(op.LastError, c.code+":") || m.project(ref).State != "active" || len(m.ag.methods(ref)) != 0 {
			t.Errorf("%s: %+v, project %s, calls %v", name, op, m.project(ref).State, m.ag.methods(ref))
		}
	}
}

// ───────── move-resume ─────────

// A parked project resumes through the gate: started, its services and its
// route back, active, the move's bundle gone, its move-out ended for good.
func TestMoveResume_StartsAParkedProject(t *testing.T) {
	m := newMoveEnv(t)
	ctx := context.Background()
	ref := m.claimed()
	out := m.parked(ref)
	id, err := m.st.SubmitMoveResume(ctx, ref, 1)
	must(t, err)
	m.start(m.runner())
	m.waitState(id, "done")
	wantSeq(t, m.steps(id), []string{"R1", "R2", "R3"})
	wantSeq(t, m.ag.methods(ref), []string{"EnsureCluster", "VerifyCluster", "EnableRealtime", "EnsurePostgREST", "SetRoute", "ProbeREST"})
	if !slices.Equal(m.fl.gated, []uint64{1, 1}) { // at its gate, and again before anything is started
		t.Fatalf("gate calls %v", m.fl.gated)
	}
	if st, _ := m.routeOf(ref); st != "active" || m.project(ref).State != "active" || m.hasToken(ref, 1, "bundle") {
		t.Fatalf("route %s, project %s, bundle kept %v", st, m.project(ref).State, m.hasToken(ref, 1, "bundle"))
	}
	if m.op(out).State != "done" { // a finished move-out stays as it ended
		t.Fatalf("move-out %+v", m.op(out))
	}
}

// The gate decides: an unread ledger waits and starts nothing; the operator's
// mark passes a wait on an unread key and never one on the project's own
// claim; a fence fences the parked project and ends the resume.
func TestMoveResume_Gate(t *testing.T) {
	started := func(m *moveEnv, ref string) bool { return slices.Contains(m.ag.methods(ref), "EnsureCluster") }
	submit := func(m *moveEnv, ref string) int64 {
		id, err := m.st.SubmitMoveResume(context.Background(), ref, 1)
		must(m.t, err)
		return id
	}
	t.Run("an unread ledger waits, then passes", func(t *testing.T) {
		m := newMoveEnv(t)
		ref := m.claimed()
		m.parked(ref)
		m.fl.gate = fleet.GateResult{State: fleet.GateWait, Cause: "owners/" + ref + "/1.release"}
		id := submit(m, ref)
		m.start(m.runner())
		m.waitingAt(id, "R2")
		time.Sleep(30 * time.Millisecond)
		if started(m, ref) || m.project(ref).State != "parked" {
			t.Fatalf("started behind a waiting gate: %v", m.ag.methods(ref))
		}
		m.fl.set(func() { m.fl.gate = fleet.GateResult{State: fleet.GatePass} })
		m.waitState(id, "done")
		if m.project(ref).State != "active" {
			t.Fatalf("project %s", m.project(ref).State)
		}
	})
	t.Run("the operator's mark passes an unread key", func(t *testing.T) {
		m := newMoveEnv(t)
		ref := m.claimed()
		m.parked(ref)
		m.fl.gate = fleet.GateResult{State: fleet.GateWait, Cause: "lost/node-a.lost"}
		must(t, m.st.PutFleetToken(context.Background(), store.FleetToken{Ref: ref, Epoch: 1, Kind: "recheck", Body: []byte("1")}))
		id := submit(m, ref)
		m.start(m.runner())
		m.waitState(id, "done")
		if m.project(ref).State != "active" || !m.hasToken(ref, 1, "recheck") {
			t.Fatalf("project %s, mark kept %v", m.project(ref).State, m.hasToken(ref, 1, "recheck"))
		}
	})
	t.Run("the mark does not pass a wait on the own claim", func(t *testing.T) {
		m := newMoveEnv(t)
		ref := m.claimed()
		m.parked(ref)
		m.fl.gate = fleet.GateResult{State: fleet.GateWait, Cause: "own-claim"}
		must(t, m.st.PutFleetToken(context.Background(), store.FleetToken{Ref: ref, Epoch: 1, Kind: "recheck", Body: []byte("1")}))
		id := submit(m, ref)
		m.start(m.runner())
		m.waitingAt(id, "R2")
		time.Sleep(30 * time.Millisecond)
		if started(m, ref) || m.project(ref).State != "parked" {
			t.Fatalf("started on a claim that is not valid: %v", m.ag.methods(ref))
		}
	})
	t.Run("a fence fences and ends the resume", func(t *testing.T) {
		m := newMoveEnv(t)
		ref := m.claimed()
		m.parked(ref)
		m.fl.gate = fleet.GateResult{State: fleet.GateFence, Cause: "owners/" + ref + "/2.claim"}
		id := submit(m, ref)
		m.start(m.runner())
		op := m.waitState(id, "failed")
		if !strings.HasPrefix(op.LastError, "fenced:") || op.Step != "R1" || started(m, ref) || m.project(ref).State != "fenced" {
			t.Fatalf("%+v, project %s, calls %v", op, m.project(ref).State, m.ag.methods(ref))
		}
	})
	t.Run("a claim that is not this node's ends the resume", func(t *testing.T) {
		m := newMoveEnv(t)
		ref := m.claimed()
		m.parked(ref)
		m.fl.gate = fleet.GateResult{State: fleet.GateForeign}
		id := submit(m, ref)
		m.start(m.runner())
		op := m.waitState(id, "failed")
		if !strings.HasPrefix(op.LastError, "foreign_claim:") || started(m, ref) || m.project(ref).State != "parked" {
			t.Fatalf("%+v, project %s", op, m.project(ref).State)
		}
	})
}

// A take-back needs a valid release of the next epoch that names this node:
// without one, or with one naming another node, it ends with nothing signed
// and nothing started. With it, this node signs the claim of the epoch after,
// authorised by that release, waits until the ledger holds it, and serves.
func TestTakeBack_NeedsReleaseNamingSelf(t *testing.T) {
	ctx := context.Background()
	takeBack := func(m *moveEnv, ref string) int64 {
		id, err := m.st.SubmitMoveResume(ctx, ref, 3)
		must(m.t, err)
		return id
	}
	release2 := func(m *moveEnv, ref, target string) []byte {
		return signAs(m.t, "node-b", fleet.Object{Type: fleet.TypeRelease, Ref: ref, Epoch: 2, Target: target, Record: fleet.Hash{1}, LSN: "0/1"})
	}
	for name, publish := range map[string]func(m *moveEnv, ref string){
		"no release":                    func(*moveEnv, string) {},
		"a release naming another node": func(m *moveEnv, ref string) { m.fl.publish(m.t, release2(m, ref, "node-c")) },
		"a release that is there and not valid": func(m *moveEnv, ref string) {
			m.fl.set(func() {
				m.fl.verdicts[fleet.ProjectKey(fleet.TypeRelease, ref, 2)] = fleet.Verdict{State: fleet.Invalid, Reason: fleet.ReasonNotOwner}
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMoveEnv(t)
			ref := m.claimed()
			m.moved(ref)
			publish(m, ref)
			id := takeBack(m, ref)
			m.start(m.runner())
			op := m.waitState(id, "failed")
			p := m.project(ref)
			if !strings.HasPrefix(op.LastError, "no_release:") || op.Step != "" || m.hasToken(ref, 3, "claim") || p.State != "moved" ||
				p.OwnerEpoch != 1 || len(m.ag.methods(ref)) != 0 || len(m.fl.gated) != 0 {
				t.Fatalf("%+v, project %+v, calls %v", op, p, m.ag.methods(ref))
			}
		})
	}
	t.Run("an unread ledger waits", func(t *testing.T) {
		m := newMoveEnv(t)
		ref := m.claimed()
		m.moved(ref)
		m.fl.set(func() { m.fl.unread = true })
		id := takeBack(m, ref)
		m.start(m.runner())
		m.waitingAt(id, "R1")
		if m.hasToken(ref, 3, "claim") || m.project(ref).State != "moved" {
			t.Fatal("a take-back signed with the ledger unread")
		}
	})
	t.Run("the release naming this node", func(t *testing.T) {
		m := newMoveEnv(t)
		ref := m.claimed()
		m.moved(ref)
		rel := release2(m, ref, "node-a")
		m.fl.publish(t, rel)
		id := takeBack(m, ref)
		m.start(m.runner())
		// The claim is signed and waits for the coordinator to publish it.
		m.waitingAt(id, "R1")
		tok, err := m.st.GetFleetToken(ctx, ref, 3, "claim")
		must(t, err)
		claim, err := fleet.Decode(tok.Body)
		must(t, err)
		if claim.Kind != fleet.KindMove || claim.Epoch != 3 || claim.Signer != "node-a" || claim.Auth != fleet.HashOf(rel) || tok.PublishedAt != nil {
			t.Fatalf("claim %+v, published %v", claim, tok.PublishedAt)
		}
		if p := m.project(ref); p.State != "moved" || p.OwnerEpoch != 1 || len(m.ag.methods(ref)) != 0 {
			t.Fatalf("served before its claim is in the ledger: %+v %v", p, m.ag.methods(ref))
		}
		m.fl.publish(t, tok.Body)
		m.waitState(id, "done")
		p := m.project(ref)
		tok, err = m.st.GetFleetToken(ctx, ref, 3, "claim")
		must(t, err)
		if p.State != "active" || p.OwnerEpoch != 3 || p.MovedTo != "" || tok.PublishedAt == nil || !slices.Equal(m.fl.gated, []uint64{3, 3}) ||
			m.hasToken(ref, 1, "bundle") {
			t.Fatalf("project %+v, claim published %v, gate %v", p, tok.PublishedAt, m.fl.gated)
		}
		if st, _ := m.routeOf(ref); st != "active" || !slices.Contains(m.ag.methods(ref), "EnsureCluster") {
			t.Fatalf("route %s, calls %v", st, m.ag.methods(ref))
		}
	})
}

// ───────── move-cleanup and the purge at keep_until ─────────

func (m *moveEnv) keys(ref string) error {
	_, _, err := m.st.GetDEK(context.Background(), ref)
	return err
}

func (m *moveEnv) offsitePurge(ref string) bool {
	m.t.Helper()
	bs, err := m.st.GetBackupState(context.Background(), ref)
	must(m.t, err)
	return bs.OffsitePurge
}

// claim2 is node's claim of ref at epoch 2, valid in the ledger.
func (m *moveEnv) claim2(ref, node string, rel []byte) {
	m.fl.publish(m.t, signAs(m.t, node, fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 2, Kind: fleet.KindMove, Auth: fleet.HashOf(rel)}))
}

// A cleanup runs only on the new owner's valid claim, removes the files and
// destroys no key: the row keeps its keys, its slice and its draining route
// until keep_until, and nothing off-site is marked for purging.
func TestMoveCleanup_KeepsKeys(t *testing.T) {
	ctx := context.Background()
	for name, publish := range map[string]func(m *moveEnv, ref string, rel []byte){
		"no claim":                func(*moveEnv, string, []byte) {},
		"a claim by another node": func(m *moveEnv, ref string, rel []byte) { m.claim2(ref, "node-c", rel) },
	} {
		t.Run(name, func(t *testing.T) {
			m := newMoveEnv(t)
			ref := m.claimed()
			publish(m, ref, m.moved(ref))
			id, err := m.st.SubmitMoveCleanup(ctx, ref)
			must(t, err)
			m.start(m.runner())
			op := m.waitState(id, "failed")
			if !strings.HasPrefix(op.LastError, "no_claim:") || op.Step != "" || len(m.ag.methods(ref)) != 0 || m.project(ref).KeepUntil != nil {
				t.Fatalf("%+v, calls %v", op, m.ag.methods(ref))
			}
		})
	}
	t.Run("an unread ledger waits", func(t *testing.T) {
		m := newMoveEnv(t)
		ref := m.claimed()
		m.moved(ref)
		m.fl.set(func() { m.fl.unread = true })
		id, err := m.st.SubmitMoveCleanup(ctx, ref)
		must(t, err)
		m.start(m.runner())
		m.waitingAt(id, "K1")
		if len(m.ag.methods(ref)) != 0 {
			t.Fatalf("cleaned with the ledger unread: %v", m.ag.methods(ref))
		}
	})
	t.Run("the new owner's valid claim", func(t *testing.T) {
		m := newMoveEnv(t)
		ref := m.claimed()
		m.claim2(ref, "node-b", m.moved(ref))
		slice := *m.project(ref).SubnetIndex
		id, err := m.st.SubmitMoveCleanup(ctx, ref)
		must(t, err)
		m.start(m.runner())
		m.waitState(id, "done")
		wantSeq(t, m.steps(id), []string{"K1", "K2", "K3"})
		calls := m.ag.methods(ref)
		for _, want := range []string{"StopCluster", "RemoveNetwork", "RemoveRender", "PurgeDir", "PurgeRepo"} {
			if !slices.Contains(calls, want) {
				t.Errorf("no %s in %v", want, calls)
			}
		}
		if err := m.keys(ref); err != nil {
			t.Fatalf("the cleanup destroyed the keys: %v", err)
		}
		if m.secret(ref, "jwt.secret") == "" {
			t.Fatal("no secret left")
		}
		p := m.project(ref)
		if p.State != "moved" || p.KeepUntil == nil || time.Until(*p.KeepUntil) < 50*time.Minute || p.SubnetIndex == nil || *p.SubnetIndex != slice {
			t.Fatalf("project %+v", p)
		}
		if st, ok := m.routeOf(ref); !ok || st != "draining" {
			t.Fatalf("route %q present %v, want draining until the purge", st, ok)
		}
		if m.offsitePurge(ref) || m.hasToken(ref, 1, "bundle") || !m.hasToken(ref, 1, "release") {
			t.Fatalf("off-site purge %v, bundle kept %v", m.offsitePurge(ref), m.hasToken(ref, 1, "bundle"))
		}
		// The purge waits for keep_until.
		ops, err := m.st.ListOperations(ctx, ref)
		must(t, err)
		if ops[0].Kind != "purge" || ops[0].State != "pending" || !ops[0].NotBefore.Equal(*p.KeepUntil) {
			t.Fatalf("newest operation %+v", ops[0])
		}
	})
}

// At keep_until the queued purge ends a moved project: its keys destroyed,
// its route entry removed, purged, its slice freed — and its off-site objects
// not marked for purging, as a deleted project's are.
func TestMoved_PurgedAtKeepUntil(t *testing.T) {
	m := newMoveEnv(t)
	ctx := context.Background()
	ref := m.claimed()
	m.claim2(ref, "node-b", m.moved(ref))
	r := m.runner()
	m.start(r)
	id, err := m.st.SubmitMoveCleanup(ctx, ref)
	must(t, err)
	m.waitState(id, "done")
	ops, err := m.st.ListOperations(ctx, ref)
	must(t, err)
	purge := ops[0].ID
	time.Sleep(50 * time.Millisecond)
	if op := m.op(purge); op.State != "pending" || op.Attempts != 0 || m.keys(ref) != nil {
		t.Fatalf("the purge ran before keep_until: %+v", op)
	}
	m.ag.reset()
	sql(t, "update project set keep_until = now() where ref = $1", ref)
	must(t, m.st.SetPurgeNow(ctx, ref))
	m.waitState(purge, "done")
	wantSeq(t, m.steps(purge), []string{"P1", "Ps", "P2", "P3", "P4", "P5"})
	if err := m.keys(ref); !errors.Is(err, store.ErrDestroyed) {
		t.Fatalf("keys after the purge: %v", err)
	}
	if _, ok := m.routeOf(ref); ok {
		t.Fatal("the route entry outlived the purge")
	}
	if p := m.project(ref); p.State != "purged" || p.SubnetIndex != nil || p.UID == nil || p.MovedTo != "node-b" {
		t.Fatalf("project %+v", p)
	}
	if m.offsitePurge(ref) {
		t.Fatal("a moved project's off-site objects were marked for purging")
	}
	// Control: a deleted project's purge marks them.
	del := m.activeWith(layout2)
	_, dpurge := m.deleted(r, del)
	must(t, m.st.SetPurgeNow(ctx, del))
	m.waitState(dpurge, "done")
	if !m.offsitePurge(del) {
		t.Fatal("a deleted project's off-site objects were not marked")
	}
}

// A purge queued for a moved row destroys nothing once the row has gone
// another way: taken up for a project that serves again, it ends at its first
// step with the keys, the cluster and the route as they are.
func TestPurge_RefusesAProjectThatIsNeitherDeletedNorMoved(t *testing.T) {
	m := newMoveEnv(t)
	ctx := context.Background()
	ref := m.claimed()
	m.claim2(ref, "node-b", m.moved(ref))
	stop := m.start(m.runner())
	id, err := m.st.SubmitMoveCleanup(ctx, ref)
	must(t, err)
	m.waitState(id, "done")
	stop()
	ops, err := m.st.ListOperations(ctx, ref)
	must(t, err)
	purge := ops[0].ID
	m.ag.reset()
	for _, state := range []string{"active", "importing", "parked"} {
		sql(t, "update project set state = $2 where ref = $1", ref, state)
		sql(t, "update operation set state = 'pending', attempts = 0, step = '', not_before = now() where id = $1", purge)
		stop := m.start(m.runner())
		op := m.waitState(purge, "failed")
		stop()
		if !strings.HasPrefix(op.LastError, "conflict:") || op.Step != "" || m.keys(ref) != nil || len(m.ag.methods(ref)) != 0 {
			t.Fatalf("%s: %+v, keys %v, calls %v", state, op, m.keys(ref), m.ag.methods(ref))
		}
	}
	// A purge resumed at its key step finds the same.
	sql(t, "update operation set state = 'pending', attempts = 0, step = 'Ps', not_before = now() where id = $1", purge)
	stop = m.start(m.runner())
	if op := m.waitState(purge, "failed"); !strings.HasPrefix(op.LastError, "conflict:") || m.keys(ref) != nil {
		t.Fatalf("%+v, keys %v", op, m.keys(ref))
	}
	stop()
}

// A resume that failed, retried after the project was moved again and
// released, starts nothing — whatever the gate reads (the release may not be
// in the ledger yet) and at whichever step it is taken up: the release stored
// here decides. Control: TestMoveResume_StartsAParkedProject.
func TestMoveResume_NothingStartsAfterARelease(t *testing.T) {
	for name, step := range map[string]string{"taken up at its gate": "", "taken up after its gate": "R2"} {
		t.Run(name, func(t *testing.T) {
			m := newMoveEnv(t)
			ctx := context.Background()
			ref := m.claimed()
			m.parked(ref)
			stale, err := m.st.SubmitMoveResume(ctx, ref, 1)
			must(t, err)
			sql(t, "update operation set state = 'failed', step = $2 where id = $1", stale, step)
			good, err := m.st.SubmitMoveResume(ctx, ref, 1)
			must(t, err)
			stop := m.start(m.runner())
			m.waitState(good, "done")
			stop()
			m.moved(ref)
			m.ag.reset()
			// The store no longer retries an operation of a move behind a newer
			// one; put back by hand, it starts nothing all the same.
			if err := m.st.RetryOperation(ctx, stale); !errors.Is(err, store.ErrConflict) {
				t.Fatalf("the retry of an older resume: %v", err)
			}
			sql(t, "update operation set state = 'pending', attempts = 0, not_before = now() where id = $1", stale)
			m.start(m.runner())
			op := m.waitState(stale, "failed")
			if !strings.HasPrefix(op.LastError, "released:") || len(m.ag.methods(ref)) != 0 || m.project(ref).State != "moved" {
				t.Fatalf("%+v, project %s, calls %v", op, m.project(ref).State, m.ag.methods(ref))
			}
			if st, _ := m.routeOf(ref); st != "draining" {
				t.Fatalf("route %q after a release", st)
			}
		})
	}
}

// The gate's answer is read again before anything is started, at each
// attempt: a resume that passed its gate, failed, and is taken up after it
// starts nothing on that old answer. Fenced meanwhile: the project is fenced
// and the resume ends; a ledger that no longer answers: it waits. Control:
// TestMoveResume_StartsAParkedProject, where the second read passes too.
func TestMoveResume_GateReadAgainBeforeServing(t *testing.T) {
	for name, gate := range map[string]fleet.GateResult{
		"fenced since": {State: fleet.GateFence, Cause: "another node's claim"},
		"unread since": {State: fleet.GateWait, Cause: "lost/node-a.lost"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMoveEnv(t)
			ctx := context.Background()
			ref := m.claimed()
			m.parked(ref)
			id, err := m.st.SubmitMoveResume(ctx, ref, 1)
			must(t, err)
			sql(t, "update operation set state = 'failed', step = 'R2' where id = $1", id) // it passed its gate, then failed
			m.fl.gate = gate
			must(t, m.st.RetryOperation(ctx, id))
			m.start(m.runner())
			if gate.State == fleet.GateFence {
				if op := m.waitState(id, "failed"); !strings.HasPrefix(op.LastError, "fenced:") || m.project(ref).State != "fenced" {
					t.Fatalf("%+v, project %s", op, m.project(ref).State)
				}
			} else {
				m.waitingAt(id, "R3")
				time.Sleep(30 * time.Millisecond)
				if m.project(ref).State != "parked" {
					t.Fatalf("project %s behind a waiting gate", m.project(ref).State)
				}
			}
			// A fenced project's fence runs at once and stops what it finds: only
			// a start is the resume's.
			calls := m.ag.methods(ref)
			started := slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "Ensure") || strings.HasPrefix(c, "Verify") })
			if st, _ := m.routeOf(ref); started || st == "active" || gate.State != fleet.GateFence && len(calls) != 0 || len(m.fl.gated) == 0 {
				t.Fatalf("started %v, route %q, gate read %d times", calls, st, len(m.fl.gated))
			}
		})
	}
}

// A take-back whose claim is in — the owner epoch raised — and which failed
// after is asked again at the owner epoch + 2: it signs nothing more, passes
// the gate at the epoch it holds and serves.
func TestTakeBack_GoesOnAfterItsClaim(t *testing.T) {
	m := newMoveEnv(t)
	ctx := context.Background()
	ref := m.claimed()
	m.moved(ref)
	claim, err := m.fl.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 3, Kind: fleet.KindMove})
	must(t, err)
	must(t, m.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 3, Kind: "claim", Body: claim}))
	must(t, m.st.SetOwnerEpoch(ctx, ref, 3))
	id, err := m.st.SubmitMoveResume(ctx, ref, 5)
	must(t, err)
	m.start(m.runner())
	m.waitState(id, "done")
	if p := m.project(ref); p.State != "active" || p.OwnerEpoch != 3 || !slices.Equal(m.fl.gated, []uint64{3, 3}) || m.hasToken(ref, 5, "claim") {
		t.Fatalf("project %+v, gate %v", p, m.fl.gated)
	}
}

// A cleanup does not run once the node the project moved to has released it
// back: its files here are what a take-back starts from. A release there that
// is not valid ends it too, and one that was not read waits.
func TestMoveCleanup_NotAfterAGiveBack(t *testing.T) {
	ctx := context.Background()
	for name, publish := range map[string]func(m *moveEnv, ref string){
		"released back to this node": func(m *moveEnv, ref string) {
			m.fl.publish(m.t, signAs(m.t, "node-b", fleet.Object{Type: fleet.TypeRelease, Ref: ref, Epoch: 2, Target: "node-a", Record: fleet.Hash{1}, LSN: "0/1"}))
		},
		"a release that is there and not valid": func(m *moveEnv, ref string) {
			m.fl.set(func() {
				m.fl.verdicts[fleet.ProjectKey(fleet.TypeRelease, ref, 2)] = fleet.Verdict{State: fleet.Invalid, Reason: fleet.ReasonNotOwner}
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMoveEnv(t)
			ref := m.claimed()
			m.claim2(ref, "node-b", m.moved(ref))
			publish(m, ref)
			id, err := m.st.SubmitMoveCleanup(ctx, ref)
			must(t, err)
			m.start(m.runner())
			op := m.waitState(id, "failed")
			if !strings.HasPrefix(op.LastError, "given_back:") || op.Step != "" || len(m.ag.methods(ref)) != 0 || m.project(ref).KeepUntil != nil {
				t.Fatalf("%+v, calls %v", op, m.ag.methods(ref))
			}
		})
	}
	t.Run("a release that was not read waits", func(t *testing.T) {
		m := newMoveEnv(t)
		ref := m.claimed()
		m.claim2(ref, "node-b", m.moved(ref))
		m.fl.set(func() {
			m.fl.verdicts[fleet.ProjectKey(fleet.TypeRelease, ref, 2)] = fleet.Verdict{State: fleet.Unknown, Reason: fleet.ReasonUnreadable}
		})
		id, err := m.st.SubmitMoveCleanup(ctx, ref)
		must(t, err)
		m.start(m.runner())
		m.waitingAt(id, "K1")
		if len(m.ag.methods(ref)) != 0 {
			t.Fatalf("cleaned with the release unread: %v", m.ag.methods(ref))
		}
	})
}

// A moved row takes no fence and no check reads it, so a take-back's last
// step leaves nothing of it running unless it ends served: an attempt that
// started the cluster and failed stops it again, and so does one that finds a
// cluster a killed daemon left and is refused at its gate. Control:
// TestTakeBack_GoesOnAfterItsClaim, where it serves.
func TestTakeBack_NothingLeftRunningOnAMovedRow(t *testing.T) {
	ctx := context.Background()
	// A take-back whose claim of epoch 3 is in, with its last step to do.
	claimedBack := func(t *testing.T, m *moveEnv) (ref string, id int64) {
		t.Helper()
		ref = m.claimed()
		m.moved(ref)
		claim, err := m.fl.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 3, Kind: fleet.KindMove})
		must(t, err)
		must(t, m.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 3, Kind: "claim", Body: claim}))
		must(t, m.st.SetOwnerEpoch(ctx, ref, 3))
		id, err = m.st.SubmitMoveResume(ctx, ref, 5)
		must(t, err)
		m.ag.reset()
		return ref, id
	}
	stopped := func(t *testing.T, m *moveEnv, ref string) {
		t.Helper()
		m.ag.locked(func() {
			if m.ag.cluster[ref] != 0 || m.ag.pgrest[ref] != 0 || m.ag.route[ref].State != "draining" {
				t.Fatalf("left on a moved row: cluster %d, PostgREST %d, route %q", m.ag.cluster[ref], m.ag.pgrest[ref], m.ag.route[ref].State)
			}
		})
		if p := m.project(ref); p.State != "moved" {
			t.Fatalf("project %s", p.State)
		}
	}
	t.Run("an attempt that failed", func(t *testing.T) {
		m := newMoveEnv(t)
		ref, id := claimedBack(t, m)
		m.ag.setErr(failOn("EnsurePostgREST"))
		r := m.runner()
		r.backoff = []time.Duration{time.Hour}
		stop := m.start(r)
		m.wait(id, "backed off", func(op store.Operation) bool { return op.Attempts == 1 && op.State == "pending" })
		stop()
		if !slices.Contains(m.ag.methods(ref), "EnsureCluster") {
			t.Fatalf("the cluster was never started: %v", m.ag.methods(ref))
		}
		stopped(t, m, ref)
	})
	t.Run("refused at its gate over what a killed daemon left", func(t *testing.T) {
		m := newMoveEnv(t)
		ref, id := claimedBack(t, m)
		sql(t, "update operation set step = 'R2' where id = $1", id)
		m.ag.locked(func() { m.ag.cluster[ref], m.ag.pgrest[ref] = 1, 1 })
		m.fl.set(func() { m.fl.gate = fleet.GateResult{State: fleet.GateFence, Cause: "lost/node-a"} })
		m.start(m.runner())
		if op := m.waitState(id, "failed"); !strings.HasPrefix(op.LastError, "fenced:") {
			t.Fatalf("%+v", op)
		}
		stopped(t, m, ref)
	})
}
