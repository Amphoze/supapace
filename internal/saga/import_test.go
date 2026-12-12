package saga

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

// The import's fixture: the restore's project, turned into what an import's
// rows leave on a target node — importing, not placed, nothing of it on the
// node — with this node's offer, the source's bundle and the record's rows;
// a fleet engine, a sealer and an agent's control data the test sets.

const (
	srcNode, selfNode = "node-a", "node-b"
	finalLSN          = "0/9000028" // the source's shutdown checkpoint: the first record of a segment no archive holds
	prevLSN           = "0/8002028" // the record before it: where a replay is asked to stop
	heldLSN           = "0/9000000" // what a replay that consumed everything before finalLSN leaves as its minimum
)

// importFleet answers the ledger as the test says. A key the test gave no
// verdict is absent, but a claim this node signed: that one reads back valid
// once published is set, as after the coordinator published it.
type importFleet struct {
	st *store.Store

	mu        sync.Mutex
	verdicts  map[string]fleet.Verdict
	unread    bool // the ledger does not answer
	published bool
	gate      fleet.GateResult
	reads     int
	signed    []fleet.Object
	onSign    func(fleet.Object) // runs before an object is signed, outside the lock
}

func (f *importFleet) Member() bool { return true }
func (f *importFleet) Self() string { return selfNode }

func (f *importFleet) Sign(_ context.Context, o fleet.Object) ([]byte, error) {
	f.mu.Lock()
	hook := f.onSign
	f.mu.Unlock()
	if hook != nil {
		hook(o)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signed = append(f.signed, o)
	return []byte(fmt.Sprintf("%s %s %d %s by %s auth %s to %s", o.Type, o.Ref, o.Epoch, o.Kind, selfNode, o.Auth, o.Target)), nil
}

func (f *importFleet) Gate(context.Context, string, uint64) (fleet.GateResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	return f.gate, nil
}

func (f *importFleet) Judge(ctx context.Context, keys ...string) (map[string]fleet.Verdict, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	out := map[string]fleet.Verdict{}
	for _, k := range keys {
		v, ok := f.verdicts[k]
		switch {
		case f.unread:
			v = fleet.Verdict{State: fleet.Unknown, Reason: fleet.ReasonUnreadable}
		case ok:
		default:
			v = fleet.Verdict{State: fleet.Absent}
			var ref string
			var epoch int64
			if n, _ := fmt.Sscanf(strings.NewReplacer("/", " ", ".claim", "").Replace(k), "owners %s %d", &ref, &epoch); n == 2 && strings.HasSuffix(k, ".claim") && f.published {
				if tok, err := f.st.GetFleetToken(ctx, ref, epoch, "claim"); err == nil {
					v = fleet.Verdict{State: fleet.Valid, Hash: fleet.HashOf(tok.Body), Obj: &fleet.Object{Type: fleet.TypeClaim, Signer: selfNode}}
				}
			}
		}
		out[k] = v
	}
	return out, nil
}

func (f *importFleet) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *importFleet) readCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

type fakeSealer struct {
	mu        sync.Mutex
	hdr       fleet.BundleHeader
	openErr   error
	forgotten []string
	onForget  func(ref string)
}

func (s *fakeSealer) Offer(context.Context, string, uint64, offsite.ImportSecrets) ([]byte, error) {
	return nil, errors.New("not in this test")
}
func (s *fakeSealer) Seal(context.Context, fleet.BundleHeader, []byte, []byte) ([]byte, error) {
	return nil, errors.New("not in this test")
}
func (s *fakeSealer) Open(context.Context, []byte) (fleet.BundleHeader, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hdr, []byte("the carried rows"), s.openErr
}
func (s *fakeSealer) Forget(_ context.Context, ref string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgotten = append(s.forgotten, ref)
	if s.onForget != nil {
		s.onForget(ref)
	}
	return nil
}
func (s *fakeSealer) forgot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.forgotten)
}

type fakeRecords struct{}

func (fakeRecords) ExportBody(context.Context, string) ([]byte, error) {
	return nil, errors.New("not in this test")
}
func (fakeRecords) ImportBody(context.Context, string, []byte, store.ImportOptions) error {
	return nil
}
func (fakeRecords) WriteRecord(context.Context, string, string, io.Writer) (fleet.Hash, int, error) {
	return fleet.Hash{}, 0, errors.New("not in this test")
}
func (fakeRecords) CheckRecord(context.Context, string, string) error { return nil }
func (fakeRecords) LoadRecord(context.Context, string, string, io.Reader, fleet.Hash) (int, error) {
	return 0, nil
}

// iAgent is the fake agent with the control data of the project's stopped
// cluster, which the fixture's jobs move as a real cluster's would move.
type iAgent struct {
	*rAgent
	cmu   sync.Mutex
	cd    agent.ControlData
	cdErr error
}

func (a *iAgent) ControlData(ctx context.Context, ref string) (agent.ControlData, error) {
	if err := a.enter(ctx, call{Method: "ControlData", Ref: ref}, nil); err != nil {
		return agent.ControlData{}, err
	}
	a.cmu.Lock()
	defer a.cmu.Unlock()
	return a.cd, a.cdErr
}

func (a *iAgent) setCD(cd agent.ControlData) {
	a.cmu.Lock()
	defer a.cmu.Unlock()
	a.cd = cd
}

type ix struct {
	*rx
	fl *importFleet
	sl *fakeSealer
	ia *iAgent

	record  fleet.Hash
	stops   func(n int) (lsn string, tl int)      // the minimum recovery position the nth held replay leaves; nil: heldLSN on timeline 1
	recover func(hold bool, n int) (jobEnd, bool) // a recover job's end; nil or false: by default
}

func newIx(t *testing.T) *ix {
	t.Helper()
	x := &ix{rx: newRx(t), record: fleet.HashOf([]byte("the record"))}
	e, ref := x.e, x.ref
	x.fl = &importFleet{st: e.st, verdicts: map[string]fleet.Verdict{}, gate: fleet.GateResult{State: fleet.GatePass}}
	x.sl = &fakeSealer{hdr: fleet.BundleHeader{Format: fleet.BundleFormat, Schema: store.SchemaVersion(), Fleet: "f1", Ref: ref, Epoch: 1,
		Source: srcNode, Target: selfNode, Stanza: ref + "-1", Timeline: 1, LSN: finalLSN, Prev: prevLSN, Segment: seg9, Set: x.sets[2],
		Record: x.record, RecordRows: 3}}
	x.ia = &iAgent{rAgent: x.rx.ag}
	x.r.ag = x.ia
	x.r.SetFleet(x.fl)
	x.r.SetSealer(x.sl)
	x.r.SetRecords(fakeRecords{})
	// The source's claim is the valid object of its epoch.
	x.fl.verdicts[fleet.ProjectKey(fleet.TypeClaim, ref, 1)] = fleet.Verdict{State: fleet.Valid, Obj: &fleet.Object{Type: fleet.TypeClaim, Signer: srcNode}}
	sql(t, "update project set state = 'importing', uid = null, subnet_index = null where ref = $1", ref)
	x.replaced()
	ctx := context.Background()
	must(t, e.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 2, Kind: "offer", Body: []byte("offer")}))
	must(t, e.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 1, Kind: "bundle", Body: []byte("bundle")}))
	for i := range 3 {
		sql(t, "insert into foreign_object (subject, loc, key, size) values ($1, $2, $3, 1)", ref, srcNode, fmt.Sprintf("k%d", i))
	}
	// The cluster's control data follows the jobs: a restore leaves the set's,
	// a held replay stops in recovery at the position it reached, a promotion
	// ends on the next timeline.
	x.set(func() {
		x.onJob = func(j store.Job, n int) (jobEnd, bool) {
			switch j.Kind {
			case "restore":
				x.ia.setCD(agent.ControlData{State: "in production", CheckpointLSN: "0/7000028", Timeline: 1})
			case "recover":
				var p struct{ Hold bool }
				json.Unmarshal(j.Params, &p)
				if x.recover != nil {
					if out, ok := x.recover(p.Hold, n); ok {
						x.ia.setCD(agent.ControlData{State: "in archive recovery", CheckpointLSN: "0/7000028", Timeline: 1})
						return out, true
					}
				}
				if p.Hold {
					at, tl := heldLSN, 1
					if x.stops != nil {
						at, tl = x.stops(n)
					}
					// Its latest checkpoint is some earlier one of the archive.
					x.ia.setCD(agent.ControlData{State: heldState, CheckpointLSN: "0/7000080", Timeline: 1, MinRecoveryLSN: at, MinRecoveryTimeline: tl})
				} else {
					x.ia.setCD(agent.ControlData{State: "in production", CheckpointLSN: finalLSN, Timeline: 2})
				}
			}
			return jobEnd{}, false
		}
	})
	x.rx.ag.reset()
	return x
}

func (x *ix) submitImport() int64 {
	x.e.t.Helper()
	id, err := x.e.st.SubmitImport(context.Background(), x.ref, store.ImportOptions{Loc: srcNode})
	must(x.e.t, err)
	return id
}

// imported runs the import to its end.
func (x *ix) imported() store.Operation {
	x.e.t.Helper()
	return x.finish(x.submitImport())
}

func (x *ix) submitPromote() int64 {
	x.e.t.Helper()
	id, err := x.e.st.SubmitImportPromote(context.Background(), x.ref, "release")
	must(x.e.t, err)
	return id
}

// release puts a valid release of the source's epoch in the ledger.
func (x *ix) release(target string, record fleet.Hash, lsn string) {
	x.fl.set(func() {
		x.fl.verdicts[fleet.ProjectKey(fleet.TypeRelease, x.ref, 1)] = fleet.Verdict{State: fleet.Valid, Hash: fleet.HashOf([]byte("release " + target + lsn)),
			Obj: &fleet.Object{Type: fleet.TypeRelease, Signer: srcNode, Target: target, Record: record, LSN: lsn}}
	})
}

// waits: the operation is taken again and again without ending or advancing
// past step.
func (x *ix) waits(id int64, step string) {
	x.e.t.Helper()
	if x.stopWorker == nil {
		x.stopWorker = x.e.start(x.r)
	}
	x.e.wait(id, "reaching the step before its wait", func(op store.Operation) bool { return op.Step == step })
	from := x.fl.readCount()
	for deadline := time.Now().Add(30 * time.Second); x.fl.readCount() < from+3; time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			x.e.t.Fatalf("operation %d does not read the ledger again", id)
		}
	}
	if op := x.e.op(id); op.Step != step || op.State == "done" || op.State == "failed" {
		x.e.t.Fatalf("operation %d did not wait after %s: %+v", id, step, op)
	}
}

func (x *ix) token(epoch int64, kind string) (store.FleetToken, bool) {
	x.e.t.Helper()
	tok, err := x.e.st.GetFleetToken(context.Background(), x.ref, epoch, kind)
	if errors.Is(err, store.ErrNotFound) {
		return tok, false
	}
	must(x.e.t, err)
	return tok, true
}

// keyRows counts the project's live data key, secrets and public keys.
func (x *ix) keyRows() (n int) {
	x.e.t.Helper()
	ctx := context.Background()
	if _, _, err := x.e.st.GetDEK(ctx, x.ref); err == nil {
		n++
	}
	if _, _, err := x.e.st.GetSecret(ctx, x.ref, "token.anon"); err == nil {
		n++
	}
	keys, err := x.e.st.ListKeys(ctx, x.ref)
	must(x.e.t, err)
	return n + len(keys)
}

func stepIDs(ss []step) (out []string) {
	for _, s := range ss {
		out = append(out, s.id)
	}
	return out
}

// agentSeq is the agent's calls for the project without the jobs' picks and
// the gateway's polls.
func (x *ix) agentSeq() (seq []string) {
	for _, m := range x.calls() {
		if !strings.HasPrefix(m, "job:") && m != "GatewayGeneration" {
			seq = append(seq, m)
		}
	}
	return seq
}

// The import's steps, in order, on a node that holds nothing of the project:
// placed, fetched from the source's location by its record, seeded,
// restored, replayed to the signed position and stopped there. It ends ready
// with nothing started and nothing claimed. The three tables' step ids are
// fixed.
func TestImport_Steps(t *testing.T) {
	wantSeq(t, stepIDs(tables["import"]), []string{"I1", "I2", "I3", "I4", "I5", "I6"})
	wantSeq(t, stepIDs(tables["import-promote"]), []string{"P1", "P2f", "P2h", "P2", "P2k", "P2s", "P2v", "P3", "P4p", "P4r", "P4c", "P4b", "P4s", "P5"})
	wantSeq(t, stepIDs(tables["import-wipe"]), []string{"W1", "W2"})

	x := newIx(t)
	op := x.imported()
	if op.State != "done" {
		t.Fatalf("%+v", op)
	}
	wantSeq(t, x.e.steps(op.ID), []string{"I1", "I2", "I3", "I4", "I5", "I6"})
	wantSeq(t, x.kinds(op.ID), []string{"I3/fetch", "I4/seed", "I5/restore", "I6/recover"})
	wantSeq(t, x.agentSeq(), []string{"EnsureDir", "EnsureRepoDir", "EnsureNetwork", "RenderCluster", "RemoveFetch", "WipeData", "StopCluster", "ControlData"})
	res := x.result(op.ID)
	if got := raw(res, "ready") + raw(res, "lsn") + raw(res, "timeline"); got != `true"`+finalLSN+`"1` {
		t.Fatalf("result %s", op.Result)
	}
	// Ready carries the stopped cluster's own minimum recovery position, as
	// read, and the hash of the offer this import is of.
	sum := sha256.Sum256([]byte("offer"))
	if got := raw(res, "min_recovery_lsn") + raw(res, "min_recovery_timeline") + raw(res, "offer"); got != `"`+heldLSN+`"1"`+hex.EncodeToString(sum[:])+`"` {
		t.Fatalf("result %s", op.Result)
	}
	// The fetch reads the source's location by its record, to the record
	// before the signed position; the replay holds there, never at the signed
	// position itself.
	if j := x.jobs(op.ID, "I3")[0]; j.Params["loc"] != srcNode || j.Params["set"] != x.sets[2] || j.Params["to"] != "lsn:"+prevLSN {
		t.Fatalf("fetch job %v", j.Params)
	}
	if j := x.jobs(op.ID, "I6")[0]; j.Params["hold"] != true ||
		fmt.Sprint(j.Params["target"]) != fmt.Sprint(map[string]any{"lsn": prevLSN, "timeline": "1"}) {
		t.Fatalf("recover job %v", j.Params)
	}
	// Ready is not served: importing, placed, no cluster, no route, no claim.
	p := x.e.project(x.ref)
	if p.State != "importing" || p.UID == nil || p.SubnetIndex == nil || p.OwnerEpoch != 0 {
		t.Fatalf("%+v", p)
	}
	if _, ok := x.token(2, "claim"); ok || slices.Contains(x.calls(), "EnsureCluster") || slices.Contains(x.calls(), "SetRoute") {
		t.Fatalf("a ready import claimed or started something: %v", x.calls())
	}
	bs, err := x.e.st.GetBackupState(context.Background(), x.ref)
	must(t, err)
	if !bs.StanzaCreated || slices.Contains(x.kinds(op.ID), "I4/stanza-create") {
		t.Fatal("the seeded stanza is not recorded as existing")
	}
}

// What the first step refuses, each with nothing placed or fetched: a source
// the ledger does not show as the owner, a release already in the ledger, a
// bundle that does not open or is another project's, a record that is not
// loaded. A ledger that does not answer makes it wait, and it goes on when
// the ledger answers.
func TestImport_FirstStepRefusals(t *testing.T) {
	ck := func(x *ix) string { return fleet.ProjectKey(fleet.TypeClaim, x.ref, 1) }
	for _, c := range []struct {
		name, code string
		arrange    func(x *ix)
	}{
		{"claim by another node", "not_owner", func(x *ix) {
			x.fl.verdicts[ck(x)] = fleet.Verdict{State: fleet.Valid, Obj: &fleet.Object{Signer: "node-c"}}
		}},
		{"claim not valid", "not_owner", func(x *ix) { x.fl.verdicts[ck(x)] = fleet.Verdict{State: fleet.Invalid} }},
		{"release already there", "released", func(x *ix) { x.release(selfNode, x.record, finalLSN) }},
		{"bundle does not open", "bundle_refused", func(x *ix) { x.sl.openErr = errors.New("not the source's seal") }},
		{"bundle of another offer", "bundle_refused", func(x *ix) { x.sl.hdr.Epoch = 5 }},
		{"bundle to another node", "bundle_refused", func(x *ix) { x.sl.hdr.Target = "node-c" }},
		{"no record before the final position", "bundle_refused", func(x *ix) { x.sl.hdr.Prev = "" }},
		{"malformed record before the final position", "bundle_refused", func(x *ix) { x.sl.hdr.Prev = "0/80020zz" }},
		{"final position not the first record of its segment", "bundle_refused", func(x *ix) { x.sl.hdr.LSN = "0/9000100" }},
		{"record before the final position in its segment", "bundle_refused", func(x *ix) { x.sl.hdr.Prev = heldLSN }},
		{"record before the final position after it", "bundle_refused", func(x *ix) { x.sl.hdr.Prev = "0/A000028" }},
		{"record not loaded", "record_missing", func(x *ix) { x.sl.hdr.RecordRows = 4 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newIx(t)
			c.arrange(x)
			op := x.imported()
			wantCode(t, op, "failed", c.code)
			if len(x.kinds(op.ID)) != 0 || len(x.agentSeq()) != 0 || x.e.project(x.ref).UID != nil {
				t.Fatalf("a refused import did something: %v %v", x.kinds(op.ID), x.agentSeq())
			}
			// It names its offer all the same, and is not ready.
			if res := x.result(op.ID); len(raw(res, "offer")) != 66 || raw(res, "ready") != "" {
				t.Fatalf("result %s", op.Result)
			}
		})
	}
	x := newIx(t)
	x.fl.set(func() { x.fl.unread = true })
	id := x.submitImport()
	x.waits(id, "")
	x.fl.set(func() { x.fl.unread = false })
	if op := x.finish(id); op.State != "done" {
		t.Fatalf("%+v", op)
	}
}

// The proof that a stopped cluster is the held copy is its control data, all
// four: stopped in recovery, the minimum recovery position at the start of
// the signed position's segment, on the signed timeline, the latest
// checkpoint on it too. The latest checkpoint's position proves nothing.
func TestImport_HeldIsTheControlDatasProof(t *testing.T) {
	good := agent.ControlData{State: heldState, CheckpointLSN: "0/7000080", Timeline: 1, MinRecoveryLSN: heldLSN, MinRecoveryTimeline: 1}
	with := func(fn func(*agent.ControlData)) agent.ControlData {
		cd := good
		fn(&cd)
		return cd
	}
	for _, c := range []struct {
		name string
		cd   agent.ControlData
		want stop
	}{
		{"the held copy", good, stopHeld},
		{"another latest checkpoint", with(func(cd *agent.ControlData) { cd.CheckpointLSN = "0/3000028" }), stopHeld},
		{"not stopped in recovery", with(func(cd *agent.ControlData) { cd.State = "in archive recovery" }), stopUnknown},
		{"promoted", with(func(cd *agent.ControlData) { cd.State = "shut down" }), stopUnknown},
		{"below", with(func(cd *agent.ControlData) { cd.MinRecoveryLSN = "0/80020F8" }), stopShort},
		{"no minimum", with(func(cd *agent.ControlData) { cd.MinRecoveryLSN = "0/0" }), stopShort},
		{"above", with(func(cd *agent.ControlData) { cd.MinRecoveryLSN = "0/9000001" }), stopWrong},
		{"at the signed position itself", with(func(cd *agent.ControlData) { cd.MinRecoveryLSN = finalLSN }), stopWrong},
		{"malformed minimum", with(func(cd *agent.ControlData) { cd.MinRecoveryLSN = "9000000" }), stopWrong},
		{"minimum on another timeline", with(func(cd *agent.ControlData) { cd.MinRecoveryTimeline = 2 }), stopWrong},
		{"checkpoint on another timeline", with(func(cd *agent.ControlData) { cd.Timeline = 2 }), stopWrong},
		// The latest checkpoint at the signed position proves nothing.
		{"only the latest checkpoint there", agent.ControlData{State: heldState, CheckpointLSN: finalLSN, Timeline: 1}, stopWrong},
	} {
		if got := held(c.cd, finalLSN, 1); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// The minimum recovery position is a lower bound of the replay: a hold that
// ends stopped in recovery below the proof's position is held again on the
// same directory, twice at most. One that then reaches it is ready; one that
// never does is not. A position beyond it, or another timeline, is never
// held again.
func TestImport_HoldAgainOnALowerBound(t *testing.T) {
	// Short once, then exact.
	x := newIx(t)
	x.set(func() {
		x.stops = func(n int) (string, int) {
			if n == 1 {
				return "0/80020F8", 1
			}
			return heldLSN, 1
		}
	})
	op := x.imported()
	if op.State != "done" || countOf(x.kinds(op.ID), "I6/recover") != 2 || countOf(x.kinds(op.ID), "I5/restore") != 1 || countOf(x.agentSeq(), "WipeData") != 1 {
		t.Fatalf("%+v %v %v", op, x.kinds(op.ID), x.agentSeq())
	}
	if res := x.result(op.ID); raw(res, "ready") != "true" || raw(res, "min_recovery_lsn") != `"`+heldLSN+`"` {
		t.Fatalf("result %s", op.Result)
	}
	for i, j := range x.jobs(op.ID, "I6") {
		if j.Params["hold"] != true || fmt.Sprint(j.Params["target"]) != fmt.Sprint(map[string]any{"lsn": prevLSN, "timeline": "1"}) {
			t.Fatalf("hold %d: %v", i, j.Params)
		}
	}
	// Short every time: three holds on the one directory, then not ready.
	x = newIx(t)
	x.set(func() { x.stops = func(int) (string, int) { return "0/80020F8", 1 } })
	op = x.imported()
	wantCode(t, op, "failed", "replay_short")
	if countOf(x.kinds(op.ID), "I6/recover") != 3 || countOf(x.kinds(op.ID), "I5/restore") != 1 || raw(x.result(op.ID), "ready") == "true" {
		t.Fatalf("%v, result %s", x.kinds(op.ID), op.Result)
	}
	// Beyond the position, or on another timeline: final at once.
	for _, at := range []struct {
		lsn string
		tl  int
	}{{"0/9000001", 1}, {finalLSN, 1}, {heldLSN, 2}} {
		x = newIx(t)
		x.set(func() { x.stops = func(int) (string, int) { return at.lsn, at.tl } })
		op = x.imported()
		wantCode(t, op, "failed", "replay_short")
		if countOf(x.kinds(op.ID), "I6/recover") != 1 || countOf(x.kinds(op.ID), "I5/restore") != 1 || raw(x.result(op.ID), "ready") == "true" {
			t.Fatalf("%+v: %v, result %s", at, x.kinds(op.ID), op.Result)
		}
	}
}

// A replay that did not end as the held copy is never ready: whatever the
// job reports, the stopped cluster's control data decides. A recover job
// that failed otherwise starts a new pass from the wipe.
func TestImport_ReplayShortIsNotReady(t *testing.T) {
	// Not cleanly stopped in recovery, at the position: not ready. The failed
	// import still names its offer.
	x := newIx(t)
	x.set(func() {
		prev := x.onJob
		x.onJob = func(j store.Job, n int) (jobEnd, bool) {
			out, ok := prev(j, n)
			if j.Kind == "recover" {
				x.ia.setCD(agent.ControlData{State: "in archive recovery", CheckpointLSN: "0/7000080", Timeline: 1, MinRecoveryLSN: heldLSN, MinRecoveryTimeline: 1})
			}
			return out, ok
		}
	})
	op := x.imported()
	wantCode(t, op, "failed", "replay_short")
	if res := x.result(op.ID); raw(res, "ready") == "true" || len(raw(res, "offer")) != 66 {
		t.Fatalf("result %s", op.Result)
	}
	// The archive ran out before the position: final, no second pass.
	x = newIx(t)
	x.set(func() { x.recover = func(bool, int) (jobEnd, bool) { return failEnd("target_not_reached"), true } })
	op = x.imported()
	wantCode(t, op, "failed", "replay_short")
	if n := countOf(x.kinds(op.ID), "I5/restore"); n != 1 {
		t.Fatalf("%d restore jobs after a replay the archive could not carry", n)
	}
	// Any other failed recover job: wiped, restored and replayed again; ready
	// only once the control data is at the position.
	x = newIx(t)
	x.set(func() {
		x.recover = func(_ bool, n int) (jobEnd, bool) { return failEnd("recovery_failed"), n == 1 }
	})
	op = x.imported()
	if op.State != "done" || countOf(x.kinds(op.ID), "I5/restore") != 2 || countOf(x.agentSeq(), "WipeData") != 2 {
		t.Fatalf("%+v %v %v", op, x.kinds(op.ID), x.agentSeq())
	}
	// A recover job interrupted before its cluster started: the directory
	// holds no applied state and its control data cannot be read. That
	// proves nothing either: a new pass from the wipe.
	x = newIx(t)
	x.set(func() {
		x.recover = func(_ bool, n int) (jobEnd, bool) {
			x.ia.cmu.Lock()
			defer x.ia.cmu.Unlock()
			if n == 1 {
				x.ia.cdErr = errors.New("the project has no applied state on this node")
				return failEnd("interrupted"), true
			}
			x.ia.cdErr = nil
			return jobEnd{}, false
		}
	})
	op = x.imported()
	if op.State != "done" || countOf(x.kinds(op.ID), "I5/restore") != 2 || countOf(x.agentSeq(), "WipeData") != 2 {
		t.Fatalf("%+v %v %v", op, x.kinds(op.ID), x.agentSeq())
	}
}

// A control data read that fails after a job that ran the replay proves
// nothing about the directory: the step reads again and never wipes on it. A
// done job whose cluster stays unreadable fails the import with the read's
// error, one restore and one wipe; a replay the archive could not carry is
// judged on a read that answers.
func TestImport_UnreadAfterTheReplayIsAnError(t *testing.T) {
	x := newIx(t)
	x.ia.cmu.Lock()
	x.ia.cdErr = errors.New("the project has no applied state on this node")
	x.ia.cmu.Unlock()
	op := x.imported()
	if op.State != "failed" || !strings.Contains(op.LastError, "no applied state") || countOf(x.kinds(op.ID), "I5/restore") != 1 ||
		countOf(x.agentSeq(), "WipeData") != 1 || countOf(x.agentSeq(), "ControlData") < 2 {
		t.Fatalf("%+v %v %v", op, x.kinds(op.ID), x.agentSeq())
	}
	// The first read fails: the second decides.
	x = newIx(t)
	x.set(func() { x.recover = func(bool, int) (jobEnd, bool) { return failEnd("target_not_reached"), true } })
	reads := 0
	x.rx.ag.setHook(func(_ context.Context, c call) {
		if c.Method == "ControlData" {
			x.ia.cmu.Lock()
			defer x.ia.cmu.Unlock()
			if reads++; reads == 1 {
				x.ia.cdErr = errors.New("the container runtime did not answer")
			} else {
				x.ia.cdErr = nil
			}
		}
	})
	op = x.imported()
	wantCode(t, op, "failed", "replay_short")
	if reads < 2 || countOf(x.kinds(op.ID), "I5/restore") != 1 || countOf(x.agentSeq(), "WipeData") != 1 {
		t.Fatalf("%d reads %v %v", reads, x.kinds(op.ID), x.agentSeq())
	}
}

// A project this node serves is never imported again: once its promotion
// made the row active, neither a new import nor a retry of the done one is
// accepted, so no import step (and no wipe) runs on the live copy.
func TestImport_NoneOnceServed(t *testing.T) {
	x := newIx(t)
	imp := x.imported()
	x.release(selfNode, x.record, finalLSN)
	x.fl.set(func() { x.fl.published = true })
	if op := x.finish(x.submitPromote()); op.State != "done" || x.e.project(x.ref).State != "active" {
		t.Fatalf("%+v %+v", op, x.e.project(x.ref))
	}
	x.rx.ag.reset()
	ctx := context.Background()
	if _, err := x.e.st.SubmitImport(ctx, x.ref, store.ImportOptions{Loc: srcNode}); err == nil {
		t.Error("a served project took a new import")
	}
	if err := x.e.st.RetryOperation(ctx, imp.ID); err == nil {
		t.Error("a served project's import was retried")
	}
	if n := countOf(x.agentSeq(), "WipeData"); n != 0 || x.e.project(x.ref).State != "active" {
		t.Fatalf("%d wipes, %+v", n, x.e.project(x.ref))
	}
}

// The fetch's stated failures end the import: no sealed import of the
// source, no record of it.
func TestImport_FetchRefusalsAreFinal(t *testing.T) {
	for _, code := range []string{"no_import", "no_record"} {
		x := newIx(t)
		x.on("I3", "fetch", func(int) jobEnd { return failEnd(code) })
		op := x.imported()
		wantCode(t, op, "failed", code)
		if n := countOf(x.kinds(op.ID), "I3/fetch"); n != 1 {
			t.Fatalf("%s: %d fetch jobs", code, n)
		}
	}
}

// A promotion needs the source's valid release naming this node and this
// import: a release of another record or another final position — an
// earlier, abandoned attempt's — promotes nothing, nor does one naming
// another node, nor none at all. With the true release it promotes: a new
// timeline, the re-key, the start, this node's claim read back valid, the
// backup into its own location, the gate, the row active, the route.
func TestPromote_ChecksRecordAndLSN(t *testing.T) {
	x := newIx(t)
	if op := x.imported(); op.State != "done" {
		t.Fatalf("%+v", op)
	}
	x.rx.ag.reset()
	x.fl.set(func() { x.fl.published = true })
	refused := func(code string) {
		t.Helper()
		id := x.submitPromote()
		wantCode(t, x.finish(id), "failed", code)
		if p := x.e.project(x.ref); p.State != "importing" || len(x.kinds(id)) != 0 || slices.Contains(x.calls(), "EnsureCluster") {
			t.Fatalf("a refused promotion did something: %s %v %v", p.State, x.kinds(id), x.calls())
		}
		if _, ok := x.token(2, "claim"); ok {
			t.Fatal("a refused promotion signed a claim")
		}
	}
	refused("no_release") // none in the ledger
	x.fl.set(func() {
		x.fl.verdicts[fleet.ProjectKey(fleet.TypeRelease, x.ref, 1)] = fleet.Verdict{State: fleet.Invalid, Reason: fleet.ReasonWrongSigner}
	})
	refused("no_release") // one that is not valid
	x.release(selfNode, fleet.HashOf([]byte("another attempt's record")), finalLSN)
	refused("release_mismatch")
	x.release(selfNode, x.record, "0/9000100")
	refused("release_mismatch")
	x.release("node-c", x.record, finalLSN)
	refused("release_mismatch")

	// Control: the release of this import.
	x.release(selfNode, x.record, finalLSN)
	id := x.submitPromote()
	op := x.finish(id)
	if op.State != "done" {
		t.Fatalf("%+v", op)
	}
	if got := x.e.steps(id); !slices.Equal(got[len(got)-len(promoteSteps):], stepIDs(promoteSteps)) {
		t.Fatalf("steps %v", got)
	}
	wantSeq(t, x.kinds(id), []string{"P2/recover", "P4p/push", "P4c/check", "P4b/backup"})
	// It promotes at the record the copy is held at, never without a target.
	if j := x.jobs(id, "P2")[0]; j.Params["hold"] != nil || fmt.Sprint(j.Params["target"]) != fmt.Sprint(map[string]any{"lsn": prevLSN, "timeline": "1"}) {
		t.Fatalf("the promotion's recover job %v", j.Params)
	}
	p := x.e.project(x.ref)
	if p.State != "active" || p.OwnerEpoch != 2 {
		t.Fatalf("%+v", p)
	}
	claim, ok := x.token(2, "claim")
	if !ok || claim.PublishedAt == nil {
		t.Fatalf("claim %+v", claim)
	}
	var signed []fleet.Object
	x.fl.set(func() { signed = slices.Clone(x.fl.signed) })
	if o := signed[0]; len(signed) != 1 || o.Type != fleet.TypeClaim || o.Kind != fleet.KindMove || o.Epoch != 2 ||
		o.Auth != fleet.HashOf([]byte("release "+selfNode+finalLSN)) {
		t.Fatalf("signed %+v", signed)
	}
	if _, ok := x.token(2, "offer"); ok {
		t.Fatal("the offer outlived the import")
	}
	if _, ok := x.token(1, "bundle"); ok {
		t.Fatal("the bundle outlived the import")
	}
	if tl := x.timelines()[2]; tl.State != "recorded" || tl.OpID != id {
		t.Fatalf("timeline 2 %+v", tl)
	}
	// The route opens only after the row is active (the gate passed, the
	// claim read back valid); the import's secrets are destroyed.
	seq := x.agentSeq()
	if !before(seq, "Rekey", "EnsureCluster") || !before(seq, "EnsureCluster", "SetRoute") || !slices.Equal(x.sl.forgot(), []string{x.ref}) {
		t.Fatalf("%v, forgotten %v", seq, x.sl.forgot())
	}
	x.e.ag.locked(func() {
		if rt := x.e.ag.route[x.ref]; rt.State != "active" {
			t.Errorf("route %+v", rt)
		}
	})
	// A promoted import keeps its keys.
	if x.keyRows() < 3 {
		t.Fatalf("a promoted import lost keys: %d", x.keyRows())
	}
}

// The promotion waits for its claim — stored for the coordinator, not yet
// published — and for a ledger that does not answer; it never fails on
// either, and it serves nothing meanwhile.
func TestPromote_WaitsForItsClaimAndTheLedger(t *testing.T) {
	x := newIx(t)
	x.imported()
	x.release(selfNode, x.record, finalLSN)
	x.fl.set(func() { x.fl.unread = true })
	id := x.submitPromote()
	x.waits(id, "")
	x.fl.set(func() { x.fl.unread = false })
	x.waits(id, "P2v") // its claim is signed, and not in the ledger yet
	if tok, ok := x.token(2, "claim"); !ok || tok.PublishedAt != nil {
		t.Fatalf("claim %+v", tok)
	}
	if p := x.e.project(x.ref); p.State != "importing" || slices.Contains(x.calls(), "SetRoute") {
		t.Fatalf("served before its claim is valid: %s %v", p.State, x.calls())
	}
	x.fl.set(func() { x.fl.published = true })
	if op := x.finish(id); op.State != "done" || x.e.project(x.ref).State != "active" {
		t.Fatalf("%+v", op)
	}
}

// The gate decides the entry into service: a wait waits with no override, a
// fence fences the row and ends the promotion with the route closed, a claim
// that is not this node's serves nothing. Control: a pass (the tests above).
func TestPromote_GateDecides(t *testing.T) {
	x := newIx(t)
	x.imported()
	x.release(selfNode, x.record, finalLSN)
	x.fl.set(func() { x.fl.published, x.fl.gate = true, fleet.GateResult{State: fleet.GateWait, Cause: "unread"} })
	id := x.submitPromote()
	x.waits(id, "P4s")
	if p := x.e.project(x.ref); p.State != "importing" || slices.Contains(x.calls(), "SetRoute") {
		t.Fatalf("%s %v", p.State, x.calls())
	}
	x.fl.set(func() { x.fl.gate = fleet.GateResult{State: fleet.GateFence, Cause: "owners/x/2.release"} })
	wantCode(t, x.finish(id), "failed", "fenced")
	// The fence runs at once: the only route it writes is the draining one.
	opened := slices.ContainsFunc(x.e.ag.callsOf(x.ref, "SetRoute"), func(c call) bool { return c.State != "draining" })
	if p := x.e.project(x.ref); p.State != "fenced" || opened || !slices.Equal(x.sl.forgot(), []string{x.ref}) {
		t.Fatalf("%s %v, forgotten %v", p.State, x.calls(), x.sl.forgot())
	}
	ops, err := x.e.st.ListOperations(context.Background(), x.ref)
	must(t, err)
	if !slices.ContainsFunc(ops, func(o store.Operation) bool { return o.Kind == "fence" }) {
		t.Fatal("no fence operation queued")
	}

	x = newIx(t)
	x.imported()
	x.release(selfNode, x.record, finalLSN)
	x.fl.set(func() { x.fl.published, x.fl.gate = true, fleet.GateResult{State: fleet.GateForeign} })
	wantCode(t, x.finish(x.submitPromote()), "failed", "foreign_claim")
	if p := x.e.project(x.ref); p.State != "importing" || slices.Contains(x.calls(), "SetRoute") {
		t.Fatalf("%s %v", p.State, x.calls())
	}
}

// A re-key that fails after the promotion leaves a copy that is no longer
// the held one: the promotion restores and replays to the signed position
// again before it promotes again.
func TestPromote_SecondPassAfterAFailedRekey(t *testing.T) {
	x := newIx(t)
	x.imported()
	x.release(selfNode, x.record, finalLSN)
	x.fl.set(func() { x.fl.published = true })
	failed := false
	x.set(func() {
		x.rekey = func(_ context.Context, _ agent.Spec, pending int) (int, error) {
			if !failed {
				failed = true
				return 0, errors.New("the re-key failed")
			}
			return pending, nil
		}
	})
	id := x.submitPromote()
	if op := x.finish(id); op.State != "done" {
		t.Fatalf("%+v", op)
	}
	wantSeq(t, x.kinds(id), []string{"P2/recover", "P2f/restore", "P2h/recover", "P2/recover", "P4p/push", "P4c/check", "P4b/backup"})
	if j := x.jobs(id, "P2h")[0]; j.Params["hold"] != true {
		t.Fatalf("the second pass's replay does not hold: %v", j.Params)
	}
	if p := x.e.project(x.ref); p.State != "active" {
		t.Fatalf("%+v", p)
	}
}

// A wiped import leaves nothing of the project on the node: its containers,
// network, files and repository, and no key row; the row ends aborted, the
// import's secrets and record file are gone. Control: a promoted import
// keeps its keys (TestPromote_ChecksRecordAndLSN).
func TestImportWipe_DestroysKeys(t *testing.T) {
	x := newIx(t)
	imp := x.submitImport()
	// The wipe does not wait for the import: it ends it where it stands.
	x.on("I5", "restore", func(int) jobEnd {
		if _, err := x.e.st.SubmitImportWipe(context.Background(), x.ref); err != nil {
			t.Error(err)
		}
		return okEnd
	})
	must(t, os.MkdirAll(x.e.p.FleetImportDir(), 0o700))
	must(t, os.WriteFile(RecordFile(x.e.p, x.ref), []byte("rows"), 0o600))
	if x.keyRows() < 3 {
		t.Fatalf("the fixture holds %d key rows", x.keyRows())
	}
	// The import's secrets go while its offer still stands: a new offer of the
	// ref waits for the wipe until then, and seals its own only after.
	offered := false
	x.sl.onForget = func(string) { _, offered = x.token(2, "offer") }
	x.stopWorker = x.e.start(x.r)
	wantCode(t, x.e.waitState(imp, "failed"), "failed", "wiped")
	ops, err := x.e.st.ListOperations(context.Background(), x.ref)
	must(t, err)
	i := slices.IndexFunc(ops, func(o store.Operation) bool { return o.Kind == "import-wipe" })
	if i < 0 {
		t.Fatal("no wipe")
	}
	if op := x.finish(ops[i].ID); op.State != "done" {
		t.Fatalf("%+v", op)
	}
	wantSeq(t, x.e.steps(ops[i].ID), []string{"W1", "W2"})
	if n := x.keyRows(); n != 0 {
		t.Fatalf("%d key rows after the wipe", n)
	}
	p := x.e.project(x.ref)
	if p.State != "aborted" || p.SubnetIndex != nil {
		t.Fatalf("%+v", p)
	}
	seq := x.agentSeq()
	for _, m := range []string{"Jobs.CancelSubject", "SetRoute", "RemovePoolerTenant", "StopPostgREST", "StopCluster", "RemoveNetwork", "RemoveRender", "PurgeDir", "PurgeRepo"} {
		if !slices.Contains(seq, m) {
			t.Errorf("the wipe did not call %s: %v", m, seq)
		}
	}
	if _, err := os.Stat(RecordFile(x.e.p, x.ref)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the record file outlived the wipe: %v", err)
	}
	if _, ok := x.token(2, "offer"); ok || !slices.Equal(x.sl.forgot(), []string{x.ref}) {
		t.Fatalf("offer kept or secrets not destroyed: %v", x.sl.forgot())
	}
	x.sl.mu.Lock()
	if !offered {
		t.Error("the import's secrets were destroyed after its offer was removed: a new offer's would be destroyed in their place")
	}
	x.sl.mu.Unlock()
	if rest, _ := filepath.Glob(filepath.Join(x.e.p.FleetImportDir(), "*")); len(rest) != 0 {
		t.Fatalf("left in the import directory: %v", rest)
	}
}

// wipeOp is the import's wipe, queued by the test's hook.
func (x *ix) wipeOp() int64 {
	x.e.t.Helper()
	ops, err := x.e.st.ListOperations(context.Background(), x.ref)
	must(x.e.t, err)
	i := slices.IndexFunc(ops, func(o store.Operation) bool { return o.Kind == "import-wipe" })
	if i < 0 {
		x.e.t.Fatal("no wipe")
	}
	return ops[i].ID
}

// A wipe queued while the promotion signs its claim: the claim is not stored,
// so at no moment is there a claim of a copy being removed for the
// coordinator to publish — seen where the wipe destroys the import's secrets,
// before it ends the row.
func TestPromote_NoClaimOnceTheWipeIsQueued(t *testing.T) {
	x := newIx(t)
	x.imported()
	x.release(selfNode, x.record, finalLSN)
	x.fl.set(func() {
		x.fl.onSign = func(o fleet.Object) {
			if _, err := x.e.st.SubmitImportWipe(context.Background(), x.ref); err != nil {
				t.Error(err)
			}
		}
	})
	claimed := false
	x.sl.onForget = func(string) { _, claimed = x.token(2, "claim") }
	id := x.submitPromote() // the worker runs since the import
	wantCode(t, x.e.waitState(id, "failed"), "failed", "wiped")
	if op := x.finish(x.wipeOp()); op.State != "done" || x.e.project(x.ref).State != "aborted" {
		t.Fatalf("%+v, %s", op, x.e.project(x.ref).State)
	}
	x.sl.mu.Lock()
	defer x.sl.mu.Unlock()
	if claimed {
		t.Fatal("the claim of an import whose wipe was queued was stored for the coordinator to publish")
	}
}

// No step of a wipe removes anything of a project in service, however the
// wipe came to run: its first step refuses before anything is stopped or
// removed, its last before the keys are destroyed. And its last step, again,
// on a row it ended already does nothing — what is sealed then is a later
// offer's. Control: the same wipe of an import removes it
// (TestImportWipe_DestroysKeys shows what).
func TestImportWipe_RefusesAProjectInService(t *testing.T) {
	to := func(state string) func(x *ix) {
		return func(x *ix) { sql(t, "update project set state = $2 where ref = $1", x.ref, state) }
	}
	beforeLast := func(state string) func(x *ix) {
		return func(x *ix) {
			x.rx.ag.setHook(func(_ context.Context, c call) {
				if c.Method == "PurgeRepo" {
					to(state)(x)
				}
			})
		}
	}
	for _, c := range []struct {
		name  string
		setup func(x *ix)
		steps []string
		state string // the project's, after; "aborted": the control
		code  string // the wipe's refusal; "": done
	}{
		{"control", func(*ix) {}, []string{"W1", "W2"}, "aborted", ""},
		{"in service before its first step", to("active"), nil, "active", "conflict"},
		{"in service before its last step", beforeLast("active"), []string{"W1"}, "active", "conflict"},
		{"ended before its last step", beforeLast("aborted"), []string{"W1", "W2"}, "aborted", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newIx(t)
			x.imported()
			x.stopWorker() // the wipe waits in the queue for the test
			x.stopWorker = nil
			id, err := x.e.st.SubmitImportWipe(context.Background(), x.ref)
			must(t, err)
			keys := x.keyRows()
			x.rx.ag.reset()
			c.setup(x)
			op := x.finish(id)
			wantSeq(t, x.e.steps(id), c.steps)
			if p := x.e.project(x.ref); p.State != c.state {
				t.Fatalf("project %s, want %s", p.State, c.state)
			}
			if c.name == "control" {
				if op.State != "done" || x.keyRows() != 0 || !slices.Equal(x.sl.forgot(), []string{x.ref}) {
					t.Fatalf("%+v, %d key rows, forgotten %v", op, x.keyRows(), x.sl.forgot())
				}
				return
			}
			if c.code == "" && op.State != "done" {
				t.Fatalf("%+v", op)
			} else if c.code != "" {
				wantCode(t, op, "failed", c.code)
			}
			if n := x.keyRows(); n != keys {
				t.Errorf("the wipe destroyed %d key rows", keys-n)
			}
			if len(x.sl.forgot()) != 0 {
				t.Errorf("the wipe destroyed sealed secrets: %v", x.sl.forgot())
			}
			if c.steps == nil && len(x.agentSeq()) != 0 {
				t.Errorf("the wipe's first step called the agent for a project in service: %v", x.agentSeq())
			}
		})
	}
}
