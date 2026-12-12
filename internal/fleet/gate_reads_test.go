package fleet

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/jobio"
)

// gateReadFetch is a ledger read over a world's store that misbehaves: it can fail a
// given call, drop keys, add answers nobody asked for, or rewrite an answer.
type gateReadFetch struct {
	w       *world
	mu      sync.Mutex
	calls   int
	maxAsk  int
	failAt  int                      // fail the call with this number (1-based); 0: none
	drop    map[string]bool          // keys left out of every answer
	extra   []jobio.LedgerKey        // answers added to every reply
	rewrite func(k *jobio.LedgerKey) // applied to every answer
	alsoErr error
	cancel  context.CancelFunc                  // called (then failing) on failAt, if set
	hook    func(call int, keys []string) error // optional error per call
}

func (f *gateReadFetch) fetch(ctx context.Context, keys []string) ([]jobio.LedgerKey, error) {
	f.mu.Lock()
	f.calls++
	call := f.calls
	f.maxAsk = max(f.maxAsk, len(keys))
	f.mu.Unlock()
	if len(keys) == 0 || len(keys) > jobio.LedgerMaxKeys {
		f.w.t.Errorf("a read of %d keys", len(keys))
	}
	if call == f.failAt {
		if f.cancel != nil {
			f.cancel()
		}
		return nil, errors.New("no answer")
	}
	if f.hook != nil {
		if err := f.hook(call, keys); err != nil {
			return nil, err
		}
	}
	got := ReadKeys(ctx, f.w.f.as(false, false), keys)
	got = slices.DeleteFunc(got, func(k jobio.LedgerKey) bool { return f.drop[k.Key] })
	if f.rewrite != nil {
		for i := range got {
			f.rewrite(&got[i])
		}
	}
	if f.alsoErr != nil { // answers and an error: the error wins
		return got, f.alsoErr
	}
	return append(got, f.extra...), nil
}

func (w *world) gateReadJudge(f *gateReadFetch, known map[string]Verdict, keys ...string) map[string]Verdict {
	w.t.Helper()
	v, err := Judge(context.Background(), f.fetch, pub(w.root), fleetName, known, keys...)
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

func gateReadKnown(t *testing.T, bodies ...[]byte) map[string]Verdict {
	m := map[string]Verdict{}
	for _, b := range bodies {
		o, _, r := decode(b)
		if r != "" {
			t.Fatalf("known: %s", r)
		}
		m[o.Key] = Verdict{State: Valid, Obj: o, Hash: HashOf(b)}
	}
	return m
}

// gateReadGate: node a's gate at epoch for claim, through f, with its enrolment
// and (when knowClaim) its claim known.
func (w *world) gateReadGate(f *gateReadFetch, epoch uint64, claim []byte, knowClaim bool) GateResult {
	w.t.Helper()
	in := GateInput{Self: "a", Ref: ref, Epoch: epoch, Claim: HashOf(claim), Mine: true}
	known := gateReadKnown(w.t, w.enrol["a"])
	if knowClaim {
		known = gateReadKnown(w.t, w.enrol["a"], claim)
	}
	return Gate(w.gateReadJudge(f, known, GateKeys(in)...), in)
}

// ---- Gate on verdicts alone ----

func gateReadVerdicts(in GateInput, st State) map[string]Verdict {
	v := map[string]Verdict{}
	for _, k := range GateKeys(in) {
		v[k] = Verdict{State: st}
	}
	return v
}

func gateReadOwn(in GateInput) Verdict {
	return Verdict{State: Valid, Obj: &Object{Type: TypeClaim, Signer: in.Self, Ref: in.Ref, Epoch: in.Epoch}, Hash: in.Claim}
}

func TestGate_KeysAtEpochEdges(t *testing.T) {
	for _, n := range []uint64{1, 2, 7, 1 << 40} {
		in := GateInput{Self: "a", Ref: ref, Epoch: n}
		want := []string{LostKey("a"), ProjectKey(TypeClaim, ref, n), ProjectKey(TypeRelease, ref, n),
			ProjectKey(TypeTomb, ref, n), ProjectKey(TypeClaim, ref, n+1)}
		if got := GateKeys(in); !slices.Equal(got, want) {
			t.Errorf("epoch %d: %v", n, got)
		}
	}
}

// Every state of every key, one at a time, against a clean pass.
func TestGate_EachKeyEachState(t *testing.T) {
	in := GateInput{Self: "a", Ref: ref, Epoch: 5, Claim: Hash{7}, Mine: true}
	keys := GateKeys(in)
	clean := func() map[string]Verdict {
		v := gateReadVerdicts(in, Absent)
		v[keys[1]] = gateReadOwn(in)
		return v
	}
	if g := Gate(clean(), in); g.State != GatePass || g.Reported != nil {
		t.Fatalf("control: %+v", g)
	}
	for _, k := range []string{keys[0], keys[2], keys[3], keys[4]} {
		v := clean()
		v[k] = Verdict{State: Valid, Obj: &Object{Signer: "b"}}
		if g := Gate(v, in); g.State != GateFence || g.Cause != k {
			t.Errorf("%s valid: %+v", k, g)
		}
		v[k] = Verdict{State: Invalid, Reason: ReasonWrongSigner}
		if g := Gate(v, in); g.State != GatePass || !slices.Equal(g.Reported, []string{k}) {
			t.Errorf("%s invalid: %+v", k, g)
		}
		v[k] = Verdict{State: Unknown, Reason: ReasonUnreadable}
		if g := Gate(v, in); g.State != GateWait {
			t.Errorf("%s unknown: %+v", k, g)
		}
		delete(v, k) // never read at all
		if g := Gate(v, in); g.State != GateWait {
			t.Errorf("%s missing from the verdicts: %+v", k, g)
		}
	}
	// The own claim key: anything but this node's valid claim waits, never passes.
	k := keys[1]
	for name, c := range map[string]Verdict{
		"absent":       {State: Absent},
		"invalid":      {State: Invalid, Reason: ReasonEnrolMismatch},
		"unknown":      {State: Unknown},
		"other signer": {State: Valid, Obj: &Object{Signer: "b"}, Hash: in.Claim},
		"other hash":   {State: Valid, Obj: &Object{Signer: "a"}, Hash: Hash{8}},
		"no object":    {State: Valid, Hash: in.Claim},
	} {
		v := clean()
		v[k] = c
		if g := Gate(v, in); g.State != GateWait {
			t.Errorf("own claim %s: %+v", name, g)
		}
	}
	// No verdicts at all: wait.
	if g := Gate(nil, in); g.State != GateWait {
		t.Errorf("nil verdicts: %+v", g)
	}
	// A fence is not hidden by an unknown key beside it.
	v := clean()
	v[keys[3]] = Verdict{State: Unknown}
	v[keys[2]] = Verdict{State: Valid, Obj: &Object{Signer: "a"}}
	if g := Gate(v, in); g.State != GateFence || g.Cause != keys[2] {
		t.Errorf("fence beside unknown: %+v", g)
	}
	// Invalid keys are reported also when the gate fences or waits.
	v = clean()
	v[keys[4]] = Verdict{State: Invalid}
	v[keys[0]] = Verdict{State: Unknown}
	if g := Gate(v, in); g.State != GateWait || !slices.Equal(g.Reported, []string{keys[4]}) {
		t.Errorf("wait with a report: %+v", g)
	}
	// Absent, valid and unknown keys are never reported.
	v = clean()
	v[keys[0]] = Verdict{State: Unknown}
	if g := Gate(v, in); len(g.Reported) != 0 {
		t.Errorf("reported %v", g.Reported)
	}
}

// Foreign comes before everything; the stored declaration before any verdict.
func TestGate_ForeignAndStoredDeclarationOrder(t *testing.T) {
	in := GateInput{Self: "a", Ref: ref, Epoch: 3, Claim: Hash{1}}
	all := gateReadVerdicts(in, Valid)
	for _, lost := range []bool{false, true} {
		in.Lost = lost
		if g := Gate(all, in); g.State != GateForeign {
			t.Errorf("not mine, lost=%v: %+v", lost, g)
		}
	}
	in.Mine, in.Lost = true, true
	clean := gateReadVerdicts(in, Absent)
	clean[GateKeys(in)[1]] = gateReadOwn(in)
	for name, v := range map[string]map[string]Verdict{"nil": nil, "clean": clean, "unknown": gateReadVerdicts(in, Unknown)} {
		if g := Gate(v, in); g.State != GateFence || g.Cause != LostKey("a") {
			t.Errorf("stored declaration, %s verdicts: %+v", name, g)
		}
	}
}

// ---- Judge against a read that misbehaves ----

// A key the read left out, answered as unknown, or answered with a body that
// is not the version listed, is unknown, and the gate waits: never pass.
func TestJudge_UnansweredIsUnknownNeverAbsent(t *testing.T) {
	w := newWorld(t)
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	in := GateInput{Self: "a", Ref: ref, Epoch: 1, Claim: HashOf(c), Mine: true}
	keys := GateKeys(in)
	if g := w.gateReadGate(&gateReadFetch{w: w}, 1, c, true); g.State != GatePass {
		t.Fatalf("control: %+v", g)
	}
	for _, k := range keys {
		// left out
		f := &gateReadFetch{w: w, drop: map[string]bool{k: true}}
		v := w.gateReadJudge(f, gateReadKnown(t, w.enrol["a"], c), keys...)
		if v[k].State != Unknown {
			t.Errorf("%s left out: %v", k, v[k].State)
		}
		if g := Gate(v, in); g.State != GateWait {
			t.Errorf("%s left out: gate %+v", k, g)
		}
		// answered as unknown
		f = &gateReadFetch{w: w, rewrite: func(l *jobio.LedgerKey) {
			if l.Key == k {
				l.Unknown, l.Versions = "too-many-versions", nil
			}
		}}
		if g := w.gateReadGate(f, 1, c, true); g.State != GateWait {
			t.Errorf("%s answered unknown: %+v", k, g)
		}
	}
	// A version listed but its body not read (over the job's bound): unknown.
	rel := w.at(w.release("a", 1, "b", c))
	f := &gateReadFetch{w: w, rewrite: func(l *jobio.LedgerKey) {
		if l.Key == keys[2] {
			for i := range l.Versions {
				l.Versions[i].Body = nil
			}
		}
	}}
	if g := w.gateReadGate(f, 1, c, true); g.State != GateWait {
		t.Errorf("release body not read: %+v", g)
	}
	// A body of another length than listed: unknown (not the release, not absent).
	f = &gateReadFetch{w: w, rewrite: func(l *jobio.LedgerKey) {
		if l.Key == keys[2] {
			l.Versions[0].Size++
		}
	}}
	if g := w.gateReadGate(f, 1, c, true); g.State != GateWait {
		t.Errorf("release of another length: %+v", g)
	}
	// Control: the release read whole fences.
	if g := w.gateReadGate(&gateReadFetch{w: w}, 1, c, true); g.State != GateFence || g.Cause != keys[2] {
		t.Errorf("release control: %+v", g)
	}
	_ = rel
}

// An answer for a key nobody asked is not taken, even when it is the very
// key a later round asks for: that round's own answer decides.
func TestJudge_UnaskedAnswerIgnored(t *testing.T) {
	w := newWorld(t)
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	in := GateInput{Self: "a", Ref: ref, Epoch: 1, Claim: HashOf(c), Mine: true}
	keys := GateKeys(in)
	// An answer that was not asked for: the release key appended to a read that already got
	// its real (absent) answer, and a duplicate entry that holds an object.
	rel := w.release("a", 1, "b", c) // valid if it were in the ledger
	forged := jobio.LedgerKey{Key: keys[2], Versions: []jobio.LedgerVersion{{VersionID: "x1", Size: int64(len(rel)), Body: rel}}}
	f := &gateReadFetch{w: w, extra: []jobio.LedgerKey{forged}}
	if g := w.gateReadGate(f, 1, c, true); g.State != GatePass {
		t.Errorf("a duplicate answer after the real one decided: %+v", g)
	}
	// Answers only for keys not asked: every asked key is unknown.
	f = &gateReadFetch{w: w, drop: map[string]bool{}, rewrite: func(l *jobio.LedgerKey) { l.Key = "nodes/zz.enrol" }}
	v := w.gateReadJudge(f, gateReadKnown(t, w.enrol["a"]), keys...)
	for _, k := range keys {
		if v[k].State != Unknown {
			t.Errorf("%s answered under another key: %v", k, v[k].State)
		}
	}
}

// A read that fails in a later round leaves what depends on it unknown, and
// the error is no error: a verdict map comes back. A cancelled context is the
// error, and no verdicts.
func TestJudge_FailedRoundAndCancel(t *testing.T) {
	w := newWorld(t)
	cb := w.at(w.claim("b", 1, KindCreate, Hash{}))
	k := ProjectKey(TypeClaim, ref, 1)
	if v := w.gateReadJudge(&gateReadFetch{w: w}, nil, k); v[k].State != Valid || v[k].Hash != HashOf(cb) {
		t.Fatalf("control: %+v", v[k])
	}
	f := &gateReadFetch{w: w, failAt: 2} // the enrolment's round
	v := w.gateReadJudge(f, nil, k)
	if v[k].State != Unknown || f.calls != 2 {
		t.Errorf("enrolment read failed: %v after %d", v[k].State, f.calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	f = &gateReadFetch{w: w, failAt: 1, cancel: cancel}
	got, err := Judge(ctx, f.fetch, pub(w.root), fleetName, nil, k)
	if err == nil || got != nil {
		t.Errorf("cancelled: %v %v", got, err)
	}
	if _, err := Judge(context.Background(), nil, pub(w.root), fleetName, nil, k); err == nil {
		t.Error("no fetch: no error")
	}
}

// What the caller knows answers for a key asked by name only when the ledger
// holds those bytes there as its object.
func TestJudge_KnownNeverOverridesTheLedger(t *testing.T) {
	// Garbage first at the own claim key, the own claim second: the key's
	// object is the garbage (oldest), so the gate waits.
	w := newWorld(t)
	c := w.claim("a", 1, KindCreate, Hash{})
	w.f.raw(ProjectKey(TypeClaim, ref, 1), []byte("garbage"))
	w.at(c)
	if g := w.gateReadGate(&gateReadFetch{w: w}, 1, c, true); g.State != GateWait {
		t.Errorf("garbage before the known claim: %+v", g)
	}
	// The own claim key unreadable: unknown, the gate waits.
	w = newWorld(t)
	c = w.at(w.claim("a", 1, KindCreate, Hash{}))
	f := &gateReadFetch{w: w, drop: map[string]bool{ProjectKey(TypeClaim, ref, 1): true}}
	if g := w.gateReadGate(f, 1, c, true); g.State != GateWait {
		t.Errorf("known claim not read: %+v", g)
	}
	// A known "valid" release at the gate's key, absent in the ledger: absent,
	// no fence.
	in := GateInput{Self: "a", Ref: ref, Epoch: 1, Claim: HashOf(c), Mine: true}
	rel := w.release("a", 1, "b", c)
	known := gateReadKnown(t, w.enrol["a"], c, rel)
	v := w.gateReadJudge(&gateReadFetch{w: w}, known, GateKeys(in)...)
	if v[GateKeys(in)[2]].State != Absent || Gate(v, in).State != GatePass {
		t.Errorf("known release not in the ledger: %+v", v[GateKeys(in)[2]])
	}
	// A known object at a key it does not name is no answer either.
	known = gateReadKnown(t, w.enrol["a"], c)
	known[GateKeys(in)[4]] = known[ProjectKey(TypeClaim, ref, 1)]
	v = w.gateReadJudge(&gateReadFetch{w: w}, known, GateKeys(in)...)
	if v[GateKeys(in)[4]].State != Absent {
		t.Errorf("a known object under another key: %+v", v[GateKeys(in)[4]])
	}
}

// Epoch edges: an object of epoch N at N+1's key is stale (reported, not a
// fence); a release of N-1 does not fence N; a release of N by another node
// than the owner is reported and does not fence.
func TestJudge_EpochEdges(t *testing.T) {
	w := newWorld(t)
	c1 := w.at(w.claim("b", 1, KindCreate, Hash{}))
	r1 := w.at(w.release("b", 1, "a", c1))
	c2 := w.at(w.claim("a", 2, KindMove, HashOf(r1)))
	in := GateInput{Self: "a", Ref: ref, Epoch: 2, Claim: HashOf(c2), Mine: true}
	keys := GateKeys(in)
	if g := w.gateReadGate(&gateReadFetch{w: w}, 2, c2, true); g.State != GatePass {
		t.Fatalf("control: %+v", g)
	}
	// Claim 2 put again at key 3: stale.
	w.f.raw(keys[4], c2)
	if g := w.gateReadGate(&gateReadFetch{w: w}, 2, c2, true); g.State != GatePass || !slices.Contains(g.Reported, keys[4]) {
		t.Errorf("a stale claim at N+1: %+v", g)
	}
	// A release of 2 by b (not the owner at 2): reported, no fence.
	w2 := newWorld(t)
	c1 = w2.at(w2.claim("b", 1, KindCreate, Hash{}))
	r1 = w2.at(w2.release("b", 1, "a", c1))
	c2 = w2.at(w2.claim("a", 2, KindMove, HashOf(r1)))
	w2.at(w2.release("b", 2, "c", c2))
	if g := w2.gateReadGate(&gateReadFetch{w: w2}, 2, c2, true); g.State != GatePass || !slices.Contains(g.Reported, keys[2]) {
		t.Errorf("a release by a non-owner: %+v", g)
	}
	// A tombstone of 2 by b: reported, no fence; by a: fence.
	w2.at(w2.token("b", Object{Type: TypeTomb, Epoch: 2, Auth: HashOf(c2)}))
	if g := w2.gateReadGate(&gateReadFetch{w: w2}, 2, c2, true); g.State != GatePass || !slices.Contains(g.Reported, keys[3]) {
		t.Errorf("a tombstone by a non-owner: %+v", g)
	}
	w2.at(w2.token("a", Object{Type: TypeTomb, Epoch: 2, Auth: HashOf(c2)}))
	if g := w2.gateReadGate(&gateReadFetch{w: w2}, 2, c2, true); g.State != GateFence || g.Cause != keys[3] {
		t.Errorf("a tombstone by the owner after one by another: %+v", g)
	}
}

// Rounds and read size stay bounded however deep the chain; what the rounds
// could not reach is unknown, never invalid or absent.
func TestJudge_BoundedRounds(t *testing.T) {
	w := newWorld(t)
	owner, other := "a", "b"
	c := w.at(w.claim(owner, 1, KindCreate, Hash{}))
	for e := uint64(1); e < 120; e++ {
		r := w.at(w.release(owner, e, other, c))
		owner, other = other, owner
		c = w.at(w.claim(owner, e+1, KindMove, HashOf(r)))
	}
	k := ProjectKey(TypeClaim, ref, 120)
	f := &gateReadFetch{w: w}
	v := w.gateReadJudge(f, nil, k)
	if f.calls > 16 || f.maxAsk > jobio.LedgerMaxKeys {
		t.Errorf("%d reads, at most %d keys", f.calls, f.maxAsk)
	}
	if s := v[k].State; s != Unknown && s != Valid {
		t.Errorf("a deep chain: %v", s)
	}
}

// Many gates judged at once over one known map and one read: race-clean,
// and each sees the same answer.
func TestJudge_ConcurrentGates(t *testing.T) {
	w := newWorld(t)
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	in := GateInput{Self: "a", Ref: ref, Epoch: 1, Claim: HashOf(c), Mine: true}
	known := gateReadKnown(t, w.enrol["a"], c)
	f := &gateReadFetch{w: w}
	var wg sync.WaitGroup
	res := make([]GateState, 32)
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := Judge(context.Background(), f.fetch, pub(w.root), fleetName, known, GateKeys(in)...)
			if err != nil {
				t.Error(err)
				return
			}
			res[i] = Gate(v, in).State
		}()
	}
	wg.Wait()
	for i, s := range res {
		if s != GatePass {
			t.Errorf("gate %d: %v", i, s)
		}
	}
	if len(known) != 2 {
		t.Errorf("the known map was changed: %d entries", len(known))
	}
}

// A read that answers and also fails is a failed read: nothing it answered
// is taken, every key it asked is unknown.
func TestJudge_AnswerWithErrorIsUnanswered(t *testing.T) {
	w := newWorld(t)
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	in := GateInput{Self: "a", Ref: ref, Epoch: 1, Claim: HashOf(c), Mine: true}
	f := &gateReadFetch{w: w, alsoErr: errors.New("partial")}
	v := w.gateReadJudge(f, gateReadKnown(t, w.enrol["a"], c), GateKeys(in)...)
	for _, k := range GateKeys(in) {
		if v[k].State != Unknown {
			t.Errorf("%s: %v", k, v[k].State)
		}
	}
	if g := Gate(v, in); g.State != GateWait {
		t.Errorf("gate: %+v", g)
	}
}
