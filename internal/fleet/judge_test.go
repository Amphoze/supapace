package fleet

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/Amphoze/supapace/internal/jobio"
)

// chain publishes the project created by a and moved between a and b up to
// epoch n, and returns the claim at n (a's when n is odd).
func (w *world) chain(n uint64) []byte {
	owner, other := "a", "b"
	c := w.at(w.claim(owner, 1, KindCreate, Hash{}))
	for e := uint64(1); e < n; e++ {
		r := w.at(w.release(owner, e, other, c))
		owner, other = other, owner
		c = w.at(w.claim(owner, e+1, KindMove, HashOf(r)))
	}
	return c
}

// With the node's enrolment and its claim known, the gate's keys cost one
// read at any epoch and no key of an earlier epoch is read; without them the
// chain is walked down, to the same verdict.
func TestJudge_KnownStopsTheChain(t *testing.T) {
	w := newWorld(t)
	c3 := w.chain(3)
	in := GateInput{Self: "a", Ref: ref, Epoch: 3, Claim: HashOf(c3), Mine: true}
	keys := GateKeys(in)
	f := &fetcher{w: w}
	v := w.judge(f, w.known(w.enrol["a"], c3), keys...)
	if f.calls != 1 || !slices.Equal(slices.Sorted(slices.Values(f.keys)), slices.Sorted(slices.Values(keys))) {
		t.Fatalf("known: %d reads of %v", f.calls, f.keys)
	}
	if got := v[keys[1]]; got.State != Valid || got.Hash != HashOf(c3) || got.Obj.Signer != "a" || got.Versions != 1 {
		t.Fatalf("known: the claim is %+v", got)
	}
	if g := Gate(v, in); g.State != GatePass {
		t.Fatalf("known: %+v", g)
	}
	// Control: nothing known.
	f = &fetcher{w: w}
	v = w.judge(f, nil, keys...)
	if f.calls < 2 || !slices.Contains(f.keys, ProjectKey(TypeClaim, ref, 1)) || !slices.Contains(f.keys, EnrolKey("a")) {
		t.Fatalf("nothing known: %d reads of %v", f.calls, f.keys)
	}
	if got := v[keys[1]]; got.State != Valid || got.Hash != HashOf(c3) {
		t.Fatalf("nothing known: the claim is %+v", got)
	}

	// A release of the node's own at its epoch is judged against the known
	// claim in the same read; the target's claim costs one more (its enrolment).
	rel := w.at(w.release("a", 3, "b", c3))
	f = &fetcher{w: w}
	if g := Gate(w.judge(f, w.known(w.enrol["a"], c3), keys...), in); g.State != GateFence || g.Cause != keys[2] || f.calls != 1 {
		t.Fatalf("a release: %+v after %d reads", g, f.calls)
	}
	w.at(w.claim("b", 4, KindMove, HashOf(rel)))
	f = &fetcher{w: w}
	v = w.judge(f, w.known(w.enrol["a"], c3), keys...)
	if v[keys[4]].State != Valid || f.calls != 2 || slices.Contains(f.keys, ProjectKey(TypeClaim, ref, 2)) {
		t.Fatalf("the next claim: %v after %d reads of %v", v[keys[4]].State, f.calls, f.keys)
	}

	// A known verdict answers for a key asked by name only while the ledger
	// holds those bytes there: no object there is absent, another object is
	// judged as the ledger has it.
	wb := newWorld(t)
	theirs := wb.at(wb.claim("b", 1, KindCreate, Hash{}))
	mine := wb.claim("a", 1, KindCreate, Hash{})
	k1 := ProjectKey(TypeClaim, ref, 1)
	if got := wb.judge(&fetcher{w: wb}, wb.known(wb.enrol["a"], mine), k1)[k1]; got.State != Valid || got.Hash != HashOf(theirs) || got.Obj.Signer != "b" {
		t.Errorf("another object at a known key: %+v", got)
	}
	wc := newWorld(t)
	if got := wc.judge(&fetcher{w: wc}, wc.known(wc.enrol["a"], mine), k1)[k1]; got.State != Absent {
		t.Errorf("no object at a known key: %+v", got)
	}
	// What is known is not believed without an object: a verdict that is not
	// a valid one is no answer.
	if got := wc.judge(&fetcher{w: wc}, map[string]Verdict{EnrolKey("d"): {State: Invalid}}, EnrolKey("d"))[EnrolKey("d")]; got.State != Absent {
		t.Errorf("a known verdict that is not valid: %+v", got)
	}
}

// A key no read answered is unknown, never absent: left out of the answer, a
// failed read, a chain deeper than the reads one judgement makes.
func TestJudge_MissingKeyIsUnknown(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	w.at(w.release("a", 1, "b", c))
	kc, kr, kt := ProjectKey(TypeClaim, ref, 1), ProjectKey(TypeRelease, ref, 1), ProjectKey(TypeTomb, ref, 1)

	// Control: every key answered.
	v := w.judge(&fetcher{w: w}, nil, kc, kr, kt)
	if v[kc].State != Valid || v[kr].State != Valid || v[kt].State != Absent {
		t.Fatalf("control: %v %v %v", v[kc].State, v[kr].State, v[kt].State)
	}
	// The tombstone's key left out of the answer: unknown, and asked for once.
	f := &fetcher{w: w, drop: kt}
	v = w.judge(f, nil, kc, kr, kt)
	if v[kt].State != Unknown || v[kc].State != Valid || v[kr].State != Valid {
		t.Errorf("a key left out: %v %v %v", v[kc].State, v[kr].State, v[kt].State)
	}
	if n := len(f.keys) - len(slices.Compact(slices.Sorted(slices.Values(f.keys)))); n != 0 {
		t.Errorf("%d keys asked for twice: %v", n, f.keys)
	}
	// A dependency left out: what depends on it is unknown, not invalid.
	v = w.judge(&fetcher{w: w, drop: EnrolKey("a")}, nil, kc, kr, kt)
	if v[kc].State != Unknown || v[kr].State != Unknown || v[kt].State != Absent {
		t.Errorf("a dependency left out: %v %v %v", v[kc].State, v[kr].State, v[kt].State)
	}
	// A failed read: every key unknown, no error, nothing read after it.
	f = &fetcher{w: w, fail: errors.New("the store did not answer")}
	v, err := Judge(ctx, f.fetch, pub(w.root), fleetName, nil, kc, kr, kt)
	if err != nil || f.calls != 1 || len(v) != 3 {
		t.Fatalf("a failed read: %v, %d reads, %d verdicts", err, f.calls, len(v))
	}
	for k, got := range v {
		if got.State != Unknown || got.Reason != ReasonUnreadable {
			t.Errorf("a failed read: %s is %v %s", k, got.State, got.Reason)
		}
	}

	// A chain deeper than a judgement's reads reach: unknown after judgeRounds
	// reads. The same key with the claim under it known: valid. A chain the
	// reads do reach: valid with nothing known.
	deep := newWorld(t)
	top := deep.chain(80)
	k80 := ProjectKey(TypeClaim, ref, 80)
	f = &fetcher{w: deep}
	if got := deep.judge(f, nil, k80)[k80]; got.State != Unknown || f.calls != judgeRounds {
		t.Errorf("a deep chain: %v after %d reads", got.State, f.calls)
	}
	f = &fetcher{w: deep}
	c79 := deep.f.keys[ProjectKey(TypeClaim, ref, 79)][0].body
	if got := deep.judge(f, deep.known(deep.enrol["a"], deep.enrol["b"], c79), k80)[k80]; got.State != Valid || got.Hash != HashOf(top) || f.calls > 3 {
		t.Errorf("a deep chain, the claim under it known: %v after %d reads", got.State, f.calls)
	}
	k30 := ProjectKey(TypeClaim, ref, 30)
	f = &fetcher{w: deep}
	if got := deep.judge(f, nil, k30)[k30]; got.State != Valid || f.calls > judgeRounds {
		t.Errorf("a chain of 30 epochs: %v after %d reads", got.State, f.calls)
	}

	// More keys than one read takes: several reads, each within the bound
	// (the fetcher checks it), every key answered.
	var many []string
	for i := range jobio.LedgerMaxKeys + 4 {
		many = append(many, ProjectKey(TypeClaim, fmt.Sprintf("%020d", i), 1))
	}
	f = &fetcher{w: w}
	v = w.judge(f, nil, many...)
	if f.calls != 2 || len(v) != len(many) {
		t.Fatalf("%d keys: %d reads, %d verdicts", len(many), f.calls, len(v))
	}
	for k, got := range v {
		if got.State != Absent {
			t.Errorf("%s: %v", k, got.State)
		}
	}

	// A context that is done is an error, and no read is made.
	done, cancel := context.WithCancel(ctx)
	cancel()
	f = &fetcher{w: w}
	if _, err := Judge(done, f.fetch, pub(w.root), fleetName, nil, kc); !errors.Is(err, context.Canceled) || f.calls != 0 {
		t.Errorf("a done context: %v after %d reads", err, f.calls)
	}
	if _, err := Judge(ctx, nil, pub(w.root), fleetName, nil, kc); err == nil {
		t.Error("no read to judge by: no error")
	}
}
