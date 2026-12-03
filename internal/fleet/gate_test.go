package fleet

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/jobio"
)

// fetcher reads the world's store as a ledger job does, and notes its reads.
type fetcher struct {
	w     *world
	calls int
	keys  []string
	fail  error  // every read fails with it
	drop  string // a key every answer leaves out
}

func (f *fetcher) fetch(ctx context.Context, keys []string) ([]jobio.LedgerKey, error) {
	f.calls++
	if len(keys) == 0 || len(keys) > jobio.LedgerMaxKeys {
		f.w.t.Errorf("a read of %d keys", len(keys))
	}
	f.keys = append(f.keys, keys...)
	if f.fail != nil {
		return nil, f.fail
	}
	got := ReadKeys(ctx, f.w.f.as(false, false), keys)
	return slices.DeleteFunc(got, func(k jobio.LedgerKey) bool { return k.Key == f.drop }), nil
}

// known is the verdicts a node keeps of objects it read valid.
func (w *world) known(bodies ...[]byte) map[string]Verdict {
	m := map[string]Verdict{}
	for _, b := range bodies {
		o, _, r := decode(b)
		if r != "" {
			w.t.Fatalf("known: %s", r)
		}
		m[o.Key] = Verdict{State: Valid, Obj: o, Hash: HashOf(b)}
	}
	return m
}

func (w *world) judge(f *fetcher, known map[string]Verdict, keys ...string) map[string]Verdict {
	w.t.Helper()
	v, err := Judge(context.Background(), f.fetch, pub(w.root), fleetName, known, keys...)
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

// gate is node n's gate for the project at epoch, holding claim as its own:
// one judgement of the gate's keys, with the node's enrolment known.
func (w *world) gate(n string, epoch uint64, claim []byte) (GateResult, *fetcher) {
	w.t.Helper()
	f := &fetcher{w: w}
	return w.gateBy(f, n, epoch, claim), f
}

func (w *world) gateBy(f *fetcher, n string, epoch uint64, claim []byte) GateResult {
	w.t.Helper()
	in := GateInput{Self: n, Ref: ref, Epoch: epoch, Claim: HashOf(claim), Mine: true}
	return Gate(w.judge(f, w.known(w.enrol[n]), GateKeys(in)...), in)
}

// The gate's order, on verdicts alone: foreign, the stored declaration, a
// valid fencing key, an unknown key, the own claim, pass. Each refusal's
// control is the first row.
func TestGate_Table(t *testing.T) {
	in := GateInput{Self: "a", Ref: ref, Epoch: 2, Claim: Hash{1}, Mine: true}
	k := GateKeys(in)
	if want := []string{"lost/a.lost", "owners/" + ref + "/2.claim", "owners/" + ref + "/2.release", "owners/" + ref + "/2.tomb",
		"owners/" + ref + "/3.claim"}; !slices.Equal(k, want) {
		t.Fatalf("keys %v", k)
	}
	lost, own, rel, tomb, next := k[0], k[1], k[2], k[3], k[4]
	valid := Verdict{State: Valid, Obj: &Object{Signer: "b"}}
	mine := Verdict{State: Valid, Obj: &Object{Signer: "a"}, Hash: Hash{1}}
	bad := Verdict{State: Invalid, Reason: ReasonMalformed}
	unread := Verdict{State: Unknown, Reason: ReasonUnreadable}
	absent := Verdict{State: Absent}
	base := func(over map[string]Verdict) map[string]Verdict {
		m := map[string]Verdict{lost: absent, own: mine, rel: absent, tomb: absent, next: absent}
		for key, v := range over {
			m[key] = v
		}
		return m
	}
	cases := []struct {
		name     string
		v        map[string]Verdict
		with     func(*GateInput)
		want     GateState
		cause    string
		reported []string
	}{
		{name: "its own claim and nothing else", v: base(nil), want: GatePass},
		{name: "a valid declaration", v: base(map[string]Verdict{lost: valid}), want: GateFence, cause: lost},
		{name: "a valid release", v: base(map[string]Verdict{rel: valid}), want: GateFence, cause: rel},
		{name: "a valid tombstone", v: base(map[string]Verdict{tomb: valid}), want: GateFence, cause: tomb},
		{name: "a valid next claim", v: base(map[string]Verdict{next: valid}), want: GateFence, cause: next},
		{name: "the declaration first", v: base(map[string]Verdict{lost: valid, rel: valid, next: valid}), want: GateFence, cause: lost},
		{name: "a valid key fences beside an unread one", v: base(map[string]Verdict{lost: unread, own: unread, tomb: valid}),
			want: GateFence, cause: tomb},
		{name: "declaration unread", v: base(map[string]Verdict{lost: unread}), want: GateWait, cause: lost + ": unreadable"},
		{name: "claim unread", v: base(map[string]Verdict{own: unread}), want: GateWait, cause: own + ": unreadable"},
		{name: "release unread", v: base(map[string]Verdict{rel: unread}), want: GateWait, cause: rel + ": unreadable"},
		{name: "tombstone unread", v: base(map[string]Verdict{tomb: unread}), want: GateWait, cause: tomb + ": unreadable"},
		{name: "next claim unread", v: base(map[string]Verdict{next: unread}), want: GateWait, cause: next + ": unreadable"},
		{name: "nothing read", v: nil, want: GateWait, cause: lost},
		{name: "a key missing from the verdicts", v: map[string]Verdict{lost: absent, own: mine, rel: absent, tomb: absent},
			want: GateWait, cause: next},
		{name: "no claim at the key", v: base(map[string]Verdict{own: absent}), want: GateWait, cause: CauseOwnClaim},
		{name: "a claim that is not valid", v: base(map[string]Verdict{own: bad}), want: GateWait, cause: CauseOwnClaim,
			reported: []string{own}},
		{name: "another node's valid claim", v: base(map[string]Verdict{own: {State: Valid, Obj: &Object{Signer: "b"}, Hash: Hash{1}}}),
			want: GateWait, cause: CauseOwnClaim},
		{name: "another claim of its own", v: base(map[string]Verdict{own: {State: Valid, Obj: &Object{Signer: "a"}, Hash: Hash{2}}}),
			want: GateWait, cause: CauseOwnClaim},
		{name: "another node's valid claim beside an unread key", v: base(map[string]Verdict{lost: unread, next: unread,
			own: {State: Valid, Obj: &Object{Signer: "b"}, Hash: Hash{1}}}), want: GateWait, cause: CauseOwnClaim},
		{name: "no claim at the key beside an unread key", v: base(map[string]Verdict{own: absent, rel: unread}), want: GateWait,
			cause: CauseOwnClaim},
		{name: "a claim that is not valid beside an unread key", v: base(map[string]Verdict{own: bad, tomb: unread}), want: GateWait,
			cause: CauseOwnClaim, reported: []string{own}},
		{name: "its own claim beside an unread key", v: base(map[string]Verdict{tomb: unread, next: unread}), want: GateWait,
			cause: tomb + ": unreadable"},
		{name: "garbage at every other key", v: base(map[string]Verdict{lost: bad, rel: bad, tomb: bad, next: bad}), want: GatePass,
			reported: []string{lost, rel, tomb, next}},
		{name: "garbage is reported beside a fence", v: base(map[string]Verdict{rel: bad, tomb: valid}), want: GateFence, cause: tomb,
			reported: []string{rel}},
		{name: "the stored declaration", v: base(nil), with: func(in *GateInput) { in.Lost = true }, want: GateFence, cause: lost},
		{name: "no claim of its own key", v: base(nil), with: func(in *GateInput) { in.Mine = false }, want: GateForeign, cause: own},
		{name: "foreign before the stored declaration", v: base(map[string]Verdict{rel: valid}),
			with: func(in *GateInput) { in.Mine, in.Lost = false, true }, want: GateForeign, cause: own},
	}
	for _, c := range cases {
		in := in
		if c.with != nil {
			c.with(&in)
		}
		got := Gate(c.v, in)
		if got.State != c.want || got.Cause != c.cause || !slices.Equal(got.Reported, c.reported) {
			t.Errorf("%s: %+v, want state %d cause %q reported %v", c.name, got, c.want, c.cause, c.reported)
		}
	}
}

// A node whose loss declaration is in the ledger passes no gate; the same
// ledger without the declaration passes.
func TestGate_OwnDeclaration(t *testing.T) {
	w := newWorld(t)
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	if g, f := w.gate("a", 1, c); g.State != GatePass || f.calls != 1 {
		t.Fatalf("without the declaration: %+v after %d reads", g, f.calls)
	}
	// Another node's declaration is not this node's.
	w.at(w.lost("b"))
	if g, _ := w.gate("a", 1, c); g.State != GatePass {
		t.Fatalf("another node's declaration: %+v", g)
	}
	w.at(w.lost("a"))
	if g, _ := w.gate("a", 1, c); g.State != GateFence || g.Cause != LostKey("a") {
		t.Fatalf("with the declaration: %+v", g)
	}
	// The same for a node that has not kept its enrolment yet: one more read.
	in := GateInput{Self: "a", Ref: ref, Epoch: 1, Claim: HashOf(c), Mine: true}
	if g := Gate(w.judge(&fetcher{w: w}, nil, GateKeys(in)...), in); g.State != GateFence || g.Cause != LostKey("a") {
		t.Fatalf("nothing known: %+v", g)
	}
}

// The declaration a node stored fences without any read; a node that stored
// none and read nothing waits.
func TestGate_StoredDeclarationNeedsNoRead(t *testing.T) {
	in := GateInput{Self: "a", Ref: ref, Epoch: 1, Claim: Hash{1}, Mine: true, Lost: true}
	if g := Gate(nil, in); g.State != GateFence || g.Cause != LostKey("a") {
		t.Fatalf("stored: %+v", g)
	}
	in.Lost = false
	if g := Gate(nil, in); g.State != GateWait {
		t.Fatalf("not stored, nothing read: %+v", g)
	}
}

// A project whose stored claim is missing or another key's is foreign,
// whatever the ledger says; with its own key's claim it is judged.
func TestGate_Foreign(t *testing.T) {
	w := newWorld(t)
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	in := GateInput{Self: "a", Ref: ref, Epoch: 1, Claim: HashOf(c)}
	v := w.judge(&fetcher{w: w}, w.known(w.enrol["a"]), GateKeys(in)...)
	if g := Gate(v, in); g.State != GateForeign || g.Cause != ProjectKey(TypeClaim, ref, 1) {
		t.Fatalf("not its own: %+v", g)
	}
	if g := Gate(nil, in); g.State != GateForeign {
		t.Fatalf("not its own, nothing read: %+v", g)
	}
	in.Mine = true
	if g := Gate(v, in); g.State != GatePass {
		t.Fatalf("its own: %+v", g)
	}
}

// Bytes that are no valid object, as the oldest version of each of the four
// fencing keys, are reported and fence nothing. Where the oldest version is
// the object (release, claim) a valid one put after them changes nothing;
// where any valid version counts (declaration, tombstone) it fences.
func TestGate_GarbageDoesNotFence(t *testing.T) {
	for i, name := range []string{"declaration", "release", "tombstone", "next claim"} {
		w := newWorld(t)
		c := w.at(w.claim("a", 1, KindCreate, Hash{}))
		in := GateInput{Self: "a", Ref: ref, Epoch: 1}
		k := GateKeys(in)[[]int{0, 2, 3, 4}[i]]
		w.f.raw(k, []byte("not an object"))
		g, _ := w.gate("a", 1, c)
		if g.State != GatePass || !slices.Equal(g.Reported, []string{k}) {
			t.Errorf("garbage as the %s: %+v", name, g)
		}
		var after []byte
		switch name {
		case "declaration":
			after = w.lost("a")
		case "release":
			after = w.release("a", 1, "b", c)
		case "tombstone":
			after = w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c)})
		case "next claim":
			// Its release too, so that only the squatted key keeps it from being valid.
			rel := w.at(w.release("a", 1, "b", c))
			after = w.claim("b", 2, KindMove, HashOf(rel))
		}
		w.at(after)
		g, _ = w.gate("a", 1, c)
		switch name {
		case "declaration", "tombstone":
			if g.State != GateFence || g.Cause != k {
				t.Errorf("a valid %s after garbage: %+v", name, g)
			}
		case "release":
			if g.State != GatePass || !slices.Equal(g.Reported, []string{k}) {
				t.Errorf("a release after garbage: %+v", g)
			}
		case "next claim":
			if g.State != GateFence || g.Cause != ProjectKey(TypeRelease, ref, 1) || !slices.Equal(g.Reported, []string{k}) {
				t.Errorf("a claim after garbage, beside its valid release: %+v", g)
			}
		}
	}
}

// A valid release, tombstone or next claim fences; each absent passes.
func TestGate_ValidObjectFences(t *testing.T) {
	w := newWorld(t)
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	if g, _ := w.gate("a", 1, c); g.State != GatePass || len(g.Reported) != 0 {
		t.Fatalf("control: %+v", g)
	}
	tomb := w.at(w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c)}))
	if g, _ := w.gate("a", 1, c); g.State != GateFence || g.Cause != ProjectKey(TypeTomb, ref, 1) {
		t.Fatalf("tombstone %x: %+v", HashOf(tomb), g)
	}

	w = newWorld(t)
	c = w.at(w.claim("a", 1, KindCreate, Hash{}))
	rel := w.at(w.release("a", 1, "b", c))
	if g, _ := w.gate("a", 1, c); g.State != GateFence || g.Cause != ProjectKey(TypeRelease, ref, 1) {
		t.Fatalf("release: %+v", g)
	}
	// The target's claim of the next epoch: the target passes at its epoch,
	// the source stays fenced; two reads at most (the target's enrolment).
	c2 := w.at(w.claim("b", 2, KindMove, HashOf(rel)))
	g, f := w.gate("a", 1, c)
	if g.State != GateFence || f.calls > 2 {
		t.Fatalf("release and next claim: %+v after %d reads", g, f.calls)
	}
	if v := w.judge(&fetcher{w: w}, w.known(w.enrol["a"]), ProjectKey(TypeClaim, ref, 2)); v[ProjectKey(TypeClaim, ref, 2)].State != Valid {
		t.Fatalf("the next claim: %+v", v)
	}
	if g, _ := w.gate("b", 2, c2); g.State != GatePass {
		t.Fatalf("the target at its epoch: %+v", g)
	}
}

// A read the ledger does not answer waits and never fences, whatever the
// ledger holds; the same ledger, answering, fences.
func TestGate_UnansweredReadWaits(t *testing.T) {
	w := newWorld(t)
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	w.at(w.release("a", 1, "b", c))
	w.at(w.lost("a"))
	f := &fetcher{w: w, fail: errors.New("the store did not answer")}
	if g := w.gateBy(f, "a", 1, c); g.State != GateWait || g.Cause == CauseOwnClaim || !strings.HasPrefix(g.Cause, LostKey("a")) || f.calls != 1 {
		t.Fatalf("unanswered: %+v after %d reads", g, f.calls)
	}
	// One key the answer leaves out: the others are judged, the gate waits on it.
	for _, k := range GateKeys(GateInput{Self: "a", Ref: ref, Epoch: 1})[2:] {
		wb := newWorld(t)
		cb := wb.at(wb.claim("a", 1, KindCreate, Hash{}))
		if g := wb.gateBy(&fetcher{w: wb, drop: k}, "a", 1, cb); g.State != GateWait || !strings.HasPrefix(g.Cause, k) {
			t.Errorf("%s left out: %+v", k, g)
		}
	}
	if g, _ := w.gate("a", 1, c); g.State != GateFence {
		t.Fatalf("answered: %+v", g)
	}
}

// Another node's valid claim at the project's key: the node that holds a
// claim of its own for that key waits; were its own the object, it passes.
func TestGate_ClaimOfAnotherNodeWaits(t *testing.T) {
	w := newWorld(t)
	theirs := w.at(w.claim("b", 1, KindCreate, Hash{}))
	mine := w.at(w.claim("a", 1, KindCreate, Hash{})) // a later version: never the object
	if g, _ := w.gate("a", 1, mine); g.State != GateWait || g.Cause != CauseOwnClaim || len(g.Reported) != 0 {
		t.Fatalf("another's claim: %+v", g)
	}
	// Known from an earlier read does not stand against what the ledger holds.
	in := GateInput{Self: "a", Ref: ref, Epoch: 1, Claim: HashOf(mine), Mine: true}
	if g := Gate(w.judge(&fetcher{w: w}, w.known(w.enrol["a"], mine), GateKeys(in)...), in); g.State != GateWait || g.Cause != CauseOwnClaim {
		t.Fatalf("another's claim, its own known: %+v", g)
	}
	if g, _ := w.gate("b", 1, theirs); g.State != GatePass {
		t.Fatalf("the owner: %+v", g)
	}
}
