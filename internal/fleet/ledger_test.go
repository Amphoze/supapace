package fleet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/repl"
	"github.com/Amphoze/supapace/internal/s3x"
)

func deleteMarker(k string) repl.RawRequest {
	return repl.RawRequest{Method: http.MethodDelete, Key: k}
}

// Creates of one key from many goroutines: exactly one wins, every loser
// learns it lost and reads the winner. With a store that answers 2xx to every
// conditional create (both accepted), the oldest version still decides.
func TestCreate_RaceOneWinner(t *testing.T) {
	for _, accepting := range []bool{false, true} {
		w := newWorld(t)
		w.f.ignoreCondition = accepting
		w.at(w.claim("a", 1, KindCreate, Hash{}))
		k := ProjectKey(TypeRelease, ref, 1)
		const n = 16
		outs := make([]Outcome, n)
		vs := make([]Verdict, n)
		bodies := make([][]byte, n)
		// Releases by the owner, each naming another target: n bodies, all valid.
		for i := range bodies {
			bodies[i] = w.token("a", Object{Type: TypeRelease, Epoch: 1, Target: fmt.Sprintf("n%d", i),
				Auth: HashOf(w.claim("a", 1, KindCreate, Hash{})), LSN: "0/1"})
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				outs[i], vs[i] = w.l.Create(context.Background(), k, bodies[i])
			}()
		}
		close(start)
		wg.Wait()
		won := -1
		for i, o := range outs {
			switch o {
			case Won:
				if won >= 0 {
					t.Fatalf("accepting %v: two winners, %d and %d", accepting, won, i)
				}
				won = i
			case Lost:
			default:
				t.Fatalf("accepting %v: create %d undecided", accepting, i)
			}
		}
		if won < 0 {
			t.Fatalf("accepting %v: no winner", accepting)
		}
		for i, v := range vs {
			if v.State != Valid || v.Hash != HashOf(bodies[won]) {
				t.Errorf("accepting %v: create %d reads %v %s, not the winner", accepting, i, v.State, v.Reason)
			}
		}
		want := map[bool]int{false: 1, true: n}[accepting]
		if got := w.read(k); got.Hash != HashOf(bodies[won]) || got.Versions != want {
			t.Errorf("accepting %v: a later read finds another object or %d versions", accepting, got.Versions)
		}
	}
}

// The loser of a 412 reads the winner, here an object that is not valid: it
// learns it lost, and that the key's object is invalid (neither its own nor absent).
func TestCreate_LosesToGarbage(t *testing.T) {
	w := newWorld(t)
	k := ProjectKey(TypeClaim, ref, 1)
	w.f.raw(k, []byte("squat"))
	out, v := w.l.Create(context.Background(), k, w.claim("a", 1, KindCreate, Hash{}))
	if out != Lost || v.State != Invalid || v.Reason != ReasonMalformed {
		t.Errorf("%v %v %s", out, v.State, v.Reason)
	}
	// Control: on an empty key the same create wins and is valid.
	w2 := newWorld(t)
	if out, v := w2.l.Create(context.Background(), k, w2.claim("a", 1, KindCreate, Hash{})); out != Won || v.State != Valid {
		t.Errorf("control: %v %v %s", out, v.State, v.Reason)
	}
}

// A store that fails or does not answer never makes a key absent, and never
// decides a create.
func TestRead_FailureIsUnknownNeverAbsent(t *testing.T) {
	timeout := func(ctx context.Context, _, _ string) error { <-ctx.Done(); return ctx.Err() }
	fails := map[string]func(context.Context, string, string) error{
		"500 on the listing": func(_ context.Context, op, _ string) error {
			if op == "list" {
				return errors.New("s3x: GET \"\": HTTP 500 InternalError")
			}
			return nil
		},
		"500 on the get": func(_ context.Context, op, _ string) error {
			if op == "get" {
				return errors.New("s3x: GET: HTTP 500 InternalError")
			}
			return nil
		},
		"no answer": timeout,
	}
	for name, fail := range fails {
		for _, present := range []bool{false, true} {
			w := newWorld(t)
			k := ProjectKey(TypeClaim, ref, 1)
			if present {
				w.at(w.claim("a", 1, KindCreate, Hash{}))
			}
			w.f.fail = fail
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			v := w.l.readRule(ctx, k, Oldest)
			if v.State != Unknown && !(name == "500 on the get" && !present && v.State == Absent) {
				t.Errorf("%s, present %v: %v %s", name, present, v.State, v.Reason)
			}
			out, cv := w.l.Create(ctx, k, w.claim("b", 1, KindCreate, Hash{}))
			if out != Undecided || cv.State != Unknown {
				t.Errorf("%s, present %v: create %v %v", name, present, out, cv.State)
			}
			cancel()
		}
	}
	// The listing answers another version than asked for: unknown.
	w := newWorld(t)
	w.at(w.claim("a", 1, KindCreate, Hash{}))
	w.f.other = "v9999"
	if v := w.read(ProjectKey(TypeClaim, ref, 1)); v.State != Unknown {
		t.Errorf("a get answering another version: %v", v.State)
	}
}

// Absent is a listing that answered with no object; a delete marker is not one.
func TestRead_Absent(t *testing.T) {
	w := newWorld(t)
	k := ProjectKey(TypeClaim, ref, 1)
	if v := w.read(k); v.State != Absent {
		t.Fatalf("empty: %v", v.State)
	}
	// A key that only shares the prefix is not the key.
	w.f.raw(k+"x", w.claim("a", 1, KindCreate, Hash{}))
	w.f.as(true, true).Send(context.Background(), deleteMarker(k))
	if v := w.read(k); v.State != Absent {
		t.Errorf("a marker and a longer key: %v", v.State)
	}
}

// The oldest version is the object: garbage first makes the key invalid
// whatever follows; a valid first version stays the object under garbage
// put after it. More than one version is reported.
func TestRead_OldestVersionIsTheObject(t *testing.T) {
	w := newWorld(t)
	k := ProjectKey(TypeClaim, ref, 1)
	good := w.claim("a", 1, KindCreate, Hash{})
	w.f.raw(k, []byte("garbage"))
	w.f.raw(k, good)
	if v := w.read(k); v.State != Invalid || v.Reason != ReasonMalformed || v.Versions != 2 {
		t.Errorf("garbage oldest: %v %s %d", v.State, v.Reason, v.Versions)
	}
	w2 := newWorld(t)
	w2.f.raw(k, w2.claim("a", 1, KindCreate, Hash{}))
	w2.f.raw(k, []byte("garbage"))
	if v := w2.read(k); v.State != Valid || v.Versions != 2 {
		t.Errorf("valid oldest: %v %s %d", v.State, v.Reason, v.Versions)
	}
}

// For a declaration and a tombstone any valid version counts: garbage put
// first does not hide one. For a claim the oldest stays the object.
func TestRead_AnyValidForTerminalKinds(t *testing.T) {
	cases := []struct {
		name string
		mk   func(w *world) []byte
	}{
		{"declaration", func(w *world) []byte { return w.lost("a") }},
		{"tombstone", func(w *world) []byte {
			return w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(w.at(w.claim("a", 1, KindCreate, Hash{})))})
		}},
		{"claim", func(w *world) []byte { return w.claim("a", 1, KindCreate, Hash{}) }},
	}
	for _, c := range cases {
		w := newWorld(t)
		b := c.mk(w)
		o, _, _ := decode(b)
		w.f.raw(o.Key, []byte("squat"))
		w.f.raw(o.Key, b)
		any, oldest := w.l.readRule(context.Background(), o.Key, AnyValid), w.l.readRule(context.Background(), o.Key, Oldest)
		if any.State != Valid || any.Hash != HashOf(b) || any.Versions != 2 || oldest.State != Invalid {
			t.Errorf("%s: any valid %v, oldest %v", c.name, any.State, oldest.State)
		}
		if want := map[bool]Rule{true: Oldest, false: AnyValid}[c.name == "claim"]; RuleOf(o.Key) != want {
			t.Errorf("%s: the key's rule is %v", c.name, RuleOf(o.Key))
		}
	}
	// A claim after a tombstone hidden behind garbage is still refused: the
	// rule reads the tombstone under its own kind's rule.
	w := newWorld(t)
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	tk := ProjectKey(TypeTomb, ref, 1)
	w.f.raw(tk, []byte("squat"))
	w.f.raw(tk, w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c)}))
	lost := w.at(w.lost("a"))
	if v := Check(pub(w.root), fleetName, ProjectKey(TypeClaim, ref, 2), w.claim("b", 2, KindAdopt, HashOf(lost)), w.read); v.Reason != ReasonTombstoned {
		t.Errorf("an adoption after a tombstone behind garbage: %v %s", v.State, v.Reason)
	}
	// Any valid, none valid, one version unreadable: unknown, not invalid.
	w = newWorld(t)
	k := LostKey("a")
	w.f.raw(k, []byte("squat"))
	w.f.raw(k, w.lost("a"))
	w.f.fail = func(_ context.Context, op, key string) error {
		if op == "get" && key == k {
			return errors.New("HTTP 503")
		}
		return nil
	}
	if v := w.l.readRule(context.Background(), k, AnyValid); v.State != Unknown {
		t.Errorf("unreadable versions: %v", v.State)
	}
}

// More versions than a read pages through: unknown. Control: one page fewer
// is read.
func TestRead_TooManyVersionsIsUnknown(t *testing.T) {
	w := newWorld(t)
	w.f.pageSize = 2
	k := ProjectKey(TypeClaim, ref, 1)
	w.f.raw(k, w.claim("a", 1, KindCreate, Hash{}))
	for range 2*maxPages - 1 {
		w.f.raw(k, []byte("flood"))
	}
	if v := w.read(k); v.State != Valid || v.Versions != 2*maxPages {
		t.Fatalf("control, %d versions: %v %s", 2*maxPages, v.State, v.Reason)
	}
	w.f.raw(k, []byte("flood"))
	if v := w.read(k); v.State != Unknown || v.Reason != ReasonTooManyVersion {
		t.Errorf("%d versions: %v %s", 2*maxPages+1, v.State, v.Reason)
	}
	if out, _ := w.l.Create(context.Background(), k, []byte("x")); out != Undecided {
		t.Errorf("create on a flooded key: %v", out)
	}
}

// Keys that only share the key's prefix are not its versions: any number of
// them leaves the key readable, and absent when it holds nothing itself.
func TestRead_LongerKeysAreNotVersions(t *testing.T) {
	w := newWorld(t)
	w.f.pageSize = 2
	k := ProjectKey(TypeClaim, ref, 1)
	for i := range 2*maxPages + 1 {
		w.f.raw(fmt.Sprintf("%s-%03d", k, i), []byte("flood"))
	}
	if v := w.read(k); v.State != Absent {
		t.Errorf("only longer keys: %v %s", v.State, v.Reason)
	}
	w.f.raw(k, w.claim("a", 1, KindCreate, Hash{}))
	if v := w.read(k); v.State != Valid || v.Versions != 1 {
		t.Errorf("one version before many longer keys: %v %s, %d versions", v.State, v.Reason, v.Versions)
	}
	// Control: as many versions of the key itself are too many.
	for range 2 * maxPages {
		w.f.raw(k, []byte("flood"))
	}
	if v := w.read(k); v.State != Unknown || v.Reason != ReasonTooManyVersion {
		t.Errorf("control: %v %s", v.State, v.Reason)
	}
}

// backwards lists every page in reverse: a store whose listing is not in order.
type backwards struct{ fakeCred }

func (b backwards) ListVersions(ctx context.Context, prefix, km, vm string) ([]s3x.Object, string, string, error) {
	page, nk, nv, err := b.fakeCred.ListVersions(ctx, prefix, km, vm)
	slices.Reverse(page)
	return page, nk, nv, err
}

// A listing that names the key after a longer one is out of order: unknown,
// never absent and never a verdict on part of the key's versions.
func TestRead_ListingOutOfOrderIsUnknown(t *testing.T) {
	w := newWorld(t)
	k := ProjectKey(TypeClaim, ref, 1)
	w.f.raw(k, w.claim("a", 1, KindCreate, Hash{}))
	w.f.raw(k+"-x", []byte("beside"))
	if v := w.read(k); v.State != Valid {
		t.Fatalf("control: %v %s", v.State, v.Reason)
	}
	l := NewLedger(backwards{w.f.as(true, false)}, pub(w.root), fleetName)
	if v := l.readRule(context.Background(), k, Oldest); v.State != Unknown || v.Reason != ReasonUnreadable {
		t.Errorf("%v %s", v.State, v.Reason)
	}
}

// Any valid, the oldest version judged invalid and a later one unreadable:
// unknown, since the one not read may be the valid one.
func TestRead_AnyValidWithAVersionUnread(t *testing.T) {
	w := newWorld(t)
	k := LostKey("a")
	w.f.raw(k, bytes.Repeat([]byte("x"), MaxObject+1)) // judged by its listed size, never fetched
	w.f.raw(k, w.lost("a"))
	if v := w.l.readRule(context.Background(), k, AnyValid); v.State != Valid {
		t.Fatalf("control: %v %s", v.State, v.Reason)
	}
	w.f.fail = func(_ context.Context, op, key string) error {
		if op == "get" && key == k {
			return errors.New("HTTP 503")
		}
		return nil
	}
	if v := w.l.readRule(context.Background(), k, AnyValid); v.State != Unknown || v.Versions != 2 {
		t.Errorf("%v %s, %d versions", v.State, v.Reason, v.Versions)
	}
}

// An any-valid read judges at most maxAnyValid versions: a valid one among
// the oldest is found; one past them leaves the key unknown, never invalid.
func TestRead_AnyValidIsBounded(t *testing.T) {
	for _, at := range []int{maxAnyValid - 1, maxAnyValid} {
		w := newWorld(t)
		k := LostKey("a")
		for range at {
			w.f.raw(k, []byte("squat"))
		}
		w.f.raw(k, w.lost("a"))
		v := w.read(k)
		want := map[bool]State{true: Valid, false: Unknown}[at < maxAnyValid]
		if v.State != want {
			t.Errorf("a declaration after %d squatters: %v %s, want %v", at, v.State, v.Reason, want)
		}
	}
}

// The publication rule: nothing is published for a node declared lost (its
// enrolment, its claim, a release naming it), nor while its declaration
// cannot be read. Control: the same objects are published without one.
func TestPublish_NothingForALostNode(t *testing.T) {
	ctx := context.Background()
	for _, lost := range []string{"", "b", "unreadable"} {
		w := newWorld(t)
		c := w.at(w.claim("a", 1, KindCreate, Hash{}))
		switch lost {
		case "b":
			w.at(w.lost("b"))
		case "unreadable":
			w.f.fail = func(_ context.Context, _, key string) error {
				if key == LostKey("b") {
					return errors.New("HTTP 503")
				}
				return nil
			}
		}
		// A project of its own for the claim, its release already there: the
		// claim is valid, so only the declaration can refuse it.
		other := "bbbbbbbbbb0123456789"
		c2 := w.at(w.token("a", Object{Type: TypeClaim, Ref: other, Epoch: 1, Kind: KindCreate}))
		rel2 := w.at(w.token("a", Object{Type: TypeRelease, Ref: other, Epoch: 1, Target: "b", Auth: HashOf(c2), LSN: "0/1"}))
		for _, p := range []struct {
			name string
			b    []byte
		}{
			{"a claim by b", w.token("b", Object{Type: TypeClaim, Ref: other, Epoch: 2, Kind: KindMove, Auth: HashOf(rel2)})},
			{"a release naming b", w.release("a", 1, "b", c)},
			{"b's enrolment", w.sign(w.root, enrolOf("b", pub(w.nodes["b"])))},
		} {
			name, b := p.name, p.b
			out, _, err := w.l.Publish(ctx, b)
			if lost == "" && (err != nil || out == Undecided) {
				t.Errorf("control, %s: %v %v", name, out, err)
			}
			if lost != "" && !errors.Is(err, ErrNotPublished) {
				t.Errorf("b %s, %s: published (%v %v)", lost, name, out, err)
			}
		}
	}
	w := newWorld(t)
	if _, _, err := w.l.Publish(ctx, []byte("garbage")); !errors.Is(err, ErrNotPublished) {
		t.Errorf("garbage: %v", err)
	}
}

// Publish writes only what the rule judges valid: an object that is not
// would hold its key. Control: the same object, valid, is published.
func TestPublish_OnlyAValidObject(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	k := ProjectKey(TypeClaim, ref, 1)
	forged := w.sign(w.nodes["b"], Object{Type: TypeClaim, Fleet: fleetName, Ref: ref, Epoch: 1, Kind: KindCreate,
		Signer: "a", SignerEnrol: HashOf(w.enrol["a"])})
	if _, v, err := w.l.Publish(ctx, forged); !errors.Is(err, ErrNotPublished) || v.Reason != ReasonWrongSigner {
		t.Errorf("a claim signed by another node: %v %s", err, v.Reason)
	}
	if v := w.read(k); v.State != Absent {
		t.Fatalf("the key after a refused publication: %v", v.State)
	}
	w.f.fail = func(_ context.Context, _, key string) error {
		if key == EnrolKey("a") {
			return errors.New("HTTP 503")
		}
		return nil
	}
	if _, v, err := w.l.Publish(ctx, w.claim("a", 1, KindCreate, Hash{})); !errors.Is(err, ErrNotPublished) || v.State != Unknown {
		t.Errorf("a claim that cannot be judged: %v %v", err, v.State)
	}
	w.f.fail = nil
	if v := w.read(k); v.State != Absent {
		t.Fatalf("the key after a publication that could not be judged: %v", v.State)
	}
	if out, v, err := w.l.Publish(ctx, w.claim("a", 1, KindCreate, Hash{})); err != nil || out != Won || v.State != Valid {
		t.Errorf("control: %v %v %v", out, v.State, err)
	}
}

// What a node made before it was declared lost is still published: the claim
// of a project it created and the tombstone of one it deleted, so that a
// deleted project is not adopted. A tombstone under a later claim is not: it
// would undo that claim.
func TestPublish_WhatALostNodeMadeBefore(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	c := w.claim("a", 1, KindCreate, Hash{})
	tomb := w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c)})
	lost := w.at(w.lost("a"))
	if out, v, err := w.l.Publish(ctx, c); err != nil || out != Won || v.State != Valid {
		t.Fatalf("the create claim of a node declared lost: %v %v %v", out, v.State, err)
	}
	if out, v, err := w.l.Publish(ctx, tomb); err != nil || out != Won || v.State != Valid {
		t.Fatalf("the tombstone of a node declared lost: %v %v %v", out, v.State, err)
	}
	adopt := w.claim("b", 2, KindAdopt, HashOf(lost))
	if _, v, err := w.l.Publish(ctx, adopt); !errors.Is(err, ErrNotPublished) || v.Reason != ReasonTombstoned {
		t.Errorf("an adoption of the deleted project: %v %s", err, v.Reason)
	}

	// The other order: adopted first, then the lost node's tombstone arrives.
	w = newWorld(t)
	c = w.at(w.claim("a", 1, KindCreate, Hash{}))
	tomb = w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c)})
	k2 := ProjectKey(TypeClaim, ref, 2)
	if _, _, err := w.l.Publish(ctx, w.claim("b", 2, KindAdopt, HashOf(w.at(w.lost("a"))))); err != nil {
		t.Fatalf("control: the adoption: %v", err)
	}
	if _, _, err := w.l.Publish(ctx, tomb); !errors.Is(err, ErrNotPublished) {
		t.Errorf("a tombstone under a later claim: %v", err)
	}
	if v := w.read(k2); v.State != Valid {
		t.Errorf("the adoption after the refused tombstone: %v %s", v.State, v.Reason)
	}
	w.f.fail = func(_ context.Context, _, key string) error {
		if key == ProjectKey(TypeClaim, ref, 3) {
			return errors.New("HTTP 503")
		}
		return nil
	}
	b2 := w.f.keys[k2][0].body
	if _, _, err := w.l.Publish(ctx, w.token("b", Object{Type: TypeTomb, Epoch: 2, Auth: HashOf(b2)})); !errors.Is(err, ErrNotPublished) {
		t.Errorf("a tombstone whose later claim cannot be read: %v", err)
	}
	w.f.fail = nil
	if out, _, err := w.l.Publish(ctx, w.token("b", Object{Type: TypeTomb, Epoch: 2, Auth: HashOf(b2)})); err != nil || out != Won {
		t.Errorf("control: the owner's tombstone: %v %v", out, err)
	}
}
