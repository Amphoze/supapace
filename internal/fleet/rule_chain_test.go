package fleet

import (
	"context"
	"errors"
	"testing"
)

// Only a valid object is a statement: an invalid tombstone or declaration
// decides nothing (it neither blocks nor authorises), an invalid release
// authorises nothing.
func TestInvalidDependenciesDecideNothing(t *testing.T) {
	k2 := ProjectKey(TypeClaim, ref, 2)
	cases := []struct {
		name string
		mk   func(w *world) []byte
		want State
		why  Reason
	}{
		{"garbage at the tombstone's key does not block a move", func(w *world) []byte {
			c := w.at(w.claim("a", 1, KindCreate, Hash{}))
			w.f.raw(ProjectKey(TypeTomb, ref, 1), []byte("squat"))
			return w.claim("b", 2, KindMove, HashOf(w.at(w.release("a", 1, "b", c))))
		}, Valid, ""},
		{"a tombstone by another node does not block a move", func(w *world) []byte {
			c := w.at(w.claim("a", 1, KindCreate, Hash{}))
			w.at(w.token("c", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c)}))
			return w.claim("b", 2, KindMove, HashOf(w.at(w.release("a", 1, "b", c))))
		}, Valid, ""},
		{"garbage at the adopter's declaration key does not block an adoption", func(w *world) []byte {
			w.at(w.claim("a", 1, KindCreate, Hash{}))
			w.f.raw(LostKey("b"), []byte("squat"))
			return w.claim("b", 2, KindAdopt, HashOf(w.at(w.lost("a"))))
		}, Valid, ""},
		{"an invalid release authorises no move", func(w *world) []byte {
			c := w.at(w.claim("a", 1, KindCreate, Hash{}))
			rel := w.release("c", 1, "b", c) // not by the owner
			w.f.raw(ProjectKey(TypeRelease, ref, 1), rel)
			return w.claim("b", 2, KindMove, HashOf(rel))
		}, Invalid, ReasonNotAuthorised},
		{"an invalid declaration authorises no adoption", func(w *world) []byte {
			w.at(w.claim("a", 1, KindCreate, Hash{}))
			d := w.sign(w.nodes["c"], Object{Type: TypeLost, Fleet: fleetName, Node: "a", Enrol: HashOf(w.enrol["a"])})
			w.f.raw(LostKey("a"), d)
			return w.claim("b", 2, KindAdopt, HashOf(d))
		}, Invalid, ReasonNotAuthorised},
		{"an adoption naming another node's declaration", func(w *world) []byte {
			w.at(w.claim("a", 1, KindCreate, Hash{}))
			w.at(w.lost("a"))
			return w.claim("b", 2, KindAdopt, HashOf(w.at(w.lost("c"))))
		}, Invalid, ReasonAuthMismatch},
		{"an adoption while the owner is not declared lost", func(w *world) []byte {
			w.at(w.claim("a", 1, KindCreate, Hash{}))
			return w.claim("b", 2, KindAdopt, HashOf(w.at(w.lost("c"))))
		}, Invalid, ReasonNotAuthorised},
		{"a return without any release", func(w *world) []byte {
			w.at(w.claim("a", 1, KindCreate, Hash{}))
			return w.claim("a", 2, KindReturn, HashOf(w.at(w.lost("b"))))
		}, Invalid, ReasonNotAuthorised},
		{"a return naming a declaration of another node than the target", func(w *world) []byte {
			w.at(w.release("a", 1, "b", w.at(w.claim("a", 1, KindCreate, Hash{}))))
			w.at(w.lost("b"))
			return w.claim("a", 2, KindReturn, HashOf(w.at(w.lost("c"))))
		}, Invalid, ReasonAuthMismatch},
		{"a move naming no authority", func(w *world) []byte {
			w.at(w.release("a", 1, "b", w.at(w.claim("a", 1, KindCreate, Hash{}))))
			return w.claim("b", 2, KindMove, Hash{})
		}, Invalid, ReasonAuthMismatch},
		{"a move after a garbage claim 1", func(w *world) []byte {
			w.f.raw(ProjectKey(TypeClaim, ref, 1), []byte("squat"))
			return w.claim("b", 2, KindMove, Hash{})
		}, Invalid, ReasonEpochGap},
		{"a move by the owner to itself", func(w *world) []byte {
			return w.claim("a", 2, KindMove, HashOf(w.at(w.release("a", 1, "a", w.at(w.claim("a", 1, KindCreate, Hash{}))))))
		}, Valid, ""},
	}
	for _, c := range cases {
		w := newWorld(t)
		b := c.mk(w)
		if v := Check(pub(w.root), fleetName, k2, b, w.read); v.State != c.want || v.Reason != c.why {
			t.Errorf("%s: %v %s, want %v %s", c.name, v.State, v.Reason, c.want, c.why)
		}
	}
}

// A chain of moves: each epoch's claim depends on the one before, read
// through the ledger; a gap anywhere below makes the top invalid, an
// unreadable claim anywhere below makes it unknown.
func TestLongChain(t *testing.T) {
	const top = 12
	w := newWorld(t)
	prev := w.at(w.claim("a", 1, KindCreate, Hash{}))
	owners := []string{"a", "b", "c"}
	for e := uint64(1); e < top; e++ {
		from, to := owners[(e-1)%3], owners[e%3]
		rel := w.at(w.release(from, e, to, prev))
		prev = w.at(w.claim(to, e+1, KindMove, HashOf(rel)))
	}
	k := ProjectKey(TypeClaim, ref, top)
	if v := w.read(k); v.State != Valid {
		t.Fatalf("chain of %d: %v %s", top, v.State, v.Reason)
	}
	mid := ProjectKey(TypeClaim, ref, 5)
	w.f.fail = func(_ context.Context, op, key string) error {
		if op == "get" && key == mid {
			return errors.New("HTTP 503")
		}
		return nil
	}
	if v := w.read(k); v.State != Unknown {
		t.Errorf("claim 5 unreadable: %v %s", v.State, v.Reason)
	}
	w.f.fail = nil
	w.f.keys[mid] = nil
	if v := w.read(k); v.State != Invalid || v.Reason != ReasonEpochGap {
		t.Errorf("claim 5 gone: %v %s", v.State, v.Reason)
	}
}
