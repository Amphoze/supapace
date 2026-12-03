package fleet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

const (
	fleetName = "f1"
	ref       = "abcdefghij0123456789"
)

// world is a fleet: its root, three enrolled nodes (a, b, c) and one that is
// not (d), and a store that holds the enrolments.
type world struct {
	t     *testing.T
	root  ed25519.PrivateKey
	nodes map[string]ed25519.PrivateKey
	enrol map[string][]byte
	f     *fakeStore
	l     *Ledger
}

func key(t *testing.T) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func newWorld(t *testing.T) *world {
	w := &world{t: t, root: key(t), nodes: map[string]ed25519.PrivateKey{}, enrol: map[string][]byte{}, f: newFakeStore()}
	w.l = NewLedger(w.f.as(true, false), pub(w.root), fleetName)
	for _, n := range []string{"a", "b", "c", "d"} {
		w.nodes[n] = key(t)
		w.enrol[n] = w.sign(w.root, enrolOf(n, pub(w.nodes[n])))
		if n != "d" {
			w.f.raw(EnrolKey(n), w.enrol[n])
		}
	}
	return w
}

func enrolOf(n string, k ed25519.PublicKey) Object {
	return Object{Type: TypeEnrol, Fleet: fleetName, Node: n, PublicKey: k, Endpoint: "https://s3.example.test:9443",
		Bucket: "sp-" + n, Domain: "projects.example.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
		Image: "sha256:" + strings.Repeat("ab", 32), Arch: "amd64"}
}

func (w *world) sign(k ed25519.PrivateKey, o Object) []byte {
	w.t.Helper()
	b, err := Sign(k, o)
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}

// token is a project's object signed by node n under its valid enrolment.
func (w *world) token(n string, o Object) []byte {
	o.Fleet, o.Signer, o.SignerEnrol = fleetName, n, HashOf(w.enrol[n])
	if o.Ref == "" {
		o.Ref = ref
	}
	return w.sign(w.nodes[n], o)
}

func (w *world) claim(n string, epoch uint64, kind string, auth Hash) []byte {
	return w.token(n, Object{Type: TypeClaim, Epoch: epoch, Kind: kind, Auth: auth})
}

func (w *world) release(n string, epoch uint64, target string, claim []byte) []byte {
	return w.token(n, Object{Type: TypeRelease, Epoch: epoch, Target: target, Auth: HashOf(claim), LSN: "0/16B3748"})
}

func (w *world) lost(n string) []byte {
	return w.sign(w.root, Object{Type: TypeLost, Fleet: fleetName, Node: n, Enrol: HashOf(w.enrol[n])})
}

// at stores b at its own key and returns it.
func (w *world) at(b []byte) []byte {
	o, _, r := decode(b)
	if r != "" {
		w.t.Fatalf("at: %s", r)
	}
	w.f.raw(o.Key, b)
	return b
}

func (w *world) read(key string) Verdict { return w.l.Read(context.Background(), key) }

// TestCheck_Rule: every way an object can be wrong is refused with its own
// reason; each case's control is the valid object on the same path.
func TestCheck_Rule(t *testing.T) {
	c1 := func(w *world) []byte { return w.at(w.claim("a", 1, KindCreate, Hash{})) }
	cases := []struct {
		name string
		key  string // "": the object's own key
		mk   func(w *world) []byte
		want State
		why  Reason
	}{
		{"enrolment by the root", "", func(w *world) []byte { return w.enrol["a"] }, Valid, ""},
		{"enrolment not by the root", EnrolKey("a"), func(w *world) []byte { return w.sign(w.nodes["a"], enrolOf("a", pub(w.nodes["a"]))) }, Invalid, ReasonNotRoot},
		{"enrolment of another fleet", "", func(w *world) []byte {
			o := enrolOf("a", pub(w.nodes["a"]))
			o.Fleet = "f2"
			return w.sign(w.root, o)
		}, Invalid, ReasonOtherFleet},
		{"right content at the wrong key", EnrolKey("b"), func(w *world) []byte { return w.enrol["a"] }, Invalid, ReasonWrongKey},
		{"truncated", EnrolKey("a"), func(w *world) []byte { return w.enrol["a"][:len(w.enrol["a"])/2] }, Invalid, ReasonTruncated},
		{"truncated signature", EnrolKey("a"), func(w *world) []byte { return w.enrol["a"][:len(w.enrol["a"])-10] }, Invalid, ReasonTruncated},
		{"garbage", EnrolKey("a"), func(*world) []byte { return []byte("\x00\xff garbage {\"type\":\"enrol\"}") }, Invalid, ReasonMalformed},
		{"too large", EnrolKey("a"), func(*world) []byte { return bytes.Repeat([]byte("x"), MaxObject+1) }, Invalid, ReasonTooLarge},
		{"unknown type", EnrolKey("a"), func(w *world) []byte {
			return bytes.Replace(w.enrol["a"], []byte("type enrol\n"), []byte("type enrolment\n"), 1)
		}, Invalid, ReasonUnknownType},
		{"duplicate field", EnrolKey("a"), func(w *world) []byte {
			return bytes.Replace(w.enrol["a"], []byte("fleet f1\n"), []byte("fleet f1\nfleet f1\n"), 1)
		}, Invalid, ReasonDuplicateField},
		{"duplicate field after the last", EnrolKey("a"), func(w *world) []byte {
			return bytes.Replace(w.enrol["a"], []byte("arch amd64\n"), []byte("arch amd64\narch arm64\n"), 1)
		}, Invalid, ReasonDuplicateField},
		{"field out of order", EnrolKey("a"), func(w *world) []byte {
			return bytes.Replace(w.enrol["a"], []byte("fleet f1\nkey nodes/a.enrol\n"), []byte("key nodes/a.enrol\nfleet f1\n"), 1)
		}, Invalid, ReasonMalformed},
		{"value not admitted", EnrolKey("a"), func(w *world) []byte {
			return bytes.Replace(w.enrol["a"], []byte("arch amd64\n"), []byte("arch sparc\n"), 1)
		}, Invalid, ReasonBadValue},
		{"a changed byte", EnrolKey("a"), func(w *world) []byte {
			return bytes.Replace(w.enrol["a"], []byte("arch amd64\n"), []byte("arch arm64\n"), 1)
		}, Invalid, ReasonNotRoot},

		{"claim 1, create", "", func(w *world) []byte { return w.claim("a", 1, KindCreate, Hash{}) }, Valid, ""},
		{"claim signed by another node", "", func(w *world) []byte {
			o := Object{Type: TypeClaim, Fleet: fleetName, Ref: ref, Epoch: 1, Kind: KindCreate, Signer: "a", SignerEnrol: HashOf(w.enrol["a"])}
			return w.sign(w.nodes["b"], o)
		}, Invalid, ReasonWrongSigner},
		{"claim by an unenrolled node", "", func(w *world) []byte { return w.claim("d", 1, KindCreate, Hash{}) }, Invalid, ReasonNotEnrolled},
		{"claim under another enrolment", "", func(w *world) []byte {
			o := Object{Type: TypeClaim, Fleet: fleetName, Ref: ref, Epoch: 1, Kind: KindCreate, Signer: "a", SignerEnrol: HashOf(w.enrol["b"])}
			return w.sign(w.nodes["a"], o)
		}, Invalid, ReasonEnrolMismatch},
		{"claim 1 not a create", "", func(w *world) []byte { return w.claim("a", 1, KindMove, Hash{}) }, Invalid, ReasonBadKind},
		{"create above epoch 1", "", func(w *world) []byte { c1(w); return w.claim("b", 2, KindCreate, Hash{}) }, Invalid, ReasonBadKind},
		{"create naming an authority", "", func(w *world) []byte { return w.claim("a", 1, KindCreate, HashOf(w.enrol["a"])) }, Invalid, ReasonAuthMismatch},

		{"move with a release naming the claimant", "", func(w *world) []byte {
			rel := w.at(w.release("a", 1, "b", c1(w)))
			return w.claim("b", 2, KindMove, HashOf(rel))
		}, Valid, ""},
		{"move with a release naming another node", "", func(w *world) []byte {
			rel := w.at(w.release("a", 1, "c", c1(w)))
			return w.claim("b", 2, KindMove, HashOf(rel))
		}, Invalid, ReasonNotAuthorised},
		{"move without a release", "", func(w *world) []byte { c1(w); return w.claim("b", 2, KindMove, Hash{}) }, Invalid, ReasonNotAuthorised},
		{"move naming an older release", "", func(w *world) []byte {
			w.at(w.release("a", 1, "b", c1(w)))
			other := w.release("a", 1, "b", w.claim("b", 1, KindCreate, Hash{}))
			return w.claim("b", 2, KindMove, HashOf(other))
		}, Invalid, ReasonAuthMismatch},
		{"skipped epoch", "", func(w *world) []byte {
			rel := w.at(w.release("a", 1, "b", c1(w)))
			return w.claim("b", 3, KindMove, HashOf(rel))
		}, Invalid, ReasonEpochGap},
		{"claim after a tombstone", "", func(w *world) []byte {
			w.at(w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c1(w))}))
			return w.claim("b", 2, KindAdopt, HashOf(w.at(w.lost("a"))))
		}, Invalid, ReasonTombstoned},
		{"move whose previous owner puts a tombstone after its release", "", func(w *world) []byte {
			c := c1(w)
			rel := w.at(w.release("a", 1, "b", c))
			w.at(w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c)}))
			return w.claim("b", 2, KindMove, HashOf(rel))
		}, Valid, ""},
		{"adopt after a declaration", "", func(w *world) []byte {
			c1(w)
			return w.claim("b", 2, KindAdopt, HashOf(w.at(w.lost("a"))))
		}, Valid, ""},
		{"adopt without a declaration", "", func(w *world) []byte { c1(w); return w.claim("b", 2, KindAdopt, HashOf(w.lost("a"))) }, Invalid, ReasonNotAuthorised},
		{"adopt from an adopter declared lost in turn", "", func(w *world) []byte {
			c1(w)
			w.at(w.claim("b", 2, KindAdopt, HashOf(w.at(w.lost("a")))))
			return w.claim("c", 3, KindAdopt, HashOf(w.at(w.lost("b"))))
		}, Valid, ""},
		{"adopt from an adopter not declared lost", "", func(w *world) []byte {
			c1(w)
			w.at(w.claim("b", 2, KindAdopt, HashOf(w.at(w.lost("a")))))
			return w.claim("c", 3, KindAdopt, HashOf(w.lost("b")))
		}, Invalid, ReasonNotAuthorised},
		{"return after the target's declaration", "", func(w *world) []byte {
			w.at(w.release("a", 1, "b", c1(w)))
			return w.claim("a", 2, KindReturn, HashOf(w.at(w.lost("b"))))
		}, Valid, ""},
		{"return without the target's declaration", "", func(w *world) []byte {
			w.at(w.release("a", 1, "b", c1(w)))
			return w.claim("a", 2, KindReturn, HashOf(w.lost("b")))
		}, Invalid, ReasonNotAuthorised},
		{"return by another node than the owner", "", func(w *world) []byte {
			w.at(w.release("a", 1, "b", c1(w)))
			return w.claim("c", 2, KindReturn, HashOf(w.at(w.lost("b"))))
		}, Invalid, ReasonNotAuthorised},

		{"release by the owner", "", func(w *world) []byte { return w.release("a", 1, "b", c1(w)) }, Valid, ""},
		{"release by another node", "", func(w *world) []byte { return w.release("b", 1, "c", c1(w)) }, Invalid, ReasonNotOwner},
		{"release of an epoch without a claim", "", func(w *world) []byte {
			return w.token("a", Object{Type: TypeRelease, Epoch: 2, Target: "b", Auth: HashOf(c1(w)), LSN: "0/1"})
		}, Invalid, ReasonNoClaim},
		{"release of an older epoch replayed at a newer key", ProjectKey(TypeRelease, ref, 2), func(w *world) []byte {
			rel := w.at(w.release("a", 1, "b", c1(w)))
			w.at(w.claim("b", 2, KindMove, HashOf(rel)))
			return rel
		}, Invalid, ReasonStaleEpoch},
		{"tombstone by the owner", "", func(w *world) []byte { return w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c1(w))}) }, Valid, ""},
		{"tombstone naming another claim", "", func(w *world) []byte {
			c1(w)
			return w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(w.claim("b", 1, KindCreate, Hash{}))})
		}, Invalid, ReasonAuthMismatch},
		{"tombstone of an epoch its owner released", "", func(w *world) []byte {
			c := c1(w)
			w.at(w.release("a", 1, "b", c))
			return w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c)})
		}, Invalid, ReasonReleased},

		{"declaration by the root", "", func(w *world) []byte { return w.lost("a") }, Valid, ""},
		{"declaration not by the root", "", func(w *world) []byte {
			return w.sign(w.nodes["b"], Object{Type: TypeLost, Fleet: fleetName, Node: "a", Enrol: HashOf(w.enrol["a"])})
		}, Invalid, ReasonNotRoot},
		{"declaration of an unenrolled node", "", func(w *world) []byte { return w.lost("d") }, Invalid, ReasonNotEnrolled},
		{"declaration naming another enrolment of the node", "", func(w *world) []byte {
			return w.sign(w.root, Object{Type: TypeLost, Fleet: fleetName, Node: "a", Enrol: HashOf(w.enrol["b"])})
		}, Invalid, ReasonEnrolMismatch},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			b := c.mk(w)
			k := c.key
			if k == "" {
				o, _, r := decode(b)
				if r != "" {
					t.Fatalf("the case's object: %s", r)
				}
				k = o.Key
			}
			// The rule itself, then the same object read from the store.
			got := Check(pub(w.root), fleetName, k, b, w.read)
			if got.State != c.want || got.Reason != c.why {
				t.Errorf("Check: %v %q, want %v %q", got.State, got.Reason, c.want, c.why)
			}
			w.f.keys[k] = nil
			w.f.raw(k, b)
			if v := w.read(k); v.State != c.want || v.Reason != c.why {
				t.Errorf("Read: %v %q, want %v %q", v.State, v.Reason, c.want, c.why)
			}
			if c.want == Valid && (got.Obj == nil || got.Obj.Key != k || got.Hash != HashOf(b)) {
				t.Errorf("a valid verdict without its object: %+v", got)
			}
		})
	}
}

// An object a rule depends on that cannot be read makes the answer unknown:
// never invalid, never valid. Control: readable, the same claim is valid.
func TestCheck_UnreadableDependencyIsUnknown(t *testing.T) {
	move := func(w *world) []byte {
		rel := w.at(w.release("a", 1, "b", w.at(w.claim("a", 1, KindCreate, Hash{}))))
		return w.claim("b", 2, KindMove, HashOf(rel))
	}
	adopt := func(w *world) []byte {
		w.at(w.claim("a", 1, KindCreate, Hash{}))
		return w.claim("b", 2, KindAdopt, HashOf(w.at(w.lost("a"))))
	}
	giveBack := func(w *world) []byte {
		w.at(w.release("a", 1, "b", w.at(w.claim("a", 1, KindCreate, Hash{}))))
		return w.claim("a", 2, KindReturn, HashOf(w.at(w.lost("b"))))
	}
	for _, c := range []struct {
		dep string
		mk  func(*world) []byte
	}{
		{EnrolKey("b"), move}, {ProjectKey(TypeClaim, ref, 1), move}, {ProjectKey(TypeRelease, ref, 1), move},
		{ProjectKey(TypeTomb, ref, 1), move}, {LostKey("a"), adopt}, {EnrolKey("a"), adopt},
		{ProjectKey(TypeRelease, ref, 1), giveBack}, {LostKey("b"), giveBack},
		{ProjectKey(TypeRelease, ref, 1), func(w *world) []byte {
			return w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(w.at(w.claim("a", 1, KindCreate, Hash{})))})
		}},
		{EnrolKey("a"), func(w *world) []byte { return w.lost("a") }},
		{ProjectKey(TypeClaim, ref, 1), func(w *world) []byte { return w.release("a", 1, "b", w.at(w.claim("a", 1, KindCreate, Hash{}))) }},
		{ProjectKey(TypeClaim, ref, 1), func(w *world) []byte {
			return w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(w.at(w.claim("a", 1, KindCreate, Hash{})))})
		}},
	} {
		w := newWorld(t)
		b := c.mk(w)
		o, _, _ := decode(b)
		k := o.Key
		if v := Check(pub(w.root), fleetName, k, b, w.read); v.State != Valid {
			t.Fatalf("control: %v %s", v.State, v.Reason)
		}
		w.f.fail = func(_ context.Context, op, key string) error {
			if key == c.dep {
				return errors.New("s3x: GET: HTTP 500 InternalError")
			}
			return nil
		}
		if v := Check(pub(w.root), fleetName, k, b, w.read); v.State != Unknown || v.Reason != ReasonUnreadable {
			t.Errorf("%s unreadable: %v %s, want unknown", c.dep, v.State, v.Reason)
		}
	}
}

// Sign refuses what it could not read back, and an object decodes to what was signed.
func TestSign_RoundTripAndRefusals(t *testing.T) {
	w := newWorld(t)
	o, signed, r := decode(w.enrol["a"])
	if r != "" || !ed25519.Verify(pub(w.root), signed, o.Sig) || o.Node != "a" || o.Key != "nodes/a.enrol" || o.Addrs[0].String() != "192.0.2.10" {
		t.Fatalf("decode: %+v %s", o, r)
	}
	bad := []Object{
		{Type: "frob", Fleet: fleetName},
		{Type: TypeClaim, Fleet: fleetName, Ref: "UPPER", Epoch: 1, Kind: KindCreate, Signer: "a"},
		{Type: TypeClaim, Fleet: fleetName, Ref: ref, Epoch: 0, Kind: KindCreate, Signer: "a"},
		{Type: TypeClaim, Fleet: "f 1", Ref: ref, Epoch: 1, Kind: KindCreate, Signer: "a"},
		{Type: TypeRelease, Fleet: fleetName, Ref: ref, Epoch: 1, Signer: "a", Target: "b", LSN: "x\ny"},
	}
	for _, o := range bad {
		if _, err := Sign(w.root, o); err == nil {
			t.Errorf("signed %+v", o)
		}
	}
	e := enrolOf("a", pub(w.nodes["a"]))
	e.Endpoint = "https://s3.example.test/path"
	if _, err := Sign(w.root, e); err == nil {
		t.Error("an endpoint with a path was signed")
	}
}

// The form is strict before any signature is looked at: a value with a
// space, a required value left empty, and a key line that is not the key of
// the object's own fields are each refused. Control: the bytes as signed.
func TestDecode_StrictForm(t *testing.T) {
	w := newWorld(t)
	claim := w.claim("a", 1, KindCreate, Hash{})
	if _, _, r := decode(claim); r != "" {
		t.Fatalf("control: %s", r)
	}
	other := ProjectKey(TypeClaim, "zzzzzzzzzz0123456789", 1)
	for _, c := range []struct {
		name, old, new string
		b              []byte
		want           Reason
	}{
		{"a key line of another project", "key " + ProjectKey(TypeClaim, ref, 1) + "\n", "key " + other + "\n", claim, ReasonBadValue},
		{"a key line of another epoch", "key " + ProjectKey(TypeClaim, ref, 1) + "\n", "key " + ProjectKey(TypeClaim, ref, 2) + "\n", claim, ReasonBadValue},
		{"a required value left empty", "signer a\n", "signer \n", claim, ReasonBadValue},
		{"a space in a value", "bucket sp-a\n", "bucket sp -a\n", w.enrol["a"], ReasonMalformed},
		{"a space in a value no rule reads", "prefix \n", "prefix a b\n", w.enrol["a"], ReasonMalformed},
		{"a line without a value", "prefix \n", "prefix\n", w.enrol["a"], ReasonMalformed},
		{"no signature line", "\nsig ", "\nsign ", claim, ReasonTruncated},
	} {
		b := bytes.Replace(c.b, []byte(c.old), []byte(c.new), 1)
		if bytes.Equal(b, c.b) {
			t.Fatalf("%s: the case changes nothing", c.name)
		}
		if c.name == "no signature line" {
			b = b[:bytes.Index(b, []byte("\nsign "))+1]
		}
		if _, _, r := decode(b); r != c.want {
			t.Errorf("%s: %q, want %q", c.name, r, c.want)
		}
	}
	// Sign writes one form of a value only.
	e := enrolOf("a", pub(w.nodes["a"]))
	e.Endpoint = "HTTPS://s3.example.test"
	if _, err := Sign(w.root, e); err == nil {
		t.Error("an endpoint in another spelling was signed")
	}
	e = enrolOf("a", pub(w.nodes["a"]))
	e.Prefix = "a b"
	if _, err := Sign(w.root, e); err == nil {
		t.Error("a prefix with a space was signed")
	}
	v6 := bytes.Replace(w.enrol["a"], []byte("addrs 192.0.2.10\n"), []byte("addrs 2001:DB8::1\n"), 1)
	if _, _, r := decode(v6); r != ReasonBadValue {
		t.Errorf("an address in another spelling: %q", r)
	}
	if _, _, r := decode(bytes.Replace(w.enrol["a"], []byte("addrs 192.0.2.10\n"), []byte("addrs 2001:db8::1\n"), 1)); r != "" {
		t.Errorf("control: the address as it is written: %q", r)
	}
}

// Without a root key nothing is judged: unknown for every object, never a
// refusal of a valid one and never a panic.
func TestCheck_NoRootIsUnknown(t *testing.T) {
	w := newWorld(t)
	for _, root := range []ed25519.PublicKey{nil, {}, pub(w.root)[:31], append(pub(w.root), 0)} {
		for _, b := range [][]byte{w.enrol["a"], w.lost("a"), w.claim("a", 1, KindCreate, Hash{}), []byte("garbage")} {
			if v := Check(root, fleetName, EnrolKey("a"), b, w.read); v.State != Unknown || v.Reason != ReasonNoRoot {
				t.Errorf("a root of %d bytes: %v %s", len(root), v.State, v.Reason)
			}
		}
	}
	if v := Check(pub(w.root), fleetName, EnrolKey("a"), w.enrol["a"], w.read); v.State != Valid {
		t.Errorf("control: %v %s", v.State, v.Reason)
	}
}
