package fleet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
)

// one valid object of each type, in a world where a holds the project at
// epoch 1 and released it to b, b is declared lost, and a tombstone exists.
func everyType(w *world) map[Type][]byte {
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	return map[Type][]byte{
		TypeEnrol:   w.enrol["a"],
		TypeLost:    w.lost("b"),
		TypeClaim:   c,
		TypeRelease: w.release("a", 1, "b", c),
		TypeTomb:    w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c)}),
	}
}

func checkAt(w *world, b []byte) Verdict {
	o, _, r := decode(b)
	k := ProjectKey(TypeClaim, ref, 1)
	if r == "" {
		k = o.Key
	}
	return Check(pub(w.root), fleetName, k, b, w.read)
}

// Each type signs, decodes and re-signs to the same bytes, and is valid.
func TestRoundTripEveryType(t *testing.T) {
	w := newWorld(t)
	for typ, b := range everyType(w) {
		o, _, r := decode(b)
		if r != "" || o.Type != typ {
			t.Fatalf("%s: decode %s", typ, r)
		}
		k := w.nodes["a"]
		if typ == TypeEnrol || typ == TypeLost {
			k = w.root
		}
		o2 := *o
		o2.Sig, o2.Key = nil, "nodes/evil.enrol" // Sign sets the key itself
		again, err := Sign(k, o2)
		if err != nil || !bytes.Equal(again, b) {
			t.Errorf("%s: re-sign differs: %v\n%s\n%s", typ, err, again, b)
		}
		if v := Check(pub(w.root), fleetName, o.Key, b, w.read); v.State != Valid {
			t.Errorf("%s: %v %s", typ, v.State, v.Reason)
		}
	}
}

// No other byte string is valid as the same object: every edit of a valid
// object of each type (each byte flipped, deleted, duplicated; and a list of
// textual variants) is never valid.
func TestNoSecondEncoding(t *testing.T) {
	w := newWorld(t)
	for typ, b := range everyType(w) {
		variants := [][]byte{
			nil, {}, append(bytes.Clone(b), '\n'), append(bytes.Clone(b), ' '), append(bytes.Clone(b), 0),
			append(bytes.Clone(b), b...), append([]byte("\n"), b...), append([]byte("\xef\xbb\xbf"), b...),
			bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n")),
			bytes.Replace(b, []byte("\nsig "), []byte("\nsig  "), 1),
			bytes.Replace(b, []byte("\nsig "), []byte("\nsig\t"), 1),
			bytes.Replace(b, []byte("\nsig "), []byte("\nSIG "), 1),
			bytes.Replace(b, []byte(magic), []byte("supapace-fleet-object 2"), 1),
			bytes.Replace(b, []byte(magic), []byte(magic+" "), 1),
			bytes.Replace(b, []byte("epoch 1\n"), []byte("epoch 01\n"), 1),
			bytes.Replace(b, []byte("epoch 1\n"), []byte("epoch +1\n"), 1),
			bytes.Replace(b, []byte("fleet f1\n"), []byte("fleet  f1\n"), 1),
			bytes.Replace(b, []byte("fleet f1\n"), []byte("fleet f1 \n"), 1),
			bytes.Replace(b, []byte("fleet f1\n"), []byte("fleet F1\n"), 1),
			bytes.Replace(b, []byte("fleet f1\n"), []byte("fleet f1\nfleet f1\n"), 1),
			bytes.Replace(b, []byte("fleet f1\n"), []byte("fleet f1\nextra x\n"), 1),
			bytes.Replace(b, []byte("fleet f1\n"), []byte(""), 1),
			b[:len(b)-1],
		}
		// The signature in upper-case hex, and a second signature line.
		if i := bytes.LastIndex(b, []byte("\nsig ")); i >= 0 {
			variants = append(variants,
				append(bytes.Clone(b[:i+5]), bytes.ToUpper(b[i+5:])...),
				append(bytes.Clone(b), b[i+1:]...))
		}
		for i := range b {
			flip := bytes.Clone(b)
			flip[i] ^= 0x01
			del := append(bytes.Clone(b[:i]), b[i+1:]...)
			dup := append(bytes.Clone(b[:i+1]), b[i:]...)
			variants = append(variants, flip, del, dup)
		}
		for i, v := range variants {
			if bytes.Equal(v, b) {
				continue
			}
			if got := checkAt(w, v); got.State == Valid {
				t.Errorf("%s variant %d is valid:\n%q", typ, i, v)
			}
		}
	}
}

// A signature by a key that is valid for another role is not valid here:
// the root's key on a node's object, a node's key on the root's objects, one
// node's key on another's object.
func TestKeyOfAnotherRole(t *testing.T) {
	w := newWorld(t)
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	proj := func(k ed25519.PrivateKey, o Object) []byte {
		o.Fleet, o.Ref, o.Signer, o.SignerEnrol = fleetName, ref, "a", HashOf(w.enrol["a"])
		return w.sign(k, o)
	}
	cases := []struct {
		name string
		b    []byte
		why  Reason
	}{
		{"claim by the root", proj(w.root, Object{Type: TypeClaim, Epoch: 1, Kind: KindCreate}), ReasonWrongSigner},
		{"release by the root", proj(w.root, Object{Type: TypeRelease, Epoch: 1, Target: "b", Auth: HashOf(c), LSN: "0/1"}), ReasonWrongSigner},
		{"tomb by the root", proj(w.root, Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c)}), ReasonWrongSigner},
		{"tomb by another enrolled node", proj(w.nodes["b"], Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c)}), ReasonWrongSigner},
		{"enrolment by an enrolled node", w.sign(w.nodes["a"], enrolOf("a", pub(w.nodes["a"]))), ReasonNotRoot},
		{"enrolment of b by a's key", w.sign(w.nodes["a"], enrolOf("b", pub(w.nodes["b"]))), ReasonNotRoot},
		{"declaration by an enrolled node", w.sign(w.nodes["a"], Object{Type: TypeLost, Fleet: fleetName, Node: "b", Enrol: HashOf(w.enrol["b"])}), ReasonNotRoot},
		{"declaration naming another enrolment", w.sign(w.root, Object{Type: TypeLost, Fleet: fleetName, Node: "b", Enrol: HashOf(w.enrol["a"])}), ReasonEnrolMismatch},
	}
	for _, c := range cases {
		if v := checkAt(w, c.b); v.State != Invalid || v.Reason != c.why {
			t.Errorf("%s: %v %s, want invalid %s", c.name, v.State, v.Reason, c.why)
		}
	}
}

// A valid object's bytes at any other key of the ledger are not valid there.
func TestReplayAtEveryOtherKey(t *testing.T) {
	w := newWorld(t)
	objs := everyType(w)
	keys := []string{EnrolKey("a"), EnrolKey("b"), LostKey("a"), LostKey("b"), EnrolKey("a") + "x", "nodes/a",
		ProjectKey(TypeClaim, ref, 1), ProjectKey(TypeClaim, ref, 2), ProjectKey(TypeRelease, ref, 1),
		ProjectKey(TypeRelease, ref, 2), ProjectKey(TypeTomb, ref, 1), ProjectKey(TypeTomb, ref, 2),
		ProjectKey(TypeClaim, strings.Repeat("z", 20), 1), "", "/" + ProjectKey(TypeClaim, ref, 1)}
	for typ, b := range objs {
		o, _, _ := decode(b)
		for _, k := range keys {
			if k == o.Key {
				continue
			}
			if v := Check(pub(w.root), fleetName, k, b, w.read); v.State == Valid {
				t.Errorf("%s valid at %q", typ, k)
			} else if v.Reason != ReasonWrongKey && v.Reason != ReasonStaleEpoch {
				t.Errorf("%s at %q: %s", typ, k, v.Reason)
			}
		}
		// Another fleet's name, another root.
		if v := Check(pub(w.root), "f2", o.Key, b, w.read); v.Reason != ReasonOtherFleet {
			t.Errorf("%s under another fleet: %s", typ, v.Reason)
		}
	}
	if v := Check(pub(key(t)), fleetName, EnrolKey("a"), w.enrol["a"], w.read); v.Reason != ReasonNotRoot {
		t.Errorf("an enrolment under another root: %s", v.Reason)
	}
}

// No rule uses a clock: an enrolment, once valid, stays valid (there is no
// expiry or not-yet-valid to test), and a later enrolment of the same node
// with another key is not its enrolment: the oldest version stays the object.
func TestNoRotationByLaterVersion(t *testing.T) {
	w := newWorld(t)
	k2 := key(t)
	w.f.raw(EnrolKey("a"), w.sign(w.root, enrolOf("a", pub(k2))))
	v := w.read(EnrolKey("a"))
	if v.State != Valid || v.Hash != HashOf(w.enrol["a"]) || v.Versions != 2 {
		t.Fatalf("enrolment: %v %d", v.State, v.Versions)
	}
	// A claim by the second key, naming the second enrolment: not valid.
	o := Object{Type: TypeClaim, Fleet: fleetName, Ref: ref, Epoch: 1, Kind: KindCreate, Signer: "a",
		SignerEnrol: HashOf(w.sign(w.root, enrolOf("a", pub(k2))))}
	if v := checkAt(w, w.sign(k2, o)); v.State != Invalid || v.Reason != ReasonEnrolMismatch {
		t.Errorf("a claim under the later enrolment: %v %s", v.State, v.Reason)
	}
}

// Sign refuses every value the decoder would not read back as written:
// injected lines, empty required fields, keys of the wrong length.
func TestSignRefusals(t *testing.T) {
	w := newWorld(t)
	e := func(f func(*Object)) Object { o := enrolOf("a", pub(w.nodes["a"])); f(&o); return o }
	bad := map[string]Object{
		"prefix with a line":  e(func(o *Object) { o.Prefix = "p\nkey nodes/b.enrol" }),
		"prefix with a space": e(func(o *Object) { o.Prefix = "p q" }),
		"prefix with //":      e(func(o *Object) { o.Prefix = "p//q" }),
		"studio not a domain": e(func(o *Object) { o.Studio = "x y" }),
		"no addresses":        e(func(o *Object) { o.Addrs = nil }),
		"17 addresses": e(func(o *Object) {
			o.Addrs = nil
			for i := range 17 {
				o.Addrs = append(o.Addrs, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
			}
		}),
		"address with a zone":   e(func(o *Object) { o.Addrs = []netip.Addr{netip.MustParseAddr("fe80::1%eth0")} }),
		"short public key":      e(func(o *Object) { o.PublicKey = o.PublicKey[:31] }),
		"no public key":         e(func(o *Object) { o.PublicKey = nil }),
		"http endpoint":         e(func(o *Object) { o.Endpoint = "http://s3.example.test" }),
		"endpoint with a query": e(func(o *Object) { o.Endpoint = "https://s3.example.test?x=1" }),
		"endpoint with a user":  e(func(o *Object) { o.Endpoint = "https://u" + "@" + "s3.example.test" }),
		"upper-case node":       e(func(o *Object) { o.Node = "A" }),
		"node with a dot":       e(func(o *Object) { o.Node = "a.b" }),
		"no image":              e(func(o *Object) { o.Image = "" }),
		"other arch":            e(func(o *Object) { o.Arch = "riscv64" }),
		"epoch over 16 digits":  {Type: TypeClaim, Fleet: fleetName, Ref: ref, Epoch: 1e16, Kind: KindMove, Signer: "a"},
		"no kind":               {Type: TypeClaim, Fleet: fleetName, Ref: ref, Epoch: 1, Signer: "a"},
		"release without lsn":   {Type: TypeRelease, Fleet: fleetName, Ref: ref, Epoch: 1, Signer: "a", Target: "b"},
		"lower-case lsn":        {Type: TypeRelease, Fleet: fleetName, Ref: ref, Epoch: 1, Signer: "a", Target: "b", LSN: "0/abc"},
		"lost without node":     {Type: TypeLost, Fleet: fleetName},
		"no type":               {Fleet: fleetName},
	}
	for name, o := range bad {
		if b, err := Sign(w.root, o); err == nil {
			t.Errorf("%s: signed\n%s", name, b)
		}
	}
	for _, k := range []ed25519.PrivateKey{nil, w.root[:32], append(bytes.Clone(w.root), 0)} {
		if _, err := Sign(k, enrolOf("a", pub(w.nodes["a"]))); err == nil {
			t.Errorf("signed with a key of %d bytes", len(k))
		}
	}
	// The largest epoch admitted signs and reads back.
	b, err := Sign(w.nodes["a"], Object{Type: TypeTomb, Fleet: fleetName, Ref: ref, Epoch: 9999999999999999, Signer: "a"})
	if o, _, r := decode(b); err != nil || r != "" || o.Epoch != 9999999999999999 {
		t.Errorf("largest epoch: %v %s", err, r)
	}
}

// Sizes at the bound: empty, MaxObject and above. Nothing panics.
func TestSizes(t *testing.T) {
	w := newWorld(t)
	for _, c := range []struct {
		b   []byte
		why Reason
	}{
		{nil, ReasonTruncated}, {[]byte{}, ReasonTruncated}, {[]byte("supapace"), ReasonTruncated},
		{[]byte(magic + "\n"), ReasonTruncated}, {[]byte(magic + "\ntype claim\n"), ReasonTruncated},
		{[]byte(magic + "\ntype claim"), ReasonTruncated}, {[]byte("\n"), ReasonMalformed},
		{bytes.Repeat([]byte("x"), MaxObject), ReasonMalformed}, {bytes.Repeat([]byte("x"), MaxObject+1), ReasonTooLarge},
		{append([]byte(magic+"\ntype enrol\n"), bytes.Repeat([]byte("x"), MaxObject)...), ReasonTooLarge},
	} {
		if v := Check(pub(w.root), fleetName, EnrolKey("a"), c.b, w.read); v.State != Invalid || v.Reason != c.why {
			t.Errorf("%.40q (%d bytes): %v %s, want %s", c.b, len(c.b), v.State, v.Reason, c.why)
		}
	}
	// A field value over 512 bytes is refused even when otherwise admitted.
	long := bytes.Replace(w.enrol["a"], []byte("prefix \n"), []byte("prefix "+strings.Repeat("p", 513)+"\n"), 1)
	if v := checkAt(w, long); v.State != Invalid || v.Reason != ReasonMalformed {
		t.Errorf("a 513-byte value: %v %s", v.State, v.Reason)
	}
}

// Bytes signed by hand (not through Sign) whose key line contradicts the
// object's own fields are refused, even when the signature is good and the
// bytes sit at the key line's key: a create claim of epoch 1 must never be
// valid at epoch 2's key.
func TestHandSignedKeyContradiction(t *testing.T) {
	w := newWorld(t)
	good := w.claim("a", 1, KindCreate, Hash{})
	i := bytes.LastIndex(good, []byte("\nsig "))
	k2 := ProjectKey(TypeClaim, ref, 2)
	body := bytes.Replace(good[:i+1], []byte("key "+ProjectKey(TypeClaim, ref, 1)+"\n"), []byte("key "+k2+"\n"), 1)
	b := append(body, "sig "+hex.EncodeToString(ed25519.Sign(w.nodes["a"], body))+"\n"...)
	if v := Check(pub(w.root), fleetName, k2, b, w.read); v.State != Invalid || v.Reason != ReasonBadValue {
		t.Errorf("an epoch-1 claim keyed at epoch 2: %v %s", v.State, v.Reason)
	}
}
