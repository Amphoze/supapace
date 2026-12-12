package fleet

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// fuzzFixture: a root, node a enrolled, a's create claim and its release to
// a, all signed with fixed keys; the lookup answers from these alone.
func fuzzFixture() (ed25519.PublicKey, [][]byte, Lookup) {
	root := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	node := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	mustSign := func(k ed25519.PrivateKey, o Object) []byte {
		b, err := Sign(k, o)
		if err != nil {
			panic(err)
		}
		return b
	}
	enrol := mustSign(root, enrolOf("a", node.Public().(ed25519.PublicKey)))
	claim := mustSign(node, Object{Type: TypeClaim, Fleet: fleetName, Ref: ref, Epoch: 1, Kind: KindCreate, Signer: "a", SignerEnrol: HashOf(enrol)})
	rel := mustSign(node, Object{Type: TypeRelease, Fleet: fleetName, Ref: ref, Epoch: 1, Signer: "a", SignerEnrol: HashOf(enrol),
		Auth: HashOf(claim), Target: "a", LSN: "0/1"})
	tomb := mustSign(node, Object{Type: TypeTomb, Fleet: fleetName, Ref: ref, Epoch: 1, Signer: "a", SignerEnrol: HashOf(enrol), Auth: HashOf(claim)})
	lost := mustSign(root, Object{Type: TypeLost, Fleet: fleetName, Node: "a", Enrol: HashOf(enrol)})
	pubRoot := root.Public().(ed25519.PublicKey)
	byKey := map[string][]byte{}
	for _, b := range [][]byte{enrol, claim, rel} {
		o, _, _ := decode(b)
		byKey[o.Key] = b
	}
	var look Lookup
	look = func(k string) Verdict {
		b, ok := byKey[k]
		if !ok {
			return Verdict{State: Absent}
		}
		return Check(pubRoot, fleetName, k, b, look)
	}
	return pubRoot, [][]byte{enrol, claim, rel, tomb, lost}, look
}

// FuzzCheck: no input panics, and the only bytes valid at a key are the one
// signed object made for that key.
func FuzzCheck(f *testing.F) {
	root, objs, look := fuzzFixture()
	valid := map[string]bool{}
	for _, b := range objs {
		f.Add(b)
		valid[string(b)] = true
	}
	f.Add([]byte(magic + "\ntype claim\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		o, _, r := decode(b)
		k := ProjectKey(TypeClaim, ref, 1)
		if r == "" {
			k = o.Key
		}
		v := Check(root, fleetName, k, b, look)
		if v.State == Valid && !valid[string(b)] {
			t.Fatalf("valid bytes no signer made:\n%q", b)
		}
		if v.State == Valid && (v.Obj == nil || v.Hash != HashOf(b)) {
			t.Fatalf("valid without its object or hash")
		}
		if v.State == Absent {
			t.Fatalf("an object judged absent")
		}
	})
}
