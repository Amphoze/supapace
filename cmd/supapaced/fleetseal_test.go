package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/offsite"
)

func sealHeader(e *engineNode, source, target string) fleet.BundleHeader {
	return fleet.BundleHeader{Format: fleet.BundleFormat, Schema: 11, Fleet: e.m.Fleet, Ref: fleetRefA, Epoch: 1,
		Source: source, Target: target, Stanza: "p-" + fleetRefA, Timeline: 2, LSN: "0/3000060", Prev: "0/2FFFFE8",
		Segment: "000000020000000000000003", Set: "20261203-120000F", Image: "sha256:" + strings.Repeat("ab", 32),
		Arch: "amd64", Record: fleet.Hash{1, 2, 3}, RecordRows: 42}
}

func sealImportKey(t *testing.T) (*ecdh.PrivateKey, [32]byte) {
	t.Helper()
	k, err := fleet.NewImportKey()
	if err != nil {
		t.Fatal(err)
	}
	return k, [32]byte(k.PublicKey().Bytes())
}

// enrolHash is the hash of name's enrolment as the ledger holds it.
func (e *engineNode) enrolHash(name string) fleet.Hash {
	return fleet.HashOf(e.ledger[fleet.EnrolKey(name)][0])
}

func (e *engineNode) offerBy(key ed25519.PrivateKey, o fleet.Offer) []byte {
	e.t.Helper()
	b, err := fleet.SignOffer(key, o)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

// lost puts a valid loss declaration of name in the ledger.
func (e *engineNode) lost(name string) {
	e.put(e.sign(e.root, fleet.Object{Type: fleet.TypeLost, Fleet: e.m.Fleet, Node: name, Enrol: e.enrolHash(name)}))
}

// The source seals a bundle only to an offer signed by the key of the
// target's enrolment, judged valid in a read made now, and made for this
// fleet, project, target and the epoch after the source's. Control: such an
// offer gets a bundle that opens with the offer's key under the source's key.
func TestSealer_RefusesForeignOffer(t *testing.T) {
	ctx := context.Background()
	e := newEngineNode(t) // the source, node-a
	sl := newFleetSealer(e.f)
	kb, kc := e.other("node-b"), e.other("node-c")
	_, stranger, _ := ed25519.GenerateKey(nil)
	ik, pub := sealImportKey(t)
	h := sealHeader(e, "node-a", "node-b")
	good := fleet.Offer{Fleet: e.m.Fleet, Ref: fleetRefA, Epoch: 2, Node: "node-b", NodeEnrol: e.enrolHash("node-b"), Key: pub}
	body := []byte(`{"dek":"in clear"}`)

	bundle, err := sl.Seal(ctx, h, body, e.offerBy(kb, good))
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	if got, opened, err := fleet.OpenBundle(bundle, e.key.Public().(ed25519.PublicKey), ik); err != nil || got != h || !bytes.Equal(opened, body) {
		t.Fatalf("control: the bundle does not open as sealed: %v", err)
	}

	with := func(f func(*fleet.Offer)) fleet.Offer { o := good; f(&o); return o }
	asC := with(func(o *fleet.Offer) { o.Node, o.NodeEnrol = "node-c", e.enrolHash("node-c") })
	for name, c := range map[string]struct {
		h     fleet.BundleHeader
		offer []byte
	}{
		"signed by a key no enrolment holds":              {h, e.offerBy(stranger, good)},
		"signed by another enrolled node's key":           {h, e.offerBy(kc, good)},
		"another enrolled node's own offer":               {h, e.offerBy(kc, asC)},
		"signed by the target's key, naming another node": {h, e.offerBy(kb, with(func(o *fleet.Offer) { o.Node = "node-c" }))},
		"signed by the source itself":                     {h, e.offerBy(e.key, good)},
		"for another project":                             {h, e.offerBy(kb, with(func(o *fleet.Offer) { o.Ref = fleetRefB }))},
		"for the source's own epoch":                      {h, e.offerBy(kb, with(func(o *fleet.Offer) { o.Epoch = 1 }))},
		"for a later epoch":                               {h, e.offerBy(kb, with(func(o *fleet.Offer) { o.Epoch = 3 }))},
		"for another fleet":                               {h, e.offerBy(kb, with(func(o *fleet.Offer) { o.Fleet = "f2" }))},
		"under another enrolment than the ledger's":       {h, e.offerBy(kb, with(func(o *fleet.Offer) { o.NodeEnrol = e.enrolHash("node-c") }))},
		"not an offer":                                    {h, []byte("supapace-fleet-offer 1\n")},
		"a target that is not enrolled":                   {sealHeader(e, "node-a", "node-d"), e.offerBy(kb, with(func(o *fleet.Offer) { o.Node = "node-d" }))},
		"a bundle this node is not the source of":         {sealHeader(e, "node-c", "node-b"), e.offerBy(kb, good)},
		"a bundle of another fleet":                       {func() fleet.BundleHeader { x := h; x.Fleet = "f2"; return x }(), e.offerBy(kb, good)},
		"a bundle to this node itself":                    {sealHeader(e, "node-a", "node-a"), e.offerBy(e.key, with(func(o *fleet.Offer) { o.Node, o.NodeEnrol = "node-a", fleet.HashOf(e.enrol) }))},
	} {
		if b, err := sl.Seal(ctx, c.h, body, c.offer); err == nil || b != nil {
			t.Errorf("%s: sealed (%d bytes)", name, len(b))
		}
	}

	// The target's enrolment not read now: no bundle, whatever was read before.
	e.down = errors.New("the store did not answer")
	if b, err := sl.Seal(ctx, h, body, e.offerBy(kb, good)); err == nil || b != nil {
		t.Error("sealed with the target's enrolment unread")
	}
	e.down = nil
	if _, err := sl.Seal(ctx, h, body, e.offerBy(kb, good)); err != nil {
		t.Fatalf("control, the ledger answers again: %v", err)
	}
	// A target declared lost gets no bundle.
	e.lost("node-b")
	if b, err := sl.Seal(ctx, h, body, e.offerBy(kb, good)); err == nil || b != nil {
		t.Error("sealed to a node declared lost")
	}
}

func sealImport() offsite.ImportSecrets {
	return offsite.ImportSecrets{Source: "node-b",
		Location: offsite.ForeignLocation{Endpoint: "https://s3.example.test:9443", Region: "us-east-1", PathStyle: true, Bucket: "sp-projects", Prefix: "b"},
		Transfer: offsite.Credential{AccessKey: "AKIAEXAMPLEEXAMPLE00", SecretKey: strings.Repeat("s", 40)}}
}

// The target opens a bundle only when it names this node, the source stored
// with this node's offer and that offer's epoch, is signed by the key of the
// source's enrolment judged valid in a read made now, and is sealed to the
// offer's key. Control: such a bundle opens to its header and body. A new
// offer wipes the earlier key; Forget destroys key and transfer credential.
func TestSealer_OpenChecksSourceAndOffer(t *testing.T) {
	ctx := context.Background()
	e := newEngineNode(t) // the target, node-a
	sl := newFleetSealer(e.f)
	kb, kc := e.other("node-b"), e.other("node-c")
	_, stranger, _ := ed25519.GenerateKey(nil)
	kek, err := loadKEK(e.f.d.p.KEK())
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"dek":"in clear"}`)
	h := sealHeader(e, "node-b", "node-a")

	offer, err := sl.Offer(ctx, fleetRefA, 2, sealImport())
	if err != nil {
		t.Fatalf("offer: %v", err)
	}
	o, err := fleet.VerifyOffer(offer, e.key.Public().(ed25519.PublicKey))
	if err != nil || o != (fleet.Offer{Fleet: e.m.Fleet, Ref: fleetRefA, Epoch: 2, Node: "node-a", NodeEnrol: fleet.HashOf(e.enrol), Key: o.Key}) {
		t.Fatalf("the offer: %+v %v", o, err)
	}
	imp, err := offsite.LoadImport(e.f.d.p, kek, fleetRefA)
	if err != nil || imp.Source != "node-b" || imp.Transfer != sealImport().Transfer || imp.Location != sealImport().Location {
		t.Fatalf("the sealed import: %v", err)
	}
	if k, err := ecdh.X25519().NewPrivateKey(imp.Key); err != nil || [32]byte(k.PublicKey().Bytes()) != o.Key {
		t.Fatalf("the sealed key is not the offer's: %v", err)
	}
	seal := func(key ed25519.PrivateKey, h fleet.BundleHeader, to [32]byte) []byte {
		t.Helper()
		b, err := fleet.SealBundle(key, h, body, to)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	good := seal(kb, h, o.Key)
	refused := func(name string, bundle []byte) {
		t.Helper()
		if gh, gb, err := sl.Open(ctx, bundle); err == nil || gb != nil || gh != (fleet.BundleHeader{}) {
			t.Errorf("%s: opened", name)
		}
	}

	// Before the offer is stored as this node's token: nothing opens.
	refused("no stored offer", good)
	e.token(fleetRefA, 2, "offer", offer)
	if gh, gb, err := sl.Open(ctx, good); err != nil || gh != h || !bytes.Equal(gb, body) {
		t.Fatalf("control: %v", err)
	}

	_, otherKey := sealImportKey(t)
	with := func(f func(*fleet.BundleHeader)) fleet.BundleHeader { x := h; f(&x); return x }
	refused("signed by a key no enrolment holds", seal(stranger, h, o.Key))
	refused("signed by another enrolled node's key", seal(kc, h, o.Key))
	refused("another enrolled node as the source", seal(kc, with(func(x *fleet.BundleHeader) { x.Source = "node-c" }), o.Key))
	refused("to another node", seal(kb, with(func(x *fleet.BundleHeader) { x.Target = "node-c" }), o.Key))
	refused("of another fleet", seal(kb, with(func(x *fleet.BundleHeader) { x.Fleet = "f2" }), o.Key))
	refused("of another project", seal(kb, with(func(x *fleet.BundleHeader) { x.Ref = fleetRefB }), o.Key))
	refused("of another epoch than the offer's", seal(kb, with(func(x *fleet.BundleHeader) { x.Epoch = 2 }), o.Key))
	refused("sealed to another key", seal(kb, h, otherKey))
	refused("not a bundle", []byte("supapace-fleet-bundle\n"))
	tampered := bytes.Clone(good)
	tampered[len(tampered)-ed25519.SignatureSize-1] ^= 1
	refused("a changed byte", tampered)

	// The source's enrolment not read now: nothing opens.
	e.down = errors.New("the store did not answer")
	refused("the source's enrolment unread", good)
	e.down = nil
	if _, _, err := sl.Open(ctx, good); err != nil {
		t.Fatalf("control, the ledger answers again: %v", err)
	}

	// A stored offer token that is not the sealed key's (the key was made
	// again): the earlier bundle no longer opens.
	offer2, err := sl.Offer(ctx, fleetRefA, 2, sealImport())
	if err != nil {
		t.Fatal(err)
	}
	refused("the key was made again; the token is the earlier offer's", good)
	o2, err := fleet.VerifyOffer(offer2, e.key.Public().(ed25519.PublicKey))
	if err != nil || o2.Key == o.Key {
		t.Fatalf("a second offer has the first one's key: %v", err)
	}
	refused("sealed to the new key while the stored offer is the earlier one", seal(kb, h, o2.Key))
	delete(e.st.tokens, engineTokenKey(fleetRefA, 2, "offer"))
	e.token(fleetRefA, 2, "offer", offer2)
	refused("a bundle sealed to the earlier offer", good)
	if _, _, err := sl.Open(ctx, seal(kb, h, o2.Key)); err != nil {
		t.Fatalf("control, sealed to the new offer: %v", err)
	}

	// Forget: the key and the transfer credential are gone; again is done.
	for range 2 {
		if err := sl.Forget(ctx, fleetRefA); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := offsite.LoadImport(e.f.d.p, kek, fleetRefA); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("after Forget: %v", err)
	}
	refused("after Forget", seal(kb, h, o2.Key))
}

// An offer is made only by a node whose own enrolment a read made now judges
// valid for its key. Control: in TestSealer_OpenChecksSourceAndOffer.
func TestSealer_OfferNeedsOwnEnrolment(t *testing.T) {
	ctx := context.Background()
	e := newEngineNode(t)
	sl := newFleetSealer(e.f)
	kek, err := loadKEK(e.f.d.p.KEK())
	if err != nil {
		t.Fatal(err)
	}
	e.down = errors.New("the store did not answer")
	if b, err := sl.Offer(ctx, fleetRefA, 2, sealImport()); err == nil || b != nil {
		t.Error("an offer with the node's enrolment unread")
	}
	if _, err := offsite.LoadImport(e.f.d.p, kek, fleetRefA); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a refused offer left a sealed key: %v", err)
	}
	e.down = nil
	if b, err := sl.Offer(ctx, fleetRefA, 0, sealImport()); err == nil || b != nil {
		t.Error("an offer for epoch 0")
	}
	if b, err := sl.Offer(ctx, fleetRefA, 2, func() offsite.ImportSecrets { s := sealImport(); s.Source = "node-a"; return s }()); err == nil || b != nil {
		t.Error("an offer to import from this node itself")
	}
}
