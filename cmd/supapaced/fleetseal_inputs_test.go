package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/offsite"
)

// noImport fails the test when ref has a sealed import on the node.
func noImport(t *testing.T, e *engineNode, ref, name string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(e.f.d.p.FleetImportDir(), ref+".sealed")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s: a sealed import was left (%v)", name, err)
	}
}

// otherKeyStored puts in the node's store an enrolment of its name for a key
// that is not the node's, valid under the root: a store of another node, or
// of this node before it was initialised again.
func otherKeyStored(e *engineNode) {
	pub, _, _ := ed25519.GenerateKey(nil)
	o, err := fleet.Decode(e.enrol)
	if err != nil {
		e.t.Fatal(err)
	}
	o.PublicKey, o.Sig = pub, nil
	delete(e.st.tokens, engineTokenKey("", 0, "enrol"))
	e.token("", 0, "enrol", e.sign(e.root, *o))
}

// An offer is refused, and nothing is sealed, for a ref that is not one, an
// epoch a move cannot claim, an import from nowhere or from this node, a
// ledger whose enrolment of this node names another key, and a store whose
// enrolment is another key's. Control: the same call with good input.
func TestSealer_OfferRefusesAndSealsNothing(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name  string
		ref   string
		epoch uint64
		src   func(*offsite.ImportSecrets)
		setup func(*engineNode)
	}{
		{name: "an upper-case ref", ref: strings.ToUpper(fleetRefA), epoch: 2},
		{name: "a ref one character short", ref: fleetRefA[1:], epoch: 2},
		{name: "a ref with a path in it", ref: "../" + fleetRefA[3:], epoch: 2},
		{name: "epoch 0", ref: fleetRefA, epoch: 0},
		{name: "epoch 1, which only a create claims", ref: fleetRefA, epoch: 1},
		{name: "no source", ref: fleetRefA, epoch: 2, src: func(s *offsite.ImportSecrets) { s.Source = "" }},
		{name: "this node as the source", ref: fleetRefA, epoch: 2, src: func(s *offsite.ImportSecrets) { s.Source = "node-a" }},
		{name: "no transfer credential", ref: fleetRefA, epoch: 2, src: func(s *offsite.ImportSecrets) { s.Transfer = offsite.Credential{} }},
		{name: "the ledger enrols this node under another key", ref: fleetRefA, epoch: 2, setup: func(e *engineNode) {
			pub, _, _ := ed25519.GenerateKey(nil)
			o, _ := fleet.Decode(e.enrol)
			o.PublicKey, o.Sig = pub, nil
			e.ledger[fleet.EnrolKey(e.m.Node)] = [][]byte{e.sign(e.root, *o)}
		}},
		{name: "the store holds another key's enrolment", ref: fleetRefA, epoch: 2, setup: otherKeyStored},
	} {
		e := newEngineNode(t)
		sl := newFleetSealer(e.f)
		if c.setup != nil {
			c.setup(e)
		}
		src := sealImport()
		if c.src != nil {
			c.src(&src)
		}
		if b, err := sl.Offer(ctx, c.ref, c.epoch, src); err == nil || b != nil {
			t.Errorf("%s: an offer was made", c.name)
		}
		if refRE := len(c.ref) == len(fleetRefA) && c.ref == strings.ToLower(c.ref); refRE {
			noImport(t, e, c.ref, c.name)
		}
	}
	// Control.
	e := newEngineNode(t)
	if b, err := newFleetSealer(e.f).Offer(ctx, fleetRefA, 2, sealImport()); err != nil || b == nil {
		t.Fatalf("control: %v", err)
	}
}

// A node offers for no epoch beyond the highest one a claim is judged at
// with nothing known: its claim there could not be judged by any node that
// holds no claim of its own under it. Control: the highest one is offered.
func TestSealer_OfferBeyondTheClaimCeiling(t *testing.T) {
	ctx := context.Background()
	e := newEngineNode(t)
	sl := newFleetSealer(e.f)
	if b, err := sl.Offer(ctx, fleetRefA, fleet.MaxClaimEpoch, sealImport()); err != nil || b == nil {
		t.Fatalf("control, at the ceiling: %v", err)
	}
	if b, err := sl.Offer(ctx, fleetRefB, fleet.MaxClaimEpoch+1, sealImport()); err == nil || b != nil {
		t.Errorf("an offer for epoch %d was signed", fleet.MaxClaimEpoch+1)
	}
	noImport(t, e, fleetRefB, "beyond the ceiling")
}

// failing reads the ledger as the engine node does, except that a read
// naming any key for which fail is true does not answer.
func (e *engineNode) failing(fail func(string) bool) {
	e.f.read = func(ctx context.Context, m offsite.FleetMember, s offsite.FleetSecrets, keys []string) ([]jobio.LedgerKey, error) {
		if slices.ContainsFunc(keys, fail) {
			return nil, errors.New("the store did not answer")
		}
		return e.read(ctx, m, s, keys)
	}
}

// The source seals nothing when whether its target is declared lost is not
// read, nothing from a store whose enrolment is another key's, nothing whose
// header is not a bundle header (epoch 0 among them) and nothing over a
// bundle's bound. Control: the same seal with the ledger answering.
func TestSealer_SealRefusesTheUnreadAndTheMalformed(t *testing.T) {
	ctx := context.Background()
	e := newEngineNode(t)
	sl := newFleetSealer(e.f)
	kb := e.other("node-b")
	_, pub := sealImportKey(t)
	h := sealHeader(e, "node-a", "node-b")
	good := fleet.Offer{Fleet: e.m.Fleet, Ref: fleetRefA, Epoch: 2, Node: "node-b", NodeEnrol: e.enrolHash("node-b"), Key: pub}
	body := []byte(`{"dek":"x"}`)
	if _, err := sl.Seal(ctx, h, body, e.offerBy(kb, good)); err != nil {
		t.Fatalf("control: %v", err)
	}

	lk := fleet.LostKey("node-b")
	e.failing(func(k string) bool { return k == lk })
	if b, err := sl.Seal(ctx, h, body, e.offerBy(kb, good)); err == nil || b != nil {
		t.Error("sealed with the target's declaration unread")
	}
	e.f.read = e.read

	zero := h
	zero.Epoch = 0
	if b, err := sl.Seal(ctx, zero, body, e.offerBy(kb, func() fleet.Offer { o := good; o.Epoch = 1; return o }())); err == nil || b != nil {
		t.Error("sealed a header at epoch 0")
	}
	bad := h
	bad.Ref = strings.ToUpper(fleetRefA)
	if b, err := sl.Seal(ctx, bad, body, e.offerBy(kb, good)); err == nil || b != nil {
		t.Error("sealed a header whose ref is not one")
	}
	if b, err := sl.Seal(ctx, h, make([]byte, fleet.MaxBundle), e.offerBy(kb, good)); err == nil || b != nil {
		t.Error("sealed a body over the bound")
	}
	// Another fleet's header, with an offer the target's key signed for it.
	f2 := h
	f2.Fleet = "f2"
	if b, err := sl.Seal(ctx, f2, body, e.offerBy(kb, func() fleet.Offer { o := good; o.Fleet = "f2"; return o }())); err == nil || b != nil {
		t.Error("sealed a bundle of another fleet")
	}
	trunc := e.offerBy(kb, good)
	if b, err := sl.Seal(ctx, h, body, trunc[:len(trunc)-2]); err == nil || b != nil {
		t.Error("sealed to a truncated offer")
	}

	otherKeyStored(e)
	if b, err := sl.Seal(ctx, h, body, e.offerBy(kb, good)); err == nil || b != nil {
		t.Error("sealed from a store whose enrolment is another key's")
	}
}

// openWorld is a target with an offer made and stored for a bundle of
// node-b at epoch 1, and that bundle.
func openWorld(t *testing.T) (*engineNode, *fleetSealer, []byte, ed25519.PrivateKey) {
	t.Helper()
	ctx := context.Background()
	e := newEngineNode(t)
	sl := newFleetSealer(e.f)
	kb := e.other("node-b")
	offer, err := sl.Offer(ctx, fleetRefA, 2, sealImport())
	if err != nil {
		t.Fatal(err)
	}
	e.token(fleetRefA, 2, "offer", offer)
	o, err := fleet.VerifyOffer(offer, e.key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	b, err := fleet.SealBundle(kb, sealHeader(e, "node-b", "node-a"), []byte(`{"dek":"x"}`), o.Key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sl.Open(ctx, b); err != nil {
		t.Fatalf("control: %v", err)
	}
	return e, sl, b, kb
}

// The target opens nothing when its sealed import file is cut short, has a
// changed byte, or is another project's file put in its place; when the
// stored offer is not its own bytes; when its store's enrolment is another
// key's; or when the bundle is cut short. Each case on its own node, whose
// control opens.
func TestSealer_OpenRefusesATamperedImportOrOffer(t *testing.T) {
	ctx := context.Background()
	file := func(e *engineNode, ref string) string {
		return filepath.Join(e.f.d.p.FleetImportDir(), ref+".sealed")
	}
	rewrite := func(t *testing.T, path string, f func([]byte) []byte) {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, f(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, spoil := range map[string]func(t *testing.T, e *engineNode, sl *fleetSealer, b []byte) []byte{
		"the import file cut short": func(t *testing.T, e *engineNode, _ *fleetSealer, b []byte) []byte {
			rewrite(t, file(e, fleetRefA), func(x []byte) []byte { return x[:len(x)/2] })
			return b
		},
		"a changed byte in the import file": func(t *testing.T, e *engineNode, _ *fleetSealer, b []byte) []byte {
			rewrite(t, file(e, fleetRefA), func(x []byte) []byte { x[len(x)-3] ^= 1; return x })
			return b
		},
		"another project's import file in its place": func(t *testing.T, e *engineNode, sl *fleetSealer, b []byte) []byte {
			if _, err := sl.Offer(ctx, fleetRefB, 2, sealImport()); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(file(e, fleetRefB), file(e, fleetRefA)); err != nil {
				t.Fatal(err)
			}
			return b
		},
		"the import file empty": func(t *testing.T, e *engineNode, _ *fleetSealer, b []byte) []byte {
			rewrite(t, file(e, fleetRefA), func([]byte) []byte { return nil })
			return b
		},
		"a stored offer with a changed byte": func(t *testing.T, e *engineNode, _ *fleetSealer, b []byte) []byte {
			k := engineTokenKey(fleetRefA, 2, "offer")
			tok := e.st.tokens[k]
			tok.Body = bytes.Clone(tok.Body)
			tok.Body[len(tok.Body)-3] ^= 1
			e.st.tokens[k] = tok
			return b
		},
		"a stored offer of another node": func(t *testing.T, e *engineNode, _ *fleetSealer, b []byte) []byte {
			k := engineTokenKey(fleetRefA, 2, "offer")
			o, err := fleet.VerifyOffer(e.st.tokens[k].Body, e.key.Public().(ed25519.PublicKey))
			if err != nil {
				t.Fatal(err)
			}
			kc := e.other("node-c")
			tok := e.st.tokens[k]
			tok.Body = e.offerBy(kc, o)
			e.st.tokens[k] = tok
			return b
		},
		"the store holds another key's enrolment": func(t *testing.T, e *engineNode, _ *fleetSealer, b []byte) []byte {
			otherKeyStored(e)
			return b
		},
		"the bundle cut short": func(t *testing.T, _ *engineNode, _ *fleetSealer, b []byte) []byte {
			return b[:len(b)-1]
		},
		"the bundle's header alone": func(t *testing.T, _ *engineNode, _ *fleetSealer, b []byte) []byte {
			return b[:bytes.Index(b, []byte("\n\n"))+2]
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, sl, b, _ := openWorld(t)
			b = spoil(t, e, sl, b)
			if h, body, err := sl.Open(ctx, b); err == nil || body != nil || h != (fleet.BundleHeader{}) {
				t.Errorf("opened")
			}
		})
	}
}

// Forget takes only a ref: anything else is refused and removes nothing.
func TestSealer_ForgetTakesOnlyARef(t *testing.T) {
	ctx := context.Background()
	e, sl, _, _ := openWorld(t)
	for _, bad := range []string{"", "../" + fleetRefA, strings.ToUpper(fleetRefA), fleetRefA + "/", fleetRefA + ".sealed", "*"} {
		if err := sl.Forget(ctx, bad); err == nil {
			t.Errorf("Forget(%q) was taken", bad)
		}
	}
	kek, err := loadKEK(e.f.d.p.KEK())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := offsite.LoadImport(e.f.d.p, kek, fleetRefA); err != nil {
		t.Fatalf("the import is gone after refused calls: %v", err)
	}
}

// Offers, seals and opens run at once on one node without a data race, each
// with its own answer: every offer's key is its own, every bundle opens.
func TestSealer_ConcurrentCalls(t *testing.T) {
	ctx := context.Background()
	e, sl, bundle, kb := openWorld(t)
	var mu sync.Mutex
	e.f.read = func(ctx context.Context, m offsite.FleetMember, s offsite.FleetSecrets, keys []string) ([]jobio.LedgerKey, error) {
		mu.Lock()
		defer mu.Unlock()
		return e.read(ctx, m, s, keys)
	}
	_, pub := sealImportKey(t)
	src := sealHeader(e, "node-a", "node-b")
	src.Ref = fleetRefC
	offer := e.offerBy(kb, fleet.Offer{Fleet: e.m.Fleet, Ref: fleetRefC, Epoch: 2, Node: "node-b", NodeEnrol: e.enrolHash("node-b"), Key: pub})
	refs := []string{fleetRefB, fleetRefD, fleetRefE}
	keys := make([][32]byte, len(refs))
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i, r := range refs {
		wg.Add(3)
		go func() {
			defer wg.Done()
			b, err := sl.Offer(ctx, r, 2, sealImport())
			if err != nil {
				errs <- err
				return
			}
			o, err := fleet.VerifyOffer(b, e.key.Public().(ed25519.PublicKey))
			if err != nil || o.Ref != r {
				errs <- errors.New("an offer of another ref")
				return
			}
			keys[i] = o.Key
		}()
		go func() {
			defer wg.Done()
			if _, err := sl.Seal(ctx, src, []byte("b"), offer); err != nil {
				errs <- err
			}
		}()
		go func() {
			defer wg.Done()
			if _, _, err := sl.Open(ctx, bundle); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	kek, err := loadKEK(e.f.d.p.KEK())
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range refs {
		imp, err := offsite.LoadImport(e.f.d.p, kek, r)
		if err != nil {
			t.Fatalf("%s: %v", r, err)
		}
		k, err := ecdh.X25519().NewPrivateKey(imp.Key)
		if err != nil || [32]byte(k.PublicKey().Bytes()) != keys[i] {
			t.Errorf("%s: the sealed key is not its offer's", r)
		}
	}
}

// The offer stored for the epoch after the bundle's must be for that epoch:
// this node's own offer for a later epoch, stored in its place and for the
// key the import holds, opens nothing. Control: stored at its own epoch, the
// same offer opens a bundle of the epoch before it.
func TestSealer_OpenRefusesAnOfferOfAnotherEpoch(t *testing.T) {
	ctx := context.Background()
	e, sl, _, kb := openWorld(t)
	later, err := sl.Offer(ctx, fleetRefA, 3, sealImport())
	if err != nil {
		t.Fatal(err)
	}
	o, err := fleet.VerifyOffer(later, e.key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	delete(e.st.tokens, engineTokenKey(fleetRefA, 2, "offer"))
	e.token(fleetRefA, 2, "offer", later)
	h := sealHeader(e, "node-b", "node-a")
	b, err := fleet.SealBundle(kb, h, []byte("x"), o.Key)
	if err != nil {
		t.Fatal(err)
	}
	if _, body, err := sl.Open(ctx, b); err == nil || body != nil {
		t.Error("a bundle of epoch 1 opened under an offer for epoch 3")
	}
	e.token(fleetRefA, 3, "offer", later)
	h.Epoch = 2
	if b, err = fleet.SealBundle(kb, h, []byte("x"), o.Key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sl.Open(ctx, b); err != nil {
		t.Fatalf("control: %v", err)
	}
}
