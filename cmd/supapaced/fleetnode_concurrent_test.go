package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/store"
)

// engineLockedStore is the engine's store behind one lock, for concurrent use.
type engineLockedStore struct {
	mu        sync.Mutex
	m         *memFleetStore
	published map[string]int
}

func (s *engineLockedStore) ListProjects(ctx context.Context) ([]store.Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.ListProjects(ctx)
}
func (s *engineLockedStore) GetProject(ctx context.Context, ref string) (store.Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.GetProject(ctx, ref)
}
func (s *engineLockedStore) PutFleetToken(ctx context.Context, t store.FleetToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.PutFleetToken(ctx, t)
}
func (s *engineLockedStore) GetFleetToken(ctx context.Context, ref string, epoch int64, kind string) (store.FleetToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.GetFleetToken(ctx, ref, epoch, kind)
}
func (s *engineLockedStore) MarkFleetTokenPublished(ctx context.Context, ref string, epoch int64, kind string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.published == nil {
		s.published = map[string]int{}
	}
	s.published[engineTokenKey(ref, epoch, kind)]++
	return s.m.MarkFleetTokenPublished(ctx, ref, epoch, kind)
}
func (s *engineLockedStore) SetOwnerEpoch(ctx context.Context, ref string, epoch int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.SetOwnerEpoch(ctx, ref, epoch)
}
func (s *engineLockedStore) epoch(ref string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.projects[ref].OwnerEpoch
}
func (s *engineLockedStore) has(ref string, epoch int64, kind string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.m.tokens[engineTokenKey(ref, epoch, kind)]
	return ok
}

// engineLockedLedger is a ledger in memory behind one lock: down fails every read;
// drop leaves keys out of the answer.
type engineLockedLedger struct {
	mu    sync.Mutex
	keys  map[string][][]byte
	down  bool
	drop  map[string]bool
	reads atomic.Int64
}

func (l *engineLockedLedger) put(t *testing.T, b []byte) {
	t.Helper()
	o, err := fleet.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	l.raw(o.Key, b)
}
func (l *engineLockedLedger) raw(key string, b []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keys[key] = append(l.keys[key], b)
}
func (l *engineLockedLedger) set(down bool, drop ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.down, l.drop = down, map[string]bool{}
	for _, k := range drop {
		l.drop[k] = true
	}
}
func (l *engineLockedLedger) read(_ context.Context, _ offsite.FleetMember, _ offsite.FleetSecrets, keys []string) ([]jobio.LedgerKey, error) {
	l.reads.Add(1)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.down {
		return nil, errors.New("no answer")
	}
	var out []jobio.LedgerKey
	for _, k := range keys {
		if l.drop[k] {
			continue
		}
		lk := jobio.LedgerKey{Key: k}
		for j, b := range l.keys[k] {
			lk.Versions = append(lk.Versions, jobio.LedgerVersion{VersionID: fmt.Sprintf("v%d", j+1), Size: int64(len(b)), Body: b})
		}
		out = append(out, lk)
	}
	return out, nil
}

// engineLockedNode is an engineNode whose store and ledger are the locked fakes above.
type engineLockedNode struct {
	*engineNode
	s *engineLockedStore
	l *engineLockedLedger
}

func newEngineLockedNode(t *testing.T) *engineLockedNode {
	e := newEngineNode(t)
	n := &engineLockedNode{engineNode: e, s: &engineLockedStore{m: e.st}, l: &engineLockedLedger{keys: map[string][][]byte{}, drop: map[string]bool{}}}
	for k, vs := range e.ledger {
		for _, b := range vs {
			n.l.raw(k, b)
		}
	}
	e.f.st, e.f.read = n.s, n.l.read
	return n
}

func (n *engineLockedNode) signed(o fleet.Object) []byte {
	n.t.Helper()
	b, err := n.f.Sign(context.Background(), o)
	if err != nil {
		n.t.Fatal(err)
	}
	return b
}

// claimedAt gives the node ref at epoch 1: row, stored token, ledger.
func (n *engineLockedNode) claimedAt(ref string) []byte {
	n.t.Helper()
	b := n.signed(fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 1, Kind: fleet.KindCreate})
	n.token(ref, 1, "claim", b)
	n.l.put(n.t, b)
	n.st.project(ref, "active", 1)
	return b
}

// otherNode enrols name in the ledger and returns its key and enrolment.
func (n *engineLockedNode) otherNode(name string) (ed25519.PrivateKey, []byte) {
	n.t.Helper()
	pub, key, _ := ed25519.GenerateKey(nil)
	o, err := fleet.Decode(n.enrol)
	if err != nil {
		n.t.Fatal(err)
	}
	o.Node, o.PublicKey, o.Sig = name, pub, nil
	b := n.sign(n.root, *o)
	n.l.put(n.t, b)
	return key, b
}

func (n *engineLockedNode) gateOf(ref string, epoch uint64) fleet.GateResult {
	n.t.Helper()
	g, err := n.f.Gate(context.Background(), ref, epoch)
	if err != nil {
		n.t.Fatal(err)
	}
	return g
}

// A row whose stored claim is missing, garbage, another key's in this node's
// name, or this key's for another fleet, ref or epoch is foreign, and the
// gate reads nothing. Control: its own claim is judged and passes.
func TestFleetNode_ForeignNeedsNoRead(t *testing.T) {
	n := newEngineLockedNode(t)
	own := n.claimedAt(fleetRefA)
	n.l.reads.Store(0)
	if g := n.gateOf(fleetRefA, 1); g.State != fleet.GatePass || n.l.reads.Load() == 0 {
		t.Fatalf("control: %+v after %d reads", g, n.l.reads.Load())
	}
	_, stranger, _ := ed25519.GenerateKey(nil)
	ownObj, _ := fleet.Decode(own)
	bad := map[string][]byte{
		"none":      nil,
		"garbage":   []byte("garbage"),
		"stranger":  n.as("node-a", stranger, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefB, Epoch: 1, Kind: fleet.KindCreate}),
		"other ref": own, // node-a's claim of ref A stored as ref B's
	}
	o := *ownObj
	o.Fleet, o.Ref, o.Sig = "f2", fleetRefB, nil
	bad["other fleet"] = n.sign(n.key, o)
	o = *ownObj
	o.Ref, o.Epoch, o.Kind, o.Auth, o.Sig = fleetRefB, 2, fleet.KindAdopt, fleet.Hash{1}, nil
	bad["other epoch"] = n.sign(n.key, o)
	for name, b := range bad {
		n.st.tokens = map[string]store.FleetToken{}
		n.l.keys[fleet.ProjectKey(fleet.TypeClaim, fleetRefB, 1)] = nil
		if b != nil {
			n.token(fleetRefB, 1, "claim", b)
			n.l.raw(fleet.ProjectKey(fleet.TypeClaim, fleetRefB, 1), b)
		}
		n.st.project(fleetRefB, "active", 1)
		n.l.reads.Store(0)
		if g := n.gateOf(fleetRefB, 1); g.State != fleet.GateForeign || n.l.reads.Load() != 0 {
			t.Errorf("%s: %+v after %d reads", name, g, n.l.reads.Load())
		}
	}
	// Epoch 0 has no gate: an error, never a pass.
	if g, err := n.f.Gate(context.Background(), fleetRefA, 0); err == nil {
		t.Errorf("epoch 0: %+v", g)
	}
}

// An unanswered or partial read waits: never a fence, never a pass.
func TestFleetNode_UnansweredReadWaits(t *testing.T) {
	n := newEngineLockedNode(t)
	c := n.claimedAt(fleetRefA)
	keys := fleet.GateKeys(fleet.GateInput{Self: "node-a", Ref: fleetRefA, Epoch: 1})
	n.l.set(true)
	if g := n.gateOf(fleetRefA, 1); g.State != fleet.GateWait {
		t.Errorf("ledger down: %+v", g)
	}
	for _, k := range keys {
		n.l.set(false, k)
		if g := n.gateOf(fleetRefA, 1); g.State != fleet.GateWait {
			t.Errorf("%s left out: %+v", k, g)
		}
	}
	// The release valid but left out of the answer: wait, not pass.
	n.l.put(t, n.signed(fleet.Object{Type: fleet.TypeRelease, Ref: fleetRefA, Epoch: 1, Target: "node-b", Auth: fleet.HashOf(c), LSN: "0/1"}))
	n.l.set(false, keys[2])
	if g := n.gateOf(fleetRefA, 1); g.State != fleet.GateWait {
		t.Errorf("valid release left out: %+v", g)
	}
	n.l.set(false)
	if g := n.gateOf(fleetRefA, 1); g.State != fleet.GateFence || g.Cause != keys[2] {
		t.Errorf("valid release read: %+v", g)
	}
}

// The stored claim is not believed over the ledger: garbage first at its key
// makes the key's object invalid, and the gate waits.
func TestFleetNode_StoredClaimNotOverLedger(t *testing.T) {
	n := newEngineLockedNode(t)
	b := n.signed(fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefA, Epoch: 1, Kind: fleet.KindCreate})
	n.token(fleetRefA, 1, "claim", b)
	n.st.project(fleetRefA, "active", 1)
	n.l.raw(fleet.ProjectKey(fleet.TypeClaim, fleetRefA, 1), []byte("garbage"))
	n.l.put(t, b)
	if g := n.gateOf(fleetRefA, 1); g.State != fleet.GateWait {
		t.Errorf("garbage before the stored claim: %+v", g)
	}
	// Another node's valid claim first: wait.
	kb, _ := n.otherNode("node-b")
	mine := n.signed(fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefB, Epoch: 1, Kind: fleet.KindCreate})
	n.token(fleetRefB, 1, "claim", mine)
	n.st.project(fleetRefB, "active", 1)
	n.l.put(t, n.asIn("node-b", kb, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefB, Epoch: 1, Kind: fleet.KindCreate}))
	n.l.put(t, mine)
	if g := n.gateOf(fleetRefB, 1); g.State != fleet.GateWait {
		t.Errorf("another node's claim first: %+v", g)
	}
}

func (n *engineLockedNode) asIn(name string, key ed25519.PrivateKey, o fleet.Object) []byte {
	n.t.Helper()
	o.Fleet, o.Signer, o.SignerEnrol = n.m.Fleet, name, fleet.HashOf(n.l.keys[fleet.EnrolKey(name)][0])
	return n.sign(key, o)
}

// The node's own declaration, read valid by any read (Judge, not only Gate),
// is stored, and from then on no gate passes with or without the ledger.
// A declaration of another node, or one naming another enrolment, is neither
// stored nor a fence.
func TestFleetNode_DeclarationStoredByAnyRead(t *testing.T) {
	n := newEngineLockedNode(t)
	n.claimedAt(fleetRefA)
	lk := fleet.LostKey("node-a")
	// Not valid: names another enrolment.
	wrong := n.sign(n.root, fleet.Object{Type: fleet.TypeLost, Fleet: n.m.Fleet, Node: "node-a", Enrol: fleet.Hash{9}})
	n.l.raw(lk, wrong)
	if g := n.gateOf(fleetRefA, 1); g.State != fleet.GatePass || n.s.has("", 0, "lost") {
		t.Errorf("a declaration of another enrolment: %+v, stored %v", g, n.s.has("", 0, "lost"))
	}
	// Not signed by the root.
	bad := n.sign(n.key, fleet.Object{Type: fleet.TypeLost, Fleet: n.m.Fleet, Node: "node-a", Enrol: fleet.HashOf(n.enrol)})
	n.l.raw(lk, bad)
	if g := n.gateOf(fleetRefA, 1); g.State != fleet.GatePass || n.s.has("", 0, "lost") {
		t.Errorf("a declaration not by the root: %+v", g)
	}
	// Valid, read by Judge.
	n.l.raw(lk, n.declaration())
	v, err := n.f.Judge(context.Background(), lk)
	if err != nil || v[lk].State != fleet.Valid {
		t.Fatalf("judge: %+v %v", v[lk], err)
	}
	if !n.s.has("", 0, "lost") {
		t.Fatal("a valid declaration read by Judge was not stored")
	}
	// The ledger now loses it and goes down: fenced, nothing read.
	n.l.mu.Lock()
	delete(n.l.keys, lk)
	n.l.mu.Unlock()
	n.l.set(true)
	n.l.reads.Store(0)
	if g := n.gateOf(fleetRefA, 1); g.State != fleet.GateFence || n.l.reads.Load() != 0 {
		t.Errorf("stored declaration: %+v after %d reads", g, n.l.reads.Load())
	}
}

// A stored "lost" token that is another node's declaration fences nothing.
func TestFleetNode_StoredDeclarationOfAnotherNode(t *testing.T) {
	n := newEngineLockedNode(t)
	n.claimedAt(fleetRefA)
	_, eb := n.otherNode("node-b")
	n.token("", 0, "lost", n.sign(n.root, fleet.Object{Type: fleet.TypeLost, Fleet: n.m.Fleet, Node: "node-b", Enrol: fleet.HashOf(eb)}))
	if g := n.gateOf(fleetRefA, 1); g.State != fleet.GatePass {
		t.Errorf("another node's declaration stored as the node's: %+v", g)
	}
}

// Sign fills fleet, signer and enrolment itself, whatever the caller wrote;
// it signs nothing for a row whose claim at owner_epoch is another key's or
// missing; a store holding an enrolment that is garbage signs nothing; a
// ledger enrolment of another key is not stored.
func TestFleetNode_SignRefusals(t *testing.T) {
	ctx := context.Background()
	n := newEngineLockedNode(t)
	c := n.claimedAt(fleetRefA)
	b, err := n.f.Sign(ctx, fleet.Object{Type: fleet.TypeRelease, Ref: fleetRefA, Epoch: 1, Target: "node-b", Auth: fleet.HashOf(c), LSN: "0/1",
		Fleet: "f2", Signer: "node-b", SignerEnrol: fleet.Hash{3}})
	if err != nil {
		t.Fatal(err)
	}
	if o, _ := fleet.Decode(b); o.Fleet != n.m.Fleet || o.Signer != "node-a" || o.SignerEnrol != fleet.HashOf(n.enrol) {
		t.Errorf("caller's fields kept: %+v", o)
	}
	// Row at 2 whose claim 2 is another key's, claim 1 the node's: nothing
	// for epoch 1 or 2 or 3.
	_, stranger, _ := ed25519.GenerateKey(nil)
	n.token(fleetRefA, 2, "claim", n.as("node-a", stranger, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefA, Epoch: 2, Kind: fleet.KindAdopt, Auth: fleet.Hash{1}}))
	n.st.project(fleetRefA, "active", 2)
	for _, o := range []fleet.Object{
		{Type: fleet.TypeRelease, Ref: fleetRefA, Epoch: 1, Target: "node-b", Auth: fleet.HashOf(c), LSN: "0/1"},
		{Type: fleet.TypeTomb, Ref: fleetRefA, Epoch: 2, Auth: fleet.Hash{1}},
		{Type: fleet.TypeClaim, Ref: fleetRefA, Epoch: 3, Kind: fleet.KindReturn, Auth: fleet.Hash{1}},
	} {
		if _, err := n.f.Sign(ctx, o); err == nil {
			t.Errorf("signed a %s at %d under another key's claim at owner_epoch", o.Type, o.Epoch)
		}
	}
	// Row at 1 with no stored claim: nothing.
	n.st.project(fleetRefB, "active", 1)
	if _, err := n.f.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefB, Epoch: 2, Kind: fleet.KindAdopt, Auth: fleet.Hash{1}}); err == nil {
		t.Error("signed a claim above a row with no stored claim")
	}

	// A stored enrolment that is garbage: nothing is signed.
	g := newEngineLockedNode(t)
	g.token("", 0, "enrol", []byte("garbage"))
	if _, err := g.f.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefC, Epoch: 1, Kind: fleet.KindCreate}); err == nil {
		t.Error("signed over a garbage stored enrolment")
	}
	// The ledger's enrolment of this node names another key: nothing signed
	// and nothing stored.
	h := newEngineLockedNode(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	o, _ := fleet.Decode(h.enrol)
	o.PublicKey, o.Sig = pub, nil
	h.l.mu.Lock()
	h.l.keys[fleet.EnrolKey("node-a")] = [][]byte{h.sign(h.root, *o)}
	h.l.mu.Unlock()
	if _, err := h.f.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefC, Epoch: 1, Kind: fleet.KindCreate}); err == nil {
		t.Error("signed under a ledger enrolment of another key")
	}
	if h.s.has("", 0, "enrol") {
		t.Error("stored a ledger enrolment of another key")
	}
}

// claimExisting: owner_epoch only once the claim is read back valid and the
// node's; unknown, invalid, another node's: neither epoch nor published;
// other states and claimed rows untouched; again and again: no second token.
func TestFleetNode_ClaimExistingRefusals(t *testing.T) {
	ctx := context.Background()
	n := newEngineLockedNode(t)
	refs := []string{}
	for i := range 10 { // more than one read's keys
		r := fmt.Sprintf("p%019d", i)
		refs = append(refs, r)
		n.st.project(r, "active", 0)
	}
	n.st.project(fleetRefA, "parked", 0)
	n.st.project(fleetRefB, "deleted", 0)
	n.st.project(fleetRefC, "active", 2)
	signed, err := n.f.claimExisting(ctx)
	if err != nil || signed != 10 {
		t.Fatalf("first: %d %v", signed, err)
	}
	for _, r := range []string{fleetRefA, fleetRefB, fleetRefC} {
		for e := int64(0); e < 4; e++ {
			if n.s.has(r, e, "claim") {
				t.Errorf("%s: a claim at %d signed", r, e)
			}
		}
	}
	// Ledger down: nothing set, nothing signed again.
	n.l.set(true)
	if signed, err := n.f.claimExisting(ctx); err != nil || signed != 0 {
		t.Errorf("down: %d %v", signed, err)
	}
	// Published: refs[0] by another node first, refs[1] garbage first, refs[2]
	// left unanswered, the rest the node's own.
	n.l.set(false, fleet.ProjectKey(fleet.TypeClaim, refs[2], 1))
	kb, _ := n.otherNode("node-b")
	n.l.put(t, n.asIn("node-b", kb, fleet.Object{Type: fleet.TypeClaim, Ref: refs[0], Epoch: 1, Kind: fleet.KindCreate}))
	n.l.raw(fleet.ProjectKey(fleet.TypeClaim, refs[1], 1), []byte("garbage"))
	for _, r := range refs {
		tk, err := n.s.GetFleetToken(ctx, r, 1, "claim")
		if err != nil {
			t.Fatal(err)
		}
		n.l.put(t, tk.Body)
	}
	if signed, err := n.f.claimExisting(ctx); err != nil || signed != 0 {
		t.Errorf("read back: %d %v", signed, err)
	}
	for i, r := range refs {
		want := int64(1)
		if i < 3 {
			want = 0
		}
		if got := n.s.epoch(r); got != want {
			t.Errorf("%s: owner_epoch %d, want %d", r, got, want)
		}
		tk, _ := n.s.GetFleetToken(ctx, r, 1, "claim")
		if (tk.PublishedAt != nil) != (want == 1) {
			t.Errorf("%s: published %v", r, tk.PublishedAt != nil)
		}
	}
	// Again: idempotent.
	if signed, err := n.f.claimExisting(ctx); err != nil || signed != 0 {
		t.Errorf("again: %d %v", signed, err)
	}
}

// A membership file that does not load is still a membership.
func TestFleetNode_BrokenMembershipIsMember(t *testing.T) {
	n := newEngineLockedNode(t)
	os.Chmod(n.f.d.p.FleetJSON(), 0o600)
	if err := os.WriteFile(n.f.d.p.FleetJSON(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !n.f.Member() {
		t.Error("a broken membership reads as no fleet")
	}
}

// Gates run while the ledger flaps and the declaration lands: race-clean;
// once the declaration is stored, every
// gate that starts after fences.
func TestFleetNode_ConcurrentGateAndRefresh(t *testing.T) {
	ctx := context.Background()
	n := newEngineLockedNode(t)
	n.claimedAt(fleetRefA)
	n.claimedAt(fleetRefB)
	var stored atomic.Bool
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := []string{fleetRefA, fleetRefB}[i%2]
			for {
				select {
				case <-stop:
					return
				default:
				}
				after := stored.Load()
				g, err := n.f.Gate(ctx, r, 1)
				if err != nil {
					t.Error(err)
					return
				}
				if after && g.State != fleet.GateFence {
					t.Errorf("after the declaration was stored: %+v", g)
					return
				}
				if g.State == fleet.GateForeign {
					t.Errorf("foreign: %+v", g)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() { // a refresher: Judge and claimExisting beside the gates
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := n.f.Judge(ctx, fleet.ProjectKey(fleet.TypeClaim, fleetRefA, 1)); err != nil {
				t.Error(err)
			}
			if _, err := n.f.claimExisting(ctx); err != nil {
				t.Error(err)
			}
		}
	}()
	for range 20 {
		n.l.set(true)
		n.l.set(false)
	}
	n.l.put(t, n.declaration())
	for i := 0; !n.s.has("", 0, "lost"); i++ {
		if i == 200 {
			close(stop)
			wg.Wait()
			t.Fatal("the valid declaration was never stored")
		}
		if _, err := n.f.Judge(ctx, fleet.LostKey("node-a")); err != nil {
			t.Fatal(err)
		}
	}
	stored.Store(true)
	n.l.set(true)
	for range 50 {
		if g := n.gateOf(fleetRefA, 1); g.State != fleet.GateFence {
			t.Fatalf("down, declaration stored: %+v", g)
		}
	}
	close(stop)
	wg.Wait()
}

// "The first time any read finds the node's own declaration valid": a read
// that finds it valid as what another key depends on (an adoption of one of
// the node's projects) stores it too, so that a ledger gone silent right
// after does not leave the node's gates waiting instead of fenced.
func TestFleetNode_DeclarationFoundAsDependencyIsStored(t *testing.T) {
	ctx := context.Background()
	n := newEngineLockedNode(t)
	n.claimedAt(fleetRefA)
	kb, _ := n.otherNode("node-b")
	decl := n.declaration()
	n.l.put(t, decl)
	adopt := fleet.ProjectKey(fleet.TypeClaim, fleetRefA, 2)
	n.l.put(t, n.asIn("node-b", kb, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefA, Epoch: 2, Kind: fleet.KindAdopt, Auth: fleet.HashOf(decl)}))
	v, err := n.f.Judge(ctx, adopt)
	if err != nil || v[adopt].State != fleet.Valid {
		t.Fatalf("the adoption: %+v %v", v[adopt], err)
	}
	if !n.s.has("", 0, "lost") {
		t.Error("the node's own declaration was read valid (the adoption depends on it) and not stored")
	}
	// What it costs: the ledger goes silent, the node is not fenced.
	n.l.set(true)
	if g := n.gateOf(fleetRefA, 1); g.State != fleet.GateFence {
		t.Errorf("declared lost, project adopted, ledger silent: %+v", g)
	}
}

// With its claim at owner_epoch stored, the node's gate and Judge of the
// gate's keys cost one read at epoch 3: the chain below is not walked.
func TestFleetNode_StoredClaimStopsTheChain(t *testing.T) {
	ctx := context.Background()
	n := newEngineLockedNode(t)
	c1 := n.claimedAt(fleetRefA)
	kb, _ := n.otherNode("node-b")
	r1 := n.signed(fleet.Object{Type: fleet.TypeRelease, Ref: fleetRefA, Epoch: 1, Target: "node-b", Auth: fleet.HashOf(c1), LSN: "0/1"})
	n.l.put(t, r1)
	c2 := n.asIn("node-b", kb, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefA, Epoch: 2, Kind: fleet.KindMove, Auth: fleet.HashOf(r1)})
	n.l.put(t, c2)
	r2 := n.asIn("node-b", kb, fleet.Object{Type: fleet.TypeRelease, Ref: fleetRefA, Epoch: 2, Target: "node-a", Auth: fleet.HashOf(c2), LSN: "0/2"})
	n.l.put(t, r2)
	c3 := n.signed(fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefA, Epoch: 3, Kind: fleet.KindMove, Auth: fleet.HashOf(r2)})
	n.token(fleetRefA, 3, "claim", c3)
	n.l.put(t, c3)
	n.st.project(fleetRefA, "active", 3)
	n.l.reads.Store(0)
	if g := n.gateOf(fleetRefA, 3); g.State != fleet.GatePass || n.l.reads.Load() != 1 {
		t.Errorf("gate: %+v after %d reads", g, n.l.reads.Load())
	}
	n.l.reads.Store(0)
	keys := fleet.GateKeys(fleet.GateInput{Self: "node-a", Ref: fleetRefA, Epoch: 3})
	v, err := n.f.Judge(ctx, keys...)
	if err != nil || v[keys[1]].State != fleet.Valid || n.l.reads.Load() != 1 {
		t.Errorf("judge: %v %v after %d reads", v[keys[1]].State, err, n.l.reads.Load())
	}
}
