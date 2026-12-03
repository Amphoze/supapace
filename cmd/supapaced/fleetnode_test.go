package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
)

// memFleetStore is the part of the node's store the fleet engine uses, in
// memory, with the store's rules: a token's key takes one body, an epoch is
// only raised.
type memFleetStore struct {
	tokens   map[string]store.FleetToken
	projects map[string]store.Project
}

func engineTokenKey(ref string, epoch int64, kind string) string {
	return fmt.Sprintf("%s/%d/%s", ref, epoch, kind)
}

func (m *memFleetStore) ListProjects(context.Context) ([]store.Project, error) {
	var out []store.Project
	for _, p := range m.projects {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b store.Project) int { return strings.Compare(a.Ref, b.Ref) })
	return out, nil
}

func (m *memFleetStore) GetProject(_ context.Context, ref string) (store.Project, error) {
	p, ok := m.projects[ref]
	if !ok {
		return p, store.ErrNotFound
	}
	return p, nil
}

func (m *memFleetStore) PutFleetToken(_ context.Context, t store.FleetToken) error {
	k := engineTokenKey(t.Ref, t.Epoch, t.Kind)
	if old, ok := m.tokens[k]; ok {
		if !bytes.Equal(old.Body, t.Body) {
			return store.ErrConflict
		}
		return nil
	}
	m.tokens[k] = t
	return nil
}

func (m *memFleetStore) GetFleetToken(_ context.Context, ref string, epoch int64, kind string) (store.FleetToken, error) {
	t, ok := m.tokens[engineTokenKey(ref, epoch, kind)]
	if !ok {
		return t, store.ErrNotFound
	}
	return t, nil
}

func (m *memFleetStore) MarkFleetTokenPublished(_ context.Context, ref string, epoch int64, kind string) error {
	k := engineTokenKey(ref, epoch, kind)
	t, ok := m.tokens[k]
	if !ok {
		return store.ErrNotFound
	}
	if t.PublishedAt == nil {
		now := time.Now()
		t.PublishedAt = &now
		m.tokens[k] = t
	}
	return nil
}

func (m *memFleetStore) SetOwnerEpoch(_ context.Context, ref string, epoch int64) error {
	p, ok := m.projects[ref]
	if !ok {
		return store.ErrNotFound
	}
	p.OwnerEpoch = max(p.OwnerEpoch, epoch)
	m.projects[ref] = p
	return nil
}

func (m *memFleetStore) project(ref, state string, ownerEpoch int64) {
	m.projects[ref] = store.Project{Ref: ref, State: state, OwnerEpoch: ownerEpoch}
}

// engineNode is a node in a fleet with its engine: the node's real files, a
// store in memory, and a ledger in memory read in place of a ledger job.
type engineNode struct {
	t     *testing.T
	root  ed25519.PrivateKey
	m     offsite.FleetMember
	key   ed25519.PrivateKey // the node's
	enrol []byte             // its enrolment, signed by the root
	st    *memFleetStore
	// The ledger: each key's versions, oldest first. down fails every read.
	ledger map[string][][]byte
	down   error
	reads  int
	asked  []string
	f      *fleetEngine
}

const (
	fleetRefA = "aaaaaaaaaaaaaaaaaaaa"
	fleetRefB = "bbbbbbbbbbbbbbbbbbbb"
	fleetRefC = "cccccccccccccccccccc"
	fleetRefD = "dddddddddddddddddddd"
	fleetRefE = "eeeeeeeeeeeeeeeeeeee"
)

func newEngineNode(t *testing.T) *engineNode {
	t.Helper()
	n, args := fleetNode(t)
	pub, root, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	args[slices.Index(args, "--root-pub")+1] = hex.EncodeToString(pub)
	if code, _, errs := n.run("", n.setArgs()...); code != 0 {
		t.Fatalf("offsite set: %s", errs)
	}
	if code, _, errs := n.run("", args...); code != 0 {
		t.Fatalf("fleet init: %s", errs)
	}
	e := &engineNode{t: t, root: root, ledger: map[string][][]byte{},
		st: &memFleetStore{tokens: map[string]store.FleetToken{}, projects: map[string]store.Project{}}}
	e.m, _, err = offsite.LoadFleetMember(n.p)
	if err != nil {
		t.Fatal(err)
	}
	s, err := offsite.LoadFleetSecrets(n.p, n.k)
	if err != nil {
		t.Fatal(err)
	}
	e.key = s.NodeKey
	req, err := enrolmentRequest()
	if err != nil {
		t.Fatal(err)
	}
	o, err := req.Enrolment()
	if err != nil {
		t.Fatal(err)
	}
	e.enrol = e.sign(root, o)
	e.put(e.enrol)
	e.f = newFleetNode(&daemon{p: n.p, be: &backend{fleet: &ledgerJobs{}}})
	e.f.st, e.f.read = e.st, e.read
	return e
}

func (e *engineNode) sign(k ed25519.PrivateKey, o fleet.Object) []byte {
	e.t.Helper()
	b, err := fleet.Sign(k, o)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

// put appends b to the ledger as a version of its own key.
func (e *engineNode) put(b []byte) {
	e.t.Helper()
	o, err := fleet.Decode(b)
	if err != nil {
		e.t.Fatal(err)
	}
	e.ledger[o.Key] = append(e.ledger[o.Key], b)
}

func (e *engineNode) read(_ context.Context, m offsite.FleetMember, _ offsite.FleetSecrets, keys []string) ([]jobio.LedgerKey, error) {
	e.reads++
	e.asked = append(e.asked, keys...)
	if m.Node != e.m.Node || len(keys) == 0 || len(keys) > jobio.LedgerMaxKeys {
		e.t.Errorf("a read of %d keys as %q", len(keys), m.Node)
	}
	if e.down != nil {
		return nil, e.down
	}
	out := make([]jobio.LedgerKey, len(keys))
	for i, k := range keys {
		out[i].Key = k
		for j, b := range e.ledger[k] {
			out[i].Versions = append(out[i].Versions, jobio.LedgerVersion{VersionID: fmt.Sprintf("v%d", j+1), Size: int64(len(b)), Body: b})
		}
	}
	return out, nil
}

// own signs o as the node's engine does; token stores it as the node's.
func (e *engineNode) own(o fleet.Object) []byte {
	e.t.Helper()
	b, err := e.f.Sign(context.Background(), o)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *engineNode) token(ref string, epoch int64, kind string, b []byte) {
	e.t.Helper()
	if err := e.st.PutFleetToken(context.Background(), store.FleetToken{Ref: ref, Epoch: epoch, Kind: kind, Body: b}); err != nil {
		e.t.Fatal(err)
	}
}

// claimed gives the node a project it owns at epoch 1: its row, its claim
// stored and in the ledger.
func (e *engineNode) claimed(ref string) []byte {
	e.t.Helper()
	b := e.own(fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 1, Kind: fleet.KindCreate})
	e.token(ref, 1, "claim", b)
	e.put(b)
	e.st.project(ref, "active", 1)
	return b
}

// other is a second node of the fleet, enrolled in the ledger: its name and key.
func (e *engineNode) other(name string) ed25519.PrivateKey {
	e.t.Helper()
	pub, key, _ := ed25519.GenerateKey(nil)
	o, err := fleet.Decode(e.enrol)
	if err != nil {
		e.t.Fatal(err)
	}
	o.Node, o.PublicKey, o.Sig = name, pub, nil
	e.put(e.sign(e.root, *o))
	return key
}

// as signs a project's object as node name with key, under name's enrolment in the ledger.
func (e *engineNode) as(name string, key ed25519.PrivateKey, o fleet.Object) []byte {
	e.t.Helper()
	o.Fleet, o.Signer, o.SignerEnrol = e.m.Fleet, name, fleet.HashOf(e.ledger[fleet.EnrolKey(name)][0])
	return e.sign(key, o)
}

func (e *engineNode) declaration() []byte {
	return e.sign(e.root, fleet.Object{Type: fleet.TypeLost, Fleet: e.m.Fleet, Node: e.m.Node, Enrol: fleet.HashOf(e.enrol)})
}

func (e *engineNode) gate(ref string, epoch uint64) fleet.GateResult {
	e.t.Helper()
	g, err := e.f.Gate(context.Background(), ref, epoch)
	if err != nil {
		e.t.Fatal(err)
	}
	return g
}

// The node signs with the ledger unreachable once it has read its enrolment
// valid; it signs no enrolment, no declaration, and nothing for a project
// whose claim its own key did not sign.
func TestFleetNode_SignOffline(t *testing.T) {
	ctx := context.Background()
	e := newEngineNode(t)
	if !e.f.Member() || e.f.Self() != "node-a" {
		t.Fatalf("member %v, self %q", e.f.Member(), e.f.Self())
	}
	claim := fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefA, Epoch: 1, Kind: fleet.KindCreate}

	// Never read, and the ledger does not answer: nothing is signed.
	e.down = errors.New("the store did not answer")
	if _, err := e.f.Sign(ctx, claim); err == nil {
		t.Fatal("signed without an enrolment ever read")
	}
	if len(e.st.tokens) != 0 {
		t.Fatalf("stored %v", e.st.tokens)
	}
	// It answers: the enrolment is read once, kept, and the claim is signed
	// under it.
	e.down = nil
	b := e.own(claim)
	if got, err := e.st.GetFleetToken(ctx, "", 0, "enrol"); err != nil || !bytes.Equal(got.Body, e.enrol) {
		t.Fatalf("the stored enrolment: %v", err)
	}
	o, err := fleet.Decode(b)
	if err != nil || o.Fleet != "f1" || o.Signer != "node-a" || o.SignerEnrol != fleet.HashOf(e.enrol) || o.Key != fleet.ProjectKey(fleet.TypeClaim, fleetRefA, 1) {
		t.Fatalf("signed %+v: %v", o, err)
	}
	e.put(b)
	if v, err := e.f.Judge(ctx, o.Key); err != nil || v[o.Key].State != fleet.Valid || v[o.Key].Hash != fleet.HashOf(b) {
		t.Fatalf("its claim in the ledger: %+v %v", v[o.Key], err)
	}
	// Unreachable again: it signs, and reads nothing.
	e.down, e.reads = errors.New("the store did not answer"), 0
	if again := e.own(claim); !bytes.Equal(again, b) || e.reads != 0 {
		t.Fatalf("offline: %d reads, the same bytes: %v", e.reads, bytes.Equal(again, b))
	}

	// Not an enrolment, not a declaration.
	for _, o := range []fleet.Object{{Type: fleet.TypeEnrol, Node: "node-a"}, {Type: fleet.TypeLost, Node: "node-a"}, {Type: "other"}, {}} {
		if _, err := e.f.Sign(ctx, o); err == nil || !strings.Contains(err.Error(), "signs claims, releases and tombstones") {
			t.Errorf("a %q: %v", o.Type, err)
		}
	}
	// A release and a tombstone need the node's own claim of that epoch.
	rel := fleet.Object{Type: fleet.TypeRelease, Ref: fleetRefA, Epoch: 1, Target: "node-b", Auth: fleet.HashOf(b), LSN: "0/16B3748"}
	tomb := fleet.Object{Type: fleet.TypeTomb, Ref: fleetRefA, Epoch: 1, Auth: fleet.HashOf(b)}
	for _, o := range []fleet.Object{rel, tomb} {
		if _, err := e.f.Sign(ctx, o); err == nil {
			t.Errorf("signed a %s with no claim stored", o.Type)
		}
	}
	e.token(fleetRefA, 1, "claim", b)
	for _, o := range []fleet.Object{rel, tomb} {
		if got, err := e.f.Sign(ctx, o); err != nil || got == nil {
			t.Errorf("a %s under its own claim: %v", o.Type, err)
		}
	}
	// A project whose stored claim another key signed, in this node's name:
	// nothing is signed for it, at that epoch or the next.
	_, stranger, _ := ed25519.GenerateKey(nil)
	e.token(fleetRefB, 1, "claim", e.as("node-a", stranger, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefB, Epoch: 1, Kind: fleet.KindCreate}))
	e.st.project(fleetRefB, "active", 1)
	for _, o := range []fleet.Object{
		{Type: fleet.TypeClaim, Ref: fleetRefB, Epoch: 1, Kind: fleet.KindCreate},
		{Type: fleet.TypeClaim, Ref: fleetRefB, Epoch: 2, Kind: fleet.KindReturn, Auth: fleet.Hash{1}},
		{Type: fleet.TypeRelease, Ref: fleetRefB, Epoch: 1, Target: "node-b", Auth: fleet.Hash{1}, LSN: "0/16B3748"},
		{Type: fleet.TypeTomb, Ref: fleetRefB, Epoch: 1, Auth: fleet.Hash{1}},
	} {
		if _, err := e.f.Sign(ctx, o); err == nil || !strings.Contains(err.Error(), "not held under a claim") {
			t.Errorf("a %s at %d for another key's project: %v", o.Type, o.Epoch, err)
		}
	}
	// Control: the next claim of a project it holds under its own.
	e.st.project(fleetRefA, "active", 1)
	if _, err := e.f.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefA, Epoch: 2, Kind: fleet.KindReturn, Auth: fleet.Hash{1}}); err != nil {
		t.Errorf("the next claim of its own project: %v", err)
	}
	// A row that holds an epoch with no claim stored at it.
	e.st.project(fleetRefC, "active", 3)
	if _, err := e.f.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefC, Epoch: 4, Kind: fleet.KindReturn, Auth: fleet.Hash{1}}); err == nil {
		t.Error("signed for a row whose claim is missing")
	}
}

// A store that holds another key's enrolment signs nothing; an enrolment in
// the ledger that names another key is never kept; a membership file that
// does not load is still a membership.
func TestFleetNode_AnotherKey(t *testing.T) {
	ctx := context.Background()
	claim := fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefA, Epoch: 1, Kind: fleet.KindCreate}

	// This node's name enrolled with another key.
	theirs := func(e *engineNode) []byte {
		pub, _, _ := ed25519.GenerateKey(nil)
		o, _ := fleet.Decode(e.enrol)
		o.PublicKey, o.Sig = pub, nil
		return e.sign(e.root, *o)
	}
	e := newEngineNode(t)
	e.token("", 0, "enrol", theirs(e))
	if _, err := e.f.Sign(ctx, claim); err == nil || !strings.Contains(err.Error(), "not of this node's key") || e.reads != 0 {
		t.Errorf("a store with another key's enrolment: %v after %d reads", err, e.reads)
	}

	e = newEngineNode(t)
	e.ledger[fleet.EnrolKey("node-a")] = [][]byte{theirs(e)}
	if _, err := e.f.Sign(ctx, claim); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Errorf("the ledger's enrolment names another key: %v", err)
	}
	if _, err := e.st.GetFleetToken(ctx, "", 0, "enrol"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("another key's enrolment was kept: %v", err)
	}
	// Garbage at the node's enrolment key: nothing kept, nothing signed.
	e.ledger[fleet.EnrolKey("node-a")] = [][]byte{[]byte("not an object"), e.enrol}
	if _, err := e.f.Sign(ctx, claim); err == nil || len(e.st.tokens) != 0 {
		t.Errorf("an enrolment that is not the key's object: %v, stored %d", err, len(e.st.tokens))
	}

	if err := os.WriteFile(paths.FleetJSON(), []byte("{"), 0o644); err != nil {
		if err = os.Chmod(paths.FleetJSON(), 0o644); err == nil {
			err = os.WriteFile(paths.FleetJSON(), []byte("{"), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !e.f.Member() {
		t.Error("a membership that does not load: not a member")
	}
	if _, err := e.f.Gate(ctx, fleetRefA, 1); err == nil {
		t.Error("a membership that does not load: the gate answered")
	}
	if err := os.Remove(paths.FleetJSON()); err != nil {
		t.Fatal(err)
	}
	if e.f.Member() || e.f.Self() != "" {
		t.Error("no membership file: a member")
	}
}

// The node's gate over its store and the ledger: its own claim passes; a
// row with no claim of its own key is foreign without a read; a valid
// release fences; a ledger that does not answer waits.
func TestFleetNode_Gate(t *testing.T) {
	ctx := context.Background()
	e := newEngineNode(t)
	e.claimed(fleetRefA)
	e.reads = 0
	if g := e.gate(fleetRefA, 1); g.State != fleet.GatePass || e.reads != 1 || len(e.asked) == 0 {
		t.Fatalf("its own project: %+v after %d reads", g, e.reads)
	}
	if _, err := e.f.Gate(ctx, fleetRefA, 0); err == nil {
		t.Error("a gate at epoch 0")
	}

	// No answer: it waits, on a key, with no error.
	e.down, e.reads = errors.New("the store did not answer"), 0
	if g := e.gate(fleetRefA, 1); g.State != fleet.GateWait || g.Cause == fleet.CauseOwnClaim || e.reads != 1 {
		t.Fatalf("no answer: %+v after %d reads", g, e.reads)
	}
	if v, err := e.f.Judge(ctx, fleet.ProjectKey(fleet.TypeClaim, fleetRefA, 1)); err != nil || v[fleet.ProjectKey(fleet.TypeClaim, fleetRefA, 1)].State != fleet.Unknown {
		t.Fatalf("no answer, a judgement: %+v %v", v, err)
	}
	e.down = nil

	// Foreign: no claim stored for the row's epoch, or another key's; no read.
	e.st.project(fleetRefB, "active", 1)
	e.reads = 0
	if g := e.gate(fleetRefB, 1); g.State != fleet.GateForeign || e.reads != 0 {
		t.Fatalf("no claim stored: %+v after %d reads", g, e.reads)
	}
	_, stranger, _ := ed25519.GenerateKey(nil)
	theirs := e.as("node-a", stranger, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefB, Epoch: 1, Kind: fleet.KindCreate})
	e.token(fleetRefB, 1, "claim", theirs)
	e.put(theirs)
	if g := e.gate(fleetRefB, 1); g.State != fleet.GateForeign || e.reads != 0 {
		t.Fatalf("another key's claim: %+v after %d reads", g, e.reads)
	}
	// Another node's valid claim in the ledger at the key of a claim of its
	// own: it waits.
	bKey := e.other("node-b")
	e.put(e.as("node-b", bKey, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefC, Epoch: 1, Kind: fleet.KindCreate}))
	mine := e.own(fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefC, Epoch: 1, Kind: fleet.KindCreate})
	e.token(fleetRefC, 1, "claim", mine)
	e.put(mine)
	e.st.project(fleetRefC, "provisioning", 0)
	if g := e.gate(fleetRefC, 1); g.State != fleet.GateWait || g.Cause != fleet.CauseOwnClaim {
		t.Fatalf("another node's claim at the key: %+v", g)
	}

	// A claim of a later epoch that is in the ledger and not valid there does
	// not pass on being the node's own: the row does not hold that epoch.
	bad := e.own(fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefA, Epoch: 2, Kind: fleet.KindReturn, Auth: fleet.Hash{1}})
	e.token(fleetRefA, 2, "claim", bad)
	e.ledger[fleet.ProjectKey(fleet.TypeClaim, fleetRefA, 2)] = [][]byte{bad}
	if g := e.gate(fleetRefA, 2); g.State != fleet.GateWait || g.Cause != fleet.CauseOwnClaim ||
		!slices.Equal(g.Reported, []string{fleet.ProjectKey(fleet.TypeClaim, fleetRefA, 2)}) {
		t.Fatalf("an unauthorised claim of its own: %+v", g)
	}
	// Reported at the epoch it holds, and no fence: the object is not valid.
	if g := e.gate(fleetRefA, 1); g.State != fleet.GatePass || !slices.Equal(g.Reported, []string{fleet.ProjectKey(fleet.TypeClaim, fleetRefA, 2)}) {
		t.Fatalf("an invalid next claim: %+v", g)
	}

	// A valid release of its own fences, in one read; so does a tombstone.
	c := e.claimed(fleetRefD)
	e.put(e.own(fleet.Object{Type: fleet.TypeRelease, Ref: fleetRefD, Epoch: 1, Target: "node-b", Auth: fleet.HashOf(c), LSN: "0/16B3748"}))
	e.reads = 0
	if g := e.gate(fleetRefD, 1); g.State != fleet.GateFence || g.Cause != fleet.ProjectKey(fleet.TypeRelease, fleetRefD, 1) || e.reads != 1 {
		t.Fatalf("a valid release: %+v after %d reads", g, e.reads)
	}
	c = e.claimed(fleetRefE)
	e.put(e.own(fleet.Object{Type: fleet.TypeTomb, Ref: fleetRefE, Epoch: 1, Auth: fleet.HashOf(c)}))
	if g := e.gate(fleetRefE, 1); g.State != fleet.GateFence || g.Cause != fleet.ProjectKey(fleet.TypeTomb, fleetRefE, 1) {
		t.Fatalf("a valid tombstone: %+v", g)
	}
}

// A node whose declaration is in the ledger passes no gate, by the read;
// from that read on it holds the declaration and passes none without a read,
// whatever the ledger then says. The same ledger without it passes.
func TestFleetNode_GateOwnDeclaration(t *testing.T) {
	ctx := context.Background()
	e := newEngineNode(t)
	e.claimed(fleetRefA)
	if g := e.gate(fleetRefA, 1); g.State != fleet.GatePass {
		t.Fatalf("without the declaration: %+v", g)
	}
	if _, err := e.st.GetFleetToken(ctx, "", 0, "lost"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a declaration stored with none in the ledger: %v", err)
	}
	lost := e.declaration()
	lk := fleet.LostKey("node-a")
	e.ledger[lk] = [][]byte{[]byte("not an object"), lost}
	if g := e.gate(fleetRefA, 1); g.State != fleet.GateFence || g.Cause != lk {
		t.Fatalf("with the declaration: %+v", g)
	}
	if got, err := e.st.GetFleetToken(ctx, "", 0, "lost"); err != nil || !bytes.Equal(got.Body, lost) {
		t.Fatalf("the stored declaration: %v", err)
	}
	// Withdrawn from the ledger, and the ledger gone: still no gate, no read.
	delete(e.ledger, lk)
	e.down, e.reads = errors.New("the store did not answer"), 0
	if g := e.gate(fleetRefA, 1); g.State != fleet.GateFence || g.Cause != lk || e.reads != 0 {
		t.Fatalf("the stored declaration: %+v after %d reads", g, e.reads)
	}

	// Any read that finds it valid stores it, a judgement by name too.
	e = newEngineNode(t)
	e.claimed(fleetRefA)
	e.put(e.declaration())
	if v, err := e.f.Judge(ctx, lk); err != nil || v[lk].State != fleet.Valid {
		t.Fatalf("judged: %+v %v", v, err)
	}
	e.reads = 0
	if g := e.gate(fleetRefA, 1); g.State != fleet.GateFence || e.reads != 0 {
		t.Fatalf("after a judgement: %+v after %d reads", g, e.reads)
	}

	// Stored bytes that are not a valid declaration of this node fence
	// nothing: the read decides.
	e = newEngineNode(t)
	e.claimed(fleetRefA)
	other := e.sign(e.root, fleet.Object{Type: fleet.TypeLost, Fleet: e.m.Fleet, Node: "node-b", Enrol: fleet.HashOf(e.enrol)})
	e.token("", 0, "lost", other)
	if g := e.gate(fleetRefA, 1); g.State != fleet.GatePass {
		t.Fatalf("another node's declaration in the store: %+v", g)
	}
}

// The node's own declaration is kept from any read that finds it valid, also
// one made for another object's rule: the adoption of one of its projects is
// judged by the declaration. Bytes at that key that are no valid declaration
// are not kept.
func TestFleetNode_DeclarationReadForAnotherKey(t *testing.T) {
	ctx := context.Background()
	lk := fleet.LostKey("node-a")
	next := fleet.ProjectKey(fleet.TypeClaim, fleetRefA, 2)
	for _, declared := range []bool{false, true} {
		e := newEngineNode(t)
		e.claimed(fleetRefA)
		lost := e.declaration()
		if e.ledger[lk] = [][]byte{[]byte("not an object")}; declared {
			e.ledger[lk] = append(e.ledger[lk], lost)
		}
		bKey := e.other("node-b")
		e.put(e.as("node-b", bKey, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefA, Epoch: 2, Kind: fleet.KindAdopt, Auth: fleet.HashOf(lost)}))
		e.asked = nil
		v, err := e.f.Judge(ctx, next)
		if err != nil || (v[next].State == fleet.Valid) != declared || !slices.Contains(e.asked, lk) || len(v) != 1 {
			t.Fatalf("declared %v: the adoption is %+v, %v; read %v", declared, v, err, e.asked)
		}
		got, err := e.st.GetFleetToken(ctx, "", 0, "lost")
		if !declared {
			if !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("no valid declaration read, and one is stored: %v", err)
			}
			continue
		}
		if err != nil || !bytes.Equal(got.Body, lost) {
			t.Fatalf("the declaration read for the adoption is not stored: %v", err)
		}
		// From that read on: no gate, without a read, whatever the ledger holds.
		delete(e.ledger, lk)
		e.down, e.reads = errors.New("the store did not answer"), 0
		if g := e.gate(fleetRefA, 1); g.State != fleet.GateFence || g.Cause != lk || e.reads != 0 {
			t.Fatalf("after that read: %+v after %d reads", g, e.reads)
		}
	}
}

// A declaration the node stores fences also when the node does not store the
// enrolment it is checked under: the gate's read brings the enrolment, and
// the stored declaration then stands, whatever the ledger holds at its key.
// Another node's declaration, stored the same way, fences nothing.
func TestFleetNode_StoredDeclarationBeforeEnrolment(t *testing.T) {
	lk := fleet.LostKey("node-a")
	for _, own := range []bool{false, true} {
		e := newEngineNode(t)
		e.claimed(fleetRefA)
		delete(e.st.tokens, engineTokenKey("", 0, "enrol"))
		stored := e.sign(e.root, fleet.Object{Type: fleet.TypeLost, Fleet: e.m.Fleet, Node: "node-b", Enrol: fleet.HashOf(e.enrol)})
		if own {
			stored = e.declaration()
		}
		e.token("", 0, "lost", stored)
		g := e.gate(fleetRefA, 1) // the ledger answers, and holds no declaration
		if !own {
			if g.State != fleet.GatePass {
				t.Fatalf("another node's declaration stored: %+v", g)
			}
			continue
		}
		if g.State != fleet.GateFence || g.Cause != lk {
			t.Fatalf("its own declaration stored, its enrolment not: %+v", g)
		}
		// The ledger gone: the enrolment is kept now, and no read is needed.
		e.down, e.reads = errors.New("the store did not answer"), 0
		if g := e.gate(fleetRefA, 1); g.State != fleet.GateFence || e.reads != 0 {
			t.Fatalf("again, the ledger gone: %+v after %d reads", g, e.reads)
		}
	}
}

// A declaration stored while a gate reads (another gate's read found it)
// stands against that gate's own read of a ledger it was withdrawn from; a
// read during which nothing is stored passes.
func TestFleetNode_DeclarationStoredDuringTheRead(t *testing.T) {
	for _, stored := range []bool{false, true} {
		e := newEngineNode(t)
		e.claimed(fleetRefA)
		e.f.read = func(ctx context.Context, m offsite.FleetMember, s offsite.FleetSecrets, keys []string) ([]jobio.LedgerKey, error) {
			if stored {
				e.token("", 0, "lost", e.declaration())
			}
			return e.read(ctx, m, s, keys)
		}
		g := e.gate(fleetRefA, 1)
		if want := map[bool]fleet.GateState{false: fleet.GatePass, true: fleet.GateFence}[stored]; g.State != want {
			t.Fatalf("stored during the read %v: %+v", stored, g)
		}
	}
}

// A node that joins a fleet with projects signs claim 1 for each active one
// that has none, once; it sets a project's epoch only when its claim is read
// back valid from the ledger.
func TestFleetNode_ClaimExisting(t *testing.T) {
	ctx := context.Background()
	e := newEngineNode(t)
	e.st.project(fleetRefA, "active", 0)
	e.st.project(fleetRefB, "active", 0)
	e.st.project(fleetRefC, "provisioning", 0)
	e.st.project(fleetRefD, "deleted", 0)
	e.st.project(fleetRefE, "active", 0)
	owned := e.claimed("ffffffffffffffffffff")
	tokens := len(e.st.tokens)
	e.asked = nil

	n, err := e.f.claimExisting(ctx)
	if err != nil || n != 3 {
		t.Fatalf("first call: %d signed, %v", n, err)
	}
	if len(e.st.tokens) != tokens+3 {
		t.Fatalf("%d tokens stored", len(e.st.tokens)-tokens)
	}
	claims := map[string][]byte{}
	for _, ref := range []string{fleetRefA, fleetRefB, fleetRefE} {
		tok, err := e.st.GetFleetToken(ctx, ref, 1, "claim")
		o, derr := fleet.Decode(tok.Body)
		if err != nil || derr != nil || tok.PublishedAt != nil || o.Kind != fleet.KindCreate || o.Signer != "node-a" || o.Ref != ref || o.Epoch != 1 {
			t.Fatalf("%s: token %+v: %v %v", ref, o, err, derr)
		}
		claims[ref] = tok.Body
		if p := e.st.projects[ref]; p.OwnerEpoch != 0 {
			t.Errorf("%s: epoch %d before its claim was read back", ref, p.OwnerEpoch)
		}
	}
	// A claim just signed cannot be in the ledger: no project key was read.
	if slices.ContainsFunc(e.asked, func(k string) bool { return strings.HasPrefix(k, "owners/") }) {
		t.Errorf("the first call read %v", e.asked)
	}

	// Again with nothing published: nothing signed, nothing set.
	if n, err := e.f.claimExisting(ctx); err != nil || n != 0 {
		t.Fatalf("second call: %d signed, %v", n, err)
	}
	// The ledger does not answer: no error, nothing set.
	e.put(claims[fleetRefA])
	e.down = errors.New("the store did not answer")
	if n, err := e.f.claimExisting(ctx); err != nil || n != 0 || e.st.projects[fleetRefA].OwnerEpoch != 0 {
		t.Fatalf("unanswered: %d signed, %v, epoch %d", n, err, e.st.projects[fleetRefA].OwnerEpoch)
	}
	e.down = nil

	// fleetRefA's claim is published; fleetRefB's key holds another node's claim; fleetRefE's
	// key holds bytes that are no object, then its claim.
	bKey := e.other("node-b")
	e.put(e.as("node-b", bKey, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefB, Epoch: 1, Kind: fleet.KindCreate}))
	e.put(claims[fleetRefB])
	e.ledger[fleet.ProjectKey(fleet.TypeClaim, fleetRefE, 1)] = [][]byte{[]byte("not an object"), claims[fleetRefE]}
	if n, err := e.f.claimExisting(ctx); err != nil || n != 0 {
		t.Fatalf("third call: %d signed, %v", n, err)
	}
	if tok, _ := e.st.GetFleetToken(ctx, fleetRefA, 1, "claim"); e.st.projects[fleetRefA].OwnerEpoch != 1 || tok.PublishedAt == nil {
		t.Errorf("its claim published: epoch %d, published %v", e.st.projects[fleetRefA].OwnerEpoch, tok.PublishedAt)
	}
	for _, ref := range []string{fleetRefB, fleetRefE} {
		if tok, _ := e.st.GetFleetToken(ctx, ref, 1, "claim"); e.st.projects[ref].OwnerEpoch != 0 || tok.PublishedAt != nil {
			t.Errorf("%s, whose key is not its claim's: epoch %d, published %v", ref, e.st.projects[ref].OwnerEpoch, tok.PublishedAt)
		}
	}
	for _, ref := range []string{fleetRefC, fleetRefD} {
		if _, err := e.st.GetFleetToken(ctx, ref, 1, "claim"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s is not active and has a claim: %v", ref, err)
		}
	}
	if tok, _ := e.st.GetFleetToken(ctx, "ffffffffffffffffffff", 1, "claim"); !bytes.Equal(tok.Body, owned) {
		t.Error("the claim of a project already owned changed")
	}
	// The project it now owns passes its gate; and it is not read back again.
	if g := e.gate(fleetRefA, 1); g.State != fleet.GatePass {
		t.Fatalf("the claimed project's gate: %+v", g)
	}
	e.asked = nil
	if n, err := e.f.claimExisting(ctx); err != nil || n != 0 || slices.Contains(e.asked, fleet.ProjectKey(fleet.TypeClaim, fleetRefA, 1)) {
		t.Fatalf("fourth call: %d signed, %v, read %v", n, err, e.asked)
	}

	// More projects than one read takes: every claim is read back.
	e = newEngineNode(t)
	var refs []string
	for i := range jobio.LedgerMaxKeys + 3 {
		refs = append(refs, fmt.Sprintf("%020d", i))
		e.st.project(refs[i], "active", 0)
	}
	if n, err := e.f.claimExisting(ctx); err != nil || n != len(refs) {
		t.Fatalf("%d projects: %d signed, %v", len(refs), n, err)
	}
	for _, ref := range refs {
		tok, _ := e.st.GetFleetToken(ctx, ref, 1, "claim")
		e.put(tok.Body)
	}
	if _, err := e.f.claimExisting(ctx); err != nil {
		t.Fatal(err)
	}
	for _, ref := range refs {
		if e.st.projects[ref].OwnerEpoch != 1 {
			t.Errorf("%s: epoch %d", ref, e.st.projects[ref].OwnerEpoch)
		}
	}
}

// A node that cannot load its own identity (its membership file, its sealed
// key, the key that opens it) answers a distinct error at the gate, at a
// judgement, at a signature and at the claims of a joining node, and reads
// nothing: that is not a ledger that did not answer. The control: with its
// identity and no answer from the ledger the gate waits, without an error.
func TestFleetNode_NoIdentityIsNotAnUnreadLedger(t *testing.T) {
	ctx := context.Background()
	lostKey := fleet.LostKey("node-a")
	refused := func(t *testing.T, e *engineNode, what string, member bool) {
		t.Helper()
		e.reads = 0
		if got := e.f.Member(); got != member {
			t.Errorf("%s: member %v", what, got)
		}
		_, gerr := e.f.Gate(ctx, fleetRefA, 1)
		_, jerr := e.f.Judge(ctx, lostKey)
		_, serr := e.f.Sign(ctx, fleet.Object{Type: fleet.TypeTomb, Ref: fleetRefA, Epoch: 1, Auth: fleet.Hash{1}})
		_, cerr := e.f.claimExisting(ctx)
		for name, err := range map[string]error{"gate": gerr, "judge": jerr, "sign": serr, "claims": cerr} {
			if !errors.Is(err, fleet.ErrNoIdentity) {
				t.Errorf("%s: %s: %v", what, name, err)
			}
		}
		if e.reads != 0 {
			t.Errorf("%s: %d ledger reads", what, e.reads)
		}
	}
	node := func(t *testing.T) *engineNode {
		e := newEngineNode(t)
		e.claimed(fleetRefA)
		return e
	}

	// Control: the identity loads, the ledger does not answer.
	e := node(t)
	e.down = errors.New("the store did not answer")
	g, err := e.f.Gate(ctx, fleetRefA, 1)
	if err != nil || g.State != fleet.GateWait || g.Cause == fleet.CauseOwnClaim {
		t.Fatalf("an unread ledger: %+v %v", g, err)
	}
	if v, err := e.f.Judge(ctx, lostKey); err != nil || v[lostKey].State != fleet.Unknown {
		t.Fatalf("an unread ledger, judged: %+v %v", v, err)
	}

	t.Run("the sealed key is missing", func(t *testing.T) {
		e := node(t)
		if err := os.Remove(paths.FleetSealed()); err != nil {
			t.Fatal(err)
		}
		refused(t, e, "no sealed key", true)
	})
	t.Run("the sealed key does not open", func(t *testing.T) {
		e := node(t)
		if err := os.WriteFile(paths.FleetSealed(), []byte("not a sealed file"), 0o600); err != nil {
			t.Fatal(err)
		}
		refused(t, e, "a damaged sealed key", true)
	})
	t.Run("the key that opens it is another", func(t *testing.T) {
		e := node(t)
		old := loadKEK
		loadKEK = func(string) (secrets.KEK, error) { return secrets.KEK{1}, nil }
		t.Cleanup(func() { loadKEK = old })
		refused(t, e, "another key", true)
	})
	t.Run("the key that opens it is missing", func(t *testing.T) {
		e := node(t)
		old := loadKEK
		loadKEK = func(string) (secrets.KEK, error) { return secrets.KEK{}, os.ErrNotExist }
		t.Cleanup(func() { loadKEK = old })
		refused(t, e, "no key", true)
	})
	t.Run("the membership file is damaged", func(t *testing.T) {
		e := node(t)
		if err := os.Remove(paths.FleetJSON()); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.FleetJSON(), []byte(`{"fleet":"f1"`), 0o444); err != nil {
			t.Fatal(err)
		}
		refused(t, e, "a damaged membership", true)
	})
	t.Run("the membership file cannot be read", func(t *testing.T) {
		e := node(t)
		if err := os.Remove(paths.FleetJSON()); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(paths.FleetJSON(), 0o755); err != nil {
			t.Fatal(err)
		}
		refused(t, e, "an unreadable membership", true)
	})
	// No membership file: the node is in no fleet, and a gate asked of it all
	// the same has no identity to answer with.
	t.Run("no membership file", func(t *testing.T) {
		e := node(t)
		if err := os.Remove(paths.FleetJSON()); err != nil {
			t.Fatal(err)
		}
		refused(t, e, "no membership", false)
		if _, err := e.f.Gate(ctx, fleetRefA, 1); !errors.Is(err, adminapi.ErrNotInFleet) {
			t.Errorf("no membership: %v", err)
		}
	})
	// A store that fails is an error too, and not this one.
	t.Run("the store fails", func(t *testing.T) {
		e := node(t)
		e.f.st = failingStore{e.st}
		if _, err := e.f.Gate(ctx, fleetRefA, 1); err == nil || errors.Is(err, fleet.ErrNoIdentity) {
			t.Errorf("a failing store: %v", err)
		}
	})
}

// A read the caller's own deadline cuts short is the context's error: not a
// waiting gate, and not a node without its identity. The same read failing
// under a context that lasts is a waiting gate and no error.
func TestFleetNode_ContextEndIsItsOwnError(t *testing.T) {
	e := newEngineNode(t)
	e.claimed(fleetRefA)
	hang := func(ctx context.Context, _ offsite.FleetMember, _ offsite.FleetSecrets, _ []string) ([]jobio.LedgerKey, error) {
		<-ctx.Done()
		return nil, errors.New("the read was cut short")
	}
	e.f.read = hang
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if g, err := e.f.Gate(ctx, fleetRefA, 1); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, fleet.ErrNoIdentity) || g.State != 0 {
		t.Fatalf("a read past the caller's deadline: %+v %v", g, err)
	}
	k := fleet.LostKey("node-a")
	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel2()
	if v, err := e.f.Judge(ctx2, k); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, fleet.ErrNoIdentity) || v != nil {
		t.Fatalf("a judgement past the caller's deadline: %+v %v", v, err)
	}
	e.f.read = func(context.Context, offsite.FleetMember, offsite.FleetSecrets, []string) ([]jobio.LedgerKey, error) {
		return nil, errors.New("the read was cut short")
	}
	if g, err := e.f.Gate(context.Background(), fleetRefA, 1); err != nil || g.State != fleet.GateWait {
		t.Fatalf("the same failure under a context that lasts: %+v %v", g, err)
	}
}

type failingStore struct{ engineStore }

func (failingStore) GetFleetToken(context.Context, string, int64, string) (store.FleetToken, error) {
	return store.FleetToken{}, errors.New("the store did not answer")
}

// The joining node's report tells a ref another node owns from a ref whose
// key holds another claim of its own than the one it stores.
func TestFleetNode_ClaimExistingNamesWhoseClaim(t *testing.T) {
	ctx := context.Background()
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	e := newEngineNode(t)
	e.st.project(fleetRefA, "active", 0)
	e.st.project(fleetRefB, "active", 0)
	// The node stores a claim of its key made under an enrolment that is not
	// the ledger's, and the ledger holds its claim under the one that is.
	inLedger := e.as("node-a", e.key, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefA, Epoch: 1, Kind: fleet.KindCreate})
	o, _ := fleet.Decode(inLedger)
	o.SignerEnrol, o.Sig = fleet.Hash{7}, nil
	e.token(fleetRefA, 1, "claim", e.sign(e.key, *o))
	e.put(inLedger)
	// Another node's claim at the key of a claim the node stores.
	bKey := e.other("node-b")
	e.put(e.as("node-b", bKey, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefB, Epoch: 1, Kind: fleet.KindCreate}))
	e.token(fleetRefB, 1, "claim", e.as("node-a", e.key, fleet.Object{Type: fleet.TypeClaim, Ref: fleetRefB, Epoch: 1, Kind: fleet.KindCreate}))

	if n, err := e.f.claimExisting(ctx); err != nil || n != 0 {
		t.Fatalf("%d signed, %v", n, err)
	}
	if e.st.projects[fleetRefA].OwnerEpoch != 0 || e.st.projects[fleetRefB].OwnerEpoch != 0 {
		t.Error("an epoch was set for a claim that is not the stored one")
	}
	var own, other string
	for _, line := range strings.Split(log.String(), "\n") {
		switch {
		case strings.Contains(line, "ref="+fleetRefA):
			own = line
		case strings.Contains(line, "ref="+fleetRefB):
			other = line
		}
	}
	if !strings.Contains(own, "another claim of this node") || strings.Contains(own, "another node's") {
		t.Errorf("its own other claim: %q", own)
	}
	if !strings.Contains(other, "another node's") || !strings.Contains(other, "owner=node-b") {
		t.Errorf("another node's claim: %q", other)
	}
}

// The node signs nothing above the highest epoch a claim is judged at, of
// any kind, also where its own claim is stored there. Control: each kind at
// that epoch.
func TestFleetNode_SignsNothingAboveTheClaimCeiling(t *testing.T) {
	ctx := context.Background()
	e := newEngineNode(t)
	for _, c := range []struct {
		ref    string
		epoch  uint64
		signed bool
	}{{fleetRefA, fleet.MaxClaimEpoch, true}, {fleetRefB, fleet.MaxClaimEpoch + 1, false}} {
		own := fleet.Object{Type: fleet.TypeClaim, Ref: c.ref, Epoch: c.epoch, Kind: fleet.KindAdopt, Auth: fleet.Hash{1}}
		for _, o := range []fleet.Object{own,
			{Type: fleet.TypeRelease, Ref: c.ref, Epoch: c.epoch, Target: "node-b", Auth: fleet.Hash{1}, LSN: "0/1"},
			{Type: fleet.TypeTomb, Ref: c.ref, Epoch: c.epoch, Auth: fleet.Hash{1}},
		} {
			if b, err := e.f.Sign(ctx, o); (err == nil) != c.signed || (b != nil) != c.signed {
				t.Errorf("%s at epoch %d: signed %v (%v), want %v", o.Type, c.epoch, b != nil, err, c.signed)
			}
			if o.Type == fleet.TypeClaim { // the node's own claim there, stored: what a release and a tombstone need
				e.token(c.ref, int64(c.epoch), "claim", e.as(e.m.Node, e.key, own))
			}
		}
	}
}
