package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/store"
)

// engineStore is what the fleet engine needs of the node's store;
// *store.Store satisfies it.
type engineStore interface {
	ListProjects(context.Context) ([]store.Project, error)
	GetProject(context.Context, string) (store.Project, error)
	PutFleetToken(context.Context, store.FleetToken) error
	GetFleetToken(ctx context.Context, ref string, epoch int64, kind string) (store.FleetToken, error)
	MarkFleetTokenPublished(ctx context.Context, ref string, epoch int64, kind string) error
	SetOwnerEpoch(ctx context.Context, ref string, epoch int64) error
}

// fleetEngine is the node's membership as the operation steps and the
// daemon's checks use it (saga.Fleet): it signs the node's claims, releases
// and tombstones, reads the ledger through the daemon's ledger jobs and
// judges what they read, and answers the gate.
//
// It keeps, in the node's store: the node's own enrolment as last read valid,
// so that signing needs no ledger; and the node's own loss declaration from
// the first read that finds it valid, so that from then on no gate passes,
// with or without a ledger.
type fleetEngine struct {
	d *daemon
	// The tests' seams. nil: the daemon's store and its ledger jobs.
	st   engineStore
	read func(ctx context.Context, m offsite.FleetMember, s offsite.FleetSecrets, keys []string) ([]jobio.LedgerKey, error)
}

var _ saga.Fleet = (*fleetEngine)(nil)

func newFleetNode(d *daemon) *fleetEngine { return &fleetEngine{d: d} }

func (f *fleetEngine) member() (offsite.FleetMember, bool) {
	m, in, err := offsite.LoadFleetMember(f.d.p)
	// A membership file that does not load is a membership all the same:
	// the node's projects then meet fleet.ErrNoIdentity at their gate
	// instead of running as if the node were in no fleet.
	return m, in || err != nil
}

// Member reports whether the node is in a fleet.
func (f *fleetEngine) Member() bool {
	_, in := f.member()
	return in
}

// Self is the node's name in its fleet ("" in none).
func (f *fleetEngine) Self() string {
	m, _ := f.member()
	return m.Node
}

// fleetSelf is the node as one call needs it: its membership, its key, its
// store, and its own enrolment as it stores it.
type fleetSelf struct {
	m  offsite.FleetMember
	s  offsite.FleetSecrets
	st engineStore
	// enrol is the stored enrolment, valid under the root for this node's
	// key; its zero value when none is stored yet.
	enrol fleet.Verdict
	// otherKey: an enrolment is stored and it is not this node's key's (the
	// store is another node's, or the node was initialised again).
	otherKey bool
}

func (me fleetSelf) pub() ed25519.PublicKey { return me.s.NodeKey.Public().(ed25519.PublicKey) }

// identity loads the node's membership and its signing key. Every failure
// is fleet.ErrNoIdentity: the node cannot answer as a member, whatever the
// ledger holds.
func (f *fleetEngine) identity() (offsite.FleetMember, offsite.FleetSecrets, error) {
	fail := func(what string, err error) (offsite.FleetMember, offsite.FleetSecrets, error) {
		return offsite.FleetMember{}, offsite.FleetSecrets{}, fmt.Errorf("%w: %s: %w", fleet.ErrNoIdentity, what, err)
	}
	m, in, err := offsite.LoadFleetMember(f.d.p)
	switch {
	case err != nil:
		return fail("the membership file", err)
	case !in:
		return fail("no membership file", adminapi.ErrNotInFleet)
	}
	k, err := loadKEK(f.d.p.KEK())
	if err != nil {
		return fail("the key that opens the node's fleet key", err)
	}
	defer clear(k[:])
	s, err := offsite.LoadFleetSecrets(f.d.p, k)
	if err != nil {
		return fail("the node's fleet key", err)
	}
	return m, s, nil
}

func (f *fleetEngine) self(ctx context.Context) (fleetSelf, error) {
	me := fleetSelf{st: f.st}
	if me.st == nil {
		st, ok := f.d.st.(engineStore)
		if !ok {
			return me, errors.New("the fleet engine has no store")
		}
		me.st = st
	}
	var err error
	if me.m, me.s, err = f.identity(); err != nil {
		return me, err
	}
	t, err := me.st.GetFleetToken(ctx, "", 0, "enrol")
	switch {
	case errors.Is(err, store.ErrNotFound):
		return me, nil
	case err != nil:
		return me, err
	}
	v := fleet.Check(me.m.RootKey(), me.m.Fleet, fleet.EnrolKey(me.m.Node), t.Body, func(string) fleet.Verdict { return fleet.Verdict{} })
	if v.State == fleet.Valid && bytes.Equal(v.Obj.PublicKey, me.pub()) {
		me.enrol = v
	} else {
		me.otherKey = true
	}
	return me, nil
}

// ownClaim reads the claim the node stores for ref at epoch. stored: there
// is one. mine: this node's key signed it, for this fleet, project and
// epoch; v is then its verdict as the node holds what it read valid.
func (me fleetSelf) ownClaim(ctx context.Context, ref string, epoch uint64) (v fleet.Verdict, stored, mine bool, err error) {
	t, err := me.st.GetFleetToken(ctx, ref, int64(epoch), "claim")
	switch {
	case errors.Is(err, store.ErrNotFound):
		return v, false, false, nil
	case err != nil:
		return v, false, false, err
	}
	o, err := fleet.Decode(t.Body)
	if err != nil || o.Type != fleet.TypeClaim || o.Fleet != me.m.Fleet || o.Ref != ref || o.Epoch != epoch || o.Signer != me.m.Node {
		return v, true, false, nil
	}
	// An object has one encoding and the signature is deterministic: the
	// stored bytes are this key's exactly when signing the object again
	// gives them.
	again, err := fleet.Sign(me.s.NodeKey, *o)
	if err != nil || !bytes.Equal(again, t.Body) {
		return v, true, false, nil
	}
	return fleet.Verdict{State: fleet.Valid, Obj: o, Hash: fleet.HashOf(t.Body)}, true, true, nil
}

// holdsDeclaration reports whether the node stores its own loss declaration:
// one that is valid under the root for the enrolment the node stores. A
// stored one with no valid enrolment stored to check it under is
// fleet.ErrLostUnknown, never "not lost": a read of the ledger brings the
// enrolment (Gate, Lost).
func (me fleetSelf) holdsDeclaration(ctx context.Context) (bool, error) {
	t, err := me.st.GetFleetToken(ctx, "", 0, "lost")
	switch {
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	case me.enrol.State != fleet.Valid:
		return false, fmt.Errorf("%w: a loss declaration is stored and no enrolment to check it under", fleet.ErrLostUnknown)
	}
	ek := fleet.EnrolKey(me.m.Node)
	v := fleet.Check(me.m.RootKey(), me.m.Fleet, fleet.LostKey(me.m.Node), t.Body, func(key string) fleet.Verdict {
		if key == ek {
			return me.enrol
		}
		return fleet.Verdict{}
	})
	return v.State == fleet.Valid, nil
}

// judge reads keys, and what their objects depend on, through the daemon's
// ledger jobs and judges them; known are verdicts of the node's own claims.
// A read the ledger does not answer is logged and leaves its keys unknown.
// It stores the node's enrolment when it is not stored yet, and the node's
// own declaration the first time a read finds it valid.
func (f *fleetEngine) judge(ctx context.Context, me fleetSelf, known map[string]fleet.Verdict, keys ...string) (map[string]fleet.Verdict, error) {
	read := f.read
	if read == nil {
		d := f.d
		be := d.be
		if be == nil || be.fleet == nil {
			return nil, errors.New("the daemon runs no ledger jobs")
		}
		read = be.fleet.read
	}
	bodies := map[fleet.Hash][]byte{}
	ek, lk := fleet.EnrolKey(me.m.Node), fleet.LostKey(me.m.Node)
	var declared [][]byte // every version read at the node's own declaration key
	fetch := func(ctx context.Context, ks []string) ([]jobio.LedgerKey, error) {
		got, err := read(ctx, me.m, me.s, ks)
		if err != nil {
			slog.Warn("fleet: the ledger did not answer a read", "keys", len(ks), "err", clean(err))
			return nil, err
		}
		for _, k := range got {
			for _, v := range k.Versions {
				if v.Body != nil {
					bodies[fleet.HashOf(v.Body)] = v.Body
					if k.Key == lk {
						declared = append(declared, v.Body)
					}
				}
			}
		}
		return got, nil
	}
	if known == nil {
		known = map[string]fleet.Verdict{}
	}
	ask, learn := keys, false
	switch {
	case me.enrol.State == fleet.Valid:
		known[ek] = me.enrol
	case !me.otherKey:
		if learn = true; !slices.Contains(keys, ek) {
			ask = append(slices.Clone(keys), ek)
		}
	}
	out, err := fleet.Judge(ctx, fetch, me.m.RootKey(), me.m.Fleet, known, ask...)
	if err != nil {
		return nil, err
	}
	put := func(kind string, v fleet.Verdict) {
		b := bodies[v.Hash]
		if b == nil {
			return
		}
		err := me.st.PutFleetToken(ctx, store.FleetToken{Kind: kind, Body: b})
		if err != nil && !errors.Is(err, store.ErrConflict) { // a conflict: one is stored already
			slog.Error("fleet: storing the node's own "+kind, "err", clean(err))
		}
	}
	if v := out[ek]; learn && v.State == fleet.Valid && bytes.Equal(v.Obj.PublicKey, me.pub()) {
		put("enrol", v)
	}
	if v, named := out[lk]; v.State == fleet.Valid {
		put("lost", v)
	} else if !named {
		// Read for another object's rule (an adoption of one of this node's
		// projects): judged here, under the enrolment the node holds or has
		// just read.
		enrol := known[ek]
		if learn {
			enrol = out[ek]
		}
		for _, b := range declared {
			v := fleet.Check(me.m.RootKey(), me.m.Fleet, lk, b, func(key string) fleet.Verdict {
				if key == ek {
					return enrol
				}
				return fleet.Verdict{}
			})
			if v.State == fleet.Valid {
				put("lost", v)
				break
			}
		}
	}
	if len(ask) != len(keys) {
		delete(out, ek)
	}
	return out, nil
}

// Judge reads exact keys of the ledger and all they depend on, and gives
// each key's verdict. A read the ledger does not answer is not an error: its
// keys are unknown. Where a key is a project's that this node holds a claim
// for, the chain is not walked below that claim.
func (f *fleetEngine) Judge(ctx context.Context, keys ...string) (map[string]fleet.Verdict, error) {
	me, err := f.self(ctx)
	if err != nil {
		return nil, err
	}
	known := map[string]fleet.Verdict{}
	seen := map[string]bool{}
	for _, k := range keys {
		rest, ok := strings.CutPrefix(k, "owners/")
		ref, _, ok2 := strings.Cut(rest, "/")
		if !ok || !ok2 || seen[ref] {
			continue
		}
		seen[ref] = true
		p, err := me.st.GetProject(ctx, ref)
		switch {
		case errors.Is(err, store.ErrNotFound) || err == nil && p.OwnerEpoch == 0:
			continue
		case err != nil:
			return nil, err
		}
		v, _, mine, err := me.ownClaim(ctx, ref, uint64(p.OwnerEpoch))
		if err != nil {
			return nil, err
		}
		if mine {
			known[v.Obj.Key] = v
		}
	}
	return f.judge(ctx, me, known, keys...)
}

// An error of Gate, Judge or Sign is never a ledger that did not answer on
// its own (that is a waiting gate, an unknown verdict, and no error). It is
// the caller's context ending, a read under way included (the context's
// error: to a caller that bounds a read, a ledger that did not answer in
// time), or a failure of this node. fleet.ErrNoIdentity among the latter: the
// node's membership or key does not load, so nothing it holds under a claim
// may be served on its word.

// Gate answers whether this node may serve ref at epoch: foreign when the
// node stores no claim of its own key for it, fenced when it stores its own
// declaration (neither reads the ledger), else by one judgement of the
// gate's keys.
func (f *fleetEngine) Gate(ctx context.Context, ref string, epoch uint64) (fleet.GateResult, error) {
	if epoch == 0 {
		return fleet.GateResult{}, errors.New("a project with no claim has no gate")
	}
	me, err := f.self(ctx)
	if err != nil {
		return fleet.GateResult{}, err
	}
	in := fleet.GateInput{Self: me.m.Node, Ref: ref, Epoch: epoch}
	claim, _, mine, err := me.ownClaim(ctx, ref, epoch)
	if err != nil {
		return fleet.GateResult{}, err
	}
	in.Claim, in.Mine = claim.Hash, mine
	// A stored declaration with no enrolment to check it under is decided
	// after the read below, which brings the enrolment.
	if in.Lost, err = me.holdsDeclaration(ctx); err != nil && !errors.Is(err, fleet.ErrLostUnknown) {
		return fleet.GateResult{}, err
	}
	if !in.Mine || in.Lost {
		return fleet.Gate(nil, in), nil
	}
	// The claim stands for itself in the rule only at the epoch the row
	// holds, which is set once the claim was read back valid.
	known := map[string]fleet.Verdict{}
	switch p, err := me.st.GetProject(ctx, ref); {
	case err == nil && uint64(p.OwnerEpoch) == epoch:
		known[claim.Obj.Key] = claim
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return fleet.GateResult{}, err
	}
	v, err := f.judge(ctx, me, known, fleet.GateKeys(in)...)
	if err != nil {
		return fleet.GateResult{}, err
	}
	// The stored declaration once more, after the read: another gate's read
	// may have stored it meanwhile, and this one may have brought the
	// enrolment a stored one is checked under.
	if me.enrol.State != fleet.Valid {
		if me, err = f.self(ctx); err != nil {
			return fleet.GateResult{}, err
		}
	}
	if in.Lost, err = me.holdsDeclaration(ctx); err != nil {
		return fleet.GateResult{}, err
	}
	return fleet.Gate(v, in), nil
}

// Lost reports whether the node stores its own loss declaration, valid under
// the root for the enrolment the node stores (holdsDeclaration).
// A stored declaration with no enrolment stored is checked after one read of
// the ledger for the enrolment; unread, it is fleet.ErrLostUnknown.
func (f *fleetEngine) Lost(ctx context.Context) (bool, error) {
	me, err := f.self(ctx)
	if err != nil {
		return false, err
	}
	lost, err := me.holdsDeclaration(ctx)
	if !errors.Is(err, fleet.ErrLostUnknown) || me.otherKey {
		return lost, err
	}
	if _, jerr := f.judge(ctx, me, nil); jerr != nil {
		return false, err
	}
	if me, err = f.self(ctx); err != nil {
		return false, err
	}
	return me.holdsDeclaration(ctx)
}

// Sign signs a claim, a release or a tombstone with the node's key, filling
// in the fleet, the signer and the signer's enrolment. It needs the ledger
// only while the node has not stored its enrolment yet. It refuses any other
// type, and a project the node holds under a claim its key did not sign: a
// release or tombstone of an epoch without the node's own claim, a claim
// where another key's is stored, anything for a row whose claim is not its
// own.
func (f *fleetEngine) Sign(ctx context.Context, o fleet.Object) ([]byte, error) {
	switch o.Type {
	case fleet.TypeClaim, fleet.TypeRelease, fleet.TypeTomb:
	default:
		return nil, fmt.Errorf("a node signs claims, releases and tombstones, not %.16q", string(o.Type))
	}
	if o.Epoch > fleet.MaxClaimEpoch {
		return nil, fmt.Errorf("nothing is signed at epoch %d: no claim is judged past %d", o.Epoch, fleet.MaxClaimEpoch)
	}
	me, err := f.self(ctx)
	if err != nil {
		return nil, err
	}
	if me.otherKey {
		return nil, errors.New("the enrolment in this node's store is not of this node's key: nothing is signed from this store")
	}
	// A node declared lost signs nothing new: a release, a claim or a
	// tombstone of it could undo the claim of the node that adopts the project.
	if lost, err := me.holdsDeclaration(ctx); err != nil {
		return nil, fmt.Errorf("%w: %w", fleet.ErrLostUnknown, err)
	} else if lost {
		return nil, fmt.Errorf("%w; it signs nothing", fleet.ErrNodeLost)
	}
	if me.enrol.State != fleet.Valid {
		// Not stored yet: one read of the ledger for it.
		ek := fleet.EnrolKey(me.m.Node)
		v, err := f.judge(ctx, me, nil, ek)
		if err != nil {
			return nil, err
		}
		if me, err = f.self(ctx); err != nil {
			return nil, err
		}
		switch {
		case me.enrol.State == fleet.Valid:
		case v[ek].State == fleet.Valid:
			return nil, errors.New("the ledger's enrolment of this node names another key than this node's")
		default:
			return nil, fmt.Errorf("this node's enrolment has not been read valid from the ledger yet (it is %s)", v[ek].State)
		}
	}
	foreign := fmt.Errorf("project %.20q is not held under a claim this node's key signed", o.Ref)
	epochs := []uint64{o.Epoch}
	switch p, err := me.st.GetProject(ctx, o.Ref); {
	case err == nil && p.OwnerEpoch > 0:
		epochs = append(epochs, uint64(p.OwnerEpoch))
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	for i, e := range epochs {
		_, stored, mine, err := me.ownClaim(ctx, o.Ref, e)
		if err != nil {
			return nil, err
		}
		// A claim may be the first at its epoch; everything else needs the
		// node's own claim there.
		if stored && !mine || !stored && (i > 0 || o.Type != fleet.TypeClaim) {
			return nil, foreign
		}
	}
	o.Fleet, o.Signer, o.SignerEnrol = me.m.Fleet, me.m.Node, me.enrol.Hash
	return fleet.Sign(me.s.NodeKey, o)
}

// claimExisting brings the projects this node served before it was in a
// fleet into the ledger: for each active project with no claim it signs
// claim 1 and stores it for the coordinator to publish (signed counts
// those), and for each claim an earlier call signed it reads the key back:
// valid and its own, the claim is marked published and the project's epoch
// set to 1. A ref whose key holds another node's claim is reported and stays
// outside the ledger. It is safe to call again at any time.
func (f *fleetEngine) claimExisting(ctx context.Context) (signed int, err error) {
	me, err := f.self(ctx)
	if err != nil {
		return 0, err
	}
	ps, err := me.st.ListProjects(ctx)
	if err != nil {
		return 0, err
	}
	var back []string // refs whose claim an earlier call signed
	hash := map[string]fleet.Hash{}
	for _, p := range ps {
		if p.State != "active" || p.OwnerEpoch != 0 {
			continue
		}
		v, stored, mine, err := me.ownClaim(ctx, p.Ref, 1)
		switch {
		case err != nil:
			return signed, err
		case mine:
			back, hash[p.Ref] = append(back, p.Ref), v.Hash
		case stored:
			slog.Warn("fleet: the project's stored claim is not of this node's key; it stays outside the ledger", "ref", p.Ref)
		default:
			b, err := f.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: p.Ref, Epoch: 1, Kind: fleet.KindCreate})
			if err != nil {
				return signed, err
			}
			if err := me.st.PutFleetToken(ctx, store.FleetToken{Ref: p.Ref, Epoch: 1, Kind: "claim", Body: b}); err != nil {
				return signed, err
			}
			signed++
		}
	}
	for refs := range slices.Chunk(back, jobio.LedgerMaxKeys) {
		keys := make([]string, len(refs))
		for i, ref := range refs {
			keys[i] = fleet.ProjectKey(fleet.TypeClaim, ref, 1)
		}
		v, err := f.judge(ctx, me, nil, keys...)
		if err != nil {
			return signed, err
		}
		for i, ref := range refs {
			switch got := v[keys[i]]; {
			case got.State == fleet.Valid && got.Obj.Signer == me.m.Node && got.Hash == hash[ref]:
				if err := me.st.MarkFleetTokenPublished(ctx, ref, 1, "claim"); err != nil {
					return signed, err
				}
				if err := me.st.SetOwnerEpoch(ctx, ref, 1); err != nil {
					return signed, err
				}
			case got.State == fleet.Valid && got.Obj.Signer != me.m.Node:
				slog.Warn("fleet: the ref is another node's in the ledger; the project stays outside it", "ref", ref, "owner", got.Obj.Signer)
			case got.State == fleet.Valid:
				slog.Warn("fleet: the ledger holds another claim of this node for the ref than the one it stores; the project stays outside the ledger",
					"ref", ref)
			case got.State == fleet.Invalid:
				slog.Warn("fleet: the object at the project's claim key is not valid; the project stays outside the ledger",
					"ref", ref, "reason", string(got.Reason))
			}
		}
	}
	return signed, nil
}
