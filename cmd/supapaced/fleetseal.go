package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/saga"
)

// fleetSealer is the node's saga.Sealer: the import key of a project this
// node takes over, and the seal of a project's bundle between two nodes.
//
// It trusts another node only by that node's enrolment as a read of the
// ledger made now judges it: an enrolment that is not read, not valid or not
// there gives no key, so nothing is sealed to it and nothing of it is opened.
// What a bundle's clear header names finds the keys to check it with and is
// acted on only once the bundle has opened under them.
type fleetSealer struct{ f *fleetEngine }

var _ saga.Sealer = (*fleetSealer)(nil)

func newFleetSealer(f *fleetEngine) *fleetSealer { return &fleetSealer{f: f} }

// enrolled is node's key and the hash of its enrolment, as a read made now
// judges them.
func (s *fleetSealer) enrolled(ctx context.Context, node string) (ed25519.PublicKey, fleet.Hash, error) {
	k := fleet.EnrolKey(node)
	v, err := s.f.Judge(ctx, k)
	if err != nil {
		return nil, fleet.Hash{}, err
	}
	if e := v[k]; e.State == fleet.Valid && e.Obj != nil && len(e.Obj.PublicKey) == ed25519.PublicKeySize {
		return e.Obj.PublicKey, e.Hash, nil
	}
	return nil, fleet.Hash{}, fmt.Errorf("the ledger does not show node %.64q as enrolled now (its enrolment is %s)", node, v[k].State)
}

// me is the node as a member whose stored enrolment, if any, is its own key's.
func (s *fleetSealer) me(ctx context.Context) (fleetSelf, error) {
	me, err := s.f.self(ctx)
	if err == nil && me.otherKey {
		err = errors.New("the enrolment in this node's store is not of this node's key: nothing is sealed or opened from this store")
	}
	return me, err
}

// Offer makes the X25519 key ref's bundle will be sealed to, seals it with
// src (the source and the transfer credential) under the node's key file in
// place of an earlier import of ref, and answers the offer: the key's public
// half, signed by this node for the epoch it will claim.
func (s *fleetSealer) Offer(ctx context.Context, ref string, epoch uint64, src offsite.ImportSecrets) ([]byte, error) {
	me, err := s.me(ctx)
	if err != nil {
		return nil, err
	}
	if epoch < 2 || src.Source == "" || src.Source == me.m.Node {
		return nil, errors.New("an offer is for another node's project, at the epoch after its owner's")
	}
	if epoch > fleet.MaxClaimEpoch {
		return nil, fmt.Errorf("no offer is made for epoch %d: no claim is judged past %d", epoch, fleet.MaxClaimEpoch)
	}
	pub, enrol, err := s.enrolled(ctx, me.m.Node)
	if err != nil {
		return nil, err
	}
	if !pub.Equal(me.pub()) {
		return nil, errors.New("the ledger's enrolment of this node names another key than this node's")
	}
	key, err := fleet.NewImportKey()
	if err != nil {
		return nil, err
	}
	offer, err := fleet.SignOffer(me.s.NodeKey, fleet.Offer{Fleet: me.m.Fleet, Ref: ref, Epoch: epoch, Node: me.m.Node,
		NodeEnrol: enrol, Key: [32]byte(key.PublicKey().Bytes())})
	if err != nil {
		return nil, err
	}
	kek, err := loadKEK(s.f.d.p.KEK())
	if err != nil {
		return nil, err
	}
	defer clear(kek[:])
	src.Key = key.Bytes()
	defer clear(src.Key)
	if err := offsite.SealImport(s.f.d.p, kek, ref, src); err != nil {
		return nil, err
	}
	return offer, nil
}

// Seal seals body, the record of the project this node gives away, to the
// key of offer and signs the bundle. It refuses unless this node is the
// header's source in its own fleet, the target is enrolled as a read made now
// judges it and no declaration of its loss is valid (one that was not read
// refuses too), and offer is signed by that enrolment's key for this fleet,
// project and target at the epoch after the header's.
func (s *fleetSealer) Seal(ctx context.Context, h fleet.BundleHeader, body, offer []byte) ([]byte, error) {
	me, err := s.me(ctx)
	if err != nil {
		return nil, err
	}
	if h.Fleet != me.m.Fleet || h.Source != me.m.Node || h.Target == me.m.Node {
		return nil, errors.New("this node seals a bundle only as its source, in its own fleet, to another node")
	}
	target, enrol, err := s.enrolled(ctx, h.Target)
	if err != nil {
		return nil, err
	}
	lk := fleet.LostKey(h.Target)
	lost, err := s.f.Judge(ctx, lk)
	if err != nil {
		return nil, err
	}
	switch lost[lk].State {
	case fleet.Absent, fleet.Invalid: // none, or bytes that decide nothing
	case fleet.Valid:
		return nil, fmt.Errorf("node %.64q is declared lost: nothing is sealed to it", h.Target)
	default:
		return nil, fmt.Errorf("whether node %.64q is declared lost could not be read", h.Target)
	}
	o, err := fleet.VerifyOffer(offer, target)
	if err != nil {
		return nil, fmt.Errorf("the offer is not signed by the key of node %.64q's enrolment: %w", h.Target, err)
	}
	if o.Fleet != h.Fleet || o.Ref != h.Ref || o.Node != h.Target || o.Epoch != h.Epoch+1 || o.NodeEnrol != enrol {
		return nil, errors.New("the offer is not for this project, this target and the epoch after this node's")
	}
	return fleet.SealBundle(me.s.NodeKey, h, body, o.Key)
}

// Open opens a bundle sent to this node. Before the import key is used, the
// bundle's clear header must name this fleet, this node as the target, the
// source sealed with this node's offer, and the epoch before the one that
// offer claims; the stored offer must be this node's own, for the key that is
// sealed. The bundle must then be signed by the key of the source's
// enrolment, as a read made now judges it, and open with the import key. The
// header answered is the opened bundle's.
func (s *fleetSealer) Open(ctx context.Context, bundle []byte) (fleet.BundleHeader, []byte, error) {
	none := func(err error) (fleet.BundleHeader, []byte, error) { return fleet.BundleHeader{}, nil, err }
	h, err := fleet.HeaderOf(bundle)
	if err != nil {
		return none(err)
	}
	me, err := s.me(ctx)
	if err != nil {
		return none(err)
	}
	if h.Fleet != me.m.Fleet || h.Target != me.m.Node || h.Source == me.m.Node {
		return none(errors.New("the bundle is not another node's to this node, in this node's fleet"))
	}
	kek, err := loadKEK(s.f.d.p.KEK())
	if err != nil {
		return none(err)
	}
	defer clear(kek[:])
	imp, err := offsite.LoadImport(s.f.d.p, kek, h.Ref)
	if err != nil {
		return none(fmt.Errorf("this node holds no import key for the project: %w", err))
	}
	defer clear(imp.Key)
	key, err := ecdh.X25519().NewPrivateKey(imp.Key)
	if err != nil {
		return none(errors.New("this node holds no import key for the project"))
	}
	tok, err := me.st.GetFleetToken(ctx, h.Ref, int64(h.Epoch)+1, "offer")
	if err != nil {
		return none(fmt.Errorf("this node's offer for the epoch after the bundle's: %w", err))
	}
	o, err := fleet.VerifyOffer(tok.Body, me.pub())
	if err != nil {
		return none(fmt.Errorf("the stored offer is not this node's: %w", err))
	}
	if imp.Source != h.Source || o.Fleet != h.Fleet || o.Ref != h.Ref || o.Node != h.Target || o.Epoch != h.Epoch+1 ||
		o.Key != [32]byte(key.PublicKey().Bytes()) {
		return none(errors.New("the bundle is not from the source of this node's offer, or the offer is not the sealed key's"))
	}
	source, _, err := s.enrolled(ctx, h.Source)
	if err != nil {
		return none(err)
	}
	opened, body, err := fleet.OpenBundle(bundle, source, key)
	if err != nil {
		return none(err)
	}
	return opened, body, nil
}

// Forget destroys ref's import key and transfer credential; none is done.
func (s *fleetSealer) Forget(_ context.Context, ref string) error {
	return offsite.RemoveImport(s.f.d.p, ref)
}
