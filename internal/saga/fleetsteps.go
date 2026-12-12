package saga

import (
	"context"
	"errors"
	"fmt"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/store"
)

// The ownership steps of a node in a fleet. A create is not routed until its
// claim at epoch 1 is read back valid from the ledger and the gate passes; a
// delete and an aborted create leave a tombstone of the epoch they owned; a
// restore ends through the gate. On a node in no fleet each is a no-op.

// ownClaim is the gate's cause when it waits on the node's own claim: the
// operator's recheck mark does not pass that wait.
const ownClaim = fleet.CauseOwnClaim

// fleetClaim (create 10f): claim 1 signed and stored, then read back at
// each round until the ledger answers. Valid and this node's: published,
// owner_epoch 1, then the gate. Valid and another node's: the ref is taken —
// the unpublished claim is removed and the create aborts with nothing left
// to publish. Anything else (absent, invalid, unread): wait.
func (x *job) fleetClaim(ctx context.Context) error {
	fl := x.r.fleet()
	if fl == nil {
		return nil
	}
	ref, key := x.op.Ref, fleet.ProjectKey(fleet.TypeClaim, x.op.Ref, 1)
	tok, err := x.r.st.GetFleetToken(ctx, ref, 1, "claim")
	first := errors.Is(err, store.ErrNotFound)
	if first {
		body, serr := fl.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Key: key, Ref: ref, Epoch: 1, Kind: fleet.KindCreate})
		if serr != nil {
			return serr
		}
		tok = store.FleetToken{Ref: ref, Epoch: 1, Kind: "claim", Body: body}
		err = x.r.st.PutFleetToken(ctx, tok)
	}
	if err != nil {
		return err
	}
	vs, err := fl.Judge(ctx, key)
	if err != nil {
		return err
	}
	v := vs[key]
	switch {
	case v.State != fleet.Valid || v.Obj == nil:
		return &later{d: x.r.waitEvery, first: first}
	case v.Obj.Signer != fl.Self() || v.Hash != fleet.HashOf(tok.Body):
		return x.refTaken(ctx, v.Obj.Signer)
	}
	if err := x.r.st.MarkFleetTokenPublished(ctx, ref, 1, "claim"); err != nil {
		return err
	}
	if err := x.r.st.SetOwnerEpoch(ctx, ref, 1); err != nil {
		return err
	}
	return x.gateEnd(ctx, fl, 1, false)
}

// refTaken ends a create whose ref another node claimed first: its own claim
// (never published) is removed, so that the abort's tombstone step finds no
// claim and signs nothing; the failure policy then aborts the create and
// compensates it under the worker's own time, as for a full node.
func (x *job) refTaken(ctx context.Context, signer string) error {
	if err := x.r.st.DeleteFleetToken(ctx, x.op.Ref, 1, "claim"); err != nil {
		return err
	}
	return final(codeRefTaken, fmt.Errorf("the fleet's ledger gives ref %s to node %.64q; this create is aborted", x.op.Ref, signer))
}

// codeRefTaken is the code of a create whose ref another node holds: nothing
// to resume, the worker goes straight to the compensation list.
const codeRefTaken = "ref_taken"

// fleetGate (restore T10g): a restore of a project this node owns in a
// fleet ends only through the gate. A wait on an unread key is passed by the
// operator's recheck mark of the epoch, a wait on the own claim never.
// On a node declared lost no restore ends, whatever the owner epoch.
func (x *job) fleetGate(ctx context.Context) error {
	if lost, err := x.r.nodeLost(ctx); err != nil {
		return err
	} else if lost {
		return errNodeLost()
	}
	p, err := x.r.st.GetProject(ctx, x.op.Ref)
	if err != nil || p.OwnerEpoch == 0 {
		return err
	}
	fl := x.r.fleet()
	if fl == nil {
		return fmt.Errorf("project %s is owned at epoch %d in a fleet, and this node's fleet membership is not loaded", p.Ref, p.OwnerEpoch)
	}
	return x.gateEnd(ctx, fl, p.OwnerEpoch, true)
}

// gateEnd applies the gate's answer at epoch: Pass ends the step, Wait waits
// (with recheck: a recheck mark passes a wait that is not on the own claim),
// Fence fences the project and fails the operation, Foreign fails it.
func (x *job) gateEnd(ctx context.Context, fl Fleet, epoch int64, recheck bool) error {
	ref := x.op.Ref
	g, err := fl.Gate(ctx, ref, uint64(epoch))
	if err != nil {
		return err
	}
	for _, k := range g.Reported {
		x.r.log.Warn("fleet key present and not valid", "op", x.op.ID, "ref", ref, "key", k)
	}
	switch g.State {
	case fleet.GatePass:
		x.admitted(ctx)
		return nil
	case fleet.GateWait:
		if recheck && g.Cause != ownClaim {
			_, err := x.r.st.GetFleetToken(ctx, ref, epoch, "recheck")
			if err == nil {
				x.r.log.Warn("fleet gate waits; passed by the operator's recheck mark", "op", x.op.ID, "ref", ref, "cause", g.Cause)
				return nil
			}
			if !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		return &later{d: x.r.waitEvery}
	case fleet.GateFence:
		x.r.log.Warn("fleet gate fences the project", "op", x.op.ID, "ref", ref, "key", g.Cause)
		// A create's project is still provisioning, which is never fenced: it is
		// not routed, its create fails here.
		if _, err := x.r.st.SetFencedBy(ctx, ref, g.Cause, x.op.ID); err != nil && !(x.op.Kind == "create" && errors.Is(err, store.ErrConflict)) {
			return err
		}
		return final("fenced", fmt.Errorf("the fleet's ledger holds %.128s: this node no longer serves project %s", g.Cause, ref))
	case fleet.GateForeign:
		return final("foreign_claim", fmt.Errorf("project %s's claim at epoch %d is missing or not this node's", ref, epoch))
	}
	return fmt.Errorf("fleet gate: unknown answer %d", g.State)
}

// admitted records that the project passed the gate in the store's current
// control-plane epoch (a pass on the operator's mark is none). A write that
// fails only costs the project its service across a later restart while the
// ledger does not answer: the safe side, so the step does not fail on it.
func (x *job) admitted(ctx context.Context) {
	epoch, err := x.r.st.Epoch(ctx)
	if err == nil {
		err = x.r.st.SetAdmittedEpoch(ctx, x.op.Ref, epoch)
	}
	if err != nil {
		x.r.log.Warn("recording the epoch the project passed the fleet gate in", "op", x.op.ID, "ref", x.op.Ref, "err", x.r.text(err))
	}
}

// fleetTomb is the tombstone of the epoch p is owned at (1 for a create not
// yet confirmed), signed by this node; nil when the project has no claim
// token there. A tombstone already stored is returned as it is. A node
// declared lost signs none: the project is the fleet's to adopt, and a
// tombstone of its epoch would make every later claim of it invalid.
func (x *job) fleetTomb(ctx context.Context, p store.Project) (*store.FleetToken, error) {
	epoch := max(p.OwnerEpoch, 1)
	claim, err := x.r.st.GetFleetToken(ctx, p.Ref, epoch, "claim")
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if t, err := x.r.st.GetFleetToken(ctx, p.Ref, epoch, "tomb"); err == nil {
		return &t, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if lost, err := x.r.nodeLost(ctx); err != nil {
		return nil, err
	} else if lost {
		x.r.log.Warn("this node is declared lost: the project is removed here and no tombstone is signed", "op", x.op.ID, "ref", p.Ref)
		return nil, nil
	}
	fl := x.r.fleet()
	if fl == nil {
		return nil, fmt.Errorf("project %s has a fleet claim at epoch %d, and this node's fleet membership is not loaded to sign its tombstone", p.Ref, epoch)
	}
	body, err := fl.Sign(ctx, fleet.Object{Type: fleet.TypeTomb, Key: fleet.ProjectKey(fleet.TypeTomb, p.Ref, uint64(epoch)),
		Ref: p.Ref, Epoch: uint64(epoch), Auth: fleet.HashOf(claim.Body)})
	if errors.Is(err, fleet.ErrNodeLost) {
		// Declared lost since the check above: as there, no tombstone.
		x.r.log.Warn("this node is declared lost: the project is removed here and no tombstone is signed", "op", x.op.ID, "ref", p.Ref)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &store.FleetToken{Ref: p.Ref, Epoch: epoch, Kind: "tomb", Body: body}, nil
}
