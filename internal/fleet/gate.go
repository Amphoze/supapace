package fleet

import "errors"

// GateInput is what the node knows of a project before it reads the ledger.
type GateInput struct {
	Self  string // this node's name in the fleet
	Ref   string
	Epoch uint64 // the epoch the node holds the project at
	Claim Hash   // the hash of the claim the node stores for that epoch
	// Mine: the node stores a claim for that epoch and its own key signed it.
	Mine bool
	// Lost: the node stores its own loss declaration, found valid by an
	// earlier read.
	Lost bool
}

// ErrNoIdentity is a node that cannot answer as a member of its fleet: its
// membership or its signing key does not load (a file missing, damaged or
// unreadable, a key that does not open it). It is a failure of the node
// itself and says nothing of the ledger: a caller must not take it for a
// read the ledger did not answer, which is a waiting gate and no error.
var ErrNoIdentity = errors.New("fleet: the node's identity does not load")

// ErrNodeLost: the node stores its own valid loss declaration. It starts
// nothing and signs nothing new.
var ErrNodeLost = errors.New("this node is declared lost in its fleet: it starts no project")

// ErrLostUnknown: whether the node is declared lost could not be read (its
// store failed, or a membership it has does not load). Unknown is never
// "not lost": nothing is started or signed on it, and the caller tries again.
var ErrLostUnknown = errors.New("fleet: whether this node is declared lost could not be read")

// CauseOwnClaim is a waiting gate's cause when the claim's key was read and
// the node's claim is not the valid object there, whatever else was not read.
const CauseOwnClaim = "own-claim"

// GateKeys are the five keys the gate reads: the node's loss declaration,
// the project's claim, release and tombstone at the epoch, and the claim of
// the next epoch.
func GateKeys(in GateInput) []string {
	return []string{LostKey(in.Self), ProjectKey(TypeClaim, in.Ref, in.Epoch), ProjectKey(TypeRelease, in.Ref, in.Epoch),
		ProjectKey(TypeTomb, in.Ref, in.Epoch), ProjectKey(TypeClaim, in.Ref, in.Epoch+1)}
}

// Gate says whether the node may serve the project, from the verdicts of
// GateKeys (Judge). In this order:
//
// Foreign, without a verdict: the node stores no claim of its own key for
// the epoch.
//
// Fence: the node stores its own declaration (no verdict needed), or one of
// the declaration, the release, the tombstone and the next claim is valid.
// Nothing else fences: an object that is not valid is reported and decides
// nothing, a key that was not read fences nothing.
//
// Wait: the claim at the epoch was read and is not the valid object this
// node signed (CauseOwnClaim, whatever else was not read: a caller that lets
// an operator pass a wait on an unread ledger must not pass this one), or
// one of the five keys is unknown (the cause names it).
//
// Pass otherwise.
func Gate(v map[string]Verdict, in GateInput) GateResult {
	keys := GateKeys(in)
	own := keys[1]
	if !in.Mine {
		return GateResult{State: GateForeign, Cause: own}
	}
	if in.Lost {
		return GateResult{State: GateFence, Cause: keys[0]}
	}
	var res GateResult
	for _, k := range keys {
		if v[k].State == Invalid {
			res.Reported = append(res.Reported, k)
		}
	}
	for _, k := range keys {
		if k != own && v[k].State == Valid {
			res.State, res.Cause = GateFence, k
			return res
		}
	}
	if c := v[own]; c.State != Unknown && (c.State != Valid || c.Obj == nil || c.Obj.Signer != in.Self || c.Hash != in.Claim) {
		res.State, res.Cause = GateWait, CauseOwnClaim
		return res
	}
	for _, k := range keys {
		if c := v[k]; c.State == Unknown {
			res.State, res.Cause = GateWait, k
			if c.Reason != "" {
				res.Cause += ": " + string(c.Reason)
			}
			return res
		}
	}
	res.State = GatePass
	return res
}
