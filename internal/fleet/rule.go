package fleet

import (
	"crypto/ed25519"
	"strconv"
	"strings"
)

// State is what a read of one key found.
type State int

const (
	// Unknown: the store did not answer, or an object this one depends on
	// could not be read. Never a decision: the caller waits and reads again.
	Unknown State = iota
	// Absent: a version listing of the exact key answered with no object.
	Absent
	// Invalid: an object is there and the rule does not admit it. It is
	// reported and decides nothing; it is neither present nor absent.
	Invalid
	// Valid: an object is there, it chains to the root and the rule admits it.
	Valid
)

func (s State) String() string {
	return [...]string{"unknown", "absent", "invalid", "valid"}[s]
}

// Reason says why an object is invalid, or why a read is unknown.
type Reason string

const (
	ReasonTooLarge       Reason = "too-large"         // over MaxObject bytes
	ReasonTruncated      Reason = "truncated"         // the bytes end before the object does
	ReasonMalformed      Reason = "malformed"         // not an object of this format
	ReasonUnknownType    Reason = "unknown-type"      // a type this release does not know
	ReasonDuplicateField Reason = "duplicate-field"   // a field written twice
	ReasonBadValue       Reason = "bad-value"         // a field's value is not admitted
	ReasonOtherFleet     Reason = "other-fleet"       // signed for another fleet
	ReasonWrongKey       Reason = "wrong-key"         // signed for another key than the one it sits at
	ReasonStaleEpoch     Reason = "stale-epoch"       // the same project's object of an older epoch, at a newer epoch's key
	ReasonNotRoot        Reason = "not-root"          // an enrolment or declaration not signed by the root
	ReasonWrongSigner    Reason = "wrong-signer"      // not signed by the key of the node it names
	ReasonNotEnrolled    Reason = "not-enrolled"      // the node it names has no valid enrolment
	ReasonEnrolMismatch  Reason = "enrol-mismatch"    // it names another enrolment of that node than the valid one
	ReasonBadKind        Reason = "bad-kind"          // a create claim above epoch 1, or another kind at 1
	ReasonEpochGap       Reason = "epoch-gap"         // the previous epoch has no valid claim
	ReasonNoClaim        Reason = "no-claim"          // a release or tombstone of an epoch without a valid claim
	ReasonNotOwner       Reason = "not-owner"         // a release or tombstone not by the owner at its epoch
	ReasonReleased       Reason = "released"          // a tombstone of an epoch its owner released: the project is no longer its to delete
	ReasonTombstoned     Reason = "tombstoned"        // a claim after the project was deleted
	ReasonNotAuthorised  Reason = "not-authorised"    // a claim the rule of its kind does not allow
	ReasonAuthMismatch   Reason = "auth-mismatch"     // it names another authorising object than the valid one
	ReasonUnreadable     Reason = "unreadable"        // the store did not answer, or answered out of shape
	ReasonNoRoot         Reason = "no-root"           // the root key given is not an Ed25519 public key: nothing can be judged
	ReasonTooManyVersion Reason = "too-many-versions" // more versions than a read pages through
)

// Verdict is the answer for one key.
type Verdict struct {
	State    State
	Reason   Reason  // Invalid and Unknown
	Obj      *Object // Valid only
	Hash     Hash    // Valid and Invalid: the hash of the bytes judged
	Versions int     // object versions listed at the key; more than one is reported
}

// Lookup is the verdict of another key of the same ledger, as Read gives it.
type Lookup func(key string) Verdict

func invalid(r Reason, h Hash) Verdict { return Verdict{State: Invalid, Reason: r, Hash: h} }

// unknown is the answer when a dependency could not be read: its reason only.
func unknown(dep Verdict) Verdict { return Verdict{State: Unknown, Reason: dep.Reason} }

// Check is the one rule: whether b, read at key, is a valid object of
// fleet under root. look answers for the objects b depends on (the signer's
// enrolment, the previous claim, a release, a declaration, a tombstone); an
// unknown dependency makes the answer unknown, never invalid or valid. So
// does a root that is not a key: nothing is judged without one.
func Check(root ed25519.PublicKey, fleet, key string, b []byte, look Lookup) Verdict {
	if len(root) != ed25519.PublicKeySize {
		return Verdict{State: Unknown, Reason: ReasonNoRoot}
	}
	h := HashOf(b)
	o, signed, r := decode(b)
	if r != "" {
		return invalid(r, h)
	}
	if o.Fleet != fleet {
		return invalid(ReasonOtherFleet, h)
	}
	if o.Key != key {
		if t, ref, epoch, ok := parseProjectKey(key); ok && t == o.Type && ref == o.Ref && o.Epoch < epoch {
			return invalid(ReasonStaleEpoch, h)
		}
		return invalid(ReasonWrongKey, h)
	}
	ok := func() Verdict { return Verdict{State: Valid, Obj: o, Hash: h} }
	switch o.Type {
	case TypeEnrol:
		if !ed25519.Verify(root, signed, o.Sig) {
			return invalid(ReasonNotRoot, h)
		}
		return ok()
	case TypeLost:
		if !ed25519.Verify(root, signed, o.Sig) {
			return invalid(ReasonNotRoot, h)
		}
		e := look(EnrolKey(o.Node))
		switch {
		case e.State == Unknown:
			return unknown(e)
		case e.State != Valid:
			return invalid(ReasonNotEnrolled, h)
		case e.Hash != o.Enrol:
			return invalid(ReasonEnrolMismatch, h)
		}
		return ok()
	}
	// A project's object: signed by the enrolled node it names.
	e := look(EnrolKey(o.Signer))
	switch {
	case e.State == Unknown:
		return unknown(e)
	case e.State != Valid:
		return invalid(ReasonNotEnrolled, h)
	case e.Hash != o.SignerEnrol:
		return invalid(ReasonEnrolMismatch, h)
	case !ed25519.Verify(e.Obj.PublicKey, signed, o.Sig):
		return invalid(ReasonWrongSigner, h)
	}
	if o.Type != TypeClaim {
		// A release or tombstone at N: by the owner at N, naming its claim.
		c := look(ProjectKey(TypeClaim, o.Ref, o.Epoch))
		switch {
		case c.State == Unknown:
			return unknown(c)
		case c.State != Valid:
			return invalid(ReasonNoClaim, h)
		case c.Obj.Signer != o.Signer:
			return invalid(ReasonNotOwner, h)
		case c.Hash != o.Auth:
			return invalid(ReasonAuthMismatch, h)
		}
		if o.Type == TypeTomb {
			// What an owner released is the next owner's: its tombstone, whenever
			// it is put, undoes no claim made on that release.
			switch rel := look(ProjectKey(TypeRelease, o.Ref, o.Epoch)); rel.State {
			case Unknown:
				return unknown(rel)
			case Valid:
				return invalid(ReasonReleased, h)
			}
		}
		return ok()
	}
	if (o.Epoch == 1) != (o.Kind == KindCreate) {
		return invalid(ReasonBadKind, h)
	}
	if o.Epoch == 1 {
		if o.Auth != (Hash{}) {
			return invalid(ReasonAuthMismatch, h)
		}
		return ok()
	}
	// Claim N+1 by X: claim N valid with owner O, no valid tombstone at N, and
	// the rule of its kind.
	n := o.Epoch - 1
	prev := look(ProjectKey(TypeClaim, o.Ref, n))
	switch {
	case prev.State == Unknown:
		return unknown(prev)
	case prev.State != Valid:
		return invalid(ReasonEpochGap, h)
	}
	owner := prev.Obj.Signer
	switch t := look(ProjectKey(TypeTomb, o.Ref, n)); t.State {
	case Unknown:
		return unknown(t)
	case Valid:
		return invalid(ReasonTombstoned, h)
	}
	var auth Verdict
	switch o.Kind {
	case KindMove: // a valid release at N, by O, names X
		auth = look(ProjectKey(TypeRelease, o.Ref, n))
		if auth.State == Valid && auth.Obj.Target != o.Signer {
			return invalid(ReasonNotAuthorised, h)
		}
	case KindAdopt: // lost/O is valid; X is enrolled (above)
		// Whether X is itself declared lost is not asked here: a declaration
		// made after this claim must not undo it, or the project could not be
		// adopted from X in turn. Who publishes a claim refuses a lost signer.
		auth = look(LostKey(owner))
	case KindReturn: // X = O, O's release at N names T, lost/T is valid
		if o.Signer != owner {
			return invalid(ReasonNotAuthorised, h)
		}
		rel := look(ProjectKey(TypeRelease, o.Ref, n))
		if rel.State != Valid {
			auth = rel
			break
		}
		auth = look(LostKey(rel.Obj.Target))
	}
	switch {
	case auth.State == Unknown:
		return unknown(auth)
	case auth.State != Valid:
		return invalid(ReasonNotAuthorised, h)
	case auth.Hash != o.Auth:
		return invalid(ReasonAuthMismatch, h)
	}
	return ok()
}

// parseProjectKey reads owners/<ref>/<epoch>.<type>.
func parseProjectKey(key string) (Type, string, uint64, bool) {
	rest, ok := strings.CutPrefix(key, "owners/")
	ref, rest, ok2 := strings.Cut(rest, "/")
	num, t, ok3 := strings.Cut(rest, ".")
	if !ok || !ok2 || !ok3 || !refRE.MatchString(ref) || !epochRE.MatchString(num) {
		return "", "", 0, false
	}
	n, _ := strconv.ParseUint(num, 10, 64)
	return Type(t), ref, n, true
}
