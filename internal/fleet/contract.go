package fleet

import "errors"

// The types the node's gate, the bundle and the move share across packages.
// Their logic is elsewhere (gate.go, judge.go, bundle.go, record.go).

// ErrNotBuilt is a stub's answer: the function exists for its callers to
// compile against, its work is not in this build.
var ErrNotBuilt = errors.New("fleet: not built")

// GateState is the gate's answer for one transition into service.
type GateState int

const (
	GatePass  GateState = iota + 1 // the node may serve the project at the epoch
	GateWait                       // a key could not be read, or the own claim is not yet valid: try again
	GateFence                      // a valid object says another node owns the project, or the node is declared lost
	// GateForeign: the row's claim at owner_epoch is missing or not signed by
	// this node's key under its enrolment (a store put on another machine, a
	// node initialised again): never served, an alert, no state change.
	GateForeign
)

// GateResult is the gate's answer. Cause: the fencing key, or why it waits.
// Reported: keys present and not valid (reported, decide nothing).
type GateResult struct {
	State    GateState
	Cause    string
	Reported []string
}

// Offer is what a move's or an adoption's target hands the source: the key
// its bundle is sealed to. Epoch is the one the target will claim; Key an
// X25519 public key.
type Offer struct {
	Fleet, Ref string
	Epoch      uint64
	Node       string
	NodeEnrol  Hash
	Key        [32]byte
}

// BundleHeader is a bundle's clear header. Epoch is the source's N.
type BundleHeader struct {
	Format, Schema                               int
	Fleet, Ref                                   string
	Epoch                                        uint64
	Source, Target, Stanza                       string
	Timeline                                     int
	LSN, Prev, Segment, Set, Image, Arch, Issuer string
	Record                                       Hash
	RecordRows                                   int
}

const (
	BundleFormat  = 1
	MaxBundle     = 8 << 20  // a bundle's bytes, header and sealed body
	MaxRecordRows = 1 << 18  // a record's rows
	MaxRecord     = 96 << 20 // a record's bytes
)
