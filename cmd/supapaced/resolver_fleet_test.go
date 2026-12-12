package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
)

const addrL = "203.0.113.5:9443" // the ledger's

// fleetWorld is a resolver world whose node is in a fleet: the ledger
// endpoint answers addrL, any added endpoint addrB.
func fleetWorld(t *testing.T) (*resolverWorld, *bool, *error) {
	w := newResolverWorld(t)
	in, ledgerErr := true, error(nil)
	w.set(func(w *resolverWorld) { w.answer = addrs(addrA) })
	w.r.loadFleet = func(nodecfg.Paths) (offsite.FleetMember, bool, error) {
		return offsite.FleetMember{Ledger: offsite.LedgerLocation{Endpoint: "https://ledger.example.test:9443"}}, in, nil
	}
	w.r.resolveAt = func(_ context.Context, e string, _ nodecfg.Config) ([]netip.AddrPort, error) {
		switch {
		case e == "https://ledger.example.test:9443" && ledgerErr != nil:
			return nil, ledgerErr
		case e == "https://ledger.example.test:9443":
			return addrs(addrL), nil
		}
		return addrs(addrB), nil
	}
	return w, &in, &ledgerErr
}

// The set is the union of the declared endpoint's and the ledger's
// addresses; the job runner is handed the declared endpoint's alone, a ledger
// job the ledger's alone. When the node leaves the fleet the ledger's
// addresses leave the set. Control: a node in no fleet installs the
// declared endpoint's alone.
func TestResolver_UnionWithTheLedger(t *testing.T) {
	w, in, _ := fleetWorld(t)
	w.r.round(t.Context())
	w.wantInstalls(t, addrs(addrA, addrL))
	w.wantHanded(t, addrs(addrA))
	w.wantCurrent(t, addrs(addrA))
	if got, err := w.r.addrsOf("https://ledger.example.test:9443"); err != nil || len(got) != 1 || got[0].String() != addrL {
		t.Errorf("the ledger's part: %v %v", got, err)
	}
	*in = false
	w.r.round(t.Context())
	w.wantInstalls(t, addrs(addrA, addrL), addrs(addrA))
	w.wantHanded(t, addrs(addrA)) // unchanged for the runner
	if got, _ := w.r.addrsOf("https://ledger.example.test:9443"); len(got) != 0 {
		t.Errorf("the ledger's part after it left: %v", got)
	}
	c := newResolverWorld(t)
	c.set(func(w *resolverWorld) { w.answer = addrs(addrA) })
	c.r.round(t.Context())
	c.wantInstalls(t, addrs(addrA))
}

// A ledger endpoint that does not resolve does not hold the declared
// endpoint's addresses back: they are installed and handed out all the same,
// and the ledger keeps the addresses it had (none before it ever resolved).
// Control: once it resolves, the union is installed.
func TestResolver_UnresolvedLedgerKeepsItsOwnPartOnly(t *testing.T) {
	w, _, ledgerErr := fleetWorld(t)
	*ledgerErr = errors.New("no answer")
	w.r.round(t.Context())
	w.wantInstalls(t, addrs(addrA))
	w.wantHanded(t, addrs(addrA))
	*ledgerErr = nil
	w.r.round(t.Context())
	w.wantInstalls(t, addrs(addrA), addrs(addrA, addrL))
	// The store's addresses change while the ledger's name does not resolve:
	// the new ones are installed and handed out, the ledger's stay.
	*ledgerErr = errors.New("no answer")
	w.set(func(w *resolverWorld) { w.answer = addrs(addrB) })
	w.r.round(t.Context())
	w.wantInstalls(t, addrs(addrA), addrs(addrA, addrL), addrs(addrB, addrL))
	w.wantHanded(t, addrs(addrA), addrs(addrB))
	if got, _ := w.r.addrsOf("https://ledger.example.test:9443"); fmt.Sprint(got) != "["+addrL+"]" {
		t.Errorf("the ledger's part: %v", got)
	}
}

// After an install that failed, the job runner is handed the declared
// endpoint's part of what the tables hold, never an address only another
// endpoint resolved to: here the ledger's, still in the file after the node
// left the fleet and the install that would drop it failed. A ledger job is
// handed the ledger's part of that set.
func TestResolver_FailedInstallHandsTheDeclaredPartAlone(t *testing.T) {
	w, in, _ := fleetWorld(t)
	w.r.round(t.Context())
	w.wantInstalls(t, addrs(addrA, addrL))
	*in = false
	w.set(func(w *resolverWorld) { w.installErr = context.DeadlineExceeded })
	w.r.round(t.Context())
	w.wantCurrent(t, addrs(addrA))
	w.wantHanded(t, addrs(addrA))
	if got, _ := w.r.addrsOf("https://ledger.example.test:9443"); fmt.Sprint(got) != "["+addrL+"]" {
		t.Errorf("the ledger's part: %v", got)
	}
}

// A node in a fleet whose first round installed nothing hands nothing out:
// what the file holds may be another endpoint's. Control: a node in no
// fleet hands the file's set, as before a fleet.
func TestResolver_FleetNodeBeforeAnyInstallHandsNothing(t *testing.T) {
	w, _, _ := fleetWorld(t)
	w.set(func(w *resolverWorld) { w.saved, w.resolveErr = addrs(addrA, addrL), errors.New("no answer") })
	w.r.round(t.Context())
	w.wantInstalls(t)
	w.wantCurrent(t, addrs())
	c, in, _ := fleetWorld(t)
	*in = false
	c.set(func(w *resolverWorld) { w.saved, w.resolveErr = addrs(addrA), errors.New("no answer") })
	c.r.round(t.Context())
	c.wantCurrent(t, addrs(addrA))
}

// An endpoint added for a while is in the set until it is released, and its
// part is what addrsOf gives; the job runner never sees it.
func TestResolver_EndpointAddedForAWhile(t *testing.T) {
	w, in, _ := fleetWorld(t)
	*in = false
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { w.r.run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	w.r.roundNow(ctx) // the loop's first round is over
	release := w.r.with(ctx, "https://peer.example.test")
	if got, _ := w.r.addrsOf("https://peer.example.test"); len(got) != 1 || got[0].String() != addrB {
		t.Errorf("the added endpoint's part: %v", got)
	}
	release()
	w.wantInstalls(t, addrs(addrA), addrs(addrA, addrB), addrs(addrA))
	w.wantHanded(t, addrs(addrA))
}

// A daemon that starts on a fleet node whose saved set is already the one
// asked for installs nothing and still hands the declared endpoint's part: a
// set found equal records whose addresses it holds, as an install does.
func TestResolver_FleetNodeStartWithTheSameSetHandsItsPart(t *testing.T) {
	w, _, _ := fleetWorld(t)
	w.set(func(w *resolverWorld) { w.saved = addrs(addrA, addrL) })
	w.r.round(t.Context())
	w.wantInstalls(t)
	w.wantCurrent(t, addrs(addrA))
	w.wantHanded(t, addrs(addrA))
}
