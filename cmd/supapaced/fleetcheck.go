package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/store"
)

// The node's checks of its own projects against the fleet's ledger: at the
// start of each project's adoption, before anything of it is started
// (fleetAdmit), and periodically for every served project (fleetRecheck).
// Only a valid object fences; a read the ledger did not answer is never a
// fence: a served project of the store's epoch keeps being served, with an
// alert.

// fleetStore is what the checks need from the store beyond refStore;
// *store.Store satisfies it.
type fleetStore interface {
	Epoch(context.Context) (int64, error)
	SetFenced(ctx context.Context, ref, cause string) (int64, error)
	RaiseAlert(ctx context.Context, subject, code, severity string, figures map[string]int64) error
	ClearAlert(ctx context.Context, subject, code string) error
	GetFleetToken(ctx context.Context, ref string, epoch int64, kind string) (store.FleetToken, error)
	DeleteFleetToken(ctx context.Context, ref string, epoch int64, kind string) error
	RetryOperation(ctx context.Context, id int64) error
}

// admittedStore records the control-plane epoch in which a row last passed
// the gate, so that a restart in that epoch serves it on an unanswered read
// although the row was created in an earlier one; *store.Store satisfies it.
type admittedStore interface {
	AdmittedEpoch(ctx context.Context, ref string) (int64, error)        // 0: never admitted
	SetAdmittedEpoch(ctx context.Context, ref string, epoch int64) error // raises, never lowers
}

// The alerts the checks raise (the fence's own, "fenced", is the store's).
const (
	alertForeignClaim   = "fleet-foreign-claim"     // a row whose claim this node's key did not sign: never served
	alertLedgerUnread   = "fleet-ledger-unreadable" // served without the ledger's answer
	alertOwnClaim       = "fleet-own-claim"         // the ledger answered and the own claim is not valid
	alertReported       = "fleet-reported"          // keys present and not valid: they decide nothing
	alertNodeKey        = "fleet-node-key"          // the node's membership or key does not load: claimed rows not served
	causeOwnClaim       = fleet.CauseOwnClaim       // the gate's Cause when it waits on the own claim
	tokenRecheck        = "recheck"                 // an operator's override: read again at every round
	defaultFleetRecheck = time.Hour
)

// gateMax bounds one gate read: a ledger that hangs does not spend the
// adoption's budget. Its own deadline is an unanswered ledger, not a local
// failure.
var gateMax = 30 * time.Second

// fleetAlerts are the checks' own alerts of a project, cleared when a later
// read passes (fleet-reported only when that read reported nothing).
var fleetAlerts = []string{alertForeignClaim, alertLedgerUnread, alertOwnClaim, alertNodeKey}

// recheckStates: the states in which a marked project is read (those a fence applies to).
var recheckStates = []string{"active", "restoring", "parked", "importing"}

// fleetMember is the node's membership, nil when the node is in no fleet.
func (d *daemon) fleetMember() saga.Fleet {
	if d.fleet == nil || !d.fleet.Member() {
		return nil
	}
	return d.fleet
}

// gate is one gate read of p at its owner_epoch, within gateMax. An
// unanswered ledger is the engine's Wait with no error; an error is local
// (the node's identity, the store) and decides nothing: the caller adopts
// nothing new and fences nothing. Every key reported present and not valid
// raises an alert; a Pass clears the project's earlier alerts.
func (d *daemon) gate(ctx context.Context, f saga.Fleet, fs fleetStore, p store.Project) (fleet.GateResult, error) {
	gctx, cancel := context.WithTimeout(ctx, gateMax)
	g, err := f.Gate(gctx, p.Ref, uint64(p.OwnerEpoch))
	expired := gctx.Err() != nil && ctx.Err() == nil
	cancel()
	if err != nil && expired {
		// The read did not end within gateMax (the ledger hangs, or the
		// node's reads queue behind one another): unread, as a ledger that did not answer.
		slog.Warn("fleet: the ledger did not answer within the gate's bound", "ref", p.Ref, "epoch", p.OwnerEpoch, "bound", gateMax.String())
		return fleet.GateResult{State: fleet.GateWait, Cause: "unread"}, nil
	}
	if err != nil {
		slog.Warn("fleet: the gate failed on this node; nothing decided", "ref", p.Ref, "epoch", p.OwnerEpoch, "err", clean(err))
		return fleet.GateResult{}, err
	}
	if len(g.Reported) > 0 {
		slog.Warn("fleet: keys present and not valid", "ref", p.Ref, "keys", g.Reported)
		d.alert(ctx, fs, p.Ref, alertReported, "warn", map[string]int64{"keys": int64(len(g.Reported))})
	}
	if g.State == fleet.GatePass {
		clear := fleetAlerts
		if len(g.Reported) == 0 {
			clear = append(slices.Clone(fleetAlerts), alertReported)
		}
		for _, code := range clear {
			if err := fs.ClearAlert(ctx, p.Ref, code); err != nil {
				slog.Warn("fleet: clearing an alert", "ref", p.Ref, "code", code, "err", clean(err))
			}
		}
	}
	return g, nil
}

// undecided is a gate that failed on this node: nothing is served or fenced
// on it. When the failure is the node's identity — its membership or its
// key does not load, a sealed key that is there and does not open included —
// the project pages: it stays held back until the operator repairs the node.
func (d *daemon) undecided(ctx context.Context, fs fleetStore, ref string, err error) {
	if errors.Is(err, fleet.ErrNoIdentity) {
		slog.Error("fleet: a claimed project on a node whose identity does not load; not served", "ref", ref, "err", clean(err))
		d.alert(ctx, fs, ref, alertNodeKey, "page", nil)
	}
}

func (d *daemon) alert(ctx context.Context, fs fleetStore, ref, code, severity string, figures map[string]int64) {
	if err := fs.RaiseAlert(ctx, ref, code, severity, figures); err != nil {
		slog.Error("fleet: raising an alert", "ref", ref, "code", code, "err", clean(err))
	}
}

// fence marks ref fenced and queues the operation that stops it, then
// drains its route at once: the operation may queue behind the project's
// earlier ones. false: the store refused; the caller retries at the next round.
func (d *daemon) fence(ctx context.Context, fs fleetStore, ref, cause string) bool {
	id, err := fs.SetFenced(ctx, ref, cause)
	if err != nil {
		slog.Error("fleet: fencing; retried at the next round", "ref", ref, "key", cause, "err", clean(err))
		return false
	}
	slog.Error("fleet: project fenced: a valid ledger object says this node may not serve it", "ref", ref, "key", cause, "op", id)
	d.drainFenced(ctx, ref)
	return true
}

// drainFenced writes ref's route draining (the host answers 503) when the
// fence is decided, without waiting for the fence operation and from the
// spec that needs no secret. The fence operation is taken next, before any
// other, and drains it again under the project's lock; an operation queued
// earlier runs no step on a fenced project, so only one that was running
// when the fence was decided can write the route once more before that.
func (d *daemon) drainFenced(ctx context.Context, ref string) {
	s, err := d.rn.DrainSpec(ctx, ref)
	if err == nil {
		r := d.ag.RouteFor(s, "draining")
		_, err = d.ag.SetRoute(ctx, ref, &r)
	}
	if err != nil {
		slog.Warn("fleet: draining a fenced project's route; its fence operation drains it", "ref", ref, "err", clean(err))
	}
}

// fleetAdmit is the gate of a project's adoption, before anything of it is
// started: true lets it be served. On a node declared lost: false, whatever
// the row. A project with no claim (owner_epoch 0):
// true; a claimed one on a node in no fleet: as Foreign. Foreign (its claim not signed by this node's
// key): false, an alert, no state change. Fence: fenced, false. Wait — the
// ledger did not answer, or the own claim is not valid — serves a row of the
// store's control-plane epoch with an alert, and holds back a row of an
// older one until the gate answers (the adoption retries it each round).
func (d *daemon) fleetAdmit(ctx context.Context, p store.Project) (adopt bool) {
	if lost, err := d.nodeLost(ctx); err != nil {
		slog.Warn("fleet: whether this node is declared lost could not be read; the project is not started, retried at the next round", "ref", p.Ref, "err", clean(err))
		return false
	} else if lost {
		slog.Warn("fleet: this node is declared lost; the project is not started", "ref", p.Ref)
		return false
	}
	if p.OwnerEpoch == 0 {
		return true
	}
	fs, ok := d.st.(fleetStore)
	if !ok {
		slog.Error("fleet: the store cannot record a fence; the project is not served", "ref", p.Ref)
		return false
	}
	f := d.fleetMember()
	if f == nil {
		// A claimed row on a node in no fleet: a store put on another machine
		// or a node initialised again does not hold the key of its claim.
		slog.Error("fleet: a claimed project on a node in no fleet; not served", "ref", p.Ref, "epoch", p.OwnerEpoch)
		d.alert(ctx, fs, p.Ref, alertForeignClaim, "page", nil)
		return false
	}
	g, err := d.gate(ctx, f, fs, p)
	if err != nil {
		// A store without its key is held back, never "wait and serve".
		d.undecided(ctx, fs, p.Ref, err)
		return false // nothing decided: retried at the next round
	}
	switch g.State {
	case fleet.GatePass:
		d.markAdmitted(ctx, fs, p.Ref)
		return true
	case fleet.GateForeign:
		slog.Error("fleet: the project's claim was not signed by this node; not served", "ref", p.Ref, "epoch", p.OwnerEpoch)
		d.alert(ctx, fs, p.Ref, alertForeignClaim, "page", nil)
		return false
	case fleet.GateFence:
		d.fence(ctx, fs, p.Ref, g.Cause)
		return false
	}
	epoch, err := fs.Epoch(ctx)
	if err == nil && p.Epoch != epoch {
		if as, ok := d.st.(admittedStore); ok {
			var at int64
			if at, err = as.AdmittedEpoch(ctx, p.Ref); err == nil && at == epoch {
				p.Epoch = epoch // admitted in this epoch: served across a restart with the ledger unread
			}
		}
	}
	if err != nil || p.Epoch != epoch {
		slog.Warn("fleet: a project of an earlier control-plane epoch waits for the ledger's answer", "ref", p.Ref,
			"row_epoch", p.Epoch, "cause", g.Cause)
		return false
	}
	code := alertLedgerUnread
	if g.Cause == causeOwnClaim {
		code = alertOwnClaim
	}
	slog.Warn("fleet: served without the ledger's confirmation", "ref", p.Ref, "cause", g.Cause)
	d.alert(ctx, fs, p.Ref, code, "warn", nil)
	return true
}

// fleetRecheck is the periodic read of every active claimed project: a
// valid object fences it, a foreign or an invalid own claim raises an alert,
// an unanswered read changes nothing. It returns the refs whose fence the
// store refused, for the next round.
func (d *daemon) fleetRecheck(ctx context.Context) (refused []string) {
	f, fs, ps := d.fleetCheckInputs(ctx)
	for _, p := range ps {
		if p.State != "active" || ctx.Err() != nil {
			continue
		}
		if r, _ := d.recheckOne(ctx, f, fs, p); r {
			refused = append(refused, p.Ref)
		}
	}
	return refused
}

// notAdmitted is store.NotAdmitted for the daemon's store: a claimed row
// whose epochs cannot be read, or a store without them, counts as not
// admitted (nothing of it is started).
func (d *daemon) notAdmitted(ctx context.Context, p store.Project) bool {
	if p.OwnerEpoch == 0 {
		return false
	}
	as, ok := d.st.(store.AdmitReader)
	if !ok {
		return true
	}
	held, err := store.NotAdmitted(ctx, as, p)
	if err != nil {
		slog.Warn("fleet: whether a project passed the gate in this epoch could not be read; held as it is", "ref", p.Ref, "err", clean(err))
	}
	return held
}

// markAdmitted records that ref passed the gate in the store's current
// epoch; a store without the mark, or a failed write, only loses that
// for rows of an earlier epoch: they are held back while the ledger is unread
// (the safe side).
func (d *daemon) markAdmitted(ctx context.Context, fs fleetStore, ref string) {
	as, ok := d.st.(admittedStore)
	if !ok {
		return
	}
	epoch, err := fs.Epoch(ctx)
	if err == nil {
		err = as.SetAdmittedEpoch(ctx, ref, epoch)
	}
	if err != nil {
		slog.Warn("fleet: recording the epoch a project passed the gate in", "ref", ref, "err", clean(err))
	}
}

// recheckOne reads p and acts on the answer. refused: a fence the store
// refused; undecided: the read decided nothing (an error, an unread ledger).
func (d *daemon) recheckOne(ctx context.Context, f saga.Fleet, fs fleetStore, p store.Project) (refused, undecided bool) {
	g, err := d.gate(ctx, f, fs, p)
	switch {
	case err != nil:
		d.undecided(ctx, fs, p.Ref, err)
		return false, true
	case g.State == fleet.GatePass:
		d.markAdmitted(ctx, fs, p.Ref)
	case g.State == fleet.GateFence:
		return !d.fence(ctx, fs, p.Ref, g.Cause), false
	case g.State == fleet.GateForeign:
		d.alert(ctx, fs, p.Ref, alertForeignClaim, "page", nil)
	case g.Cause == causeOwnClaim:
		d.alert(ctx, fs, p.Ref, alertOwnClaim, "warn", nil)
	default:
		return false, true
	}
	return false, false
}

// fenceStates are the states SetFenced takes a project from.
var fenceStates = []string{"active", "restoring", "parked", "importing"}

// fleetRetryFences, at every round: each ref of refused (a fence the store
// refused) is read again — only those —, fenced on a valid object, and kept
// while the store refuses, the read decides nothing, or the row is in a
// state a fence cannot take yet; and each fenced row whose last fence
// operation ended failed, with no open operation, has it queued again. It
// returns the refs still to retry.
func (d *daemon) fleetRetryFences(ctx context.Context, refused []string) (still []string) {
	f, fs, ps := d.fleetCheckInputs(ctx)
	if f == nil {
		return refused // no decision: retried at the next round
	}
	for _, p := range ps {
		if ctx.Err() != nil {
			return append(still, refused...)
		}
		switch {
		case slices.Contains(refused, p.Ref) && slices.Contains(fenceStates, p.State):
			if r, u := d.recheckOne(ctx, f, fs, p); r || u {
				still = append(still, p.Ref)
			}
		case slices.Contains(refused, p.Ref) && p.State != "fenced" && slices.Contains(retryableStates, p.State):
			still = append(still, p.Ref) // an operation holds it in another state: read once it is back
		case p.State == "fenced":
			d.requeueFence(ctx, fs, p)
		}
	}
	return still
}

// retryableStates: a refused fence's row is kept for a retry while it is in
// one of these (an operation's passing states); deleted, purged or moved
// rows leave the list.
var retryableStates = []string{"restarting", "provisioning"}

// requeueFence queues p's failed fence operation again when nothing of p is
// open. No ledger read: the row was fenced on a valid object, and finishing
// a fence already decided needs none.
func (d *daemon) requeueFence(ctx context.Context, fs fleetStore, p store.Project) {
	ops, err := d.st.ListOperations(ctx, p.Ref)
	if err != nil {
		slog.Warn("fleet: reading a fenced project's operations; read again at the next round", "ref", p.Ref, "err", clean(err))
		return
	}
	var last *store.Operation
	for i := range ops {
		switch o := &ops[i]; {
		case o.State == "pending" || o.State == "running" || o.State == "waiting_job" || o.State == "aborting":
			return // an open operation: the fence follows it, or is it
		case o.Kind == "fence" && (last == nil || o.ID > last.ID):
			last = o
		}
	}
	if last == nil || last.State != "failed" {
		return
	}
	if err := fs.RetryOperation(ctx, last.ID); err != nil {
		slog.Warn("fleet: queueing a failed fence again; at the next round", "ref", p.Ref, "op", last.ID, "err", clean(err))
		return
	}
	slog.Error("fleet: a fence operation that had failed is queued again", "ref", p.Ref, "op", last.ID)
}

// fleetRecheckMarked reads each project that carries a recheck token (one
// started without the gate on the operator's word) until the gate answers
// anything but an unread key, acts on that answer, then clears the token.
func (d *daemon) fleetRecheckMarked(ctx context.Context) {
	f, fs, ps := d.fleetCheckInputs(ctx)
	for _, p := range ps {
		if ctx.Err() != nil {
			return
		}
		if !slices.Contains(recheckStates, p.State) {
			continue
		}
		if _, err := fs.GetFleetToken(ctx, p.Ref, p.OwnerEpoch, tokenRecheck); errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			slog.Warn("fleet: reading a recheck mark; retried at the next round", "ref", p.Ref, "err", clean(err))
			continue
		}
		g, err := d.gate(ctx, f, fs, p)
		switch {
		case err != nil:
			continue // nothing decided: the mark stays
		case g.State == fleet.GatePass:
		case g.State == fleet.GateFence:
			if !d.fence(ctx, fs, p.Ref, g.Cause) {
				continue // refused: the mark stays, read again at the next round
			}
		case g.State == fleet.GateForeign:
			d.alert(ctx, fs, p.Ref, alertForeignClaim, "page", nil)
		case g.Cause == causeOwnClaim:
			d.alert(ctx, fs, p.Ref, alertOwnClaim, "warn", nil)
		default:
			continue // not read yet: the mark stays
		}
		if err := fs.DeleteFleetToken(ctx, p.Ref, p.OwnerEpoch, tokenRecheck); err != nil {
			slog.Warn("fleet: clearing a recheck mark; read again at the next round", "ref", p.Ref, "err", clean(err))
			continue
		}
		slog.Info("fleet: a project started without the ledger has been read", "ref", p.Ref, "state", int(g.State))
	}
}

// holdClaimedOffFleet pages every claimed row on a node that is in no fleet
// (its membership file gone): such a row is not this node's to serve. The
// state is left alone; the operator decides.
func (d *daemon) holdClaimedOffFleet(ctx context.Context, fs fleetStore) {
	ps, err := d.st.ListProjects(ctx)
	if err != nil {
		slog.Warn("fleet: listing projects; checked at the next round", "err", clean(err))
		return
	}
	for _, p := range ps {
		if p.OwnerEpoch > 0 && slices.Contains(recheckStates, p.State) {
			slog.Error("fleet: a claimed project on a node in no fleet; held back", "ref", p.Ref, "epoch", p.OwnerEpoch)
			d.alert(ctx, fs, p.Ref, alertForeignClaim, "page", nil)
		}
	}
}

// fleetCheckInputs is the membership, the store and the claimed projects;
// none (no decision) when the node is in no fleet or the store cannot be
// read. A membership or key that does not load is the gate's to say, for
// each project it is asked about.
func (d *daemon) fleetCheckInputs(ctx context.Context) (saga.Fleet, fleetStore, []store.Project) {
	fs, ok := d.st.(fleetStore)
	if d.fleet == nil || !ok {
		return nil, nil, nil
	}
	f := d.fleetMember()
	if f == nil {
		d.holdClaimedOffFleet(ctx, fs)
		return nil, nil, nil
	}
	ps, err := d.st.ListProjects(ctx)
	if err != nil {
		slog.Warn("fleet: listing projects; checked at the next round", "err", clean(err))
		return nil, nil, nil
	}
	claimed := ps[:0]
	for _, p := range ps {
		if p.OwnerEpoch > 0 {
			claimed = append(claimed, p)
		}
	}
	return f, fs, claimed
}

// nodeLost reports whether this node stores its own valid loss declaration.
// Such a node starts nothing, whatever a row's state or epoch: the adoption
// and the repair pass, a wake and a request for a restart, a restore or a
// create ask this first. A node in no fleet is not lost, and reads nothing
// for it. A declaration that cannot be read — the store fails, or a
// membership the node has does not load — is fleet.ErrLostUnknown, never
// "not lost": the caller starts nothing and tries again later.
func (d *daemon) nodeLost(ctx context.Context) (bool, error) {
	f, ok := d.fleet.(interface {
		Lost(context.Context) (bool, error)
	})
	if !ok || d.fleetMember() == nil {
		return false, nil
	}
	lost, err := f.Lost(ctx)
	if err != nil {
		return false, fmt.Errorf("%w: %w", fleet.ErrLostUnknown, err)
	}
	return lost, nil
}

// stopIfLost: a node that stores its own valid loss declaration serves
// nothing. Its active projects are fenced by their gate; here, at every
// round, every tenant container is stopped whatever its row's state — a row
// moved to another node is read by no check and taken by no fence, and a
// take-back or a promotion under way may have started its cluster. A
// declaration that cannot be checked stops nothing.
func (d *daemon) stopIfLost(ctx context.Context) {
	f, ok := d.fleet.(interface {
		Lost(context.Context) (bool, error)
	})
	if !ok || d.fleetMember() == nil {
		return
	}
	lost, err := f.Lost(ctx)
	if err == nil && lost {
		slog.Warn("fleet: this node is declared lost: every tenant is stopped")
		err = d.ag.StopAllTenants(ctx)
	}
	if err != nil && ctx.Err() == nil {
		slog.Warn("fleet: stopping the tenants of a node declared lost; tried again at the next round", "err", clean(err))
	}
}

// fleetRecheckEvery is the period of the full check: fleet_recheck on a
// development node, else an hour.
func (d *daemon) fleetRecheckEvery() time.Duration {
	if v, err := time.ParseDuration(d.cfg.FleetRecheck); err == nil && v > 0 && nodecfg.DevNode(d.p) {
		return v
	}
	return defaultFleetRecheck
}

// fleetCheckLoop runs the marked projects' read and the fences' retries at
// every round (each retryEvery, or the period when shorter) and the full
// check at the first round and then each period, until ctx ends. The first
// round reads what was served at the start without the adoption's gate (a
// project whose adoption an open operation deferred, and the operation then
// exposed). Each full check begins by bringing in the projects the node
// served before it was in a fleet.
func (d *daemon) fleetCheckLoop(ctx context.Context) {
	every := d.fleetRecheckEvery()
	tick := min(d.retryEvery, every)
	next := time.Now()
	var refused []string
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(tick):
		}
		if !time.Now().Before(next) {
			d.fleetClaimExisting(ctx)
			refused = append(refused, d.fleetRecheck(ctx)...)
			slices.Sort(refused)
			refused = slices.Compact(refused)
			next = time.Now().Add(every)
		} else {
			refused = d.fleetRetryFences(ctx, refused)
		}
		d.fleetRecheckMarked(ctx)
		d.stopIfLost(ctx)
	}
}
