package main

// The service_role key's rotation: three immediate steps in the request
// that asks for it — the store's commit of the new key material, the
// gateway's route entry, the REST service's key set — and the converger
// that repairs a stop between them. Nothing is queued: no operation, no
// marker. Everything is asserted at use on the agent, the worker and the
// store; without it a rotation is refused and nothing is changed.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/store"
)

// keyAgent is what the rotation asks of the agent (*agent.Agent).
type keyAgent interface {
	SetKeySource(func(context.Context, string) ([]jwtx.Key, error))
	SwapRouteKeys(context.Context, string) (int64, bool, error)
	SyncKeySet(context.Context, string) (agent.KeySetOutcome, error)
	OweKeySetSignal(string)
	GatewayGeneration(context.Context) (int64, error)
}

// keyRunner is what the rotation asks of the worker (*saga.Runner).
type keyRunner interface {
	RouteKeys(context.Context, string) ([]jwtx.Key, error)
	NewRotation(context.Context, string) (store.Rotation, error)
	Failpoint(string)
}

// rotStore commits a rotation (*store.Store).
type rotStore interface {
	ChangeMemberRotating(ctx context.Context, ref, issuer, subject, fromRole, toRole string, r store.Rotation) error
	RotateServiceKey(ctx context.Context, r store.Rotation) error
}

// rotateMax bounds the rotation's steps 2 and 3 together, also in an admin
// request (row a2 of the admin path's bounds): steps that have not returned
// are abandoned and the request answers not in force; the round repairs it.
// A variable for the tests.
var rotateMax = 30 * time.Second

const rotationNotHere = "service-key rotation is not available in this daemon"

// authOwedNote says what follows an Auth step that was not done.
const authOwedNote = "the project's Auth server refuses the new service_role key on its admin API until the daemon's round has given it the key"

// setKeySource makes the agent's route and key-set writes take their keys
// from the store, through the worker, at the moment of each write.
func (d *daemon) setKeySource() {
	if ka, ok := d.ag.(keyAgent); ok {
		ka.SetKeySource(d.routeKeys)
	}
}

// routeKeys is the key source: the worker's stored keys of ref.
func (d *daemon) routeKeys(ctx context.Context, ref string) ([]jwtx.Key, error) {
	kr, ok := d.rn.(keyRunner)
	if !ok {
		return nil, errors.New("no key source: the worker cannot read stored keys")
	}
	return kr.RouteKeys(ctx, ref)
}

// keysConverger brings every live project's gateway keys, REST key set and
// function files to the store's, and sends each owed reload signal the agent's rule allows. At
// the start every live project is owed one. It starts and stops nothing, so
// it runs also while the node is not contained (the agent sends no signal
// then).
func (d *daemon) keysConverger(ctx context.Context, first bool) error {
	ka, ok := d.ag.(keyAgent)
	if !ok {
		return nil
	}
	live, err := d.live(ctx)
	if err != nil {
		return err
	}
	if first {
		for _, s := range live {
			ka.OweKeySetSignal(s.Ref)
		}
	}
	// From where the last round stopped: a round cut at its deadline leaves
	// the rest of the list to the next, which begins there, not at the head.
	d.mu.Lock()
	after := d.keysAfter
	d.mu.Unlock()
	slices.SortFunc(live, func(a, b agent.Spec) int { return strings.Compare(a.Ref, b.Ref) })
	i := slices.IndexFunc(live, func(s agent.Spec) bool { return s.Ref > after })
	if i > 0 {
		live = append(live[i:], live[:i]...)
	}
	var errs []error
	for n, s := range live {
		if ctx.Err() != nil {
			break
		}
		if _, _, err := ka.SwapRouteKeys(ctx, s.Ref); err != nil {
			errs = append(errs, fmt.Errorf("%s: gateway keys: %w", s.Ref, err))
		}
		if _, err := ka.SyncKeySet(ctx, s.Ref); err != nil {
			errs = append(errs, fmt.Errorf("%s: key set: %w", s.Ref, err))
		}
		if s.Functions != nil {
			if _, err := d.refreshFunctions(ctx, s.Ref); err != nil {
				errs = append(errs, fmt.Errorf("%s: function files: %w", s.Ref, err))
			}
		}
		// A project cut by the deadline is taken again first — unless the round
		// began with it: then the list moves on, so one slow project cannot hold
		// every other behind it.
		if ctx.Err() == nil || n == 0 {
			d.mu.Lock()
			d.keysAfter = s.Ref
			d.mu.Unlock()
		}
	}
	return errors.Join(errs...)
}

// ChangeMemberRotating changes a member and rotates the project's
// service_role key in one commit, then brings the new key into force. A
// non-nil error means nothing was committed.
func (o ops) ChangeMemberRotating(ctx context.Context, ref, issuer, subject, fromRole, toRole string) (adminapi.RotationOutcome, error) {
	return o.d.rotate(ctx, ref, func(st rotStore, r store.Rotation) error {
		return st.ChangeMemberRotating(ctx, ref, issuer, subject, fromRole, toRole, r)
	})
}

// RotateServiceKey rotates the project's service_role key and brings the new
// key into force. A non-nil error means nothing was committed.
func (o ops) RotateServiceKey(ctx context.Context, ref string) (adminapi.RotationOutcome, error) {
	return o.d.rotate(ctx, ref, func(st rotStore, r store.Rotation) error { return st.RotateServiceKey(ctx, r) })
}

// issuerStore replaces a project's issuer key rows (*store.Store).
type issuerStore interface {
	ReplaceIssuerKeys(ctx context.Context, ref string, rows []store.KeyRow) error
}

// SetIssuerKeys replaces the project's issuer key set and brings it into
// force by the rotation's own steps: the store's commit, the gateway's route
// entry until the gateway serves it, the REST service's key set with its
// reload and Realtime's copy, the function files. The keys' converger
// repairs a stop between them. A non-nil error means nothing was committed.
func (o ops) SetIssuerKeys(ctx context.Context, ref string, rows []store.KeyRow) (adminapi.RotationOutcome, error) {
	ka, okA := o.d.ag.(keyAgent)
	kr, okR := o.d.rn.(keyRunner)
	st, okS := o.d.st.(issuerStore)
	if !okA || !okR || !okS {
		return adminapi.RotationOutcome{}, fmt.Errorf("%w: replacing an issuer key set is not available in this daemon; nothing was changed", store.ErrConflict)
	}
	if err := st.ReplaceIssuerKeys(ctx, ref, rows); err != nil {
		return adminapi.RotationOutcome{}, err
	}
	// The Auth server holds no issuer key: it has nothing to be given.
	return rotateSteps(ctx, ka, kr, ref, o.d.refreshFunctions, nil), nil
}

// rotate makes the material, commits it (step 1), then runs steps 2 and 3
// within rotateMax. A failure after the commit is the outcome's Err.
func (d *daemon) rotate(ctx context.Context, ref string, commit func(rotStore, store.Rotation) error) (adminapi.RotationOutcome, error) {
	ka, okA := d.ag.(keyAgent)
	kr, okR := d.rn.(keyRunner)
	st, okS := d.st.(rotStore)
	if !okA || !okR || !okS {
		return adminapi.RotationOutcome{}, fmt.Errorf("%w: %s; nothing was changed", store.ErrConflict, rotationNotHere)
	}
	r, err := kr.NewRotation(ctx, ref)
	if err != nil {
		return adminapi.RotationOutcome{}, err
	}
	if err := commit(st, r); err != nil {
		return adminapi.RotationOutcome{}, err
	}
	return rotateSteps(ctx, ka, kr, ref, d.refreshFunctions, d.authStep(ctx, ref)), nil
}

// gatewayPoll is how often a rotation asks the gateway which route
// generation it serves; the gateway reads its route file once a second.
const gatewayPoll = 50 * time.Millisecond

// gatewayServes waits until the gateway serves route generation gen or
// later, so that "done" means the old key is refused at the edge.
func gatewayServes(ctx context.Context, ka keyAgent, gen int64) error {
	for {
		got, err := ka.GatewayGeneration(ctx)
		if err == nil && got >= gen {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the gateway does not serve route generation %d: %w", gen, errors.Join(err, ctx.Err()))
		case <-time.After(gatewayPoll):
		}
	}
}

// rotateSteps is steps 2 and 3: the gateway's route entry until the gateway
// serves it, the failpoint
// rotate:after-swap, then the key set and its signal — abandoned at
// rotateMax with the step that had not returned named. Then the function
// files (fn) and, for a project with Auth (auth not nil), its Auth server,
// which verifies the service_role key on its admin API: until it has the new
// key it refuses it, so an Auth step that failed, was busy or was not
// reached within the bound is the outcome's Err, with Auth named.
func rotateSteps(ctx context.Context, ka keyAgent, kr keyRunner, ref string, fn, auth func(context.Context, string) (string, error)) adminapi.RotationOutcome {
	ctx, cancel := context.WithTimeout(ctx, rotateMax)
	defer cancel()
	// The function and Auth steps take the project's lock: one held elsewhere
	// for a moment (the reconciler's pass, a round) is waited for within the
	// bound, not answered "owed" — owed leaves the new key refused by that
	// service until the next round.
	ctx = saga.WaitLock(ctx)
	var mu sync.Mutex
	var o adminapi.RotationOutcome
	set := func(f func()) { mu.Lock(); f(); mu.Unlock() }
	done := make(chan struct{})
	go func() {
		defer close(done)
		gen, _, err := ka.SwapRouteKeys(ctx, ref)
		if err == nil {
			err = gatewayServes(ctx, ka, gen)
		}
		if err != nil {
			set(func() {
				o.Gateway, o.Rest, o.Err = "failed: "+clean(err), "not done", fmt.Errorf("gateway route entry: %w", err)
			})
			return
		}
		set(func() { o.Gateway = "done" })
		kr.Failpoint("rotate:after-swap")
		ks, err := ka.SyncKeySet(ctx, ref)
		set(func() {
			switch {
			case err != nil:
				o.Rest, o.Err = "failed: "+clean(err), fmt.Errorf("key set: %w", err)
			case ks == agent.KeySetUnchanged:
				o.Rest = string(agent.KeySetDone) // the round got there first and nothing is owed
			default:
				o.Rest = string(ks)
			}
		})
		if err != nil {
			return
		}
		out, ferr := fn(ctx, ref)
		set(func() {
			if ferr != nil {
				out = "owed: " + clean(ferr)
				if ctx.Err() != nil {
					out = saga.FnKeysOwed // the bound ended: one answer, whichever side saw it first
				}
			}
			o.Functions = out
		})
		if auth == nil {
			return
		}
		aout, aerr := auth(ctx, ref)
		set(func() {
			switch {
			case aerr != nil:
				o.Auth, o.Err = saga.AuthOwed+": "+clean(aerr), fmt.Errorf("auth: %w", aerr)
			case aout == saga.AuthOwed:
				o.Auth, o.Err = aout, errors.New("auth: the project is busy; "+authOwedNote)
			default:
				o.Auth = aout
			}
		})
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	mu.Lock()
	defer mu.Unlock()
	out := o
	late := fmt.Sprintf("did not return within %v", rotateMax)
	switch {
	case out.Gateway == "":
		out.Gateway, out.Rest, out.Err = "failed: "+late, "not done", errors.New("gateway route entry "+late)
	case out.Rest == "":
		out.Rest, out.Err = "failed: "+late, errors.New("key set "+late)
	}
	if out.Functions == "" && out.Err == nil {
		out.Functions = saga.FnKeysOwed // the keys' converger renders them
	}
	if out.Auth == "" && auth != nil {
		out.Auth = saga.AuthOwed
		if out.Err == nil {
			out.Err = errors.New("auth: not reached within " + rotateMax.String() + "; " + authOwedNote)
		}
	}
	return out
}
