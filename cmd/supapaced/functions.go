package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/store"
)

// The admin API's functions calls (adminapi's fnOps): the operation
// runner's functions writers over the node agent's function files, both
// asserted at use, so nodeAgent and runner do not grow.

type fnRunner interface {
	DeployFunction(ctx context.Context, files saga.FnFiles, ref, slug string, verifyJWT bool, b []byte) (store.Function, error)
	DeleteFunction(ctx context.Context, files saga.FnFiles, ref, slug string) error
	SetFunctionEnv(ctx context.Context, files saga.FnFiles, ref string, set map[string]string, unset []string) (int64, []string, error)
	FunctionEnvNames(ctx context.Context, ref string) (int64, []string, error)
}

func (o ops) fn() (fnRunner, saga.FnFiles, error) {
	r, ok := o.d.rn.(fnRunner)
	files, ok2 := o.d.ag.(saga.FnFiles)
	if !ok || !ok2 {
		return nil, nil, fmt.Errorf("%w: this daemon does not serve functions", store.ErrConflict)
	}
	return r, files, nil
}

// adopted refuses a project not yet adopted since boot: its files may not
// be rendered yet.
func (o ops) adopted(ref string) error {
	if o.d.isPending(ref) {
		o.d.signalEnsure()
		return fmt.Errorf("%w: not yet adopted", store.ErrConflict)
	}
	return nil
}

func (o ops) DeployFunction(ctx context.Context, ref, slug string, verifyJWT bool, b []byte) (store.Function, error) {
	r, files, err := o.fn()
	if err == nil {
		err = o.adopted(ref)
	}
	if err != nil {
		return store.Function{}, err
	}
	return r.DeployFunction(ctx, files, ref, slug, verifyJWT, b)
}

func (o ops) DeleteFunction(ctx context.Context, ref, slug string) error {
	r, files, err := o.fn()
	if err == nil {
		err = o.adopted(ref)
	}
	if err != nil {
		return err
	}
	return r.DeleteFunction(ctx, files, ref, slug)
}

func (o ops) SetFunctionEnv(ctx context.Context, ref string, set map[string]string, unset []string) (int64, []string, error) {
	r, files, err := o.fn()
	if err == nil {
		err = o.adopted(ref)
	}
	if err != nil {
		return 0, nil, err
	}
	return r.SetFunctionEnv(ctx, files, ref, set, unset)
}

func (o ops) FunctionEnv(ctx context.Context, ref string) (int64, []string, error) {
	r, _, err := o.fn()
	if err != nil {
		return 0, nil, err
	}
	return r.FunctionEnvNames(ctx, ref)
}

// fnRoundAgent is the agent's part of the round for the function runtimes.
type fnRoundAgent interface {
	RoundFunctions(ctx context.Context, specs []agent.Spec) error
}

type fnSpecRunner interface {
	FunctionsSpecFor(ctx context.Context, ref string) (agent.Spec, error)
}

// roundFunctions keeps the runtime of every live project with functions
// that is neither stopped nor asleep, and removes the runtime of every
// stopped, deleted or switched-off project; the runtime of a project whose
// member is asleep is left to its wake and its idle stop. It runs in the
// round after the gateway, never while containment has failed (the caller
// returns before). The runtime of a project with an open operation, or whose
// specification cannot be read, is held as it is this round, neither started
// nor removed (the operation's steps own it; nothing is removed on a partial
// view), and the other projects' runtimes are kept as usual: one unreadable
// project does not stop their upkeep.
// A runtime restarted three times in a row raises one alert.
// On a node declared lost no runtime is kept: every one is removed. A claimed
// project not yet adopted, or not admitted by the fleet's gate in this
// control-plane epoch (store.NotAdmitted, whatever its state), is held as it
// is.
func (d *daemon) roundFunctions(ctx context.Context) {
	ra, ok := d.ag.(fnRoundAgent)
	rn, ok2 := d.rn.(fnSpecRunner)
	if !ok || !ok2 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, d.budget)
	defer cancel()
	ps, err := d.st.ListProjects(ctx)
	if err != nil {
		slog.Warn("functions round: listing projects; skipped", "err", clean(err))
		return
	}
	if lost, err := d.nodeLost(ctx); err != nil {
		slog.Warn("functions round: whether this node is declared lost could not be read; skipped", "err", clean(err))
		return
	} else if lost {
		ps = nil
	}
	var specs []agent.Spec
	for _, p := range ps {
		if p.UID == nil || p.SubnetIndex == nil || !slices.Contains([]string{"provisioning", "active", "restarting", "restoring"}, p.State) {
			continue
		}
		// An open operation owns the project's runtime: an enable has started
		// it before the settings say so, a disable or a stop has removed it
		// while they still do. Read before the specification, so that one
		// which ends in between is judged by what it stored.
		ops, err := d.st.ListOperations(ctx, p.Ref)
		open := slices.ContainsFunc(ops, func(o store.Operation) bool {
			return slices.Contains([]string{"pending", "running", "waiting_job", "aborting"}, o.State)
		}) || p.OwnerEpoch > 0 && (d.isPending(p.Ref) || d.notAdmitted(ctx, p))
		var s agent.Spec
		if err == nil && !open {
			s, err = rn.FunctionsSpecFor(ctx, p.Ref)
		}
		if err != nil || open {
			if err != nil {
				slog.Warn("functions round: a project's specification; its runtime is left as it is", "ref", p.Ref, "err", clean(err))
			}
			held := agent.Spec{Ref: p.Ref}
			held.Functions = &agent.FunctionsSpec{Asleep: true} // the agent leaves an asleep member's runtime alone
			specs = append(specs, held)
			continue
		}
		if s.Functions != nil {
			specs = append(specs, s)
		}
	}
	err = ra.RoundFunctions(ctx, specs)
	var errs []error
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		errs = j.Unwrap()
	} else if err != nil {
		errs = []error{err}
	}
	for _, e := range errs {
		var rf *agent.RuntimeFailing
		if errors.As(e, &rf) {
			if ar, ok := d.st.(alertRaiser); ok {
				if aerr := ar.RaiseAlert(ctx, rf.Ref, "fn-runtime-failing", "warn", nil); aerr != nil {
					slog.Warn("functions round: alert", "ref", rf.Ref, "err", clean(aerr))
				}
			}
			slog.Warn("function runtime ends after each restart", "ref", rf.Ref)
			continue
		}
		slog.Warn("functions round", "err", clean(e))
	}
}

// fnKeyRunner is the worker's part of a rotation's functions step.
type fnKeyRunner interface {
	RefreshFunctionKeys(ctx context.Context, files saga.FnKeyFiles, ref string) (string, error)
}

// refreshFunctions is a rotation's functions step and the keys' converger's:
// ref's function files brought to the stored keys (saga's outcomes); a
// daemon without the capability has no function runtime to bring.
func (d *daemon) refreshFunctions(ctx context.Context, ref string) (string, error) {
	r, ok := d.rn.(fnKeyRunner)
	files, ok2 := d.ag.(saga.FnKeyFiles)
	if !ok || !ok2 {
		return saga.FnKeysNotEnabled, nil
	}
	return r.RefreshFunctionKeys(ctx, files, ref)
}
