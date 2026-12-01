package saga

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
)

// The wake and the idle stop of a project's function runtime. The caller
// (the daemon's wake handler) holds the project's lock, taken without
// waiting, and has found the project active with no open operation; these
// record the fact (store.SetFunctionsAsleep), write the route entry from
// RouteFor and start or stop the runtime.

// FnRuntime is the agent's side of a runtime's wake and stop.
type FnRuntime interface {
	RenderFunctionFiles(agent.Spec) error
	StartRuntime(context.Context, agent.Spec) error // behind the runtime's start gate
	StopRuntime(context.Context, string) error
	RuntimeHealthy(context.Context, agent.Spec) error // the main answers its health with the header secret
	RouteState(string) (string, error)
}

// fnStopGrace bounds the stop of a runtime whose wake failed.
const fnStopGrace = 30 * time.Second

// writeFnRoute writes ref's entry from RouteFor of s, in the entry's state.
func (r *Runner) writeFnRoute(ctx context.Context, rt FnRuntime, s agent.Spec) (int64, error) {
	st, err := rt.RouteState(s.Ref)
	if err != nil {
		return 0, err
	}
	if st != "active" && st != "asleep" {
		return 0, fmt.Errorf("saga: %s: route %q", s.Ref, st)
	}
	gen, written, err := r.ag.ReplaceRoute(ctx, s.Ref, r.ag.RouteFor(s, st))
	if err == nil && !written {
		err = fmt.Errorf("saga: %s: the route was not written", s.Ref)
	}
	return gen, err
}

// WakeFunctionsLocked starts ref's runtime, waits for its main's health,
// records it awake and makes its route member active. A member already
// active is nil, nothing started. On any error, or when ctx ends first, the
// runtime is stopped again and the member stays asleep.
func (r *Runner) WakeFunctionsLocked(ctx context.Context, rt FnRuntime, ref string) (err error) {
	s, err := r.FunctionsSpecFor(ctx, ref)
	switch {
	case err != nil:
		return err
	case s.Functions == nil:
		return ErrFunctionsOff
	case s.Stopped:
		return fmt.Errorf("saga: project %s is stopped", ref)
	case !s.Functions.Asleep:
		return nil
	}
	defer func() {
		if err != nil {
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fnStopGrace)
			err = errors.Join(err, rt.StopRuntime(sctx, ref))
			cancel()
		}
	}()
	if err := rt.RenderFunctionFiles(s); err != nil {
		return err
	}
	if err := rt.StartRuntime(ctx, s); err != nil {
		return err
	}
	for {
		herr := rt.RuntimeHealthy(ctx, s)
		if herr == nil {
			break
		}
		if err := sleep(ctx, r.probeEvery); err != nil {
			return errors.Join(herr, err)
		}
	}
	if err := r.st.SetFunctionsAsleep(ctx, ref, false); err != nil {
		return err
	}
	if s, err = r.FunctionsSpecFor(ctx, ref); err != nil {
		return err
	}
	_, err = r.writeFnRoute(ctx, rt, s)
	return err
}

// SleepFunctionsLocked stops ref's idle runtime: the fact recorded, the
// route member asleep and the gateway's generation awaited (no request is
// sent to it after), then the runtime stopped. A gateway that does not
// reach the generation within ctx leaves the runtime running.
func (r *Runner) SleepFunctionsLocked(ctx context.Context, rt FnRuntime, ref string) error {
	s, err := r.FunctionsSpecFor(ctx, ref)
	switch {
	case err != nil:
		return err
	case s.Functions == nil:
		return ErrFunctionsOff
	case s.Stopped || s.Functions.Asleep:
		return nil
	}
	if err := r.st.SetFunctionsAsleep(ctx, ref, true); err != nil {
		return err
	}
	if s, err = r.FunctionsSpecFor(ctx, ref); err != nil {
		return err
	}
	gen, err := r.writeFnRoute(ctx, rt, s)
	if err != nil {
		return err
	}
	if err := r.waitGateway(ctx, gen); err != nil {
		return err
	}
	return rt.StopRuntime(ctx, ref)
}

// stopRuntime (settings G4 of a stop): a stopped project keeps no function
// runtime; the route says stopped first. Its files stay: the start's round
// starts it again.
func (x *job) stopRuntime(ctx context.Context, s agent.Spec) error {
	rt, ok := x.r.ag.(interface {
		StopRuntime(context.Context, string) error
	})
	if !ok || s.Functions == nil {
		return nil
	}
	return rt.StopRuntime(ctx, s.Ref)
}

// startRuntime (settings G4 of a start): the project's function runtime is
// started again before its route turns active, so the first request does
// not wait for the daemon's round. An asleep one stays asleep.
func (x *job) startRuntime(ctx context.Context, s agent.Spec) error {
	rt, ok := x.r.ag.(interface {
		StartRuntime(context.Context, agent.Spec) error
	})
	if !ok || s.Functions == nil || s.Functions.Asleep {
		return nil
	}
	return rt.StartRuntime(ctx, s)
}
