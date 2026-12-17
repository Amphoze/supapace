package saga

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/store"
)

// restoreServices is the restore's T9s, after the restored cluster runs
// (T9) and before its route is active (T11): the services the project's
// settings have on NOW are enabled again on the restored database — what it
// lacks (a point before their enable) is made as on a first enable — and
// Realtime, when it is off for a project that once had it on, has its login
// and tenant row undone, whatever the restored database held. A project that
// never had Realtime has nothing of it in any backup: nothing is called for
// it, so its restore does not wait on the shared Realtime or on a further
// session of its cluster. A service whose enable fails ends the step: the
// route stays without the project's members until it passes (T11 writes
// them). An enable Realtime refuses is final (conflict). Auth, when it is on,
// is disabled and enabled again with the secrets it has: its server applies
// its schema's migrations only when it starts, and the restored database may
// be from before them, so the server is made anew on it (the login's
// password set again, the auth schema kept).
func (x *job) restoreServices(ctx context.Context) error {
	s, err := x.current(ctx)
	if err != nil {
		return err
	}
	var steps []func(context.Context, agent.Spec) error
	if s.Realtime != nil {
		steps = append(steps, x.r.ag.EnableRealtime)
	} else if had, err := x.hadRealtime(ctx); err != nil {
		return err
	} else if had {
		steps = append(steps, x.r.ag.DisableRealtime)
	}
	if s.Functions != nil {
		steps = append(steps, x.r.ag.EnableFunctions)
	}
	if s.Storage != nil {
		steps = append(steps, x.r.ag.EnableStorage)
	}
	if s.Auth != nil {
		steps = append(steps, x.restoreAuth)
	} else {
		// Auth is off, and the restored database may be from when it was on:
		// its login then holds a password again. Disabled once more, on the
		// running cluster, it holds none.
		steps = append(steps, func(ctx context.Context, s agent.Spec) error {
			aa, err := x.r.authAgent()
			if err != nil {
				return err // an agent without Auth: skipped below
			}
			return aa.DisableAuth(ctx, s)
		})
	}
	for _, f := range steps {
		err := f(ctx, s)
		switch {
		case errors.Is(err, agent.ErrNotBuilt):
		case errors.Is(err, agent.ErrRealtimeRefused):
			return final("conflict", err)
		case err != nil:
			return err
		}
	}
	return nil
}

// restoreAuth: the server removed and enabled again on the restored database.
func (x *job) restoreAuth(ctx context.Context, s agent.Spec) error {
	aa, err := x.r.authAgent()
	if err != nil {
		return err
	}
	if err := aa.DisableAuth(ctx, s); err != nil {
		return err
	}
	set, err := x.r.st.GetSettings(ctx, x.op.Ref)
	if err != nil || set.Services.Auth == nil {
		return err
	}
	return x.r.applyAuth(ctx, x.op.Ref, set.Services.Auth, func() (agent.Spec, error) { return s, nil })
}

// hadRealtime tells whether the project ever had a Realtime enable reach its
// cluster: the login's password is stored before the first one does, and
// kept from then on.
func (x *job) hadRealtime(ctx context.Context) (bool, error) {
	_, _, err := x.r.st.GetSecret(ctx, x.op.Ref, "pg.supapace_realtime.password")
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// rehydrateBound is how many projects a round registers again: a registry
// that lost every row is refilled over several rounds, each one bounded.
const rehydrateBound = 8

// RehydrateRealtime writes the tenant row again of each active project whose
// settings have Realtime on and whose row the key sync last found absent
// from Realtime's registry (agent.RealtimeMissing reads nothing), at most
// rehydrateBound a call, each under the project's lock taken without waiting
// and only while it has no open operation (an enable or a disable in flight
// owns the row). A project whose settings have Realtime off is never
// registered, so a registry empty because no project has it on stays empty:
// the agent is asked about the projects with Realtime on alone (every
// project without it lacks a row, and none of them is to be locked or have
// its secrets read each round), and the settings are read again under the
// project's lock (a disable may have ended in between). One project's failure is its own: it is
// counted in the error and the others go on. It returns how many were written.
func (r *Runner) RehydrateRealtime(ctx context.Context) (int, error) {
	ps, err := r.st.ListProjects(ctx)
	if err != nil {
		return 0, err
	}
	var on []string
	for _, p := range ps {
		if p.State != "active" || p.UID == nil || p.SubnetIndex == nil {
			continue
		}
		set, err := r.st.GetSettings(ctx, p.Ref)
		if err != nil {
			return 0, err
		}
		if set.Services.Realtime != nil {
			on = append(on, p.Ref)
		}
	}
	missing, err := r.ag.RealtimeMissing(ctx, on)
	if err != nil || len(missing) == 0 {
		return 0, err
	}
	n, failed := 0, 0
	var last error
	for _, ref := range missing {
		if n+failed == rehydrateBound {
			break
		}
		switch ok, err := r.rehydrateOne(ctx, ref); {
		case err != nil:
			failed, last = failed+1, err
		case ok:
			n++
		}
	}
	if failed > 0 {
		return n, fmt.Errorf("saga: Realtime's registry: %d of the projects not registered again, the last: %w", failed, last)
	}
	return n, nil
}

func (r *Runner) rehydrateOne(ctx context.Context, ref string) (bool, error) {
	unlock, held, ok, err := r.st.TryLockRefChecked(ctx, ref)
	if err != nil || !ok {
		return false, err
	}
	defer unlock()
	p, err := r.st.GetProject(ctx, ref)
	if err != nil || p.State != "active" {
		return false, err
	}
	ops, err := r.st.ListOperations(ctx, ref)
	if err != nil {
		return false, err
	}
	for _, o := range ops {
		if slices.Contains([]string{"pending", "running", "waiting_job", "aborting"}, o.State) {
			return false, nil
		}
	}
	s, err := r.SpecFor(ctx, ref)
	if err != nil || s.Realtime == nil {
		return false, err
	}
	if err := held(ctx); err != nil {
		return false, err
	}
	if err := r.ag.RegisterRealtime(ctx, s); err != nil {
		return false, fmt.Errorf("%s: %w", ref, err)
	}
	return true, nil
}
