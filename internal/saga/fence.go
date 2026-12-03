package saga

import (
	"context"
	"errors"

	"github.com/Amphoze/supapace/internal/agent"
)

// The fence operation stops a project another node now owns (or that this
// node may no longer serve): X1 the route draining (the host answers 503),
// X2 the pooler tenant removed, the function runtime stopped, the shared
// services made without the project (a fenced row is not live) and PostgREST
// stopped, X3 the cluster stopped. Nothing is deleted or cleared: the data
// directory, the repository, the keys, the stored service settings and
// admissions stay, for a later return of the same row. Each step is retried
// until it is done, never failed; the row stays fenced. The cluster is
// stopped whatever else fails: an X2 that fails stops it before its retry.
var fenceSteps = []step{
	{stepFenceRoute, untilDone((*job).fenceRoute)},
	{stepFenceServices, untilDone((*job).fenceServices)},
	{stepFenceStop, untilDone(func(x *job, ctx context.Context) error { return x.r.ag.StopCluster(ctx, x.op.Ref) })},
}

func init() { tables["fence"] = fenceSteps }

// X1: the route draining, from the bare spec when the full one cannot be
// built (a draining route needs no secret). A route that cannot be written
// may still be served as it stands: the cluster is stopped before X1's retry.
func (x *job) fenceRoute(ctx context.Context) error {
	err := x.fenceDrain(ctx)
	if err != nil {
		if serr := x.r.ag.StopCluster(ctx, x.op.Ref); serr != nil {
			x.r.log.Error("fence: stopping the cluster after a failed step", "op", x.op.ID, "ref", x.op.Ref, "err", x.r.text(serr))
		}
	}
	return err
}

func (x *job) fenceDrain(ctx context.Context) error {
	s, err := x.current(ctx)
	if err != nil {
		p, perr := x.r.st.GetProject(ctx, x.op.Ref)
		if perr != nil {
			return errors.Join(err, perr)
		}
		if s, perr = bareSpec(x.r.cfg, p, x.op.Epoch, p.Generation, p.Config); perr != nil {
			return errors.Join(err, perr)
		}
	}
	return x.setRoute(ctx, s, "draining")
}

// X2: every part is tried, whatever an earlier one answered; when any
// failed, the cluster is stopped now and X2 is retried.
func (x *job) fenceServices(ctx context.Context) error {
	ref := x.op.Ref
	err := x.r.ag.RemovePoolerTenant(ctx, ref)
	if rt, ok := x.r.ag.(interface {
		StopRuntime(context.Context, string) error
	}); ok {
		err = errors.Join(err, rt.StopRuntime(ctx, ref))
	}
	if e := x.r.ag.EnsureServices(ctx, x.r.LiveServices); !errors.Is(e, agent.ErrNotBuilt) {
		err = errors.Join(err, e)
	}
	err = errors.Join(err, x.r.ag.StopPostgREST(ctx, ref))
	if err != nil {
		if serr := x.r.ag.StopCluster(ctx, ref); serr != nil {
			x.r.log.Error("fence: stopping the cluster after a failed step", "op", x.op.ID, "ref", ref, "err", x.r.text(serr))
		}
	}
	return err
}

// untilDone turns any failure of do into a wait: the operation is taken
// again after waitEvery with its attempt given back, so it never ends failed.
func untilDone(do func(*job, context.Context) error) func(*job, context.Context) error {
	return func(x *job, ctx context.Context) error {
		err := do(x, ctx)
		if err == nil {
			return nil
		}
		x.r.log.Warn("fence step failed; retried", "op", x.op.ID, "ref", x.op.Ref, "step", x.step,
			"retry_in", x.r.waitEvery.String(), "err", x.r.text(err))
		return &later{d: x.r.waitEvery}
	}
}
