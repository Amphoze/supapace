package main

import (
	"context"
	"log/slog"

	"github.com/Amphoze/supapace/internal/store"
)

// stoppedRefs names the active projects of ps whose REST container is not
// running and whose settings say they are stopped: for them an absent REST
// container is the desired state, so the repair round leaves them alone. A
// project whose settings cannot be read is not named (it is repaired as
// before). Only projects with their REST container down and their route
// not asleep cost a read: a sleeping project is left alone whatever it says.
func (d *daemon) stoppedRefs(ctx context.Context, ps []store.Project, running map[string]bool) map[string]bool {
	out := map[string]bool{}
	for _, p := range ps {
		if p.State != "active" || running[postgrestOf(p.Ref)] || d.asleep(p.Ref) {
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, refillMax)
		s, err := d.rn.SpecFor(sctx, p.Ref)
		cancel()
		if err != nil {
			slog.Warn("repair: reading the project's settings", "ref", p.Ref, "err", clean(err))
			continue
		}
		out[p.Ref] = s.Stopped
	}
	return out
}
