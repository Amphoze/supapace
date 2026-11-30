package agent

import (
	"context"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// EnableRealtime registers s with the shared Realtime service and prepares its cluster.
func (a *Agent) EnableRealtime(ctx context.Context, s Spec) error { return ErrNotBuilt }

// DisableRealtime ends s's use of the shared Realtime service.
func (a *Agent) DisableRealtime(ctx context.Context, s Spec) error { return ErrNotBuilt }

// realtimeContainer is the shared Realtime container.
func (a *Agent) realtimeContainer(ctx context.Context) (svcContainer, error) {
	return svcContainer{}, ErrNotBuilt
}

// roundRealtime is the service round's part for Realtime; nothing to do until
// the service is built.
func (a *Agent) roundRealtime(ctx context.Context, specs []Spec) error { return nil }

// checkRealtime is the row svc-realtime of a project check.
func (a *Agent) checkRealtime(ctx context.Context, s Spec) []nodecfg.CheckResult { return nil }
