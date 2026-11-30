package agent

import (
	"context"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// EnableStorage registers s with the shared Storage service and prepares its cluster.
func (a *Agent) EnableStorage(ctx context.Context, s Spec) error { return ErrNotBuilt }

// DisableStorage ends s's use of the shared Storage service.
func (a *Agent) DisableStorage(ctx context.Context, s Spec) error { return ErrNotBuilt }

// storageContainer is the shared Storage container.
func (a *Agent) storageContainer(ctx context.Context) (svcContainer, error) {
	return svcContainer{}, ErrNotBuilt
}

// roundStorage is the service round's part for Storage; nothing to do until
// the service is built, so the round of a built service is not held up.
func (a *Agent) roundStorage(ctx context.Context, specs []Spec) error { return nil }

// checkStorage is the row svc-storage of a project check.
func (a *Agent) checkStorage(ctx context.Context, s Spec) []nodecfg.CheckResult { return nil }
