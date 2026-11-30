package agent

import (
	"context"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// EnableFunctions prepares s's function runtime.
func (a *Agent) EnableFunctions(ctx context.Context, s Spec) error { return ErrNotBuilt }

// DisableFunctions removes s's function runtime.
func (a *Agent) DisableFunctions(ctx context.Context, s Spec) error { return ErrNotBuilt }

// roundFunctions is the service round's part for the function runtimes;
// nothing to do until they are built.
func (a *Agent) roundFunctions(ctx context.Context, specs []Spec) error { return nil }

// checkFunctions is the row svc-functions of a project check.
func (a *Agent) checkFunctions(ctx context.Context, s Spec) []nodecfg.CheckResult { return nil }
