package agent

import (
	"context"
	"net/netip"
)

// svcContainer is one shared service container: its name, role label,
// image, uid, platform address and limits, its environment (whose values go
// into a root-only env file, never into a label) and the environment names
// without which it is not created, its mounts and its command.
type svcContainer struct {
	Name, Role, Image      string
	UID                    int
	Addr                   netip.Addr
	MemMB, Pids            int
	Env                    map[string]string
	Mandatory, Mounts, Cmd []string
}

// EnsureServices makes the node side of the services match live, the
// specifications of the active projects: registries, the proxy's classes,
// and each shared container while a project uses it. It is also the
// daemon's round.
func (a *Agent) EnsureServices(ctx context.Context, live func(context.Context) ([]Spec, error)) error {
	return ErrNotBuilt
}

// ensureSvcContainer creates or keeps c.
func (a *Agent) ensureSvcContainer(ctx context.Context, c svcContainer) error {
	return ErrNotBuilt
}
