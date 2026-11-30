package agent

import (
	"context"
	"errors"
	"fmt"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// ErrNotBuilt is what a service call answers before its service is built.
var ErrNotBuilt = errors.New("agent: not built")

// loadKEK reads the node key (a seam for the tests).
var loadKEK = secrets.LoadKEK

// svcSecret is the node-level service secret name as it enters an
// environment or a command line (svccfg.Render): derived at each use from
// the node key file and the node id, never stored. The value goes into a
// root-only env file or an argument, never into a label, a log or an error.
func (a *Agent) svcSecret(name string) (string, error) {
	k, err := loadKEK(a.p.KEK())
	if err != nil {
		return "", fmt.Errorf("agent: node key: %w", err)
	}
	return svccfg.Render(k, a.cfg.NodeID, name), nil
}

// fnKey is the key of the function header secret (svccfg.FnHeader): 32
// derived bytes, the same for the gateway's key file and every runtime's
// header.
func (a *Agent) fnKey() ([]byte, error) {
	k, err := loadKEK(a.p.KEK())
	if err != nil {
		return nil, fmt.Errorf("agent: node key: %w", err)
	}
	return svccfg.Secret(k, a.cfg.NodeID, svccfg.FnKeyName, 32), nil
}

// ProbeService proves service of ref reachable through the gateway with the
// project's anon token.
func (a *Agent) ProbeService(ctx context.Context, ref, service, anonToken string) error {
	return ErrNotBuilt
}

// CheckServices is the rows svc-storage, svc-realtime and svc-functions of
// a project check, each service's from its own file.
func (a *Agent) CheckServices(ctx context.Context, s Spec) []nodecfg.CheckResult {
	var out []nodecfg.CheckResult
	out = append(out, a.checkStorage(ctx, s)...)
	out = append(out, a.checkRealtime(ctx, s)...)
	return append(out, a.checkFunctions(ctx, s)...)
}
