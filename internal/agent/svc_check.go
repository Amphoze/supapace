package agent

import (
	"context"
	"fmt"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// The node check's rows of the shared service containers (not blocking).
const rowSvcStorage, rowSvcRealtime = "svc-storage", "svc-realtime"

// CheckSvcContainers is the node check's rows svc-storage and svc-realtime,
// one for each shared container that is wanted — its env file is on disk:
// the service round writes it while a project uses the service and removes
// it with the container — or that exists; none on a node that has neither.
// A wanted container fails its row when the restart rule catches it
// (dashRestarting) or when it is absent, stopped, of another configuration
// than its service's description or not at its platform address; one that
// exists while no project uses it fails its row until the next round removes
// it. The rows do not block: a service that is down is an outage, and the
// member rows judge who may be on the platform network.
func (a *Agent) CheckSvcContainers(ctx context.Context) []nodecfg.CheckResult {
	var rows []nodecfg.CheckResult
	for _, v := range sharedSvcs {
		row := map[string]string{"storage": rowSvcStorage, "realtime": rowSvcRealtime}[v.role]
		wanted, err := present(a.svcEnvFile(v.name))
		if err == nil && !wanted {
			c, ierr := dockerInspectContainer(ctx, v.name)
			if err = ierr; err == nil && c == nil {
				continue
			}
			if err == nil {
				err = fmt.Errorf("%s exists while no project of this node uses it", v.name)
			}
		}
		if err == nil {
			err = dashRestarting(ctx, v.name)
		}
		if err == nil {
			var def svcContainer
			if def, err = v.container(a, ctx); err == nil {
				err = a.checkPlatformContainer(ctx, v.name, map[string]string{platformNet: def.Addr.String()}, func() (string, error) {
					_, _, conf, err := a.svcConfig(ctx, def)
					return conf, err
				})
			}
		}
		r := nodecfg.CheckResult{Name: row, OK: err == nil}
		if err != nil {
			r.Detail = err.Error()
		}
		rows = append(rows, r)
	}
	return rows
}
