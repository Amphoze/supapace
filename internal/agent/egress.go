package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/nodecfg"
)

// EnsureEgressNetwork creates tenant-egress, the second network of the
// clusters that have the outbound option: a bridge spe0 on the node's egress
// subnet with IPv6 off and no other option. What leaves it, and that its
// members never reach each other, is the node ruleset's: a project with the
// outbound network cannot reach its own node's published ports through the
// node's private addresses; through a public address it arrives as an
// outside client. A network of that name with anything else is never
// adopted, re-created or removed: ErrContainment.
func (a *Agent) EnsureEgressNetwork(ctx context.Context) error {
	n, err := dockerInspectNetwork(ctx, nodecfg.EgressNetwork)
	if err != nil {
		return err
	}
	if n == nil {
		_, err := dockerRun(ctx, "network", "create", "--driver", "bridge", "--subnet", a.cfg.Egress(), "--ipv6=false",
			"-o", optBridgeName+"="+nodecfg.EgressBridge, "--", nodecfg.EgressNetwork)
		if err == nil {
			return nil
		}
		if n, _ = dockerInspectNetwork(ctx, nodecfg.EgressNetwork); n == nil {
			return err
		}
	}
	if why := a.egressNetMismatch(n); why != "" {
		return refuse(nil, "%s exists: %s", nodecfg.EgressNetwork, why)
	}
	return refuseIPv6(ctx, nodecfg.EgressNetwork)
}

// egressNetMismatch says why n is not the node's outbound network, or "".
func (a *Agent) egressNetMismatch(n *dockerx.Network) string {
	switch {
	case n.Internal:
		return "internal"
	case n.BridgeName != nodecfg.EgressBridge:
		return fmt.Sprintf("bridge %q, want %q", n.BridgeName, nodecfg.EgressBridge)
	case !samePrefix(n.Subnet, netPrefix(a.cfg.Egress())):
		return fmt.Sprintf("subnet %q, want %s", n.Subnet, a.cfg.Egress())
	case len(n.Options) != 1 || n.Options[optBridgeName] != nodecfg.EgressBridge:
		return "other options"
	}
	return ""
}

// egressViolation says why container c may not be on the outbound network as
// Docker records it, or "": only a cluster (pg-<ref>, role cluster, its own
// ref label) created with every setting of dashcfg.NoForwardArgs may be on
// it, and the cluster of s only when s has the outbound option. Its
// capabilities are condition 6's.
func egressViolation(c ctrConf, s Spec) string {
	if _, on := c.addr(nodecfg.EgressNetwork); !on {
		return ""
	}
	ref, isCluster := strings.CutPrefix(c.name(), "pg-")
	switch {
	case !isCluster || !refRE.MatchString(ref) || c.Labels[labelRole] != "cluster" || c.Labels[labelRef] != ref:
		return fmt.Sprintf("%s: %s is on it, and it is no cluster", nodecfg.EgressNetwork, c.name())
	case ref == s.Ref && !s.Outbound:
		return fmt.Sprintf("%s: %s is on it, and the project has no outbound option", nodecfg.EgressNetwork, c.name())
	}
	for _, kv := range dashcfg.NoForwardArgs() {
		if k, v, ok := strings.Cut(kv, "="); ok && c.Sysctls[k] != v {
			return fmt.Sprintf("%s: %s is on it, and it was not created with %s", nodecfg.EgressNetwork, c.name(), kv)
		}
	}
	return ""
}
