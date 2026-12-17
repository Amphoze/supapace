package agent

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// EnsureEdgeNetwork creates edge, the network of the function runtimes: a
// bridge spx0 on the node's edge subnet with IPv6 off and no other option.
// Its members are the gateway, the pooler and one runtime per project with
// functions, each at its fixed address (edgeViolation); what passes between
// them and what leaves the bridge is the node ruleset's. A network of that
// name with anything else is never adopted, re-created or removed:
// ErrContainment.
func (a *Agent) EnsureEdgeNetwork(ctx context.Context) error {
	n, err := dockerInspectNetwork(ctx, svccfg.EdgeNetwork)
	if err != nil {
		return err
	}
	if n == nil {
		_, err := dockerRun(ctx, "network", "create", "--driver", "bridge", "--subnet", a.cfg.Edge(), "--ipv6=false",
			"-o", optBridgeName+"="+svccfg.EdgeBridge, "--", svccfg.EdgeNetwork)
		if err == nil {
			return nil
		}
		// Another launch may have made it meanwhile: then it is checked like any.
		if n, _ = dockerInspectNetwork(ctx, svccfg.EdgeNetwork); n == nil {
			return err
		}
	}
	if why := a.edgeNetMismatch(n); why != "" {
		return refuse(nil, "%s exists: %s", svccfg.EdgeNetwork, why)
	}
	return refuseIPv6(ctx, svccfg.EdgeNetwork)
}

// edgeNetMismatch says why n is not the node's functions network, or "".
func (a *Agent) edgeNetMismatch(n *dockerx.Network) string {
	switch {
	case n.Internal:
		return "internal"
	case n.BridgeName != svccfg.EdgeBridge:
		return fmt.Sprintf("bridge %q, want %q", n.BridgeName, svccfg.EdgeBridge)
	case !samePrefix(n.Subnet, netPrefix(a.cfg.Edge())):
		return fmt.Sprintf("subnet %q, want %s", n.Subnet, a.cfg.Edge())
	case len(n.Options) != 1 || n.Options[optBridgeName] != svccfg.EdgeBridge:
		return "other options"
	}
	return ""
}

// edgeViolation says why container c may not be on the functions network as
// Docker records it, judged for the start of s's runtime, or "": the gateway
// at the gateway's edge address, the pooler at the pooler's, and runtimes —
// named as runtimeName names them, role fn, a ref label, at an address of the
// runtimes' range. A
// runtime holds s's address if and only if it is s's own: the rule needs no
// other project's switch or slice. With a zero s (Ref "") no address is any
// project's own: the node check's view. A member's capabilities do not
// enter into it.
func (a *Agent) edgeViolation(c ctrConf, s Spec) string {
	held, on := c.addr(svccfg.EdgeNetwork)
	if !on {
		return ""
	}
	ad := svccfg.Static(a.cfg)
	at, _ := netip.ParseAddr(held)
	bad := func(why string) string {
		return fmt.Sprintf("%s: %s is on it at %q: %s", svccfg.EdgeNetwork, c.name(), held, why)
	}
	switch name := c.name(); {
	case name == gatewayName:
		if c.Labels[labelRole] != "gateway" || !at.IsValid() || at != ad.GatewayEdge {
			return bad("the gateway may be only at " + ad.GatewayEdge.String())
		}
	case name == poolcfg.PoolerName:
		if c.Labels[labelRole] != "pooler" || !at.IsValid() || at != ad.PoolerEdge {
			return bad("the pooler may be only at " + ad.PoolerEdge.String())
		}
	case strings.HasPrefix(name, svccfg.RuntimePrefix):
		ref := c.Labels[labelRef]
		own := svccfg.RuntimeAddr(a.cfg, s.SubnetIndex)
		switch {
		case !runtimeNameRE.MatchString(name) || !refRE.MatchString(ref) || c.Labels[labelRole] != fnRole:
			return bad("not a runtime by its name and labels")
		case !a.runtimeRange(at):
			return bad("outside the runtimes' addresses")
		case s.Ref == "":
		case ref == s.Ref && at != own:
			return bad("the project's runtime may be only at " + own.String())
		case ref != s.Ref && at == own:
			return bad("the address of the runtime of " + s.Ref)
		}
	default:
		return bad("it may hold only the gateway, the pooler and runtimes")
	}
	return ""
}

// runtimeRange reports whether at is the runtime address of some slice.
func (a *Agent) runtimeRange(at netip.Addr) bool {
	lo, hi := svccfg.RuntimeAddr(a.cfg, 0), svccfg.RuntimeAddr(a.cfg, a.cfg.Slices()-1)
	return at.IsValid() && lo.IsValid() && hi.IsValid() && lo.Compare(at) <= 0 && at.Compare(hi) <= 0
}

// checkRuntime is the start gate of s's runtime, called immediately before
// it starts; ErrContainment unless: the node is not containment_failed, the
// bridge-nf switches are off and our tables verified; edge is ours (bridge
// spx0, the edge subnet, IPv6 off, no other option); every member of edge
// and s's runtime (by its labels) pass edgeViolation, and none of them, nor
// a container sharing one's network namespace, can hold a capability; s has
// one runtime, named runtimeName, on edge alone, without restart policy,
// sharing no namespace. Read from Docker's record
// and the host only; any error on the way is a refusal.
func (a *Agent) checkRuntime(ctx context.Context, s Spec) error {
	if err := s.valid(a.cfg); err != nil {
		return err
	}
	if a.ContainmentFailed() {
		return refuse(nil, "node is containment_failed")
	}
	if err := ensureBridgeNF(); err != nil {
		return refuse(err, "bridge-nf switches")
	}
	if err := nftCheck(ctx, a.p); err != nil {
		return refuse(err, "nftables")
	}
	n, err := dockerInspectNetwork(ctx, svccfg.EdgeNetwork)
	if err != nil {
		return refuse(incomplete{err}, "inspect %s", svccfg.EdgeNetwork)
	}
	if n == nil {
		return refuse(nil, "%s absent", svccfg.EdgeNetwork)
	}
	if why := a.edgeNetMismatch(n); why != "" {
		return refuse(nil, "%s: %s", svccfg.EdgeNetwork, why)
	}
	if err := refuseIPv6(ctx, svccfg.EdgeNetwork); err != nil {
		return err
	}
	ids, err := memberIDs(ctx, svccfg.EdgeNetwork)
	if err != nil {
		return refuse(err, "members of %s", svccfg.EdgeNetwork)
	}
	name, err := a.runtimeName(s.Ref)
	if err != nil {
		return refuse(err, "the runtime's name")
	}
	own, err := runtimesOf(ctx, s.Ref)
	if err != nil {
		return refuse(incomplete{err}, "list the runtimes of %s", s.Ref)
	}
	if len(own) > 1 {
		return refuse(nil, "%d runtimes of %s", len(own), s.Ref)
	}
	for _, c := range own {
		ids = append(ids, c.ID)
	}
	slices.Sort(ids)
	confs, err := inspectConfigs(ctx, slices.Compact(ids))
	if err != nil {
		return refuse(incomplete{err}, "read container configuration")
	}
	for _, c := range confs {
		if why := c.capViolation(); why != "" {
			return refuse(nil, "%s: %s", c.name(), why)
		}
		if why := a.edgeViolation(c, s); why != "" {
			return refuse(nil, "%s", why)
		}
		if c.Labels[labelRole] != fnRole || c.Labels[labelRef] != s.Ref {
			continue
		}
		if c.name() != name {
			return refuse(nil, "the runtime of %s is named %s, want %s", s.Ref, c.name(), name)
		}
		if _, on := c.addr(svccfg.EdgeNetwork); !on || len(c.Networks) != 1 {
			return refuse(nil, "%s is not on %s alone", name, svccfg.EdgeNetwork)
		}
		if c.Restart != "" && c.Restart != "no" {
			return refuse(nil, "%s has restart policy %q", name, c.Restart)
		}
		if c.NetMode == "host" || strings.HasPrefix(c.NetMode, "container:") {
			return refuse(nil, "%s has network mode %q", name, c.NetMode)
		}
	}
	sharers, err := namespaceSharers(ctx, confs)
	if err != nil {
		return refuse(incomplete{err}, "list containers sharing a network namespace")
	}
	more, err := inspectConfigs(ctx, sharers)
	if err != nil {
		return refuse(incomplete{err}, "read container configuration")
	}
	for _, c := range more {
		if why := c.capViolation(); why != "" {
			return refuse(nil, "%s (network mode %q): %s", c.name(), c.NetMode, why)
		}
	}
	return nil
}

// checkEdgeMembers is the node check's row edge-members (blocking): where
// the functions network exists it is ours (as EnsureEdgeNetwork makes it),
// and every member, and every container sharing a member's network
// namespace, passes edgeViolation without a project and holds no
// capability. No network: nothing to judge.
func (a *Agent) checkEdgeMembers(ctx context.Context) error {
	return a.checkSvcMembers(ctx, svccfg.EdgeNetwork, a.edgeNetMismatch, a.edgeViolation)
}

// checkSvcMembers judges the members of the service network name, where it
// exists: the network is ours (mismatch), IPv6 off, and every member, and
// every container sharing a member's network namespace, passes violation
// without a project and holds no capability.
func (a *Agent) checkSvcMembers(ctx context.Context, name string, mismatch func(*dockerx.Network) string, violation func(ctrConf, Spec) string) error {
	n, err := dockerInspectNetwork(ctx, name)
	if err != nil || n == nil {
		return err
	}
	if why := mismatch(n); why != "" {
		return fmt.Errorf("%s: %s", name, why)
	}
	if err := refuseIPv6(ctx, name); err != nil {
		return err
	}
	ids, err := memberIDs(ctx, name)
	if err != nil {
		return err
	}
	confs, err := inspectConfigs(ctx, ids)
	if err != nil {
		return err
	}
	for _, c := range confs {
		if why := c.capViolation(); why != "" {
			return fmt.Errorf("%s: %s: %s", name, c.name(), why)
		}
		if why := violation(c, Spec{}); why != "" {
			return errors.New(why)
		}
	}
	sharers, err := namespaceSharers(ctx, confs)
	if err != nil {
		return err
	}
	more, err := inspectConfigs(ctx, sharers)
	if err != nil {
		return err
	}
	for _, c := range more {
		if why := c.capViolation(); why != "" {
			return fmt.Errorf("%s (network mode %q): %s", c.name(), c.NetMode, why)
		}
	}
	return nil
}
