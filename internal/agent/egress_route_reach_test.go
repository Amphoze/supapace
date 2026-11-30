//go:build reach

package agent

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// TestNode_OutboundClusterLeavesThroughItsNetwork: the outbound cluster's
// default route is the outbound network's gateway, and a connection it opens
// to an address beyond the node leaves through spe0 and comes back. On the
// node's tables nothing is routed out of a bridge, so the destination — the
// lab's object-store stand-in beside the node — is reached only while one
// accept for it from spe0, and one for replies into spe0, stand at the head
// of the forward chain; before and after, nothing comes back. Skipped on a
// node without the stand-in.
func TestNode_OutboundClusterLeavesThroughItsNetwork(t *testing.T) {
	addrs, err := net.LookupHost("s3.sp.test")
	if err != nil || len(addrs) == 0 {
		t.Skip("no object-store stand-in beside this node")
	}
	to := netip.AddrPortFrom(netip.MustParseAddr(addrs[0]), 9443)
	a, s := clNode(t, "nodetestoutbound0004", 13, 700914)
	ctx := context.Background()
	if err := a.EnsureEgressNetwork(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.StopCluster(context.Background(), s.Ref)
		nodeDockerQuiet("network", "rm", nodecfg.EgressNetwork)
	})
	s.Outbound = true
	clTwoPhases(t, a, s)
	pid := fwPid(t, clusterName(s.Ref))
	gw := netip.MustParsePrefix(a.cfg.Egress()).Addr().Next()
	if routes := fwNS(t, pid, "ip", "route", "show", "default"); !strings.Contains(routes, "via "+gw.String()+" ") {
		t.Fatalf("default route %q, want it through %s", routes, gw)
	}
	if got := fwDial(t, pid, to.String(), 3*time.Second); got != "timeout" {
		t.Fatalf("%s from the outbound cluster on the node's tables: %s, want nothing back", to, got)
	}
	const mark = `"outbound-route-control"`
	remove := func() {
		out, _ := exec.Command("nft", "-a", "list", "chain", "inet", "supapace", "forward").Output()
		for _, l := range strings.Split(string(out), "\n") {
			if i := strings.Index(l, "# handle "); i >= 0 && strings.Contains(l, mark) {
				exec.Command("nft", "delete", "rule", "inet", "supapace", "forward", "handle", strings.TrimSpace(l[i+9:])).Run()
			}
		}
	}
	t.Cleanup(remove)
	for _, r := range [][]string{
		{"iifname", `"` + nodecfg.EgressBridge + `"`, "ip", "daddr", to.Addr().String(), "tcp", "dport", "9443", "accept"},
		{"oifname", `"` + nodecfg.EgressBridge + `"`, "ct", "state", "established,related", "accept"},
	} {
		args := append(append([]string{"insert", "rule", "inet", "supapace", "forward"}, r...), "comment", mark)
		if out, err := exec.Command("nft", args...).CombinedOutput(); err != nil {
			t.Fatalf("nft %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	got := fwDial(t, pid, to.String(), 5*time.Second)
	remove()
	if got != "connected" {
		t.Fatalf("with the destination accepted from spe0: %s, want a connection", got)
	}
	if got := fwDial(t, pid, to.String(), 3*time.Second); got != "timeout" {
		t.Fatalf("after the control: %s", got)
	}
}
