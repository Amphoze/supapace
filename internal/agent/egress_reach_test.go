//go:build reach

package agent

// What a cluster with the outbound option reaches over tenant-egress, against
// real Docker and the loaded tables of a bare node, as root.

import (
	"context"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/testdocker"
)

// TestNode_OutboundClusterReach: the agent makes an outbound cluster on its
// project network and tenant-egress, with the settings against forwarding in
// its namespace on both interfaces. From inside it, another member of
// tenant-egress and the host behind the network's gateway are not reached;
// each control inserts an accept on the same path at the head of the chain
// that drops it, and the same connection then reaches its destination.
func TestNode_OutboundClusterReach(t *testing.T) {
	a, s := clNode(t, "nodetestoutbound0001", 10, 700911)
	ctx := context.Background()
	im, err := nodecfg.LockedImages()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.EnsureEgressNetwork(ctx); err != nil {
		t.Fatal(err)
	}
	peer := "sp-test-egresspeer-" + clRandom(t, 4)
	t.Cleanup(func() {
		nodeDockerQuiet("rm", "-f", peer)
		a.StopCluster(context.Background(), s.Ref)
		nodeDockerQuiet("network", "rm", nodecfg.EgressNetwork)
	})
	s.Outbound = true
	clTwoPhases(t, a, s)
	if err := a.CheckAdopted(ctx, s); err != nil {
		t.Fatalf("the outbound cluster as made: %v", err)
	}
	eg := netip.MustParsePrefix(a.cfg.Egress())
	gw := eg.Addr().Next()
	peerAddr := gw
	for range 200 {
		peerAddr = peerAddr.Next()
	}
	nodeDocker(t, slices.Concat([]string{"run", "-d", "--name", peer}, testdocker.Labels(t),
		[]string{"--network", nodecfg.EgressNetwork, "--ip", peerAddr.String(), "--cap-drop", "ALL"},
		testdocker.Bounded(im.ControlPlane, "sleep", "infinity"))...)

	pid := fwPid(t, clusterName(s.Ref))
	ifs := fwNS(t, pid, "ip", "-o", "-4", "addr", "show")
	var onProject, onEgress bool
	for _, f := range strings.Fields(ifs) {
		if p, err := netip.ParsePrefix(f); err == nil {
			onProject = onProject || p.Addr() == a.cfg.ClusterAddr(s.SubnetIndex)
			onEgress = onEgress || eg.Contains(p.Addr())
		}
	}
	if !onProject || !onEgress {
		t.Fatalf("the cluster's interfaces: %s", ifs)
	}
	for k, v := range noForward() {
		if got := fwNS(t, pid, "sysctl", "-n", k); got != v {
			t.Errorf("%s = %s inside the outbound cluster, want %s", k, got, v)
		}
	}

	insert := func(t *testing.T, args ...string) func() {
		t.Helper()
		full := append([]string{"insert", "rule"}, append(args, "comment", `"op-control"`)...)
		if out, err := exec.Command("nft", full...).CombinedOutput(); err != nil {
			t.Fatalf("nft %s: %v: %s", strings.Join(full, " "), err, out)
		}
		return func() {
			out, _ := exec.Command("nft", "-a", "list", "chain", args[0], args[1], args[2]).Output()
			for _, l := range strings.Split(string(out), "\n") {
				if i := strings.Index(l, "# handle "); i >= 0 && strings.Contains(l, `"op-control"`) {
					exec.Command("nft", "delete", "rule", args[0], args[1], args[2], "handle", strings.TrimSpace(l[i+9:])).Run()
				}
			}
		}
	}
	for _, c := range []struct {
		what, to string
		accept   []string
	}{
		{"another member of tenant-egress", peerAddr.String() + ":9",
			[]string{"bridge", "supapace", "forward", "meta", "ibrname", `"` + nodecfg.EgressBridge + `"`, "accept"}},
		{"the host behind the network's gateway", gw.String() + ":9",
			[]string{"inet", "supapace", "input", "iifname", `"` + nodecfg.EgressBridge + `"`, "accept"}},
	} {
		t.Run(c.what, func(t *testing.T) {
			// A neighbour that failed to resolve answers "no route" for a while:
			// each dial starts from an empty table.
			dial := func() string {
				fwNS(t, pid, "ip", "neigh", "flush", "all")
				return fwDial(t, pid, c.to, 3*time.Second)
			}
			if got := dial(); got != "timeout" {
				t.Fatalf("%s (%s) from the outbound cluster: %s, want nothing back", c.what, c.to, got)
			}
			remove := insert(t, c.accept...)
			got := dial()
			remove()
			if got != "refused" {
				t.Fatalf("control: with an accept on the path, %s answered %s", c.to, got)
			}
			if got := dial(); got != "timeout" {
				t.Fatalf("after the control: %s", got)
			}
		})
	}
}
