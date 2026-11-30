//go:build reach

package agent

// What a cluster with the outbound option reaches over tenant-egress, against
// real Docker and the loaded tables of a bare node, as root.

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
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

// obNeighbour is a namespace routed beyond the node, through the veth pair
// obNodeEnd-obPeerEnd on obNeighbourNet; it holds a private address of its
// own and the metadata address. obMark marks the accepts the controls insert.
const (
	obNeighbour, obNodeEnd, obPeerEnd = "spobnb", "spob0", "spob1"
	obMark                            = `"outbound-proof-control"`
	// obTable is this test's own table: its chain uplink counts, and drops, what
	// the outbound cluster sends out of the uplink to a member the node has no
	// route to; its chain back counts what the translator sends back in.
	obTable = "outbound_proof"
	// obTranslated is a public address that is on no interface of the node: the
	// neighbour rewrites what arrives for it to the node's uplink address.
	obTranslated = "192.0.2.1"
)

var obNeighbourNet = netip.MustParsePrefix("10.215.252.0/30")

// obAccept inserts an accept with match at the head of our inet chain and
// returns its removal, which fails the test if a marked rule is left.
func obAccept(t *testing.T, chain string, match ...string) func() {
	t.Helper()
	args := slices.Concat([]string{"insert", "rule", "inet", "supapace", chain}, match, []string{"accept", "comment", obMark})
	if out, err := exec.Command("nft", args...).CombinedOutput(); err != nil {
		t.Fatalf("nft %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return func() {
		t.Helper()
		out, _ := exec.Command("nft", "-a", "list", "chain", "inet", "supapace", chain).Output()
		for _, l := range strings.Split(string(out), "\n") {
			if i := strings.Index(l, "# handle "); i >= 0 && strings.Contains(l, obMark) {
				exec.Command("nft", "delete", "rule", "inet", "supapace", chain, "handle", strings.TrimSpace(l[i+9:])).Run()
			}
		}
		if out, err := exec.Command("nft", "list", "chain", "inet", "supapace", chain).Output(); err != nil || strings.Contains(string(out), obMark) {
			t.Fatalf("a control's accept is left in %s: %v", chain, err)
		}
	}
}

// obOut runs a command on the node and returns its output; a failure fails
// the test with that output.
func obOut(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// TestNode_OutboundClusterUnderTheNodesTables: the agent's outbound cluster
// on the node's tables as the daemon loads them (all three: on a machine
// without the limit table's modules this fails with the loader's line), on a
// node with the outside lab (POOLER=1). It reaches the outside client, a
// documentation address and so public to the ruleset; a refusal by the
// client's own kernel is an arrival. It reaches nothing else, first with the
// container engine's filter as it is and again with that filter opened for
// the outbound bridge, so that only our tables stand: not the node's own
// addresses on any bridge or uplink, the node's public address among them,
// neither on a closed port nor on the ports the node publishes for the
// gateway and the pooler; not a platform member's address on ingress; not the
// metadata address nor a private address routed beyond the node; and not
// another project's cluster, PostgREST or proxy, nor any platform member's
// address on platform. Controls, with the engine's filter open: an accept at
// the head of the chain that drops it (input for the node's addresses,
// forward for the rest) and the same connection arrives. Platform and project
// networks hold no address of the node, so the node has no route to their
// members and sends what is addressed to them out of its uplink: under our
// tables no such packet gets there, and with the accept it does (counted at
// the uplink, and dropped there by a table of this test's own). A public
// address of the node that is not on the host: the neighbour beyond the node
// translates one to the node's uplink address, the cluster's connection to it
// leaves and comes back, and arrives at the gateway's and the pooler's
// published ports from that address, as an outside client's does.
func TestNode_OutboundClusterUnderTheNodesTables(t *testing.T) {
	b, err := os.ReadFile("/var/lib/sp/outside")
	outside, perr := netip.ParseAddr(strings.TrimSpace(string(b)))
	if err != nil || perr != nil || !outside.Is4() {
		t.Fatalf("the outside client's address (a node started with POOLER=1): %v %v", err, perr)
	}
	a, s := clNode(t, "nodetestoutbound0005", 20, 700920)
	ctx := context.Background()
	other := Spec{Ref: "nodetestoutbound0006", Epoch: 1, Generation: 1, SubnetIndex: 21}
	t.Cleanup(func() {
		a.StopCluster(context.Background(), s.Ref)
		a.RemoveNetwork(context.Background(), other.Ref)
		nodeDockerQuiet("network", "rm", nodecfg.EgressNetwork, nodecfg.BackupNetwork)
	})
	for _, step := range []func(context.Context) error{a.EnsureEgressNetwork, a.EnsureBackupNetwork} {
		if err := step(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.EnsureNetwork(ctx, other); err != nil {
		t.Fatal(err)
	}
	s.Outbound = true
	clTwoPhases(t, a, s)
	pid := fwPid(t, clusterName(s.Ref))
	var egressAddr netip.Addr
	for _, f := range strings.Fields(fwNS(t, pid, "ip", "-o", "-4", "addr", "show")) {
		if p, err := netip.ParsePrefix(f); err == nil && netip.MustParsePrefix(a.cfg.Egress()).Contains(p.Addr()) {
			egressAddr = p.Addr()
		}
	}
	if !egressAddr.IsValid() {
		t.Fatal("the cluster has no address on the outbound network")
	}

	// The members, after the cluster's start (the gate refuses another holder
	// of the pooler's addresses): stand-ins at every platform address, the two
	// on ingress publishing the gateway's and the pooler's ports.
	pool, dash := poolcfg.Static(a.cfg), dashcfg.Static(a.cfg)
	gwIngress := netip.MustParseAddr(a.cfg.GatewayIngressIP)
	members := []struct {
		what    string
		network string
		at      netip.Addr
		publish []string
	}{
		{"the gateway", ingressNet, gwIngress, []string{"0.0.0.0:80:8080", "0.0.0.0:443:8443"}},
		{"the pooler", ingressNet, pool.PoolerIngress, []string{"0.0.0.0:5432:5432", "0.0.0.0:6543:6543"}},
		{"the gateway", platformNet, netip.MustParseAddr(a.cfg.GatewayIP), nil},
		{"Studio", platformNet, dash.Studio, nil},
		{"the first postgres-meta", platformNet, dash.PgMeta0, nil},
		{"the second postgres-meta", platformNet, dash.PgMeta1, nil},
		{"the wire proxy", platformNet, dash.Pgcap, nil},
		{"the platform database", platformNet, pool.PlatformDB, nil},
		{"the pooler", platformNet, pool.Pooler, nil},
		{"another project's PostgREST", platformNet, a.cfg.PlatformAddr(other.SubnetIndex), nil},
		{"another project's cluster", networkName(other.Ref), a.cfg.ClusterAddr(other.SubnetIndex), nil},
		{"another project's PostgREST", networkName(other.Ref), a.cfg.PostgRESTAddr(other.SubnetIndex), nil},
		{"the wire proxy", networkName(other.Ref), dashcfg.ProxyAddr(a.cfg, other.SubnetIndex), nil},
	}
	for i, m := range members {
		if !m.at.IsValid() {
			t.Fatalf("%s on %s has no address", m.what, m.network)
		}
		name := "sp-test-outproof-" + strconv.Itoa(i)
		t.Cleanup(func() { nodeDockerQuiet("rm", "-f", name) })
		var extra []string
		for _, p := range m.publish {
			extra = append(extra, "-p", p)
		}
		pxMember(t, name, m.network, m.at.String(), extra...)
	}

	// The neighbour beyond the node.
	nodeEnd, peerEnd := obNeighbourNet.Addr().Next(), obNeighbourNet.Addr().Next().Next()
	const metadata = "169.254.169.254"
	t.Cleanup(func() {
		exec.Command("ip", "route", "del", metadata+"/32").Run()
		exec.Command("ip", "netns", "del", obNeighbour).Run()
	})
	for _, c := range [][]string{
		{"ip", "netns", "add", obNeighbour},
		{"ip", "link", "add", obNodeEnd, "type", "veth", "peer", "name", obPeerEnd, "netns", obNeighbour},
		{"ip", "addr", "add", nodeEnd.String() + "/30", "dev", obNodeEnd},
		{"ip", "link", "set", obNodeEnd, "up"},
		{"ip", "-n", obNeighbour, "addr", "add", peerEnd.String() + "/30", "dev", obPeerEnd},
		{"ip", "-n", obNeighbour, "addr", "add", metadata + "/32", "dev", obPeerEnd},
		{"ip", "-n", obNeighbour, "link", "set", obPeerEnd, "up"},
		{"ip", "-n", obNeighbour, "link", "set", "lo", "up"},
		{"ip", "-n", obNeighbour, "route", "add", "default", "via", nodeEnd.String()},
		{"ip", "route", "add", metadata + "/32", "via", peerEnd.String()},
	} {
		obOut(t, c...)
	}

	// Where every connection goes, the node's addresses read last.
	type dest struct {
		what    string
		to      netip.AddrPort
		accept  []string // the match of the control's accept in forward; nil: in input
		noRoute bool
	}
	at := func(addr netip.Addr, port uint16) netip.AddrPort { return netip.AddrPortFrom(addr, port) }
	tcpTo := func(ap netip.AddrPort) []string {
		return []string{"iifname", `"` + nodecfg.EgressBridge + `"`, "ip", "daddr", ap.Addr().String(), "tcp", "dport", strconv.Itoa(int(ap.Port()))}
	}
	var refused []dest
	for _, d := range []struct {
		what string
		to   netip.AddrPort
	}{
		{"the metadata address, routed beyond the node", at(netip.MustParseAddr(metadata), 80)},
		{"a private address routed beyond the node", at(peerEnd, 9)},
		{"the gateway's ingress address", at(gwIngress, 8080)},
		{"the gateway's ingress address", at(gwIngress, 8443)},
		{"the pooler's ingress address", at(pool.PoolerIngress, poolcfg.SessionPort)},
		{"the pooler's ingress address", at(pool.PoolerIngress, poolcfg.TxnPort)},
	} {
		refused = append(refused, dest{d.what, d.to, tcpTo(d.to), false})
	}
	for _, m := range members {
		if m.network != ingressNet {
			refused = append(refused, dest{m.what + " on " + m.network, at(m.at, 9), nil, true})
		}
	}
	routes := strings.Fields(obOut(t, "ip", "-o", "-4", "route", "show", "default"))
	uplink := ""
	for i, f := range routes {
		if f == "dev" && i+1 < len(routes) {
			uplink = routes[i+1]
		}
	}
	if uplink == "" {
		t.Fatalf("the node has no default route: %v", routes)
	}
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var own []string
	var uplinkAddr netip.Addr
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			p, err := netip.ParsePrefix(ad.String())
			if err != nil || !p.Addr().Is4() || p.Addr().IsLoopback() {
				continue
			}
			own = append(own, ifc.Name)
			if ifc.Name == uplink {
				uplinkAddr = p.Addr()
			}
			where := "the node's own address on " + ifc.Name
			refused = append(refused, dest{where, at(p.Addr(), 9), nil, false})
			for _, pub := range []struct {
				port   uint16
				member netip.AddrPort
			}{{80, at(gwIngress, 8080)}, {443, at(gwIngress, 8443)},
				{poolcfg.SessionPort, at(pool.PoolerIngress, poolcfg.SessionPort)}, {poolcfg.TxnPort, at(pool.PoolerIngress, poolcfg.TxnPort)}} {
				refused = append(refused, dest{where + ", a published port", at(p.Addr(), pub.port), tcpTo(pub.member), false})
			}
		}
	}
	for _, want := range []string{uplink, nodecfg.EgressBridge, nodecfg.IngressBridge, nodecfg.BackupBridge, obNodeEnd} {
		if !slices.Contains(own, want) {
			t.Fatalf("the node holds no address on %s (it holds them on %v)", want, own)
		}
	}

	// What leaves by the uplink for a member the node has no route to is counted
	// after our forward chain and dropped: nothing of this test leaves the node.
	t.Cleanup(func() { exec.Command("nft", "delete", "table", "inet", obTable).Run() })
	obOut(t, "nft", "add", "table", "inet", obTable)
	obOut(t, "nft", "add", "chain", "inet", obTable, "uplink", "{ type filter hook postrouting priority filter; }")
	obOut(t, "nft", "add", "chain", "inet", obTable, "back", "{ type filter hook forward priority filter; }")
	for _, d := range refused {
		if d.noRoute {
			obOut(t, "nft", "add", "rule", "inet", obTable, "uplink", "oifname", `"`+uplink+`"`,
				"ip", "saddr", egressAddr.String(), "ip", "daddr", d.to.Addr().String(), "counter", "drop")
		}
	}
	// counted reads the packets a rule of chain has counted: the one rule whose
	// text holds every word of match.
	counted := func(chain string, match ...string) int {
		t.Helper()
		for _, l := range strings.Split(obOut(t, "nft", "list", "chain", "inet", obTable, chain), "\n") {
			f := strings.Fields(l)
			i := slices.Index(f, "packets")
			if i < 0 || i+1 >= len(f) || slices.ContainsFunc(match, func(m string) bool { return !slices.Contains(f, m) }) {
				continue
			}
			n, err := strconv.Atoi(f[i+1])
			if err != nil {
				t.Fatalf("%s: %v", l, err)
			}
			return n
		}
		t.Fatalf("no rule of %s counts %v", chain, match)
		return 0
	}

	// The translator: what arrives at the neighbour for obTranslated goes to the
	// node's uplink address, from obTranslated.
	translated := []struct {
		port   uint16
		member netip.AddrPort
	}{{80, at(gwIngress, 8080)}, {443, at(gwIngress, 8443)},
		{poolcfg.SessionPort, at(pool.PoolerIngress, poolcfg.SessionPort)}, {poolcfg.TxnPort, at(pool.PoolerIngress, poolcfg.TxnPort)}}
	t.Cleanup(func() { exec.Command("ip", "route", "del", obTranslated+"/32").Run() })
	for _, c := range [][]string{
		{"ip", "route", "add", obTranslated + "/32", "via", peerEnd.String()},
		{"ip", "netns", "exec", obNeighbour, "sysctl", "-qw", "net.ipv4.ip_forward=1"},
		{"ip", "netns", "exec", obNeighbour, "iptables", "-t", "nat", "-A", "PREROUTING", "-d", obTranslated, "-j", "DNAT", "--to-destination", uplinkAddr.String()},
		{"ip", "netns", "exec", obNeighbour, "iptables", "-t", "nat", "-A", "POSTROUTING", "-d", uplinkAddr.String(), "-j", "SNAT", "--to-source", obTranslated},
	} {
		obOut(t, c...)
	}
	for _, tr := range translated {
		obOut(t, "nft", "add", "rule", "inet", obTable, "back", "iifname", `"`+obNodeEnd+`"`, "ip", "saddr", obTranslated,
			"ip", "daddr", tr.member.Addr().String(), "tcp", "dport", strconv.Itoa(int(tr.member.Port())), "counter")
	}

	// A neighbour that failed to resolve answers "no route" for a while: each
	// dial starts from an empty table.
	dial := func(to netip.AddrPort) string {
		fwNS(t, pid, "ip", "neigh", "flush", "all")
		return fwDial(t, pid, to.String(), 3*time.Second)
	}
	arrived := func(got string) bool { return got == "refused" || got == "connected" }
	sweep := func(pass string) {
		t.Helper()
		got := dial(at(outside, 9))
		t.Logf("%s: the outside client %s:9: %s", pass, outside, got)
		if !arrived(got) {
			t.Errorf("%s: the outside client %s:9 from the outbound cluster: %s, want an arrival", pass, outside, got)
		}
		for _, tr := range translated {
			to, was := at(netip.MustParseAddr(obTranslated), tr.port), counted("back", obTranslated, tr.member.Addr().String(), strconv.Itoa(int(tr.member.Port())))
			got := dial(to)
			n := counted("back", obTranslated, tr.member.Addr().String(), strconv.Itoa(int(tr.member.Port()))) - was
			t.Logf("%s: the node's translated address (%s): %s, %d packets back in for %s", pass, to, got, n, tr.member)
			if !arrived(got) || n == 0 {
				t.Errorf("%s: the node's translated address (%s) from the outbound cluster: %s, %d packets back in for %s, want an arrival there", pass, to, got, n, tr.member)
			}
		}
		for _, d := range refused {
			got := dial(d.to)
			t.Logf("%s: %s (%s): %s", pass, d.what, d.to, got)
			if got != "timeout" {
				t.Errorf("%s: %s (%s) from the outbound cluster: %s, want nothing back", pass, d.what, d.to, got)
			}
			if d.noRoute {
				if n := counted("uplink", d.to.Addr().String()); n != 0 {
					t.Errorf("%s: %s (%s): %d packets of the outbound cluster left by the uplink", pass, d.what, d.to, n)
				}
			}
		}
	}
	sweep("the engine's filter as it is")

	// The engine's own drops, lifted for the outbound bridge: its drop of
	// direct access to a member's address, and its forward chain.
	for _, c := range [][]string{{"-t", "raw", "PREROUTING"}, {"-t", "filter", "DOCKER-USER"}} {
		rule := []string{c[0], c[1], c[2], "-i", nodecfg.EgressBridge, "-j", "ACCEPT"}
		t.Cleanup(func() {
			exec.Command("iptables", slices.Concat(rule[:2], []string{"-D"}, rule[2:])...).Run()
			if exec.Command("iptables", slices.Concat(rule[:2], []string{"-C"}, rule[2:])...).Run() == nil {
				t.Errorf("the engine's accept %v is left on the node", rule)
			}
		})
		obOut(t, slices.Concat([]string{"iptables"}, rule[:2], []string{"-I"}, rule[2:3], []string{"1"}, rule[3:])...)
	}
	sweep("the engine's filter open, our tables alone")
	if t.Failed() {
		t.FailNow()
	}

	for _, d := range refused {
		if d.noRoute {
			remove := obAccept(t, "forward", tcpTo(d.to)...)
			got := dial(d.to)
			remove()
			n := counted("uplink", d.to.Addr().String())
			t.Logf("control: %s (%s) with an accept on the path: %s, %d packets left by the uplink %s", d.what, d.to, got, n, uplink)
			if got != "timeout" || n == 0 {
				t.Errorf("control: with an accept on the path, %s (%s): %s and %d packets left by the uplink %s, want them counted there", d.what, d.to, got, n, uplink)
			}
			continue
		}
		var remove func()
		if d.accept == nil {
			remove = obAccept(t, "input", "iifname", `"`+nodecfg.EgressBridge+`"`)
		} else {
			remove = obAccept(t, "forward", d.accept...)
		}
		got := dial(d.to)
		remove()
		t.Logf("control: %s (%s) with an accept on the path: %s", d.what, d.to, got)
		if !arrived(got) {
			t.Errorf("control: with an accept on the path, %s (%s): %s, want an arrival", d.what, d.to, got)
		}
	}
}
