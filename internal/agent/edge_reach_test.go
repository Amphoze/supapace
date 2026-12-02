//go:build reach

package agent

// The functions bridge under the node's own tables, on a full node (make
// node-up; the daemon has loaded the tables): make node-proof
// PKG=internal/agent RUN='^TestNode_FunctionsBridgeRows$'. The agent makes
// two projects' runtimes; stand-ins sit at the gateway's and the pooler's
// edge addresses; a namespace beyond the node holds a public (documentation)
// address, the metadata address and a private address. Every connection is
// one TCP attempt from inside a member's network namespace: "refused" or
// "connected" is an arrival, "timeout" (3 s) is nothing back. Each refusal
// has its control on the same path: an accept inserted at the head of the
// chain that drops it, and the same attempt arrives.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nft"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/nsdial"
	"github.com/Amphoze/supapace/internal/svccfg"
)

const (
	fxNeighbour, fxNodeEnd, fxPeerEnd = "spfxnb", "spfx0", "spfx1"
	fxMark                            = `"functions-bridge-control"`
	fxPublic                          = "192.0.2.1" // a documentation address: public to the ruleset
	fxMetadata                        = "169.254.169.254"
)

var fxNeighbourNet = netip.MustParsePrefix("10.215.254.0/30")

// fxAccept inserts an accept with match at the head of table family
// supapace's chain and returns its removal, which fails the test if a
// marked rule is left.
func fxAccept(t *testing.T, family, chain string, match ...string) func() {
	t.Helper()
	args := slices.Concat([]string{"insert", "rule", family, "supapace", chain}, match, []string{"accept", "comment", fxMark})
	if out, err := exec.Command("nft", args...).CombinedOutput(); err != nil {
		t.Fatalf("nft %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return func() {
		t.Helper()
		out, _ := exec.Command("nft", "-a", "list", "chain", family, "supapace", chain).Output()
		for _, l := range strings.Split(string(out), "\n") {
			if i := strings.Index(l, "# handle "); i >= 0 && strings.Contains(l, fxMark) {
				exec.Command("nft", "delete", "rule", family, "supapace", chain, "handle", strings.TrimSpace(l[i+9:])).Run()
			}
		}
		if out, err := exec.Command("nft", "list", "chain", family, "supapace", chain).Output(); err != nil || strings.Contains(string(out), fxMark) {
			t.Fatalf("a control's accept is left in %s %s: %v", family, chain, err)
		}
	}
}

// fxResolver asks Docker's resolver inside pid's network namespace, over TCP.
func fxResolver(pid int) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		t, err := nsdial.TargetOf(pid)
		if err != nil {
			return nil, err
		}
		return nsdial.DialTCP(ctx, t, func(context.Context) (nsdial.Target, error) { return nsdial.TargetOf(pid) },
			netip.MustParseAddrPort("127.0.0.11:53"))
	}}
}

// TestNode_FunctionsBridgeRows: a runtime reaches public IPv4 addresses
// (the documentation address beyond the node) and, on the functions bridge,
// the gateway's listener and the pooler's two ports — nothing else: not the
// node (the bridge's own address, every address the node holds), not the
// metadata address, not a private address, not another runtime (by address,
// and by a name taken from its ref, which does not resolve; the reverse
// lookup of its address names no ref), not another port of the gateway or
// the pooler. The gateway reaches a runtime's port and no other; a member of
// the bridge that is not a runtime does not get out.
func TestNode_FunctionsBridgeRows(t *testing.T) {
	ctx := context.Background()
	p := nodecfg.Paths{}
	if os.Geteuid() != 0 {
		t.Fatal("needs root on a full node")
	}
	cfg, err := nodecfg.Load(p.NodeJSON())
	if err != nil {
		t.Fatalf("a full node's node file: %v", err)
	}
	if err := nft.Check(ctx, p); err != nil {
		t.Fatalf("the daemon's tables (a full node): %v", err)
	}
	a := New(cfg, p)
	// The daemon's drift check would reload the tables over a control's
	// accept: it pauses while the hold file is there.
	if err := os.WriteFile(p.DriftHold(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(p.DriftHold()) })

	mk := func(n int) Spec {
		s := Spec{Ref: "nodetest0fnrows0000" + strconv.Itoa(n), Epoch: 1, Generation: 1, UID: 700400 + n, GID: 700400 + n,
			SubnetIndex: 50 + n, DiskQuotaMB: 512}
		s.Functions = &FunctionsSpec{EnvGen: 1, Fns: []Fn{{Slug: "probe", Version: 1}}}
		return s
	}
	sa, sb := mk(1), mk(2)
	ad := svccfg.Static(cfg)
	cleanup := func() {
		for _, s := range []Spec{sa, sb} {
			a.StopRuntime(context.Background(), s.Ref)
			os.RemoveAll(a.p.ProjectDir(s.Ref))
			os.RemoveAll(a.p.RenderDir(s.Ref))
		}
		nodeDockerQuiet("rm", "-f", "sp-test-fnrows-gw", "sp-test-fnrows-pool")
		nodeDockerQuiet("network", "rm", svccfg.EdgeNetwork)
		exec.Command("ip", "route", "del", fxMetadata+"/32").Run()
		exec.Command("ip", "route", "del", fxPublic+"/32").Run()
		exec.Command("ip", "netns", "del", fxNeighbour).Run()
	}
	cleanup()
	t.Cleanup(cleanup)

	bundle := fnBundle(t)
	for _, s := range []Spec{sa, sb} {
		if err := a.EnsureDir(ctx, s); err != nil {
			t.Fatal(err)
		}
		fnInstall(t, a, s, bundle, "probe")
		if err := a.EnableFunctions(ctx, s); err != nil {
			t.Fatalf("enable %s: %v", s.Ref, err)
		}
	}
	A := fnRT{t, a, sa, svccfg.RuntimeAddr(cfg, sa.SubnetIndex).String()}
	B := fnRT{t, a, sb, svccfg.RuntimeAddr(cfg, sb.SubnetIndex).String()}
	A.healthy(90 * time.Second)
	B.healthy(90 * time.Second)
	nameA, nameB := fnName(t, a, sa.Ref), fnName(t, a, sb.Ref)

	// The runtime's name and resolvers as Docker records them.
	if got := nodeDocker(t, "inspect", "-f", "{{.Config.Hostname}} {{json .HostConfig.Dns}} {{json .HostConfig.DnsSearch}}", nameA); got !=
		nameA+` ["`+strings.Join(cfg.FnDNS(), `","`)+`"] ["."]` || strings.Contains(got, sa.Ref) {
		t.Errorf("name and resolvers: %s", got)
	}

	// Stand-ins at the gateway's and the pooler's edge addresses, after the
	// runtimes' start (their gate refuses a stranger there).
	gw := pxMember(t, "sp-test-fnrows-gw", svccfg.EdgeNetwork, ad.GatewayEdge.String())
	pxMember(t, "sp-test-fnrows-pool", svccfg.EdgeNetwork, ad.PoolerEdge.String())
	pidA := fwPid(t, nameA)

	// The neighbour beyond the node.
	nodeEnd, peerEnd := fxNeighbourNet.Addr().Next(), fxNeighbourNet.Addr().Next().Next()
	for _, c := range [][]string{
		{"ip", "netns", "add", fxNeighbour},
		{"ip", "link", "add", fxNodeEnd, "type", "veth", "peer", "name", fxPeerEnd, "netns", fxNeighbour},
		{"ip", "addr", "add", nodeEnd.String() + "/30", "dev", fxNodeEnd},
		{"ip", "link", "set", fxNodeEnd, "up"},
		{"ip", "-n", fxNeighbour, "addr", "add", peerEnd.String() + "/30", "dev", fxPeerEnd},
		{"ip", "-n", fxNeighbour, "addr", "add", fxMetadata + "/32", "dev", fxPeerEnd},
		{"ip", "-n", fxNeighbour, "addr", "add", fxPublic + "/32", "dev", fxPeerEnd},
		{"ip", "-n", fxNeighbour, "link", "set", fxPeerEnd, "up"},
		{"ip", "-n", fxNeighbour, "link", "set", "lo", "up"},
		{"ip", "-n", fxNeighbour, "route", "add", "default", "via", nodeEnd.String()},
		{"ip", "route", "add", fxMetadata + "/32", "via", peerEnd.String()},
		{"ip", "route", "add", fxPublic + "/32", "via", peerEnd.String()},
	} {
		obOut(t, c...)
	}

	dial := func(pid int, to string) string {
		fwNS(t, pid, "ip", "neigh", "flush", "all")
		return fwDial(t, pid, to, 3*time.Second)
	}
	arrived := func(got string) bool { return got == "refused" || got == "connected" }
	bridge := func(match ...string) []string {
		return slices.Concat([]string{"meta", "ibrname", `"` + svccfg.EdgeBridge + `"`}, match)
	}
	type probe struct {
		what, from string
		pid        int
		to         string
		arrive     bool
		family     string   // the control's accept: table family and chain
		chain      string   //
		accept     []string // nil: no control (an arrival)
		back       []string // a second accept of the control, for the replies
	}
	gwAt := func(port int) string { return netip.AddrPortFrom(ad.GatewayEdge, uint16(port)).String() }
	poolAt := func(port int) string { return netip.AddrPortFrom(ad.PoolerEdge, uint16(port)).String() }
	probes := []probe{
		{"a public address beyond the node", "A", pidA, fxPublic + ":9", true, "", "", nil, nil},
		{"the metadata address", "A", pidA, fxMetadata + ":80", false, "inet", "forward", []string{"iifname", `"spx0"`, "ip", "daddr", fxMetadata}, nil},
		{"a private address beyond the node", "A", pidA, peerEnd.String() + ":9", false, "inet", "forward", []string{"iifname", `"spx0"`, "ip", "daddr", peerEnd.String()}, nil},
		{"another runtime's port", "A", pidA, B.addr + ":9000", false, "bridge", "forward", bridge(), nil},
		{"the gateway's listener", "A", pidA, gwAt(443), true, "", "", nil, nil},
		{"another port of the gateway", "A", pidA, gwAt(8443), false, "bridge", "forward", bridge(), nil},
		{"the pooler's session port", "A", pidA, poolAt(5432), true, "", "", nil, nil},
		{"the pooler's transaction port", "A", pidA, poolAt(6543), true, "", "", nil, nil},
		{"another port of the pooler", "A", pidA, poolAt(5433), false, "bridge", "forward", bridge(), nil},
		{"a runtime's port, from the gateway", "gateway", gw, A.addr + ":9000", true, "", "", nil, nil},
		{"another port of a runtime, from the gateway", "gateway", gw, A.addr + ":9001", false, "bridge", "forward", bridge(), nil},
		{what: "a public address, from the gateway (not a runtime)", from: "gateway", pid: gw, to: fxPublic + ":9", family: "inet", chain: "forward",
			accept: []string{"iifname", `"spx0"`, "ip", "saddr", ad.GatewayEdge.String()},
			back:   []string{"oifname", `"spx0"`, "ip", "daddr", ad.GatewayEdge.String()}},
	}
	// Every address the node holds, the bridge's own among them.
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	sawBridge := false
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, x := range addrs {
			pf, err := netip.ParsePrefix(x.String())
			if err != nil || !pf.Addr().Is4() || pf.Addr().IsLoopback() {
				continue
			}
			sawBridge = sawBridge || ifc.Name == svccfg.EdgeBridge
			for _, port := range []string{"9", "22"} {
				probes = append(probes, probe{"the node's address on " + ifc.Name, "A", pidA, pf.Addr().String() + ":" + port, false,
					"inet", "input", []string{"iifname", `"spx0"`}, nil})
			}
		}
	}
	if !sawBridge {
		t.Fatalf("the node holds no address on %s", svccfg.EdgeBridge)
	}

	for _, pr := range probes {
		got := dial(pr.pid, pr.to)
		t.Logf("%s (%s, from %s): %s", pr.what, pr.to, pr.from, got)
		if arrived(got) != pr.arrive {
			t.Errorf("%s (%s) from %s: %s, want arrival %v", pr.what, pr.to, pr.from, got, pr.arrive)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	for _, pr := range probes {
		if pr.accept == nil {
			continue
		}
		remove := fxAccept(t, pr.family, pr.chain, pr.accept...)
		removeBack := func() {}
		if pr.back != nil {
			removeBack = fxAccept(t, pr.family, pr.chain, pr.back...)
		}
		got := dial(pr.pid, pr.to)
		remove()
		removeBack()
		t.Logf("control: %s (%s, from %s) with an accept in %s %s: %s", pr.what, pr.to, pr.from, pr.family, pr.chain, got)
		if !arrived(got) {
			t.Errorf("control: with an accept on the path, %s (%s) from %s: %s, want an arrival", pr.what, pr.to, pr.from, got)
		}
	}

	// Protocols: a runtime's new flows out are TCP to a public address (the
	// first probe above) and its lookups — UDP to port 53 of the functions
	// resolvers, sent by the engine's resolver from the runtime's own
	// namespace. A datagram to the public address is dropped; control: with an
	// accept for it at the head of the forward chain, it arrives. A lookup of
	// a public name through the engine's resolver answers; control: with F17
	// deleted (the tables are loaded again after) it does not.
	udpArrives := func() bool {
		rx := exec.Command("ip", "netns", "exec", fxNeighbour, "timeout", "4", "nc", "-u", "-l", "-p", "5353")
		var got strings.Builder
		rx.Stdout = &got
		// Three datagrams a second apart: the listener is bound before the later ones.
		if err := rx.Start(); err != nil {
			t.Fatal(err)
		}
		exec.Command("nsenter", "--net=/proc/"+strconv.Itoa(pidA)+"/ns/net", "--", "sh", "-c",
			"for i in 1 2 3; do echo spfx | nc -u -w 1 "+fxPublic+" 5353; done").Run()
		rx.Wait()
		return strings.Contains(got.String(), "spfx")
	}
	if udpArrives() {
		t.Error("a datagram from a runtime to a public address arrived")
	}
	remove := fxAccept(t, "inet", "forward", "iifname", `"spx0"`, "ip", "daddr", fxPublic, "udp", "dport", "5353")
	ok := udpArrives()
	remove()
	if !ok {
		t.Error("control: with an accept for it on the path, the datagram did not arrive")
	}
	resolves := func() bool {
		_, err := exec.Command("nsenter", "--net=/proc/"+strconv.Itoa(pidA)+"/ns/net", "--",
			"nslookup", "example.com", "127.0.0.11").CombinedOutput()
		return err == nil
	}
	if !resolves() {
		t.Error("a runtime's lookup of a public name through the engine's resolver did not answer")
	}
	if out, err := exec.Command("nft", "-a", "list", "chain", "inet", "supapace", "forward").Output(); err != nil {
		t.Fatal(err)
	} else {
		for _, l := range strings.Split(string(out), "\n") {
			if i := strings.Index(l, "# handle "); i >= 0 && strings.Contains(l, `comment "F17"`) {
				obOut(t, "nft", "delete", "rule", "inet", "supapace", "forward", "handle", strings.TrimSpace(l[i+9:]))
			}
		}
	}
	answered := resolves()
	if _, err := nft.EnsureRules(ctx, p, cfg, true); err != nil {
		t.Fatalf("loading the tables again: %v", err)
	}
	if answered {
		t.Error("control: with F17 deleted, the lookup still answered: lookups do not leave from the runtime's namespace")
	}

	// Names: a name taken from another project's ref does not resolve; the
	// reverse lookup of its runtime's address names no ref. Control: the
	// runtime's own name resolves to its address.
	r := fxResolver(pidA)
	rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	own, err := r.LookupHost(rctx, nameA)
	t.Logf("resolver: %s -> %v %v", nameA, own, err)
	if err != nil || !slices.Contains(own, A.addr) {
		t.Errorf("control: its own name %s: %v %v", nameA, own, err)
	}
	for _, n := range []string{"fn-" + sb.Ref, sb.Ref, "fn-" + sb.Ref + "." + svccfg.EdgeNetwork} {
		got, err := r.LookupHost(rctx, n)
		t.Logf("resolver: %s -> %v %v", n, got, err)
		if len(got) > 0 {
			t.Errorf("%s resolves to %v", n, got)
		}
	}
	names, err := r.LookupAddr(rctx, B.addr)
	t.Logf("resolver: %s -> %v %v", B.addr, names, err)
	for _, n := range names {
		if strings.Contains(n, sb.Ref) || strings.Contains(n, sa.Ref) {
			t.Errorf("the reverse lookup of %s names a ref: %q", B.addr, n)
		}
	}
	if len(names) > 0 && !slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, nameB) }) {
		t.Errorf("the reverse lookup of %s: %q, want %s or nothing", B.addr, names, nameB)
	}
	var dnsErr *net.DNSError
	if _, err := r.LookupHost(rctx, "fn-"+sb.Ref); err != nil && !errors.As(err, &dnsErr) {
		t.Logf("resolver error of another kind: %v", err)
	}
}
