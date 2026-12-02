//go:build reach

package nft

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// The functions bridge's first two runtime addresses on a default node.
const (
	edgeSubnet = "10.212.16.0/21"
	runtime1IP = "10.212.16.16"
	runtime2IP = "10.212.16.17"
)

// edgeNode is the functions network as the agent makes it, two runtimes on
// it and the neighbour with the public address.
func edgeNode(t *testing.T) (nb, m1, m2 int) {
	t.Helper()
	c := nodecfg.Default("sp.test")
	if c.Edge() != edgeSubnet || svccfg.RuntimeAddr(c, 0).String() != runtime1IP || svccfg.EdgeBridge != "spx0" {
		t.Fatalf("the functions network is %s on %s, its first runtime at %s", c.Edge(), svccfg.EdgeBridge, svccfg.RuntimeAddr(c, 0))
	}
	openNetwork(t, "spnft-edge", svccfg.EdgeBridge, edgeSubnet)
	nb = neighbour(t)
	nbAddr(t, nb, publicIP)
	return nb, member(t, "spnft-fn1", "spnft-edge", runtime1IP), member(t, "spnft-fn2", "spnft-edge", runtime2IP)
}

// A runtime's new flows out: TCP to a public address, and UDP to port 53 of
// the functions resolvers (its lookups, forwarded by the engine's resolver
// from its namespace) — nothing else. A datagram to the public address, one
// to another port of a resolver, and an echo request are dropped. Control:
// with F15's protocol match taken out the datagram and the echo request
// arrive, and with F17 deleted the lookup's datagram does not.
func TestEdge_RuntimeTCPAndLookupsOnly(t *testing.T) {
	p := node(t)
	nb, m1, _ := edgeNode(t)
	dns := nodecfg.Default("sp.test").FnDNS()[0]
	nbAddr(t, nb, dns)
	public := publicIP + ":7320"
	listen(t, nb, public)
	texpect(t, "runtime -> the public address over TCP", probe(t, m1, public), "connected")
	lookup := receiver(t, nb, dns+":53")
	other := receiver(t, nb, dns+":54")
	datagram := receiver(t, nb, publicIP+":7321")
	pinged := func() bool {
		_, _, code, err := exe(nil, inNS(m1, "ping", "-c", "1", "-W", "1", publicIP)...)
		return err == nil && code == 0
	}
	tsend(t, m1, dns+":53", "-", 3)
	if !lookup(2 * time.Second) {
		t.Error("runtime -> a functions resolver, UDP port 53: nothing arrived")
	}
	tsend(t, m1, dns+":54", "-", 3)
	if other(2 * time.Second) {
		t.Error("runtime -> a functions resolver, UDP port 54: a datagram arrived")
	}
	tsend(t, m1, publicIP+":7321", "-", 3)
	if datagram(2 * time.Second) {
		t.Error("runtime -> the public address over UDP: a datagram arrived")
	}
	if pinged() {
		t.Error("runtime -> the public address over ICMP: an echo request was answered")
	}
	func() {
		defer load(t, p)
		c := nodecfg.Default("sp.test")
		var set []string
		for _, b := range notPublic(c) {
			set = append(set, b.String())
		}
		replaceRule(t, ruleRef{"inet", "forward", "F15"}, fmt.Sprintf(`iifname "spx0" ip saddr %s ct state new ip daddr != { %s } accept comment "F15"`,
			edgeAddrs(c).runtimes, strings.Join(set, ", ")))
		tsend(t, m1, publicIP+":7321", "-", 3)
		if !datagram(2 * time.Second) {
			t.Error("control: with F15's protocol match taken out, nothing arrived over UDP")
		}
		if !pinged() {
			t.Error("control: with F15's protocol match taken out, the echo request was not answered")
		}
	}()
	withDeleted(t, p, ruleRefs("F17"), func() {
		tsend(t, m1, dns+":53", "-", 3)
		if lookup(2 * time.Second) {
			t.Error("control: with F17 deleted the lookup's datagram arrived")
		}
	})
}

// A runtime's new flows out of the functions bridge are counted per source
// in the limit table's own set: past the count a runtime opens no further
// flow while another runtime does; with the count's rule deleted the first
// one's further flow passes (control). The fill is a SYN to each of as many
// ports of a public address that never answers: each flow stays tracked as
// SYN_SENT. Needs the limit table's modules.
func TestLimit_RuntimeFlowsCountedPerRuntime(t *testing.T) {
	p := fullNode(t)
	must(t, "env", helperEnv+"=1", self(t), "ctflush")
	nb, m1, m2 := edgeNode(t)
	must(t, inNS(nb, "ip", "route", "add", "blackhole", silentIP+"/32")...)
	t.Cleanup(func() { try(t, "ip", "route", "del", silentIP+"/32") })
	must(t, "ip", "route", "add", silentIP+"/32", "via", "10.215.250.2")
	public := publicIP + ":7310"
	listen(t, nb, public)
	texpect(t, "runtime -> the public address over TCP", probe(t, m1, public), "connected")
	life, err := strconv.Atoi(strings.TrimSpace(must(t, "cat", "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_syn_sent")))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	fill := poolcfg.EgressFlowMax + 64
	argv := append([]string{"env", helperEnv + "=1"}, asTenant(m1, self(t), "synports", "tcp", silentIP, "20000", strconv.Itoa(fill))...)
	if o, e, code, err := exe(nil, argv...); err != nil || code != 0 || strings.TrimSpace(o) != fmt.Sprintf("sent %d", fill) {
		t.Fatalf("opening %d flows: %q %q exit %d %v", fill, o, e, code, err)
	}
	if n := elements(t, "edge_src4"); n < 1 {
		t.Errorf("the runtimes' set holds %d sources", n)
	}
	texpect(t, "a runtime at its count of flows", probe(t, m1, public), "timeout")
	texpect(t, "another runtime meanwhile", probe(t, m2, public), "connected")
	withDeleted(t, p, ruleRefs("L5"), func() {
		texpect(t, "control: with L5 deleted, the runtime at its count", probe(t, m1, public), "connected")
	})
	took := time.Since(start)
	t.Logf("an unanswered SYN's flow is tracked for %d s; fill, probes and control took %v", life, took.Round(time.Millisecond))
	if took >= time.Duration(life)*time.Second {
		t.Errorf("the test took %v, longer than an unanswered flow is tracked (%d s): the count may have drained", took, life)
	}
}
