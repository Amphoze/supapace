package nft

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// mainOrder is the label order of the main file on a default node.
const mainOrder = "I1 I2 F1 F5 F7 F12 F8 F14 F15 F17 F19 F20 F21 F2 F3 F10 F13 F11 F6 F9 F16 F22 F4 B1 B2 B3 B4 B11 B12 B13 B14 B15 B16 B20 B21 B22 B23 B24 B25 B26 B8 B6 B10 B17 B18 B19 B27 B28 B29 B30 B31 B32 B33 B34 B9"

func TestRender_LabelOrder(t *testing.T) {
	if got := labelOrder(t, render(t, defaultConfig(t))); got != mainOrder {
		t.Errorf("rule order %q\nwant       %q", got, mainOrder)
	}
	// Where a rule is in its chain is what it means: each new one, with the rule
	// that must come after it.
	for _, pair := range [][2]string{
		{"F12", "F2"}, {"F8", "F2"}, // an outbound cluster's flows are accepted before the drop of everything out of a bridge
		{"F3", "F11"}, {"F10", "F11"}, {"F13", "F11"}, {"F11", "F4"}, // the accepts into the ingress bridge, then its drop
		{"F9", "F4"},                 // replies into the outbound bridge before the drop of everything into a bridge
		{"B15", "B8"}, {"B16", "B8"}, // the closed list before its drop
		{"B17", "B9"},
		{"F14", "F2"}, {"F15", "F2"}, {"F17", "F2"}, {"F16", "F4"}, // a runtime's flows before the drops of everything out of and into a bridge
		{"B30", "B9"},
		{"F19", "F2"}, {"F20", "F2"}, {"F21", "F2"}, {"F22", "F4"}, // an Auth server's flows likewise
		{"B33", "B34"}, {"B34", "B9"},
	} {
		fields := strings.Fields(mainOrder)
		if slices.Index(fields, pair[0]) >= slices.Index(fields, pair[1]) {
			t.Errorf("%s is not before %s", pair[0], pair[1])
		}
	}
	if got := labelOrder(t, string(RenderLimit(defaultConfig(t)))); got != "L1 L2 L3 L4 L5 L6 L7 L8" {
		t.Errorf("limit table's rule order %q", got)
	}
}

func TestRender_PoolerAcceptsNothingOnThePlatformBridge(t *testing.T) {
	c := defaultConfig(t)
	a, err := poolcfg.For(c)
	if err != nil {
		t.Fatal(err)
	}
	got := render(t, c)
	if !strings.Contains(got, "\ndefine POOLER_IP = "+a.Pooler.String()+"\n") {
		t.Fatalf("the pooler's platform address %s is not defined:\n%s", a.Pooler, got)
	}
	named := 0
	for _, r := range rules(t, got) {
		if strings.Contains(r.text, "ip daddr $POOLER_IP") || strings.Contains(r.text, "ip daddr "+a.Pooler.String()) {
			t.Errorf("rule %s names the pooler's platform address as a destination: %q", r.label, r.text)
		}
		if strings.Contains(r.text, "$POOLER_IP ") {
			named++
			// Its own two flows, each from the pooler to one named port or range.
			if !strings.HasPrefix(r.text, `meta ibrname "spl0" ether type ip ip saddr $POOLER_IP ip daddr $`) || !strings.Contains(r.text, " tcp dport ") ||
				!strings.HasSuffix(r.text, ` ct state new accept comment "`+r.label+`"`) {
				t.Errorf("rule %s is not one flow from the pooler: %q", r.label, r.text)
			}
		}
	}
	if named != 2 {
		t.Errorf("%d rules name the pooler's platform address, want B15 and B16", named)
	}
	// The addresses a set or a range holds: neither contains the pooler's.
	d := dashcfg.Static(c)
	if !d.RestHi.Less(a.Pooler) && !a.Pooler.Less(d.RestLo) {
		t.Errorf("the PostgREST range %s-%s holds the pooler's address %s", d.RestLo, d.RestHi, a.Pooler)
	}
	for _, m := range []netip.Addr{d.Studio, d.PgMeta0, d.PgMeta1, d.Pgcap, a.PlatformDB, netip.MustParseAddr(c.GatewayIP)} {
		if m == a.Pooler {
			t.Errorf("a destination of the closed list is the pooler's address %s", m)
		}
	}
	for label, want := range map[string]string{
		"B15": `meta ibrname "spl0" ether type ip ip saddr $POOLER_IP ip daddr $PLATDB_IP tcp dport 5432 ct state new accept comment "B15"`,
		"B16": `meta ibrname "spl0" ether type ip ip saddr $POOLER_IP ip daddr $PGCAP_IP tcp dport $POOL_PORTS ct state new accept comment "B16"`,
	} {
		if got := ruleText(t, label); got != want {
			t.Errorf("%s = %q\nwant  %q", label, got, want)
		}
	}
	for _, l := range []string{
		"define PLATDB_IP = " + a.PlatformDB.String(),
		fmt.Sprintf("define POOL_PORTS = %d-%d", a.PoolPortLo, a.PoolPortHi),
	} {
		if strings.Count(got, "\n"+l+"\n") != 1 {
			t.Errorf("no line %q", l)
		}
	}
}

func TestRender_IngressNamesPortsAndDropsTheRest(t *testing.T) {
	c := defaultConfig(t)
	a := poolcfg.Static(c)
	got := render(t, c)
	for _, l := range []string{"define GATEWAY_ING_IP = " + c.GatewayIngressIP, "define POOLER_ING_IP = " + a.PoolerIngress.String()} {
		if strings.Count(got, "\n"+l+"\n") != 1 {
			t.Errorf("no line %q", l)
		}
	}
	want := []string{
		`oifname "spi0" ip daddr $GATEWAY_ING_IP tcp dport { 8080, 8443 } accept comment "F3"`,
		fmt.Sprintf(`oifname "spi0" ip daddr $POOLER_ING_IP tcp dport { %d, %d } accept comment "F10"`, poolcfg.SessionPort, poolcfg.TxnPort),
		// ICMP errors of a flow routed in, and no other ICMP: three error types (no
		// redirect, no echo), no state but related.
		`oifname "spi0" icmp type { destination-unreachable, time-exceeded, parameter-problem } ct state related accept comment "F13"`,
		`oifname "spi0" drop comment "F11"`,
	}
	var into []string
	for _, r := range rules(t, got) {
		if r.table == "inet supapace" && r.chain == "forward" && strings.Contains(r.text, `oifname "spi0"`) {
			into = append(into, r.text)
		}
	}
	if !slices.Equal(into, want) {
		t.Errorf("rules into the ingress bridge:\n%s\nwant:\n%s", strings.Join(into, "\n"), strings.Join(want, "\n"))
	}
	// The limit table names the same address and the same two ports.
	lim := string(RenderLimit(c))
	if n := strings.Count(lim, fmt.Sprintf(`oifname "spi0" ip daddr %s tcp dport { %d, %d } ct state new `, a.PoolerIngress, poolcfg.SessionPort, poolcfg.TxnPort)); n != 2 {
		t.Errorf("the limit table names the pooler's address and ports in %d rules, want 2:\n%s", n, lim)
	}
	t.Run("gateway ingress address must be IPv4", func(t *testing.T) {
		for _, gw := range []string{"", "10.212.8.2; flush ruleset", "fe80::2", "10.212.8.2\n"} {
			c := defaultConfig(t)
			c.GatewayIngressIP = gw
			if b, err := Render(c); err == nil {
				t.Errorf("Render with gateway_ingress_ip %q: no error, rendered %d bytes", gw, len(b))
			}
		}
	})
}

// refusedNodes are node files poolcfg.For refuses, one per member, with the
// rules that then name a zero member.
var refusedNodes = []struct {
	name string
	edit func(*nodecfg.Config)
	gone []string
}{
	{"the pooler's platform address is a gateway's", func(c *nodecfg.Config) { c.GatewayIP = "10.212.0.8" }, []string{"B15", "B16"}},
	{"the platform database's address is in the allocation range", func(c *nodecfg.Config) {
		c.PlatformSubnet, c.PlatformIPRange, c.GatewayIP = "10.212.0.0/21", "10.212.0.7/32", "10.212.0.2"
	}, []string{"B15", "B22", "B23"}},
	{"the pooler's ingress address is outside its subnet", func(c *nodecfg.Config) {
		c.IngressSubnet, c.GatewayIngressIP = "10.212.8.0/31", "10.212.8.1"
	}, []string{"F10", "L1", "L2"}},
	// The same slice count takes the dashboard's meta ports past 65535 and the
	// PostgREST range out of the platform subnet: its two rules go as well.
	{"the pool ports pass 65535", func(c *nodecfg.Config) { c.ProjectBlock, c.SlicePrefix = "10.213.0.0/16", 32 }, []string{"B16", "B11", "B14", "F14", "F15", "F16", "F17", "B27", "B28", "B29", "B24", "B25", "F19", "F20", "F21", "F22", "B33"}},
}

func TestRender_UsesStaticAndCannotFailOnAPoolerSetting(t *testing.T) {
	for _, n := range refusedNodes {
		c := nodecfg.Default("sp.test")
		n.edit(&c)
		if _, err := poolcfg.For(c); err == nil {
			t.Fatalf("%s: poolcfg.For accepts the node; the case shows nothing", n.name)
		}
		b, err := Render(c)
		if err != nil {
			t.Errorf("%s: Render: %v", n.name, err)
			continue
		}
		nftCheck(t, b)
		if len(RenderLimit(c)) == 0 {
			t.Errorf("%s: no limit table", n.name)
		}
	}
	// A label, a public address and the figures of the pooler change nothing.
	c := defaultConfig(t)
	want, lim := render(t, c), string(RenderLimit(c))
	c.PoolerLabel, c.PublicAddrs, c.ProxyMaxConns, c.RestIdleStopS = "db", []string{"192.0.2.1"}, 9, 60
	if render(t, c) != want || string(RenderLimit(c)) != lim {
		t.Error("the ruleset depends on the pooler's label, the public addresses or a figure")
	}
}

func TestRender_OmitsEveryRuleThatNamesAZeroMember(t *testing.T) {
	def := defaultConfig(t)
	full := map[string]string{}
	for _, r := range append(rules(t, render(t, def)), rules(t, string(RenderLimit(def)))...) {
		full[r.label] = r.text
	}
	if len(full) != len(strings.Fields(mainOrder))+8 {
		t.Fatalf("%d rules on the default node", len(full))
	}
	zero := regexp.MustCompile(`(^|[^0-9.])0\.0\.0\.0([^0-9./]|$)|[^0-9]0-0([^0-9]|$)`)
	for _, n := range refusedNodes {
		t.Run(n.name, func(t *testing.T) {
			c := nodecfg.Default("sp.test")
			n.edit(&c)
			main, lim := render(t, c), string(RenderLimit(c))
			left := map[string]string{}
			for _, r := range append(rules(t, main), rules(t, lim)...) {
				left[r.label] = r.text
			}
			for l, text := range full {
				_, there := left[l]
				if there == slices.Contains(n.gone, l) {
					t.Errorf("rule %s present %v, want %v", l, there, !there)
				}
				// Every other rule as on the default node (L1 and L2 name the address itself).
				if there && left[l] != text {
					t.Errorf("rule %s = %q, want it as on the default node: %q", l, left[l], text)
				}
			}
			for _, text := range []string{main, lim} {
				for _, l := range strings.Split(text, "\n") {
					if s := strings.TrimSpace(l); !strings.HasPrefix(s, "#") && zero.MatchString(s) {
						t.Errorf("a zero address or port range in %q", s)
					}
				}
				if strings.Contains(text, "invalid IP") || emptySetRE.MatchString(text) || strings.Contains(text, " = \n") {
					t.Errorf("the text holds an invalid address or an empty set:\n%s", text)
				}
			}
			// A define left without its member is gone too, and no rule names it.
			a := poolcfg.Static(c)
			for name, valid := range map[string]bool{"POOLER_ING_IP": a.PoolerIngress.IsValid(), "POOLER_IP": a.Pooler.IsValid(),
				"PLATDB_IP": a.PlatformDB.IsValid(), "POOL_PORTS": a.PoolPortLo != 0} {
				if !valid && (strings.Contains(main, "define "+name+" ") || strings.Contains(main, "$"+name+" ")) {
					t.Errorf("%s still defined or named", name)
				}
				if valid && !strings.Contains(main, "\ndefine "+name+" = ") {
					t.Errorf("%s is no longer defined", name)
				}
			}
			nftCheck(t, []byte(main))
		})
	}
	// The proxy's address is the dashboard's define: without it B16 goes, B15
	// stays. A refused port range alone takes B16 and nothing else.
	c := nodecfg.Default("sp.test")
	gw, gwi := netip.MustParseAddr(c.GatewayIP), netip.MustParseAddr(c.GatewayIngressIP)
	a := dashcfg.Static(c)
	a.Pgcap = netip.Addr{}
	b, err := renderAddrs(gw, gwi, a, poolcfg.Static(c), svccfg.Static(c), edgeAddrs(c), netip.MustParsePrefix(c.Egress()), notPublic(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(b); strings.Contains(s, `"B16"`) || !strings.Contains(s, `"B15"`) || strings.Contains(s, "PGCAP_IP") {
		t.Errorf("without the proxy's address: B16 or its define stays, or B15 goes:\n%s", s)
	}
	pa := poolcfg.Static(c)
	pa.PoolPortLo, pa.PoolPortHi = 0, 0
	if b, err = renderAddrs(gw, gwi, dashcfg.Static(c), pa, svccfg.Static(c), edgeAddrs(c), netip.MustParsePrefix(c.Egress()), notPublic(c), nil); err != nil {
		t.Fatal(err)
	}
	if got, want := labelOrder(t, string(b)), strings.Replace(mainOrder, " B16", "", 1); got != want || strings.Contains(string(b), "POOL_PORTS") {
		t.Errorf("without a port range: rules %q, want %q, and no define", got, want)
	}
	pa = poolcfg.Static(c)
	pa.PoolPortHi = pa.PoolPortLo // nft refuses a range of one
	if b, err = renderAddrs(gw, gwi, dashcfg.Static(c), pa, svccfg.Static(c), edgeAddrs(c), netip.MustParsePrefix(c.Egress()), notPublic(c), nil); err != nil || !strings.Contains(string(b), fmt.Sprintf("\ndefine POOL_PORTS = %d\n", poolcfg.PoolPortBase)) {
		t.Errorf("a node of one slice: %v\n%s", err, b)
	}
	nftCheck(t, b)
	if strings.Count(render(t, c), "define PGCAP_IP ") != 1 {
		t.Error("the proxy's address is defined more than once")
	}
}

// limitGolden is the limit table's file on a default node, byte for byte.
const limitGolden = `# supapace limit table: concurrent connections per source address to the
# pooler's two ports, and tracked flows per cluster with outbound network,
# per function runtime and per Auth server.
# It is a table of its own, loaded only when it is absent or this file has
# changed, so a reload of the node's other tables keeps its counts. Its chain
# hooks at priority filter - 11, ahead of theirs: a refusal here is final, an
# accept hands the packet on to them. A source that a full set cannot take is
# refused.
table inet supapace_limit
delete table inet supapace_limit

table inet supapace_limit {
	set pool_src4 { type ipv4_addr; flags dynamic; size 65536; }
	set egress_src4 { type ipv4_addr; flags dynamic; size 4096; }
	set edge_src4 { type ipv4_addr; flags dynamic; size 4096; }
	set auth_src4 { type ipv4_addr; flags dynamic; size 4096; }
	chain forward {
		type filter hook forward priority filter - 11; policy accept;
		oifname "spi0" ip daddr 10.212.8.3 tcp dport { 5432, 6543 } ct state new add @pool_src4 { ip saddr ct count over 64 } reject with tcp reset comment "L1"
		oifname "spi0" ip daddr 10.212.8.3 tcp dport { 5432, 6543 } ct state new ip saddr != @pool_src4 drop comment "L2"
		iifname "spe0" ct state new add @egress_src4 { ip saddr ct count over 4096 } drop comment "L3"
		iifname "spe0" ct state new ip saddr != @egress_src4 drop comment "L4"
		iifname "spx0" ct state new add @edge_src4 { ip saddr ct count over 4096 } drop comment "L5"
		iifname "spx0" ct state new ip saddr != @edge_src4 drop comment "L6"
		iifname "spa0" ct state new add @auth_src4 { ip saddr ct count over 4096 } drop comment "L7"
		iifname "spa0" ct state new ip saddr != @auth_src4 drop comment "L8"
	}
}
`

func TestRenderLimit_Exact(t *testing.T) {
	c := defaultConfig(t)
	if got := string(RenderLimit(c)); got != limitGolden {
		t.Errorf("the limit table's file:\n%s\nwant:\n%s", got, limitGolden)
	}
	if poolcfg.SourceConnMax != 64 || poolcfg.EgressFlowMax != 4096 || poolcfg.SessionPort != 5432 || poolcfg.TxnPort != 6543 {
		t.Error("the recorded text no longer states poolcfg's figures")
	}
	// It replaces its own table and names no other.
	for i, l := range strings.Split(limitGolden, "\n") {
		f := strings.Fields(l)
		if len(f) > 0 && f[0] == "delete" {
			f = f[1:]
		}
		if len(f) >= 3 && f[0] == "table" && (f[1] != "inet" || f[2] != "supapace_limit") {
			t.Errorf("line %d names another table: %q", i+1, l)
		}
	}
	if strings.Contains(limitGolden, "flush") {
		t.Error("the limit table's file flushes")
	}
	// Its chain comes before the main one.
	if !strings.Contains(limitGolden, "priority filter - 11;") || !strings.Contains(render(t, c), "hook forward priority filter - 10; policy accept;") {
		t.Error("the limit chain does not hook ahead of the main forward chain")
	}
	// Another ingress subnet moves the address and nothing else.
	o := defaultConfig(t)
	o.IngressSubnet, o.GatewayIngressIP = "10.212.11.0/24", "10.212.11.2"
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := string(RenderLimit(o)); got != strings.ReplaceAll(limitGolden, "10.212.8.3", "10.212.11.3") {
		t.Errorf("another ingress subnet:\n%s", got)
	}
}

// The set a cluster never opens a connection into: the fixed blocks, and a
// network of the node only where it lies outside them.
func TestRender_NotPublicHoldsTheNodesOwnBlocks(t *testing.T) {
	const fixed = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3"
	if got := render(t, defaultConfig(t)); !strings.Contains(got, "\ndefine NOT_PUBLIC4 = { "+fixed+" }\n") {
		t.Errorf("the default node's set is not the fixed blocks alone:\n%s", got)
	}
	if got := ruleText(t, "F8"); got != `iifname "spe0" ip saddr $EGRESS_NET ct state new meta l4proto tcp ip daddr != $NOT_PUBLIC4 accept comment "F8"` {
		t.Errorf("F8 = %q", got)
	}
	// The source F8 names is the outbound network, as the node file gives it.
	if got := render(t, defaultConfig(t)); strings.Count(got, "\ndefine EGRESS_NET = "+defaultConfig(t).Egress()+"\n") != 1 {
		t.Errorf("the outbound network is not defined once:\n%s", got)
	}
	c := defaultConfig(t)
	c.ProjectBlock, c.BackupSubnet, c.EgressSubnet = "203.0.113.0/24", "192.0.2.0/25", "10.212.12.0/27"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	got := render(t, c)
	// The two outside the fixed blocks follow them, in address order; those
	// inside are not named again — the outbound network among them, which the
	// node file admits only in a private block.
	want := fixed + ", 192.0.2.0/25, 203.0.113.0/24"
	if !strings.Contains(got, "\ndefine NOT_PUBLIC4 = { "+want+" }\n") {
		t.Errorf("a node with networks outside the fixed blocks:\n%s", got)
	}
	if !strings.Contains(got, "\ndefine EGRESS_NET = 10.212.12.0/27\n") {
		t.Errorf("the outbound network does not follow the node file:\n%s", got)
	}
	// A network of the node that is no IPv4 network: no ruleset at all, rather
	// than one whose set lacks it.
	for _, edit := range []func(*nodecfg.Config){
		func(c *nodecfg.Config) { c.ProjectBlock = "10.213.0.0" }, func(c *nodecfg.Config) { c.PlatformSubnet = "" },
		func(c *nodecfg.Config) { c.IngressSubnet = "2001:db8::/64" }, func(c *nodecfg.Config) { c.DockerPool = "10.214.0.0/16; flush ruleset" },
		func(c *nodecfg.Config) { c.BackupSubnet = "10.212.9.0/33" }, func(c *nodecfg.Config) { c.EgressSubnet = "outbound" },
	} {
		bad := defaultConfig(t)
		edit(&bad)
		if b, err := Render(bad); err == nil || !strings.Contains(err.Error(), "is not an IPv4 network") {
			t.Errorf("Render with a network that is none: %v, %d bytes rendered", err, len(b))
		}
	}
	nftCheck(t, []byte(got))
	// A network of the node that contains a fixed block stands for it, and for
	// the node's networks inside it.
	w := nodecfg.Default("sp.test")
	w.DockerPool = "10.0.0.0/7"
	if got, want := fmt.Sprint(notPublic(w)), "["+strings.ReplaceAll(strings.Replace(fixed, "10.0.0.0/8, ", "", 1), ",", "")+" 10.0.0.0/7]"; got != want {
		t.Errorf("a node network containing a fixed block: %s, want %s", got, want)
	}
	// No element contains another, whatever the node's networks.
	for _, blocks := range [][]string{{"10.0.0.0/8", "10.0.0.0/8"}, {"0.0.0.0/1", "192.0.2.0/24"}, {"203.0.113.0/24", "203.0.113.0/25"}, {"203.0.113.0/25", "203.0.113.0/24"}, {"not a network", "2001:db8::/32"}} {
		c := nodecfg.Default("sp.test")
		c.ProjectBlock, c.DockerPool = blocks[0], blocks[1]
		set := notPublic(c)
		for i, p := range set {
			for j, q := range set {
				if i != j && p.Overlaps(q) {
					t.Errorf("%v: %s overlaps %s", blocks, p, q)
				}
			}
		}
		for _, s := range append(specialPurpose4, blocks...) {
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.Addr().Is4() {
				continue
			}
			if !slices.ContainsFunc(set, func(q netip.Prefix) bool { return q.Bits() <= p.Bits() && q.Contains(p.Addr()) }) {
				t.Errorf("%v: %s is not covered by %v", blocks, p, set)
			}
		}
	}
}

// limitNft puts on PATH an nft that keeps its state in its own directory. A
// load of the limit table's file is logged as "-f - limit" and, with the flag
// file "refuse-limit" present, refused as the kernel refuses a table it has no
// module for; any other load is the main file's. `list tables` and the
// listings show the limit table only once it is loaded. Its listing ends
// with a set in the form nft prints it, and with the flag file "count"
// holding N above 0 the set's size line carries the number of its elements,
// "size 65536\t# count N", as nft 1.1 prints it on a kernel that reports the
// number — also without the elements themselves. It returns the directory.
func limitNft(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
d=${0%/*}
case "$*" in
"-f -") cat >"$d/in"
	if grep -q '^table inet supapace_limit {' "$d/in"; then
		echo "-f - limit" >>"$d/calls"
		[ ! -e "$d/refuse-limit" ] || { echo "Error: Could not process rule: No such file or directory" >&2; exit 1; }
		cp "$d/in" "$d/limit"
	else
		echo "-f -" >>"$d/calls"; cp "$d/in" "$d/main"
	fi ;;
"list tables") echo "$*" >>"$d/calls"
	[ ! -e "$d/main" ] || printf 'table inet supapace\ntable bridge supapace\n'
	[ ! -e "$d/limit" ] || echo 'table inet supapace_limit' ;;
"-s list table inet supapace"|"-s list table bridge supapace") echo "$*" >>"$d/calls"
	[ -e "$d/main" ] || { echo "Error: No such file or directory" >&2; exit 1; }
	echo "$4 $5" ;;
"delete table inet supapace_limit") echo "$*" >>"$d/calls"; rm -f "$d/limit" ;;
"-s -t list table inet supapace_limit") echo "$*" >>"$d/calls"
	[ -e "$d/limit" ] || { echo "Error: No such file or directory" >&2; exit 1; }
	cat "$d/limit"
	n=$(cat "$d/count" 2>/dev/null || echo 0)
	if [ "$n" -gt 0 ]; then c="	# count $n"; else c=; fi
	printf '\tset pool_src4 {\n\t\ttype ipv4_addr\n\t\tsize 65536%s\n\t\tflags dynamic\n\t}\n' "$c" ;;
*) echo "$*" >>"$d/calls"; echo "Error: unexpected arguments" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

// limitNode is a node root holding both rendered files, as EnsureRules leaves
// them, with limitNft and no bridge-nf switches.
func limitNode(t *testing.T) (nodecfg.Paths, string) {
	t.Helper()
	p := nodecfg.Paths{Root: t.TempDir()}
	if err := os.MkdirAll(filepath.Dir(p.NftFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	dir := limitNft(t)
	fakeProcSys(t, nil)
	withLimitModule(t, p)
	if changed, err := EnsureRules(t.Context(), p, defaultConfig(t), false); err != nil || !changed {
		t.Fatalf("EnsureRules: %v, changed %v", err, changed)
	}
	if calls := readOr(t, filepath.Join(dir, "calls")); calls != "<absent>" {
		t.Fatalf("EnsureRules without load called nft: %s", calls)
	}
	return p, dir
}

func limitLoads(t *testing.T, dir string) int {
	t.Helper()
	return strings.Count(readOr(t, filepath.Join(dir, "calls")), "-f - limit\n")
}

func TestLoad_LimitTableLoadedOnlyWhenAbsentOrChanged(t *testing.T) {
	ctx := t.Context()
	p, dir := limitNode(t)
	wantFile(t, "the limit file", p.NftLimitFile(), RenderLimit(defaultConfig(t)))
	if fi, err := os.Stat(p.NftLimitFile()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the limit file's mode: %v %v", fi, err)
	}
	step := func(what string, wantMain, wantLimit int) {
		t.Helper()
		if err := Load(ctx, p); err != nil {
			t.Fatalf("%s: Load: %v", what, err)
		}
		if err := Check(ctx, p); err != nil {
			t.Fatalf("%s: Check: %v", what, err)
		}
		if m, l := loads(t, dir), limitLoads(t, dir); m != wantMain || l != wantLimit {
			t.Errorf("%s: %d loads of the main file and %d of the limit table, want %d and %d\n%s", what, m, l, wantMain, wantLimit, readOr(t, filepath.Join(dir, "calls")))
		}
	}
	step("absent", 1, 1)
	// The main file first, the limit table after it.
	if calls := readOr(t, filepath.Join(dir, "calls")); !strings.HasPrefix(calls, "-f -\nlist tables\n-f - limit\n") {
		t.Errorf("order of the first load: %s", calls)
	}
	wantFile(t, "the loaded limit table", filepath.Join(dir, "limit"), RenderLimit(defaultConfig(t)))
	step("present and unchanged", 2, 1)
	step("present and unchanged, again", 3, 1)
	// The table changed by hand (its file and the record as they were): a load
	// replaces it, and never records the changed table as the one it loaded.
	if err := os.WriteFile(filepath.Join(dir, "limit"), []byte("table inet supapace_limit {\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, p); !errors.Is(err, ErrDrift) {
		t.Fatalf("Check with the limit table changed by hand: %v, want ErrDrift", err)
	}
	step("changed by hand", 4, 2)
	wantFile(t, "the loaded limit table", filepath.Join(dir, "limit"), RenderLimit(defaultConfig(t)))
	// The table gone: loaded again.
	if err := os.Remove(filepath.Join(dir, "limit")); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, p); !errors.Is(err, ErrAbsent) {
		t.Fatalf("Check without the limit table: %v, want ErrAbsent", err)
	}
	step("absent again", 5, 3)
	// The file changed: Check reports drift, the next load replaces the table.
	changed := []byte(strings.Replace(limitGolden, "ct count over 64 ", "ct count over 63 ", 1))
	if err := os.WriteFile(p.NftLimitFile(), changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, p); !errors.Is(err, ErrDrift) {
		t.Fatalf("Check with the limit file changed and not loaded: %v, want ErrDrift", err)
	}
	step("file changed", 6, 4)
	wantFile(t, "the loaded limit table", filepath.Join(dir, "limit"), changed)
	step("changed file, loaded once", 7, 4)
	// No record of the last load: the digest cannot be compared, so it is loaded.
	if err := os.Remove(p.NftSum()); err != nil {
		t.Fatal(err)
	}
	step("no record", 8, 5)
	// EnsureRules puts this binary's file back and loads it; a second run changes nothing.
	if changed, err := EnsureRules(ctx, p, defaultConfig(t), true); err != nil || !changed {
		t.Fatalf("EnsureRules with a changed limit file: %v, changed %v", err, changed)
	}
	wantFile(t, "the limit file", p.NftLimitFile(), RenderLimit(defaultConfig(t)))
	if m, l := loads(t, dir), limitLoads(t, dir); m != 9 || l != 6 {
		t.Errorf("EnsureRules: %d and %d loads, want 9 and 6", m, l)
	}
	if changed, err := EnsureRules(ctx, p, defaultConfig(t), true); err != nil || changed {
		t.Fatalf("second EnsureRules: %v, changed %v", err, changed)
	}
	if m, l := loads(t, dir), limitLoads(t, dir); m != 9 || l != 6 {
		t.Errorf("second EnsureRules loaded: %d and %d", m, l)
	}
	// A set change is a reload of the main tables: the limit table stays.
	if err := InstallSet(ctx, p, defaultConfig(t), set(elemA)); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, p); err != nil {
		t.Fatalf("Check after InstallSet: %v", err)
	}
	if m, l := loads(t, dir), limitLoads(t, dir); m != 10 || l != 6 {
		t.Errorf("InstallSet: %d and %d loads, want 10 and 6", m, l)
	}
	// Without its file nothing is loaded in the limit table's place.
	if err := os.Remove(p.NftLimitFile()); err != nil {
		t.Fatal(err)
	}
	if err := Load(ctx, p); err == nil || !strings.Contains(err.Error(), filepath.Base(p.NftLimitFile())) {
		t.Errorf("Load without the limit file: %v, want an error naming it", err)
	}
	if err := Check(ctx, p); !errors.Is(err, ErrDrift) {
		t.Errorf("Check without the limit file: %v, want ErrDrift", err)
	}
}

func TestCheck_AbsentLimitTableIsErrAbsent(t *testing.T) {
	ctx := t.Context()
	p, dir := limitNode(t)
	if err := Check(ctx, p); !errors.Is(err, ErrAbsent) {
		t.Fatalf("Check with no table: %v, want ErrAbsent", err)
	}
	if err := Load(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, p); err != nil {
		t.Fatalf("control: Check after Load: %v", err)
	}
	// The third listing is taken without the sets' elements.
	if calls := readOr(t, filepath.Join(dir, "calls")); !strings.Contains(calls, "\n-s -t list table inet supapace_limit\n") ||
		strings.Contains(calls, "\n-s list table inet supapace_limit\n") {
		t.Errorf("the limit table is not listed without its elements:\n%s", calls)
	}
	if err := os.Remove(filepath.Join(dir, "limit")); err != nil {
		t.Fatal(err)
	}
	err := Check(ctx, p)
	if !errors.Is(err, ErrAbsent) || !strings.HasSuffix(err.Error(), "table inet supapace_limit") {
		t.Fatalf("Check with the two main tables alone: %v, want ErrAbsent naming the limit table", err)
	}
	for _, v := range []error{ErrDrift, ErrBridgeNF, ErrUnverified} {
		if errors.Is(err, v) {
			t.Errorf("%v is also %v", err, v)
		}
	}
	if !slices.Equal(ourTables, []string{"inet supapace", "bridge supapace", "inet supapace_limit"}) {
		t.Errorf("ourTables = %q", ourTables)
	}
}

// A kernel that cannot take the limit table (it has no module for the count):
// the tables are reported absent and nothing stands in the table's place.
func TestLoad_WithoutTheModuleIsAbsentNotOpen(t *testing.T) {
	ctx := t.Context()
	p, dir := limitNode(t)
	if err := os.WriteFile(filepath.Join(dir, "refuse-limit"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err := Load(ctx, p)
	if !errors.Is(err, ErrUnverified) {
		t.Fatalf("Load with a kernel that refuses the limit table: %v, want ErrUnverified", err)
	}
	if err := Check(ctx, p); !errors.Is(err, ErrAbsent) {
		t.Fatalf("Check: %v, want ErrAbsent", err)
	}
	if _, err := os.Stat(p.NftSum()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed load recorded a sum: %v", err)
	}
	// One attempt, the file as rendered; nothing else was given to nft and no
	// limit table stands.
	given := func(wantLoads int) {
		t.Helper()
		if m, l := loads(t, dir), limitLoads(t, dir); m != wantLoads || l != wantLoads {
			t.Errorf("%d loads of the main file and %d attempts at the limit table, want %d of each:\n%s", m, l, wantLoads, readOr(t, filepath.Join(dir, "calls")))
		}
		wantFile(t, "what nft was given for the limit table", filepath.Join(dir, "in"), RenderLimit(defaultConfig(t)))
		wantFile(t, "what nft was given first", filepath.Join(dir, "main"), []byte(render(t, defaultConfig(t))))
		if _, err := os.Stat(filepath.Join(dir, "limit")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a limit table stands: %v", err)
		}
	}
	given(1)
	if _, err := EnsureRules(ctx, p, defaultConfig(t), true); !errors.Is(err, ErrUnverified) {
		t.Errorf("EnsureRules with load: %v, want ErrUnverified", err)
	}
	if err := Check(ctx, p); !errors.Is(err, ErrAbsent) {
		t.Errorf("Check after EnsureRules: %v, want ErrAbsent", err)
	}
	given(2)
	// Control: the same node with a kernel that takes it.
	if err := os.Remove(filepath.Join(dir, "refuse-limit")); err != nil {
		t.Fatal(err)
	}
	if err := Load(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, p); err != nil {
		t.Errorf("control: %v", err)
	}
}

// moduleFixture builds a fake root: loaded are the directories under
// /sys/module, release the kernel's release ("" for none), builtin the lines
// of that release's modules.builtin (nil for no file).
func moduleFixture(t *testing.T, loaded []string, release string, builtin []string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sys/module"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, m := range loaded {
		if err := os.Mkdir(filepath.Join(root, "sys/module", m), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if release != "" {
		if err := os.MkdirAll(filepath.Join(root, "proc/sys/kernel"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "proc/sys/kernel/osrelease"), []byte(release+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if builtin != nil {
		dir := filepath.Join(root, "lib/modules", release)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "modules.builtin"), []byte(strings.Join(builtin, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// fatalTB is a test that records its failure instead of failing.
type fatalTB struct {
	testing.TB
	failed string
}

func (f *fatalTB) Helper() {}
func (f *fatalTB) Fatalf(format string, a ...any) {
	f.failed = fmt.Sprintf(format, a...)
	runtime.Goexit()
}

// recordFatal runs fn with a recording test and returns what it failed with.
func recordFatal(fn func(testing.TB)) string {
	f := &fatalTB{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(f)
	}()
	<-done
	return f.failed
}

// useModuleRoot points needLimitModule at root for the test.
func useModuleRoot(t *testing.T, root string) {
	t.Helper()
	old := moduleRoot
	moduleRoot = root
	t.Cleanup(func() { moduleRoot = old })
}

func TestModulePresent_LoadedOrBuiltIn(t *testing.T) {
	const m, rel = "nft_connlimit", "6.8.0-test"
	other := []string{"kernel/net/netfilter/nf_tables.ko", "kernel/fs/ext4/ext4.ko"}
	for _, c := range []struct {
		name    string
		root    string
		present bool
		builtIn bool
	}{
		{"loaded, no list", moduleFixture(t, []string{m}, "", nil), true, false},
		{"loaded, a list without it", moduleFixture(t, []string{m}, rel, other), true, false},
		{"built in", moduleFixture(t, nil, rel, append([]string{"kernel/net/netfilter/nft_connlimit.ko"}, other...)), true, true},
		{"built in, spelled with a hyphen", moduleFixture(t, nil, rel, append(other, "kernel/net/netfilter/nft-connlimit.ko")), true, true},
		{"built in, the file name alone", moduleFixture(t, nil, rel, []string{"nft_connlimit.ko"}), true, true},
		{"neither", moduleFixture(t, []string{"nf_tables"}, rel, other), false, false},
		{"no /sys/module at all", t.TempDir(), false, false},
		{"a name that only ends in the same letters", moduleFixture(t, nil, rel, []string{"kernel/net/netfilter/xnft_connlimit.ko", "kernel/net/nft_connlimit.ko.zst", "kernel/net/nft_connlimit"}), false, false},
		{"a list without a release to find it by", func() string {
			root := moduleFixture(t, nil, rel, []string{"kernel/net/netfilter/nft_connlimit.ko"})
			os.Remove(filepath.Join(root, "proc/sys/kernel/osrelease"))
			return root
		}(), false, false},
		{"a list of another release", func() string {
			root := moduleFixture(t, nil, rel, []string{"kernel/net/netfilter/nft_connlimit.ko"})
			if err := os.WriteFile(filepath.Join(root, "proc/sys/kernel/osrelease"), []byte("6.9.0-other\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return root
		}(), false, false},
		{"a release that would leave the modules directory", func() string {
			root := moduleFixture(t, nil, rel, nil)
			if err := os.MkdirAll(filepath.Join(root, "lib/modules"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "lib/modules.builtin"), []byte("kernel/net/netfilter/nft_connlimit.ko\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "proc/sys/kernel/osrelease"), []byte("..\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return root
		}(), false, false},
		{"an unreadable list", func() string {
			// A directory where the list should be: unreadable for root as well.
			root := moduleFixture(t, nil, rel, nil)
			if err := os.MkdirAll(filepath.Join(root, "lib/modules", rel, "modules.builtin"), 0o755); err != nil {
				t.Fatal(err)
			}
			return root
		}(), false, false},
	} {
		if got := ModulePresent(c.root, m); got != c.present {
			t.Errorf("%s: ModulePresent = %v, want %v", c.name, got, c.present)
		}
		if got := ModuleBuiltIn(c.root, m); got != c.builtIn {
			t.Errorf("%s: ModuleBuiltIn = %v, want %v", c.name, got, c.builtIn)
		}
	}
	// A hyphen is an underscore: a host's list may spell either, the kernel names
	// a loaded module with underscores.
	for _, c := range []struct{ root, name string }{
		{moduleFixture(t, []string{m}, "", nil), "nft-connlimit"},
		{moduleFixture(t, nil, rel, []string{"kernel/net/netfilter/nft_connlimit.ko"}), "nft-connlimit"},
		{moduleFixture(t, nil, rel, []string{"kernel/net/netfilter/nft-connlimit.ko"}), "nft-connlimit"},
	} {
		if !ModulePresent(c.root, c.name) {
			t.Errorf("ModulePresent(%q) is false with the module there", c.name)
		}
	}
	if ModulePresent(moduleFixture(t, []string{"nft-connlimit"}, "", nil), m) || ModuleName("nf-conntrack-bridge") != "nf_conntrack_bridge" {
		t.Error("a directory spelled with a hyphen is no loaded module; ModuleName reads a hyphen as an underscore")
	}
	// A name that is no module name finds nothing, whatever the files hold.
	root := moduleFixture(t, []string{m}, rel, []string{"kernel/net/netfilter/nft_connlimit.ko"})
	for _, bad := range []string{"", ".", "..", "../module/nft_connlimit", "nft_connlimit/", "nft connlimit"} {
		if ModulePresent(root, bad) {
			t.Errorf("ModulePresent(%q) is true", bad)
		}
	}
	// The tests' guard on the built-in fixture lets the test run.
	builtIn := moduleFixture(t, nil, rel, []string{"kernel/net/netfilter/nft_connlimit.ko", "kernel/net/netfilter/nft_reject_inet.ko"})
	useModuleRoot(t, builtIn)
	if failed := recordFatal(needLimitModule); failed != "" {
		t.Errorf("needLimitModule with the module built in: %s", failed)
	}
	if !slices.Equal(Modules(), []string{"nf_conntrack_bridge", m, "nft_reject_inet"}) || !slices.Equal(limitModules(), []string{m, "nft_reject_inet"}) || ModulesFile != "/etc/modules-load.d/supapace.conf" {
		t.Errorf("the node's modules: %q in %s", Modules(), ModulesFile)
	}
}

func TestNeedLimitModule_FailsBeforeAnyLoad(t *testing.T) {
	p, dir := limitNode(t)
	useModuleRoot(t, moduleFixture(t, []string{"nf_conntrack_bridge", "nf_tables"}, "6.8.0-test", []string{"kernel/net/netfilter/nf_tables.ko"}))
	failed := recordFatal(func(tb testing.TB) { limitLoad(tb, p) })
	if failed != "kernel module not loaded on this host: nft_connlimit, nft_reject_inet; its operator runs: sudo modprobe -a nft_connlimit nft_reject_inet" {
		t.Errorf("the helper's failure %q, want one line naming the modules and the command", failed)
	}
	if calls := readOr(t, filepath.Join(dir, "calls")); calls != "<absent>" {
		t.Errorf("nft was called before the helper failed:\n%s", calls)
	}
	// One of the two missing is named alone, and still nothing reaches nft.
	for _, c := range [][2]string{{"nft_connlimit", "nft_reject_inet"}, {"nft_reject_inet", "nft_connlimit"}} {
		useModuleRoot(t, moduleFixture(t, []string{"nf_conntrack_bridge", c[0]}, "", nil))
		failed := recordFatal(func(tb testing.TB) { limitLoad(tb, p) })
		if failed != "kernel module not loaded on this host: "+c[1]+"; its operator runs: sudo modprobe -a "+c[1] {
			t.Errorf("with %s alone: %q", c[0], failed)
		}
		if calls := readOr(t, filepath.Join(dir, "calls")); calls != "<absent>" {
			t.Errorf("with %s alone nft was called:\n%s", c[0], calls)
		}
	}
	// Control: with the module there the same call reaches nft and loads both.
	useModuleRoot(t, moduleFixture(t, Modules(), "", nil))
	if failed := recordFatal(func(tb testing.TB) { limitLoad(tb, p) }); failed != "" {
		t.Fatalf("control: %s", failed)
	}
	if loads(t, dir) != 1 || limitLoads(t, dir) != 1 {
		t.Errorf("control: nft calls:\n%s", readOr(t, filepath.Join(dir, "calls")))
	}
}

// moduleRoot is the root under which needLimitModule looks for the modules.
var moduleRoot = "/"

// needLimitModule fails the test, before any nft call, on a host without a
// module the limit table needs: loading that table there would make the
// kernel load the module by itself. Every test that loads the limit table, or
// calls Load, InstallSet or EnsureRules against the real nft, begins with it.
func needLimitModule(t testing.TB) {
	t.Helper()
	var missing []string
	for _, m := range limitModules() {
		if !ModulePresent(moduleRoot, m) {
			missing = append(missing, m)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("kernel module not loaded on this host: %s; its operator runs: sudo modprobe -a %s", strings.Join(missing, ", "), strings.Join(missing, " "))
	}
}

// limitLoad loads both files of p and checks them, as the product does.
func limitLoad(t testing.TB, p nodecfg.Paths) {
	t.Helper()
	needLimitModule(t)
	if err := Load(context.Background(), p); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := Check(context.Background(), p); err != nil {
		t.Fatalf("Check after Load: %v", err)
	}
}

// withLimitModule makes the kernel modules of the limit table present under
// p's root, as on a node whose host has loaded them.
func withLimitModule(t testing.TB, p nodecfg.Paths) {
	t.Helper()
	for _, m := range limitModules() {
		if err := os.MkdirAll(filepath.Join(p.Root, "sys/module", m), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// A host whose kernel has not the limit table's module, and could load it:
// the table is not handed to nft at all — the kernel would load the module by
// itself — and the node's tables are absent.
func TestLoad_NeverHandsTheLimitTableToAKernelWithoutItsModule(t *testing.T) {
	ctx := t.Context()
	p, dir := limitNode(t)
	// Neither the node's root nor the host has it (the host here is a fixture, so
	// that the test does not depend on the machine it runs on).
	old := hostRoot
	hostRoot = moduleFixture(t, []string{"nf_conntrack_bridge"}, "6.8.0-test", []string{"kernel/net/netfilter/nf_tables.ko"})
	t.Cleanup(func() { hostRoot = old })
	// Either module missing refuses, and the line names what is missing.
	for _, m := range limitModules() {
		if err := os.Remove(filepath.Join(p.Root, "sys/module", m)); err != nil {
			t.Fatal(err)
		}
		err := Load(ctx, p)
		if !errors.Is(err, ErrAbsent) || !strings.HasSuffix(err.Error(), "kernel module not loaded: "+m+" (modprobe -a "+m+"; or set the node up without the flow-limit table: supapaced init --flow-limits off)") {
			t.Errorf("Load without %s: %v, want ErrAbsent naming it alone", m, err)
		}
		withLimitModule(t, p)
	}
	if calls := readOr(t, filepath.Join(dir, "calls")); calls != "-f -\n-f -\n" {
		t.Errorf("nft calls with one module missing: %q, want the main file's load each time and nothing else", calls)
	}
	if err := os.Remove(filepath.Join(dir, "calls")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(p.Root, "sys/module/nft_connlimit")); err != nil {
		t.Fatal(err)
	}
	refused := func(what string, err error, mainLoads int) {
		t.Helper()
		if !errors.Is(err, ErrAbsent) || !strings.Contains(err.Error(), "nft_connlimit") || strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: %v, want one line, ErrAbsent, naming the module", what, err)
		}
		// The main tables are in; nft was never given the limit table, nor asked about it.
		if calls := readOr(t, filepath.Join(dir, "calls")); calls != strings.Repeat("-f -\n", mainLoads) {
			t.Errorf("%s: nft calls %q, want %d loads of the main file and nothing else", what, calls, mainLoads)
		}
		if _, err := os.Stat(p.NftSum()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a sum was recorded: %v", what, err)
		}
	}
	refused("Load", Load(ctx, p), 1)
	_, err := EnsureRules(ctx, p, defaultConfig(t), true)
	// EnsureRules checks first (it lists the tables that are there), then loads.
	if calls := readOr(t, filepath.Join(dir, "calls")); !errors.Is(err, ErrAbsent) || loads(t, dir) != 2 || strings.Contains(calls, "limit") {
		t.Errorf("EnsureRules with load: %v, nft calls %q", err, calls)
	}
	if err := os.Remove(filepath.Join(dir, "calls")); err != nil {
		t.Fatal(err)
	}
	refused("InstallSet", InstallSet(ctx, p, defaultConfig(t), set(elemA)), 2) // the new set's file, then the previous one again
	if err := Check(ctx, p); !errors.Is(err, ErrAbsent) {
		t.Errorf("Check: %v, want ErrAbsent", err)
	}
	// A caller with a scratch root on a host that has the module: loaded.
	scratch := hostRoot
	hostRoot = moduleFixture(t, []string{"nft_connlimit"}, "", nil)
	if err := Load(ctx, p); err != nil {
		t.Errorf("control: Load with the module on the host: %v", err)
	}
	if limitLoads(t, dir) != 1 {
		t.Errorf("control: %d loads of the limit table", limitLoads(t, dir))
	}
	hostRoot = scratch
	if err := os.Remove(filepath.Join(dir, "limit")); err != nil {
		t.Fatal(err)
	}
	// A module built into the kernel is there without an entry under /sys/module.
	for rel, content := range map[string]string{"proc/sys/kernel/osrelease": "6.8.0-test\n", "lib/modules/6.8.0-test/modules.builtin": "kernel/net/netfilter/nft_connlimit.ko\n"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(p.Root, rel)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p.Root, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := Load(ctx, p); err != nil {
		t.Fatalf("control: Load with the module built in: %v", err)
	}
	if err := Check(ctx, p); err != nil || limitLoads(t, dir) != 2 {
		t.Errorf("control: Check %v, %d loads of the limit table", err, limitLoads(t, dir))
	}
}

// nft prints the number of a set's elements beside its size — also in a
// listing without the elements — on a kernel that reports it. The limit
// table's recorded form must not hold it: a source that comes or goes would
// be drift to the check, and the next load would replace the table and start
// every count again.
func TestCheck_LimitListingDoesNotHoldTheNumberOfElements(t *testing.T) {
	ctx := t.Context()
	p, dir := limitNode(t)
	sources := func(n int) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "count"), fmt.Appendf(nil, "%d\n", n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Load(ctx, p); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 4, 65536, 3, 0} {
		sources(n)
		if err := Check(ctx, p); err != nil {
			t.Errorf("Check with %d sources in the set: %v", n, err)
		}
		// A reload of the main tables, a set change and the daemon's ensure keep the table.
		if err := Load(ctx, p); err != nil {
			t.Fatal(err)
		}
		if _, err := EnsureRules(ctx, p, defaultConfig(t), true); err != nil {
			t.Fatal(err)
		}
		if err := InstallSet(ctx, p, defaultConfig(t), set(elemA)); err != nil {
			t.Fatal(err)
		}
		if l := limitLoads(t, dir); l != 1 {
			t.Fatalf("with %d sources in the set the limit table was loaded %d times, want once at the start", n, l)
		}
		if err := Check(ctx, p); err != nil {
			t.Errorf("Check after the loads with %d sources: %v", n, err)
		}
	}
	// Control on the same listing: a size that differs is drift, and is replaced.
	sources(2)
	if err := os.WriteFile(filepath.Join(dir, "limit"), []byte(strings.Replace(limitGolden, "size 4096;", "size 8;", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, p); !errors.Is(err, ErrDrift) {
		t.Errorf("control: Check with another size in the loaded table: %v, want ErrDrift", err)
	}
	if err := Load(ctx, p); err != nil || limitLoads(t, dir) != 2 {
		t.Errorf("control: Load %v, %d loads of the limit table, want the changed table replaced", err, limitLoads(t, dir))
	}
	// The form itself, on the lines as nft prints them.
	for in, want := range map[string]string{
		"\t\tsize 16\t# count 2\n\t\tflags dynamic\n": "\t\tsize 16\n\t\tflags dynamic\n",
		"\t\tsize 65536\t# count 1\n":                 "\t\tsize 65536\n",
		"\t\tsize 65536 # count 4096\n":               "\t\tsize 65536\n",
		"\t\tsize 16\n":                               "\t\tsize 16\n",
		// Not the number of elements: left as it is.
		"\t\tdrop comment \"# count 5\"\n":  "\t\tdrop comment \"# count 5\"\n",
		"\t\tsize 16\t# count 2 elements\n": "\t\tsize 16\t# count 2 elements\n",
		"\t\tsize 16\t# counter 2\n":        "\t\tsize 16\t# counter 2\n",
		"\t\tsize 16# count 2\n":            "\t\tsize 16# count 2\n",
		"\t\tct count over 64 # count x\n":  "\t\tct count over 64 # count x\n",
	} {
		if got := string(withoutElementCount([]byte(in))); got != want {
			t.Errorf("withoutElementCount(%q) = %q, want %q", in, got, want)
		}
	}
}
