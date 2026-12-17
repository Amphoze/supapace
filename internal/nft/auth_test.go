package nft

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// authRows are the Auth bridge's rows of a default node, in the order of
// their chains.
var authRows = []string{
	`iifname "spa0" ip saddr $AUTH_ADDRS ct state established,related accept comment "F19"`,
	`iifname "spa0" ip saddr $AUTH_ADDRS ct state new ip daddr != $NOT_PUBLIC4 tcp dport { 443, 465, 587 } accept comment "F20"`,
	`iifname "spa0" ip saddr $AUTH_ADDRS ct state new ip daddr $FN_DNS udp dport 53 accept comment "F21"`,
	`oifname "spa0" ip daddr $AUTH_ADDRS ct state established,related accept comment "F22"`,
	`meta ibrname "spa0" ether type arp accept comment "B31"`,
	`meta ibrname "spa0" ether type ip ct state established,related accept comment "B32"`,
	`meta ibrname "spa0" ether type ip ip saddr $GATEWAY_AUTH_IP ip daddr $AUTH_ADDRS tcp dport 9999 ct state new accept comment "B33"`,
	`meta ibrname "spa0" drop comment "B34"`,
}

// The Auth bridge's rows, their text and their places: a server's way out
// before the drop of everything routed out of a bridge (F2), its replies
// before the drop of everything routed into one (F4), the bridge's one
// accept and its own drop before the final drop. The names are svccfg's and
// the port is the server's.
func TestRuleset_AuthRows(t *testing.T) {
	c := defaultConfig(t)
	got := render(t, c)
	var spa []string
	for _, r := range rules(t, got) {
		if strings.Contains(r.text, `"spa0"`) {
			spa = append(spa, r.text)
		}
	}
	if !slices.Equal(spa, authRows) {
		t.Errorf("the Auth bridge's rows:\n%s\nwant:\n%s", strings.Join(spa, "\n"), strings.Join(authRows, "\n"))
	}
	if svccfg.AuthBridge != "spa0" || svccfg.AuthPort != 9999 {
		t.Errorf("the rows name spa0 and port 9999; svccfg has %s and %d", svccfg.AuthBridge, svccfg.AuthPort)
	}
	order := strings.Fields(labelOrder(t, got))
	at := func(l string) int { return slices.Index(order, l) }
	for _, seq := range [][]string{{"F17", "F19", "F20", "F21", "F2"}, {"F16", "F22", "F4"}, {"B30", "B31", "B32", "B33", "B34", "B9"}} {
		for i := 1; i < len(seq); i++ {
			if at(seq[i-1]) < 0 || at(seq[i-1])+1 != at(seq[i]) {
				t.Errorf("%s does not come right after %s: %v", seq[i], seq[i-1], order)
			}
		}
	}
	ad := svccfg.Static(c)
	for _, d := range []string{"define AUTH_ADDRS = " + svccfg.AuthAddr(c, 0).String() + "-" + svccfg.AuthAddr(c, c.Slices()-1).String(),
		"define GATEWAY_AUTH_IP = " + ad.GatewayAuth.String(), "define FN_DNS = { 1.1.1.1, 9.9.9.9 }"} {
		if strings.Count(got, "\n"+d+"\n") != 1 {
			t.Errorf("%q is not defined once", d)
		}
	}
	// The Auth subnet is public to nobody: on a subnet outside the private
	// blocks it is in the set, and the renderer refuses one that is no IPv4
	// network.
	o := defaultConfig(t)
	o.AuthSubnet = "198.51.100.0/24"
	if !slices.Contains(notPublic(o), netip.MustParsePrefix("198.51.100.0/24")) {
		t.Error("the Auth subnet is not in the not-public set")
	}
	o.AuthSubnet = "2001:db8::/64"
	if _, err := Render(o); err == nil || !strings.Contains(err.Error(), "auth_subnet") {
		t.Errorf("an IPv6 Auth subnet: %v", err)
	}
	// The limit table counts a server's flows in a set of its own.
	lim := string(RenderLimit(c))
	for _, l := range []string{
		`set auth_src4 { type ipv4_addr; flags dynamic; size 4096; }`,
		`iifname "spa0" ct state new add @auth_src4 { ip saddr ct count over 4096 } drop comment "L7"`,
		`iifname "spa0" ct state new ip saddr != @auth_src4 drop comment "L8"`,
	} {
		if strings.Count(lim, "\t"+l+"\n") != 1 {
			t.Errorf("the limit table lacks %q", l)
		}
	}
	nftCheck(t, []byte(got))
	nftCheck(t, []byte(lim))
}

// A node file without auth_subnet (every node made before the Auth network)
// renders the same rows on the default subnet: the daemon's start loads
// them without a new init.
func TestRuleset_AuthRowsOfANodeFileWithoutTheKey(t *testing.T) {
	c := defaultConfig(t)
	if c.AuthSubnet != "" {
		t.Fatalf("the default node file names auth_subnet %q; the case shows nothing", c.AuthSubnet)
	}
	with := c
	with.AuthSubnet = c.Auth()
	if render(t, c) != render(t, with) || !strings.Contains(render(t, c), `comment "B33"`) {
		t.Error("a node file without auth_subnet does not render the default Auth network's rows")
	}
}

// Without the servers' range every row that names it goes with its define,
// and without the gateway's address the bridge's one accept; the bridge's
// ARP, reply and drop rows stay. The resolvers stay defined while either a
// runtime or a server uses them.
func TestRuleset_AuthRowsOfAZeroMember(t *testing.T) {
	c := defaultConfig(t)
	gw, gwi := netip.MustParseAddr(c.GatewayIP), netip.MustParseAddr(c.GatewayIngressIP)
	for _, tc := range []struct {
		what         string
		edit         func(*edge)
		gone         []string
		names, stays []string
	}{
		{"no servers' range", func(e *edge) { e.auths = "" }, []string{"F19", "F20", "F21", "F22", "B33"}, []string{"AUTH_ADDRS"}, []string{"FN_DNS"}},
		{"no gateway's Auth address", func(e *edge) { e.gatewayAuth = netip.Addr{} }, []string{"B33"}, []string{"GATEWAY_AUTH_IP"}, []string{"AUTH_ADDRS", "FN_DNS"}},
		{"no runtimes' range", func(e *edge) { e.runtimes = "" }, []string{"F14", "F15", "F16", "F17", "B27", "B28", "B29"}, []string{"RUNTIME_ADDRS"}, []string{"FN_DNS"}},
		{"neither range", func(e *edge) { e.runtimes, e.auths = "", "" },
			[]string{"F14", "F15", "F16", "F17", "B27", "B28", "B29", "F19", "F20", "F21", "F22", "B33"}, []string{"RUNTIME_ADDRS", "AUTH_ADDRS", "FN_DNS"}, nil},
		{"no resolver", func(e *edge) { e.dns = nil }, []string{"F17", "F21"}, []string{"FN_DNS"}, []string{"AUTH_ADDRS"}},
	} {
		e := edgeAddrs(c)
		tc.edit(&e)
		b, err := renderAddrs(gw, gwi, dashcfg.Static(c), poolcfg.Static(c), svccfg.Static(c), e, netip.MustParsePrefix(c.Egress()), notPublic(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		want := slices.DeleteFunc(strings.Fields(mainOrder), func(l string) bool { return slices.Contains(tc.gone, l) })
		if got := labelOrder(t, string(b)); got != strings.Join(want, " ") {
			t.Errorf("%s: %s", tc.what, got)
		}
		for _, n := range tc.names {
			if strings.Contains(string(b), n) {
				t.Errorf("%s: %s still defined or named", tc.what, n)
			}
		}
		for _, n := range tc.stays {
			if strings.Count(string(b), "\ndefine "+n+" = ") != 1 {
				t.Errorf("%s: %s is not defined once", tc.what, n)
			}
		}
		nftCheck(t, b)
	}
	// An Auth network that cannot hold every slice's server has no range.
	o := nodecfg.Default("sp.test")
	o.AuthSubnet = "10.212.24.0/24"
	if e := edgeAddrs(o); e.auths != "" || !e.gatewayAuth.IsValid() {
		t.Errorf("a /24 for 1024 servers: %+v", e)
	}
}

// What an Auth server can open, read from the rendered rules. Routed out of
// its bridge: TCP to ports 443, 465 and 587 of an address outside the
// not-public set, and UDP port 53 of the resolvers — and the set holds the
// metadata address, the private blocks, loopback, the platform's own
// networks (the gateway's every address, the control plane, the platform
// database, the other projects) and the Auth network itself. On its own
// bridge it opens nothing: the one accept there takes the gateway's address
// as its source. On its project's bridge the one new connection admitted is
// to the cluster's port (B3), and the server's address there is covered by
// B3's mask in every slice; another project's bridge is another bridge.
func TestRender_AnAuthServersWaysOut(t *testing.T) {
	c := defaultConfig(t)
	rs := rules(t, render(t, c))
	accepts := func(r rule) bool { return regexp.MustCompile(`\baccept\b`).MatchString(r.text) }
	opens := func(r rule) bool {
		return accepts(r) && !strings.Contains(r.text, "ct state established,related") && !strings.Contains(r.text, "ether type arp")
	}
	var routed, bridged []string
	for _, r := range rs {
		// Every rule a packet entering from the Auth bridge can meet names the
		// bridge (the rows of no interface, F2 and I2, drop).
		if !strings.Contains(r.text, `"spa0"`) || !opens(r) {
			continue
		}
		switch {
		case r.table == "inet supapace" && strings.Contains(r.text, `iifname "spa0"`):
			routed = append(routed, r.label)
			if !strings.Contains(r.text, "ip saddr $AUTH_ADDRS ") || !strings.Contains(r.text, "ct state new") {
				t.Errorf("%s opens a way out for more than a server's new flow: %s", r.label, r.text)
			}
		case r.table == "bridge supapace":
			bridged = append(bridged, r.label)
			if !strings.Contains(r.text, "ip saddr $GATEWAY_AUTH_IP ip daddr $AUTH_ADDRS tcp dport 9999 ct state new") {
				t.Errorf("%s admits more on the Auth bridge than the gateway to a server's port: %s", r.label, r.text)
			}
		default:
			t.Errorf("a rule of the Auth bridge that opens something else: %s", r.text)
		}
	}
	if strings.Join(routed, " ") != "F20 F21" || strings.Join(bridged, " ") != "B33" {
		t.Errorf("rules that open a new flow from or on the Auth bridge: routed %v, bridged %v", routed, bridged)
	}
	// No accept in the forward chains is without an interface or a bridge of
	// its own before the drops: nothing admits "any bridge".
	for _, r := range rs {
		if r.chain == "forward" && accepts(r) && !regexp.MustCompile(`(iifname|oifname|ibrname) "sp`).MatchString(r.text) {
			t.Errorf("an accept that names no interface: %s", r.text)
		}
	}
	set := notPublic(c)
	covered := func(a netip.Addr) bool {
		return slices.ContainsFunc(set, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	ad := svccfg.Static(c)
	for what, a := range map[string]netip.Addr{
		"the metadata address":                netip.MustParseAddr("169.254.169.254"),
		"loopback":                            netip.MustParseAddr("127.0.0.1"),
		"a private address":                   netip.AddrFrom4([4]byte{192, 168, 1, 1}),
		"a shared-space address":              netip.MustParseAddr("100.64.0.1"),
		"the gateway on the platform network": netip.MustParseAddr(c.GatewayIP),
		"the gateway on the ingress network":  netip.MustParseAddr(c.GatewayIngressIP),
		"the gateway on the functions bridge": ad.GatewayEdge,
		"the gateway on the Auth bridge":      ad.GatewayAuth,
		"the platform database":               poolcfg.Static(c).PlatformDB,
		"another project's cluster":           c.ClusterAddr(1),
		"another project's Auth server":       svccfg.AuthAddr(c, 1),
		"a function runtime":                  svccfg.RuntimeAddr(c, 0),
	} {
		if !a.IsValid() || !covered(a) {
			t.Errorf("%s (%v) is public to an Auth server", what, a)
		}
	}
	// The server's own cluster, on the project's bridge: B3 as it stands.
	var b3 string
	for _, r := range rs {
		if strings.Contains(r.text, `ibrname "spp*"`) && opens(r) {
			if r.label != "B3" {
				t.Errorf("a project bridge admits a new connection that is not B3: %s", r.text)
			}
			b3 = r.text
		}
	}
	if b3 != `meta ibrname "spp*" ether type ip ip daddr & 0.0.0.63 == 0.0.0.2 tcp dport 5432 ct state new accept comment "B3"` {
		t.Fatalf("B3: %s", b3)
	}
	for _, i := range []int{0, 1, 511, c.Slices() - 1} {
		cl, srv, slice := c.ClusterAddr(i).As4(), svccfg.AuthProjectAddr(c, i), c.Slice(i)
		if cl[3]&63 != 2 {
			t.Errorf("slice %d: the cluster's address %v does not match B3's mask", i, c.ClusterAddr(i))
		}
		// The server is a member of the cluster's bridge at another address:
		// B3 names no source, so it admits the server, to the cluster alone.
		if !srv.IsValid() || !slice.Contains(srv) || srv == c.ClusterAddr(i) || srv.As4()[3]&63 == 2 {
			t.Errorf("slice %d: the Auth server's project address %v is not a member address of %v beside the cluster", i, srv, slice)
		}
	}
}
