package nft

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// edgeRows are the functions bridge's rows of a default node, in the order
// of their chains.
var edgeRows = []string{
	`iifname "spx0" ip saddr $RUNTIME_ADDRS ct state established,related accept comment "F14"`,
	`iifname "spx0" ip saddr $RUNTIME_ADDRS ct state new ip daddr != $NOT_PUBLIC4 accept comment "F15"`,
	`oifname "spx0" ip daddr $RUNTIME_ADDRS ct state established,related accept comment "F16"`,
	`meta ibrname "spx0" ether type arp accept comment "B18"`,
	`meta ibrname "spx0" ether type ip ct state established,related accept comment "B19"`,
	`meta ibrname "spx0" ether type ip ip saddr $GATEWAY_EDGE_IP ip daddr $RUNTIME_ADDRS tcp dport 9000 ct state new accept comment "B27"`,
	`meta ibrname "spx0" ether type ip ip saddr $RUNTIME_ADDRS ip daddr $GATEWAY_EDGE_IP tcp dport 443 ct state new accept comment "B28"`,
	`meta ibrname "spx0" ether type ip ip saddr $RUNTIME_ADDRS ip daddr $POOLER_EDGE_IP tcp dport { 5432, 6543 } ct state new accept comment "B29"`,
	`meta ibrname "spx0" drop comment "B30"`,
}

// The functions bridge's rows, their text and their places: a runtime's way
// out after the outbound network's rows and before the drop of everything
// routed out of a bridge (F2), its replies before the drop of everything
// routed into one (F4), the bridge's closed list and its own drop after the
// outbound bridge's and before the final drop; every accept that a member
// opens names a runtime's address as its source (the gateway's B27 names the
// gateway's), so no other member of the bridge gets anything.
func TestRuleset_EdgeRows(t *testing.T) {
	c := defaultConfig(t)
	got := render(t, c)
	var spx []string
	for _, r := range rules(t, got) {
		if strings.Contains(r.text, `"spx0"`) {
			spx = append(spx, r.text)
		}
	}
	if !slices.Equal(spx, edgeRows) {
		t.Errorf("the functions bridge's rows:\n%s\nwant:\n%s", strings.Join(spx, "\n"), strings.Join(edgeRows, "\n"))
	}
	order := strings.Fields(labelOrder(t, got))
	at := func(l string) int { return slices.Index(order, l) }
	for _, seq := range [][]string{
		{"F8", "F14", "F15", "F2"}, // after the outbound network's rows, before the drop out of a bridge
		{"F9", "F16", "F4"},        // replies before the drop into a bridge
		{"B17", "B18", "B19", "B27", "B28", "B29", "B30", "B9"},
	} {
		for i := 1; i < len(seq); i++ {
			if at(seq[i-1]) < 0 || at(seq[i-1])+1 != at(seq[i]) {
				t.Errorf("%s does not come right after %s: %v", seq[i], seq[i-1], order)
			}
		}
	}
	for _, d := range []string{"define RUNTIME_ADDRS = 10.212.16.16-10.212.20.15", "define GATEWAY_EDGE_IP = 10.212.16.2",
		"define POOLER_EDGE_IP = 10.212.16.3"} {
		if strings.Count(got, "\n"+d+"\n") != 1 {
			t.Errorf("%q is not defined once", d)
		}
	}
	// The edge subnet is not public to a cluster or a runtime: on another
	// edge subnet outside the private blocks it is in the set.
	o := defaultConfig(t)
	o.EdgeSubnet = "198.51.100.0/24"
	if !slices.Contains(notPublic(o), netip.MustParsePrefix("198.51.100.0/24")) {
		t.Error("the edge subnet is not in the not-public set")
	}
	// The limit table counts a runtime's flows in a set of its own.
	lim := string(RenderLimit(c))
	for _, l := range []string{
		`set edge_src4 { type ipv4_addr; flags dynamic; size 4096; }`,
		`iifname "spx0" ct state new add @edge_src4 { ip saddr ct count over 4096 } drop comment "L5"`,
		`iifname "spx0" ct state new ip saddr != @edge_src4 drop comment "L6"`,
	} {
		if strings.Count(lim, "\t"+l+"\n") != 1 {
			t.Errorf("the limit table lacks %q", l)
		}
	}
	nftCheck(t, []byte(got))
}

// Without the runtimes' range every row that names it goes with its define;
// without the gateway's or the pooler's edge address its rows go. The
// bridge's ARP, reply and drop rows stay: the drop keeps every member apart.
func TestRuleset_EdgeRowsOfAZeroMember(t *testing.T) {
	c := defaultConfig(t)
	gw, gwi := netip.MustParseAddr(c.GatewayIP), netip.MustParseAddr(c.GatewayIngressIP)
	for _, tc := range []struct {
		what  string
		edit  func(*edge)
		gone  []string
		names []string
	}{
		{"no runtimes' range", func(e *edge) { e.runtimes = "" }, []string{"F14", "F15", "F16", "B27", "B28", "B29"}, []string{"RUNTIME_ADDRS"}},
		{"no gateway's edge address", func(e *edge) { e.gateway = netip.Addr{} }, []string{"B27", "B28"}, []string{"GATEWAY_EDGE_IP"}},
		{"no pooler's edge address", func(e *edge) { e.pooler = netip.Addr{} }, []string{"B29"}, []string{"POOLER_EDGE_IP"}},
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
		nftCheck(t, b)
	}
	// A functions network that cannot hold every slice's runtime has no range.
	o := nodecfg.Default("sp.test")
	o.EdgeSubnet = "10.212.16.0/24"
	if e := edgeAddrs(o); e.runtimes != "" || !e.gateway.IsValid() {
		t.Errorf("a /24 for 1024 runtimes: %+v", e)
	}
}
