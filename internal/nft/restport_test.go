package nft

import (
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

// Who can open a project's REST port. The REST service gives a request
// without a token its db-anon-role, which is a project's default role when it
// names one — so that nothing but the gateway opens the port is what keeps a
// token-less request from ever reaching it. On the rendered ruleset:
//
//   - on the platform bridge the only rules that admit a new connection to
//     port 3000 take the gateway's address as their source (B11 to the REST
//     services, B12 to Studio), and every other new connection there is
//     dropped (B8);
//   - on a project bridge the one new connection admitted is to the
//     cluster's port (B3): the cluster cannot open the REST service's;
//   - a function runtime's new flows go to public addresses alone (F15), and
//     the platform network and the project block are not public; on its own
//     bridge it reaches the gateway's listener and the pooler (B28, B29) and
//     nothing else (B30). A function reaches the REST service through the
//     gateway, with a key, or not at all.
//
// The node tests of these lists (TestClosedList_Flows, the functions
// bridge's) show the same with packets.
func TestRender_OnlyTheGatewayOpensTheRESTPort(t *testing.T) {
	c := defaultConfig(t)
	text := render(t, c)
	rs := rules(t, text)
	by := map[string]rule{}
	for _, r := range rs {
		by[r.label] = r
	}
	accepts := func(r rule) bool { return regexp.MustCompile(`\baccept\b`).MatchString(r.text) }
	var to3000 []string
	for _, r := range rs {
		if strings.Contains(r.text, "dport 3000") && accepts(r) {
			to3000 = append(to3000, r.label)
			if !strings.Contains(r.text, `meta ibrname "spl0"`) || !strings.Contains(r.text, "ip saddr $GATEWAY_IP ") || !strings.Contains(r.text, "ct state new") {
				t.Errorf("%s admits port 3000 from more than the gateway on the platform bridge: %s", r.label, r.text)
			}
		}
	}
	if strings.Join(to3000, " ") != "B11 B12" {
		t.Errorf("rules that admit a new connection to port 3000: %v, want B11 and B12", to3000)
	}
	// Every accept of a new connection on the platform bridge names its
	// source and its port: none is a range of ports or any source.
	for _, r := range rs {
		if r.table == "bridge supapace" && strings.Contains(r.text, `ibrname "spl0"`) && strings.Contains(r.text, "ct state new") && accepts(r) {
			if !strings.Contains(r.text, "ip saddr $") || !strings.Contains(r.text, "tcp dport ") {
				t.Errorf("%s admits new connections on the platform bridge without a source and a port: %s", r.label, r.text)
			}
		}
	}
	if b8 := by["B8"].text; !strings.Contains(b8, `ibrname "spl0"`) || !strings.Contains(b8, "ct state != { established, related } drop") {
		t.Errorf("B8: %s", b8)
	}
	// Project bridges: new connections to the cluster's port alone.
	for _, r := range rs {
		if strings.Contains(r.text, `ibrname "spp*"`) && strings.Contains(r.text, "ct state new") && accepts(r) &&
			(r.label != "B3" || !strings.Contains(r.text, "tcp dport 5432")) {
			t.Errorf("a project bridge admits a new connection that is not to the cluster: %s", r.text)
		}
	}
	// Function runtimes: routed out to public addresses alone, and none of
	// the node's own networks is public.
	f15 := by["F15"].text
	if !strings.Contains(f15, `iifname "spx0"`) || !strings.Contains(f15, "ip daddr != $NOT_PUBLIC4") {
		t.Fatalf("F15: %s", f15)
	}
	for _, r := range rs {
		if strings.Contains(r.text, `"spx0"`) && strings.Contains(r.text, "ct state new") && accepts(r) && r.table == "inet supapace" &&
			!strings.Contains(r.text, "$NOT_PUBLIC4") && !strings.Contains(r.text, "udp dport 53") {
			t.Errorf("a runtime's new flow is routed somewhere not public: %s", r.text)
		}
	}
	rest, platform := c.PlatformAddr(0), netip.MustParsePrefix(c.ProjectBlock)
	covered := func(a netip.Addr) bool {
		for _, p := range notPublic(c) {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if !covered(rest) || !covered(platform.Addr().Next()) || !covered(netip.MustParseAddr(c.GatewayIP)) {
		t.Errorf("a REST service's platform address %s, the project block %s or the gateway is public to a runtime", rest, platform)
	}
	// On the functions bridge itself: the gateway's listener and the pooler, then the drop.
	for _, r := range rs {
		if strings.Contains(r.text, `ibrname "spx0"`) && strings.Contains(r.text, "ct state new") && accepts(r) &&
			r.label != "B27" && r.label != "B28" && r.label != "B29" {
			t.Errorf("the functions bridge admits a new connection outside its list: %s", r.text)
		}
	}
	if b28 := by["B28"].text; !strings.Contains(b28, "ip daddr $GATEWAY_EDGE_IP tcp dport 443") {
		t.Errorf("B28: %s", b28)
	}
	if !strings.HasSuffix(by["B30"].text, `drop comment "B30"`) {
		t.Errorf("B30: %s", by["B30"].text)
	}
}
