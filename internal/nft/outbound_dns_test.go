package nft

import (
	"regexp"
	"strings"
	"testing"
)

// An outbound cluster's lookups: F18, right after F8, admits UDP to port 53
// of the outbound resolvers and nothing else; it names public IPv4 addresses
// only, whatever configuration reaches the renderer (control: the public one
// beside the others is rendered); without any, F18 and its define are left
// out and the rest is as on a default node.
func TestRuleset_OutboundResolvers(t *testing.T) {
	c := defaultConfig(t)
	if got := render(t, c); strings.Contains(got, "OUTBOUND_DNS") || strings.Contains(got, `"F18"`) {
		t.Error("a node without outbound_dns renders the outbound lookups' row")
	}
	c.BackupSubnet = "198.51.100.0/24" // a node network outside the private blocks
	c.OutboundDNS = []string{"169.254.169.254", "10.212.10.1", "198.51.100.7", "2001:db8::53", "1.1.1.1 }\ndefine X = { 9.9.9.9", "192.0.2.53", "203.0.113.53"}
	got := render(t, c)
	if strings.Count(got, "\ndefine OUTBOUND_DNS = { 192.0.2.53, 203.0.113.53 }\n") != 1 || strings.Contains(got, "define X") {
		t.Errorf("the resolvers as rendered: %s", regexp.MustCompile(`(?m)^define OUTBOUND_DNS.*$`).FindString(got))
	}
	want := `iifname "spe0" ip saddr $EGRESS_NET ct state new ip daddr $OUTBOUND_DNS udp dport 53 accept comment "F18"`
	n := 0
	for _, r := range rules(t, got) {
		if r.label == "F18" {
			n++
			if r.text != want || r.table != "inet supapace" || r.chain != "forward" {
				t.Errorf("F18 = %q in %s %s", r.text, r.table, r.chain)
			}
		}
	}
	if n != 1 {
		t.Errorf("F18 rendered %d times", n)
	}
	if !strings.Contains(labelOrder(t, got), " F12 F8 F18 F14 ") {
		t.Errorf("F18 is not right after F8: %s", labelOrder(t, got))
	}
	nftCheck(t, []byte(got))
	c.OutboundDNS = []string{"169.254.169.254", "127.0.0.53"}
	got = render(t, c)
	if strings.Contains(got, "OUTBOUND_DNS") || !strings.Contains(labelOrder(t, got), " F8 F14 ") {
		t.Errorf("no public outbound resolver: %s", labelOrder(t, got))
	}
	nftCheck(t, []byte(got))
}
