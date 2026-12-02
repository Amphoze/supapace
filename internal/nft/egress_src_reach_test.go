//go:build reach

package nft

import "testing"

// A cluster with outbound network is a member of two networks, so it has a
// second address of its own — the one on its project network — and needs no
// capability to send from it: its default route leaves through the outbound
// bridge whatever the source. A new flow from an address that is not of the
// outbound network must not be routed out: it would leave the node with a
// source that is not the cluster's outbound one, and the count of a cluster's
// flows is kept per source address.
func TestEgress_OnlyFromAnAddressOfTheOutboundNetwork(t *testing.T) {
	node(t)
	nb := egress(t)
	m := member(t, "spnft-eg1", "spnft-egress", egress1IP)
	// The member's other address, as its project network would give it one.
	const other = "10.215.249.9"
	must(t, inNS(m, "ip", "addr", "add", other+"/32", "dev", "eth0")...)
	// The neighbour knows a way back to that address, so that nothing of its own
	// (a reverse-path filter) drops what arrives from it.
	must(t, inNS(nb, "ip", "route", "add", other+"/32", "via", "10.215.250.1")...)
	target := publicIP + ":7300"
	listen(t, nb, target)
	// Control: the same connect from the member's address on the outbound network.
	if v := dialFrom(t, m, target, egress1IP); v != "connected" {
		t.Fatalf("control: member -> the public address from its outbound address: %s", v)
	}
	if v := dialFrom(t, m, target, other); v != "timeout" {
		t.Errorf("a new flow from %s, an address outside the outbound network %s, was routed out of the outbound bridge (%s)", other, egressSubnet, v)
	}
}
