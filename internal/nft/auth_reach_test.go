//go:build reach

package nft

import (
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// The Auth bridge of a default node: the gateway's address and the first two
// servers'.
const (
	authSubnet = "10.212.24.0/21"
	authGWIP   = "10.212.24.2"
	auth1IP    = "10.212.24.16"
	auth2IP    = "10.212.24.17"
)

// authNode is the Auth network as the agent makes it, the gateway and two
// servers on it and the neighbour with the public address.
func authNode(t *testing.T) (nb, gw, s1, s2 int) {
	t.Helper()
	c := nodecfg.Default("sp.test")
	if c.Auth() != authSubnet || svccfg.AuthAddr(c, 0).String() != auth1IP || svccfg.Static(c).GatewayAuth.String() != authGWIP || svccfg.AuthBridge != "spa0" {
		t.Fatalf("the Auth network is %s on %s, its first server at %s", c.Auth(), svccfg.AuthBridge, svccfg.AuthAddr(c, 0))
	}
	openNetwork(t, "spnft-auth", svccfg.AuthBridge, authSubnet)
	nb = neighbour(t)
	nbAddr(t, nb, publicIP)
	return nb, member(t, "spnft-authgw", "spnft-auth", authGWIP), member(t, "spnft-auth1", "spnft-auth", auth1IP), member(t, "spnft-auth2", "spnft-auth", auth2IP)
}

// A server's new flows out: TCP to ports 443, 465 and 587 of a public
// address, and UDP to port 53 of the functions resolvers — nothing else:
// another port of the public address (25 among them), a datagram to it, the
// metadata address and a private address beyond the node are dropped.
// Control: with F20 deleted port 443 does not arrive, and with F21 deleted
// the lookup's datagram does not.
func TestAuth_ServerOutboundPortsAndLookupsOnly(t *testing.T) {
	p := node(t)
	nb, _, s1, _ := authNode(t)
	dns := nodecfg.Default("sp.test").FnDNS()[0]
	nbAddr(t, nb, dns)
	for _, port := range []string{"443", "465", "587"} {
		listen(t, nb, publicIP+":"+port)
		texpect(t, "server -> the public address, TCP port "+port, probe(t, s1, publicIP+":"+port), "connected")
	}
	for _, port := range []string{"25", "80", "8443", "5432"} {
		listen(t, nb, publicIP+":"+port)
		texpect(t, "server -> the public address, TCP port "+port, probe(t, s1, publicIP+":"+port), "timeout")
	}
	nbAddr(t, nb, "169.254.169.254")
	listen(t, nb, "169.254.169.254:443")
	texpect(t, "server -> the metadata address, port 443", probe(t, s1, "169.254.169.254:443"), "timeout")
	nbAddr(t, nb, "10.215.254.7")
	listen(t, nb, "10.215.254.7:443")
	texpect(t, "server -> a private address, port 443", probe(t, s1, "10.215.254.7:443"), "timeout")
	lookup := receiver(t, nb, dns+":53")
	other := receiver(t, nb, dns+":54")
	datagram := receiver(t, nb, publicIP+":443")
	tsend(t, s1, dns+":53", "-", 3)
	if !lookup(2 * time.Second) {
		t.Error("server -> a functions resolver, UDP port 53: nothing arrived")
	}
	tsend(t, s1, dns+":54", "-", 3)
	if other(2 * time.Second) {
		t.Error("server -> a functions resolver, UDP port 54: a datagram arrived")
	}
	tsend(t, s1, publicIP+":443", "-", 3)
	if datagram(2 * time.Second) {
		t.Error("server -> the public address over UDP, port 443: a datagram arrived")
	}
	withDeleted(t, p, ruleRefs("F20"), func() {
		texpect(t, "control: with F20 deleted, server -> the public address, port 443", probe(t, s1, publicIP+":443"), "timeout")
	})
	withDeleted(t, p, ruleRefs("F21"), func() {
		tsend(t, s1, dns+":53", "-", 3)
		if lookup(2 * time.Second) {
			t.Error("control: with F21 deleted the lookup's datagram arrived")
		}
	})
}

// On the Auth bridge the gateway opens a server's port and nothing else
// passes: a server opens nothing at the gateway or at another server, and
// the gateway no other port of a server. Control: with B33 deleted the
// gateway does not reach the port, and with the chain's policy at accept
// and the bridge's drop gone every refused path connects.
func TestAuth_BridgeAdmitsTheGatewayToAServersPortOnly(t *testing.T) {
	p := node(t)
	_, gw, s1, s2 := authNode(t)
	listen(t, s1, auth1IP+":9999")
	listen(t, s1, auth1IP+":9998")
	listen(t, s2, auth2IP+":9999")
	listen(t, gw, authGWIP+":443")
	listen(t, gw, authGWIP+":8443")
	texpect(t, "gateway -> server:9999", probe(t, gw, auth1IP+":9999"), "connected")
	refused := []struct {
		what string
		from int
		to   string
	}{
		{"gateway -> server:9998", gw, auth1IP + ":9998"},
		{"server -> another server:9999", s1, auth2IP + ":9999"},
		{"server -> gateway:443", s1, authGWIP + ":443"},
		{"server -> gateway:8443", s1, authGWIP + ":8443"},
	}
	for _, r := range refused {
		texpect(t, r.what, probe(t, r.from, r.to), "timeout")
	}
	withDeleted(t, p, ruleRefs("B33"), func() {
		texpect(t, "control: gateway -> server:9999 with B33 deleted", probe(t, gw, auth1IP+":9999"), "timeout")
	})
	func() {
		defer load(t, p)
		deleteRule(t, ruleRef{"bridge", "forward", "B34"})
		deleteRule(t, ruleRef{"bridge", "forward", "B9"})
		must(t, "nft", "chain", "bridge", "supapace", "forward", "{ policy accept; }")
		for _, r := range refused {
			texpect(t, "control: "+r.what+" with the bridge's drops gone", probe(t, r.from, r.to), "connected")
		}
	}()
}
