// Package nft renders, loads and checks the node's nftables tables — the network
// boundary between tenants, the host and the platform bridge — keeps the
// bridge-netfilter switches off, and carries the systemd units that load the
// tables before Docker starts.
//
// The ruleset is two tables, "inet supapace" and "bridge supapace", rendered
// from the node configuration and the off-site endpoint's addresses, and a
// third, "inet supapace_limit", in a file of its own: it holds the counts of
// connections per source, so a reload of the first two never replaces it.
// Every rule carries a comment with its label (I1–I2, F1–F22, B1–B4, B6,
// B8–B34, L1–L8), unique within its chain, so a rule can be found
// by comment.
//
// The bridge chain drops every frame no rule accepts, on every bridge in the
// network namespace: also on bridges this ruleset does not name, such as other
// software's bridges or Docker's default bridge. Members of such bridges cannot
// reach each other while these tables are loaded.
package nft

import (
	"bytes"
	_ "embed"
	"fmt"
	"net/netip"
	"slices"
	"text/template"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

//go:embed ruleset.tmpl
var rulesetText string

var rulesetTmpl = template.Must(template.New("ruleset").Option("missingkey=error").Parse(rulesetText))

// Render returns the ruleset file for c with an empty off-site set.
func Render(c nodecfg.Config) ([]byte, error) { return RenderWith(c, nil) }

// RenderWith returns the ruleset file for c whose set offsite4 holds the given
// IPv4 address and port pairs, sorted and without duplicates, so the same set
// always renders the same bytes. Its inputs are the gateway's two fixed
// addresses, the node's static addresses of dashcfg.Static and
// poolcfg.Static, the node's networks and the operator's endpoint; it names
// no project index and no address that depends on a project. It never fails
// on a pooler setting: what poolcfg.For refuses is rendered nowhere.
func RenderWith(c nodecfg.Config, offsite []netip.AddrPort) ([]byte, error) {
	gw, err := netip.ParseAddr(c.GatewayIP)
	if err != nil || !gw.Is4() {
		return nil, fmt.Errorf("nft: gateway_ip %q is not an IPv4 address", c.GatewayIP)
	}
	gwi, err := netip.ParseAddr(c.GatewayIngressIP)
	if err != nil || !gwi.Is4() {
		return nil, fmt.Errorf("nft: gateway_ingress_ip %q is not an IPv4 address", c.GatewayIngressIP)
	}
	egress, err := nodeNetworks(c)
	if err != nil {
		return nil, err
	}
	return renderAddrs(gw, gwi, dashcfg.Static(c), poolcfg.Static(c), svccfg.Static(c), edgeAddrs(c), egress, notPublic(c), offsite)
}

// nodeNetworks returns the outbound network, or an error naming a network of
// the node that is no IPv4 network: the set of what is not public would lack
// it, and a cluster could open connections into it. The node file's
// validation refuses such a node before any rendering.
func nodeNetworks(c nodecfg.Config) (egress netip.Prefix, err error) {
	for _, n := range []struct{ name, s string }{{"project_block", c.ProjectBlock}, {"platform_subnet", c.PlatformSubnet},
		{"ingress_subnet", c.IngressSubnet}, {"docker_pool", c.DockerPool}, {"backup_subnet", c.BackupSubnet}, {"edge_subnet", c.Edge()}, {"auth_subnet", c.Auth()}, {"egress_subnet", c.Egress()}} {
		p, err := netip.ParsePrefix(n.s)
		if err != nil || !p.Addr().Is4() {
			return netip.Prefix{}, fmt.Errorf("nft: %s %q is not an IPv4 network", n.name, n.s)
		}
		egress = p.Masked()
	}
	return egress, nil
}

// renderAddrs renders the ruleset with the platform bridge's closed list from a
// and pa. A zero member of either is rendered nowhere: its define and every
// rule naming it are left out, and a set keeps only its valid members.
func renderAddrs(gw, gwi netip.Addr, a dashcfg.Addrs, pa poolcfg.Addrs, sa svccfg.Addrs, ea edge, egress netip.Prefix, notPublic []netip.Prefix, offsite []netip.AddrPort) ([]byte, error) {
	set, err := normalize(offsite)
	if err != nil {
		return nil, err
	}
	var pgmeta []netip.Addr
	for _, m := range []netip.Addr{a.PgMeta0, a.PgMeta1} {
		if m.Is4() {
			pgmeta = append(pgmeta, m)
		}
	}
	metaPorts := ports(a.MetaPortLo, a.MetaPortHi)
	var rest string
	switch {
	case !a.RestLo.Is4() || !a.RestHi.Is4():
	case a.RestLo == a.RestHi:
		rest = a.RestLo.String()
	default:
		rest = a.RestLo.String() + "-" + a.RestHi.String()
	}
	var b bytes.Buffer
	if err := rulesetTmpl.Execute(&b, struct {
		GatewayIP, RestAddrs, StudioIP, PgcapIP, MetaPorts               string
		GatewayIngressIP, PoolerIngressIP, PoolerIP, PlatDBIP, PoolPorts string
		StorageIP, RealtimeIP, StoragePorts, RealtimePorts               string
		RuntimeAddrs, GatewayEdgeIP, PoolerEdgeIP                        string
		AuthAddrs, GatewayAuthIP                                         string
		FnDNS, OutboundDNS                                               []netip.Addr
		PgMetaIPs                                                        []netip.Addr
		EgressNet                                                        netip.Prefix
		NotPublic                                                        []netip.Prefix
		Offsite                                                          []netip.AddrPort
	}{gw.String(), rest, addr4(a.Studio), addr4(a.Pgcap), metaPorts,
		gwi.String(), addr4(pa.PoolerIngress), addr4(pa.Pooler), addr4(pa.PlatformDB), ports(pa.PoolPortLo, pa.PoolPortHi),
		addr4(sa.Storage), addr4(sa.Realtime), ports(sa.StPortLo, sa.StPortHi), ports(sa.RtPortLo, sa.RtPortHi),
		ea.runtimes, addr4(ea.gateway), addr4(ea.pooler), ea.auths, addr4(ea.gatewayAuth), ea.dns, ea.outDNS,
		pgmeta, egress, notPublic, set}); err != nil {
		return nil, fmt.Errorf("nft: render: %w", err)
	}
	return b.Bytes(), nil
}

// addr4 is a's text when it is an IPv4 address, empty otherwise.
func addr4(a netip.Addr) string {
	if !a.Is4() {
		return ""
	}
	return a.String()
}

// ports is the port range lo-hi as nft takes it, empty when there is none.
func ports(lo, hi int) string {
	switch {
	case lo == 0:
		return ""
	case lo == hi: // nft refuses a range of one
		return fmt.Sprint(lo)
	}
	return fmt.Sprintf("%d-%d", lo, hi)
}

// specialPurpose4 are the IPv4 blocks that hold no public address: this
// network, the private and the shared address space, loopback, link-local,
// multicast and everything above it.
var specialPurpose4 = nodecfg.NotPublic4

// notPublic is the set a cluster with outbound network never opens a
// connection into: the special-purpose blocks, then each network of the node
// that lies outside them, in address order. No element contains another (nft
// refuses overlapping elements): a node network that contains a
// special-purpose block stands in its place. A network of the node that is no
// IPv4 prefix is left out here; RenderWith refuses such a node first.
func notPublic(c nodecfg.Config) []netip.Prefix {
	var all []netip.Prefix
	for _, s := range specialPurpose4 {
		all = append(all, netip.MustParsePrefix(s))
	}
	var own []netip.Prefix
	for _, s := range []string{c.ProjectBlock, c.PlatformSubnet, c.IngressSubnet, c.DockerPool, c.BackupSubnet, c.Egress(), c.Edge(), c.Auth()} {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
			own = append(own, p.Masked())
		}
	}
	slices.SortFunc(own, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	all = append(all, own...)
	var out []netip.Prefix
	for i, p := range all {
		// Two prefixes either nest or are disjoint: p goes when another one
		// contains it, or equals it and comes first.
		if !slices.ContainsFunc(all[:i], func(q netip.Prefix) bool { return q.Bits() <= p.Bits() && q.Contains(p.Addr()) }) &&
			!slices.ContainsFunc(all[i+1:], func(q netip.Prefix) bool { return q.Bits() < p.Bits() && q.Contains(p.Addr()) }) {
			out = append(out, p)
		}
	}
	return out
}

// limitText is the limit table's file; its %s is the pooler's rules, or
// nothing, its three %d the outbound flows' count, the runtimes' and the
// Auth servers'.
const limitText = `# supapace limit table: concurrent connections per source address to the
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
%s		iifname "spe0" ct state new add @egress_src4 { ip saddr ct count over %d } drop comment "L3"
		iifname "spe0" ct state new ip saddr != @egress_src4 drop comment "L4"
		iifname "spx0" ct state new add @edge_src4 { ip saddr ct count over %d } drop comment "L5"
		iifname "spx0" ct state new ip saddr != @edge_src4 drop comment "L6"
		iifname "spa0" ct state new add @auth_src4 { ip saddr ct count over %d } drop comment "L7"
		iifname "spa0" ct state new ip saddr != @auth_src4 drop comment "L8"
	}
}
`

// limitPooler is the pooler's pair of rules: its %s is the pooler's ingress
// address (twice), its %d the connections one source may hold.
const limitPooler = `		oifname "spi0" ip daddr %[1]s tcp dport { 5432, 6543 } ct state new add @pool_src4 { ip saddr ct count over %[2]d } reject with tcp reset comment "L1"
		oifname "spi0" ip daddr %[1]s tcp dport { 5432, 6543 } ct state new ip saddr != @pool_src4 drop comment "L2"
`

// RenderLimit returns the limit table's file for c. Like RenderWith it never
// fails on a pooler setting: without a pooler ingress address the pooler's
// two rules are left out, and both sets and the outbound rules stay.
func RenderLimit(c nodecfg.Config) []byte {
	var pooler string
	if a := poolcfg.Static(c).PoolerIngress; a.Is4() {
		pooler = fmt.Sprintf(limitPooler, a, poolcfg.SourceConnMax)
	}
	return fmt.Appendf(nil, limitText, pooler, poolcfg.EgressFlowMax, poolcfg.EgressFlowMax, poolcfg.EgressFlowMax)
}

// edge is the functions network's members as the ruleset names them: the
// runtimes' address range, the gateway's and the pooler's fixed addresses;
// a member svccfg.Static cannot state is zero and rendered nowhere.
type edge struct {
	runtimes        string
	gateway, pooler netip.Addr
	// The Auth network's: the servers' address range and the gateway's address.
	auths       string
	gatewayAuth netip.Addr
	dns         []netip.Addr // the functions resolvers: a runtime's and an Auth server's lookups go there
	outDNS      []netip.Addr // the outbound resolvers: an outbound cluster's lookups go there
}

func edgeAddrs(c nodecfg.Config) edge {
	ad := svccfg.Static(c)
	e := edge{gateway: ad.GatewayEdge, pooler: ad.PoolerEdge, gatewayAuth: ad.GatewayAuth}
	if lo, hi := svccfg.AuthAddr(c, 0), svccfg.AuthAddr(c, c.Slices()-1); lo.Is4() && hi.Is4() {
		e.auths = lo.String()
		if hi != lo {
			e.auths += "-" + hi.String()
		}
	}
	np := notPublic(c)
	e.dns, e.outDNS = publicResolvers(np, c.FnDNS()), publicResolvers(np, c.OutboundDNS)
	if lo, hi := svccfg.RuntimeAddr(c, 0), svccfg.RuntimeAddr(c, c.Slices()-1); lo.Is4() && hi.Is4() {
		e.runtimes = lo.String()
		if hi != lo {
			e.runtimes += "-" + hi.String()
		}
	}
	return e
}

// publicResolvers are the addresses of list that are IPv4 and outside np: a
// resolver enters the tables only as a public address, so the rows that
// admit lookups name nothing that is not public, whatever the node file says
// (its validation refuses such a file first). With none left a row and its
// define are left out.
func publicResolvers(np []netip.Prefix, list []string) []netip.Addr {
	var out []netip.Addr
	for _, s := range list {
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() && !slices.ContainsFunc(np, func(p netip.Prefix) bool { return p.Contains(a) }) {
			out = append(out, a)
		}
	}
	return out
}
