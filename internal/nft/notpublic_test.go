package nft

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// Every network of the node is in the set a cluster with outbound network
// never opens a connection into — each of the six, also where none of them
// lies in a special-purpose block — and as its network address.
func TestRender_NotPublicHoldsEachOfTheNodesNetworks(t *testing.T) {
	c := nodecfg.Default("sp.test")
	c.ProjectBlock, c.PlatformSubnet, c.IngressSubnet = "203.0.113.0/26", "203.0.113.64/26", "203.0.113.128/26"
	c.DockerPool, c.BackupSubnet, c.EgressSubnet = "203.0.113.192/26", "192.0.2.0/25", "192.0.2.128/25"
	c.EdgeSubnet = "198.51.100.0/24"
	set := notPublic(c)
	for name, s := range map[string]string{"project_block": c.ProjectBlock, "platform_subnet": c.PlatformSubnet, "ingress_subnet": c.IngressSubnet,
		"docker_pool": c.DockerPool, "backup_subnet": c.BackupSubnet, "egress_subnet": c.EgressSubnet, "edge_subnet": c.EdgeSubnet} {
		if !slices.Contains(set, netip.MustParsePrefix(s)) {
			t.Errorf("%s %s is not in the set %v", name, s, set)
		}
	}
	if len(set) != len(specialPurpose4)+7 {
		t.Errorf("%d elements, want the %d fixed blocks and the seven networks: %v", len(set), len(specialPurpose4), set)
	}
	// A network written with host bits is the network all the same.
	c.IngressSubnet = "203.0.113.130/26"
	if set := notPublic(c); !slices.Contains(set, netip.MustParsePrefix("203.0.113.128/26")) || slices.Contains(set, netip.MustParsePrefix("203.0.113.130/26")) {
		t.Errorf("a network with host bits: %v", set)
	}
}
