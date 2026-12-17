package svccfg

import (
	"net/netip"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
)

// The Auth server's addresses: on the Auth network base + 16 + slice index
// for every slice and none outside them, the gateway at base + 2 below them;
// on the project network host 6, above every fixed host of that network.
func TestAuthAddrs(t *testing.T) {
	c := nodecfg.Default("sp.test")
	for i, want := range map[int]string{0: "10.212.24.16", 1: "10.212.24.17", 1023: "10.212.28.15"} {
		if got := AuthAddr(c, i); got != netip.MustParseAddr(want) {
			t.Errorf("AuthAddr(%d) = %s, want %s", i, got, want)
		}
	}
	for _, i := range []int{-1, 1024, 1 << 30} {
		if AuthAddr(c, i).IsValid() || AuthProjectAddr(c, i).IsValid() || AuthUpstream(c, i) != "" {
			t.Errorf("index %d has an address", i)
		}
	}
	if got := AuthProjectAddr(c, 0); got != netip.MustParseAddr("10.213.0.6") {
		t.Errorf("AuthProjectAddr(0) = %s", got)
	}
	if got := AuthProjectAddr(c, 1023); got != netip.MustParseAddr("10.213.255.198") {
		t.Errorf("AuthProjectAddr(1023) = %s", got)
	}
	if AuthUpstream(c, 1) != "http://10.212.24.17:9999" || AuthName("abcdefghij0123456789") != "auth-abcdefghij0123456789" {
		t.Errorf("upstream %q, name %q", AuthUpstream(c, 1), AuthName("abcdefghij0123456789"))
	}
	if AuthHost <= dashcfg.ReservedHost || AuthHost == dashcfg.ClusterHost || AuthHost == dashcfg.RestHost || AuthHost == dashcfg.ProxyHost {
		t.Errorf("AuthHost %d is a fixed host of the project network", AuthHost)
	}
	a, _ := For(c)
	if a.GatewayAuth != netip.MustParseAddr("10.212.24.2") || !a.GatewayAuth.Less(AuthAddr(c, 0)) {
		t.Errorf("gateway on the Auth network %s", a.GatewayAuth)
	}
	// A slice prefix of 30 leaves no host 6 on a project network.
	c.SlicePrefix = 30
	if AuthProjectAddr(c, 0).IsValid() {
		t.Error("a /30 slice has a host 6")
	}
	if AuthUID == RealtimeUID || AuthUID == StorageUID || AuthMemMB != 128 || AuthPids != 64 || AuthPort != 9999 || AuthBridge != "spa0" {
		t.Error("the Auth constants moved")
	}
}
