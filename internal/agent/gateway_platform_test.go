package agent

import (
	"context"
	"slices"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

// The gateway is always told its platform address, and Studio's address — the
// one source it serves there — only on a node with a studio domain: without
// it the platform address serves nothing.
func TestGatewayCommand_PlatformAndStudioAddresses(t *testing.T) {
	flag := func(cmd []string, name string) (string, int) {
		n, v := 0, ""
		for i, a := range cmd {
			if a == name {
				n++
				if i+1 < len(cmd) {
					v = cmd[i+1]
				}
			}
		}
		return v, n
	}
	for _, domain := range []string{"", "studio.test"} {
		x := newDashFix(t, domain)
		gatewayReady(t, x.a)
		_, cmd, _, err := x.a.gatewayConfig(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if v, n := flag(cmd, "-platform"); n != 1 || v != x.a.cfg.GatewayIP {
			t.Errorf("studio domain %q: -platform %q, %d times; want %s once", domain, v, n, x.a.cfg.GatewayIP)
		}
		v, n := flag(cmd, "-studio")
		switch {
		case domain == "" && (n != 0 || slices.Contains(cmd, dashcfg.Static(x.a.cfg).Studio.String())):
			t.Errorf("no studio domain: the command names a Studio address: %v", cmd)
		case domain != "" && (n != 1 || v != dashcfg.Static(x.a.cfg).Studio.String() || v == x.a.cfg.GatewayIP):
			t.Errorf("studio domain %q: -studio %q, %d times; want %s once", domain, v, n, dashcfg.Static(x.a.cfg).Studio)
		}
	}
}
