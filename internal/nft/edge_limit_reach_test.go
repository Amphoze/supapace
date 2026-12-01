//go:build reach

package nft

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// The functions bridge's first two runtime addresses on a default node.
const (
	edgeSubnet = "10.212.16.0/21"
	runtime1IP = "10.212.16.16"
	runtime2IP = "10.212.16.17"
)

// A runtime's new flows out of the functions bridge are counted per source
// in the limit table's own set: past the count a runtime opens no further
// flow while another runtime does; with the count's rule deleted the first
// one's further flow passes (control). Needs the limit table's modules.
func TestLimit_RuntimeFlowsCountedPerRuntime(t *testing.T) {
	p := fullNode(t)
	c := nodecfg.Default("sp.test")
	if c.Edge() != edgeSubnet || svccfg.RuntimeAddr(c, 0).String() != runtime1IP || svccfg.EdgeBridge != "spx0" {
		t.Fatalf("the functions network is %s on %s, its first runtime at %s", c.Edge(), svccfg.EdgeBridge, svccfg.RuntimeAddr(c, 0))
	}
	must(t, "env", helperEnv+"=1", self(t), "ctflush")
	openNetwork(t, "spnft-edge", svccfg.EdgeBridge, edgeSubnet)
	nb := neighbour(t)
	nbAddr(t, nb, publicIP)
	m1 := member(t, "spnft-fn1", "spnft-edge", runtime1IP)
	m2 := member(t, "spnft-fn2", "spnft-edge", runtime2IP)
	first, further, control := receiver(t, nb, publicIP+":7310"), receiver(t, nb, publicIP+":7311"), receiver(t, nb, publicIP+":7312")
	tsend(t, m1, publicIP+":7310", "-", 1)
	if !first(2 * time.Second) {
		t.Fatal("runtime -> the public address over UDP: nothing arrived")
	}
	fill := poolcfg.EgressFlowMax + 64
	argv := append([]string{"env", helperEnv + "=1"}, asTenant(m1, self(t), "sendports", "udp", publicIP, "20000", strconv.Itoa(fill))...)
	if o, e, code, err := exe(nil, argv...); err != nil || code != 0 || strings.TrimSpace(o) != fmt.Sprintf("sent %d", fill) {
		t.Fatalf("opening %d flows: %q %q exit %d %v", fill, o, e, code, err)
	}
	if n := elements(t, "edge_src4"); n < 1 {
		t.Errorf("the runtimes' set holds %d sources", n)
	}
	tsend(t, m1, publicIP+":7311", "-", 3)
	if further(2 * time.Second) {
		t.Error("a runtime at its count of flows opened a further one")
	}
	tsend(t, m2, publicIP+":7311", "-", 3)
	if !further(2 * time.Second) {
		t.Error("another runtime meanwhile: nothing arrived")
	}
	withDeleted(t, p, ruleRefs("L5"), func() {
		tsend(t, m1, publicIP+":7312", "-", 3)
		if !control(2 * time.Second) {
			t.Error("control: with L5 deleted the runtime's further flow did not arrive")
		}
	})
}
