//go:build reach

package reach

import (
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// TestReach71_ServiceBridgeRows: the platform bridge's closed list for the
// shared services, with stand-ins at their static addresses (the services'
// own containers are their bundles'). (b) a class's proxy ports take new
// connections from that class's service address alone; (c) from a project
// network neither service's ports answer; the rows' flows — the gateway to
// each service, each service to the platform database — pass. A stand-in
// at the proxy's port where no slice is placed answers "refused": the frame
// reached the proxy; "timeout" is the bridge's drop.
func TestReach71_ServiceBridgeRows(t *testing.T) {
	if os.Getenv("SUPAPACE_SVC") != "1" {
		t.Skip("needs a node started with SVC=1 (and DASH=1: the wire proxy)")
	}
	A, _ := fixtureAB(t)
	c := nodeConf(t)
	sa, pa, ad := svccfg.Static(c), poolcfg.Static(c), dashcfg.Static(c)
	if containerPid(t, dashcfg.PgcapName); !ad.Pgcap.IsValid() {
		t.Fatal("no wire proxy address")
	}
	freeServiceAddresses(t)
	driftHold(t) // before the stand-ins exist, released after they are gone
	rt := member(t, "sp-test-plumbing-rt", "platform", "--ip", sa.Realtime.String())
	st := member(t, "sp-test-plumbing-st", "platform", "--ip", sa.Storage.String())
	pdb := member(t, "sp-test-plumbing-pdb", "platform", "--ip", pa.PlatformDB.String())
	proj := member(t, "sp-test-plumbing-proj", "proj-"+A.Ref)
	at := func(a netip.Addr, port int) string { return netip.AddrPortFrom(a, uint16(port)).String() }
	for _, p := range []int{4000, 4369, 5369} {
		listen(t, rt, "tcp", at(sa.Realtime, p))
	}
	for _, p := range []int{5000, 5001} {
		listen(t, st, "tcp", at(sa.Storage, p))
	}
	listen(t, pdb, "tcp", at(pa.PlatformDB, 5432))

	// A slice with no allowance of a class has no listening socket: the
	// kernel refuses. Slice 1023 is never placed by the fixtures.
	rtPort, stPort := at(ad.Pgcap, sa.RtPortLo+1023), at(ad.Pgcap, sa.StPortLo+1023)
	t.Run("b_proxy_ports_by_peer", func(t *testing.T) {
		wantVerdict(t, "control: Realtime's address → a realtime port", rt, "refused", "tcp", rtPort)
		wantVerdict(t, "control: Storage's address → a storage port", st, "refused", "tcp", stPort)
		wantVerdict(t, "Realtime's address → a storage port", rt, "timeout", "tcp", stPort)
		wantVerdict(t, "Storage's address → a realtime port", st, "timeout", "tcp", rtPort)
		wantVerdict(t, "the gateway → a storage port", gatewayName, "timeout", "tcp", stPort)
		wantNoReach(t, "a project's member → a realtime port", proj, rtPort)
	})
	t.Run("c_nothing_from_a_project_network", func(t *testing.T) {
		for _, d := range []string{at(sa.Realtime, 4000), at(sa.Realtime, 4369), at(sa.Realtime, 5369), at(sa.Storage, 5000), at(sa.Storage, 5001)} {
			wantNoReach(t, "a project's member → "+d, proj, d)
		}
		wantVerdict(t, "control: the gateway → Realtime :4000", gatewayName, "connected", "tcp", at(sa.Realtime, 4000))
		wantVerdict(t, "control: the gateway → Storage :5000", gatewayName, "connected", "tcp", at(sa.Storage, 5000))
		for _, d := range []string{at(sa.Realtime, 4369), at(sa.Realtime, 5369), at(sa.Storage, 5001)} {
			wantVerdict(t, "the gateway → "+d+" (not in the list)", gatewayName, "timeout", "tcp", d)
		}
	})
	t.Run("registries_by_address", func(t *testing.T) {
		db := at(pa.PlatformDB, 5432)
		wantVerdict(t, "control: Realtime's address → the platform database", rt, "connected", "tcp", db)
		wantVerdict(t, "control: Storage's address → the platform database", st, "connected", "tcp", db)
		wantVerdict(t, "the gateway → the platform database", gatewayName, "timeout", "tcp", db)
		wantNoReach(t, "a project's member → the platform database", proj, db)
		withRuleDeleted(t, "bridge supapace", "forward", "B23", func() {
			wantVerdict(t, "Realtime's address → the platform database with B23 deleted", rt, "timeout", "tcp", db)
		})
	})
	t.Run("neither_service_reaches_the_host_or_outside", func(t *testing.T) {
		host := bound(t, listen(t, "", "tcp", netip.AddrPortFrom(nodeAddr(t), 0).String())).String()
		nb := neighbour(t)
		out := bound(t, listen(t, neighbourName, "tcp", netip.AddrPortFrom(nb, 0).String())).String()
		wantVerdict(t, "control: the node → its own address", "", "connected", "tcp", host)
		wantVerdict(t, "control: the node → the routed neighbour", "", "connected", "tcp", out)
		for _, m := range []string{rt, st} {
			wantNoReach(t, m+" → the host", m, host)
			wantNoReach(t, m+" → outside (the routed neighbour)", m, out)
		}
	})
	t.Logf("ports: realtime %s, storage %s (slice %s)", rtPort, stPort, strconv.Itoa(1023))
}

// wantNoReach: a TCP probe from container to dst neither connects nor is
// refused by a listener: dropped (timeout) or without a route at all
// (unreachable: the member's networks are internal).
func wantNoReach(t testing.TB, what, container, dst string) {
	t.Helper()
	got := probeVerdict(t, container, "tcp", dst)
	if got != "timeout" && !strings.HasPrefix(got, "unreachable") {
		t.Errorf("%s: tcp %s from %q: got %q, want timeout or unreachable", what, dst, container, got)
	}
}

// freeServiceAddresses makes the services' and the platform database's
// addresses free for the stand-ins after an earlier test used a service: it
// waits (at most 3 minutes) until the service round has removed the shared
// containers nobody uses, then removes sp-platform-db, which is derived
// state the round makes again at the next service's use (its data stay). A
// shared container still in use fails the test rather than being taken away.
func freeServiceAddresses(t *testing.T) {
	t.Helper()
	gone := func(name string) bool {
		r, err := run(cmdTimeout, nil, "docker", "container", "inspect", name)
		return err == nil && r.code != 0
	}
	for end := time.Now().Add(3 * time.Minute); !gone(svccfg.RealtimeName) || !gone(svccfg.StorageName); time.Sleep(2 * time.Second) {
		if time.Now().After(end) {
			t.Fatalf("a shared service container is still in use: %s %v, %s %v", svccfg.RealtimeName, !gone(svccfg.RealtimeName),
				svccfg.StorageName, !gone(svccfg.StorageName))
		}
	}
	// On a node with a pooler label the platform database is the pooler's too: left.
	if nodeConf(t).PoolerLabel == "" && !gone(poolcfg.PlatformDBName) {
		docker(t, "rm", "-f", poolcfg.PlatformDBName)
	}
}
