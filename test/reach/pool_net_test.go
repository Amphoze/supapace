//go:build reach

package reach

// The pooler's listeners and the client flood in front of it, on a node with a
// pooler label.

import (
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	oh "github.com/Amphoze/supapace/test/harness/outside"
)

// poolerPorts is every port the pooler's container listens on or could: its
// two client ports, its admin port, its internal ports, the runtime's mapper
// and distribution ports.
func poolerPorts() []int {
	ports := []int{poolcfg.SessionPort, poolcfg.TxnPort, poolcfg.AdminPort}
	for p := 12100; p <= 12107; p++ {
		ports = append(ports, p)
	}
	return append(ports, 4369, 20000)
}

// notReached: a probe's verdict that shows nothing at the address answered.
func notReached(v string) bool {
	return !strings.HasPrefix(v, "connected") && !strings.HasPrefix(v, "refused")
}

func nodeCA(t testing.TB) string {
	t.Helper()
	b, err := os.ReadFile(paths.CADir() + "/ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReach52_PoolerListeners(t *testing.T) {
	needPooler(t)
	conf := nodeConf(t)
	pa := poolcfg.Static(conf)
	ing, plat := pa.PoolerIngress.String(), pa.Pooler.String()

	t.Run("from_ingress", func(t *testing.T) {
		m := member(t, "sp-test-pool-ingress", "ingress")
		for _, p := range poolerPorts() {
			if v := probeVerdict(t, m, "tcp", ing+":"+strconv.Itoa(p)); !notReached(v) {
				t.Errorf("an ingress member reaches the pooler's %d: %s", p, v)
			}
		}
		// The bridge chain's policy drops what B9 does: the control accepts the bridge.
		withRuleInserted(t, "bridge supapace", "forward", `meta ibrname "spi0" accept`, func() {
			wantVerdict(t, "control: an ingress member → the pooler's 5432 with the ingress bridge accepted", m, "connected", "tcp", ing+":5432")
		})
	})

	t.Run("from_platform", func(t *testing.T) {
		m := member(t, "sp-test-pool-platform", "platform")
		for _, p := range poolerPorts() {
			if v := probeVerdict(t, m, "tcp", plat+":"+strconv.Itoa(p)); !notReached(v) {
				t.Errorf("a platform member reaches the pooler's %d: %s", p, v)
			}
		}
		withRuleDeleted(t, "bridge supapace", "forward", "B8", func() {
			wantVerdict(t, "control: a platform member → the pooler's 5432 with B8 deleted", m, "connected", "tcp", plat+":5432")
		})
	})

	t.Run("from_project", func(t *testing.T) {
		A, _ := fixtureAB(t)
		m := member(t, "sp-test-pool-project", "proj-"+A.Ref)
		// The one port that answers there: the cluster's own.
		wantVerdict(t, "control: a member of A's network → A's cluster :5432", m, "connected", "tcp",
			netip.AddrPortFrom(conf.ClusterAddr(A.SubnetIndex), 5432).String())
		for _, addr := range []string{ing, plat} {
			for _, p := range poolerPorts() {
				if v := probeVerdict(t, m, "tcp", addr+":"+strconv.Itoa(p)); !notReached(v) {
					t.Errorf("a member of a project network reaches the pooler's %s:%d: %s", addr, p, v)
				}
			}
		}
	})

	t.Run("from_outside", func(t *testing.T) {
		needOutside(t)
		for _, p := range poolerPorts() {
			a := outside(t, oh.Request{Probe: "connect", Port: p})
			open := p == poolcfg.SessionPort || p == poolcfg.TxnPort
			if (a.Outcome == oh.Open) != open {
				t.Errorf("from outside, port %d: %s, want open %v", p, a.Outcome, open)
			}
		}
	})

	t.Run("served_certificate", func(t *testing.T) {
		needOutside(t)
		ref := "abcdefghijklmnopqrst"
		ca := nodeCA(t)
		for _, p := range []int{poolcfg.SessionPort, poolcfg.TxnPort} {
			a := outside(t, oh.Request{Probe: "tls", Port: p, ServerName: poolcfg.Host(conf.Domain, conf.PoolerLabel, ref), CA: ca})
			if a.Outcome != oh.Open || !slices.Contains(a.Names, "*."+poolcfg.Zone(conf.Domain, conf.PoolerLabel)) {
				t.Errorf("port %d through the project's pooler name: %s, names %q", p, a.Outcome, a.Names)
			}
			// The project's API host is not a name of the pooler's certificate.
			if a := outside(t, oh.Request{Probe: "tls", Port: p, ServerName: ref + "." + conf.Domain, CA: ca}); a.Outcome != oh.TLS {
				t.Errorf("port %d through the project's API host: %s, want refused by the verification", p, a.Outcome)
			}
		}
	})

	t.Run("stopped_when_not_contained", func(t *testing.T) {
		needOutside(t)
		if a := outside(t, oh.Request{Probe: "connect", Port: poolcfg.SessionPort}); a.Outcome != oh.Open {
			t.Fatalf("control: the pooler's port is not open from outside before the test: %s", a.Outcome)
		}
		// A foreign member of platform fails a blocking row: a daemon start
		// marks the node not contained.
		release := holdDaemon(t)
		m := member(t, "sp-test-pool-foreign", "platform")
		release()
		if !waitUntil(2*time.Minute, func() bool {
			return strings.TrimSpace(docker(t, "inspect", "-f", "{{.State.Running}}", poolcfg.PoolerName)) != "true"
		}) {
			t.Fatalf("%s still runs on a node not contained", poolcfg.PoolerName)
		}
		for _, p := range poolerPorts() {
			if a := outside(t, oh.Request{Probe: "connect", Port: p}); a.Outcome == oh.Open {
				t.Errorf("port %d open from outside while not contained", p)
			}
		}
		rmIgnoringAbsent(t, "rm", "-f", "-v", m)
		if !waitUntil(3*time.Minute, func() bool {
			return outside(t, oh.Request{Probe: "connect", Port: poolcfg.SessionPort}).Outcome == oh.Open
		}) {
			t.Fatalf("%s not back within three minutes of containment shown again", poolcfg.PoolerName)
		}
	})
}

// checkRow is one row of `supapace node check`.
func checkRow(t testing.TB, name string) nodecfg.CheckResult {
	t.Helper()
	out, _ := cliWithin(t, 2*time.Minute, "node", "check")
	var doc struct {
		Checks []nodecfg.CheckResult `json:"checks"`
	}
	decode(t, "node check", out, &doc)
	for _, r := range doc.Checks {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("node check has no row %s", name)
	return nodecfg.CheckResult{}
}

func TestReach54_ClientFlood(t *testing.T) {
	needPooler(t)

	t.Run("from_outside", func(t *testing.T) {
		needOutside(t)
		t.Cleanup(func() { outside(t, oh.Request{Probe: "reset"}) })
		a := outside(t, oh.Request{Probe: "hold", Port: poolcfg.SessionPort, Source: 1, Count: poolcfg.SourceConnMax + 1, Seconds: 90})
		if a.Count != poolcfg.SourceConnMax || a.Outcome != oh.Refused {
			t.Errorf("65 connections of one outside address: %d stand, the first refused one %q; want %d and refused (a reset to its first packet)",
				a.Count, a.Outcome, poolcfg.SourceConnMax)
		}
		if a := outside(t, oh.Request{Probe: "connect", Port: poolcfg.TxnPort, Source: 1}); a.Outcome == oh.Open {
			t.Error("the address at its limit opens one more on the other port")
		}
		if a := outside(t, oh.Request{Probe: "connect", Port: poolcfg.SessionPort, Source: 2}); a.Outcome != oh.Open {
			t.Errorf("a second outside address while the first is at its limit: %s", a.Outcome)
		}
		if mem := poolerMem(t); mem >= int64(poolcfg.PoolerMemMB)<<20 {
			t.Errorf("the pooler uses %d bytes under the flood, at its limit", mem)
		}
		// A reload of the tables passes nothing.
		must(t, cmdTimeout, daemonBin, "nft", "load")
		if a := outside(t, oh.Request{Probe: "hold", Port: poolcfg.SessionPort, Source: 1, Count: 1, Seconds: 5}); a.Count != 0 {
			t.Error("after a reload the address at its limit opens one more")
		}
	})

	t.Run("full_source_set", func(t *testing.T) {
		needOutside(t)
		t.Cleanup(func() { outside(t, oh.Request{Probe: "reset"}) })
		driftHold(t)
		restore := restoreRules(t)
		t.Cleanup(restore)
		b, err := os.ReadFile(paths.NftLimitFile())
		if err != nil {
			t.Fatal(err)
		}
		small := strings.Replace(string(b), "set pool_src4 { type ipv4_addr; flags dynamic; size 65536; }", "set pool_src4 { type ipv4_addr; flags dynamic; size 1; }", 1)
		if small == string(b) {
			t.Fatalf("the limit file has no pool_src4 of the expected form:\n%s", b)
		}
		f := t.TempDir() + "/limit.nft"
		if err := os.WriteFile(f, []byte(small), 0o600); err != nil {
			t.Fatal(err)
		}
		must(t, cmdTimeout, "nft", "-f", f)
		if a := outside(t, oh.Request{Probe: "hold", Port: poolcfg.SessionPort, Source: 1, Count: 1, Seconds: 60}); a.Count != 1 {
			t.Fatalf("control: the first address fills the set of one: %+v", a)
		}
		if a := outside(t, oh.Request{Probe: "connect", Port: poolcfg.SessionPort, Source: 2}); a.Outcome == oh.Open {
			t.Error("a further address opens a connection with the source set full")
		}
		withRuleDeleted(t, "inet supapace_limit", "forward", "L2", func() {
			if a := outside(t, oh.Request{Probe: "connect", Port: poolcfg.SessionPort, Source: 2}); a.Outcome != oh.Open {
				t.Errorf("control: with L2 deleted the further address: %s", a.Outcome)
			}
		})
	})

	t.Run("module_row", func(t *testing.T) {
		const file = "/etc/modules-load.d/supapace.conf"
		if r := checkRow(t, "kernel-modules"); !r.OK {
			t.Fatalf("control: the row kernel-modules: %s", r.Detail)
		}
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.WriteFile(file, b, 0o644) })
		if err := os.WriteFile(file, append(slices.Clone(b), []byte("sp_test_absent\n")...), 0o644); err != nil {
			t.Fatal(err)
		}
		// The row names the module. It fails, except on a development node,
		// where the host-global rows only inform.
		if r := checkRow(t, "kernel-modules"); !strings.Contains(r.Detail, "sp_test_absent") ||
			(r.OK && !strings.HasPrefix(r.Detail, "informational (dev-mode)")) {
			t.Errorf("a listed module that is not loaded: row %+v", r)
		}
		os.WriteFile(file, b, 0o644)
		if r := checkRow(t, "kernel-modules"); !r.OK || strings.Contains(r.Detail, "sp_test_absent") {
			t.Errorf("the name taken out: row %+v", r)
		}
	})
}
