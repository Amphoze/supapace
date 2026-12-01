//go:build reach

package reach

// The pooler's listeners and the client flood in front of it, on a node with a
// pooler label.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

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
			// The probes above left the member's neighbour entry for the pooler
			// waiting on ARP requests the policy dropped: a connection queued on
			// it fails with EHOSTUNREACH when its last request goes unanswered,
			// whatever the rule now accepts. The entry is flushed, so the control
			// resolves afresh with the bridge open.
			flushNeighbour(t, m, ing)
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

	t.Run("verify_full_login", func(t *testing.T) {
		A, _ := fixtureAB(t)
		refusedAfterControl(t, "a login verified against the project's API host",
			func() error { return pooledOK(t, A, poolcfg.TxnPort) },
			func() error {
				cfg := poolConfig(t, A.Ref, "postgres", A.PostgresPassword, poolcfg.TxnPort)
				cfg.TLSConfig.ServerName = A.Ref + "." + conf.Domain
				c, err := poolDial(t, cfg)
				if err == nil {
					c.Close(context.Background())
				}
				return err
			})
	})

	t.Run("image_cookie_refused", func(t *testing.T) {
		// From every network the mapper and the distribution ports are not
		// reached (the rows above); inside the container's namespace they are,
		// and the image's own cookie is refused there.
		img, err := nodecfg.SupavisorImage()
		if err != nil {
			t.Fatal(err)
		}
		imageCookie := strings.TrimSpace(docker(t, "run", "--rm", "--label", testLabel, "--network", "none", "--entrypoint", "sh", img, "-c",
			`cat "$(find / -name COOKIE -path '*releases*' 2>/dev/null | head -n 1)"`))
		ours, err := os.ReadFile(filepath.Join(paths.PoolerSecrets(), "cookie"))
		if err != nil || imageCookie == "" {
			t.Fatalf("the cookies: node's %v, image's %d bytes", err, len(imageCookie))
		}
		if strings.TrimSpace(string(ours)) == imageCookie {
			t.Fatal("the node's cookie is the image's own")
		}
		pid, _ := containerPid(t, poolcfg.PoolerName)
		var ctl, img2 bool
		var ctlErr, imgErr error
		if err := inNetns(pid, func() {
			port, err := epmdPort("127.0.0.1:4369")
			if err != nil {
				ctlErr = err
				return
			}
			try := func(cookie string) (bool, error) {
				c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 10*time.Second)
				if err != nil {
					return false, err
				}
				defer c.Close()
				return distAccepted(c, "reach@127.0.0.1", cookie)
			}
			ctl, ctlErr = try(strings.TrimSpace(string(ours)))
			img2, imgErr = try(imageCookie)
		}); err != nil {
			t.Fatal(err)
		}
		if !ctl {
			t.Fatalf("control: the node's own cookie is not accepted inside the namespace: %v", ctlErr)
		}
		if img2 {
			t.Error("the image's own cookie is accepted")
		}
		t.Logf("the image's cookie: %v", imgErr)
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

// login opens a pooled session with cfg and runs one statement.
func login(t testing.TB, cfg *pgx.ConnConfig) error {
	t.Helper()
	c, err := poolDial(t, cfg)
	if err != nil {
		return err
	}
	defer c.Close(context.Background())
	_, err = query1(c, "select 1::text")
	return err
}

func TestReach53_PoolerTenant(t *testing.T) {
	needPooler(t)
	A, B := fixtureAB(t)
	conf := nodeConf(t)
	aCfg := func(port int) *pgx.ConnConfig { return poolConfig(t, A.Ref, "postgres", A.PostgresPassword, port) }

	t.Run("selection", func(t *testing.T) {
		// A's password while B's ref is the user's suffix: whatever else
		// names A, B's tenant judges the login.
		for _, port := range []int{poolcfg.SessionPort, poolcfg.TxnPort} {
			if err := login(t, aCfg(port)); err != nil {
				t.Fatalf("control: A's login on %d: %v", port, err)
			}
			attempts := map[string]func(*pgx.ConnConfig){
				"suffix":      func(*pgx.ConnConfig) {},
				"option":      func(c *pgx.ConnConfig) { c.RuntimeParams["options"] = "reference=" + A.Ref },
				"server_name": func(c *pgx.ConnConfig) { c.TLSConfig.ServerName = poolcfg.Host(conf.Domain, conf.PoolerLabel, A.Ref) },
				"database":    func(c *pgx.ConnConfig) { c.Database = "postgres." + A.Ref },
			}
			for name, f := range attempts {
				cfg := poolConfig(t, B.Ref, "postgres", A.PostgresPassword, port)
				f(cfg)
				if login(t, cfg) == nil {
					t.Errorf("port %d, %s: A's password accepted through B's suffix", port, name)
				}
			}
		}
	})

	t.Run("server_name_alone_refused", func(t *testing.T) {
		refusedAfterControl(t, "a login that names its project by the server name alone",
			func() error { return login(t, aCfg(poolcfg.TxnPort)) },
			func() error {
				cfg := aCfg(poolcfg.TxnPort)
				cfg.User = "postgres"
				return login(t, cfg)
			})
	})

	t.Run("client_log_level_changes_nothing", func(t *testing.T) {
		debugLines := func() int {
			r, _ := run(cmdTimeout, nil, "docker", "logs", "--tail", "20000", poolcfg.PoolerName)
			return strings.Count(r.stdout+r.stderr, "[debug]")
		}
		before := debugLines()
		cfg := aCfg(poolcfg.TxnPort)
		cfg.RuntimeParams["options"] = "log_level=debug"
		login(t, cfg)
		for range 3 {
			if err := login(t, aCfg(poolcfg.TxnPort)); err != nil {
				t.Fatalf("control: A's login: %v", err)
			}
		}
		if after := debugLines(); after > before {
			t.Errorf("a client's log level added %d debug lines to the pooler's log", after-before)
		}
	})

	t.Run("client_ip_option_not_honoured", func(t *testing.T) {
		// A list the node's own path is not on, written into A's stored
		// settings as the settings operation would: the source the
		// allow-list judges is the real one, whatever the client says.
		if err := login(t, aCfg(poolcfg.TxnPort)); err != nil {
			t.Fatalf("control: A's login with the open list: %v", err)
		}
		cpExec(t, `update project set settings = '{"pooler":{"allow_list":["192.0.2.0/24"]}}' where ref = $1`, A.Ref)
		t.Cleanup(func() {
			cpExec(t, `update project set settings = '{}' where ref = $1`, A.Ref)
			restartTo(t, A.Ref, "120")
		})
		restartTo(t, A.Ref, "120")
		cfg := aCfg(poolcfg.TxnPort)
		cfg.RuntimeParams["options"] = "-c client_ip=192.0.2.10"
		if login(t, cfg) == nil {
			t.Error("a client claiming an address on the list was admitted from one off it")
		}
	})

	t.Run("changed_password_refused_quickly", func(t *testing.T) {
		const np = "reach-changed-password-1"
		if _, err := sqlAs(t, A, "supabase_admin", "alter role postgres password '"+np+"'"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sqlAs(t, A, "supabase_admin", "alter role postgres password '"+A.PostgresPassword+"'") })
		if !waitUntil(5*time.Second, func() bool { return login(t, aCfg(poolcfg.TxnPort)) != nil }) {
			t.Error("the old password still logs in through the pooler 5 s after the change")
		}
		if err := login(t, poolConfig(t, A.Ref, "postgres", np, poolcfg.TxnPort)); err != nil {
			t.Errorf("the new password: %v", err)
		}
	})

	t.Run("after_delete", func(t *testing.T) {
		S := fixtureScratch(t)
		cfgS := func(port int) *pgx.ConnConfig { return poolConfig(t, S.Ref, "postgres", S.PostgresPassword, port) }
		var idle []*pgx.Conn
		for _, port := range []int{poolcfg.SessionPort, poolcfg.TxnPort} {
			c, err := poolDial(t, cfgS(port))
			if err == nil {
				_, err = query1(c, "select 1::text")
			}
			if err != nil {
				t.Fatalf("control: S's login on %d: %v", port, err)
			}
			idle = append(idle, c)
		}
		busy, err := poolDial(t, cfgS(poolcfg.SessionPort))
		if err != nil {
			t.Fatal(err)
		}
		ended := make(chan string, 1)
		go func() {
			start := time.Now()
			_, err := query1(busy, "select pg_sleep(30)::text")
			ended <- fmt.Sprintf("after %s: %v", time.Since(start).Round(time.Second), err)
		}()
		time.Sleep(time.Second)
		if out, code := cliWithin(t, 10*time.Minute, "project", "delete", S.Ref); code != 0 {
			t.Fatalf("delete: exit %d: %s", code, brief(out))
		}
		for i, c := range idle {
			if _, err := query1(c, "select 1::text"); err == nil {
				t.Errorf("idle session %d of the deleted project still answers", i)
			}
		}
		if login(t, cfgS(poolcfg.TxnPort)) == nil {
			t.Error("a new login of the deleted project")
		}
		select {
		case s := <-ended:
			t.Logf("the statement running at the delete ended %s", s)
		case <-time.After(60 * time.Second):
			t.Log("the statement running at the delete had not ended 60 s later")
		}
	})
}

// flushNeighbour removes container's neighbour entry for addr (as root in its
// network namespace) and logs the state it was in.
func flushNeighbour(t testing.TB, container, addr string) {
	t.Helper()
	pid, _ := containerPid(t, container)
	ns := []string{"nsenter", "--net=" + "/proc/" + strconv.Itoa(pid) + "/ns/net", "--"}
	r, _ := run(cmdTimeout, nil, append(ns, "ip", "neigh", "show", "to", addr)...)
	t.Logf("neighbour entry of %s for %s before the control: %q", container, addr, strings.TrimSpace(r.stdout))
	must(t, cmdTimeout, append(ns, "ip", "neigh", "flush", "to", addr)...)
}
