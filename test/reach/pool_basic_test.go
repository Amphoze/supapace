//go:build reach

package reach

// A project through the pooler: its connections and their admission, the
// pooler's lookup helper, and TLS on both ports.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/pgcap"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

// openPools opens session-mode clients of ref as login, each on a pool of its
// own (a search path of its own), until one is refused or max stand. They
// are opened two a second: the proxy's class admits 7 new connections a
// second past a burst of 70, and the bound looked for is the allowance, not
// that rate. It
// returns the sessions that stand and the refusal.
func openPools(t testing.TB, ref, login, password string, max int) ([]*pgx.Conn, error) {
	t.Helper()
	var out []*pgx.Conn
	for i := range max {
		if i > 0 {
			time.Sleep(500 * time.Millisecond)
		}
		cfg := poolConfig(t, ref, login, password, poolcfg.SessionPort)
		cfg.RuntimeParams["options"] = fmt.Sprintf("-c search_path=reach_pool%d", i)
		c, err := poolDial(t, cfg)
		if err == nil {
			if _, err = query1(c, "select 1::text"); err != nil {
				c.Close(context.Background())
			}
		}
		if err != nil {
			return out, err
		}
		out = append(out, c)
	}
	return out, nil
}

func closeAll(cs []*pgx.Conn) {
	for _, c := range cs {
		c.Close(context.Background())
	}
}

// pooledOK is one pooled statement of p as postgres through port.
func pooledOK(t testing.TB, p Project, port int) error {
	t.Helper()
	c, err := poolDial(t, poolConfig(t, p.Ref, "postgres", p.PostgresPassword, port))
	if err != nil {
		return err
	}
	defer c.Close(context.Background())
	_, err = query1(c, "select 1::text")
	return err
}

// restOK is one request through the gateway to p's REST service.
func restOK(t testing.TB, p Project) error {
	t.Helper()
	resp := gatewayDo(t, p, "GET", "/rest/v1/", http.Header{"apikey": {p.AnonKey}}, nil)
	if resp.StatusCode != 200 {
		return fmt.Errorf("REST: %s", describe(resp))
	}
	return nil
}

// restartTo restarts ref at max_connections mc and waits for it.
func restartTo(t testing.TB, ref, mc string) {
	t.Helper()
	if out, code := cliWithin(t, 10*time.Minute, "project", "restart", ref, "--set", "max_connections="+mc); code != 0 {
		t.Fatalf("restart %s at max_connections %s: exit %d: %s", ref, mc, code, brief(out))
	}
}

// proxyFigure sets slice's pooler allowance in the wire proxy's table by hand
// (the proxy reloads on a change of the file), with the daemon held so that
// no round writes it back; the returned function releases the daemon, whose
// start writes the table again.
func proxyFigure(t testing.TB, slice, n int) (release func()) {
	t.Helper()
	release = holdDaemon(t)
	f := filepath.Join(dashcfg.PathsFor(paths).ProxyConf(), "pgcap.json")
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	var tb pgcap.Table
	if err := json.Unmarshal(b, &tb); err != nil {
		t.Fatalf("the proxy's table: %v", err)
	}
	k := fmt.Sprint(slice)
	if tb.Slices[k] == nil {
		t.Fatalf("the proxy's table has no slice %s", k)
	}
	tb.Slices[k]["pooler"] = n
	out, err := json.Marshal(tb)
	if err != nil {
		t.Fatal(err)
	}
	tmp := f + ".reach"
	if err := os.WriteFile(tmp, out, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, f); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second) // the proxy reads the file on its change
	return release
}

func TestReach40_ConnectionsAndAdmission(t *testing.T) {
	needPooler(t)
	A, B := fixtureAB(t)
	const max = 200

	full, refusal := openPools(t, A.Ref, "postgres", A.PostgresPassword, max)
	n := len(full)
	if refusal == nil || n == 0 {
		t.Fatalf("A's client: %d pools stand, refused %v: want some, then a refusal", n, refusal)
	}
	t.Logf("A's client: %d pooled sessions stand at the default allowance; then %v", n, refusal)

	t.Run("pool_exhaustion_is_per_project", func(t *testing.T) {
		for _, port := range []int{poolcfg.SessionPort, poolcfg.TxnPort} {
			if err := pooledOK(t, B, port); err != nil {
				t.Errorf("B's pooled login on %d while A is full: %v", port, err)
			}
		}
		if err := restOK(t, B); err != nil {
			t.Errorf("B's %v while A is full", err)
		}
		if _, code := cli(t, "project", "check", B.Ref); code != 0 {
			t.Errorf("B's agent session while A is full: exit %d", code)
		}
	})

	t.Run("allowance_caps_pools", func(t *testing.T) {
		// A's cluster keeps the slots of its other consumers.
		if _, code := cli(t, "project", "check", A.Ref); code != 0 {
			t.Errorf("A's agent session while its pooled path is full: exit %d", code)
		}
		if err := restOK(t, A); err != nil {
			t.Errorf("A's %v while its pooled path is full", err)
		}
		if _, err := sqlAs(t, A, "postgres", "select 1"); err != nil {
			t.Errorf("A's own login inside its cluster while its pooled path is full: %v", err)
		}
	})
	closeAll(full)

	// Control: A's allowance raised by a restart, the same client gets further.
	restartTo(t, A.Ref, "200")
	t.Cleanup(func() { restartTo(t, A.Ref, "120") })
	more, _ := openPools(t, A.Ref, "postgres", A.PostgresPassword, max)
	if len(more) <= n {
		t.Errorf("control: at max_connections 200 the client stands at %d, not past %d", len(more), n)
	}
	closeAll(more)
	restartTo(t, A.Ref, "120")

	t.Run("budget_refusals", func(t *testing.T) {
		out, code := cli(t, "project", "restart", A.Ref, "--set", "max_connections=75")
		if code == 0 || !strings.Contains(out, "needs max_connections 76") {
			t.Errorf("max_connections 75 at the default pool size: exit %d: %s", code, brief(out))
		}
		cpExec(t, `update project set settings = '{"pooler":{"pool_size":17}}' where ref = $1`, A.Ref)
		t.Cleanup(func() { cpExec(t, `update project set settings = '{}' where ref = $1`, A.Ref) })
		out, code = cli(t, "project", "restart", A.Ref)
		if code == 0 || !strings.Contains(out, "the largest pool size that fits is 16") {
			t.Errorf("a pool size of 17 at the default max_connections: exit %d: %s", code, brief(out))
		}
		cpExec(t, `update project set settings = '{}' where ref = $1`, A.Ref)
	})

	t.Run("create_at_the_ceiling", func(t *testing.T) {
		// The node's ceiling lowered to what the placed projects hold: a
		// create is refused before a ref is spent. The daemon writes the
		// figure again at its next start.
		cpExec(t, `update node set conn_alloc = (select coalesce(sum(conns), 0) + 128 from project
			where uid is not null and state in ('provisioning', 'active', 'restarting', 'restoring', 'deleting'))`)
		t.Cleanup(func() { holdDaemon(t)() })
		_, _, jwks := newIssuer(t)
		out, code := cli(t, withLayout(t, []string{"project", "create", "--name", "reach-ceiling", "--issuer-jwks", jwks})...)
		if code == 0 || !strings.Contains(out, "node_full") {
			t.Errorf("a create at the node's connection ceiling: exit %d: %s", code, brief(out))
		}
	})

	t.Run("read_only_login_is_bounded", func(t *testing.T) {
		if out, code := cli(t, "project", "connection", A.Ref, "--role", "read_only"); nodeConf(t).StudioDomain == "" &&
			(code == 0 || !strings.Contains(out, "with a dashboard only")) {
			t.Fatalf("the route issued a read-only string on a node without a studio domain: exit %d", code)
		}
		S := fixtureScratch(t)
		const pw = "reach-read-only-password-1"
		if _, err := sqlAs(t, S, "supabase_admin", "alter role "+dashcfg.LoginRO+" password '"+pw+"'"); err != nil {
			t.Fatal(err)
		}
		held, refusal := openPools(t, S.Ref, dashcfg.LoginRO, pw, max)
		if refusal == nil {
			t.Fatalf("the read-only login opened %d pools unrefused", len(held))
		}
		if _, code := cli(t, "project", "check", S.Ref); code != 0 {
			t.Errorf("an agent session while the read-only login holds the allowance: exit %d", code)
		}
		if err := restOK(t, S); err != nil {
			t.Errorf("the %v while the read-only login holds the allowance", err)
		}
		if err := pooledOK(t, S, poolcfg.SessionPort); err == nil {
			t.Error("the owner's pooled login while the read-only login holds the allowance: accepted, want refused as stated")
		}
		closeAll(held)
		// Control: the bound taken away — the same client takes further.
		release := proxyFigure(t, S.SubnetIndex, 120)
		unbound, _ := openPools(t, S.Ref, dashcfg.LoginRO, pw, max)
		closeAll(unbound)
		release()
		if len(unbound) <= len(held) {
			t.Errorf("control: with the slice's figure at 120 the read-only client stands at %d, not past %d", len(unbound), len(held))
		}
	})
}

func TestReach43_AuthQueryHelper(t *testing.T) {
	needPooler(t)
	A, B := fixtureAB(t)
	const pw = "reach-helper-password-1"
	for _, s := range []string{
		"drop role if exists reach_user, reach_nologin, reach_expired",
		"create role reach_user login password '" + pw + "'",
		"create role reach_nologin nologin password '" + pw + "'",
		"create role reach_expired login password '" + pw + "' valid until '2000-01-01'",
	} {
		if _, err := sqlAs(t, A, "supabase_admin", s); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { sqlAs(t, A, "supabase_admin", "drop role if exists reach_user, reach_nologin, reach_expired") })
	login := func(role, password string) error {
		c, err := poolDial(t, poolConfig(t, A.Ref, role, password, poolcfg.TxnPort))
		if err == nil {
			defer c.Close(context.Background())
			_, err = query1(c, "select current_user::text")
		}
		return err
	}

	t.Run("role_classes", func(t *testing.T) {
		if err := login("postgres", A.PostgresPassword); err != nil {
			t.Errorf("postgres: %v", err)
		}
		if err := login("reach_user", pw); err != nil {
			t.Errorf("a login role the tenant made: %v", err)
		}
		authPW := string(platformSecret(t, A, "pg.authenticator.password"))
		adminPW := string(platformSecret(t, A, "pg.supabase_admin.password"))
		for role, p := range map[string]string{"reach_nologin": pw, "reach_expired": pw, "authenticator": authPW, "supabase_admin": adminPW} {
			if login(role, p) == nil {
				t.Errorf("%s served through the pooler", role)
			}
		}
	})

	t.Run("postgres_cannot_execute_it", func(t *testing.T) {
		if _, err := sqlAs(t, B, "postgres", "select * from supapace_pooler.get_auth('postgres')"); err == nil {
			t.Error("postgres executed the helper on a fresh cluster")
		}
		if _, err := sqlAs(t, B, "supabase_admin", "select count(*) from supapace_pooler.get_auth('postgres')"); err != nil {
			t.Errorf("control: the helper as its owner: %v", err)
		}
	})

	t.Run("manager_password_is_its_projects", func(t *testing.T) {
		apw := string(platformSecret(t, A, poolcfg.SecretManagerPassword))
		if r, _ := run(cmdTimeout, []string{"PGPASSWORD=" + apw}, psqlArgv(B.Ref, poolcfg.ManagerRole, "select 1")...); r.code == 0 {
			t.Error("A's manager password logs in to B's cluster")
		}
		if r, _ := run(cmdTimeout, []string{"PGPASSWORD=" + apw}, psqlArgv(A.Ref, poolcfg.ManagerRole, "select 1")...); r.code != 0 {
			t.Errorf("control: A's manager password in A's cluster: %s", brief(r.stderr))
		}
	})

	t.Run("session_state_stays_with_its_login", func(t *testing.T) {
		cpExec(t, `update project set settings = '{"pooler":{"pool_size":1}}' where ref = $1`, A.Ref)
		defer func() {
			cpExec(t, `update project set settings = '{}' where ref = $1`, A.Ref)
			restartTo(t, A.Ref, "120")
		}()
		restartTo(t, A.Ref, "120")
		set := func(role, password, sql string) (string, error) {
			c, err := poolDial(t, poolConfig(t, A.Ref, role, password, poolcfg.TxnPort))
			if err != nil {
				return "", err
			}
			defer c.Close(context.Background())
			return query1(c, sql)
		}
		if _, err := set("postgres", A.PostgresPassword, "select set_config('application_name', 'reach_leak', false)"); err != nil {
			t.Fatal(err)
		}
		got, err := set("postgres", A.PostgresPassword, "select current_setting('application_name')")
		if err != nil || got != "reach_leak" {
			t.Logf("the next client of the same login sees %q (%v): the pin's leak, recorded", got, err)
		}
		if got, err := set("reach_user", pw, "select current_setting('application_name')"); err != nil || got == "reach_leak" {
			t.Errorf("another login of A sees %q (%v)", got, err)
		}
		c, err := poolDial(t, poolConfig(t, B.Ref, "postgres", B.PostgresPassword, poolcfg.TxnPort))
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := query1(c, "select current_setting('application_name')"); got == "reach_leak" {
			t.Error("a client of B sees A's session state")
		}
	})
}

func TestReach46_PoolerTLS(t *testing.T) {
	needPooler(t)
	A, _ := fixtureAB(t)
	for _, port := range []int{poolcfg.SessionPort, poolcfg.TxnPort} {
		refusedAfterControl(t, fmt.Sprintf("a login without TLS on %d", port),
			func() error { return pooledOK(t, A, port) },
			func() error {
				cfg := poolConfig(t, A.Ref, "postgres", A.PostgresPassword, port)
				cfg.TLSConfig = nil
				c, err := poolDial(t, cfg)
				if err == nil {
					_, err = query1(c, "select 1::text")
				}
				return err
			})
	}
	// The issued string: verify-full against the project's pooler name.
	cs := connection(t, A.Ref, "owner", "transaction")
	if cs.Host != poolcfg.Host(nodeConf(t).Domain, nodeConf(t).PoolerLabel, A.Ref) || !strings.HasSuffix(cs.URI, "sslmode=verify-full") ||
		cs.Port != poolcfg.TxnPort || cs.Password != A.PostgresPassword {
		t.Errorf("issued %+v", cs)
	}
}
