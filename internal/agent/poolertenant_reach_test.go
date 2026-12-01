//go:build reach

package agent

// The tenant calls against the pinned pooler on a bare node started with
// the pooler's image, as root (make node-proof PKG=internal/agent
// RUN='TestRegistryRead_ShapeAtThePin' with POOLER=1 on node-bare). The
// kit-cluster test loads the node's tables and needs their kernel modules.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/testdocker"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	tenantUpstreamName = "sp-test-pooltenant-upstream"
	tenantForwardName  = "sp-test-pooltenant-forward"
)

// tenantHelper is the manager's lookup function as the bootstrap defines
// it, for a stand-in upstream made without the bootstrap.
const tenantHelper = `create role supapace_pooler login password '%s';
create role app_user login password '%s';
create schema supapace_pooler;
grant usage on schema supapace_pooler to supapace_pooler;
create function supapace_pooler.get_auth(p_usename text) returns table (username text, password text)
  language sql security definer set search_path = '' as
  $$ select rolname::pg_catalog.text, rolpassword::pg_catalog.text from pg_catalog.pg_authid where rolname operator(pg_catalog.=) p_usename $$;
revoke all on function supapace_pooler.get_auth(text) from public;
grant execute on function supapace_pooler.get_auth(text) to supapace_pooler;
`

// upstreamPSQL runs sql in the stand-in upstream as its superuser over its
// own socket and returns the output, one unaligned row per line.
func upstreamPSQL(t *testing.T, port int, sql string) string {
	t.Helper()
	return nodeDocker(t, "exec", "-u", "70", tenantUpstreamName, "psql", "-X", "-At", "-v", "ON_ERROR_STOP=1",
		"-p", strconv.Itoa(port), "-U", "postgres", "-d", "postgres", "-c", sql)
}

// standInUpstream runs a Postgres server where the wire proxy would be —
// its platform address, the slice's pool port — with the manager's role
// and helper and a client role.
func standInUpstream(t *testing.T, a *Agent, port int, manager, app string) {
	t.Helper()
	proxy := dashcfg.Static(a.cfg).Pgcap
	t.Cleanup(func() { nodeDockerQuiet("rm", "-f", tenantUpstreamName) })
	nodeDocker(t, slices.Concat([]string{"run", "-d", "--name", tenantUpstreamName}, testdocker.Labels(t),
		[]string{"--network", platformNet, "--ip", proxy.String(), "--user", "70:70", "--cap-drop", "ALL",
			"-e", "POSTGRES_PASSWORD=" + clRandom(t, 24)},
		testdocker.Bounded(a.cfg.Images.ControlPlane, "docker-entrypoint.sh", "postgres", "-p", strconv.Itoa(port)))...)
	deadline := time.Now().Add(90 * time.Second)
	for exec.Command("docker", "exec", "-u", "70", tenantUpstreamName, "pg_isready", "-h", proxy.String(), "-p", strconv.Itoa(port)).Run() != nil {
		if time.Now().After(deadline) {
			logs, _ := exec.Command("docker", "logs", "--tail", "20", tenantUpstreamName).CombinedOutput()
			t.Fatalf("the stand-in upstream did not answer:\n%s", logs)
		}
		time.Sleep(500 * time.Millisecond)
	}
	upstreamPSQL(t, port, fmt.Sprintf(tenantHelper, manager, app))
}

// pooledLogin logs in through the pooler's ingress address at port as
// user.<ref>, by TLS for the tenant's name, verified against the pair the
// pooler serves.
func pooledLogin(t *testing.T, a *Agent, ref, user, password string, port int) (*pgx.Conn, error) {
	t.Helper()
	ad, err := poolcfg.For(a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := os.ReadFile(filepath.Join(a.poolerDir(), "tls", "cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Host, cfg.Port, cfg.Database = ad.PoolerIngress.String(), uint16(port), "postgres"
	cfg.User, cfg.Password = user+"."+ref, password
	cfg.TLSConfig = &tls.Config{ServerName: poolcfg.Host(a.cfg.Domain, a.cfg.PoolerLabel, ref), RootCAs: roots, MinVersion: tls.VersionTLS12}
	cfg.Fallbacks = nil
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return pgx.ConnectConfig(ctx, cfg)
}

func pooledOne(t *testing.T, c *pgx.Conn) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var n int
	if err := c.QueryRow(ctx, "select 1").Scan(&n); err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("select 1 answered %d", n)
	}
	return nil
}

// registryAdmin is a session into the registry database as its owner role,
// opened exactly as the registry read opens its own.
func registryAdmin(t *testing.T, a *Agent) *pgx.Conn {
	t.Helper()
	cfg, err := registryConfig(filepath.Join(a.pdbDir(), "sock"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	return c
}

// rowOf is ref's registry row, and whether there is one.
func rowOf(t *testing.T, a *Agent, ref string) (PoolerTenantRow, bool) {
	t.Helper()
	rows, err := a.PoolerTenants(context.Background())
	if err != nil {
		t.Fatalf("registry read: %v", err)
	}
	for _, r := range rows {
		if r.Ref == ref {
			return r, true
		}
	}
	return PoolerTenantRow{}, false
}

// recordRunningStatement starts a 20 s statement on c, terminates the
// tenant once the backend runs it, and logs what happened: when the client
// session was cut, and for how long the backend went on (active counts the
// backends running the statement). Recorded, not asserted.
func recordRunningStatement(t *testing.T, a *Agent, ref string, c *pgx.Conn, active func() int) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := c.Exec(context.Background(), "select pg_catalog.pg_sleep(20)")
		done <- err
	}()
	deadline := time.Now().Add(15 * time.Second)
	for active() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the statement never ran on the upstream")
		}
		time.Sleep(200 * time.Millisecond)
	}
	start := time.Now()
	if err := a.TerminatePoolerTenant(context.Background(), ref); err != nil {
		t.Fatalf("terminate: %v", err)
	}
	t.Logf("terminate returned after %v", time.Since(start).Round(time.Millisecond))
	select {
	case err := <-done:
		t.Logf("RECORD client: the statement ended %v after the terminate began, error %v", time.Since(start).Round(time.Millisecond), err)
	case <-time.After(30 * time.Second):
		t.Logf("RECORD client: the statement had not ended 30 s after the terminate")
	}
	t.Logf("RECORD backend: %d backends ran the statement when the client's call returned", active())
	for active() > 0 && time.Since(start) < 40*time.Second {
		time.Sleep(250 * time.Millisecond)
	}
	t.Logf("RECORD backend: %d backends ran the statement %v after the terminate began (the statement lasts 20 s)",
		active(), time.Since(start).Round(250*time.Millisecond))
}

// TestRegistryRead_SessionIsTheRegistryRolesOwnLogin: a session opened
// exactly as the registry read opens its own is the registry role's own
// login, with no superuser attribute; the control on the same socket is the
// superuser's session.
func TestRegistryRead_SessionIsTheRegistryRolesOwnLogin(t *testing.T) {
	a, _ := pdbOnNode(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const who = "select session_user::pg_catalog.text, current_user::pg_catalog.text, r.rolsuper from pg_catalog.pg_roles r where r.rolname operator(pg_catalog.=) session_user"
	var sess, cur string
	var super bool
	if err := registryAdmin(t, a).QueryRow(ctx, who).Scan(&sess, &cur, &super); err != nil {
		t.Fatal(err)
	}
	if sess != poolcfg.RegistryRole || cur != poolcfg.RegistryRole || super {
		t.Fatalf("the read's session is %s as %s, superuser %v", sess, cur, super)
	}
	if err := pdbRoot(t, a).QueryRow(ctx, who).Scan(&sess, &cur, &super); err != nil || sess != "postgres" || !super {
		t.Fatalf("control: the superuser's session is %s, superuser %v, %v", sess, super, err)
	}
	// The role's login over the socket reaches its own database alone.
	cfg, err := registryConfig(filepath.Join(a.pdbDir(), "sock"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Database = "postgres"
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err == nil {
		c.Close(ctx)
		t.Fatal("the registry role logged in to the database postgres over the socket")
	}
	// It is the access file that refuses it (no rule for that database), before
	// any right on the database is asked for.
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "28000" {
		t.Fatalf("the refusal is not the access file's: %v", pgsock.Clean(err))
	}
}

// TestRegistryRead_ShapeAtThePin: against the pinned pooler and a stand-in
// upstream at the wire proxy's address and the slice's pool port, the
// registry read returns the desired row exactly after the registration; a
// second registration of the same specification makes no call (an open
// session-mode client is not cut); a pooled login works in each mode; the
// read agrees after an update, a terminate and a delete; a stopped
// specification leaves no row; the read works with no right on the users
// table. What a terminate does to a running statement is recorded.
func TestRegistryRead_ShapeAtThePin(t *testing.T) {
	a, _, _ := poolerOnNode(t)
	ctx := context.Background()
	s := Spec{Ref: "nodetesttenant000001", Epoch: 1, Generation: 1, SubnetIndex: 21}
	s.Secrets.PoolerPassword = clRandom(t, 32)
	app := clRandom(t, 24)
	port := poolcfg.PoolPort(s.SubnetIndex)
	standInUpstream(t, a, port, s.Secrets.PoolerPassword, app)
	t.Cleanup(func() { a.RemovePoolerTenant(context.Background(), s.Ref) })

	if err := a.RegisterPoolerTenant(ctx, s); err != nil {
		logs, _ := exec.Command("docker", "logs", "--tail", "30", poolcfg.PoolerName).CombinedOutput()
		t.Fatalf("register: %v\n%s", err, logs)
	}
	got, ok := rowOf(t, a, s.Ref)
	want := desiredRow(s.Ref, a.desiredTenant(s))
	if !ok || !got.Equal(want) {
		t.Fatalf("registry row %+v (present %v), want %+v", got, ok, want)
	}
	t.Logf("registry row after the registration: %+v", got)

	// The read never touches the users table: it works with no right on it.
	adm := registryAdmin(t, a)
	if _, err := adm.Exec(ctx, "revoke all on table _supavisor.users from "+poolcfg.RegistryRole); err != nil {
		t.Fatal(err)
	}
	_, err := a.PoolerTenants(ctx)
	_, uerr := adm.Exec(ctx, "select count(*) from _supavisor.users")
	if _, gerr := adm.Exec(ctx, "grant all on table _supavisor.users to "+poolcfg.RegistryRole); gerr != nil {
		t.Fatal(gerr)
	}
	if uerr == nil {
		t.Fatal("control: the users table was still readable after the revoke")
	}
	if err != nil {
		t.Fatalf("read without a right on the users table: %v", err)
	}
	if _, err := adm.Exec(ctx, "select count(*) from _supavisor.users"); err != nil {
		t.Fatalf("control: the users table is readable again: %v", err)
	}
	// The read is the registry role's session, not a superuser's: with row
	// security forced and no policy that role sees no row, where a
	// superuser would see them all.
	for _, q := range []string{"alter table _supavisor.tenants force row level security", "alter table _supavisor.tenants enable row level security"} {
		if _, err := adm.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	hidden, err := a.PoolerTenants(ctx)
	for _, q := range []string{"alter table _supavisor.tenants no force row level security", "alter table _supavisor.tenants disable row level security"} {
		if _, rerr := adm.Exec(ctx, q); rerr != nil {
			t.Fatal(rerr)
		}
	}
	if err != nil || len(hidden) != 0 {
		t.Fatalf("with row security forced the read gave %d rows, %v", len(hidden), err)
	}
	if _, ok := rowOf(t, a, s.Ref); !ok {
		t.Fatal("control: the row is back without row security")
	}

	// A pooled login in each mode.
	sess, err := pooledLogin(t, a, s.Ref, "app_user", app, poolcfg.SessionPort)
	if err != nil {
		t.Fatalf("session-mode login: %v", err)
	}
	defer sess.Close(ctx)
	txn, err := pooledLogin(t, a, s.Ref, "app_user", app, poolcfg.TxnPort)
	if err != nil {
		t.Fatalf("transaction-mode login: %v", err)
	}
	defer txn.Close(ctx)
	for _, c := range []*pgx.Conn{sess, txn} {
		if err := pooledOne(t, c); err != nil {
			t.Fatal(err)
		}
	}
	// The same specification again: no call, the session client stays.
	if err := a.RegisterPoolerTenant(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := pooledOne(t, sess); err != nil {
		t.Fatalf("an unchanged registration cut a session: %v", err)
	}
	// An update: the row follows; what it did to the open session is recorded.
	s.PoolSize, s.MaxClients = 6, 90
	if err := a.RegisterPoolerTenant(ctx, s); err != nil {
		t.Fatal(err)
	}
	if got, ok := rowOf(t, a, s.Ref); !ok || !got.Equal(desiredRow(s.Ref, a.desiredTenant(s))) {
		t.Fatalf("after the update: %+v %v", got, ok)
	}
	t.Logf("RECORD update: the open session-mode client then answered %v", pooledOne(t, sess))

	// Terminate with a statement running through the pooler.
	c, err := pooledLogin(t, a, s.Ref, "app_user", app, poolcfg.TxnPort)
	if err != nil {
		t.Fatalf("login before the terminate: %v", err)
	}
	defer c.Close(ctx)
	recordRunningStatement(t, a, s.Ref, c, func() int {
		n, _ := strconv.Atoi(upstreamPSQL(t, port, "select count(*) from pg_catalog.pg_stat_activity where usename = 'app_user' and query like '%pg_sleep(20)%' and state = 'active'"))
		return n
	})
	if _, ok := rowOf(t, a, s.Ref); !ok {
		t.Fatal("the terminate removed the row")
	}
	if c2, err := pooledLogin(t, a, s.Ref, "app_user", app, poolcfg.TxnPort); err != nil {
		t.Fatalf("a login after the terminate: %v", err)
	} else {
		c2.Close(ctx)
	}

	if err := a.RemovePoolerTenant(ctx, s.Ref); err != nil {
		t.Fatal(err)
	}
	if r, ok := rowOf(t, a, s.Ref); ok {
		t.Fatalf("row after the delete: %+v", r)
	}
	s.Stopped = true
	if err := a.RegisterPoolerTenant(ctx, s); err != nil {
		t.Fatal(err)
	}
	if r, ok := rowOf(t, a, s.Ref); ok {
		t.Fatalf("a stopped specification left a row: %+v", r)
	}
	// Control: the same specification not stopped is registered.
	s.Stopped = false
	if err := a.RegisterPoolerTenant(ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, ok := rowOf(t, a, s.Ref); !ok {
		t.Fatal("control: no row")
	}
	s.Stopped = true
	if err := a.RegisterPoolerTenant(ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, ok := rowOf(t, a, s.Ref); ok {
		t.Fatal("a stopped specification kept its row")
	}
	if _, err := pooledLogin(t, a, s.Ref, "app_user", app, poolcfg.TxnPort); err == nil {
		t.Fatal("a login to a stopped project's tenant passed")
	}
}

// TestNode_TenantCallsOnAKitCluster: a cluster of the kit made with the
// manager's password, reached through a hand-started forwarder at the wire
// proxy's address and the slice's pool port: the manager's login set again,
// the service-logins check clean, the canary and a restore point written,
// a registration and a pooled login as postgres in each mode, the
// read-only signal seen by a login made after it, a terminate with a
// running statement recorded, the delete. Needs the node's three tables.
func TestNode_TenantCallsOnAKitCluster(t *testing.T) {
	a, s := clNode(t, "nodetesttenant000002", 22, 700922)
	ctx := context.Background()
	var err error
	s.Secrets.PoolerPassword = clRandom(t, 32)
	if s.Secrets.ScramSalts["supapace_pooler"], err = pgsock.ScramSalt([]byte(clRandom(t, 32)), s.Ref, "supapace_pooler"); err != nil {
		t.Fatal(err)
	}
	clTwoPhases(t, a, s)
	s.FirstBoot = false
	pa, _, _ := poolerOnNode(t)
	a.cfg.PoolerLabel = pa.cfg.PoolerLabel

	if err := a.SetPoolerLogin(ctx, s); err != nil {
		t.Fatalf("pooler login: %v", err)
	}
	rows, err := a.CheckCluster(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Name == "service-logins" {
			t.Fatalf("service-logins: %s", r.Detail)
		}
	}
	// The control on the same path: a grant of the helper to another role is a row.
	kit := clSession(t, a, s)
	clExec(t, kit, "grant execute on function supapace_pooler.get_auth(text) to postgres")
	drift, err := a.CheckCluster(ctx, s)
	clExec(t, kit, "revoke execute on function supapace_pooler.get_auth(text) from postgres")
	if err != nil || !slices.ContainsFunc(drift, func(r nodecfg.CheckResult) bool { return r.Name == "service-logins" }) {
		t.Fatalf("control: a foreign grant of the helper gave no service-logins row: %v %v", drift, err)
	}
	if err := a.WriteCanary(ctx, s); err != nil {
		t.Fatalf("canary: %v", err)
	}
	lsn, tli, err := a.CreateRestorePoint(ctx, s, "kit-tenant")
	if err != nil || lsn == "" || tli < 1 {
		t.Fatalf("restore point: %q %d %v", lsn, tli, err)
	}

	// The forwarder where the proxy would be.
	port := poolcfg.PoolPort(s.SubnetIndex)
	t.Cleanup(func() { nodeDockerQuiet("rm", "-f", tenantForwardName) })
	nodeDocker(t, slices.Concat([]string{"run", "-d", "--name", tenantForwardName}, testdocker.Labels(t),
		[]string{"--network", platformNet, "--ip", dashcfg.Static(a.cfg).Pgcap.String(), "--user", "70:70", "--cap-drop", "ALL"},
		testdocker.Bounded(a.cfg.Images.ControlPlane, "nc", "-lk", "-p", strconv.Itoa(port), "-e", "nc",
			a.cfg.ClusterAddr(s.SubnetIndex).String(), "5432"))...)
	nodeDocker(t, "network", "connect", networkName(s.Ref), tenantForwardName)

	t.Cleanup(func() { a.RemovePoolerTenant(context.Background(), s.Ref) })
	if err := a.RegisterPoolerTenant(ctx, s); err != nil {
		logs, _ := exec.Command("docker", "logs", "--tail", "30", poolcfg.PoolerName).CombinedOutput()
		t.Fatalf("register: %v\n%s", err, logs)
	}
	if got, ok := rowOf(t, a, s.Ref); !ok || !got.Equal(desiredRow(s.Ref, a.desiredTenant(s))) {
		t.Fatalf("registry row %+v %v", got, ok)
	}
	for _, p := range []int{poolcfg.SessionPort, poolcfg.TxnPort} {
		c, err := pooledLogin(t, a, s.Ref, "postgres", s.Secrets.PostgresPassword, p)
		if err != nil {
			t.Fatalf("pooled login at %d: %v", p, err)
		}
		if err := pooledOne(t, c); err != nil {
			t.Fatal(err)
		}
		c.Close(ctx)
	}

	// The read-only signal reaches a login made after it.
	if err := a.SetReadOnly(ctx, s, true); err != nil {
		t.Fatal(err)
	}
	readOnly := func() string {
		c, err := pooledLogin(t, a, s.Ref, "postgres", s.Secrets.PostgresPassword, poolcfg.TxnPort)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(ctx)
		var v string
		if err := c.QueryRow(ctx, "show default_transaction_read_only").Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := readOnly(); v != "on" {
		t.Fatalf("after the signal: %s", v)
	}
	if err := a.SetReadOnly(ctx, s, false); err != nil {
		t.Fatal(err)
	}
	if v := readOnly(); v != "off" {
		t.Fatalf("after the signal's removal: %s", v)
	}

	admin := clSession(t, a, s)
	c, err := pooledLogin(t, a, s.Ref, "postgres", s.Secrets.PostgresPassword, poolcfg.TxnPort)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	recordRunningStatement(t, a, s.Ref, c, func() int {
		return int(clInt(t, admin, "select count(*) from pg_catalog.pg_stat_activity where usename = 'postgres' and state = 'active' and query like '%pg_sleep(20)%'"))
	})

	if err := a.RemovePoolerTenant(ctx, s.Ref); err != nil {
		t.Fatal(err)
	}
	if _, ok := rowOf(t, a, s.Ref); ok {
		t.Fatal("row after the delete")
	}
	if _, err := pooledLogin(t, a, s.Ref, "postgres", s.Secrets.PostgresPassword, poolcfg.TxnPort); err == nil {
		t.Fatal("a login after the delete passed")
	}
}
