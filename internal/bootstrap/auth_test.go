package bootstrap

import (
	"context"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/svccfg"
	"github.com/Amphoze/supapace/internal/testdocker"
)

const authLoginRow = "select rolcanlogin::text || ' ' || rolcreaterole::text || ' ' || rolconnlimit::text || ' ' || " +
	"coalesce(rolpassword, '-') from pg_catalog.pg_authid where rolname = 'supabase_auth_admin'"

// TestAuth_StatementsNameTheSharedLoginAndLimit: the two statements are for
// the login and the session limit the other packages name.
func TestAuth_StatementsNameTheSharedLoginAndLimit(t *testing.T) {
	if want := "alter role " + svccfg.AuthLogin + " with login nocreaterole connection limit " + strconv.Itoa(svccfg.AuthConns) + " "; !strings.HasPrefix(sqlPasswordAuth, want) {
		t.Fatalf("the password statement %q does not start with %q", sqlPasswordAuth, want)
	}
	if !strings.HasPrefix(sqlAuthLoginOff, "alter role "+svccfg.AuthLogin+" with login createrole connection limit -1 ") || !strings.HasSuffix(sqlAuthLoginOff, " password null") {
		t.Fatalf("the statement that takes the password away: %q", sqlAuthLoginOff)
	}
	if _, err := verifierStatement(sqlPasswordAuth, "x' ; drop role postgres --"); err == nil {
		t.Fatal("a value that is no verifier made a statement")
	}
}

func (c *cluster) authAssert(t *testing.T) []nodecfg.CheckResult {
	t.Helper()
	r, err := Assert(context.Background(), c.dial("supabase_admin"), c.baseline.WithAuth(), c.conf)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestAuth_LoginOnAndOff: the enable gives the login the platform's verifier
// (a SCRAM login with the password works, with another it does not), no
// right to create roles and the session limit; the drift check of a project
// with Auth on sees nothing, that of a project without names the password
// and the attributes. A body of an auth function that is not the platform's
// is a finding with Auth on as without, and the re-apply sets it back. The
// disable takes the password away and restores the image's attributes: the
// plain check sees nothing again, and the one for Auth on names the
// attributes.
func TestAuth_LoginOnAndOff(t *testing.T) {
	c := startCluster(t)
	c.phaseB() // the platform's pg_hba: SCRAM over TCP from loopback
	ctx := context.Background()
	adm := c.dial("supabase_admin")
	c.wantFindings(c.assert(adm))
	before := c.str(adm, authLoginRow)
	if before != "true true -1 -" {
		t.Fatalf("the image's login: %s", before)
	}
	pw := rnd(16)
	v, err := pgsock.ScramVerifier(pw, []byte(rnd(8)))
	if err != nil {
		t.Fatal(err)
	}
	n := len(c.baseline.Roles)
	for range 2 { // idempotent
		if err := EnableAuth(ctx, adm, v); err != nil {
			t.Fatal(err)
		}
	}
	if got := c.str(adm, authLoginRow); got != "true false "+strconv.Itoa(svccfg.AuthConns)+" "+v {
		t.Fatal("the login is not as the enable sets it")
	}
	if out, err := c.tcpLogin(svccfg.AuthLogin, pw, "select current_user"); err != nil || out != svccfg.AuthLogin {
		t.Fatalf("SCRAM login with the password: %v %s", err, out)
	}
	if _, err := c.tcpLogin(svccfg.AuthLogin, rnd(16), "select 1"); err == nil {
		t.Fatal("control: a SCRAM login with another password succeeded")
	}
	if out, err := c.tcpLogin(svccfg.AuthLogin, pw, "create role sptest_made"); err == nil {
		t.Fatalf("the login created a role: %s", out)
	}
	c.wantFindings(c.authAssert(t))
	c.wantFindings(c.assert(c.dial("supabase_admin")), "attributes", "service-passwords")
	if len(c.baseline.Roles) != n || slices.ContainsFunc(c.baseline.Roles, func(r Role) bool { return r.Name == svccfg.AuthLogin && !r.CreateRole }) {
		t.Fatal("stating Auth changed the baseline it was made from")
	}
	// The other service roles stay without a password with Auth on.
	c.exec(adm, "alter role supabase_storage_admin password 't-"+rnd(8)+"'")
	c.wantFindings(c.authAssert(t), "service-passwords")
	c.exec(adm, "alter role supabase_storage_admin password null")

	c.exec(adm, "set role supabase_auth_admin")
	c.exec(adm, "create or replace function auth.uid() returns uuid language sql stable as $$ select null::uuid $$")
	c.exec(adm, "reset role")
	c.wantFindings(c.authAssert(t), "auth-functions")
	if err := ReapplyAuthFunctions(ctx, adm); err != nil {
		t.Fatal(err)
	}
	if got := c.str(adm, "select current_user"); got != "supabase_admin" {
		t.Fatalf("the re-apply left the session as %s", got)
	}
	c.wantFindings(c.authAssert(t))
	// A function the login does not own is not replaced: the error is the
	// re-apply's, and the session is left in its own role.
	c.exec(adm, "alter function auth.uid() owner to postgres")
	if err := ReapplyAuthFunctions(ctx, adm); err == nil {
		t.Fatal("re-apply over a function of another owner succeeded")
	}
	if got := c.str(adm, "select current_user"); got != "supabase_admin" {
		t.Fatalf("the failed re-apply left the session as %s", got)
	}
	c.exec(adm, "alter function auth.uid() owner to supabase_auth_admin")

	for range 2 {
		if err := DisableAuth(ctx, adm); err != nil {
			t.Fatal(err)
		}
	}
	if got := c.str(adm, authLoginRow); got != before {
		t.Fatalf("after the disable the login is %s, was %s", got, before)
	}
	if _, err := c.tcpLogin(svccfg.AuthLogin, pw, "select 1"); err == nil {
		t.Fatal("a SCRAM login after the disable succeeded")
	}
	c.wantFindings(c.assert(c.dial("supabase_admin")))
	c.wantFindings(c.authAssert(t), "attributes")
}

// TestAuth_DisableEndsTheLoginsSessions: a session of the login open at the
// disable is ended by it.
func TestAuth_DisableEndsTheLoginsSessions(t *testing.T) {
	c := startCluster(t)
	adm := c.dial("supabase_admin")
	stop := c.loopAs(svccfg.AuthLogin, "select pg_sleep(30)")
	deadline := time.Now().Add(20 * time.Second)
	for c.str(adm, "select count(*)::text from pg_catalog.pg_stat_activity where usename = 'supabase_auth_admin'") == "0" {
		if time.Now().After(deadline) {
			t.Fatal("no session of the login")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err := DisableAuth(context.Background(), adm); err != nil {
		t.Fatal(err)
	}
	if n := stop(); n == 0 {
		t.Fatal("the disable ended no session of the login")
	}
}

// TestAuth_MigrationsOfTheServerAreNoDrift: the pinned Auth server's own
// migrations, run as the login the enable prepares (no right to create
// roles, five sessions), all apply; afterwards the drift check of a project
// with Auth on names the auth functions alone (the migrations replaced the
// platform's bodies), and nothing once they are written again. A second run,
// which has nothing to apply, replaces nothing. After the disable what the
// migrations made stays and the plain check sees nothing.
func TestAuth_MigrationsOfTheServerAreNoDrift(t *testing.T) {
	img, err := nodecfg.AuthImage()
	if err != nil {
		t.Fatal(err)
	}
	if exec.Command("docker", "image", "inspect", img).Run() != nil {
		t.Skipf("image %s not present", img)
	}
	c := startCluster(t)
	c.phaseB() // the server logs in over TCP by SCRAM, as on a node
	ctx := context.Background()
	adm := c.dial("supabase_admin")
	pw := rnd(16)
	v, _ := pgsock.ScramVerifier(pw, []byte(rnd(8)))
	if err := EnableAuth(ctx, adm, v); err != nil {
		t.Fatal(err)
	}
	migrate := func() string {
		t.Helper()
		ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		args := slices.Concat([]string{"run", "--rm", "--network", "container:" + c.name}, testdocker.Labels(t), []string{
			"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65522:65522",
			"-e", "GOTRUE_DB_DRIVER=postgres",
			"-e", "GOTRUE_DB_DATABASE_URL=postgres://" + svccfg.AuthLogin + ":" + pw + "@127.0.0.1:5432/postgres?sslmode=disable",
			"-e", "GOTRUE_JWT_SECRET=" + rnd(16), "-e", "API_EXTERNAL_URL=https://auth.sp.test/auth/v1", "-e", "GOTRUE_SITE_URL=https://app.sp.test",
			img, "auth", "migrate"})
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("the server's migrations: %v\n%s", err, out)
		}
		return string(out)
	}
	if out := migrate(); !strings.Contains(out, "Successfully applied") {
		t.Fatalf("the first run applied nothing:\n%s", out)
	}
	if got := c.str(adm, "select count(*)::text from auth.schema_migrations"); got == "0" {
		t.Fatal("no migration is recorded")
	}
	c.wantFindings(c.authAssert(t), "auth-functions")
	if err := ReapplyAuthFunctions(ctx, adm); err != nil {
		t.Fatal(err)
	}
	c.wantFindings(c.authAssert(t))
	if out := migrate(); strings.Contains(out, "Successfully applied") {
		t.Fatalf("the second run applied migrations:\n%s", out)
	}
	c.wantFindings(c.authAssert(t))
	if err := DisableAuth(ctx, adm); err != nil {
		t.Fatal(err)
	}
	if got := c.str(adm, "select count(*)::text from auth.schema_migrations"); got == "0" {
		t.Fatal("the disable removed the server's tables")
	}
	c.wantFindings(c.assert(c.dial("supabase_admin")))
}

// TestRekey_AuthLogin: with the Auth server's password in the secrets the
// re-key sets its verifier and the attributes of the enable. Control:
// without the password the login is left as the data has it, and the
// disable undoes it. A password equal to another login's is refused before
// anything is sent.
func TestRekey_AuthLogin(t *testing.T) {
	c := startCluster(t)
	ctx := context.Background()
	adm := c.dial("supabase_admin")
	before := c.str(adm, authLoginRow)
	with := c.secrets
	with.AuthPassword = rnd(24)
	c.secrets.ScramSalts[svccfg.AuthLogin] = []byte(rnd(8))
	if err := Rekey(ctx, adm, with); err != nil {
		t.Fatal(err)
	}
	want, _ := pgsock.ScramVerifier(with.AuthPassword, c.secrets.ScramSalts[svccfg.AuthLogin])
	if got := c.str(adm, authLoginRow); got != "true false "+strconv.Itoa(svccfg.AuthConns)+" "+want {
		t.Fatal("the re-key did not set the login as the enable does")
	}
	c.wantFindings(c.authAssert(t))
	set := c.str(adm, authLoginRow)
	if err := Rekey(ctx, adm, c.secrets); err != nil {
		t.Fatal(err)
	}
	if got := c.str(adm, authLoginRow); got != set {
		t.Fatal("control: a re-key without the password changed the login")
	}
	if err := DisableAuth(ctx, adm); err != nil {
		t.Fatal(err)
	}
	if got := c.str(adm, authLoginRow); got != before {
		t.Fatalf("after the disable the login is %s, was %s", got, before)
	}
	c.wantFindings(c.assert(c.dial("supabase_admin")))
	same := c.secrets
	same.AuthPassword = same.PostgresPassword
	if err := Rekey(ctx, adm, same); err == nil || !strings.Contains(err.Error(), "same password") {
		t.Fatalf("a password shared with postgres: %v", err)
	}
}
