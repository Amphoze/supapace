package bootstrap

import (
	"context"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/deploy/realtime"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/jackc/pgx/v5"
)

// realtimeCluster is a cluster with the pinned tenant schema loaded from the
// Realtime image, a partition of realtime.messages, and the topic priv1
// readable and writable by authenticated; priv2 has no policy.
func realtimeCluster(t *testing.T) (*cluster, func() *pgx.Conn) {
	t.Helper()
	img, err := nodecfg.RealtimeImage()
	if err != nil {
		t.Fatal(err)
	}
	if exec.Command("docker", "image", "inspect", img).Run() != nil {
		t.Skipf("image %s not present", img)
	}
	c := startCluster(t)
	dump, err := exec.Command("docker", "run", "--rm", "--network", "none", "--label", "supapace.test=1",
		"--entrypoint", "cat", img, realtime.TenantDumpPath).Output()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	conn := c.dial("supabase_admin")
	if n, major, err := RealtimeMigrations(ctx, conn); err != nil || n != 0 || major != 17 {
		t.Fatalf("before the dump: %d rows at major %d, %v", n, major, err)
	}
	if _, err := conn.PgConn().Exec(ctx, string(dump)).ReadAll(); err != nil {
		t.Fatalf("dump: %v", pgsock.Clean(err))
	}
	fresh := func() *pgx.Conn { return c.dial("supabase_admin") }
	adm := fresh()
	if n, _, err := RealtimeMigrations(ctx, adm); err != nil || n != realtimeMigrations {
		t.Fatalf("after the dump: %d rows, %v", n, err)
	}
	for _, s := range []string{
		"create table realtime.messages_sptest partition of realtime.messages for values from ('2000-01-01') to ('2100-01-01')",
		"alter table realtime.messages_sptest owner to supabase_realtime_admin",
		"create policy priv_read on realtime.messages for select to authenticated using (realtime.topic() = 'priv1')",
		"create policy priv_write on realtime.messages for insert to authenticated with check (realtime.topic() = 'priv1')",
	} {
		c.exec(adm, s)
	}
	return c, fresh
}

func loginVerifier(t *testing.T) string {
	v, err := pgsock.ScramVerifier(rnd(16), []byte(rnd(8)))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// probe runs, as Realtime's login over TCP, Realtime's read check (write:
// its write check) of a private message on topic for a token whose role claim
// is role. The answer is the read's count, "written", or "error".
func probe(c *cluster, role, topic string, write bool) string {
	id := fmt.Sprintf("%s-%s-4%s-8%s-%s", rnd(4), rnd(2), rnd(2)[1:], rnd(2)[1:], rnd(6))
	cfg := fmt.Sprintf(`perform set_config('role', '%s', true), set_config('realtime.topic', '%s', true), `+
		`set_config('request.jwt.claims', '{"role":"%s","sub":"bob"}', true), set_config('request.jwt.claim.sub', 'bob', true), `+
		`set_config('request.jwt.claim.role', '%s', true);`, role, topic, role, role)
	ins := fmt.Sprintf(`insert into realtime.messages (id, topic, extension, private) values ('%s', '%s', 'broadcast', true);`, id, topic)
	sql := "begin; do $$ begin " + ins + cfg + " end $$; select count(*) from realtime.messages where id = '" + id + "'; rollback;"
	if write {
		sql = "begin; do $$ begin " + cfg + ins + " end $$; select 'written'; rollback;"
	}
	out, err := c.psqlAs("supapace_realtime", sql)
	if err != nil {
		return "error"
	}
	return out
}

// refusedNames are the role claims a token may carry that must get nothing
// of private messages through Realtime's login.
var refusedNames = []string{"supabase_realtime_admin", "supapace_realtime", "none"}

func wantProbes(t *testing.T, c *cluster, open bool) {
	t.Helper()
	read, write := "0", "error"
	if open {
		read, write = "1", "written"
	}
	for _, r := range refusedNames {
		if got := probe(c, r, "priv2", false); got != read && !(!open && got == "error") {
			t.Errorf("read of a private message as %s: %q, want %q", r, got, read)
		}
		if got := probe(c, r, "priv2", true); got != write {
			t.Errorf("write of a private message as %s: %q, want %q", r, got, write)
		}
	}
	if got := probeOwn(c); got != "1" {
		t.Errorf("control: the login reads its own message with no token: %q", got)
	}
	// Control on the same path: a user keeps the topic its policies give it.
	if got := probe(c, "authenticated", "priv1", false); got != "1" {
		t.Errorf("control: authenticated reads priv1: %q", got)
	}
	if got := probe(c, "authenticated", "priv1", true); got != "written" {
		t.Errorf("control: authenticated writes priv1: %q", got)
	}
	if got := probe(c, "authenticated", "priv2", false); got != "0" {
		t.Errorf("control: authenticated reads priv2, which has no policy: %q", got)
	}
}

func diffOf(t *testing.T, conn *pgx.Conn, on, serviceRole bool) []string {
	t.Helper()
	d, err := assertRealtime(context.Background(), conn, on, serviceRole)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestRealtime_LoginReadsAndWritesMessagesOnlyForItself: after the enable,
// Realtime's own login reads and writes private messages only for itself —
// for a token naming any of the three refused roles it reads and writes none —
// while a user keeps its topics; the drift check sees nothing. Control on the
// same path: with the force taken off, the probes' answers change and the
// drift check names it; the enable sets it back.
func TestRealtime_LoginReadsAndWritesMessagesOnlyForItself(t *testing.T) {
	c, fresh := realtimeCluster(t)
	ctx := context.Background()
	adm := fresh()
	if err := EnableRealtime(ctx, adm, loginVerifier(t), false); err != nil {
		t.Fatal(err)
	}
	if d := diffOf(t, adm, true, false); len(d) != 0 {
		t.Fatalf("drift after the enable: %q", d)
	}
	wantProbes(t, c, false)
	// service_role without the opt-in: the login may not take it.
	if got := probe(c, "service_role", "priv2", false); got != "error" {
		t.Errorf("service_role without the opt-in: %q", got)
	}

	c.exec(adm, "alter table realtime.messages no force row level security")
	wantProbes(t, c, true)
	if d := diffOf(t, adm, true, false); !slices.Contains(d, "realtime.messages: row-level security is not forced") {
		t.Fatalf("drift with the force removed: %q", d)
	}
	c.exec(adm, "alter table realtime.messages force row level security")
	c.exec(adm, "drop policy supapace_rt_login_sel on realtime.messages")
	if got := probeOwn(c); got != "0" {
		t.Errorf("without the login's read policy it still reads its own message back: %q", got)
	}
	if d := diffOf(t, adm, true, false); !slices.Contains(d, "realtime.messages: a policy of Realtime's login is absent or differs") {
		t.Fatalf("drift with a policy dropped: %q", d)
	}
	if err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err != nil {
		t.Fatal(err)
	}
	wantProbes(t, c, false)
}

// TestRealtime_ServiceRoleOptIn: with the opt-in a service_role token reads a
// private message no policy admits (the role bypasses row-level security),
// the refused names stay refused, and the drift check follows the setting.
func TestRealtime_ServiceRoleOptIn(t *testing.T) {
	c, fresh := realtimeCluster(t)
	ctx := context.Background()
	adm := fresh()
	if err := EnableRealtime(ctx, adm, loginVerifier(t), true); err != nil {
		t.Fatal(err)
	}
	if got := probe(c, "service_role", "priv2", false); got != "1" {
		t.Errorf("service_role with the opt-in: %q", got)
	}
	wantProbes(t, c, false)
	if d := diffOf(t, adm, true, true); len(d) != 0 {
		t.Fatalf("drift with the opt-in: %q", d)
	}
	if d := diffOf(t, adm, true, false); len(d) != 1 || !strings.HasPrefix(d[0], "service_role granted") {
		t.Fatalf("drift against a setting without the opt-in: %q", d)
	}
	// Taken back by an enable without it.
	if err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err != nil {
		t.Fatal(err)
	}
	if got := probe(c, "service_role", "priv2", false); got != "error" {
		t.Errorf("service_role after the opt-in was taken back: %q", got)
	}
}

// TestRealtime_DisableLeavesNoWayIn: after the disable the login cannot log
// in and the opt-in's grant is gone; the drift check of a disabled project
// names each leftover (control: before the disable it names the login).
func TestRealtime_DisableLeavesNoWayIn(t *testing.T) {
	c, fresh := realtimeCluster(t)
	ctx := context.Background()
	adm := fresh()
	if err := EnableRealtime(ctx, adm, loginVerifier(t), true); err != nil {
		t.Fatal(err)
	}
	if d := diffOf(t, adm, false, false); len(d) != 2 {
		t.Fatalf("leftovers of an enabled cluster judged as disabled: %q", d)
	}
	if err := DisableRealtime(ctx, adm); err != nil {
		t.Fatal(err)
	}
	if err := DisableRealtime(ctx, adm); err != nil {
		t.Fatalf("a second disable: %v", err)
	}
	if d := diffOf(t, adm, false, false); len(d) != 0 {
		t.Fatalf("leftovers after the disable: %q", d)
	}
	if out, err := c.psqlAs("supapace_realtime", "select 1"); err == nil {
		t.Fatalf("the login still logs in: %q", out)
	}
	if d := diffOf(t, adm, true, false); !slices.Contains(d, "role supapace_realtime: expected login, replication and connection limit 15 alone") {
		t.Fatalf("drift of a disabled cluster judged as enabled: %q", d)
	}
}

// TestRealtime_DriftNamesTheLoginsAttributesAndMembers: a changed attribute,
// a member of the login and a missing grant are each reported.
func TestRealtime_DriftNamesTheLoginsAttributesAndMembers(t *testing.T) {
	_, fresh := realtimeCluster(t)
	ctx := context.Background()
	adm := fresh()
	if err := EnableRealtime(ctx, adm, loginVerifier(t), false); err != nil {
		t.Fatal(err)
	}
	for _, k := range []struct{ stmt, want, undo string }{
		{"alter role supapace_realtime connection limit 100", "role supapace_realtime: expected login, replication and connection limit 15 alone", ""},
		{"create role sptest_member; grant supapace_realtime to sptest_member", "role supapace_realtime has 1 members", "drop role sptest_member"},
		{"revoke select on realtime.schema_migrations from supapace_realtime", "role supapace_realtime lacks a grant on realtime.schema_migrations or on database postgres", ""},
		{"revoke authenticated from supabase_realtime_admin", "role supabase_realtime_admin lacks a line of the realtime schema's dump", ""},
		{"grant pg_read_all_data to supapace_realtime", "role supapace_realtime has the memberships", "revoke pg_read_all_data from supapace_realtime"},
		{"delete from realtime.schema_migrations where version = (select max(version) from realtime.schema_migrations)", "realtime.schema_migrations holds 96 rows, expected 97", ""},
	} {
		conn := fresh()
		if _, err := conn.PgConn().Exec(ctx, k.stmt).ReadAll(); err != nil {
			t.Fatalf("%s: %v", k.stmt, pgsock.Clean(err))
		}
		d := diffOf(t, conn, true, false)
		if !slices.ContainsFunc(d, func(l string) bool { return strings.HasPrefix(l, k.want) }) {
			t.Errorf("%s: drift %q, want %q", k.stmt, d, k.want)
		}
		if k.undo != "" {
			if _, err := conn.PgConn().Exec(ctx, k.undo).ReadAll(); err != nil {
				t.Fatal(err)
			}
		}
		// The enable sets back what it makes; the last change it cannot.
		err := EnableRealtime(ctx, conn, loginVerifier(t), false)
		if strings.HasPrefix(k.stmt, "delete") != (err != nil) {
			t.Fatalf("the enable after %s: %v", k.stmt, err)
		}
	}
}

// probeOwn is the login's own write and read of a message with no token's
// claims set (as Realtime replays and persists messages).
func probeOwn(c *cluster) string {
	id := fmt.Sprintf("%s-%s-4%s-8%s-%s", rnd(4), rnd(2), rnd(2)[1:], rnd(2)[1:], rnd(6))
	out, err := c.psqlAs("supapace_realtime", "begin; insert into realtime.messages (id, topic, extension, private) values ('"+id+
		"', 'priv2', 'broadcast', true); select count(*) from realtime.messages where id = '"+id+"'; rollback;")
	if err != nil {
		return "error"
	}
	return out
}

// loginExpr is the expression of both policies of Realtime's login as the
// enable writes it.
const loginExpr = "coalesce(current_setting('request.jwt.claim.role', true), '') = ''"

// TestRealtime_DriftOfEachAttributeAndPolicyForm: every attribute the login is
// made with, the inherit option of the opt-in's grant, and every part of a
// policy's form (its roles, its command, permissive) is named when it differs,
// and the enable sets each back. Then the disable ends the login's sessions.
func TestRealtime_DriftOfEachAttributeAndPolicyForm(t *testing.T) {
	c, fresh := realtimeCluster(t)
	ctx := context.Background()
	// A cluster that never had the login: the disable has nothing to do.
	if err := DisableRealtime(ctx, fresh()); err != nil {
		t.Fatalf("a disable before any enable: %v", err)
	}
	if err := EnableRealtime(ctx, fresh(), loginVerifier(t), true); err != nil {
		t.Fatal(err)
	}
	if got := c.str(fresh(), "select rolconnlimit::text from pg_catalog.pg_roles where rolname = 'supapace_realtime'"); got != "15" {
		t.Fatalf("the login's connection limit is %s", got)
	}
	const attrs = "role supapace_realtime: expected login, replication and connection limit 15 alone"
	const policy = "realtime.messages: a policy of Realtime's login is absent or differs"
	for _, k := range []struct{ stmt, want string }{
		{"alter role supapace_realtime inherit", attrs},
		{"alter role supapace_realtime noreplication", attrs},
		{"alter role supapace_realtime bypassrls", attrs},
		{"alter role supapace_realtime createrole", attrs},
		{"grant service_role to supabase_realtime_admin with inherit true", "service_role is granted to supabase_realtime_admin with the inherit option"},
		{"drop policy supapace_rt_login_ins on realtime.messages; create policy supapace_rt_login_ins on realtime.messages " +
			"for insert to public with check (" + loginExpr + ")", policy},
		{"drop policy supapace_rt_login_ins on realtime.messages; create policy supapace_rt_login_ins on realtime.messages " +
			"for insert to supapace_realtime, authenticated with check (" + loginExpr + ")", policy},
		{"drop policy supapace_rt_login_sel on realtime.messages; create policy supapace_rt_login_sel on realtime.messages " +
			"for select to public using (" + loginExpr + ")", policy},
		{"drop policy supapace_rt_login_sel on realtime.messages; create policy supapace_rt_login_sel on realtime.messages " +
			"for delete to supapace_realtime using (" + loginExpr + ")", policy},
		{"drop policy supapace_rt_login_sel on realtime.messages; create policy supapace_rt_login_sel on realtime.messages " +
			"as restrictive for select to supapace_realtime using (" + loginExpr + ")", policy},
		{"drop policy supapace_rt_login_sel on realtime.messages; create policy supapace_rt_login_sel on realtime.messages " +
			"for select to supapace_realtime using (true)", policy},
	} {
		conn := fresh()
		if _, err := conn.PgConn().Exec(ctx, k.stmt).ReadAll(); err != nil {
			t.Fatalf("%s: %v", k.stmt, pgsock.Clean(err))
		}
		if d := diffOf(t, conn, true, true); !slices.Contains(d, k.want) {
			t.Errorf("%s: drift %q, want %q", k.stmt, d, k.want)
		}
		if err := EnableRealtime(ctx, conn, loginVerifier(t), true); err != nil {
			t.Fatalf("the enable after %s: %v", k.stmt, err)
		}
	}
	wantProbes(t, c, false)

	// The disable ends a session of the login that is open (control: it is
	// there before), and the login opens no other.
	c.loopAs("supapace_realtime", "select pg_catalog.pg_sleep(30)")
	sessions := func() string {
		return c.str(fresh(), "select pg_catalog.count(*)::text from pg_catalog.pg_stat_activity where usename = 'supapace_realtime'")
	}
	deadline := time.Now().Add(20 * time.Second)
	for sessions() == "0" {
		if time.Now().After(deadline) {
			t.Fatal("control: the login opened no session")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err := DisableRealtime(ctx, fresh()); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for sessions() != "0" {
		if time.Now().After(deadline) {
			t.Fatalf("%s sessions of the login are left after the disable", sessions())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestAssert_RealtimeIsNoDriftAndStaysWatched: the cluster's drift check
// reports nothing of a cluster whose Realtime schema is loaded, enabled or
// disabled; the opt-in's membership is a finding unless the caller states the
// opt-in, and is then expected; and every change beside what Realtime makes
// is still a finding of its check.
func TestAssert_RealtimeIsNoDriftAndStaysWatched(t *testing.T) {
	c, fresh := realtimeCluster(t)
	ctx := context.Background()
	stated := func() []nodecfg.CheckResult {
		r, err := Assert(ctx, fresh(), c.baseline.WithRealtimeServiceRole(), c.conf)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	n := len(c.baseline.Memberships)
	c.wantFindings(c.assert(fresh())) // the schema alone
	if err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err != nil {
		t.Fatal(err)
	}
	c.wantFindings(c.assert(fresh()))
	c.wantFindings(stated(), "memberships-reserved") // stated, not granted
	if err := EnableRealtime(ctx, fresh(), loginVerifier(t), true); err != nil {
		t.Fatal(err)
	}
	c.wantFindings(c.assert(fresh()), "memberships-reserved") // granted, not stated
	c.wantFindings(stated())
	if len(c.baseline.Memberships) != n {
		t.Fatal("stating the opt-in changed the baseline it was made from")
	}
	if err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err != nil {
		t.Fatal(err)
	}
	for _, k := range []struct{ stmt, check, undo string }{
		{"create role sptest_in; grant supapace_realtime to sptest_in", "memberships-dangerous", "drop role sptest_in"},
		{"create role sptest_adm; grant supabase_realtime_admin to sptest_adm", "memberships-dangerous", "drop role sptest_adm"},
		{"grant pg_read_all_data to supapace_realtime", "memberships-reserved", "revoke pg_read_all_data from supapace_realtime"},
		{"grant pg_read_all_data to supabase_realtime_admin", "memberships-reserved", "revoke pg_read_all_data from supabase_realtime_admin"},
		{"alter role supapace_realtime set statement_timeout = 0", "role-settings", "alter role supapace_realtime reset statement_timeout"},
		{"alter role supabase_realtime_admin set statement_timeout = 0", "role-settings", "alter role supabase_realtime_admin reset statement_timeout"},
		{"alter role supabase_realtime_admin in database postgres set statement_timeout = 0", "role-settings",
			"alter role supabase_realtime_admin in database postgres reset statement_timeout"},
		{"grant create on schema realtime to anon", "schema-acl", "revoke create on schema realtime from anon"},
		{"grant usage on schema realtime to supapace_backup", "schema-acl", "revoke usage on schema realtime from supapace_backup"},
		// What Realtime leaves is expected of its own role and schema alone.
		{"grant usage, create on schema auth to supabase_realtime_admin", "schema-acl", "revoke all on schema auth from supabase_realtime_admin"},
		{"alter role supapace_backup set search_path to 'public', 'extensions', 'realtime'", "role-settings", "alter role supapace_backup reset search_path"},
		{"revoke usage on schema realtime from postgres", "schema-acl", "grant usage on schema realtime to postgres with grant option"},
	} {
		conn := fresh()
		if _, err := conn.PgConn().Exec(ctx, k.stmt).ReadAll(); err != nil {
			t.Fatalf("%s: %v", k.stmt, pgsock.Clean(err))
		}
		t.Log(k.stmt)
		c.wantFindings(c.assert(conn), k.check)
		if _, err := conn.PgConn().Exec(ctx, k.undo).ReadAll(); err != nil {
			t.Fatalf("%s: %v", k.undo, pgsock.Clean(err))
		}
	}
	c.wantFindings(c.assert(fresh()))
	if err := DisableRealtime(ctx, fresh()); err != nil {
		t.Fatal(err)
	}
	c.wantFindings(c.assert(fresh()))
}

// TestRealtime_ADumpThatFailsLeavesNothing: the schema's dump sent as one
// query on a cluster that holds an object of its own in its way fails as a
// whole: nothing the dump made before the failure is left, and the count
// stays 0 (control: the object in the way is still there).
func TestRealtime_ADumpThatFailsLeavesNothing(t *testing.T) {
	img, err := nodecfg.RealtimeImage()
	if err != nil {
		t.Fatal(err)
	}
	if exec.Command("docker", "image", "inspect", img).Run() != nil {
		t.Skipf("image %s not present", img)
	}
	dump, err := exec.Command("docker", "run", "--rm", "--network", "none", "--label", "supapace.test=1",
		"--entrypoint", "cat", img, realtime.TenantDumpPath).Output()
	if err != nil {
		t.Fatal(err)
	}
	c := startCluster(t)
	ctx := context.Background()
	const objects = "select (select pg_catalog.count(*) from pg_catalog.pg_proc where pronamespace = 'realtime'::regnamespace)::text || ' ' || " +
		"(select pg_catalog.count(*) from pg_catalog.pg_class where relnamespace = 'realtime'::regnamespace)::text || ' ' || " +
		"(select pg_catalog.count(*) from pg_catalog.pg_type where typnamespace = 'realtime'::regnamespace)::text"
	conn := c.dial("supabase_admin")
	c.exec(conn, "create table realtime.messages (in_the_way int)")
	before := c.str(conn, objects)
	if _, err := conn.PgConn().Exec(ctx, string(dump)).ReadAll(); err == nil {
		t.Fatal("the dump went through beside a table of its name")
	}
	conn = c.dial("supabase_admin")
	if after := c.str(conn, objects); after != before {
		t.Fatalf("functions, relations and types of schema realtime: %s before the failed dump, %s after", before, after)
	}
	if n, _, err := RealtimeMigrations(ctx, conn); err != nil || n != 0 {
		t.Fatalf("after the failed dump: %d rows, %v", n, err)
	}
	if got := c.str(conn, "select attname::text from pg_catalog.pg_attribute where attrelid = 'realtime.messages'::regclass and attnum = 1"); got != "in_the_way" {
		t.Fatalf("control: the table in the way has the column %q", got)
	}
}
