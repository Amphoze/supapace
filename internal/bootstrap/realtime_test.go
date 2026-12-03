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
	if _, err := EnableRealtime(ctx, adm, loginVerifier(t), false); err != nil {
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
	if _, err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err != nil {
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
	if _, err := EnableRealtime(ctx, adm, loginVerifier(t), true); err != nil {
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
	if _, err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err != nil {
		t.Fatal(err)
	}
	if got := probe(c, "service_role", "priv2", false); got != "error" {
		t.Errorf("service_role after the opt-in was taken back: %q", got)
	}
	// An enable that takes the opt-in back and then fails at its read-back
	// still reports the sockets to drop: the next one finds no grant.
	if _, err := EnableRealtime(ctx, fresh(), loginVerifier(t), true); err != nil {
		t.Fatal(err)
	}
	c.exec(adm, "create role sp_member nologin")
	c.exec(adm, "grant supapace_realtime to sp_member")
	if drop, err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err == nil || !drop {
		t.Fatalf("an enable that failed after the revoke: drop %t, %v", drop, err)
	}
	c.exec(adm, "drop role sp_member")
	if drop, err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err != nil || drop {
		t.Fatalf("the enable after it: drop %t, %v", drop, err)
	}
}

// TestRealtime_DisableLeavesNoWayIn: after the disable the login cannot log
// in and the opt-in's grant is gone; the drift check of a disabled project
// names each leftover (control: before the disable it names the login).
func TestRealtime_DisableLeavesNoWayIn(t *testing.T) {
	c, fresh := realtimeCluster(t)
	ctx := context.Background()
	adm := fresh()
	if _, err := EnableRealtime(ctx, adm, loginVerifier(t), true); err != nil {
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
	if _, err := EnableRealtime(ctx, adm, loginVerifier(t), false); err != nil {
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
		_, err := EnableRealtime(ctx, conn, loginVerifier(t), false)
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
	if _, err := EnableRealtime(ctx, fresh(), loginVerifier(t), true); err != nil {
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
		if _, err := EnableRealtime(ctx, conn, loginVerifier(t), true); err != nil {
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
	if _, err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err != nil {
		t.Fatal(err)
	}
	c.wantFindings(c.assert(fresh()))
	c.wantFindings(stated(), "memberships-reserved") // stated, not granted
	if _, err := EnableRealtime(ctx, fresh(), loginVerifier(t), true); err != nil {
		t.Fatal(err)
	}
	c.wantFindings(c.assert(fresh()), "memberships-reserved") // granted, not stated
	c.wantFindings(stated())
	if len(c.baseline.Memberships) != n {
		t.Fatal("stating the opt-in changed the baseline it was made from")
	}
	if _, err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err != nil {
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

// subAs inserts, as user, a subscription to public.sp_items whose claims
// name role; "ok" or the error's text.
func subAs(c *cluster, user, role string) string {
	claims := strings.ReplaceAll(fmt.Sprintf(`{"role":%q}`, role), "'", "''")
	out, err := c.psqlAs(user, "insert into realtime.subscription (subscription_id, entity, claims) values "+
		"(gen_random_uuid(), 'public.sp_items', '"+claims+"')")
	if err != nil {
		return out
	}
	return "ok"
}

// TestRealtime_GuardRefusesARoleTheLoginMayNotTake: a subscription is taken,
// as Realtime's login inserts it, only for a role the login may set and that
// is named as Realtime's poll names it; the opt-in adds service_role; a
// change of an admitted row's claims is judged too.
func TestRealtime_GuardRefusesARoleTheLoginMayNotTake(t *testing.T) {
	c, fresh := realtimeCluster(t)
	ctx := context.Background()
	adm := fresh()
	if _, err := EnableRealtime(ctx, adm, loginVerifier(t), false); err != nil {
		t.Fatal(err)
	}
	c.exec(adm, "create table public.sp_items (id int)")
	for _, s := range []string{`create role "Mixed" nologin`, `create role "Weird""q" nologin`, "create role app_role nologin",
		`grant "Mixed", "Weird""q" to supabase_realtime_admin`} {
		c.exec(adm, s)
	}
	// The guard's own word on a name the poll would not set as written (the
	// schema's trigger of the table refuses such claims before the guard).
	if got := c.str(adm, `select realtime.supapace_role_ok('"Mixed"', false)::text || ' ' || realtime.supapace_role_ok('"Weird""q"', false)::text`); got != "true false" {
		t.Errorf("the guard on a quoted name and on a name holding a quote: %s", got)
	}
	const refused = "the token's role may not receive database changes"
	want := func(optIn bool) {
		t.Helper()
		for _, r := range []string{"anon", "authenticated", `"Mixed"`, "Mixed", "service_role", "SERVICE_ROLE", "postgres", "app_role", `Weird"q`, `"Weird""q"`,
			"nosuchrole", "-", "none", "", "supabase_realtime_admin", "supapace_realtime", "supabase_admin", "authenticator"} {
			ok := r == "anon" || r == "authenticated" || optIn && r == "service_role"
			got := subAs(c, "supapace_realtime", r)
			if (got == "ok") != ok {
				t.Errorf("opt-in %t: a subscription as %q: %s", optIn, r, got)
			}
			if r == "service_role" && !ok && !strings.Contains(got, refused) {
				t.Errorf("the refusal's text: %s", got)
			}
		}
		// A change of an admitted subscription's claims.
		got := c.mustAs("supapace_realtime", "with s as (insert into realtime.subscription (subscription_id, entity, claims) values "+
			`(gen_random_uuid(), 'public.sp_items', '{"role":"anon"}') returning id) select id from s`)
		if out, err := c.psqlAs("supapace_realtime", `update realtime.subscription set claims = '{"role":"postgres"}' where id = `+got); err == nil {
			t.Errorf("a change of the claims to postgres was taken: %s", out)
		}
	}
	want(false)
	if _, err := EnableRealtime(ctx, fresh(), loginVerifier(t), true); err != nil {
		t.Fatal(err)
	}
	want(true)
	if d := diffOf(t, fresh(), true, true); len(d) != 0 {
		t.Fatalf("drift: %q", d)
	}
}

// TestRealtime_GuardEnsureChangesNoRow: the enable and the guard's ensure
// make the guard and change no row of realtime.subscription, and no trigger
// of the table runs in the platform's session. A subscription taken with the
// opt-in stays when an enable takes the opt-in back; rows from before the
// guard stay when the ensure makes it; from then on a role the login may not
// take is refused.
func TestRealtime_GuardEnsureChangesNoRow(t *testing.T) {
	c, fresh := realtimeCluster(t)
	ctx := context.Background()
	if drop, err := EnableRealtime(ctx, fresh(), loginVerifier(t), true); err != nil || !drop {
		t.Fatalf("the first enable, which makes the guard: drop %t, %v", drop, err)
	}
	adm := fresh()
	c.exec(adm, "create table public.sp_items (id int)")
	for _, r := range []string{"service_role", "anon"} {
		if got := subAs(c, "supapace_realtime", r); got != "ok" {
			t.Fatalf("with the opt-in, %s: %s", r, got)
		}
	}
	// A trigger of the project's for every kind of statement on the table.
	c.mustAs("postgres", "create table public.sp_ran (what text); grant insert on public.sp_ran to public")
	c.mustAs("postgres", "create function public.sp_ran() returns trigger language plpgsql as $f$ begin "+
		"insert into public.sp_ran values (tg_op); return null; end $f$")
	c.mustAs("postgres", "create trigger sp_ran before insert or update or delete on realtime.subscription "+
		"for each statement execute function public.sp_ran()")
	c.mustAs("postgres", "create trigger sp_ran_all before truncate on realtime.subscription "+
		"for each statement execute function public.sp_ran()")
	roles := func() string {
		return c.str(fresh(), "select coalesce(string_agg(claims_role::text, ',' order by claims_role::text), '') from realtime.subscription")
	}
	ran := func() string { return c.str(fresh(), "select coalesce(string_agg(what, ','), '') from public.sp_ran") }
	if drop, err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err != nil || !drop {
		t.Fatalf("the enable that takes the opt-in back: drop %t, %v", drop, err)
	}
	if drop, err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err != nil || drop {
		t.Fatalf("an enable that changes nothing: drop %t, %v", drop, err)
	}
	if got := roles(); got != "anon,service_role" || ran() != "" {
		t.Fatalf("after the opt-in was taken back: rows %q, the table's trigger ran for %q", got, ran())
	}
	if got := subAs(c, "supapace_realtime", "service_role"); got == "ok" {
		t.Error("without the opt-in a new service_role subscription was taken")
	}
	// Before the guard: rows of any role.
	c.exec(adm, "alter table realtime.subscription drop constraint supapace_rt_role")
	c.exec(adm, "drop function realtime.supapace_role_ok(regrole, boolean)")
	for _, r := range []string{"postgres", "authenticated"} {
		if got := subAs(c, "supapace_realtime", r); got != "ok" {
			t.Fatalf("without the guard, %s: %s", r, got)
		}
	}
	c.exec(adm, "truncate public.sp_ran") // the login's own inserts ran it
	if d := diffOf(t, fresh(), true, false); !slices.Equal(d, []string{realtimeGuardDrift}) {
		t.Fatalf("drift without the guard: %q", d)
	}
	if made, err := EnsureRealtimeGuard(ctx, fresh()); err != nil || !made {
		t.Fatalf("the ensure that makes the guard: made %t, %v", made, err)
	}
	if made, err := EnsureRealtimeGuard(ctx, fresh()); err != nil || made {
		t.Fatalf("an ensure with the guard in place: made %t, %v", made, err)
	}
	if got := roles(); got != "anon,authenticated,postgres,service_role" || ran() != "" {
		t.Fatalf("after the guard's ensure: rows %q, the table's trigger ran for %q", got, ran())
	}
	if d := diffOf(t, fresh(), true, false); len(d) != 0 {
		t.Fatalf("drift after the guard's ensure: %q", d)
	}
	if got := subAs(c, "supapace_realtime", "postgres"); got == "ok" {
		t.Error("after the guard's ensure a postgres subscription was taken")
	}
}

// TestRealtime_GuardHoldsAgainstTheProjectsRoles: the project's owner role
// can neither remove, disable nor replace the guard, nor pass it by skipping
// triggers or by a trigger of its own that rewrites the row; the drift check
// names each way the guard can differ, a disabled project's check does not,
// and the guard's ensure sets it back. The disable keeps the guard.
func TestRealtime_GuardHoldsAgainstTheProjectsRoles(t *testing.T) {
	c, fresh := realtimeCluster(t)
	ctx := context.Background()
	if _, err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err != nil {
		t.Fatal(err)
	}
	c.exec(fresh(), "create table public.sp_items (id int)")
	for _, s := range []string{
		"alter table realtime.subscription drop constraint supapace_rt_role",
		"alter table realtime.subscription alter constraint supapace_rt_role deferrable",
		"drop function realtime.supapace_role_ok(regrole, boolean) cascade",
		"create or replace function realtime.supapace_role_ok(r regrole, refuse boolean) returns boolean language sql as 'select true'",
		"alter function realtime.supapace_role_ok(regrole, boolean) owner to postgres",
		"alter function realtime.supapace_role_ok(regrole, boolean) security definer",
		"alter function realtime.supapace_role_ok(regrole, boolean) rename to x",
		"alter table realtime.subscription owner to postgres",
		"alter table realtime.subscription rename to x",
		"set role supabase_realtime_admin",
		"truncate pg_catalog.pg_constraint",
	} {
		if out, err := c.psqlAs("postgres", s); err == nil {
			t.Errorf("as postgres: %s: taken: %s", s, out)
		}
	}
	if d := diffOf(t, fresh(), true, false); len(d) != 0 {
		t.Fatalf("drift after the owner's attempts: %q", d)
	}
	// Triggers skipped as a replica does (the owner may ask for it), then a
	// trigger of the owner's that rewrites the claims.
	if out, err := c.psqlAs("postgres", "set session_replication_role = replica; "+
		`insert into realtime.subscription (subscription_id, entity, claims) values (gen_random_uuid(), 'public.sp_items', '{"role":"service_role"}')`); err == nil {
		t.Errorf("as postgres, triggers skipped: a service_role subscription was taken: %s", out)
	}
	c.mustAs("postgres", "create function public.sp_rewrite() returns trigger language plpgsql as $f$ begin "+
		`new.claims = '{"role":"postgres"}'; return new; end $f$`)
	c.mustAs("postgres", "create trigger aaa_rewrite before insert or update on realtime.subscription for each row execute function public.sp_rewrite()")
	if got := subAs(c, "supapace_realtime", "anon"); got == "ok" {
		t.Errorf("a claims rewrite by the owner's trigger passed the guard")
	}
	c.mustAs("postgres", "drop trigger aaa_rewrite on realtime.subscription")
	if got := subAs(c, "supapace_realtime", "anon"); got != "ok" {
		t.Fatalf("control: anon after the owner's trigger is gone: %s", got)
	}

	for _, k := range []struct{ name, stmt string }{
		{"dropped", "alter table realtime.subscription drop constraint supapace_rt_role"},
		{"another check", "alter table realtime.subscription drop constraint supapace_rt_role, add constraint supapace_rt_role check (true)"},
		{"no refusal", "alter table realtime.subscription drop constraint supapace_rt_role, " +
			"add constraint supapace_rt_role check (realtime.supapace_role_ok(claims_role, false) or true)"},
		{"another body", "create or replace function realtime.supapace_role_ok(r regrole, refuse boolean) returns boolean " +
			"language plpgsql stable set search_path to 'pg_catalog' as $f$ begin return true; end $f$"},
		{"no search_path", "alter function realtime.supapace_role_ok(regrole, boolean) reset search_path"},
		{"definer's rights", "alter function realtime.supapace_role_ok(regrole, boolean) security definer"},
		{"another owner", "alter function realtime.supapace_role_ok(regrole, boolean) owner to supabase_realtime_admin"},
		{"volatile", "alter function realtime.supapace_role_ok(regrole, boolean) volatile"},
		{"another function of the name", "set search_path to public, realtime, pg_catalog; create or replace function public.supapace_role_ok(r regrole, refuse boolean) returns boolean " +
			"language sql stable as 'select true'; alter table realtime.subscription drop constraint supapace_rt_role, " +
			"add constraint supapace_rt_role check (public.supapace_role_ok(claims_role, true)) not valid"},
	} {
		conn := fresh()
		c.exec(conn, k.stmt)
		if d := diffOf(t, conn, true, false); !slices.Equal(d, []string{realtimeGuardDrift}) {
			t.Errorf("guard %s: drift %q", k.name, d)
		}
		if d := diffOf(t, conn, false, false); slices.Contains(d, realtimeGuardDrift) {
			t.Errorf("guard %s, judged as disabled: %q", k.name, d)
		}
		if _, err := EnsureRealtimeGuard(ctx, conn); err != nil {
			t.Fatalf("the guard's ensure after %s: %v", k.name, err)
		}
		if d := diffOf(t, conn, true, false); len(d) != 0 {
			t.Errorf("after the ensure (%s): %q", k.name, d)
		}
		if got := subAs(c, "supapace_realtime", "postgres"); got == "ok" {
			t.Errorf("after the ensure (%s): a postgres subscription was taken", k.name)
		}
	}
	if err := DisableRealtime(ctx, fresh()); err != nil {
		t.Fatal(err)
	}
	if ok, err := realtimeGuarded(ctx, fresh()); err != nil || !ok {
		t.Errorf("the guard after the disable: %t %v", ok, err)
	}
}

// TestRealtime_GuardFunctionIsMadeAnew: the guard's function is the one its
// own query makes. Whatever routine of the name and arguments another role
// made first is dropped, not replaced: nothing of it stays, the function is
// supabase_admin's and the constraint calls it, with routines of the name
// and other arguments beside it. The query is all or nothing: when the
// constraint cannot be made (a call of the name is ambiguous) or the routine
// there cannot be dropped (a view depends on it), everything stays as it was.
func TestRealtime_GuardFunctionIsMadeAnew(t *testing.T) {
	c, fresh := realtimeCluster(t)
	ctx := context.Background()
	if _, err := EnableRealtime(ctx, fresh(), loginVerifier(t), false); err != nil {
		t.Fatal(err)
	}
	adm := fresh()
	c.exec(adm, "create table public.sp_items (id int)")
	const fn = "select coalesce((select p.oid::text || ' ' || p.proowner::regrole::text || ' ' || p.provolatile::text from pg_catalog.pg_proc p " +
		"where p.oid = pg_catalog.to_regprocedure('realtime.supapace_role_ok(regrole, boolean)')), '')"
	const guard = "select pg_catalog.count(*)::text from pg_catalog.pg_constraint where conname = 'supapace_rt_role'"
	for _, k := range []struct {
		name, stmt, after string
		refused           bool
	}{
		{name: "a function with definer's rights", stmt: "create function realtime.supapace_role_ok(r regrole, refuse boolean) returns boolean " +
			"language sql security definer as 'select true'"},
		{name: "a function of another result and argument names", stmt: "create function realtime.supapace_role_ok(a regrole, b boolean) returns int language sql as 'select 1'"},
		{name: "a procedure", stmt: "create procedure realtime.supapace_role_ok(r regrole, refuse boolean) language sql as 'select 1'"},
		{name: "functions of other arguments beside it", stmt: "create function realtime.supapace_role_ok(r regrole, variadic x boolean[]) returns boolean " +
			"language sql as 'select true'; create function realtime.supapace_role_ok(r oid, refuse boolean) returns boolean language sql as 'select true'; " +
			"create function realtime.supapace_role_ok(r regrole, refuse boolean) returns boolean language sql as 'select true'",
			after: "drop function realtime.supapace_role_ok(regrole, boolean[]), realtime.supapace_role_ok(oid, boolean)"},
		{name: "a function whose defaults make a call ambiguous", stmt: "create function realtime.supapace_role_ok(r regrole, refuse boolean, x int default 0) " +
			"returns boolean language sql as 'select true'; create function realtime.supapace_role_ok(r regrole, refuse boolean) returns boolean " +
			"language sql security definer as 'select true'", after: "drop function realtime.supapace_role_ok(regrole, boolean, int)", refused: true},
	} {
		c.exec(adm, "alter table realtime.subscription drop constraint supapace_rt_role")
		c.exec(adm, "drop routine realtime.supapace_role_ok(regrole, boolean)")
		c.mustAs("supapace_realtime", k.stmt)
		was := c.str(adm, fn)
		if !strings.HasSuffix(was, " supapace_realtime v") {
			t.Fatalf("control (%s): the routine before the ensure: %q", k.name, was)
		}
		made, err := EnsureRealtimeGuard(ctx, fresh())
		if k.refused {
			if now := c.str(adm, fn); err == nil || made || now != was || c.str(adm, guard) != "0" {
				t.Errorf("the ensure over %s: made %t, %v; the routine was %q and is %q", k.name, made, err, was, now)
			}
			c.exec(adm, k.after)
			made, err = EnsureRealtimeGuard(ctx, fresh())
		}
		if err != nil || !made {
			t.Fatalf("the ensure over %s: made %t, %v", k.name, made, err)
		}
		now := c.str(adm, fn)
		if !strings.HasSuffix(now, " supabase_admin s") || strings.Fields(now)[0] == strings.Fields(was)[0] {
			t.Errorf("over %s: the function was %q and is %q", k.name, was, now)
		}
		if d := diffOf(t, fresh(), true, false); len(d) != 0 {
			t.Errorf("drift after the ensure over %s: %q", k.name, d)
		}
		if got := subAs(c, "supapace_realtime", "postgres"); got == "ok" {
			t.Errorf("after the ensure over %s a postgres subscription was taken", k.name)
		}
		if got := subAs(c, "supapace_realtime", "anon"); got != "ok" {
			t.Errorf("control: after the ensure over %s, anon: %s", k.name, got)
		}
		if k.after != "" && !k.refused {
			c.exec(adm, k.after)
		}
	}

	// A function something else depends on, and not as made.
	c.exec(adm, "alter function realtime.supapace_role_ok(regrole, boolean) volatile")
	c.exec(adm, "create view public.sp_uses as select realtime.supapace_role_ok(pg_catalog.to_regrole('anon'), false)")
	was := c.str(adm, fn)
	if made, err := EnsureRealtimeGuard(ctx, fresh()); err == nil || made {
		t.Fatalf("the ensure over a function a view depends on: made %t, %v", made, err)
	}
	if now := c.str(adm, fn); now != was || !strings.HasSuffix(now, " supabase_admin v") || c.str(adm, guard) != "1" {
		t.Errorf("after an ensure that failed: the function was %q and is %q, %s constraints", was, now, c.str(adm, guard))
	}
	c.exec(adm, "drop view public.sp_uses")
	if made, err := EnsureRealtimeGuard(ctx, fresh()); err != nil || !made {
		t.Fatalf("control: the ensure without the view: made %t, %v", made, err)
	}
	if d := diffOf(t, fresh(), true, false); len(d) != 0 {
		t.Errorf("drift after the last ensure: %q", d)
	}
}

// A database restored to before Realtime's enable has no realtime schema:
// with Realtime on, the assertion reports it as drift and does not fail
// (its statements must not name a table that is not there).
func TestAssertSvc_RealtimeOnWithoutTheSchemaIsDrift(t *testing.T) {
	c := startCluster(t)
	got, err := AssertSvc(context.Background(), c.dial("supabase_admin"), SvcExpect{Realtime: true})
	if err != nil {
		t.Fatalf("assert: %v", err)
	}
	var lines []string
	for _, r := range got {
		if r.Name == "svc-realtime" {
			lines = append(lines, r.Detail)
		}
	}
	if !strings.Contains(strings.Join(lines, "\n"), "realtime.schema_migrations holds 0 rows") {
		t.Fatalf("svc-realtime drift: %q", lines)
	}
}
