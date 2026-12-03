package bootstrap

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// platformJobsSession is the clean-up's session as the agent opens it: the
// platform's dial with its session budget, and the two timeouts.
func (c *cluster) platformJobsSession(ctx context.Context) *pgx.Conn {
	c.t.Helper()
	tg := c.target("supabase_admin")
	tg.LockTimeout, tg.StatementTimeout = 2*time.Second, 10*time.Second
	conn, err := pgsock.Dial(ctx, tg)
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { conn.Close(context.Background()) })
	return conn
}

// TestDropReadOnlyJobs_PlatformSession_ManySessionsOfTheRole: the clean-up
// through the platform's own session (its budget included) completes while a
// job of the role runs and twelve sessions of the role reconnect throughout,
// as a dashboard in use does.
func TestDropReadOnlyJobs_PlatformSession_ManySessionsOfTheRole(t *testing.T) {
	c, adm := cronCluster(t)
	for range 12 {
		c.loopAs(roRole, "select pg_catalog.pg_sleep(30)")
	}
	c.mustAs(roRole, "select cron.schedule('ro-busy', '1 second', 'select pg_catalog.pg_sleep(5)')")
	c.waitWorkers(adm, 1, 20*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	js := c.platformJobsSession(ctx)
	t0 := time.Now()
	if err := DeleteReadOnlyJobs(ctx, js); err != nil {
		t.Fatalf("clean-up after %v: %v", time.Since(t0).Round(time.Millisecond), err)
	}
	if n := c.count(adm, "select count(*)::text from cron.job where username = $1", roRole); n != 0 {
		t.Fatalf("%d rows of the role left", n)
	}
}

// TestReadOnlyJobs_SecondEndingEndsASessionOpenedAfterTheFirst: a session of
// the role opened while the pass waits at its lock — after the first ending —
// is ended by the pass's second ending. The lock is held by a session of the
// test's until that session is there.
func TestReadOnlyJobs_SecondEndingEndsASessionOpenedAfterTheFirst(t *testing.T) {
	c, adm := cronCluster(t)
	holder := c.dial("supabase_admin")
	c.exec(holder, "begin")
	c.exec(holder, "lock table cron.job in row share mode")
	js, passes := c.jobsSession()
	c.exec(js, "set lock_timeout = '10s'")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- DeleteReadOnlyJobs(ctx, js) }()
	// The pass waits at its lock: its first ending has run.
	const atLock = "select count(*)::text from pg_catalog.pg_stat_activity where wait_event_type = 'Lock' and usename = 'supabase_admin'"
	for deadline := time.Now().Add(5 * time.Second); c.count(adm, atLock) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the pass did not reach its lock")
		}
	}
	late := make(chan string, 1)
	go func() {
		out, _ := c.psqlAs(roRole, "select pg_catalog.pg_advisory_lock(4107), pg_catalog.pg_sleep(30)")
		late <- out
	}()
	const lateIn = "select count(*)::text from pg_catalog.pg_locks where locktype = 'advisory' and objid = 4107 and granted"
	for deadline := time.Now().Add(5 * time.Second); c.count(adm, lateIn) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the late session did not start")
		}
	}
	c.exec(holder, "commit")
	if err := <-done; err != nil {
		t.Fatalf("clean-up: %v", err)
	}
	if n := len(passes()); n != 1 {
		t.Fatalf("%d passes: the session is to be ended by the first", n)
	}
	select {
	case out := <-late:
		if !strings.Contains(out, "terminating connection due to administrator command") {
			t.Fatalf("the late session ended otherwise: %s", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a session of the role opened after the pass's first ending outlived the pass")
	}
}

// TestReadOnlyLogin_GroupRolesCannotLogIn: every role the read-only login is
// a member of, directly or not, is a group role: none can log in.
func TestReadOnlyLogin_GroupRolesCannotLogIn(t *testing.T) {
	c := startCluster(t)
	adm := c.dial("supabase_admin")
	const q = `select coalesce(string_agg(rolname, ',' order by rolname) filter (where rolcanlogin), ''), count(*)::text
	  from pg_catalog.pg_roles where rolname <> $1 and pg_catalog.pg_has_role($1, oid, 'member')`
	ctx, cancel := pgsock.Stmt(context.Background(), pgsock.DefaultBudget)
	defer cancel()
	var login, n string
	if err := adm.QueryRow(ctx, q, roRole).Scan(&login, &n); err != nil {
		t.Fatal(pgsock.Clean(err))
	}
	if n == "0" {
		t.Fatal("control: the read-only login is a member of no role")
	}
	if login != "" {
		t.Fatalf("the read-only login is a member of roles that can log in: %s", login)
	}
}

// TestDeleteReadOnlyJobs_WorkerAtTheFirstEndingAlone: a worker ended at the
// first ending — no row deleted, nothing at the second ending — keeps the run
// going for the quiet time, and is the reason of a run that never gets clean.
func TestDeleteReadOnlyJobs_WorkerAtTheFirstEndingAlone(t *testing.T) {
	conn, log := passConn(t, func(i int) passReply {
		if i == 0 {
			return passReply{failAt: -1, ended1: []string{"pg_cron"}}
		}
		return cleanPass
	})
	if err := DeleteReadOnlyJobs(context.Background(), conn); err != nil {
		t.Fatal(err)
	}
	ps := log.passes()
	if len(ps) < 2 || ps[len(ps)-1].Sub(ps[0]) < 3*time.Second {
		t.Fatalf("%d passes, the last %v after the one that ended a worker", len(ps), ps[len(ps)-1].Sub(ps[0]))
	}
	conn, _ = passConn(t, func(int) passReply { return passReply{failAt: -1, ended1: []string{"pg_cron"}} })
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	err := DeleteReadOnlyJobs(ctx, conn)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "a worker was ended") {
		t.Fatalf("error %v", err)
	}
}

// TestDeleteReadOnlyJobs_NoTableAnswerElsewhereIsAnError: "no such table" and
// "no such schema" mean that the extension is absent only as the lock's
// answer, a division by zero that the table is not the extension's only as
// the check's; from any other statement of the pass (a trigger's error at the
// delete, say) they end the run with that error.
func TestDeleteReadOnlyJobs_NoTableAnswerElsewhereIsAnError(t *testing.T) {
	for code, own := range map[string]int{"42P01": lockAnswer, "3F000": lockAnswer, "22012": checkAnswer} {
		for _, at := range []int{1, lockAnswer, checkAnswer, deleteAnswer, 5} {
			if at == own {
				continue
			}
			conn, log := passConn(t, func(int) passReply { return passReply{failAt: at, code: code} })
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := DeleteReadOnlyJobs(ctx, conn)
			cancel()
			var se *pgsock.ServerError
			if err == nil || !errors.As(err, &se) || se.Code != code {
				t.Fatalf("%s at statement %d: %v", code, at, err)
			}
			if n := len(log.passes()); n != 1 {
				t.Fatalf("%s at statement %d: %d passes", code, at, n)
			}
		}
	}
}

// TestDropReadOnlyJobs_TimeoutsOverrideRoleAndDatabaseSettings: the two
// timeouts of the clean-up's session are in force whatever the login role
// and the database set for them.
func TestDropReadOnlyJobs_TimeoutsOverrideRoleAndDatabaseSettings(t *testing.T) {
	c := startCluster(t)
	adm := c.dial("supabase_admin")
	c.exec(adm, "alter role supabase_admin set lock_timeout = 0")
	c.exec(adm, "alter role supabase_admin set statement_timeout = 0")
	c.exec(adm, "alter database postgres set lock_timeout = '1h'")
	c.exec(adm, "alter role supabase_admin in database postgres set statement_timeout = '1h'")
	js := c.platformJobsSession(context.Background())
	if got := c.str(js, "select current_setting('lock_timeout') || ' ' || current_setting('statement_timeout')"); got != "2s 10s" {
		t.Fatalf("settings %q", got)
	}
}

// TestDeleteReadOnlyJobs_QuietTimeCountsFromTheAnswers: the quiet time runs
// from when the answers of the pass that ended a worker were read, not from
// when that pass was sent — a pass can wait two seconds at its lock.
func TestDeleteReadOnlyJobs_QuietTimeCountsFromTheAnswers(t *testing.T) {
	const held = 1500 * time.Millisecond
	conn, log := passConn(t, func(i int) passReply {
		if i == 0 {
			return passReply{failAt: -1, ended1: []string{"pg_cron"}, delay: held}
		}
		return cleanPass
	})
	if err := DeleteReadOnlyJobs(context.Background(), conn); err != nil {
		t.Fatal(err)
	}
	ps := log.passes()
	if d := ps[len(ps)-1].Sub(ps[0]); d < held+3*time.Second {
		t.Fatalf("the clean pass began %v after the pass that ended a worker was sent: less than 3 s after its answers", d)
	}
}

// TestDeleteReadOnlyJobs_LostConnectionIsNotADeadline: a connection lost
// inside a pass, with time left, ends the run with the connection's error:
// not a deadline, and not worded as a run that found no clean pass.
func TestDeleteReadOnlyJobs_LostConnectionIsNotADeadline(t *testing.T) {
	conn, _ := passConn(t, func(int) passReply { return passReply{failAt: 2, hangup: true} })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := DeleteReadOnlyJobs(ctx, conn)
	if err == nil || errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "last pass") ||
		strings.Contains(err.Error(), "%!") {
		t.Fatalf("error %v", err)
	}
}

// TestAssertReadOnlyVerifier_WholeValueAndBoundedRead: the stored value
// passes only when it equals the platform's verifier as a whole — a part of
// it, or it with something appended, is the finding — and the statement
// reads at most 512 characters of what is stored.
func TestAssertReadOnlyVerifier_WholeValueAndBoundedRead(t *testing.T) {
	if !strings.Contains(sqlReadOnlyVerifier, "pg_catalog.left(rolpassword, 512)") {
		t.Fatalf("the read is not bounded: %s", sqlReadOnlyVerifier)
	}
	s, _ := roSecrets(t)
	mine, err := pgsock.ScramVerifier(s.ReadOnlyPassword, s.ScramSalts[roRole])
	if err != nil {
		t.Fatal(err)
	}
	for name, stored := range map[string]string{
		"its first half": mine[:len(mine)/2],
		"its scheme":     mine[:strings.IndexByte(mine, '$')+1],
		"empty":          "",
		"with a suffix":  mine + "A",
		"twice":          mine + mine,
	} {
		conn, _ := recordingConn(t, func(sql string) ([]uint32, [][]string) {
			if sql != sqlReadOnlyVerifier {
				return nil, nil
			}
			return []uint32{25}, [][]string{{stored}}
		})
		r, err := AssertReadOnlyVerifier(context.Background(), conn, s)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(r) != 1 || r[0].Name != "service-passwords" || !strings.Contains(r[0].Detail, "differs") {
			t.Errorf("%s: findings %+v", name, r)
		}
	}
}

// lookAlikeJobTable makes, as postgres, a table cron.job of the scheduler's
// two columns that the clean-up reads, with a row of the read-only login,
// and a trigger on it that records each statement that deletes from it in
// public.t_marker.
func (c *cluster) lookAlikeJobTable(pg *pgx.Conn) {
	c.t.Helper()
	for _, s := range []string{
		"create schema cron",
		"create table cron.job (jobid bigint, username text)",
		"insert into cron.job values (1, '" + roRole + "')",
		"create table public.t_marker (at timestamptz)",
		"create function public.t_mark() returns trigger language plpgsql as $$ begin insert into public.t_marker values (pg_catalog.now()); return null; end $$",
		"create trigger t_mark before delete on cron.job for each statement execute function public.t_mark()",
	} {
		c.exec(pg, s)
	}
}

// TestDeleteReadOnlyJobs_OnlyTheExtensionsTable: the clean-up deletes the
// read-only login's rows from the scheduler extension's own table and from
// no other relation named cron.job. A table of that name that is not the
// extension's (never installed, or dropped and the name made again) keeps
// its rows, nothing of it runs in the platform's session, the run ends
// without error, and the drift check names it. Such a table has no
// scheduler reading it: its rows run nothing as the read-only login.
func TestDeleteReadOnlyJobs_OnlyTheExtensionsTable(t *testing.T) {
	ctx := context.Background()
	t.Run("the extension's", func(t *testing.T) {
		c, adm := cronCluster(t)
		c.mustAs(roRole, "select cron.schedule('ro-own', '59 seconds', 'select 1')")
		if err := DeleteReadOnlyJobs(ctx, c.platformJobsSession(ctx)); err != nil {
			t.Fatal(err)
		}
		if n := c.count(adm, "select count(*)::text from cron.job where username = $1", roRole); n != 0 {
			t.Fatalf("%d rows of the role left", n)
		}
		c.wantFindings(c.assert(adm))
	})
	lookAlike := func(t *testing.T, c *cluster) {
		adm := c.dial("supabase_admin")
		c.lookAlikeJobTable(c.dial("postgres"))
		if err := DeleteReadOnlyJobs(ctx, c.platformJobsSession(ctx)); err != nil {
			t.Fatal(err)
		}
		if got := c.str(adm, "select count(*)::text || ' ' || (select count(*) from public.t_marker)::text from cron.job where username = $1", roRole); got != "1 0" {
			t.Fatalf("rows of the role, statements recorded: %s; want 1 0", got)
		}
		c.wantFindings(c.assert(adm), checkScheduledJobs)
	}
	t.Run("never installed", func(t *testing.T) {
		lookAlike(t, startCluster(t))
	})
	t.Run("dropped and made again", func(t *testing.T) {
		c, _ := cronCluster(t)
		c.exec(c.dial("postgres"), "drop extension pg_cron")
		lookAlike(t, c)
	})
}

// TestDeleteReadOnlyJobs_TheLockHoldsTheCheck: while a pass holds the job
// table after its lock and check, a change to the table's triggers, its
// owner or the extension waits for the pass's transaction (the other
// session's lock timeout ends it), even from a superuser.
func TestDeleteReadOnlyJobs_TheLockHoldsTheCheck(t *testing.T) {
	c, adm := cronCluster(t)
	pass := c.dial("supabase_admin")
	c.exec(pass, "begin")
	c.exec(pass, sqlLockJobs)
	if got := c.str(pass, sqlCheckJobs+"::text"); got != "1" {
		t.Fatalf("control: the check answers %q", got)
	}
	other := c.rawDial("supabase_admin", map[string]string{"lock_timeout": "500ms", "search_path": "pg_catalog"})
	c.exec(adm, "create function public.t_noop() returns trigger language plpgsql as $$ begin return null; end $$")
	for _, s := range []string{
		"create trigger t_noop before delete on cron.job for each statement execute function public.t_noop()",
		"alter table cron.job owner to postgres",
		"drop extension pg_cron",
	} {
		_, err := other.Exec(context.Background(), s)
		var se *pgconn.PgError
		if !errors.As(err, &se) || se.Code != "55P03" {
			t.Fatalf("%s: %v, want a lock timeout", s, err)
		}
	}
	c.exec(pass, "commit")
	if _, err := other.Exec(context.Background(), "alter table cron.job owner to postgres"); err != nil {
		t.Fatalf("control: after the pass: %v", err)
	}
}

// TestJobTableCheck_IsOfTheTableThePassLocked: the check passes only for the
// relation the pass holds its lock on. The lock is on a relation and the
// check reads the name anew: when the name is another table's by then, the
// extension's own included, the check fails as it does for any relation that
// is not the extension's, and nothing after it runs.
func TestJobTableCheck_IsOfTheTableThePassLocked(t *testing.T) {
	ctx := context.Background()
	c, adm := cronCluster(t)
	pg := c.dial("postgres")
	c.exec(pg, "drop extension pg_cron")
	c.lookAlikeJobTable(pg)
	pass := c.platformJobsSession(ctx)
	c.exec(pass, sqlBegin)
	c.exec(pass, sqlLockJobs)
	c.exec(pg, "alter schema cron rename to t_cron")
	c.exec(pg, "create extension pg_cron")
	if got := c.str(adm, "select ("+sqlJobTableIsTheExtensions+")::text"); got != "true" {
		t.Fatalf("control: the extension's table reads %s", got)
	}
	_, err := pass.Exec(ctx, sqlCheckJobs)
	var se *pgconn.PgError
	if !errors.As(err, &se) || se.Code != "22012" {
		t.Fatalf("the check of a table the pass did not lock: %v, want 22012", err)
	}
	c.exec(pass, sqlRollback)
	c.exec(pass, sqlBegin)
	c.exec(pass, sqlLockJobs)
	if got := c.str(pass, sqlCheckJobs+"::text"); got != "1" {
		t.Fatalf("control: locked first, the check answers %q", got)
	}
	c.exec(pass, sqlRollback)
}

// TestJobTableCheck_EachConditionOnTheExtensionsTable: the extension's own
// table passes the check; each one change of it (made by a superuser, undone
// after) fails it.
func TestJobTableCheck_EachConditionOnTheExtensionsTable(t *testing.T) {
	c, adm := cronCluster(t)
	const q = "select coalesce(" + sqlJobTableIsTheExtensions + ", false)::text"
	if got := c.str(adm, q); got != "true" {
		t.Fatalf("control: the extension's table: %s", got)
	}
	c.exec(adm, "create function public.t_noop() returns trigger language plpgsql as $$ begin return null; end $$")
	for _, s := range []string{
		"alter table cron.job owner to postgres",
		"alter schema cron owner to postgres",
		"grant insert on cron.job to postgres",
		"grant trigger on cron.job to public",
		"grant update (command) on cron.job to postgres",
		"create trigger t_noop before delete on cron.job for each statement execute function public.t_noop()",
		"create rule t_rule as on delete to cron.job do also select 1",
		"create table cron.t_child () inherits (cron.job)",
		"alter extension pg_cron drop table cron.job",
	} {
		c.exec(adm, "begin")
		c.exec(adm, s)
		got := c.str(adm, q)
		c.exec(adm, "rollback")
		if got != "false" {
			t.Errorf("after %q the check answers %s", s, got)
		}
	}
	if got := c.str(adm, q); got != "true" {
		t.Fatalf("control: after the changes were undone: %s", got)
	}
}
