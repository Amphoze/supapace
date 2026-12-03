package bootstrap

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

// The clean-up of the read-only role's sessions and scheduled jobs. One pass
// is one transaction of eight statements sent as one query: the role's
// backends ended (every session and every background worker of the role,
// and with them any lock one of them holds), the job table locked under the
// session's lock timeout, the locked table checked to be the extension's own
// (catalog reads only), the role's rows deleted, the activity snapshot
// cleared (the server reads the activity view once in a transaction, so the
// second ending would otherwise list the first's backends again), the role's
// backends ended again, commit. Ending a backend is not undone by a rollback.
const (
	sqlBegin       = "begin"
	sqlEndReadOnly = "select backend_type, pg_catalog.pg_terminate_backend(pid) from pg_catalog.pg_stat_activity where usename = 'supabase_read_only_user'"
	sqlLockJobs    = "lock table cron.job in exclusive mode"
	// The check fails the transaction (division by zero) unless the relation
	// named cron.job is the scheduler's own table: a plain table, neither a
	// partition nor an inheritance parent or child, without rules, a member of
	// extension pg_cron; it, its schema and the extension owned by superusers;
	// no privilege but SELECT held on it or its columns by a role without
	// superuser; every trigger not made by the server itself calling a C
	// function owned by a superuser. A failed check ends the pass as a missing
	// table does: nothing after it runs. The lock is held until the commit and
	// conflicts with every change to the table, its triggers, rules, owner or
	// membership. The check also requires that the relation it read is the one
	// this session holds that lock on: the lock is on a relation, the check and
	// the delete each read the name anew, and a schema can be renamed without
	// a lock on its tables. A name that passes is of a table locked here in a
	// schema a superuser owns, so it is the same table at the delete.
	sqlCheckJobs = "select pg_catalog.int4div(1, pg_catalog.int4(coalesce(" + sqlJobTableIsTheExtensions + " and " + sqlJobTableIsLocked + ", false)))"
	// sqlJobTableIsLocked is true when this session holds the exclusive lock on
	// the relation named cron.job, read in the check's own snapshot.
	sqlJobTableIsLocked = "exists (select from pg_catalog.pg_locks l join pg_catalog.pg_class c on c.oid = l.relation" +
		" join pg_catalog.pg_namespace n on n.oid = c.relnamespace where n.nspname = 'cron' and c.relname = 'job'" +
		" and l.locktype = 'relation' and l.pid = pg_catalog.pg_backend_pid() and l.mode = 'ExclusiveLock' and l.granted)"
	// The delete takes the rows of the login and of the predefined roles the
	// baseline makes it a member of, directly or through them (a session that
	// changed its current role schedules under that role's name): one fixed
	// list, never read from the catalogue. At most 100,000 rows a pass (a
	// labelled default, not measured): every committed pass makes progress.
	sqlDeleteReadOnlyJobs = "delete from cron.job where jobid in (select jobid from cron.job where username in (" +
		"'supabase_read_only_user', 'pg_monitor', 'pg_read_all_data', 'pg_read_all_settings', 'pg_read_all_stats', " +
		"'pg_stat_scan_tables') limit 100000)"
	sqlClearActivity    = "select pg_catalog.pg_stat_clear_snapshot()"
	sqlCommit           = "commit"
	sqlRollback         = "rollback"
	sqlReadOnlyJobsPass = sqlBegin + ";\n" + sqlEndReadOnly + ";\n" + sqlLockJobs + ";\n" + sqlCheckJobs + ";\n" + sqlDeleteReadOnlyJobs + ";\n" +
		sqlClearActivity + ";\n" + sqlEndReadOnly + ";\n" + sqlCommit

	// The read-only login's stored verifier, at most 512 characters of it.
	sqlReadOnlyVerifier = "select pg_catalog.left(rolpassword, 512) from pg_catalog.pg_authid where rolname = 'supabase_read_only_user' limit 2"
)

// sqlJobTableNotTheExtensions is true when a relation named cron.job is there
// and is not the extension's own: the drift check's read.
const sqlJobTableNotTheExtensions = "select " + sqlJobTableIsTheExtensions + " is false"

// sqlJobTableIsTheExtensions is true when the relation named cron.job is the
// scheduler extension's own table as sqlCheckJobs states it, false when it is
// another relation, null when there is none. Catalog reads only.
const sqlJobTableIsTheExtensions = "(select c.relkind = 'r' and not c.relispartition and o.rolsuper and so.rolsuper" +
	" and coalesce(eo.rolsuper, false)" +
	" and exists (select from pg_catalog.pg_depend d where d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass" +
	" and d.objid = c.oid and d.refclassid = 'pg_catalog.pg_extension'::pg_catalog.regclass and d.refobjid = e.oid and d.deptype = 'e')" +
	" and not exists (select from pg_catalog.pg_inherits i where i.inhrelid = c.oid or i.inhparent = c.oid)" +
	" and not exists (select from pg_catalog.pg_rewrite w where w.ev_class = c.oid)" +
	" and not exists (select from pg_catalog.aclexplode(c.relacl) a left join pg_catalog.pg_roles g on g.oid = a.grantee" +
	" where a.privilege_type <> 'SELECT' and not coalesce(g.rolsuper, false))" +
	" and not exists (select from pg_catalog.pg_attribute t cross join pg_catalog.aclexplode(t.attacl) a" +
	" left join pg_catalog.pg_roles g on g.oid = a.grantee where t.attrelid = c.oid and a.privilege_type <> 'SELECT' and not coalesce(g.rolsuper, false))" +
	" and not exists (select from pg_catalog.pg_trigger r join pg_catalog.pg_proc p on p.oid = r.tgfoid" +
	" join pg_catalog.pg_language l on l.oid = p.prolang left join pg_catalog.pg_roles po on po.oid = p.proowner" +
	" where r.tgrelid = c.oid and not r.tgisinternal and not (l.lanname = 'c' and coalesce(po.rolsuper, false)))" +
	" from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid = c.relnamespace" +
	" join pg_catalog.pg_roles o on o.oid = c.relowner join pg_catalog.pg_roles so on so.oid = n.nspowner" +
	" left join pg_catalog.pg_extension e on e.extname = 'pg_cron' left join pg_catalog.pg_roles eo on eo.oid = e.extowner" +
	" where n.nspname = 'cron' and c.relname = 'job')"

const (
	passEvery = 100 * time.Millisecond // between two passes of a run
	// workerQuiet: a clean pass begins this long after the last pass that ended
	// a worker or deleted a row. The scheduler takes a deleted row into account
	// only at the top of its loop, whose wait is capped at 1 s, and a worker it
	// launched from its old list is listed under the role once its start-up has
	// finished: one loop plus the launch, with about 2 s of margin.
	workerQuiet  = 3 * time.Second
	passAnswers  = 8      // the statements of a pass
	jobsBound    = 100000 // the delete's limit: a pass that deleted this many made progress
	lockAnswer   = 2      // the lock's place among them
	checkAnswer  = 3      // the check's
	deleteAnswer = 4      // the delete's
	endAnswer2   = 6      // the second ending's
)

// The reasons a pass was not clean.
const (
	reasonLock    = "the lock was not granted"
	reasonWorker  = "a worker was ended"
	reasonDeleted = "a row was deleted"
	reasonQuiet   = "a worker was ended or a row deleted less than 3 s before"
)

// DeleteReadOnlyJobs ends the read-only role's sessions and workers and
// deletes its scheduled jobs (c: a session as supabase_admin with the
// clean-up's lock and statement timeouts, triggers on). It repeats the pass,
// passEvery apart, until a clean one: the lock granted, no row deleted, no
// backend other than a client session ended at either ending, and begun at
// least workerQuiet after the answers of the last pass of the run that ended
// one or deleted a row were read: until its commit a pass's rows are still
// in the scheduler's cache, which can launch a worker that the next pass
// does not list yet. A lock not granted (55P03) is repeated; the transaction is
// closed before the next pass. No such table or no such schema (42P01,
// 3F000: the extension is not there) at the lock: the first ending has run,
// the transaction is rolled back and the run is done; a locked table that is
// not the extension's own (the check) is the same. Any other error ends
// the run at once. A ctx that ends first is an error with the last pass's
// reason. What the cluster answers decides only whether to repeat.
func DeleteReadOnlyJobs(ctx context.Context, c *pgx.Conn) error {
	var lastFound time.Time // when the answers of the last pass that ended a worker or deleted a row were read
	reason := "none answered"
	deleted := false // a committed pass of this run deleted its full bound
	cut := func(err error) error {
		if deleted {
			return fmt.Errorf("%w: last pass: %s: %w", ErrCleanupProgress, reason, err)
		}
		return fmt.Errorf("bootstrap: read-only jobs: last pass: %s: %w", reason, err)
	}
	for {
		start := time.Now()
		ans, status, err := pipeSQL(ctx, c, sqlReadOnlyJobsPass)
		if err == nil && status != 'I' {
			err = execSQL(ctx, c, sqlRollback)
		}
		if err != nil {
			if ctx.Err() != nil {
				return cut(ctx.Err())
			}
			return fmt.Errorf("bootstrap: read-only jobs: %w", err)
		}
		r, worker, err := judgePass(ans)
		switch {
		case errors.Is(err, errNoTable):
			return nil
		case err != nil:
			return fmt.Errorf("bootstrap: read-only jobs: %w", err)
		}
		if worker || r == reasonDeleted {
			lastFound = time.Now()
		}
		deleted = deleted || len(ans) == passAnswers && pgconn.NewCommandTag(ans[deleteAnswer].tag).RowsAffected() == jobsBound
		if r == "" && !lastFound.IsZero() && start.Sub(lastFound) < workerQuiet {
			r = reasonQuiet
		}
		if r == "" {
			return nil
		}
		reason = r
		if err := sleep(ctx, passEvery); err != nil {
			return cut(err)
		}
	}
}

// ErrCleanupProgress wraps the error of a run cut at its deadline after a
// committed pass deleted its full bound: progress, not failure — the next run
// goes on from there. A run that deleted fewer is a failure, backed off as any:
// rows that keep arriving one by one never earn a run every round.
var ErrCleanupProgress = errors.New("bootstrap: read-only jobs: rows were deleted before the run was cut")

var errNoTable = errors.New("no job table")

// judgePass reads one pass's answers: why it was not clean ("" when it
// found nothing) and whether an ending ended a backend other than a client
// session; errNoTable, or the error that ends the run.
func judgePass(ans []answer) (reason string, worker bool, err error) {
	for i, a := range ans {
		if i == 1 || i == endAnswer2 {
			for _, ty := range a.first {
				worker = worker || ty != "client backend"
			}
		}
		if a.err == nil {
			continue
		}
		var se *pgsock.ServerError
		switch {
		case i == lockAnswer && errors.As(a.err, &se) && se.Code == "55P03":
			return reasonLock, worker, nil
		case i == lockAnswer && errors.As(a.err, &se) && (se.Code == "42P01" || se.Code == "3F000"),
			i == checkAnswer && errors.As(a.err, &se) && se.Code == "22012":
			return "", worker, errNoTable
		}
		return "", worker, a.err
	}
	switch {
	case len(ans) != passAnswers:
		return "", worker, fmt.Errorf("%d answers to a pass of %d statements", len(ans), passAnswers)
	case worker:
		return reasonWorker, true, nil
	case pgconn.NewCommandTag(ans[deleteAnswer].tag).RowsAffected() != 0:
		return reasonDeleted, false, nil
	}
	return "", false, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// answer is the server's answer to one statement of a pipelined query: the
// first column of its rows and its command tag, or its refusal.
type answer struct {
	first []string
	tag   string
	err   error
}

// pipeSQL sends sql, constant statements separated by semicolons, as one
// query under one statement budget: every statement is written before any
// answer is read. It returns each statement's answer, in order, as far as
// the server answered, and the transaction status the server reported last.
// A refusal is the answer of its statement; err is reserved for the session.
func pipeSQL(ctx context.Context, c *pgx.Conn, sql string) (ans []answer, status byte, err error) {
	sctx, cancel := pgsock.Stmt(ctx, pgsock.DefaultBudget)
	defer cancel()
	pc := c.PgConn()
	pc.Frontend().Send(&pgproto3.Query{String: sql})
	if err := pc.Frontend().Flush(); err != nil {
		return nil, 0, pgsock.Clean(err)
	}
	var cur answer
	for {
		msg, err := pc.ReceiveMessage(sctx)
		if err != nil {
			pc.Close(context.Background()) // the session's state is unknown: it is not used again
			return nil, 0, pgsock.Clean(err)
		}
		switch m := msg.(type) {
		case *pgproto3.RowDescription:
			cur = answer{}
		case *pgproto3.DataRow:
			if len(m.Values) > 0 {
				cur.first = append(cur.first, string(m.Values[0]))
			}
		case *pgproto3.CommandComplete:
			cur.tag = string(m.CommandTag)
			ans, cur = append(ans, cur), answer{}
		case *pgproto3.EmptyQueryResponse:
			ans, cur = append(ans, answer{}), answer{}
		case *pgproto3.ErrorResponse:
			ans, cur = append(ans, answer{err: pgsock.Clean(pgconn.ErrorResponseToPgError(m))}), answer{}
		case *pgproto3.ReadyForQuery:
			return ans, m.TxStatus, nil
		}
	}
}

// SetReadOnlyVerifier sets the read-only login's password to the verifier
// of s.ReadOnlyPassword as the session's first statement: the verifier is
// computed first (the four passwords must differ) and sent through
// setVerifier, in the one form of the platform's password statements.
func SetReadOnlyVerifier(ctx context.Context, c *pgx.Conn, s Secrets) error {
	if s.ReadOnlyPassword == "" {
		return errors.New("bootstrap: no password for supabase_read_only_user")
	}
	vs, err := verifiers(s)
	if err != nil {
		return err
	}
	v := vs[slices.IndexFunc(vs, func(v roleVerifier) bool { return v.role == "supabase_read_only_user" })]
	if err := setVerifier(ctx, c, v.prefix, v.verifier); err != nil {
		return fmt.Errorf("bootstrap: password of %s: %w", v.role, err)
	}
	return nil
}

// AssertReadOnlyVerifier reports, under the check service-passwords, a
// verifier of the read-only login that is not the platform's: one stored
// while s.ReadOnlyPassword is empty, or one that differs from the verifier of
// that password with the platform's salt and count. No verifier passes.
// Nothing read is parsed: at most 512 characters are compared, in constant
// time, with the expected verifier. No verifier, salt or password reaches a
// finding.
func AssertReadOnlyVerifier(ctx context.Context, c *pgx.Conn, s Secrets) ([]nodecfg.CheckResult, error) {
	var want string
	if s.ReadOnlyPassword != "" {
		v, err := pgsock.ScramVerifier(s.ReadOnlyPassword, s.ScramSalts["supabase_read_only_user"])
		if err != nil {
			return nil, fmt.Errorf("bootstrap: verifier for supabase_read_only_user: %w", err)
		}
		want = v
	}
	r := &report{n: map[string]int{}}
	err := querySQL(ctx, c, sqlReadOnlyVerifier, nil, func(rows pgx.Rows) error {
		var got *string
		if err := rows.Scan(&got); err != nil || got == nil {
			return err
		}
		switch {
		case want == "":
			r.add(checkServicePasswords, "role supabase_read_only_user has a password, present without a platform secret")
		case subtle.ConstantTimeCompare([]byte(*got), []byte(want)) != 1:
			r.add(checkServicePasswords, "role supabase_read_only_user has a password that differs from the platform's")
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("bootstrap: assert %s: %w", checkServicePasswords, err)
	}
	return r.out, nil
}
