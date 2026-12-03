package bootstrap

import (
	"context"
	"errors"
	"fmt"

	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/jackc/pgx/v5"
)

// RealtimeMigrations is the number of rows of realtime.schema_migrations (0
// when the table is absent) and the server's major version: the dump the
// platform loads is the one of major 17, and only into a schema without it.
func RealtimeMigrations(ctx context.Context, c *pgx.Conn) (count, major int, err error) {
	var present bool
	err = querySQL(ctx, c, sqlRealtimeSchemaState, nil, func(rows pgx.Rows) error { return rows.Scan(&major, &present) })
	if err == nil && present {
		err = querySQL(ctx, c, sqlRealtimeMigrationCount, nil, func(rows pgx.Rows) error { return rows.Scan(&count) })
	}
	if err != nil {
		return 0, 0, fmt.Errorf("bootstrap: realtime migrations: %w", err)
	}
	return count, major / 10000, nil
}

// EnableRealtime prepares a cluster whose realtime schema is loaded for the
// shared Realtime (a session as supabase_admin), in this order: the lines of
// the schema's dump that a cluster made by bootstrap skips (the admin role's
// memberships of anon and authenticated, its search_path, its right to set
// log_min_messages); Realtime's login with the verifier v, its attributes and
// connection limit 15, and its three grants; the row-level security of
// realtime.messages forced with two policies by which Realtime's own login
// reads and writes messages only for itself, never while a token's claims
// are set; service_role granted to the admin role with serviceRole, revoked
// without; and the guard of realtime.subscription (ensureRealtimeGuard),
// which changes no row.
// Then it reads everything back: any difference is an error.
// Every statement is idempotent. The read-back is the cluster's word.
//
// drop reports that subscriptions already in place may hold a role the guard
// refuses (the guard was made now, or service_role was taken back now): the
// caller has Realtime drop the project's sockets, which removes them as
// Realtime's login. The platform's session reads no row of the realtime
// schema's tables: their owner is Realtime's admin role, which the project's
// own code may act as. drop is reported with an error too: what a session
// that failed later has already changed is not found again by the next.
func EnableRealtime(ctx context.Context, c *pgx.Conn, v string, serviceRole bool) (drop bool, err error) {
	drop, err = ensureRealtime(ctx, c, v, serviceRole)
	if err == nil {
		var d []string
		if d, err = realtimeDiff(ctx, c, true, serviceRole); err == nil && len(d) > 0 {
			err = errors.New(d[0])
		}
	}
	if err != nil {
		return drop, fmt.Errorf("bootstrap: realtime: %w", err)
	}
	return drop, nil
}

func ensureRealtime(ctx context.Context, c *pgx.Conn, v string, serviceRole bool) (drop bool, err error) {
	// Each statement is passed as its constant, one call each.
	err = execSQL(ctx, c, sqlRealtimeAdminAnon)
	if err == nil {
		err = execSQL(ctx, c, sqlRealtimeAdminAuthenticated)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlRealtimeAdminPath)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlRealtimeAdminLogLevel)
	}
	if err != nil {
		return false, err
	}
	err = execSQL(ctx, c, sqlCreateRealtimeLogin)
	if se := (*pgsock.ServerError)(nil); errors.As(err, &se) && se.Code == "42710" {
		err = nil // the role exists; its attributes are set next
	}
	if err == nil {
		err = setVerifier(ctx, c, sqlPasswordRealtime, v)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlRealtimeLoginMember)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlRealtimeLoginMigrations)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlRealtimeLoginCreate)
	}
	if err != nil {
		return false, err
	}
	// Each step leaves private messages refused, never open: the force first,
	// then each policy made again.
	err = execSQL(ctx, c, sqlRealtimeForceRLS)
	if err == nil {
		err = execSQL(ctx, c, sqlRealtimeDropInsert)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlRealtimeLoginInsert)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlRealtimeDropSelect)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlRealtimeLoginSelect)
	}
	if err != nil {
		return false, err
	}
	var granted bool
	if err = querySQL(ctx, c, sqlRealtimeServiceRoleGranted, nil, func(rows pgx.Rows) error { return rows.Scan(&granted) }); err != nil {
		return false, err
	}
	if serviceRole {
		err = execSQL(ctx, c, sqlRealtimeGrantServiceRole)
	} else {
		err = execSQL(ctx, c, sqlRealtimeRevokeServiceRole)
	}
	if err != nil {
		return false, err
	}
	made, err := ensureRealtimeGuard(ctx, c)
	return made || granted && !serviceRole, err
}

// ensureRealtimeGuard makes the guard of realtime.subscription when it is
// not exactly as made (its query takes the table's lock: only then), all of
// it or nothing; made reports that it did. It reads and changes no row: a
// subscription from before the guard, or whose role the login may no longer
// take (the opt-in taken back), stays until Realtime drops its socket.
func ensureRealtimeGuard(ctx context.Context, c *pgx.Conn) (made bool, err error) {
	ok, err := realtimeGuarded(ctx, c)
	if err == nil && !ok {
		err = execSQL(ctx, c, sqlRealtimeGuard)
	}
	return err == nil && !ok, err
}

// EnsureRealtimeGuard makes the guard of realtime.subscription on a cluster
// whose Realtime is on (a session as supabase_admin) and reads it back: what
// an enable makes of it, for a cluster enabled before the guard existed.
// made: as EnableRealtime's drop, the caller has Realtime drop the project's
// sockets; reported with an error too.
func EnsureRealtimeGuard(ctx context.Context, c *pgx.Conn) (made bool, err error) {
	// A schema not yet loaded (an enable under way, which makes the guard
	// itself) has nothing to guard.
	var loaded bool
	err = querySQL(ctx, c, sqlRealtimeSubscriptionLoaded, nil, func(rows pgx.Rows) error { return rows.Scan(&loaded) })
	if err == nil && !loaded {
		return false, nil
	}
	if err == nil {
		made, err = ensureRealtimeGuard(ctx, c)
	}
	if err == nil {
		var ok bool
		if ok, err = realtimeGuarded(ctx, c); err == nil && !ok {
			err = errors.New(realtimeGuardDrift)
		}
	}
	if err != nil {
		return made, fmt.Errorf("bootstrap: realtime guard: %w", err)
	}
	return made, nil
}

// realtimeGuarded reports whether the guard is exactly as made.
func realtimeGuarded(ctx context.Context, c *pgx.Conn) (ok bool, err error) {
	err = querySQL(ctx, c, sqlRealtimeGuardRead, []any{realtimeGuardBody}, func(rows pgx.Rows) error { return rows.Scan(&ok) })
	return ok, err
}

const realtimeGuardDrift = "realtime.subscription: the guard of a subscription's role is absent or differs"

// DisableRealtime ends Realtime's use of a cluster (a session as
// supabase_admin): its login may no longer log in and its sessions are ended,
// and service_role is revoked from the admin role. The realtime schema, its
// rows and the forced row-level security stay. Idempotent; nothing to do on a
// cluster without the login.
func DisableRealtime(ctx context.Context, c *pgx.Conn) error {
	exists, err := roleExists(ctx, c, "supapace_realtime")
	if err == nil && exists {
		err = execSQL(ctx, c, sqlRealtimeNoLogin)
		if err == nil {
			err = execSQL(ctx, c, sqlRealtimeEndSessions)
		}
	}
	if err == nil {
		err = execSQL(ctx, c, sqlRealtimeRevokeServiceRole)
	}
	if err != nil {
		return fmt.Errorf("bootstrap: realtime: %w", err)
	}
	return nil
}

// assertRealtime is the drift of Realtime's objects on a cluster: with on,
// where they differ from what EnableRealtime makes (serviceRole: the
// opt-in's grant); without, their leftovers: a login that can still log in,
// service_role still granted to the admin role.
func assertRealtime(ctx context.Context, c *pgx.Conn, on, serviceRole bool) ([]string, error) {
	return realtimeDiff(ctx, c, on, serviceRole)
}

// realtimeDiff reads Realtime's objects and returns one line per difference.
func realtimeDiff(ctx context.Context, c *pgx.Conn, on, serviceRole bool) ([]string, error) {
	var d []string
	var (
		loginN, loginMembers                                    int
		canLogin, attrs, svc, svcInherit, anon, authd, path, ll bool
		migrations, grants                                      bool
		member                                                  *string
		count                                                   *int
	)
	err := querySQL(ctx, c, sqlRealtimeRoles, nil, func(rows pgx.Rows) error {
		return rows.Scan(&loginN, &canLogin, &attrs, &member, &loginMembers, &svc, &svcInherit, &anon, &authd, &path, &ll, &migrations, &grants)
	})
	if err != nil {
		return nil, err
	}
	if svc != (on && serviceRole) {
		d = append(d, fmt.Sprintf("service_role granted to supabase_realtime_admin: %t, expected %t", svc, on && serviceRole))
	} else if svcInherit {
		d = append(d, "service_role is granted to supabase_realtime_admin with the inherit option")
	}
	if !on {
		if loginN == 1 && canLogin {
			d = append(d, "role supapace_realtime can log in")
		}
		return d, nil
	}
	switch {
	case loginN != 1:
		d = append(d, "role supapace_realtime is absent")
	case !canLogin || !attrs:
		d = append(d, "role supapace_realtime: expected login, replication and connection limit 15 alone")
	}
	if loginN == 1 && deref(member) != "supabase_realtime_admin inherit=true set=true admin=false" {
		d = append(d, "role supapace_realtime has the memberships "+q(deref(member)))
	}
	if loginMembers > 0 {
		d = append(d, fmt.Sprintf("role supapace_realtime has %d members", loginMembers))
	}
	if loginN == 1 && !grants {
		d = append(d, "role supapace_realtime lacks a grant on realtime.schema_migrations or on database postgres")
	}
	if !anon || !authd || !path || !ll {
		d = append(d, "role supabase_realtime_admin lacks a line of the realtime schema's dump")
	}
	n := 0
	err = querySQL(ctx, c, sqlRealtimeMessages, []any{realtimeLoginCheck}, func(rows pgx.Rows) error {
		n++
		var rls, force, ins, sel bool
		if err := rows.Scan(&rls, &force, &ins, &sel); err != nil {
			return err
		}
		if !rls || !force {
			d = append(d, "realtime.messages: row-level security is not forced")
		}
		if !ins || !sel {
			d = append(d, "realtime.messages: a policy of Realtime's login is absent or differs")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if n != 1 {
		d = append(d, "realtime.messages is absent")
	}
	// Counted apart: a statement naming the table fails to parse without it
	// (a database restored to before the enable has none).
	if migrations {
		err = querySQL(ctx, c, sqlRealtimeMigrationCount, nil, func(rows pgx.Rows) error { return rows.Scan(&count) })
		if err != nil {
			return nil, err
		}
	}
	if !migrations || deref(count) != realtimeMigrations {
		d = append(d, fmt.Sprintf("realtime.schema_migrations holds %d rows, expected %d", deref(count), realtimeMigrations))
	}
	if ok, err := realtimeGuarded(ctx, c); err != nil {
		return nil, err
	} else if !ok {
		d = append(d, realtimeGuardDrift)
	}
	return d, nil
}

// realtimeGuardBody is the guard function's body: r is a role Realtime's
// login may take for a subscription — it exists, is neither the login nor
// its admin role, the login may SET it, and btrim(r::text, '"'), the name by
// which Realtime's poll sets it, is its name. With refuse, a role that is not
// is an error (insufficient_privilege) with this text alone.
const realtimeGuardBody = `
declare
  ok boolean := coalesce(r::oid <> 0
    and r::oid not in ('supapace_realtime'::regrole, 'supabase_realtime_admin'::regrole)
    and pg_catalog.pg_has_role('supapace_realtime', r::oid, 'SET')
    and (select x.rolname = pg_catalog.btrim(r::text, '"') from pg_catalog.pg_roles x where x.oid = r::oid), false);
begin
  if refuse and not ok then
    raise exception using errcode = '42501', message = 'the token''s role may not receive database changes';
  end if;
  return ok;
end
`

// realtimeMigrations is the schema's migration count at the pinned image.
const realtimeMigrations = 97

// realtimeLoginCheck is the expression of both policies of Realtime's login,
// as the server renders it: no token's role claim is set.
const realtimeLoginCheck = "(COALESCE(current_setting('request.jwt.claim.role'::text, true), ''::text) = ''::text)"

// Realtime's statements. The login's password statement sets every
// attribute of the role each time it is sent.
const (
	sqlRealtimeSchemaState = "select pg_catalog.current_setting('server_version_num')::int, " +
		"pg_catalog.to_regclass('realtime.schema_migrations') is not null"
	sqlRealtimeMigrationCount = "select pg_catalog.count(*)::int from realtime.schema_migrations"

	sqlRealtimeAdminAnon          = "grant anon to supabase_realtime_admin with inherit false"
	sqlRealtimeAdminAuthenticated = "grant authenticated to supabase_realtime_admin with inherit false"
	sqlRealtimeAdminPath          = "alter role supabase_realtime_admin set search_path to 'public', 'extensions', 'realtime'"
	sqlRealtimeAdminLogLevel      = "grant set on parameter log_min_messages to supabase_realtime_admin"

	sqlCreateRealtimeLogin = "create role supapace_realtime"
	sqlPasswordRealtime    = "alter role supapace_realtime with login noinherit replication nosuperuser nocreatedb " +
		"nocreaterole nobypassrls connection limit 15 valid until 'infinity' password '"
	sqlRealtimeLoginMember     = "grant supabase_realtime_admin to supapace_realtime with inherit true, set true"
	sqlRealtimeLoginMigrations = "grant select on realtime.schema_migrations to supapace_realtime"
	sqlRealtimeLoginCreate     = "grant create on database postgres to supapace_realtime"

	sqlRealtimeForceRLS    = "alter table realtime.messages force row level security"
	sqlRealtimeDropInsert  = "drop policy if exists supapace_rt_login_ins on realtime.messages"
	sqlRealtimeLoginInsert = "create policy supapace_rt_login_ins on realtime.messages for insert to supapace_realtime " +
		"with check (coalesce(current_setting('request.jwt.claim.role', true), '') = '')"
	sqlRealtimeDropSelect  = "drop policy if exists supapace_rt_login_sel on realtime.messages"
	sqlRealtimeLoginSelect = "create policy supapace_rt_login_sel on realtime.messages for select to supapace_realtime " +
		"using (coalesce(current_setting('request.jwt.claim.role', true), '') = '')"

	// The guard of realtime.subscription. Realtime's poll of a project's
	// changes sets each subscription's role in one statement for every
	// subscriber: a role its login may not take fails the poll for all of them.
	// A check constraint refuses such a row at its insert and at any change of
	// it, so the subscription's own subscriber gets the error. A constraint and
	// not a trigger: the project's owner may drop triggers of this table and
	// skip them in its session; neither touches a constraint, which only the
	// table's owner may drop, and it judges the row as stored. The function is
	// the platform superuser's, with invoker's rights and a fixed search_path.
	//
	// One query, so one transaction, on the table's lock: the function is made
	// in it by this session and is never one that was there, which is dropped
	// whatever routine it is; no other session sees it before the constraint
	// that calls it. A routine something else depends on is not dropped: the query fails
	// and changes nothing.
	sqlRealtimeGuard = "alter table realtime.subscription drop constraint if exists supapace_rt_role;\n" +
		"drop routine if exists realtime.supapace_role_ok(regrole, boolean);\n" +
		"create function realtime.supapace_role_ok(r regrole, refuse boolean) returns boolean " +
		"language plpgsql stable set search_path to 'pg_catalog', 'pg_temp' as $f$" + realtimeGuardBody + "$f$;\n" +
		"alter table realtime.subscription add constraint supapace_rt_role check (realtime.supapace_role_ok(claims_role, true)) not valid"
	sqlRealtimeSubscriptionLoaded = "select pg_catalog.to_regclass('realtime.subscription') is not null"

	// sqlRealtimeGuardRead: the function as made ($1: its body), and the
	// constraint calling it, whether validated or not.
	sqlRealtimeGuardRead = `with f as (select p.* from pg_catalog.pg_proc p
    where p.oid = pg_catalog.to_regprocedure('realtime.supapace_role_ok(regrole, boolean)'))
select coalesce((select f.prosrc = $1 and f.proowner = 'supabase_admin'::regrole and not f.prosecdef and f.provolatile = 's'
    and f.prolang = (select l.oid from pg_catalog.pg_language l where l.lanname = 'plpgsql')
    and f.proconfig = array['search_path=pg_catalog, pg_temp'] and f.prorettype = 'boolean'::regtype from f), false)
  and exists(select from pg_catalog.pg_constraint k, f where k.conrelid = pg_catalog.to_regclass('realtime.subscription')
    and k.conname = 'supapace_rt_role' and k.contype = 'c'
    and pg_catalog.regexp_replace(pg_catalog.pg_get_constraintdef(k.oid), ' NOT VALID$', '') in
      ('CHECK (realtime.supapace_role_ok(claims_role, true))', 'CHECK (supapace_role_ok(claims_role, true))')
    and exists(select from pg_catalog.pg_depend d where d.classid = 'pg_catalog.pg_constraint'::regclass and d.objid = k.oid
      and d.refclassid = 'pg_catalog.pg_proc'::regclass and d.refobjid = f.oid))`

	sqlRealtimeGrantServiceRole   = "grant service_role to supabase_realtime_admin with inherit false"
	sqlRealtimeRevokeServiceRole  = "revoke service_role from supabase_realtime_admin"
	sqlRealtimeServiceRoleGranted = "select exists(select from pg_catalog.pg_auth_members m " +
		"where m.roleid = 'service_role'::regrole and m.member = 'supabase_realtime_admin'::regrole)"

	sqlRealtimeNoLogin     = "alter role supapace_realtime nologin"
	sqlRealtimeEndSessions = "select pg_catalog.pg_terminate_backend(pid) from pg_catalog.pg_stat_activity " +
		"where usename = 'supapace_realtime' and pid <> pg_catalog.pg_backend_pid()"

	// sqlRealtimeRoles reads the login, its memberships and members, the admin
	// role's lines and the opt-in's grant in one row.
	sqlRealtimeRoles = `with l as (select * from pg_catalog.pg_roles where rolname = 'supapace_realtime'),
  a as (select oid from pg_catalog.pg_roles where rolname = 'supabase_realtime_admin')
select (select pg_catalog.count(*)::int from l),
  coalesce((select rolcanlogin from l), false),
  coalesce((select not rolsuper and not rolcreaterole and not rolcreatedb and rolreplication and not rolbypassrls
    and not rolinherit and rolconnlimit = 15 from l), false),
  (select pg_catalog.string_agg(distinct m.roleid::regrole::text || ' inherit=' || m.inherit_option || ' set=' ||
    m.set_option || ' admin=' || m.admin_option, ', ') from pg_catalog.pg_auth_members m, l where m.member = l.oid),
  (select pg_catalog.count(*)::int from pg_catalog.pg_auth_members m, l where m.roleid = l.oid),
  exists(select from pg_catalog.pg_auth_members m, a where m.member = a.oid and m.roleid = 'service_role'::regrole),
  exists(select from pg_catalog.pg_auth_members m, a where m.member = a.oid and m.roleid = 'service_role'::regrole and m.inherit_option),
  exists(select from pg_catalog.pg_auth_members m, a where m.member = a.oid and m.roleid = 'anon'::regrole and not m.inherit_option),
  exists(select from pg_catalog.pg_auth_members m, a where m.member = a.oid and m.roleid = 'authenticated'::regrole and not m.inherit_option),
  exists(select from pg_catalog.pg_db_role_setting s, a where s.setrole = a.oid and s.setdatabase = 0
    and 'search_path=public, extensions, realtime' = any(s.setconfig)),
  case when exists(select from a) then pg_catalog.has_parameter_privilege('supabase_realtime_admin', 'log_min_messages', 'SET') else false end,
  pg_catalog.to_regclass('realtime.schema_migrations') is not null,
  case when exists(select from l) and pg_catalog.to_regclass('realtime.schema_migrations') is not null
    then pg_catalog.has_table_privilege('supapace_realtime', 'realtime.schema_migrations', 'SELECT')
      and pg_catalog.has_database_privilege('supapace_realtime', 'postgres', 'CREATE') else false end`

	// sqlRealtimeMessages reads the row-level security of realtime.messages,
	// whether each policy of the login is exactly as made ($1: the expression
	// as the server renders it); no row without the table.
	sqlRealtimeMessages = `select c.relrowsecurity, c.relforcerowsecurity,
  exists(select from pg_catalog.pg_policy p where p.polrelid = c.oid and p.polname = 'supapace_rt_login_ins'
    and p.polcmd = 'a' and p.polpermissive and p.polroles = array[(select oid from pg_catalog.pg_roles where rolname = 'supapace_realtime')]
    and p.polqual is null and pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) = $1),
  exists(select from pg_catalog.pg_policy p where p.polrelid = c.oid and p.polname = 'supapace_rt_login_sel'
    and p.polcmd = 'r' and p.polpermissive and p.polroles = array[(select oid from pg_catalog.pg_roles where rolname = 'supapace_realtime')]
    and p.polwithcheck is null and pg_catalog.pg_get_expr(p.polqual, p.polrelid) = $1)
from pg_catalog.pg_class c where c.oid = pg_catalog.to_regclass('realtime.messages')`
)

// RealtimePartitions is the number of partitions of realtime.messages (0
// without the table). Realtime makes them when it opens a project's database.
func RealtimePartitions(ctx context.Context, c *pgx.Conn) (n int, err error) {
	err = querySQL(ctx, c, sqlRealtimePartitions, nil, func(rows pgx.Rows) error { return rows.Scan(&n) })
	return n, err
}

const sqlRealtimePartitions = "select pg_catalog.count(*)::int from pg_catalog.pg_inherits " +
	"where inhparent = pg_catalog.to_regclass('realtime.messages')"

// RealtimeSessions is the number of sessions of Realtime's login on the
// cluster.
func RealtimeSessions(ctx context.Context, c *pgx.Conn) (n int, err error) {
	err = querySQL(ctx, c, sqlRealtimeSessions, nil, func(rows pgx.Rows) error { return rows.Scan(&n) })
	return n, err
}

const sqlRealtimeSessions = "select pg_catalog.count(*)::int from pg_catalog.pg_stat_activity where usename = 'supapace_realtime'"
