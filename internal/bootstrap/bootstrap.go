// Package bootstrap prepares a project's cluster once, at its first boot, and
// later compares a running cluster with what the platform expects.
//
// Run sets the platform's passwords (as SCRAM verifiers computed here, so no
// password reaches the server), creates the platform's two roles and defines
// the auth helper functions. It runs only in the first-boot phase, before any
// project credential exists.
//
// Rekey sets the same three passwords again on a cluster started from a
// restored data directory, and makes sure of the backup role. Its password
// statements are the session's first statements.
//
// Assert and AssertHBA read the catalog with plain SQL and return one finding
// per difference. The database server is untrusted: what they report is drift
// for that project, never a guarantee about it, and every value read from the
// server is bounded and sanitized before it reaches a finding.
//
// Every statement runs under a pgsock.Stmt context on a connection from
// pgsock.Dial; every error from a statement, a rows iteration or a scan is
// passed through pgsock.Clean.
package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/svccfg"
	"github.com/jackc/pgx/v5"
)

// Secrets are a project's database secrets. ScramSalts maps each of
// supabase_admin, postgres and authenticator (and supapace_pooler when
// PoolerPassword is set, supabase_read_only_user when ReadOnlyPassword is)
// to its salt (pgsock.ScramSalt). An empty PoolerPassword: nothing of the
// pooler's manager role is sent or expected. An empty ReadOnlyPassword: no
// password statement for the read-only login, and no verifier expected on it.
type Secrets struct {
	SupabaseAdminPassword, PostgresPassword, AuthenticatorPassword string
	PgsodiumRootKey                                                string
	ScramSalts                                                     map[string][]byte
	PoolerPassword                                                 string
	ReadOnlyPassword                                               string
	// RealtimePassword is Realtime's login's, set only while the project has
	// Realtime on: the re-key then sets its verifier where the login exists.
	RealtimePassword string
	// AuthPassword is the Auth server's login's (supabase_auth_admin), set
	// only while the project has Auth on: the re-key then sets its verifier
	// and the attributes EnableAuth gives the role; without it the re-key
	// leaves the role as the data has it (DisableAuth undoes it).
	AuthPassword string
}

// ErrAssertion is what a caller returns when a blocking assertion has
// findings.
var ErrAssertion = errors.New("bootstrap: cluster differs from what the platform expects")

// ErrImageSettings is what Run returns when the image's preloaded libraries or
// settings are not those the baseline records; the error names up to eight of
// the differing names.
var ErrImageSettings = errors.New("bootstrap: the image's settings differ from the baseline")

var verifierRE = regexp.MustCompile(`^SCRAM-SHA-256\$4096:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$`)

// verifierStatement returns prefix completed with v, after checking that
// prefix is one of the sqlPassword… constants and v is a SCRAM-SHA-256
// verifier with 4096 iterations and nothing else.
func verifierStatement(prefix, v string) (string, error) {
	switch prefix {
	case sqlPasswordSupabaseAdmin, sqlPasswordPostgres, sqlPasswordAuthenticator, sqlPasswordReadOnly, sqlPasswordPooler, sqlPasswordRealtime, sqlPasswordAuth:
	default:
		return "", errors.New("bootstrap: not a password statement")
	}
	if !verifierRE.MatchString(v) {
		return "", errors.New("bootstrap: malformed verifier")
	}
	return prefix + v + "'", nil
}

// Run bootstraps a freshly initialised cluster over c (a session as
// supabase_admin in the first-boot phase). Before its first change it
// compares the image's preloaded libraries and settings with the embedded
// baseline and fails with ErrImageSettings when they differ. After the auth
// functions it makes the pooler's manager role and helper when
// s.PoolerPassword is set, and the backup canary's table always. Every step
// is idempotent.
func Run(ctx context.Context, c *pgx.Conn, s Secrets) error {
	bl, err := LoadBaseline()
	if err != nil {
		return err
	}
	return run(ctx, c, s, bl)
}

func run(ctx context.Context, c *pgx.Conn, s Secrets, bl Baseline) error {
	vs, err := verifiers(s)
	if err != nil {
		return err
	}
	// A first boot has no Realtime login: its verifier is the re-key's and the enable's.
	vs = slices.DeleteFunc(vs, func(v roleVerifier) bool { return v.role == "supapace_realtime" })
	pv, err := poolerVerifier(s)
	if err != nil {
		return err
	}
	preload, settings, err := readImageSettings(ctx, c)
	if err != nil {
		return fmt.Errorf("bootstrap: image settings: %w", err)
	}
	if d := imageDiff(bl, preload, settings); len(d) > 0 {
		for i := range d {
			d[i] = q(d[i])
		}
		more := ""
		if len(d) > maxImageNames {
			more = fmt.Sprintf(" and %d more", len(d)-maxImageNames)
			d = d[:maxImageNames]
		}
		return fmt.Errorf("%w: %s%s", ErrImageSettings, strings.Join(d, ", "), more)
	}
	if err := setVerifiers(ctx, c, vs); err != nil {
		return err
	}
	exists, err := roleExists(ctx, c, "supabase_realtime_admin")
	if err == nil && !exists {
		err = execSQL(ctx, c, sqlCreateRealtimeAdmin)
	}
	if err != nil {
		return fmt.Errorf("bootstrap: role supabase_realtime_admin: %w", err)
	}
	if err := ensureBackupRole(ctx, c); err != nil {
		return err
	}
	if err = createAuthFunctions(ctx, c); err != nil {
		return fmt.Errorf("bootstrap: auth functions: %w", err)
	}
	for _, v := range pv {
		if err := ensurePoolerLogin(ctx, c, v); err != nil {
			return err
		}
	}
	return EnsureCanary(ctx, c)
}

// roleExists reports whether the role name exists.
func roleExists(ctx context.Context, c *pgx.Conn, name string) (bool, error) {
	var exists bool
	err := querySQL(ctx, c, sqlRoleExists, []any{name}, func(rows pgx.Rows) error { return rows.Scan(&exists) })
	return exists, err
}

// roleVerifier is one password statement: the role, its sqlPassword…
// prefix and the verifier. An optional role may be absent from a restored
// cluster: the re-key skips its statement then.
type roleVerifier struct {
	role, prefix, verifier string
	optional               bool
}

// verifiers computes the verifiers of the platform's passwords, without
// sending anything, in the order their statements are sent: supabase_admin,
// postgres, authenticator, then, optional (absent from a cluster: skipped by
// the re-key), the read-only login when s.ReadOnlyPassword is set and
// Realtime's login when s.RealtimePassword is set and the Auth server's when
// s.AuthPassword is. The passwords must differ.
func verifiers(s Secrets) ([]roleVerifier, error) {
	pw := []struct{ role, password, prefix string }{
		{"supabase_admin", s.SupabaseAdminPassword, sqlPasswordSupabaseAdmin},
		{"postgres", s.PostgresPassword, sqlPasswordPostgres},
		{"authenticator", s.AuthenticatorPassword, sqlPasswordAuthenticator},
	}
	if s.ReadOnlyPassword != "" {
		pw = append(pw, struct{ role, password, prefix string }{"supabase_read_only_user", s.ReadOnlyPassword, sqlPasswordReadOnly})
	}
	if s.RealtimePassword != "" {
		pw = append(pw, struct{ role, password, prefix string }{"supapace_realtime", s.RealtimePassword, sqlPasswordRealtime})
	}
	if s.AuthPassword != "" {
		pw = append(pw, struct{ role, password, prefix string }{svccfg.AuthLogin, s.AuthPassword, sqlPasswordAuth})
	}
	vs := make([]roleVerifier, len(pw))
	for i, p := range pw {
		for _, q := range pw[:i] {
			if p.password == q.password {
				return nil, fmt.Errorf("bootstrap: %s and %s have the same password", q.role, p.role)
			}
		}
		v, err := pgsock.ScramVerifier(p.password, s.ScramSalts[p.role])
		if err != nil {
			return nil, fmt.Errorf("bootstrap: verifier for %s: %w", p.role, err)
		}
		vs[i] = roleVerifier{p.role, p.prefix, v, i >= 3}
	}
	return vs, nil
}

// setVerifiers sends the password statements in the order of vs.
func setVerifiers(ctx context.Context, c *pgx.Conn, vs []roleVerifier) error {
	for _, v := range vs {
		if err := setVerifier(ctx, c, v.prefix, v.verifier); err != nil {
			return fmt.Errorf("bootstrap: password of %s: %w", v.role, err)
		}
	}
	return nil
}

// ensureBackupRole creates supapace_backup when absent and grants it
// pg_read_all_settings, inheriting, and EXECUTE on the four backup functions.
func ensureBackupRole(ctx context.Context, c *pgx.Conn) error {
	exists, err := roleExists(ctx, c, "supapace_backup")
	if err == nil && !exists {
		err = execSQL(ctx, c, sqlCreateBackup)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlGrantBackupSettings)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlGrantBackupFuncs)
	}
	if err != nil {
		return fmt.Errorf("bootstrap: role supapace_backup: %w", err)
	}
	return nil
}

// setVerifier sets a role's password to the verifier v.
func setVerifier(ctx context.Context, c *pgx.Conn, prefix, v string) error {
	stmt, err := verifierStatement(prefix, v)
	if err != nil {
		return err
	}
	return execSQL(ctx, c, stmt)
}

// execSQL runs one statement under its own statement budget.
func execSQL(ctx context.Context, c *pgx.Conn, sql string, args ...any) error {
	sctx, cancel := pgsock.Stmt(ctx, pgsock.DefaultBudget)
	defer cancel()
	_, err := c.Exec(sctx, sql, args...)
	return pgsock.Clean(err)
}

// querySQL runs one query under its own statement budget and calls scan for
// each row.
func querySQL(ctx context.Context, c *pgx.Conn, sql string, args []any, scan func(pgx.Rows) error) error {
	sctx, cancel := pgsock.Stmt(ctx, pgsock.DefaultBudget)
	defer cancel()
	rows, err := c.Query(sctx, sql, args...)
	if err != nil {
		return pgsock.Clean(err)
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return pgsock.Clean(err)
		}
	}
	return pgsock.Clean(rows.Err())
}
