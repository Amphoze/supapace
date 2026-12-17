package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/Amphoze/supapace/internal/svccfg"
	"github.com/jackc/pgx/v5"
)

// The Auth server logs in as supabase_auth_admin, a role of the image: it
// owns the tables of schema auth and the four auth functions. While a
// project has Auth on, the role has the platform's password, may not create
// roles (the server never does) and holds at most svccfg.AuthConns sessions;
// without Auth it is as the image leaves it: no password, so no login over
// TCP, and the image's attributes.
const (
	sqlPasswordAuth = "alter role supabase_auth_admin with login nocreaterole connection limit 5 valid until 'infinity' password '"
	sqlAuthLoginOff = "alter role supabase_auth_admin with login createrole connection limit -1 password null"
	// sqlAuthLogin reads the login as EnableAuth ($1: the verifier, compared
	// on the server) and DisableAuth expect it.
	sqlAuthLogin = `select rolcanlogin, rolcreaterole, rolconnlimit, rolpassword is not null,
	  coalesce(rolpassword operator(pg_catalog.=) $1, false) from pg_catalog.pg_authid where rolname = 'supabase_auth_admin'`
)

// WithAuth is bl for a project with Auth on: supabase_auth_admin is
// expected with the attributes EnableAuth gives it, and its password is no
// finding. Without it both are findings, as on every project before Auth.
// What the Auth server's migrations add to schema auth (tables, types,
// indexes, further functions) is compared by no check; the four auth
// functions are held to the platform's bodies either way.
func (bl Baseline) WithAuth() Baseline {
	bl.Roles = slices.Clone(bl.Roles)
	for i := range bl.Roles {
		if bl.Roles[i].Name == svccfg.AuthLogin {
			bl.Roles[i].CreateRole, bl.Roles[i].ConnLimit = false, svccfg.AuthConns
		}
	}
	bl.auth = true
	return bl
}

type authLogin struct {
	login, createRole, password, same bool
	connLimit                         int
}

func readAuthLogin(ctx context.Context, c *pgx.Conn, v string) (authLogin, error) {
	var l authLogin
	n := 0
	err := querySQL(ctx, c, sqlAuthLogin, []any{v}, func(rows pgx.Rows) error {
		n++
		return rows.Scan(&l.login, &l.createRole, &l.connLimit, &l.password, &l.same)
	})
	if err == nil && n != 1 {
		err = errors.New("role supabase_auth_admin: no single row")
	}
	return l, err
}

// EnableAuth gives supabase_auth_admin the SCRAM verifier v, takes its right
// to create roles and limits its sessions (a session as supabase_admin), then
// reads the role back: any difference is an error. Idempotent; a changed
// verifier ends no session.
func EnableAuth(ctx context.Context, c *pgx.Conn, v string) error {
	err := setVerifier(ctx, c, sqlPasswordAuth, v)
	if err == nil {
		var l authLogin
		if l, err = readAuthLogin(ctx, c, v); err == nil && (!l.login || l.createRole || l.connLimit != svccfg.AuthConns || !l.same) {
			err = errors.New("role supabase_auth_admin is not as it was set")
		}
	}
	if err != nil {
		return fmt.Errorf("bootstrap: auth: %w", err)
	}
	return nil
}

// DisableAuth ends the Auth server's use of a cluster (a session as
// supabase_admin): supabase_auth_admin loses its password and gets the
// image's attributes back, its sessions are ended, and the role is read
// back. Schema auth and its rows stay. Idempotent.
func DisableAuth(ctx context.Context, c *pgx.Conn) error {
	err := execSQL(ctx, c, sqlAuthLoginOff)
	if err == nil {
		err = querySQL(ctx, c, sqlTerminateRole, []any{svccfg.AuthLogin}, func(pgx.Rows) error { return nil })
	}
	if err == nil {
		var l authLogin
		if l, err = readAuthLogin(ctx, c, ""); err == nil && (!l.login || !l.createRole || l.connLimit != -1 || l.password) {
			err = errors.New("role supabase_auth_admin is not as the image leaves it")
		}
	}
	if err != nil {
		return fmt.Errorf("bootstrap: auth: %w", err)
	}
	return nil
}

// ReapplyAuthFunctions writes the platform's bodies of auth.uid, role, email
// and jwt again (a session as supabase_admin) and reads them back: the Auth
// server's migrations replace them with their own at the start that applies
// them. Any finding of the drift check's auth-functions row is the error.
func ReapplyAuthFunctions(ctx context.Context, c *pgx.Conn) error {
	if err := createAuthFunctions(ctx, c); err != nil {
		return fmt.Errorf("bootstrap: auth functions: %w", err)
	}
	r := &report{n: map[string]int{}}
	if err := assertAuthFunctions(ctx, c, Baseline{}, r); err != nil {
		return fmt.Errorf("bootstrap: auth functions: %w", err)
	}
	if len(r.out) > 0 {
		return fmt.Errorf("bootstrap: auth functions: %s", r.out[0].Detail)
	}
	return nil
}

// createAuthFunctions creates the four functions as their owner,
// supabase_auth_admin, and leaves the session in its own role.
func createAuthFunctions(ctx context.Context, c *pgx.Conn) error {
	err := execSQL(ctx, c, sqlSetRoleAuthAdmin)
	if err == nil {
		err = execSQL(ctx, c, sqlCreateUID)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlCreateRole)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlCreateEmail)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlCreateJWT)
	}
	if err == nil {
		err = execSQL(ctx, c, sqlResetRole)
	} else {
		_ = execSQL(ctx, c, sqlResetRole) // best effort: leave the session in its own role; the first error is returned
	}
	return err
}
