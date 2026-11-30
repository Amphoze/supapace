package agent

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/jackc/pgx/v5"
)

// Seams of the sessions into a cluster (tests replace them).
var (
	bootstrapEnsurePoolerLogin  = bootstrap.EnsurePoolerLogin
	bootstrapWriteCanary        = bootstrap.WriteCanary
	bootstrapRekeyLogin         = bootstrap.RekeyLogin
	bootstrapSetReadOnlySignal  = bootstrap.SetReadOnlySignal
	bootstrapCreateRestorePoint = bootstrap.CreateRestorePoint
	bootstrapAssertServices     = bootstrap.AssertServices
)

// superSession runs fn in one fresh SCRAM session as supabase_admin over
// s's socket, opened by pgsock.Dial with the superuser startup list, then
// resets the statement statistics (best effort, logged). After an error of
// fn nothing more is sent: the session is closed. Every answer is the
// cluster's word, for this project alone.
func (a *Agent) superSession(ctx context.Context, s Spec, what string, fn func(*pgx.Conn) error) error {
	tg, err := a.phaseBTarget(s)
	if err != nil {
		return err
	}
	conn, err := pgDial(ctx, tg)
	if err != nil {
		return fmt.Errorf("agent: %s: %w", s.Ref, err)
	}
	defer closeSession(conn)
	if err := fn(conn); err != nil {
		return fmt.Errorf("agent: %s: %s: %w", s.Ref, what, pgsock.Clean(err))
	}
	switch reset, err := bootstrapResetStatementStats(ctx, conn); {
	case err != nil:
		slog.Warn("statement statistics not reset", "ref", s.Ref, "error", pgsock.Sanitize(err.Error(), 256))
	case !reset:
		slog.Info("statement statistics not reset: the function is not there", "ref", s.Ref)
	}
	return nil
}

// SetPoolerLogin makes the pooler's manager role and its lookup helper with
// the verifier of s.Secrets.PoolerPassword (bootstrap.EnsurePoolerLogin, the
// first statement of the session). A difference its read-back finds is the
// error, passed up as it is.
func (a *Agent) SetPoolerLogin(ctx context.Context, s Spec) error {
	return a.superSession(ctx, s, "pooler login", func(c *pgx.Conn) error {
		return bootstrapEnsurePoolerLogin(ctx, c, s.Secrets)
	})
}

// WriteCanary writes the backup canary's row (making its table when
// absent). A failure gates nothing and is not retried here: an attempt
// under a held lock costs a waiting backend in the cluster.
func (a *Agent) WriteCanary(ctx context.Context, s Spec) error {
	return a.superSession(ctx, s, "canary", func(c *pgx.Conn) error { return bootstrapWriteCanary(ctx, c) })
}

// RekeyLogin sets role's password (postgres or supabase_read_only_user) to
// the platform's verifier of password with the role's salt, as the
// session's first statement, and ends the role's other sessions; the
// result's counts are the cluster's answers.
func (a *Agent) RekeyLogin(ctx context.Context, s Spec, role, password string) (bootstrap.RekeyResult, error) {
	v, err := pgsock.ScramVerifier(password, s.Secrets.ScramSalts[role])
	if err != nil {
		return bootstrap.RekeyResult{}, fmt.Errorf("agent: %s: verifier of %s: %w", s.Ref, pgsock.Sanitize(role, 64), err)
	}
	var res bootstrap.RekeyResult
	err = a.superSession(ctx, s, "re-key", func(c *pgx.Conn) error {
		var err error
		res, err = bootstrapRekeyLogin(ctx, c, role, v)
		return err
	})
	if err != nil {
		return bootstrap.RekeyResult{}, err
	}
	return res, nil
}

// SetReadOnly sets (on) or removes the read-only signal of s's database,
// then terminates s's pooler tenant once, so that pooled clients come back
// on server connections that carry it. A statement already running keeps
// the old value until it ends.
func (a *Agent) SetReadOnly(ctx context.Context, s Spec, on bool) error {
	err := a.superSession(ctx, s, "read-only signal", func(c *pgx.Conn) error { return bootstrapSetReadOnlySignal(ctx, c, on) })
	if err != nil {
		return err
	}
	return a.TerminatePoolerTenant(ctx, s.Ref)
}

// CreateRestorePoint creates the named restore point and reads the
// timeline in the same session: both the cluster's answers.
func (a *Agent) CreateRestorePoint(ctx context.Context, s Spec, name string) (lsn string, tli int, err error) {
	err = a.superSession(ctx, s, "restore point", func(c *pgx.Conn) error {
		if lsn, err = bootstrapCreateRestorePoint(ctx, c, name); err != nil {
			return err
		}
		tli, err = bootstrapReadTimeline(ctx, c)
		return err
	})
	if err != nil {
		return "", 0, err
	}
	return lsn, tli, nil
}
