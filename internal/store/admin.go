package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/dashfile"
)

// Admin is a dashboard admin: a principal that may change any live project's
// members from the dashboard. Email is the directory's label of the
// principal, "" when it has none.
type Admin struct {
	Issuer, Subject string
	AddedAt         time.Time
	Email           string
}

// adminQuery reads the admins with their labels, by issuer and subject.
const adminQuery = `select a.issuer, a.subject, a.added_at, coalesce(p.email, '')
	from dashboard_admin a left join person p using (issuer, subject) order by a.issuer, a.subject`

// AddAdmin adds a dashboard admin. A bad principal, an existing admin and a
// node at dashfile.MaxAdmins admins are ErrConflict.
func (s *Store) AddAdmin(ctx context.Context, issuer, subject string) error {
	if err := checkPrincipal(issuer, subject); err != nil {
		return err
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		// One writer at a time, so two cannot both take the last place.
		if _, err := tx.Exec(ctx, "lock table dashboard_admin in exclusive mode"); err != nil {
			return err
		}
		var n int
		var exists bool
		if err := tx.QueryRow(ctx, "select count(*), count(*) filter (where issuer = $1 and subject = $2) > 0 from dashboard_admin",
			issuer, subject).Scan(&n, &exists); err != nil {
			return err
		}
		switch {
		case exists:
			return conflictf("the principal is already a dashboard admin")
		case n >= dashfile.MaxAdmins:
			return conflictf("the node has the most dashboard admins a dashboard file carries (%d)", dashfile.MaxAdmins)
		}
		_, err := tx.Exec(ctx, "insert into dashboard_admin (issuer, subject) values ($1, $2)", issuer, subject)
		return err
	})
}

// RemoveAdmin removes a dashboard admin; none is ErrNotFound.
func (s *Store) RemoveAdmin(ctx context.Context, issuer, subject string) error {
	tag, err := s.pool.Exec(ctx, "delete from dashboard_admin where issuer = $1 and subject = $2", issuer, subject)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// ListAdmins returns the dashboard admins by issuer and subject.
func (s *Store) ListAdmins(ctx context.Context) ([]Admin, error) {
	rows, err := s.pool.Query(ctx, adminQuery)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Admin])
}

// IsAdmin reports whether the principal is a dashboard admin now.
func (s *Store) IsAdmin(ctx context.Context, issuer, subject string) (is bool, err error) {
	err = s.pool.QueryRow(ctx, "select exists (select 1 from dashboard_admin where issuer = $1 and subject = $2)", issuer, subject).Scan(&is)
	return is, err
}
