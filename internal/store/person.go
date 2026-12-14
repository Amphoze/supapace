package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/mailaddr"
)

// The dashboard's directory and invitations. The directory maps a principal
// to the e-mail address its latest dashboard sign-in carried: a label and a
// way to name a person, never a principal. An invitation gives a role in a
// project to whoever signs in from its issuer with its address, until it
// expires; it is applied by the daemon at that sign-in.

// MaxPersons is the most directory rows the store keeps.
const MaxPersons = 16384

// InviteTTL is how long an invitation stays in force.
const InviteTTL = 7 * 24 * time.Hour

// Invite is an invitation. ByIssuer and BySubject are the dashboard admin who
// wrote it, both "" for the operator.
type Invite struct {
	Ref, Issuer, Email, Role string
	ByIssuer, BySubject      string
	CreatedAt, ExpiresAt     time.Time
}

const inviteCols = "ref, issuer, email, role, coalesce(by_issuer, ''), coalesce(by_subject, ''), created_at, expires_at"

// emailOK: an address in its kept form (mailaddr.Form).
func emailOK(s string) bool {
	f, ok := mailaddr.Form(s)
	return ok && f == s
}

func checkEmail(issuer, email string) error {
	if !principalOK(issuer) || !emailOK(email) {
		return conflictf("an issuer is 1 to 255 bytes of printable ASCII and an e-mail address is in its kept form")
	}
	return nil
}

// RecordPerson records a sign-in of (issuer, subject) with email. The address
// is taken from any other subject of the issuer that held it (that row goes).
// A new row on a directory of MaxPersons rows first deletes the oldest-seen
// row of a principal that is neither a member nor a dashboard admin; when
// there is none, nothing is stored (stored false). changed is true when the
// directory's mapping changed, not only the time of the sign-in.
func (s *Store) RecordPerson(ctx context.Context, issuer, subject, email string) (changed, stored bool, err error) {
	if err := checkPrincipal(issuer, subject); err != nil {
		return false, false, err
	}
	if err := checkEmail(issuer, email); err != nil {
		return false, false, err
	}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		changed, stored = false, false
		// One writer at a time: the hand-over and the cap are decided on what
		// it read. The mode lets TakeInvite hold a row it reads (for share).
		if _, err := tx.Exec(ctx, "lock table person in share row exclusive mode"); err != nil {
			return err
		}
		var cur string
		err := tx.QueryRow(ctx, "select email from person where issuer = $1 and subject = $2", issuer, subject).Scan(&cur)
		switch {
		case err == nil && cur == email:
			stored = true
			_, err := tx.Exec(ctx, "update person set seen_at = now() where issuer = $1 and subject = $2", issuer, subject)
			return err
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		exists := err == nil
		tag, err := tx.Exec(ctx, "delete from person where issuer = $1 and email = $2 and subject <> $3", issuer, email, subject)
		if err != nil {
			return err
		}
		changed = exists || tag.RowsAffected() > 0
		if !exists {
			var n int
			if err := tx.QueryRow(ctx, "select count(*) from person").Scan(&n); err != nil {
				return err
			}
			if n >= MaxPersons {
				if _, err := tx.Exec(ctx, `delete from person where (issuer, subject) in (
					select p.issuer, p.subject from person p
					where not exists (select 1 from member m where m.issuer = p.issuer and m.subject = p.subject)
					  and not exists (select 1 from dashboard_admin a where a.issuer = p.issuer and a.subject = p.subject)
					order by p.seen_at, p.issuer, p.subject limit $1)`, n-MaxPersons+1); err != nil {
					return err
				}
				if err := tx.QueryRow(ctx, "select count(*) from person").Scan(&n); err != nil {
					return err
				}
				if n >= MaxPersons {
					return nil // full of members and admins: not stored
				}
			}
		}
		if _, err := tx.Exec(ctx, `insert into person (issuer, subject, email) values ($1, $2, $3)
			on conflict (issuer, subject) do update set email = excluded.email, seen_at = now()`, issuer, subject, email); err != nil {
			return err
		}
		changed, stored = true, true
		return nil
	})
	return changed, stored, err
}

// PersonByEmail is the subject of the issuer that holds email in the
// directory; ErrNotFound when none does.
func (s *Store) PersonByEmail(ctx context.Context, issuer, email string) (subject string, err error) {
	err = s.pool.QueryRow(ctx, "select subject from person where issuer = $1 and email = $2", issuer, email).Scan(&subject)
	return subject, wrap(err)
}

// PersonEmail is the address the directory holds for (issuer, subject);
// ErrNotFound when it holds none.
func (s *Store) PersonEmail(ctx context.Context, issuer, subject string) (email string, err error) {
	err = s.pool.QueryRow(ctx, "select email from person where issuer = $1 and subject = $2", issuer, subject).Scan(&email)
	return email, wrap(err)
}

// PutInvite writes the invitation of (ref, issuer, email), replacing one
// there (replaced true): role, by, a new creation time and an expiry of
// InviteTTL from now. Expired invitations are deleted first. A new one in a
// project of dashfile.MaxInvites invitations, or on a node of
// dashfile.MaxInviteRows, is ErrConflict; a project that does not exist is
// ErrNotFound.
func (s *Store) PutInvite(ctx context.Context, in Invite) (replaced bool, err error) {
	if err := checkEmail(in.Issuer, in.Email); err != nil {
		return false, err
	}
	if !roleOK(in.Role) {
		return false, conflictf("a role is owner, developer or read_only")
	}
	if (in.ByIssuer == "") != (in.BySubject == "") || in.ByIssuer != "" && checkPrincipal(in.ByIssuer, in.BySubject) != nil {
		return false, conflictf("an invitation's author is a principal, or none for the operator")
	}
	var byIss, bySub *string
	if in.ByIssuer != "" {
		byIss, bySub = &in.ByIssuer, &in.BySubject
	}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		replaced = false
		if _, err := tx.Exec(ctx, "lock table invite in exclusive mode"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "delete from invite where expires_at <= now()"); err != nil {
			return err
		}
		var mine, all int
		if err := tx.QueryRow(ctx, `select count(*) filter (where ref = $1), count(*),
			count(*) filter (where ref = $1 and issuer = $2 and email = $3) > 0 from invite`, in.Ref, in.Issuer, in.Email).Scan(&mine, &all, &replaced); err != nil {
			return err
		}
		switch {
		case replaced:
		case mine >= dashfile.MaxInvites:
			return conflictf("project %s has the most invitations a dashboard file carries (%d)", in.Ref, dashfile.MaxInvites)
		case all >= dashfile.MaxInviteRows:
			return conflictf("the node has the most invitations a dashboard file carries (%d)", dashfile.MaxInviteRows)
		}
		_, err := tx.Exec(ctx, `insert into invite (ref, issuer, email, role, by_issuer, by_subject, created_at, expires_at)
			values ($1, $2, $3, $4, $5, $6, now(), now() + $7 * interval '1 second')
			on conflict (ref, issuer, email) do update set role = excluded.role, by_issuer = excluded.by_issuer,
				by_subject = excluded.by_subject, created_at = excluded.created_at, expires_at = excluded.expires_at`,
			in.Ref, in.Issuer, in.Email, in.Role, byIss, bySub, int64(InviteTTL/time.Second))
		return err
	})
	return replaced, err
}

// DeleteInvite deletes the unexpired invitation of (ref, issuer, email); with
// role not "", only while it is of that role. Expired invitations are deleted
// first. None is ErrNotFound.
func (s *Store) DeleteInvite(ctx context.Context, ref, issuer, email, role string) error {
	found := false
	err := s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "delete from invite where expires_at <= now()"); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "delete from invite where ref = $1 and issuer = $2 and email = $3 and ($4 = '' or role = $4)",
			ref, issuer, email, role)
		found = tag.RowsAffected() > 0
		return err // none found still commits the expired rows' deletion
	})
	if err == nil && !found {
		return ErrNotFound
	}
	return err
}

// ErrHandedOver: the directory gives the address to another subject.
var ErrHandedOver = errors.New("the address belongs to another subject now")

// TakeInvite runs apply with the unexpired invitation of (ref, issuer,
// email) as it stands, the row locked, and deletes it when apply returns nil,
// in one transaction: a cancellation, a replacement or a change of issuer
// that comes meanwhile waits for it, then finds the invitation gone. The
// directory's row of the address must name subject, and is held as well, so a
// hand-over of the address waits too; another subject is ErrHandedOver, no
// row (a full directory) is no hold. apply must not write the invitation or
// directory tables itself. No invitation is ErrNotFound; apply's error is
// returned as it is, the invitation kept.
func (s *Store) TakeInvite(ctx context.Context, ref, issuer, email, subject string, apply func(Invite) error) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "select "+inviteCols+` from invite
			where ref = $1 and issuer = $2 and email = $3 and expires_at > now() for update`, ref, issuer, email)
		if err != nil {
			return err
		}
		in, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Invite])
		if err != nil {
			return err
		}
		var holder string
		err = tx.QueryRow(ctx, "select subject from person where issuer = $1 and email = $2 for share", issuer, email).Scan(&holder)
		switch {
		case err == nil && holder != subject:
			return ErrHandedOver
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		if err := apply(in); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "delete from invite where ref = $1 and issuer = $2 and email = $3", ref, issuer, email)
		return err
	})
}

// PersonInvites returns the unexpired invitations of (issuer, email), oldest
// first.
func (s *Store) PersonInvites(ctx context.Context, issuer, email string) ([]Invite, error) {
	rows, err := s.pool.Query(ctx, "select "+inviteCols+` from invite
		where issuer = $1 and email = $2 and expires_at > now() order by created_at, ref`, issuer, email)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Invite])
}

// ListInvites returns a project's unexpired invitations by issuer and
// e-mail; no project is ErrNotFound.
func (s *Store) ListInvites(ctx context.Context, ref string) ([]Invite, error) {
	var out []Invite
	err := s.tx(ctx, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, "select 1 from project where ref = $1", ref).Scan(&one); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "select "+inviteCols+" from invite where ref = $1 and expires_at > now() order by issuer, email", ref)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Invite])
		return err
	})
	return out, err
}

// tableInvites fills in the unexpired invitations of ps.
func tableInvites(ctx context.Context, tx pgx.Tx, ps []TableProject) error {
	at := make(map[string]*TableProject, len(ps))
	for i := range ps {
		at[ps[i].Ref] = &ps[i]
	}
	rows, err := tx.Query(ctx, "select "+inviteCols+" from invite where expires_at > now() order by ref, issuer, email")
	if err != nil {
		return err
	}
	ins, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Invite])
	if err != nil {
		return err
	}
	for _, in := range ins {
		if p := at[in.Ref]; p != nil {
			p.Invites = append(p.Invites, in)
		}
	}
	return nil
}
