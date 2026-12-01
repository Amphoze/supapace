package store

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// SealedSecret is a secret sealed with the project's data key.
type SealedSecret struct {
	Name              string
	Nonce, Ciphertext []byte
}

// Rotation replaces a project's service_role key: the new key row, the key id
// it replaces, and exactly the three sealed secrets RotationSecrets names.
type Rotation struct {
	Ref     string
	NewKey  KeyRow
	DropKID string
	Secrets []SealedSecret
}

// RotationSecrets are the secrets a rotation replaces, in no particular order.
var RotationSecrets = []string{"jwt.service_role.private", "token.service_role", "jwt.secret"}

// ChangeMemberRotating changes a member (as ChangeMember) and rotates the
// project's service_role key (as RotateServiceKey) in one transaction: a
// failure of either part leaves both as they were.
func (s *Store) ChangeMemberRotating(ctx context.Context, ref, issuer, subject, fromRole, toRole string, r Rotation) error {
	if r.Ref != ref {
		return conflictf("the rotation is of project %s, not %s", r.Ref, ref)
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		if err := changeMemberTx(ctx, tx, ref, issuer, subject, fromRole, toRole); err != nil {
			return err
		}
		return rotateTx(ctx, tx, r)
	})
}

// RotateServiceKey replaces the project's three service_role secrets and its
// service_role key row. Nothing else is written: no marker, no operation.
// ErrConflict when DropKID is not the project's current service_role key id
// (a rotation that raced and lost changes nothing), when the project is not
// active, restarting or restoring, or when the rotation is malformed;
// ErrNotFound without the project.
func (s *Store) RotateServiceKey(ctx context.Context, r Rotation) error {
	return s.tx(ctx, func(tx pgx.Tx) error { return rotateTx(ctx, tx, r) })
}

func rotateTx(ctx context.Context, tx pgx.Tx, r Rotation) error {
	if r.NewKey.Ref != r.Ref || r.NewKey.Class != "service_role" || r.NewKey.KID == "" || r.NewKey.KID == r.DropKID || len(r.NewKey.JWK) == 0 {
		return conflictf("the rotation's new key is not a new service_role key of project %s", r.Ref)
	}
	var names []string
	for _, sec := range r.Secrets {
		names = append(names, sec.Name)
	}
	slices.Sort(names)
	want := slices.Sorted(slices.Values(RotationSecrets))
	if !slices.Equal(names, want) {
		return conflictf("a rotation replaces exactly the secrets %v", want)
	}
	var state string
	if err := tx.QueryRow(ctx, "select state from project where ref = $1 for update", r.Ref).Scan(&state); err != nil {
		return wrap(err)
	}
	if state != "active" && state != "restarting" && state != "restoring" {
		return conflictf("project %s is %s: its service key is not rotated", r.Ref, state)
	}
	var kid string
	if err := tx.QueryRow(ctx, "select kid from project_key where ref = $1 and class = 'service_role'", r.Ref).Scan(&kid); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return conflictf("project %s has no service_role key", r.Ref)
		}
		return err
	}
	if kid != r.DropKID {
		return conflictf("the service_role key of project %s is no longer %s", r.Ref, r.DropKID)
	}
	for _, sec := range r.Secrets {
		tag, err := tx.Exec(ctx, "update secret set nonce = $3, ciphertext = $4 where ref = $1 and name = $2",
			r.Ref, sec.Name, sec.Nonce, sec.Ciphertext)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return conflictf("project %s has no secret %s", r.Ref, sec.Name)
		}
	}
	if _, err := tx.Exec(ctx, "delete from project_key where ref = $1 and kid = $2", r.Ref, r.DropKID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "insert into project_key (ref, kid, class, jwk) values ($1, $2, 'service_role', $3)",
		r.Ref, r.NewKey.KID, r.NewKey.JWK)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return conflictf("key id %s is already a key of project %s", r.NewKey.KID, r.Ref)
	}
	return err
}
