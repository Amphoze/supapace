package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/jwtx"
)

// PutDEK stores the project's wrapped DEK; a row already present (live or
// destroyed) is kept.
func (s *Store) PutDEK(ctx context.Context, ref, kekID string, nonce, wrapped []byte) error {
	_, err := s.pool.Exec(ctx, `insert into project_dek (ref, kek_id, nonce, wrapped) values ($1, $2, $3, $4)
		on conflict (ref) do nothing`, ref, kekID, nonce, wrapped)
	return wrap(err)
}

func (s *Store) GetDEK(ctx context.Context, ref string) (nonce, wrapped []byte, err error) {
	var destroyed bool
	err = s.pool.QueryRow(ctx, "select nonce, wrapped, destroyed_at is not null from project_dek where ref = $1", ref).
		Scan(&nonce, &wrapped, &destroyed)
	if err == nil && destroyed {
		return nil, nil, ErrDestroyed
	}
	return nonce, wrapped, wrap(err)
}

// DestroyKeys nulls the DEK and deletes the project's secrets and keys, in one
// transaction. Repeating it changes nothing.
func (s *Store) DestroyKeys(ctx context.Context, ref string) error {
	return s.tx(ctx, func(tx pgx.Tx) error { return destroyKeys(ctx, tx, ref) })
}

func destroyKeys(ctx context.Context, tx pgx.Tx, ref string) error {
	for _, q := range []string{
		"update project_dek set wrapped = null, nonce = null, destroyed_at = now() where ref = $1 and wrapped is not null",
		"delete from secret where ref = $1",
		"delete from project_key where ref = $1",
	} {
		if _, err := tx.Exec(ctx, q, ref); err != nil {
			return err
		}
	}
	return nil
}

// DestroyPurgedKeys is DestroyKeys of a project a purge takes — a deleted or
// purged one, or one moved to another node whose retention date is set —
// decided and done in one transaction under the project's row lock. Any
// other project is ErrConflict and keeps its keys: an import may have taken a
// moved row since the purge was queued.
func (s *Store) DestroyPurgedKeys(ctx context.Context, ref string) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		var state string
		var cleaned bool
		if err := tx.QueryRow(ctx, "select state, keep_until is not null from project where ref = $1 for update", ref).Scan(&state, &cleaned); err != nil {
			return err
		}
		if state != "deleted" && state != "purged" && !(state == "moved" && cleaned) {
			return fmt.Errorf("%w: the project is %s: a purge takes a deleted project, or a moved one whose files were removed", ErrConflict, state)
		}
		return destroyKeys(ctx, tx, ref)
	})
}

// PutSecret stores a sealed secret once; an existing (ref, name) is kept.
func (s *Store) PutSecret(ctx context.Context, ref, name string, nonce, ct []byte) error {
	_, err := s.pool.Exec(ctx, `insert into secret (ref, name, nonce, ciphertext) values ($1, $2, $3, $4)
		on conflict (ref, name) do nothing`, ref, name, nonce, ct)
	return wrap(err)
}

func (s *Store) GetSecret(ctx context.Context, ref, name string) (nonce, ct []byte, err error) {
	err = s.pool.QueryRow(ctx, "select nonce, ciphertext from secret where ref = $1 and name = $2", ref, name).Scan(&nonce, &ct)
	return nonce, ct, wrap(err)
}

// PutKey stores a public key of a project; storing the same row again is a
// no-op, a different class or JWK under the same (ref, kid) is ErrConflict.
func (s *Store) PutKey(ctx context.Context, k KeyRow) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `insert into project_key (ref, kid, class, jwk) values ($1, $2, $3, $4)
			on conflict (ref, kid) do nothing`, k.Ref, k.KID, k.Class, k.JWK)
		if err != nil || tag.RowsAffected() > 0 {
			return err
		}
		var same bool
		if err := tx.QueryRow(ctx, "select class = $3 and jwk = $4::jsonb from project_key where ref = $1 and kid = $2",
			k.Ref, k.KID, k.Class, string(k.JWK)).Scan(&same); err != nil {
			return err
		}
		if !same {
			return fmt.Errorf("%w: kid %q is stored with another key", ErrConflict, k.KID)
		}
		return nil
	})
}

func (s *Store) ListKeys(ctx context.Context, ref string) ([]KeyRow, error) {
	rows, err := s.pool.Query(ctx, "select ref, kid, class, jwk from project_key where ref = $1 order by created_at, kid", ref)
	if err != nil {
		return nil, err
	}
	ks, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (KeyRow, error) {
		var k KeyRow
		var jwk []byte
		err := r.Scan(&k.Ref, &k.KID, &k.Class, &jwk)
		k.JWK = jwk
		return k, err
	})
	return ks, wrap(err)
}

// KeyRowOf is a verification key as a project_key row: its public JWK in the
// one spelling jwtx.MarshalJWKS writes.
func KeyRowOf(ref string, k jwtx.Key) (KeyRow, error) {
	set, err := jwtx.MarshalJWKS([]jwtx.Key{k})
	if err != nil {
		return KeyRow{}, err
	}
	var s struct{ Keys []json.RawMessage }
	if err := json.Unmarshal(set, &s); err != nil || len(s.Keys) != 1 {
		return KeyRow{}, fmt.Errorf("store: key %.64q does not serialise as one key", k.KID)
	}
	return KeyRow{Ref: ref, KID: k.KID, Class: string(k.Class), JWK: s.Keys[0]}, nil
}

// MaxIssuerKeys is the most keys a project's issuer set holds.
const MaxIssuerKeys = 16

// ReplaceIssuerKeys replaces the project's issuer-class key rows by rows, in
// one transaction: the keys an issuer's tokens are verified with from then
// on, wherever the store's keys are read. The platform's two keys are not
// touched. ErrConflict, and nothing written, when rows is not 1 to
// MaxIssuerKeys issuer keys of ref with distinct key ids, when a row's key
// id or modulus is that of one of the project's platform keys, or when the
// project is not active, restarting or restoring; ErrNotFound without the
// project.
func (s *Store) ReplaceIssuerKeys(ctx context.Context, ref string, rows []KeyRow) error {
	if len(rows) < 1 || len(rows) > MaxIssuerKeys {
		return conflictf("an issuer key set holds 1 to %d keys, not %d", MaxIssuerKeys, len(rows))
	}
	modulus := func(jwk []byte) string {
		var j struct {
			N string `json:"n"`
		}
		json.Unmarshal(jwk, &j)
		return j.N
	}
	var kids, ns []string
	for _, r := range rows {
		n := modulus(r.JWK)
		if r.Ref != ref || r.Class != "issuer" || r.KID == "" || n == "" || slices.Contains(kids, r.KID) {
			return conflictf("the key set is not distinct issuer keys of project %s", ref)
		}
		kids, ns = append(kids, r.KID), append(ns, n)
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		var state string
		if err := tx.QueryRow(ctx, "select state from project where ref = $1 for update", ref).Scan(&state); err != nil {
			return wrap(err)
		}
		if state != "active" && state != "restarting" && state != "restoring" {
			return conflictf("project %s is %s: its issuer key set is not replaced", ref, state)
		}
		platform, err := tx.Query(ctx, "select kid, jwk from project_key where ref = $1 and class <> 'issuer'", ref)
		if err != nil {
			return err
		}
		type key struct {
			KID string
			JWK []byte
		}
		own, err := pgx.CollectRows(platform, pgx.RowToStructByPos[key])
		if err != nil {
			return err
		}
		for _, k := range own {
			if slices.Contains(kids, k.KID) || slices.Contains(ns, modulus(k.JWK)) {
				return conflictf("a key of the set is one of the platform's keys of project %s", ref)
			}
		}
		if _, err := tx.Exec(ctx, "delete from project_key where ref = $1 and class = 'issuer'", ref); err != nil {
			return err
		}
		for _, r := range rows {
			if _, err := tx.Exec(ctx, "insert into project_key (ref, kid, class, jwk) values ($1, $2, 'issuer', $3)", ref, r.KID, r.JWK); err != nil {
				return err
			}
		}
		return nil
	})
}
