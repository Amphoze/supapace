package store

import (
	"context"
	"fmt"
	"time"

	"github.com/Amphoze/supapace/internal/svccfg"
	"github.com/jackc/pgx/v5"
)

// Function is one deployed version of a project's function: its bundle's
// SHA-256 (lower-case hex) and size. The bundle itself is on the node's
// disk, under the project's directory; the store keeps what names it.
type Function struct {
	Slug      string    `json:"slug"`
	Version   int64     `json:"version"`
	VerifyJWT bool      `json:"verify_jwt"`
	SHA256    string    `json:"sha256"`
	Bytes     int64     `json:"bytes"`
	CreatedAt time.Time `json:"created_at"`
}

// NextFunctionVersion is the version a new deploy of ref's slug gets: one
// above the newest stored, 1 for a slug with none.
func (s *Store) NextFunctionVersion(ctx context.Context, ref, slug string) (int64, error) {
	var v int64
	err := s.pool.QueryRow(ctx, "select coalesce(max(version), 0) + 1 from function where ref = $1 and slug = $2", ref, slug).Scan(&v)
	return v, wrap(err)
}

// PutFunction records f as a deployed version of ref. It refuses
// (ErrConflict) a version that is not above every stored one of the slug and
// a new slug past svccfg.FnMax functions; the project's row is locked, so two
// deploys are judged one after the other. f.CreatedAt is set to the stored time.
func (s *Store) PutFunction(ctx context.Context, ref string, f *Function) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "select 1 from project where ref = $1 for update", ref); err != nil {
			return err
		}
		var newest int64
		var others int
		if err := tx.QueryRow(ctx, `select coalesce(max(version) filter (where slug = $2), 0),
			count(distinct slug) filter (where slug <> $2) from function where ref = $1`, ref, f.Slug).Scan(&newest, &others); err != nil {
			return err
		}
		switch {
		case f.Version <= newest:
			return fmt.Errorf("%w: version %d of %s is not above the newest, %d", ErrConflict, f.Version, f.Slug, newest)
		case newest == 0 && others >= svccfg.FnMax:
			return fmt.Errorf("%w: the project has %d functions, at most %d", ErrConflict, others, svccfg.FnMax)
		}
		err := tx.QueryRow(ctx, "insert into function (ref, slug, version, verify_jwt, sha256, bytes) values ($1, $2, $3, $4, $5, $6) returning created_at",
			ref, f.Slug, f.Version, f.VerifyJWT, f.SHA256, f.Bytes).Scan(&f.CreatedAt)
		f.CreatedAt = f.CreatedAt.UTC()
		return err
	})
}

// ListFunctions returns the newest version of each of ref's functions, by
// slug.
func (s *Store) ListFunctions(ctx context.Context, ref string) ([]Function, error) {
	rows, err := s.pool.Query(ctx, `select distinct on (slug) slug, version, verify_jwt, sha256, bytes, created_at
		from function where ref = $1 order by slug, version desc`, ref)
	if err != nil {
		return nil, wrap(err)
	}
	fs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Function, error) {
		var f Function
		err := r.Scan(&f.Slug, &f.Version, &f.VerifyJWT, &f.SHA256, &f.Bytes, &f.CreatedAt)
		f.CreatedAt = f.CreatedAt.UTC()
		return f, err
	})
	return fs, wrap(err)
}

// DeleteFunction removes every version of ref's slug; ErrNotFound when it
// has none.
func (s *Store) DeleteFunction(ctx context.Context, ref, slug string) error {
	t, err := s.pool.Exec(ctx, "delete from function where ref = $1 and slug = $2", ref, slug)
	if err == nil && t.RowsAffected() == 0 {
		return ErrNotFound
	}
	return wrap(err)
}

// ReplaceSecret stores a sealed secret of ref, replacing one of that name.
func (s *Store) ReplaceSecret(ctx context.Context, ref, name string, nonce, ct []byte) error {
	_, err := s.pool.Exec(ctx, `insert into secret (ref, name, nonce, ciphertext) values ($1, $2, $3, $4)
		on conflict (ref, name) do update set nonce = excluded.nonce, ciphertext = excluded.ciphertext, created_at = now()`,
		ref, name, nonce, ct)
	return wrap(err)
}
