package store

import (
	"context"
	"time"
)

// ReadOnlySince is when the quota signal set ref read-only (SetReadOnlySince);
// nil when it is not set. An unknown ref is ErrNotFound.
func (s *Store) ReadOnlySince(ctx context.Context, ref string) (*time.Time, error) {
	var at *time.Time
	err := s.pool.QueryRow(ctx, "select read_only_since from project where ref = $1", ref).Scan(&at)
	return at, wrap(err)
}
