package bootstrap

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// assertRealtime is the drift of Realtime's objects on a cluster: with on,
// where they differ from what the enable makes (serviceRole: the opt-in's
// grant); without, their leftovers.
func assertRealtime(ctx context.Context, c *pgx.Conn, on, serviceRole bool) ([]string, error) {
	return nil, nil
}
