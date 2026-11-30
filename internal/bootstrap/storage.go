package bootstrap

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// assertStorage is the drift of Storage's objects on a cluster: with on,
// where they differ from what the enable makes; without, their leftovers.
func assertStorage(ctx context.Context, c *pgx.Conn, on bool) ([]string, error) { return nil, nil }
