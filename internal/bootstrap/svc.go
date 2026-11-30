package bootstrap

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// SvcExpect is what a project's settings say of its services.
type SvcExpect struct {
	Storage, Realtime, RealtimeServiceRole bool
}

// AssertSvc reports, under the checks svc-storage and svc-realtime, where a
// cluster differs from its services' settings: an enabled service whose
// objects differ from what its enable makes, or a disabled one's leftovers.
// As every check, what it reports is drift, never a guarantee.
func AssertSvc(ctx context.Context, c *pgx.Conn, expect SvcExpect) ([]nodecfg.CheckResult, error) {
	r := &report{n: map[string]int{}}
	for _, part := range []struct {
		check string
		diff  func() ([]string, error)
	}{
		{"svc-storage", func() ([]string, error) { return assertStorage(ctx, c, expect.Storage) }},
		{"svc-realtime", func() ([]string, error) { return assertRealtime(ctx, c, expect.Realtime, expect.RealtimeServiceRole) }},
	} {
		d, err := part.diff()
		if err != nil {
			return nil, fmt.Errorf("bootstrap: assert %s: %w", part.check, err)
		}
		for _, l := range d {
			r.add(part.check, "%s", l)
		}
	}
	return r.out, nil
}
