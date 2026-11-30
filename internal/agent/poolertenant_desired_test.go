package agent

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

// TestDesiredPoolerTenant_IsTheRowARegistrationIsComparedWith: the exported
// row is the one a registration compares the registry with — a registry that
// holds it gets no call, for a specification of defaults and for one with its
// own values — and it is that row member for member: the wire proxy's
// platform address, the slice's pool port, the defaults and the open list
// where the specification holds none. The control is the same row with one
// member changed, which is registered again.
func TestDesiredPoolerTenant_IsTheRowARegistrationIsComparedWith(t *testing.T) {
	x := newTenantFix(t)
	ctx := context.Background()
	own := x.s
	own.PoolSize, own.MaxClients = 7, 50
	own.AllowList = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("198.51.100.7/32")}
	for name, s := range map[string]Spec{"defaults": x.s, "own values": own} {
		row := x.a.DesiredPoolerTenant(s)
		x.reset()
		x.rows = []PoolerTenantRow{row}
		if err := x.a.RegisterPoolerTenant(ctx, s); err != nil || len(x.requests()) != 0 {
			t.Fatalf("%s: a registry holding the desired row: %v, requests %q", name, err, x.requests())
		}
		changed := row
		changed.DBPort++
		x.reset()
		x.rows = []PoolerTenantRow{changed}
		if err := x.a.RegisterPoolerTenant(ctx, s); err != nil || len(x.requests()) != 1 {
			t.Fatalf("%s: control: %v, requests %q", name, err, x.requests())
		}
	}
	want := PoolerTenantRow{Ref: x.s.Ref, DBHost: dashcfg.Static(x.a.cfg).Pgcap.String(), AuthQuery: poolcfg.AuthQuery,
		DBPort: poolcfg.PoolPort(x.s.SubnetIndex), PoolSize: poolcfg.DefaultPoolSize, MaxClients: poolcfg.DefaultMaxClients,
		AllowList: []string{"0.0.0.0/0"}, EnforceSSL: true}
	if got := x.a.DesiredPoolerTenant(x.s); !got.equal(want) {
		t.Fatalf("defaults: %+v, want %+v", got, want)
	}
	if got := x.a.DesiredPoolerTenant(own); got.PoolSize != 7 || got.MaxClients != 50 ||
		!slices.Equal(got.AllowList, []string{"203.0.113.0/24", "198.51.100.7/32"}) {
		t.Fatalf("own values: %+v", got)
	}
}
