package store

import (
	"context"
	"testing"

	"github.com/Amphoze/supapace/internal/poolcfg"
)

// The figures are the admission rule's: an empty node holds only the proxy's
// fixed connections; an active project adds its memory, processes and share
// and takes a slice; a deleted one holds none of them; the control, a node
// name the store does not know, is refused.
func TestFleetAdmission(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	var want int64
	must(t, s.pool.QueryRow(ctx, "select 1 << (slice_prefix - masklen(project_block)) from node").Scan(&want))

	a, err := s.FleetAdmission(ctx, "")
	must(t, err)
	if a.MemAllocMB != 1<<20 || a.PidsAlloc != 1<<20 || a.MemUsedMB != 0 || a.PidsUsed != 0 ||
		a.ConnUsed != poolcfg.ProxyFixedConns || a.FreeSlices != want {
		t.Fatalf("empty node: %+v (slices %d)", a, want)
	}
	byName, err := s.FleetAdmission(ctx, "local")
	must(t, err)
	if byName != a {
		t.Fatalf("by name %+v, by default %+v", byName, a)
	}

	op := mustCreate(t, s, ref(1))
	mustPlace(t, s, ref(1))
	activate(t, s, ref(1), op)
	var conns int64
	must(t, s.pool.QueryRow(ctx, "select conns from project where ref = $1", ref(1)).Scan(&conns))
	a, err = s.FleetAdmission(ctx, "local")
	must(t, err)
	if a.MemUsedMB != 768 || a.PidsUsed != 576 || a.ConnUsed != poolcfg.ProxyFixedConns+conns || a.FreeSlices != want-1 {
		t.Fatalf("one active project: %+v", a)
	}

	// A deleted project holds no memory, no processes and no connections; its
	// slice stays taken until purged (a purge frees it).
	markDeleted(t, s, ref(1))
	a, err = s.FleetAdmission(ctx, "local")
	must(t, err)
	if a.MemUsedMB != 0 || a.PidsUsed != 0 || a.ConnUsed != poolcfg.ProxyFixedConns {
		t.Fatalf("deleted project still counted: %+v", a)
	}

	// A parked project is counted (it holds its place on the node).
	op2 := mustCreate(t, s, ref(2))
	mustPlace(t, s, ref(2))
	activate(t, s, ref(2), op2)
	must(t, s.SetProjectState(ctx, ref(2), "parked"))
	if a, err = s.FleetAdmission(ctx, "local"); err != nil || a.MemUsedMB != 768 {
		t.Fatalf("parked project: %+v %v", a, err)
	}

	// A project created and not placed yet is counted, as a create's
	// admission counts it; it takes no slice yet.
	mustCreate(t, s, ref(3))
	if a, err = s.FleetAdmission(ctx, "local"); err != nil || a.MemUsedMB != 2*768 || a.FreeSlices != want-2 {
		t.Fatalf("unplaced project: %+v %v", a, err)
	}

	_, err = s.FleetAdmission(ctx, "elsewhere")
	wantErr(t, err, ErrNotFound)
}
