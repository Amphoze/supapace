package store

import (
	"context"
	"errors"
	"testing"
)

// ImportNeedOf is what the project's row holds: the memory, processes and
// connection share an import writes into its own row from what it carries.
func TestImportNeedOf(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	sqlExec(t, s, "update project set conns = 7 where ref = $1", r)
	n, err := s.ImportNeedOf(ctx, r)
	must(t, err)
	want := ImportNeed{MemMB: memOf(t, s, r), Pids: int64Of(t, s, "select pids from project where ref = $1", r), Conns: 7}
	if n != want || n.MemMB != int64(defaultConfig.MemMB+postgrestMemMB) || n.Pids != projectPids {
		t.Fatalf("need %+v, want %+v", n, want)
	}
	_, err = s.ImportNeedOf(ctx, ref(9))
	wantErr(t, err, ErrNotFound)
}

// CheckImportAdmission is PlaceImport's rule, changing nothing: at the
// smallest memory and connection ceilings it admits, PlaceImport places the
// import; one below, both refuse. The ref's own row on the node, one an
// earlier move left there that its import rewrites, is not counted: with room
// for the project once, not twice, the check admits and the import places.
func TestCheckImportAdmission(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ term, row string }{{"memory", "importing"}, {"connections", "importing"},
		{"memory", "moved"}, {"connections", "moved"}} {
		term := tc.term
		t.Run(term+"/"+tc.row, func(t *testing.T) {
			s := newStore(t, testConfig())
			mustPlace(t, s, newActive(t, s, 1)) // a placed project counted on the node
			var r string
			if tc.row == "moved" { // moved away, never cleaned up: placed and counted
				r = newActive(t, s, 2)
				sqlExec(t, s, "update project set state = 'moved', moved_to = 'node-b' where ref = $1", r)
				// with a service's share, which the check does not count either
				sqlExec(t, s, `update project set svc_admit = '{"realtime":{"mem_mb":100,"pids":10}}' where ref = $1`, r)
			} else {
				r = newImporting(t, s, 2, 2)
			}
			sqlExec(t, s, "update project set conns = 5 where ref = $1", r)
			need := ImportNeed{MemMB: memOf(t, s, r), Pids: int64Of(t, s, "select pids from project where ref = $1", r),
				Conns: int64Of(t, s, "select conns from project where ref = $1", r)}
			set := func(v int64) {
				if term == "memory" {
					sqlExec(t, s, "update node set mem_alloc_mb = $1", v)
				} else {
					must(t, s.SetNodeAllocs(ctx, int(v), 1<<50))
				}
			}
			uid, projects := nextUID(t, s), int64Of(t, s, "select count(*) from project")
			unplaced := int64Of(t, s, "select count(*) from project where ref = $1 and uid is null", r)
			lo, hi := int64(1), int64(1<<20) // the smallest ceiling admitted is in (lo, hi]
			set(lo)
			wantErr(t, s.CheckImportAdmission(ctx, r, need), ErrNodeFull)
			set(hi)
			must(t, s.CheckImportAdmission(ctx, r, need))
			for hi-lo > 1 {
				mid := (lo + hi) / 2
				set(mid)
				switch err := s.CheckImportAdmission(ctx, r, need); {
				case err == nil:
					hi = mid
				case errors.Is(err, ErrNodeFull):
					lo = mid
				default:
					t.Fatal(err)
				}
			}
			if nextUID(t, s) != uid || int64Of(t, s, "select count(*) from project") != projects ||
				int64Of(t, s, "select count(*) from project where ref = $1 and uid is null", r) != unplaced {
				t.Fatal("the admission check changed the store")
			}
			if tc.row == "moved" {
				// Another ref's import counts this row: room for the project once, not twice.
				wantErr(t, s.CheckImportAdmission(ctx, ref(9), need), ErrNodeFull)
				// The import rewrites the row (ImportBundle): importing, not placed.
				sqlExec(t, s, "update project set state = 'importing', moved_to = null, uid = null, subnet_index = null where ref = $1", r)
			}
			set(lo)
			_, err := s.PlaceImport(ctx, r)
			wantErr(t, err, ErrNodeFull)
			set(hi)
			if _, err := s.PlaceImport(ctx, r); err != nil {
				t.Fatalf("at the ceiling the check admits (%d): %v", hi, err)
			}
		})
	}
}
