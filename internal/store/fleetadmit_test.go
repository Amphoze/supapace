package store

import (
	"context"
	"fmt"
	"testing"

	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// movedHere is a project claimed at epoch 1 and moved to node-b, released and
// not cleaned up (no retention date).
func movedHere(t *testing.T, s *Store, n int) string {
	t.Helper()
	r := claimed(t, s, n)
	moveOutDone(t, s, r, "node-b")
	must(t, s.CommitRelease(context.Background(), r, "node-b", releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)))
	wantState(t, s, r, "moved")
	return r
}

// cleaned gives r the retention date its cleanup gives it.
func cleaned(t *testing.T, s *Store, r string) {
	t.Helper()
	sqlExec(t, s, "update project set keep_until = now() + interval '1 hour' where ref = $1", r)
}

func memOf(t *testing.T, s *Store, r string) int64 {
	t.Helper()
	return int64Of(t, s, "select mem_mb from project where ref = $1", r)
}

func int64Of(t *testing.T, s *Store, q string, args ...any) int64 {
	t.Helper()
	var n int64
	must(t, s.pool.QueryRow(context.Background(), q, args...).Scan(&n))
	return n
}

// Each term of admission holds a moved project's share until its cleanup:
// a new project's memory and processes with the services' shares, its
// proxy connections, a service's admission, and the node's own figures.
// Each refusal is followed by the same call after the retention date is
// set, which is taken.
func TestAdmit_MovedProjectHeldInEveryTerm(t *testing.T) {
	ctx := context.Background()

	t.Run("memory, with the moved project's service shares", func(t *testing.T) {
		s := newStore(t, testConfig())
		r := movedHere(t, s, 1)
		sqlExec(t, s, `update project set svc_admit = '{"realtime":{"mem_mb":100,"pids":10}}' where ref = $1`, r)
		mustCreate(t, s, ref(2))
		// The moved project's memory, its service share and the shared
		// container it holds, with the new project's, one MiB over.
		alloc := memOf(t, s, r) + 100 + svccfg.RealtimeMemMB + memOf(t, s, ref(2)) - 1
		sqlExec(t, s, "update node set mem_alloc_mb = $1", alloc)
		_, err := s.Place(ctx, ref(2))
		wantErr(t, err, ErrNodeFull)
		cleaned(t, s, r)
		mustPlace(t, s, ref(2))
	})

	t.Run("the proxy's connections", func(t *testing.T) {
		s := newStore(t, testConfig())
		r := movedHere(t, s, 1)
		mustCreate(t, s, ref(2))
		held := int64Of(t, s, "select conns from project where ref = $1", r)
		need := int64Of(t, s, "select conns from project where ref = $1", ref(2))
		must(t, s.SetNodeAllocs(ctx, int(held+need+poolcfg.ProxyFixedConns-1), 1<<50))
		_, err := s.Place(ctx, ref(2))
		wantErr(t, err, ErrNodeFull)
		cleaned(t, s, r)
		mustPlace(t, s, ref(2))
	})

	t.Run("a service's admission", func(t *testing.T) {
		s := newStore(t, testConfig())
		r := movedHere(t, s, 1)
		o := newActive(t, s, 2)
		// The two projects and the service's share and container, one MiB over.
		sqlExec(t, s, "update node set mem_alloc_mb = $1", memOf(t, s, r)+memOf(t, s, o)+50+svccfg.RealtimeMemMB-1)
		wantErr(t, s.AdmitService(ctx, o, "realtime", 50, 5), ErrNodeFull)
		cleaned(t, s, r)
		must(t, s.AdmitService(ctx, o, "realtime", 50, 5))
	})

	t.Run("the wire proxy's service ceiling", func(t *testing.T) {
		s := newStore(t, testConfig())
		projects, rtUnit, stUnit := proxyUnits()
		most := projects * (rtUnit + stUnit) / rtUnit // projects with Realtime the proxy takes
		r := movedHere(t, s, 1)
		holders := []string{r}
		for i := 2; i <= most; i++ {
			holders = append(holders, newActive(t, s, i))
		}
		for _, h := range holders {
			sqlExec(t, s, `update project set svc_admit = '{"realtime":{"mem_mb":0,"pids":0}}' where ref = $1`, h)
		}
		o := newActive(t, s, most+1)
		wantErr(t, s.AdmitService(ctx, o, "realtime", 0, 0), ErrNodeFull)
		cleaned(t, s, r)
		must(t, s.AdmitService(ctx, o, "realtime", 0, 0))
	})

	t.Run("the node's own figures", func(t *testing.T) {
		s := newStore(t, testConfig())
		r := movedHere(t, s, 1)
		sqlExec(t, s, `update project set svc_admit = '{"functions":{"mem_mb":64,"pids":7}}' where ref = $1`, r)
		held := memOf(t, s, r) + 64
		before, err := s.FleetAdmission(ctx, "")
		must(t, err)
		cleaned(t, s, r)
		after, err := s.FleetAdmission(ctx, "")
		must(t, err)
		if d := before.MemUsedMB - after.MemUsedMB; d != held {
			t.Errorf("the moved project held %d MiB of the node's figures, want %d", d, held)
		}
		if before.PidsUsed <= after.PidsUsed || before.ConnUsed <= after.ConnUsed {
			t.Errorf("processes %d → %d, connections %d → %d", before.PidsUsed, after.PidsUsed, before.ConnUsed, after.ConnUsed)
		}
	})
}

// A store migrated from each older schema counts a project moved after the
// migration as the current schema does: held until its cleanup.
func TestAdmit_MovedProjectHeldOnAMigratedStore(t *testing.T) {
	ctx := context.Background()
	for from := 1; from < schemaVersion; from++ {
		t.Run(fmt.Sprintf("from version %d", from), func(t *testing.T) {
			s := v1Store(t)
			for _, name := range migrations[:from-1] {
				b, err := migrationFiles.ReadFile(name)
				must(t, err)
				sqlExec(t, s, string(b))
			}
			sqlExec(t, s, "update cp_meta set schema_ver = $1", from)
			must(t, s.Migrate(ctx))
			must(t, s.EnsureNode(ctx, testConfig()))
			must(t, s.SetNodeAllocs(ctx, 1<<30, 1<<50))
			r := movedHere(t, s, 1)
			mustCreate(t, s, ref(2))
			sqlExec(t, s, "update node set mem_alloc_mb = $1", memOf(t, s, r)+memOf(t, s, ref(2))-1)
			_, err := s.Place(ctx, ref(2))
			wantErr(t, err, ErrNodeFull)
			if a, err := s.FleetAdmission(ctx, ""); err != nil || a.MemUsedMB != memOf(t, s, r)+memOf(t, s, ref(2)) {
				t.Fatalf("the node's figures: %+v %v", a, err)
			}
			cleaned(t, s, r)
			mustPlace(t, s, ref(2))
		})
	}
}
