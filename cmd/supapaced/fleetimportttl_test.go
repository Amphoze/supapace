package main

import (
	"context"
	"slices"
	"testing"
	"time"
)

// An import offered more than a day ago that no release names is wiped, and
// one that wrote no rows has its offer and sealed secrets removed; a fresh
// one, one the source released to this node, and every importing copy while
// the ledger does not answer are kept. A given-back import whose wipe failed is queued
// again.
func TestImportTTL(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	stale, fresh, bare, released, gave := refN(1), refN(2), refN(3), refN(4), refN(5)
	for _, r := range []string{stale, fresh, released, gave} {
		w.importing(r)
	}
	w.offered(bare)
	w.release(released, impSelf)
	w.release(gave, impSelf)
	_, err := w.o.FleetImportGiveBack(ctx, gave)
	must(t, err)
	all, err := w.st.ListOperations(ctx, gave)
	must(t, err)
	must(t, w.st.StartOperation(ctx, all[0].ID))
	must(t, w.st.FinishOperation(ctx, all[0].ID, "failed", "internal: the wipe failed"))
	dbExec(t, w.p, "update fleet_token set created_at = now() - interval '25 hours' where kind = 'offer' and ref <> $1", fresh)

	// The ledger does not answer: no copy is wiped on a guess.
	w.fl.mu.Lock()
	w.fl.unread = true
	w.fl.mu.Unlock()
	w.d.sweepImports(ctx)
	if got := w.kinds(stale); !slices.Equal(got, []string{"import:pending"}) {
		t.Fatalf("swept with the ledger unread: %v", got)
	}
	w.fl.mu.Lock()
	w.fl.unread = false
	w.fl.mu.Unlock()

	w.d.sweepImports(ctx)
	for ref, want := range map[string][]string{
		stale:    {"import:failed", "import-wipe:pending"},
		fresh:    {"import:pending"},
		released: {"import:pending"},
		gave:     {"import:failed", "import-wipe:pending"},
	} {
		if got := w.kinds(ref); !slices.Equal(got, want) {
			t.Errorf("%s: operations %v, want %v", ref, got, want)
		}
	}
	if w.token(bare, 2, "offer") != "" || slices.Contains(w.left(), bare+".sealed") || !slices.Contains(w.sl.forgotten, bare) {
		t.Fatalf("a stale offer without rows was kept: left %v", w.left())
	}
	if w.token(fresh, 2, "offer") == "" || !slices.Contains(w.left(), fresh+".sealed") {
		t.Fatal("a fresh import was swept")
	}

	// The loop sweeps at its start and ends with its context.
	old := importTTL
	importTTL = 0
	t.Cleanup(func() { importTTL = old })
	lctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); w.d.importTTLLoop(lctx) }()
	eventually(t, 10*time.Second, "the loop's first sweep", func() bool {
		return slices.Equal(w.kinds(fresh), []string{"import:failed", "import-wipe:pending"})
	})
	cancel()
	<-done
}
