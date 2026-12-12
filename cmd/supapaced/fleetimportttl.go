package main

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/store"
)

// An import that no release names does not stay: importTTL after its offer
// it is wiped, and its key and transfer credential destroyed with it. The
// sweep applies the wipe route's own refusals: an import the source released
// to this node is kept (it is this node's to promote or give back), and so
// is every import while the ledger does not answer — it is looked at again
// at the next round.
var (
	importTTL        = 24 * time.Hour
	importSweepEvery = time.Hour
)

// importTTLLoop sweeps the stale imports at its start and every
// importSweepEvery, until ctx ends.
func (d *daemon) importTTLLoop(ctx context.Context) {
	t := time.NewTicker(importSweepEvery)
	defer t.Stop()
	for {
		d.sweepImports(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// sweepImports wipes every import offered more than importTTL ago, and
// queues again the wipe of one given back whose wipe had failed. A node in
// no fleet has none.
func (d *daemon) sweepImports(ctx context.Context) {
	i, unlock, err := ops{d}.importer()
	if err != nil {
		return
	}
	defer unlock()
	refs, err := i.st.StaleImports(ctx, importTTL)
	if err != nil {
		slog.Warn("stale imports", "err", clean(err))
		return
	}
	for _, ref := range refs {
		id, err := i.wipe(ctx, ref, true)
		if err != nil {
			slog.Info("a stale import is kept", "ref", ref, "why", clean(err))
			continue
		}
		slog.Info("a stale import is wiped", "ref", ref, "op", id)
	}
	// What the import directory holds for a ref without an offer: an offer a
	// stop cut between its sealing and its token, or an end whose last removal
	// did not happen. No import is in flight for it (the routes are locked).
	es, err := os.ReadDir(d.p.FleetImportDir())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("the import directory", "err", clean(err))
	}
	seen := map[string]bool{}
	for _, e := range es {
		ref, _, _ := strings.Cut(e.Name(), ".")
		if seen[ref] || !logRefRE.MatchString(ref) {
			continue
		}
		seen[ref] = true
		if _, err := i.st.ImportEpoch(ctx, ref); !errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err := i.clearImport(ctx, ref); err != nil {
			slog.Warn("what an import without an offer left", "ref", ref, "err", clean(err))
			continue
		}
		slog.Info("what an import without an offer left is removed", "ref", ref)
	}
}
