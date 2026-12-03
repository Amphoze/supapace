package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/store"
)

var (
	_ issuerStore = (*store.Store)(nil)
	_ interface {
		SetIssuerKeys(context.Context, string, []store.KeyRow) (adminapi.RotationOutcome, error)
	} = ops{}
)

// issuerKeyStore is keyStore with the issuer key set's commit: the stored
// kid of the fake world becomes the set's first.
type issuerKeyStore struct{ *keyStore }

func (s issuerKeyStore) ReplaceIssuerKeys(_ context.Context, ref string, rows []store.KeyRow) error {
	s.c.add("ReplaceIssuerKeys:" + ref)
	s.db.mu.Lock()
	defer s.db.mu.Unlock()
	if s.db.commitErr != nil {
		return s.db.commitErr
	}
	s.db.kids[ref] = rows[0].KID
	return nil
}

// Replacing a project's issuer key set is the rotation's path: the store's
// commit first, then the gateway's route entry until the gateway serves it,
// then the REST key set with its reload signal — each from the store's keys
// at the moment of its write. A failed commit changes nothing anywhere; a
// failure after it is an outcome the round repairs, never an error.
func TestOps_SetIssuerKeys_CommitThenSwapThenKeySet(t *testing.T) {
	ctx := context.Background()
	k := newKeyWorld(t)
	ref := k.project(1, "active", true)
	k.setRoute(ref, "active")
	k.d.st = issuerKeyStore{k.kst}
	o := ops{k.d}
	rows := []store.KeyRow{{Ref: ref, KID: "issuer-2026-12", Class: "issuer"}}

	got, err := o.SetIssuerKeys(ctx, ref, rows)
	if err != nil || got.Gateway != "done" || got.Rest != "done" || got.Err != nil {
		t.Fatalf("outcome %+v, %v", got, err)
	}
	before(t, k.c, "ReplaceIssuerKeys:"+ref, "SwapRouteKeys:"+ref, "SyncKeySet:"+ref, "signal:"+ref)
	if gw, set := k.db.disk(ref); gw != "issuer-2026-12" || set != "issuer-2026-12" {
		t.Fatalf("on disk: gateway %s, key set %s", gw, set)
	}
	if k.c.count("NewRotation:"+ref) != 0 {
		t.Error("an issuer key set's replacement made service-key material")
	}

	// A sleeping or stopped project has no REST container: its next start
	// renders the stored set; the gateway's entry is written all the same.
	k.kag.setUp("postgrest-"+ref, false)
	rows[0].KID = "issuer-2027-01"
	got, err = o.SetIssuerKeys(ctx, ref, rows)
	if gw, _ := k.db.disk(ref); err != nil || got.Gateway != "done" || got.Rest != string(agent.KeySetNoService) || got.Err != nil || gw != "issuer-2027-01" {
		t.Fatalf("no running service: %+v, %v, gateway %s", got, err, gw)
	}
	k.kag.setUp("postgrest-"+ref, true)

	// A failure after the commit: the outcome names the step, the commit stands.
	k.kag.set(func() { k.kag.syncErr = errors.New("render failed") })
	rows[0].KID = "issuer-2027-02"
	got, err = o.SetIssuerKeys(ctx, ref, rows)
	if err != nil || got.Gateway != "done" || got.Err == nil || !strings.Contains(got.Rest, "render failed") || k.db.kid(ref) != "issuer-2027-02" {
		t.Fatalf("step 3 failing: %+v, %v", got, err)
	}
	k.kag.set(func() { k.kag.syncErr = nil })

	// A refused commit: an error, and neither the route nor the key set is touched.
	k.db.commitErr = fmt.Errorf("%w: a platform key", store.ErrConflict)
	swaps, syncs := k.c.count("SwapRouteKeys:"+ref), k.c.count("SyncKeySet:"+ref)
	rows[0].KID = "refused"
	if _, err := o.SetIssuerKeys(ctx, ref, rows); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("refused commit: %v", err)
	}
	if gw, set := k.db.disk(ref); k.c.count("SwapRouteKeys:"+ref) != swaps || k.c.count("SyncKeySet:"+ref) != syncs || gw == "refused" || set == "refused" {
		t.Fatal("a refused commit reached the gateway or the key set")
	}

	// A daemon whose store cannot replace the set refuses and changes nothing.
	k.db.commitErr = nil
	k.d.st = k.kst
	if _, err := o.SetIssuerKeys(ctx, ref, rows); !errors.Is(err, store.ErrConflict) || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("no capability: %v", err)
	}
}
