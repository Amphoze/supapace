package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/store"
)

// The target side's daemon operations against objects that are not valid,
// repeated calls and racing routes: an object that is not valid is unknown,
// never taken as absent where absence is acted on; a wipe never takes a
// project the ledger may give to this node; a call repeated after a partial
// effect completes it once; the routes and the sweep racing one another
// leave one of an import's end states.

func (w *impWorld) verdict(key string, v fleet.Verdict) {
	w.fl.mu.Lock()
	defer w.fl.mu.Unlock()
	w.fl.verdicts[key] = v
}

// The source's release of the import's epoch is present and not valid (a
// wrong signer, a broken chain — or the release itself, judged against a
// fleet state this node read wrong): that is unknown. The wipe acts on "no
// release names this node", so it is refused, by the route and by the
// sweep, exactly as for an unread key. Control: absent, it wipes.
func TestWipe_InvalidReleaseIsNotAbsent(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	old := importTTL
	importTTL = 0
	t.Cleanup(func() { importTTL = old })
	ref, ctl := refN(1), refN(2)
	w.importing(ref)
	w.importing(ctl)
	w.verdict(fleet.ProjectKey(fleet.TypeRelease, ref, 1), fleet.Verdict{State: fleet.Invalid, Reason: fleet.ReasonWrongSigner,
		Obj: &fleet.Object{Type: fleet.TypeRelease, Signer: impSource, Target: impSelf, Record: fleet.HashOf(impRecord), LSN: impLSN}})
	if id, err := w.o.FleetImportWipe(ctx, ref); err == nil {
		t.Errorf("the wipe route queued wipe %d over a release that is present and not valid", id)
	}
	w.d.sweepImports(ctx)
	for _, k := range w.kinds(ref) {
		if strings.HasPrefix(k, "import-wipe") {
			t.Errorf("a wipe was queued over a release that is present and not valid: %v", w.kinds(ref))
			break
		}
	}
	// Control: no release at all.
	if got := w.kinds(ctl); len(got) != 2 || got[1] != "import-wipe:pending" {
		t.Fatalf("control: %v", got)
	}
}

// Once this node holds its own claim of the import's epoch (the promotion's
// P3 signed it on a valid release; the coordinator may publish it at any
// time), the import is the project's next owner: a wipe would leave the
// fleet's owner with nothing. Refused, whatever the release reads now.
// Control: without the claim, the same wipe is queued.
func TestWipe_RefusedOnceThisNodeClaimed(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	ref, ctl := refN(1), refN(2)
	w.importing(ref)
	w.importing(ctl)
	c, err := w.fl.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 2, Kind: fleet.KindMove, Auth: fleet.HashOf([]byte("release"))})
	must(t, err)
	must(t, w.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 2, Kind: "claim", Body: c}))
	must(t, w.st.MarkFleetTokenPublished(ctx, ref, 2, "claim"))
	// The release reads absent (its versions hidden from this node).
	if id, err := w.o.FleetImportWipe(ctx, ref); err == nil {
		t.Errorf("wipe %d queued over this node's published claim of the epoch", id)
	}
	if w.state(ref) != "importing" {
		t.Errorf("project %s", w.state(ref))
	}
	id, err := w.o.FleetImportWipe(ctx, ctl)
	must(t, err)
	if id == 0 {
		t.Fatal("control: no wipe")
	}
}

// failWipeOnce fails the first queueing of a wipe, after the give-back's
// transaction committed: a crash between the two writes.
type failWipeOnce struct {
	*store.Store
	mu     sync.Mutex
	failed bool
}

func (s *failWipeOnce) SubmitImportWipe(ctx context.Context, ref string) (int64, error) {
	s.mu.Lock()
	fail := !s.failed
	s.failed = true
	s.mu.Unlock()
	if fail {
		return 0, errors.New("the daemon stopped")
	}
	return s.Store.SubmitImportWipe(ctx, ref)
}

// A give-back interrupted after its transaction and before its wipe: called
// again, it signs nothing anew, answers the same two tokens and queues the
// wipe.
func TestGiveBack_RetryAfterCrashBeforeWipe(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	w.d.st = &failWipeOnce{Store: w.st}
	ref := refN(1)
	w.importing(ref)
	w.release(ref, impSelf)
	if _, err := w.o.FleetImportGiveBack(ctx, ref); err == nil {
		t.Fatal("the injected crash did not happen")
	}
	if w.state(ref) != "moved" {
		t.Fatalf("project %s after the give-back's transaction", w.state(ref))
	}
	rel := w.token(ref, 2, "release")
	toks, err := w.o.FleetImportGiveBack(ctx, ref)
	must(t, err)
	if len(w.fl.signed) != 2 || len(toks) != 2 || string(toks[1].Body) != rel {
		t.Fatalf("%d signed, tokens %d", len(w.fl.signed), len(toks))
	}
	if got := w.kinds(ref); len(got) != 2 || got[1] != "import-wipe:pending" {
		t.Fatalf("operations %v", got)
	}
}

// flakyRecords fails the first record load after the bundle's rows were
// written: a crash in the middle of rows.
type flakyRecords struct {
	*impRecords
	mu     sync.Mutex
	failed bool
}

func (r *flakyRecords) LoadRecord(ctx context.Context, ref, loc string, in io.Reader, want fleet.Hash) (int, error) {
	r.mu.Lock()
	fail := !r.failed
	r.failed = true
	r.mu.Unlock()
	if fail {
		return 0, errors.New("the daemon stopped")
	}
	return r.impRecords.LoadRecord(ctx, ref, loc, in, want)
}

// rows interrupted between the bundle's rows and the record's: again, it
// writes the bundle's rows no second time, loads the record, removes its
// file and queues one import.
func TestRows_RetryAfterCrashBetweenBodyAndRecord(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	w.d.records = &flakyRecords{impRecords: w.rec}
	ref := refN(1)
	w.offered(ref)
	must(t, w.o.FleetImportBundle(ctx, ref, []byte("bundle of "+ref)))
	must(t, w.o.FleetImportRecord(ctx, ref, bytes.NewReader(impRecord)))
	if _, err := w.o.FleetImportRows(ctx, ref, false); err == nil {
		t.Fatal("the injected crash did not happen")
	}
	if w.state(ref) != "importing" || len(w.kinds(ref)) != 0 {
		t.Fatalf("%s %v", w.state(ref), w.kinds(ref))
	}
	id, err := w.o.FleetImportRows(ctx, ref, false)
	must(t, err)
	if id == 0 || len(w.rec.bodies) != 1 || len(w.rec.loaded) != 1 || len(w.left()) != 1 {
		t.Fatalf("op %d, %d body writes, %d loads, left %v", id, len(w.rec.bodies), len(w.rec.loaded), w.left())
	}
}

// Give-back, wipe, the sweep and the entry into service race, repeated, on
// imports the source released to this node: the wipe and the sweep never
// take one; exactly one of the give-back and the entry takes effect.
func TestRoutesRaceSweepAndEntry(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	old := importTTL
	importTTL = 0
	t.Cleanup(func() { importTTL = old })
	for i := 1; i <= 6; i++ {
		ref := refN(i)
		w.importing(ref)
		w.release(ref, impSelf)
		c, err := w.fl.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 2, Kind: fleet.KindMove})
		must(t, err)
		must(t, w.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 2, Kind: "claim", Body: c}))
		must(t, w.st.MarkFleetTokenPublished(ctx, ref, 2, "claim"))
		var wg sync.WaitGroup
		start := make(chan struct{})
		var gbErr, finErr error
		wg.Add(4)
		go func() { defer wg.Done(); <-start; _, gbErr = w.o.FleetImportGiveBack(ctx, ref) }()
		go func() { defer wg.Done(); <-start; w.o.FleetImportWipe(ctx, ref) }()
		go func() { defer wg.Done(); <-start; w.d.sweepImports(ctx) }()
		go func() { defer wg.Done(); <-start; finErr = w.st.FinishImport(ctx, ref, 2) }()
		close(start)
		wg.Wait()
		st, kinds := w.state(ref), w.kinds(ref)
		switch {
		case gbErr == nil && finErr == nil:
			t.Fatalf("%s: given back and in service: %s %v", ref, st, kinds)
		case finErr == nil:
			if st != "active" || w.token(ref, 2, "release") != "" {
				t.Fatalf("%s: in service as %s, release %q", ref, st, w.token(ref, 2, "release"))
			}
		case gbErr == nil:
			if st != "moved" || w.token(ref, 2, "release") == "" {
				t.Fatalf("%s: given back as %s", ref, st)
			}
		default:
			t.Fatalf("%s: neither: %v / %v", ref, gbErr, finErr)
		}
		wipes := 0
		for _, k := range kinds {
			if strings.HasPrefix(k, "import-wipe") {
				wipes++
			}
		}
		if (st == "active" && wipes != 0) || (st == "moved" && wipes != 1) {
			t.Fatalf("%s: %s with operations %v", ref, st, kinds)
		}
	}
}

// What the import routes answer and log on their refusals carries no part
// of the transfer credential or of the sealed file, including a bundle and a
// record that carry the secret as their bytes.
func TestRefusalsCarryNoSecret(t *testing.T) {
	w := newImpWorld(t)
	logs := captureLogs(t)
	ctx := context.Background()
	ref := refN(1)
	w.offered(ref)
	var said []string
	add := func(err error) {
		if err != nil {
			said = append(said, err.Error())
		}
	}
	add(w.o.FleetImportBundle(ctx, ref, []byte(impSecret)))
	add(w.o.FleetImportRecord(ctx, ref, strings.NewReader(impSecret)))
	must(t, w.o.FleetImportBundle(ctx, ref, []byte("bundle of "+ref)))
	add(w.o.FleetImportRecord(ctx, ref, strings.NewReader(impSecret+impSealed)))
	_, err := w.o.FleetImportRows(ctx, ref, false)
	add(err)
	_, err = w.o.FleetImportGiveBack(ctx, ref)
	add(err)
	src := w.src()
	src.Location.Bucket = impSecret
	_, err = w.o.FleetImportOffer(ctx, refN(2), 2, src)
	add(err)
	if len(said) < 5 {
		t.Fatalf("not every refusal was taken: %v", said)
	}
	said = append(said, logs.String())
	for _, s := range said {
		for _, secret := range []string{impSecret, impAccess, impSealed} {
			if strings.Contains(s, secret) {
				t.Fatalf("a secret is in %.200q", s)
			}
		}
	}
}

// A bundle whose header names another target, or a store schema newer than
// this node's, is refused at upload and nothing is stored; an older schema is
// taken.
func TestBundle_HeaderRefusals(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	for i, change := range []func(*fleet.BundleHeader){
		func(h *fleet.BundleHeader) { h.Target = "node-c" },
		func(h *fleet.BundleHeader) { h.Schema = store.SchemaVersion() + 1 },
		func(h *fleet.BundleHeader) { h.Format = fleet.BundleFormat + 1 },
	} {
		ref := refN(i + 1)
		w.offered(ref)
		w.sl.mu.Lock()
		h := w.sl.hdr[ref]
		change(&h)
		w.sl.hdr[ref] = h
		w.sl.mu.Unlock()
		wantConflict(t, w.o.FleetImportBundle(ctx, ref, []byte("bundle of "+ref)))
		if w.token(ref, 1, "bundle") != "" {
			t.Fatalf("case %d: a refused bundle was stored", i)
		}
	}
	// Control: an older schema, 10 (the browser log-out's, before the fleet's
	// tables), is taken.
	ref := refN(9)
	w.offered(ref)
	w.sl.mu.Lock()
	h := w.sl.hdr[ref]
	h.Schema = 10
	w.sl.hdr[ref] = h
	w.sl.mu.Unlock()
	must(t, w.o.FleetImportBundle(ctx, ref, []byte("bundle of "+ref)))
	if w.token(ref, 1, "bundle") == "" {
		t.Fatal("a bundle of schema 10 was not stored")
	}
}

// An import the ledger fenced (its row fenced, its offer still stored): a
// give-back signs nothing; a wipe or the sweep removes its offer, its record
// file and its secrets, and queues nothing over the fenced row.
func TestFencedImport_GiveBackAndWipe(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	old := importTTL
	importTTL = 0
	t.Cleanup(func() { importTTL = old })
	ref := refN(1)
	w.importing(ref)
	w.release(ref, impSelf)
	_, err := w.st.SetFenced(ctx, ref, "owners/x/3.claim")
	must(t, err)
	before := len(w.kinds(ref))
	_, err = w.o.FleetImportGiveBack(ctx, ref)
	if err == nil || len(w.fl.signed) != 0 || w.token(ref, 2, "release") != "" {
		t.Fatalf("a fenced import was given back: %v, %d signed", err, len(w.fl.signed))
	}
	id, err := w.o.FleetImportWipe(ctx, ref)
	must(t, err)
	if id != 0 || w.state(ref) != "fenced" || w.token(ref, 2, "offer") != "" || len(w.left()) != 0 || len(w.kinds(ref)) != before {
		t.Fatalf("op %d, %s, left %v, %v", id, w.state(ref), w.left(), w.kinds(ref))
	}
}

// A give-back signed and stored before the node was declared lost is still
// answered afterwards, the same two tokens and nothing signed anew (the
// coordinator may publish it; another node's later claim of the same key is
// judged by the ledger, one wins). One not signed before the loss is
// refused as node_lost.
func TestGiveBack_SignedBeforeTheLossStillAnswered(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	gave, other := refN(1), refN(2)
	for _, ref := range []string{gave, other} {
		w.importing(ref)
		w.release(ref, impSelf)
	}
	first, err := w.o.FleetImportGiveBack(ctx, gave)
	must(t, err)
	w.fl.mu.Lock()
	w.fl.lost = true
	signed := len(w.fl.signed)
	w.fl.mu.Unlock()
	again, err := w.o.FleetImportGiveBack(ctx, gave)
	must(t, err)
	if len(again) != 2 || string(again[0].Body) != string(first[0].Body) || string(again[1].Body) != string(first[1].Body) || len(w.fl.signed) != signed {
		t.Fatalf("after the loss: %d tokens, %d signed (was %d)", len(again), len(w.fl.signed), signed)
	}
	if _, err := w.o.FleetImportGiveBack(ctx, other); !errors.Is(err, adminapi.ErrNodeLost) {
		t.Fatalf("a give-back first asked after the loss: %v", err)
	}
	if w.state(other) != "importing" {
		t.Fatalf("a refused give-back left the project %s", w.state(other))
	}
}
