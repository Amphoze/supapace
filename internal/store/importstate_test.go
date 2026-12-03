package store

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
)

// newImporting makes project n as an import's rows leave it: importing, not
// placed, with this node's offer at epoch.
func newImporting(t *testing.T, s *Store, n int, epoch int64) string {
	t.Helper()
	r := ref(n)
	op := mustCreate(t, s, r)
	must(t, s.StartOperation(context.Background(), op))
	must(t, s.FinishOperation(context.Background(), op, "done", ""))
	sqlExec(t, s, "update project set state = 'importing' where ref = $1", r)
	must(t, s.PutFleetToken(context.Background(), ftoken(r, epoch, "offer", "offer")))
	must(t, s.PutFleetToken(context.Background(), ftoken(r, epoch-1, "bundle", "bundle")))
	return r
}

// signed returns a claim and a release of r at epoch, the release naming
// target, as a node's key signs them.
func signed(t *testing.T, r string, epoch int64, target string) (claim, release FleetToken) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	must(t, err)
	c, err := fleet.Sign(key, fleet.Object{Type: fleet.TypeClaim, Fleet: "f1", Ref: r, Epoch: uint64(epoch), Kind: fleet.KindMove, Signer: "node-b"})
	must(t, err)
	rel, err := fleet.Sign(key, fleet.Object{Type: fleet.TypeRelease, Fleet: "f1", Ref: r, Epoch: uint64(epoch), Signer: "node-b",
		Auth: fleet.HashOf(c), Target: target, LSN: "0/3000028"})
	must(t, err)
	return FleetToken{Ref: r, Epoch: epoch, Kind: "claim", Body: c}, FleetToken{Ref: r, Epoch: epoch, Kind: "release", Body: rel}
}

// ready ends the import's operation done, as its last step does.
func ready(t *testing.T, s *Store, id int64) {
	t.Helper()
	must(t, s.StartOperation(context.Background(), id))
	must(t, s.FinishOperation(context.Background(), id, "done", ""))
}

func tokenRow(t *testing.T, s *Store, r string, epoch int64, kind string) bool {
	t.Helper()
	return count(t, s, "select count(*) from fleet_token where ref = $1 and epoch = $2 and kind = $3", r, epoch, kind) == 1
}

// An import is submitted once for an importing project with an offer; the
// promotion only once the import ended ready, carrying its parameters; a
// failed one is put back in the queue by the same call.
func TestImportState_SubmitAndPromote(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newImporting(t, s, 1, 2)
	if e, err := s.ImportEpoch(ctx, r); err != nil || e != 2 {
		t.Fatalf("import epoch %d %v", e, err)
	}
	_, err := s.ImportEpoch(ctx, ref(9))
	wantErr(t, err, ErrNotFound)

	_, err = s.SubmitImportPromote(ctx, r, "release")
	wantErr(t, err, ErrConflict) // no import yet
	id, err := s.SubmitImport(ctx, r, ImportOptions{Loc: "node-a", DropMembers: true})
	must(t, err)
	if op := opState(t, s, id); op.Kind != "import" || op.State != "pending" || string(op.Params) != `{"loc": "node-a", "drop_members": true}` {
		t.Fatalf("%+v %s", op, op.Params)
	}
	again, err := s.SubmitImport(ctx, r, ImportOptions{Loc: "node-a"})
	must(t, err)
	if again != id {
		t.Fatalf("a second submit made operation %d beside %d", again, id)
	}
	_, err = s.SubmitImportPromote(ctx, r, "release")
	wantErr(t, err, ErrConflict) // not ready
	// A failed import is put back in the queue, from its recorded step.
	must(t, s.StartOperation(ctx, id))
	must(t, s.AdvanceStep(ctx, id, "I3"))
	must(t, s.FinishOperation(ctx, id, "failed", "internal: x"))
	again, err = s.SubmitImport(ctx, r, ImportOptions{Loc: "node-a"})
	must(t, err)
	if op := opState(t, s, again); again != id || op.State != "pending" || op.Step != "I3" || op.Attempts != 0 {
		t.Fatalf("%d %+v", again, op)
	}
	sqlExec(t, s, `update operation set params = params || '{"lsn":"0/3000028","requeued":2}' where id = $1`, id)
	ready(t, s, id)

	_, err = s.SubmitImportPromote(ctx, r, "declaration")
	wantErr(t, err, ErrConflict)
	pid, err := s.SubmitImportPromote(ctx, r, "release")
	must(t, err)
	op := opState(t, s, pid)
	if op.Kind != "import-promote" || count(t, s, `select count(*) from operation where id = $1 and params->>'lsn' = '0/3000028'
		and params->>'loc' = 'node-a' and params->>'authority' = 'release' and not params ? 'requeued'`, pid) != 1 {
		t.Fatalf("%+v %s", op, op.Params)
	}
	must(t, s.StartOperation(ctx, pid))
	must(t, s.FinishOperation(ctx, pid, "failed", "no_release: x"))
	back, err := s.SubmitImportPromote(ctx, r, "release")
	must(t, err)
	if back != pid || opState(t, s, pid).State != "pending" {
		t.Fatalf("a failed promotion was not retried in place: %d %+v", back, opState(t, s, pid))
	}

	// Control: a project that is not importing takes neither.
	a := newActive(t, s, 2)
	_, err = s.SubmitImport(ctx, a, ImportOptions{Loc: "node-a"})
	wantErr(t, err, ErrConflict)
	_, err = s.SubmitImportPromote(ctx, a, "release")
	wantErr(t, err, ErrConflict)
	// An importing row without an offer of this node takes none either.
	n := newImporting(t, s, 3, 2)
	sqlExec(t, s, "delete from fleet_token where ref = $1", n)
	_, err = s.SubmitImport(ctx, n, ImportOptions{Loc: "node-a"})
	wantErr(t, err, ErrConflict)
}

// An importing project is placed as a provisioning one: a uid, a slice,
// after admission; again it gets its placement back.
func TestImportState_Place(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newImporting(t, s, 1, 2)
	next := nextUID(t, s)
	pl, err := s.PlaceImport(ctx, r)
	must(t, err)
	if pl.UID != next || nextUID(t, s) != next+1 {
		t.Fatalf("%+v, next %d", pl, nextUID(t, s))
	}
	again, err := s.PlaceImport(ctx, r)
	must(t, err)
	if again != pl {
		t.Fatalf("%+v then %+v", pl, again)
	}
	other := newImporting(t, s, 2, 2)
	pl2, err := s.PlaceImport(ctx, other)
	must(t, err)
	if pl2.SubnetIndex == pl.SubnetIndex || pl2.UID == pl.UID {
		t.Fatalf("two imports share a placement: %+v %+v", pl, pl2)
	}
	// Refused: a project in another state; a node without room.
	_, err = s.PlaceImport(ctx, newActive(t, s, 3))
	wantErr(t, err, ErrConflict)
	full := newImporting(t, s, 4, 2)
	sqlExec(t, s, "update node set mem_alloc_mb = 1")
	_, err = s.PlaceImport(ctx, full)
	wantErr(t, err, ErrNodeFull)
}

// An import over the row an earlier move left on this node: the purge that
// move scheduled for the row is ended and the row's keep and purge times are
// cleared with the placement, and the retired uid is not placed again. A
// purge of a row that is not importing is not touched.
func TestImportState_PlaceEndsTheOldRowsPurge(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	left := func(n int, state string) (string, int64) {
		r := ref(n)
		op := mustCreate(t, s, r)
		_, err := s.Place(ctx, r)
		must(t, err)
		must(t, s.StartOperation(ctx, op))
		must(t, s.FinishOperation(ctx, op, "done", ""))
		sqlExec(t, s, `update project set state = $2, subnet_index = null, keep_until = now() + interval '1 day',
			purge_after = now() + interval '1 day' where ref = $1`, r, state)
		var purge int64
		must(t, s.pool.QueryRow(ctx, `insert into operation (ref, kind, state, epoch, generation, not_before)
			select ref, 'purge', 'pending', (select epoch from cp_meta), generation, keep_until from project where ref = $1
			returning id`, r).Scan(&purge))
		return r, purge
	}
	r, purge := left(1, "importing")
	other, otherPurge := left(2, "moved")
	old := *wantState(t, s, r, "importing").UID

	pl, err := s.PlaceImport(ctx, r)
	must(t, err)
	p := wantState(t, s, r, "importing")
	if p.KeepUntil != nil || p.PurgeAfter != nil || opState(t, s, purge).State != "superseded" {
		t.Fatalf("keep %v, purge %v, the purge is %s", p.KeepUntil, p.PurgeAfter, opState(t, s, purge).State)
	}
	if pl.UID == old || p.UID == nil || *p.UID != pl.UID || p.SubnetIndex == nil {
		t.Fatalf("%+v over uid %d", pl, old)
	}
	again, err := s.PlaceImport(ctx, r)
	must(t, err)
	if again != pl {
		t.Fatalf("%+v then %+v", pl, again)
	}
	// Control: the row that is not importing is refused and keeps its purge.
	_, err = s.PlaceImport(ctx, other)
	wantErr(t, err, ErrConflict)
	if q := wantState(t, s, other, "moved"); q.KeepUntil == nil || q.PurgeAfter == nil || opState(t, s, otherPurge).State != "pending" {
		t.Fatalf("keep %v, purge %v, the purge is %s", q.KeepUntil, q.PurgeAfter, opState(t, s, otherPurge).State)
	}
}

// Entering service and giving back exclude each other on the row: each alone
// succeeds, either one refuses the other.
func TestGiveBack_ExclusiveWithRoute(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()

	// The give-back alone, with the import's operation open: the row is moved,
	// names the source, holds both tokens; the operation is ended.
	r := newImporting(t, s, 1, 2)
	id, err := s.SubmitImport(ctx, r, ImportOptions{Loc: "node-a"})
	must(t, err)
	claim, release := signed(t, r, 2, "node-a")
	must(t, s.GiveBack(ctx, r, claim, release))
	p := wantState(t, s, r, "moved")
	if p.MovedTo != "node-a" || p.OwnerEpoch != 2 || !tokenRow(t, s, r, 2, "claim") || !tokenRow(t, s, r, 2, "release") {
		t.Fatalf("%+v", p)
	}
	if op := opState(t, s, id); op.State != "failed" {
		t.Fatalf("the import's operation is %s after the give-back", op.State)
	}
	must(t, s.GiveBack(ctx, r, claim, release)) // again: done
	// After it, the project does not enter service.
	must(t, s.MarkFleetTokenPublished(ctx, r, 2, "claim"))
	wantErr(t, s.FinishImport(ctx, r, 2), ErrConflict)
	wantState(t, s, r, "moved")

	// Entering service alone: active at the epoch, the offer and bundle gone.
	r2 := newImporting(t, s, 2, 2)
	claim2, release2 := signed(t, r2, 2, "node-a")
	wantErr(t, s.FinishImport(ctx, r2, 2), ErrConflict) // no claim stored
	must(t, s.PutFleetToken(ctx, claim2))
	wantErr(t, s.FinishImport(ctx, r2, 2), ErrConflict) // not published
	must(t, s.MarkFleetTokenPublished(ctx, r2, 2, "claim"))
	must(t, s.FinishImport(ctx, r2, 2))
	if p := wantState(t, s, r2, "active"); p.OwnerEpoch != 2 || tokenRow(t, s, r2, 2, "offer") || tokenRow(t, s, r2, 1, "bundle") {
		t.Fatalf("%+v", p)
	}
	must(t, s.FinishImport(ctx, r2, 2)) // again: done
	// After it, the project is not given back.
	wantErr(t, s.GiveBack(ctx, r2, claim2, release2), ErrConflict)
	wantState(t, s, r2, "active")
	if tokenRow(t, s, r2, 2, "release") {
		t.Fatal("a refused give-back stored its release")
	}

	// A release token of this node at the epoch refuses the entry even while
	// the row is importing.
	r3 := newImporting(t, s, 3, 2)
	claim3, release3 := signed(t, r3, 2, "node-a")
	must(t, s.PutFleetToken(ctx, claim3))
	must(t, s.MarkFleetTokenPublished(ctx, r3, 2, "claim"))
	must(t, s.PutFleetToken(ctx, release3))
	wantErr(t, s.FinishImport(ctx, r3, 2), ErrConflict)

	// Tokens that are not a claim and a release of the ref at one epoch are refused.
	r4 := newImporting(t, s, 4, 2)
	claim4, release4 := signed(t, r4, 2, "node-a")
	_, other := signed(t, r3, 2, "node-a")
	later, _ := signed(t, r4, 3, "node-a")
	for _, bad := range [][2]FleetToken{{claim4, other}, {later, release4}, {release4, claim4}, {claim4, ftoken(r4, 2, "release", "x")}} {
		wantErr(t, s.GiveBack(ctx, r4, bad[0], bad[1]), ErrConflict)
	}
	wantState(t, s, r4, "importing")
	// A row moved as a source is not a give-back's.
	src := newActive(t, s, 5)
	sqlExec(t, s, "update project set state = 'moved', moved_to = 'node-c', owner_epoch = 1 where ref = $1", src)
	c5, r5 := signed(t, src, 2, "node-a")
	wantErr(t, s.GiveBack(ctx, src, c5, r5), ErrConflict)
}

// A wipe takes an importing project, or one given back and not yet wiped;
// it ends the import's operations; its end frees the slice, removes the
// offer and the bundle, and leaves a given-back row moved.
func TestImportState_Wipe(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newImporting(t, s, 1, 2)
	_, err := s.PlaceImport(ctx, r)
	must(t, err)
	imp, err := s.SubmitImport(ctx, r, ImportOptions{Loc: "node-a"})
	must(t, err)
	must(t, s.EnsureBackupState(ctx, r))
	must(t, s.StartOperation(ctx, imp))
	job, err := s.SubmitJobAndPark(ctx, imp, NewJob{Subject: r, Lane: "backup", Kind: "fetch", OpID: imp, OpStep: "I3", DeadlineS: 60})
	must(t, err)
	id, err := s.SubmitImportWipe(ctx, r)
	must(t, err)
	if op := opState(t, s, imp); op.State != "failed" || opState(t, s, id).Kind != "import-wipe" {
		t.Fatalf("%+v", op)
	}
	if n := count(t, s, "select count(*) from backup_job where id = $1 and state = 'failed' and code = 'cancelled'", job); n != 1 {
		t.Fatal("the import's queued job was not cancelled")
	}
	again, err := s.SubmitImportWipe(ctx, r)
	must(t, err)
	if again != id {
		t.Fatalf("a second wipe %d beside %d", again, id)
	}
	// The ended import is not put back while the wipe is open.
	_, err = s.SubmitImport(ctx, r, ImportOptions{Loc: "node-a"})
	wantErr(t, err, ErrConflict)
	must(t, s.MarkImportWiped(ctx, r))
	p := wantState(t, s, r, "aborted")
	if p.SubnetIndex != nil || p.UID == nil || tokenRow(t, s, r, 2, "offer") || tokenRow(t, s, r, 1, "bundle") {
		t.Fatalf("%+v", p)
	}
	must(t, s.MarkImportWiped(ctx, r))

	// Given back: wiped, and the row stays moved with its tokens.
	g := newImporting(t, s, 2, 2)
	_, err = s.PlaceImport(ctx, g)
	must(t, err)
	claim, release := signed(t, g, 2, "node-a")
	must(t, s.GiveBack(ctx, g, claim, release))
	_, err = s.SubmitImportWipe(ctx, g)
	must(t, err)
	must(t, s.MarkImportWiped(ctx, g))
	p = wantState(t, s, g, "moved")
	if p.SubnetIndex != nil || tokenRow(t, s, g, 2, "offer") || !tokenRow(t, s, g, 2, "release") || !tokenRow(t, s, g, 2, "claim") {
		t.Fatalf("%+v", p)
	}
	must(t, s.MarkImportWiped(ctx, g)) // again: done
	_, err = s.SubmitImportWipe(ctx, g)
	wantErr(t, err, ErrConflict) // wiped: nothing more to wipe

	// Refused: a served project; a project moved as a source, even while an
	// offer for its return is stored — its kept files are not an import.
	a := newActive(t, s, 3)
	_, err = s.SubmitImportWipe(ctx, a)
	wantErr(t, err, ErrConflict)
	wantErr(t, s.MarkImportWiped(ctx, a), ErrConflict)
	src := newActive(t, s, 4)
	sqlExec(t, s, "update project set state = 'moved', moved_to = 'node-c', owner_epoch = 1 where ref = $1", src)
	must(t, s.PutFleetToken(ctx, ftoken(src, 1, "release", "released")))
	must(t, s.PutFleetToken(ctx, ftoken(src, 3, "offer", "offer")))
	_, err = s.SubmitImportWipe(ctx, src)
	wantErr(t, err, ErrConflict)
	must(t, s.MarkImportWiped(ctx, src))
	if p := wantState(t, s, src, "moved"); p.SubnetIndex == nil || !tokenRow(t, s, src, 3, "offer") {
		t.Fatalf("a source's moved row was touched: %+v", p)
	}
}

// Stale imports are those offered longer ago than the bound.
func TestImportState_Stale(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	old, fresh := newImporting(t, s, 1, 2), newImporting(t, s, 2, 2)
	sqlExec(t, s, "update fleet_token set created_at = now() - interval '25 hours' where ref = $1", old)
	got, err := s.StaleImports(ctx, 24*time.Hour)
	must(t, err)
	if !slices.Equal(got, []string{old}) {
		t.Fatalf("stale %v, want %s and not %s", got, old, fresh)
	}
	got, err = s.StaleImports(ctx, 0)
	must(t, err)
	if !slices.Equal(got, []string{old, fresh}) {
		t.Fatalf("%v", got)
	}
}

// An import over a row an earlier move left here is submitted while that
// row's purge still waits: the purge is ended with the submit, in its
// transaction — it would otherwise refuse the import until its own time, and
// then destroy the imported keys. A wipe of such an import ends it too.
func TestImportState_SubmitOverAWaitingPurge(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	over := func(n int) (string, int64) {
		r := newImporting(t, s, n, 4)
		sqlExec(t, s, "update project set keep_until = now() + interval '1 day', purge_after = now() + interval '1 day' where ref = $1", r)
		var purge int64
		must(t, s.pool.QueryRow(ctx, `insert into operation (ref, kind, state, epoch, generation, not_before)
			select ref, 'purge', 'pending', (select epoch from cp_meta), generation, keep_until from project where ref = $1
			returning id`, r).Scan(&purge))
		return r, purge
	}
	r, purge := over(1)
	id, err := s.SubmitImport(ctx, r, ImportOptions{Loc: "node-a"})
	must(t, err)
	p := wantState(t, s, r, "importing")
	if id == 0 || opState(t, s, purge).State != "superseded" || p.KeepUntil != nil || p.PurgeAfter != nil {
		t.Fatalf("import %d, the purge is %s, keep %v, purge %v", id, opState(t, s, purge).State, p.KeepUntil, p.PurgeAfter)
	}
	// Its rows written and no import queued (the record did not load): the wipe.
	r2, purge2 := over(2)
	_, err = s.SubmitImportWipe(ctx, r2)
	must(t, err)
	if opState(t, s, purge2).State != "superseded" {
		t.Fatalf("the purge is %s under a wipe", opState(t, s, purge2).State)
	}
}

// A wipe and the entry into service exclude each other on the row, as a
// give-back and the entry do: once a wipe of the import was queued — open,
// or failed part-way — the import is not submitted again, not promoted, and
// does not become active; and an import this node signed its claim for is
// not wiped (it is given back). Each alone succeeds.
func TestImportState_WipeExclusiveWithEntry(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newImporting(t, s, 1, 2)
	imp, err := s.SubmitImport(ctx, r, ImportOptions{Loc: "node-a"})
	must(t, err)
	ready(t, s, imp)
	pid, err := s.SubmitImportPromote(ctx, r, "release")
	must(t, err)
	wipe, err := s.SubmitImportWipe(ctx, r)
	must(t, err)
	// The promotion's last step, its attempt begun before the wipe was queued.
	claim, _ := signed(t, r, 2, "node-a")
	must(t, s.PutFleetToken(ctx, claim))
	must(t, s.MarkFleetTokenPublished(ctx, r, 2, "claim"))
	wantErr(t, s.FinishImport(ctx, r, 2), ErrConflict)
	wantState(t, s, r, "importing")
	// The wipe failed part-way: neither the import nor the promotion goes on.
	must(t, s.StartOperation(ctx, wipe))
	must(t, s.FinishOperation(ctx, wipe, "failed", "internal: x"))
	_, err = s.SubmitImport(ctx, r, ImportOptions{Loc: "node-a"})
	wantErr(t, err, ErrConflict)
	_, err = s.SubmitImportPromote(ctx, r, "release")
	wantErr(t, err, ErrConflict)
	wantErr(t, s.FinishImport(ctx, r, 2), ErrConflict)
	if op := opState(t, s, pid); op.State != "failed" {
		t.Fatalf("the promotion is %s", op.State)
	}
	// The wipe itself goes on.
	again, err := s.SubmitImportWipe(ctx, r)
	must(t, err)
	if again != wipe || opState(t, s, wipe).State != "pending" {
		t.Fatalf("wipe %d beside %d: %s", again, wipe, opState(t, s, wipe).State)
	}

	// An import whose claim this node signed is not wiped; given back, it is.
	c := newImporting(t, s, 2, 2)
	claim2, release2 := signed(t, c, 2, "node-a")
	must(t, s.PutImportClaim(ctx, claim2))
	_, err = s.SubmitImportWipe(ctx, c)
	wantErr(t, err, ErrClaimSigned)
	wantErr(t, err, ErrConflict)
	if n := count(t, s, "select count(*) from operation where ref = $1 and kind = 'import-wipe'", c); n != 0 {
		t.Fatal("a refused wipe was queued")
	}
	must(t, s.GiveBack(ctx, c, claim2, release2))
	_, err = s.SubmitImportWipe(ctx, c)
	must(t, err)
	// A claim signed while the wipe was already queued, never published, goes
	// with the wiped import: nothing is left for the coordinator to publish.
	d := newImporting(t, s, 3, 2)
	_, err = s.SubmitImportWipe(ctx, d)
	must(t, err)
	claim3, _ := signed(t, d, 2, "node-a")
	must(t, s.PutFleetToken(ctx, claim3))
	must(t, s.MarkImportWiped(ctx, d))
	wantState(t, s, d, "aborted")
	if tokenRow(t, s, d, 2, "claim") {
		t.Fatal("a wiped import left its unpublished claim to be published")
	}
	// Control: no wipe, no release — the entry succeeds (TestGiveBack_ExclusiveWithRoute).
}

// A promotion makes the row active before its route is open: one that failed
// after that is the only thing that opens the route, and the same call puts
// it back in the queue. Control: an active project whose newest operation is
// another takes no promotion.
func TestImportState_PromoteAgainAfterTheRowIsActive(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newImporting(t, s, 1, 2)
	imp, err := s.SubmitImport(ctx, r, ImportOptions{Loc: "node-a"})
	must(t, err)
	ready(t, s, imp)
	pid, err := s.SubmitImportPromote(ctx, r, "release")
	must(t, err)
	claim, _ := signed(t, r, 2, "node-a")
	must(t, s.PutFleetToken(ctx, claim))
	must(t, s.MarkFleetTokenPublished(ctx, r, 2, "claim"))
	must(t, s.StartOperation(ctx, pid))
	must(t, s.AdvanceStep(ctx, pid, "P4s"))
	must(t, s.FinishImport(ctx, r, 2))
	must(t, s.FinishOperation(ctx, pid, "failed", "internal: the route did not open"))
	wantState(t, s, r, "active")
	again, err := s.SubmitImportPromote(ctx, r, "release")
	must(t, err)
	if op := opState(t, s, pid); again != pid || op.State != "pending" || op.Step != "P4s" {
		t.Fatalf("%d %+v", again, op)
	}
	must(t, s.FinishImport(ctx, r, 2)) // its last step, again
	ready(t, s, pid)
	again, err = s.SubmitImportPromote(ctx, r, "release")
	must(t, err)
	if again != pid || opState(t, s, pid).State != "done" {
		t.Fatalf("%d %+v", again, opState(t, s, pid))
	}
	_, err = s.SubmitImportPromote(ctx, newActive(t, s, 2), "release")
	wantErr(t, err, ErrConflict)
}

// The wipe's other refusals are conflicts, not the signed claim's: a project
// that is no import.
func TestImportState_ClaimSignedIsItsOwnRefusal(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newImporting(t, s, 1, 2)
	claim, _ := signed(t, r, 2, "node-a")
	must(t, s.PutImportClaim(ctx, claim))
	sqlExec(t, s, "update project set state = 'active' where ref = $1", r)
	_, err := s.SubmitImportWipe(ctx, r)
	if !errors.Is(err, ErrConflict) || errors.Is(err, ErrClaimSigned) {
		t.Fatalf("the wipe of a project in service: %v, want a conflict that is not the signed claim's", err)
	}
	// Only a claim is stored this way, and only for an importing project.
	wantErr(t, s.PutImportClaim(ctx, ftoken(r, 3, "claim", "x")), ErrConflict)
	wantErr(t, s.PutImportClaim(ctx, ftoken(ref(2), 2, "release", "x")), ErrConflict)
}

// This node's claim for an import and the import's wipe race on the row:
// exactly one takes effect. Never a wipe queued beside a stored claim.
func TestImportState_ClaimRacesWipe(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	for i := range 12 {
		r := newImporting(t, s, i+1, 2)
		claim, _ := signed(t, r, 2, "node-a")
		var wg sync.WaitGroup
		var claimErr, wipeErr error
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; claimErr = s.PutImportClaim(ctx, claim) }()
		go func() { defer wg.Done(); <-start; _, wipeErr = s.SubmitImportWipe(ctx, r) }()
		close(start)
		wg.Wait()
		wipes := count(t, s, "select count(*) from operation where ref = $1 and kind = 'import-wipe'", r)
		switch {
		case claimErr == nil && errors.Is(wipeErr, ErrClaimSigned) && wipes == 0 && tokenRow(t, s, r, 2, "claim"):
		case wipeErr == nil && errors.Is(claimErr, ErrConflict) && wipes == 1 && !tokenRow(t, s, r, 2, "claim"):
		default:
			t.Fatalf("%s: claim %v, wipe %v, %d wipes, claim stored %v", r, claimErr, wipeErr, wipes, tokenRow(t, s, r, 2, "claim"))
		}
	}
}

// What a wipe's steps take: an import — importing, or given back and not
// wiped yet. A project in service is refused; one the wipe already ended, and
// one moved away that is no import, are left alone.
func TestImportState_ImportToWipe(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newImporting(t, s, 1, 2)
	want := func(yes bool, target error) {
		t.Helper()
		got, err := s.ImportToWipe(ctx, r)
		if got != yes || !errors.Is(err, target) {
			t.Fatalf("%v %v, want %v %v", got, err, yes, target)
		}
	}
	want(true, nil)
	for _, state := range []string{"active", "restarting", "restoring", "parked", "fenced", "deleted"} {
		sqlExec(t, s, "update project set state = $2 where ref = $1", r, state)
		want(false, ErrConflict)
	}
	sqlExec(t, s, "update project set state = 'aborted' where ref = $1", r)
	want(false, nil)
	sqlExec(t, s, "update project set state = 'moved' where ref = $1", r)
	want(false, nil) // no release of this node beside the offer: not given back
	must(t, s.PutFleetToken(ctx, ftoken(r, 2, "release", "release")))
	want(true, nil)
	_, err := s.ImportToWipe(ctx, ref(9))
	wantErr(t, err, ErrNotFound)
}
