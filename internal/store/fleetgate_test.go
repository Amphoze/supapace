package store

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/jobio"
)

// The control-plane epoch a project last passed the fleet's gate in: 0 until
// it is set, raised and never lowered, and no project is ErrNotFound.
func TestAdmittedEpoch_RaisesNeverLowers(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	at := func() int64 {
		t.Helper()
		e, err := s.AdmittedEpoch(ctx, r)
		must(t, err)
		return e
	}
	if e := at(); e != 0 {
		t.Fatalf("a project never admitted: %d", e)
	}
	must(t, s.SetAdmittedEpoch(ctx, r, 3))
	must(t, s.SetAdmittedEpoch(ctx, r, 2))
	if e := at(); e != 3 {
		t.Fatalf("after 3 then 2: %d", e)
	}
	must(t, s.SetAdmittedEpoch(ctx, r, 4))
	if e := at(); e != 4 {
		t.Fatalf("after 4: %d", e)
	}
	wantErr(t, s.SetAdmittedEpoch(ctx, r, -1), ErrConflict)
	wantErr(t, s.SetAdmittedEpoch(ctx, ref(9), 1), ErrNotFound)
	_, err := s.AdmittedEpoch(ctx, ref(9))
	wantErr(t, err, ErrNotFound)
	// Another project's mark is its own.
	o := newActive(t, s, 2)
	if e, err := s.AdmittedEpoch(ctx, o); err != nil || e != 0 {
		t.Fatalf("another project: %d %v", e, err)
	}
}

// A record's rows come in the byte order of their keys, which is the order
// the record is hashed in, whatever the database's collation.
func TestForeignRows_ByteOrder(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	// The column under a collation that is not the byte order, as a database
	// made with another locale has it.
	sqlExec(t, s, `alter table foreign_object alter column key type text collate "und-x-icu"`)
	keys := []string{"a/b", "a-b", "a_b", "a.b", "A/b", "B", "b", "a", "a/B", "Z", "_", "0"}
	for _, k := range keys {
		sqlExec(t, s, "insert into foreign_object (subject, loc, key, size) values ($1, 'node-a', $2, 1)", r, k)
	}
	var got []string
	_, err := s.ForeignRows(ctx, r, "node-a", func(x jobio.PlanRow) error { got = append(got, x.Key); return nil })
	must(t, err)
	want := slices.Clone(keys)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("rows in order %q, want %q", got, want)
	}
}

// A fenced project whose fence operation has ended without stopping it (it
// failed) gets a new one from the next fence. Controls: while one is open,
// and after one that ended done, the same call queues nothing.
func TestSetFenced_NoOpenFenceQueuesOne(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	first, err := s.SetFenced(ctx, r, "k")
	must(t, err)
	if again, err := s.SetFenced(ctx, r, "k"); err != nil || again != first {
		t.Fatalf("control, an open fence: %d %v, want %d", again, err, first)
	}
	must(t, s.StartOperation(ctx, first))
	must(t, s.FinishOperation(ctx, first, "failed", "internal: x"))
	second, err := s.SetFenced(ctx, r, "k")
	must(t, err)
	if second == 0 || second == first {
		t.Fatalf("a fenced project with no open fence got operation %d (the first was %d)", second, first)
	}
	if op := opState(t, s, second); op.Kind != "fence" || op.State != "pending" {
		t.Fatalf("%+v", op)
	}
	if n := count(t, s, "select count(*) from operation where ref = $1 and kind = 'fence'", r); n != 2 {
		t.Fatalf("%d fence operations", n)
	}
	wantState(t, s, r, "fenced")
	// Control: a fence that ended done stopped the project; nothing is queued.
	must(t, s.StartOperation(ctx, second))
	must(t, s.FinishOperation(ctx, second, "done", ""))
	if third, err := s.SetFenced(ctx, r, "k"); err != nil || third != 0 {
		t.Fatalf("control, after a fence that ended done: %d %v", third, err)
	}
}

// A fence does not wait behind its project's earlier open operations, and is
// taken before any other project's ready operation: the project stops being
// served when the fence is decided. Control: an operation of another kind
// keeps its place behind an earlier open one.
func TestNextOperation_FenceGoesFirst(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	other := mustCreate(t, s, ref(9)) // another project's ready operation, written before the fence
	a := newActive(t, s, 1)
	var settings int64
	must(t, s.pool.QueryRow(ctx, `insert into operation (ref, kind, state, epoch, generation)
		values ($1, 'settings', 'pending', 1, 1) returning id`, a).Scan(&settings))
	next := func() Operation {
		t.Helper()
		op, ok, err := s.NextOperation(ctx)
		must(t, err)
		if !ok {
			t.Fatal("no operation is due")
		}
		return op
	}
	if op := next(); op.ID != other {
		t.Fatalf("control, before the fence: %+v, want %d", op, other)
	}
	fence, err := s.SetFenced(ctx, a, "k")
	must(t, err)
	if op := next(); op.ID != fence {
		t.Fatalf("with an earlier pending operation of its project: %+v, want the fence %d", op, fence)
	}
	// The earlier one parked on a job, as a restart waits for its backup.
	sqlExec(t, s, "update operation set state = 'waiting_job' where id = $1", settings)
	if op := next(); op.ID != fence {
		t.Fatalf("with an earlier operation parked on a job: %+v, want the fence %d", op, fence)
	}
	// Control: a later operation of another kind stays behind the earlier one.
	sqlExec(t, s, "update operation set kind = 'restart' where id = $1", fence)
	if op := next(); op.ID != other {
		t.Fatalf("control, a restart behind an open operation: %+v, want %d", op, other)
	}
}

// The caller's own operation is left out of an import's count of open
// operations only when it is an import: another kind's id named as the
// caller's is counted like any other. Control: with no open operation the
// same import is taken.
func TestImportBody_OwnOperationMustBeAnImport(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	dst := bystanderTarget(t, src)
	rowState(t, dst, r, "moved", "node-b", false)
	restart := opOf(t, dst, r, "restart", "pending")
	recs := NewRecords(dst, kekB)
	wantErr(t, recs.ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a", OpID: restart}), ErrConflict)
	sqlExec(t, dst, "update operation set state = 'failed' where id = $1", restart)
	must(t, recs.ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a", OpID: restart}))
}

// A body whose settings enable Storage is refused: its objects are in no
// bundle. Control: the same body without it is taken.
func TestImportBody_StorageRefused(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	withStorage := setBody(t, raw, func(m map[string]any) {
		m["project"].(map[string]any)["settings"] = map[string]any{"services": map[string]any{"storage": map[string]any{}}}
	})
	dst := targetStore(t, src)
	wantErr(t, NewRecords(dst, kekB).ImportBody(ctx, r, withStorage, ImportOptions{Loc: "node-a"}), ErrConflict)
	if n := count(t, dst, "select count(*) from project"); n != 0 {
		t.Fatalf("%d project rows after the refusal", n)
	}
	must(t, NewRecords(dst, kekB).ImportBody(ctx, r, setBody(t, raw, func(map[string]any) {}), ImportOptions{Loc: "node-a"}))
}

// An import over a row this node served before starts as never admitted: the
// mark of the row's earlier life here is not the imported project's.
func TestImportBody_ResetsTheAdmittedEpoch(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	dst := bystanderTarget(t, src)
	rowState(t, dst, r, "moved", "node-b", false)
	must(t, dst.SetAdmittedEpoch(ctx, r, 5))
	must(t, NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"}))
	if e, err := dst.AdmittedEpoch(ctx, r); err != nil || e != 0 {
		t.Fatalf("admitted in epoch %d after the import (%v), want 0", e, err)
	}
}

// An operation of a move is retried only while it is its project's newest
// operation: an older one would run steps that were decided for a state the
// project has left. Each case with its control, the same operation retried
// before the later one exists.
func TestRetryOperation_MoveKindsOnlyWhileNewest(t *testing.T) {
	ctx := context.Background()
	fail := func(s *Store, id int64) {
		t.Helper()
		must(t, s.StartOperation(ctx, id))
		must(t, s.FinishOperation(ctx, id, "failed", "internal: boom"))
	}
	retried := func(s *Store, id int64) {
		t.Helper()
		must(t, s.RetryOperation(ctx, id))
		wantOpState(t, s, id, "pending")
		fail(s, id)
	}
	release := func(s *Store, r string) {
		t.Helper()
		must(t, s.CommitRelease(ctx, r, "node-b", releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)))
	}

	t.Run("a resume, after a later move's release", func(t *testing.T) {
		s := newStore(t, testConfig())
		r := claimed(t, s, 1)
		moveOutDone(t, s, r, "node-b")
		stale, err := s.SubmitMoveResume(ctx, r, 1)
		must(t, err)
		fail(s, stale)
		retried(s, stale) // control: the newest
		good, err := s.SubmitMoveResume(ctx, r, 1)
		must(t, err)
		must(t, s.StartOperation(ctx, good))
		must(t, s.FinishMoveResume(ctx, good))
		must(t, s.FinishOperation(ctx, good, "done", ""))
		moveOutDone(t, s, r, "node-b")
		release(s, r)
		wantErr(t, s.RetryOperation(ctx, stale), ErrConflict)
		wantOpState(t, s, stale, "failed")
		wantState(t, s, r, "moved")
	})
	t.Run("a cleanup, in a later move", func(t *testing.T) {
		s := newStore(t, testConfig())
		r := claimed(t, s, 1)
		moveOutDone(t, s, r, "node-b")
		release(s, r)
		stale, err := s.SubmitMoveCleanup(ctx, r)
		must(t, err)
		fail(s, stale)
		retried(s, stale) // control
		// The project comes back and moves again.
		sqlExec(t, s, "update project set state = 'active', moved_to = null, owner_epoch = 3 where ref = $1", r)
		sqlExec(t, s, "delete from fleet_token where ref = $1", r)
		opOf(t, s, r, "move-out", "done")
		wantErr(t, s.RetryOperation(ctx, stale), ErrConflict)
		wantOpState(t, s, stale, "failed")
	})
	t.Run("a take-back, after a cleanup", func(t *testing.T) {
		s := newStore(t, testConfig())
		r := claimed(t, s, 1)
		moveOutDone(t, s, r, "node-b")
		release(s, r)
		stale, err := s.SubmitMoveResume(ctx, r, 3)
		must(t, err)
		fail(s, stale)
		retried(s, stale) // control
		cleanup, err := s.SubmitMoveCleanup(ctx, r)
		must(t, err)
		must(t, s.StartOperation(ctx, cleanup))
		must(t, s.FinishOperation(ctx, cleanup, "done", ""))
		wantErr(t, s.RetryOperation(ctx, stale), ErrConflict)
		wantOpState(t, s, stale, "failed")
	})
	// The three kinds of the side a project moves to, each behind a later
	// operation of its project. Control: another kind there is retried.
	for _, kind := range []string{"import", "import-promote", "import-wipe", "move-out", "settings"} {
		s := newStore(t, testConfig())
		r := newActive(t, s, 1)
		old := opOf(t, s, r, kind, "failed")
		opOf(t, s, r, "settings", "done")
		err := s.RetryOperation(ctx, old)
		if kind == "settings" {
			must(t, err)
			continue
		}
		wantErr(t, err, ErrConflict)
	}
}

// A project moved to another node keeps its share of this node's admission
// until its cleanup: a take-back or a give-back never fails for room. The
// cleanup's retention date drops it.
func TestAdmit_CountsAMovedProjectUntilItsCleanup(t *testing.T) {
	c := testConfig()
	c.MemAllocMB = 768
	s := newStore(t, c)
	ctx := context.Background()
	r := claimed(t, s, 1)
	moveOutDone(t, s, r, "node-b")
	must(t, s.CommitRelease(ctx, r, "node-b", releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)))
	wantState(t, s, r, "moved")
	mustCreate(t, s, ref(2))
	_, err := s.Place(ctx, ref(2))
	wantErr(t, err, ErrNodeFull)
	wantErr(t, s.CheckAdmission(ctx, 512, defaultShare), ErrNodeFull)
	if a, err := s.FleetAdmission(ctx, ""); err != nil || a.MemUsedMB == 0 {
		t.Fatalf("the node's own figures leave the moved project out: %+v %v", a, err)
	}

	id, err := s.SubmitMoveCleanup(ctx, r)
	must(t, err)
	must(t, s.StartOperation(ctx, id))
	must(t, s.SetKeepUntil(ctx, r, time.Hour))
	mustPlace(t, s, ref(2))
}

// A purge destroys the keys only of a project it takes — a deleted one, or a
// moved one with its retention date — decided and done under the project's
// lock: a project that went another way keeps its keys.
func TestDestroyPurgedKeys_OnlyOfAProjectAPurgeTakes(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	for i, c := range []struct {
		set  string // what the row is when the purge comes to its keys
		kept bool
	}{
		{"state = 'deleted'", false},
		{"state = 'moved', keep_until = now()", false},
		{"state = 'moved', keep_until = null", true},
		{"state = 'importing'", true},
		{"state = 'active'", true},
	} {
		r := newActive(t, s, i+1)
		must(t, s.PutSecret(ctx, r, "jwt_secret", []byte("n"), []byte("x")))
		sqlExec(t, s, "update project set "+c.set+" where ref = $1", r)
		err := s.DestroyPurgedKeys(ctx, r)
		if c.kept {
			wantErr(t, err, ErrConflict)
		} else {
			must(t, err)
		}
		if n := count(t, s, "select count(*) from secret where ref = $1", r); (n == 1) != c.kept {
			t.Errorf("%s: %d secrets left", c.set, n)
		}
	}
	wantErr(t, s.DestroyPurgedKeys(ctx, ref(99)), ErrNotFound)
}

// An import given back holds its share of the node until it is wiped, and
// none after: nothing of it is left to start here and no cleanup follows.
func TestAdmit_AGivenBackImportHoldsNoRoomOnceWiped(t *testing.T) {
	c := testConfig()
	c.MemAllocMB = 768
	s := newStore(t, c)
	ctx := context.Background()
	g := newImporting(t, s, 1, 2)
	_, err := s.PlaceImport(ctx, g)
	must(t, err)
	claim, release := signed(t, g, 2, "node-a")
	must(t, s.GiveBack(ctx, g, claim, release))
	mustCreate(t, s, ref(2))
	_, err = s.Place(ctx, ref(2))
	wantErr(t, err, ErrNodeFull)
	held, err := s.FleetAdmission(ctx, "")
	must(t, err)
	_, err = s.SubmitImportWipe(ctx, g)
	must(t, err)
	must(t, s.MarkImportWiped(ctx, g))
	wantState(t, s, g, "moved")
	if a, err := s.FleetAdmission(ctx, ""); err != nil || a.MemUsedMB >= held.MemUsedMB {
		t.Fatalf("the node's own figures count a wiped import: %+v, before its wipe %+v, %v", a, held, err)
	}
	mustPlace(t, s, ref(2))
}
