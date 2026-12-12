package store

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// The commit and a resume, sent at the same instant on one parked row,
// many times: exactly one wins, and the row is what the winner made it —
// never moved with a resume queued, never parked with a release stored.
func TestCommitRelease_RacesResume(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	commits, resumes := 0, 0
	for i := 1; i <= 40; i++ {
		r := claimed(t, s, i)
		moveOutDone(t, s, r, "node-b")
		rel := releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)
		var wg sync.WaitGroup
		var cerr, rerr error
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; cerr = s.CommitRelease(ctx, r, "node-b", rel) }()
		go func() { defer wg.Done(); <-start; _, rerr = s.SubmitMoveResume(ctx, r, 1) }()
		close(start)
		wg.Wait()
		resumeOps := count(t, s, "select count(*) from operation where ref = $1 and kind = 'move-resume'", r)
		releases := count(t, s, "select count(*) from fleet_token where ref = $1 and kind = 'release'", r)
		p, err := s.GetProject(ctx, r)
		must(t, err)
		switch {
		case cerr == nil && rerr == nil:
			t.Fatalf("round %d: both the commit and the resume succeeded", i)
		case cerr == nil:
			commits++
			if !errors.Is(rerr, ErrReleased) || p.State != "moved" || resumeOps != 0 || releases != 1 {
				t.Fatalf("round %d: commit won; resume %v, project %s, resumes %d, releases %d", i, rerr, p.State, resumeOps, releases)
			}
		case rerr == nil:
			resumes++
			if !errors.Is(cerr, ErrConflict) || p.State != "parked" || resumeOps != 1 || releases != 0 {
				t.Fatalf("round %d: resume won; commit %v, project %s, resumes %d, releases %d", i, cerr, p.State, resumeOps, releases)
			}
		default:
			t.Fatalf("round %d: neither: commit %v, resume %v", i, cerr, rerr)
		}
	}
	t.Logf("commits won %d, resumes won %d", commits, resumes)
}

// On a moved row a take-back and a cleanup, sent at once: one is queued.
func TestTakeBackRacesCleanup(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	for i := 1; i <= 20; i++ {
		r := claimed(t, s, i)
		moveOutDone(t, s, r, "node-b")
		must(t, s.CommitRelease(ctx, r, "node-b", releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)))
		var wg sync.WaitGroup
		var berr, cerr error
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; _, berr = s.SubmitMoveResume(ctx, r, 3) }()
		go func() { defer wg.Done(); <-start; _, cerr = s.SubmitMoveCleanup(ctx, r) }()
		close(start)
		wg.Wait()
		if (berr == nil) == (cerr == nil) {
			t.Fatalf("round %d: take-back %v, cleanup %v", i, berr, cerr)
		}
	}
}

// A cleanup that removed files and then failed before keep_until was set
// (K2 began: its last completed step is K1) leaves a moved row whose files
// are gone; a take-back of it would claim the next epoch and then find no
// cluster to start. Refused, as after a cleanup that finished. Control: a
// cleanup that failed at K1 (nothing removed) leaves the take-back open.
func TestTakeBack_RefusedAfterAPartialCleanup(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	moved := func(n int) string {
		r := claimed(t, s, n)
		moveOutDone(t, s, r, "node-b")
		must(t, s.CommitRelease(ctx, r, "node-b", releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)))
		return r
	}
	failedAt := func(r, step string) {
		id, err := s.SubmitMoveCleanup(ctx, r)
		must(t, err)
		must(t, s.StartOperation(ctx, id))
		if step != "" {
			must(t, s.AdvanceStep(ctx, id, step))
		}
		must(t, s.FinishOperation(ctx, id, "failed", "internal: the repository could not be removed"))
	}
	ctl := moved(1)
	failedAt(ctl, "")
	if _, err := s.SubmitMoveResume(ctx, ctl, 3); err != nil {
		t.Fatalf("control: a cleanup that removed nothing: %v", err)
	}
	r := moved(2)
	failedAt(r, "K1")
	if id, err := s.SubmitMoveResume(ctx, r, 3); err == nil {
		t.Fatalf("take-back %d queued for a row whose files a cleanup began to remove", id)
	}
}

// A move-out asked again: after it failed (parked), and after it was
// superseded by a resume that served, the same offer is no longer an answer.
func TestSubmitMoveOut_SameOfferAfterFailureOrResume(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := claimed(t, s, 1)
	id, err := s.SubmitMoveOut(ctx, r, "node-b", []byte("offer"))
	must(t, err)
	must(t, s.StartOperation(ctx, id))
	must(t, s.SetParked(ctx, r))
	must(t, s.FinishOperation(ctx, id, "failed", "stop_position: x"))
	if got, err := s.SubmitMoveOut(ctx, r, "node-b", []byte("offer")); err == nil {
		t.Fatalf("a failed move-out answered (%d) with the project parked", got)
	}
	res, err := s.SubmitMoveResume(ctx, r, 1)
	must(t, err)
	if op := opState(t, s, id); op.State != "superseded" {
		t.Fatalf("failed move-out after a resume: %+v", op)
	}
	must(t, s.StartOperation(ctx, res))
	must(t, s.FinishMoveResume(ctx, res))
	must(t, s.FinishOperation(ctx, res, "done", ""))
	got, err := s.SubmitMoveOut(ctx, r, "node-b", []byte("offer"))
	must(t, err)
	if got == id {
		t.Fatal("the superseded move-out answered a new move")
	}
}

// After a take-back raised the row's owner epoch, the old release is not
// committed again, and the finish of the take-back refuses while the
// release of its own epoch stands.
func TestTakeBack_EpochAndRelease(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := claimed(t, s, 1)
	moveOutDone(t, s, r, "node-b")
	rel := releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)
	must(t, s.CommitRelease(ctx, r, "node-b", rel))
	back, err := s.SubmitMoveResume(ctx, r, 3)
	must(t, err)
	must(t, s.StartOperation(ctx, back))
	must(t, s.SetOwnerEpoch(ctx, r, 3))
	wantErr(t, s.CommitRelease(ctx, r, "node-b", rel), ErrConflict)
	// A release of epoch 3 stored meanwhile: not served.
	must(t, s.PutFleetToken(ctx, releaseOf(t, r, 3, "node-c", moveRecord, moveLSN)))
	wantErr(t, s.FinishMoveResume(ctx, back), ErrConflict)
	wantState(t, s, r, "moved")
}

// The commit takes a parked row and no other, even when the row's newest
// operation is still its finished move-out (a row changed under it by a
// path that queues nothing).
func TestCommitRelease_OnlyFromParked(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	for i, state := range []string{"active", "fenced", "importing", "restoring"} {
		r := claimed(t, s, i+1)
		moveOutDone(t, s, r, "node-b")
		sqlExec(t, s, "update project set state = $2 where ref = $1", r, state)
		wantErr(t, s.CommitRelease(ctx, r, "node-b", releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)), ErrConflict)
		wantState(t, s, r, state)
	}
}

// A move-out that wrote its result and has not ended (a crash before its
// end: M7 runs again and replaces the bundle) is not yet a commit's basis.
func TestCommitRelease_NotBeforeTheMoveOutEnds(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := claimed(t, s, 1)
	id, err := s.SubmitMoveOut(ctx, r, "node-b", []byte("offer"))
	must(t, err)
	must(t, s.StartOperation(ctx, id))
	must(t, s.SetParked(ctx, r))
	must(t, s.SetOperationResult(ctx, id, []byte(`{"epoch":1,"lsn":"`+moveLSN+`","record":{"hash":"`+moveRecord.String()+`","rows":1}}`)))
	wantErr(t, s.CommitRelease(ctx, r, "node-b", releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)), ErrConflict)
	_, _, _, err = s.LastMoveOut(ctx, r)
	wantErr(t, err, ErrConflict)
	must(t, s.FinishOperation(ctx, id, "failed", "internal: x"))
	wantErr(t, s.CommitRelease(ctx, r, "node-b", releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)), ErrConflict)
	wantState(t, s, r, "parked")
}

// The same offer answers the finished move-out only while the row is the
// one it parked or moved: an active row begins a new move.
func TestSubmitMoveOut_SameOfferOnAnActiveRow(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := claimed(t, s, 1)
	old := moveOutDone(t, s, r, "node-b")
	sqlExec(t, s, "update project set state = 'active' where ref = $1", r)
	if id, err := s.SubmitMoveOut(ctx, r, "node-b", []byte("offer")); err == nil && id == old {
		t.Fatalf("an active row's new move was answered with finished move-out %d", old)
	}
}

// A row with a purge time (a deleted row, or a moved one whose end is set)
// owes its purge: named as a duty, and no move is queued.
func TestMoveDuties_PurgeTime(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := claimed(t, s, 1)
	sqlExec(t, s, "update project set purge_after = now() + interval '1 hour' where ref = $1", r)
	duties, err := s.MoveDuties(ctx, r)
	must(t, err)
	if len(duties) != 1 || duties[0].Code != "deleted" {
		t.Fatalf("duties %+v", duties)
	}
	_, err = s.SubmitMoveOut(ctx, r, "node-b", []byte("offer"))
	wantErr(t, err, ErrConflict)
}

// A parked row with a release token at its owner epoch (stored by any way
// but the commit) is not resumed: the token alone refuses.
func TestSubmitMoveResume_RefusedByTheTokenAlone(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := claimed(t, s, 1)
	moveOutDone(t, s, r, "node-b")
	must(t, s.PutFleetToken(ctx, releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)))
	_, err := s.SubmitMoveResume(ctx, r, 1)
	wantErr(t, err, ErrReleased)
	if n := count(t, s, "select count(*) from operation where ref = $1 and kind = 'move-resume'", r); n != 0 {
		t.Fatalf("%d resumes queued", n)
	}
}
