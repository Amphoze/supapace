package store

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// An import's states: the
// give-back and the entry into service exclude each other on the row; a wipe
// and the entry into service exclude each other too; replays of each call
// are done or refused, never a second effect.

// A wipe queued for an import ends it: from then on the project never enters
// service on this node. The wipe is queued while the promotion runs and
// before this node's claim is signed (once it is signed the wipe is refused):
// the claim is then refused, and were it stored and published all the same —
// an attempt already past that point — the entry into service is refused
// too. Without that, the row turns active and the wipe that follows removes
// the files and destroys the keys of a project in service.
// Control: with no wipe queued, the same calls make it active.
func TestFinishImport_RefusedWhileAWipeIsOpen(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	for i, wipe := range []bool{false, true} {
		r := newImporting(t, s, i+1, 2)
		_, err := s.PlaceImport(ctx, r)
		must(t, err)
		imp, err := s.SubmitImport(ctx, r, ImportOptions{Loc: "node-a"})
		must(t, err)
		ready(t, s, imp)
		prom, err := s.SubmitImportPromote(ctx, r, "release")
		must(t, err)
		must(t, s.StartOperation(ctx, prom)) // the promotion runs
		claim, _ := signed(t, r, 2, "node-a")
		if !wipe {
			must(t, s.PutImportClaim(ctx, claim))
			must(t, s.MarkFleetTokenPublished(ctx, r, 2, "claim"))
			must(t, s.FinishImport(ctx, r, 2))
			wantState(t, s, r, "active")
			continue
		}
		if _, err := s.SubmitImportWipe(ctx, r); err != nil {
			t.Fatal(err)
		}
		if err := s.PutImportClaim(ctx, claim); !errors.Is(err, ErrConflict) || tokenRow(t, s, r, 2, "claim") {
			t.Errorf("the claim of an import whose wipe is queued: %v, want a conflict and no token", err)
		}
		must(t, s.PutFleetToken(ctx, claim))
		must(t, s.MarkFleetTokenPublished(ctx, r, 2, "claim"))
		if err := s.FinishImport(ctx, r, 2); !errors.Is(err, ErrConflict) {
			t.Errorf("FinishImport with the import's wipe queued: %v, want a conflict", err)
		}
		wantState(t, s, r, "importing")
	}
}

// The give-back and the entry into service race on one row: exactly one of
// them takes effect, and the row is left either active with no release of
// this node, or moved naming the source with both tokens. Repeated.
func TestGiveBackRacesFinishImport(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	for i := range 12 {
		r := newImporting(t, s, i+1, 2)
		claim, release := signed(t, r, 2, "node-a")
		must(t, s.PutFleetToken(ctx, claim))
		must(t, s.MarkFleetTokenPublished(ctx, r, 2, "claim"))
		var wg sync.WaitGroup
		var gbErr, finErr error
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; gbErr = s.GiveBack(ctx, r, claim, release) }()
		go func() { defer wg.Done(); <-start; finErr = s.FinishImport(ctx, r, 2) }()
		close(start)
		wg.Wait()
		p, err := s.GetProject(ctx, r)
		must(t, err)
		switch {
		case gbErr == nil && finErr == nil:
			t.Fatalf("%s: both the give-back and the entry into service took effect (%s)", r, p.State)
		case gbErr == nil:
			if !errors.Is(finErr, ErrConflict) || p.State != "moved" || p.MovedTo != "node-a" || !tokenRow(t, s, r, 2, "release") {
				t.Fatalf("%s: give-back won: %v %+v", r, finErr, p)
			}
		case finErr == nil:
			if !errors.Is(gbErr, ErrConflict) || p.State != "active" || p.OwnerEpoch != 2 || tokenRow(t, s, r, 2, "release") {
				t.Fatalf("%s: entry won: %v %+v", r, gbErr, p)
			}
		default:
			t.Fatalf("%s: neither: %v / %v", r, gbErr, finErr)
		}
	}
}

// Wipe, give-back and the wipe's end race on one row: the row ends moved
// (given back) or aborted, never active, and a moved row keeps both tokens.
func TestWipeRacesGiveBack(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	for i := range 10 {
		r := newImporting(t, s, i+1, 2)
		_, err := s.PlaceImport(ctx, r)
		must(t, err)
		claim, release := signed(t, r, 2, "node-a")
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(3)
		go func() { defer wg.Done(); <-start; s.GiveBack(ctx, r, claim, release) }()
		go func() { defer wg.Done(); <-start; s.SubmitImportWipe(ctx, r) }()
		go func() { defer wg.Done(); <-start; s.MarkImportWiped(ctx, r) }()
		close(start)
		wg.Wait()
		p, err := s.GetProject(ctx, r)
		must(t, err)
		switch p.State {
		case "moved":
			if !tokenRow(t, s, r, 2, "claim") || !tokenRow(t, s, r, 2, "release") || p.MovedTo != "node-a" {
				t.Fatalf("%s: moved without its tokens: %+v", r, p)
			}
		case "aborted", "importing":
			if tokenRow(t, s, r, 2, "release") {
				t.Fatalf("%s: %s with a release of this node", r, p.State)
			}
		default:
			t.Fatalf("%s: %s", r, p.State)
		}
	}
}

// Give-back tokens that are refused: a release that is not a fleet object, a claim
// stored under the release's kind, a release of epoch 0, the same release
// again with another claim on a moved row. None moves the row twice or
// stores a second body.
func TestGiveBack_BadTokens(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newImporting(t, s, 1, 2)
	claim, release := signed(t, r, 2, "node-a")
	garbage := release
	garbage.Body = []byte("{\"type\":\"release\"}")
	wantErr(t, s.GiveBack(ctx, r, claim, garbage), ErrConflict)
	asRelease := claim
	asRelease.Kind = "release"
	wantErr(t, s.GiveBack(ctx, r, claim, asRelease), ErrConflict)
	wantState(t, s, r, "importing")
	must(t, s.GiveBack(ctx, r, claim, release))
	p := wantState(t, s, r, "moved")
	// A give-back of another epoch on the moved row: refused.
	c3, r3 := signed(t, r, 3, "node-a")
	wantErr(t, s.GiveBack(ctx, r, c3, r3), ErrConflict)
	if tokenRow(t, s, r, 3, "release") {
		t.Fatal("a second give-back stored its release")
	}
	// Again with the same release and a re-signed claim: the stored claim stays.
	claim2, _ := signed(t, r, 2, "node-a")
	if err := s.GiveBack(ctx, r, claim2, release); err == nil {
		tok, err := s.GetFleetToken(ctx, r, p.OwnerEpoch, "claim")
		must(t, err)
		if string(tok.Body) == string(claim2.Body) {
			t.Fatal("a replayed give-back replaced the stored claim")
		}
	}
	// Another release on the moved row: refused.
	_, other := signed(t, r, 2, "node-a")
	wantErr(t, s.GiveBack(ctx, r, claim, other), ErrConflict)
}

// A source's moved row (no offer at its release's epoch) is untouched by the
// wipe's end: its slice stays held and its tokens stay; nothing of a moved
// row with an offer of another epoch is freed either.
func TestMarkImportWiped_LeavesASourcesRow(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	src := newActive(t, s, 1)
	sqlExec(t, s, "update project set state = 'moved', moved_to = 'node-c', owner_epoch = 1 where ref = $1", src)
	must(t, s.PutFleetToken(ctx, ftoken(src, 1, "release", "released")))
	must(t, s.PutFleetToken(ctx, ftoken(src, 2, "offer", "an offer of another epoch")))
	before := wantState(t, s, src, "moved")
	must(t, s.MarkImportWiped(ctx, src))
	p := wantState(t, s, src, "moved")
	if (p.SubnetIndex == nil) != (before.SubnetIndex == nil) || !tokenRow(t, s, src, 1, "release") || !tokenRow(t, s, src, 2, "offer") {
		t.Fatalf("a source's row was touched: %+v", p)
	}
	if n := count(t, s, "select count(*) from slice_hold where subnet_index = (select subnet_index from project where ref = $1)", src); n != 0 {
		t.Fatal("a source's slice was put on hold")
	}
}

// The entry into service is refused at an epoch other than its published
// claim's, and once active at one epoch it is not "done" at another.
func TestFinishImport_EpochEdges(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newImporting(t, s, 1, 2)
	claim, _ := signed(t, r, 2, "node-a")
	must(t, s.PutFleetToken(ctx, claim))
	must(t, s.MarkFleetTokenPublished(ctx, r, 2, "claim"))
	wantErr(t, s.FinishImport(ctx, r, 3), ErrConflict)
	wantErr(t, s.FinishImport(ctx, r, 1), ErrConflict)
	wantState(t, s, r, "importing")
	must(t, s.FinishImport(ctx, r, 2))
	wantErr(t, s.FinishImport(ctx, r, 3), ErrConflict)
	if p := wantState(t, s, r, "active"); p.OwnerEpoch != 2 {
		t.Fatalf("%+v", p)
	}
}

// A promotion is submitted only with the literal authority, only for an
// import that ended done, and never beside an open wipe; a failed import is
// not promoted.
func TestSubmitImportPromote_Refusals(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newImporting(t, s, 1, 2)
	imp, err := s.SubmitImport(ctx, r, ImportOptions{Loc: "node-a"})
	must(t, err)
	for _, a := range []string{"", "Release", "release ", "claim"} {
		_, err := s.SubmitImportPromote(ctx, r, a)
		wantErr(t, err, ErrConflict)
	}
	_, err = s.SubmitImportPromote(ctx, r, "release") // pending import
	wantErr(t, err, ErrConflict)
	must(t, s.StartOperation(ctx, imp))
	must(t, s.FinishOperation(ctx, imp, "failed", "replay_short: short"))
	_, err = s.SubmitImportPromote(ctx, r, "release")
	wantErr(t, err, ErrConflict)

	r2 := newImporting(t, s, 2, 2)
	imp2, err := s.SubmitImport(ctx, r2, ImportOptions{Loc: "node-a"})
	must(t, err)
	ready(t, s, imp2)
	_, err = s.SubmitImportWipe(ctx, r2)
	must(t, err)
	_, err = s.SubmitImportPromote(ctx, r2, "release")
	wantErr(t, err, ErrConflict)
}

// The entry into service takes an importing row only: a row fenced, or one
// a wipe ended, never becomes active, even with this node's claim published
// and no release of it.
func TestFinishImport_OnlyFromImporting(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	for i, state := range []string{"fenced", "aborted", "parked", "restoring"} {
		r := newImporting(t, s, i+1, 2)
		claim, _ := signed(t, r, 2, "node-a")
		must(t, s.PutFleetToken(ctx, claim))
		must(t, s.MarkFleetTokenPublished(ctx, r, 2, "claim"))
		sqlExec(t, s, "update project set state = $2 where ref = $1", r, state)
		wantErr(t, s.FinishImport(ctx, r, 2), ErrConflict)
		wantState(t, s, r, state)
	}
}

// A give-back whose release body is another project's, under tokens that
// name this one, is refused: the row's moved_to and owner come from a
// release of this project only.
func TestGiveBack_ReleaseBodyOfAnotherProject(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newImporting(t, s, 1, 2)
	other := newImporting(t, s, 2, 2)
	claim, _ := signed(t, r, 2, "node-a")
	_, rel := signed(t, other, 2, "node-c")
	rel.Ref = r
	wantErr(t, s.GiveBack(ctx, r, claim, rel), ErrConflict)
	wantState(t, s, r, "importing")
}

// A give-back and a wipe end the import's promotion too, its queued job
// cancelled: neither waits for it.
func TestGiveBackAndWipe_EndThePromotion(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	for i, wipe := range []bool{false, true} {
		r := newImporting(t, s, i+1, 2)
		_, err := s.PlaceImport(ctx, r)
		must(t, err)
		must(t, s.EnsureBackupState(ctx, r))
		imp, err := s.SubmitImport(ctx, r, ImportOptions{Loc: "node-a"})
		must(t, err)
		ready(t, s, imp)
		prom, err := s.SubmitImportPromote(ctx, r, "release")
		must(t, err)
		must(t, s.StartOperation(ctx, prom))
		job, err := s.SubmitJobAndPark(ctx, prom, NewJob{Subject: r, Lane: "backup", Kind: "recover", OpID: prom, OpStep: "P2", DeadlineS: 60})
		must(t, err)
		if wipe {
			_, err = s.SubmitImportWipe(ctx, r)
			must(t, err)
		} else {
			claim, release := signed(t, r, 2, "node-a")
			must(t, s.GiveBack(ctx, r, claim, release))
		}
		if op := opState(t, s, prom); op.State != "failed" {
			t.Errorf("wipe %v: the promotion is %s", wipe, op.State)
		}
		if n := count(t, s, "select count(*) from backup_job where id = $1 and state = 'failed' and code = 'cancelled'", job); n != 1 {
			t.Errorf("wipe %v: the promotion's queued job was not cancelled", wipe)
		}
	}
}
