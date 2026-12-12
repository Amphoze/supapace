package store

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
)

const moveLSN = "0/3000028"

var moveRecord = fleet.Hash{7}

// claimed is an active project with owner epoch 1 on this node.
func claimed(t *testing.T, s *Store, n int) string {
	t.Helper()
	r := newActive(t, s, n)
	must(t, s.SetOwnerEpoch(context.Background(), r, 1))
	return r
}

// moveOutDone carries r's move-out to target to its end with a result, as
// the worker does: parked, the operation done.
func moveOutDone(t *testing.T, s *Store, r, target string) int64 {
	t.Helper()
	ctx := context.Background()
	id, err := s.SubmitMoveOut(ctx, r, target, []byte("offer"))
	must(t, err)
	must(t, s.StartOperation(ctx, id))
	must(t, s.SetParked(ctx, r))
	must(t, s.SetOperationResult(ctx, id, []byte(`{"epoch":1,"stanza":"s","timeline":1,"lsn":"`+moveLSN+
		`","segment":"000000010000000000000002","set":"x","record":{"hash":"`+moveRecord.String()+`","rows":3},"bundle_bytes":9}`)))
	must(t, s.FinishOperation(ctx, id, "done", ""))
	return id
}

// moveParam is one member of an operation's parameters, as JSON.
func moveParam(op Operation, key string) string {
	var m map[string]json.RawMessage
	json.Unmarshal(op.Params, &m)
	return string(m[key])
}

func releaseOf(t *testing.T, r string, epoch uint64, target string, record fleet.Hash, lsn string) FleetToken {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	must(t, err)
	b, err := fleet.Sign(key, fleet.Object{Type: fleet.TypeRelease, Fleet: "f", Ref: r, Epoch: epoch, Signer: "node-a",
		Target: target, Record: record, LSN: lsn})
	must(t, err)
	return FleetToken{Ref: r, Epoch: int64(epoch), Kind: "release", Body: b}
}

// A move-out is taken from an active, claimed project that owes nothing:
// each refusal beside the submission that passes.
func TestSubmitMoveOut_Refusals(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	unclaimed := newActive(t, s, 1)
	_, err := s.SubmitMoveOut(ctx, unclaimed, "node-b", []byte("offer"))
	wantErr(t, err, ErrConflict)

	r := claimed(t, s, 2)
	for _, bad := range []struct {
		target string
		offer  []byte
	}{{"Node B", []byte("o")}, {"node-b", nil}, {"node-b", make([]byte, maxMoveOffer+1)}} {
		_, err := s.SubmitMoveOut(ctx, r, bad.target, bad.offer)
		wantErr(t, err, ErrConflict)
	}
	// Each owed duty refuses; cleared, the same call passes.
	for _, d := range []struct{ code, set, clear string }{
		{"read_only", "update project set read_only_since = now() where ref = $1", "update project set read_only_since = null where ref = $1"},
		{"rekey_pending", `update project set rekey_pending = '[{"login":"postgres"}]' where ref = $1`, "update project set rekey_pending = '[]' where ref = $1"},
		{"readonly_cleanup", "insert into readonly_cleanup (ref, due) values ($1, now())", "delete from readonly_cleanup where ref = $1"},
	} {
		sqlExec(t, s, d.set, r)
		duties, err := s.MoveDuties(ctx, r)
		must(t, err)
		if len(duties) != 1 || duties[0].Code != d.code {
			t.Fatalf("%s: duties %+v", d.code, duties)
		}
		if _, err := s.SubmitMoveOut(ctx, r, "node-b", []byte("offer")); err == nil || !strings.Contains(err.Error(), d.code) {
			t.Fatalf("%s: %v", d.code, err)
		}
		sqlExec(t, s, d.clear, r)
	}
	id, err := s.SubmitMoveOut(ctx, r, "node-b", []byte("offer"))
	must(t, err)
	if op := opState(t, s, id); op.Kind != "move-out" || op.State != "pending" || moveParam(op, "target") != `"node-b"` {
		t.Fatalf("%+v", op)
	}
	// An open operation is a duty: a second move-out, and its name.
	duties, err := s.MoveDuties(ctx, r)
	must(t, err)
	if len(duties) != 1 || duties[0].Code != "open_operation" {
		t.Fatalf("duties %+v", duties)
	}
	_, err = s.SubmitMoveOut(ctx, r, "node-c", []byte("offer"))
	wantErr(t, err, ErrConflict)
	// Parked only under its open move-out.
	wantErr(t, s.SetParked(ctx, unclaimed), ErrConflict)
	must(t, s.SetParked(ctx, r))
	must(t, s.SetParked(ctx, r))
	wantState(t, s, r, "parked")
}

// The commit and the resume exclude each other on one row: each alone
// succeeds, and after either the other is refused.
func TestCommitRelease_ExclusiveWithResume(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()

	// The release alone: moved, moved_to, the token, keep_until null.
	a := claimed(t, s, 1)
	moveOutDone(t, s, a, "node-b")
	rel := releaseOf(t, a, 1, "node-b", moveRecord, moveLSN)
	must(t, s.CommitRelease(ctx, a, "node-b", rel))
	p := wantState(t, s, a, "moved")
	if p.MovedTo != "node-b" || p.KeepUntil != nil {
		t.Fatalf("%+v", p)
	}
	if got, err := s.GetFleetToken(ctx, a, 1, "release"); err != nil || string(got.Body) != string(rel.Body) {
		t.Fatalf("release token: %v", err)
	}
	must(t, s.CommitRelease(ctx, a, "node-b", rel)) // the same answer again
	wantErr(t, s.CommitRelease(ctx, a, "node-b", releaseOf(t, a, 1, "node-b", moveRecord, moveLSN)), ErrConflict)
	// Released: no resume, whatever epoch but the take-back's.
	_, err := s.SubmitMoveResume(ctx, a, 1)
	wantErr(t, err, ErrReleased)
	if n := count(t, s, "select count(*) from operation where ref = $1 and kind = 'move-resume'", a); n != 0 {
		t.Fatalf("%d resumes of a released project", n)
	}

	// The resume alone: queued; then the release is refused and nothing of it is stored.
	b := claimed(t, s, 2)
	moveOutDone(t, s, b, "node-b")
	id, err := s.SubmitMoveResume(ctx, b, 1)
	must(t, err)
	if op := opState(t, s, id); op.Kind != "move-resume" || op.State != "pending" {
		t.Fatalf("%+v", op)
	}
	wantErr(t, s.CommitRelease(ctx, b, "node-b", releaseOf(t, b, 1, "node-b", moveRecord, moveLSN)), ErrConflict)
	wantState(t, s, b, "parked")
	_, err = s.GetFleetToken(ctx, b, 1, "release")
	wantErr(t, err, ErrNotFound)
	// The resume ends: active again, and a release of the old move-out stays refused.
	must(t, s.StartOperation(ctx, id))
	must(t, s.FinishMoveResume(ctx, id))
	must(t, s.FinishMoveResume(ctx, id))
	must(t, s.FinishOperation(ctx, id, "done", ""))
	wantState(t, s, b, "active")
	wantErr(t, s.CommitRelease(ctx, b, "node-b", releaseOf(t, b, 1, "node-b", moveRecord, moveLSN)), ErrConflict)

	// A resume that failed half-way leaves the project parked and possibly
	// started: no release until it has ended.
	c := claimed(t, s, 3)
	moveOutDone(t, s, c, "node-b")
	id, err = s.SubmitMoveResume(ctx, c, 1)
	must(t, err)
	must(t, s.StartOperation(ctx, id))
	must(t, s.FinishOperation(ctx, id, "failed", "internal: boom"))
	wantErr(t, s.CommitRelease(ctx, c, "node-b", releaseOf(t, c, 1, "node-b", moveRecord, moveLSN)), ErrConflict)
	wantState(t, s, c, "parked")
}

// What a release must be to commit: of this project and epoch, naming the
// move-out's target, record and final position; and the move-out finished.
func TestCommitRelease_Refusals(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := claimed(t, s, 1)
	other := claimed(t, s, 2)
	// Before the move-out has finished.
	id, err := s.SubmitMoveOut(ctx, r, "node-b", []byte("offer"))
	must(t, err)
	must(t, s.StartOperation(ctx, id))
	must(t, s.SetParked(ctx, r))
	good := releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)
	wantErr(t, s.CommitRelease(ctx, r, "node-b", good), ErrConflict)
	must(t, s.SetOperationResult(ctx, id, []byte(`{"epoch":1,"lsn":"`+moveLSN+`","record":{"hash":"`+moveRecord.String()+`","rows":1}}`)))
	must(t, s.FinishOperation(ctx, id, "done", ""))
	tomb := good
	tomb.Kind = "tomb"
	for name, c := range map[string]struct {
		target string
		tok    FleetToken
	}{
		"another target than the token's": {"node-c", good},
		"another target than the move's":  {"node-c", releaseOf(t, r, 1, "node-c", moveRecord, moveLSN)},
		"another record":                  {"node-b", releaseOf(t, r, 1, "node-b", fleet.Hash{9}, moveLSN)},
		"another position":                {"node-b", releaseOf(t, r, 1, "node-b", moveRecord, "0/4000028")},
		"another epoch":                   {"node-b", releaseOf(t, r, 2, "node-b", moveRecord, moveLSN)},
		"another project":                 {"node-b", releaseOf(t, other, 1, "node-b", moveRecord, moveLSN)},
		"not a release":                   {"node-b", tomb},
		"not an object":                   {"node-b", FleetToken{Ref: r, Epoch: 1, Kind: "release", Body: []byte("x")}},
	} {
		if err := s.CommitRelease(ctx, r, c.target, c.tok); err == nil {
			t.Errorf("%s: committed", name)
		}
	}
	wantState(t, s, r, "parked")
	must(t, s.CommitRelease(ctx, r, "node-b", good))
	wantState(t, s, r, "moved")
}

// A resume ends the move-out it follows, open or failed, for good. A project
// that is not parked is refused with nothing changed: its open move-out goes on.
func TestSubmitMoveResume_EndsTheMoveOut(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	// Still active under an open move-out: refused, the move-out untouched.
	a := claimed(t, s, 1)
	out, err := s.SubmitMoveOut(ctx, a, "node-b", []byte("offer"))
	must(t, err)
	_, err = s.SubmitMoveResume(ctx, a, 1)
	wantErr(t, err, ErrNotParked)
	wantErr(t, err, ErrConflict)
	if op := opState(t, s, out); op.State != "pending" {
		t.Fatalf("the refused resume changed the move-out: %+v", op)
	}
	wantState(t, s, a, "active")

	// Parked with its move-out failed: the move-out can no longer be retried.
	b := claimed(t, s, 2)
	out, err = s.SubmitMoveOut(ctx, b, "node-b", []byte("offer"))
	must(t, err)
	must(t, s.StartOperation(ctx, out))
	must(t, s.SetParked(ctx, b))
	must(t, s.FinishOperation(ctx, out, "failed", "internal: boom"))
	_, err = s.SubmitMoveResume(ctx, b, 2) // not its epoch
	wantErr(t, err, ErrNotParked)
	id, err := s.SubmitMoveResume(ctx, b, 1)
	must(t, err)
	if id == out || opState(t, s, out).State != "superseded" {
		t.Fatalf("move-out %+v", opState(t, s, out))
	}
	wantErr(t, s.RetryOperation(ctx, out), ErrConflict)
	_, err = s.SubmitMoveResume(ctx, b, 1) // one open resume
	wantErr(t, err, ErrConflict)
	// Resumed and served: a second resume is refused and changes nothing.
	must(t, s.StartOperation(ctx, id))
	must(t, s.FinishMoveResume(ctx, id))
	must(t, s.FinishOperation(ctx, id, "done", ""))
	_, err = s.SubmitMoveResume(ctx, b, 1)
	wantErr(t, err, ErrNotParked)
	wantState(t, s, b, "active")
	if n := count(t, s, "select count(*) from operation where ref = $1 and state in ('pending', 'running')", b); n != 0 {
		t.Fatalf("%d operations open after a refused resume", n)
	}
}

// The same move-out asked again answers the operation it began, while that
// runs and once it is done; another offer is a second move, refused.
func TestSubmitMoveOut_SameOfferAnswersTheSameOperation(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := claimed(t, s, 1)
	id, err := s.SubmitMoveOut(ctx, r, "node-b", []byte("offer"))
	must(t, err)
	same := func(when string) {
		t.Helper()
		got, err := s.SubmitMoveOut(ctx, r, "node-b", []byte("offer"))
		if err != nil || got != id {
			t.Fatalf("%s: operation %d (%v), want %d", when, got, err, id)
		}
	}
	same("pending")
	_, err = s.SubmitMoveOut(ctx, r, "node-b", []byte("another offer"))
	wantErr(t, err, ErrConflict)
	_, err = s.SubmitMoveOut(ctx, r, "node-c", []byte("offer"))
	wantErr(t, err, ErrConflict)
	must(t, s.StartOperation(ctx, id))
	must(t, s.SetParked(ctx, r))
	same("running, parked")
	must(t, s.SetOperationResult(ctx, id, []byte(`{"epoch":1,"lsn":"`+moveLSN+`","record":{"hash":"`+moveRecord.String()+`","rows":1}}`)))
	must(t, s.FinishOperation(ctx, id, "done", ""))
	same("done")
	must(t, s.CommitRelease(ctx, r, "node-b", releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)))
	same("released")
	if n := count(t, s, "select count(*) from operation where ref = $1 and kind = 'move-out'", r); n != 1 {
		t.Fatalf("%d move-outs", n)
	}
	// Resumed, the old move-out is no longer the answer: a new move begins.
	q := claimed(t, s, 2)
	first := moveOutDone(t, s, q, "node-b")
	res, err := s.SubmitMoveResume(ctx, q, 1)
	must(t, err)
	must(t, s.StartOperation(ctx, res))
	must(t, s.FinishMoveResume(ctx, res))
	must(t, s.FinishOperation(ctx, res, "done", ""))
	second, err := s.SubmitMoveOut(ctx, q, "node-b", []byte("offer"))
	must(t, err)
	if second == first {
		t.Fatal("a resumed project's old move-out answered a new move")
	}
}

// A take-back is a resume from moved at the owner epoch + 2, only while the
// files are still here; a cleanup ends that and queues the purge at
// keep_until, and the purge's end is moved → purged, the slice freed then.
func TestMoveCleanup_StoreSteps(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	s.SetSliceHold(time.Hour)
	t.Cleanup(func() { s.SetSliceHold(0) })
	r := claimed(t, s, 1)
	_, err := s.SubmitMoveCleanup(ctx, r) // not moved
	wantErr(t, err, ErrConflict)
	wantErr(t, s.SetKeepUntil(ctx, r, time.Hour), ErrConflict)
	wantErr(t, s.MarkMovedPurged(ctx, r), ErrConflict)
	moveOutDone(t, s, r, "node-b")
	must(t, s.CommitRelease(ctx, r, "node-b", releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)))

	// The take-back: epoch + 2 and nothing else; one at a time.
	_, err = s.SubmitMoveResume(ctx, r, 2)
	wantErr(t, err, ErrConflict)
	back, err := s.SubmitMoveResume(ctx, r, 3)
	must(t, err)
	if op := opState(t, s, back); moveParam(op, "take_back") != "true" {
		t.Fatalf("%+v", op)
	}
	_, err = s.SubmitMoveCleanup(ctx, r) // the take-back is open
	wantErr(t, err, ErrConflict)
	// Before its claim is in, the row is still released: not served.
	must(t, s.StartOperation(ctx, back))
	wantErr(t, s.FinishMoveResume(ctx, back), ErrConflict)
	must(t, s.FinishOperation(ctx, back, "failed", "no_release: none"))

	id, err := s.SubmitMoveCleanup(ctx, r)
	must(t, err)
	again, err := s.SubmitMoveCleanup(ctx, r)
	must(t, err)
	if again != id {
		t.Fatalf("second cleanup %d, first %d", again, id)
	}
	must(t, s.StartOperation(ctx, id))
	slice := *wantState(t, s, r, "moved").SubnetIndex
	must(t, s.SetKeepUntil(ctx, r, time.Hour))
	p := wantState(t, s, r, "moved")
	must(t, s.SetKeepUntil(ctx, r, 48*time.Hour)) // never moved later
	q := wantState(t, s, r, "moved")
	if p.KeepUntil == nil || p.PurgeAfter == nil || !p.KeepUntil.Equal(*p.PurgeAfter) || !q.KeepUntil.Equal(*p.KeepUntil) ||
		p.SubnetIndex == nil || p.UID == nil || time.Until(*p.KeepUntil) < 50*time.Minute {
		t.Fatalf("%+v then %+v", p, q)
	}
	if n := count(t, s, "select count(*) from operation where ref = $1 and kind = 'purge' and state = 'pending' and not_before = $2", r, *p.KeepUntil); n != 1 {
		t.Fatalf("%d purges queued at keep_until", n)
	}
	must(t, s.FinishOperation(ctx, id, "done", ""))
	// Cleaned: no take-back.
	_, err = s.SubmitMoveResume(ctx, r, 3)
	wantErr(t, err, ErrReleased)
	// The slice is the row's until its purge: the route entry names its address.
	if n := count(t, s, "select count(*) from slice_hold where subnet_index = $1", slice); n != 0 {
		t.Fatalf("the slice was freed before the purge (%d holds)", n)
	}
	must(t, s.MarkMovedPurged(ctx, r))
	must(t, s.MarkMovedPurged(ctx, r))
	if p := wantState(t, s, r, "purged"); p.SubnetIndex != nil || p.UID == nil {
		t.Fatalf("%+v", p)
	}
	if n := count(t, s, "select count(*) from slice_hold where subnet_index = $1", slice); n != 1 {
		t.Fatalf("the freed slice is not held (%d)", n)
	}
	wantErr(t, s.MarkPurged(ctx, claimed(t, s, 2)), ErrConflict)
}

// The final segment's row and its version id, as the record holds them.
func TestSegmentVersion(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	must(t, s.EnsureBackupState(ctx, r))
	bs, err := s.GetBackupState(ctx, r)
	must(t, err)
	const seg = "000000010000000000000002"
	if _, found, err := s.SegmentVersion(ctx, r, seg); err != nil || found {
		t.Fatalf("no row: %v %v", found, err)
	}
	key := "archive/" + r + "-" + bs.Incarnation + "/17-1/" + seg[:16] + "/" + seg + "-" + strings.Repeat("a", 40) + ".zst"
	sqlExec(t, s, "insert into offsite_object (subject, key, size, uploaded_at, launch) values ($1, $2, 1, now(), 0)", r, key)
	if v, found, err := s.SegmentVersion(ctx, r, seg); err != nil || !found || v != "" {
		t.Fatalf("a row without a version id: %q %v %v", v, found, err)
	}
	sqlExec(t, s, "update offsite_object set version_id = 'v1' where subject = $1 and key = $2", r, key)
	if v, found, err := s.SegmentVersion(ctx, r, seg); err != nil || !found || v != "v1" {
		t.Fatalf("%q %v %v", v, found, err)
	}
	if _, _, err := s.SegmentVersion(ctx, r, "nope"); err == nil {
		t.Fatal("a malformed segment was read")
	}
}

// A failed resume that is retried is open again under an older id than the
// move-out that followed it: the release is refused while it is open, or it
// would start the project beside the release. Control: ended, the same
// release commits.
func TestCommitRelease_RefusedBesideARetriedResume(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := claimed(t, s, 1)
	moveOutDone(t, s, r, "node-b")
	stale, err := s.SubmitMoveResume(ctx, r, 1)
	must(t, err)
	must(t, s.StartOperation(ctx, stale))
	must(t, s.FinishOperation(ctx, stale, "failed", "internal: boom"))
	good, err := s.SubmitMoveResume(ctx, r, 1)
	must(t, err)
	must(t, s.StartOperation(ctx, good))
	must(t, s.FinishMoveResume(ctx, good))
	must(t, s.FinishOperation(ctx, good, "done", ""))
	moveOutDone(t, s, r, "node-b")
	rel := releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)

	// A retry no longer brings back an operation behind a newer one; an open
	// one beside the release is refused all the same.
	wantErr(t, s.RetryOperation(ctx, stale), ErrConflict)
	sqlExec(t, s, "update operation set state = 'pending' where id = $1", stale)
	wantErr(t, s.CommitRelease(ctx, r, "node-b", rel), ErrConflict)
	wantState(t, s, r, "parked")
	if _, err := s.GetFleetToken(ctx, r, 1, "release"); err == nil {
		t.Fatal("a release was stored beside an open resume")
	}
	must(t, s.StartOperation(ctx, stale))
	wantErr(t, s.CommitRelease(ctx, r, "node-b", rel), ErrConflict)
	must(t, s.FinishOperation(ctx, stale, "failed", "internal: boom"))
	must(t, s.CommitRelease(ctx, r, "node-b", rel))
	wantState(t, s, r, "moved")
}

// A take-back that failed after its claim raised the owner epoch is asked
// again by the same route, at the owner epoch + 2: it goes on from the claim
// it has, and signs no other. Control: before that claim, the epoch asked.
func TestSubmitMoveResume_TakeBackGoesOnFromItsClaim(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := claimed(t, s, 1)
	moveOutDone(t, s, r, "node-b")
	must(t, s.CommitRelease(ctx, r, "node-b", releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)))
	back, err := s.SubmitMoveResume(ctx, r, 3)
	must(t, err)
	if op := opState(t, s, back); moveParam(op, "take_back") != "true" || moveParam(op, "epoch") != "3" {
		t.Fatalf("%+v", op)
	}
	must(t, s.StartOperation(ctx, back))
	must(t, s.SetOwnerEpoch(ctx, r, 3)) // its claim of epoch 3 is in the ledger
	must(t, s.FinishOperation(ctx, back, "failed", "internal: boom"))
	again, err := s.SubmitMoveResume(ctx, r, 5)
	must(t, err)
	if op := opState(t, s, again); moveParam(op, "take_back") != "true" || moveParam(op, "epoch") != "3" {
		t.Fatalf("a take-back after its claim asks for another: %s", op.Params)
	}
	wantState(t, s, r, "moved")
}

// A cleanup answers the operation of this move only: after the project came
// back and moved again, the earlier move's finished cleanup is not the answer.
func TestSubmitMoveCleanup_NotAnEarlierMovesCleanup(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := claimed(t, s, 1)
	moveOutDone(t, s, r, "node-b")
	rel := releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)
	must(t, s.CommitRelease(ctx, r, "node-b", rel))
	first, err := s.SubmitMoveCleanup(ctx, r)
	must(t, err)
	must(t, s.StartOperation(ctx, first))
	must(t, s.SetKeepUntil(ctx, r, time.Hour))
	must(t, s.FinishOperation(ctx, first, "done", ""))
	if again, err := s.SubmitMoveCleanup(ctx, r); err != nil || again != first {
		t.Fatalf("a cleaned project's cleanup: %d (%v), want %d", again, err, first)
	}
	// The project comes back to this row (an import over it) and moves again.
	sqlExec(t, s, "update operation set state = 'superseded' where ref = $1 and kind = 'purge'", r)
	sqlExec(t, s, "update project set state = 'active', moved_to = null, keep_until = null, purge_after = null where ref = $1", r)
	moveOutDone(t, s, r, "node-b")
	must(t, s.CommitRelease(ctx, r, "node-b", rel))
	second, err := s.SubmitMoveCleanup(ctx, r)
	must(t, err)
	if second == first || opState(t, s, second).State != "pending" {
		t.Fatalf("the second move's cleanup is operation %d (%s); the first move's was %d", second, opState(t, s, second).State, first)
	}
}

// A move from owner epoch n takes n+1 and must leave n+2 for the project to
// be given back; no claim is judged past epoch 35. The last epoch a move
// starts from is 33: beside it, 34 and 35 are refused and nothing is queued.
func TestSubmitMoveOut_EpochCeiling(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	for i, c := range []struct {
		epoch   int64
		refused bool
	}{{33, false}, {34, true}, {35, true}, {36, true}} {
		r := claimed(t, s, i+1)
		must(t, s.SetOwnerEpoch(ctx, r, c.epoch))
		id, err := s.SubmitMoveOut(ctx, r, "node-b", []byte("offer"))
		if errors.Is(err, ErrEpochCeiling) != c.refused || (err == nil) == c.refused {
			t.Errorf("owner epoch %d: operation %d, %v", c.epoch, id, err)
		}
		if n := opsOfKind(t, s, r, "move-out"); (n == 0) != c.refused {
			t.Errorf("owner epoch %d: %d move-outs queued", c.epoch, n)
		}
		if err := MoveEpoch(c.epoch); errors.Is(err, ErrEpochCeiling) != c.refused || !errors.Is(cmp.Or(err, ErrConflict), ErrConflict) {
			t.Errorf("MoveEpoch(%d) = %v", c.epoch, err)
		}
	}
}

// opsOfKind counts r's operations of kind.
func opsOfKind(t *testing.T, s *Store, r, kind string) (n int) {
	t.Helper()
	ops, err := s.ListOperations(context.Background(), r)
	must(t, err)
	for _, op := range ops {
		if op.Kind == kind {
			n++
		}
	}
	return n
}

// A take-back signs the claim two epochs past the one the project was
// released at, and that claim is under the same ceiling: asserted where the
// take-back is queued, not assumed from the move having been let begin. One
// that goes on from a claim it already holds signs nothing and is not bound.
func TestSubmitMoveResume_TakeBackUnderTheEpochCeiling(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	movedAt := func(n int, epoch int64, released bool) string {
		r := claimed(t, s, n)
		moveOutDone(t, s, r, "node-b")
		must(t, s.CommitRelease(ctx, r, "node-b", releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)))
		_, err := s.pool.Exec(ctx, "update project set owner_epoch = $2 where ref = $1", r, epoch)
		must(t, err)
		if released {
			must(t, s.PutFleetToken(ctx, releaseOf(t, r, uint64(epoch), "node-b", moveRecord, moveLSN)))
		}
		return r
	}
	if _, err := s.SubmitMoveResume(ctx, movedAt(1, 33, true), 35); err != nil {
		t.Fatalf("the control, a claim at 35: %v", err)
	}
	r := movedAt(2, 34, true)
	if id, err := s.SubmitMoveResume(ctx, r, 36); !errors.Is(err, ErrEpochCeiling) {
		t.Fatalf("a take-back that would claim 36: operation %d, %v", id, err)
	}
	if n := opsOfKind(t, s, r, "move-resume"); n != 0 {
		t.Fatalf("%d resumes queued by the refusal", n)
	}
	// Its claim at 35 is in, and it failed after: asked again, it goes on at 35.
	id, err := s.SubmitMoveResume(ctx, movedAt(3, 35, false), 37)
	must(t, err)
	if op, err := s.GetOperation(ctx, id); err != nil || moveParam(op, "epoch") != "35" {
		t.Fatalf("%+v %v", op, err)
	}
}

// A take-back needs the project's files: it is refused from the moment a
// cleanup of this move has passed its first step — recorded before anything
// is removed, and kept through a failure and its retries — as after a
// cleanup that finished. Controls: a cleanup that failed before that step
// removed nothing, and an earlier move's finished cleanup is not this
// move's.
func TestSubmitMoveResume_NoTakeBackOnceACleanupBegan(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	moved := func(r string) {
		moveOutDone(t, s, r, "node-b")
		must(t, s.CommitRelease(ctx, r, "node-b", releaseOf(t, r, 1, "node-b", moveRecord, moveLSN)))
	}
	for i, c := range []struct {
		name, step string // the cleanup's last completed step when it failed
		refused    bool
	}{
		{"failed at its check of the ledger", "", false},
		{"failed while removing", "K1", true},
		{"failed before the retention date", "K2", true},
	} {
		r := claimed(t, s, i+1)
		moved(r)
		id, err := s.SubmitMoveCleanup(ctx, r)
		must(t, err)
		must(t, s.StartOperation(ctx, id))
		if c.step != "" {
			must(t, s.AdvanceStep(ctx, id, c.step))
		}
		must(t, s.FinishOperation(ctx, id, "failed", "internal: x"))
		tb, err := s.SubmitMoveResume(ctx, r, 3)
		if errors.Is(err, ErrReleased) != c.refused || (err == nil) == c.refused {
			t.Errorf("%s: take-back %d, %v", c.name, tb, err)
		}
		if c.refused { // and through a retry that fails again
			must(t, s.RetryOperation(ctx, id))
			must(t, s.StartOperation(ctx, id))
			must(t, s.FinishOperation(ctx, id, "failed", "internal: x"))
			if tb, err := s.SubmitMoveResume(ctx, r, 3); !errors.Is(err, ErrReleased) {
				t.Errorf("%s, retried: take-back %d, %v", c.name, tb, err)
			}
		}
	}
	// An earlier move's cleanup, finished: the project came back since (its
	// row keeps the operation) and moved again; nothing of this move is removed.
	r := claimed(t, s, 99)
	_, err := s.pool.Exec(ctx, `insert into operation (ref, kind, state, step, params, epoch, generation)
		select ref, 'move-cleanup', 'done', 'K3', '{"moved_to":"node-b"}', (select epoch from cp_meta), generation from project where ref = $1`, r)
	must(t, err)
	moved(r)
	if _, err := s.SubmitMoveResume(ctx, r, 3); err != nil {
		t.Fatalf("an earlier move's cleanup refused this move's take-back: %v", err)
	}
}
