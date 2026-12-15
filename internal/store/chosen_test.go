package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const chosenIss = "https://issuer.test"

func chosenProject(t *testing.T, s *Store, n int) string {
	t.Helper()
	r := newActive(t, s, n)
	ctx := context.Background()
	must(t, s.AddMember(ctx, Member{Ref: r, Issuer: chosenIss, Subject: "own", Role: "owner"}))
	must(t, s.AddMember(ctx, Member{Ref: r, Issuer: chosenIss, Subject: "dev", Role: "developer"}))
	must(t, s.AddMember(ctx, Member{Ref: r, Issuer: chosenIss, Subject: "ro", Role: "read_only"}))
	return r
}

func submitChosen(s *Store, r, sub string) (int64, error) {
	return s.SubmitChosenRekey(context.Background(), r, "postgres", "pg.postgres.password", []byte("n-chosen"), []byte("chosen"), chosenIss, sub)
}

// The secret, the record and the operation, in one transaction; the record
// names the member and the dashboard.
func TestSubmitChosenRekey_StoresRecordsSubmits(t *testing.T) {
	s := newStore(t, testConfig())
	r := chosenProject(t, s, 1)
	id, err := submitChosen(s, r, "own")
	must(t, err)
	op := wantOpState(t, s, id, "pending")
	if op.Kind != "rekey-login" || !strings.Contains(string(op.Params), `"login": "postgres"`) || !strings.Contains(string(op.Params), `"chosen": true`) {
		t.Fatalf("operation %+v %s", op, op.Params)
	}
	n, ct, err := s.GetSecret(context.Background(), r, "pg.postgres.password.next")
	must(t, err)
	if string(n) != "n-chosen" || string(ct) != "chosen" {
		t.Fatalf("pending secret %q %q", n, ct)
	}
	if c := count(t, s, `select count(*) from issuance where ref = $1 and login = 'postgres' and role = 'owner'
		and asked_by = 'dashboard "https://issuer.test" "own"'`, r); c != 1 {
		t.Fatalf("%d issuance rows", c)
	}
}

// Each refusal: busy (ErrConflict, with its cause) or not an owner
// (ErrNotFound), and nothing written. A pending secret no open or queued
// re-key will take is replaced.
func TestSubmitChosenRekey_Refusals(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	nothing := func(name, r string, ops int) {
		t.Helper()
		if c := count(t, s, "select count(*) from issuance where ref = $1", r); c != 0 {
			t.Fatalf("%s: %d issuance rows", name, c)
		}
		if c := count(t, s, "select count(*) from secret where ref = $1 and name = 'pg.postgres.password.next' and ciphertext = 'chosen'", r); c != 0 {
			t.Fatalf("%s: the secret was stored", name)
		}
		if n := len(setOps(t, s, r)); n != ops {
			t.Fatalf("%s: %d operations, want %d", name, n, ops)
		}
	}
	// Not an owner: a developer, a read_only member, a stranger.
	r := chosenProject(t, s, 1)
	for _, sub := range []string{"dev", "ro", "nobody"} {
		_, err := submitChosen(s, r, sub)
		wantErr(t, err, ErrNotFound)
	}
	nothing("not an owner", r, 1)

	// An open operation (a member change's re-key, say): busy, never queued.
	id, queued, err := s.SubmitRekey(ctx, r, "postgres")
	must(t, err)
	if queued {
		t.Fatal("queued")
	}
	_, err = submitChosen(s, r, "own")
	wantErr(t, err, ErrRekeyOpen)
	if p, _ := s.PendingRekeys(ctx); len(p) != 0 {
		t.Fatalf("a chosen password was queued: %+v", p)
	}
	nothing("open operation", r, 2)
	must(t, s.StartOperation(ctx, id))
	must(t, s.FinishOperation(ctx, id, "done", ""))

	// A queued re-key of that login: busy. Of the other login: not.
	sqlExec(t, s, `update project set rekey_pending = '[{"login":"postgres","since":"2026-01-01T00:00:00Z"}]' where ref = $1`, r)
	_, err = submitChosen(s, r, "own")
	wantErr(t, err, ErrRekeyQueued)
	nothing("queued", r, 2)
	sqlExec(t, s, `update project set rekey_pending = '[{"login":"`+roLogin+`","since":"2026-01-01T00:00:00Z"}]' where ref = $1`, r)
	if _, err := submitChosen(s, r, "own"); err != nil {
		t.Fatalf("the other login queued: %v", err)
	}

	// A pending secret of the login with no open or queued re-key (one left
	// by a failed re-key): replaced, and a new operation submitted.
	r2 := chosenProject(t, s, 2)
	must(t, s.PutSecret(ctx, r2, "pg.postgres.password.next", []byte("n"), []byte("left")))
	id2, err := submitChosen(s, r2, "own")
	must(t, err)
	if secretValue(t, s, r2, "pg.postgres.password.next") != "chosen" {
		t.Fatal("the pending secret was not replaced")
	}
	wantOpState(t, s, id2, "pending")

	// A project that is not active: busy.
	r3 := chosenProject(t, s, 3)
	failRestart(t, s, r3, 1)
	_, err = submitChosen(s, r3, "own")
	wantErr(t, err, ErrNotActive)
	nothing("restarting", r3, 2)

	// An open operation of another kind: busy, not a re-key's cause.
	r4 := chosenProject(t, s, 4)
	if _, err := s.SubmitOperation(ctx, r4, "restart", nil, 1, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, err = submitChosen(s, r4, "own")
	wantErr(t, err, ErrConflict)
	if errors.Is(err, ErrRekeyOpen) || errors.Is(err, ErrRekeyQueued) || errors.Is(err, ErrNotActive) {
		t.Fatalf("another kind open: %v", err)
	}
	nothing("restart open", r4, 2)
}

// A member change's re-key arriving while a chosen password is pending is
// queued, and the chosen re-key's promotion leaves it queued: it runs after,
// with a password of its own. A re-key that is not chosen takes the queue.
func TestPromoteNextSecret_AChosenReKeyLeavesTheQueue(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := chosenProject(t, s, 1)
	must(t, s.PutSecret(ctx, r, "pg.postgres.password", []byte("n-old"), []byte("old")))
	_, err := submitChosen(s, r, "own")
	must(t, err)
	if id, queued, err := s.SubmitRekey(ctx, r, "postgres"); err != nil || !queued || id != 0 {
		t.Fatalf("member change beside the chosen re-key: %d %v %v", id, queued, err)
	}
	must(t, s.PromoteNextSecret(ctx, r, "pg.postgres.password", "postgres", true))
	if secretValue(t, s, r, "pg.postgres.password") != "chosen" {
		t.Fatal("not promoted")
	}
	if p, _ := s.PendingRekeys(ctx); len(p) != 1 || p[0].Login != "postgres" {
		t.Fatalf("pending after the chosen promotion: %+v", p)
	}
	promoteSecrets(t, s, r, "x")
	must(t, s.PromoteNextSecret(ctx, r, "x", "postgres", false))
	if p, _ := s.PendingRekeys(ctx); len(p) != 0 {
		t.Fatalf("pending after a promotion that is not chosen: %+v", p)
	}
}

// A pending secret a chosen re-key left (it failed) is dropped by the next
// re-key of that login, which then makes its own; any other is kept.
func TestDropChosenNext_OnlyAfterAChosenReKey(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := chosenProject(t, s, 1)
	const name = "pg.postgres.password"
	end := func(id int64) {
		must(t, s.StartOperation(ctx, id))
		must(t, s.FinishOperation(ctx, id, "failed", "internal: boom"))
	}
	// No earlier re-key: kept.
	must(t, s.PutSecret(ctx, r, name+".next", []byte("n"), []byte("random")))
	must(t, s.DropChosenNext(ctx, r, name, "postgres", 1<<40))
	if secretValue(t, s, r, name+".next") != "random" {
		t.Fatal("dropped without a chosen re-key")
	}
	sqlExec(t, s, "delete from secret where ref = $1 and name = $2", r, name+".next")

	c, err := submitChosen(s, r, "own")
	must(t, err)
	end(c)
	n, queued, err := s.SubmitRekey(ctx, r, "postgres")
	if err != nil || queued {
		t.Fatalf("%v %v", err, queued)
	}
	// Another login's chosen state does not count; this login's does.
	must(t, s.DropChosenNext(ctx, r, "pg."+roLogin+".password", roLogin, n))
	if secretValue(t, s, r, name+".next") != "chosen" {
		t.Fatal("dropped for another login")
	}
	must(t, s.DropChosenNext(ctx, r, name, "postgres", c)) // the chosen re-key itself: nothing before it
	if secretValue(t, s, r, name+".next") != "chosen" {
		t.Fatal("dropped for the chosen re-key itself")
	}
	must(t, s.DropChosenNext(ctx, r, name, "postgres", n))
	wantErr(t, func() error { _, _, err := s.GetSecret(ctx, r, name+".next"); return err }(), ErrNotFound)

	// "chosen": false is no chosen re-key: kept.
	must(t, s.PutSecret(ctx, r, name+".next", []byte("n"), []byte("random")))
	sqlExec(t, s, `update operation set params = params || '{"chosen": false}' where id = $1`, c)
	must(t, s.DropChosenNext(ctx, r, name, "postgres", n))
	if secretValue(t, s, r, name+".next") != "random" {
		t.Fatal(`dropped after "chosen": false`)
	}

	// After a re-key that is not chosen, a pending secret is its own: kept.
	must(t, s.PutSecret(ctx, r, name+".next", []byte("n"), []byte("random")))
	end(n)
	n2, _, err := s.SubmitRekey(ctx, r, "postgres")
	must(t, err)
	must(t, s.DropChosenNext(ctx, r, name, "postgres", n2))
	if secretValue(t, s, r, name+".next") != "random" {
		t.Fatal("dropped after a re-key that was not chosen")
	}
}

// A commit the database makes is answered as made, though the caller's
// deadline passed while it ran; a commit sent without an answer is
// ErrCommitUnknown, never a refusal that says nothing was changed.
func TestSubmitChosenRekey_TheCommitsOutcome(t *testing.T) {
	s := newStore(t, testConfig())
	r := chosenProject(t, s, 1)
	t.Cleanup(func() { chosenBeforeCommit = func(context.Context, pgx.Tx) {} })

	ctx, cancel := context.WithCancel(context.Background())
	chosenBeforeCommit = func(context.Context, pgx.Tx) { cancel() } // the deadline passes
	id, err := s.SubmitChosenRekey(ctx, r, "postgres", "pg.postgres.password", []byte("n"), []byte("chosen"), chosenIss, "own")
	must(t, err)
	wantOpState(t, s, id, "pending")
	if secretValue(t, s, r, "pg.postgres.password.next") != "chosen" {
		t.Fatal("not stored")
	}

	// The answer lost: the commit was written, its answer never read.
	r2 := chosenProject(t, s, 2)
	chosenBeforeCommit = func(_ context.Context, tx pgx.Tx) {
		must(t, tx.Conn().PgConn().Conn().SetReadDeadline(time.Now()))
	}
	_, err = submitChosen(s, r2, "own")
	wantErr(t, err, ErrCommitUnknown)
	if errors.Is(err, ErrConflict) {
		t.Fatalf("unknown outcome is busy: %v", err)
	}

	// A commit never sent: not committed, and said so (not an unknown outcome).
	r3 := chosenProject(t, s, 3)
	chosenBeforeCommit = func(_ context.Context, tx pgx.Tx) { tx.Conn().PgConn().Conn().Close() }
	_, err = submitChosen(s, r3, "own")
	if err == nil || errors.Is(err, ErrCommitUnknown) {
		t.Fatalf("a commit never sent: %v", err)
	}
	chosenBeforeCommit = func(context.Context, pgx.Tx) {}
	if _, _, err := s.GetSecret(context.Background(), r3, "pg.postgres.password.next"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a commit never sent stored the secret: %v", err)
	}
}

// The issuance names the member in at most 255 printable bytes.
func TestSubmitChosenRekey_AskedByIsBounded(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	sub := strings.Repeat("s", 255)
	must(t, s.AddMember(ctx, Member{Ref: r, Issuer: chosenIss, Subject: sub, Role: "owner"}))
	_, err := s.SubmitChosenRekey(ctx, r, "postgres", "pg.postgres.password", []byte("n"), []byte("c"), chosenIss, sub)
	must(t, err)
	var a string
	if err := s.pool.QueryRow(ctx, "select asked_by from issuance where ref = $1", r).Scan(&a); err != nil {
		t.Fatal(err)
	}
	if !printable(a, maxTextLen) || !strings.HasPrefix(a, `dashboard "https://issuer.test" "sss`) {
		t.Fatalf("asked_by %d bytes: %.60q", len(a), a)
	}
}

// A re-key is retried only while it is its login's newest: an older one's
// steps would take the newer one's pending secret.
func TestRetryOperation_ReKeyOnlyWhileNewest(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := chosenProject(t, s, 1)
	fail := func(id int64) {
		must(t, s.StartOperation(ctx, id))
		must(t, s.FinishOperation(ctx, id, "failed", "internal: boom"))
	}
	a, err := submitChosen(s, r, "own")
	must(t, err)
	fail(a)
	// A re-key of the other login is no newer re-key of this one.
	ro, _, err := s.SubmitRekey(ctx, r, roLogin)
	must(t, err)
	fail(ro)
	must(t, s.RetryOperation(ctx, a))
	fail(a)
	b, err := submitChosen(s, r, "own")
	must(t, err)
	fail(b)
	wantErr(t, s.RetryOperation(ctx, a), ErrConflict)
	wantOpState(t, s, a, "failed")
	must(t, s.RetryOperation(ctx, b))
}
