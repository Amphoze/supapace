package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// settle submits a re-key of login on r and leaves it as the saga leaves it
// when its wait begins: pending, L4 its last completed step, settle_after
// and settle_generation in its parameters, rekeyed_at in its result, due at
// due.
func settle(t *testing.T, s *Store, r, login string, due time.Time) int64 {
	t.Helper()
	ctx := context.Background()
	id, queued, err := s.SubmitRekey(ctx, r, login)
	must(t, err)
	if queued {
		t.Fatal("the re-key was queued")
	}
	must(t, s.StartOperation(ctx, id))
	must(t, s.AdvanceStep(ctx, id, "L4"))
	must(t, s.SetOperationResult(ctx, id, json.RawMessage(`{"rekeyed_at":"2026-01-02T03:04:05Z"}`)))
	must(t, s.SetOperationParams(ctx, id, json.RawMessage(fmt.Sprintf(`{"login":%q,"settle_after":%q,"settle_generation":1}`,
		login, due.UTC().Format(time.RFC3339)))))
	must(t, s.Requeue(ctx, id, due))
	return id
}

func setOpState(t *testing.T, s *Store, id int64, state string, due time.Time) {
	t.Helper()
	_, err := s.pool.Exec(context.Background(), "update operation set state = $2, not_before = $3 where id = $1", id, state, due)
	must(t, err)
}

func TestSettlingRekey_RestartDeleteAndSettingsAreAccepted(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	later := time.Now().Add(time.Hour)
	submit := map[string]func(r string) (int64, error){
		"settings": func(r string) (int64, error) {
			return s.SubmitSettings(ctx, r, ProjectSettings{}, ProjectSettings{Stopped: true})
		},
		"restart": func(r string) (int64, error) { return s.SubmitOperation(ctx, r, "restart", nil, 1, time.Now()) },
		"delete":  func(r string) (int64, error) { return s.SubmitOperation(ctx, r, "delete", nil, 1, time.Now()) },
	}
	n := 0
	for _, kind := range []string{"settings", "restart", "delete"} {
		t.Run(kind, func(t *testing.T) {
			n++
			r := newActive(t, s, n)
			rk := settle(t, s, r, "postgres", later)
			id, err := submit[kind](r)
			must(t, err)
			// A second operation beside the first meets the first.
			other := map[string]string{"settings": "restart", "restart": "delete", "delete": "settings"}[kind]
			_, err = submit[other](r)
			if wantErr(t, err, ErrConflict); !strings.Contains(err.Error(), fmt.Sprintf("operation %d (%s)", id, kind)) {
				t.Fatalf("second beside: %v", err)
			}
			// A failed one is retried beside the waiting re-key.
			must(t, s.StartOperation(ctx, id))
			must(t, s.FinishOperation(ctx, id, "failed", "internal: boom"))
			must(t, s.RetryOperation(ctx, id))
			wantOpState(t, s, rk, "pending")
		})
	}
	t.Run("restore_and_rekey", func(t *testing.T) {
		r := newActive(t, s, 10)
		rk := settle(t, s, r, "postgres", later)
		_, _, err := s.SubmitRestore(ctx, r, json.RawMessage(`{}`))
		wantErr(t, err, ErrConflict)
		for _, w := range []string{fmt.Sprintf("operation %d (rekey-login) waits for its second termination until", rk),
			"refused since 2026-01-02T03:04:05Z", "a restore is accepted after it ends"} {
			if !strings.Contains(err.Error(), w) {
				t.Fatalf("restore: %v; want %q", err, w)
			}
		}
		if id, queued, err := s.SubmitRekey(ctx, r, roLogin); err != nil || !queued || id != 0 {
			t.Fatalf("a second re-key: %d %v %v", id, queued, err)
		}
	})
	// Controls: a re-key running, or pending before its wait began, owns the
	// project for each of the three.
	for i, how := range []string{"running", "pending at L2"} {
		t.Run("control_"+how, func(t *testing.T) {
			r := newActive(t, s, 20+i)
			id, _, err := s.SubmitRekey(ctx, r, "postgres")
			must(t, err)
			must(t, s.StartOperation(ctx, id))
			if i == 1 {
				must(t, s.AdvanceStep(ctx, id, "L2"))
				must(t, s.Requeue(ctx, id, later))
			}
			for kind, f := range submit {
				if _, err := f(r); err == nil || !strings.Contains(err.Error(), "(rekey-login)") {
					t.Fatalf("%s beside a re-key %s: %v", kind, how, err)
				}
			}
		})
	}
}

func TestNextOperation_ASettlingRekeyYieldsToEveryOtherOperation(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	past := time.Now().Add(-time.Minute)
	r := newActive(t, s, 1)
	rk := settle(t, s, r, "postgres", past)
	sid, err := s.SubmitSettings(ctx, r, ProjectSettings{}, ProjectSettings{Stopped: true})
	must(t, err)
	next := func() int64 {
		t.Helper()
		op, ok, err := s.NextOperation(ctx)
		must(t, err)
		if !ok {
			return 0
		}
		return op.ID
	}
	if got := next(); got != sid {
		t.Fatalf("picked %d, want the operation accepted beside the re-key %d", got, sid)
	}
	for _, st := range []string{"pending", "running", "waiting_job", "aborting"} {
		setOpState(t, s, sid, st, time.Now().Add(time.Hour))
		if got := next(); got == rk {
			t.Fatalf("the re-key was picked beside an operation %s", st)
		}
	}
	// Another project's operation is never held back by it.
	r2 := newActive(t, s, 2)
	o2, err := s.SubmitSettings(ctx, r2, ProjectSettings{}, ProjectSettings{Stopped: true})
	must(t, err)
	if got := next(); got != o2 {
		t.Fatalf("picked %d, want the other project's %d", got, o2)
	}
	setOpState(t, s, o2, "done", time.Now())
	// Alone and due, it is picked.
	setOpState(t, s, sid, "done", time.Now())
	if got := next(); got != rk {
		t.Fatalf("picked %d, want the re-key %d", got, rk)
	}
}

func TestMarkDeleted_EndsTheProjectsRekeysSuperseded(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r, r2 := newActive(t, s, 1), newActive(t, s, 2)
	// A failed re-key of the read-only login, then a settling one of postgres.
	fid, _, err := s.SubmitRekey(ctx, r, roLogin)
	must(t, err)
	must(t, s.StartOperation(ctx, fid))
	must(t, s.FinishOperation(ctx, fid, "failed", "internal: boom"))
	rk := settle(t, s, r, "postgres", time.Now().Add(time.Hour))
	// A login queued during the wait.
	if _, queued, err := s.SubmitRekey(ctx, r, roLogin); err != nil || !queued {
		t.Fatalf("queued %v %v", queued, err)
	}
	other := settle(t, s, r2, "postgres", time.Now().Add(time.Hour))
	did, err := s.SubmitOperation(ctx, r, "delete", nil, 1, time.Now())
	must(t, err)
	must(t, s.StartOperation(ctx, did))
	_, err = s.pool.Exec(ctx, "update project set state = 'deleting' where ref = $1", r)
	must(t, err)
	purge, err := s.MarkDeleted(ctx, r, time.Hour)
	must(t, err)
	for _, id := range []int64{fid, rk} {
		op := wantOpState(t, s, id, "superseded")
		if !strings.Contains(string(op.Result), `"second_termination": "superseded"`) {
			t.Fatalf("result %s", op.Result)
		}
	}
	wantOpState(t, s, other, "pending")
	if l, err := s.FailedRekeys(ctx); err != nil || len(l) != 0 {
		t.Fatalf("failed re-keys %+v %v", l, err)
	}
	if l, err := s.PendingRekeys(ctx); err != nil || len(l) != 0 {
		t.Fatalf("pending re-keys %+v %v", l, err)
	}
	// The purge is the project's one open operation (the delete's own end is the saga's).
	must(t, s.FinishOperation(ctx, did, "done", ""))
	var open []int64
	for _, o := range setOps(t, s, r) {
		if o.State == "pending" || o.State == "running" || o.State == "waiting_job" || o.State == "aborting" {
			open = append(open, o.ID)
		}
	}
	if len(open) != 1 || open[0] != purge {
		t.Fatalf("open %v, purge %d", open, purge)
	}
}

func TestOperation_SettlingAgreesWithTheStoresClause(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	var ids []int64
	for _, kind := range []string{"rekey-login", "restart", "settings", "delete"} {
		for _, state := range []string{"pending", "running", "waiting_job", "aborting", "failed", "done", "superseded"} {
			for _, step := range []string{"", "L3", "L4", "L5"} {
				for _, params := range []string{`{"login":"postgres"}`, `{"login":"postgres","settle_after":"2026-01-01T00:00:00Z","settle_generation":3}`} {
					var id int64
					must(t, s.pool.QueryRow(ctx, `insert into operation (ref, kind, state, step, params, epoch, generation)
						values ($1, $2, $3, $4, $5, 1, 1) returning id`, r, kind, state, step, params).Scan(&id))
					ids = append(ids, id)
				}
			}
		}
	}
	yes := 0
	for _, id := range ids {
		var clause bool
		must(t, s.pool.QueryRow(ctx, "select "+settling("o")+" from operation o where id = $1", id).Scan(&clause))
		op, err := s.GetOperation(ctx, id)
		must(t, err)
		if op.Settling() != clause {
			t.Errorf("operation %s %s %q %s: Settling %v, clause %v", op.Kind, op.State, op.Step, op.Params, op.Settling(), clause)
		}
		if clause {
			yes++
		}
	}
	if yes != 1 {
		t.Fatalf("%d rows settle, want exactly one", yes)
	}
}

func TestOverdueRekeys_OpenAndPastTheirTime(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	over := settle(t, s, newActive(t, s, 1), "postgres", time.Now().Add(-16*time.Minute))
	settle(t, s, newActive(t, s, 2), "postgres", time.Now().Add(-14*time.Minute))
	ended := settle(t, s, newActive(t, s, 3), "postgres", time.Now().Add(-20*time.Minute))
	setOpState(t, s, ended, "done", time.Now())
	l, err := s.OverdueRekeys(ctx, 15*time.Minute)
	must(t, err)
	if len(l) != 1 || l[0].Ref != ref(1) || l[0].Login != "postgres" || time.Since(l[0].Since) < 15*time.Minute {
		t.Fatalf("overdue %+v (operation %d)", l, over)
	}
}

func TestOweReadOnlyCleanupOnce_OneRunAfterTheCallNeverShorter(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	row := func() (due time.Time, fixed bool, next time.Time, ok bool) {
		err := s.pool.QueryRow(ctx, "select due, due_fixed, next_try from readonly_cleanup where ref = $1", r).Scan(&due, &fixed, &next)
		return due, fixed, next, err == nil
	}
	// Without a record: one due now and fixed, which one run works off.
	before := time.Now()
	must(t, s.OweReadOnlyCleanupOnce(ctx, r))
	due, fixed, _, ok := row()
	if !ok || !fixed || due.Before(before.Add(-time.Second)) {
		t.Fatalf("record %v %v %v", due, fixed, ok)
	}
	must(t, s.DoneReadOnlyCleanup(ctx, r, time.Now().Add(time.Second)))
	if _, _, _, ok := row(); ok {
		t.Fatal("one run after the call did not work it off")
	}
	// A run that started before the call is not its last.
	must(t, s.OweReadOnlyCleanupOnce(ctx, r))
	must(t, s.DoneReadOnlyCleanup(ctx, r, before))
	if _, _, _, ok := row(); !ok {
		t.Fatal("a run that started before the call worked it off")
	}
	// A record with a later due keeps it.
	_, err := s.pool.Exec(ctx, "update readonly_cleanup set due = now() + interval '1 hour', due_fixed = false where ref = $1", r)
	must(t, err)
	must(t, s.OweReadOnlyCleanupOnce(ctx, r))
	if due, fixed, _, _ := row(); time.Until(due) < 50*time.Minute || fixed {
		t.Fatalf("a later record changed: due %v fixed %v", due, fixed)
	}
}

func TestRequeueReadOnlyCleanup_GoesBehindTheOthersNoFailureCounted(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	a, b := newActive(t, s, 1), newActive(t, s, 2)
	must(t, s.OweReadOnlyCleanupOnce(ctx, a))
	must(t, s.OweReadOnlyCleanupOnce(ctx, b))
	_, err := s.pool.Exec(ctx, "update readonly_cleanup set failures = 2, next_try = now() - interval '1 minute' where ref = $1", b)
	must(t, err)
	_, err = s.pool.Exec(ctx, "update readonly_cleanup set next_try = now() - interval '2 minute' where ref = $1", a)
	must(t, err)
	must(t, s.RequeueReadOnlyCleanup(ctx, a))
	rows, _, err := s.ReadOnlyCleanups(ctx, 10)
	must(t, err)
	if len(rows) != 2 || rows[0].Ref != b || rows[1].Ref != a {
		t.Fatalf("order %+v", rows)
	}
	var failures int
	must(t, s.pool.QueryRow(ctx, "select failures from readonly_cleanup where ref = $1", a).Scan(&failures))
	if failures != 0 {
		t.Fatalf("failures %d", failures)
	}
}

// TestOweReadOnlyCleanupOnce_ARecordAlreadyDueIsRaisedToNow: a fixed record
// whose due has passed may be under a run that started before the call; the
// call raises its due to now, so that run is not the record's last. Control:
// without the call the same run works the record off.
func TestOweReadOnlyCleanupOnce_ARecordAlreadyDueIsRaisedToNow(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	a, b := newActive(t, s, 1), newActive(t, s, 2)
	for _, r := range []string{a, b} {
		must(t, s.OweReadOnlyCleanupOnce(ctx, r))
		_, err := s.pool.Exec(ctx, "update readonly_cleanup set due = now() - interval '1 minute' where ref = $1", r)
		must(t, err)
	}
	started := time.Now().Add(-30 * time.Second) // after the old due, before the call
	must(t, s.OweReadOnlyCleanupOnce(ctx, a))
	left := func(r string) (n int) {
		must(t, s.pool.QueryRow(ctx, "select count(*) from readonly_cleanup where ref = $1", r).Scan(&n))
		return n
	}
	must(t, s.DoneReadOnlyCleanup(ctx, a, started))
	must(t, s.DoneReadOnlyCleanup(ctx, b, started))
	if left(a) != 1 {
		t.Fatal("a run that started before the call worked the record off")
	}
	if left(b) != 0 {
		t.Fatal("control: without the call the run did not work the record off")
	}
}
