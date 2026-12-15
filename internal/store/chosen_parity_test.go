package store

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

// Concurrent resets of one project: exactly one is accepted; every other is
// busy; one pending secret, one record, one operation.
func TestChosenParity_ConcurrentResets(t *testing.T) {
	s := newStore(t, testConfig())
	r := chosenProject(t, s, 1)
	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = submitChosen(s, r, "own")
		}()
	}
	close(start)
	wg.Wait()
	won := 0
	for _, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, ErrConflict):
			t.Fatalf("a reset that lost: %v", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d resets accepted: %v", won, errs)
	}
	if c := count(t, s, "select count(*) from issuance where ref = $1", r); c != 1 {
		t.Fatalf("%d issuance rows", c)
	}
	if c := count(t, s, "select count(*) from operation where ref = $1 and kind = 'rekey-login'", r); c != 1 {
		t.Fatalf("%d re-keys", c)
	}
	if c := count(t, s, "select count(*) from secret where ref = $1 and name = 'pg.postgres.password.next'", r); c != 1 {
		t.Fatalf("%d pending secrets", c)
	}
}

// A reset racing a member change's re-key (or an operator's reset, the same
// call) of the same login: whichever takes the row lock first wins. Either
// the reset is accepted and the other is queued behind it, or the other is
// submitted and the reset is busy; never two operations, never a reset
// queued, never a pending secret without its operation.
func TestChosenParity_RacesAnOrdinaryReKey(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	seen := map[string]int{}
	for i := 1; i <= 12; i++ {
		r := chosenProject(t, s, i)
		var chosenErr, rekeyErr error
		var rekeyID int64
		var queued bool
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; _, chosenErr = submitChosen(s, r, "own") }()
		go func() { defer wg.Done(); <-start; rekeyID, queued, rekeyErr = s.SubmitRekey(ctx, r, "postgres") }()
		close(start)
		wg.Wait()
		if rekeyErr != nil {
			t.Fatalf("%s: the ordinary re-key: %v", r, rekeyErr)
		}
		ops := count(t, s, "select count(*) from operation where ref = $1 and kind = 'rekey-login'", r)
		next := count(t, s, "select count(*) from secret where ref = $1 and name = 'pg.postgres.password.next'", r)
		rec := count(t, s, "select count(*) from issuance where ref = $1", r)
		switch {
		case chosenErr == nil && queued && rekeyID == 0 && ops == 1 && next == 1 && rec == 1:
			seen["reset first"]++
		case errors.Is(chosenErr, ErrConflict) && !queued && rekeyID != 0 && ops == 1 && next == 0 && rec == 0:
			seen["re-key first"]++
		default:
			t.Fatalf("%s: reset %v; re-key %d queued %v; %d operations, %d pending, %d records", r, chosenErr, rekeyID, queued, ops, next, rec)
		}
	}
	t.Logf("orders seen: %v", seen)
}

// Every open operation of the project makes a reset busy, whatever its kind
// or login, a settling re-key included; nothing is written.
func TestChosenParity_BusyBesideEachOpenOperation(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	n := 0
	for name, open := range map[string]func(r string) int64{
		"restart": func(r string) int64 {
			id, err := s.SubmitOperation(ctx, r, "restart", nil, 1, time.Now())
			must(t, err)
			return id
		},
		"delete": func(r string) int64 {
			id, err := s.SubmitOperation(ctx, r, "delete", nil, 1, time.Now())
			must(t, err)
			return id
		},
		"restore": func(r string) int64 {
			id, _, err := s.SubmitRestore(ctx, r, json.RawMessage(`{"to":"latest"}`))
			must(t, err)
			return id
		},
		"read-only re-key": func(r string) int64 {
			id, _, err := s.SubmitRekey(ctx, r, roLogin)
			must(t, err)
			return id
		},
		"settling re-key": func(r string) int64 {
			id, _, err := s.SubmitRekey(ctx, r, "postgres")
			must(t, err)
			sqlExec(t, s, `update operation set step = 'L4', params = params || jsonb_build_object('settle_after', $2::text)
				where id = $1`, id, time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano))
			return id
		},
		"running re-key": func(r string) int64 {
			id, _, err := s.SubmitRekey(ctx, r, "postgres")
			must(t, err)
			must(t, s.StartOperation(ctx, id))
			return id
		},
	} {
		n++
		r := chosenProject(t, s, n)
		open(r)
		before := count(t, s, "select count(*) from operation where ref = $1", r)
		if _, err := submitChosen(s, r, "own"); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s: %v, want busy", name, err)
		}
		if c := count(t, s, "select count(*) from operation where ref = $1", r); c != before {
			t.Fatalf("%s: %d operations, want %d", name, c, before)
		}
		if c := count(t, s, "select count(*) from issuance where ref = $1", r); c != 0 {
			t.Fatalf("%s: %d records", name, c)
		}
		if c := count(t, s, "select count(*) from secret where ref = $1 and name like '%.next'", r); c != 0 {
			t.Fatalf("%s: %d pending secrets", name, c)
		}
		if p, _ := s.PendingRekeys(ctx); len(p) != 0 && name != "running re-key" && name != "settling re-key" {
			t.Fatalf("%s: queued %+v", name, p)
		}
	}
}

// A reset of a project that is not known, or of another node's ref spelled
// the same, is refused as not a member; a member of another project who is
// an owner there is not an owner here.
func TestChosenParity_OwnerOfAnotherProject(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	a := chosenProject(t, s, 1)
	b := newActive(t, s, 2)
	must(t, s.AddMember(ctx, Member{Ref: b, Issuer: chosenIss, Subject: "other", Role: "owner"}))
	_, err := submitChosen(s, a, "other")
	wantErr(t, err, ErrNotFound)
	_, err = submitChosen(s, ref(99), "own")
	wantErr(t, err, ErrNotFound)
	// The same subject at another issuer is another principal.
	_, err = s.SubmitChosenRekey(ctx, a, "postgres", "pg.postgres.password", []byte("n"), []byte("c"), "https://other.test", "own")
	wantErr(t, err, ErrNotFound)
	if c := count(t, s, "select count(*) from issuance"); c != 0 {
		t.Fatalf("%d records", c)
	}
}
