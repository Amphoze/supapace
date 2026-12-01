package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/poolcfg"
)

// defaultShare is a project's share at the default max_connections.
var defaultShare = poolcfg.ProjectConns(poolcfg.Allowance(120))

// Two creates race for the last free share of the proxy's ceiling: exactly
// one is placed, every round.
func TestAdmit_ConnectionsTerm(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	for round := 0; round < 50; round++ {
		a, b := ref(2*round+1), ref(2*round+2)
		mustCreate(t, s, a)
		mustCreate(t, s, b)
		must(t, s.SetNodeAllocs(ctx, poolcfg.ProxyFixedConns+defaultShare*(round+1), 1<<40))
		errs := race(2, func(i int) error { _, err := s.Place(ctx, []string{a, b}[i]); return err })
		placed := 0
		for _, err := range errs {
			switch {
			case err == nil:
				placed++
			case !errors.Is(err, ErrNodeFull) || !strings.Contains(err.Error(), "connections through the proxy"):
				t.Fatalf("round %d: %v", round, err)
			}
		}
		if placed != 1 {
			t.Fatalf("round %d: %d placed (%v)", round, placed, errs)
		}
		// The loser stays a create that was never placed; it no longer counts.
		for _, r := range []string{a, b} {
			if p, _ := s.GetProject(ctx, r); p.UID == nil {
				sqlExec(t, s, "update project set state = 'aborted' where ref = $1", r)
			}
		}
	}
	// The refusal carries the figures.
	mustCreate(t, s, ref(999))
	_, err := s.Place(ctx, ref(999))
	want := "50 projects hold 3600 of the node's 3728 connections through the proxy; a project needs 72"
	if !errors.Is(err, ErrNodeFull) || !strings.Contains(err.Error(), want) {
		t.Fatalf("Place: %v, want %q", err, want)
	}
}

func TestAdmit_DescriptorTerm(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	one := int64(defaultConfig.MemMB+postgrestMemMB) << 20 / 230
	must(t, s.SetNodeAllocs(ctx, 1<<20, 2*one))
	newActive(t, s, 1)
	newActive(t, s, 2)
	wantErr(t, s.CheckAdmission(ctx, defaultConfig.MemMB, defaultShare), ErrNodeFull)
	mustCreate(t, s, ref(3))
	_, err := s.Place(ctx, ref(3))
	if !errors.Is(err, ErrNodeFull) || !strings.Contains(err.Error(), "2 projects hold") || !strings.Contains(err.Error(), "descriptors") {
		t.Fatalf("Place over the descriptor term: %v", err)
	}
	// Control: one descriptor more and it fits.
	must(t, s.SetNodeAllocs(ctx, 1<<20, 3*one+1))
	mustPlace(t, s, ref(3))
	must(t, s.SetNodeAllocs(ctx, 1<<20, 4*one+1))
	must(t, s.CheckAdmission(ctx, defaultConfig.MemMB, defaultShare))
	// A ceiling that is not above zero is refused.
	wantErr(t, s.SetNodeAllocs(ctx, 0, 1), ErrConflict)
	wantErr(t, s.SetNodeAllocs(ctx, 1, 0), ErrConflict)
}

func TestCheckConns_LargerShareRefusedAtTheCeiling(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	a := newActive(t, s, 1)
	b := newActive(t, s, 2)
	ceiling := poolcfg.ProxyFixedConns + 2*defaultShare + 10
	must(t, s.SetNodeAllocs(ctx, ceiling, 1<<40))
	must(t, s.CheckConns(ctx, b, defaultShare+10))
	err := s.CheckConns(ctx, b, defaultShare+11)
	want := "1 projects hold 72 of the node's 282 connections through the proxy; a project needs 83"
	if !errors.Is(err, ErrNodeFull) || !strings.Contains(err.Error(), want) {
		t.Fatalf("CheckConns over the ceiling: %v, want %q", err, want)
	}
	// The larger share recorded counts against the other project.
	must(t, s.SetConns(ctx, b, defaultShare+10))
	wantErr(t, s.CheckConns(ctx, a, defaultShare+1), ErrNodeFull)
	must(t, s.CheckConns(ctx, a, defaultShare))
	// A share below zero is refused, by both.
	wantErr(t, s.CheckConns(ctx, a, -1), ErrConflict)
	wantErr(t, s.SetConns(ctx, a, -1), ErrConflict)
	wantErr(t, s.SetConns(ctx, ref(9), 1), ErrNotFound)
}

func TestRelease_AbortedSliceHeldOnlyWhenSet(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	abort := func(n int) int {
		r := ref(n)
		mustCreate(t, s, r)
		i := mustPlace(t, s, r).SubnetIndex
		must(t, s.MarkAborted(ctx, r))
		return i
	}
	place := func(n int) int { mustCreate(t, s, ref(n)); return mustPlace(t, s, ref(n)).SubnetIndex }
	// Unset: the index is free at once.
	i := abort(1)
	if got := place(2); got != i {
		t.Fatalf("unset: placed at %d, the aborted index %d is not free", got, i)
	}
	if n := count(t, s, "select count(*) from slice_hold"); n != 0 {
		t.Fatalf("unset: %d holds", n)
	}
	// Set: Place passes over it until the hold has passed.
	s.SetAbortSliceHold(time.Hour)
	t.Cleanup(func() { s.SetAbortSliceHold(0) })
	i = abort(3)
	if got := place(4); got == i {
		t.Fatalf("set: placed on the held index %d", i)
	}
	sqlExec(t, s, "update slice_hold set free_after = now() - interval '1 second'")
	if got := place(5); got != i {
		t.Fatalf("set: after the hold placed at %d, want %d", got, i)
	}
	// A purge's hold is the slice hold's, which is unset here.
	p := newActive(t, s, 6)
	holdPurge(t, s, p)
	if n := count(t, s, "select count(*) from slice_hold"); n != 0 {
		t.Fatalf("a purge held %d with the slice hold unset", n)
	}
}

// The advisory check counts the new project at the share it is given, so it
// refuses what Place would refuse.
func TestCheckAdmission_CountsTheNewProjectsShare(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	newActive(t, s, 1)
	must(t, s.SetNodeAllocs(ctx, poolcfg.ProxyFixedConns+2*defaultShare-1, 1<<40))
	err := s.CheckAdmission(ctx, defaultConfig.MemMB, defaultShare)
	if !errors.Is(err, ErrNodeFull) || !strings.Contains(err.Error(), "a project needs 72") {
		t.Fatalf("CheckAdmission: %v", err)
	}
	mustCreate(t, s, ref(2))
	_, err = s.Place(ctx, ref(2))
	wantErr(t, err, ErrNodeFull)
	sqlExec(t, s, "update project set state = 'aborted' where ref = $1", ref(2))
	// Control: one connection less fits.
	must(t, s.CheckAdmission(ctx, defaultConfig.MemMB, defaultShare-1))
	wantErr(t, s.CheckAdmission(ctx, defaultConfig.MemMB, -1), ErrConflict)
	// The share of a configuration is the one Place counts.
	c := defaultConfig
	c.GUC = map[string]string{"max_connections": "300"}
	if n, err := ProjectShare(c); err != nil || n != 252 {
		t.Fatalf("ProjectShare = %d, %v", n, err)
	}
}

// The outbound option is admitted against the egress subnet: a /27 holds 28
// outbound projects (its 30 host addresses less the gateway's and the
// probe's). What counts is the store's intent, one address a project.
func TestCheckEgress_RefusesWhenTheSubnetIsFull(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	const slash27, slash26 = 30 - 2, 62 - 2
	outbound := func(r string, on bool) {
		sqlExec(t, s, "update project set config = jsonb_set(config, '{outbound}', to_jsonb($2::boolean)) where ref = $1", r, on)
	}
	restart := func(r, state string, prev, next bool) {
		sqlExec(t, s, `insert into operation (ref, kind, state, params, epoch, generation)
			values ($1, 'restart', $2, jsonb_build_object('base_generation', 1, 'prev', jsonb_build_object('outbound', $3::boolean),
				'next', jsonb_build_object('outbound', $4::boolean)), 1, 2)`, r, state, prev, next)
	}
	for i := 1; i <= 28; i++ {
		outbound(newActive(t, s, i), true)
	}
	next := newActive(t, s, 29)
	err := s.CheckEgress(ctx, next, slash27)
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "the node's egress subnet has no free address") || !strings.Contains(err.Error(), "28 outbound projects") {
		t.Fatalf("the 29th: %v", err)
	}
	// Control: a /26.
	must(t, s.CheckEgress(ctx, next, slash26))
	// A project that has the option is not counted against itself.
	must(t, s.CheckEgress(ctx, ref(1), slash27))

	// An open restart that turns the option on counts as one; a failed one
	// that left the configuration off counts nowhere.
	outbound(ref(1), false)
	must(t, s.CheckEgress(ctx, next, slash27))
	restart(ref(1), "pending", false, true)
	wantErr(t, s.CheckEgress(ctx, next, slash27), ErrConflict)
	sqlExec(t, s, "update operation set state = 'failed' where ref = $1 and kind = 'restart'", ref(1))
	must(t, s.CheckEgress(ctx, next, slash27))
	for _, open := range []string{"running", "waiting_job", "aborting"} {
		sqlExec(t, s, "update operation set state = $2 where ref = $1 and kind = 'restart'", ref(1), open)
		wantErr(t, s.CheckEgress(ctx, next, slash27), ErrConflict)
	}
	sqlExec(t, s, "update operation set state = 'done' where ref = $1 and kind = 'restart'", ref(1))
	// A restart that leaves the option off is not counted.
	restart(ref(1), "pending", true, false)
	must(t, s.CheckEgress(ctx, next, slash27))

	// A project that has the option and an open restart that keeps it on is
	// one address, not two: 27 + 1 = 28 fits 28, and 29 would not.
	restart(ref(2), "pending", true, true)
	must(t, s.CheckEgress(ctx, next, slash27+1))
	wantErr(t, s.CheckEgress(ctx, next, slash27-1), ErrConflict)
	outbound(ref(1), true) // 28 again

	// deleting still counts; deleted, purged and aborted do not.
	sqlExec(t, s, "update project set state = 'deleting' where ref = $1", ref(3))
	wantErr(t, s.CheckEgress(ctx, next, slash27), ErrConflict)
	for _, gone := range []string{"deleted", "purged", "aborted"} {
		sqlExec(t, s, "update project set state = $2 where ref = $1", ref(3), gone)
		must(t, s.CheckEgress(ctx, next, slash27))
	}
	// An unknown ref is an error.
	wantErr(t, s.CheckEgress(ctx, ref(99), slash27), ErrNotFound)
	// No room: refused, whatever the count.
	wantErr(t, s.CheckEgress(ctx, ref(1), 0), ErrConflict)
}

// Two projects ask for the node's last room at once: one share is recorded
// and the other refused with nothing written, every round. A share that does
// not grow is recorded whatever the ceiling.
func TestReserveConns_TwoAtTheLastRoomAdmitOne(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	refs := []string{newActive(t, s, 1), newActive(t, s, 2)}
	ceiling := poolcfg.ProxyFixedConns + 2*defaultShare + 80
	sum := func() (n int) {
		t.Helper()
		must(t, s.pool.QueryRow(ctx, "select sum(conns) from project").Scan(&n))
		return n
	}
	for round := 0; round < 25; round++ {
		must(t, s.SetNodeAllocs(ctx, ceiling, 1<<40))
		errs := race(2, func(i int) error { return s.ReserveConns(ctx, refs[i], defaultShare+80) })
		grown := 0
		for _, err := range errs {
			switch {
			case err == nil:
				grown++
			case !errors.Is(err, ErrNodeFull) || !strings.Contains(err.Error(), "connections through the proxy; a project needs 152"):
				t.Fatalf("round %d: %v", round, err)
			}
		}
		if grown != 1 || sum() != 2*defaultShare+80 {
			t.Fatalf("round %d: %d shares grew to a sum of %d (%v)", round, grown, sum(), errs)
		}
		// The share already held is recorded again, and a smaller one too,
		// under a ceiling lowered below what the projects hold.
		must(t, s.SetNodeAllocs(ctx, 1, 1<<40))
		for _, r := range refs {
			wantErr(t, s.ReserveConns(ctx, r, defaultShare+81), ErrNodeFull)
		}
		for i, err := range errs {
			if err == nil {
				must(t, s.ReserveConns(ctx, refs[i], defaultShare+80))
			}
			must(t, s.ReserveConns(ctx, refs[i], defaultShare))
		}
		if sum() != 2*defaultShare {
			t.Fatalf("round %d: sum %d after both went back", round, sum())
		}
	}
	wantErr(t, s.ReserveConns(ctx, refs[0], -1), ErrConflict)
	wantErr(t, s.ReserveConns(ctx, ref(9), 1), ErrNotFound)
}
