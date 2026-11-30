package agent

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/pgsock"
)

func TestArchiveFailing_ReadsTheArchiverViewOnly_ASessionFailureIsNotFailing(t *testing.T) {
	a, f, s, pg, _ := l2Setup(t)
	clToPhaseB(t, a, f, s)
	st := clReadState(t, a, s)

	// The statement: one select of the two times of the archiver view, named
	// with its schema, and nothing else.
	sql := strings.Join(strings.Fields(archiveFailingSQL), " ")
	if !regexp.MustCompile(`^select [a-z_ ()>]+ from pg_catalog\.pg_stat_archiver$`).MatchString(sql) {
		t.Fatalf("the statement reads more than the archiver view: %q", sql)
	}
	for _, w := range regexp.MustCompile(`[a-z_]+`).FindAllString(strings.TrimSuffix(sql, " from pg_catalog.pg_stat_archiver"), -1) {
		if !slices.Contains([]string{"select", "last_failed_time", "last_archived_time", "is", "not", "null", "and", "or"}, w) {
			t.Fatalf("the statement names %q", w)
		}
	}

	var failing bool
	var readErr, dialErr error
	var left time.Duration // of the session's context at the dial
	dial := pgDial
	t.Cleanup(swap(&pgDial, func(ctx context.Context, tg pgsock.Target) (*pgx.Conn, error) {
		if dl, ok := ctx.Deadline(); ok {
			left = time.Until(dl)
		} else {
			left = -1
		}
		if dialErr != nil {
			f.record("dial refused")
			return nil, dialErr
		}
		return dial(ctx, tg)
	}))
	t.Cleanup(swap(&readArchiveFailing, func(ctx context.Context, _ *pgx.Conn) (bool, error) {
		f.record("archiver read")
		return failing, readErr
	}))
	read := func() (bool, error) {
		t.Helper()
		f.resetLog()
		pg.targets = nil
		return a.ArchiveFailing(context.Background(), s) // the caller gives no deadline
	}

	// Failing and not failing: one platform session to the recorded
	// postmaster, bounded at 5 s, and one read in it.
	for _, want := range []bool{true, false} {
		failing = want
		got, err := read()
		if err != nil || got != want {
			t.Fatalf("failing %v: got %v, %v", want, got, err)
		}
		wantCalls := []string{fmt.Sprintf("dial supabase_admin pid=%d start=%d trust=false", st.PMPid, st.PMStart), "archiver read"}
		if calls := f.calls(); !slices.Equal(calls, wantCalls) {
			t.Fatalf("calls %q, want %q", calls, wantCalls)
		}
		if tg := pg.targets[0]; tg.AllowTrust || !tg.Superuser || tg.Password != s.Secrets.SupabaseAdminPassword {
			t.Fatalf("target %+v", tg)
		}
		if left <= 0 || left > archiveFailingMax || archiveFailingMax != 5*time.Second {
			t.Fatalf("the session's context had %v left at the dial, want within 5s", left)
		}
	}

	// A session that fails is not "failing": the login, then the read — also
	// when the read's answer says failing beside its error.
	failing = true
	dialErr = errors.New("login refused")
	if got, err := read(); got || err == nil || slices.Contains(f.calls(), "archiver read") {
		t.Fatalf("a refused login: failing %v, %v, calls %q", got, err, f.calls())
	}
	dialErr, readErr = nil, pgsock.ErrBudget
	if got, err := read(); got || !pgsock.IsBudget(err) {
		t.Fatalf("a read out of time: failing %v, %v", got, err)
	}
	readErr = nil

	// No cluster started normally: an error and no session.
	clState(t, a, s, State{Epoch: s.Epoch, Generation: s.Generation, Phase: PhaseR, PMPid: st.PMPid, PMStart: st.PMStart})
	if got, err := read(); got || err == nil || len(f.calls()) != 0 {
		t.Fatalf("a recovery start: failing %v, %v, calls %q", got, err, f.calls())
	}
	clState(t, a, s, st)
	if got, err := read(); !got || err != nil { // control: the same state file read again
		t.Fatalf("control: %v, %v", got, err)
	}
}

func TestAgentTimeline_ReadsTheTimelineAndNothingElse(t *testing.T) {
	a, f, s, pg, _ := l2Setup(t)
	clToPhaseB(t, a, f, s)
	st := clReadState(t, a, s)
	rc := rcFake(t, f) // records a re-key, a recovery question and a reset, were one made
	rc.timeline = 7

	var dialErr error
	var left time.Duration // of the session's context at the dial
	dial := pgDial
	t.Cleanup(swap(&pgDial, func(ctx context.Context, tg pgsock.Target) (*pgx.Conn, error) {
		if dl, ok := ctx.Deadline(); ok {
			left = time.Until(dl)
		} else {
			left = -1
		}
		if dialErr != nil {
			f.record("dial refused")
			return nil, dialErr
		}
		return dial(ctx, tg)
	}))
	read := func() (int, error) {
		t.Helper()
		f.resetLog()
		pg.targets = nil
		return a.Timeline(context.Background(), s) // the caller gives no deadline
	}

	// One platform session to the recorded postmaster, bounded at 5 s, and
	// the timeline read in it: no re-key, no reset, no other statement.
	got, err := read()
	if err != nil || got != 7 {
		t.Fatalf("timeline %d, %v; want 7", got, err)
	}
	wantCalls := []string{fmt.Sprintf("dial supabase_admin pid=%d start=%d trust=false", st.PMPid, st.PMStart), "read timeline"}
	if calls := f.calls(); !slices.Equal(calls, wantCalls) {
		t.Fatalf("calls %q, want %q", calls, wantCalls)
	}
	if tg := pg.targets[0]; tg.AllowTrust || !tg.Superuser || tg.Password != s.Secrets.SupabaseAdminPassword {
		t.Fatalf("target %+v", tg)
	}
	if left <= 0 || left > archiveFailingMax {
		t.Fatalf("the session's context had %v left at the dial, want within 5s", left)
	}
	if rc.rekeyCalls != 0 || rc.inCalls != 0 {
		t.Fatalf("%d re-keys, %d recovery questions; want none", rc.rekeyCalls, rc.inCalls)
	}

	// A session or a read that fails gives no timeline.
	dialErr = errors.New("login refused")
	if got, err := read(); got != 0 || err == nil || slices.Contains(f.calls(), "read timeline") {
		t.Fatalf("a refused login: timeline %d, %v, calls %q", got, err, f.calls())
	}
	dialErr, rc.timelineErr = nil, pgsock.ErrBudget
	if got, err := read(); got != 0 || !pgsock.IsBudget(err) {
		t.Fatalf("a read out of time: timeline %d, %v", got, err)
	}
	rc.timelineErr = nil

	// A recovery start is not read: an error and no session.
	clState(t, a, s, State{Epoch: s.Epoch, Generation: s.Generation, Phase: PhaseR, PMPid: st.PMPid, PMStart: st.PMStart})
	if got, err := read(); got != 0 || err == nil || len(f.calls()) != 0 {
		t.Fatalf("a recovery start: timeline %d, %v, calls %q", got, err, f.calls())
	}
	clState(t, a, s, st)
	if got, err := read(); got != 7 || err != nil { // control: the same state file read again
		t.Fatalf("control: %d, %v", got, err)
	}
}

// A cluster whose state file is of another epoch, or of a later generation
// than the spec's, is not this spec's cluster: neither read opens a session.
func TestClusterRead_AStateOfAnotherEpochOrALaterGenerationIsNotAsked(t *testing.T) {
	a, f, s, _, _ := l2Setup(t)
	clToPhaseB(t, a, f, s)
	st := clReadState(t, a, s)
	t.Cleanup(swap(&readArchiveFailing, func(context.Context, *pgx.Conn) (bool, error) {
		f.record("archiver read")
		return true, nil
	}))
	for _, c := range []struct {
		name string
		st   State
		want error
	}{
		{"another epoch", State{Epoch: s.Epoch + 1, Generation: s.Generation, Phase: PhaseB, PMPid: st.PMPid, PMStart: st.PMStart}, ErrEpochDivergence},
		{"a later generation", State{Epoch: s.Epoch, Generation: s.Generation + 1, Phase: PhaseB, PMPid: st.PMPid, PMStart: st.PMStart}, ErrStaleGeneration},
	} {
		clState(t, a, s, c.st)
		f.resetLog()
		if failing, err := a.ArchiveFailing(context.Background(), s); failing || !errors.Is(err, c.want) || len(f.calls()) != 0 {
			t.Errorf("%s: ArchiveFailing = %v, %v, calls %q; want %v and no session", c.name, failing, err, f.calls(), c.want)
		}
		f.resetLog()
		if tl, err := a.Timeline(context.Background(), s); tl != 0 || !errors.Is(err, c.want) || len(f.calls()) != 0 {
			t.Errorf("%s: Timeline = %d, %v, calls %q; want %v and no session", c.name, tl, err, f.calls(), c.want)
		}
	}
	clState(t, a, s, st)
	f.resetLog()
	if failing, err := a.ArchiveFailing(context.Background(), s); !failing || err != nil { // control
		t.Fatalf("control: the cluster's own state: %v, %v", failing, err)
	}
}
