package backup

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/store"
)

// D11's rule: the disk at 70 %, the spool at least 10 % of the quota, the
// pushes failing (the newest failed, or none launched for 900 s; never with
// no finished push), no drop of it in six hours.
func TestSpoolDrop_DropDue(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	tp := func(t time.Time) *time.Time { return &t }
	const hard = 1000 << 10 // KiB: a quota of 1000 MiB
	base := func() store.SubjectSchedule {
		return store.SubjectSchedule{LastPushOK: tp(now.Add(-time.Hour)), LastPushFailed: true, LastPushLaunched: tp(now),
			SpoolBytes: 100 << 20}
	}
	for name, c := range map[string]struct {
		edit     func(*store.SubjectSchedule)
		used     int64
		lastDrop *time.Time
		want     bool
	}{
		"all hold":                     {func(*store.SubjectSchedule) {}, 700 << 10, nil, true},
		"the disk at 69 %":             {func(*store.SubjectSchedule) {}, 690 << 10, nil, false},
		"the spool under its share":    {func(x *store.SubjectSchedule) { x.SpoolBytes = 100<<20 - 1 }, 700 << 10, nil, false},
		"the newest push done, recent": {func(x *store.SubjectSchedule) { x.LastPushFailed = false }, 700 << 10, nil, false},
		"the newest push done, 900 s ago": {func(x *store.SubjectSchedule) {
			x.LastPushFailed, x.LastPushLaunched = false, tp(now.Add(-900*time.Second))
		}, 700 << 10, nil, true},
		"no finished push":             {func(x *store.SubjectSchedule) { x.LastPushOK, x.LastPushFailed, x.LastPushLaunched = nil, false, nil }, 700 << 10, nil, false},
		"a drop five hours ago":        {func(*store.SubjectSchedule) {}, 700 << 10, tp(now.Add(-5 * time.Hour)), false},
		"a drop six hours ago":         {func(*store.SubjectSchedule) {}, 700 << 10, tp(now.Add(-6 * time.Hour)), true},
		"a spool figure past 2^63/100": {func(x *store.SubjectSchedule) { x.SpoolBytes = math.MaxInt64 }, 700 << 10, nil, true},
	} {
		x := base()
		c.edit(&x)
		if got := dropDue(x, c.used, hard, c.lastDrop, now); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The pass submits a project's spool drop when the rule holds on a quota
// report read then, once: a second pass inside six hours drops nothing.
// Controls: at 60 % nothing; with its pushes succeeding nothing.
func TestSpoolDrop_PassSubmitsOnce(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.project("active")
	pushes := func(state string) {
		t.Helper()
		id := e.submit(ref, "push")
		_, err := e.db.Exec(ctx, "update backup_job set state = $2, started_at = now(), finished_at = now() where id = $1", id, state)
		must(t, err)
	}
	_, err := e.db.Exec(ctx, "update backup_state set last_push_ok = now() - interval '1 hour', spool_bytes = $2 where subject = $1",
		ref, int64(1)<<30) // 1 GiB of the 8 GiB quota
	must(t, err)
	drops := func() int {
		return e.count("select count(*) from backup_job where subject = $1 and kind = 'drop-spool'", ref)
	}
	at := func(pct int64) {
		e.ag.quota = agent.QuotaUse{DiskUsedKB: (8192<<10*pct + 99) / 100, DiskHardKB: 8192 << 10}
	}

	pushes("done")
	at(70)
	e.pass()
	if n := drops(); n != 0 {
		t.Fatalf("pushes succeeding: %d drops", n)
	}
	pushes("failed")
	at(60)
	e.pass()
	if n := drops(); n != 0 {
		t.Fatalf("at 60 %%: %d drops", n)
	}
	at(70)
	e.pass()
	e.pass()
	if n := drops(); n != 1 {
		t.Fatalf("at 70 %%, two passes: %d drops", n)
	}
}

// A drop result out of shape is no drop: no gap, no page, no full owed.
func TestSpoolDrop_AResultOutOfShapeRecordsNothing(t *testing.T) {
	const a, b = "000000010000000000000004", "000000010000000000000006"
	for name, x := range map[string]jobio.DropResult{
		"negative":         {OK: true, Removed: -1},
		"not a segment":    {OK: true, Removed: 1, First: "../00000001000000000000000", Last: b},
		"history":          {OK: true, Removed: 1, First: "00000002.history", Last: b},
		"removed, unnamed": {OK: true, Removed: 2},
		"named, none":      {OK: true, First: a, Last: b},
		"backwards":        {OK: true, Removed: 3, First: b, Last: a},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			ctx := context.Background()
			ref := e.project("active")
			e.pushed(ref, "failed", "repository_quota", 0)
			e.ag.setScript("drop-spool", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
				return agent.JobResult{Result: line(x)}, nil
			})
			id := e.submit(ref, "drop-spool")
			if !e.turn(laneOf("drop-spool")) {
				t.Fatal("not picked")
			}
			if got := e.job(id); got.State == "done" {
				t.Fatalf("job %+v", got)
			}
			gaps, _, err := e.st.ListGaps(ctx, ref)
			must(t, err)
			as, err := e.st.OpenAlerts(ctx, ref)
			must(t, err)
			var due bool
			must(t, e.db.QueryRow(ctx, "select full_due from backup_state where subject = $1", ref).Scan(&due))
			if len(gaps) != 0 || len(as) != 0 || due {
				t.Fatalf("gaps %+v, alerts %+v, full due %v", gaps, as, due)
			}
		})
	}
}

// A drop that removed segments records a gap of cause spool-drop, its notice,
// the page spool-dropped and a full owed; the next full set clears the page.
func TestSpoolDrop_RecordedAsAGap(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.project("active")
	e.pushed(ref, "failed", "repository_quota", 0)
	e.ag.setScript("drop-spool", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
		return agent.JobResult{Result: line(jobio.DropResult{OK: true, Removed: 3,
			First: "000000010000000000000004", Last: "000000010000000000000006"})}, nil
	})
	id := e.submit(ref, "drop-spool")
	if !e.turn(laneOf("drop-spool")) {
		t.Fatal("not picked")
	}
	if got := e.job(id); got.State != "done" {
		t.Fatalf("job %+v", got)
	}
	gaps, _, err := e.st.ListGaps(ctx, ref)
	must(t, err)
	if len(gaps) != 1 || gaps[0].Cause != "spool-drop" || gaps[0].First != "000000010000000000000004" || gaps[0].Last != "000000010000000000000006" {
		t.Fatalf("gaps %+v", gaps)
	}
	var due, dropped bool
	must(t, e.db.QueryRow(ctx, "select full_due, spool_dropped_at is not null from backup_state where subject = $1", ref).Scan(&due, &dropped))
	if !due || !dropped {
		t.Fatalf("state: full due %v, dropped at set %v", due, dropped)
	}
	ns, err := e.st.ListNotices(ctx, ref)
	must(t, err)
	as, err := e.st.OpenAlerts(ctx, ref)
	must(t, err)
	if len(ns) != 1 || ns[0].Code != "spool-dropped" || len(as) != 1 || as[0].Code != "spool-dropped" || as[0].Severity != "page" {
		t.Fatalf("notices %+v, alerts %+v", ns, as)
	}
	e.ag.setScript("backup", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
		return agent.JobResult{Result: line(okBackup())}, nil
	})
	id = e.submit(ref, "backup")
	if !e.turn("backup") {
		t.Fatal("not picked")
	}
	if j := e.job(id); j.State != "done" {
		t.Fatalf("backup %+v", j)
	}
	if as, _ = e.st.OpenAlerts(ctx, ref); len(as) != 0 {
		t.Fatalf("still open after the full: %+v", as)
	}
}

// The cascade the drop exists for: the repository at its quota, every push
// failing (repository_quota), the spool growing behind them — the figures
// come only from the failed pushes' own listings — and the drop fires.
// Control: figures that fail their checks are recorded as nothing, and
// nothing is dropped on them.
func TestSpoolDrop_FiresBehindFailingPushes(t *testing.T) {
	for _, c := range []struct {
		name  string
		spool string
		drops int
	}{
		{"valid figures", `{"entries":64,"bytes":1073741824,"oldest":"2026-11-20T11:00:00Z"}`, 1},
		{"oversized bytes", `{"entries":1,"bytes":1073741825,"oldest":"2026-11-20T11:00:00Z"}`, 0},
		{"malformed", `{"entries":"64","bytes":1073741824,"oldest":"2026-11-20T11:00:00Z"}`, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			ctx := context.Background()
			ref := e.project("active")
			_, err := e.db.Exec(ctx, "update backup_state set last_push_ok = now() - interval '1 hour', spool_bytes = 4096 where subject = $1", ref)
			must(t, err)
			line := []byte(`{"ok":false,"code":"repository_quota","message":"the repository quota is full","spool":` + c.spool + "}\n")
			e.ag.setScript("push", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
				return agent.JobResult{ExitCode: 1, Result: line}, nil
			})
			id := e.submit(ref, "push")
			if !e.turn(laneOf("push")) {
				t.Fatal("not picked")
			}
			if j := e.job(id); j.State != "failed" || j.Code != "repository_quota" {
				t.Fatalf("push %+v", j)
			}
			var bytes int64
			must(t, e.db.QueryRow(ctx, "select spool_bytes from backup_state where subject = $1", ref).Scan(&bytes))
			if want := map[bool]int64{true: 1 << 30, false: 4096}[c.drops == 1]; bytes != want {
				t.Fatalf("spool_bytes %d, want %d", bytes, want)
			}
			e.ag.quota = agent.QuotaUse{DiskUsedKB: (8192<<10*7 + 9) / 10, DiskHardKB: 8192 << 10}
			e.pass()
			if n := e.count("select count(*) from backup_job where subject = $1 and kind = 'drop-spool'", ref); n != c.drops {
				t.Fatalf("%d drops, want %d", n, c.drops)
			}
		})
	}
}

// pushed records a finished push job of ref: its state, its code, and how
// long ago it was launched and ended.
func (e *env) pushed(ref, state, code string, ago time.Duration) {
	e.t.Helper()
	id := e.submit(ref, "push")
	_, err := e.db.Exec(context.Background(), `update backup_job set state = $2, code = nullif($3, ''),
		started_at = now() - $4 * interval '1 second', finished_at = now() - $4 * interval '1 second' where id = $1`,
		id, state, code, int64(ago/time.Second))
	must(e.t, err)
}

// dropFixture is a project whose spool holds 1 GiB of its 8 GiB quota, on a
// disk at 70 %: a drop is due once its pushes fail.
func dropFixture(t *testing.T) (*env, string, func() int) {
	e := newEnv(t)
	ref := e.project("active")
	_, err := e.db.Exec(context.Background(), "update backup_state set last_push_ok = now() - interval '1 hour', spool_bytes = $2 where subject = $1",
		ref, int64(1)<<30)
	must(t, err)
	e.ag.quota = agent.QuotaUse{DiskUsedKB: (8192<<10*70 + 99) / 100, DiskHardKB: 8192 << 10}
	return e, ref, func() int {
		return e.count("select count(*) from backup_job where subject = $1 and kind = 'drop-spool'", ref)
	}
}

// A daemon that was down launched no push: the lag alone drops nothing until
// this process has had the lag's length to launch one. Control: once it has,
// the same lag drops.
func TestSpoolDrop_NotOnTheLagOfADaemonThatWasDown(t *testing.T) {
	e, ref, drops := dropFixture(t)
	e.pushed(ref, "done", "", 20*time.Minute)
	e.r.started = e.clock.Now()
	e.pass()
	if n := drops(); n != 0 {
		t.Fatalf("%d drops at the daemon's start", n)
	}
	e.r.started = e.clock.Now().Add(-bklimit.SpoolDropLag)
	e.pass()
	if n := drops(); n != 1 {
		t.Fatalf("%d drops with the lag run in this process, want 1 (control)", n)
	}
}

// A push the daemon stopped (interrupted at its restart, cancelled by an
// operation) did not fail: the newest push that ran to its own end decides.
// Control: one that failed itself drops.
func TestSpoolDrop_AStoppedPushIsNoFailure(t *testing.T) {
	e, ref, drops := dropFixture(t)
	e.pushed(ref, "done", "", 2*time.Second)
	e.pushed(ref, "failed", "interrupted", time.Second)
	e.pushed(ref, "failed", "cancelled", 0)
	e.pass()
	if n := drops(); n != 0 {
		t.Fatalf("%d drops behind stopped pushes", n)
	}
	e.pushed(ref, "failed", "repository_quota", 0)
	e.pass()
	if n := drops(); n != 1 {
		t.Fatalf("%d drops behind a failed push, want 1 (control)", n)
	}
}

// A drop waits its turn in its lane; one whose pushes pass again by then is
// ended cancelled and removes nothing, and it does not count as the drop of
// the six hours: pushes that fail again are answered by a new one, which runs.
func TestSpoolDrop_NotOnceThePushesPassAgain(t *testing.T) {
	e, ref, drops := dropFixture(t)
	ctx := context.Background()
	e.ag.setScript("drop-spool", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
		return agent.JobResult{Result: line(jobio.DropResult{OK: true, Removed: 1,
			First: "000000010000000000000004", Last: "000000010000000000000004"})}, nil
	})
	last := func() jobRow {
		var id int64
		must(t, e.db.QueryRow(ctx, "select id from backup_job where subject = $1 and kind = 'drop-spool' order by id desc limit 1", ref).Scan(&id))
		return e.job(id)
	}
	// turn runs the queued drop, and nothing else the pass queued.
	turn := func() {
		t.Helper()
		_, err := e.db.Exec(ctx, "delete from backup_job where state = 'queued' and kind <> 'drop-spool'")
		must(t, err)
		if !e.turn(laneOf("drop-spool")) {
			t.Fatal("not picked")
		}
	}
	e.pushed(ref, "failed", "repository_quota", time.Second)
	e.pass()
	if n := drops(); n != 1 {
		t.Fatalf("%d drops, want 1", n)
	}
	e.pushed(ref, "done", "", 0)
	turn()
	gaps, _, err := e.st.ListGaps(ctx, ref)
	must(t, err)
	if j := last(); j.Code != "cancelled" || len(gaps) != 0 {
		t.Fatalf("the drop behind a push that passed: %+v, gaps %+v", j, gaps)
	}
	e.pushed(ref, "failed", "repository_quota", 0)
	e.pass()
	turn()
	if j := last(); drops() != 2 || j.State != "done" {
		t.Fatalf("pushes failing again: %d drops, the last %+v", drops(), j)
	}
}

// The node takes at most SpoolDropPerHour drops an hour and one a pass,
// whichever projects are due.
func TestSpoolDrop_OneAPassAndTheNodesCap(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.ag.quota = agent.QuotaUse{DiskUsedKB: (8192<<10*70 + 99) / 100, DiskHardKB: 8192 << 10}
	for range bklimit.SpoolDropPerHour + 1 {
		ref := e.project("active")
		_, err := e.db.Exec(ctx, "update backup_state set last_push_ok = now() - interval '1 hour', spool_bytes = $2 where subject = $1",
			ref, int64(1)<<30)
		must(t, err)
		e.pushed(ref, "failed", "repository_quota", 0)
	}
	drops := func() int { return e.count("select count(*) from backup_job where kind = 'drop-spool'") }
	e.pass()
	if n := drops(); n != 1 {
		t.Fatalf("%d drops in one pass, want 1", n)
	}
	for range bklimit.SpoolDropPerHour + 2 {
		e.pass()
	}
	if n := drops(); n != bklimit.SpoolDropPerHour {
		t.Fatalf("%d drops in the hour, want %d", n, bklimit.SpoolDropPerHour)
	}
}

// A push that fails at the repository's quota records the host's quota
// report then read: the schedule sees the repository at its mark although no
// push has passed since it filled.
func TestSchedule_AFailedPushAtTheQuotaRecordsTheQuotaReport(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.project("active")
	e.ag.quota = agent.QuotaUse{DiskUsedKB: 100 << 10, DiskHardKB: 8192 << 10, RepoUsedKB: 16384 << 10, RepoHardKB: 16384 << 10}
	e.ag.setScript("push", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
		return agent.JobResult{ExitCode: 1, Result: []byte(`{"ok":false,"code":"repository_quota","message":"the repository quota is full"}` + "\n")}, nil
	})
	e.submit(ref, "push")
	if !e.turn(laneOf("push")) {
		t.Fatal("not picked")
	}
	rows, err := e.st.Schedule(ctx)
	must(t, err)
	for _, x := range rows {
		if x.Subject == ref && (x.RepoUsedKB != 16384<<10 || x.RepoHardKB != 16384<<10 || x.QuotaAt == nil) {
			t.Fatalf("the quota report after the failed push: %d of %d KiB at %v", x.RepoUsedKB, x.RepoHardKB, x.QuotaAt)
		}
	}
}
