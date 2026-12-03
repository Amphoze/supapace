package backup

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/bkjob"
	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/store"
)

func tp(t time.Time) *time.Time { return &t }

var day24 = Cadence{Day: 24 * time.Hour}

// The slot is the newest start of the subject's hour and minute at or before
// now; the hour set wins over the ref's; the stagger stays inside its bound.
func TestSchedule_SlotAndStagger(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 30, 0, 0, time.UTC)
	for _, h := range []int{0, 10, 11, 23} {
		s := day24.slotOf("bk000000000000000001", &h, now)
		if s.Hour() != h || s.After(now) || now.Sub(s) >= 24*time.Hour {
			t.Errorf("hour %d: slot %v", h, s)
		}
	}
	a, b := day24.slotOf("bk000000000000000001", nil, now), day24.slotOf("bk000000000000000001", nil, now.Add(time.Hour))
	if a.After(now) || now.Sub(a) >= 24*time.Hour || b.Before(a) {
		t.Errorf("slots %v, %v", a, b)
	}
	spread := map[time.Duration]bool{}
	for _, n := range []string{"cp", "bk000000000000000001", "bk000000000000000002", "bk000000000000000003"} {
		d := day24.stagger(n)
		if d < 0 || d >= bklimit.ScheduleStagger {
			t.Errorf("%s: stagger %v", n, d)
		}
		spread[d] = true
	}
	if len(spread) < 2 {
		t.Error("every subject has the same stagger")
	}
}

// What a subject is due for, by its records alone.
func TestSchedule_DueKind(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 30, 0, 0, time.UTC)
	slot := now.Add(-time.Hour)
	day := 24 * time.Hour
	none := func(string) (store.Job, bool) { return store.Job{}, false }
	base := func() store.SubjectSchedule {
		return store.SubjectSchedule{Sets: 3, FullsKept: 2, NewestFullStop: tp(slot.Add(-3 * day)),
			NewestSetFinished: tp(slot.Add(-day)), NewestSetStopSegment: "000000010000000000000010",
			NewestPushed: "000000010000000000000012", LastCheckOK: tp(now.Add(-time.Hour)), LastVerifyAt: tp(now.Add(-day))}
	}
	for name, c := range map[string]struct {
		subject string
		edit    func(*store.SubjectSchedule)
		last    func(string) (store.Job, bool)
		kind    string
		typ     string
	}{
		"a differential at the slot":           {"p", func(*store.SubjectSchedule) {}, none, "backup", "diff"},
		"a full once the full is a week old":   {"p", func(x *store.SubjectSchedule) { x.NewestFullStop = tp(slot.Add(-7 * day)) }, none, "backup", "full"},
		"a full within half a day of the week": {"p", func(x *store.SubjectSchedule) { x.NewestFullStop = tp(slot.Add(-7*day + 11*time.Hour)) }, none, "backup", "full"},
		"no full kept":                         {"p", func(x *store.SubjectSchedule) { x.FullsKept, x.NewestFullStop = 0, nil }, none, "backup", "full"},
		"a full owed":                          {"p", func(x *store.SubjectSchedule) { x.FullDue = true; x.NewestSetFinished = tp(now) }, none, "backup", "full"},
		"the slot's set taken":                 {"p", func(x *store.SubjectSchedule) { x.NewestSetFinished = tp(slot.Add(time.Minute)) }, none, "", ""},
		"nothing written since the set":        {"p", func(x *store.SubjectSchedule) { x.NewestPushed = x.NewestSetStopSegment }, none, "", ""},
		"one segment past the set: the server's checkpoint": {"p", func(x *store.SubjectSchedule) { x.NewestPushed = "000000010000000000000011" },
			none, "", ""},
		"across a log boundary": {"p", func(x *store.SubjectSchedule) {
			x.NewestSetStopSegment, x.NewestPushed = "0000000100000000000000FF", "000000010000000100000001"
		}, none, "backup", "diff"},
		"a later timeline, lower number": {"p", func(x *store.SubjectSchedule) { x.NewestPushed = "00000002000000000000000F" },
			none, "", ""},
		"the control plane: fulls only": {"cp", func(*store.SubjectSchedule) {}, none, "", ""},
		"the control plane's weekly full": {"cp", func(x *store.SubjectSchedule) { x.NewestFullStop = tp(slot.Add(-7 * day)) },
			none, "backup", "full"},
		"three tries today": {"p", func(x *store.SubjectSchedule) { x.FullsToday = bklimit.FullAttemptsPerDay }, none, "", ""},
		"one already queued": {"p", func(*store.SubjectSchedule) {}, func(k string) (store.Job, bool) {
			return store.Job{State: "queued"}, k == "verify"
		}, "", ""},
		"an expire beyond the kept count": {"p", func(x *store.SubjectSchedule) {
			x.FullsKept, x.NewestSetFinished = 3, tp(now)
		}, none, "expire", ""},
		"an expire before a due backup": {"p", func(x *store.SubjectSchedule) { x.FullsKept, x.FullDue = 3, true }, none, "expire", ""},
		"an expire refused minutes ago waits": {"p", func(x *store.SubjectSchedule) { x.FullsKept, x.NewestSetFinished = 3, tp(now) },
			func(k string) (store.Job, bool) {
				return store.Job{State: "failed", CreatedAt: now.Add(-time.Minute)}, k == "expire"
			}, "", ""},
		"a check a day after the last": {"p", func(x *store.SubjectSchedule) {
			x.NewestSetFinished, x.LastCheckOK = tp(now), tp(now.Add(-day))
		}, none, "check", ""},
		"a failed check asked again after an hour": {"p", func(x *store.SubjectSchedule) {
			x.NewestSetFinished, x.LastCheckOK = tp(now), tp(now.Add(-2*day))
		}, func(k string) (store.Job, bool) {
			return store.Job{State: "failed", CreatedAt: now.Add(-30 * time.Minute)}, k == "check"
		}, "", ""},
		"a verify a week after the last": {"p", func(x *store.SubjectSchedule) {
			x.NewestSetFinished, x.LastVerifyAt = tp(now), tp(now.Add(-7*day))
		}, none, "verify", ""},
		"at the repository's full mark: an expire, kept count or not": {"p", func(x *store.SubjectSchedule) {
			x.RepoUsedKB, x.RepoHardKB = 95, 100
		}, none, "expire", ""},
		"at the full mark an hour after an expire: an expire again": {"p", func(x *store.SubjectSchedule) {
			x.RepoUsedKB, x.RepoHardKB = 99, 100
		}, func(k string) (store.Job, bool) {
			return store.Job{State: "done", CreatedAt: now.Add(-time.Hour)}, k == "expire"
		}, "expire", ""},
		"at the full mark after an expire: no backup": {"p", func(x *store.SubjectSchedule) {
			x.RepoUsedKB, x.RepoHardKB = 95, 100
		}, func(k string) (store.Job, bool) {
			return store.Job{State: "done", CreatedAt: now.Add(-30 * time.Minute)}, k == "expire"
		}, "", ""},
		"below the full mark: the backup": {"p", func(x *store.SubjectSchedule) {
			x.RepoUsedKB, x.RepoHardKB = 94, 100
		}, none, "backup", "diff"},
		"nothing written since the set: no check": {"p", func(x *store.SubjectSchedule) {
			x.NewestSetFinished, x.LastCheckOK, x.NewestPushed = tp(now), tp(now.Add(-2*day)), x.NewestSetStopSegment
		}, none, "", ""},
		"an unchanged repository: no verify": {"p", func(x *store.SubjectSchedule) {
			x.NewestSetFinished, x.LastVerifyAt, x.NewestPushed = tp(now.Add(-8*day)), tp(now.Add(-7*day)), x.NewestSetStopSegment
		}, none, "", ""},
		"a set since the last verify: a verify": {"p", func(x *store.SubjectSchedule) {
			x.NewestSetFinished, x.LastVerifyAt, x.NewestPushed = tp(now.Add(-6*day)), tp(now.Add(-7*day)), x.NewestSetStopSegment
		}, none, "verify", ""},
		"an interrupted expire before a backup due": {"p", func(x *store.SubjectSchedule) { x.FullsKept = 1 }, func(k string) (store.Job, bool) {
			return store.Job{State: "failed", Code: "interrupted", CreatedAt: now.Add(-time.Minute)}, k == "expire"
		}, "expire", ""},
		"a failed expire waits its retry": {"p", func(x *store.SubjectSchedule) { x.FullsKept = 3 }, func(k string) (store.Job, bool) {
			return store.Job{State: "failed", Code: "unreplicated", CreatedAt: now.Add(-time.Minute)}, k == "expire"
		}, "backup", "diff"},
		"no set: nothing to check": {"p", func(x *store.SubjectSchedule) {
			x.Sets, x.LastCheckOK, x.LastVerifyAt, x.FullsToday = 0, nil, nil, bklimit.FullAttemptsPerDay
		}, none, "", ""},
	} {
		x := base()
		c.edit(&x)
		subj := c.subject
		if subj == "p" {
			subj = "bk000000000000000001"
		}
		if kind, typ := day24.dueKind(subj, x, slot, now, 2, c.last); kind != c.kind || typ != c.typ {
			t.Errorf("%s: %q %q, want %q %q", name, kind, typ, c.kind, c.typ)
		}
	}
	// Under the clock hold no expire or backup is due; a check or verify is.
	held := day24
	held.Held = true
	for name, edit := range map[string]func(*store.SubjectSchedule){
		"a backup and a check due": func(x *store.SubjectSchedule) { x.LastCheckOK = tp(now.Add(-day)) },
		"an expire and a check due": func(x *store.SubjectSchedule) {
			x.FullsKept, x.NewestSetFinished, x.LastCheckOK = 3, tp(now), tp(now.Add(-day))
		},
	} {
		x := base()
		edit(&x)
		if kind, _ := held.dueKind("bk000000000000000001", x, slot, now, 2, none); kind != "check" {
			t.Errorf("held, %s: %q, want check", name, kind)
		}
		if kind, _ := day24.dueKind("bk000000000000000001", x, slot, now, 2, none); kind == "check" || kind == "" {
			t.Errorf("not held, %s: %q", name, kind)
		}
	}
	held.Held = true
	if kind, _ := held.dueKind("bk000000000000000001", base(), slot, now, 2, func(k string) (store.Job, bool) {
		return store.Job{State: "failed", Code: "interrupted", CreatedAt: now.Add(-time.Minute)}, k == "expire"
	}); kind == "expire" {
		t.Error("held: an interrupted expire submitted")
	}
	// Control: nothing at all is due once everything is fresh.
	x := base()
	x.NewestSetFinished = tp(now)
	if kind, _ := day24.dueKind("bk000000000000000001", x, slot, now, 2, none); kind != "" {
		t.Errorf("control: %q", kind)
	}
}

// keepFulls is the node's count: retention_full wins; else the window's
// weeks, rounded up, plus one.
func TestSchedule_KeepFulls(t *testing.T) {
	c := testConfig()
	for _, x := range []struct {
		ret  string
		full int
		want int
	}{{"168h", 0, 2}, {"169h", 0, 3}, {"24h", 0, 2}, {"336h", 0, 3}, {"168h", 5, 5}, {"bad", 0, 2}} {
		c.Retention, c.RetentionFull = x.ret, x.full
		if got := nodecfg.KeepFulls(c, bklimit.FullEvery); got != x.want {
			t.Errorf("%s/%d: %d, want %d", x.ret, x.full, got, x.want)
		}
	}
}

// pass runs one schedule pass over the subjects the scheduler serves.
func (e *env) pass() {
	e.t.Helper()
	subs, errs := e.r.served(context.Background())
	for _, err := range errs {
		must(e.t, err)
	}
	must(e.t, e.r.schedulePass(context.Background(), subs))
}

func (e *env) params(subject, kind string) string {
	e.t.Helper()
	var p []byte
	must(e.t, e.db.QueryRow(context.Background(), "select params from backup_job where subject = $1 and kind = $2 order by id desc limit 1",
		subject, kind).Scan(&p))
	return string(p)
}

// A project with no set gets a full backup, once while it is queued; a
// restarting project, one with an open operation and one never adopted get
// nothing; a slot missed before the daemon started waits the stagger.
func TestSchedule_PassSubmitsOnceAndOnlyForActiveProjects(t *testing.T) {
	e := newEnv(t)
	active := e.project("active")
	restarting := e.project("restarting")
	e.op(restarting, "restart", "running")
	busy := e.project("active")
	e.op(busy, "settings", "running")
	e.pass()
	e.pass()
	if n := e.jobs(active, "backup"); n != 1 || e.params(active, "backup") != `{"type": "full"}` {
		t.Fatalf("%d backups of the active project (%s), want one full", n, e.params(active, "backup"))
	}
	for _, ref := range []string{restarting, busy} {
		if n := e.count("select count(*) from backup_job where subject = $1 and kind <> 'push'", ref); n != 0 {
			t.Errorf("%s: %d scheduled jobs", ref, n)
		}
	}
	// A new daemon start: a subject waits its stagger before it is served.
	late := e.project("active")
	e.r.started = e.clock.Now()
	e.pass()
	if n := e.jobs(late, "backup"); n != 0 {
		t.Fatalf("%d backups before the stagger", n)
	}
	e.clock.Add(bklimit.ScheduleStagger)
	e.pass()
	if n := e.jobs(late, "backup"); n != 1 {
		t.Fatalf("%d backups after the stagger, want one", n)
	}
}

// A differential is launched with its type; an expire with the count kept.
func TestSchedule_JobInputs(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	_, err := e.st.SubmitJob(context.Background(), store.NewJob{Subject: ref, Lane: "backup", Kind: "backup", Params: []byte(`{"type":"diff"}`), DeadlineS: 600})
	must(t, err)
	j, _, err := e.st.LastJob(context.Background(), ref, "backup")
	must(t, err)
	s, err := e.r.subjectOf(context.Background(), ref)
	must(t, err)
	sp, err := e.r.jobSpec(context.Background(), j, s)
	must(t, err)
	in, err := jobio.ParseInput(sp.Input)
	must(t, err)
	if in.Type != "diff" {
		t.Fatalf("type %q", in.Type)
	}
	j.Params = nil
	sp, err = e.r.jobSpec(context.Background(), j, s)
	must(t, err)
	if in, _ = jobio.ParseInput(sp.Input); in.Type != "full" {
		t.Fatalf("no params: type %q", in.Type)
	}
	j.Kind = "expire"
	e.r.SetOffsite(offsite.Declaration{}, offsite.StateUndeclared, nil)
	sp, err = e.r.jobSpec(context.Background(), j, s)
	must(t, err)
	if in, _ = jobio.ParseInput(sp.Input); in.Keep != 2 {
		t.Fatalf("expire keeps %d", in.Keep)
	}
}

// What the scheduled kinds record: a check its time; a verify its time and,
// damaged, a page; an expire the sets left; a full set the full owed.
func TestSchedule_Records(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.project("active")
	run := func(kind string, res agent.JobResult) jobRow {
		e.ag.setScript(kind, func(context.Context, agent.JobSpec) (agent.JobResult, error) { return res, nil })
		id := e.submit(ref, kind)
		if !e.turn("backup") {
			t.Fatalf("%s not picked", kind)
		}
		return e.job(id)
	}
	p := okPush()
	if j := run("check", agent.JobResult{Result: line(jobio.CheckJobResult{OK: true, Push: &p})}); j.State != "done" {
		t.Fatalf("check %+v", j)
	}
	if e.count("select count(*) from backup_state where subject = $1 and last_check_ok is not null", ref) != 1 {
		t.Fatal("no check time")
	}
	fail, _ := json.Marshal(jobio.Failure{Code: bkjob.CodeDamaged, Message: "x"})
	if j := run("verify", agent.JobResult{ExitCode: 1, Result: append(fail, '\n')}); j.Code != bkjob.CodeDamaged {
		t.Fatalf("verify %+v", j)
	}
	as, err := e.st.OpenAlerts(ctx, ref)
	must(t, err)
	if len(as) != 1 || as[0].Code != "repository-damaged" || as[0].Severity != "page" {
		t.Fatalf("no page for a damaged repository: %+v", as)
	}
	if j := run("verify", agent.JobResult{Result: line(jobio.VerifyResult{OK: true})}); j.State != "done" {
		t.Fatalf("verify %+v", j)
	}
	e.backupSetOf(ref, "20261118-104332F", 1, "000000010000000000000004", nil)
	e.backupSetOf(ref, "20261125-104332F", 1, "000000010000000000000008", nil)
	e.r.SetOffsite(offsite.Declaration{}, offsite.StateUndeclared, nil)
	if j := run("expire", agent.JobResult{Result: line(jobio.ExpireResult{OK: true, Remaining: []string{"20261125-104332F"}})}); j.State != "done" {
		t.Fatalf("expire %+v", j)
	}
	if n := e.count("select count(*) from backup_set where subject = $1 and expired_local_at is not null", ref); n != 1 {
		t.Fatalf("%d sets marked expired", n)
	}
	must(t, e.st.SetFullDue(ctx, ref, true))
	e.ag.setScript("backup", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
		return agent.JobResult{Result: line(okBackup())}, nil
	})
	id := e.submit(ref, "backup")
	e.turn("backup")
	if j := e.job(id); j.State != "done" {
		t.Fatalf("backup %+v", j)
	}
	if n := e.count("select count(*) from backup_state where subject = $1 and full_due", ref); n != 0 {
		t.Fatal("the full owed is still owed after a full set")
	}
	// An expire whose result names a set out of shape is refused.
	if j := run("expire", agent.JobResult{Result: line(jobio.ExpireResult{OK: true, Remaining: []string{"../x"}})}); j.Code != "crashed" {
		t.Fatalf("expire of a bad label: %+v", j)
	}
}

// The plan `project backups` shows agrees with what the pass submits.
func TestSchedule_PlanOf(t *testing.T) {
	h := 4
	now := time.Date(2026, 12, 2, 10, 30, 0, 0, time.UTC)
	slot := day24.slotOf("bk000000000000000001", &h, now)
	day := 24 * time.Hour
	x := store.SubjectSchedule{Sets: 2, FullsKept: 1, NewestFullStop: tp(slot.Add(-2 * day)), NewestSetFinished: tp(slot.Add(time.Minute)),
		NewestSetStopSegment: "000000010000000000000010", NewestPushed: "000000010000000000000012",
		LastCheckOK: tp(now.Add(-time.Hour)), LastVerifyAt: tp(now.Add(-day))}
	p := day24.PlanOf("bk000000000000000001", x, &h, now, 2)
	if p.Hour != 4 || !p.NextBackup.Equal(slot.Add(day)) || p.BackupType != "diff" || !p.NextFull.Equal(slot.Add(5*day)) ||
		!p.NextCheck.Equal(now.Add(23*time.Hour)) || !p.NextVerify.Equal(now.Add(6*day)) {
		t.Fatalf("plan %+v (slot %v)", p, slot)
	}
	// Due now: the time is now, and the type the pass would submit.
	x.NewestSetFinished = tp(slot.Add(-time.Minute))
	if p := day24.PlanOf("bk000000000000000001", x, &h, now, 2); !p.NextBackup.Equal(now) || p.BackupType != "diff" {
		t.Fatalf("due: %+v", p)
	}
	// The control plane's next backup is its next full.
	if p := day24.PlanOf("cp", x, &h, now, 2); p.BackupType != "full" || !p.NextBackup.Equal(p.NextFull) || !p.NextFull.After(now) {
		t.Fatalf("cp: %+v", p)
	}
	// No full kept: a full now.
	x.FullsKept, x.NewestFullStop = 0, nil
	if p := day24.PlanOf("bk000000000000000001", x, &h, now, 2); !p.NextBackup.Equal(now) || p.BackupType != "full" || !p.NextFull.Equal(now) {
		t.Fatalf("no full: %+v", p)
	}
}

// Overdue: a backup a day and two hours late once something was written (a
// week for the control plane); a check or verify a day past its interval.
func TestSchedule_Overdue(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 30, 0, 0, time.UTC)
	x := store.SubjectSchedule{Sets: 1, NewestSetFinished: tp(now.Add(-27 * time.Hour)), NewestSetStopSegment: "000000010000000000000010",
		NewestPushed: "000000010000000000000012", LastCheckOK: tp(now.Add(-49 * time.Hour)), LastVerifyAt: tp(now.Add(-193 * time.Hour))}
	if got := fmt.Sprint(day24.Overdue("bk000000000000000001", x, now)); got != "[backup check verify]" {
		t.Fatalf("%s", got)
	}
	if got := day24.Overdue("cp", x, now); slices.Contains(got, "backup") {
		t.Fatalf("cp after a day: %v", got)
	}
	// Nothing written since the newest set, which is older than the last
	// verify: no check and no verify is late, however old they are.
	x.NewestPushed, x.NewestSetFinished = x.NewestSetStopSegment, tp(now.Add(-200*time.Hour))
	if got := day24.Overdue("bk000000000000000001", x, now); len(got) != 0 {
		t.Fatalf("an idle project: %v", got)
	}
	x.NewestSetFinished = tp(now.Add(-190 * time.Hour)) // a set after the last verify: the verify is late
	if got := fmt.Sprint(day24.Overdue("bk000000000000000001", x, now)); got != "[verify]" {
		t.Fatalf("a set after the verify: %s", got)
	}
	x.NewestSetFinished = tp(now.Add(-27 * time.Hour))
	x.LastCheckOK, x.LastVerifyAt = tp(now.Add(-47*time.Hour)), tp(now.Add(-191*time.Hour))
	if got := day24.Overdue("bk000000000000000001", x, now); len(got) != 0 {
		t.Fatalf("control: %v", got)
	}
}

// The deadman pages an overdue subject and clears the page once it is not.
func TestSchedule_DeadmanPagesAndClears(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.project("active")
	e.backupSetOf(ref, "20261118-104332F", 1, "000000010000000000000004", nil)
	_, err := e.db.Exec(ctx, "update backup_job set finished_at = $2 where subject = $1 and kind = 'backup'", ref, e.clock.Now().Add(-30*time.Hour))
	must(t, err)
	_, err = e.db.Exec(ctx, "update backup_state set newest_segment = '000000010000000000000009' where subject = $1", ref)
	must(t, err)
	subs, _ := e.r.served(ctx)
	must(t, e.r.deadman(ctx, subs))
	as, err := e.st.OpenAlerts(ctx, ref)
	must(t, err)
	if len(as) != 1 || as[0].Code != "backup-deadman" || as[0].Severity != "page" {
		t.Fatalf("alerts %+v", as)
	}
	_, err = e.db.Exec(ctx, "update backup_job set finished_at = $2 where subject = $1 and kind = 'backup'", ref, e.clock.Now())
	must(t, err)
	must(t, e.r.deadman(ctx, subs))
	if as, _ = e.st.OpenAlerts(ctx, ref); len(as) != 0 {
		t.Fatalf("still open: %+v", as)
	}
}

// A development node's day scales every interval and the slot: a week of a
// ten-minute day is seventy minutes, and a slot repeats every ten.
func TestSchedule_DevelopmentCadence(t *testing.T) {
	c := Cadence{Day: 10 * time.Minute}
	if c.Of(24*time.Hour) != 10*time.Minute || c.Of(bklimit.FullEvery) != 70*time.Minute || day24.Of(time.Hour) != time.Hour {
		t.Fatalf("Of: %v %v", c.Of(24*time.Hour), c.Of(bklimit.FullEvery))
	}
	now := time.Date(2026, 12, 2, 10, 33, 0, 0, time.UTC)
	s := c.slotOf("bk000000000000000001", nil, now)
	if s.After(now) || now.Sub(s) >= c.Day || !c.slotOf("bk000000000000000001", nil, now.Add(c.Day)).Equal(s.Add(c.Day)) {
		t.Fatalf("slot %v at %v", s, now)
	}
	if d := c.stagger("bk000000000000000001"); d < 0 || d >= c.Of(bklimit.ScheduleStagger) {
		t.Fatalf("stagger %v", d)
	}
	// Taken only on a development node.
	cfg := testConfig()
	cfg.DevScheduleDay = "10m"
	p := nodecfg.Paths{Root: t.TempDir()}
	if CadenceOf(cfg, p) != day24 {
		t.Fatal("a node that is not a development node took the short day")
	}
	must(t, os.MkdirAll(filepath.Dir(p.NodeJSON()), 0o755))
	must(t, os.WriteFile(filepath.Join(filepath.Dir(p.NodeJSON()), "dev-mode"), nil, 0o644))
	if CadenceOf(cfg, p) != c {
		t.Fatal("a development node did not take its short day")
	}
}

// The fulls kept never shorten the retention window: every full that stopped
// inside it and the newest before it, at least KeepFulls; retention_full,
// when set, is the count.
func TestSchedule_KeepForTheWindow(t *testing.T) {
	const day = 24 * time.Hour
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	cfg := testConfig()
	cfg.Retention = "168h"
	x := store.SubjectSchedule{}
	for _, ago := range []time.Duration{10 * day, 6 * day, 2 * day, day, time.Hour} { // a weekly full and three a restore forced
		x.FullStops = append(x.FullStops, now.Add(-ago))
	}
	if k := day24.KeepFor(cfg, x, now); k != 5 {
		t.Fatalf("keep %d, want 5: four inside the week and the one before it", k)
	}
	x.FullStops = x.FullStops[:2] // 10 and 6 days old
	if k := day24.KeepFor(cfg, x, now); k != 2 {
		t.Fatalf("keep %d, want KeepFulls' 2", k)
	}
	// A one-minute day: the retention scales with the week, so the base
	// count is the same 2, not 168 h ÷ 7 min.
	if k := (Cadence{Day: time.Minute}).KeepFor(cfg, store.SubjectSchedule{}, now); k != 2 {
		t.Fatalf("keep %d on a one-minute day, want 2", k)
	}
	cfg.RetentionFull = 1
	x.FullStops = append(x.FullStops, now.Add(-time.Hour), now)
	if k := day24.KeepFor(cfg, x, now); k != 1 {
		t.Fatalf("keep %d, want retention_full's 1", k)
	}
}

// The quota alerts: warn from 80 %; full from 95 % only on a quota report
// taken after the last expire ended; full-failing once the day's tries are
// used up and the last backup failed.
func TestSchedule_AlertsOf(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	before, after := now.Add(-time.Hour), now.Add(-time.Minute)
	failed, done := &store.Job{State: "failed"}, &store.Job{State: "done"}
	for name, c := range map[string]struct {
		used, fulls          int64
		quotaAt, expireEnded *time.Time
		last                 *store.Job
		warn, full, failing  bool
	}{
		"79 %":                               {used: 79},
		"80 %: warn":                         {used: 80, warn: true},
		"95 %, no expire ended yet":          {used: 95, quotaAt: &after, warn: true},
		"95 %, reported before the expire":   {used: 95, quotaAt: &before, expireEnded: &after, warn: true},
		"95 %, reported after the expire":    {used: 95, quotaAt: &after, expireEnded: &before, warn: true, full: true},
		"no report":                          {used: 0},
		"three failed backups today":         {fulls: 3, last: failed, failing: true},
		"three backups today, the last done": {fulls: 3, last: done},
		"two failed backups today: one more": {fulls: 2, last: failed},
	} {
		x := store.SubjectSchedule{RepoUsedKB: c.used, RepoHardKB: 100, QuotaAt: c.quotaAt, FullsToday: int(c.fulls)}
		if c.used == 0 {
			x.RepoHardKB = 0
		}
		w, f, fl := day24.alertsOf(x, c.expireEnded, c.last)
		if w != c.warn || f != c.full || fl != c.failing {
			t.Errorf("%s: warn %v full %v failing %v", name, w, f, fl)
		}
	}
}

// The deadman pass raises and clears the quota alerts from the store's
// records: the page, with its notice, after an expire that left the
// repository full; nothing once the report is below the marks.
func TestSchedule_RepoQuotaFullPagesAfterAnExpire(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.project("active")
	e.backupSetOf(ref, "20261118-104332F", 1, "000000010000000000000004", nil)
	id := e.submit(ref, "expire")
	at := e.clock.Now()
	_, err := e.db.Exec(ctx, "update backup_job set state = 'done', started_at = $2, finished_at = $2 where id = $1", id, at.Add(-time.Minute))
	must(t, err)
	report := func(usedKB int64) {
		t.Helper()
		_, err := e.db.Exec(ctx, "update backup_state set repo_used_kb = $2, repo_hard_kb = 1048576, quota_at = $3 where subject = $1",
			ref, usedKB, at)
		must(t, err)
	}
	codes := func() []string {
		t.Helper()
		as, err := e.st.OpenAlerts(ctx, ref)
		must(t, err)
		var cs []string
		for _, a := range as {
			cs = append(cs, a.Code+" "+a.Severity)
		}
		slices.Sort(cs)
		return cs
	}
	subs, _ := e.r.served(ctx)
	report(1048576 * 96 / 100)
	must(t, e.r.deadman(ctx, subs))
	if got := codes(); !slices.Equal(got, []string{"repo-quota-full page", "repo-quota-warn warn"}) {
		t.Fatalf("at 96 %%: %v", got)
	}
	ns, err := e.st.ListNotices(ctx, ref)
	must(t, err)
	if len(ns) != 1 || ns[0].Code != "repo-quota-full" || !strings.Contains(ns[0].Detail, "raise disk_quota_mb") ||
		!strings.Contains(ns[0].Detail, "repo_quota_factor") || !strings.Contains(ns[0].Detail, "lower retention") {
		t.Fatalf("notices %+v", ns)
	}
	report(1048576 * 85 / 100)
	must(t, e.r.deadman(ctx, subs))
	if got := codes(); !slices.Equal(got, []string{"repo-quota-warn warn"}) {
		t.Fatalf("at 85 %%: %v", got)
	}
	report(1048576 / 2)
	must(t, e.r.deadman(ctx, subs))
	if got := codes(); len(got) != 0 {
		t.Fatalf("at 50 %%: %v", got)
	}
}

// A forced full that an open operation cancels at its pick stays owed: the
// pass takes it once the operation has ended. Without the full owed nothing
// would ask for it again that day.
func TestSchedule_ForcedFullCancelledByAnOperationStaysOwed(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	quarantining(e)
	ref := e.project("active")
	e.backupSetOf(ref, "20261118-104332F", 1, "000000010000000000000004", nil) // a full is kept, nothing written since
	op := e.op(ref, "settings", "running")
	e.submit(ref, "push")
	e.turn("push") // the quarantine: a forced full is queued
	e.turn("backup")
	if n := e.count("select count(*) from backup_job where subject = $1 and kind = 'backup' and code = 'cancelled'", ref); n != 1 {
		t.Fatalf("%d forced fulls cancelled by the open operation, want 1 (control)", n)
	}
	e.clock.Set(time.Now().Add(2 * bklimit.ScheduleRetry))
	e.pass()
	if n := e.jobs(ref, "backup"); n != 2 {
		t.Fatalf("%d backup jobs while the operation is open, want the set's and the cancelled one", n)
	}
	_, err := e.db.Exec(ctx, "update operation set state = 'done' where id = $1", op)
	must(t, err)
	e.pass()
	if n := e.jobs(ref, "backup"); n != 3 || e.params(ref, "backup") != `{"type": "full"}` {
		t.Fatalf("%d backup jobs after the operation ended, want the full owed queued (%s)", n, e.params(ref, "backup"))
	}
}

// A verify that ended without a verdict is asked again a day later, not the
// hour a backup or a check waits: each one reads the whole repository.
func TestSchedule_VerifyWithoutAVerdictWaitsADay(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 30, 0, 0, time.UTC)
	x := store.SubjectSchedule{Sets: 1, FullsKept: 1, NewestFullStop: tp(now), NewestSetFinished: tp(now),
		LastCheckOK: tp(now), LastVerifyAt: tp(now.Add(-8 * 24 * time.Hour))}
	failed := func(age time.Duration) func(string) (store.Job, bool) {
		return func(k string) (store.Job, bool) {
			return store.Job{State: "failed", CreatedAt: now.Add(-age)}, k == "verify"
		}
	}
	if kind, _ := day24.dueKind("bk000000000000000001", x, now.Add(-time.Hour), now, 2, failed(2*time.Hour)); kind != "" {
		t.Errorf("two hours after a verify without a verdict: %q", kind)
	}
	if kind, _ := day24.dueKind("bk000000000000000001", x, now.Add(-time.Hour), now, 2, failed(25*time.Hour)); kind != "verify" {
		t.Errorf("a day after it: %q, want verify (control)", kind)
	}
}

// The scheduler's tick runs the schedule pass and the deadman: a project
// with no set gets its full queued, an overdue one its page.
func TestSchedule_TickRunsThePassAndTheDeadman(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	fresh, late := e.project("active"), e.project("active")
	e.backupSetOf(late, "20261118-104332F", 1, "000000010000000000000004", nil)
	_, err := e.db.Exec(ctx, "update backup_job set finished_at = $2 where subject = $1 and kind = 'backup'", late, e.clock.Now().Add(-30*time.Hour))
	must(t, err)
	_, err = e.db.Exec(ctx, "update backup_state set newest_segment = '000000010000000000000009' where subject = $1", late)
	must(t, err)
	e.r.lastHourly = e.clock.Now()
	must(t, e.r.tickOnce(ctx))
	if n := e.jobs(fresh, "backup"); n != 1 {
		t.Errorf("%d backups of a project with no set after a tick, want 1", n)
	}
	as, err := e.st.OpenAlerts(ctx, late)
	must(t, err)
	if len(as) != 1 || as[0].Code != "backup-deadman" {
		t.Errorf("alerts of the overdue project after a tick: %+v", as)
	}
}

// An expire is launched with the count that keeps the retention window —
// every full that stopped inside it and the newest before it — not the
// node's bare count.
func TestSchedule_ExpireKeepsTheWindowAtLaunch(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.project("active")
	const day = 24 * time.Hour
	for i, ago := range []time.Duration{10 * day, 3 * day, 2 * day, day} { // a weekly full and three more inside the week
		label := fmt.Sprintf("202611%02d-000000F", 10+i)
		e.backupSetOf(ref, label, 1, fmt.Sprintf("0000000100000000000000%02X", 4+i), nil)
		_, err := e.db.Exec(ctx, "update backup_set set stop_at = $3 where subject = $1 and label = $2", ref, label, e.clock.Now().Add(-ago))
		must(t, err)
	}
	e.r.cfg.Retention = "168h"
	e.r.SetOffsite(offsite.Declaration{}, offsite.StateUndeclared, nil)
	e.submit(ref, "expire")
	j, _, err := e.st.LastJob(ctx, ref, "expire")
	must(t, err)
	s, err := e.r.subjectOf(ctx, ref)
	must(t, err)
	sp, err := e.r.jobSpec(ctx, j, s)
	must(t, err)
	if in, _ := jobio.ParseInput(sp.Input); in.Keep != 4 {
		t.Fatalf("expire keeps %d, want 4: three fulls inside the week and the one before it", in.Keep)
	}
}

// The pass takes the project's slot from its backup.hour: a set finished
// between the ref's own slot and the hour's is due by the later of the two
// only.
func TestSchedule_PassUsesTheProjectsHour(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.project("active")
	now := e.clock.Now()
	own := day24.slotOf(ref, nil, now)
	hour := (own.Hour() + 12) % 24
	set := day24.slotOf(ref, &hour, now)
	if set.Equal(own) {
		t.Fatal("control: the hour set gives the ref's own slot")
	}
	_, err := e.db.Exec(ctx, "update project set settings = jsonb_build_object('backup', jsonb_build_object('hour', $2::int)) where ref = $1", ref, hour)
	must(t, err)
	mid := own.Add(set.Sub(own) / 2)
	x := store.SubjectSchedule{Subject: ref, Sets: 1, FullsKept: 1, NewestFullStop: tp(now), NewestSetFinished: tp(mid),
		NewestSetStopSegment: "000000010000000000000004", NewestPushed: "000000010000000000000009",
		LastCheckOK: tp(now), LastVerifyAt: tp(now)}
	want := ""
	if set.After(own) { // the hour's slot is the later one: the set is older than it
		want = "backup"
	}
	if kind, _, err := e.r.subjectDue(ctx, day24, ref, x, now, 2); err != nil || kind != want {
		t.Fatalf("due %q, %v; want %q by the slot of hour %d (%v; the ref's own %v, the set finished %v)", kind, err, want, hour, set, own, mid)
	}
}

// The control plane's backup is never launched as a differential, whatever
// its job's parameters say.
func TestSchedule_ControlPlaneBackupIsLaunchedFull(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.project("active")
	_, err := e.st.SubmitJob(ctx, store.NewJob{Subject: ref, Lane: "backup", Kind: "backup", Params: []byte(`{"type":"diff"}`), DeadlineS: 600})
	must(t, err)
	j, _, err := e.st.LastJob(ctx, ref, "backup")
	must(t, err)
	s, err := e.r.subjectOf(ctx, ref)
	must(t, err)
	s.name = nodecfg.ControlPlaneSubject
	sp, err := e.r.jobSpec(ctx, j, s)
	must(t, err)
	if in, _ := jobio.ParseInput(sp.Input); in.Type != "full" {
		t.Fatalf("the control plane's backup is launched as %q", in.Type)
	}
}

// A cancelled backup (an operation opened, a restore stopped it) is no
// attempt: not counted in the day's tries, asked again at once, and no
// full-failing page however many there were.
func TestSchedule_CancelledBackupsAreNoAttempts(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.project("active")
	for range 4 {
		id := e.submit(ref, "backup")
		_, err := e.db.Exec(ctx, "update backup_job set state = 'failed', code = 'cancelled', finished_at = now() where id = $1", id)
		must(t, err)
	}
	failed := e.submit(ref, "backup")
	_, err := e.db.Exec(ctx, "update backup_job set state = 'failed', code = 'pgbackrest', finished_at = now() where id = $1", failed)
	must(t, err)
	rows, err := e.st.Schedule(ctx)
	must(t, err)
	i := slices.IndexFunc(rows, func(x store.SubjectSchedule) bool { return x.Subject == ref })
	if i < 0 || rows[i].FullsToday != 1 {
		t.Fatalf("fulls today %+v, want 1 (the failed one)", rows[i])
	}
	last := store.Job{State: "failed", Code: "cancelled"}
	x := rows[i]
	x.FullsToday = day24.tries()
	if _, _, failing := day24.alertsOf(x, nil, &last); failing {
		t.Fatal("full-failing after a cancelled backup")
	}
}

// A wall clock that steps more than ClockLate against the monotonic clock
// holds the node: the page clock-jump, no expire and no scheduled backup —
// none submitted, a queued one cancelled at its pick — while a check still
// runs; it stands until the operator's lift. Controls: a step of ClockLate
// or less holds nothing; a daemon down for two days is no jump.
func TestSchedule_ClockStepHoldsUntilLifted(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	step := time.Duration(0)
	old := clockStep
	clockStep = func(time.Time, time.Time) time.Duration { return step }
	t.Cleanup(func() { clockStep = old })
	ref := e.project("active")
	must(t, e.st.SetFullDue(ctx, ref, true))
	held := func() bool {
		h, err := e.st.ClockHold(ctx)
		must(t, err)
		return h
	}
	now := e.clock.Now()
	must(t, e.r.clockCheck(ctx, now))
	must(t, e.r.clockCheck(ctx, now.Add(48*time.Hour))) // down for two days: the wall and monotonic clocks agree
	step = bklimit.ClockLate
	must(t, e.r.clockCheck(ctx, now.Add(48*time.Hour+time.Minute)))
	if held() {
		t.Fatal("held without a jump (control)")
	}
	step = bklimit.ClockLate + time.Second
	must(t, e.r.clockCheck(ctx, now.Add(49*time.Hour)))
	as, err := e.st.OpenAlerts(ctx, "node")
	must(t, err)
	if !held() || len(as) != 1 || as[0].Code != "clock-jump" || as[0].Severity != "page" {
		t.Fatalf("held %v, alerts %+v", held(), as)
	}
	step = 0
	e.pass()
	if n := e.jobs(ref, "backup"); n != 0 {
		t.Fatalf("%d backups while held", n)
	}
	id := e.submit(ref, "backup")
	e.turn("backup")
	if j := e.job(id); j.Code != "cancelled" {
		t.Fatalf("a queued backup while held: %+v", j)
	}
	if lifted, err := e.st.LiftClockHold(ctx, e.clock.Now()); err != nil || !lifted {
		t.Fatalf("lift %v %v", lifted, err)
	}
	e.pass()
	if n := e.jobs(ref, "backup"); n != 2 {
		t.Fatalf("%d backups after the lift, want the cancelled one and the full owed", n)
	}
}

// A pass earlier than the last recorded one is a jump too.
func TestSchedule_ClockBackHolds(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	now := e.clock.Now()
	must(t, e.r.clockCheck(ctx, now))
	e.r.lastClock = time.Time{} // a new process
	must(t, e.r.clockCheck(ctx, now.Add(-2*time.Minute)))
	if h, err := e.st.ClockHold(ctx); err != nil || !h {
		t.Fatalf("held %v, %v", h, err)
	}
	if as, err := e.st.OpenAlerts(ctx, "node"); err != nil || len(as) != 1 || as[0].Code != "clock-jump" {
		t.Fatalf("alerts %+v, %v: a step back pages as a step ahead does", as, err)
	}
}

// The operator sets the clock right and lifts within one pass: the step back
// to the right time, read by the next pass, is theirs and holds nothing.
// Control: a step in a later pass holds again.
func TestSchedule_ClockSetRightAndLiftedStaysLifted(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	step := time.Duration(0)
	old := clockStep
	clockStep = func(time.Time, time.Time) time.Duration { return step }
	t.Cleanup(func() { clockStep = old })
	held := func() bool {
		h, err := e.st.ClockHold(ctx)
		must(t, err)
		return h
	}
	now := e.clock.Now()
	must(t, e.r.clockCheck(ctx, now))
	step = 2 * time.Hour // the clock jumps two hours ahead
	must(t, e.r.clockCheck(ctx, now.Add(2*time.Hour+time.Minute)))
	if !held() {
		t.Fatal("not held at the jump")
	}
	// Set right, then lifted, before the next pass.
	if lifted, err := e.st.LiftClockHold(ctx, now.Add(90*time.Second)); err != nil || !lifted {
		t.Fatalf("lift %v %v", lifted, err)
	}
	step = -2 * time.Hour
	must(t, e.r.clockCheck(ctx, now.Add(2*time.Minute)))
	if held() {
		t.Fatal("held again by the operator's own correction")
	}
	step = 0
	must(t, e.r.clockCheck(ctx, now.Add(3*time.Minute)))
	step = -2 * time.Hour
	must(t, e.r.clockCheck(ctx, now.Add(4*time.Minute)))
	if !held() {
		t.Fatal("a later step did not hold (control)")
	}
}
