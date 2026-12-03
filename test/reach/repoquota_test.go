//go:build reach

package reach

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ───────── tests 34 and 35 ─────────

// fillMB writes about mb MiB (whole runs of 32) at p's uid into name under
// the repository (repo true) or the data directory, the way fillScript does —
// direct, flushed every run — and stops there.
func fillMB(t *testing.T, p Project, repo bool, name string, mb int64) {
	t.Helper()
	if mb <= 0 {
		return
	}
	dir, mounts := "/var/lib/postgresql/data", []string(nil)
	if repo {
		dir, mounts = "/repo", []string{repoDir(p.Ref) + ":/repo"}
	}
	cmd := fmt.Sprintf(`n=0; while [ $n -lt %d ]; do dd if=/dev/zero of=%s/%s bs=1M count=32 oflag=direct,append conv=notrunc,fsync 2>&1 || exit $?; n=$((n+32)); done`,
		mb, dir, name)
	var r result
	if repo {
		r = asProjectUID(t, p.Ref, mounts, "sh", "-c", cmd)
		t.Cleanup(func() { asProjectUID(t, p.Ref, mounts, "rm", "-f", "/repo/"+name) })
	} else {
		r = asUID(t, p, cmd)
		t.Cleanup(func() { asUID(t, p, `rm -f "$1"`, dir+"/"+name) })
	}
	if r.code != 0 {
		t.Fatalf("a fill of %d MiB: exit %d: %s", mb, r.code, brief(r.stdout))
	}
}

// writeAndPush writes a row, switches WAL and waits for a complete push: a
// fresh quota report.
func writeAndPush(t *testing.T, p Project) backupsJSON {
	t.Helper()
	mustSQL(t, p, "postgres", "create table if not exists public.reach_q(n serial, at timestamptz default now()); insert into public.reach_q default values")
	switchWAL(t, p)
	return waitPush(t, p.Ref)
}

// TestReach34_RepoQuota: a project whose repository nears its quota
// (repo_quota_factor 1: the disk quota, 1 GiB) is warned at 80 %; at 95 % it
// takes an expire in place of its backup, and once that expire has not
// brought it below, the page repo-quota-full. Fails if the warn is not raised,
// if a backup is taken at 95 %, or if no expire comes first. Control: below
// 80 % neither alert is open.
func TestReach34_RepoQuota(t *testing.T) {
	needBackups(t)
	needStandin(t)
	withNodeFile(t, map[string]any{"dev_schedule_day": "1m", "repo_quota_factor": 1})
	S := fixtureScratch(t, "--disk-quota", "1g")
	ctx := context.Background()
	st := wnStore(t)
	b := writeAndPush(t, S)
	if b.Quota == nil || b.Quota.RepoQuotaMB != 1024 {
		t.Fatalf("repository quota %+v, want 1024 MiB (factor 1)", b.Quota)
	}
	if _, open := alertRow(t, S.Ref, "repo-quota-warn"); open {
		t.Fatal("repo-quota-warn open below 80 % (control)")
	}

	fillMB(t, S, true, "reach-fill", 1024*85/100-b.Quota.RepoUsedMB)
	b = writeAndPush(t, S)
	t.Logf("at the warn: %d of %d MiB", b.Quota.RepoUsedMB, b.Quota.RepoQuotaMB)
	waitAlert(t, S.Ref, "repo-quota-warn", 1)
	if _, open := alertRow(t, S.Ref, "repo-quota-full"); open {
		t.Fatal("repo-quota-full open at 85 %")
	}

	fillMB(t, S, true, "reach-fill2", 1024*96/100-b.Quota.RepoUsedMB)
	last, _, err := st.LastJob(ctx, S.Ref, "backup")
	if err != nil {
		t.Fatal(err)
	}
	b = writeAndPush(t, S)
	t.Logf("at the full mark: %d of %d MiB", b.Quota.RepoUsedMB, b.Quota.RepoQuotaMB)
	for deadline := time.Now().Add(10 * time.Minute); ; time.Sleep(5 * time.Second) {
		if j, ok, err := st.LastJob(ctx, S.Ref, "expire"); err == nil && ok && j.CreatedAt.After(last.CreatedAt) && j.State == "done" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no expire within 10 minutes of the 95 % mark")
		}
	}
	writeAndPush(t, S) // a quota report after the expire ended
	waitAlert(t, S.Ref, "repo-quota-full", 1)
	time.Sleep(3 * time.Minute) // three passes of the one-minute day, written to
	if j, _, err := st.LastJob(ctx, S.Ref, "backup"); err != nil || j.ID != last.ID {
		t.Fatalf("a backup at the 95 %% mark: job %d (%s), %v", j.ID, j.State, err)
	}
}

// TestReach35_SpoolDrop: the cascade the spool drop exists for — the
// repository full (every push fails repository_quota), the spool growing
// behind it past a tenth of the disk quota, the disk at 70 % — ends in a
// drop: the segments leave the spool, a gap of cause spool-drop is listed,
// the page spool-dropped is open and a full is owed. Fails if the failed
// pushes do not carry the spool's size (no drop), or the drop leaves no gap,
// or a restore to the stop of a set before the gap — the time the refusal
// prints — fails, whether or not anything was written between that set and
// the gap.
func TestReach35_SpoolDrop(t *testing.T) {
	needBackups(t)
	needStandin(t)
	withNodeFile(t, map[string]any{"dev_schedule_day": "1m", "repo_quota_factor": 1})
	S := fixtureScratch(t, "--disk-quota", "1g")
	b := writeAndPush(t, S)
	// A set after the row (a full owed: the schedule's next pass takes it),
	// then the clock hold, which keeps the schedule's sets off until the gap
	// is made: from that set to the gap nothing is written, so no commit
	// follows it in the kept WAL. The create's set has the row after it.
	ctx := context.Background()
	rowPushed := time.Now().UTC().Truncate(time.Second)
	if err := wnStore(t).SetFullDue(ctx, S.Ref, true); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Minute); ; time.Sleep(5 * time.Second) {
		if bs := backups(t, S.Ref); len(bs.Sets) > 0 && bs.Sets[0].Stop > rowPushed.Format(time.RFC3339) { // newest first
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no set within 5 minutes of the row")
		}
	}
	if err := wnStore(t).HoldClock(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli(t, "node", "lift-clock-hold") }) // a hold not lifted below; none: refused, harmless
	mounts := []string{repoDir(S.Ref) + ":/repo"}
	t.Cleanup(func() { asProjectUID(t, S.Ref, mounts, "rm", "-f", "/repo/reach-fill", "/repo/reach-fill2") })
	wantFilled(t, "S's repository", asProjectUID(t, S.Ref, mounts, "sh", "-c", fillScript("/repo", 0)))
	// Pushes fail from here; eight switched segments of 16 MiB pass a tenth of the quota.
	for range 8 {
		mustSQL(t, S, "postgres", "create table if not exists public.reach_q(n serial); insert into public.reach_q default values")
		switchWAL(t, S)
	}
	if b = backups(t, S.Ref); b.Quota != nil {
		fillMB(t, S, false, "reach-fill", 1024*72/100-b.Quota.DiskUsedMB)
	}
	waitAlert(t, S.Ref, "spool-dropped", 1)
	b = backups(t, S.Ref)
	var gap *gapJSON
	for i := range b.Gaps {
		if b.Gaps[i].Cause == "spool-drop" {
			gap = &b.Gaps[i]
		}
	}
	if gap == nil {
		t.Fatalf("no spool-drop gap: %+v", b.Gaps)
	}
	ents, err := os.ReadDir(spoolDir(S.Ref))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if name := e.Name(); len(name) == 24 && name >= gap.FirstSegment && name <= gap.LastSegment {
			t.Errorf("segment %s of the gap is still in the spool", name)
		}
	}
	t.Logf("gap %s to %s: %s", gap.FirstSegment, gap.LastSegment, strings.TrimSpace(gap.Detail))

	// A restore across the gap is refused before anything stops, naming the
	// gap and the opt-in; with the opt-in it ends at the gap. The clock hold
	// stands from before the fill: no set after the gap is taken meanwhile
	// (the opt-in names the gap that replay from the newest set meets).
	refused := wantRefused(t, S.Ref, "conflict", "segments "+gap.FirstSegment+" to "+gap.LastSegment+" were dropped", "--to", "latest")
	for _, w := range []string{"certainly reachable: ", "--to latest --accept-gap " + gap.FirstSegment} {
		if !strings.Contains(refused.Message, w) {
			t.Fatalf("the refusal does not say %q: %s", w, hide(refused.Message))
		}
	}
	if st := projectState(t, S.Ref); st != "active" {
		t.Fatalf("a refused restore left the project %s", st)
	}
	// The repository is emptied of the fill, and pushes pass again.
	asProjectUID(t, S.Ref, mounts, "rm", "-f", "/repo/reach-fill", "/repo/reach-fill2")
	waitPush(t, S.Ref)
	id, e := submitRestore(t, S.Ref, "--to", "latest", "--accept-gap", gap.FirstSegment)
	if id == 0 {
		t.Fatalf("the opt-in refused: %s %q", e.Code, hide(e.Message))
	}
	cliOK(t, "node", "lift-clock-hold") // the restore's open operation keeps the schedule off the project
	start := time.Now()
	op := endOf(t, id, restoreWait)
	if op.State != "done" {
		t.Fatalf("the restore up to the gap: %s at step %q: %s (project %s)", op.State, op.Step, hide(op.LastError), projectState(t, S.Ref))
	}
	r := resultOf(t, op, time.Since(start))
	if !strings.Contains(string(r.Shortfall), `"accepted_gap":"`+gap.FirstSegment+`"`) || r.ReachedSegment == "" || r.ReachedSegment >= gap.FirstSegment {
		t.Fatalf("result: reached %q, shortfall %s; want an end before %s", r.ReachedSegment, r.Shortfall, gap.FirstSegment)
	}
	n := mustSQL(t, S, "postgres", "select count(*) from public.reach_q")
	t.Logf("restored up to the gap: replayed through %s, %s rows of reach_q (9 written)", r.ReachedSegment, n)

	// The project goes on, on the timeline the restore started: its sets (the
	// restore's own full first) lie past the gap's segment numbers but not on
	// its timeline, so a restore to latest from them needs no opt-in and
	// replays what was written since.
	mustSQL(t, S, "postgres", "insert into public.reach_q default values; insert into public.reach_q default values; insert into public.reach_q default values")
	writeAndPush(t, S)
	if id, e = submitRestore(t, S.Ref, "--to", "latest"); id == 0 {
		t.Fatalf("latest after the opt-in's restore refused: %s %q", e.Code, hide(e.Message))
	}
	if op = endOf(t, id, restoreWait); op.State != "done" {
		t.Fatalf("latest after the opt-in's restore: %s at step %q: %s", op.State, op.Step, hide(op.LastError))
	}
	want, _ := strconv.Atoi(n)
	if got := mustSQL(t, S, "postgres", "select count(*) from public.reach_q"); got != strconv.Itoa(want+4) {
		t.Fatalf("latest after the opt-in's restore: %s rows of reach_q, want %d", got, want+4)
	}
	// A time before the gap, along the gap's own timeline: the stop of its
	// newest set before it, which the refusal printed and after which nothing
	// was written (the row before it, the eight rows in the gap); and the stop
	// of its oldest set, which the row follows.
	// Under the clock hold again: each restore takes a full, and with a day of
	// one minute the schedule would expire timeline 1's sets between the two.
	if err := wnStore(t).HoldClock(ctx); err != nil {
		t.Fatal(err)
	}
	var newest, oldest *setJSON
	for _, s := range backups(t, S.Ref).Sets {
		if s.Timeline == 1 && s.StopSegment < gap.FirstSegment {
			if newest == nil || s.StopSegment > newest.StopSegment {
				newest = &s
			}
			if oldest == nil || s.StopSegment < oldest.StopSegment {
				oldest = &s
			}
		}
	}
	if newest == nil || newest.Stop <= rowPushed.Format(time.RFC3339) || oldest.Stop >= rowPushed.Format(time.RFC3339) {
		t.Fatalf("timeline 1's sets before the gap: newest %+v, oldest %+v; want the newest after the row (%s), the oldest before it", newest, oldest, rowPushed.Format(time.RFC3339))
	}
	if !strings.Contains(refused.Message, "certainly reachable: "+newest.Stop) {
		t.Fatalf("the refusal does not print %s (the stop of %s): %s", newest.Stop, newest.Label, hide(refused.Message))
	}
	for _, c := range []struct {
		what string
		set  *setJSON
		rows string
	}{
		{"nothing written after it before the gap", newest, "1"},
		{"the row written after it", oldest, "none"},
	} {
		if id, e = submitRestore(t, S.Ref, "--to", c.set.Stop, "--timeline", "1"); id == 0 {
			t.Fatalf("the stop of %s (%s) refused: %s %q", c.set.Label, c.what, e.Code, hide(e.Message))
		}
		if op = endOf(t, id, restoreWait); op.State != "done" {
			t.Fatalf("the stop of %s (%s): %s at step %q: %s (project %s)", c.set.Label, c.what, op.State, op.Step, hide(op.LastError), projectState(t, S.Ref))
		}
		got := "none"
		if mustSQL(t, S, "postgres", "select to_regclass('public.reach_q') is not null") == "t" {
			got = mustSQL(t, S, "postgres", "select count(*) from public.reach_q")
		}
		if got != c.rows {
			t.Fatalf("the stop of %s (%s): reach_q rows %s, want %s", c.set.Label, c.what, got, c.rows)
		}
	}
}
