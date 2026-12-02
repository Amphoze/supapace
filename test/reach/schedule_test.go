//go:build reach

package reach

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/store"
)

// ───────── test 33 ─────────

// TestReach33_Schedule: the backup schedule on a development node whose day
// is a minute (dev_schedule_day) and which keeps one full set
// (retention_full): a project written to takes a differential at its slot;
// a (short) week after the create's full a second full is taken and the
// expire leaves the one kept; a restore to a time after a differential
// restores from it; a full owed when the daemon restarts is taken once.
func TestReach33_Schedule(t *testing.T) {
	needBackups(t)
	needStandin(t)
	const day = time.Minute
	withNodeFile(t, map[string]any{"dev_schedule_day": "1m", "retention_full": 1})
	S := fixtureScratch(t)
	n := 0
	write := func() {
		t.Helper()
		n++
		if n == 1 {
			mustSQL(t, S, "postgres", "create table public.reach_sched(n int primary key, at timestamptz default clock_timestamp())")
		}
		mustSQL(t, S, "postgres", fmt.Sprintf("insert into public.reach_sched(n) values (%d)", n))
		switchWAL(t, S)
	}
	// waitSets writes and waits until cond holds of the project's backups.
	waitSets := func(what string, within time.Duration, cond func(b backupsJSON) bool) backupsJSON {
		t.Helper()
		for deadline := time.Now().Add(within); ; time.Sleep(15 * time.Second) {
			write()
			if b := backups(t, S.Ref); cond(b) {
				return b
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: not within %v", what, within)
			}
		}
	}
	isDiff := func(s setJSON) bool { return strings.HasSuffix(s.Label, "D") }
	takenAt := func(label string) time.Time { // the set's own time: the label's last 15 characters before its letter
		at, err := time.Parse("20060102-150405", label[len(label)-16:len(label)-1])
		if err != nil {
			t.Fatalf("label %s: %v", label, err)
		}
		return at
	}
	firstFull := backups(t, S.Ref).Sets[0].Label // the create's: the only set

	// Fails if no differential is taken against the create's full.
	t.Run("differential", func(t *testing.T) {
		b := waitSets("a differential", 10*time.Minute, func(b backupsJSON) bool { return slices.ContainsFunc(b.Sets, isDiff) })
		diff := b.Sets[slices.IndexFunc(b.Sets, isDiff)].Label
		if !strings.HasPrefix(diff, firstFull+"_") {
			t.Fatalf("differential %s is not against the full %s", diff, firstFull)
		}
		if b.Schedule == nil || b.Schedule.Backup.Last == nil || b.Schedule.Full.Last == nil {
			t.Fatalf("the schedule shows no last backup: %+v", b.Schedule)
		}
	})

	// Fails if the second full is not taken a (short) week after the first —
	// less half a day — or the expire does not leave the one full kept.
	t.Run("second_full_then_expire", func(t *testing.T) {
		b := waitSets("a second full", 20*time.Minute, func(b backupsJSON) bool {
			return slices.ContainsFunc(b.Sets, func(s setJSON) bool { return !isDiff(s) && s.Label > firstFull })
		})
		second := b.Sets[slices.IndexFunc(b.Sets, func(s setJSON) bool { return !isDiff(s) && s.Label > firstFull })].Label
		week := (bklimit.FullEvery - bklimit.DiffEvery/2) / (24 * time.Hour / day)
		if gap := takenAt(second).Sub(takenAt(firstFull)); gap < week {
			t.Fatalf("the second full %s came %v after the first, before the week of %v", second, gap, week)
		}
		b = waitSets("the expire", 10*time.Minute, func(b backupsJSON) bool { return b.Schedule != nil && b.Schedule.FullsKept == 1 })
		if b.Schedule.Keep != 1 {
			t.Fatalf("keep %d, want 1", b.Schedule.Keep)
		}
	})

	// Fails if a restore to a time after a differential does not restore
	// from it, or the rows on either side of the time are wrong.
	t.Run("restore_after_a_differential", func(t *testing.T) {
		b := waitSets("a differential against the newest full", 10*time.Minute, func(b backupsJSON) bool {
			return len(b.Sets) > 0 && isDiff(b.Sets[0])
		})
		mustSQL(t, S, "postgres", "insert into public.reach_sched(n) values (-1)")
		time.Sleep(1100 * time.Millisecond)
		to := mustSQL(t, S, "postgres", `select to_char(clock_timestamp() at time zone 'utc', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`)
		time.Sleep(1100 * time.Millisecond)
		mustSQL(t, S, "postgres", "insert into public.reach_sched(n) values (-2)")
		switchWAL(t, S)
		waitPush(t, S.Ref)
		rr := wnRestore(t, S.Ref, 30*time.Minute, "--to", to)
		if !isDiff(setJSON{Label: rr.Set}) || rr.Set < b.Sets[0].Label {
			t.Fatalf("the restore came from set %s, want the differential %s or a later one", rr.Set, b.Sets[0].Label)
		}
		if got := mustSQL(t, S, "postgres", "select count(*) from public.reach_sched where n in (-1)"); got != "1" {
			t.Error("the row before the target is missing")
		}
		if got := mustSQL(t, S, "postgres", "select count(*) from public.reach_sched where n in (-2)"); got != "0" {
			t.Error("the row after the target is present")
		}
	})

	// Fails if a full owed at a daemon restart is not taken, or taken twice.
	t.Run("restart_with_a_full_owed", func(t *testing.T) {
		ctx := context.Background()
		st := wnStore(t)
		before, _, err := st.LastJob(ctx, S.Ref, "backup")
		if err != nil {
			t.Fatal(err)
		}
		release := holdDaemon(t)
		if err := st.SetFullDue(ctx, S.Ref, true); err != nil {
			t.Fatal(err)
		}
		release()
		var full int64
		for deadline := time.Now().Add(5 * time.Minute); full == 0; time.Sleep(5 * time.Second) {
			if j, ok, err := st.LastJob(ctx, S.Ref, "backup"); err == nil && ok && j.ID > before.ID && j.OpID == 0 {
				if !strings.Contains(string(j.Params), `"full"`) {
					t.Fatalf("job %d after the restart: %s, want a full", j.ID, j.Params)
				}
				full = j.ID
			}
			if time.Now().After(deadline) {
				t.Fatal("no full within 5 minutes of the restart")
			}
		}
		// Nothing writes from here: once the full is done, three passes (three
		// slots of the one-minute day) take no backup and no check — the
		// scheduler's own segment switch is not a write.
		for deadline := time.Now().Add(10 * time.Minute); ; time.Sleep(5 * time.Second) {
			if j, ok, err := st.LastJob(ctx, S.Ref, "backup"); err == nil && ok && j.ID == full && j.State == "done" {
				break
			} else if err == nil && ok && j.ID == full && (j.State == "failed" || j.State == "cancelled") {
				t.Fatalf("the full after the restart ended %s", j.State)
			}
			if time.Now().After(deadline) {
				t.Fatal("the full after the restart did not end within 10 minutes")
			}
		}
		check, _, err := st.LastJob(ctx, S.Ref, "check")
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Minute)
		if j, _, err := st.LastJob(ctx, S.Ref, "backup"); err != nil || j.ID != full {
			t.Fatalf("a backup after the full with nothing written: job %d (%s), %v", j.ID, j.Params, err)
		}
		if j, _, err := st.LastJob(ctx, S.Ref, "check"); err != nil || j.ID != check.ID {
			t.Fatalf("a check after the full with nothing written: job %d, %v", j.ID, err)
		}
		rows, err := st.Schedule(ctx)
		if err != nil || slices.ContainsFunc(rows, func(x store.SubjectSchedule) bool { return x.Subject == S.Ref && x.FullDue }) {
			t.Fatalf("the full is still owed: %v", err)
		}
	})
}
