package saga

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/store"
)

// targetTimeline is the timeline the newest recover job of id was given.
func targetTimeline(x *rx, id int64) string {
	js := x.jobs(id, "T7")
	if len(js) == 0 {
		return ""
	}
	t, _ := js[len(js)-1].Params["target"].(map[string]any)
	return fmt.Sprint(t["timeline"])
}

// An end-of-archive restore follows the timeline the operator named, and
// without one the newest recorded timeline: with "latest" the server follows
// the newest history the archive holds, whoever made it.
func TestRestore_EndOfArchiveFollowsTheTimelineAsked(t *testing.T) {
	t.Run("named", func(t *testing.T) {
		x := forked(t)
		op := x.run("latest", 1, "")
		if got := targetTimeline(x, op.ID); op.State != "done" || got != "1" {
			t.Fatalf("%s: the recovery follows timeline %q, want 1", op.State, got)
		}
	})
	t.Run("newest-recorded", func(t *testing.T) {
		// Timeline 2 is a branch no restore finished (its history is held).
		x := newRx(t)
		x.timeline(2, "abandoned", 0)
		x.set(func() { x.hist = []string{"00000002.history"} })
		op := x.run("latest", 0, "")
		if got := targetTimeline(x, op.ID); op.State != "done" || got != "1" {
			t.Fatalf("%s: the recovery follows timeline %q, want 1", op.State, got)
		}
	})
}

// A refusal 58 caused by a branch no restore finished: the set lies on the
// timeline followed, so the one standby retry applies; the off-site store
// holds the same history and would refuse alike.
func TestRestore_RefusalOverAnUnrecordedBranchUsesStandby(t *testing.T) {
	x := newRx(t)
	x.timeline(2, "abandoned", 0)
	x.set(func() { x.hist = []string{"00000002.history"} })
	x.on("T6", "restore", func(n int) jobEnd {
		if n == 1 {
			return failEnd("history_mismatch")
		}
		return jobEnd{state: "done", result: `{"ok":true,"mode":"standby"}`}
	})
	op := x.run("latest", 0, "")
	if op.State != "done" || fmt.Sprint(modes(x, op.ID)) != "[none 0 standby 1]" {
		t.Fatalf("%s %q: restore jobs %v", op.State, op.LastError, modes(x, op.ID))
	}
}

// op retry of a restore that failed at T4r raises the job floor above its
// T4p push: the step must not wait for a push of this pass that no step
// will submit.
func TestRestore_OpRetryAtT4rContinues(t *testing.T) {
	x := newRx(t)
	x.declare()
	stopped := true
	x.on("T4r", "replicate", func(int) jobEnd {
		if stopped {
			return jobEnd{state: "done", result: `{"ok":true,"mode":"copy","complete":false,"stopped":"budget","uploaded":0,"adopted":0}`}
		}
		return replDone
	})
	op := x.run("latest", 0, "")
	wantCode(t, op, "failed", "replication_stopped")
	if op.Step != "T4p" {
		t.Fatalf("failed after %s", op.Step)
	}
	x.set(func() { stopped = false })
	must(t, x.e.st.RetryOperation(context.Background(), op.ID))
	op = x.e.wait(op.ID, "ended", func(op store.Operation) bool { return op.State == "done" || op.State == "failed" })
	if op.State != "done" {
		t.Fatalf("after op retry: %s %q", op.State, op.LastError)
	}
}

// A node that holds nothing of the project stays so until a recovery has
// started there: a restore that follows a failed one must not take the
// directories the first one made for a repository.
func TestRestore_Replaced_ARestoreAfterAFailedOneIsStillOffsite(t *testing.T) {
	x := replacedRx(t)
	x.on("T5a", "fetch", func(int) jobEnd { return failEnd("fetch_too_large") })
	op := x.run("latest", 0, "")
	wantCode(t, op, "failed", "fetch_too_large")
	x.set(func() { x.onJob = nil })
	id := x.mustSubmit("latest", 0, "")
	if from := raw(x.params(id), "from"); from != `"offsite"` {
		t.Fatalf("the second restore reads from %s: the node's repository is empty", from)
	}
	op = x.finish(id)
	if op.State != "done" || !slices.Contains(x.kinds(id), "T5a/fetch") {
		t.Fatalf("%s %q %v", op.State, op.LastError, x.kinds(id))
	}
}

// A set that records a tablespace or a link is refused by every restore job
// alike: one job, not five wipes.
func TestRestore_TablespaceSetFailsAtOnce(t *testing.T) {
	x := newRx(t)
	x.on("T6", "restore", func(int) jobEnd { return failEnd("tablespace") })
	op := x.run("latest", 0, "")
	wantCode(t, op, "failed", "tablespace")
	if n := len(x.jobs(op.ID, "T6")); n != 1 || countOf(x.calls(), "WipeData") != 1 {
		t.Fatalf("%d restore jobs, calls %v", n, x.calls())
	}
}

// After the wipe the failure note never says the data directory is unchanged,
// whichever step the restore went back to.
func TestRestore_FailureNoteAfterAWipeAndARewind(t *testing.T) {
	x := newRx(t) // the off-site store is not declared
	x.on("T6", "restore", func(int) jobEnd { return failEnd("history_mismatch") })
	op := x.run("latest", 0, "")
	if op.State != "failed" || countOf(x.calls(), "WipeData") == 0 {
		t.Fatalf("%+v %v", op, x.calls())
	}
	if strings.Contains(op.LastError, "unchanged") {
		t.Fatalf("the data directory was wiped: %q", op.LastError)
	}
}

// A restore that ends failed at T8 leaves no recovery start running: it is
// promoted and holds the restored passwords.
func TestRestore_FailedAtT8StopsTheRecoveryStart(t *testing.T) {
	x := newRx(t)
	x.set(func() {
		x.rekey = func(context.Context, agent.Spec, int) (int, error) {
			return 0, fmt.Errorf("re-key refused in the test")
		}
	})
	op := x.run("latest", 0, "")
	if op.State != "failed" {
		t.Fatalf("%+v", op)
	}
	c := x.calls()
	if i := lastIndexOf(c, "Rekey"); i < 0 || !slices.Contains(c[i:], "StopCluster") {
		t.Fatalf("nothing stopped the recovery start after the last re-key: %v", c)
	}
}

// The newest set on the lineage of the timeline followed: a set taken on an
// older timeline after the point the followed one left it does not lead to
// it, and the restore job refuses it only after the wipe.
func TestRestoreSubmit_ASetAfterTheForkIsNotOnTheLineage(t *testing.T) {
	x := newRx(t)
	// A restore to a time between the second and the third set records
	// timeline 2 and fails before its own full backup.
	x.on("T10b", "backup", func(int) jobEnd { return failEnd("pgbackrest") })
	op := x.run(x.base.Add(90*time.Minute).Format(time.RFC3339), 0, "")
	if op.State != "failed" || x.timelines()[2].State != "recorded" {
		t.Fatalf("%+v %+v", op, x.timelines())
	}
	x.set(func() { x.onJob = nil })
	id := x.mustSubmit("latest", 0, "")
	if set := raw(x.params(id), "set"); set != `"`+x.sets[1]+`"` {
		t.Fatalf("set %s, want %q: the third set lies on timeline 1 after timeline 2 left it", set, x.sets[1])
	}
}

// The seed empties the project's repository: it may run only after a copy
// of the same pass ended complete. Here the store's declaration is not whole
// while T4r runs (no copy), the repository's histories send the restore
// off-site, and the declaration is completed before the retry: the local archive that was
// never copied must not be emptied on the strength of an older copy.
func TestRestore_SeedOnlyAfterACopyOfThisPass(t *testing.T) {
	x := newRx(t)
	x.declare() // the sets were replicated and listed earlier
	x.e.jobs.offsite.Store("partial")
	x.timeline(2, "abandoned", 0)
	x.set(func() { x.hist = []string{} }) // the repository lacks its history: off-site at T4r
	op := x.run("latest", 0, "")
	wantCode(t, op, "failed", "offsite_not_declared")
	if slices.Contains(x.calls(), "job:T4r:replicate") || slices.Contains(x.calls(), "job:T5b:seed") {
		t.Fatalf("calls %v", x.calls())
	}
	x.e.jobs.offsite.Store("declared")
	must(t, x.e.st.RetryOperation(context.Background(), op.ID))
	op = x.e.wait(op.ID, "ended", func(op store.Operation) bool { return op.State == "done" || op.State == "failed" })
	c := x.calls()
	if i := slices.Index(c, "job:T5b:seed"); i >= 0 && !slices.Contains(c[:i], "job:T4r:replicate") {
		t.Fatalf("the repository was emptied by a seed with no copy of this pass before it: %v", c)
	}
	if op.State != "done" {
		t.Fatalf("%s %q", op.State, op.LastError)
	}
}

// A time inside a set's stop second is not served by that set (the
// repository records its stop to the second; its real end may lie after the
// time): the set before it is chosen and replayed forward. From the next
// whole second on, and at the stop itself, the set serves it. Inside the
// oldest set's stop second, with no set before it, the restore is refused
// at the submit naming the times that can certainly be reached; nothing is
// stopped.
func TestRestoreSubmit_ATimeInsideASetsStopSecond(t *testing.T) {
	x := newRx(t)
	second := x.base.Add(time.Hour)
	for _, c := range []struct {
		at   time.Time
		want string
	}{
		{second.Add(time.Millisecond), x.sets[0]},
		{second.Add(999 * time.Millisecond), x.sets[0]},
		{second, x.sets[1]},
		{second.Add(time.Second), x.sets[1]},
	} {
		id := x.mustSubmit(c.at.Format(time.RFC3339Nano), 0, "")
		if got := raw(x.params(id), "set"); got != `"`+c.want+`"` {
			t.Fatalf("%s: set %s, want %q", c.at.Format(time.RFC3339Nano), got, c.want)
		}
		sql(t, "update operation set state = 'failed' where id = $1", id) // never run: the next submit is taken
	}
	x.ag.reset()
	_, err := x.submit(x.base.Add(500*time.Millisecond).Format(time.RFC3339Nano), 0, "")
	if !errors.Is(err, store.ErrConflict) || !strings.Contains(err.Error(), "certainly reachable: "+x.base.Format(time.RFC3339)+
		" (the consistent point of set "+x.sets[0]+") and from "+x.base.Add(time.Second).Format(time.RFC3339)+" on") {
		t.Fatalf("inside the oldest set's stop second: %v", err)
	}
	if c := x.calls(); !slices.Equal(c, []string{"HostState"}) {
		t.Fatalf("calls %v", c)
	}
}

// refusalOffers are the phrases by which a restore refusal offers a target, a
// time or the opt-in line; refusalMentions those by which it names a time it
// does not offer. Every time in a refusal must be read by one of them, so a
// new refusal text that names a time fails the test below until it is put in
// one list or the other.
const refusalT = `(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)`

var (
	refusalOffers = []*regexp.Regexp{
		regexp.MustCompile(`certainly reachable: ` + refusalT),
		regexp.MustCompile(`and from ` + refusalT + ` on`),
		regexp.MustCompile(`restore with --to ` + refusalT),
		regexp.MustCompile(`the oldest time after the gap: ` + refusalT),
		regexp.MustCompile(`restorable window from ` + refusalT),
		regexp.MustCompile(`--to (latest) --accept-gap ([0-9A-F]{24})`),
	}
	refusalMentions = []*regexp.Regexp{
		regexp.MustCompile(`dropped from the spool at ` + refusalT), // when the gap was made
		regexp.MustCompile(`stopped \(` + refusalT + `\)`),          // the set's stop, offered beside it
		// The window's far end is the last push: where the archive ends, not a
		// target the rule promises (a gap before it has its own refusal).
		regexp.MustCompile(`restorable window from \S+ to ` + refusalT),
		regexp.MustCompile(`daily upload budget until ` + refusalT),
	}
	refusalTime = regexp.MustCompile(refusalT)
)

// Every target a restore refusal offers is accepted by a second submit from the
// same source, for every refusal a probe of each set's stop second, the times
// around the sets, before them, in the future and latest draws: locally, off-site
// with every set there, off-site with the oldest not there, local falling to
// off-site for an expired set, around a spool-drop gap locally and off-site, and
// with a gap inside the oldest set.
func TestRestoreSubmit_WhatARefusalOffersIsAccepted(t *testing.T) {
	x := newRx(t)
	stops := func() (ts []time.Time) {
		for i := range x.sets {
			ts = append(ts, x.base.Add(time.Duration(i)*time.Hour))
		}
		return ts
	}
	taken := func(to, from, gap string) error {
		b, _ := json.Marshal(map[string]any{"to": to, "from": from, "accept_gap": gap})
		id, err := x.r.Submit(context.Background(), "restore", x.ref, b)
		if err == nil {
			sql(t, "update operation set state = 'failed' where id = $1", id) // never run: the next submit is taken
		}
		return err
	}
	offered := 0
	probe := func(state, from string) {
		t.Helper()
		probes := []string{"latest", x.base.Add(-time.Minute).Format(time.RFC3339), time.Now().Add(time.Hour).Format(time.RFC3339)}
		for _, s := range stops() {
			for _, d := range []time.Duration{-time.Second, 0, time.Millisecond, 500 * time.Millisecond, time.Second, 30 * time.Minute} {
				probes = append(probes, s.Add(d).Format(time.RFC3339Nano))
			}
		}
		for _, to := range probes {
			err := taken(to, from, "")
			if err == nil {
				continue
			}
			msg := err.Error()
			read := map[int]bool{} // the start of every time a phrase reads
			for _, re := range refusalOffers {
				for _, m := range re.FindAllStringSubmatchIndex(msg, -1) {
					read[m[2]] = true
					gap := ""
					if len(m) == 6 {
						gap = msg[m[4]:m[5]]
					}
					offered++
					if err := taken(msg[m[2]:m[3]], from, gap); err != nil {
						t.Errorf("%s, from %q, to %s: refused with %q; its offer %s %s is refused: %v", state, from, to, msg, msg[m[2]:m[3]], gap, err)
					}
				}
			}
			for _, re := range refusalMentions {
				for _, m := range re.FindAllStringSubmatchIndex(msg, -1) {
					read[m[2]] = true
				}
			}
			for _, m := range refusalTime.FindAllStringIndex(msg, -1) {
				if !read[m[0]] {
					t.Errorf("%s, from %q, to %s: the refusal %q names %s by no phrase the test knows", state, from, to, msg, msg[m[0]:m[1]])
				}
			}
		}
	}
	probe("local", "")
	x.declare()
	probe("every set off-site", "offsite")
	probe("every set off-site", "")
	sql(t, "update backup_set set listed_at = null where subject = $1 and label = $2", x.ref, x.sets[0])
	probe("the oldest set not off-site", "offsite")
	sql(t, "update backup_set set listed_at = stop_at, expired_local_at = now() where subject = $1 and label = $2", x.ref, x.sets[0])
	probe("the oldest set expired here, off-site", "")
	sql(t, "update backup_set set expired_local_at = null where subject = $1", x.ref)
	const g6 = "000000010000000000000006"
	sql(t, "update backup_set set start_segment = '000000010000000000000008', stop_segment = '000000010000000000000009' where subject = $1 and label = $2",
		x.ref, x.sets[2])
	x.gap(g6, g6) // after B's stop, before C's start
	probe("a gap between B and C", "")
	sql(t, "update backup_set set listed_at = null where subject = $1 and label <> $2", x.ref, x.sets[1])
	probe("a gap between B and C, B alone off-site", "offsite")
	x.gap("000000010000000000000003", "000000010000000000000003") // A's stop segment
	probe("a gap inside the oldest set too", "")
	if offered < 10 {
		t.Fatalf("control: %d offers read", offered)
	}
}
