package saga

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/pgconf"
	"github.com/Amphoze/supapace/internal/store"
)

// gap records a spool-drop gap of x's project.
func (x *rx) gap(first, last string) {
	sql(x.e.t, `insert into backup_gap (subject, cause, first_segment, last_segment, detail, at)
		values ($1, 'spool-drop', $2, $3, 'dropped', now())`, x.ref, first, last)
}

func (x *rx) submitAccept(to, gap string) (int64, error) {
	b, _ := json.Marshal(map[string]any{"to": to, "accept_gap": gap})
	return x.r.Submit(context.Background(), "restore", x.ref, b)
}

// A target across a spool-drop gap is refused at submit, naming the gap, the
// newest set's stop before it, the oldest set after it and the opt-in line; a
// target before it is taken; the opt-in is taken only with latest and only
// for the gap the replay meets, and is kept with the project's notices.
func TestRestoreSubmit_SpoolDropGap(t *testing.T) {
	x := newRx(t)
	const g8, g10 = "000000010000000000000008", "00000001000000000000000A"
	x.gap(g8, g8)
	x.gap(g10, g10)
	cStop := x.base.Add(2 * time.Hour).Format(time.RFC3339)
	for _, to := range []string{"latest", x.base.Add(150 * time.Minute).Format(time.RFC3339), "lsn:0/8000100"} {
		_, err := x.submit(to, 0, "")
		wantConflict(t, err, "segments "+g8+" to "+g8+" were dropped")
		for _, w := range []string{"certainly reachable: " + cStop, "set " + x.sets[2], "no set after the gap yet",
			"--to latest --accept-gap " + g8} {
			wantConflict(t, err, w)
		}
	}
	for _, c := range []struct{ to, gap, want string }{
		{"latest", g10, "is not the gap this replay meets"},
		{cStop, g8, "with --to latest only"},
		{"latest", "nonsense", "accept_gap a segment name"},
	} {
		_, err := x.submitAccept(c.to, c.gap)
		wantConflict(t, err, c.want)
	}
	if len(x.restoreOps()) != 0 {
		t.Fatal("a refused restore was submitted")
	}
	// Before the gap: taken.
	id := x.mustSubmit(cStop, 0, "")
	if raw(x.params(id), "accept_gap") != "" {
		t.Fatalf("params %s", x.e.op(id).Params)
	}
	sql(t, "update operation set state = 'failed' where id = $1", id)
	// The opt-in.
	id, err := x.submitAccept("latest", g8)
	must(t, err)
	if raw(x.params(id), "accept_gap") != `"`+g8+`"` {
		t.Fatalf("params %s", x.e.op(id).Params)
	}
	ns, err := x.e.st.ListNotices(context.Background(), x.ref)
	must(t, err)
	if len(ns) == 0 || ns[0].Code != "restore-shortfall" || !strings.Contains(ns[0].Detail, "accepted the gap from segment "+g8) {
		t.Fatalf("notices %+v", ns)
	}
}

// A set whose own WAL the gap holds cannot reach its consistent end: every
// target from it is refused, and no opt-in is offered.
func TestRestoreSubmit_GapInsideTheSetRefused(t *testing.T) {
	x := newRx(t)
	x.gap("000000010000000000000007", "000000010000000000000007") // C's stop segment
	_, err := x.submit("latest", 0, "")
	wantConflict(t, err, "certainly reachable: "+x.base.Add(time.Hour).Format(time.RFC3339))
	if strings.Contains(err.Error(), "--accept-gap") {
		t.Fatalf("an opt-in offered from a set the gap cuts: %v", err)
	}
	_, err = x.submitAccept("latest", "000000010000000000000007")
	wantConflict(t, err, "were dropped")
	x.mustSubmit(x.base.Add(time.Hour).Format(time.RFC3339), 0, "") // B's stop: before the gap
}

// A gap before the set's start is not on the replay's way: latest from the
// newest set is taken; a target from an older set across it is not.
func TestRestoreSubmit_GapBeforeTheSetIsNotCrossed(t *testing.T) {
	x := newRx(t)
	x.gap("000000010000000000000005", "000000010000000000000005") // B's stop, before C's start
	id := x.mustSubmit("latest", 0, "")
	if raw(x.params(id), "set") != `"`+x.sets[2]+`"` {
		t.Fatalf("params %s", x.e.op(id).Params)
	}
	sql(t, "update operation set state = 'failed' where id = $1", id)
	_, err := x.submit(x.base.Add(90*time.Minute).Format(time.RFC3339), 0, "") // from A, across B's WAL
	wantConflict(t, err, "were dropped")
}

// With the opt-in the result says where the replay ended and the gap, even
// when the push record (which never held the gap's segments) shows no
// shortfall.
func TestRestore_AcceptedGapInTheResult(t *testing.T) {
	x := newRx(t)
	x.gap(segA, segA)
	id, err := x.submitAccept("latest", segA)
	must(t, err)
	op := x.finish(id)
	if op.State != "done" || !sameJSON(raw(x.result(op.ID), "shortfall"),
		`{"expected":"`+seg9+`","reached":"`+seg9+`","segments":0,"accepted_gap":"`+segA+`"}`) {
		t.Fatalf("%s %s", op.State, x.e.op(op.ID).Result)
	}
	if n, ok := x.notice("restore-shortfall"); !ok || !strings.Contains(n.Detail, "ended at the accepted gap from segment "+segA) {
		t.Fatalf("notice %+v", n)
	}
}

// A gap lies on the timeline its segments name: sets of a later timeline (a
// restore ended before or at the gap and the project went on) do not cross
// it, whatever their segment numbers, nor does a replay that follows an
// older timeline than the gap's. Control: a set of the gap's own timeline is
// refused.
func TestGapCheck_AGapOfAnotherTimelineIsNotOnTheWay(t *testing.T) {
	gaps := []store.Gap{{Cause: "spool-drop", First: "000000010000000000000009", Last: "00000001000000000000000C"}}
	ats := []time.Time{time.Now()}
	later := store.BackupSet{Label: "20261120-000000F", TLI: 2, StartSegment: "00000002000000000000000A", StopSegment: "00000002000000000000000A"}
	if got, err := gapCheck(gaps, ats, []store.BackupSet{later}, later, 2, pgconf.RecoveryTarget{}, true, ""); err != nil || got != "" {
		t.Fatalf("latest from a set of the next timeline: %q, %v", got, err)
	}
	own := store.BackupSet{Label: "20261119-000000F", TLI: 1, StartSegment: "000000010000000000000007", StopSegment: "000000010000000000000007"}
	if _, err := gapCheck(gaps, ats, []store.BackupSet{own}, own, 1, pgconf.RecoveryTarget{}, true, ""); err == nil {
		t.Fatal("latest across a gap of the set's own timeline taken (control)")
	}
	// A gap that begins on the older timeline and ends on the set's is on the way.
	gaps[0].Last = "00000002000000000000000C"
	if _, err := gapCheck(gaps, ats, []store.BackupSet{later}, later, 2, pgconf.RecoveryTarget{}, true, ""); err == nil {
		t.Fatal("latest across a gap that ends on the set's timeline taken")
	}
	gaps[0].First, gaps[0].Last = "000000030000000000000009", "00000003000000000000000C"
	if _, err := gapCheck(gaps, ats, []store.BackupSet{own}, own, 2, pgconf.RecoveryTarget{}, true, ""); err != nil {
		t.Fatalf("a gap of a timeline past the one followed: %v", err)
	}
}

// With the opt-in a recovery that cannot end (its job fails each time) ends
// the restore failed with the project still restoring: never back in service.
func TestRestore_AcceptedGapAFailingRecoveryNeverReturnsToService(t *testing.T) {
	x := newRx(t)
	x.gap(segA, segA)
	x.on("T7", "recover", func(int) jobEnd { return failEnd("recovery_failed") })
	id, err := x.submitAccept("latest", segA)
	must(t, err)
	op := x.finish(id)
	p, err := x.e.st.GetProject(context.Background(), x.ref)
	must(t, err)
	if op.State != "failed" || p.State != "restoring" || len(x.jobs(op.ID, "T9")) != 0 {
		t.Fatalf("operation %s, project %s, start jobs %d", op.State, p.State, len(x.jobs(op.ID, "T9")))
	}
}

// A spool drop that is running records its gap at its end: a restore is not
// taken until then.
func TestRestoreSubmit_RefusedWhileASpoolDropRuns(t *testing.T) {
	x := newRx(t)
	sql(t, `insert into backup_job (subject, lane, kind, state, deadline_s, started_at)
		values ($1, 'backup', 'drop-spool', 'running', 60, now())`, x.ref)
	_, err := x.submit("latest", 0, "")
	wantConflict(t, err, "a drop of the project's spool is running")
	// Before the gaps are read, so before any refusal that follows them.
	_, err = x.submit(x.base.Add(-time.Minute).Format(time.RFC3339), 0, "")
	wantConflict(t, err, "a drop of the project's spool is running")
	sql(t, "update backup_job set state = 'done', finished_at = now() where kind = 'drop-spool'")
	x.mustSubmit("latest", 0, "")
}

// What a gap or window refusal names, a second submit from the same source
// accepts: the window starts at the oldest set of the source, the sets named
// around a gap are the source's, and the opt-in line is given only when
// latest starts before the gap.
func TestRestoreSubmit_WhatAGapOrWindowRefusalNamesIsAccepted(t *testing.T) {
	x := newRx(t)
	taken := func(to, from, gap string) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"to": to, "from": from, "accept_gap": gap})
		id, err := x.r.Submit(context.Background(), "restore", x.ref, b)
		must(t, err)
		sql(t, "update operation set state = 'failed' where id = $1", id) // never run: the next submit is taken
	}
	stop := func(i int) string { return x.base.Add(time.Duration(i) * time.Hour).Format(time.RFC3339) }
	const g6 = "000000010000000000000006"
	sql(t, "update backup_set set start_segment = '000000010000000000000008', stop_segment = '000000010000000000000009' where subject = $1 and label = $2",
		x.ref, x.sets[2])
	x.gap(g6, g6) // after B's stop, before C's start
	// Local, a time between B and C: both stops are named and taken; latest
	// starts from C, so no opt-in line.
	_, err := x.submit(x.base.Add(90*time.Minute).Format(time.RFC3339), 0, "")
	wantConflict(t, err, "certainly reachable: "+stop(1))
	wantConflict(t, err, "the oldest time after the gap: "+stop(2))
	if strings.Contains(err.Error(), "--accept-gap") {
		t.Fatalf("an opt-in offered where latest starts after the gap: %v", err)
	}
	taken(stop(1), "", "")
	taken(stop(2), "", "")
	// Off-site with B alone there: the window starts at B, C is not named,
	// and latest starts from B, so the opt-in line is given and taken.
	x.e.jobs.offsite.Store("declared")
	sql(t, "update backup_set set replicated = true, listed_at = stop_at where subject = $1 and label = $2", x.ref, x.sets[1])
	_, err = x.submit(stop(0), 0, "offsite")
	var w *store.WindowError
	if !errors.As(err, &w) || !w.From.Equal(x.base.Add(time.Hour)) {
		t.Fatalf("the oldest set's stop, not off-site: %v, want the window from %s", err, stop(1))
	}
	taken(stop(1), "offsite", "")
	_, err = x.submit("latest", 0, "offsite")
	wantConflict(t, err, "certainly reachable: "+stop(1))
	wantConflict(t, err, "no set after the gap yet")
	wantConflict(t, err, "--to latest --accept-gap "+g6)
	taken("latest", "offsite", g6)
	// Local falling to off-site: A, expired here and kept there, starts the window.
	sql(t, "update backup_set set replicated = true, listed_at = stop_at, expired_local_at = now() where subject = $1 and label = $2", x.ref, x.sets[0])
	_, err = x.submit(x.base.Add(-time.Minute).Format(time.RFC3339), 0, "")
	if !errors.As(err, &w) || !w.From.Equal(x.base) {
		t.Fatalf("before every set: %v, want the window from %s", err, stop(0))
	}
	taken(stop(0), "", "")
}
