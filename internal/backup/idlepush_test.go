package backup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/offsite"
)

// spool makes ref's spool directory holding empty files of names.
func (e *env) spool(ref string, names ...string) string {
	e.t.Helper()
	dir := filepath.Join(e.p.ProjectDir(ref), "spool")
	must(e.t, os.MkdirAll(dir, 0o700))
	for _, n := range names {
		must(e.t, os.WriteFile(filepath.Join(dir, n), nil, 0o600))
	}
	return dir
}

// later moves the clock past the push interval.
func (e *env) later() { e.clock.Set(e.clock.Now().Add(61 * time.Second)) }

// An empty spool starts no job: the tick records the push time and no spool
// figures, and queues no replication while nothing is due off-site. Any
// entry, or a spool that is not a plain directory, is pushed.
func TestScheduler_AnEmptySpoolStartsNoJob(t *testing.T) {
	e := newEnv(t)
	e.declare()
	ref := e.project("active")
	e.rebuilt(ref)
	e.tick() // the first push has no earlier one to stand on: a job
	if !e.turn("push") || e.jobs(ref, "push") != 1 {
		t.Fatal("no first push")
	}
	if e.jobs(ref, "replicate") != 1 || e.state(ref).ReplDueSince == nil {
		t.Fatal("the pushed entry is not due off-site")
	}
	e.replicateWith(copyResult())
	if !e.turn("push") || e.state(ref).ReplDueSince != nil {
		t.Fatalf("a complete replication left %v due", e.state(ref).ReplDueSince)
	}

	dir := e.spool(ref)
	for i := range 3 {
		e.later()
		e.tick()
		if n := e.jobs(ref, "push") + e.jobs(ref, "replicate"); n != 2 {
			t.Fatalf("tick %d over an empty spool: %d jobs, want the first push and its replication", i, n)
		}
		bs := e.state(ref)
		if bs.LastPushOK == nil || bs.LastPushOK.Sub(e.clock.Now()).Abs() > time.Millisecond || bs.SpoolEntries == nil || *bs.SpoolEntries != 0 ||
			bs.SpoolBytes == nil || *bs.SpoolBytes != 0 || bs.SpoolOldest != nil {
			t.Fatalf("tick %d: state %+v", i, bs)
		}
	}

	for _, c := range []struct {
		name string
		set  func()
	}{
		{"an entry", func() { e.spool(ref, "000000010000000000000004") }},
		{"a stranger", func() { e.spool(ref, ".tmp-x") }},
		{"a link", func() { must(t, os.Symlink(t.TempDir(), dir)) }},
		{"no directory", func() {}},
	} {
		must(t, os.RemoveAll(dir))
		c.set()
		n := e.jobs(ref, "push")
		e.later()
		e.tick()
		if e.jobs(ref, "push") != n+1 {
			t.Fatalf("%s: no push", c.name)
		}
		if !e.turn("push") {
			t.Fatal("not picked")
		}
		for e.turn("push") { // its replication, if any
		}
	}

	// After a push job that did not end done, an empty spool is pushed all
	// the same: the job's own report (its quota reading) replaces the failed one.
	must(t, os.RemoveAll(dir))
	e.spool(ref)
	e.later()
	e.push(ref, agent.JobResult{ExitCode: 1, Result: failLine("repository_quota", "quota exceeded")})
	for e.turn("push") {
	}
	n := e.jobs(ref, "push")
	e.later()
	e.tick()
	if e.jobs(ref, "push") != n+1 {
		t.Fatal("an empty spool after a failed push: no push job")
	}
}

// A replication is queued after a push that pushed something, a backup or a
// stanza, and on a push tick while the off-site store is behind (an
// incomplete or failed replication, a pause that ended); never after a push
// that pushed nothing once the store holds everything.
func TestRecord_AReplicationOnlyWhenSomethingIsDue(t *testing.T) {
	e := newEnv(t)
	e.declare()
	ref := e.project("active")
	e.rebuilt(ref)
	e.replicateWith(copyResult())
	e.replicate(ref) // nothing due yet: the store's first, complete
	if bs := e.state(ref); bs.ReplDueSince != nil || bs.LastReplOK == nil {
		t.Fatalf("state %+v", bs)
	}
	nothing := okPush()
	nothing.Pushed, nothing.Newest = 0, nil
	e.push(ref, agent.JobResult{Result: line(nothing)})
	if n := e.jobs(ref, "replicate"); n != 1 {
		t.Fatalf("a push of nothing queued a replication (%d)", n)
	}
	e.push(ref, agent.JobResult{Result: line(okPush())})
	if n := e.jobs(ref, "replicate"); n != 2 {
		t.Fatalf("a push of one entry: %d replications, want 2", n)
	}
	// Incomplete: still due, and the next tick over an empty spool queues it again.
	e.replicateWith(jobio.ReplResult{OK: true, Mode: "copy", Stopped: "caps"})
	if !e.turn("push") || e.state(ref).ReplDueSince == nil {
		t.Fatal("an incomplete replication cleared what is due")
	}
	e.spool(ref)
	e.later()
	e.tick()
	if n := e.jobs(ref, "replicate"); n != 3 || e.jobs(ref, "push") != 2 {
		t.Fatalf("a tick while due: %d replications, %d pushes", n, e.jobs(ref, "push"))
	}
	e.replicateWith(copyResult())
	if !e.turn("push") || e.state(ref).ReplDueSince != nil {
		t.Fatal("not cleared")
	}
	// A backup's set is due.
	e.ag.setScript("backup", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
		b := okBackup()
		b.Push = &nothing
		return agent.JobResult{Result: line(b)}, nil
	})
	e.submit(ref, "backup")
	if !e.turn("backup") || e.state(ref).ReplDueSince == nil || e.jobs(ref, "replicate") != 4 {
		t.Fatalf("a backup: due %v, %d replications", e.state(ref).ReplDueSince, e.jobs(ref, "replicate"))
	}
}

// An empty spool is recorded once a push interval, as a job would have been:
// the ticks between record nothing.
func TestScheduler_AnEmptySpoolIsRecordedOnceAnInterval(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	e.push(ref, agent.JobResult{Result: line(okPush())})
	e.spool(ref)
	e.later()
	e.tick()
	first := e.state(ref).LastPushOK
	near := func(a, b time.Time) bool { return a.Sub(b).Abs() < time.Millisecond }
	if first == nil || !near(*first, e.clock.Now()) {
		t.Fatalf("the first tick over the empty spool recorded %v", first)
	}
	e.clock.Set(e.clock.Now().Add(5 * time.Second))
	e.tick()
	if got := e.state(ref).LastPushOK; !near(*got, *first) {
		t.Fatalf("a tick 5 s later recorded again: %v", got)
	}
	e.later()
	e.tick()
	if got := e.state(ref).LastPushOK; !near(*got, e.clock.Now()) {
		t.Fatalf("a tick an interval later recorded nothing: %v", got)
	}
	// An entry is pushed at the next tick, whenever the spool was last seen empty.
	e.spool(ref, "000000010000000000000002")
	e.clock.Set(e.clock.Now().Add(5 * time.Second))
	e.tick()
	if n := e.jobs(ref, "push"); n != 2 {
		t.Fatalf("%d push jobs after an entry appeared, want 2", n)
	}
}

// A push that ends any other way than done may have put entries in the
// repository first: what it left is due off-site. Control: nothing is due
// after a push that pushed nothing.
func TestRun_APushThatDidNotEndDoneIsDueOffsite(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	nothing := okPush()
	nothing.Pushed, nothing.Newest = 0, nil
	e.push(ref, agent.JobResult{Result: line(nothing)})
	if due := e.state(ref).ReplDueSince; due != nil {
		t.Fatalf("due after a push of nothing: %v (control)", due)
	}
	id := e.submit(ref, "push")
	e.r.mu.Lock()
	e.r.entry(id).code = "cancelled" // stopped before it ran: it put nothing
	e.r.mu.Unlock()
	if !e.turn("push") {
		t.Fatal("not picked")
	}
	if j := e.job(id); j.Code != "cancelled" {
		t.Fatalf("job %+v", j)
	}
	if due := e.state(ref).ReplDueSince; due != nil {
		t.Fatalf("due after a push stopped before it ran: %v", due)
	}
	if j := e.push(ref, agent.JobResult{ExitCode: 137, TimedOut: true}); j.Code != "deadline" {
		t.Fatalf("job %+v", j)
	}
	if e.state(ref).ReplDueSince == nil {
		t.Fatal("nothing due after a push killed at its deadline")
	}
}

// An expire records the host's quota report (what it freed is seen although
// no push of an idle project follows) and is due off-site.
func TestRecord_AnExpireRecordsTheQuotaReport(t *testing.T) {
	e := newEnv(t)
	e.ag.quota = agent.QuotaUse{DiskUsedKB: 100 << 10, DiskHardKB: 8192 << 10, RepoUsedKB: 4096 << 10, RepoHardKB: 16384 << 10}
	e.r.SetOffsite(offsite.Declaration{}, offsite.StateUndeclared, nil)
	if j := e.runWith("expire", agent.JobResult{Result: line(jobio.ExpireResult{OK: true, Remaining: []string{}})}, nil); j.State != "done" {
		t.Fatalf("job %+v", j)
	}
	bs := e.state(fmt.Sprintf("bk%018d", e.n)) // runWith's project
	if bs.RepoUsedKB == nil || *bs.RepoUsedKB != 4096<<10 || bs.QuotaAt == nil {
		t.Fatalf("the quota report after the expire: %v at %v", bs.RepoUsedKB, bs.QuotaAt)
	}
	if bs.ReplDueSince == nil {
		t.Fatal("the expire's index of what it kept is not due off-site")
	}
}

// A spool drop is not picked while an operation of the project is open: a
// restore's submit has read the gaps, and none is recorded behind it.
func TestAdmit_NoSpoolDropWhileAnOperationIsOpen(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	e.pushed(ref, "failed", "repository_quota", 0)
	op := e.op(ref, "restore", "running")
	id := e.submit(ref, "drop-spool")
	if !e.turn(laneOf("drop-spool")) {
		t.Fatal("not picked")
	}
	if j := e.job(id); j.Code != "cancelled" {
		t.Fatalf("a drop beside an open operation: %+v", j)
	}
	_, err := e.db.Exec(context.Background(), "update operation set state = 'done' where id = $1", op)
	must(t, err)
	e.ag.setScript("drop-spool", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
		return agent.JobResult{Result: line(jobio.DropResult{OK: true})}, nil
	})
	id = e.submit(ref, "drop-spool")
	if !e.turn(laneOf("drop-spool")) {
		t.Fatal("not picked")
	}
	if j := e.job(id); j.State != "done" {
		t.Fatalf("a drop with no operation open: %+v (control)", j)
	}
}

// A replication that fails is started again once a push interval, not on
// every tick over the idle project's empty spool.
func TestScheduler_AFailingReplicationIsRetriedOnceAnInterval(t *testing.T) {
	e := newEnv(t)
	e.declare()
	ref := e.project("active")
	e.rebuilt(ref)
	e.ag.setScript("replicate", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
		return agent.JobResult{ExitCode: 1, Result: failLine("offsite_unreachable", "x")}, nil
	})
	e.push(ref, agent.JobResult{Result: line(okPush())})
	if !e.turn("push") || e.jobs(ref, "replicate") != 1 {
		t.Fatalf("%d replications after the push, want 1 (failed)", e.jobs(ref, "replicate"))
	}
	e.spool(ref)
	e.later()
	for range 3 { // an interval's first tick, then two more 5 s apart
		e.tick()
		e.turn("push")
		e.clock.Set(e.clock.Now().Add(5 * time.Second))
	}
	if n := e.jobs(ref, "replicate"); n != 2 {
		t.Fatalf("%d replications over three ticks of one interval, want 2 in all", n)
	}
	if e.state(ref).ReplDueSince == nil {
		t.Fatal("a failed replication cleared what is due")
	}
}
