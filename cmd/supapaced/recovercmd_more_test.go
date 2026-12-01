package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/nft"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
)

// A recovery that followed a history which leaves an older timeline and never
// reads the newest one did not lose the end of the archive: it was led past
// it. The history the promotion wrote shows it — a timeline is missing from
// its lines. That is the store denying the recovery, not a shortfall an
// operator can accept.
func TestRecover_AHistoryThatSkipsATimelineIsADenialNotAShortfall(t *testing.T) {
	real2 := "1\t0/6000000\tno recovery target specified\n"
	for _, args := range [][]string{nil, {"--accept-shortfall"}} {
		r := newRecNode(t)
		r.fetch(jobio.FetchResult{OK: true, Files: 16, Bytes: 4100, NewestSegment: segName(3, 8), NewestSet: recSet}, 2, real2, 3, real2)
		// As a server wrote it: promoted to timeline 4, timeline 2 never followed.
		r.ag.endTLI, r.ag.history = 3, real2+"\n3\t0/6000000\tno recovery target specified\n"
		code, _, errs := r.recover(args...)
		if code != 1 || !strings.Contains(errs, "the store denies this recovery") || strings.Contains(errs, "shortfall:") || r.opens != 0 {
			t.Errorf("%v: exit %d, the restored database opened %d times, stderr %q", args, code, r.opens, errs)
		}
	}
	// Control: a history that names every timeline below its own is the archive's.
	r := newRecNode(t)
	r.fetch(jobio.FetchResult{OK: true, Files: 14, Bytes: 3900, NewestSegment: segName(2, 7), NewestSet: recSet}, 2, real2)
	r.ag.endTLI, r.ag.history = 2, real2+"\n2\t0/8000000\tno recovery target specified\n"
	if out := r.mustRecover(); !strings.Contains(out, "reached segment "+segName(2, 7)) {
		t.Fatalf("control: output %s", out)
	}
	if in := r.input("restore"); in.TargetTimeline != 2 {
		t.Fatalf("control: the restore was told timeline %d", in.TargetTimeline)
	}
}

// The command that continues a rebuild opens the control-plane database as
// the other commands do: not with settings the client library would take
// from the environment.
func TestOffsiteRebuildContinue_RefusesClientLibrarySettingsInTheEnvironment(t *testing.T) {
	n, _ := storeNode(t)
	stuckRebuild(t, n.p, "cp", 5000)
	dbExec(t, n.p, "update cp_meta set epoch = epoch + 1")
	before := stateRow(t, n.p, "cp")
	t.Setenv("PGOPTIONS", "-c statement_timeout=1")
	code, out, errs := n.run("", "offsite", "rebuild-continue", "--subject", "cp")
	os.Unsetenv("PGOPTIONS") // the test's own sessions read the environment too
	if code != 1 || out != "" || !strings.Contains(errs, "PGOPTIONS") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
	if after := stateRow(t, n.p, "cp"); after != before {
		t.Errorf("the row changed:\n%s\n%s", before, after)
	}
}

// A link at the node directory's path is refused whatever it points at: one
// to a directory of the right owner and mode too (a temporary directory may
// be group-writable, and would then be refused for that alone).
func TestRecover_ALinkToAProperDirectoryIsNotTheNodeDirectory(t *testing.T) {
	r := newRecNode(t)
	elsewhere := t.TempDir()
	if err := os.Chmod(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, r.etc()); err != nil {
		t.Fatal(err)
	}
	r.refused("a link to a directory of the right shape", "must be a real directory of uid")
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Fatalf("written through the link: %v", ents)
	}
}

// The daemon's lock is held for the whole run, not only taken: a daemon
// cannot start while a job of the recovery runs.
func TestRecover_HoldsTheDaemonsLockForTheRun(t *testing.T) {
	r := newRecNode(t)
	asked := 0
	for _, kind := range []string{"fetch/cp", "restore/cp", "serve/cp"} {
		job := r.ag.script[kind]
		r.ag.script[kind] = func(ctx context.Context, j agent.JobSpec) (agent.JobResult, error) {
			asked++
			if lock, err := claimRunDir(r.p.AdminSock()); err == nil {
				lock.Close()
				t.Errorf("during the %s job a daemon could take the lock", j.Kind)
			}
			return job(ctx, j)
		}
	}
	r.mustRecover()
	if asked != 3 {
		t.Fatalf("control: the lock was tried in %d jobs, want 3", asked)
	}
	// Released when the run has ended.
	lock, err := claimRunDir(r.p.AdminSock())
	if err != nil {
		t.Fatalf("after the run: %v", err)
	}
	lock.Close()
}

// A promoted database whose WAL directory holds no history of a new timeline
// is no pass: where replay ended is not known.
func TestRecover_APromotionWithoutAHistoryIsNoPass(t *testing.T) {
	r := newRecNode(t)
	serve := r.ag.script["serve/cp"]
	r.ag.script["serve/cp"] = func(ctx context.Context, j agent.JobSpec) (agent.JobResult, error) {
		wal := filepath.Join(r.p.CPProjectDir(), "data", "pg_wal")
		ents, _ := os.ReadDir(wal)
		for _, e := range ents {
			os.Remove(filepath.Join(wal, e.Name()))
		}
		return serve(ctx, j)
	}
	code, _, errs := r.recover("--accept-shortfall")
	if code != 1 || !strings.Contains(errs, "where replay ended is not known") || r.opens != 0 {
		t.Fatalf("exit %d, the restored database opened %d times, stderr %q", code, r.opens, errs)
	}
}

// The count of a shortfall is in segments, also across the position where
// the high half of a segment's number changes (every 256 segments of 16 MiB).
func TestRecover_ShortfallCountsSegmentsAcrossTheHighHalf(t *testing.T) {
	r := newRecNode(t)
	r.fetch(jobio.FetchResult{OK: true, Files: 12, Bytes: 3400, NewestSegment: "000000010000000100000000", NewestSet: recSet})
	r.replayed(1, 0xFF) // replay ended in 0000000100000000000000FF, the segment before
	code, _, errs := r.recover()
	if code != 1 || !strings.Contains(errs, "replay ended in segment 0000000100000000000000FF") || !strings.Contains(errs, ": 1 segments were not replayed") {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
}

// A finish that fails leaves the run unfinished: the recovery start is
// stopped all the same, and the marker stays for the next run.
func TestRecover_AFailedFinishStillStopsTheRecoveryStart(t *testing.T) {
	r := newRecNode(t)
	r.ag.fail["finish"] = errors.New("forced: finish")
	code, _, errs := r.recover()
	if code != 1 || !strings.Contains(errs, "forced: finish") {
		t.Fatalf("exit %d, %q", code, errs)
	}
	if last := r.ag.calls[len(r.ag.calls)-1]; last != "recovery-stop" || !exists(r.p.CPRestoring()) {
		t.Fatalf("after a failed finish the last call is %q; calls %v", last, r.ag.calls)
	}
}

// stopCtx records the context the recovery start is stopped with.
type stopCtx struct {
	*recAgent
	errs []error
}

func (s *stopCtx) StopControlPlaneRecovery(ctx context.Context) error {
	s.errs = append(s.errs, ctx.Err())
	return s.recAgent.StopControlPlaneRecovery(ctx)
}

// A signal ends the run; the recovery start is then stopped with a context
// that has not ended, or nothing would stop it.
func TestRecover_ASignalStillStopsTheRecoveryStart(t *testing.T) {
	r := newRecNode(t)
	ag := &stopCtx{recAgent: r.ag}
	newRecoverAgent = func(c nodecfg.Config) recoverAgent { r.ag.cfg = c; return ag }
	r.ag.promoted, r.ag.recovering = false, true // replaying until the signal
	r.ag.script["serve/cp"] = func(ctx context.Context, _ agent.JobSpec) (agent.JobResult, error) {
		// The command has asked for SIGTERM by now: it is delivered to its context.
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Error(err)
		}
		<-ctx.Done()
		return agent.JobResult{ExitCode: 143}, ctx.Err()
	}
	code, _, _ := r.recover()
	if code != 1 || !r.ag.has("recovery-start") {
		t.Fatalf("exit %d, calls %v", code, r.ag.calls)
	}
	if len(ag.errs) == 0 || ag.errs[len(ag.errs)-1] != nil {
		t.Fatalf("the recovery start was stopped with contexts %v, want a live one last", ag.errs)
	}
	if last := r.ag.calls[len(r.ag.calls)-1]; last != "recovery-stop" {
		t.Fatalf("the last call is %q; calls %v", last, r.ag.calls)
	}
}

// An escrow file is read as a regular file within its bound, whatever the
// path names.
func TestRecover_AnEscrowFileIsReadWithinItsBound(t *testing.T) {
	r := newRecNode(t)
	big := filepath.Join(r.dir, "big.json")
	if err := os.WriteFile(big, make([]byte, maxPairFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := r.run("", "recover", "--escrow", big); code != 1 || out != "" || !strings.Contains(errs, "is larger than") {
		t.Fatalf("an oversized file: exit %d, %q", code, errs)
	}
	if code, _, errs := r.run("", "recover", "--escrow", r.dir); code != 1 || !strings.Contains(errs, "is not a regular file") {
		t.Fatalf("a directory: exit %d, %q", code, errs)
	}
	if len(r.ag.calls) != 0 || exists(r.etc()) {
		t.Fatalf("something was done: %v", r.ag.calls)
	}
}

// A load that failed because its time ran out is still a load that failed,
// not a busy lock.
func TestOffsiteCheck_ALoadThatTimedOutIsNotABusyLock(t *testing.T) {
	c := newCheckNode(t)
	c.instErr = fmt.Errorf("nft: %w: %w", nft.ErrUnverified, context.DeadlineExceeded)
	code, _, errs := c.run("", "offsite", "check")
	if code != 1 || !strings.Contains(errs, "the ruleset could not be loaded") || strings.Contains(errs, "busy") {
		t.Fatalf("exit %d, %q", code, errs)
	}
}

// A comment in the promoted history is no switch line, whatever it quotes.
func TestRecover_ACommentInTheHistoryIsNoSwitchLine(t *testing.T) {
	r := newRecNode(t)
	r.ag.history = "1\t0/A000000\tno recovery target specified\n# was 1\t0/3000000\tbefore\n"
	if out := r.mustRecover(); !strings.Contains(out, "reached segment "+segName(1, 9)) {
		t.Fatalf("output %s", out)
	}
}

// A declaration on the node that addresses the store in the other style
// names another location too.
func TestRecover_ADeclarationOfTheOtherAddressingStyleIsRefused(t *testing.T) {
	r := newRecNode(t)
	if err := os.Mkdir(r.etc(), 0o700); err != nil {
		t.Fatal(err)
	}
	d := r.d
	d.PathStyle = !d.PathStyle
	if err := offsite.Save(r.p, r.k, d); err != nil {
		t.Fatal(err)
	}
	r.refused("the other addressing style", "names another control-plane location than the escrow document")
}

// lateKill fails the removal of the job containers once the finish has been
// tried: the removal of an unfinished run's clean-up.
type lateKill struct {
	*recAgent
	err error
}

func (l *lateKill) KillJobs(ctx context.Context, subject string) error {
	if l.recAgent.has("finish") {
		l.recAgent.KillJobs(ctx, subject)
		return l.err
	}
	return l.recAgent.KillJobs(ctx, subject)
}

// The clean-up's own warnings are scrubbed like every other line: the one
// about the job containers too.
func TestRecover_AFailedRemovalOfTheJobContainersShowsNoSecret(t *testing.T) {
	r := newRecNode(t)
	ag := &lateKill{recAgent: r.ag, err: errors.New("docker: env PGBACKREST_REPO1_CIPHER_PASS=" + r.pass)}
	newRecoverAgent = func(c nodecfg.Config) recoverAgent { r.ag.cfg = c; return ag }
	r.ag.fail["finish"] = errors.New("forced: finish")
	code, out, errs := r.recover()
	if code != 1 || strings.Contains(out+errs, r.pass) || !strings.Contains(errs, "removing the control plane's job containers: docker: env PGBACKREST_REPO1_CIPHER_PASS=[secret]") {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
}

// The recovery opens the database of its own marked restore; the commands
// that must not see an unchecked database are refused by that same marker.
func TestRecover_OpensTheDatabaseOfItsOwnMarkedRestore(t *testing.T) {
	n, _ := storeNode(t)
	if err := os.WriteFile(n.p.CPRestoring(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(n.p.CPRestoring()) })
	st, err := openRecovered(context.Background())
	if err != nil {
		t.Fatalf("the recovery's own opening: %v", err)
	}
	st.Close()
	if st, err := openCPStore(context.Background()); err == nil {
		st.Close()
		t.Fatal("control: the guarded opening passed a marked restore")
	}
}

// fork is a history's line: timeline tli ends at position pos.
func fork(tli int, pos uint64) string {
	return fmt.Sprintf("%d\t%X/%X\tno recovery target specified\n", tli, pos>>32, pos&0xFFFFFFFF)
}

// window is a store a node was lost in right after a recovery: the newest
// segment 9 on timeline 1, the history of timeline 2 that the lost node
// uploaded, forking inside segment 9, and no segment of timeline 2. The
// recovery start follows that history and ends replay at its fork.
func window(t *testing.T) *recNode {
	r := newRecNode(t)
	r.fetch(jobio.FetchResult{OK: true, Files: 13, Bytes: 3500, NewestSegment: segName(1, 9), NewestSet: recSet}, 2, fork(1, 9<<24+0x800000))
	r.ag.endTLI, r.ag.history = 2, fork(1, 9<<24+0x800000)+fork(2, 9<<24+0x800000)
	return r
}

// The restore job's target is the highest fetched history not above the
// newest segment's timeline, continued upward through each next timeline
// whose history was fetched; a gap ends the climb.
func TestRecover_TheRestoreTargetClimbsThroughEachNextHistoryFetched(t *testing.T) {
	h := "1\t0/9800000\tx\n"
	for what, tc := range map[string]struct {
		newest    string
		histories []any
		segTLs    []int
		want      int
	}{
		"the next one":                         {segName(1, 9), []any{2, h}, nil, 2},
		"the next two":                         {segName(1, 9), []any{2, h, 3, h}, nil, 3},
		"a gap after the next":                 {segName(1, 9), []any{2, h, 4, h}, nil, 2},
		"a gap before":                         {segName(1, 9), []any{3, h}, nil, 1},
		"far above":                            {segName(1, 9), []any{0x10001, h}, nil, 1},
		"the next, then far above":             {segName(1, 9), []any{2, h, 0xFFFFFFFF, h}, nil, 2},
		"from an older one":                    {segName(3, 9), []any{2, h, 4, h}, nil, 2},
		"from its own":                         {segName(2, 9), []any{2, h, 3, h}, nil, 3},
		"a tie in the newest segment's number": {segName(1, 9), []any{2, h}, []int{2}, 2},
	} {
		r := newRecNode(t)
		r.fetch(jobio.FetchResult{OK: true, Files: 13, Bytes: 3500, NewestSegment: tc.newest, NewestSet: recSet}, tc.histories...)
		r.segTLs = tc.segTLs
		r.replayed(7, 9)
		r.recover()
		if in := r.input("restore"); in.Mode != "standby" || in.TargetTimeline != tc.want {
			t.Errorf("%s: the restore job's input %+v, want timeline %d", what, in, tc.want)
		}
	}
	// The highest timeline there can be ends the climb without wrapping round.
	if got := restoreTimeline(segName(1, 9), []uint32{0, 1, 2, 0xFFFFFFFE, 0xFFFFFFFF}); got != 2 {
		t.Fatalf("got %d", got)
	}
	if got := restoreTimeline("FFFFFFFE0000000000000009", []uint32{0, 0xFFFFFFFE, 0xFFFFFFFF}); got != 0xFFFFFFFF {
		t.Fatalf("got %d", got)
	}
}

// A node lost after its promotion's history reached the store and before a
// segment of that timeline did: the recovery follows that history and
// finishes without a flag, says what it followed, and enters the new epoch
// once.
func TestRecover_TheHonestWindowRecoversWithoutAFlag(t *testing.T) {
	r := window(t)
	out := r.mustRecover()
	want := "supapaced recover: timeline 2: a node recovered from this store onto it, and nothing that node did afterwards is in the store; this recovery takes timeline 3\n"
	if !strings.Contains(out, want) || strings.Contains(out, "shortfall") || strings.Contains(out, "past its fork") {
		t.Fatalf("output %s", out)
	}
	if len(r.db.floors) != 1 || !r.ag.has("finish") || r.input("restore").TargetTimeline != 2 {
		t.Fatalf("calls %v, floors %v", r.ag.calls, r.db.floors)
	}
	// The reached segment is on timeline 2, of which the store holds no
	// segment: it is said by number, the timeline apart.
	if !strings.Contains(out, "reached segment 0000000000000009 (timeline 2, which has no segment in the store)") {
		t.Fatalf("output %s", out)
	}
	// The line comes before the report.
	if strings.Index(out, want) > strings.Index(out, "recovered point") {
		t.Fatalf("the line follows the report: %s", out)
	}
}

// The new epoch is the greater of the restored one plus one and the promoted
// timeline's number; the report names the numbers passed over.
func TestRecover_TheNewEpochIsThePromotedTimelinesNumber(t *testing.T) {
	r := window(t)
	r.db.epoch = 1
	out := r.mustRecover()
	if fmt.Sprint(r.db.epochs) != "[3]" || r.db.epoch != 3 ||
		!strings.Contains(out, ", new epoch 3 (epoch 2 was passed over: a recovery from this store that did not reach it took it)\n") {
		t.Fatalf("floors %v, epoch %d: %s", r.db.epochs, r.db.epoch, out)
	}
	// Two numbers passed over.
	r = window(t)
	r.fetch(jobio.FetchResult{OK: true, Files: 13, Bytes: 3500, NewestSegment: segName(1, 9), NewestSet: recSet},
		2, fork(1, 9<<24+0x800000), 3, fork(1, 9<<24+0x800000)+fork(2, 9<<24+0x800000))
	r.ag.endTLI, r.ag.history = 3, fork(1, 9<<24+0x800000)+fork(2, 9<<24+0x800000)+fork(3, 9<<24+0x800000)
	r.db.epoch = 1
	if out := r.mustRecover(); r.db.epoch != 4 || !strings.Contains(out, ", new epoch 4 (epochs 2 to 3 were passed over: recoveries from this store that did not reach it took them)\n") {
		t.Fatalf("epoch %d: %s", r.db.epoch, out)
	}
	// Restored epoch 4, promoted timeline 3: epoch 5, nothing passed over.
	r = window(t)
	out = r.mustRecover()
	if fmt.Sprint(r.db.epochs) != "[3]" || r.db.epoch != 5 || !strings.Contains(out, ", new epoch 5\n") || strings.Contains(out, "passed over") {
		t.Fatalf("floors %v, epoch %d: %s", r.db.epochs, r.db.epoch, out)
	}
	// A restored epoch that cannot be read stops the run before the new one.
	r = window(t)
	r.db.fail["read-epoch"] = errors.New("forced: epoch")
	if code, _, errs := r.recover(); code != 1 || !strings.Contains(errs, "forced: epoch") || len(r.db.floors) != 0 {
		t.Fatalf("exit %d, %q, %d calls", code, errs, len(r.db.floors))
	}
}

// A followed history whose fork lies before a fetched segment: replay ends
// at the fork, so the segment beyond it — a copy, or anything the server
// rejects — is a shortfall, never replay beyond the fork.
func TestRecover_ACopiedSegmentBeyondAForkIsAShortfallNotAnExtension(t *testing.T) {
	r := window(t)
	r.fetch(jobio.FetchResult{OK: true, Files: 14, Bytes: 3600, NewestSegment: segName(1, 10), NewestSet: recSet}, 2, fork(1, 9<<24+0x800000))
	errs := r.stopped("a copied segment beyond the fork")
	for _, want := range []string{"shortfall:", "replay ended in segment 0000000000000009 (timeline 2, which has no segment in the store)", segName(1, 10), ": 1 segments were not replayed"} {
		if !strings.Contains(errs, want) {
			t.Errorf("the message lacks %q: %s", want, errs)
		}
	}
	out := r.mustRecover("--accept-shortfall")
	if !strings.Contains(out, "shortfall accepted") || strings.Contains(out, "past its fork") || !strings.Contains(out, "timeline 2: a node recovered") {
		t.Fatalf("output %s", out)
	}
}

// A copy of an older history under the next name, altered within a block so
// that the server still takes it: replay follows it, and the history the
// promotion writes leaves out a timeline — the order check's denial, which
// no flag passes, with nothing written.
func TestRecover_AnAlteredHistoryTheServerAcceptsIsADenialThroughTheGap(t *testing.T) {
	real2 := fork(1, 6<<24)
	for _, args := range [][]string{nil, {"--accept-shortfall"}} {
		r := newRecNode(t)
		// The newest segment on timeline 2; under the name of timeline 3 the
		// history of timeline 2, altered.
		r.fetch(jobio.FetchResult{OK: true, Files: 15, Bytes: 4000, NewestSegment: segName(2, 9), NewestSet: recSet}, 2, real2, 3, fork(1, 6<<24+0x10))
		r.ag.endTLI, r.ag.history = 3, fork(1, 6<<24+0x10)+fork(3, 10<<24)
		errs := r.stopped(fmt.Sprint("an altered history ", args), args...)
		if !strings.Contains(errs, "does not name every timeline below its own") || !strings.Contains(errs, "the store denies this recovery") ||
			strings.Contains(errs, "shortfall:") || strings.Contains(errs, "exited before it promoted") {
			t.Fatalf("%v: %q", args, errs)
		}
		if in := r.input("restore"); in.TargetTimeline != 3 {
			t.Fatalf("%v: the restore job was told timeline %d", args, in.TargetTimeline)
		}
	}
	// Control: the honest history of timeline 3, which names timeline 2.
	r := newRecNode(t)
	r.fetch(jobio.FetchResult{OK: true, Files: 15, Bytes: 4000, NewestSegment: segName(2, 9), NewestSet: recSet}, 2, real2, 3, real2+fork(2, 9<<24+0x800000))
	r.ag.endTLI, r.ag.history = 3, real2+fork(2, 9<<24+0x800000)+fork(3, 9<<24+0x800000)
	r.mustRecover()
}

// A history the server refuses stops it before it promotes: the other
// denial, with its own text.
func TestRecover_AHistoryTheServerRefusesIsADenialBeforePromotion(t *testing.T) {
	for _, args := range [][]string{nil, {"--accept-shortfall"}} {
		r := window(t)
		r.fetch(jobio.FetchResult{OK: true, Files: 13, Bytes: 3500, NewestSegment: segName(1, 9), NewestSet: recSet}, 2, "2\t0/1\tnumbers that do not rise\n1\t0/9800000\tx\n")
		r.ag.promoted = false
		r.serve(&jobio.ServeResult{OK: true, Served: 9, Last: "00000002.history", LastSegment: segName(1, 9)})
		errs := r.stopped(fmt.Sprint("a refused history ", args), args...)
		if !strings.Contains(errs, "exited before it promoted") || !strings.Contains(errs, "the last request the serve job answered was 00000002.history") ||
			!strings.Contains(errs, "the store denies this recovery") || strings.Contains(errs, "does not name every timeline") || strings.Contains(errs, "shortfall:") {
			t.Fatalf("%v: %q", args, errs)
		}
		if in := r.input("restore"); in.TargetTimeline != 2 {
			t.Fatalf("%v: the restore job was told timeline %d", args, in.TargetTimeline)
		}
	}
}

// Where a timeline followed without a segment of it ended later than it
// began, replay went on in the older timeline's WAL past its fork: a line
// names the timeline and the segment. With a segment of that timeline in the
// store, or with equal positions, nothing is said.
func TestRecover_SaysWhenReplayWentBeyondAFork(t *testing.T) {
	beyond := "supapaced recover: timeline 2: replay went on past its fork in the older timeline's WAL, to segment 000000000000000B; " +
		"that WAL was written by a second writer and is now part of the recovered state\n"
	r := window(t)
	r.fetch(jobio.FetchResult{OK: true, Files: 15, Bytes: 4000, NewestSegment: segName(1, 11), NewestSet: recSet}, 2, fork(1, 9<<24+0x800000))
	r.ag.history = fork(1, 9<<24+0x800000) + fork(2, 12<<24)
	if out := r.mustRecover(); !strings.Contains(out, beyond) || strings.Contains(out, "shortfall") {
		t.Fatalf("output %s", out)
	}
	// A segment directory of timeline 2 in the store: its own WAL, no line.
	r = window(t)
	r.fetch(jobio.FetchResult{OK: true, Files: 15, Bytes: 4000, NewestSegment: segName(1, 11), NewestSet: recSet}, 2, fork(1, 9<<24+0x800000))
	r.segTLs = []int{2}
	r.ag.history = fork(1, 9<<24+0x800000) + fork(2, 12<<24)
	if out := r.mustRecover(); strings.Contains(out, "past its fork") || strings.Contains(out, "timeline 2: a node") || !strings.Contains(out, "reached segment "+segName(2, 11)) {
		t.Fatalf("own segments: %s", out)
	}
	// Equal positions: replay ended at the fork.
	r = window(t)
	if out := r.mustRecover(); strings.Contains(out, "past its fork") {
		t.Fatalf("equal positions: %s", out)
	}
	// A timeline in the middle whose recorded end lies past where this run's
	// replay ended: the segment is clamped to this run's end.
	r = newRecNode(t)
	r.fetch(jobio.FetchResult{OK: true, Files: 15, Bytes: 4000, NewestSegment: segName(1, 9), NewestSet: recSet},
		2, fork(1, 9<<24+0x800000), 3, fork(1, 9<<24+0x800000)+fork(2, 14<<24))
	r.ag.endTLI, r.ag.history = 3, fork(1, 9<<24+0x800000)+fork(2, 14<<24)+fork(3, 10<<24)
	if out := r.mustRecover(); !strings.Contains(out, "timeline 2: replay went on past its fork in the older timeline's WAL, to segment 0000000000000009;") {
		t.Fatalf("clamped: %s", out)
	}
}

// Each timeline followed without a segment of it has its line, in order.
func TestRecover_OneLineForEachTimelineFollowedWithoutASegment(t *testing.T) {
	r := newRecNode(t)
	p := fork(1, 9<<24+0x800000)
	r.fetch(jobio.FetchResult{OK: true, Files: 15, Bytes: 4000, NewestSegment: segName(1, 9), NewestSet: recSet}, 2, p, 3, p+fork(2, 9<<24+0x800000))
	r.ag.endTLI, r.ag.history = 3, p+fork(2, 9<<24+0x800000)+fork(3, 9<<24+0x800000)
	out := r.mustRecover()
	l2 := strings.Index(out, "supapaced recover: timeline 2: a node recovered from this store onto it, and nothing that node did afterwards is in the store; this recovery takes timeline 4\n")
	l3 := strings.Index(out, "supapaced recover: timeline 3: a node recovered from this store onto it, and nothing that node did afterwards is in the store; this recovery takes timeline 4\n")
	if l2 < 0 || l3 < l2 || strings.Count(out, "a node recovered from this store") != 2 || strings.Contains(out, "timeline 1:") {
		t.Fatalf("output %s", out)
	}
	if r.input("restore").TargetTimeline != 3 || fmt.Sprint(r.db.epochs) != "[4]" {
		t.Fatalf("target %d, floors %v", r.input("restore").TargetTimeline, r.db.epochs)
	}
}

// Two recoveries run from one state of the store, each into a fresh restored
// database, promote to the same timeline and take the same epoch: the
// number does not keep them apart, the procedure must.
func TestRecover_TwoRecoveriesFromOneStoreStateTakeTheSameEpoch(t *testing.T) {
	var epochs []int64
	for range 2 {
		r := window(t)
		r.db.epoch = 1
		out := r.mustRecover()
		if !strings.Contains(out, "this recovery takes timeline 3") {
			t.Fatalf("output %s", out)
		}
		epochs = append(epochs, r.db.epoch)
	}
	if epochs[0] != 3 || epochs[1] != 3 {
		t.Fatalf("epochs %v", epochs)
	}
}

// The store names the histories, as many as a listing holds: a long run of
// next timelines is climbed in one step a name, not in a search of all the
// names for each.
func TestRecover_ALongRunOfNextHistoriesIsClimbedInOnePass(t *testing.T) {
	const n = 1 << 20
	histories := make([]uint32, 0, n)
	for i := n + 1; i >= 2; i-- { // highest first: nothing found early
		histories = append(histories, uint32(i))
	}
	done := make(chan int, 1)
	go func() { done <- restoreTimeline(segName(1, 9), histories) }()
	select {
	case got := <-done:
		if got != n+1 {
			t.Fatalf("got %d, want %d", got, n+1)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the climb through %d next histories did not end in 30 s", n)
	}
}
