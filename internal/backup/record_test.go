package backup

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/bkjob"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/repl"
	"github.com/Amphoze/supapace/internal/store"
)

// push runs one push of ref whose result is v.
func (e *env) push(ref string, res agent.JobResult) jobRow {
	e.t.Helper()
	e.ag.setScript("push", func(context.Context, agent.JobSpec) (agent.JobResult, error) { return res, nil })
	id := e.submit(ref, "push")
	if !e.turn("push") {
		e.t.Fatal("not picked")
	}
	return e.job(id)
}

func (e *env) state(ref string) store.BackupState {
	e.t.Helper()
	bs, err := e.st.GetBackupState(context.Background(), ref)
	must(e.t, err)
	return bs
}

func TestRecord_PushUpdatesLagOnlyWhenComplete(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	p := okPush()
	p.Complete = false
	e.push(ref, agent.JobResult{Result: line(p)})
	if bs := e.state(ref); bs.LastPushOK != nil || bs.SpoolEntries == nil || *bs.SpoolEntries != 2 {
		t.Fatalf("after an incomplete push: last ok %v, spool %v", bs.LastPushOK, bs.SpoolEntries)
	}
	e.push(ref, agent.JobResult{Result: line(okPush())})
	if bs := e.state(ref); bs.LastPushOK == nil {
		t.Fatal("a complete push did not update the push lag")
	}
}

func TestRecord_PushStoresQuotaUse(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	e.ag.quota = agent.QuotaUse{DiskUsedKB: 11, DiskHardKB: 22, RepoUsedKB: 33, RepoHardKB: 44}
	e.push(ref, agent.JobResult{Result: line(okPush())})
	bs := e.state(ref)
	if bs.DiskUsedKB == nil || *bs.DiskUsedKB != 11 || *bs.DiskHardKB != 22 || *bs.RepoUsedKB != 33 || *bs.RepoHardKB != 44 || bs.QuotaAt == nil {
		t.Fatalf("quota not stored: %+v", bs)
	}
	uid := e.pr.specs[ref].UID
	if !strings.Contains(strings.Join(e.ag.called(), ","), "QuotaUse "+strconv.Itoa(uid)) {
		t.Fatalf("calls %q: the quota must be read for the project's uid", e.ag.called())
	}
}

func TestRecord_PushRepositoryQuotaRaisesItsNotice(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	if got := e.push(ref, agent.JobResult{ExitCode: 1, Result: failLine("repository", "x")}); got.Code != "repository" {
		t.Fatalf("job %+v", got)
	}
	if n := e.notices(ref, "repo-quota-full"); n != 0 {
		t.Fatal("notice for another failure (control)")
	}
	if got := e.push(ref, agent.JobResult{ExitCode: 1, Result: failLine("repository_quota", "quota exceeded")}); got.Code != "repository_quota" {
		t.Fatalf("job %+v", got)
	}
	if n := e.notices(ref, "repo-quota-full"); n != 1 {
		t.Fatalf("%d repo-quota-full notices", n)
	}
}

func TestRecord_PushNewestIsTheHighestTimelinesEntry(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	_, err := e.db.Exec(context.Background(), `insert into backup_timeline (subject, tli, state, launch) values ($1, 2, 'recorded', 1), ($1, 3, 'abandoned', 0)`, ref)
	must(t, err)
	p := okPush()
	p.Newest = map[string]string{"00000001": "0000000100000000000000FF", "00000003": "000000030000000000000002", "00000002": "000000020000000000000010"}
	e.push(ref, agent.JobResult{Result: line(p)})
	if bs := e.state(ref); bs.NewestSegment != "000000030000000000000002" {
		t.Fatalf("newest segment %q", bs.NewestSegment)
	}
}

func TestRecord_DoneSeedSetsSeededAt(t *testing.T) {
	e := newEnv(t)
	ref := e.project("restoring")
	_, id := e.parked(ref, "seed", "")
	e.turn("backup")
	if bs := e.state(ref); e.job(id).State != "done" || bs.SeededAt == nil || !bs.SeededAt.Equal(e.clock.Now().Truncate(time.Microsecond)) {
		t.Fatalf("job %+v, seeded at %v", e.job(id), bs.SeededAt)
	}
}

func TestRecord_QuarantineMakesGapNoticeForcedFull(t *testing.T) {
	e := newEnv(t)
	quarantining(e)
	ref := e.project("active")
	e.submit(ref, "push")
	e.turn("push")
	gaps, _, err := e.st.ListGaps(context.Background(), ref)
	must(t, err)
	if len(gaps) != 1 || gaps[0].Cause != "quarantine" || gaps[0].First != "000000030000000000000001" {
		t.Fatalf("gaps %+v", gaps)
	}
	if e.notices(ref, "quarantine") != 1 || e.jobs(ref, "backup") != 1 {
		t.Fatalf("notices %d, forced fulls %d", e.notices(ref, "quarantine"), e.jobs(ref, "backup"))
	}
}

func TestRecord_BackupMakesSet_LabelValidated(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	e.ag.setScript("backup", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
		return agent.JobResult{Result: line(okBackup())}, nil
	})
	id := e.submit(ref, "backup")
	e.turn("backup")
	sets, err := e.st.ListSets(context.Background(), ref)
	must(t, err)
	if len(sets) != 1 || sets[0].Label != "20261118-104332F" || sets[0].JobID != id || sets[0].TLI != 1 {
		t.Fatalf("sets %+v", sets)
	}
	for _, bad := range []func(*jobio.BackupResult){
		func(b *jobio.BackupResult) { b.Label = "20261118-104333F/../x" },
		func(b *jobio.BackupResult) { b.Label = "20261118-104333D" },
		func(b *jobio.BackupResult) { b.StopSegment = "00000001000000000000000g" },
		func(b *jobio.BackupResult) { b.StartLSN = "0/4000028; x" },
		func(b *jobio.BackupResult) { b.Timeline = 0 },
		func(b *jobio.BackupResult) { b.Timeline = 1 << 31 },
		func(b *jobio.BackupResult) { b.StartSegment = "0000000100000000000000" },
	} {
		b := okBackup()
		b.Label = "20261119-000000F"
		b.Push.SpoolEntries = 99 // a refused result records nothing, its push neither
		bad(&b)
		e.ag.setScript("backup", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
			return agent.JobResult{Result: line(b)}, nil
		})
		id := e.submit(ref, "backup")
		e.turn("backup")
		sets, _ := e.st.ListSets(context.Background(), ref)
		if got := e.job(id); got.Code != "crashed" || len(sets) != 1 || *e.state(ref).SpoolEntries != 2 {
			t.Fatalf("%+v: job %+v, %d sets", b, got, len(sets))
		}
	}
}

func TestRecord_StanzaMarksTimelineOne(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	_, err := e.db.Exec(context.Background(), `delete from backup_timeline where subject = $1`, ref)
	must(t, err)
	_, err = e.db.Exec(context.Background(), `update backup_state set stanza_created = false where subject = $1`, ref)
	must(t, err)
	// No timeline is admitted before the stanza exists: the push names none.
	e.ag.setScript("stanza-create", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
		p := okPush()
		p.Newest = map[string]string{}
		return agent.JobResult{Result: line(jobio.CheckJobResult{OK: true, Push: &p})}, nil
	})
	_, id := e.parked(ref, "stanza-create", "")
	e.turn("backup")
	tls, err := e.st.Timelines(context.Background(), ref)
	must(t, err)
	if e.job(id).State != "done" || !e.state(ref).StanzaCreated || len(tls) != 1 || tls[0].TLI != 1 || tls[0].State != "recorded" {
		t.Fatalf("job %+v, timelines %+v", e.job(id), tls)
	}
}

// The cluster archives its first segments before its stanza exists, and the
// job that makes the stanza pushes them. That job admits the first timeline,
// whose row is written only when the job is recorded: without it the push
// sets every one of those segments aside and a fresh project starts with gaps.
// Control: every other kind admits exactly the rows, none before the stanza.
func TestRecord_StanzaCreateAdmitsTheFirstTimelineForItsOwnPush(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	fresh := func() {
		t.Helper()
		_, err := e.db.Exec(context.Background(), `delete from backup_timeline where subject = $1`, ref)
		must(t, err)
		_, err = e.db.Exec(context.Background(), `update backup_state set stanza_created = false where subject = $1`, ref)
		must(t, err)
	}
	fresh()
	var admitted []uint32
	e.ag.setScript("stanza-create", func(_ context.Context, s agent.JobSpec) (agent.JobResult, error) {
		in, err := jobio.ParseInput(s.Input)
		if err != nil {
			return agent.JobResult{}, err
		}
		admitted = in.Timelines
		p := okPush()
		p.Pushed, p.Newest = 2, map[string]string{"00000001": "000000010000000000000002"}
		return agent.JobResult{Result: line(jobio.CheckJobResult{OK: true, Push: &p})}, nil
	})
	_, id := e.parked(ref, "stanza-create", "")
	e.turn("backup")
	if len(admitted) != 1 || admitted[0] != 1 {
		t.Fatalf("the stanza's job admitted %v, want timeline 1", admitted)
	}
	tls, err := e.st.Timelines(context.Background(), ref)
	must(t, err)
	if j := e.job(id); j.State != "done" || !e.state(ref).StanzaCreated || len(tls) != 1 || tls[0].TLI != 1 || e.state(ref).NewestSegment != "000000010000000000000002" {
		t.Fatalf("job %+v, timelines %+v, newest %q: the push of the first timeline must be recorded", j, tls, e.state(ref).NewestSegment)
	}
	if n := e.count(`select count(*) from backup_notice where subject = $1 and code = 'quarantine'`, ref); n != 0 {
		t.Fatalf("%d quarantine notices", n)
	}
	// Control: with no row, no other kind admits a timeline, and a push
	// result that names one is refused.
	fresh()
	for _, kind := range []string{"push", "backup", "check"} {
		in, err := jobio.ParseInput(e.spec(ref, kind).Input)
		must(t, err)
		if in.Timelines == nil || len(in.Timelines) != 0 {
			t.Fatalf("%s before the stanza admits %v, want none", kind, in.Timelines)
		}
	}
	if got := e.push(ref, agent.JobResult{Result: okLine("push")}); got.Code != "crashed" {
		t.Fatalf("a push naming a timeline that is not admitted: %+v", got)
	}
}

func TestRecord_StoresTheReEncodedValueNeverTheRawLine(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	raw := `{ "ok":true, "complete":true, "pushed":1, "newest":{"00000001":"000000010000000000000003"},` +
		` "spool_entries":1, "spool_bytes":5, "spool_oldest":"2026-11-18T10:00:00+00:00", "histories":[] }` + "\n"
	got := e.push(ref, agent.JobResult{Result: []byte(raw)})
	if got.State != "done" || strings.Contains(string(got.Result), "+00:00") || !strings.Contains(string(got.Result), `"2026-11-18T10:00:00Z"`) {
		t.Fatalf("stored %s", got.Result)
	}
	for _, l := range []string{
		`{"ok":true,"complete":true,"complete":false}`,
		`{"ok":true,"Complete":true}`,
	} {
		if got := e.push(ref, agent.JobResult{Result: []byte(l + "\n")}); got.Code != "crashed" || got.Result != nil {
			t.Fatalf("%s: job %+v", l, got)
		}
	}
}

func TestRecord_NewestKeysAndValuesAreShapeChecked(t *testing.T) {
	for name, newest := range map[string]map[string]string{
		"hex case":       {"0000000a": "0000000A0000000000000003", "0000000A": "0000000A0000000000000004"},
		"lower-case key": {"0000000a": "0000000A0000000000000003"},
		"other timeline": {"00000001": "000000020000000000000003"},
		"not a segment":  {"00000001": "00000001.history"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			ref := e.project("active")
			p := okPush()
			p.Newest = newest
			if got := e.push(ref, agent.JobResult{Result: line(p)}); got.Code != "crashed" {
				t.Fatalf("job %+v", got)
			}
			if bs := e.state(ref); bs.SpoolEntries != nil || bs.NewestSegment != "" {
				t.Fatalf("recorded although refused: %+v", bs)
			}
		})
	}
}

func TestRecord_PushWithAnUnknownGapCauseOrAMalformedSegmentIsCrashed(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	p := okPush()
	p.Quarantined = []jobio.Quarantined{{Name: "000000010000000000000009", Reason: "spool-drop"}}
	if got := e.push(ref, agent.JobResult{Result: line(p)}); got.Code != "crashed" {
		t.Fatalf("unknown reason: %+v", got)
	}
	p = okPush()
	p.Newest = map[string]string{"00000001": "00000001000000000000003"}
	if got := e.push(ref, agent.JobResult{Result: line(p)}); got.Code != "crashed" {
		t.Fatalf("malformed segment: %+v", got)
	}
	if bs := e.state(ref); bs.SpoolEntries != nil {
		t.Fatal("a refused push was recorded")
	}
	gaps, _, _ := e.st.ListGaps(context.Background(), ref)
	if len(gaps) != 0 {
		t.Fatalf("gaps %+v", gaps)
	}
}

// A kind whose program is known takes only its program's failure codes: any
// other, a code another kind may report among them, is recorded crashed. A
// kind without one keeps the rule that refuses the runner's own codes.
func TestRecord_PushFailureCodesAreItsProgramsOnly(t *testing.T) {
	e := newEnv(t)
	ref := e.project("active")
	codes, ok := bkjob.Codes("push")
	if !ok || len(codes) == 0 {
		t.Fatal("control: the push program lists no codes")
	}
	for _, code := range codes {
		if got := e.push(ref, agent.JobResult{ExitCode: 1, Result: failLine(code, "x")}); got.Code != code {
			t.Errorf("the push program's own %q was recorded %+v", code, got)
		}
	}
	for _, code := range []string{"login", "archive_timeout", "missing", "timeline_conflict", "cancelled", "made-up"} {
		if got := e.push(ref, agent.JobResult{ExitCode: 1, Result: failLine(code, "x")}); got.Code != "crashed" {
			t.Errorf("a push claiming %q was recorded %+v", code, got)
		}
	}
	// check lists its program's codes now: its own pass, a push's or a made-up one does not.
	if got := e.runWith("check", agent.JobResult{ExitCode: 1, Result: failLine("login", "x")}, nil); got.Code != "login" {
		t.Errorf("check's own login: %+v", got)
	}
	for _, code := range []string{"made-up", "repository_quota"} {
		if got := e.runWith("check", agent.JobResult{ExitCode: 1, Result: failLine(code, "x")}, nil); got.Code != "crashed" {
			t.Errorf("a check claiming %q: %+v", code, got)
		}
	}
	// A kind whose program lists no codes keeps the deny-list of the runner's own.
	if _, listed := bkjob.Codes("no-such-kind"); listed || repl.Codes("no-such-kind") != nil || !jobCode("no-such-kind", "made-up") || jobCode("no-such-kind", "cancelled") {
		t.Error("a kind without a listed program (no-such-kind) does not keep the deny-list")
	}
}

// The replication program's kinds take its codes (repl.Codes) and no other:
// a code of another kind's program is recorded crashed.
func TestRecord_ReplicationFailureCodesAreItsProgramsOnly(t *testing.T) {
	e := newEnv(t)
	pushCodes, _ := bkjob.Codes("push")
	for _, kind := range []string{"replicate", "probe"} {
		codes := repl.Codes(kind)
		if len(codes) == 0 {
			t.Fatalf("control: the program lists no codes for %s", kind)
		}
		others := append([]string{"missing", "too_large", "made-up"}, pushCodes...)
		for _, c := range repl.Codes("replicate") {
			if !slices.Contains(codes, c) {
				others = append(others, c) // probe: the copy's own index and repository
			}
		}
		for _, code := range codes {
			if got := e.r.record(context.Background(), store.Job{Kind: kind}, subject{}, agent.JobResult{ExitCode: 1, Result: failLine(code, "x")}, nil); got.state != "failed" || got.code != code {
				t.Errorf("%s: its own %q was recorded %+v", kind, code, got)
			}
		}
		others = slices.DeleteFunc(others, func(c string) bool { return slices.Contains(codes, c) })
		for _, code := range others {
			if got := e.r.record(context.Background(), store.Job{Kind: kind}, subject{}, agent.JobResult{ExitCode: 1, Result: failLine(code, "x")}, nil); got.code != "crashed" {
				t.Errorf("%s claiming %q was recorded %+v", kind, code, got)
			}
		}
	}
}

// The control plane admits every timeline — no list at all — and its stanza's
// job is given none either; only a project without a row is given the first.
func TestStanzaAdmits_TheControlPlaneKeepsEveryTimeline(t *testing.T) {
	if s := stanzaAdmits(subject{}, "stanza-create"); s.admitted != nil {
		t.Fatalf("the control plane's stanza job admits %v, want every timeline (no list)", s.admitted)
	}
	if s := stanzaAdmits(subject{admitted: []uint32{}}, "stanza-create"); len(s.admitted) != 1 || s.admitted[0] != 1 {
		t.Fatalf("a project's stanza job admits %v, want timeline 1", s.admitted)
	}
}
