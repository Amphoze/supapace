//go:build reach

package agent

// The same-location backup jobs and the job containers' device rates on a
// bare node, as root: real Docker, the kernel's io controller, the backup
// worker image, the projects and repository filesystems.

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/testdocker"
)

// rateProject makes a project's spool and repository on the node's real
// filesystems, owned by uid; removed at cleanup.
func rateProject(t *testing.T, a *Agent, ref string, uid int) (spool, repo string) {
	t.Helper()
	pd, rd := a.p.ProjectDir(ref), a.p.RepoDir(ref)
	t.Cleanup(func() { os.RemoveAll(pd); os.RemoveAll(rd) })
	for _, d := range []struct {
		path     string
		mode     os.FileMode
		uid, gid int
	}{{pd, 0o755, 0, 0}, {filepath.Join(pd, "spool"), 0o700, uid, uid}, {rd, 0o755, 0, 0}, {filepath.Join(rd, "repo"), 0o750, uid, uid}} {
		if err := os.Mkdir(d.path, d.mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(d.path, d.mode)
		if err := os.Chown(d.path, d.uid, d.gid); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(pd, "spool"), filepath.Join(rd, "repo")
}

// TestRunJob_DeviceRateHoldsOnAJobContainer: a job container writing through
// the page cache, then syncing, at ten times its device rate is held to the
// rate on the projects filesystem and on the repository filesystem; a second
// container writing beside it on the same filesystems is not.
func TestRunJob_DeviceRateHoldsOnAJobContainer(t *testing.T) {
	a := nodeAgent(t)
	ctx := context.Background()
	if err := exec.Command("docker", "image", "inspect", nodecfg.WorkerImage).Run(); err != nil {
		t.Fatalf("%s not loaded", nodecfg.WorkerImage)
	}
	if err := a.ensurePlatformDir(); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(a.p, a.p.PlatformDir(), "seccomp.json", seccompProfile, 0o444, 0, 0); err != nil {
		t.Fatal(err)
	}
	const mib, rate = 40, 4 // MiB written, MiB/s allowed
	t.Cleanup(swap(&jobIO, func(string) bklimit.IOLimits {
		return bklimit.IOLimits{ReadBPS: 1 << 30, WriteBPS: rate << 20, ReadIOPS: 100000, WriteIOPS: 100000}
	}))
	ref, uid := "jobrate"+clRandom(t, 13)[:13], 700773
	rateProject(t, a, ref, uid)
	cref := "jobrate" + clRandom(t, 13)[:13]
	cspool, crepo := rateProject(t, a, cref, uid)
	t.Cleanup(func() { a.KillJobs(context.Background(), ref) })

	in, err := jobio.MarshalInput(jobio.Input{Job: 11, Kind: "push", Subject: ref, Stanza: ref + "-1", UID: uid, Timelines: []uint32{1}})
	if err != nil {
		t.Fatal(err)
	}
	j := JobSpec{ID: 11, Subject: ref, Kind: "push", UID: uid, GID: uid, Deadline: 5 * time.Minute, Input: in,
		SecretEnv: map[string]string{passName: "a-passphrase-for-the-node-proof"},
		Env:       map[string]string{"SUPAPACE_JOBPROBE": "write", "SUPAPACE_JOBPROBE_MIB": strconv.Itoa(mib)}}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	type seconds struct{ Seconds map[string]float64 }
	var limited, free seconds
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// The second container starts once the limited one runs: the two write beside each other.
		started(t, "job-"+ref+"-push")
		name := "sp-test-bkjobs-rate"
		defer exec.Command("docker", "rm", "-f", name).Run()
		args := slices.Concat([]string{"run", "--name", name}, testdocker.Labels(t), []string{"--user", strconv.Itoa(uid) + ":" + strconv.Itoa(uid),
			"--network", "none", "-e", "SUPAPACE_JOBPROBE=write", "-e", "SUPAPACE_JOBPROBE_MIB=" + strconv.Itoa(mib),
			"-v", exe + ":/supapaced:ro", "-v", cspool + ":/spool", "-v", crepo + ":/repo", "--entrypoint", "/supapaced", nodecfg.WorkerImage})
		out, err := exec.Command("docker", args...).Output()
		if err != nil || json.Unmarshal(out, &free) != nil {
			t.Errorf("the second container: %v %s", err, out)
		}
	}()
	res, err := a.RunJob(ctx, j)
	wg.Wait()
	if err != nil || json.Unmarshal(res.Result, &limited) != nil {
		t.Fatalf("the limited job: %v %+v", err, res)
	}
	t.Logf("%d MiB written and synced at a rate of %d MiB/s: job %v, second container %v", mib, rate, limited.Seconds, free.Seconds)
	floor := 0.8 * mib / rate
	for _, fs := range []string{"spool", "repo"} {
		if limited.Seconds[fs] < floor {
			t.Errorf("%s: %d MiB at %d MiB/s took %.1f s", fs, mib, rate, limited.Seconds[fs])
		}
		if free.Seconds[fs] == 0 || free.Seconds[fs]*2 > limited.Seconds[fs] {
			t.Errorf("%s: the second container took %.1f s beside the job's %.1f s", fs, free.Seconds[fs], limited.Seconds[fs])
		}
	}
}

// opsInfo is the part of the tool's info answer these tests read.
type opsInfo []struct {
	Backup []struct {
		Label   string
		Archive struct{ Start string }
	}
}

// opsSets is the project's sets, oldest first, with their first segment.
func opsSets(t *testing.T, a *Agent, s Spec) (labels, starts []string) {
	t.Helper()
	out, err := rrJob(t, a, s, "push", "", rrAdmitAll, "pgbackrest", "--log-level-console=error", "info", "--output=json")
	rrMust(t, "info", out, err)
	var info opsInfo
	if err := json.Unmarshal([]byte(out), &info); err != nil || len(info) != 1 {
		t.Fatalf("info: %v %s", err, out)
	}
	for _, b := range info[0].Backup {
		labels, starts = append(labels, b.Label), append(starts, b.Archive.Start)
	}
	return labels, starts
}

// opsSegRE: a WAL segment's name.
var opsSegRE = regexp.MustCompile(`^[0-9A-F]{24}$`)

// opsSegments is every archived segment's name in the repository, sorted.
func opsSegments(t *testing.T, a *Agent, s Spec) []string {
	t.Helper()
	var segs []string
	filepath.WalkDir(filepath.Join(a.p.RepoDir(s.Ref), "repo", "archive"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && len(d.Name()) > 24 && opsSegRE.MatchString(d.Name()[:24]) && d.Name()[24] == '-' {
			segs = append(segs, d.Name()[:24])
		}
		return nil
	})
	slices.Sort(segs)
	return segs
}

// opsJob runs one job of kind for the project through RunJob.
func opsJob(t *testing.T, a *Agent, s Spec, kind string, id int64, in jobio.Input) JobResult {
	t.Helper()
	in.Job, in.Kind, in.Subject, in.Stanza, in.UID, in.Timelines = id, kind, s.Ref, s.Stanza, s.UID, []uint32{1}
	b, err := jobio.MarshalInput(in)
	if err != nil {
		t.Fatal(err)
	}
	j := JobSpec{ID: id, Subject: s.Ref, Kind: kind, UID: s.UID, GID: s.GID, Deadline: 5 * time.Minute, Input: b}
	if kind != "drop-spool" {
		j.SecretEnv = map[string]string{passName: s.StanzaPass}
	}
	res, err := a.RunJob(context.Background(), j)
	if err != nil {
		t.Fatalf("%s: %v", kind, err)
	}
	return res
}

// TestExpireAndVerify_OnTheWorkerImage: on the worker image, the expire job —
// the repository its one mount, no data directory — keeps the newest two of
// three fulls by count and removes the oldest with the archive only it needs;
// each kept set restores; verify passes, and with one byte of a kept file
// flipped exits non-zero, which is damaged.
func TestExpireAndVerify_OnTheWorkerImage(t *testing.T) {
	a, s := rrProject(t, 12, 700772)
	ctx := context.Background()
	out, err := rrJob(t, a, s, "db", "", rrAdmitAll, "sh", "/x/job.sh", "stanza-create")
	rrMust(t, "stanza-create", out, err)
	conn := clSession(t, a, s)
	clExec(t, conn, "create table public.marker(n int primary key)")
	closeSession(conn)
	for i := range 3 {
		// A session of its own each time: a session's time is bounded.
		conn := clSession(t, a, s)
		clExec(t, conn, "insert into public.marker values ("+strconv.Itoa(i+1)+")")
		clExec(t, conn, "select pg_catalog.pg_switch_wal()")
		closeSession(conn)
		out, err := rrJob(t, a, s, "db", "", rrAdmitAll, "sh", "/x/job.sh", "backup", "--type=full")
		rrMust(t, "backup", out, err)
	}
	rrStopAndPush(t, a, s)
	labels, starts := opsSets(t, a, s)
	if len(labels) != 3 {
		t.Fatalf("sets %q", labels)
	}
	before := opsSegments(t, a, s)
	if len(before) == 0 || before[0] >= starts[1] {
		t.Fatalf("no segment below the second set's start %s: %q", starts[1], before)
	}

	res := opsJob(t, a, s, "expire", 21, jobio.Input{})
	v, fail, err := jobio.ParseResult("expire", res.Result)
	if err != nil || fail != nil {
		t.Fatalf("expire: %+v %v %v (stderr %s)", res, fail, err, res.Stderr)
	}
	if got := v.(jobio.ExpireResult).Remaining; !slices.Equal(got, labels[1:]) {
		t.Fatalf("remaining %q, want %q", got, labels[1:])
	}
	if l, _ := opsSets(t, a, s); !slices.Equal(l, labels[1:]) {
		t.Errorf("the repository's sets after the expire: %q", l)
	}
	if _, err := os.Stat(filepath.Join(a.p.RepoDir(s.Ref), "repo", "backup", s.Stanza, labels[0])); err == nil {
		t.Errorf("the oldest set %s is still in the repository", labels[0])
	}
	after := opsSegments(t, a, s)
	if len(after) == 0 || after[0] < starts[1] {
		t.Errorf("segments below the oldest kept set's start %s remain: %q", starts[1], after[:min(3, len(after))])
	}
	t.Logf("sets %q, starts %q; segments %d -> %d, lowest %s -> %s", labels, starts, len(before), len(after), before[0], after[0])

	// Each kept set restores, and the repository verifies.
	for i, l := range labels[1:] {
		if err := a.WipeData(ctx, s); err != nil {
			t.Fatal(err)
		}
		res := opsJob(t, a, s, "restore", int64(22+i), jobio.Input{Set: l, Mode: "none"})
		if _, fail, err := jobio.ParseResult("restore", res.Result); err != nil || fail != nil {
			t.Errorf("restore of kept set %s: %v %v (stderr %s)", l, fail, err, res.Stderr)
		}
	}
	res = opsJob(t, a, s, "verify", 25, jobio.Input{})
	if _, fail, err := jobio.ParseResult("verify", res.Result); err != nil || fail != nil {
		t.Fatalf("verify of the kept sets: %v %v (stderr %s)", fail, err, res.Stderr)
	}

	// One byte flipped in a file of a kept set.
	var victim string
	filepath.WalkDir(filepath.Join(a.p.RepoDir(s.Ref), "repo", "backup", s.Stanza, labels[2], "pg_data"), func(p string, d os.DirEntry, err error) error {
		if err == nil && victim == "" && !d.IsDir() && strings.HasSuffix(p, "PG_VERSION.zst") {
			victim = p
		}
		return nil
	})
	b, err := os.ReadFile(victim)
	if err != nil || len(b) < 2 {
		t.Fatalf("a kept file to damage: %q %v", victim, err)
	}
	b[len(b)/2] ^= 0xff
	if err := os.WriteFile(victim, b, 0o640); err != nil {
		t.Fatal(err)
	}
	res = opsJob(t, a, s, "verify", 26, jobio.Input{})
	if _, fail, err := jobio.ParseResult("verify", res.Result); err != nil || fail == nil || fail.Code != "damaged" {
		t.Errorf("verify with a flipped byte in %s: %+v %v (stderr %s)", victim, fail, err, res.Stderr)
	}
}

// TestDropSpool_OnTheWorkerImage: the job at the project's ids removes the
// spool's segments and leaves its history file and label.
func TestDropSpool_OnTheWorkerImage(t *testing.T) {
	a := nodeAgent(t)
	if err := a.ensurePlatformDir(); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(a.p, a.p.PlatformDir(), "seccomp.json", seccompProfile, 0o444, 0, 0); err != nil {
		t.Fatal(err)
	}
	// The job's program is the node's daemon binary, not this test binary.
	exe := os.Getenv("CL_SUPAPACED")
	if exe == "" {
		t.Fatal("CL_SUPAPACED must name the daemon binary")
	}
	t.Cleanup(swap(&daemonExe, func() (string, error) { return exe, nil }))
	s := Spec{Ref: "dropspool" + clRandom(t, 6)[:11], UID: 700774, GID: 700774, Stanza: "x-1"}
	spool, _ := rateProject(t, a, s.Ref, s.UID)
	t.Cleanup(func() { a.KillJobs(context.Background(), s.Ref) })
	names := []string{"000000010000000000000007", "000000010000000000000009", "00000002.history", "000000010000000000000008.00000028.backup"}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(spool, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chown(filepath.Join(spool, n), s.UID, s.GID)
	}
	res := opsJob(t, a, s, "drop-spool", 31, jobio.Input{})
	v, fail, err := jobio.ParseResult("drop-spool", res.Result)
	if err != nil || fail != nil {
		t.Fatalf("drop-spool: %+v %v %v", res, fail, err)
	}
	r := v.(jobio.DropResult)
	es, _ := os.ReadDir(spool)
	var left []string
	for _, e := range es {
		left = append(left, e.Name())
	}
	if r.Removed != 2 || r.First != names[0] || r.Last != names[1] || r.OtherEntries != 2 || !slices.Equal(left, []string{names[3], names[2]}) {
		t.Errorf("result %+v, left %q", r, left)
	}
	t.Logf("drop-spool: %+v, left %q", r, left)
}
