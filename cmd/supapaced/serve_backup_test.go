package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
)

// ───────── helpers ─────────

// addL2 adds a project at layout 2.
func (s *fakeStore) addL2(ref, state string) {
	s.add(ref, state)
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.projects[ref]
	p.Config.Layout, p.Config.DiskQuotaMB = 2, 4096
	s.projects[ref] = p
}

func (s *fakeStore) setOps(ref string, o ...store.Operation) {
	s.mu.Lock()
	s.ops[ref] = o
	s.mu.Unlock()
}

func (s *fakeStore) setProjectState(ref, state string) {
	s.mu.Lock()
	p := s.projects[ref]
	p.State = state
	s.projects[ref] = p
	s.mu.Unlock()
}

// offsiteFake is a declaration and a saved address set held in memory, behind
// a real resolver's seams.
type offsiteFake struct {
	mu       sync.Mutex
	decl     offsite.Declaration
	state    offsite.State
	loadErr  error
	saved    []netip.AddrPort
	savedErr error
	resolved []netip.AddrPort
	installs int
	resolves int
	resolve  func() // called inside each resolve, unlocked; nil: nothing
}

func (f *offsiteFake) set(fn func(*offsiteFake)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

// withOffsite gives the world a resolver whose declaration is in state st,
// whose endpoint resolves to set and whose saved set is saved. Its loop runs
// one round when the daemon starts and then waits for a tick no test sends.
func (w *world) withOffsite(st offsite.State, saved, resolved []netip.AddrPort) *offsiteFake {
	f := &offsiteFake{state: st, saved: saved, resolved: resolved,
		decl: offsite.Declaration{Endpoint: "https://store.example:8443", Region: "r1"}}
	r := newResolver(w.d.cfg, w.d.p, secrets.KEK{})
	r.load = func(nodecfg.Paths, secrets.KEK) (offsite.Declaration, offsite.State, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.decl, f.state, f.loadErr
	}
	r.resolve = func(context.Context, offsite.Declaration, nodecfg.Config) ([]netip.AddrPort, error) {
		f.mu.Lock()
		f.resolves++
		hook := f.resolve
		f.mu.Unlock()
		if hook != nil {
			hook()
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		return slices.Clone(f.resolved), nil
	}
	r.check = func(nodecfg.Config, []netip.AddrPort) error { return nil }
	r.saved = func(nodecfg.Paths) ([]netip.AddrPort, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return slices.Clone(f.saved), f.savedErr
	}
	r.install = func(_ context.Context, _ nodecfg.Paths, _ nodecfg.Config, set []netip.AddrPort) error {
		w.c.add("install")
		f.mu.Lock()
		defer f.mu.Unlock()
		f.saved, f.installs = slices.Clone(set), f.installs+1
		return nil
	}
	r.ticks = make(chan time.Time)
	w.res = r
	w.rewire()
	return f
}

// before fails unless each call of names is in the log, in that order.
func (c *calls) before(t *testing.T, names ...string) {
	t.Helper()
	last, prev := -1, ""
	for _, n := range names {
		i := c.index(n)
		if i < 0 || i <= last {
			t.Fatalf("%q at %d, not after %q (%d); calls %q", n, i, prev, last, c.all())
		}
		last, prev = i, n
	}
}

func rowOf(t *testing.T, rows []nodecfg.CheckResult, name string) string {
	t.Helper()
	for _, r := range rows {
		if r.Name == name {
			if !r.OK {
				t.Fatalf("row %s is failing: %q", name, r.Detail)
			}
			return r.Detail
		}
	}
	t.Fatalf("no row %s in %v", name, rows)
	return ""
}

// clock gives the daemon a clock the test moves.
func (w *world) clock() (advance func(time.Duration)) {
	var mu sync.Mutex
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	w.d.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	return func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}
}

// ───────── start-up and shutdown order ─────────

// The job runner's start — which removes every job container and recovery
// cluster of the last run and ends its running jobs — comes after the saved
// address set is handed over and before the worker resumes an operation, the
// lanes pick a job, or the admin socket answers. A start that fails ends the
// daemon before any of them.
func TestBoot_KillsJobsBeforeWorker(t *testing.T) {
	w := newWorld(t)
	w.withOffsite(offsite.StateDeclared, addrs("192.0.2.10:8443"), addrs("192.0.2.10:8443"))
	w.st.add(refN(1), "active")
	w.start()
	eventually(t, 5*time.Second, "serving", func() bool {
		return w.c.index("jobs.Run") >= 0 && w.c.index("Run") >= 0 && w.ag.route(refN(1)) == "active"
	})
	w.c.before(t, "connect", "EnsureBackupNetwork", "jobs.SetOffsite:declared", "jobs.Start", "SetJobs:true", "SetRecoverer:true",
		"SubmitJob:cp:stanza-create", "SubmitJob:cp:backup", "SubmitJob:cp:check", "ResumeAll")
	for _, later := range []string{"Run", "jobs.Run", "EnsureCluster:" + refN(1)} {
		w.c.before(t, "jobs.Start", "SetJobs:true", "ResumeAll", later)
	}
	if n := w.c.count("jobs.Start"); n != 1 {
		t.Fatalf("%d starts of the job runner", n)
	}

	w2 := newWorld(t)
	w2.jobs.startErr = errors.New("a job container cannot be removed")
	w2.rewire()
	w2.st.add(refN(1), "active")
	bounded, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if code := w2.d.serve(bounded); code != 1 {
		t.Fatalf("serve returned %d after a failed start of the job runner, want 1", code)
	}
	for _, c := range []string{"SetJobs", "ResumeAll", "Run", "jobs.Run", "EnsureCluster", "EnsureGateway"} {
		if w2.c.index(c) >= 0 {
			t.Errorf("%s after a failed start of the job runner; calls %q", c, w2.c.all())
		}
	}
	if _, err := os.Lstat(w2.d.p.AdminSock()); err == nil {
		t.Error("the admin socket exists after a failed start of the job runner")
	}
}

// A project left restoring with its restore parked on a job: the start that
// removes its recovery cluster comes first, and then no round ensures it,
// writes its route or holds it pending — its operation continues it. Control:
// an active project beside it is adopted.
func TestBoot_RemovesPhaseRAndLeavesProjectToItsOperation(t *testing.T) {
	w := newWorld(t)
	w.st.addL2(refN(1), "restoring")
	w.st.setOps(refN(1), store.Operation{ID: 4, Ref: refN(1), Kind: "restore", State: "waiting_job", Step: "T6"})
	w.st.add(refN(2), "active")
	w.ag.setUp("pg-"+refN(1), false) // what the removal left
	w.start()
	eventually(t, 5*time.Second, "the control project adopted", func() bool { return w.ag.route(refN(2)) == "active" })
	w.c.before(t, "jobs.Start", "ResumeAll", "EnsureCluster:"+refN(2))
	w.d.ensureActive(context.Background()) // a further round: its repairs too
	for _, c := range w.c.all() {
		if strings.Contains(c, refN(1)) {
			t.Errorf("the restoring project was touched: %s", c)
		}
	}
	if w.d.isPending(refN(1)) {
		t.Error("the restoring project is pending adoption")
	}
}

// A project at layout 1 goes through the start exactly as before: the same
// three calls, no archive check, no backup-state row, no job.
func TestBoot_Layout1ProjectsAdoptedUnchanged(t *testing.T) {
	w := newWorld(t)
	w.st.add(refN(1), "active")
	w.start()
	eventually(t, 5*time.Second, "adopted", func() bool { return w.ag.route(refN(1)) == "active" && !w.d.isPending(refN(1)) })
	w.d.backupRound(context.Background())
	var mine []string
	for _, c := range w.c.all() {
		if strings.Contains(c, refN(1)) && !strings.HasPrefix(c, "CheckCluster") {
			mine = append(mine, c)
		}
	}
	want := []string{"TryLockRef:" + refN(1), "EnsureCluster:" + refN(1) + ":1:-1ns", "EnsurePostgREST:" + refN(1), "SetRoute:" + refN(1) + ":active"}
	if !slices.Equal(mine, want) {
		t.Fatalf("calls for the layout-1 project %q, want %q", mine, want)
	}
	w.st.mu.Lock()
	defer w.st.mu.Unlock()
	if _, ok := w.st.states[refN(1)]; ok {
		t.Error("a backup-state row was made for a layout-1 project")
	}
	for _, j := range w.st.jobs {
		if j.Subject != cpSubject {
			t.Errorf("a job was queued for %s", j.Subject)
		}
	}
}

// With no store declared the daemon serves as before; the job runner is told
// so. A saved set that cannot be read is not handed on as an empty one: the
// runner is told nothing and keeps its state, and the daemon serves.
func TestBoot_UndeclaredStoreStillServes(t *testing.T) {
	w := newWorld(t)
	w.withOffsite(offsite.StateUndeclared, nil, nil)
	w.st.add(refN(1), "active")
	w.start()
	eventually(t, 5*time.Second, "adopted", func() bool { return w.ag.route(refN(1)) == "active" })
	if st, set, n := w.jobs.handed(); st != offsite.StateUndeclared || len(set) != 0 || n == 0 {
		t.Fatalf("handed %q %v (%d times), want undeclared and no address", st, set, n)
	}
	if got := (ops{w.d}).Offsite(); got != "undeclared" {
		t.Fatalf("Offsite() = %q", got)
	}

	w2 := newWorld(t)
	f := w2.withOffsite(offsite.StateDeclared, addrs("192.0.2.10:8443"), addrs("192.0.2.10:8443"))
	f.savedErr = errors.New("the addresses file is refused")
	w2.st.add(refN(1), "active")
	w2.start()
	eventually(t, 5*time.Second, "adopted with an unreadable set", func() bool { return w2.ag.route(refN(1)) == "active" })
	if _, _, n := w2.jobs.handed(); n != 0 || w2.jobs.Offsite() != "undeclared" {
		t.Fatalf("an unreadable saved set was handed on (%d times); the runner says %q", n, w2.jobs.Offsite())
	}
	// Control: the same set once it reads.
	f.set(func(f *offsiteFake) { f.savedErr = nil })
	w2.d.handOffsite()
	if st, set, _ := w2.jobs.handed(); st != offsite.StateDeclared || !slices.Equal(set, addrs("192.0.2.10:8443")) {
		t.Fatalf("handed %q %v once the set reads", st, set)
	}
}

// The resolver's loop is started with its change hook in place: the set it
// installs is handed to the job runner with the declaration, and so is the
// set found saved at start, before the runner starts.
func TestServe_StartsTheResolverAndHandsTheRunnerTheSavedSet(t *testing.T) {
	w := newWorld(t)
	saved, resolved := addrs("192.0.2.10:8443"), addrs("192.0.2.10:8443", "192.0.2.11:8443")
	f := w.withOffsite(offsite.StateDeclared, saved, resolved)
	w.start()
	eventually(t, 5*time.Second, "the resolved set installed and handed on", func() bool {
		_, set, _ := w.jobs.handed()
		return slices.Equal(set, resolved)
	})
	// The first hand-over came before the runner's start, with the set saved
	// then; the second after the install.
	all := w.c.all()
	first, last := slices.Index(all, "jobs.SetOffsite:declared"), lastIndex(all, "jobs.SetOffsite:declared")
	if start, inst := slices.Index(all, "jobs.Start"), slices.Index(all, "install"); first < 0 || first > start || inst < 0 || last < inst {
		t.Fatalf("hand-overs at %d and %d, the runner's start at %d, the install at %d; calls %q", first, last, start, inst, all)
	}
	f.mu.Lock()
	installs := f.installs
	f.mu.Unlock()
	if installs != 1 {
		t.Fatalf("%d installs", installs)
	}
	if st, _, n := w.jobs.handed(); st != offsite.StateDeclared || n < 2 {
		t.Fatalf("handed %q %d times, want declared at start and after the install", st, n)
	}
	// A later round of the daemon hands a changed declaration on although
	// the addresses stay (new credentials).
	f.set(func(f *offsiteFake) { f.state = offsite.StatePartial })
	_, _, before := w.jobs.handed()
	select {
	case w.archTicks <- time.Now():
	case <-time.After(5 * time.Second):
		t.Fatal("the daemon's backup round does not run: its tick was not taken within 5 s")
	}
	eventually(t, 5*time.Second, "the changed declaration handed on", func() bool {
		st, _, n := w.jobs.handed()
		return n > before && st == offsite.StatePartial
	})
}

// A pass of the control plane's first jobs that failed is queued again by a
// later round of the daemon, not only by its next start.
func TestServe_ALaterRoundQueuesTheControlPlanesFailedPassAgain(t *testing.T) {
	w := newWorld(t)
	w.start()
	queued := func() (n int) {
		for _, c := range w.c.all() {
			if c == "SubmitJob:"+cpSubject+":stanza-create" {
				n++
			}
		}
		return n
	}
	eventually(t, 5*time.Second, "the first pass queued at the start", func() bool { return queued() == 1 })
	tick := func() {
		t.Helper()
		select {
		case w.archTicks <- time.Now():
		case <-time.After(5 * time.Second):
			t.Fatal("the backup loop takes no tick")
		}
	}
	tick() // still queued: nothing more
	tick() // (the round of the first tick has ended)
	if n := queued(); n != 1 {
		t.Fatalf("%d passes queued while the first is on its way", n)
	}
	w.st.mu.Lock()
	for i := range w.st.jobs {
		w.st.jobs[i].State = "failed"
	}
	w.st.mu.Unlock()
	tick()
	eventually(t, 5*time.Second, "the failed pass queued again by a round", func() bool { return queued() == 2 })
}

// While one job of the control plane's pass still runs, nothing of the pass
// is queued again, whatever its other jobs ended as.
func TestBoot_ControlPlaneJobsWaitWhileOneOfThePassStillRuns(t *testing.T) {
	p, cfg, st := realStore(t, false)
	ctx := context.Background()
	d := newDaemon(p, newFakeAgent(&calls{}))
	d.cfg, d.st = cfg, st
	queue := func() {
		t.Helper()
		if err := d.queueControlPlane(ctx); err != nil {
			t.Fatal(err)
		}
	}
	pick := func(kind string) int64 {
		t.Helper()
		j, ok, err := st.NextJob(ctx, "backup")
		if err != nil || !ok || j.Kind != kind {
			t.Fatalf("picked %+v %v %v, want a %s job", j, ok, err, kind)
		}
		return j.ID
	}
	queue()
	if err := st.FinishJob(ctx, pick("stanza-create"), "done", "", "", nil); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkStanza(ctx, cpSubject); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishJob(ctx, pick("backup"), "failed", "pgbackrest", "", nil); err != nil {
		t.Fatal(err)
	}
	check := pick("check") // running
	queue()
	if got := cpJobs(t, p); len(got) != 3 {
		t.Fatalf("jobs queued while the pass's check still runs: %q", got)
	}
	if err := st.FinishJob(ctx, check, "done", "", "", nil); err != nil {
		t.Fatal(err)
	}
	queue()
	if got := cpJobs(t, p); len(got) != 5 {
		t.Fatalf("jobs after the pass ended without a set: %q, want the backup and the check again", got)
	}
}

// At shutdown the workers — the job lanes among them, which stop their
// running job — have returned before the store is closed.
func TestShutdown_StoreClosedAfterTheWorkersReturn(t *testing.T) {
	w := newWorld(t)
	w.d.connect = func(context.Context) (*backend, error) {
		be := w.backend()
		be.close = func() { w.c.add("close") }
		return be, nil
	}
	stop := w.start()
	eventually(t, 5*time.Second, "running", func() bool { return w.c.index("jobs.Run") >= 0 && w.c.index("Run") >= 0 })
	if code := stop(); code != 0 {
		t.Fatalf("serve returned %d", code)
	}
	w.c.before(t, "jobs.Run", "jobs.Run returned", "close")
	if w.c.count("close") != 1 {
		t.Fatalf("calls %q", w.c.all())
	}
}

func TestBoot_RemovesTheMovedControlPlaneTreeAfterMigrate(t *testing.T) {
	w := newWorld(t)
	moved := filepath.Join(w.d.p.CPDir(), "data.moved")
	mk := func() {
		if err := os.MkdirAll(filepath.Join(moved, "base"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(moved, "PG_VERSION"), []byte("17\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A store that does not open (or migrate): the old tree stays.
	mk()
	connect := w.d.connect
	w.d.connect = func(context.Context) (*backend, error) {
		if _, err := os.Lstat(moved); err != nil {
			t.Error("the old tree was removed before the store had opened")
		}
		return nil, errors.New("store: schema version 9, this build knows 4")
	}
	if _, ok := w.d.boot(context.Background()); ok {
		t.Fatal("boot succeeded without a store")
	}
	if _, err := os.Lstat(moved); err != nil {
		t.Fatalf("the old tree is gone although the store never migrated: %v", err)
	}
	// The store opened and migrated: gone, and a start without one is fine.
	w.d.connect = connect
	for range 2 {
		if _, ok := w.d.boot(context.Background()); !ok {
			t.Fatal("boot failed")
		}
		if _, err := os.Lstat(moved); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the old tree after a start with a migrated store: %v", err)
		}
	}
}

// The daemon never writes the layout a create gets: starting and stopping it
// leaves the default as it was, and no file of the daemon names it.
func TestServe_LeavesTheLayoutDefaultAlone(t *testing.T) {
	before := adminapi.DefaultLayout
	w := newWorld(t)
	w.st.add(refN(1), "active")
	stop := w.start()
	eventually(t, 5*time.Second, "adopted", func() bool { return w.ag.route(refN(1)) == "active" })
	stop()
	if adminapi.DefaultLayout != before {
		t.Fatalf("the default layout went from %d to %d", before, adminapi.DefaultLayout)
	}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 10 {
		t.Fatalf("the daemon's source: %d files, %v", len(files), err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "DefaultLayout =") || strings.Contains(string(b), "DefaultLayout++") {
			if f != "serve_backup_test.go" {
				t.Errorf("%s writes the default layout", f)
			}
		}
	}
}

// The backup network is ensured at start; when that fails the daemon serves
// and every round tries again until it is there.
func TestBoot_BackupNetworkRetriedByTheRound(t *testing.T) {
	w := newWorld(t)
	var fail atomic.Bool
	fail.Store(true)
	w.ag.backupNet = func() error {
		if fail.Load() {
			return errors.New("docker: network create failed")
		}
		return nil
	}
	w.st.add(refN(1), "active")
	w.start()
	eventually(t, 5*time.Second, "adopted", func() bool { return w.ag.route(refN(1)) == "active" })
	n := w.c.count("EnsureBackupNetwork")
	if n < 2 { // at boot and in the first round
		t.Fatalf("%d ensures of the backup network while it fails", n)
	}
	fail.Store(false)
	w.d.ensureActive(context.Background())
	w.d.ensureActive(context.Background())
	if got := w.c.count("EnsureBackupNetwork"); got != n+1 {
		t.Fatalf("%d ensures after it succeeded once, want %d: a network that is there is not ensured again", got, n+1)
	}
}

// ───────── adoption and repair ─────────

func TestAdoption_SkipsWaitingJobAndRestoring(t *testing.T) {
	for _, c := range []struct {
		name, state string
		op          *store.Operation
		ensured     bool // the round ensures its containers and its route
		pending     bool // it stays in the pending set
	}{
		// Past its resume step a restart uses the running cluster and writes no
		// route: parked on a job, or queued again after one, it does not own
		// the project.
		{"an active project whose restart is parked on its first backup", "active", &store.Operation{ID: 1, Kind: "restart", State: "waiting_job", Step: "S3"}, true, false},
		{"an active project whose restart is queued again after an interrupted job", "active", &store.Operation{ID: 1, Kind: "restart", State: "pending", Step: "S3"}, true, false},
		{"an active project whose restart has just resumed it", "active", &store.Operation{ID: 1, Kind: "restart", State: "pending", Step: "R5"}, true, false},
		{"an active project whose restart has its last step to go", "active", &store.Operation{ID: 1, Kind: "restart", State: "pending", Step: "S6"}, true, false},
		{"an active project whose restart runs a step", "active", &store.Operation{ID: 1, Kind: "restart", State: "running", Step: "S3"}, false, true},
		{"an active project whose restart is being aborted", "active", &store.Operation{ID: 1, Kind: "restart", State: "aborting", Step: "S3"}, false, true},
		{"an active project whose restart has not stopped it yet", "active", &store.Operation{ID: 1, Kind: "restart", State: "waiting_job", Step: "S1"}, false, true},
		{"an active project whose delete is parked on its final backup", "active", &store.Operation{ID: 1, Kind: "delete", State: "waiting_job", Step: "S3"}, false, true},
		{"an active project whose create waits for its job", "active", &store.Operation{ID: 1, Kind: "create", State: "waiting_job", Step: "5b"}, false, true},
		{"an active project with a pending operation", "active", &store.Operation{ID: 1, Kind: "restart", State: "pending"}, false, true},
		{"a restoring project", "restoring", &store.Operation{ID: 1, Kind: "restore", State: "waiting_job", Step: "T4p"}, false, false},
		{"a restoring project whose restore failed", "restoring", &store.Operation{ID: 1, Kind: "restore", State: "failed", Step: "T7"}, false, false},
		{"control: an active project whose operation is done", "active", &store.Operation{ID: 1, Kind: "restart", State: "done", Step: "S6"}, true, false},
		{"control: an active project whose operation failed", "active", &store.Operation{ID: 1, Kind: "restart", State: "failed", Step: "S4"}, true, false},
		{"control: an active project without an operation", "active", nil, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			w.st.addL2(refN(1), "active") // listed active when the set is filled
			w.fill()
			w.st.setProjectState(refN(1), c.state)
			if c.op != nil {
				w.st.setOps(refN(1), *c.op)
			}
			w.d.ensureActive(context.Background())
			w.d.bg.Wait()
			calls := w.c.all()
			if got := has(calls, "EnsureCluster:"+refN(1)) && has(calls, "EnsurePostgREST:"+refN(1)) && w.ag.route(refN(1)) == "active"; got != c.ensured {
				t.Fatalf("ensured %v, want %v; calls %q", got, c.ensured, calls)
			}
			if !c.ensured && (has(calls, "EnsureCluster") || has(calls, "EnsurePostgREST") || has(calls, "SetRoute")) {
				t.Fatalf("the project was touched: %q", calls)
			}
			if got := w.d.isPending(refN(1)); got != c.pending {
				t.Fatalf("pending %v, want %v", got, c.pending)
			}
		})
	}
}

// An adopted, active project whose restart is past its resume step — parked
// on a job of the switch, or queued again after one — and whose cluster is
// down: the repair round starts it again, within a round, without a session
// into the cluster and without writing its route (it was never drained).
// Control: while a step of the restart runs, the round leaves the project to
// it.
func TestRepair_StartsAClusterBesideAParkedSwitch(t *testing.T) {
	for _, step := range []string{"R5", "S2", "S3", "S4", "S5", "S6"} {
		for _, state := range []string{"waiting_job", "pending"} {
			t.Run(step+" "+state, func(t *testing.T) {
				w := adoptedWorld(t, 1)
				w.ag.setUp("pg-"+refN(1), false)
				w.st.setOps(refN(1), store.Operation{ID: 5, Ref: refN(1), Kind: "restart", State: "running", Step: step})
				if calls := w.round(); has(calls, "EnsureCluster:") || has(calls, "SetRoute:") {
					t.Fatalf("control: touched while a step runs: %q", calls)
				}
				w.st.setOps(refN(1), store.Operation{ID: 5, Ref: refN(1), Kind: "restart", State: state, Step: step})
				calls := w.round()
				if !has(calls, "EnsureCluster:"+refN(1)+":1:-1ns") || !has(calls, "EnsurePostgREST:"+refN(1)) {
					t.Fatalf("not repaired beside its parked restart: %q", calls)
				}
				if has(calls, "SetRoute:") || w.ag.route(refN(1)) != "active" || w.d.isPending(refN(1)) {
					t.Fatalf("route written (%q) or pending %v: %q", w.ag.route(refN(1)), w.d.isPending(refN(1)), calls)
				}
			})
		}
	}
}

// The ref lock lost during the adoption of a project whose restart is parked:
// no route is written beside whatever holds the lock now, and the project
// stays pending for the next round.
func TestAdoption_BesideAParkedSwitchWritesNoRouteWithoutItsLock(t *testing.T) {
	w := newWorld(t)
	w.st.addL2(refN(1), "active")
	w.fill()
	w.st.setOps(refN(1), store.Operation{ID: 1, Ref: refN(1), Kind: "restart", State: "waiting_job", Step: "S4"})
	w.ag.ensurePostgREST = func(context.Context, agent.Spec) error {
		w.st.mu.Lock()
		w.st.lost[refN(1)] = errors.New("conn closed")
		w.st.mu.Unlock()
		return nil
	}
	calls := w.round()
	if !has(calls, "EnsureCluster:"+refN(1)) || has(calls, "SetRoute:") || !w.d.isPending(refN(1)) {
		t.Fatalf("pending %v, calls %q", w.d.isPending(refN(1)), calls)
	}
	w.st.mu.Lock()
	delete(w.st.lost, refN(1))
	w.st.mu.Unlock()
	w.ag.ensurePostgREST = nil
	if calls := w.round(); !has(calls, "SetRoute:"+refN(1)+":active") || w.d.isPending(refN(1)) { // control: with its lock
		t.Fatalf("control: pending %v, calls %q", w.d.isPending(refN(1)), calls)
	}
}

func TestProjects_AdoptedIsThePendingSetNegated(t *testing.T) {
	w := newWorld(t)
	pr := projects{w.d, w.rn}
	// After a recovery the store lists projects of which this node holds
	// nothing: their adoption fails, and each stays unadopted.
	for i := 1; i <= 3; i++ {
		w.st.addL2(refN(i), "active")
	}
	w.ag.ensureCluster = func(context.Context, agent.Spec) error {
		return errors.New("no state file: nothing of the project is on this node")
	}
	w.d.markRefill()
	if !w.d.isPending(refN(1)) || pr.Adopted(refN(1)) || pr.Adopted("unlisted00000000000a") {
		t.Fatal("before the first listing every project counts as pending")
	}
	w.fill()
	w.d.ensureActive(context.Background())
	for i := 1; i <= 3; i++ {
		if pr.Adopted(refN(i)) != !w.d.isPending(refN(i)) || pr.Adopted(refN(i)) {
			t.Fatalf("%s: adopted %v, pending %v", refN(i), pr.Adopted(refN(i)), w.d.isPending(refN(i)))
		}
	}
	// A restore runs: the project is restoring and leaves the set — its
	// operation owns it — and after the restore it is active and adopted.
	w.st.setProjectState(refN(1), "restoring")
	w.d.ensureActive(context.Background())
	if !pr.Adopted(refN(1)) || pr.Adopted(refN(2)) {
		t.Fatalf("after the first project's restore began: adopted %v %v", pr.Adopted(refN(1)), pr.Adopted(refN(2)))
	}
	w.st.setProjectState(refN(1), "active")
	w.d.ensureActive(context.Background())
	if !pr.Adopted(refN(1)) || pr.Adopted(refN(2)) || pr.Adopted(refN(3)) {
		t.Fatal("after the restore: the restored project is adopted, the others are not")
	}
	if s, err := pr.SpecFor(context.Background(), refN(2)); err != nil || s.Ref != refN(2) {
		t.Fatalf("SpecFor: %+v %v", s, err)
	}
}

// ───────── the admin API's view ─────────

func TestOps_RestoreAllowedWhenPending(t *testing.T) {
	w := newWorld(t)
	w.st.addL2(refN(1), "active")
	w.st.addL2(refN(2), "active")
	w.fill()
	w.st.setProjectState(refN(2), "restoring") // left so by a failed restore; still in the set
	o, ctx := ops{w.d}, context.Background()
	if !w.d.isPending(refN(1)) || !w.d.isPending(refN(2)) {
		t.Fatal("control: both projects are pending")
	}
	for _, c := range []struct {
		kind, ref string
		ok        bool
	}{
		{"restore", refN(1), true},
		{"restore", refN(2), true},
		{"delete", refN(2), true},   // a project left restoring
		{"delete", refN(1), false},  // an active project not adopted yet
		{"restart", refN(1), false}, // as before
		{"restart", refN(2), false},
	} {
		id, err := o.Submit(ctx, c.kind, c.ref, json.RawMessage(`{}`))
		if c.ok && (err != nil || id != 7 || w.c.index("Submit:"+c.kind+":"+c.ref) < 0) {
			t.Errorf("%s of pending %s: %d, %v", c.kind, c.ref, id, err)
		}
		if !c.ok && (!errors.Is(err, store.ErrConflict) || w.c.index("Submit:"+c.kind+":"+c.ref) >= 0) {
			t.Errorf("%s of pending %s: %v; want a conflict and no submit", c.kind, c.ref, err)
		}
	}
	// A delete whose project cannot be read is refused like any other.
	if _, err := o.Submit(ctx, "delete", "unlisted00000000000a", nil); !errors.Is(err, store.ErrConflict) {
		w.d.markRefill()
		if _, err := o.Submit(ctx, "delete", "unlisted00000000000a", nil); !errors.Is(err, store.ErrConflict) {
			t.Errorf("delete of an unknown project while the set is unknown: %v", err)
		}
	}
}

func TestOps_OffsiteStates(t *testing.T) {
	w := newWorld(t)
	o := ops{w.d}
	if got := o.Offsite(); got != "undeclared" { // a daemon without a resolver: the runner's state
		t.Fatalf("without a resolver: %q", got)
	}
	f := w.withOffsite(offsite.StateUndeclared, nil, nil)
	var _ interface{ Offsite() string } = o // what the admin API asserts at use
	var _ interface {
		RepoSpace(context.Context) (int64, int64, error)
	} = o // likewise: a create and a raise are refused without the repository's room
	for _, st := range []offsite.State{offsite.StateUndeclared, offsite.StatePartial, offsite.StateDeclared} {
		f.set(func(f *offsiteFake) { f.state = st })
		if got := o.Offsite(); got != string(st) {
			t.Errorf("declaration %q: Offsite() = %q", st, got)
		}
	}
	// A declaration that cannot be read: the state the job runner was last
	// given, never "undeclared" by default.
	w.d.handOffsite()
	f.set(func(f *offsiteFake) { f.loadErr = errors.New("offsite: the declaration does not open") })
	if got := o.Offsite(); got != "declared" {
		t.Errorf("an unreadable declaration: %q, want the runner's declared", got)
	}
	if _, _, n := w.jobs.handed(); n != 1 {
		t.Errorf("%d hand-overs", n)
	}
	w.d.handOffsite() // nothing is handed on from a declaration that cannot be read
	if st, _, n := w.jobs.handed(); n != 1 || st != offsite.StateDeclared {
		t.Errorf("an unreadable declaration was handed on: %q, %d", st, n)
	}
}

func TestOps_DiskUsage_Layout2IsTheLargerOfBothFilesystems(t *testing.T) {
	w := newWorld(t)
	w.st.addL2(refN(1), "active")
	w.st.add(refN(2), "active")
	o, ctx := ops{w.d}, context.Background()
	uid := func(ref string) int {
		p, _ := w.st.GetProject(ctx, ref)
		return *p.UID
	}
	for _, c := range []struct{ diskKB, repoKB, want int64 }{{1000, 5000, 5000 << 10}, {7000, 5000, 7000 << 10}} {
		w.ag.quota = agent.QuotaUse{DiskUsedKB: c.diskKB, RepoUsedKB: c.repoKB}
		got, err := o.DiskUsage(ctx, uid(refN(1)))
		if err != nil || got != c.want {
			t.Fatalf("layout 2, data %d KiB, repository %d KiB: %d, %v; want %d", c.diskKB, c.repoKB, got, err, c.want)
		}
	}
	if w.c.index(fmt.Sprintf("DiskUsage:%s:%d:2", refN(1), uid(refN(1)))) < 0 {
		t.Fatalf("the agent was not asked with the project's layout: %q", w.c.all())
	}
	// Layout 1, as built: the projects filesystem's own report (which this
	// host cannot give), never the agent's larger-of-both.
	w.c.log = nil
	if _, err := o.DiskUsage(ctx, uid(refN(2))); err == nil || w.c.index("DiskUsage") >= 0 {
		t.Fatalf("layout 1: err %v, calls %q; want the quota tool's own error and no agent call", err, w.c.all())
	}
}

// ───────── the daemon's node-check rows ─────────

var wrapperRows = []string{"offsite", "escrow", "real-data-ready", "backup-lag", "control-plane-quota", "repo-capacity", "backup-schedule", "images"}

func TestNodeCheck_WrapperRowsAreNeverFailing(t *testing.T) {
	check := func(t *testing.T, w *world) []nodecfg.CheckResult {
		t.Helper()
		rows := (ops{w.d}).NodeCheck(context.Background())
		if len(rows) != 1+len(wrapperRows) || rows[0].Name != "nft" {
			t.Fatalf("rows %v", rows)
		}
		for i, name := range wrapperRows {
			if r := rows[1+i]; r.Name != name || !r.OK || r.Detail == "" || agent.Blocking(r) {
				t.Errorf("row %d: %+v; want %s, ok, with a detail", i, r, name)
			}
		}
		return rows
	}
	t.Run("a fresh node", func(t *testing.T) { check(t, newWorld(t)) })
	t.Run("nothing can be read", func(t *testing.T) {
		w := newWorld(t)
		f := w.withOffsite(offsite.StateDeclared, nil, nil)
		f.loadErr = errors.New("offsite: the declaration does not open")
		w.st.err = errors.New("store: connection refused\nforged line")
		w.ag.quotaErr = errors.New("xfs_quota: exit status 1")
		w.escrow = func(context.Context) ([]byte, error) { return nil, errors.New("no stanza") }
		w.rewire()
		for _, p := range []string{w.d.p.OffsiteCheck(), w.d.p.EscrowAcked()} {
			if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		rows := check(t, w)
		if d := rowOf(t, rows, "real-data-ready"); !strings.HasPrefix(d, "no: ") {
			t.Errorf("real-data-ready with nothing readable: %q", d)
		}
		for _, r := range rows {
			if strings.ContainsAny(r.Detail, "\n\r") {
				t.Errorf("row %s carries a line break: %q", r.Name, r.Detail)
			}
		}
	})
	t.Run("every figure at its worst", func(t *testing.T) {
		w := newWorld(t)
		w.st.lagPush, w.st.lagRepl, w.st.quotaSum, w.st.quotaMax = 28, 28, 1<<40, 1<<20
		w.ag.quota = agent.QuotaUse{DiskUsedKB: 2048 << 10, DiskHardKB: 2048 << 10, RepoUsedKB: 2048 << 10, RepoHardKB: 2048 << 10}
		w.ag.repoSize = 8192
		check(t, w)
	})
}

// readyWorld is a node that is ready for real data: the store declared, the
// last check passed for its endpoint, the escrow set acknowledged, the
// repository filesystem large enough, every active project at layout 2.
func readyWorld(t *testing.T) (*world, *offsiteFake) {
	t.Helper()
	w := newWorld(t)
	f := w.withOffsite(offsite.StateDeclared, nil, nil)
	w.st.addL2(refN(1), "active")
	w.st.quotaSum, w.st.quotaMax = 4096, 4096
	w.ag.repoSize, w.ag.repoFree = 64<<10, 60<<10
	writeCheck(t, w, f.decl.Endpoint, true, true)
	rest := []byte(`{"version":1,"part":"rest"}`)
	w.escrow = func(context.Context) ([]byte, error) { return slices.Clone(rest), nil }
	w.rewire()
	ackEscrow(t, w, testRest(t, f.decl))
	return w, f
}

// writeCheck writes the record of an off-site check with rows of the given
// verdicts (nil: a row whose probe left no result).
func writeCheck(t *testing.T, w *world, endpoint string, oks ...any) {
	t.Helper()
	type row struct {
		Bucket string `json:"bucket"`
		Name   string `json:"name"`
		OK     any    `json:"ok"`
		Detail string `json:"detail"`
	}
	rec := struct {
		At       time.Time `json:"at"`
		Endpoint string    `json:"endpoint"`
		Rows     []row     `json:"rows"`
	}{At: time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC), Endpoint: endpoint}
	for i, ok := range oks {
		rec.Rows = append(rec.Rows, row{"projects", fmt.Sprintf("row-%d", i), ok, "detail"})
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.d.p.OffsiteCheck(), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// testRest builds the "rest" part of an escrow set for declaration d at a
// time of printing, and makes it what the world's daemon would print.
func testRest(t *testing.T, d offsite.Declaration) []byte {
	t.Helper()
	return restAt(t, d, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
}

func restAt(t *testing.T, d offsite.Declaration, at time.Time) []byte {
	t.Helper()
	d.ControlPlane.Name = "cp-bucket"
	if d.ControlPlane.Read.AccessKey == "" {
		d.ControlPlane.Read = offsite.Credential{AccessKey: "AKIDREADONLY00000001", SecretKey: "read-secret-0000000000000000000000000001"}
	}
	d.ControlPlane.Write = offsite.Credential{AccessKey: "AKIDWRITE00000000001", SecretKey: "write-secret-000000000000000000000000001"}
	const inc = "7437201938442670123"
	_, _, rest, err := offsite.BuildEscrow(secrets.KEK{1}, d,
		offsite.EscrowControlPlane{Stanza: "cp-" + inc, Incarnation: inc, CipherPass: "pass", Image: "postgres@sha256:" + strings.Repeat("a", 64), SchemaVersion: 4},
		offsite.EscrowWorkerImage{Reference: nodecfg.WorkerImage, ID: "sha256:" + strings.Repeat("b", 64), Archive: "supapace-worker.tar"}, "v0", at)
	if err != nil {
		t.Fatal(err)
	}
	return rest
}

// ackEscrow makes rest what the daemon prints and writes its hash as the
// acknowledgement, as the acknowledging command does.
func ackEscrow(t *testing.T, w *world, rest []byte) {
	t.Helper()
	w.escrow = func(context.Context) ([]byte, error) { return slices.Clone(rest), nil }
	w.rewire()
	h, err := offsite.EscrowRestHash(rest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.d.p.EscrowAcked(), []byte(h+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func ready(t *testing.T, w *world) string {
	t.Helper()
	return rowOf(t, (ops{w.d}).NodeCheck(context.Background()), "real-data-ready")
}

func TestNodeCheck_ReadyForRealDataNeedsAckDeclarationAndCheck(t *testing.T) {
	w, _ := readyWorld(t)
	if got := ready(t, w); got != "yes" {
		t.Fatalf("control: a ready node says %q", got)
	}
	for _, c := range []struct {
		name   string
		break_ func(t *testing.T, w *world, f *offsiteFake)
		reason string
	}{
		{"the store undeclared", func(_ *testing.T, _ *world, f *offsiteFake) { f.state = offsite.StateUndeclared }, "off-site store not declared"},
		{"the store partly declared", func(_ *testing.T, _ *world, f *offsiteFake) { f.state = offsite.StatePartial }, "off-site store not declared"},
		// Without the declaration nobody can say which endpoint the check was for.
		{"the declaration unreadable", func(_ *testing.T, _ *world, f *offsiteFake) { f.loadErr = errors.New("does not open") }, "off-site store not declared; off-site check not passed"},
		{"no acknowledgement", func(t *testing.T, w *world, _ *offsiteFake) {
			if err := os.Remove(w.d.p.EscrowAcked()); err != nil {
				t.Fatal(err)
			}
		}, "escrow set not acknowledged"},
		{"no check run", func(t *testing.T, w *world, _ *offsiteFake) {
			if err := os.Remove(w.d.p.OffsiteCheck()); err != nil {
				t.Fatal(err)
			}
		}, "off-site check not passed"},
		{"a check with a failed row", func(t *testing.T, w *world, f *offsiteFake) { writeCheck(t, w, f.decl.Endpoint, true, false) }, "off-site check not passed"},
		{"a check with a row without a result", func(t *testing.T, w *world, f *offsiteFake) { writeCheck(t, w, f.decl.Endpoint, true, nil) }, "off-site check not passed"},
		{"a check without rows", func(t *testing.T, w *world, f *offsiteFake) { writeCheck(t, w, f.decl.Endpoint) }, "off-site check not passed"},
		{"a check of another endpoint", func(t *testing.T, w *world, _ *offsiteFake) { writeCheck(t, w, "https://other.example", true, true) }, "off-site check not passed"},
		{"an overcommitted repository filesystem", func(_ *testing.T, w *world, _ *offsiteFake) { w.ag.repoSize = 4096 }, "repository filesystem overcommitted"},
		{"a repository filesystem that cannot be read", func(_ *testing.T, w *world, _ *offsiteFake) { w.ag.quotaErr = errors.New("statfs") }, "repository capacity not known"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, f := readyWorld(t)
			f.mu.Lock()
			c.break_(t, w, f)
			f.mu.Unlock()
			got := ready(t, w)
			if got != "no: "+c.reason {
				t.Fatalf("%q, want exactly the one reason %q", got, c.reason)
			}
		})
	}
}

// A declaration that stops being readable after the job runner was handed a
// declared store: the node is not ready, whatever the runner still holds.
func TestNodeCheck_AnUnreadableDeclarationIsNotReadyWhateverTheRunnerHolds(t *testing.T) {
	w, f := readyWorld(t)
	w.d.handOffsite()
	if st, _, n := w.jobs.handed(); n == 0 || st != offsite.StateDeclared {
		t.Fatalf("control: the runner was handed %q in %d hand-overs", st, n)
	}
	f.set(func(f *offsiteFake) { f.loadErr = errors.New("does not open") })
	if got := (ops{w.d}).Offsite(); got != "declared" {
		t.Fatalf("control: the runner's state is shown as %q", got)
	}
	if got := ready(t, w); !strings.Contains(got, "off-site store not declared") {
		t.Fatalf("real-data-ready with an unreadable declaration: %q", got)
	}
}

func TestNodeCheck_ReadyForRealDataCountsLayout1Projects(t *testing.T) {
	w, _ := readyWorld(t)
	w.st.add(refN(2), "active")    // made at layout 1
	w.st.add(refN(3), "active")    // its switch rolled back
	w.st.add(refN(4), "deleted")   // not counted: not active
	w.st.add(refN(5), "restoring") // nor this
	want := "2 active projects still at layout 1"
	if got := ready(t, w); !strings.HasPrefix(got, "no: "+want) || strings.Count(got, ";") != 0 {
		t.Fatalf("real-data-ready %q, want no with the one reason %q", got, want)
	}
	lag := rowOf(t, (ops{w.d}).NodeCheck(context.Background()), "backup-lag")
	if !strings.Contains(lag, "2 projects not archived (layout 1)") {
		t.Fatalf("backup-lag %q does not show the same count", lag)
	}
	// Control: switched, the node is ready and the count is 0.
	for _, r := range []string{refN(2), refN(3)} {
		w.st.mu.Lock()
		p := w.st.projects[r]
		p.Config.Layout = 2
		w.st.projects[r] = p
		w.st.mu.Unlock()
	}
	if got := ready(t, w); got != "yes" {
		t.Fatalf("after the switches: %q", got)
	}
	if lag := rowOf(t, (ops{w.d}).NodeCheck(context.Background()), "backup-lag"); !strings.Contains(lag, "0 projects not archived (layout 1)") {
		t.Fatalf("backup-lag %q", lag)
	}
}

func TestNodeCheck_OffsiteRowsReadTheCheckRecord(t *testing.T) {
	w, f := readyWorld(t)
	row := func() string {
		t.Helper()
		return rowOf(t, (ops{w.d}).NodeCheck(context.Background()), "offsite")
	}
	const at = "2026-01-02T03:00:00Z"
	if got := row(); got != "declared; last off-site check "+at+": passed (2 rows)" {
		t.Fatalf("a passed check: %q", got)
	}
	writeCheck(t, w, f.decl.Endpoint, true, false, nil, true)
	if got := row(); got != "declared; last off-site check "+at+": 2 of 4 rows not passed" {
		t.Fatalf("a failed check: %q", got)
	}
	writeCheck(t, w, "https://other.example", true)
	if got := row(); !strings.Contains(got, "made for another endpoint") || strings.Contains(got, "other.example") {
		t.Fatalf("a check of another endpoint: %q", got)
	}
	if err := os.Remove(w.d.p.OffsiteCheck()); err != nil {
		t.Fatal(err)
	}
	if got := row(); got != "declared; no off-site check has run" {
		t.Fatalf("no record: %q", got)
	}
	if err := os.WriteFile(w.d.p.OffsiteCheck(), []byte(`{"at":"yesterday"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := row(); got != "declared; the record of the last off-site check cannot be read" {
		t.Fatalf("a torn record: %q", got)
	}
	for st, shown := range map[offsite.State]string{offsite.StateUndeclared: "undeclared; ", offsite.StatePartial: "partly declared; "} {
		f.set(func(f *offsiteFake) { f.state = st })
		if got := row(); !strings.HasPrefix(got, shown) {
			t.Errorf("state %q shown as %q", st, got)
		}
	}
}

func TestNodeCheck_EscrowRowUsesEscrowRestHash(t *testing.T) {
	w, f := readyWorld(t)
	row := func() string {
		t.Helper()
		return rowOf(t, (ops{w.d}).NodeCheck(context.Background()), "escrow")
	}
	if err := w.st.EnsureBackupState(context.Background(), cpSubject); err != nil {
		t.Fatal(err)
	}
	const inc = "7437201938442670123"
	if got := row(); got != "acknowledged for control-plane incarnation "+inc {
		t.Fatalf("acknowledged: %q", got)
	}
	// A second print alone — the same state at a later time — changes nothing.
	later := restAt(t, f.decl, time.Date(2027, 6, 7, 8, 9, 10, 0, time.UTC))
	if string(later) == string(testRest(t, f.decl)) {
		t.Fatal("control: the two prints are the same bytes")
	}
	w.escrow = func(context.Context) ([]byte, error) { return slices.Clone(later), nil }
	w.rewire()
	if got := row(); !strings.HasPrefix(got, "acknowledged") || ready(t, w) != "yes" {
		t.Fatalf("after a second print: %q, ready %q", got, ready(t, w))
	}
	// A rotated read credential: the set must be shown and acknowledged again.
	rotated := f.decl
	rotated.ControlPlane.Read = offsite.Credential{AccessKey: "AKIDREADONLY00000002", SecretKey: "read-secret-0000000000000000000000000002"}
	rest := testRest(t, rotated)
	w.escrow = func(context.Context) ([]byte, error) { return slices.Clone(rest), nil }
	w.rewire()
	if got := row(); !strings.HasPrefix(got, "not acknowledged for control-plane incarnation "+inc) {
		t.Fatalf("after a rotated read credential: %q", got)
	}
	if got := ready(t, w); got != "no: escrow set not acknowledged" {
		t.Fatalf("ready after the rotation: %q", got)
	}
	ackEscrow(t, w, rest)
	if got := row(); !strings.HasPrefix(got, "acknowledged") {
		t.Fatalf("acknowledged again: %q", got)
	}
	// The built part holds what only the set may show: it is wiped once it
	// has been hashed, whatever the row then says.
	for _, acked := range []bool{true, false} {
		built := slices.Clone(rest)
		if !acked {
			built = slices.Clone(later) // the set before the rotation: not the acknowledged one
		}
		w.escrow = func(context.Context) ([]byte, error) { return built, nil }
		w.rewire()
		if got := row(); strings.HasPrefix(got, "acknowledged") != acked {
			t.Fatalf("control: the row reads %q", got)
		}
		if slices.ContainsFunc(built, func(b byte) bool { return b != 0 }) {
			t.Fatalf("the built part was not wiped after the row (acknowledged %v)", acked)
		}
	}
	// A build that prints no escrow set never says acknowledged.
	w.escrow = nil
	w.rewire()
	if got := row(); !strings.HasPrefix(got, "not acknowledged") {
		t.Fatalf("without the set: %q", got)
	}
}

func TestNodeCheck_RepoCapacityNamesAnOvercommit(t *testing.T) {
	w := newWorld(t)
	row := func() string {
		t.Helper()
		return rowOf(t, (ops{w.d}).NodeCheck(context.Background()), "repo-capacity")
	}
	_, cp := nodecfg.CPQuotas(w.d.cfg, w.d.p) // the control plane's repository quota on this node
	// The store's figures are disk quotas: the repository's are twice them
	// (repo_quota_factor's default).
	w.st.quotaSum, w.st.quotaMax = 3*8192, 8192
	total := int64(3*16384 + cp + 2*16384)
	w.ag.repoSize, w.ag.repoFree = total, 1234
	want := fmt.Sprintf("quotas %d MiB (projects %d, control plane %d, replicator %d) on a filesystem of %d MiB, 1234 MiB free", total, 3*16384, cp, 2*16384, total)
	if got := row(); got != want {
		t.Fatalf("a filesystem exactly as large as the quotas:\n got %q\nwant %q", got, want)
	}
	w.ag.repoSize = total - 1
	if got := row(); !strings.HasSuffix(got, "; overcommitted by 1 MiB") {
		t.Fatalf("one MiB short: %q", got)
	}
	w.ag.repoSize = 8192 // the development node's filesystem
	if got := row(); !strings.HasSuffix(got, fmt.Sprintf("; overcommitted by %d MiB", total-8192)) {
		t.Fatalf("a small filesystem: %q", got)
	}
}

// The control plane's use of its two quotas: marked from half, and said to
// stop the database at the limit.
func TestNodeCheck_ControlPlaneQuotaMarkedFromHalfAndWhenFull(t *testing.T) {
	w := newWorld(t)
	row := func(q agent.QuotaUse) string {
		t.Helper()
		w.ag.quota = q
		return rowOf(t, (ops{w.d}).NodeCheck(context.Background()), "control-plane-quota")
	}
	const q = 2048 << 10
	if got := row(agent.QuotaUse{DiskUsedKB: 100 << 10, DiskHardKB: q, RepoUsedKB: q/2 - 1, RepoHardKB: q}); got != "data 100 of 2048 MiB (4%), repository 1023 of 2048 MiB (49%)" {
		t.Fatalf("below half: %q", got)
	}
	// Exactly 32 MiB still free: not full yet.
	if got := row(agent.QuotaUse{DiskUsedKB: q / 2, DiskHardKB: q, RepoUsedKB: q - 32<<10, RepoHardKB: q}); got != "data 1024 of 2048 MiB (50%) over half, repository 2016 of 2048 MiB (98%) over half" {
		t.Fatalf("from half: %q", got)
	}
	// Less than 32 MiB free: the server stops about here, long before the
	// last block is used.
	got := row(agent.QuotaUse{DiskUsedKB: q - 32<<10 + 1, DiskHardKB: q, RepoUsedKB: q, RepoHardKB: q})
	if strings.Count(got, "FULL (less than 32 MiB free): the control-plane database stops at this quota") != 2 {
		t.Fatalf("at the limit: %q", got)
	}
	if got := row(agent.QuotaUse{DiskUsedKB: 5 << 10}); !strings.Contains(got, "no quota set") {
		t.Fatalf("without limits: %q", got)
	}
}

// ───────── the backup round: ages and the archive check ─────────

func lagRow(t *testing.T, w *world) string {
	t.Helper()
	return rowOf(t, (ops{w.d}).NodeCheck(context.Background()), "backup-lag")
}

func TestNodeCheck_BackupLagCountsSubjectsThatNeverCompleted(t *testing.T) {
	w := newWorld(t)
	advance := w.clock()
	ctx := context.Background()
	at := time.Now()
	w.st.addL2(refN(1), "active")     // never pushed, never replicated
	w.st.addL2(refN(2), "active")     // pushes and replicates
	w.st.addL2(refN(3), "restarting") // counted like an active one
	w.st.add(refN(4), "active")       // layout 1 with a row: a switch that rolled back
	w.st.addL2(refN(5), "active")     // layout 2, stopped before its first backup step: a row and no stanza
	w.st.addL2(refN(6), "deleted")    // not a subject
	w.st.addL2(refN(7), "active")     // no row: not a subject
	for _, r := range []string{cpSubject, refN(1), refN(3), refN(4), refN(6)} {
		w.st.setState(r, func(b *store.BackupState) { b.StanzaCreated = true })
	}
	w.st.setState(refN(5), func(*store.BackupState) {})
	w.st.setState(refN(2), func(b *store.BackupState) { b.StanzaCreated, b.LastPushOK, b.LastReplOK = true, &at, &at })
	never := func() string {
		t.Helper()
		row := lagRow(t, w)
		i, j := strings.Index(row, "; ")+2, strings.Index(row, "; ")+2+strings.Index(row[strings.Index(row, "; ")+2:], ";")
		return row[i:j]
	}

	// The first round sees them; nobody is counted yet.
	w.d.backupRound(ctx)
	if got := never(); got != "0 subjects never pushed, 0 never replicated" {
		t.Fatalf("first round: %q", got)
	}
	// 300 s later, to the second: still not "longer than" the threshold.
	advance(bklimit.PushLagShown)
	w.d.backupRound(ctx)
	if got := never(); got != "0 subjects never pushed, 0 never replicated" {
		t.Fatalf("at the threshold: %q", got)
	}
	// Past it: the control plane, projects 1, 3 and 5 — not the layout-1 row,
	// not the deleted project. No replication figure: the store is undeclared.
	advance(time.Second)
	if got := never(); got != "4 subjects never pushed, 0 never replicated" {
		t.Fatalf("past the push threshold, undeclared: %q", got)
	}
	// Declared: the replication age starts at the round that sees it so.
	f := w.withOffsite(offsite.StateDeclared, nil, nil)
	w.d.handOffsite()
	w.d.backupRound(ctx)
	advance(bklimit.ReplLagShown)
	if got := never(); got != "4 subjects never pushed, 0 never replicated" {
		t.Fatalf("at the replication threshold: %q", got)
	}
	advance(time.Second)
	if got := never(); got != "4 subjects never pushed, 4 never replicated" {
		t.Fatalf("past the replication threshold: %q", got)
	}
	// A subject whose push then completes leaves the figure at the next round.
	w.st.setState(refN(1), func(b *store.BackupState) { b.LastPushOK = &at })
	w.d.backupRound(ctx)
	if got := never(); got != "3 subjects never pushed, 4 never replicated" {
		t.Fatalf("after a completed push: %q", got)
	}
	// Undeclared again: the replication figure is gone at once.
	f.set(func(f *offsiteFake) { f.state = offsite.StateUndeclared })
	w.d.handOffsite()
	w.d.backupRound(ctx)
	if got := never(); got != "3 subjects never pushed, 0 never replicated" {
		t.Fatalf("undeclared again: %q", got)
	}
	// A project that leaves (deleted) leaves the figure; a store that cannot
	// be read keeps every age.
	w.st.setProjectState(refN(3), "deleted")
	w.d.backupRound(ctx)
	if got := never(); got != "2 subjects never pushed, 0 never replicated" {
		t.Fatalf("after a delete: %q", got)
	}
	w.st.err = errors.New("store: connection refused")
	w.d.backupRound(ctx)
	w.st.err = nil
	if got := never(); got != "2 subjects never pushed, 0 never replicated" {
		t.Fatalf("after a round without the store: %q", got)
	}

	// A restart of the daemon starts the ages again: the same store, a new
	// daemon, the same clock.
	w2 := newWorld(t)
	w2.st, w2.d.now = w.st, w.d.now
	d2 := w2.d
	d2.st, d2.be = w.st, &backend{st: w.st, rn: w2.rn, bk: w2.jobs}
	w2.d.backupRound(ctx)
	advance(bklimit.PushLagShown)
	if got := lagRow(t, w2); !strings.Contains(got, "; 0 subjects never pushed, 0 never replicated;") {
		t.Fatalf("a restarted daemon, 300 s on: %q", got)
	}
	advance(time.Second)
	if got := lagRow(t, w2); !strings.Contains(got, "; 2 subjects never pushed, 0 never replicated;") {
		t.Fatalf("a restarted daemon past the threshold: %q", got)
	}
	// The store's own two counts lead the row; the replication's only while a
	// store is declared.
	w.st.lagPush, w.st.lagRepl = 3, 1
	if got := lagRow(t, w); !strings.HasPrefix(got, "3 subjects over the push threshold (300s), 0 over the replication threshold (600s); ") {
		t.Fatalf("the lag counts, undeclared: %q", got)
	}
	f.set(func(f *offsiteFake) { f.state = offsite.StateDeclared })
	if got := lagRow(t, w); !strings.HasPrefix(got, "3 subjects over the push threshold (300s), 1 over the replication threshold (600s); ") {
		t.Fatalf("the lag counts: %q", got)
	}
}

func TestNodeCheck_ArchiveFailingIsNoticedAndCounted(t *testing.T) {
	failingCount := func(t *testing.T, w *world) string {
		t.Helper()
		row := lagRow(t, w)
		i := strings.Index(row, "replicated; ") + len("replicated; ")
		return row[i : i+strings.Index(row[i:], ";")]
	}
	served := func(w *world, refs ...string) {
		for _, r := range append([]string{cpSubject}, refs...) {
			w.st.setState(r, func(b *store.BackupState) { b.StanzaCreated = true })
		}
	}

	t.Run("a subject failing at every check", func(t *testing.T) {
		w := adoptedWorld(t, 0)
		advance := w.clock()
		ctx := context.Background()
		w.st.addL2(refN(1), "active")     // fails
		w.st.addL2(refN(2), "active")     // archives
		w.st.addL2(refN(3), "active")     // stanza not made yet: not asked
		w.st.add(refN(4), "active")       // layout 1: not asked
		w.st.addL2(refN(5), "restarting") // its cluster is being replaced: not asked
		served(w, refN(1), refN(2), refN(4), refN(5))
		w.st.setState(refN(3), func(*store.BackupState) {})
		var sessMu sync.Mutex
		var sessErr error // of project 1's session, when set
		session := func(err error) {
			sessMu.Lock()
			sessErr = err
			sessMu.Unlock()
		}
		var fails atomic.Bool
		fails.Store(true)
		w.ag.archiveFailing = func(_ context.Context, s agent.Spec) (bool, error) {
			if s.Ref != refN(1) {
				return false, nil
			}
			sessMu.Lock()
			err := sessErr
			sessMu.Unlock()
			if err != nil {
				return true, err // "failing" beside an error is still not known
			}
			return fails.Load(), nil
		}
		var cpFails atomic.Bool
		w.st.cpFailing = func() (bool, error) { return cpFails.Load(), nil }

		w.d.backupRound(ctx)
		asked := []string{"ArchiveFailing:" + refN(1), "ArchiveFailing:" + refN(2)}
		for _, c := range w.c.all() {
			if strings.HasPrefix(c, "ArchiveFailing:") && !slices.Contains(asked, c) {
				t.Fatalf("asked %s: only served layout-2 projects with a stanza are asked", c)
			}
		}
		if w.c.count("ArchiveFailing:"+refN(1)) != 1 || w.c.count("ArchiveFailing:"+refN(2)) != 1 || w.st.archiveRead.Load() != 1 {
			t.Fatalf("each subject is asked once a round, the control plane on the store: %q, %d", w.c.all(), w.st.archiveRead.Load())
		}
		// No notice and no count before the failure has lasted longer than 300 s.
		advance(bklimit.PushLagShown)
		w.d.backupRound(ctx)
		if n := w.st.noticed(); len(n) != 0 || failingCount(t, w) != "0 subjects archive failing" {
			t.Fatalf("at 300 s: notices %q, %q", n, failingCount(t, w))
		}
		advance(time.Second)
		if failingCount(t, w) != "1 subjects archive failing" {
			t.Fatalf("past 300 s the subject is counted: %q", failingCount(t, w))
		}
		w.d.backupRound(ctx)
		if n := w.st.noticed(); !slices.Equal(n, []string{refN(1) + ":archive-failing"}) {
			t.Fatalf("notices past 300 s: %q", n)
		}
		// The notice is raised at each check while it lasts.
		w.d.backupRound(ctx)
		if n := w.st.noticed(); len(n) != 2 {
			t.Fatalf("notices after another check: %q", n)
		}
		// A session that fails is not "failing" and leaves the age as it is:
		// no notice from that round, the count stays, and the next failing
		// answer is past the threshold at once.
		session(errSession)
		w.d.backupRound(ctx)
		if n := w.st.noticed(); len(n) != 2 || failingCount(t, w) != "1 subjects archive failing" {
			t.Fatalf("after a failed session: notices %q, %q", n, failingCount(t, w))
		}
		session(nil)
		w.d.backupRound(ctx)
		if n := w.st.noticed(); len(n) != 3 {
			t.Fatalf("after the session came back: notices %q", n)
		}
		// A check that is not failing returns the figure to 0, and a new
		// failure starts a new age.
		fails.Store(false)
		w.d.backupRound(ctx)
		if n := w.st.noticed(); len(n) != 3 || failingCount(t, w) != "0 subjects archive failing" {
			t.Fatalf("after a check that is not failing: notices %q, %q", n, failingCount(t, w))
		}
		fails.Store(true)
		w.d.backupRound(ctx)
		advance(bklimit.PushLagShown)
		w.d.backupRound(ctx)
		if n := w.st.noticed(); len(n) != 3 || failingCount(t, w) != "0 subjects archive failing" {
			t.Fatalf("a new failure, 300 s old: notices %q, %q", n, failingCount(t, w))
		}
		// The control plane, read on the store's own connection.
		cpFails.Store(true)
		w.d.backupRound(ctx)
		advance(bklimit.PushLagShown + time.Second)
		w.d.backupRound(ctx)
		if n := w.st.noticed(); !slices.Contains(n, cpSubject+":archive-failing") || failingCount(t, w) != "2 subjects archive failing" {
			t.Fatalf("the control plane failing: notices %q, %q", n, failingCount(t, w))
		}
		// A subject that is no longer served is no longer counted.
		w.st.setProjectState(refN(1), "restoring")
		w.d.backupRound(ctx)
		if failingCount(t, w) != "1 subjects archive failing" {
			t.Fatalf("after the project left: %q", failingCount(t, w))
		}
		// While containment has failed nobody is asked.
		w.ag.failed.Store(true)
		before := w.c.count("ArchiveFailing:") + int(w.st.archiveRead.Load())
		w.d.backupRound(ctx)
		if got := w.c.count("ArchiveFailing:") + int(w.st.archiveRead.Load()); got != before {
			t.Fatal("a cluster was asked while containment has failed")
		}
	})

	t.Run("a project not adopted is not asked", func(t *testing.T) {
		w := newWorld(t)
		w.st.addL2(refN(1), "active")
		served(w, refN(1))
		w.fill() // pending
		w.d.backupRound(context.Background())
		if w.c.index("ArchiveFailing:") >= 0 {
			t.Fatalf("a pending project was asked: %q", w.c.all())
		}
		w.d.adopted(refN(1), w.d.generation())
		w.d.backupRound(context.Background())
		if w.c.index("ArchiveFailing:"+refN(1)) < 0 {
			t.Fatal("control: an adopted project is asked")
		}
	})

	// 28 subjects whose sessions answer only when their time is up: at most
	// four are read at a time, each is cut at its own bound, and the round
	// ends inside the push interval. None is "failing".
	t.Run("28 slow subjects", func(t *testing.T) {
		w := adoptedWorld(t, 0)
		advance := w.clock()
		var refs []string
		for i := 1; i <= 28; i++ {
			w.st.addL2(refN(i), "active")
			refs = append(refs, refN(i))
		}
		served(w, refs...)
		w.d.archCall, w.d.archEvery = 150*time.Millisecond, 20*time.Second
		var running, peak, cut atomic.Int32
		w.ag.archiveFailing = func(ctx context.Context, _ agent.Spec) (bool, error) {
			n := running.Add(1)
			defer running.Add(-1)
			for {
				if p := peak.Load(); n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			<-ctx.Done() // a server that never answers: only the daemon's bound ends it
			cut.Add(1)
			return true, ctx.Err()
		}
		start := time.Now()
		w.d.backupRound(context.Background())
		took := time.Since(start)
		if peak.Load() != 4 {
			t.Fatalf("%d sessions at a time, want 4", peak.Load())
		}
		if cut.Load() != 28 {
			t.Fatalf("%d of 28 subjects were read", cut.Load())
		}
		if took < 7*w.d.archCall || took >= w.d.archEvery {
			t.Fatalf("the round took %v: want seven batches of %v and less than the interval of %v", took, w.d.archCall, w.d.archEvery)
		}
		advance(time.Hour)
		w.d.archCall = time.Millisecond
		w.d.backupRound(context.Background())
		if n := w.st.noticed(); len(n) != 0 || failingCount(t, w) != "0 subjects archive failing" {
			t.Fatalf("sessions out of time counted as failing: notices %q, %q", n, failingCount(t, w))
		}
	})

	// A round that cannot finish inside the interval ends there: the subjects
	// it did not reach are not known.
	t.Run("the round ends with the interval", func(t *testing.T) {
		w := adoptedWorld(t, 0)
		var refs []string
		for i := 1; i <= 12; i++ {
			w.st.addL2(refN(i), "active")
			refs = append(refs, refN(i))
		}
		served(w, refs...)
		w.d.archCall, w.d.archEvery = 10*time.Second, 300*time.Millisecond
		w.ag.archiveFailing = func(ctx context.Context, _ agent.Spec) (bool, error) {
			<-ctx.Done()
			return false, ctx.Err()
		}
		start := time.Now()
		w.d.backupRound(context.Background())
		if took := time.Since(start); took > 5*time.Second {
			t.Fatalf("the round took %v with an interval of %v", took, w.d.archEvery)
		}
	})
}

var errSession = errors.New("pgsock: session budget exceeded")

// ───────── the ruleset ─────────

// The drift tick's reload is the ensure that renders from the saved set, not
// a load of the file as it is.
func TestDrift_ReloadRendersFromTheSavedSet(t *testing.T) {
	w := driftWorld(t)
	var ensures atomic.Int32
	model := w.d.nftEnsure
	w.d.nftEnsure = func(ctx context.Context, held func() bool) (bool, error) {
		ensures.Add(1)
		return model(ctx, held)
	}
	w.d.driftTick(context.Background())
	if ensures.Load() != 0 {
		t.Fatal("control: a passing check reloads nothing")
	}
	w.nftCheckErr = func(n int) error {
		if n <= 3 {
			return errors.New("nft: supapace tables drifted")
		}
		return nil
	}
	w.d.driftTick(context.Background())
	if ensures.Load() != 1 || w.ag.ContainmentFailed() {
		t.Fatalf("%d ensures, containment failed %v", ensures.Load(), w.ag.ContainmentFailed())
	}
	// An ensure that fails is the tick's verdict.
	w.nftCheckErr = nil
	w.d.nftEnsure = func(context.Context, func() bool) (bool, error) {
		ensures.Add(1)
		return true, errors.New("nft: the saved address set is refused")
	}
	w.nftCheckErr = func(int) error { return errors.New("nft: supapace tables drifted") }
	w.d.driftTick(context.Background())
	if ensures.Load() != 2 || !w.ag.ContainmentFailed() {
		t.Fatalf("%d ensures, containment failed %v", ensures.Load(), w.ag.ContainmentFailed())
	}
}

// ───────── against the real store, the real job runner ─────────

// launchAgent is a node agent whose job launcher is the test's. Every other
// method is the embedded agent's, and none of them is called.
type launchAgent struct {
	*agent.Agent
	c   *calls
	run func(context.Context, agent.JobSpec) (agent.JobResult, error)
}

func (a *launchAgent) RunJob(ctx context.Context, j agent.JobSpec) (agent.JobResult, error) {
	a.c.add("RunJob:" + j.Subject + ":" + j.Kind)
	return a.run(ctx, j)
}
func (a *launchAgent) KillJobs(_ context.Context, subject string) error {
	a.c.add("KillJobs:" + subject)
	return nil
}
func (a *launchAgent) ContainmentFailed() bool { return false }
func (a *launchAgent) QuotaUse(context.Context, int) (agent.QuotaUse, error) {
	return agent.QuotaUse{}, nil
}
func (a *launchAgent) RepoSpace(context.Context) (int64, int64, error) { return 1 << 20, 1 << 20, nil }
func (a *launchAgent) SetReplicatorQuota(context.Context, int) error   { return nil }
func (a *launchAgent) StopCluster(context.Context, string) error       { return nil }
func (a *launchAgent) RemoveFetch(context.Context, agent.Spec) error   { return nil }

// wired is a daemon wired as serve wires it — the operation worker, the job
// runner and the resolver on the real store — with the test's job launcher
// and a store declared at a documentation address.
func wired(t *testing.T, p nodecfg.Paths, cfg nodecfg.Config, st *store.Store, ag *launchAgent) *daemon {
	t.Helper()
	// As serve does before it wires: the control plane's stanza passphrase.
	// The database's root is shared by the package's tests: a file another
	// test sealed with its own key is not this node's.
	if err := os.MkdirAll(filepath.Dir(p.CPStanzaSealed()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p.CPStanzaSealed()); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err := offsite.EnsureControlPlanePass(p, secrets.KEK{}); err != nil {
		t.Fatal(err)
	}
	d := newDaemon(p, ag)
	d.cfg = cfg
	be := wire(d, st, ag, secrets.KEK{}, cfg, p)
	d.be, d.st, d.rn = be, be.st, be.rn
	b := func(name string) offsite.Bucket {
		return offsite.Bucket{Name: name, Write: offsite.Credential{AccessKey: "AKIDWRITE00000000001", SecretKey: "w"},
			Read: offsite.Credential{AccessKey: "AKIDREADONLY00000001", SecretKey: "r"}}
	}
	decl := offsite.Declaration{Endpoint: "https://store.example:8443", Region: "r1", PathStyle: true, Projects: b("projects"), ControlPlane: b("cp")}
	be.res.load = func(nodecfg.Paths, secrets.KEK) (offsite.Declaration, offsite.State, error) {
		return decl, offsite.StateDeclared, nil
	}
	be.res.saved = func(nodecfg.Paths) ([]netip.AddrPort, error) { return addrs("192.0.2.10:8443"), nil }
	d.handOffsite()
	if got := be.bk.Offsite(); got != "declared" {
		t.Fatalf("the wired runner says %q", got)
	}
	return d
}

func cpJobs(t *testing.T, p nodecfg.Paths) []string {
	t.Helper()
	c, err := dbConn(p.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	rows, err := c.Query(context.Background(), "select kind || ':' || lane || ':' || deadline_s || ':' || state from backup_job where subject = 'cp' order by id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

// The control plane's stanza, first full backup and check are queued once: a
// second start, and every round, add nothing while that pass is on its way
// or once the stanza has its backup. A pass that failed is queued again.
func TestBoot_ControlPlaneStanzaQueuedOnce(t *testing.T) {
	p, cfg, st := realStore(t, false)
	ctx := context.Background()
	d := newDaemon(p, newFakeAgent(&calls{}))
	d.cfg, d.st = cfg, st
	queue := func() {
		t.Helper()
		if err := d.queueControlPlane(ctx); err != nil {
			t.Fatal(err)
		}
	}
	disk, repo := nodecfg.CPQuotas(cfg, p)
	row := func(kind, state string) string {
		dl, err := bklimit.Deadline(kind, disk, repo)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%s:backup:%d:%s", kind, int(dl/time.Second), state)
	}
	// The first start: the row, named after the database, and the three jobs
	// in the order the queue serves them.
	queue()
	bs, err := st.GetBackupState(ctx, cpSubject)
	if err != nil || bs.Incarnation == "" || bs.Incarnation == "1" || bs.StanzaCreated {
		t.Fatalf("the control plane's backup state: %+v, %v", bs, err)
	}
	first := []string{row("stanza-create", "queued"), row("backup", "queued"), row("check", "queued")}
	if got := cpJobs(t, p); !slices.Equal(got, first) {
		t.Fatalf("jobs after the first start %q, want %q", got, first)
	}
	// A second start and two rounds while they are queued, then while the
	// first runs: nothing more.
	queue()
	queue()
	j, ok, err := st.NextJob(ctx, "backup")
	if err != nil || !ok || j.Kind != "stanza-create" {
		t.Fatalf("the first job picked: %+v %v %v", j, ok, err)
	}
	queue()
	if got := cpJobs(t, p); len(got) != 3 {
		t.Fatalf("jobs after more starts %q", got)
	}
	// The pass fails: the next round queues all three again, once.
	end := func(kind, state string) int64 {
		t.Helper()
		j, ok, err := st.NextJob(ctx, "backup")
		if err != nil || !ok || j.Kind != kind {
			t.Fatalf("picked %+v %v %v, want a %s job", j, ok, err, kind)
		}
		code := ""
		if state == "failed" {
			code = "pgbackrest"
		}
		if err := st.FinishJob(ctx, j.ID, state, code, "", nil); err != nil {
			t.Fatal(err)
		}
		return j.ID
	}
	if err := st.FinishJob(ctx, j.ID, "failed", "pgbackrest", "", nil); err != nil {
		t.Fatal(err)
	}
	end("backup", "failed")
	end("check", "failed")
	queue()
	queue()
	if got := cpJobs(t, p); len(got) != 6 || !slices.Equal(got[3:], first) {
		t.Fatalf("jobs after a failed pass %q", got)
	}
	// The stanza is made, its backup fails: only the backup and the check again.
	end("stanza-create", "done")
	if err := st.MarkStanza(ctx, cpSubject); err != nil {
		t.Fatal(err)
	}
	end("backup", "failed")
	end("check", "done")
	queue()
	queue()
	if got := cpJobs(t, p); len(got) != 8 || !slices.Equal(got[6:], first[1:]) {
		t.Fatalf("jobs with a stanza and no backup %q", got)
	}
	// The backup is recorded: nothing is ever queued again.
	id := end("backup", "done")
	end("check", "done")
	if err := st.RecordSet(ctx, store.BackupSet{Subject: cpSubject, Label: "20260102-030405F", TLI: 1,
		StartSegment: "000000010000000000000002", StopSegment: "000000010000000000000003", StartLSN: "0/2000028", StopLSN: "0/3000100",
		StartAt: time.Now().Add(-time.Minute), StopAt: time.Now(), JobID: id}); err != nil {
		t.Fatal(err)
	}
	queue()
	queue()
	if got := cpJobs(t, p); len(got) != 8 {
		t.Fatalf("jobs after the first backup %q", got)
	}
}

// launched waits for the next launch of kind and returns its replication mode.
func launched(t *testing.T, ch <-chan string, kind string) string {
	t.Helper()
	for end := time.After(60 * time.Second); ; {
		select {
		case s := <-ch:
			if k, mode, _ := strings.Cut(s, ":"); k == kind {
				return mode
			}
		case <-end:
			t.Fatalf("no %s job was launched", kind)
		}
	}
}

// After a recovery the node is in a new epoch: the first replication a
// started daemon launches for a subject lists the store and rebuilds the
// record — it uploads nothing. The store is fully declared from the
// daemon's first moment in the new epoch, as a declaration that outlived the
// recovery leaves it: the rebuild still comes first. Control: in the epoch the record was made in,
// the same job is a copy.
func TestBoot_NewEpochRebuildsBeforeUpload(t *testing.T) {
	p, cfg, st := realStore(t, false)
	ctx := context.Background()
	if err := st.EnsureBackupState(ctx, cpSubject); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkStanza(ctx, cpSubject); err != nil {
		t.Fatal(err)
	}
	launches := make(chan string, 256)
	ag := &launchAgent{c: &calls{}, run: func(_ context.Context, j agent.JobSpec) (agent.JobResult, error) {
		var in jobio.Input
		mode := ""
		if err := json.Unmarshal(j.Input, &in); err == nil && in.Repl != nil {
			mode = in.Repl.Mode
		}
		select {
		case launches <- j.Kind + ":" + mode:
		default:
		}
		return agent.JobResult{ExitCode: 3}, nil // no result line: recorded as crashed, nothing else written
	}}
	start := func() (stop func()) {
		t.Helper()
		d := wired(t, p, cfg, st, ag)
		if err := d.be.bk.Start(ctx); err != nil {
			t.Fatal(err)
		}
		rctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { d.be.bk.Run(rctx); close(done) }()
		return func() { cancel(); <-done }
	}
	replicate := func() string {
		t.Helper()
		if _, err := st.SubmitJob(ctx, store.NewJob{Subject: cpSubject, Lane: "push", Kind: "replicate", DeadlineS: 300}); err != nil {
			t.Fatal(err)
		}
		return launched(t, launches, "replicate")
	}
	// The record of the first epoch is rebuilt (an empty store, one page).
	if err := st.MergeListing(ctx, cpSubject, store.ListingPage{Last: true, Launch: 1}, 1); err != nil {
		t.Fatal(err)
	}
	stop := start()
	if mode := replicate(); mode != "copy" {
		t.Fatalf("control: in the epoch its record was rebuilt in, the replication is %q, want a copy", mode)
	}
	stop()
	if _, err := st.EnterNewEpoch(ctx, 0, 1); err != nil {
		t.Fatal(err)
	}
	stop = start()
	defer stop()
	if mode := replicate(); mode != "rebuild" {
		t.Fatalf("the first replication in the new epoch is %q, want the rebuild", mode)
	}
}

// A job that runs when the daemon stops is stopped with it — the lanes
// return only once its launcher has — and its row is left running: the next
// start removes the job containers first and then ends it interrupted.
func TestShutdown_LeavesJobsToNextStart(t *testing.T) {
	p, cfg, st := realStore(t, false)
	ctx := context.Background()
	if err := st.EnsureBackupState(ctx, cpSubject); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkStanza(ctx, cpSubject); err != nil {
		t.Fatal(err)
	}
	c := &calls{}
	entered := make(chan struct{}, 16)
	ag := &launchAgent{c: c, run: func(ctx context.Context, j agent.JobSpec) (agent.JobResult, error) {
		entered <- struct{}{}
		<-ctx.Done() // the launcher stops the container when its context ends
		c.add("job stopped")
		return agent.JobResult{}, ctx.Err()
	}}
	d := wired(t, p, cfg, st, ag)
	if err := d.be.bk.Start(ctx); err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { d.be.bk.Run(rctx); c.add("lanes returned"); close(done) }()
	select { // the scheduler queues the control plane's push; a lane launches it
	case <-entered:
	case <-time.After(60 * time.Second):
		t.Fatal("no job was launched")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("the lanes did not return")
	}
	c.before(t, "RunJob:cp:push", "job stopped", "lanes returned")
	j, ok, err := st.LastJob(ctx, cpSubject, "push")
	if err != nil || !ok || j.State != "running" {
		t.Fatalf("the job after the stop: %+v %v %v; want it left running", j, ok, err)
	}
	// The next start.
	d2 := wired(t, p, cfg, st, ag)
	c.log = nil
	if err := d2.be.bk.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.all(), []string{"KillJobs:"}) {
		t.Fatalf("the next start called %q, want the removal of every job container", c.all())
	}
	if j, _, err = st.LastJob(ctx, cpSubject, "push"); err != nil || j.State != "failed" || j.Code != "interrupted" {
		t.Fatalf("the job after the next start: %+v %v; want failed, interrupted", j, err)
	}
}

func lastIndex(s []string, v string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == v {
			return i
		}
	}
	return -1
}

// After a recovery the record may hold an older timeline than the one a
// project's cluster is on. At adoption the daemon reads each layout-2
// cluster's timeline and compares it with the newest recorded one: a
// difference is noticed on that project, naming both, and the project is
// adopted all the same. A cluster that cannot be read is adopted without a
// notice and read again at the next round; a project with no recorded
// timeline, or at layout 1, is not asked.
func TestAdoption_ATimelineOtherThanTheRecordedOneIsNoticedNotRefused(t *testing.T) {
	w := newWorld(t)
	for i := 1; i <= 4; i++ {
		w.st.addL2(refN(i), "active")
	}
	w.st.add(refN(5), "active") // layout 1
	w.st.timelines = map[string][]store.Timeline{
		// the record knows 1; 2 came back abandoned, 3 was never confirmed
		refN(1): {{TLI: 1, State: "recorded"}, {TLI: 2, State: "abandoned"}, {TLI: 3, State: "pending"}},
		refN(2): {{TLI: 1, State: "recorded"}, {TLI: 2, State: "recorded"}}, // control: the cluster's own
		refN(3): {{TLI: 1, State: "recorded"}},
		refN(4): {{TLI: 2, State: "abandoned"}}, // nothing recorded to compare with
		refN(5): {{TLI: 1, State: "recorded"}},  // layout 1: would differ, were it asked
	}
	var unreadable atomic.Bool
	unreadable.Store(true)
	w.ag.timeline = func(_ context.Context, s agent.Spec) (int, error) {
		if s.Ref == refN(3) && unreadable.Load() {
			return 0, errors.New("the session ran out of time")
		}
		return 2, nil
	}
	w.fill()
	calls := w.round()

	for i := 1; i <= 5; i++ {
		if w.ag.route(refN(i)) != "active" || w.d.isPending(refN(i)) {
			t.Fatalf("%s: route %q, pending %v; every project is adopted all the same", refN(i), w.ag.route(refN(i)), w.d.isPending(refN(i)))
		}
	}
	for i, want := range []int{1, 1, 1, 0, 0} {
		if got := count(calls, "Timeline:"+refN(i+1)); got != want {
			t.Fatalf("%s asked for its timeline %d times, want %d; calls %q", refN(i+1), got, want, calls)
		}
	}
	// The read comes after the route: it holds nothing of the adoption up.
	first := func(prefix string) int {
		return slices.IndexFunc(calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
	}
	if r, tl := first("SetRoute:"+refN(1)), first("Timeline:"+refN(1)); r < 0 || tl < r {
		t.Fatalf("route at %d, timeline read at %d: %q", r, tl, calls)
	}
	want := []string{refN(1) + ":timeline-mismatch:the cluster is on timeline 2; the newest recorded timeline is 1"}
	if got := w.st.noticedText(); !slices.Equal(got, want) {
		t.Fatalf("notices %q, want %q", got, want)
	}

	// The next round asks only the cluster that could not be read — still
	// unreadable, then readable and on another timeline than the record's.
	if calls := w.round(); count(calls, "Timeline:") != 1 || count(calls, "Timeline:"+refN(3)) != 1 || len(w.st.noticedText()) != 1 {
		t.Fatalf("second round: %q, notices %q", calls, w.st.noticedText())
	}
	unreadable.Store(false)
	want = append(want, refN(3)+":timeline-mismatch:the cluster is on timeline 2; the newest recorded timeline is 1")
	if calls := w.round(); count(calls, "Timeline:") != 1 || !slices.Equal(w.st.noticedText(), want) {
		t.Fatalf("third round: %q, notices %q", calls, w.st.noticedText())
	}
	// Settled: nobody is asked again — also not a project whose cluster a
	// later round starts again.
	w.ag.setUp("pg-"+refN(1), false)
	if calls := w.round(); !has(calls, "EnsureCluster:"+refN(1)) || count(calls, "Timeline:") != 0 || len(w.st.noticedText()) != 2 {
		t.Fatalf("fourth round: %q, notices %q", calls, w.st.noticedText())
	}

	// A project deleted before its cluster could be read is dropped.
	unreadable.Store(true)
	w2 := newWorld(t)
	w2.st.addL2(refN(3), "active")
	w2.st.timelines = map[string][]store.Timeline{refN(3): {{TLI: 1, State: "recorded"}}}
	w2.ag.timeline = w.ag.timeline
	w2.fill()
	w2.round()
	w2.st.setProjectState(refN(3), "deleted")
	if calls := w2.round(); count(calls, "Timeline:") != 0 {
		t.Fatalf("a deleted project was asked: %q", calls)
	}
	w2.d.mu.Lock()
	due := len(w2.d.tlDue)
	w2.d.mu.Unlock()
	if calls := w2.round(); due != 0 || count(calls, "Timeline:") != 0 || len(w2.st.noticedText()) != 0 {
		t.Fatalf("a deleted project stayed due (%d): %q", due, calls)
	}
}

func (s *fakeStore) noticedText() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.noticeText)
}

// count is the number of calls beginning with prefix.
func count(calls []string, prefix string) (n int) {
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// The daemon's escrow row is built by the one function `escrow show` and
// `escrow ack` build the set with, on the daemon's own store: what `escrow
// ack` acknowledged reads acknowledged, and a set that would print
// differently now — another worker image — does not.
func TestNodeCheck_EscrowRowIsTheSetEscrowAckAcknowledged(t *testing.T) {
	e := newEscrowNode(t)
	cfg, err := nodecfg.Load(e.p.NodeJSON())
	if err != nil {
		t.Fatal(err)
	}
	ag := &launchAgent{Agent: agent.New(cfg, e.p), c: &calls{}}
	d := newDaemon(e.p, ag)
	d.cfg = cfg
	be := wire(d, e.st, ag, e.k, cfg, e.p)
	d.be, d.st, d.rn = be, be.st, be.rn
	ctx := context.Background()

	if acked, why := d.escrowAcked(ctx); acked || !strings.Contains(why, "the control plane has no backup stanza yet") {
		t.Fatalf("before the stanza: %v, %q", acked, why)
	}
	e.stanza()
	if acked, why := d.escrowAcked(ctx); acked || !strings.Contains(why, "supapaced escrow ack") {
		t.Fatalf("before the acknowledgement: %v, %q", acked, why)
	}
	if code, _, errs := e.run("", "escrow", "ack"); code != 0 {
		t.Fatalf("escrow ack: exit %d: %s", code, errs)
	}
	if acked, why := d.escrowAcked(ctx); !acked {
		t.Fatalf("after escrow ack: not acknowledged: %q", why)
	}
	good := e.imageID
	e.imageID = "sha256:" + strings.Repeat("cd", 32)
	if acked, _ := d.escrowAcked(ctx); acked {
		t.Fatal("another worker image: still acknowledged")
	}
	e.imageID = good
	if acked, why := d.escrowAcked(ctx); !acked { // control: the same node again
		t.Fatalf("control: %q", why)
	}
}

// A start on a node whose control-plane restore is marked ends at the
// control-plane database, before anything of the last run is removed, and
// says what the operator does: run the recovery again. Control: the same
// failure without the mark does not say it.
func TestBoot_AMarkedRestoreSaysRunRecoverAgain(t *testing.T) {
	w := newWorld(t)
	w.ag.cpDB = func() error { return errors.New("agent: the control-plane database is not started here") }
	const say = "run supapaced recover again"
	l := captureLogs(t)
	if _, ok := w.d.boot(context.Background()); ok || strings.Contains(l.String(), say) {
		t.Fatalf("control: boot ok %v, log %q", ok, l.String())
	}
	if err := os.MkdirAll(filepath.Dir(w.d.p.CPRestoring()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.d.p.CPRestoring(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	before := len(w.c.all())
	if _, ok := w.d.boot(context.Background()); ok || !strings.Contains(l.String(), say) {
		t.Fatalf("boot ok %v, log %q", ok, l.String())
	}
	// Nothing of a stopped recovery is touched by the start.
	for _, c := range w.c.all()[before:] {
		if strings.HasPrefix(c, "KillJobs") || strings.HasPrefix(c, "DrainAllRoutes") {
			t.Fatalf("the start went on past the control-plane database: %q", w.c.all()[before:])
		}
	}
}

// A comparison that the store kept from being made or from being recorded
// stays due: a record that cannot be read, a project read that fails, then a
// notice that cannot be written, each leave the project for the next round.
func TestAdoption_ATimelineComparisonTheStoreInterruptedIsMadeAgain(t *testing.T) {
	w := newWorld(t)
	w.st.addL2(refN(1), "active")
	w.st.timelines = map[string][]store.Timeline{refN(1): {{TLI: 1, State: "recorded"}}}
	var on atomic.Int32 // 0: the cluster cannot be read
	w.ag.timeline = func(context.Context, agent.Spec) (int, error) {
		if on.Load() == 0 {
			return 0, errors.New("no session")
		}
		return int(on.Load()), nil
	}
	w.fill()
	w.round()
	set := func(f func()) {
		w.st.mu.Lock()
		f()
		w.st.mu.Unlock()
	}
	on.Store(2)
	set(func() { w.st.err = errors.New("store: no connection") }) // the record's timelines cannot be read
	if calls := w.round(); count(calls, "Timelines:") != 1 || count(calls, "Timeline:") != 0 {
		t.Fatalf("while the record cannot be read: %q", calls)
	}
	set(func() { w.st.err = nil })
	set(func() { w.st.getErr = errors.New("store: no connection") })
	if calls := w.round(); count(calls, "Timeline:") != 0 || len(w.st.noticedText()) != 0 {
		t.Fatalf("while the project cannot be read: %q", calls)
	}
	set(func() { w.st.getErr, w.st.noticeErr = nil, errors.New("store: no connection") })
	if calls := w.round(); count(calls, "Timeline:") != 1 || len(w.st.noticedText()) != 0 {
		t.Fatalf("while the notice cannot be written: %q, notices %q", calls, w.st.noticedText())
	}
	set(func() { w.st.noticeErr = nil })
	if calls := w.round(); count(calls, "Timeline:") != 1 || len(w.st.noticedText()) != 1 {
		t.Fatalf("once the store answers: %q, notices %q", calls, w.st.noticedText())
	}
	if calls := w.round(); count(calls, "Timeline:") != 0 { // control: settled
		t.Fatalf("after the notice: %q", calls)
	}
}

// A project whose comparison is still due and which is pending again (every
// project is, after a containment failure) is compared when it is adopted
// again, not while it waits.
func TestAdoption_APendingProjectIsComparedAtItsAdoption(t *testing.T) {
	w := newWorld(t)
	w.st.addL2(refN(1), "active")
	w.st.timelines = map[string][]store.Timeline{refN(1): {{TLI: 1, State: "recorded"}}}
	var readable atomic.Bool
	w.ag.timeline = func(context.Context, agent.Spec) (int, error) {
		if !readable.Load() {
			return 0, errors.New("no session")
		}
		return 2, nil
	}
	w.fill()
	w.round() // adopted; its timeline could not be read
	readable.Store(true)
	w.d.markRefill()
	w.st.lock(refN(1), true) // an operation holds it: the adoption waits
	if calls := w.round(); count(calls, "Timeline:") != 0 || !w.d.isPending(refN(1)) {
		t.Fatalf("while it waits for its adoption (pending %v): %q", w.d.isPending(refN(1)), calls)
	}
	w.st.lock(refN(1), false)
	if calls := w.round(); count(calls, "Timeline:") != 1 || len(w.st.noticedText()) != 1 || w.d.isPending(refN(1)) {
		t.Fatalf("at its adoption: %q, notices %q", calls, w.st.noticedText())
	}
}

// A declaration of the object store written while the daemon runs is taken up
// before a submitted operation is judged: the resolver's loop is asked for a
// round at once (the endpoint's addresses installed when they changed), then
// the declaration is handed to the job runner — so a restore from the store
// asked right after the declaration was completed is accepted, not refused
// as on a store partly declared. The unchanged declaration costs no round. A
// round that does not end within the bound is not waited for: the
// declaration is handed over with the set the tables hold, and the log says
// so.
func TestOps_SubmitTakesUpADeclarationWrittenSince(t *testing.T) {
	w := newWorld(t)
	first, second := addrs("192.0.2.10:8443"), addrs("192.0.2.20:8443")
	f := w.withOffsite(offsite.StatePartial, first, first)
	w.st.add(refN(1), "active")
	// The worker judges as the real one does: by what the job runner holds.
	w.rn.submit = func(string) error {
		if w.jobs.Offsite() != "declared" {
			return fmt.Errorf("%w: off-site store partly declared", store.ErrConflict)
		}
		return nil
	}
	w.start()
	eventually(t, 5*time.Second, "adopted, the partial declaration handed over", func() bool {
		st, _, _ := w.jobs.handed()
		return !w.d.isPending(refN(1)) && st == offsite.StatePartial
	})
	o := ops{w.d}
	ctx := context.Background()
	from := json.RawMessage(`{"to":"latest","from":"offsite"}`)
	if _, err := o.Submit(ctx, "restore", refN(1), from); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("control: a restore on a store partly declared: %v", err)
	}
	counts := func() (resolves, installs, hands int) {
		f.mu.Lock()
		defer f.mu.Unlock()
		_, _, hands = w.jobs.handed()
		return f.resolves, f.installs, hands
	}

	// The declaration is completed, at an endpoint of other addresses; the
	// restore follows at once, no tick in between.
	f.set(func(f *offsiteFake) {
		f.state, f.resolved = offsite.StateDeclared, second
		f.decl.Projects.Name = "projects"
	})
	asked := time.Now()
	if id, err := o.Submit(ctx, "restore", refN(1), from); err != nil || id != 7 {
		t.Fatalf("a restore right after the declaration was completed: %d, %v", id, err)
	}
	// The round asked for was answered: the submission did not sit out its bound.
	if d := time.Since(asked); d > w.d.takeUpMax/2 {
		t.Fatalf("the submission took %v of a bound of %v: the resolver's round was not answered", d, w.d.takeUpMax)
	}
	if st, set, _ := w.jobs.handed(); st != offsite.StateDeclared || !slices.Equal(set, second) {
		t.Fatalf("the job runner holds %q with %v, want declared with the endpoint's new addresses %v", st, set, second)
	}
	// Unchanged since: the next submission asks for no round and no hand-over.
	r0, i0, h0 := counts()
	for _, kind := range []string{"restore", "restart", "delete"} {
		if _, err := o.Submit(ctx, kind, refN(1), from); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}
	if r, i, h := counts(); r != r0 || i != i0 || h != h0 {
		t.Fatalf("an unchanged declaration cost %d resolves, %d installs, %d hand-overs", r-r0, i-i0, h-h0)
	}
	// A restart and a delete take a changed declaration up as a restore does.
	for n, kind := range []string{"restart", "delete"} {
		f.set(func(f *offsiteFake) { f.decl.Region = fmt.Sprint("r", n+2) })
		_, _, before := counts()
		if _, err := o.Submit(ctx, kind, refN(1), from); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if _, _, h := counts(); h <= before {
			t.Fatalf("%s did not take the changed declaration up", kind)
		}
	}

	// A declaration that cannot be read: nothing is asked of the resolver,
	// the runner keeps what it has and the submission is judged by that.
	f.set(func(f *offsiteFake) { f.loadErr = errors.New("sealed file: authentication failed") })
	r0, _, h0 = counts()
	if _, err := o.Submit(ctx, "restore", refN(1), from); err != nil {
		t.Fatalf("with an unreadable declaration: %v", err)
	}
	if r, _, h := counts(); r != r0 || h != h0 {
		t.Fatalf("an unreadable declaration cost %d resolves, %d hand-overs", r-r0, h-h0)
	}
	f.set(func(f *offsiteFake) { f.loadErr = nil })

	// A round that does not end (the endpoint's names do not resolve in
	// time): the submission waits for the bound, not for the round.
	l := captureLogs(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.set(func(f *offsiteFake) {
		f.state, f.resolve = offsite.StatePartial, func() { <-release }
		f.decl.Projects.Name = "" // what makes a declaration partial
	})
	w.d.takeUpMax = 50 * time.Millisecond
	begun := time.Now()
	if _, err := o.Submit(ctx, "restore", refN(1), from); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a restore after the declaration became partial again: %v", err)
	}
	if d := time.Since(begun); d > 5*time.Second {
		t.Fatalf("the submission waited %v for a round that does not end", d)
	}
	if st, _, _ := w.jobs.handed(); st != offsite.StatePartial || !strings.Contains(l.String(), "the resolver's round did not end") {
		t.Fatalf("handed %q; log %q", st, l.String())
	}
}

// Submissions that arrive together right after a declaration was completed
// are all judged by it: each asks for a round and is answered within its
// bound, none is refused by the declaration of before, and the job runner
// ends with the new one.
func TestOps_SubmissionsAtOnceAllTakeTheNewDeclarationUp(t *testing.T) {
	w := newWorld(t)
	first, second := addrs("192.0.2.10:8443"), addrs("192.0.2.20:8443")
	f := w.withOffsite(offsite.StatePartial, first, first)
	w.st.add(refN(1), "active")
	w.rn.submit = func(string) error {
		if w.jobs.Offsite() != "declared" {
			return fmt.Errorf("%w: off-site store partly declared", store.ErrConflict)
		}
		return nil
	}
	w.start()
	eventually(t, 5*time.Second, "adopted, the partial declaration handed over", func() bool {
		st, _, _ := w.jobs.handed()
		return !w.d.isPending(refN(1)) && st == offsite.StatePartial
	})
	f.set(func(f *offsiteFake) {
		f.state, f.resolved = offsite.StateDeclared, second
		f.decl.Projects.Name = "projects"
	})
	const n = 6
	errs := make(chan error, n)
	asked := time.Now()
	for range n {
		go func() {
			_, err := ops{w.d}.Submit(context.Background(), "restore", refN(1), json.RawMessage(`{"to":"latest","from":"offsite"}`))
			errs <- err
		}()
	}
	for range n {
		select {
		case err := <-errs:
			if err != nil {
				t.Errorf("a submission beside others: %v", err)
			}
		case <-time.After(w.d.takeUpMax):
			t.Fatal("a submission beside others did not return within the bound of one")
		}
	}
	if d := time.Since(asked); d > w.d.takeUpMax/2 {
		t.Errorf("%d submissions at once took %v of a bound of %v each", n, d, w.d.takeUpMax)
	}
	if st, set, _ := w.jobs.handed(); st != offsite.StateDeclared || !slices.Equal(set, second) {
		t.Fatalf("the job runner holds %q with %v, want declared with %v", st, set, second)
	}
}

// A create asked right after the off-site declaration was completed is
// judged by it: the handler takes the declaration up before it reads the
// state, so the job runner its replication waits ask holds the new one. The
// resolver's tick channel is never fired in this test: the only round after
// the first is the one the take-up asks for. Without the take-up — an Ops
// that lacks it — the runner still holds the old state after the create.
func TestOps_ACreateTakesUpADeclarationWrittenSince(t *testing.T) {
	p, cfg, st := realStore(t, false)
	ctx := context.Background()
	d := wired(t, p, cfg, st, &launchAgent{c: &calls{}})
	var mu sync.Mutex
	state, loads, resolves := offsite.StateUndeclared, 0, 0
	decl := offsite.Declaration{Endpoint: "https://store.example:8443", Region: "r1"}
	r := d.be.res
	r.load = func(nodecfg.Paths, secrets.KEK) (offsite.Declaration, offsite.State, error) {
		mu.Lock()
		defer mu.Unlock()
		loads++
		return decl, state, nil
	}
	r.resolve = func(context.Context, offsite.Declaration, nodecfg.Config) ([]netip.AddrPort, error) {
		mu.Lock()
		defer mu.Unlock()
		resolves++
		return addrs("192.0.2.10:8443"), nil
	}
	r.check = func(nodecfg.Config, []netip.AddrPort) error { return nil }
	r.install = func(context.Context, nodecfg.Paths, nodecfg.Config, []netip.AddrPort) error { return nil }
	r.ticks = make(chan time.Time) // never fired
	r.onChange = func([]netip.AddrPort) { d.handOffsite() }
	d.handOffsite()
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { r.run(rctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	if got := d.be.bk.Offsite(); got != "undeclared" {
		t.Fatalf("started on an undeclared store, the runner holds %q", got)
	}

	priv, kid, err := jwtx.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	set, err := jwtx.MarshalJWKS([]jwtx.Key{{KID: kid, Class: "issuer", Pub: &priv.PublicKey}})
	if err != nil {
		t.Fatal(err)
	}
	create := func(o adminapi.Ops) {
		t.Helper()
		rec := httptest.NewRecorder()
		adminapi.New(st, secrets.KEK{}, o, cfg.Domain, p).ServeHTTP(rec,
			httptest.NewRequest("POST", "/v1/projects", strings.NewReader(`{"name":"demo","issuer_jwks":`+string(set)+`}`)))
		if rec.Code != 202 {
			t.Fatalf("create: %d %s", rec.Code, rec.Body)
		}
	}
	reads := func() (int, int) {
		mu.Lock()
		defer mu.Unlock()
		return loads, resolves
	}
	mu.Lock()
	state, decl.Projects.Name, decl.ControlPlane.Name = offsite.StateDeclared, "projects", "cp"
	mu.Unlock()

	// The control: an Ops without the take-up leaves the runner as it was.
	l0, _ := reads()
	create(withoutTakeUp{ops{d}, ops{d}})
	l1, _ := reads()
	if got := d.be.bk.Offsite(); got != "undeclared" {
		t.Fatalf("control: without the take-up the runner holds %q", got)
	}
	// With it the declaration on disk is handed over before the create is
	// queued: the handler has returned, and nothing else hands over.
	create(ops{d})
	if got := d.be.bk.Offsite(); got != "declared" {
		t.Fatalf("after a create the runner holds %q, want the declaration written since", got)
	}
	// Unchanged since: one read more than the create without the take-up,
	// and no round.
	l2, r2 := reads()
	create(ops{d})
	l3, r3 := reads()
	if l3-l2 != l1-l0+1 || r3 != r2 {
		t.Fatalf("an unchanged declaration cost %d reads (without the take-up %d) and %d rounds", l3-l2, l1-l0, r3-r2)
	}
}

// withoutTakeUp is the daemon's Ops with its state but without the take-up.
type withoutTakeUp struct {
	adminapi.Ops
	o ops
}

func (w withoutTakeUp) Offsite() string { return w.o.Offsite() }

// A project without its state file — one that waits for its restore after a
// recovery — fails its adoption at every round; that failure is logged at
// ERROR the first time in this daemon's life and at INFO afterwards. Any
// other failure of the same project stays an ERROR each time. A refused
// request still wakes its round.
func TestAdoption_AProjectWaitingForItsRestoreIsLoggedAtErrorOnce(t *testing.T) {
	w := newWorld(t)
	w.st.addL2(refN(1), "active")
	w.st.addL2(refN(2), "active")
	noState := fmt.Errorf("agent: %s: %w: refusing a first boot, which would empty its data directory", refN(1), agent.ErrNoStateFile)
	other := errors.New("docker: the daemon did not answer")
	var failure, second atomic.Pointer[error] // the first project's failure; the second's
	failure.Store(&noState)
	second.Store(&other)
	w.ag.ensureCluster = func(_ context.Context, s agent.Spec) error {
		if s.Ref == refN(2) {
			return *second.Load()
		}
		return *failure.Load()
	}
	w.fill()
	l := captureLogs(t)
	levels := func(ref string) (out []string) {
		for _, line := range strings.Split(l.String(), "\n") {
			if strings.Contains(line, "adoption failed") && strings.Contains(line, "ref="+ref) {
				lvl, _, _ := strings.Cut(strings.SplitN(line, "level=", 2)[1], " ")
				out = append(out, lvl)
			}
		}
		return out
	}
	w.round()
	w.round()
	// The third round is the one a refused request wakes.
	if _, err := (ops{w.d}).Submit(context.Background(), "restart", refN(1), json.RawMessage(`{}`)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a restart of a project not adopted: %v", err)
	}
	select {
	case <-w.d.wake:
	default:
		t.Fatal("the refused request did not wake a round")
	}
	w.round()
	if got := levels(refN(1)); !slices.Equal(got, []string{"ERROR", "INFO", "INFO"}) {
		t.Fatalf("levels %q; log %s", got, l.String())
	}
	// Another failure of the same project: an ERROR every time.
	failure.Store(&other)
	second.Store(&noState) // its first failure without its state file, after others
	w.round()
	w.round()
	if got := levels(refN(1)); !slices.Equal(got[3:], []string{"ERROR", "ERROR"}) {
		t.Fatalf("levels %q", got)
	}
	if got := levels(refN(2)); !slices.Equal(got, []string{"ERROR", "ERROR", "ERROR", "ERROR", "INFO"}) {
		t.Fatalf("the second project: levels %q", got)
	}
	if !w.d.isPending(refN(1)) {
		t.Fatal("control: the project was adopted")
	}
}
