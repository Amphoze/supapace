package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/wakesock"
)

var _ wakeAgent = (*agent.Agent)(nil)

// wakeFake is the daemon's fake agent with the wake capability: the route
// states are the fake's own, the sleep and the wake record and set them.
type wakeFake struct {
	*fakeAgent
	wake  func(context.Context, agent.Spec) error // nil: success
	sleep func(context.Context, agent.Spec) error
}

func (f *wakeFake) SetWakeDir(p string) { f.c.add("SetWakeDir:" + p) }
func (f *wakeFake) RouteState(ref string) (string, error) {
	return f.route(ref), nil
}
func (f *wakeFake) setRoute(ref, state string) {
	f.mu.Lock()
	f.routes[ref] = state
	f.mu.Unlock()
}
func (f *wakeFake) WakePostgREST(ctx context.Context, s agent.Spec) error {
	f.c.add("WakePostgREST:" + s.Ref)
	if f.wake != nil {
		if err := f.wake(ctx, s); err != nil {
			return err
		}
	}
	f.setRoute(s.Ref, "active")
	return nil
}
func (f *wakeFake) SleepPostgREST(ctx context.Context, s agent.Spec) error {
	f.c.add("SleepPostgREST:" + s.Ref)
	if f.sleep != nil {
		if err := f.sleep(ctx, s); err != nil {
			return err
		}
	}
	f.setRoute(s.Ref, "asleep")
	return nil
}

// stoppedRunner reports the refs in stopped as stopped projects.
type stoppedRunner struct {
	runner
	stopped map[string]bool
}

func (r stoppedRunner) SpecFor(ctx context.Context, ref string) (agent.Spec, error) {
	s, err := r.runner.SpecFor(ctx, ref)
	s.Stopped = r.stopped[ref]
	return s, err
}

const (
	wkA = "aaaaaaaaaaaaaaaaaaaa"
	wkB = "bbbbbbbbbbbbbbbbbbbb"
	wkC = "cccccccccccccccccccc"
	wkD = "dddddddddddddddddddd"
	wkE = "eeeeeeeeeeeeeeeeeeee"
	wkF = "ffffffffffffffffffff"
	wkG = "gggggggggggggggggggg"
)

// wakeWorld is a world whose agent has the wake capability, with its waker.
func wakeWorld(t *testing.T) (*world, *wakeFake, *waker) {
	w := newWorld(t)
	f := &wakeFake{fakeAgent: w.ag}
	w.d.ag = f
	return w, f, newWaker(w.d, f)
}

func TestWake_HeldLockOrOpenOperationIsBusy(t *testing.T) {
	w, f, h := wakeWorld(t)
	w.st.add(wkA, "active")
	f.setRoute(wkA, "asleep")
	ctx := context.Background()

	w.st.lock(wkA, true)
	if err := h.Wake(ctx, wkA); !errors.Is(err, wakesock.ErrBusy) {
		t.Fatalf("held lock: %v", err)
	}
	w.st.lock(wkA, false)
	for _, state := range []string{"pending", "running", "waiting_job", "aborting"} {
		w.st.ops[wkA] = []store.Operation{{ID: 1, Kind: "restart", State: state}}
		if err := h.Wake(ctx, wkA); !errors.Is(err, wakesock.ErrBusy) {
			t.Fatalf("an operation %s: %v", state, err)
		}
	}
	w.d.mu.Lock()
	w.d.pending[wkA] = true
	w.d.mu.Unlock()
	w.st.ops[wkA] = []store.Operation{{ID: 1, Kind: "restart", State: "done"}}
	if err := h.Wake(ctx, wkA); !errors.Is(err, wakesock.ErrBusy) {
		t.Fatalf("not yet adopted: %v", err)
	}
	if n := w.c.count("WakePostgREST"); n != 0 {
		t.Fatalf("woken %d times while busy", n)
	}
	// Control: adopted, the lock free, the operation ended.
	w.d.mu.Lock()
	delete(w.d.pending, wkA)
	w.d.mu.Unlock()
	if err := h.Wake(ctx, wkA); err != nil || w.c.count("WakePostgREST:"+wkA) != 1 || f.route(wkA) != "active" {
		t.Fatalf("control: %v, %d wakes, route %s", err, w.c.count("WakePostgREST"), f.route(wkA))
	}
	if w.st.locked[wkA] {
		t.Fatal("lock not released")
	}
}

func TestWake_StoppedProjectRefused(t *testing.T) {
	w, f, h := wakeWorld(t)
	w.st.add(wkA, "active")
	f.setRoute(wkA, "asleep")
	w.d.rn = stoppedRunner{runner: w.rn, stopped: map[string]bool{wkA: true}}
	err := h.Wake(context.Background(), wkA)
	if err == nil || errors.Is(err, wakesock.ErrBusy) || w.c.count("WakePostgREST") != 0 {
		t.Fatalf("stopped: %v, %d wakes", err, w.c.count("WakePostgREST"))
	}
	w.d.rn = stoppedRunner{runner: w.rn}
	if err := h.Wake(context.Background(), wkA); err != nil || w.c.count("WakePostgREST") != 1 {
		t.Fatalf("control: %v", err)
	}
}

// The route decides: active is woken already, anything but asleep refused;
// a project that is not active, a lock that cannot be read and a failed
// containment fail the wake.
func TestWake_RouteAndStateRules(t *testing.T) {
	w, f, h := wakeWorld(t)
	ctx := context.Background()
	w.st.add(wkA, "active")
	f.setRoute(wkA, "active")
	if err := h.Wake(ctx, wkA); err != nil || w.c.count("WakePostgREST") != 0 {
		t.Fatalf("active route: %v", err)
	}
	for _, st := range []string{"draining", "stopped", ""} {
		f.setRoute(wkA, st)
		if err := h.Wake(ctx, wkA); err == nil || errors.Is(err, wakesock.ErrBusy) {
			t.Fatalf("route %q: %v", st, err)
		}
	}
	w.st.add(wkB, "deleting")
	f.setRoute(wkB, "asleep")
	if err := h.Wake(ctx, wkB); err == nil || errors.Is(err, wakesock.ErrBusy) {
		t.Fatalf("deleting: %v", err)
	}
	if err := h.Wake(ctx, wkC); err == nil {
		t.Fatal("unknown ref woken")
	}
	f.setRoute(wkA, "asleep")
	w.ag.failed.Store(true)
	if err := h.Wake(ctx, wkA); err == nil {
		t.Fatal("woken while containment failed")
	}
	w.ag.failed.Store(false)
	w.st.lockErr = errors.New("store gone")
	if err := h.Wake(ctx, wkA); err == nil || errors.Is(err, wakesock.ErrBusy) {
		t.Fatalf("lock error: %v", err)
	}
	if n := w.c.count("WakePostgREST"); n != 0 {
		t.Fatalf("%d wakes", n)
	}
	w.st.lockErr = nil
	if err := h.Wake(ctx, wkA); err != nil || w.c.count("WakePostgREST") != 1 {
		t.Fatalf("control: %v", err)
	}
}

// A failed wake is answered failed and leaves the lock free.
func TestWake_FailureReleasesTheLock(t *testing.T) {
	w, f, h := wakeWorld(t)
	w.st.add(wkA, "active")
	f.setRoute(wkA, "asleep")
	f.wake = func(context.Context, agent.Spec) error { return errors.New("probe") }
	if err := h.Wake(context.Background(), wkA); err == nil || errors.Is(err, wakesock.ErrBusy) || w.st.locked[wkA] {
		t.Fatalf("%v; locked %v", err, w.st.locked[wkA])
	}
}

func TestIdle_SleepsOnlyUnlockedActiveProjects(t *testing.T) {
	w, f, h := wakeWorld(t)
	for _, r := range []string{wkA, wkB, wkD, wkE, wkF, wkG} {
		w.st.add(r, "active")
		f.setRoute(r, "active")
	}
	w.st.add(wkC, "deleted")
	f.setRoute(wkC, "active")
	w.st.lock(wkB, true)
	w.st.ops[wkD] = []store.Operation{{ID: 1, Kind: "restart", State: "running"}}
	f.setRoute(wkE, "draining")
	w.d.rn = stoppedRunner{runner: w.rn, stopped: map[string]bool{wkF: true}}
	w.d.mu.Lock()
	w.d.pending[wkG] = true
	w.d.mu.Unlock()
	h.Idle(context.Background(), []string{wkG, wkF, wkE, wkD, wkC, wkB, wkA, "zzzzzzzzzzzzzzzzzzzz"})
	h.drain(context.Background())
	if got := w.c.all(); !slices.Contains(got, "SleepPostgREST:"+wkA) || w.c.count("SleepPostgREST") != 1 {
		t.Fatalf("slept: %d, want %s alone", w.c.count("SleepPostgREST"), wkA)
	}
	if f.route(wkA) != "asleep" || w.st.locked[wkA] {
		t.Fatal("A not asleep, or its lock kept")
	}
	// A report naming the sleeping project again changes nothing.
	h.Idle(context.Background(), []string{wkA})
	h.drain(context.Background())
	if w.c.count("SleepPostgREST") != 1 {
		t.Fatal("an asleep project put to sleep again")
	}
	// Nothing while containment has failed.
	f.setRoute(wkA, "active")
	w.ag.failed.Store(true)
	h.Idle(context.Background(), []string{wkA})
	h.drain(context.Background())
	if w.c.count("SleepPostgREST") != 1 {
		t.Fatal("slept while containment failed")
	}
}

// The idle call returns at once; its sleeps run beside it, one at a time.
func TestIdle_ReturnsAtOnceAndSleepsBeside(t *testing.T) {
	w, f, h := wakeWorld(t)
	for _, r := range []string{wkA, wkB} {
		w.st.add(r, "active")
		f.setRoute(r, "active")
	}
	release := make(chan struct{})
	entered := make(chan string, 2)
	f.sleep = func(ctx context.Context, s agent.Spec) error {
		entered <- s.Ref
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.sleeper(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	returned := make(chan struct{})
	go func() { h.Idle(ctx, []string{wkB, wkA}); close(returned) }()
	<-returned // Idle has returned while no sleep can finish
	if r := <-entered; r != wkA {
		t.Fatalf("first sleep %s", r)
	}
	select {
	case r := <-entered:
		t.Fatalf("%s's sleep began beside A's", r)
	default:
	}
	close(release)
	if r := <-entered; r != wkB {
		t.Fatalf("second sleep %s", r)
	}
	eventually(t, 5*time.Second, "both asleep", func() bool { return f.route(wkA) == "asleep" && f.route(wkB) == "asleep" })
}

func TestIdle_WaitingRefsAreBounded(t *testing.T) {
	_, _, h := wakeWorld(t)
	refs := make([]string, 0, wakesock.MaxIdleRefs)
	for i := range wakesock.MaxIdleRefs {
		refs = append(refs, fmt.Sprintf("r%019d", i))
	}
	h.Idle(context.Background(), refs)
	h.Idle(context.Background(), []string{"zzzzzzzzzzzzzzzzzzzz"})
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, waiting := h.due["zzzzzzzzzzzzzzzzzzzz"]; len(h.due) > wakesock.MaxIdleRefs || waiting {
		t.Fatalf("%d refs waiting", len(h.due))
	}
}

// At the start the wake directory is set before the first EnsureGateway,
// and the socket accepts before it.
func TestServe_WakeDirAndSocketBeforeTheGateway(t *testing.T) {
	w, f, _ := wakeWorld(t)
	sock := filepath.Join(w.d.p.WakeDir(), wakesock.SocketName)
	var listening []bool
	w.d.ag = &gatewayProbe{wakeFake: f, before: func() {
		c, err := net.Dial("unix", sock)
		if err == nil {
			c.Close()
		}
		listening = append(listening, err == nil)
	}}
	stop := w.start()
	eventually(t, 10*time.Second, "the gateway ensured", func() bool { return w.c.index("EnsureGateway") >= 0 })
	stop()
	set, gw := w.c.index("SetWakeDir:"+w.d.p.WakeDir()), w.c.index("EnsureGateway")
	if set < 0 || set > gw || len(listening) == 0 || !listening[0] {
		t.Fatalf("SetWakeDir at %d, first EnsureGateway at %d, socket accepting then: %v", set, gw, listening)
	}
	if fi, err := os.Stat(w.d.p.WakeDir()); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("wake directory: %v %v", fi, err)
	}
}

// gatewayProbe runs before ahead of every EnsureGateway.
type gatewayProbe struct {
	*wakeFake
	before func()
}

func (g *gatewayProbe) EnsureGateway(ctx context.Context) error {
	g.before()
	return g.wakeFake.EnsureGateway(ctx)
}

// The repair round leaves a sleeping project's REST container stopped and
// its route as it is; its cluster is ensured.
func TestRepair_AsleepProjectIsNotStarted(t *testing.T) {
	w, f, _ := wakeWorld(t)
	for _, r := range []string{wkA, wkB} {
		w.st.add(r, "active")
		f.setUp(clusterOf(r), true)
	}
	f.setRoute(wkA, "asleep")
	f.setRoute(wkB, "active")
	running := map[string]bool{clusterOf(wkA): true, clusterOf(wkB): true}
	if got := w.d.repairs(context.Background(), running); !slices.Equal(got, []string{wkB}) {
		t.Fatalf("repairs %q, want B alone", got)
	}
	// Its cluster down: the cluster is ensured, nothing else.
	running[clusterOf(wkA)] = false
	if got := w.d.repairs(context.Background(), running); !slices.Equal(got, []string{wkA, wkB}) {
		t.Fatalf("repairs %q", got)
	}
	w.d.adoptOne(context.Background(), wkA, true)
	if w.c.count("EnsureCluster:"+wkA) != 1 || w.c.count("EnsurePostgREST:"+wkA) != 0 || w.c.count("SetRoute:"+wkA) != 0 || f.route(wkA) != "asleep" {
		t.Fatalf("asleep repair: %q", w.c.all())
	}
	// Control: an active project is repaired into running.
	w.d.adoptOne(context.Background(), wkB, true)
	if w.c.count("EnsurePostgREST:"+wkB) != 1 {
		t.Fatalf("control: %q", w.c.all())
	}
}

func (s *fakeStore) isLocked(ref string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.locked[ref]
}

// The wake and the sleep run with the project's lock held: an operation
// that starts meanwhile waits for it.
func TestWakeAndSleep_RunUnderTheRefLock(t *testing.T) {
	w, f, h := wakeWorld(t)
	w.st.add(wkA, "active")
	var during []bool
	f.wake = func(_ context.Context, s agent.Spec) error { during = append(during, w.st.isLocked(s.Ref)); return nil }
	f.sleep = func(_ context.Context, s agent.Spec) error { during = append(during, w.st.isLocked(s.Ref)); return nil }
	f.setRoute(wkA, "asleep")
	if err := h.Wake(context.Background(), wkA); err != nil {
		t.Fatal(err)
	}
	h.Idle(context.Background(), []string{wkA})
	h.drain(context.Background())
	if !slices.Equal(during, []bool{true, true}) || w.st.isLocked(wkA) {
		t.Fatalf("lock held during the wake and the sleep: %v; after: %v", during, w.st.isLocked(wkA))
	}
}

// At most wakeSlots wakes are in flight, a failed one's stop included; one
// more is busy at once and touches neither the store nor the agent.
func TestWake_AtMostFourInFlight(t *testing.T) {
	w, f, h := wakeWorld(t)
	refs := []string{wkA, wkB, wkC, wkD, wkE}
	for _, r := range refs {
		w.st.add(r, "active")
		f.setRoute(r, "asleep")
	}
	entered, release := make(chan string, len(refs)), make(chan struct{})
	f.wake = func(_ context.Context, s agent.Spec) error {
		if s.Ref == wkE {
			return nil // the fifth: never held, so a missing cap shows as a wake
		}
		entered <- s.Ref
		<-release
		if s.Ref == wkA {
			return errors.New("probe") // its stop is part of the same call
		}
		return nil
	}
	done := make(chan error, wakeSlots)
	for _, r := range refs[:wakeSlots] {
		go func() { done <- h.Wake(context.Background(), r) }()
	}
	for range wakeSlots {
		<-entered
	}
	if err := h.Wake(context.Background(), wkE); !errors.Is(err, wakesock.ErrBusy) {
		t.Fatalf("the fifth wake: %v", err)
	}
	if w.c.count("TryLockRef:"+wkE) != 0 || w.c.count("WakePostgREST:"+wkE) != 0 {
		t.Fatalf("the fifth wake reached the store or the agent: %q", w.c.all())
	}
	close(release)
	failed := 0
	for range wakeSlots {
		if err := <-done; err != nil {
			failed++
		}
	}
	if failed != 1 {
		t.Fatalf("%d wakes failed, want A's alone", failed)
	}
	// Control: with the four ended, the fifth is woken.
	if err := h.Wake(context.Background(), wkE); err != nil || f.route(wkE) != "active" {
		t.Fatalf("control: %v, route %s", err, f.route(wkE))
	}
}

// A ref is put to sleep only on a report at most idleFresh old: a project
// named long before its turn may have served since.
func TestIdle_AnOldReportIsPassedOver(t *testing.T) {
	w, f, h := wakeWorld(t)
	for _, r := range []string{wkA, wkB} {
		w.st.add(r, "active")
		f.setRoute(r, "active")
	}
	now := time.Unix(1700000000, 0)
	w.d.now = func() time.Time { return now }
	h.Idle(context.Background(), []string{wkA, wkB})
	now = now.Add(idleFresh + time.Second)
	h.Idle(context.Background(), []string{wkB}) // named again: fresh
	h.drain(context.Background())
	if w.c.count("SleepPostgREST:"+wkA) != 0 || w.c.count("SleepPostgREST:"+wkB) != 1 {
		t.Fatalf("slept: %q, want B alone", w.c.all())
	}
	// Control: A named now is put to sleep.
	h.Idle(context.Background(), []string{wkA})
	h.drain(context.Background())
	if w.c.count("SleepPostgREST:"+wkA) != 1 {
		t.Fatal("control: A not put to sleep on a fresh report")
	}
}

// TestWake_WaitsBoundedlyForAHeldLock: a lock held for a moment (the
// reconciler's pass) is waited for and the wake goes through, REST's and a
// function runtime's alike; one held past wakeLockWait is busy, answered
// within the bound.
func TestWake_WaitsBoundedlyForAHeldLock(t *testing.T) {
	old := wakeLockWait
	wakeLockWait = 600 * time.Millisecond
	t.Cleanup(func() { wakeLockWait = old })
	w, f, h := wakeWorld(t)
	w.st.add(wkA, "active")
	f.setRoute(wkA, "asleep")
	ctx := context.Background()
	releaseAfter := func(d time.Duration) {
		w.st.lock(wkA, true)
		go func() { time.Sleep(d); w.st.lock(wkA, false) }()
	}
	releaseAfter(200 * time.Millisecond)
	if err := h.Wake(ctx, wkA); err != nil || w.c.count("WakePostgREST:"+wkA) != 1 {
		t.Fatalf("a lock held 200 ms: %v, %d wakes", err, w.c.count("WakePostgREST:"+wkA))
	}
	w.st.lock(wkA, true)
	start := time.Now()
	err := h.Wake(ctx, wkA)
	if took := time.Since(start); !errors.Is(err, wakesock.ErrBusy) || took < 400*time.Millisecond || took > 5*time.Second {
		t.Fatalf("a lock held past the wait: %v after %v", err, took)
	}
	w.st.lock(wkA, false)

	// The function runtime's wake shares the claim.
	w.d.ag = fnRuntimeFake{f}
	w.d.rn = fnRecRunner{w.d.rn, w.c}
	fw := newFnWaker(h)
	releaseAfter(200 * time.Millisecond)
	if err := fw.WakeFn(ctx, wkA); err != nil || w.c.count("WakeFn:"+wkA) != 1 {
		t.Fatalf("a runtime's wake under a lock held 200 ms: %v", err)
	}
}

// Under the daemon's umask (0077) the wake directory is still 0755, whether
// it is made now (with its parents) or exists with mode 0700; a link there
// is refused.
func TestEnsureWakeDir_ModeWhateverTheUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	p := nodecfg.Paths{Root: t.TempDir()}
	dir := p.WakeDir()
	mode := func() fs.FileMode {
		t.Helper()
		fi, err := os.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm()
	}
	if err := ensureWakeDir(dir); err != nil || mode() != 0o755 {
		t.Fatalf("made: %v %v", mode(), err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensureWakeDir(dir); err != nil || mode() != 0o755 {
		t.Fatalf("existing 0700: %v %v", mode(), err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), dir); err != nil {
		t.Fatal(err)
	}
	if err := ensureWakeDir(dir); err == nil {
		t.Fatal("a link was taken for the directory")
	}
}

// The start makes the wake directory 0755 under the daemon's umask.
func TestServe_WakeDirModeUnderDaemonUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	w, f, _ := wakeWorld(t)
	if err := os.MkdirAll(w.d.p.WakeDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	w.d.ag = f
	stop := w.start()
	eventually(t, 10*time.Second, "the gateway ensured", func() bool { return w.c.index("EnsureGateway") >= 0 })
	stop()
	if fi, err := os.Stat(w.d.p.WakeDir()); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("wake directory: %v %v", fi, err)
	}
}
