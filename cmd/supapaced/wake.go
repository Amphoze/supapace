package main

// Lazy wake, the daemon's half: the wake socket the gateway alone may open,
// and its handler. The gateway asks for a wake only for a request that
// passed its key check and its own caps; the handler wakes a sleeping
// project under its ref lock, within the socket's bound, and puts the
// projects an idle report names to sleep beside the call.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// wakeAgent is the node agent's wake capability (*agent.Agent satisfies
// it), asserted at use: nodeAgent does not grow.
type wakeAgent interface {
	SetWakeDir(string)
	RouteState(string) (string, error)
	SleepPostgREST(context.Context, agent.Spec) error
	WakePostgREST(context.Context, agent.Spec) error
}

// sleepBound bounds one project's sleep: the route, the gateway's
// generation and the container's stop.
const sleepBound = 60 * time.Second

// wakeSlots is the most wakes in flight at once, the stop after a failed one
// included: the gateway's own cap. Each holds its ref lock, and with it one
// of the store's connections, and reads the store beside it; without a cap
// the socket's sixteen connections could hold every connection of the store
// at once, and every other reader of the store would wait out the bound.
const wakeSlots = 4

// idleFresh is how long an idle report holds for a ref: the gateway reports
// every 30 s and names a project again while it stays idle, so a ref the
// sleeper has not reached by then is passed over; it may have served since.
const idleFresh = 30 * time.Second

// setWakeDir hands the agent the wake directory: called before the first
// EnsureGateway, so the gateway is created with the mount.
func (d *daemon) setWakeDir() {
	if w, ok := d.ag.(wakeAgent); ok {
		w.SetWakeDir(d.p.WakeDir())
	}
}

// asleep reports whether ref's route is asleep; false when the agent has no
// wake or the route file cannot be read (the project is then repaired as
// any other).
func (d *daemon) asleep(ref string) bool {
	w, ok := d.ag.(wakeAgent)
	if !ok {
		return false
	}
	st, err := w.RouteState(ref)
	return err == nil && st == "asleep"
}

// serveWake makes the wake directory and serves the socket in it, root
// with the gateway's uid as its group, until ctx ends; it returns once the
// socket accepts connections (at most 5 s), so the gateway ensured next can
// reach it. The socket and the sleeper run under d.bg.
func (d *daemon) serveWake(ctx context.Context) {
	ag, ok := d.ag.(wakeAgent)
	if !ok {
		return
	}
	dir := d.p.WakeDir()
	if err := ensureWakeDir(dir); err != nil {
		slog.Error("wake socket: its directory", "err", clean(err))
		return
	}
	w := newWaker(d, ag)
	fw := newFnWaker(w)
	path := filepath.Join(dir, wakesock.SocketName)
	done := make(chan struct{})
	d.bg.Add(3)
	go func() {
		defer d.bg.Done()
		defer close(done)
		if err := wakesock.Serve(ctx, path, agent.GatewayUID, fw); err != nil {
			slog.Error("wake socket", "err", clean(err))
		}
	}()
	go func() {
		defer d.bg.Done()
		w.sleeper(ctx)
	}()
	go func() {
		defer d.bg.Done()
		fw.fnSleeper(ctx)
	}()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close() // not the gateway's uid: closed unanswered
			return
		}
		select {
		case <-done:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
	slog.Warn("wake socket: not listening within 5 s")
}

// ensureWakeDir makes dir a directory (never a link) of mode 0755 whatever
// the umask, and puts right the mode of one that exists: the gateway, another
// uid, must traverse it to reach the socket (the socket's own owner and mode
// keep every other uid out). The daemon runs with umask 0077, so the mode is
// always set explicitly.
func ensureWakeDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return os.Chmod(dir, 0o755)
}

// waker is the socket's handler (wakesock.Handler).
type waker struct {
	d     *daemon
	ag    wakeAgent
	mu    sync.Mutex
	due   map[string]time.Time // refs idle reports named, not yet taken by the sleeper: when last named
	kick  chan struct{}
	slots chan struct{} // wakes in flight
}

func newWaker(d *daemon, ag wakeAgent) *waker {
	return &waker{d: d, ag: ag, due: map[string]time.Time{}, kick: make(chan struct{}, 1), slots: make(chan struct{}, wakeSlots)}
}

// Wake wakes ref's REST service. The socket bounds ctx at WakeBound; the
// agent's wake stops the container again when ctx ends first.
func (w *waker) Wake(ctx context.Context, ref string) error {
	err := w.wake(ctx, ref, w.wakeREST)
	if err != nil && !errors.Is(err, wakesock.ErrBusy) {
		slog.Warn("wake failed", "ref", ref, "err", clean(err))
	}
	return err
}

// wake is what every kind of wake shares — a later kind passes its own
// function: nothing while containment has failed; the ref lock only tried;
// wakeSlots wakes in flight, a held lock, a project not yet adopted or an
// open operation is wakesock.ErrBusy; the project active; then kind, under
// the lock.
func (w *waker) wake(ctx context.Context, ref string, kind func(context.Context, agent.Spec) error) error {
	if w.d.ag.ContainmentFailed() {
		return errors.New("containment failed: no wake")
	}
	if lost, err := w.d.nodeLost(ctx); err != nil {
		return fmt.Errorf("no wake: %w", err)
	} else if lost {
		return errors.New("this node is declared lost: no wake")
	}
	select {
	case w.slots <- struct{}{}:
		defer func() { <-w.slots }()
	default:
		return wakesock.ErrBusy
	}
	s, unlock, err := w.claim(ctx, ref)
	if err != nil {
		return err
	}
	defer unlock()
	return kind(ctx, s)
}

// wakeREST: a sleeping project's REST container started, probed and its
// route active; a route already active is woken; a stopped project, or a
// route in any other state, is refused.
func (w *waker) wakeREST(ctx context.Context, s agent.Spec) error {
	if s.Stopped {
		return fmt.Errorf("project %s is stopped", s.Ref)
	}
	switch st, err := w.ag.RouteState(s.Ref); {
	case err != nil:
		return err
	case st == "active":
		return nil
	case st != "asleep":
		return fmt.Errorf("project %s: route %q", s.Ref, st)
	}
	return w.ag.WakePostgREST(ctx, s)
}

// wakeLockWait bounds how long a wake (REST or a function runtime's) and
// the sleeper wait for a project's lock that is held — the reconciler's pass
// holds each project's for a second or few every minute — trying it again
// every wakeLockStep. It lies well inside the gateway's hold of a first
// request (wakesock.WakeBound, 10 s), which also bounds the start and the
// probe; an operation's lock outlasts it, and the wake answers busy.
var wakeLockWait, wakeLockStep = 3 * time.Second, 100 * time.Millisecond

// claim takes ref's lock (tried, again for wakeLockWait) and returns its
// specification, for an active, adopted project with no open operation;
// unlock releases the lock.
func (w *waker) claim(ctx context.Context, ref string) (s agent.Spec, unlock func(), err error) {
	until := time.Now().Add(wakeLockWait)
	for {
		var ok bool
		unlock, _, ok, err = w.d.st.TryLockRefChecked(ctx, ref)
		if err != nil {
			return s, nil, err
		}
		if ok {
			break
		}
		if time.Now().Add(wakeLockStep).After(until) {
			return s, nil, wakesock.ErrBusy
		}
		select {
		case <-ctx.Done():
			return s, nil, wakesock.ErrBusy
		case <-time.After(wakeLockStep):
		}
	}
	fail := func(err error) (agent.Spec, func(), error) {
		unlock()
		return agent.Spec{}, nil, err
	}
	p, err := w.d.st.GetProject(ctx, ref)
	switch {
	case err != nil:
		return fail(err)
	case p.State != "active":
		return fail(fmt.Errorf("project %s is %s", ref, p.State))
	case w.d.isPending(ref):
		return fail(wakesock.ErrBusy)
	}
	ops, err := w.d.st.ListOperations(ctx, ref)
	if err != nil {
		return fail(err)
	}
	for _, o := range ops {
		if o.Settling() { // a re-key waiting for its second termination owns nothing
			continue
		}
		if o.State == "pending" || o.State == "running" || o.State == "waiting_job" || o.State == "aborting" {
			return fail(wakesock.ErrBusy)
		}
	}
	if s, err = w.d.rn.SpecFor(ctx, ref); err != nil {
		return fail(err)
	}
	return s, unlock, nil
}

// Idle takes the refs of an idle report for the sleeper and returns at
// once: one sleep waits for the gateway's generation, so a report's sleeps
// cannot run inside the call's bound. At most MaxIdleRefs refs wait, each
// for idleFresh at most; the gateway names a project again in its next
// report.
func (w *waker) Idle(_ context.Context, refs []string) {
	now := w.d.now()
	w.mu.Lock()
	for _, r := range refs {
		if _, waiting := w.due[r]; !waiting && len(w.due) >= wakesock.MaxIdleRefs {
			continue
		}
		w.due[r] = now
	}
	w.mu.Unlock()
	select {
	case w.kick <- struct{}{}:
	default:
	}
}

// sleeper puts the reported projects to sleep, one at a time, until ctx ends.
func (w *waker) sleeper(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.kick:
			w.drain(ctx)
		}
	}
}

// drain sleeps every ref taken from the reports, in ref order; one whose
// report is older than idleFresh by its turn is passed over.
func (w *waker) drain(ctx context.Context) {
	for ctx.Err() == nil {
		w.mu.Lock()
		due := w.due
		w.due = map[string]time.Time{}
		w.mu.Unlock()
		if len(due) == 0 {
			return
		}
		for _, ref := range slices.Sorted(maps.Keys(due)) {
			if ctx.Err() != nil {
				return
			}
			if w.d.now().Sub(due[ref]) > idleFresh {
				continue
			}
			w.sleep(ctx, ref)
		}
	}
}

// sleep puts ref to sleep when it is active, adopted, not stopped, its lock
// free, no operation open and its route active; anything else leaves it as
// it is (the gateway reports it again while it stays idle).
func (w *waker) sleep(ctx context.Context, ref string) {
	if w.d.ag.ContainmentFailed() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, sleepBound)
	defer cancel()
	s, unlock, err := w.claim(ctx, ref)
	if err != nil {
		return
	}
	defer unlock()
	if st, err := w.ag.RouteState(ref); s.Stopped || err != nil || st != "active" {
		return
	}
	if err := w.ag.SleepPostgREST(ctx, s); err != nil {
		slog.Warn("sleep failed", "ref", ref, "err", clean(err))
		return
	}
	slog.Info("asleep", "ref", ref)
}
