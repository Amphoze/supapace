package main

// The wake and the idle stop of the function runtimes, the daemon's half:
// the wake socket's FnHandler. A runtime's wake shares the REST wake's
// places, lock and checks (waker.wake); its stop is taken by its own sleeper,
// one project at a time, under the same lock and checks.

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// fnWakeRunner is the operation runner's part of a runtime's wake and stop.
type fnWakeRunner interface {
	WakeFunctionsLocked(ctx context.Context, rt saga.FnRuntime, ref string) error
	SleepFunctionsLocked(ctx context.Context, rt saga.FnRuntime, ref string) error
}

// fnWaker is the waker with the function runtimes' calls.
type fnWaker struct {
	*waker
	mu   sync.Mutex
	due  map[string]time.Time // refs reported idle, not yet taken: when last named
	kick chan struct{}
	// memberSlot holds the one dashboard member change in flight
	// (dashmember.go): a second is refused at once, never queued, so the
	// gateway cannot hold the wake socket's connections with changes. An
	// invitation's application (dashseen.go) waits for it instead. The root
	// socket's member routes do not take it.
	memberSlot chan struct{}
	// The sign-in reports' applying runs (dashseen.go): the daemon's
	// lifetime (nil: the background's), its wait group (nil: none), and the
	// run in flight per issuer and e-mail.
	life  context.Context
	bg    *sync.WaitGroup
	runMu sync.Mutex
	runs  map[[2]string]*seenRun
	// labelQ holds the one label push waiting for labelMu (dashseen.go).
	labelQ  chan struct{}
	labelMu sync.Mutex
}

func newFnWaker(w *waker) *fnWaker {
	return &fnWaker{waker: w, due: map[string]time.Time{}, kick: make(chan struct{}, 1), memberSlot: make(chan struct{}, 1),
		runs: map[[2]string]*seenRun{}, labelQ: make(chan struct{}, 1)}
}

// fnParts are the runner's and the agent's parts, or an error on a daemon
// without them.
func (w *fnWaker) fnParts() (fnWakeRunner, saga.FnRuntime, error) {
	r, ok := w.d.rn.(fnWakeRunner)
	rt, ok2 := w.d.ag.(saga.FnRuntime)
	if !ok || !ok2 {
		return nil, nil, errors.New("this daemon serves no function runtime")
	}
	return r, rt, nil
}

// WakeFn starts ref's runtime and makes its route member active.
func (w *fnWaker) WakeFn(ctx context.Context, ref string) error {
	r, rt, err := w.fnParts()
	if err == nil {
		err = w.wake(ctx, ref, func(ctx context.Context, s agent.Spec) error { return r.WakeFunctionsLocked(ctx, rt, s.Ref) })
	}
	if err != nil && !errors.Is(err, wakesock.ErrBusy) {
		slog.Warn("function runtime wake failed", "ref", ref, "err", clean(err))
	}
	return err
}

// IdleFn takes the refs of an idle report's runtimes for the sleeper and
// returns at once; at most MaxIdleRefs wait, each for idleFresh at most.
func (w *fnWaker) IdleFn(_ context.Context, refs []string) {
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

// fnSleeper stops the reported runtimes, one at a time in ref order, until
// ctx ends; a ref whose report is older than idleFresh by its turn is
// passed over (the gateway names it again while it stays idle).
func (w *fnWaker) fnSleeper(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.kick:
		}
		for ctx.Err() == nil {
			w.mu.Lock()
			due := w.due
			w.due = map[string]time.Time{}
			w.mu.Unlock()
			if len(due) == 0 {
				break
			}
			for _, ref := range slices.Sorted(maps.Keys(due)) {
				if ctx.Err() == nil && w.d.now().Sub(due[ref]) <= idleFresh {
					w.sleepFn(ctx, ref)
				}
			}
		}
	}
}

// sleepFn stops ref's runtime when it is active, adopted, its lock free and
// no operation open; anything else leaves it as it is.
func (w *fnWaker) sleepFn(ctx context.Context, ref string) {
	r, rt, err := w.fnParts()
	if err != nil || w.d.ag.ContainmentFailed() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, sleepBound)
	defer cancel()
	_, unlock, err := w.claim(ctx, ref)
	if err != nil {
		return
	}
	defer unlock()
	if err := r.SleepFunctionsLocked(ctx, rt, ref); err != nil {
		slog.Warn("function runtime stop failed", "ref", ref, "err", clean(err))
		return
	}
	slog.Info("function runtime stopped for idleness", "ref", ref)
}
