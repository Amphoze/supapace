package agent

import (
	"context"
	"errors"
	"sync"
	"time"
)

// The service round's restarts of a runtime that ended: spaced by a back-off
// that doubles from fnBackoffMin up to fnBackoffMax, and reported once, as
// ErrRuntimeFailing, at the fnAlertAfter-th restart in a row. A runtime found
// running resets its record.
const (
	fnBackoffMin = 10 * time.Second
	fnBackoffMax = 10 * time.Minute
	fnAlertAfter = 3
)

// ErrRuntimeFailing is the round's report of a runtime restarted
// fnAlertAfter times in a row: one alert, not one a round.
var ErrRuntimeFailing = errors.New("agent: function runtime ends again after each restart")

type fnRestart struct {
	n    int       // restarts in a row
	next time.Time // the earliest next restart
}

// fnRestarts are the records, per ref.
type fnRestarts struct {
	mu sync.Mutex
	m  map[string]*fnRestart
}

// fnNow is the round's clock (a seam).
var fnNow = time.Now

// due reports whether an ended runtime of ref may be started again now.
func (r *fnRestarts) due(ref string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := r.m[ref]
	return rec == nil || !fnNow().Before(rec.next)
}

// started records a restart of ref's ended runtime; true at the restart
// that makes it fnAlertAfter in a row.
func (r *fnRestarts) started(ref string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string]*fnRestart{}
	}
	rec := r.m[ref]
	if rec == nil {
		rec = &fnRestart{}
		r.m[ref] = rec
	}
	rec.n++
	rec.next = fnNow().Add(min(fnBackoffMin<<min(rec.n-1, 16), fnBackoffMax))
	return rec.n == fnAlertAfter
}

// running forgets ref's record: its runtime was found running.
func (r *fnRestarts) running(ref string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.m, ref)
}

// RuntimeFailing is ErrRuntimeFailing for one project.
type RuntimeFailing struct{ Ref string }

func (e *RuntimeFailing) Error() string { return ErrRuntimeFailing.Error() + ": " + e.Ref }
func (e *RuntimeFailing) Unwrap() error { return ErrRuntimeFailing }

// RoundFunctions is the service round's part for the function runtimes
// (roundFunctions), for the daemon's round: specs are the live projects
// with functions enabled. Each project reported failing is a
// *RuntimeFailing among the joined errors.
func (a *Agent) RoundFunctions(ctx context.Context, specs []Spec) error {
	return a.roundFunctions(ctx, specs)
}
