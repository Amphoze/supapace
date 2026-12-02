// Package reconcile is the daemon's comparison of the node with the store:
// the convergers of every ensure round (each under its own deadline), and a
// pass every minute that reports orphans and drift as alerts, re-applies
// only what is derived and outside a cluster, and drives the quota's
// read-only signal. It never removes, stops or restarts anything.
package reconcile

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/pgsock"
)

// ConvergerDeadline bounds one converger's run. It lies above every
// converger's own bound: the read-only clean-up keeps 20 s a round, and a
// round budget at or above this would be cut in mid-run every round.
const ConvergerDeadline = 30 * time.Second

// Converger is one step of every round that starts and stops nothing. Last
// places it at the round's end, after the containment check and the
// projects' ensures; otherwise it runs first, before the containment check.
// first is true in the first call of its place after the start.
type Converger struct {
	Name string
	Last bool
	Run  func(ctx context.Context, first bool) error
}

// Convergers runs the registered convergers of each place in registration
// order, each under ConvergerDeadline; a failure is logged and the next one
// runs. A converger that has not returned by its deadline is left running,
// logged, and not started again until it has returned. It reads no
// containment flag and takes no lock of a project.
type Convergers struct {
	mu       sync.Mutex
	list     []Converger
	running  map[int]bool
	ran      [2]bool // first and last place: the first call has run
	deadline time.Duration
}

// Add registers c; before the first round.
func (cs *Convergers) Add(c Converger) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.list = append(cs.list, c)
}

// Names lists the registered convergers of a place, in order.
func (cs *Convergers) Names(last bool) []string {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	var n []string
	for _, c := range cs.list {
		if c.Last == last {
			n = append(n, c.Name)
		}
	}
	return n
}

// Idle reports that no converger runs: one that outlived its round's bound
// or the round's context is still counted.
func (cs *Convergers) Idle() bool {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return len(cs.running) == 0
}

// Converge runs the convergers of the first place.
func (cs *Convergers) Converge(ctx context.Context) { cs.place(ctx, false) }

// ConvergeLast runs the convergers of the last place.
func (cs *Convergers) ConvergeLast(ctx context.Context) { cs.place(ctx, true) }

func (cs *Convergers) place(ctx context.Context, last bool) {
	cs.mu.Lock()
	if cs.running == nil {
		cs.running = map[int]bool{}
	}
	if cs.deadline == 0 {
		cs.deadline = ConvergerDeadline
	}
	i := map[bool]int{false: 0, true: 1}[last]
	first := !cs.ran[i]
	cs.ran[i] = true
	list := append([]Converger(nil), cs.list...)
	cs.mu.Unlock()
	for n, c := range list {
		if c.Last != last {
			continue
		}
		cs.mu.Lock()
		busy := cs.running[n]
		if !busy {
			cs.running[n] = true
		}
		cs.mu.Unlock()
		if busy {
			slog.Warn("converge: " + c.Name + " still runs from an earlier round; not started again")
			continue
		}
		done := make(chan error, 1)
		cctx, cancel := context.WithTimeout(ctx, cs.deadline)
		go func() {
			err := c.Run(cctx, first)
			cs.mu.Lock()
			delete(cs.running, n)
			cs.mu.Unlock()
			done <- err
		}()
		var err error
		select {
		case err = <-done:
		case <-cctx.Done():
			select {
			case err = <-done: // it returned as its context ended
			default:
				slog.Error("converge: " + c.Name + " did not return within its deadline; the round goes on")
			}
		}
		if err != nil {
			slog.Error("converge: "+c.Name+"; repeated at the next round", "err", pgsock.Sanitize(err.Error(), 1024))
		}
		cancel()
	}
}
