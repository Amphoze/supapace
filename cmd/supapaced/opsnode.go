package main

// The daemon's parts for a node's pooler and proxy: the round's platform
// ensures after the gateway, the pooler's stop beside the tenants'
// containment stop, the node's connection allowance and the slice hold. Each
// capability is a small interface declared here and asserted at use on the
// agent or the store value, so that nodeAgent, refStore and their fakes do
// not grow; a value that lacks one does without it.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/alert"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/store"
)

type (
	egressEnsurer interface {
		EnsureEgressNetwork(context.Context) error
	}
	platformDBEnsurer interface {
		EnsurePlatformDB(context.Context) error
	}
	poolerEnsurer interface {
		EnsurePooler(context.Context) (ended bool, err error)
	}
	poolerStopper interface {
		StopPooler(context.Context) error
	}
	alertRaiser interface {
		RaiseAlert(ctx context.Context, subject, code, severity string, figures map[string]int64) error
	}
	allocSetter interface {
		SetNodeAllocs(ctx context.Context, connAlloc int, descAlloc int64) error
	}
	sliceHolder interface {
		SetSliceHold(time.Duration)
		SetAbortSliceHold(time.Duration)
	}
)

// opsState is what the round keeps across rounds: whether the platform
// database has been ensured once (the pooler reads its secret), and whether
// the pooler has been ensured once since this start.
type opsState struct {
	mu        sync.Mutex
	pdbEnsure bool
	asked     bool
}

// ensureEgress ensures the outbound network beside the platform networks;
// without it an outbound start is refused at the gate, and that is all a
// failure costs.
func (d *daemon) ensureEgress(ctx context.Context) {
	if e, ok := d.ag.(egressEnsurer); ok {
		if err := e.EnsureEgressNetwork(ctx); err != nil {
			slog.Warn("egress network; an outbound start is refused until it exists", "err", clean(err))
		}
	}
}

// ensureOps is the round's platform ensures after the gateway, on a contained
// node, after the wire proxy (the round's EnsureProxy, whose list carries the
// pooler allowances): the outbound network; the platform database; the pooler, once the platform
// database has been ensured — each within the round's budget. A pooler found
// ended is a log line at its first ensure after the daemon's start, whichever
// round that is (a reboot and a crash look alike there, and the platform
// database may need more than one round after a reboot), and the page
// pooler-ended from the second.
func (d *daemon) ensureOps(ctx context.Context) {
	run := func(what string, f func(context.Context) error) error {
		pctx, cancel := context.WithTimeout(ctx, d.budget)
		defer cancel()
		err := f(pctx)
		if err != nil {
			slog.Warn("repair: ensure failed; retried at the next round", "container", what, "err", clean(err))
		}
		return err
	}
	d.ensureEgress(ctx)
	if d.cfg.PoolerLabel == "" {
		return // nothing of the pooler's runs, and the proxy is the dashboard's
	}
	run(poolcfg.PlatformDBName, d.ensurePlatformDB)
	p, ok := d.ag.(poolerEnsurer)
	d.on.mu.Lock()
	pdb, first := d.on.pdbEnsure, !d.on.asked
	d.on.asked = d.on.asked || ok && pdb
	d.on.mu.Unlock()
	if !ok || !pdb {
		return
	}
	var ended bool
	run(poolcfg.PoolerName, func(ctx context.Context) (err error) { ended, err = p.EnsurePooler(ctx); return err })
	switch {
	case !ended:
	case first:
		slog.Info("pooler: found exited at its first ensure after this start (a reboot or a stop this daemon did not see); started again")
	default:
		slog.Error("pooler: found exited; started again")
		d.raise(ctx, "pooler-ended")
	}
}

// raise opens a node alert at its code's severity, where the store can.
func (d *daemon) raise(ctx context.Context, code string) {
	r, ok := d.st.(alertRaiser)
	sev, known := alert.Severity(code)
	if !ok || !known {
		return
	}
	if err := r.RaiseAlert(ctx, "node", code, sev, nil); err != nil {
		slog.Error("alert "+code, "err", clean(err))
	}
}

// ensurePlatformDB is the daemon's way to EnsurePlatformDB (one call at a
// time: the agent holds the one lock, inside the ensure), and a success remembered (the pooler waits for one). Nil where the agent has
// no platform database.
func (d *daemon) ensurePlatformDB(ctx context.Context) error {
	p, ok := d.ag.(platformDBEnsurer)
	if !ok {
		return nil
	}
	err := p.EnsurePlatformDB(ctx)
	if err == nil {
		d.on.mu.Lock()
		d.on.pdbEnsure = true
		d.on.mu.Unlock()
	}
	return err
}

// withPoolerAllowance gives s, on a node with a pooler label, p's pooler
// allowance by the saga's one rule (saga.PoolerAllowance: the stored
// configuration's, the lesser of the two while a restart runs), read from
// the store alone. A configuration that holds no connection count, or a
// restart's parameters that do not parse, is the error.
func (d *daemon) withPoolerAllowance(ctx context.Context, p store.Project, s *agent.Spec) error {
	if d.cfg.PoolerLabel == "" {
		return nil
	}
	a, err := saga.PoolerAllowance(ctx, d.st, p)
	if err != nil {
		return fmt.Errorf("%s: %w", p.Ref, err)
	}
	s.PoolerAllowance = a
	return nil
}

// stopForContainment stops every tenant and, beside them, the pooler: in
// parallel, each within its own bounds (StopPooler stops and then kills under
// its own). The platform database keeps running.
func (d *daemon) stopForContainment(ctx context.Context, stopTenants func()) {
	var wg sync.WaitGroup
	if s, ok := d.ag.(poolerStopper); ok {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.StopPooler(ctx); err != nil {
				slog.Error("containment: stopping the pooler", "err", clean(err))
			}
		}()
	}
	stopTenants()
	wg.Wait()
}

// startOps runs at the daemon's start, once the store is open and before the
// worker runs: the node's connection ceiling (the node file's proxy_max_conns,
// poolcfg.DefaultProxyMaxConns without one) and descriptor ceiling (half of
// fs.file-max), and on a node with a pooler label the slice hold of a purge
// and of an aborted create.
func (d *daemon) startOps(ctx context.Context) {
	if s, ok := d.st.(allocSetter); ok {
		conns := d.cfg.ProxyMaxConns
		if conns == 0 {
			conns = poolcfg.DefaultProxyMaxConns
		}
		desc, err := halfFileMax(d.p.Root)
		if err == nil {
			err = s.SetNodeAllocs(ctx, conns, desc)
		}
		if err != nil {
			slog.Error("start: the node's connection and descriptor ceilings are not written; the stored ones stand", "err", clean(err))
		}
	}
	if h, ok := d.st.(sliceHolder); ok && d.cfg.PoolerLabel != "" {
		hold := poolcfg.SliceHold
		if d.cfg.StudioDomain != "" {
			hold = max(hold, time.Duration(dashcfg.Limits.SliceHoldSecs)*time.Second)
		}
		h.SetSliceHold(hold)
		h.SetAbortSliceHold(poolcfg.SliceHold)
	}
}

// halfFileMax is half of the host's fs.file-max under root.
func halfFileMax(root string) (int64, error) {
	b, err := os.ReadFile(filepath.Join(root, "proc/sys/fs/file-max"))
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || n < 2 {
		return 0, errors.Join(errors.New("fs.file-max is not a count"), err)
	}
	return n / 2, nil
}
