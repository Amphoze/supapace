package main

// The daemon's parts for a node's pooler and proxy: the round's platform
// ensures after the gateway, the pooler's stop beside the tenants'
// containment stop, the node's connection allowance and the slice hold. Each
// capability is a small interface declared here and asserted at use on the
// agent or the store value, so that nodeAgent, refStore and their fakes do
// not grow; a value that lacks one does without it.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/alert"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/reconcile"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/secrets"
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

// wireAlerts gives the backend the reconciler's loop, where the agent has
// what a pass asks, and the sender of the store's alert rows to the
// operator's declared destination (alert.Load at every round: a new
// declaration takes effect without a restart).
func wireAlerts(be *backend, d *daemon, st *store.Store, ag fullAgent, kek secrets.KEK, cfg nodecfg.Config, p nodecfg.Paths) {
	be.alertDecl = func() (alert.Declaration, bool, error) { return alert.Load(p, kek) }
	be.alerts = alert.NewSender(st, cfg.NodeID, be.alertDecl)
	be.alerts.SetDeadman(alert.DeadmanStanza(cfg.NodeID), d.lastHealthyRound, func(s alert.DeadmanState) {
		if err := alert.SaveDeadmanState(p, s); err != nil {
			slog.Warn("alert: the record of the dead-man requests is not written", "err", clean(err))
		}
	})
	if ra, ok := ag.(reconcile.Agent); ok {
		be.loop = reconcile.New(st, ra, reconcileProjects{projects{d, be.rn}}, cfg, p)
	}
}

// reconcileProjects is the pass's view of the projects: the job runner's,
// and the runner's one writer of a route outside an operation.
type reconcileProjects struct{ projects }

func (r reconcileProjects) RewriteRoute(ctx context.Context, ref string) (bool, error) {
	return r.rn.RewriteRoute(ctx, ref)
}

// runAlerts runs the reconciler's pass and the alerts' sender beside the
// round, each until ctx ends.
func (d *daemon) runAlerts(ctx context.Context, run func(func())) {
	if l := d.be.loop; l != nil {
		run(func() { l.Run(ctx) })
	}
	if s := d.be.alerts; s != nil {
		run(func() { s.Run(ctx) })
	}
}

// liveChecked is live for the wire proxy's and the services' rounds: a list
// that cannot be read is the node alert live-list-failed (both rounds then
// wait), cleared at the next list read whole.
func (d *daemon) liveChecked(ctx context.Context) ([]agent.Spec, error) {
	l, err := d.live(ctx)
	r, ok := d.st.(interface {
		alertRaiser
		ClearAlert(ctx context.Context, subject, code string) error
	})
	switch {
	case !ok:
	case err != nil:
		d.raise(ctx, "live-list-failed")
	default:
		if cerr := r.ClearAlert(ctx, "node", "live-list-failed"); cerr != nil {
			slog.Warn("alert live-list-failed: clearing", "err", clean(cerr))
		}
	}
	return l, err
}

// alertRows is the node check's row alerts: the open alert rows, by code,
// and where they go — the declared destination, or, with none, nowhere but
// the store and the daemon's log. It gates nothing.
func (d *daemon) alertRows(ctx context.Context) []nodecfg.CheckResult {
	r := nodecfg.CheckResult{Name: "alerts", OK: true}
	dest := "no destination declared: alerts stay rows in the store and lines in the daemon's log (supapaced alert set)"
	if d.be == nil || d.be.alertDecl == nil {
		return nil
	}
	if decl, ok, err := d.be.alertDecl(); err != nil {
		dest = "the destination declaration does not load: alerts stay rows and log lines"
	} else if ok {
		dest = "sent to " + alert.Redact(decl.URL)
	}
	lister, ok := d.st.(interface {
		OpenAlerts(context.Context, string) ([]store.Alert, error)
	})
	if !ok {
		r.Detail = dest
		return []nodecfg.CheckResult{r}
	}
	open, err := lister.OpenAlerts(ctx, "")
	if err != nil {
		r.Detail = "open alerts not known: " + clean(err) + "; " + dest
		return []nodecfg.CheckResult{r}
	}
	var l []string
	for i, a := range open {
		if i == 32 {
			l = append(l, fmt.Sprintf("and %d more", len(open)-32))
			break
		}
		l = append(l, a.Code+" "+a.Subject)
	}
	r.Detail = fmt.Sprintf("%d open", len(open))
	if len(l) > 0 {
		r.Detail += ": " + strings.Join(l, ", ")
	}
	r.Detail += "; " + dest
	return []nodecfg.CheckResult{r}
}

// imageRows is the node check's row images: the running containers whose
// image is not the one the node file names for them — a cluster's own image
// when its project has one, else the node's postgres; PostgREST's; the
// control-plane image for the control-plane and platform databases — and
// whether the node file names other images than the daemon started with. It
// gates nothing: after `supapaced images upgrade` it says what a restart of
// the daemon, or of a project, still has to move.
func (d *daemon) imageRows(ctx context.Context) []nodecfg.CheckResult {
	r := nodecfg.CheckResult{Name: "images", OK: true}
	file, err := nodecfg.Load(d.p.NodeJSON())
	if err != nil {
		r.Detail = "not known: the node file does not load: " + clean(err)
		return []nodecfg.CheckResult{r}
	}
	var notes []string
	if file.Images != d.cfg.Images {
		notes = append(notes, "the node file names other images than the daemon started with: systemctl restart supapaced")
	}
	own := map[string]string{}
	ps, err := d.st.ListProjects(ctx)
	if err == nil {
		for _, p := range ps {
			own[p.Ref] = p.Config.Image
		}
		var cs []dockerx.Container
		if cs, err = d.containers(ctx, "supapace.role"); err == nil {
			var older []string
			for _, c := range cs {
				want := ""
				switch role := c.Labels["supapace.role"]; {
				case !c.Running:
				case role == "cluster":
					want = cmp.Or(own[c.Labels["supapace.ref"]], file.Images.Postgres)
				case role == "postgrest":
					want = file.Images.PostgREST
				case c.Name == cpContainer, role == "platform-db":
					want = file.Images.ControlPlane
				}
				if want != "" && c.Image != want {
					older = append(older, c.Name)
				}
			}
			slices.Sort(older)
			if len(older) > 0 {
				notes = append(notes, "on an older image than the node file's: "+strings.Join(older, ", ")+
					" (a restart of the daemon moves the platform's and the running projects'; one that stays: supapace project restart REF)")
			}
		}
	}
	if err != nil {
		notes = append(notes, "the containers' images are not known: "+clean(err))
	}
	r.Detail = strings.Join(notes, "; ")
	if r.Detail == "" {
		r.Detail = "every running container runs the node file's image"
	}
	return []nodecfg.CheckResult{r}
}
