package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/store"
)

// boot runs the start-up steps that precede the admin socket. A daemon
// start adopts: it stops tenants only when containment cannot be shown, and
// then in the order flag, drain, stop, at once, before any step that can
// fail or wait. ok is false when the daemon cannot serve (no store) or ctx
// ended; everything else is logged and served.
func (d *daemon) boot(ctx context.Context) (nftOK, ok bool) {
	// 1. Our tables, before anything is touched. The hold file of a test
	// never survives a start.
	if err := os.Remove(d.p.DriftHold()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("boot: removing the drift hold", "err", clean(err))
	}
	failed := false
	contain := func(why string, err error) {
		if ctx.Err() != nil {
			return // a signal, not a finding
		}
		slog.Error("boot: containment not shown: "+why, "err", clean(err))
		if failed {
			return
		}
		failed = true
		d.ag.SetContainmentFailed(true)
		if _, err := d.ag.DrainAllRoutes(ctx); err != nil {
			slog.Error("boot: draining routes", "err", clean(err))
		}
		d.stopTenants(ctx)
	}
	if err := d.ensureRules(ctx); err != nil {
		contain("firewall tables", err)
	} else {
		nftOK = true
	}

	// 2. The platform networks; the per-boot record, before any container is
	// started; the node check, which needs nothing the steps after it create
	// (its rows read the firewall, Docker, the networks above, the host and
	// the key; the platform services' rows do not block), so a failing row
	// stops the tenants even when the store never comes up.
	if err := d.ag.EnsurePlatformNetworks(ctx); err != nil {
		contain("platform networks", err)
	}
	d.ensureEgress(ctx)
	d.bootRecord(ctx, nftOK)
	// A node whose dashboard is not configured keeps none of the dashboard's
	// containers: the node check's member rows refuse them.
	if r, ok := d.ag.(interface{ RemoveDashboard(context.Context) error }); ok {
		if err := r.RemoveDashboard(ctx); err != nil {
			slog.Error("boot: removing the dashboard's containers", "err", clean(err))
		}
	}
	// The files the dashboard's rows judge, so that a first start does not
	// read them all absent. It starts nothing; what it could not make is the
	// rows' to report, and stops nobody.
	da, dash := d.ag.(dashAgent)
	if dash {
		if err := da.EnsureDashboardFiles(ctx); err != nil {
			slog.Error("boot: the dashboard's files", "err", clean(err))
		}
	}
	// The node check read whole before anything is stopped; a finding of the
	// wire proxy's own removes it and reads again (readNodeCheck).
	for _, r := range d.readNodeCheck(ctx, "boot") {
		if agent.Blocking(r) {
			contain("node check "+r.Name, errors.New(r.Detail))
		}
	}

	// 3. The image files, the control-plane database and the store.
	if err := d.ag.EnsureImageFiles(ctx); err != nil {
		slog.Error("serve: image files", "err", clean(err))
		return nftOK, false
	}
	if err := d.ag.EnsureControlPlaneDB(ctx); err != nil {
		slog.Error("serve: control-plane database", "err", clean(err))
		// A recovery that was stopped left its mark, and may have left its
		// containers: this start removes neither.
		if _, merr := os.Lstat(d.p.CPRestoring()); merr == nil {
			slog.Error("serve: a control-plane restore is marked on this node: run supapaced recover again; it removes what a stopped run left, and the daemon starts once it has finished")
		}
		return nftOK, false
	}
	be, err := d.connect(ctx)
	if err != nil {
		slog.Error("serve: control-plane store", "err", clean(err))
		return nftOK, false
	}
	d.be, d.st, d.rn = be, be.st, be.rn
	// The store has migrated on the moved database: the tree an older build
	// left behind at the old place is not needed any more.
	if err := os.RemoveAll(filepath.Join(d.p.CPDir(), "data.moved")); err != nil {
		slog.Error("boot: removing the control-plane database's old tree", "err", clean(err))
	}
	// The network of the jobs that reach the object store. Without it the
	// launcher refuses those jobs; the round tries again.
	d.ensureBackupNetwork(ctx)
	d.startOps(ctx)
	d.startCreds()

	// 4. Every route draining before any tenant container is touched.
	if _, err := d.ag.DrainAllRoutes(ctx); err != nil {
		contain("draining the routes", err)
	}
	if ctx.Err() != nil {
		d.close()
		return nftOK, false
	}

	// Every active project is pending adoption before the socket accepts;
	// until a listing succeeds, every project counts as pending.
	d.markRefill()
	rctx, cancel := context.WithTimeout(ctx, refillMax)
	defer cancel()
	if err := d.refill(rctx); err != nil {
		slog.Error("boot: listing projects; retried by the adoption loop", "err", clean(err))
	}
	return nftOK, true
}

// ensureRules switches bridge-nf off, then has the ruleset rendered from the
// saved address set under the ruleset lock: a file that differs (a newer
// binary, a set left ahead by a stopped install) is rewritten and loaded; a
// failing check loads once and checks again. Its error is the last check's.
func (d *daemon) ensureRules(ctx context.Context) error {
	if err := d.bridgeNF(); err != nil {
		slog.Warn("boot: bridge-nf switches", "err", clean(err))
	}
	changed, err := d.nftEnsure(ctx, nil) // a start honours no hold: it removed it
	if changed {
		slog.Info("boot: rules file differed from this binary's ruleset for the saved address set; written and loaded")
	}
	return err
}

// ensureBackupNetwork ensures the backup network and remembers a failure for
// the next round.
func (d *daemon) ensureBackupNetwork(ctx context.Context) {
	err := d.ag.EnsureBackupNetwork(ctx)
	if err != nil && ctx.Err() == nil {
		slog.Error("backup network; replication and fetch jobs are refused until it is there", "err", clean(err))
	}
	d.noBackupNet.Store(err != nil)
}

// bootRecord writes boot.json once per boot: only when it is absent (/run is
// fresh at every boot), listing the tenant containers found running.
func (d *daemon) bootRecord(ctx context.Context, nftOK bool) {
	path := d.p.BootJSON()
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		return
	}
	names, err := d.listTenants(ctx)
	if err != nil {
		slog.Error("boot: listing running tenants; boot record not written", "err", clean(err))
		return
	}
	slices.Sort(names)
	b, err := json.Marshal(struct {
		StartedAt time.Time `json:"started_at"`
		NftOK     bool      `json:"nft_ok"`
		Tenants   []string  `json:"tenants_running_at_start"`
	}{d.now().UTC(), nftOK, append([]string{}, names...)})
	if err == nil {
		err = writeOnce(path, append(b, '\n'))
	}
	if err != nil {
		slog.Error("boot: boot record", "err", clean(err))
		return
	}
	slog.Info("boot record written", "tenants_running", len(names))
}

// writeOnce creates path with data, mode 0600, complete or not at all; an
// existing path is left alone.
func writeOnce(path string, data []byte) error {
	tmp := path + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Link(tmp, path)
	}
	os.Remove(tmp)
	return err
}

// ───────── adoption ─────────

// refillMax bounds one listing of the projects for the pending set.
const refillMax = 5 * time.Second

// markRefill records that the pending set must be filled again (boot, a
// containment failure): until a refill succeeds every project counts as
// pending, and an adoption that started before it cannot remove its ref.
func (d *daemon) markRefill() {
	d.mu.Lock()
	d.refillDue = true
	d.gen++
	d.mu.Unlock()
}

// refill puts every active project in the pending-adoption set.
func (d *daemon) refill(ctx context.Context) error {
	ps, err := d.st.ListProjects(ctx)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range ps {
		if p.State == "active" {
			d.pending[p.Ref] = true
		}
	}
	d.refillDue = false
	d.gen++
	return nil
}

func (d *daemon) isPending(ref string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pending[ref] || d.refillDue
}

// generation is the pending set's refill count, read when an adoption starts.
func (d *daemon) generation() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.gen
}

// adopted removes ref from the set, unless a refill happened (or is due)
// since the adoption started at gen: the refill's verdict stands.
func (d *daemon) adopted(ref string, gen uint64) {
	d.mu.Lock()
	if d.gen == gen && !d.refillDue {
		delete(d.pending, ref)
	}
	d.mu.Unlock()
}

// signalEnsure asks the ensure loop for a round now, never waiting.
func (d *daemon) signalEnsure() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// ensureLoop runs the rounds: one at start, then on every signal of the
// drift timer and every retryEvery. One round at a time.
func (d *daemon) ensureLoop(ctx context.Context) {
	for {
		d.ensureActive(ctx)
		select {
		case <-ctx.Done():
			return
		case <-d.wake:
		case <-time.After(d.retryEvery):
		}
	}
}

// ensureActive runs one round; it does nothing while the node is not
// contained. The control-plane database and the gateway are ensured first
// (a healthy one is left untouched). Then, in ref order, at most d.slots
// projects at a time, each within its budget: the pending set (a refill
// that is due comes first), then every other active project one of whose
// containers is not running or whose route a failed repair drained. It
// returns when each has finished or used its budget; the advisory checks it
// starts run on. An honoured drift hold (see hold) pauses the project
// repairs, not the platform ensures or the pending adoptions.
func (d *daemon) ensureActive(ctx context.Context) {
	healthy := false
	defer func() {
		if healthy {
			at := time.Now() // keeps the monotonic reading: a step of the wall clock moves no comparison
			d.healthy.Store(&at)
		} else {
			d.healthy.Store(nil)
		}
	}()
	d.conv.Converge(ctx) // starts nothing: also while the node is not contained
	if d.ag.ContainmentFailed() {
		return // the gate would refuse every start; the drift timer signals when it clears
	}
	running, lerr := d.runningNames(ctx, "supapace.role")
	if lerr != nil {
		slog.Warn("repair: listing containers; only pending projects this round", "err", clean(lerr))
	}
	d.ensurePlatform(ctx, running)
	d.roundFunctions(ctx) // after the gateway; the node is contained here
	if d.noBackupNet.Load() {
		d.ensureBackupNetwork(ctx)
	}
	d.mu.Lock()
	due := d.refillDue
	d.mu.Unlock()
	if due {
		rctx, cancel := context.WithTimeout(ctx, refillMax)
		err := d.refill(rctx)
		cancel()
		if err != nil {
			slog.Error("adoption: listing projects; retried at the next round", "err", clean(err))
			return
		}
	}
	d.mu.Lock()
	refs := make([]string, 0, len(d.pending))
	for r := range d.pending {
		refs = append(refs, r)
	}
	d.mu.Unlock()
	slices.Sort(refs)
	npending := len(refs)
	if honoured, age, _ := d.hold(); lerr == nil && honoured {
		slog.Info(fmt.Sprintf("repair: drift hold present (age %ds); project repairs paused this round", int64(age/time.Second)))
	} else if lerr == nil {
		refs = append(refs, d.repairs(ctx, running)...)
	}
	// Adopted clusters whose timeline could not be compared yet: again, beside
	// the round, as the advisory checks run.
	for _, ref := range d.takeTimelinesDue() {
		d.bg.Add(1)
		go func() {
			defer d.bg.Done()
			d.timelineAgain(ctx, ref)
		}()
	}
	slots := make(chan struct{}, d.slots)
	var wg sync.WaitGroup
	for i, ref := range refs {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			d.adoptOne(ctx, ref, i >= npending)
		}()
	}
	wg.Wait()
	// The read-only clean-up opens sessions to clusters: after the
	// containment check and the projects. A round that returned early skips
	// it; its records wait for the next.
	d.conv.ConvergeLast(ctx)
	healthy = lerr == nil && ctx.Err() == nil && !d.ag.ContainmentFailed()
}

// lastHealthyRound is the end of the last round when that round was healthy
// — the node contained throughout, its containers listed, the pending set
// read, the round run to its end — and zero when the last round
// was not: the dead-man request is made only after a healthy one.
func (d *daemon) lastHealthyRound() time.Time {
	if at := d.healthy.Load(); at != nil {
		return *at
	}
	return time.Time{}
}

// runningNames lists the containers carrying label (a key, or key=value):
// name → running.
func (d *daemon) runningNames(ctx context.Context, label string) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, refillMax)
	defer cancel()
	cs, err := d.containers(ctx, label)
	if err != nil {
		return nil, err
	}
	m := make(map[string]bool, len(cs))
	for _, c := range cs {
		m[c.Name] = c.Running
	}
	return m, nil
}

// Names of the platform's own containers and of a project's.
const (
	cpContainer      = "sp-cp-db"
	gatewayContainer = "sp-gateway"
)

func clusterOf(ref string) string   { return "pg-" + ref }
func postgrestOf(ref string) string { return "postgrest-" + ref }

// ensurePlatform ensures, each within the budget, the control-plane
// database, the dashboard (its files, which the gateway reads, then Studio
// and postgres-meta), the gateway, and the wire proxy with the live projects
// — before any adoption of the round, so a stopped proxy is started and
// attached before a project is served. The agent's methods decide whether
// the node has a dashboard. running is the round's listing (nil when it
// failed). No lock is held across these calls.
func (d *daemon) ensurePlatform(ctx context.Context, running map[string]bool) {
	type ensure struct {
		name   string
		ensure func(context.Context) error
		// quiet: the agent decides whether the node has it, so an ensure
		// that returned nil has not shown that anything was started.
		quiet bool
	}
	list := []ensure{{name: cpContainer, ensure: d.ag.EnsureControlPlaneDB}}
	da, dash := d.ag.(dashAgent)
	if dash {
		list = append(list, ensure{dashcfg.StudioName, da.EnsureDashboard, true})
	}
	list = append(list, ensure{name: gatewayContainer, ensure: d.ag.EnsureGateway})
	if dash {
		list = append(list, ensure{dashcfg.PgcapName, func(ctx context.Context) error { return da.EnsureProxy(ctx, d.liveChecked) }, true})
	}
	for _, p := range list {
		pctx, cancel := context.WithTimeout(ctx, d.budget)
		err := p.ensure(pctx)
		cancel()
		switch {
		case err != nil:
			slog.Warn("repair: ensure failed; retried at the next round", "container", p.name, "err", clean(err))
		case !p.quiet && running != nil && !running[p.name]:
			slog.Info("repair: started", "container", p.name)
		}
	}
	d.ensureOps(ctx)
	// The services' round, after the platform database and the proxy.
	d.ensureServices(ctx)
}

// repairs lists, in ref order, the active projects outside the pending set
// that need the host-side ensure: a container not running (or absent), or a
// route that a failed repair drained. A healthy project costs nothing here.
func (d *daemon) repairs(ctx context.Context, running map[string]bool) []string {
	rctx, cancel := context.WithTimeout(ctx, refillMax)
	ps, err := d.st.ListProjects(rctx)
	cancel()
	if err != nil {
		slog.Warn("repair: listing projects; retried at the next round", "err", clean(err))
		return nil
	}
	stopped := d.stoppedRefs(ctx, ps, running)
	d.mu.Lock()
	defer d.mu.Unlock()
	var refs []string
	for _, p := range ps {
		// A REST container that is not running is wanted back unless the
		// project sleeps or is stopped: then its absence is the desired state.
		restDown := !running[postgrestOf(p.Ref)] && !d.asleep(p.Ref) && !stopped[p.Ref]
		if p.State == "active" && !d.pending[p.Ref] && !d.refillDue &&
			(!running[clusterOf(p.Ref)] || restDown || d.drained[p.Ref]) {
			refs = append(refs, p.Ref)
		}
	}
	slices.Sort(refs)
	return refs
}

func (d *daemon) setDrained(ref string, v bool) {
	d.mu.Lock()
	if v {
		d.drained[ref] = true
	} else {
		delete(d.drained, ref)
	}
	d.mu.Unlock()
}

func (d *daemon) isDrained(ref string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.drained[ref]
}

// restartResumed are the last completed steps of a restart from which on its
// project is active again: the resume and the steps of a first backup.
var restartResumed = map[string]bool{"R5": true, "S2": true, "S3": true, "S4": true, "S5": true, "S6": true}

// noStateLogged holds the projects whose adoption a daemon has logged at
// ERROR for want of their state file.
var noStateLogged sync.Map

type noStateKey struct {
	d   *daemon
	ref string
}

// adoptOne is the host-side ensure of one project under its ref lock,
// within its budget: the cluster and PostgREST adopted or started behind
// the gate, with no cluster session, then its route active. The lock is
// only tried: an operation that holds it owns the project, which keeps its
// place and frees the slot at once.
//
// A pending project leaves the set on success. A repair (an adopted project
// whose container is down) never enters the set: on success its route is
// left as it is unless a failed repair drained it; on failure it is logged at
// WARN and its route drained, so requests answer the defined 503 instead of
// waiting for an upstream that is down.
func (d *daemon) adoptOne(ctx context.Context, ref string, repair bool) {
	gen := d.generation()
	actx, cancel := context.WithTimeout(ctx, d.budget)
	defer cancel()
	var spec *agent.Spec // set once known: a failed repair drains its route
	fail := func(what string, err error) {
		if actx.Err() != nil {
			err = fmt.Errorf("%w (budget %v)", err, d.budget)
		}
		if !repair {
			// A project without its state file (one that waits for its restore)
			// fails so at every round: an ERROR once in this daemon's life.
			level := slog.LevelError
			if errors.Is(err, agent.ErrNoStateFile) {
				if _, seen := noStateLogged.LoadOrStore(noStateKey{d, ref}, true); seen {
					level = slog.LevelInfo
				}
			}
			slog.Log(actx, level, "adoption failed; route stays draining, retried in the background", "ref", ref, "step", what, "err", clean(err))
			return
		}
		if what == "ref lock lost" { // without the lock an operation may own the project: no route write
			slog.Warn("repair failed; retried at the next round", "ref", ref, "step", what, "err", clean(err))
			return
		}
		slog.Warn("repair failed; route draining, retried at the next round", "ref", ref, "step", what, "err", clean(err))
		if spec != nil && !d.isDrained(ref) {
			sctx, scancel := context.WithTimeout(context.WithoutCancel(ctx), refillMax)
			r := d.ag.RouteFor(*spec, "draining")
			if _, err := d.ag.SetRoute(sctx, ref, &r); err != nil {
				slog.Error("repair: draining the route", "ref", ref, "err", clean(err))
			} else {
				d.setDrained(ref, true)
			}
			scancel()
		}
	}
	unlock, held, ok, err := d.st.TryLockRefChecked(actx, ref)
	if err != nil {
		fail("ref lock", err)
		return
	}
	if !ok {
		slog.Info("adoption deferred: an operation holds the project", "ref", ref)
		return
	}
	defer unlock()
	p, err := d.st.GetProject(actx, ref)
	if err != nil {
		fail("reading the project", err)
		return
	}
	if p.State != "active" {
		d.setDrained(ref, false)
		if !repair {
			d.adopted(ref, gen) // its operation brings it forward or tears it down
			slog.Info("adoption: project no longer active", "ref", ref, "state", p.State)
		}
		return
	}
	opsOf, err := d.st.ListOperations(actx, ref)
	if err != nil {
		fail("reading its operations", err)
		return
	}
	for _, o := range opsOf {
		// A restart past its resume step uses the running cluster and writes
		// no route, and nothing it has still to do rolls the cluster back:
		// while it is parked on a job, or queued again after one, the project
		// is ensured beside it, as it would be had the daemon not restarted.
		// A step of it that runs holds the ref lock, which was taken above.
		if o.Kind == "restart" && restartResumed[o.Step] && (o.State == "pending" || o.State == "waiting_job") {
			continue
		}
		// The open states: an operation parked on a job owns its project too.
		// A re-key waiting for its second termination owns nothing.
		if o.Settling() {
			continue
		}
		if o.State == "pending" || o.State == "running" || o.State == "waiting_job" || o.State == "aborting" {
			slog.Info("adoption deferred: an open operation owns the project", "ref", ref, "op", o.ID, "kind", o.Kind)
			return
		}
	}
	// The fleet's gate, before anything of the project is started: a project
	// it holds back keeps its place (retried each round) and its route as it is.
	if !d.fleetAdmit(actx, p) {
		return
	}
	s, err := d.rn.SpecFor(actx, ref)
	if err != nil {
		fail("desired state", err)
		return
	}
	spec = &s
	s.HealthWait = -1 // host-side only: no cluster session here
	// What is down now, under the lock (for the log line only).
	running, lerr := d.runningNames(actx, "supapace.ref="+ref)
	var down []string
	for _, n := range []string{clusterOf(ref), postgrestOf(ref)} {
		if lerr == nil && !running[n] {
			down = append(down, n)
		}
	}
	drained := d.isDrained(ref)
	if err := d.ag.EnsureCluster(actx, s); err != nil {
		fail("cluster", err)
		return
	}
	if repair && d.asleep(ref) {
		return // asleep: its REST container stays stopped, its route as it is
	}
	if err := d.ag.EnsurePostgREST(actx, s); err != nil {
		fail("PostgREST", err)
		return
	}
	// The lock's connection may have died (the server then released the
	// lock and an operation may hold it now): no activation beside it.
	if err := held(actx); err != nil {
		fail("ref lock lost", err)
		return
	}
	// The periodic check takes no lock: a project it fenced since the gate
	// above is not made active here.
	if cur, err := d.st.GetProject(actx, ref); err != nil {
		fail("reading the project", err)
		return
	} else if cur.State != "active" {
		slog.Info("adoption: project no longer active", "ref", ref, "state", cur.State)
		return
	}
	if !repair || drained {
		r := d.ag.RouteFor(s, "active")
		if _, err := d.ag.SetRoute(actx, ref, &r); err != nil {
			fail("route", err)
			return
		}
		d.setDrained(ref, false)
	}
	if len(down) > 0 {
		slog.Info("repair: started", "ref", ref, "containers", strings.Join(down, ","))
	}
	if !repair {
		d.adopted(ref, gen)
		slog.Info("adopted", "ref", ref, "generation", s.Generation)
	} else if !slices.Contains(down, clusterOf(ref)) {
		return // the cluster ran on: nothing to check
	}
	compare := !repair && p.Config.Layout == 2
	d.bg.Add(1)
	go func() {
		defer d.bg.Done()
		d.advisory(ctx, s)
		if compare {
			d.timelineNotice(ctx, s)
		}
	}()
}

// timelineNotice compares the timeline an adopted layout-2 cluster is on with
// the newest one its record holds as recorded. A record restored from an
// older backup of the control plane can be behind the cluster: that is
// noticed on the project (timeline-mismatch, naming both) and nothing else
// follows — the project stays adopted and served; a refusal would drain its
// route here. It is the cluster's word about itself, read in one bounded
// session beside the round: no slot, no lock. A record or a cluster that
// cannot be read leaves the project due, and the next round reads again.
func (d *daemon) timelineNotice(ctx context.Context, s agent.Spec) {
	settled := func() bool {
		tls, err := d.st.Timelines(ctx, s.Ref)
		if err != nil {
			return false
		}
		recorded := 0
		for _, t := range tls {
			if t.State == "recorded" {
				recorded = max(recorded, t.TLI)
			}
		}
		if recorded == 0 {
			return true // nothing recorded to compare with
		}
		on, err := d.ag.Timeline(ctx, s)
		if err != nil {
			return false
		}
		if on == recorded {
			return true
		}
		slog.Warn("adopted on another timeline than the newest recorded one", "ref", s.Ref, "cluster", on, "recorded", recorded)
		err = d.st.Notice(ctx, s.Ref, "timeline-mismatch", fmt.Sprintf("the cluster is on timeline %d; the newest recorded timeline is %d", on, recorded))
		if err != nil {
			slog.Error("raising the timeline-mismatch notice", "ref", s.Ref, "err", clean(err))
		}
		return err == nil
	}()
	d.mu.Lock()
	if settled {
		delete(d.tlDue, s.Ref)
	} else {
		d.tlDue[s.Ref] = true
	}
	d.mu.Unlock()
}

// takeTimelinesDue empties the set of projects whose timeline is still to be
// compared and returns it; a comparison that fails again puts its project back.
func (d *daemon) takeTimelinesDue() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	refs := slices.Sorted(maps.Keys(d.tlDue))
	clear(d.tlDue)
	return refs
}

// timelineAgain repeats the comparison for a project that is still active
// and adopted; any other has left the set for good (an operation that
// replaces its cluster records the timeline itself).
func (d *daemon) timelineAgain(ctx context.Context, ref string) {
	p, err := d.st.GetProject(ctx, ref)
	if errors.Is(err, store.ErrNotFound) || err == nil && (p.State != "active" || d.isPending(ref)) {
		return
	}
	var s agent.Spec
	if err == nil {
		s, err = d.rn.SpecFor(ctx, ref)
	}
	if err != nil { // the store did not answer: still due
		d.mu.Lock()
		d.tlDue[ref] = true
		d.mu.Unlock()
		return
	}
	d.timelineNotice(ctx, s)
}

// advisory is the in-cluster check after an adoption or a repair that
// started the cluster: no slot, no lock. It waits up to healthWait for a
// cluster that does not answer yet, then reports one check. A cluster
// container that is not running (it exited after its start) ends the wait
// with a WARN at once; the next round starts it again. Its outcome changes
// no route, no flag and no other project.
func (d *daemon) advisory(ctx context.Context, spec agent.Spec) {
	deadline := d.now().Add(d.healthWait)
	for {
		drift, err := d.ag.CheckCluster(ctx, spec)
		if err != nil && ctx.Err() == nil {
			if running, lerr := d.runningNames(ctx, "supapace.ref="+spec.Ref); lerr == nil && !running[clusterOf(spec.Ref)] {
				slog.Warn("advisory cluster check: the cluster container is not running (it exited after its start); the next round starts it again",
					"ref", spec.Ref, "err", clean(err))
				return
			}
		}
		if err == nil || !notReady(err) || !d.now().Before(deadline) || ctx.Err() != nil {
			for _, f := range drift {
				if !f.OK {
					slog.Warn("cluster drift", "ref", spec.Ref, "check", pgsock.Sanitize(f.Name, 64), "detail", pgsock.Sanitize(f.Detail, 256))
				}
			}
			if err != nil {
				slog.Warn("advisory cluster check failed", "ref", spec.Ref, "err", clean(err))
			} else {
				slog.Info("advisory cluster check passed", "ref", spec.Ref, "drift", len(drift))
			}
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(d.checkEvery):
		}
	}
}

// notReady: the cluster has not answered yet (read so for the advisory wait
// only): the peer is not the recorded process yet, the socket is absent, the
// connect itself failed (nothing listens on the socket yet, or a stale one
// is left from before the start), or the server answers that it is still
// starting up (57P03). A connect that ran out of time is a budget error, not
// ErrConnect.
func notReady(err error) bool {
	var se *pgsock.ServerError
	return errors.Is(err, pgsock.ErrPeer) || errors.Is(err, pgsock.ErrNotSocket) || errors.Is(err, pgsock.ErrConnect) ||
		errors.As(err, &se) && se.Code == "57P03"
}
