package main

// The daemon's dashboard: the capabilities it asserts at use on the agent,
// the worker and the store (an agent, a runner or a store without them — the
// tests' fakes — leaves the daemon as it was built), the convergers of a
// round, the live projects the wire proxy serves, the start's reading of the
// node check, and the dashboard socket.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashsock"
	"github.com/Amphoze/supapace/internal/dashtok"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/reconcile"
	"github.com/Amphoze/supapace/internal/store"
)

// dashAgent is what the daemon asks of the agent for the dashboard.
// CheckDashboard is not called here: NodeCheck appends its rows itself.
// RemoveDashboard is asserted on its own in boot.
type dashAgent interface {
	EnsureDashboardFiles(context.Context) error
	EnsureDashboard(context.Context) error
	EnsureProxy(context.Context, func(context.Context) ([]agent.Spec, error)) error
	RemoveProxy(context.Context) error
}

// dashRunner is the worker's view of the projects for the dashboard socket.
type dashRunner interface{ DashProjects() dashsock.Projects }

// dashPusher writes the dashboard file (*dashpush.Pusher; one per process).
type dashPusher interface {
	Push(context.Context) (generation int64, err error)
	InForce(context.Context) (generation int64, inForce bool, err error)
}

// cleanupStore is the store's side of the read-only clean-up.
type cleanupStore interface {
	ReadOnlyCleanups(ctx context.Context, limit int) ([]store.ReadOnlyCleanup, time.Time, error)
	FixReadOnlyCleanupDue(ctx context.Context, ref string, generation int64, seenDue time.Time) error
	FailReadOnlyCleanup(ctx context.Context, ref string, retry time.Duration) error
	DoneReadOnlyCleanup(ctx context.Context, ref string, startedAt time.Time) error
}

// jobsDropper ends the read-only role's sessions and deletes its scheduled
// jobs in one project's cluster (*agent.Agent).
type jobsDropper interface {
	DropReadOnlyJobs(context.Context, agent.Spec) error
}

const (
	// pushMax bounds one push of the dashboard file, also in an admin request
	// (row a1 of the admin path's bounds): one that has not returned is
	// abandoned and the request answers not in force.
	pushMax = 10 * time.Second
	// The read-only clean-up: at most cleanupRows records a round, within
	// cleanupBudget, a run started only while cleanupRun of it is left.
	cleanupRows   = 4
	cleanupBudget = 20 * time.Second
	cleanupRun    = 15 * time.Second
)

// convergers registers the steps of every round that start and stop nothing,
// each under the loop's deadline, in this order: the dashboard push and the
// service keys first, before the containment check; the read-only clean-up
// last, after the projects' ensures (it opens sessions into clusters). The
// round's own steps between them start things and are not convergers: the
// platform's ensures (the pooler and the service round among them, in
// ensurePlatform's order), then the function runtimes' round.
func (d *daemon) convergers() *reconcile.Convergers {
	cs := &reconcile.Convergers{}
	cs.Add(reconcile.Converger{Name: "the dashboard push", Run: d.pushConverger})
	cs.Add(reconcile.Converger{Name: "the service keys", Run: d.keysConverger})
	cs.Add(reconcile.Converger{Name: "the read-only clean-up", Last: true, Run: d.cleanupConverger})
	return cs
}

// pushConverger writes the dashboard file when it is not the store's
// rendering: a change committed and not pushed comes into force here.
func (d *daemon) pushConverger(ctx context.Context, _ bool) error {
	_, err := d.push(ctx)
	return err
}

// bounded runs f within pushMax and abandons it when it has not returned.
func bounded[T any](ctx context.Context, max time.Duration, what string, f func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, max)
	defer cancel()
	type result struct {
		v   T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := f(ctx)
		ch <- result{v, err}
	}()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-ctx.Done():
		var zero T
		return zero, fmt.Errorf("%s did not return within %v", what, max)
	}
}

// push writes the dashboard file; generation 0 means no file is in force.
func (d *daemon) push(ctx context.Context) (int64, error) {
	if d.be == nil || d.be.dash == nil {
		return 0, nil
	}
	return bounded(ctx, d.pushMax, "the dashboard push", d.be.dash.Push)
}

// inForce compares the file on disk with the store's rendering.
func (d *daemon) inForce(ctx context.Context) (gen int64, in bool, err error) {
	if d.be == nil || d.be.dash == nil {
		return 0, false, nil
	}
	type answer struct {
		gen   int64
		ready bool
	}
	a, err := bounded(ctx, d.pushMax, "the dashboard file's comparison", func(ctx context.Context) (answer, error) {
		g, in, err := d.be.dash.InForce(ctx)
		return answer{g, in}, err
	})
	return a.gen, a.ready, err
}

// cleanupConverger runs the read-only role's owed clean-up, the round's last
// statement after the containment check: the records due (at most four),
// then — after they are read — whether the dashboard file is in force (it
// covers every membership change those records can hold); nothing while it
// is not. Then each record's due is fixed from the file's generation, and
// the records are run in turn while a run's bound is left of the round's
// budget: a failure moves its next attempt out, a success removes a record
// whose fixed due had passed at the read.
func (d *daemon) cleanupConverger(ctx context.Context, _ bool) error {
	cs, ok := d.st.(cleanupStore)
	dropper, dok := d.ag.(jobsDropper)
	if !ok || !dok {
		return nil
	}
	start := time.Now()
	rows, now, err := cs.ReadOnlyCleanups(ctx, cleanupRows)
	if err != nil || len(rows) == 0 {
		return err
	}
	gen, in, err := d.inForce(ctx)
	if err != nil || !in || gen <= 0 {
		return err
	}
	var errs []error
	for _, r := range rows {
		if !r.DueFixed {
			if err := cs.FixReadOnlyCleanupDue(ctx, r.Ref, gen, r.Due); err != nil {
				errs = append(errs, fmt.Errorf("%s: fixing its due: %w", r.Ref, err))
			}
		}
	}
	for _, r := range rows {
		if d.cleanBudget-time.Since(start) < d.cleanRun || ctx.Err() != nil {
			break // the rest keep their turn for the next round
		}
		spec, err := d.rn.SpecFor(ctx, r.Ref)
		if err == nil {
			err = dropper.DropReadOnlyJobs(ctx, spec)
		}
		// A run cut after it deleted rows made progress: due again at once,
		// behind the records already due, no failure counted.
		if rq, ok := d.st.(cleanupRequeuer); ok && errors.Is(err, bootstrap.ErrCleanupProgress) {
			if qerr := rq.RequeueReadOnlyCleanup(ctx, r.Ref); qerr != nil {
				errs = append(errs, fmt.Errorf("%s: requeueing the clean-up: %w", r.Ref, qerr))
			}
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.Ref, err))
			if ferr := cs.FailReadOnlyCleanup(ctx, r.Ref, d.retryEvery); ferr != nil {
				errs = append(errs, fmt.Errorf("%s: recording the failure: %w", r.Ref, ferr))
			}
			continue
		}
		if err := cs.DoneReadOnlyCleanup(ctx, r.Ref, now); err != nil {
			errs = append(errs, fmt.Errorf("%s: recording the run: %w", r.Ref, err))
		}
	}
	return errors.Join(errs...)
}

// live is every project that holds a slice and is not deleting or later,
// read from the store (no secret), with the services the runner counts for
// it (saga's LiveServices: the stored ones and those an enable in flight
// has admitted, so the round never removes what an enable is making): the
// wire proxy's projects and the service round's. Both read the same list,
// so the proxy's ensure and the service round write the same allowances. A
// stopped project uses no service: nothing is kept for it alone.
// An error of the store is returned, never a shorter list. It takes no lock
// of the daemon, of a project or of the agent: EnsureProxy calls it under the
// proxy's lock, which a create's step 7a waits for while it holds its
// project's.
func (d *daemon) live(ctx context.Context) ([]agent.Spec, error) {
	ctx, cancel := context.WithTimeout(ctx, refillMax)
	defer cancel()
	ps, err := d.st.ListProjects(ctx)
	if err != nil {
		return nil, err
	}
	if d.rn == nil {
		return nil, errors.New("the services' list is read through the operation runner, which is not open")
	}
	svcs, err := d.rn.LiveServices(ctx)
	if err != nil {
		return nil, err
	}
	svc := map[string]agent.SvcSpec{}
	for _, s := range svcs {
		svc[s.Ref] = s.SvcSpec
	}
	var out []agent.Spec
	for _, p := range ps {
		switch {
		case p.SubnetIndex == nil:
		case p.State == "deleting", p.State == "deleted", p.State == "purged", p.State == "aborted":
		default:
			s := agent.Spec{Ref: p.Ref, SubnetIndex: *p.SubnetIndex}
			if p.UID != nil {
				s.UID, s.GID = *p.UID, *p.UID
			}
			if err := d.withPoolerAllowance(ctx, p, &s); err != nil {
				return nil, err // the whole list, never a shorter one
			}
			set, err := d.st.GetSettings(ctx, p.Ref)
			if err != nil {
				return nil, err
			}
			if !set.Stopped {
				s.SvcSpec = svc[p.Ref]
			}
			out = append(out, s)
		}
	}
	return out, nil
}

// proxyFinding reports whether r is a failing row whose finding is the wire
// proxy's own: proxy-networks; forwarding or platform-members with a line
// that begins with the proxy's name, or platform-members' "foreign member
// sp-pgcap"; project-addresses with the proxy as the member the rule refuses.
// A line that only lists the proxy among what a network may hold is not.
func proxyFinding(r nodecfg.CheckResult) bool {
	if r.OK {
		return false
	}
	name := dashcfg.PgcapName
	for _, l := range strings.Split(r.Detail, "\n") {
		switch r.Name {
		case "proxy-networks":
			return true
		case "forwarding":
			if strings.HasPrefix(l, name+" ") {
				return true
			}
		case "platform-members":
			if strings.HasPrefix(l, name+" ") || l == "foreign member "+name {
				return true
			}
		case "project-addresses":
			if strings.Contains(l, ": member rule: "+name+" is on it") {
				return true
			}
		}
	}
	return false
}

// readNodeCheck is the node check of a start and of the drift tick's
// clearing check: read whole; when a row fails on the wire proxy's account
// the proxy is removed — it starts nothing, and the round makes it again —
// the failing rows of the first reading are logged with the verdict of a
// second reading, and the second reading is returned.
func (d *daemon) readNodeCheck(ctx context.Context, who string) []nodecfg.CheckResult {
	rows := d.ag.NodeCheck(ctx)
	da, ok := d.ag.(dashAgent)
	if !ok || !anyRow(rows, proxyFinding) {
		return rows
	}
	for _, r := range rows {
		if agent.Blocking(r) {
			slog.Error(who + ": removing " + dashcfg.PgcapName + " for a containment finding: " + r.Name + ": " + clean(errors.New(r.Detail)))
		}
	}
	if err := da.RemoveProxy(ctx); err != nil {
		slog.Error(who+": removing "+dashcfg.PgcapName, "err", clean(err))
	}
	rows = d.ag.NodeCheck(ctx)
	var still []string
	for _, r := range rows {
		if agent.Blocking(r) {
			still = append(still, r.Name)
		}
	}
	if len(still) == 0 {
		slog.Error(who + ": after removing " + dashcfg.PgcapName + ": cleared")
	} else {
		slog.Error(who + ": after removing " + dashcfg.PgcapName + ": still failing: " + strings.Join(still, ", "))
	}
	return rows
}

func anyRow(rows []nodecfg.CheckResult, f func(nodecfg.CheckResult) bool) bool {
	for _, r := range rows {
		if f(r) {
			return true
		}
	}
	return false
}

// dashSocket is the dashboard socket's server and listener on a node with a
// studio domain whose configuration dashcfg.For accepts, when the store and
// the worker have what it reads; nil otherwise. A socket that cannot be made
// is logged and the daemon serves on without it: the dashboard is down, the
// projects are not.
func (d *daemon) dashSocket() (*dashsock.Server, net.Listener) {
	if d.cfg.StudioDomain == "" {
		return nil, nil
	}
	m, mok := d.st.(dashsock.Members)
	dr, rok := d.rn.(dashRunner)
	if !mok || !rok {
		return nil, nil
	}
	fail := func(what string, err error) (*dashsock.Server, net.Listener) {
		slog.Error("dashboard socket not served: "+what, "err", clean(err))
		return nil, nil
	}
	ad, err := dashcfg.For(d.cfg)
	if err != nil {
		return fail("the node's configuration", err) // the row dashboard-config says so too
	}
	dp := dashcfg.PathsFor(d.p)
	b, err := readSmall(filepath.Join(dp.KeyDir(), "assert.pub"))
	if err != nil {
		return fail("the assertion key", err)
	}
	pub, err := dashtok.ParsePublic(b)
	if err != nil {
		return fail("the assertion key", err)
	}
	ln, err := d.listenDash(dp)
	if err != nil {
		return fail("the listener", err)
	}
	p := dr.DashProjects()
	s := dashsock.NewServer(pub, d.cfg.NodeID, d.cfg.Domain, ad, m, p)
	s.PoolerLabel = d.cfg.PoolerLabel // resolve names the pooled host of a project only on a node with one
	// The dashboard's database password: the worker seals it; refused, as an
	// admin API mutation is, while the node's containment is not verified.
	contained := func() bool { return !d.ag.ContainmentFailed() }
	if db, ok := p.(dashsock.DBPassword); ok {
		s.DBPassword, s.Contained = db, contained
	}
	// The dashboard's Auth settings, refused in the same state.
	if ac, ok := p.(dashsock.AuthConfigOps); ok {
		s.AuthConfig, s.Contained = ac, contained
	}
	return s, ln
}

// setDashboardSettings gives the store, on a node with a studio domain, the
// slice hold and the read-only clean-up's delay — once, before the worker,
// the convergers and the admin API run.
func (d *daemon) setDashboardSettings() {
	if d.cfg.StudioDomain == "" {
		return
	}
	if s, ok := d.st.(interface{ SetSliceHold(time.Duration) }); ok {
		s.SetSliceHold(time.Duration(dashcfg.Limits.SliceHoldSecs) * time.Second)
	}
	if s, ok := d.st.(interface{ SetCleanupDelay(time.Duration) }); ok {
		s.SetCleanupDelay(time.Duration(dashcfg.Limits.StudioHeaderMS)*time.Millisecond + 2*time.Second)
	}
}

// dashOps is the admin API's view of a daemon whose agent can run the
// read-only clean-up; without that the capability is absent.
type dashOps struct{ ops }

// DropReadOnlyJobs runs the read-only clean-up of ref now, with its
// specification as the worker builds it.
func (o dashOps) DropReadOnlyJobs(ctx context.Context, ref string) error {
	spec, err := o.d.rn.SpecFor(ctx, ref)
	if err != nil {
		return err
	}
	return o.d.ag.(jobsDropper).DropReadOnlyJobs(ctx, spec)
}

// adminOps is ops, with DropReadOnlyJobs where the agent has it.
func (d *daemon) adminOps() adminapi.Ops {
	if _, ok := d.ag.(jobsDropper); ok {
		return dashOps{ops{d}}
	}
	return ops{d}
}
