package reconcile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/Amphoze/supapace/internal/alert"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgconf"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/store"
)

// The pass's bounds.
const (
	PassEvery         = 60 * time.Second
	PassBound         = 300 * time.Second
	ProjectBound      = 30 * time.Second
	ProjectsAtOnce    = 4
	RekeyPendingAfter = 15 * time.Minute
	// RekeySubmitsPerPass bounds the operations a pass makes of queued re-keys
	// (one queued again behind an open operation costs none); the rest wait
	// for the next pass.
	RekeySubmitsPerPass = 16
	// The quota signal: set at or above SignalSetPct of the disk quota,
	// removed below SignalClearPct.
	SignalSetPct, SignalClearPct = 90, 80
)

// Agent is what a pass asks of the node agent; *agent.Agent has it.
type Agent interface {
	Inventory(ctx context.Context) (agent.Inventory, error)
	RenderedDigests(ctx context.Context, s agent.Spec) (want, have map[string]string, err error)
	PoolerTenants(ctx context.Context) ([]agent.PoolerTenantRow, error)
	DesiredPoolerTenant(s agent.Spec) agent.PoolerTenantRow
	RegisterPoolerTenant(ctx context.Context, s agent.Spec) error
	AttachProxy(ctx context.Context, s agent.Spec) error
	RouteFor(s agent.Spec, state string) routes.Project
	CheckHost(ctx context.Context, s agent.Spec) []nodecfg.CheckResult
	CheckIOLimits(ctx context.Context, s agent.Spec) error
	ApplyIOLimits(ctx context.Context, s agent.Spec) error
	DiskUsage(ctx context.Context, s agent.Spec) (int64, error)
	SetReadOnly(ctx context.Context, s agent.Spec, on bool) error
	PoolerMemoryEvents(ctx context.Context) (max, oomKill int64, err error)
	ContainmentFailed() bool
}

// Store is what a pass reads and records; *store.Store has it.
type Store interface {
	ListProjects(ctx context.Context) ([]store.Project, error)
	ListOperations(ctx context.Context, ref string) ([]store.Operation, error)
	TryLockRefChecked(ctx context.Context, ref string) (unlock func(), held func(context.Context) error, ok bool, err error)
	RaiseAlert(ctx context.Context, subject, code, severity string, figures map[string]int64) error
	ClearAlert(ctx context.Context, subject, code string) error
	OpenAlerts(ctx context.Context, subject string) ([]store.Alert, error)
	ReadOnlySince(ctx context.Context, ref string) (*time.Time, error)
	SetReadOnlySince(ctx context.Context, ref string, at *time.Time) error
	PendingRekeys(ctx context.Context) ([]store.PendingRekey, error)
	FailedRekeys(ctx context.Context) ([]store.PendingRekey, error)
	OverdueRekeys(ctx context.Context, after time.Duration) ([]store.PendingRekey, error)
	SubmitRekey(ctx context.Context, ref, login string) (opID int64, queued bool, err error)
}

// Projects is the daemon's view of a project: its specification as the
// worker builds it, whether it is adopted since the start, and the one
// writer of a route outside an operation (its lock-and-state rule).
type Projects interface {
	SpecFor(ctx context.Context, ref string) (agent.Spec, error)
	Adopted(ref string) bool
	RewriteRoute(ctx context.Context, ref string) (bool, error)
}

// Report is what one pass did.
type Report struct {
	At                time.Time
	Projects, Skipped int
	Findings          []Finding
}

// Finding is one alert a pass raised: its subject (node or a ref), code and
// count of what it found.
type Finding struct {
	Subject, Code string
	Count         int
}

// Codes are the alert codes a pass raises and clears: an open row of one of
// them that a pass did not find again is cleared.
var Codes = []string{"orphan-container", "orphan-network", "orphan-directory", "orphan-tenant", "orphan-route",
	"orphan-slice", "tenant-row-drift", "rendered-file-drift", "proxy-table-drift", "route-drift", "host-check-failed",
	"io-limits-failed", "project-unreadable", "disk-soft", "rekey-pending", "pooler-memory"}

// projectCodes are those raised on a project's subject by its own step: a
// project skipped by a pass keeps them as they are.
var projectCodes = []string{"orphan-tenant", "tenant-row-drift", "rendered-file-drift", "proxy-table-drift", "route-drift",
	"host-check-failed", "io-limits-failed", "project-unreadable", "disk-soft"}

// Loop is the reconciler of one daemon.
type Loop struct {
	st  Store
	ag  Agent
	pr  Projects
	cfg nodecfg.Config
	p   nodecfg.Paths
	now func() time.Time

	every, bound, perProject time.Duration

	mu        sync.Mutex
	memSeen   bool
	max, oom  int64 // the pooler's memory events at the last reading
	lastRekey map[string]time.Time
}

// New returns the loop; nothing runs until Run or Pass.
func New(st Store, ag Agent, pr Projects, c nodecfg.Config, p nodecfg.Paths) *Loop {
	return &Loop{st: st, ag: ag, pr: pr, cfg: c, p: p, now: time.Now, every: PassEvery, bound: PassBound, perProject: ProjectBound}
}

// Run runs a pass every minute until ctx ends; the first a minute after the
// start, once the start's adoptions have had their round.
func (l *Loop) Run(ctx context.Context) {
	t := time.NewTicker(l.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.Pass(ctx)
		}
	}
}

type key struct{ subject, code string }

// pass is the state of one pass: what it found, and the open rows it keeps
// although it did not find them again (a project it skipped, a listing it
// could not read).
type pass struct {
	mu    sync.Mutex
	found map[key]int
	keep  map[key]bool
	figs  map[key]map[string]int64 // named figures beside "found"
}

// flag finds (subject, code) once more and sets its figure name to 1.
func (x *pass) flag(subject, code, name string) {
	x.find(subject, code, 1)
	x.mu.Lock()
	k := key{subject, code}
	if x.figs[k] == nil {
		x.figs[k] = map[string]int64{}
	}
	x.figs[k][name] = 1
	x.mu.Unlock()
}

func (x *pass) find(subject, code string, n int) {
	if n <= 0 {
		return
	}
	x.mu.Lock()
	x.found[key{subject, code}] += n
	x.mu.Unlock()
}

func (x *pass) hold(subject string, codes ...string) {
	x.mu.Lock()
	for _, c := range codes {
		x.keep[key{subject, c}] = true
	}
	x.mu.Unlock()
}

// Pass compares the node with the store once: never while containment has
// failed, bounded by PassBound. A pass that cannot read the store raises
// and clears nothing.
func (l *Loop) Pass(ctx context.Context) Report {
	rep := Report{At: l.now()}
	if l.ag.ContainmentFailed() {
		return rep
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, l.bound)
	defer cancel()
	ps, err := l.st.ListProjects(ctx)
	if err != nil {
		slog.Warn("reconcile: listing projects; the pass raises nothing", "err", clean(err))
		return rep
	}
	open, err := l.st.OpenAlerts(ctx, "")
	if err != nil {
		slog.Warn("reconcile: reading the open alerts; the pass raises nothing", "err", clean(err))
		return rep
	}
	x := &pass{found: map[key]int{}, keep: map[key]bool{}, figs: map[key]map[string]int64{}}
	var mine []store.Project // placed on this node and not purged
	for _, p := range ps {
		if p.NodeID == l.cfg.NodeID && p.State != "purged" {
			mine = append(mine, p)
		}
	}
	inv, ierr := l.ag.Inventory(ctx)
	tenants, terr := l.ag.PoolerTenants(ctx)
	l.reap(x, mine, inv, ierr, tenants, terr)
	rf, rerr := l.readRoutes()
	if rerr != nil {
		slog.Warn("reconcile: the route file; no route compared this pass", "err", clean(rerr))
	}

	var work []store.Project
	unadopted := 0
	for _, p := range mine {
		switch {
		case p.State != "active":
		case !l.pr.Adopted(p.Ref):
			x.hold(p.Ref, projectCodes...)
			rep.Skipped++
			unadopted++
		default:
			work = append(work, p)
		}
	}
	var wg sync.WaitGroup
	var smu sync.Mutex
	slots := make(chan struct{}, ProjectsAtOnce)
	for _, p := range work {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			x.hold(p.Ref, projectCodes...)
			smu.Lock()
			rep.Skipped++
			smu.Unlock()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			if !l.project(ctx, x, p, inv, ierr, tenants, terr, rf, rerr) {
				x.hold(p.Ref, projectCodes...)
				smu.Lock()
				rep.Skipped++
				smu.Unlock()
			}
		}()
	}
	wg.Wait()
	rep.Projects = len(work) + unadopted - rep.Skipped // the projects judged
	// What a pass found is raised also when the pass reached its bound: the
	// steps after the projects have a bound of their own.
	ctx, cancel = context.WithTimeout(parent, l.perProject)
	defer cancel()
	l.rekeys(ctx, x, mine)
	l.poolerMemory(ctx, x)
	return l.settle(ctx, x, open, rep)
}

// reap reports what no project of the store explains: containers by their
// ref label (a job container is the job's, whatever its subject), project
// networks, the entries of the three project directories (the control
// plane's own is cp), route entries, the wire proxy's pooler slices and the
// pooler's tenants. A registry row's ref is unchecked text: compared, never
// acted on. Nothing is removed, stopped or rewritten.
func (l *Loop) reap(x *pass, mine []store.Project, inv agent.Inventory, ierr error, tenants []agent.PoolerTenantRow, terr error) {
	known := map[string]bool{}
	slicesOf := map[int]bool{}
	for _, p := range mine {
		known[p.Ref] = true
		if p.SubnetIndex != nil {
			slicesOf[*p.SubnetIndex] = true
		}
	}
	orphans := func(code string, names []string, explained func(string) bool) {
		var n []string
		for _, name := range names {
			if !explained(name) {
				n = append(n, name)
			}
		}
		if len(n) > 0 {
			x.find("node", code, len(n))
			slog.Warn("reconcile: "+code+"; reported, nothing removed", "count", len(n), "names", names10(n))
		}
	}
	if ierr != nil {
		slog.Warn("reconcile: the node's inventory; no orphan judged this pass", "err", clean(ierr))
		x.hold("node", "orphan-container", "orphan-network", "orphan-directory", "orphan-route", "orphan-slice")
	} else {
		var ctrs []string
		for _, c := range inv.Containers {
			if c.Role != "job" && !known[c.Ref] {
				ctrs = append(ctrs, c.Name)
			}
		}
		orphans("orphan-container", ctrs, func(string) bool { return false })
		orphans("orphan-network", inv.Networks, func(n string) bool { return known[strings.TrimPrefix(n, "proj-")] })
		own := l.platformEntries()
		var dirs []string
		for parent, names := range map[string][]string{l.p.ProjectsDir(): inv.ProjectDirs, l.p.RepoRoot(): inv.RepoDirs,
			filepath.Dir(l.p.RenderDir("x")): inv.RenderDirs} {
			for _, n := range names {
				if !known[n] && !own[filepath.Join(parent, n)] {
					dirs = append(dirs, n)
				}
			}
		}
		slices.Sort(dirs)
		orphans("orphan-directory", dirs, func(string) bool { return false })
		orphans("orphan-route", inv.RouteRefs, func(r string) bool { return known[r] })
		var idx []string
		for i, s := range inv.ProxySlices {
			if s.Pooler != 0 && !slicesOf[i] {
				idx = append(idx, fmt.Sprint(i))
			}
		}
		orphans("orphan-slice", idx, func(string) bool { return false })
	}
	if terr != nil {
		slog.Warn("reconcile: the pooler's registry; no tenant judged this pass", "err", clean(terr))
		x.hold("node", "orphan-tenant")
		return
	}
	var t []string
	for _, r := range tenants {
		if !known[r.Ref] {
			t = append(t, r.Ref)
		}
	}
	orphans("orphan-tenant", t, func(string) bool { return false })
}

// project runs the per-project steps under ref's lock, only tried: false
// when the project was skipped (lock held, open operation, store error).
func (l *Loop) project(ctx context.Context, x *pass, p store.Project, inv agent.Inventory, ierr error,
	tenants []agent.PoolerTenantRow, terr error, rf routes.File, rerr error) bool {
	ctx, cancel := context.WithTimeout(ctx, l.perProject)
	defer cancel()
	unlock, held, ok, err := l.st.TryLockRefChecked(ctx, p.Ref)
	if err != nil || !ok {
		return false
	}
	rewrite := false
	defer func() {
		unlock()
		if rewrite { // outside the lock: the runner's writer takes it itself
			if w, err := l.pr.RewriteRoute(ctx, p.Ref); err != nil {
				slog.Warn("reconcile: route-drift: rewriting the entry", "ref", p.Ref, "err", clean(err))
			} else if w {
				x.find(p.Ref, "route-drift", 1)
			}
		}
	}()
	ops, err := l.st.ListOperations(ctx, p.Ref)
	if err != nil || slices.ContainsFunc(ops, func(o store.Operation) bool {
		return slices.Contains([]string{"pending", "running", "waiting_job", "aborting"}, o.State)
	}) {
		return false
	}
	s, err := l.pr.SpecFor(ctx, p.Ref)
	if err == nil {
		err = held(ctx)
	}
	if err != nil {
		// That project alone: the others go on.
		slog.Warn("reconcile: project-unreadable", "ref", p.Ref, "err", clean(err))
		x.find(p.Ref, "project-unreadable", 1)
		x.hold(p.Ref, projectCodes...)
		return true
	}
	if l.ag.ContainmentFailed() {
		return false // it failed after the pass began: nothing more is changed
	}

	// Rendered files, compared both ways by key; an error of the call is the
	// strongest difference.
	want, have, err := l.ag.RenderedDigests(ctx, s)
	if err != nil {
		slog.Warn("reconcile: rendered-file-drift: the comparison failed", "ref", p.Ref, "err", clean(err))
		x.find(p.Ref, "rendered-file-drift", 1)
	} else if d := l.differing(s, want, have); len(d) > 0 {
		slog.Warn("reconcile: rendered-file-drift; reported, not rewritten", "ref", p.Ref, "files", names10(d))
		x.find(p.Ref, "rendered-file-drift", len(d))
	}

	var failing []string
	for _, r := range l.ag.CheckHost(ctx, s) {
		if !r.OK {
			failing = append(failing, r.Name)
		}
	}
	if len(failing) > 0 {
		slog.Warn("reconcile: host-check-failed", "ref", p.Ref, "rows", strings.Join(failing, ","))
		x.find(p.Ref, "host-check-failed", len(failing))
	}
	if l.ag.CheckIOLimits(ctx, s) != nil {
		if err := l.ag.ApplyIOLimits(ctx, s); err != nil {
			slog.Error("reconcile: io-limits-failed: the cluster's IO limits cannot be written", "ref", p.Ref, "err", clean(err))
			x.find(p.Ref, "io-limits-failed", 1)
		}
	}

	if l.cfg.PoolerLabel != "" {
		l.tenant(ctx, x, s, tenants, terr)
		if ierr == nil && inv.ProxySlices != nil && inv.ProxySlices[s.SubnetIndex].Pooler != s.PoolerAllowance {
			x.find(p.Ref, "proxy-table-drift", 1)
			if err := l.ag.AttachProxy(ctx, s); err != nil {
				slog.Warn("reconcile: proxy-table-drift: attaching", "ref", p.Ref, "err", clean(err))
			}
		}
	} else {
		x.hold(p.Ref, "orphan-tenant", "tenant-row-drift")
	}

	// Never from draining or asleep; the writer keeps a stopped entry stopped.
	differs := func(f routes.File) bool {
		cur, ok := f.Projects[p.Ref]
		return ok && (cur.State == "active" || cur.State == "stopped") && !sameRoute(cur, l.ag.RouteFor(s, cur.State))
	}
	if rerr == nil {
		if differs(rf) {
			// The file was read at the pass's start: read again under the lock, so
			// that a writer that ran since is no drift.
			f, err := l.readRoutes()
			rewrite = err == nil && differs(f)
			if err != nil {
				x.hold(p.Ref, "route-drift")
			}
		}
	} else {
		x.hold(p.Ref, "route-drift")
	}

	l.signal(ctx, x, s)
	return true
}

// tenant compares the registry row of s with DesiredPoolerTenant and
// registers it only when they differ (a registration of an existing tenant
// cuts its pooled sessions). A stopped project that has a row loses it. A
// specification without the manager password has no desired tenant: no
// row is nothing to do; a row is orphan-tenant, and is left.
func (l *Loop) tenant(ctx context.Context, x *pass, s agent.Spec, tenants []agent.PoolerTenantRow, terr error) {
	if terr != nil {
		x.hold(s.Ref, "orphan-tenant", "tenant-row-drift")
		return
	}
	register, orphan := l.tenantState(s, tenants)
	if register {
		// The registry was read at the pass's start: read it again under the
		// project's lock, so that an operation that ended since is no drift.
		fresh, err := l.ag.PoolerTenants(ctx)
		if err != nil {
			x.hold(s.Ref, "orphan-tenant", "tenant-row-drift")
			return
		}
		register, orphan = l.tenantState(s, fresh)
	}
	if orphan {
		x.find(s.Ref, "orphan-tenant", 1)
	}
	if !register {
		return
	}
	slog.Warn("reconcile: tenant-row-drift; registered again", "ref", s.Ref)
	x.find(s.Ref, "tenant-row-drift", 1)
	if err := l.ag.RegisterPoolerTenant(ctx, s); err != nil {
		slog.Warn("reconcile: tenant-row-drift: registering", "ref", s.Ref, "err", clean(err))
	}
}

// tenantState judges s's row in rows: register when a stopped project has
// one, or when a project with the manager password has none or another;
// orphan when a project without that password has one.
func (l *Loop) tenantState(s agent.Spec, rows []agent.PoolerTenantRow) (register, orphan bool) {
	i := slices.IndexFunc(rows, func(r agent.PoolerTenantRow) bool { return r.Ref == s.Ref })
	switch {
	case s.Stopped:
		return i >= 0, false
	case s.Secrets.PoolerPassword == "":
		return false, i >= 0
	}
	return i < 0 || !rows[i].Equal(l.ag.DesiredPoolerTenant(s)), false
}

// sameRoute compares two entries but their keys, which the service keys'
// converger keeps.
func sameRoute(a, b routes.Project) bool {
	norm := func(r routes.Project) []byte {
		r.Keys = nil
		if len(r.UserRoles) == 0 {
			r.UserRoles = nil
		}
		if len(r.Aud) == 0 {
			r.Aud = nil
		}
		if r.Functions != nil && len(r.Functions.Fns) == 0 {
			f := *r.Functions
			f.Fns = nil
			r.Functions = &f
		}
		b, _ := json.Marshal(r)
		return b
	}
	return bytes.Equal(norm(a), norm(b))
}

// connCheckLine is the override file's line for the backend's check of a
// client that has gone. A cluster started before it was rendered keeps the
// file it was started with until its next start; that earlier rendering is
// not drift.
const connCheckLine = "client_connection_check_interval = 10s\n"

// differing lists the keys whose digests differ, both ways. The override
// file is no difference where the file on disk is its rendering without
// connCheckLine.
func (l *Loop) differing(s agent.Spec, want, have map[string]string) []string {
	var d []string
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if have[k] != want[k] && !(k == "conf.d/"+pgconf.OverrideFile && have[k] == earlierOverride(s)) {
			d = append(d, k)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(have)) {
		if _, ok := want[k]; !ok {
			d = append(d, k)
		}
	}
	return d
}

// earlierOverride is the digest of s's override file as rendered before
// connCheckLine; "" when it cannot be rendered.
func earlierOverride(s agent.Spec) string {
	render := pgconf.Overrides
	if s.Layout == 2 {
		render = pgconf.OverridesPinned
	}
	b, err := render(s.GUC, s.MemMB)
	if err != nil || !bytes.Contains(b, []byte(connCheckLine)) {
		return ""
	}
	sum := sha256.Sum256(bytes.Replace(b, []byte(connCheckLine), nil, 1))
	return hex.EncodeToString(sum[:])
}

// signal is the quota's read-only signal: at or above 90 % of the disk
// quota, by the host's accounting, it is set and recorded; below 80 % it is
// removed. The record is written only after the set (or removal) and the
// tenant's terminate both succeeded: a terminate that fails with the setting
// already made leaves the record as it was, and the next pass makes both
// again — one more terminate a minute at most, until one succeeds.
func (l *Loop) signal(ctx context.Context, x *pass, s agent.Spec) {
	if s.DiskQuotaMB <= 0 {
		return
	}
	since, err := l.st.ReadOnlySince(ctx, s.Ref)
	if err != nil {
		x.hold(s.Ref, "disk-soft")
		return
	}
	used, err := l.ag.DiskUsage(ctx, s)
	if err != nil {
		slog.Warn("reconcile: the quota signal: disk use not read", "ref", s.Ref, "err", clean(err))
		x.hold(s.Ref, "disk-soft")
		return
	}
	pct := used * 100 / (int64(s.DiskQuotaMB) << 20)
	switch {
	case pct >= SignalSetPct:
		x.find(s.Ref, "disk-soft", 1)
		if since == nil {
			if err := l.ag.SetReadOnly(ctx, s, true); err != nil {
				slog.Warn("reconcile: the quota signal: not set; tried again at the next pass", "ref", s.Ref, "err", clean(err))
				return
			}
			now := l.now()
			if err := l.st.SetReadOnlySince(ctx, s.Ref, &now); err != nil {
				slog.Warn("reconcile: the quota signal: set, not recorded", "ref", s.Ref, "err", clean(err))
			}
			slog.Warn("reconcile: the quota signal set: new sessions are read-only", "ref", s.Ref, "used_pct", pct)
		}
	case since == nil:
	case pct < SignalClearPct:
		if err := l.ag.SetReadOnly(ctx, s, false); err != nil {
			slog.Warn("reconcile: the quota signal: not removed; tried again at the next pass", "ref", s.Ref, "err", clean(err))
			x.hold(s.Ref, "disk-soft")
			return
		}
		if err := l.st.SetReadOnlySince(ctx, s.Ref, nil); err != nil {
			slog.Warn("reconcile: the quota signal: removed, not recorded", "ref", s.Ref, "err", clean(err))
		}
		slog.Info("reconcile: the quota signal removed", "ref", s.Ref, "used_pct", pct)
	default:
		x.hold(s.Ref, "disk-soft") // between the two: as it is
	}
}

// rekeys is the step of the queued re-keys (store.PendingRekeys: a re-key
// asked for while the project had an open operation, a settling re-key
// among them). Each pass submits every queued one through store.SubmitRekey
// — the submit the member change and the password reset use, which queues
// again while an operation is open — at most RekeySubmitsPerPass operations
// (one queued again costs none, so busy projects never starve others), not
// within RekeyPendingAfter of that login's last failed operation (a cluster
// that keeps failing it costs one operation a quarter-hour). A node without
// a pooler label submits none: it issues no password. It pages
// rekey-pending, naming project and login (the figures queued_<login>,
// failed_<login>, overdue_<login>), for a login queued RekeyPendingAfter or
// longer, a login whose newest re-key failed, and an open re-key whose
// second termination is RekeyPendingAfter past (store.OverdueRekeys); the
// row clears when none remains. It reads the store and inserts operation
// rows only: nothing here reaches a cluster, so a stopped or unreachable one
// costs nothing, and a refused submit is that project's alone.
func (l *Loop) rekeys(ctx context.Context, x *pass, mine []store.Project) {
	live := map[string]bool{}
	for _, p := range mine {
		live[p.Ref] = true
	}
	failed, ferr := l.st.FailedRekeys(ctx)
	pending, perr := l.st.PendingRekeys(ctx)
	overdue, oerr := l.st.OverdueRekeys(ctx, RekeyPendingAfter)
	if err := errors.Join(ferr, perr, oerr); err != nil {
		slog.Warn("reconcile: the re-keys; none judged this pass", "err", clean(err))
		for _, p := range mine {
			x.hold(p.Ref, "rekey-pending")
		}
		return
	}
	now := l.now()
	failedAt := map[[2]string]time.Time{}
	for _, f := range failed {
		if live[f.Ref] {
			failedAt[[2]string{f.Ref, f.Login}] = f.Since
			x.flag(f.Ref, "rekey-pending", "failed_"+f.Login)
		}
	}
	for _, o := range overdue {
		if live[o.Ref] {
			x.flag(o.Ref, "rekey-pending", "overdue_"+o.Login)
		}
	}
	submits := 0
	for _, r := range pending {
		if !live[r.Ref] {
			continue
		}
		if now.Sub(r.Since) >= RekeyPendingAfter {
			x.flag(r.Ref, "rekey-pending", "queued_"+r.Login)
		}
		if at, ok := failedAt[[2]string{r.Ref, r.Login}]; l.cfg.PoolerLabel == "" || submits >= RekeySubmitsPerPass ||
			ok && now.Sub(at) < RekeyPendingAfter {
			continue
		}
		id, queued, err := l.st.SubmitRekey(ctx, r.Ref, r.Login)
		if err != nil || !queued { // a login queued again behind an open operation costs no place
			submits++
		}
		switch {
		case err != nil:
			slog.Warn("reconcile: submitting a queued re-key", "ref", r.Ref, "login", r.Login, "err", clean(err))
		case !queued:
			slog.Info("reconcile: a queued re-key submitted", "ref", r.Ref, "login", r.Login, "operation", id)
		}
	}
}

// poolerMemory compares the pooler's memory events with the last reading:
// a rise of max or oom_kill is pooler-memory. The counts are the running
// container's: zero at every start, so a reading below the last is a new
// baseline; unreadable while it is not running (its end is pooler-ended,
// raised by the round that finds it exited).
func (l *Loop) poolerMemory(ctx context.Context, x *pass) {
	if l.cfg.PoolerLabel == "" {
		return
	}
	mx, oom, err := l.ag.PoolerMemoryEvents(ctx)
	if err != nil {
		x.hold("node", "pooler-memory")
		return
	}
	l.mu.Lock()
	rose := l.memSeen && mx >= l.max && oom >= l.oom && (mx > l.max || oom > l.oom)
	l.memSeen, l.max, l.oom = true, mx, oom
	l.mu.Unlock()
	if rose {
		slog.Error("reconcile: pooler-memory: the pooler reached its memory limit", "max", mx, "oom_kill", oom)
		x.find("node", "pooler-memory", 1)
	}
}

// settle raises what the pass found and clears an open row of its codes
// that it neither found nor kept.
func (l *Loop) settle(ctx context.Context, x *pass, open []store.Alert, rep Report) Report {
	for _, k := range slices.SortedFunc(maps.Keys(x.found), func(a, b key) int {
		return strings.Compare(a.subject+" "+a.code, b.subject+" "+b.code)
	}) {
		n := x.found[k]
		sev, _ := alert.Severity(k.code)
		figs := map[string]int64{"found": int64(n)}
		maps.Copy(figs, x.figs[k])
		if err := l.st.RaiseAlert(ctx, k.subject, k.code, sev, figs); err != nil {
			slog.Error("reconcile: raising "+k.code, "subject", k.subject, "err", clean(err))
		}
		rep.Findings = append(rep.Findings, Finding{k.subject, k.code, n})
	}
	for _, a := range open {
		k := key{a.Subject, a.Code}
		if !slices.Contains(Codes, a.Code) || x.found[k] > 0 || x.keep[k] {
			continue
		}
		if err := l.st.ClearAlert(ctx, a.Subject, a.Code); err != nil {
			slog.Error("reconcile: clearing "+a.Code, "subject", a.Subject, "err", clean(err))
		}
	}
	return rep
}

// readRoutes reads the route file as written: at most 1 MiB, not through a
// link. No file is an empty table.
func (l *Loop) readRoutes() (routes.File, error) {
	f, err := os.OpenFile(filepath.Join(l.p.GatewayDir(), "routes.json"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return routes.File{Projects: map[string]routes.Project{}}, nil
	}
	if err != nil {
		return routes.File{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return routes.File{}, err
	}
	if len(b) > 1<<20 {
		return routes.File{}, errors.New("route file over 1 MiB")
	}
	return routes.Parse(b)
}

// names10 is at most ten names, each cleaned and cut to 64 bytes: they are
// data of Docker, the filesystem or the pooler's registry.
func names10(n []string) string {
	var out []string
	for i, s := range n {
		if i == 10 {
			out = append(out, fmt.Sprintf("and %d more", len(n)-10))
			break
		}
		out = append(out, fmt.Sprintf("%q", pgsock.Sanitize(s, 64)))
	}
	return strings.Join(out, " ")
}

func clean(err error) string { return pgsock.Sanitize(err.Error(), 512) }

// platformEntries are the directories the platform itself keeps beside the
// projects' in the three parents the inventory lists, named by the functions
// that name them where they are made: the control plane's directory and
// repository, and the dashboard's data volume (on a node without a
// dashboard it is absent, and an entry of that name is the platform's all
// the same).
func (l *Loop) platformEntries() map[string]bool {
	return map[string]bool{
		l.p.CPProjectDir():                       true,
		l.p.RepoDir(nodecfg.ControlPlaneSubject): true,
		dashcfg.PathsFor(l.p).DataDir():          true,
	}
}
