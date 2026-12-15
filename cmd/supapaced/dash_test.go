package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashpush"
	"github.com/Amphoze/supapace/internal/dashsock"
	"github.com/Amphoze/supapace/internal/dashtok"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/reconcile"
	"github.com/Amphoze/supapace/internal/store"
)

// ───────── fakes with the dashboard's capabilities ─────────

// dashFake is the fake agent with the dashboard's methods. Its gateway is
// "created" again whenever the files it reads changed since its last
// creation, as the real one is through its configuration label.
type dashFake struct {
	*fakeAgent
	mu        sync.Mutex
	filesErr  error
	removeErr error
	files     bool // the files the gateway reads are in place
	gwLabel   string
	gwMade    bool
	lives     [][]agent.Spec // what each EnsureProxy got from its function
	liveErrs  []error
	onProxy   func()                                  // before EnsureProxy calls its function
	drop      func(context.Context, agent.Spec) error // nil: no clean-up of its own (set by withDrop)
	dropped   []string
}

func (a *dashFake) EnsureDashboardFiles(context.Context) error {
	a.c.add("EnsureDashboardFiles")
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.filesErr == nil {
		a.files = true
	}
	return a.filesErr
}
func (a *dashFake) EnsureDashboard(ctx context.Context) error {
	a.c.add("EnsureDashboard:containers")
	return a.EnsureDashboardFiles(ctx)
}
func (a *dashFake) EnsureProxy(ctx context.Context, live func(context.Context) ([]agent.Spec, error)) error {
	a.c.add("EnsureProxy")
	if a.onProxy != nil {
		a.onProxy()
	}
	l, err := live(ctx)
	a.mu.Lock()
	a.lives, a.liveErrs = append(a.lives, l), append(a.liveErrs, err)
	a.mu.Unlock()
	return err
}
func (a *dashFake) RemoveProxy(context.Context) error {
	a.c.add("RemoveProxy")
	return a.removeErr
}
func (a *dashFake) RemoveDashboard(context.Context) error {
	a.c.add("RemoveDashboard")
	return nil
}
func (a *dashFake) EnsureGateway(ctx context.Context) error {
	a.fakeAgent.EnsureGateway(ctx)
	a.mu.Lock()
	label := fmt.Sprint(a.files)
	made := !a.gwMade || label != a.gwLabel
	a.gwMade, a.gwLabel = true, label
	a.mu.Unlock()
	if made {
		a.c.add("gateway created with files " + label)
	}
	return nil
}

// dashDropper is dashFake with the read-only clean-up of the real agent.
type dashDropper struct{ *dashFake }

func (a dashDropper) DropReadOnlyJobs(ctx context.Context, s agent.Spec) error {
	a.c.add("DropReadOnlyJobs:" + s.Ref)
	a.mu.Lock()
	a.dropped = append(a.dropped, s.Ref)
	f := a.drop
	a.mu.Unlock()
	if f != nil {
		return f(ctx, s)
	}
	return nil
}

func (a *dashFake) droppedRefs() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.dropped)
}

// cleanupRec is one record of the read-only clean-up in the fake store.
type cleanupRec struct {
	due, next time.Time
	fixed     bool
	failures  int
}

// dashStore is the fake store with the dashboard's statements: the
// clean-up's records on the store's own clock, the settings, the members.
type dashStore struct {
	*fakeStore
	cmu      sync.Mutex
	clock    time.Time
	recs     map[string]*cleanupRec
	delay    time.Duration
	hold     time.Duration
	listErr  error
	onRead   func() // after ReadOnlyCleanups has read the rows
	settings []string
}

func newDashStore(fs *fakeStore) *dashStore {
	return &dashStore{fakeStore: fs, clock: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC), recs: map[string]*cleanupRec{}, delay: 72 * time.Second}
}

func (s *dashStore) ListProjects(ctx context.Context) ([]store.Project, error) {
	s.cmu.Lock()
	err := s.listErr
	s.cmu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.fakeStore.ListProjects(ctx)
}
func (s *dashStore) SetSliceHold(d time.Duration) {
	s.c.add(fmt.Sprintf("SetSliceHold:%v", d))
	s.hold = d
}
func (s *dashStore) SetCleanupDelay(d time.Duration) {
	s.c.add(fmt.Sprintf("SetCleanupDelay:%v", d))
	s.cmu.Lock()
	s.delay = d
	s.cmu.Unlock()
}
func (s *dashStore) MemberRole(context.Context, string, string, string) (string, error) {
	return "", store.ErrNotFound
}

func (s *dashStore) now() time.Time {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	return s.clock
}
func (s *dashStore) advance(d time.Duration) {
	s.cmu.Lock()
	s.clock = s.clock.Add(d)
	s.cmu.Unlock()
}

// owe writes a record as a membership change does: due now + delay, next
// attempt now.
func (s *dashStore) owe(ref string) {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	s.recs[ref] = &cleanupRec{due: s.clock.Add(s.delay), next: s.clock}
}
func (s *dashStore) rec(ref string) (cleanupRec, bool) {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	r, ok := s.recs[ref]
	if !ok {
		return cleanupRec{}, false
	}
	return *r, true
}

func (s *dashStore) ReadOnlyCleanups(_ context.Context, limit int) ([]store.ReadOnlyCleanup, time.Time, error) {
	s.c.add("ReadOnlyCleanups")
	ps, _ := s.fakeStore.ListProjects(context.Background())
	active := map[string]bool{}
	for _, p := range ps {
		active[p.Ref] = p.State == "active"
	}
	s.cmu.Lock()
	var out []store.ReadOnlyCleanup
	for ref, r := range s.recs {
		if active[ref] && !r.next.After(s.clock) {
			out = append(out, store.ReadOnlyCleanup{Ref: ref, Due: r.due, DueFixed: r.fixed, NextTry: r.next, Failures: r.failures})
		}
	}
	now := s.clock
	f := s.onRead
	s.cmu.Unlock()
	slices.SortFunc(out, func(a, b store.ReadOnlyCleanup) int {
		if c := a.NextTry.Compare(b.NextTry); c != 0 {
			return c
		}
		return strings.Compare(a.Ref, b.Ref)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	if f != nil {
		f()
	}
	return out, now, nil
}
func (s *dashStore) FixReadOnlyCleanupDue(_ context.Context, ref string, gen int64, seen time.Time) error {
	s.c.add(fmt.Sprintf("FixReadOnlyCleanupDue:%s:%d:%s", ref, gen, seen.Format(time.RFC3339Nano)))
	s.cmu.Lock()
	defer s.cmu.Unlock()
	if r, ok := s.recs[ref]; ok && !r.fixed && r.due.Equal(seen) {
		r.fixed = true
		if g := time.UnixMilli(gen).Add(s.delay); g.After(r.due) {
			r.due = g
		}
	}
	return nil
}
func (s *dashStore) FailReadOnlyCleanup(_ context.Context, ref string, retry time.Duration) error {
	s.c.add("FailReadOnlyCleanup:" + ref)
	s.cmu.Lock()
	defer s.cmu.Unlock()
	if r, ok := s.recs[ref]; ok {
		r.next = s.clock.Add(min(time.Hour, retry<<min(r.failures, 32)))
		r.failures++
	}
	return nil
}
func (s *dashStore) DoneReadOnlyCleanup(_ context.Context, ref string, startedAt time.Time) error {
	s.c.add("DoneReadOnlyCleanup:" + ref)
	s.cmu.Lock()
	defer s.cmu.Unlock()
	r, ok := s.recs[ref]
	switch {
	case !ok:
	case r.fixed && !r.due.After(startedAt):
		delete(s.recs, ref)
	default:
		r.failures = 0
		if r.fixed {
			r.next = r.due
		}
	}
	return nil
}

// fakePusher stands for the dashboard file's writer: Push makes the file the
// store's rendering, with the store's clock as its generation.
type fakePusher struct {
	c       *calls
	mu      sync.Mutex
	clock   *dashStore
	gen     int64
	ready   bool
	pushErr []error // returned by the next pushes, in turn
	block   chan struct{}
	onIn    func() // inside InForce, before it answers
}

func (p *fakePusher) Push(ctx context.Context) (int64, error) {
	p.c.add("Push")
	if p.block != nil {
		<-p.block
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.pushErr) > 0 {
		err := p.pushErr[0]
		p.pushErr = p.pushErr[1:]
		if err != nil {
			return 0, err
		}
	}
	if !p.ready {
		p.gen, p.ready = p.clock.now().UnixMilli(), true
	}
	return p.gen, nil
}
func (p *fakePusher) InForce(context.Context) (int64, bool, error) {
	p.c.add("InForce")
	if p.onIn != nil {
		p.onIn()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gen, p.ready, nil
}
func (p *fakePusher) set(in bool) {
	p.mu.Lock()
	p.ready = in
	p.mu.Unlock()
}

// dashRunnerFake is the fake runner with the socket's view of the projects.
type dashRunnerFake struct{ *fakeRunner }

func (r dashRunnerFake) DashProjects() dashsock.Projects { return noProjects{} }
func (r dashRunnerFake) SpecFor(ctx context.Context, ref string) (agent.Spec, error) {
	r.c.add("SpecFor:" + ref)
	return r.fakeRunner.SpecFor(ctx, ref)
}

type noProjects struct{}

func (noProjects) Facts(context.Context, string) (dashsock.Facts, error) {
	return dashsock.Facts{}, dashsock.ErrNotHere
}
func (noProjects) Passwords(context.Context, string) (string, string, error) {
	return "", "", errors.New("none")
}
func (noProjects) Keys(context.Context, string) (string, string, []jwtx.Key, error) {
	return "", "", nil, errors.New("none")
}
func (noProjects) ServiceToken(context.Context, string, string, string, string, time.Time, time.Time) (string, error) {
	return "", errors.New("none")
}
func (noProjects) Functions(context.Context, string) ([]dashsock.Function, []string, error) {
	return nil, nil, errors.New("none")
}
func (noProjects) MCPToken(context.Context, string, string) (dashsock.MCPToken, error) {
	return dashsock.MCPToken{}, errors.New("none")
}

// dashWorld is a world whose agent, store, runner and backend have the
// dashboard's capabilities, on a node with a studio domain.
type dashWorld struct {
	*world
	dag  *dashFake
	dst  *dashStore
	drn  dashRunnerFake
	push *fakePusher
}

func newDashWorld(t *testing.T) *dashWorld {
	t.Helper()
	w := newWorld(t)
	x := &dashWorld{world: w, dag: &dashFake{fakeAgent: w.ag}, dst: newDashStore(w.st), drn: dashRunnerFake{w.rn}}
	x.push = &fakePusher{c: w.c, clock: x.dst}
	w.d.ag = x.dag
	w.d.cfg = nodecfg.Default("sp.test")
	w.d.cfg.StudioDomain = "dash.test"
	w.d.listenDash = func(dashcfg.Paths) (net.Listener, error) { return nil, errors.New("no socket in this test") }
	w.d.connect = func(context.Context) (*backend, error) {
		w.c.add("connect")
		return x.backend(), nil
	}
	x.rewire()
	return x
}

// rewire gives the daemon the dashboard's store, runner and backend again.
func (x *dashWorld) rewire() {
	d := x.d
	d.st, d.rn = x.dst, x.drn
	d.be = x.backend()
}

func (x *dashWorld) backend() *backend {
	b := x.world.backend()
	b.st, b.rn, b.dash = x.dst, x.drn, x.push
	return b
}

// withDrop gives the agent the read-only clean-up.
func (x *dashWorld) withDrop(f func(context.Context, agent.Spec) error) {
	x.dag.drop = f
	x.d.ag = dashDropper{x.dag}
}

func (x *dashWorld) active(i int) string {
	ref := refN(i)
	x.st.add(ref, "active")
	return ref
}

// before fails the test unless every call named comes before the next.
func before(t *testing.T, c *calls, names ...string) {
	t.Helper()
	last := -1
	for _, n := range names {
		i := c.index(n)
		if i <= last {
			t.Fatalf("%q at %d, not after %d: %q", n, i, last, c.all())
		}
		last = i
	}
}

// ───────── a start ─────────

// TestServe_DashboardFilesBeforeTheFirstGateway: on a fresh dashboard node
// the files the gateway reads are made and the file pushed before the
// daemon's first gateway, which is created once, with them. On a start that
// is not contained nothing of the dashboard is made: the round's containment
// check stops it, and the push alone runs.
func TestServe_DashboardFilesBeforeTheFirstGateway(t *testing.T) {
	x := newDashWorld(t)
	x.active(1)
	x.start()
	eventually(t, 5*time.Second, "adopted", func() bool { return x.ag.route(refN(1)) == "active" })
	before(t, x.c, "EnsureDashboardFiles", "NodeCheck", "connect", "Push", "EnsureGateway", "EnsureDashboard:containers", "EnsureProxy")
	if n := x.c.count("gateway created"); n != 1 || x.c.index("gateway created with files true") < 0 {
		t.Fatalf("the gateway created %d times: %q", n, x.c.all())
	}

	x = newDashWorld(t)
	x.ag.nodeCheck = func() []nodecfg.CheckResult { return []nodecfg.CheckResult{{Name: "kek", Detail: "absent"}} }
	x.start()
	eventually(t, 5*time.Second, "a round", func() bool { return x.c.count("Push") >= 2 })
	for _, n := range []string{"EnsureDashboard:containers", "EnsureProxy"} {
		if x.c.index(n) >= 0 {
			t.Fatalf("an uncontained start called %s: %q", n, x.c.all())
		}
	}
}

// TestServe_NoStudioDomain_NothingStarts: on a node without a studio domain
// the real writer writes no file, no socket is listened on, and the store is
// given no slice hold and no clean-up delay; the agent's own methods decide
// that its ensures do nothing.
func TestServe_NoStudioDomain_NothingStarts(t *testing.T) {
	logs := captureLogs(t)
	x := newDashWorld(t)
	x.d.cfg.StudioDomain = ""
	src := &tableSource{}
	pusher := dashpush.New(src, x.d.cfg, x.d.p)
	listened := false
	x.d.listenDash = func(dashcfg.Paths) (net.Listener, error) { listened = true; return nil, errors.New("x") }
	x.d.connect = func(context.Context) (*backend, error) {
		b := x.backend()
		b.dash = pusher
		return b, nil
	}
	x.active(1)
	x.start()
	eventually(t, 5*time.Second, "adopted", func() bool { return x.ag.route(refN(1)) == "active" })
	if _, err := os.Lstat(dashcfg.PathsFor(x.d.p).DashboardFile()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a dashboard file was written: %v", err)
	}
	if listened || x.c.index("SetSliceHold") >= 0 || x.c.index("SetCleanupDelay") >= 0 {
		t.Errorf("listened %v; calls %q", listened, x.c.all())
	}
	// The agent decides that the node has no dashboard: the round reports no
	// container of it as started.
	for _, n := range []string{dashcfg.StudioName, dashcfg.PgcapName} {
		if strings.Contains(logs.String(), "repair: started\" container="+n) {
			t.Errorf("the round reports %s started on a node without a dashboard:\n%s", n, logs.String())
		}
	}
}

// tableSource is the store's snapshot for the real writer.
type tableSource struct {
	mu   sync.Mutex
	t    store.DashboardTable
	err  error
	read int
}

func (s *tableSource) DashboardTable(context.Context) (store.DashboardTable, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.read++
	return s.t, s.err
}

// TestServe_SliceHold_OnlyWithAStudioDomain: the store's slice hold is the
// limits' hold on a node with a studio domain, set before the worker runs;
// on a node without one it is never set.
func TestServe_SliceHold_OnlyWithAStudioDomain(t *testing.T) {
	x := newDashWorld(t)
	x.start()
	eventually(t, 5*time.Second, "the worker", func() bool { return x.rn.running.Load() })
	want := fmt.Sprintf("SetSliceHold:%v", time.Duration(dashcfg.Limits.SliceHoldSecs)*time.Second)
	before(t, x.c, want, "ResumeAll", "Run")
	if want != "SetSliceHold:192h0m0s" {
		t.Fatalf("the hold: %s", want)
	}
	x = newDashWorld(t)
	x.d.cfg.StudioDomain = ""
	x.start()
	eventually(t, 5*time.Second, "the worker", func() bool { return x.rn.running.Load() })
	if x.c.index("SetSliceHold") >= 0 {
		t.Fatalf("a node without a studio domain was given a hold: %q", x.c.all())
	}
}

// TestServe_CleanupDelay_IsRow2PlusTwoSeconds: the clean-up's delay is
// Studio's header bound plus two seconds, set before the worker runs, on a
// node with a studio domain only.
func TestServe_CleanupDelay_IsRow2PlusTwoSeconds(t *testing.T) {
	x := newDashWorld(t)
	x.start()
	eventually(t, 5*time.Second, "the worker", func() bool { return x.rn.running.Load() })
	before(t, x.c, "SetCleanupDelay:1m12s", "Run")
	if d := time.Duration(dashcfg.Limits.StudioHeaderMS)*time.Millisecond + 2*time.Second; d != 72*time.Second {
		t.Fatalf("row 2 plus two seconds: %v", d)
	}
	x = newDashWorld(t)
	x.d.cfg.StudioDomain = ""
	x.start()
	eventually(t, 5*time.Second, "the worker", func() bool { return x.rn.running.Load() })
	if x.c.index("SetCleanupDelay") >= 0 {
		t.Fatal("a node without a studio domain was given a delay")
	}
}

// TestServe_FakesWithoutTheCapabilities_RunAsBuilt: the existing fakes have
// none of the dashboard's capabilities: nothing of the dashboard is called,
// nothing is pushed, the round ensures the control plane and the gateway
// alone, and the admin API is given no clean-up.
func TestServe_FakesWithoutTheCapabilities_RunAsBuilt(t *testing.T) {
	w := newWorld(t)
	w.d.cfg.StudioDomain = "dash.test"
	w.st.add(refN(1), "active")
	w.start()
	eventually(t, 5*time.Second, "adopted", func() bool { return w.ag.route(refN(1)) == "active" })
	for _, n := range []string{"EnsureDashboard", "EnsureProxy", "RemoveProxy", "Push", "SetSliceHold", "SetCleanupDelay", "ReadOnlyCleanups"} {
		if w.c.index(n) >= 0 {
			t.Fatalf("%s called with the as-built fakes: %q", n, w.c.all())
		}
	}
	if _, ok := w.d.adminOps().(interface {
		DropReadOnlyJobs(context.Context, string) error
	}); ok {
		t.Fatal("the admin API was given the clean-up by an agent without it")
	}
	if s, _ := w.d.dashSocket(); s != nil {
		t.Fatal("a socket for fakes without the socket's capabilities")
	}
}

// ───────── a round ─────────

// TestEnsureRound_DashboardBeforeGateway: the round's platform ensures in
// order — the control-plane database, the dashboard, the gateway, the proxy
// with the live projects — and the proxy before any adoption.
func TestEnsureRound_DashboardBeforeGateway(t *testing.T) {
	x := newDashWorld(t)
	x.active(1)
	x.fill()
	x.rewire()
	x.d.ensureActive(context.Background())
	before(t, x.c, "EnsureControlPlaneDB", "EnsureDashboard:containers", "EnsureGateway", "EnsureProxy", "EnsureCluster:"+refN(1))
}

// TestEnsureRound_ProxyAfterGateway_LiveIsReadWhenTheAgentCallsIt: the list
// the proxy is given is read when the agent calls the function, not when the
// round starts: a project placed since the round began is in it.
func TestEnsureRound_ProxyAfterGateway_LiveIsReadWhenTheAgentCallsIt(t *testing.T) {
	x := newDashWorld(t)
	slice := func(ref string, i int) {
		x.st.mu.Lock()
		p := x.st.projects[ref]
		p.SubnetIndex = &i
		x.st.projects[ref] = p
		x.st.mu.Unlock()
	}
	slice(x.active(1), 1)
	x.dag.onProxy = func() { x.st.add(refN(2), "provisioning"); slice(refN(2), 2) }
	x.d.ensurePlatform(context.Background(), nil)
	before(t, x.c, "EnsureGateway", "EnsureProxy")
	if len(x.dag.lives) != 1 || len(x.dag.lives[0]) != 2 {
		t.Fatalf("the list: %v", x.dag.lives)
	}
}

// TestEnsureRound_LiveReturnsTheStoresError_NeverAShorterList: a store that
// cannot list gives the proxy its error and no list.
func TestEnsureRound_LiveReturnsTheStoresError_NeverAShorterList(t *testing.T) {
	x := newDashWorld(t)
	x.active(1)
	boom := errors.New("store: connection reset")
	x.dst.listErr = boom
	x.d.ensurePlatform(context.Background(), nil)
	if len(x.dag.liveErrs) != 1 || !errors.Is(x.dag.liveErrs[0], boom) || x.dag.lives[0] != nil {
		t.Fatalf("the list %v, error %v", x.dag.lives, x.dag.liveErrs)
	}
}

// TestEnsureRound_LiveIsEveryProjectWithASlice: provisioning once placed,
// active, restarting, restoring are in the list with their ref and slice; a
// project without a slice, and one deleting or later, is not; no secret is
// read.
func TestEnsureRound_LiveIsEveryProjectWithASlice(t *testing.T) {
	x := newDashWorld(t)
	states := []string{"provisioning", "provisioning", "active", "restarting", "restoring", "deleting", "deleted", "purged", "aborted"}
	for i, st := range states {
		x.st.add(refN(i), st)
		if i == 1 {
			continue // not placed yet
		}
		x.st.mu.Lock()
		p := x.st.projects[refN(i)]
		n := 10 + i
		p.SubnetIndex = &n
		x.st.projects[refN(i)] = p
		x.st.mu.Unlock()
	}
	got, err := x.d.live(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, func(a, b agent.Spec) int { return strings.Compare(a.Ref, b.Ref) })
	var refs []string
	for _, s := range got {
		refs = append(refs, s.Ref)
		if s.SubnetIndex != 10+slices.Index([]string{refN(0), refN(1), refN(2), refN(3), refN(4)}, s.Ref) || s.Secrets.PostgresPassword != "" {
			t.Errorf("spec %v", s)
		}
	}
	if want := []string{refN(0), refN(2), refN(3), refN(4)}; !slices.Equal(refs, want) {
		t.Fatalf("live %q, want %q", refs, want)
	}
	if x.c.index("SpecFor") >= 0 {
		t.Fatalf("a specification was read: %q", x.c.all())
	}
}

// TestEnsureRound_NotContained_NothingOfTheDashboardIsCalled: while the node
// is not contained the round ensures nothing of the dashboard and runs no
// clean-up; the push, which starts nothing, still runs.
func TestEnsureRound_NotContained_NothingOfTheDashboardIsCalled(t *testing.T) {
	x := newDashWorld(t)
	x.withDrop(nil)
	x.dst.owe(x.active(1))
	x.ag.failed.Store(true)
	x.d.ensureActive(context.Background())
	for _, n := range []string{"EnsureDashboard:containers", "EnsureProxy", "EnsureGateway", "ReadOnlyCleanups", "DropReadOnlyJobs"} {
		if x.c.index(n) >= 0 {
			t.Fatalf("%s while not contained: %q", n, x.c.all())
		}
	}
	if x.c.index("Push") < 0 {
		t.Fatalf("no push: %q", x.c.all())
	}
}

// TestEnsureRound_PushesAgain: a push that failed in a request is made by
// the next round; a round pushes although the node is not contained; a
// round in which nothing changed writes nothing (the real writer).
func TestEnsureRound_PushesAgain(t *testing.T) {
	x := newDashWorld(t)
	x.push.pushErr = []error{errors.New("disk full")}
	if _, err := (ops{x.d}).PushDashboard(context.Background()); err == nil {
		t.Fatal("the failed push was not reported")
	}
	x.ag.failed.Store(true)
	x.d.ensureActive(context.Background())
	if gen, in, _ := (ops{x.d}).DashboardInForce(context.Background()); !in || gen == 0 {
		t.Fatalf("not in force after the round: %d %v", gen, in)
	}

	src := &tableSource{t: store.DashboardTable{Projects: []store.TableProject{{Ref: refN(1), Name: "one"}}}}
	x.d.be.dash = dashpush.New(src, x.d.cfg, x.d.p)
	if err := os.MkdirAll(x.d.p.GatewayDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	x.d.ensureActive(context.Background())
	path := dashcfg.PathsFor(x.d.p).DashboardFile()
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fi1, _ := os.Stat(path)
	x.d.ensureActive(context.Background())
	again, _ := os.ReadFile(path)
	fi2, _ := os.Stat(path)
	if string(first) != string(again) || !os.SameFile(fi1, fi2) {
		t.Fatal("a round in which nothing changed wrote the file")
	}
	src.mu.Lock()
	src.t.Projects = append(src.t.Projects, store.TableProject{Ref: refN(2), Name: "two"})
	src.mu.Unlock()
	x.d.ensureActive(context.Background())
	if now, _ := os.ReadFile(path); string(now) == string(first) {
		t.Fatal("a change did not come into force at the next round")
	}
}

// TestRound_ConvergeIsFirst_BeforeTheContainmentCheck: the round's first act
// is the push — before the platform's ensures, and while the node is not
// contained too.
func TestRound_ConvergeIsFirst_BeforeTheContainmentCheck(t *testing.T) {
	x := newDashWorld(t)
	x.d.ensureActive(context.Background())
	if all := x.c.all(); len(all) == 0 || all[0] != "Push" {
		t.Fatalf("the round's first call: %q", all)
	}
	x = newDashWorld(t)
	x.ag.failed.Store(true)
	x.d.ensureActive(context.Background())
	if all := x.c.all(); len(all) == 0 || all[0] != "Push" {
		t.Fatalf("not contained: %q", all)
	}
}

// TestConverge_FirstRoundFlagOnlyOnce: each converger is told it runs in the
// round of the start in the first round only; a failing converger does not
// keep the next from running.
func TestConverge_FirstRoundFlagOnlyOnce(t *testing.T) {
	x := newDashWorld(t)
	var got []bool
	x.d.conv = &reconcile.Convergers{}
	x.d.conv.Add(reconcile.Converger{Name: "failing", Run: func(context.Context, bool) error { return errors.New("x") }})
	x.d.conv.Add(reconcile.Converger{Name: "recording", Run: func(_ context.Context, first bool) error { got = append(got, first); return nil }})
	for range 3 {
		x.d.ensureActive(context.Background())
	}
	if !slices.Equal(got, []bool{true, false, false}) {
		t.Fatalf("first flags %v", got)
	}
	fresh := newDaemon(x.d.p, x.ag)
	if f, l := fresh.conv.Names(false), fresh.conv.Names(true); !slices.Equal(f, []string{"the dashboard push", "the service keys"}) ||
		!slices.Equal(l, []string{"the read-only clean-up"}) {
		t.Fatalf("the constructor registers %q first and %q last", f, l)
	}
}

// ───────── the admin API's capabilities ─────────

func TestOps_StudioDomain(t *testing.T) {
	x := newDashWorld(t)
	if got := (ops{x.d}).StudioDomain(); got != "dash.test" {
		t.Fatalf("%q", got)
	}
	x.d.cfg.StudioDomain = ""
	if got := (ops{x.d}).StudioDomain(); got != "" {
		t.Fatalf("%q", got)
	}
}

// TestOps_PushDashboard_InForce: the push returns the file's generation and
// the comparison its verdict; without a writer both say no file is in force.
func TestOps_PushDashboard_InForce(t *testing.T) {
	x := newDashWorld(t)
	o, ctx := ops{x.d}, context.Background()
	if gen, in, err := o.DashboardInForce(ctx); err != nil || in {
		t.Fatalf("before the push: %d %v %v", gen, in, err)
	}
	gen, err := o.PushDashboard(ctx)
	if err != nil || gen != x.dst.now().UnixMilli() {
		t.Fatalf("push: %d %v", gen, err)
	}
	if g, in, err := o.DashboardInForce(ctx); err != nil || !in || g != gen {
		t.Fatalf("after: %d %v %v", g, in, err)
	}
	x.d.be.dash = nil
	if g, err := o.PushDashboard(ctx); g != 0 || err != nil {
		t.Fatalf("no writer: %d %v", g, err)
	}
}

// TestOps_PushDashboard_BoundedAt10s: a push that does not return is
// abandoned at its bound — 10 s, row a1 — with an error, which the request
// answers as not in force.
func TestOps_PushDashboard_BoundedAt10s(t *testing.T) {
	if d := newDaemon(nodecfg.Paths{}, newFakeAgent(&calls{})); d.pushMax != 10*time.Second {
		t.Fatalf("the bound: %v", d.pushMax)
	}
	x := newDashWorld(t)
	x.push.block = make(chan struct{})
	t.Cleanup(func() { close(x.push.block) })
	x.d.pushMax = 100 * time.Millisecond
	type answer struct {
		gen int64
		err error
	}
	done := make(chan answer, 1)
	go func() {
		gen, err := (ops{x.d}).PushDashboard(context.Background())
		done <- answer{gen, err}
	}()
	select {
	case a := <-done:
		if a.err == nil || a.gen != 0 || !strings.Contains(a.err.Error(), "did not return within 100ms") {
			t.Fatalf("%d %v", a.gen, a.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a push that does not return was not abandoned")
	}
}

// TestOps_PushAfterDelete: an accepted delete is followed by a push; a
// refused delete and another kind are not.
func TestOps_PushAfterDelete(t *testing.T) {
	x := newDashWorld(t)
	x.active(1)
	x.fill()
	x.rewire()
	o := ops{x.d}
	if _, err := o.Submit(context.Background(), "delete", refN(1), nil); err == nil {
		t.Fatal("a delete of a project not yet adopted was accepted")
	}
	if x.c.index("Push") >= 0 {
		t.Fatalf("a refused delete pushed: %q", x.c.all())
	}
	x.d.adopted(refN(1), x.d.generation())
	if _, err := o.Submit(context.Background(), "restart", refN(1), json.RawMessage(`{}`)); err != nil || x.c.index("Push") >= 0 {
		t.Fatalf("a restart pushed (%v): %q", err, x.c.all())
	}
	if _, err := o.Submit(context.Background(), "delete", refN(1), nil); err != nil {
		t.Fatal(err)
	}
	before(t, x.c, "Submit:delete:"+refN(1), "Push")
}

// TestOps_DropReadOnlyJobs: the capability calls the agent's method with the
// project's specification as the worker builds it; an agent without the
// method leaves the capability absent.
func TestOps_DropReadOnlyJobs(t *testing.T) {
	x := newDashWorld(t)
	ref := x.active(1)
	if _, ok := x.d.adminOps().(interface {
		DropReadOnlyJobs(context.Context, string) error
	}); ok {
		t.Fatal("present without the agent's method")
	}
	var spec agent.Spec
	x.withDrop(func(_ context.Context, s agent.Spec) error { spec = s; return nil })
	d, ok := x.d.adminOps().(interface {
		DropReadOnlyJobs(context.Context, string) error
	})
	if !ok {
		t.Fatal("absent with the agent's method")
	}
	if err := d.DropReadOnlyJobs(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	want, _ := x.rn.SpecFor(context.Background(), ref)
	if spec.Ref != ref || spec.UID != want.UID || spec.Generation != want.Generation || x.c.index("SpecFor:"+ref) < 0 {
		t.Fatalf("spec %v, want %v", spec, want)
	}
	x.dag.drop = func(context.Context, agent.Spec) error { return errors.New("lock not granted") }
	if err := d.DropReadOnlyJobs(context.Background(), ref); err == nil {
		t.Fatal("a failed run was not reported")
	}
}

// ───────── the read-only clean-up ─────────

// cleanupRound runs the clean-up converger once and returns its error.
func (x *dashWorld) cleanupRound() error { return x.d.cleanupConverger(context.Background(), false) }

// TestConverge_ReadOnlyCleanup_RetriesUntilDoneAfterDue: a round runs the
// clean-up of the active projects whose attempt has come; a failed run
// leaves the record and moves its next attempt out; a run that succeeded
// before due leaves it with its next attempt at due and nothing is run in
// between; the first success at or after the fixed due removes it; a
// project that is not active is not touched and keeps its record.
func TestConverge_ReadOnlyCleanup_RetriesUntilDoneAfterDue(t *testing.T) {
	x := newDashWorld(t)
	x.d.retryEvery = time.Minute
	fail := true
	x.withDrop(func(context.Context, agent.Spec) error {
		if fail {
			return errors.New("the cluster did not answer")
		}
		return nil
	})
	ref := x.active(1)
	x.st.add(refN(2), "restarting")
	x.dst.owe(ref)
	x.dst.owe(refN(2))
	x.push.set(true)
	x.push.gen = x.dst.now().UnixMilli()
	if err := x.cleanupRound(); err == nil {
		t.Fatal("a failed run was not returned")
	}
	r, ok := x.dst.rec(ref)
	if !ok || r.failures != 1 || !r.next.Equal(x.dst.now().Add(time.Minute)) || !r.fixed {
		t.Fatalf("after a failure: %+v %v", r, ok)
	}
	x.dst.advance(30 * time.Second)
	x.cleanupRound()
	if n := len(x.dag.droppedRefs()); n != 1 {
		t.Fatalf("run before its next attempt: %d runs", n)
	}
	x.dst.advance(30 * time.Second)
	fail = false
	if err := x.cleanupRound(); err != nil {
		t.Fatal(err)
	}
	// Due is 72 s after the generation: the success at 60 s was early.
	r, ok = x.dst.rec(ref)
	if !ok || r.failures != 0 || !r.next.Equal(r.due) {
		t.Fatalf("after an early success: %+v %v", r, ok)
	}
	x.dst.advance(5 * time.Second)
	x.cleanupRound()
	if n := len(x.dag.droppedRefs()); n != 2 {
		t.Fatalf("run before due: %d runs", n)
	}
	x.dst.advance(10 * time.Second)
	if err := x.cleanupRound(); err != nil {
		t.Fatal(err)
	}
	if _, ok := x.dst.rec(ref); ok || len(x.dag.droppedRefs()) != 3 {
		t.Fatalf("not removed after due (%d runs)", len(x.dag.droppedRefs()))
	}
	if _, ok := x.dst.rec(refN(2)); !ok || slices.Contains(x.dag.droppedRefs(), refN(2)) {
		t.Fatal("a project that is not active was touched")
	}
}

// TestConverge_ReadOnlyCleanup_NotStarvedByLaterPushes: the first run in
// force fixes due from that file's generation; the file then written every
// second for ten minutes does not move it: the record is removed within one
// round of due, and the clean-up did not run in every round after it.
func TestConverge_ReadOnlyCleanup_NotStarvedByLaterPushes(t *testing.T) {
	x := newDashWorld(t)
	x.withDrop(nil)
	ref := x.active(1)
	x.dst.owe(ref)
	var due time.Time
	removed := time.Time{}
	rounds := 0
	for s := 0; s <= 600; s++ {
		x.push.set(true)
		x.push.gen = x.dst.now().UnixMilli() // a new file every second
		if s%60 == 0 {
			rounds++
			x.cleanupRound()
			if r, ok := x.dst.rec(ref); ok && due.IsZero() {
				due = r.due
			} else if !ok && removed.IsZero() {
				removed = x.dst.now()
			}
		}
		x.dst.advance(time.Second)
	}
	if removed.IsZero() || removed.Before(due) || removed.Sub(due) > time.Minute {
		t.Fatalf("due %v, removed %v", due, removed)
	}
	if n := len(x.dag.droppedRefs()); n >= rounds || n != 2 {
		t.Fatalf("%d runs in %d rounds", n, rounds)
	}
}

// TestConverge_ReadOnlyCleanup_FailingProjectsDoNotStarveOthers: four
// records whose runs always fail and a fifth that succeeds. With runs that
// fail at once the fifth is removed within two rounds; with runs that fail at
// their full bound each takes one round to itself and the fifth is removed
// within five; in both the four are tried a minute, two, four … apart, never
// oftener.
func TestConverge_ReadOnlyCleanup_FailingProjectsDoNotStarveOthers(t *testing.T) {
	for _, slow := range []bool{false, true} {
		x := newDashWorld(t)
		x.d.retryEvery = time.Minute
		x.d.cleanBudget, x.d.cleanRun = 200*time.Millisecond, 150*time.Millisecond
		var mu sync.Mutex
		tried := map[string][]time.Time{}
		x.withDrop(func(_ context.Context, s agent.Spec) error {
			if s.Ref == refN(5) {
				return nil
			}
			mu.Lock()
			tried[s.Ref] = append(tried[s.Ref], x.dst.now())
			mu.Unlock()
			if slow {
				time.Sleep(x.d.cleanRun)
			}
			return errors.New("lock not granted")
		})
		for i := 1; i <= 5; i++ {
			x.dst.owe(x.active(i))
			x.dst.advance(time.Second) // the fifth is owed last
		}
		x.dst.advance(2 * time.Minute) // every due has passed
		x.push.set(true)
		x.push.gen = 1 // long ago: the fixed dues stay in the past
		gone := 0
		for round := 1; round <= 120; round++ {
			x.cleanupRound()
			if _, ok := x.dst.rec(refN(5)); !ok && gone == 0 {
				gone = round
			}
			x.dst.advance(10 * time.Second)
		}
		if limit := map[bool]int{false: 2, true: 5}[slow]; gone == 0 || gone > limit {
			t.Fatalf("slow %v: the fifth removed in round %d, want within %d", slow, gone, limit)
		}
		for ref, ts := range tried {
			for k := 1; k < len(ts); k++ {
				if want := min(time.Hour, time.Minute<<(k-1)); ts[k].Sub(ts[k-1]) < want {
					t.Errorf("slow %v: %s tried %v after the attempt before (attempt %d), want at least %v", slow, ref, ts[k].Sub(ts[k-1]), k+1, want)
				}
			}
			if len(ts) < 4 {
				t.Errorf("slow %v: %s tried only %d times in 20 minutes", slow, ref, len(ts))
			}
		}
	}
}

// TestConverge_ReadOnlyCleanup_RoundBudget: at most four runs a round, and a
// run is started only while its full bound is left of the round's: runs of
// 15 s — one; instant — four; 3 s, the least a run that ended a worker lasts —
// two; 5.5 s, one that saw a relaunch — one. The rows not reached keep their
// turn. On the real clock (about 27 s): the budget has no clock hook.
func TestConverge_ReadOnlyCleanup_RoundBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("about 27 s on the real clock")
	}
	for _, c := range []struct {
		run  time.Duration
		want int
	}{{15 * time.Second, 1}, {0, 4}, {3 * time.Second, 2}, {5500 * time.Millisecond, 1}} {
		x := newDashWorld(t)
		x.withDrop(func(context.Context, agent.Spec) error { time.Sleep(c.run); return nil })
		for i := 1; i <= 5; i++ {
			x.dst.owe(x.active(i))
			x.dst.advance(time.Second)
		}
		x.dst.advance(2 * time.Minute)
		x.push.set(true)
		x.push.gen = 1 // long ago: every due is fixed in the past
		start := time.Now()
		x.cleanupRound()
		if n, el := len(x.dag.droppedRefs()), time.Since(start); n != c.want || el > cleanupBudget+time.Second {
			t.Fatalf("runs of %v: %d runs in %v, want %d within the budget", c.run, n, el, c.want)
		}
		ran := x.dag.droppedRefs()
		x.dag.drop = nil
		x.cleanupRound()
		if next := x.dag.droppedRefs(); len(next) <= len(ran) || next[len(ran)] != refN(len(ran)+1) {
			t.Fatalf("runs of %v: the next round ran %q after %q", c.run, next, ran)
		}
	}
}

// TestConverge_ReadOnlyCleanup_BudgetCountsTheReads: the round's budget runs
// from the converger's start, so what reading the records and comparing the
// dashboard file took is not given to a run again: after a comparison that
// left less than a run's bound, no run is started and the record keeps its
// turn.
func TestConverge_ReadOnlyCleanup_BudgetCountsTheReads(t *testing.T) {
	x := newDashWorld(t)
	x.withDrop(nil)
	x.d.cleanBudget, x.d.cleanRun = 4*time.Second, 3*time.Second
	x.dst.owe(x.active(1))
	x.dst.advance(2 * time.Minute)
	x.push.set(true)
	x.push.gen = 1
	x.push.onIn = func() { time.Sleep(1500 * time.Millisecond) }
	if err := x.cleanupRound(); err != nil || len(x.dag.droppedRefs()) != 0 {
		t.Fatalf("a run was started with less than its bound left: %q %v", x.dag.droppedRefs(), err)
	}
	x.push.onIn = nil
	if err := x.cleanupRound(); err != nil || len(x.dag.droppedRefs()) != 1 {
		t.Fatalf("the next round: %q %v", x.dag.droppedRefs(), err)
	}
}

// TestRound_ReadOnlyCleanup_LastAfterTheContainmentCheck_OnlyInForce: on a
// node that is not contained nothing is run; with the file not in force
// nothing is run, and after the round's own push it is, as the round's last
// act; a round that returns early — its refill failed, or its context ended
// while the slots were filled — runs nothing and leaves the record.
func TestRound_ReadOnlyCleanup_LastAfterTheContainmentCheck_OnlyInForce(t *testing.T) {
	x := newDashWorld(t)
	x.withDrop(nil)
	ref := x.active(1)
	x.fill()
	x.rewire()
	x.dst.advance(time.Hour)
	x.dst.owe(ref)
	x.ag.failed.Store(true)
	x.d.ensureActive(context.Background())
	if len(x.dag.droppedRefs()) != 0 {
		t.Fatal("run on a node that is not contained")
	}
	x.ag.failed.Store(false)
	x.push.pushErr = []error{errors.New("disk full")}
	x.push.set(false)
	x.d.ensureActive(context.Background())
	if len(x.dag.droppedRefs()) != 0 {
		t.Fatal("run with the file not in force")
	}
	x.d.ensureActive(context.Background()) // its push succeeds
	if got := x.dag.droppedRefs(); len(got) != 1 {
		t.Fatalf("not run after the round's push: %q", x.c.all())
	}
	all := x.c.all()
	if i := slices.Index(all, "DropReadOnlyJobs:"+ref); i < x.c.index("EnsureProxy") || slices.ContainsFunc(all[i+1:], func(s string) bool {
		return strings.HasPrefix(s, "Ensure") || strings.HasPrefix(s, "SetRoute")
	}) {
		t.Fatalf("the clean-up is not the round's last act: %q", all)
	}

	// A refill that fails: the round returns before the clean-up.
	x = newDashWorld(t)
	x.withDrop(nil)
	x.dst.owe(x.active(1))
	x.push.set(true)
	x.d.markRefill()
	x.dst.listErr = errors.New("store: down")
	x.d.ensureActive(context.Background())
	if x.c.index("ReadOnlyCleanups") >= 0 || len(x.dag.droppedRefs()) != 0 {
		t.Fatalf("a round whose refill failed ran the clean-up: %q", x.c.all())
	}

	// The context ends while the slots are filled: no slot ever frees (none
	// at all), so the round can only take the context's end.
	x = newDashWorld(t)
	x.withDrop(nil)
	x.d.slots = 0
	x.dst.owe(x.active(1))
	x.fill()
	x.rewire()
	x.push.set(true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	x.d.ensureActive(ctx)
	if x.c.index("ReadOnlyCleanups") >= 0 {
		t.Fatalf("a round whose context ended ran the clean-up: %q", x.c.all())
	}
	if _, ok := x.dst.rec(refN(1)); !ok {
		t.Fatal("the record is gone")
	}
}

// TestRound_ReadOnlyCleanup_RowsReadBeforeInForce: the owed records are read
// first, then whether the file is in force, then the due is fixed with the
// due that was read; a change committed between the two reads whose push
// failed is not cleaned in that round.
func TestRound_ReadOnlyCleanup_RowsReadBeforeInForce(t *testing.T) {
	x := newDashWorld(t)
	x.withDrop(nil)
	ref := x.active(1)
	x.dst.owe(ref)
	seen, _ := x.dst.rec(ref)
	x.push.set(true)
	x.push.gen = x.dst.now().UnixMilli()
	if err := x.cleanupRound(); err != nil {
		t.Fatal(err)
	}
	before(t, x.c, "ReadOnlyCleanups", "InForce", fmt.Sprintf("FixReadOnlyCleanupDue:%s:%d:%s", ref, x.push.gen, seen.due.Format(time.RFC3339Nano)), "DropReadOnlyJobs:"+ref)

	// Between the two reads a change is committed (a read_only membership
	// ends again) and its push fails: the file is not the store's rendering.
	x = newDashWorld(t)
	x.withDrop(nil)
	ref = x.active(1)
	x.dst.owe(ref)
	x.push.set(true)
	x.dst.onRead = func() {
		x.dst.advance(time.Second)
		x.dst.owe(ref)
		x.push.set(false)
	}
	x.cleanupRound()
	if x.c.index("FixReadOnlyCleanupDue") >= 0 || len(x.dag.droppedRefs()) != 0 {
		t.Fatalf("cleaned before the change was in force: %q", x.c.all())
	}
}

// ───────── the socket ─────────

// TestSocket_ServedWhileTheDaemonRuns: on a node with a studio domain the
// dashboard socket answers while the daemon serves (a peer that is not
// Studio's uid is refused by the server itself), and is closed when it
// stops.
func TestSocket_ServedWhileTheDaemonRuns(t *testing.T) {
	x := newDashWorld(t)
	dp := dashcfg.PathsFor(x.d.p)
	if err := os.MkdirAll(dp.KeyDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	_, pub, err := dashtok.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dp.KeyDir(), "assert.pub"), pub, 0o600); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(t.TempDir(), "dash.sock")
	x.d.listenDash = func(p dashcfg.Paths) (net.Listener, error) {
		// Noted once the socket is there: the test dials as soon as it sees this.
		l, err := net.Listen("unix", sock)
		x.c.add("listen")
		return l, err
	}
	stop := x.start()
	eventually(t, 5*time.Second, "listening", func() bool { return x.c.index("listen") >= 0 })
	ask := func() (int, string, error) {
		c := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
		resp, err := c.Post("http://dash/v1/resolve", "", nil)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), nil
	}
	if code, body, err := ask(); err != nil || code != http.StatusForbidden || !strings.Contains(body, `"peer"`) {
		t.Fatalf("while serving: %d %q %v", code, body, err)
	}
	if code := stop(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if _, _, err := ask(); err == nil {
		t.Fatal("the socket answers after the daemon stopped")
	}
}

// TestDashSocket_CarriesTheNodesPoolerLabel: the socket server is given the
// node's pooler label, so resolve can name the pooled host.
func TestDashSocket_CarriesTheNodesPoolerLabel(t *testing.T) {
	for _, label := range []string{"db", ""} {
		x := newDashWorld(t)
		x.d.cfg.PoolerLabel = label
		dp := dashcfg.PathsFor(x.d.p)
		if err := os.MkdirAll(dp.KeyDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		_, pub, err := dashtok.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dp.KeyDir(), "assert.pub"), pub, 0o600); err != nil {
			t.Fatal(err)
		}
		sock := filepath.Join(t.TempDir(), "dash.sock")
		x.d.listenDash = func(dashcfg.Paths) (net.Listener, error) { return net.Listen("unix", sock) }
		s, ln := x.d.dashSocket()
		if s == nil {
			t.Fatal("no socket server")
		}
		ln.Close()
		if s.PoolerLabel != label {
			t.Fatalf("PoolerLabel = %q, want %q", s.PoolerLabel, label)
		}
	}
}

// dbProjects is a view of the projects that sets a database password.
type dbProjects struct{ noProjects }

func (dbProjects) SetDBPassword(context.Context, string, string, string, string) (int64, error) {
	return 0, errors.New("none")
}

type dbRunnerFake struct{ dashRunnerFake }

func (dbRunnerFake) DashProjects() dashsock.Projects { return dbProjects{} }

// TestDashSocket_DBPasswordCapability: the socket server gets the worker's
// database password and the agent's containment flag, read at each call;
// a worker without it gives none, and the route answers 503.
func TestDashSocket_DBPasswordCapability(t *testing.T) {
	for _, withDB := range []bool{true, false} {
		x := newDashWorld(t)
		if withDB {
			x.d.rn = dbRunnerFake{x.drn}
		}
		dp := dashcfg.PathsFor(x.d.p)
		if err := os.MkdirAll(dp.KeyDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		_, pub, err := dashtok.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dp.KeyDir(), "assert.pub"), pub, 0o600); err != nil {
			t.Fatal(err)
		}
		sock := filepath.Join(t.TempDir(), "dash.sock")
		x.d.listenDash = func(dashcfg.Paths) (net.Listener, error) { return net.Listen("unix", sock) }
		s, ln := x.d.dashSocket()
		if s == nil {
			t.Fatal("no socket server")
		}
		ln.Close()
		if !withDB {
			if s.DBPassword != nil || s.Contained != nil {
				t.Fatal("a capability without the worker's")
			}
			continue
		}
		if s.DBPassword == nil || s.Contained == nil || !s.Contained() {
			t.Fatal("no capability, or not contained")
		}
		x.dag.SetContainmentFailed(true)
		if s.Contained() {
			t.Fatal("the containment flag is not read at the call")
		}
	}
}
