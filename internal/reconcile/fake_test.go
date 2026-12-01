package reconcile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/store"
)

// A ref of the fixtures: "r" and a digit, padded to twenty.
func rf(i int) string { return fmt.Sprintf("r%019d", i) }

type fakeStore struct {
	mu       sync.Mutex
	projects []store.Project
	ops      map[string][]store.Operation
	locked   map[string]bool
	tried    []string
	alerts   map[key]*store.Alert // open and cleared rows; open ones have Count > 0 and FromNotice false
	cleared  map[key]bool
	since    map[string]*time.Time
	pending  []store.PendingRekey
	failed   []store.PendingRekey
	submits  []string
	queued   []string // submits refused for an open operation: still queued
	overdue  []store.PendingRekey
	overErr  error
	listErr  error
	sinceErr error
	heldErr  error // the lock's connection died
}

func newStore(ps ...store.Project) *fakeStore {
	return &fakeStore{projects: ps, ops: map[string][]store.Operation{}, locked: map[string]bool{},
		alerts: map[key]*store.Alert{}, cleared: map[key]bool{}, since: map[string]*time.Time{}}
}

func (s *fakeStore) ListProjects(context.Context) ([]store.Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.projects), s.listErr
}
func (s *fakeStore) ListOperations(_ context.Context, ref string) ([]store.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ops[ref], nil
}
func (s *fakeStore) TryLockRefChecked(_ context.Context, ref string) (func(), func(context.Context) error, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tried = append(s.tried, ref)
	if s.locked[ref] {
		return nil, nil, false, nil
	}
	s.locked[ref] = true
	heldErr := s.heldErr
	return func() { s.mu.Lock(); delete(s.locked, ref); s.mu.Unlock() }, func(context.Context) error { return heldErr }, true, nil
}
func (s *fakeStore) RaiseAlert(ctx context.Context, subject, code, severity string, figs map[string]int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key{subject, code}
	a := s.alerts[k]
	if a == nil || s.cleared[k] {
		a = &store.Alert{Subject: subject, Code: code, Severity: severity}
		s.alerts[k] = a
	}
	delete(s.cleared, k)
	a.Count++
	a.Figures = figs
	return nil
}
func (s *fakeStore) ClearAlert(ctx context.Context, subject, code string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleared[key{subject, code}] = true
	return nil
}
func (s *fakeStore) OpenAlerts(_ context.Context, subject string) ([]store.Alert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Alert
	for k, a := range s.alerts {
		if !s.cleared[k] && (subject == "" || subject == k.subject) {
			out = append(out, *a)
		}
	}
	return out, nil
}
func (s *fakeStore) ReadOnlySince(_ context.Context, ref string) (*time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.since[ref], s.sinceErr
}
func (s *fakeStore) SetReadOnlySince(_ context.Context, ref string, at *time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.since[ref] = at
	return nil
}
func (s *fakeStore) PendingRekeys(context.Context) ([]store.PendingRekey, error) {
	return s.pending, nil
}
func (s *fakeStore) FailedRekeys(context.Context) ([]store.PendingRekey, error) { return s.failed, nil }
func (s *fakeStore) OverdueRekeys(context.Context, time.Duration) ([]store.PendingRekey, error) {
	return s.overdue, s.overErr
}

// SubmitRekey is the store's: queued again while the project has an open
// operation (a settling re-key is one), else an operation.
func (s *fakeStore) SubmitRekey(_ context.Context, ref, login string) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.ops[ref], func(o store.Operation) bool {
		return slices.Contains([]string{"pending", "running", "waiting_job", "aborting"}, o.State)
	}) {
		s.queued = append(s.queued, ref+"/"+login)
		return 0, true, nil
	}
	s.submits = append(s.submits, ref+"/"+login)
	return 1, false, nil
}

// open is the open rows as "subject code count".
func (s *fakeStore) open() []string {
	l, _ := s.OpenAlerts(context.Background(), "")
	var out []string
	for _, a := range l {
		out = append(out, fmt.Sprintf("%s %s", a.Subject, a.Code))
	}
	slices.Sort(out)
	return out
}

type fakeAgent struct {
	mu       sync.Mutex
	calls    []string
	inv      agent.Inventory
	invErr   error
	tenants  []agent.PoolerTenantRow
	tenErr   error
	want     map[string]map[string]string // ref → want digests
	have     map[string]map[string]string
	digErr   error
	host     map[string][]nodecfg.CheckResult
	ioErr    error
	applyErr error
	usage    map[string]int64
	roErr    error
	memMax   int64
	memOOM   int64
	memErr   error
	failed   bool
	block    chan struct{} // CheckHost waits on it when set
}

func newAgent() *fakeAgent {
	return &fakeAgent{want: map[string]map[string]string{}, have: map[string]map[string]string{},
		host: map[string][]nodecfg.CheckResult{}, usage: map[string]int64{}}
}

func (a *fakeAgent) call(c string) {
	a.mu.Lock()
	a.calls = append(a.calls, c)
	a.mu.Unlock()
}

// mutating lists the recorded calls that change anything.
func (a *fakeAgent) mutating() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, c := range a.calls {
		for _, m := range []string{"RegisterPoolerTenant", "AttachProxy", "ApplyIOLimits", "SetReadOnly"} {
			if strings.HasPrefix(c, m) {
				out = append(out, c)
			}
		}
	}
	return out
}

func (a *fakeAgent) count(prefix string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, c := range a.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (a *fakeAgent) Inventory(context.Context) (agent.Inventory, error) {
	a.call("Inventory")
	return a.inv, a.invErr
}
func (a *fakeAgent) RenderedDigests(_ context.Context, s agent.Spec) (map[string]string, map[string]string, error) {
	a.call("RenderedDigests " + s.Ref)
	if a.digErr != nil {
		return nil, nil, a.digErr
	}
	w, h := a.want[s.Ref], a.have[s.Ref]
	if w == nil {
		w = map[string]string{"pg_hba.conf": "x"}
		h = map[string]string{"pg_hba.conf": "x"}
	}
	return w, h, nil
}
func (a *fakeAgent) PoolerTenants(context.Context) ([]agent.PoolerTenantRow, error) {
	a.call("PoolerTenants")
	return a.tenants, a.tenErr
}
func (a *fakeAgent) DesiredPoolerTenant(s agent.Spec) agent.PoolerTenantRow {
	return agent.PoolerTenantRow{Ref: s.Ref, DBHost: "10.212.0.2", DBPort: 7000 + s.SubnetIndex, AuthQuery: "q",
		PoolSize: 10, MaxClients: 100, AllowList: []string{"0.0.0.0/0"}, EnforceSSL: true}
}
func (a *fakeAgent) RegisterPoolerTenant(_ context.Context, s agent.Spec) error {
	a.call("RegisterPoolerTenant " + s.Ref + fmt.Sprintf(" stopped=%v", s.Stopped))
	return nil
}
func (a *fakeAgent) AttachProxy(_ context.Context, s agent.Spec) error {
	a.call("AttachProxy " + s.Ref)
	return nil
}
func (a *fakeAgent) RouteFor(s agent.Spec, state string) routes.Project {
	if s.Stopped && state == "active" {
		state = "stopped"
	}
	return routes.Project{State: state, Rest: fmt.Sprintf("http://10.212.4.%d:3000", s.SubnetIndex+2), UserRoles: s.UserRoles}
}
func (a *fakeAgent) CheckHost(ctx context.Context, s agent.Spec) []nodecfg.CheckResult {
	a.call("CheckHost " + s.Ref)
	if a.block != nil {
		select {
		case <-a.block:
		case <-ctx.Done():
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.host[s.Ref]
}
func (a *fakeAgent) CheckIOLimits(context.Context, agent.Spec) error { return a.ioErr }
func (a *fakeAgent) ApplyIOLimits(_ context.Context, s agent.Spec) error {
	a.call("ApplyIOLimits " + s.Ref)
	return a.applyErr
}
func (a *fakeAgent) DiskUsage(_ context.Context, s agent.Spec) (int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.usage[s.Ref], nil
}
func (a *fakeAgent) SetReadOnly(_ context.Context, s agent.Spec, on bool) error {
	a.call(fmt.Sprintf("SetReadOnly %s %v", s.Ref, on))
	return a.roErr
}
func (a *fakeAgent) PoolerMemoryEvents(context.Context) (int64, int64, error) {
	a.call("PoolerMemoryEvents")
	return a.memMax, a.memOOM, a.memErr
}
func (a *fakeAgent) ContainmentFailed() bool { return a.failed }

type fakeProjects struct {
	mu        sync.Mutex
	specs     map[string]agent.Spec
	specErr   map[string]error
	unadopted map[string]bool
	rewrites  []string
	onSpec    func() // runs at each SpecFor: what changed after the pass's first reads
}

func (p *fakeProjects) SpecFor(_ context.Context, ref string) (agent.Spec, error) {
	if p.onSpec != nil {
		p.onSpec()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.specErr[ref]; err != nil {
		return agent.Spec{}, err
	}
	s, ok := p.specs[ref]
	if !ok {
		return agent.Spec{}, errors.New("no such project")
	}
	return s, nil
}
func (p *fakeProjects) Adopted(ref string) bool { return !p.unadopted[ref] }
func (p *fakeProjects) RewriteRoute(_ context.Context, ref string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rewrites = append(p.rewrites, ref)
	return true, nil
}

// world is a loop on fakes with n active projects placed on the node, each
// with a spec carrying a manager password, a slice and a disk quota.
type world struct {
	l  *Loop
	st *fakeStore
	ag *fakeAgent
	pr *fakeProjects
	p  nodecfg.Paths
}

func newWorld(t *testing.T, n int) *world {
	t.Helper()
	c := nodecfg.Defaults()
	c.NodeID, c.PoolerLabel = "local", "pool"
	p := nodecfg.Paths{Root: t.TempDir()}
	w := &world{st: newStore(), ag: newAgent(), pr: &fakeProjects{specs: map[string]agent.Spec{}, specErr: map[string]error{}, unadopted: map[string]bool{}}, p: p}
	for i := range n {
		w.add(i, "active")
	}
	w.l = New(w.st, w.ag, w.pr, c, p)
	return w
}

func (w *world) add(i int, state string) {
	idx := i
	ref := rf(i)
	w.st.projects = append(w.st.projects, store.Project{Ref: ref, NodeID: "local", State: state, SubnetIndex: &idx})
	s := agent.Spec{Ref: ref, SubnetIndex: i, DiskQuotaMB: 100, Secrets: bootstrap.Secrets{PoolerPassword: "m"}}
	w.pr.specs[ref] = s
	w.ag.tenants = append(w.ag.tenants, w.ag.DesiredPoolerTenant(s))
	if w.ag.inv.ProxySlices == nil {
		w.ag.inv.ProxySlices = map[int]agent.ProxySlice{}
	}
	w.ag.inv.ProxySlices[i] = agent.ProxySlice{}
	w.ag.inv.Containers = append(w.ag.inv.Containers, agent.InvContainer{Name: "pg-" + ref, Ref: ref, Role: "cluster", Running: true})
	w.ag.inv.Networks = append(w.ag.inv.Networks, "proj-"+ref)
	w.ag.inv.ProjectDirs = append(w.ag.inv.ProjectDirs, ref)
	w.ag.inv.RouteRefs = append(w.ag.inv.RouteRefs, ref)
}

// routes writes the route file with the given entries.
func (w *world) routes(t *testing.T, entries map[string]routes.Project) {
	t.Helper()
	for ref, e := range entries {
		e.Keys = []routes.Key{{KID: "a", Class: "anon", Kty: "RSA"}, {KID: "s", Class: "service_role", Kty: "RSA"}}
		entries[ref] = e
	}
	f := routes.File{Generation: 1, Domain: "example.test", Projects: entries}
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(w.p.GatewayDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.p.GatewayDir(), "routes.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (w *world) pass() Report { return w.l.Pass(context.Background()) }

func findings(r Report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Subject+" "+f.Code)
	}
	return out
}
