package reconcile

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/store"
)

// TestQuotaSignal_TheEdgesAndNoQuota: 80 % is between the two figures (kept
// as it is), and a project without a disk quota is never read.
func TestQuotaSignal_TheEdgesAndNoQuota(t *testing.T) {
	w := newWorld(t, 1)
	w.ag.usage[rf(0)] = 90 << 20
	w.pass()
	w.ag.usage[rf(0)] = 80 << 20
	w.pass()
	if w.ag.count("SetReadOnly "+rf(0)+" false") != 0 || w.st.since[rf(0)] == nil {
		t.Fatalf("at 80 %%: %q", w.ag.calls)
	}
	s := w.pr.specs[rf(0)]
	s.DiskQuotaMB = 0
	w.pr.specs[rf(0)] = s
	w.pass() // a division by the quota would panic here
	if w.ag.count("SetReadOnly") != 1 {
		t.Errorf("no quota: %q", w.ag.calls)
	}
}

// TestPass_EveryOpenOperationStateSkips: a project with an operation in any
// open state is not judged.
func TestPass_EveryOpenOperationStateSkips(t *testing.T) {
	for _, state := range []string{"pending", "running", "waiting_job", "aborting"} {
		w := newWorld(t, 1)
		w.st.ops[rf(0)] = []store.Operation{{State: state}}
		if r := w.pass(); r.Skipped != 1 || w.ag.count("CheckHost") != 0 {
			t.Errorf("%s: skipped %d, calls %q", state, r.Skipped, w.ag.calls)
		}
	}
	// Control: a finished operation does not.
	w := newWorld(t, 1)
	w.st.ops[rf(0)] = []store.Operation{{State: "done"}, {State: "failed"}}
	if r := w.pass(); r.Skipped != 0 {
		t.Errorf("finished operations: skipped %d", r.Skipped)
	}
}

// TestPass_ALockLostWhileReadingIsUnreadable: the lock's connection died
// after the specification was read: an operation may own the project now,
// so nothing of it is judged or changed, and its open rows stay.
func TestPass_ALockLostWhileReadingIsUnreadable(t *testing.T) {
	w := newWorld(t, 2)
	w.st.RaiseAlert(context.Background(), rf(0), "host-check-failed", "warn", nil)
	w.st.heldErr = errors.New("conn closed")
	got := findings(w.pass())
	if !slices.Equal(got, []string{rf(0) + " project-unreadable", rf(1) + " project-unreadable"}) {
		t.Fatalf("findings %q", got)
	}
	if n := w.ag.count("CheckHost") + w.ag.count("RenderedDigests"); n != 0 || len(w.ag.mutating()) != 0 {
		t.Errorf("judged without the lock: %q", w.ag.calls)
	}
	if !slices.Contains(w.st.open(), rf(0)+" host-check-failed") {
		t.Error("an unreadable project's row was cleared")
	}
}

// TestPass_ContainmentLostDuringThePassChangesNothingMore: the flag read
// again under each project's lock.
func TestPass_ContainmentLostDuringThePassChangesNothingMore(t *testing.T) {
	w := newWorld(t, 1)
	w.ag.tenants = nil
	w.pr.onSpec = func() { w.ag.failed = true }
	if r := w.pass(); r.Skipped != 1 || len(w.ag.mutating()) != 0 {
		t.Fatalf("skipped %d, calls %q", r.Skipped, w.ag.calls)
	}
}

// TestPass_ARegistryRowChangedSinceTheReadIsNoDrift: an operation that ended
// between the pass's read of the registry and the project's lock left the
// desired row: no page, no registration (which would cut pooled sessions).
func TestPass_ARegistryRowChangedSinceTheReadIsNoDrift(t *testing.T) {
	w := newWorld(t, 1)
	desired := slices.Clone(w.ag.tenants)
	w.ag.tenants[0].PoolSize = 99 // what the pass reads first
	w.pr.onSpec = func() { w.ag.tenants = desired }
	if r := w.pass(); len(r.Findings) != 0 || w.ag.count("RegisterPoolerTenant") != 0 {
		t.Fatalf("findings %q, calls %q", findings(r), w.ag.calls)
	}
	// Control: still different when read again.
	w.ag.tenants = []agent.PoolerTenantRow{desired[0]}
	w.ag.tenants[0].PoolSize = 99
	w.pr.onSpec = nil
	if got := findings(w.pass()); !slices.Equal(got, []string{rf(0) + " tenant-row-drift"}) {
		t.Fatalf("control: %q", got)
	}
}

// TestPass_ARouteWrittenSinceTheReadIsNoDrift: the same for the route file.
func TestPass_ARouteWrittenSinceTheReadIsNoDrift(t *testing.T) {
	w := newWorld(t, 1)
	s := w.pr.specs[rf(0)]
	stale := w.ag.RouteFor(s, "active")
	stale.Rest = "http://10.212.4.200:3000"
	w.routes(t, map[string]routes.Project{rf(0): stale})
	w.pr.onSpec = func() { w.routes(t, map[string]routes.Project{rf(0): w.ag.RouteFor(s, "active")}) }
	if r := w.pass(); len(r.Findings) != 0 || len(w.pr.rewrites) != 0 {
		t.Fatalf("findings %q, rewrites %v", findings(r), w.pr.rewrites)
	}
}

// TestPass_KeysAloneAreNoRouteDrift: the service keys' converger keeps the
// keys; a rotation in progress is no difference of the pass.
func TestPass_KeysAloneAreNoRouteDrift(t *testing.T) {
	w := newWorld(t, 1)
	w.routes(t, map[string]routes.Project{rf(0): w.ag.RouteFor(w.pr.specs[rf(0)], "active")})
	b, err := os.ReadFile(filepath.Join(w.p.GatewayDir(), "routes.json"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := routes.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	e := f.Projects[rf(0)]
	e.Keys = []routes.Key{{KID: "new", Class: "service_role", Kty: "RSA"}}
	if !sameRoute(e, f.Projects[rf(0)]) {
		t.Error("entries differing in their keys alone differ")
	}
	e.Rest = "http://10.212.4.200:3000"
	if sameRoute(e, f.Projects[rf(0)]) {
		t.Error("control: an upstream that differs is the same")
	}
	if w.pass(); len(w.pr.rewrites) != 0 {
		t.Errorf("rewrites %v", w.pr.rewrites)
	}
}

// TestReadRoutes_RefusesWhatIsNotARegularFile: no link is followed, a FIFO
// does not block, more than 1 MiB is refused; an unreadable file keeps the
// route rows open.
func TestReadRoutes_RefusesWhatIsNotARegularFile(t *testing.T) {
	w := newWorld(t, 1)
	path := filepath.Join(w.p.GatewayDir(), "routes.json")
	w.routes(t, map[string]routes.Project{rf(0): w.ag.RouteFor(w.pr.specs[rf(0)], "active")})
	if _, err := w.l.readRoutes(); err != nil {
		t.Fatalf("a regular file: %v", err)
	}
	if err := os.Rename(path, path+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".real", path); err != nil {
		t.Fatal(err)
	}
	if _, err := w.l.readRoutes(); err == nil {
		t.Error("a link was followed")
	}
	w.st.RaiseAlert(context.Background(), rf(0), "route-drift", "warn", nil)
	w.pass()
	if !slices.Contains(w.st.open(), rf(0)+" route-drift") {
		t.Error("a route file that cannot be read cleared the project's row")
	}
	os.Remove(path)
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := w.l.readRoutes(); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO parsed")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a FIFO blocked the read")
	}
	os.Remove(path)
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", 1<<20+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := w.l.readRoutes(); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Errorf("over 1 MiB: %v", err)
	}
}

// TestPass_NoProxyTableIsNoProxyDrift: a node without a table file has no
// slice to compare.
func TestPass_NoProxyTableIsNoProxyDrift(t *testing.T) {
	w := newWorld(t, 1)
	s := w.pr.specs[rf(0)]
	s.PoolerAllowance = 5
	w.pr.specs[rf(0)] = s
	w.ag.inv.ProxySlices = nil
	if r := w.pass(); len(r.Findings) != 0 || w.ag.count("AttachProxy") != 0 {
		t.Fatalf("findings %q, calls %q", findings(r), w.ag.calls)
	}
}

// TestPass_AnotherNodesProjectIsNotJudgedHere: the store lists projects of
// other nodes; they are neither judged here nor explain anything here.
func TestPass_AnotherNodesProjectIsNotJudgedHere(t *testing.T) {
	w := newWorld(t, 2)
	w.st.projects[1].NodeID = "other"
	want := []string{"node orphan-container", "node orphan-directory", "node orphan-network", "node orphan-route",
		"node orphan-slice", "node orphan-tenant"}
	// The slice is an orphan only where the table holds a pooler entry.
	w.ag.inv.ProxySlices[1] = agent.ProxySlice{Pooler: 2}
	if got := findings(w.pass()); !slices.Equal(got, want) {
		t.Fatalf("findings %q, want %q", got, want)
	}
	for _, c := range w.ag.calls {
		if strings.Contains(c, rf(1)) {
			t.Errorf("another node's project was judged: %s", c)
		}
	}
	w.st.failed = []store.PendingRekey{{Ref: rf(1), Login: "postgres", Since: time.Now()}}
	if got := findings(w.pass()); slices.Contains(got, rf(1)+" rekey-pending") {
		t.Errorf("another node's re-key raised here: %q", got)
	}
}

// TestPass_ANodeWithoutAPoolerLabel: no tenant judged, no memory read, and
// the tenant rows kept as they are.
func TestPass_ANodeWithoutAPoolerLabel(t *testing.T) {
	w := newWorld(t, 1)
	w.l.cfg.PoolerLabel = ""
	w.ag.tenants = nil
	w.st.RaiseAlert(context.Background(), rf(0), "tenant-row-drift", "page", nil)
	w.pass()
	if n := w.ag.count("RegisterPoolerTenant") + w.ag.count("PoolerMemoryEvents") + w.ag.count("AttachProxy"); n != 0 {
		t.Errorf("calls %q", w.ag.calls)
	}
	if !slices.Contains(w.st.open(), rf(0)+" tenant-row-drift") {
		t.Error("the row was cleared")
	}
}

// TestPass_OnlyActiveProjectsAreJudged: creating, restarting, deleted ones
// explain their things and are not judged.
func TestPass_OnlyActiveProjectsAreJudged(t *testing.T) {
	w := newWorld(t, 3)
	w.st.projects[0].State = "creating"
	w.st.projects[1].State = "restarting"
	if r := w.pass(); len(r.Findings) != 0 || w.ag.count("CheckHost") != 1 {
		t.Fatalf("findings %q, calls %q", findings(r), w.ag.calls)
	}
}

// TestPass_ABoundReachedStillRaisesAndKeeps: projects the bound left
// unjudged keep their rows, and what the pass found is raised although its
// own context has ended.
func TestPass_ABoundReachedStillRaisesAndKeeps(t *testing.T) {
	w := newWorld(t, 6)
	w.l.bound, w.l.perProject = 300*time.Millisecond, 10*time.Second
	w.ag.block = make(chan struct{})
	w.ag.inv.Networks = append(w.ag.inv.Networks, "proj-"+rf(9))
	w.st.RaiseAlert(context.Background(), rf(5), "host-check-failed", "warn", nil)
	r := w.pass()
	if r.Skipped == 0 {
		t.Fatal("no project was left by the bound")
	}
	if !slices.Contains(w.st.open(), rf(5)+" host-check-failed") {
		t.Error("a project the bound left lost its row")
	}
	if !slices.Contains(w.st.open(), "node orphan-network") {
		t.Errorf("a finding of a pass at its bound was not raised: open %q", w.st.open())
	}
}

func TestNames10_BoundedAndCleaned(t *testing.T) {
	var n []string
	for range 12 {
		n = append(n, "\x1b[31m"+strings.Repeat("a", 100))
	}
	s := names10(n)
	if strings.Contains(s, "\x1b") || strings.Count(s, `"`) != 20 || !strings.HasSuffix(s, "and 2 more") {
		t.Fatalf("%q", s)
	}
	if len(s) > 10*(64+8)+16 {
		t.Errorf("%d bytes", len(s))
	}
}
