package reconcile

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/alert"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgconf"
	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/store"
)

func TestAgentInterface_IsSatisfiedByTheAgent(t *testing.T) {
	var _ Agent = (*agent.Agent)(nil)
	var _ Store = (*store.Store)(nil)
}

// TestReaper_ReportsAndRemovesNothing: an orphan of each kind is one alert
// of its kind on the node, and nothing of the agent that changes anything is
// called. The healthy project's things, the control plane's directories and
// a job container of any subject are no orphans.
func TestReaper_ReportsAndRemovesNothing(t *testing.T) {
	w := newWorld(t, 1)
	stray := rf(9)
	w.ag.inv.Containers = append(w.ag.inv.Containers,
		agent.InvContainer{Name: "sp-test-x", Ref: stray, Role: "cluster"},
		agent.InvContainer{Name: "sp-test-y", Ref: "anything at all\x1b", Role: "postgrest"},
		agent.InvContainer{Name: "job-1", Ref: "cp", Role: "job"},
		agent.InvContainer{Name: "job-2", Ref: "probe-projects", Role: "job"},
		agent.InvContainer{Name: "job-3", Ref: stray, Role: "job"})
	w.ag.inv.Networks = append(w.ag.inv.Networks, "proj-"+stray)
	w.ag.inv.ProjectDirs = append(w.ag.inv.ProjectDirs, "cp", stray)
	w.ag.inv.RepoDirs = append(w.ag.inv.RepoDirs, "cp", rf(0))
	w.ag.inv.RenderDirs = append(w.ag.inv.RenderDirs, rf(0), "lost+found")
	w.ag.inv.RouteRefs = append(w.ag.inv.RouteRefs, stray)
	w.ag.inv.ProxySlices[7] = agent.ProxySlice{Pooler: 3}
	w.ag.tenants = append(w.ag.tenants, agent.PoolerTenantRow{Ref: "'; drop table x; --"})
	r := w.pass()
	want := []string{"node orphan-container", "node orphan-directory", "node orphan-network", "node orphan-route",
		"node orphan-slice", "node orphan-tenant"}
	if got := findings(r); !slices.Equal(got, want) {
		t.Fatalf("findings %q, want %q", got, want)
	}
	for _, f := range r.Findings {
		if n := map[string]int{"orphan-container": 2, "orphan-directory": 2}[f.Code]; n != 0 && f.Count != n {
			t.Errorf("%s counted %d, want %d", f.Code, f.Count, n)
		}
	}
	if m := w.ag.mutating(); len(m) != 0 {
		t.Errorf("the reaper changed something: %q", m)
	}
	// Each alert is one row: a second pass raises the same rows again.
	w.pass()
	if got := w.st.open(); len(got) != 6 {
		t.Errorf("open rows %q", got)
	}
}

// TestReaper_ProjectUnknownToTheStoreIsNeverTouched: a store that lost a
// project reports its things and calls nothing of the agent naming it.
func TestReaper_ProjectUnknownToTheStoreIsNeverTouched(t *testing.T) {
	w := newWorld(t, 2)
	lost := rf(1)
	w.st.projects = w.st.projects[:1]
	w.ag.inv.ProxySlices[1] = agent.ProxySlice{Pooler: 2}
	w.pass()
	if got := w.st.open(); !slices.Equal(got, []string{"node orphan-container", "node orphan-directory", "node orphan-network",
		"node orphan-route", "node orphan-slice", "node orphan-tenant"}) {
		t.Fatalf("open rows %q", got)
	}
	for _, c := range w.ag.calls {
		if strings.Contains(c, lost) {
			t.Errorf("a call names the lost project: %s", c)
		}
	}
	if slices.Contains(w.st.tried, lost) || len(w.pr.rewrites) != 0 {
		t.Errorf("the lost project was locked or written: %v %v", w.st.tried, w.pr.rewrites)
	}
}

// TestReaper_ADeletedProjectsSliceAndTenantAreNoFinding: a purged project's
// slice and tenant left with it; a deleted (not yet purged), a stopped and a
// sleeping project explain their things.
func TestReaper_ADeletedProjectsSliceAndTenantAreNoFinding(t *testing.T) {
	w := newWorld(t, 3)
	w.st.projects[0].State = "deleted"
	s := w.pr.specs[rf(1)]
	s.Stopped = true
	w.pr.specs[rf(1)] = s
	w.ag.tenants = slices.DeleteFunc(w.ag.tenants, func(r agent.PoolerTenantRow) bool { return r.Ref == rf(1) })
	w.routes(t, map[string]routes.Project{rf(1): w.ag.RouteFor(s, "stopped"), rf(2): w.ag.RouteFor(w.pr.specs[rf(2)], "asleep")})
	purged := 3
	w.st.projects = append(w.st.projects, store.Project{Ref: rf(3), NodeID: "local", State: "purged", SubnetIndex: &purged})
	if r := w.pass(); len(r.Findings) != 0 {
		t.Fatalf("findings %q", findings(r))
	}
	// Control: the purged project's slice still in the table is an orphan.
	w.ag.inv.ProxySlices[purged] = agent.ProxySlice{Pooler: 2}
	if got := findings(w.pass()); !slices.Equal(got, []string{"node orphan-slice"}) {
		t.Fatalf("control: %q", got)
	}
}

func TestPass_SkipsOpenOperationAndHeldLock(t *testing.T) {
	w := newWorld(t, 3)
	w.st.locked[rf(0)] = true
	w.st.ops[rf(1)] = []store.Operation{{State: "running"}}
	w.ag.host[rf(0)] = []nodecfg.CheckResult{{Name: "route"}}
	w.ag.host[rf(1)] = []nodecfg.CheckResult{{Name: "route"}}
	w.ag.host[rf(2)] = []nodecfg.CheckResult{{Name: "route"}}
	r := w.pass()
	if r.Skipped != 2 || r.Projects != 1 {
		t.Errorf("skipped %d, judged %d", r.Skipped, r.Projects)
	}
	if got := findings(r); !slices.Equal(got, []string{rf(2) + " host-check-failed"}) {
		t.Errorf("findings %q", got)
	}
	for _, c := range w.ag.calls {
		if strings.Contains(c, rf(0)) || strings.Contains(c, rf(1)) {
			t.Errorf("a skipped project was judged: %s", c)
		}
	}
	// A skipped project keeps its open rows as they are.
	w.st.RaiseAlert(context.Background(), rf(0), "host-check-failed", "warn", nil)
	w.pass()
	if !slices.Contains(w.st.open(), rf(0)+" host-check-failed") {
		t.Error("a skipped project's row was cleared")
	}
	// An unadopted project is skipped too.
	w.pr.unadopted[rf(2)] = true
	if r := w.pass(); r.Skipped != 3 || r.Projects != 0 {
		t.Errorf("unadopted: skipped %d, judged %d", r.Skipped, r.Projects)
	}
}

// TestPass_BoundsFourAtATimeThirtySecondsEach: a project whose calls hang
// costs its own slot and bound; the others are judged.
func TestPass_BoundsFourAtATimeThirtySecondsEach(t *testing.T) {
	w := newWorld(t, 6)
	w.l.perProject = 200 * time.Millisecond
	w.ag.block = make(chan struct{}) // every CheckHost hangs until its bound
	start := time.Now()
	w.pass()
	took := time.Since(start)
	// Six projects four at a time: two bounds, not six, and not for ever.
	if took < 400*time.Millisecond || took > 5*time.Second {
		t.Errorf("the pass took %v", took)
	}
	if n := w.ag.count("CheckHost"); n != 6 {
		t.Errorf("%d projects judged", n)
	}
	// With no hang, ProjectsAtOnce bounds the parallel calls.
	if ProjectsAtOnce != 4 || ProjectBound != 30*time.Second || PassBound != 300*time.Second {
		t.Error("the bounds moved")
	}
}

// TestPass_TenantRowDriftReportedThenReapplied: each column of the row.
func TestPass_TenantRowDriftReportedThenReapplied(t *testing.T) {
	for name, edit := range map[string]func(*agent.PoolerTenantRow){
		"host":       func(r *agent.PoolerTenantRow) { r.DBHost = "10.212.0.9" },
		"port":       func(r *agent.PoolerTenantRow) { r.DBPort++ },
		"list":       func(r *agent.PoolerTenantRow) { r.AllowList = []string{"10.0.0.0/8"} },
		"pool size":  func(r *agent.PoolerTenantRow) { r.PoolSize = 99 },
		"no row":     nil,
		"auth query": func(r *agent.PoolerTenantRow) { r.AuthQuery = "x" },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, 1)
			if edit == nil {
				w.ag.tenants = nil
			} else {
				edit(&w.ag.tenants[0])
			}
			if got := findings(w.pass()); !slices.Equal(got, []string{rf(0) + " tenant-row-drift"}) {
				t.Fatalf("findings %q", got)
			}
			if n := w.ag.count("RegisterPoolerTenant " + rf(0) + " stopped=false"); n != 1 {
				t.Errorf("%d registrations", n)
			}
		})
	}
	// Control: the desired row is no finding and no call (a registration
	// would cut the tenant's pooled sessions).
	w := newWorld(t, 1)
	if r := w.pass(); len(r.Findings) != 0 || w.ag.count("RegisterPoolerTenant") != 0 {
		t.Errorf("an equal row: %q %q", findings(r), w.ag.calls)
	}
}

func TestPass_StoppedProjectWithATenantIsRemovedThroughRegister(t *testing.T) {
	w := newWorld(t, 1)
	s := w.pr.specs[rf(0)]
	s.Stopped = true
	w.pr.specs[rf(0)] = s
	if got := findings(w.pass()); !slices.Equal(got, []string{rf(0) + " tenant-row-drift"}) {
		t.Fatalf("findings %q", got)
	}
	if w.ag.count("RegisterPoolerTenant "+rf(0)+" stopped=true") != 1 {
		t.Errorf("calls %q", w.ag.calls)
	}
	// Without the row: nothing.
	w.ag.tenants = nil
	if r := w.pass(); len(r.Findings) != 0 || w.ag.count("RegisterPoolerTenant") != 1 {
		t.Errorf("a stopped project without a row: %q", findings(r))
	}
}

func TestPass_ProjectWithoutAManagerSecret(t *testing.T) {
	w := newWorld(t, 1)
	s := w.pr.specs[rf(0)]
	s.Secrets.PoolerPassword = ""
	w.pr.specs[rf(0)] = s
	// A row: orphan-tenant on the project, no registration.
	if got := findings(w.pass()); !slices.Equal(got, []string{rf(0) + " orphan-tenant"}) {
		t.Fatalf("with a row: %q", got)
	}
	if w.ag.count("RegisterPoolerTenant") != 0 {
		t.Fatal("registered without a manager password")
	}
	// No row: no finding, no call.
	w.ag.tenants = nil
	if r := w.pass(); len(r.Findings) != 0 || w.ag.count("RegisterPoolerTenant") != 0 {
		t.Fatalf("without a row: %q", findings(r))
	}
	// The restart gave it one: registered at the next pass.
	s.Secrets.PoolerPassword = "m"
	w.pr.specs[rf(0)] = s
	w.pass()
	if w.ag.count("RegisterPoolerTenant "+rf(0)+" stopped=false") != 1 {
		t.Error("not registered once it has a password")
	}
	// A row and stopped: the removal.
	s.Secrets.PoolerPassword, s.Stopped = "", true
	w.pr.specs[rf(0)] = s
	w.ag.tenants = []agent.PoolerTenantRow{{Ref: rf(0)}}
	w.pass()
	if w.ag.count("RegisterPoolerTenant "+rf(0)+" stopped=true") != 1 {
		t.Error("a stopped project's row was not removed")
	}
}

func TestPass_RenderedFileDriftReportedNotRewritten(t *testing.T) {
	w := newWorld(t, 3)
	w.ag.want[rf(0)] = map[string]string{"pg_hba.conf": "a", "supautils.conf": "b"}
	w.ag.have[rf(0)] = map[string]string{"pg_hba.conf": "edited", "supautils.conf": "b"}
	w.ag.want[rf(1)] = map[string]string{"pg_hba.conf": "a"}
	w.ag.have[rf(1)] = map[string]string{"pg_hba.conf": "a", "conf.d/added.conf": "not rendered"}
	r := w.pass()
	want := []string{rf(0) + " rendered-file-drift", rf(1) + " rendered-file-drift"}
	if got := findings(r); !slices.Equal(got, want) {
		t.Fatalf("findings %q, want %q", got, want)
	}
	if m := w.ag.mutating(); len(m) != 0 {
		t.Errorf("drift rewrote something: %q", m)
	}
	// An error of the call is a finding.
	w.ag.digErr = errors.New("a link in a rendered file's place")
	if got := findings(w.pass()); len(got) != 3 {
		t.Errorf("an error of the call: %q", got)
	}
}

// TestPass_TheEarlierOverrideFileIsNoDrift: a cluster started before the
// override file had the connection check keeps its file; that file is not
// drift — and any other difference of it is.
func TestPass_TheEarlierOverrideFileIsNoDrift(t *testing.T) {
	for _, layout := range []int{1, 2} {
		w := newWorld(t, 1)
		s := w.pr.specs[rf(0)]
		s.MemMB, s.Layout = 512, layout
		w.pr.specs[rf(0)] = s
		render := pgconf.Overrides
		if layout == 2 {
			render = pgconf.OverridesPinned
		}
		b, err := render(nil, 512)
		if err != nil || !strings.HasSuffix(string(b), connCheckLine) {
			t.Fatalf("layout %d: the rendering does not end with the check: %v", layout, err)
		}
		k := "conf.d/" + pgconf.OverrideFile
		w.ag.want[rf(0)] = map[string]string{k: "new"}
		w.ag.have[rf(0)] = map[string]string{k: earlierOverride(s)}
		if r := w.pass(); len(r.Findings) != 0 {
			t.Errorf("layout %d: the earlier file is drift: %q", layout, findings(r))
		}
		w.ag.have[rf(0)][k] = "edited"
		if got := findings(w.pass()); !slices.Equal(got, []string{rf(0) + " rendered-file-drift"}) {
			t.Errorf("layout %d: an edited file: %q", layout, got)
		}
	}
}

func TestPass_RouteNeverActivatedFromDrainingOrAsleepNorAwayFromStopped(t *testing.T) {
	w := newWorld(t, 5)
	stopped := w.pr.specs[rf(3)]
	stopped.Stopped = true
	w.pr.specs[rf(3)] = stopped
	w.ag.tenants = slices.DeleteFunc(w.ag.tenants, func(r agent.PoolerTenantRow) bool { return r.Ref == rf(3) })
	edited := func(r routes.Project) routes.Project { r.Rest = "http://10.212.4.200:3000"; return r }
	w.routes(t, map[string]routes.Project{
		rf(0): edited(w.ag.RouteFor(w.pr.specs[rf(0)], "draining")),
		rf(1): edited(w.ag.RouteFor(w.pr.specs[rf(1)], "asleep")),
		rf(2): w.ag.RouteFor(w.pr.specs[rf(2)], "active"),
		rf(3): w.ag.RouteFor(stopped, "stopped"),
		rf(4): edited(w.ag.RouteFor(w.pr.specs[rf(4)], "active")),
	})
	r := w.pass()
	if !slices.Equal(w.pr.rewrites, []string{rf(4)}) {
		t.Fatalf("rewrites %v, want only the active entry that differs", w.pr.rewrites)
	}
	if got := findings(r); !slices.Equal(got, []string{rf(4) + " route-drift"}) {
		t.Errorf("findings %q", got)
	}
	// A stopped entry that differs goes through the same writer, which keeps
	// it stopped.
	w.pr.rewrites = nil
	w.routes(t, map[string]routes.Project{rf(3): edited(w.ag.RouteFor(stopped, "stopped"))})
	w.pass()
	if !slices.Equal(w.pr.rewrites, []string{rf(3)}) {
		t.Errorf("a stopped entry: %v", w.pr.rewrites)
	}
}

func TestPass_NoActionWhileContainmentFailed(t *testing.T) {
	w := newWorld(t, 2)
	w.ag.failed = true
	w.ag.tenants = nil
	if r := w.pass(); len(r.Findings) != 0 || len(w.ag.calls) != 0 || len(w.st.tried) != 0 {
		t.Fatalf("a pass on a node not contained: %q %q", findings(r), w.ag.calls)
	}
}

func TestQuotaSignal_SetAt90ClearedBelow80(t *testing.T) {
	w := newWorld(t, 1)
	mb := int64(1 << 20)
	use := func(pct int64) {
		w.ag.mu.Lock()
		w.ag.usage[rf(0)] = pct * mb // of a 100 MiB quota
		w.ag.mu.Unlock()
	}
	use(89)
	w.pass()
	if w.ag.count("SetReadOnly") != 0 {
		t.Fatal("set below 90 %")
	}
	use(90)
	if got := findings(w.pass()); !slices.Equal(got, []string{rf(0) + " disk-soft"}) {
		t.Fatalf("at 90 %%: %q", got)
	}
	if w.ag.count("SetReadOnly "+rf(0)+" true") != 1 || w.st.since[rf(0)] == nil {
		t.Fatalf("at 90 %%: %q, recorded %v", w.ag.calls, w.st.since[rf(0)])
	}
	w.pass()
	if w.ag.count("SetReadOnly") != 1 {
		t.Error("set again while recorded")
	}
	use(85)
	w.pass()
	if w.ag.count("SetReadOnly") != 1 || w.st.since[rf(0)] == nil || !slices.Contains(w.st.open(), rf(0)+" disk-soft") {
		t.Errorf("at 85 %%: %q, open %q", w.ag.calls, w.st.open())
	}
	use(79)
	w.pass()
	if w.ag.count("SetReadOnly "+rf(0)+" false") != 1 || w.st.since[rf(0)] != nil || len(w.st.open()) != 0 {
		t.Errorf("below 80 %%: %q, open %q", w.ag.calls, w.st.open())
	}
	// A set whose terminate fails is not recorded: the next pass makes it
	// again, and records it once it succeeds.
	use(95)
	w.ag.roErr = errors.New("terminate refused")
	w.pass()
	if w.st.since[rf(0)] != nil || !slices.Contains(w.st.open(), rf(0)+" disk-soft") {
		t.Fatal("a failed set was recorded, or its finding not raised")
	}
	w.ag.roErr = nil
	w.pass()
	if w.ag.count("SetReadOnly "+rf(0)+" true") != 3 || w.st.since[rf(0)] == nil {
		t.Errorf("after the failure: %q", w.ag.calls)
	}
	// A disk use that cannot be read keeps the row and changes nothing.
	w.st.sinceErr = errors.New("store down")
	w.pass()
	if !slices.Contains(w.st.open(), rf(0)+" disk-soft") {
		t.Error("cleared on an unreadable record")
	}
}

func TestPendingRekey_SubmittedWhenTheProjectIsFree(t *testing.T) {
	w := newWorld(t, 1)
	w.st.pending = []store.PendingRekey{{Ref: rf(0), Login: "postgres", Since: time.Now()}, {Ref: rf(5), Login: "postgres", Since: time.Now()}}
	if r := w.pass(); len(r.Findings) != 0 {
		t.Errorf("findings %q", findings(r))
	}
	if !slices.Equal(w.st.submits, []string{rf(0) + "/postgres"}) {
		t.Errorf("submits %v", w.st.submits)
	}
}

func TestPendingRekey_RaisedAfterFifteenMinutes(t *testing.T) {
	w := newWorld(t, 1)
	w.st.pending = []store.PendingRekey{{Ref: rf(0), Login: "postgres", Since: time.Now().Add(-14 * time.Minute)}}
	if r := w.pass(); len(r.Findings) != 0 {
		t.Fatalf("at 14 minutes: %q", findings(r))
	}
	w.st.pending[0].Since = time.Now().Add(-RekeyPendingAfter)
	if got := findings(w.pass()); !slices.Equal(got, []string{rf(0) + " rekey-pending"}) {
		t.Fatalf("at 15 minutes: %q", got)
	}
	if sev := w.st.alerts[key{rf(0), "rekey-pending"}].Severity; sev != "page" {
		t.Errorf("severity %s", sev)
	}
}

func TestPass_AFailedRekeyIsPagedAtOnce(t *testing.T) {
	w := newWorld(t, 1)
	// A direct submit that failed: paged, nothing submitted.
	w.st.failed = []store.PendingRekey{{Ref: rf(0), Login: "postgres", Since: time.Now()}}
	if got := findings(w.pass()); !slices.Equal(got, []string{rf(0) + " rekey-pending"}) || len(w.st.submits) != 0 {
		t.Fatalf("a failed one: %q, submits %v", got, w.st.submits)
	}
	// A queued one whose operation failed five minutes ago: no resubmit.
	w.st.failed[0].Since = time.Now().Add(-5 * time.Minute)
	w.st.pending = []store.PendingRekey{{Ref: rf(0), Login: "postgres", Since: time.Now().Add(-6 * time.Minute)}}
	w.pass()
	if len(w.st.submits) != 0 {
		t.Fatalf("resubmitted within the quarter-hour: %v", w.st.submits)
	}
	w.st.failed[0].Since = time.Now().Add(-RekeyPendingAfter)
	w.pass()
	if len(w.st.submits) != 1 {
		t.Fatalf("not resubmitted after the quarter-hour: %v", w.st.submits)
	}
	// Retried and done: cleared.
	w.st.failed, w.st.pending = nil, nil
	w.pass()
	if len(w.st.open()) != 0 {
		t.Errorf("open %q", w.st.open())
	}
}

func TestPass_StoreUnreadableRaisesNothing(t *testing.T) {
	w := newWorld(t, 1)
	w.st.RaiseAlert(context.Background(), "node", "orphan-network", "warn", nil)
	w.st.listErr = errors.New("store down")
	if r := w.pass(); len(r.Findings) != 0 || len(w.ag.calls) != 0 {
		t.Fatalf("%q %q", findings(r), w.ag.calls)
	}
	if len(w.st.open()) != 1 {
		t.Error("a row was cleared by a pass that read nothing")
	}
	// An unreadable inventory or registry judges no orphan of its kind and
	// clears none.
	w.st.listErr = nil
	w.ag.invErr = errors.New("docker down")
	w.ag.tenErr = errors.New("registry down")
	w.st.RaiseAlert(context.Background(), "node", "orphan-tenant", "page", nil)
	w.pass()
	if got := w.st.open(); !slices.Equal(got, []string{"node orphan-network", "node orphan-tenant"}) {
		t.Errorf("open %q", got)
	}
	if w.ag.count("RegisterPoolerTenant")+w.ag.count("AttachProxy") != 0 {
		t.Errorf("acted on an unread listing: %q", w.ag.calls)
	}
}

// TestPass_ProjectUnreadableIsThatProjectsFindingOnly: a specification that
// cannot be read is a finding of that project; the others are judged.
func TestPass_ProjectUnreadableIsThatProjectsFindingOnly(t *testing.T) {
	w := newWorld(t, 3)
	w.pr.specErr[rf(1)] = errors.New("cannot unwrap")
	w.ag.host[rf(2)] = []nodecfg.CheckResult{{Name: "route"}}
	got := findings(w.pass())
	if !slices.Equal(got, []string{rf(1) + " project-unreadable", rf(2) + " host-check-failed"}) {
		t.Fatalf("findings %q", got)
	}
	if w.ag.count("CheckHost") != 2 {
		t.Errorf("calls %q", w.ag.calls)
	}
}

func TestPass_IOLimitsThatCannotBeWrittenArePaged(t *testing.T) {
	w := newWorld(t, 1)
	w.ag.ioErr = errors.New("io.max differs")
	if r := w.pass(); len(r.Findings) != 0 || w.ag.count("ApplyIOLimits") != 1 {
		t.Fatalf("a repaired limit: %q %q", findings(r), w.ag.calls)
	}
	w.ag.applyErr = errors.New("no cgroup")
	if got := findings(w.pass()); !slices.Equal(got, []string{rf(0) + " io-limits-failed"}) {
		t.Fatalf("findings %q", got)
	}
	if sev := w.st.alerts[key{rf(0), "io-limits-failed"}].Severity; sev != "page" {
		t.Errorf("severity %s", sev)
	}
}

func TestPass_ProxyTableDriftReapplied(t *testing.T) {
	w := newWorld(t, 2)
	s := w.pr.specs[rf(1)]
	s.PoolerAllowance = 5
	w.pr.specs[rf(1)] = s
	if got := findings(w.pass()); !slices.Equal(got, []string{rf(1) + " proxy-table-drift"}) {
		t.Fatalf("findings %q", got)
	}
	if w.ag.count("AttachProxy") != 1 {
		t.Errorf("calls %q", w.ag.calls)
	}
}

func TestPass_PoolerMemoryEvents(t *testing.T) {
	w := newWorld(t, 0)
	w.ag.memMax = 3 // the first reading is the baseline
	if r := w.pass(); len(r.Findings) != 0 {
		t.Fatalf("baseline: %q", findings(r))
	}
	w.ag.memMax = 4
	if got := findings(w.pass()); !slices.Equal(got, []string{"node pooler-memory"}) {
		t.Fatalf("a rise: %q", got)
	}
	// A restart counts from zero: a new baseline, not a finding.
	w.ag.memMax = 0
	if r := w.pass(); len(r.Findings) != 0 {
		t.Fatalf("after a restart: %q", findings(r))
	}
	w.ag.memOOM = 1
	if got := findings(w.pass()); !slices.Equal(got, []string{"node pooler-memory"}) {
		t.Fatalf("a kill it survived: %q", got)
	}
	// Not running: unreadable, the row kept.
	w.ag.memErr = errors.New("not running")
	w.pass()
	if !slices.Contains(w.st.open(), "node pooler-memory") {
		t.Error("cleared while unreadable")
	}
	// A reading below the last in one count is a new container: a baseline,
	// whatever the other count did.
	w.ag.memErr = nil
	w.ag.memMax, w.ag.memOOM = 9, 1
	w.pass()
	w.ag.memMax, w.ag.memOOM = 1, 2
	if r := w.pass(); len(r.Findings) != 0 {
		t.Fatalf("a restart with a higher kill count: %q", findings(r))
	}
}

func TestFindings_ClearedWhenGone(t *testing.T) {
	w := newWorld(t, 1)
	w.ag.inv.Networks = append(w.ag.inv.Networks, "proj-"+rf(9))
	w.st.RaiseAlert(context.Background(), "node", "pooler-ended", "page", nil) // not the pass's own
	w.pass()
	if got := w.st.open(); !slices.Equal(got, []string{"node orphan-network", "node pooler-ended"}) {
		t.Fatalf("open %q", got)
	}
	w.ag.inv.Networks = w.ag.inv.Networks[:1]
	w.pass()
	if got := w.st.open(); !slices.Equal(got, []string{"node pooler-ended"}) {
		t.Fatalf("after it went: %q", got)
	}
}

// TestCodes_EveryCodeIsListed: a code the pass raises off the alert table
// would reach the operator as unlisted-code.
func TestCodes_EveryCodeIsListed(t *testing.T) {
	for _, c := range Codes {
		if _, ok := alert.Severity(c); !ok {
			t.Errorf("%s is not in the alert table", c)
		}
	}
}

// TestQuotaSignal_AfterARestoreDecidesFromTheQuota: a restore removes the
// setting and clears the record; the next pass sets it again over 90 % and
// leaves a project under it writable (no call).
func TestQuotaSignal_AfterARestoreDecidesFromTheQuota(t *testing.T) {
	for _, c := range []struct {
		pct     int64
		wantSet bool
	}{{95, true}, {50, false}} {
		w := newWorld(t, 1)
		w.ag.usage[rf(0)] = c.pct << 20 // of a 100 MiB quota
		w.st.since[rf(0)] = nil         // what the restore leaves
		w.pass()
		set := w.ag.count("SetReadOnly "+rf(0)+" true") == 1 && w.st.since[rf(0)] != nil
		if set != c.wantSet || w.ag.count("SetReadOnly "+rf(0)+" false") != 0 {
			t.Errorf("at %d %%: calls %q", c.pct, w.ag.calls)
		}
	}
}

// TestRekeys_QueuedSubmittedWhenTheRefusalEnds: while the project has an open
// operation — another kind, or an earlier re-key inside its settle window —
// the submit queues the login again (no operation, no failure); once none is
// open the next pass submits it.
func TestRekeys_QueuedSubmittedWhenTheRefusalEnds(t *testing.T) {
	for name, open := range map[string]store.Operation{
		"restart":       {Kind: "restart", State: "running"},
		"settle window": {Kind: "rekey-login", State: "pending", Step: "L4", Params: []byte(`{"login":"postgres","settle_after":"2026-12-01T00:10:00Z"}`)},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, 2)
			w.st.pending = []store.PendingRekey{{Ref: rf(0), Login: "postgres", Since: time.Now()}}
			w.st.ops[rf(0)] = []store.Operation{open}
			w.pass()
			if len(w.st.submits) != 0 || !slices.Equal(w.st.queued, []string{rf(0) + "/postgres"}) {
				t.Fatalf("while open: submits %v, queued %v", w.st.submits, w.st.queued)
			}
			w.st.ops[rf(0)] = []store.Operation{{Kind: open.Kind, State: "done"}}
			w.pass()
			if !slices.Equal(w.st.submits, []string{rf(0) + "/postgres"}) {
				t.Fatalf("after it ended: submits %v", w.st.submits)
			}
		})
	}
}

// TestRekeys_PageNamesProjectAndLogin: rekey-pending, a page, on the project
// with a figure naming the login and why — queued past the quarter-hour, a
// failed newest operation, an overdue settling one; cleared when none is left.
func TestRekeys_PageNamesProjectAndLogin(t *testing.T) {
	w := newWorld(t, 3)
	old := time.Now().Add(-RekeyPendingAfter - time.Minute)
	w.st.pending = []store.PendingRekey{{Ref: rf(0), Login: "postgres", Since: old}, {Ref: rf(2), Login: "postgres", Since: time.Now()}}
	w.st.failed = []store.PendingRekey{{Ref: rf(1), Login: "supabase_read_only_user", Since: time.Now()}}
	w.st.overdue = []store.PendingRekey{{Ref: rf(2), Login: "supabase_read_only_user", Since: old}, {Ref: rf(7), Login: "postgres", Since: old}}
	w.pass()
	want := map[string]string{rf(0): "queued_postgres", rf(1): "failed_supabase_read_only_user", rf(2): "overdue_supabase_read_only_user"}
	for ref, fig := range want {
		a := w.st.alerts[key{ref, "rekey-pending"}]
		if a == nil || a.Severity != "page" || a.Figures[fig] != 1 || len(a.Figures) != 2 {
			t.Errorf("%s: %+v, want a page with %s", ref, a, fig)
		}
	}
	if w.st.alerts[key{rf(7), "rekey-pending"}] != nil {
		t.Error("an overdue re-key of a project not placed here is paged")
	}
	// rf(2)'s own queued login is young: not named.
	if w.st.alerts[key{rf(2), "rekey-pending"}].Figures["queued_postgres"] != 0 {
		t.Error("a login queued for less than the quarter-hour is named")
	}
	w.st.pending, w.st.failed, w.st.overdue = nil, nil, nil
	w.pass()
	if got := w.st.open(); len(got) != 0 {
		t.Errorf("open after none remained: %q", got)
	}
}

// TestRekeys_ANodeWithoutAPoolerLabelSubmitsNothing: no password is issued
// there; what is listed is still paged.
func TestRekeys_ANodeWithoutAPoolerLabelSubmitsNothing(t *testing.T) {
	w := newWorld(t, 1)
	w.l.cfg.PoolerLabel = ""
	w.st.pending = []store.PendingRekey{{Ref: rf(0), Login: "postgres", Since: time.Now().Add(-time.Hour)}}
	w.pass()
	if len(w.st.submits)+len(w.st.queued) != 0 {
		t.Fatalf("submitted on a node without a pooler label: %v %v", w.st.submits, w.st.queued)
	}
	if !slices.Contains(w.st.open(), rf(0)+" rekey-pending") {
		t.Error("not paged")
	}
}

// TestRekeys_BoundedSubmitsAPass: at most RekeySubmitsPerPass a pass; the
// rest at the next.
func TestRekeys_BoundedSubmitsAPass(t *testing.T) {
	w := newWorld(t, 10)
	for i := range 10 {
		for _, l := range []string{"postgres", "supabase_read_only_user"} {
			w.st.pending = append(w.st.pending, store.PendingRekey{Ref: rf(i), Login: l, Since: time.Now()})
		}
	}
	w.pass()
	if len(w.st.submits) != RekeySubmitsPerPass {
		t.Fatalf("%d submits in a pass", len(w.st.submits))
	}
}

// TestRekeys_BusyProjectsDoNotStarveTheRest: logins queued again behind
// an open operation take no place of the pass's bound, so a project later
// in the order is submitted in the same pass.
func TestRekeys_BusyProjectsDoNotStarveTheRest(t *testing.T) {
	w := newWorld(t, 10)
	for i := range 9 {
		w.st.ops[rf(i)] = []store.Operation{{Kind: "restart", State: "running"}}
		for _, l := range []string{"postgres", "supabase_read_only_user"} {
			w.st.pending = append(w.st.pending, store.PendingRekey{Ref: rf(i), Login: l, Since: time.Now()})
		}
	}
	w.st.pending = append(w.st.pending, store.PendingRekey{Ref: rf(9), Login: "postgres", Since: time.Now()})
	w.pass()
	if !slices.Equal(w.st.submits, []string{rf(9) + "/postgres"}) || len(w.st.queued) != 18 {
		t.Fatalf("submits %v, queued again %d", w.st.submits, len(w.st.queued))
	}
}

// TestRekeys_AnUnreadableListJudgesNone: any of the three lists failing
// keeps every project's row and submits nothing.
func TestRekeys_AnUnreadableListJudgesNone(t *testing.T) {
	w := newWorld(t, 1)
	w.st.RaiseAlert(context.Background(), rf(0), "rekey-pending", "page", nil)
	w.st.pending = []store.PendingRekey{{Ref: rf(0), Login: "postgres", Since: time.Now()}}
	w.st.overErr = errors.New("store down")
	w.pass()
	if len(w.st.submits) != 0 || !slices.Contains(w.st.open(), rf(0)+" rekey-pending") {
		t.Fatalf("submits %v, open %q", w.st.submits, w.st.open())
	}
}

// TestReaper_ThePlatformsOwnDirectoriesAreNoOrphans: the control plane's
// directory and repository and the dashboard's data volume, each in the
// parent the platform makes it in, are no orphans; the same names in
// another parent, and a container of another role carrying the control
// plane's subject, are.
func TestReaper_ThePlatformsOwnDirectoriesAreNoOrphans(t *testing.T) {
	base := func(p string) string { return filepath.Base(p) }
	w := newWorld(t, 1)
	w.ag.inv.ProjectDirs = append(w.ag.inv.ProjectDirs, base(w.p.CPProjectDir()), base(dashcfg.PathsFor(w.p).DataDir()))
	w.ag.inv.RepoDirs = append(w.ag.inv.RepoDirs, base(w.p.RepoDir(nodecfg.ControlPlaneSubject)), rf(0))
	w.ag.inv.RenderDirs = append(w.ag.inv.RenderDirs, rf(0))
	w.ag.inv.Containers = append(w.ag.inv.Containers, agent.InvContainer{Name: "job-cp-backup", Ref: "cp", Role: "job"})
	if r := w.pass(); len(r.Findings) != 0 {
		t.Fatalf("a node of the platform's own entries: %q", findings(r))
	}
	for _, c := range []struct {
		name string
		edit func(*agent.Inventory)
		code string
	}{
		{"dash in repo", func(i *agent.Inventory) { i.RepoDirs = append(i.RepoDirs, "dash") }, "orphan-directory"},
		{"dash among the rendered", func(i *agent.Inventory) { i.RenderDirs = append(i.RenderDirs, "dash") }, "orphan-directory"},
		{"cp among the rendered", func(i *agent.Inventory) { i.RenderDirs = append(i.RenderDirs, "cp") }, "orphan-directory"},
		{"a cluster of cp", func(i *agent.Inventory) {
			i.Containers = append(i.Containers, agent.InvContainer{Name: "pg-cp", Ref: "cp", Role: "cluster"})
		}, "orphan-container"},
	} {
		w := newWorld(t, 1)
		c.edit(&w.ag.inv)
		if got := findings(w.pass()); !slices.Equal(got, []string{"node " + c.code}) {
			t.Errorf("%s: %q, want %s", c.name, got, c.code)
		}
	}
}
