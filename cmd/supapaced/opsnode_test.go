package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/alert"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/reconcile"
	"github.com/Amphoze/supapace/internal/store"
)

// opsAgent is the daemon's fake agent with the pooler's and the proxy's
// capabilities, each recorded in the calls.
type opsAgent struct {
	*fakeAgent
	pdbErr     error
	poolerRes  func(n int) (bool, error) // by call number, 1-based
	pooler     int
	stopPooler func()
	stopAll    func()
	listed     [][]agent.Spec
	listErr    error
	lmu        sync.Mutex
}

func (a *opsAgent) EnsureEgressNetwork(context.Context) error {
	a.c.add("EnsureEgressNetwork")
	return nil
}
func (a *opsAgent) EnsureProxy(ctx context.Context, list func(context.Context) ([]agent.Spec, error)) error {
	a.c.add("EnsureProxy")
	l, err := list(ctx)
	a.lmu.Lock()
	a.listed, a.listErr = append(a.listed, l), err
	a.lmu.Unlock()
	return err
}
func (a *opsAgent) EnsureDashboardFiles(context.Context) error { return nil }
func (a *opsAgent) EnsureDashboard(context.Context) error      { a.c.add("EnsureDashboard"); return nil }
func (a *opsAgent) RemoveProxy(context.Context) error          { return nil }
func (a *opsAgent) EnsurePlatformDB(context.Context) error {
	a.c.add("EnsurePlatformDB")
	return a.pdbErr
}
func (a *opsAgent) EnsurePooler(context.Context) (bool, error) {
	a.c.add("EnsurePooler")
	a.lmu.Lock()
	a.pooler++
	n := a.pooler
	a.lmu.Unlock()
	if a.poolerRes != nil {
		return a.poolerRes(n)
	}
	return false, nil
}
func (a *opsAgent) StopPooler(context.Context) error {
	a.c.add("StopPooler")
	if a.stopPooler != nil {
		a.stopPooler()
	}
	return nil
}
func (a *opsAgent) StopAllTenants(ctx context.Context) error {
	if a.stopAll != nil {
		a.stopAll()
	}
	return a.fakeAgent.StopAllTenants(ctx)
}

// opsStore is the fake store with the setters and the alert row.
type opsStore struct {
	*fakeStore
	allocs      []string
	hold, abort []time.Duration
	alerts      []string
	cleared     []string
}

func (s *opsStore) SetNodeAllocs(_ context.Context, conns int, desc int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allocs = append(s.allocs, fmt.Sprintf("%d %d", conns, desc))
	return nil
}
func (s *opsStore) SetSliceHold(d time.Duration) {
	s.mu.Lock()
	s.hold = append(s.hold, d)
	s.mu.Unlock()
}
func (s *opsStore) SetAbortSliceHold(d time.Duration) {
	s.mu.Lock()
	s.abort = append(s.abort, d)
	s.mu.Unlock()
}
func (s *opsStore) RaiseAlert(_ context.Context, subject, code, severity string, figures map[string]int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerts = append(s.alerts, subject+" "+code+" "+severity)
	return nil
}
func (s *opsStore) alerted() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.alerts)
}

// opsWorld is a world whose agent and store have the capabilities, on a node
// with the given studio domain and pooler label.
func opsWorld(t *testing.T, domain, label string) (*world, *opsAgent, *opsStore) {
	t.Helper()
	w := newWorld(t)
	oa := &opsAgent{fakeAgent: w.ag}
	os_ := &opsStore{fakeStore: w.st}
	w.d.ag = oa
	w.d.cfg.StudioDomain, w.d.cfg.PoolerLabel = domain, label
	connect := w.d.connect
	w.d.connect = func(ctx context.Context) (*backend, error) {
		b, err := connect(ctx)
		if b != nil {
			b.st = os_
		}
		return b, err
	}
	w.rn.st = os_
	if err := os.MkdirAll(filepath.Join(w.d.p.Root, "proc/sys/fs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.d.p.Root, "proc/sys/fs/file-max"), []byte("1000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return w, oa, os_
}

// round runs the round's ensures alone, on the store's fakes.
func round(w *world, os_ *opsStore) {
	w.d.st, w.d.rn = os_, w.rn
	w.d.ensurePlatform(context.Background(), nil)
	w.d.roundFunctions(context.Background()) // its own step, after the platform's
}

func TestEnsurePlatform_OrderOfTheNewEnsures(t *testing.T) {
	w, _, os_ := opsWorld(t, "", "db")
	round(w, os_)
	want := []string{"EnsureControlPlaneDB", "EnsureDashboard", "EnsureGateway", "EnsureProxy", "EnsureEgressNetwork", "EnsurePlatformDB", "EnsurePooler", "EnsureServices", "RoundFunctions"}
	if got := w.c.all(); !slices.Equal(got, want) {
		t.Errorf("the round's ensures %q, want %q", got, want)
	}
}

func TestStart_WithoutLabelNothingNewButTheSocketAndTheEgressNetwork(t *testing.T) {
	w, _, os_ := opsWorld(t, "", "")
	w.start()
	eventually(t, 5*time.Second, "the first round", func() bool { return w.c.count("EnsureGateway") >= 2 })
	eventually(t, 5*time.Second, "the round's egress ensure", func() bool { return w.c.count("EnsureEgressNetwork") >= 2 })
	for _, c := range []string{"EnsurePlatformDB", "EnsurePooler", "StopPooler"} { // EnsureProxy is called on every node: the agent decides
		if w.c.count(c) != 0 {
			t.Errorf("%s called on a node without a pooler label", c)
		}
	}
	if i, j := w.c.index("EnsurePlatformNetworks"), w.c.index("EnsureEgressNetwork"); i < 0 || j != i+1 {
		t.Errorf("the egress network is not ensured right after the platform networks: %q", w.c.all())
	}
	os_.mu.Lock()
	defer os_.mu.Unlock()
	if len(os_.hold)+len(os_.abort) != 0 {
		t.Errorf("slice holds set on a node without a pooler label: %v %v", os_.hold, os_.abort)
	}
}

func TestRepair_PoolerAndPlatformDBAreEnsured(t *testing.T) {
	w, oa, os_ := opsWorld(t, "", "db")
	oa.pdbErr = errors.New("not up yet")
	round(w, os_)
	if w.c.count("EnsurePlatformDB") != 1 || w.c.count("EnsurePooler") != 0 {
		t.Fatalf("a round whose platform database failed: %q, want no pooler ensure", w.c.all())
	}
	oa.pdbErr = nil
	round(w, os_)
	round(w, os_)
	if w.c.count("EnsurePlatformDB") != 3 || w.c.count("EnsurePooler") != 2 {
		t.Errorf("repair rounds: %q, want both ensured each round once the database was", w.c.all())
	}
	// Once ensured, a later failure of the database does not hold the pooler.
	oa.pdbErr = errors.New("restarting")
	round(w, os_)
	if w.c.count("EnsurePooler") != 3 {
		t.Errorf("after one success the pooler is ensured every round: %q", w.c.all())
	}
}

func TestContainment_StopsThePoolerBesideTheTenantsAndTheRoundDoesNotStartIt(t *testing.T) {
	w, oa, _ := opsWorld(t, "", "db")
	// In parallel: each stop waits for the other to have begun, so neither
	// order of two stops run one after the other passes.
	tenants, pooler := make(chan struct{}), make(chan struct{})
	var once, ponce sync.Once
	oa.stopAll = func() {
		once.Do(func() { close(tenants) })
		select {
		case <-pooler:
		case <-time.After(2 * time.Second):
			t.Error("the tenants' stop ran alone: the pooler's was not under way")
		}
	}
	oa.stopPooler = func() {
		ponce.Do(func() { close(pooler) })
		select {
		case <-tenants:
		case <-time.After(5 * time.Second):
			t.Error("the pooler's stop ran alone: the tenants' was not under way")
		}
	}
	w.nftCheckErr = func(int) error { return errors.New("tables wrong") }
	tick := make(chan time.Time)
	w.d.ticks = tick
	w.start()
	// The two stops run side by side: either may be recorded first.
	eventually(t, 5*time.Second, "the containment stop", func() bool {
		return w.c.count("StopPooler") >= 1 && w.c.count("StopAllTenants") >= 1
	})
	// Every drift tick while the flag is set stops both again.
	for n := 2; n <= 3; n++ {
		tick <- time.Now()
		eventually(t, 5*time.Second, "a repeated stop", func() bool { return w.c.count("StopPooler") >= n })
	}
	if w.c.count("EnsurePooler")+w.c.count("EnsurePlatformDB") != 0 {
		t.Errorf("the round ensured the pooler on a node not contained: %q", w.c.all())
	}
}

func TestRound_PoolerFoundExitedIsPaged(t *testing.T) {
	w, oa, os_ := opsWorld(t, "", "db")
	results := map[int]struct {
		ended bool
		err   error
	}{1: {true, nil}, 2: {false, nil}, 3: {true, nil}, 4: {true, errors.New("start failed")}}
	oa.poolerRes = func(n int) (bool, error) { r := results[n]; return r.ended, r.err }
	logs := captureLogs(t)
	round(w, os_) // the first ensure after the start: a log line
	if a := os_.alerted(); len(a) != 0 || !strings.Contains(logs.String(), "found exited at its first ensure") {
		t.Fatalf("first round: alerts %q, log %q", a, logs.String())
	}
	round(w, os_) // not ended: nothing
	if a := os_.alerted(); len(a) != 0 {
		t.Fatalf("a pooler that runs: alerts %q", a)
	}
	round(w, os_)
	round(w, os_) // ended, and its restart failed: still paged
	if a := os_.alerted(); !slices.Equal(a, []string{"node pooler-ended page", "node pooler-ended page"}) {
		t.Errorf("alerts %q, want two pages", a)
	}
}

// After a reboot the platform database may fail its first round: the pooler's
// first ensure then comes in a later round, and is still the one that cannot
// tell a reboot from a crash.
func TestRound_PoolerFoundExitedAtItsFirstEnsureInALaterRoundIsNotPaged(t *testing.T) {
	w, oa, os_ := opsWorld(t, "", "db")
	oa.poolerRes = func(n int) (bool, error) { return true, nil }
	oa.pdbErr = errors.New("not up yet")
	round(w, os_)
	round(w, os_)
	oa.pdbErr = nil
	round(w, os_) // the third round, the pooler's first ensure
	if a := os_.alerted(); w.c.count("EnsurePooler") != 1 || len(a) != 0 {
		t.Fatalf("the first ensure, in the third round: %d ensures, alerts %q; want one and no page", w.c.count("EnsurePooler"), a)
	}
	round(w, os_) // control: the next one is paged
	if a := os_.alerted(); !slices.Equal(a, []string{"node pooler-ended page"}) {
		t.Errorf("control: the second ensure found it exited: alerts %q, want one page", a)
	}
}

func TestRound_EnsuresTheProxyOnAPoolerNodeWithoutAStudioDomain(t *testing.T) {
	// One caller on every kind of node (the agent decides whether the node runs
	// the proxy); where the node has a pooler label every listed project carries
	// its specification's allowance.
	for _, c := range []struct{ domain, label string }{{"", ""}, {"studio.test", ""}, {"", "db"}, {"studio.test", "db"}} {
		t.Run(fmt.Sprintf("domain=%q label=%q", c.domain, c.label), func(t *testing.T) {
			w, oa, os_ := opsWorld(t, c.domain, c.label)
			at := func(i int) *int { return &i }
			for i, st := range []string{"active", "provisioning", "restarting", "restoring", "deleting", "deleted", "purged", "aborted"} {
				ref := refN(i + 1)
				os_.add(ref, st)
				os_.mu.Lock()
				p := os_.projects[ref]
				p.SubnetIndex = at(i)
				if i == 1 {
					p.Config.GUC = map[string]string{"max_connections": "200"}
				}
				os_.projects[ref] = p
				os_.mu.Unlock()
			}
			os_.add(refN(20), "provisioning") // not placed yet
			round(w, os_)
			if n := w.c.count("EnsureProxy"); n != 1 {
				t.Fatalf("EnsureProxy called %d times in a round, want once", n)
			}
			got := map[string]int{}
			for _, s := range oa.listed[0] {
				got[s.Ref] = s.PoolerAllowance
			}
			want := map[string]int{refN(1): 0, refN(2): 0, refN(3): 0, refN(4): 0}
			if c.label != "" {
				want = map[string]int{refN(1): 70, refN(2): 150, refN(3): 70, refN(4): 70}
			}
			if !maps.Equal(got, want) || oa.listErr != nil {
				t.Errorf("the list %v (%v), want the placed projects that are not deleting or later with %v", got, oa.listErr, want)
			}
			if w.c.count("TryLockRef:") != 0 {
				t.Errorf("the list took a project's lock: %q", w.c.all())
			}
			if c.label == "" {
				return
			}
			// A configuration that holds no connection count fails the whole list.
			os_.mu.Lock()
			p := os_.projects[refN(3)]
			p.Config.GUC = map[string]string{"max_connections": "many"}
			os_.projects[refN(3)] = p
			os_.mu.Unlock()
			round(w, os_)
			if len(oa.listed) != 2 || oa.listed[1] != nil || oa.listErr == nil {
				t.Errorf("a project without a connection count: list %v (%v), want an error and no list", oa.listed[1:], oa.listErr)
			}
		})
	}
}

func TestStart_SliceHoldsOnAPoolerNode(t *testing.T) {
	dp := time.Duration(dashcfg.Limits.SliceHoldSecs) * time.Second
	for _, c := range []struct {
		domain, label string
		hold, abort   []time.Duration
	}{
		{"", "db", []time.Duration{poolcfg.SliceHold}, []time.Duration{poolcfg.SliceHold}},
		{"studio.test", "db", []time.Duration{max(dp, poolcfg.SliceHold)}, []time.Duration{poolcfg.SliceHold}},
		{"", "", nil, nil},
	} {
		w, _, os_ := opsWorld(t, c.domain, c.label)
		w.d.st = os_
		w.d.startOps(context.Background())
		if !slices.Equal(os_.hold, c.hold) || !slices.Equal(os_.abort, c.abort) {
			t.Errorf("domain %q label %q: holds %v and %v, want %v and %v", c.domain, c.label, os_.hold, os_.abort, c.hold, c.abort)
		}
	}
	// Before the worker can run: the start's order puts it before Run.
	w, _, os_ := opsWorld(t, "", "db")
	w.start()
	eventually(t, 5*time.Second, "the worker", func() bool { return w.rn.running.Load() })
	os_.mu.Lock()
	defer os_.mu.Unlock()
	if len(os_.hold) != 1 || len(os_.allocs) != 1 {
		t.Errorf("at the worker's start: holds %v, allocations %v", os_.hold, os_.allocs)
	}
}

func TestStart_WritesTheNodesAllowanceAndTwentyEightDefaultProjectsAreAdmitted(t *testing.T) {
	_, cfg, st := realStore(t, false)
	ctx := context.Background()
	c, err := dbConn(cpdb.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	alloc := func() (n int) {
		t.Helper()
		if err := c.QueryRow(ctx, "select conn_alloc from node").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if alloc() != 2128 {
		t.Fatalf("the migration's default %d", alloc())
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "proc/sys/fs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "proc/sys/fs/file-max"), []byte("9223372036854775807\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d := newDaemon(nodecfg.Paths{Root: root}, nil)
	d.cfg, d.st = cfg, st
	d.startOps(ctx)
	if alloc() != 2144 {
		t.Fatalf("after the start conn_alloc is %d, want 2,144", alloc())
	}
	for i := range 28 {
		activeProject(t, st, refN(100+i))
	}
	_, err = st.CreateProject(ctx, store.NewProject{Ref: refN(200), Name: "demo",
		Config: store.ProjectConfig{DiskQuotaMB: 8192, MemMB: 512, GUC: map[string]string{}}, Params: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Place(ctx, refN(200))
	if want := "admission ceiling reached: 28 projects hold 2016 of the node's 2144 connections through the proxy; a project needs 72"; !errors.Is(err, store.ErrNodeFull) || !strings.Contains(err.Error(), want) {
		t.Errorf("the 29th: %v, want %q", err, want)
	}
	// The node file's figure, where it gives one.
	d.cfg.ProxyMaxConns = 4000
	d.startOps(ctx)
	if alloc() != 4000 {
		t.Errorf("conn_alloc %d, want the node file's 4,000", alloc())
	}
	if _, err := st.Place(ctx, refN(200)); err != nil {
		t.Errorf("control: with the larger ceiling the 29th is placed: %v", err)
	}
}

func TestHalfFileMax(t *testing.T) {
	root := t.TempDir()
	if _, err := halfFileMax(root); err == nil {
		t.Error("an absent file: no error")
	}
	if err := os.MkdirAll(filepath.Join(root, "proc/sys/fs"), 0o755); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]int64{"9223372036854775807\n": 4611686018427387903, "1000\n": 500, "x\n": -1, "1\n": -1, "-4\n": -1} {
		os.WriteFile(filepath.Join(root, "proc/sys/fs/file-max"), []byte(in), 0o644)
		n, err := halfFileMax(root)
		if (want < 0) != (err != nil) || (err == nil && n != want) {
			t.Errorf("%q: %d %v, want %s", in, n, err, strconv.FormatInt(want, 10))
		}
	}
}

func (s *opsStore) ClearAlert(_ context.Context, subject, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleared = append(s.cleared, subject+" "+code)
	return nil
}

// TestRound_ConvergersAtTheirPlaces: the first place before anything of the
// round, the last after the runtimes' round and the projects; on a node not
// contained the first place runs and nothing after it.
func TestRound_ConvergersAtTheirPlaces(t *testing.T) {
	w, _, os_ := opsWorld(t, "", "db")
	w.d.st, w.d.rn = os_, w.rn
	w.d.conv = &reconcile.Convergers{}
	w.d.conv.Add(reconcile.Converger{Name: "f", Run: func(context.Context, bool) error { w.c.add("first"); return nil }})
	w.d.conv.Add(reconcile.Converger{Name: "l", Last: true, Run: func(context.Context, bool) error { w.c.add("last"); return nil }})
	w.d.ensureActive(context.Background())
	all := w.c.all()
	if len(all) < 3 || all[0] != "first" || all[len(all)-1] != "last" || !slices.Contains(all, "RoundFunctions") {
		t.Fatalf("the round %q", all)
	}
	resetCalls(w.c)
	w.ag.failed.Store(true)
	w.d.ensureActive(context.Background())
	if all := w.c.all(); !slices.Equal(all, []string{"first"}) {
		t.Fatalf("not contained: %q", all)
	}
}

// TestRound_ALiveListThatCannotBeReadIsAlerted: the node alert while it
// fails, cleared at the next list read whole.
func TestRound_ALiveListThatCannotBeReadIsAlerted(t *testing.T) {
	w, _, os_ := opsWorld(t, "", "db")
	w.d.st = os_
	w.d.rn = nil // the list is read through the worker: not open
	if _, err := w.d.liveChecked(context.Background()); err == nil {
		t.Fatal("no error")
	}
	w.d.rn = w.rn
	if _, err := w.d.liveChecked(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := os_.alerted(); !slices.Equal(got, []string{"node live-list-failed warn"}) || !slices.Equal(os_.cleared, []string{"node live-list-failed"}) {
		t.Fatalf("alerts %q, cleared %q", got, os_.cleared)
	}
}

// TestNodeCheck_AlertsRowSaysWhereAlertsGo: with no destination the row
// says plainly that alerts stay in the store and the log; with one, its
// scheme and host only.
func TestNodeCheck_AlertsRowSaysWhereAlertsGo(t *testing.T) {
	w, _, os_ := opsWorld(t, "", "db")
	w.d.st = os_
	d := w.d
	d.be = &backend{alertDecl: func() (alert.Declaration, bool, error) { return alert.Declaration{}, false, nil }}
	rows := w.d.alertRows(context.Background())
	if len(rows) != 1 || rows[0].Name != "alerts" || !rows[0].OK ||
		!strings.Contains(rows[0].Detail, "no destination declared: alerts stay rows in the store and lines in the daemon's log") {
		t.Fatalf("rows %+v", rows)
	}
	w.d.be.alertDecl = func() (alert.Declaration, bool, error) {
		return alert.Declaration{URL: "https://hooks.example.test:8443/p/tokenvalue?k=v"}, true, nil
	}
	rows = w.d.alertRows(context.Background())
	if d := rows[0].Detail; !strings.Contains(d, "sent to https://hooks.example.test:8443") || strings.Contains(d, "tokenvalue") {
		t.Fatalf("detail %q", d)
	}
}

// TestRunAlerts_StartsTheLoopAndTheSenderOnce: each of the two is started
// once, and neither where the backend has none.
func TestRunAlerts_StartsTheLoopAndTheSenderOnce(t *testing.T) {
	d := &daemon{be: &backend{loop: reconcile.New(nil, nil, nil, nodecfg.Config{}, nodecfg.Paths{}),
		alerts: alert.NewSender(nil, "n", nil)}}
	n := 0
	d.runAlerts(context.Background(), func(func()) { n++ })
	if n != 2 {
		t.Fatalf("%d started, want the loop and the sender", n)
	}
	d.be, n = &backend{}, 0
	d.runAlerts(context.Background(), func(func()) { n++ })
	if n != 0 {
		t.Fatalf("%d started without either", n)
	}
}

// TestRound_TheProxyAndTheServicesReadTheCheckedList: both rounds take the
// live list through liveChecked, so a list that cannot be read is the node
// alert from either.
func TestRound_TheProxyAndTheServicesReadTheCheckedList(t *testing.T) {
	w, _, os_ := opsWorld(t, "", "db")
	w.d.st, w.d.rn = os_, nil // the list is read through the worker: not open
	w.d.ensurePlatform(context.Background(), nil)
	if w.c.count("EnsureProxy") != 1 || w.c.count("EnsureServices") != 1 {
		t.Fatalf("the round %q", w.c.all())
	}
	if got := os_.alerted(); !slices.Equal(got, []string{"node live-list-failed warn", "node live-list-failed warn"}) {
		t.Fatalf("alerts %q: want one from each round", got)
	}
}

// alertListStore is opsStore with open alert rows to list.
type alertListStore struct {
	*opsStore
	open []store.Alert
}

func (s alertListStore) OpenAlerts(context.Context, string) ([]store.Alert, error) {
	return s.open, nil
}

// TestNodeCheck_AlertsRowNamesAtMost32: the row names 32 rows and counts the
// rest.
func TestNodeCheck_AlertsRowNamesAtMost32(t *testing.T) {
	w, _, os_ := opsWorld(t, "", "db")
	st := alertListStore{opsStore: os_}
	for i := range 40 {
		st.open = append(st.open, store.Alert{Subject: refN(i + 1), Code: "host-check-failed"})
	}
	w.d.st = st
	d := w.d
	d.be = &backend{alertDecl: func() (alert.Declaration, bool, error) { return alert.Declaration{}, false, nil }}
	det := w.d.alertRows(context.Background())[0].Detail
	if n := strings.Count(det, "host-check-failed "); n != 32 || !strings.Contains(det, "40 open: ") || !strings.Contains(det, "and 8 more") {
		t.Fatalf("%d named: %s", n, det)
	}
}
