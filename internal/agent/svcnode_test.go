package agent

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/pgcap"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// ───────── fixture ─────────

const svcTestImage = "svc-test-image:1"

// svcFix is a dashboard test node whose two shared services are described
// by the test (their containers and rounds), with their image in the store.
type svcFix struct {
	*proxyFix
	env    map[string]map[string]string // container name → the environment its description gives
	rounds []string                     // "storage 2" for a round of Storage given two specifications
}

func newSvcFix(t *testing.T) *svcFix {
	t.Helper()
	x := &svcFix{proxyFix: newProxyFix(t, "studio.test"), env: map[string]map[string]string{}}
	x.f.mu.Lock()
	x.f.images[svcTestImage] = "sha256:" + strings.Repeat("5", 64)
	x.f.mu.Unlock()
	// The platform database a service in use needs: the initdb task leaves a
	// database and exits 0; the provisioning session succeeds.
	onRun := x.f.onRun
	x.f.onRun = func(args []string, stdin []byte) (string, error, bool) {
		switch {
		case args[0] == "run" && flagValue(args, "--name") == pdbTask:
			os.WriteFile(filepath.Join(pdbDirOf(x.a), "data", "PG_VERSION"), []byte("17\n"), 0o600)
		case args[0] == "inspect" && clLast(args) == pdbTask:
			return "exited 0\n", nil, true
		}
		return onRun(args, stdin)
	}
	logs := dockerRunOutput
	t.Cleanup(swap(&dockerRunOutput, func(ctx context.Context, args ...string) (string, string, error) {
		if args[len(args)-1] == pdbTask {
			return "", "", nil
		}
		return logs(ctx, args...)
	}))
	t.Cleanup(swap(&cpPoll, time.Millisecond))
	t.Cleanup(swap(&pdbProvision, func(context.Context, string, []pdbRegistry) error { return nil }))
	t.Cleanup(swap(&loadKEK, func(string) (secrets.KEK, error) { return secrets.KEK{7}, nil }))
	saved := slices.Clone(sharedSvcs)
	t.Cleanup(func() { sharedSvcs = saved })
	sa := svccfg.Static(x.a.cfg)
	for i := range sharedSvcs {
		v := &sharedSvcs[i]
		name, role, addr, mandatory := v.name, v.role, sa.Storage, svccfg.StorageEnv
		if role == "realtime" {
			addr, mandatory = sa.Realtime, svccfg.RealtimeEnv
		}
		env := map[string]string{}
		for _, n := range mandatory {
			env[n] = "value-of-" + strings.ToLower(n)
		}
		x.env[name] = env
		v.container = func(*Agent, context.Context) (svcContainer, error) {
			return svcContainer{Name: name, Role: role, Image: svcTestImage, UID: 65520, Addr: addr, MemMB: 256, Pids: 64,
				Env: x.env[name], Mandatory: mandatory}, nil
		}
		v.round = func(_ *Agent, _ context.Context, specs []Spec) error {
			x.rounds = append(x.rounds, role+" "+strconv.Itoa(len(specs)))
			return nil
		}
	}
	return x
}

func (x *svcFix) ensureSvc(t *testing.T, live ...Spec) {
	t.Helper()
	if err := x.a.EnsureServices(context.Background(), listed(live)); err != nil {
		t.Fatal(err)
	}
}

func withStorage(s Spec) Spec   { s.Storage = &StorageSpec{}; return s }
func withRealtime(s Spec) Spec  { s.Realtime = &RealtimeSpec{}; return s }
func withFunctions(s Spec) Spec { s.Functions = &FunctionsSpec{}; return s }

// ───────── the proxy's classes ─────────

// The table holds meta and both service classes on every node, each service
// class with its service's static address as its one peer, its port range,
// a response window and its caps; realtime alone has a stream window, of one
// connection a project. The ceiling is meta's part and each service class's
// terms at the projects it is sized for, and a full node of projects with
// both services fits it and the memory rule.
func TestProxyTable_ServiceClasses(t *testing.T) {
	x := newProxyFix(t, "studio.test")
	tb, err := x.a.renderProxyTable(x.ad)
	if err != nil {
		t.Fatal(err)
	}
	sa := svccfg.Static(x.a.cfg)
	var names []string
	for _, c := range tb.Classes {
		names = append(names, c.Name)
	}
	if !slices.Equal(names, []string{"meta", "realtime", "storage"}) {
		t.Fatalf("classes %q", names)
	}
	l := dashcfg.Limits
	for _, k := range []struct {
		c      pgcap.Class
		peer   netip.Addr
		base   int
		stream bool
	}{{tb.Classes[1], sa.Realtime, svccfg.RealtimePortBase, true}, {tb.Classes[2], sa.Storage, svccfg.StoragePortBase, false}} {
		c := k.c
		if !slices.Equal(c.Peers, []netip.Addr{k.peer}) || c.PortBase != k.base {
			t.Errorf("%s: peers %v at %d, want [%v] at %d", c.Name, c.Peers, c.PortBase, k.peer, k.base)
		}
		if c.Window != pgcap.WindowResponse || c.WindowBytes != 12<<20 || c.MessageBytes != 4<<20 {
			t.Errorf("%s: window %s of %d, message cap %d", c.Name, c.Window, c.WindowBytes, c.MessageBytes)
		}
		if c.ConnsPerPeer != 0 || c.CancelsPerPeer != 0 || c.WallMS != 0 || c.DropNotices {
			t.Errorf("%s: a per-peer cap, a wall clock or dropped notices: %+v", c.Name, c)
		}
		if c.ScramIterMin != 4096 || c.ScramIterMax != 4096 {
			t.Errorf("%s: iterations %d to %d, want the platform's own count both", c.Name, c.ScramIterMin, c.ScramIterMax)
		}
		if got := c.Stream != nil && c.Stream.ConnsPerProject == 1; got != k.stream || (!k.stream && c.Stream != nil) {
			t.Errorf("%s: stream window %+v", c.Name, c.Stream)
		}
	}
	// 80 + 28 × (15 + 2) + 16 + 28 × (10 + 2) + 16
	if tb.MaxConns != 924 {
		t.Errorf("ceiling %d, want 924", tb.MaxConns)
	}
	full := tb
	full.Slices = map[string]map[string]int{}
	for i := range l.ProxyProjects {
		full.Slices[strconv.Itoa(i)] = x.a.proxyAllowance(tb, withStorage(withRealtime(x.spec(i))))
	}
	if _, err := x.a.proxyTableBytes(full); err != nil {
		t.Fatalf("a full node of projects with both services: %v", err)
	}
	// The allowances are a placement resource: one project more with
	// Realtime is refused by the ceiling; with neither service it is not.
	more := full
	more.Slices = cloneSlices(full.Slices)
	more.Slices["28"] = x.a.proxyAllowance(tb, x.spec(28))
	if _, err := x.a.proxyTableBytes(more); err != nil {
		t.Fatalf("one more project without a service: %v", err)
	}
	more.Slices["28"] = x.a.proxyAllowance(tb, withRealtime(x.spec(28)))
	if _, err := x.a.proxyTableBytes(more); err == nil || !strings.Contains(err.Error(), "max_conns") {
		t.Errorf("one more project with Realtime: %v, want the ceiling's refusal", err)
	}
	// A configuration on which svccfg cannot state Realtime's address: the
	// class is left out, the rest is the same.
	x.a.cfg.GatewayIP = sa.Realtime.String()
	tb2, err := x.a.renderProxyTable(x.ad)
	if err != nil {
		t.Fatal(err)
	}
	if len(tb2.Classes) != 2 || tb2.Classes[1].Name != "storage" || tb2.MaxConns != 924-28*17-16 {
		t.Errorf("without Realtime's address: %d classes, ceiling %d", len(tb2.Classes), tb2.MaxConns)
	}
}

// Enabling or disabling a service rewrites the slice's allowances only:
// the proxy's container, its label and its attachments stay.
func TestProxyLabel_UnchangedByEnableAndDisable(t *testing.T) {
	x := newProxyFix(t, "studio.test")
	a, b := x.project(3), x.project(7)
	x.ensure(t, a, b)
	label := x.ctr().Labels[labelConfig]
	id := x.ctr().ID
	x.f.resetLog()
	x.ensure(t, withStorage(withRealtime(a)), b)
	if got := x.slices(t); got != `{"3":{"meta":5,"realtime":15,"storage":10},"7":{"meta":5}}` {
		t.Errorf("enabled: slices %s", got)
	}
	x.ensure(t, a, withStorage(b))
	if got := x.slices(t); got != `{"3":{"meta":5},"7":{"meta":5,"storage":10}}` {
		t.Errorf("one disabled, one enabled: slices %s", got)
	}
	x.ensure(t, a, b)
	if got := x.slices(t); got != `{"3":{"meta":5},"7":{"meta":5}}` {
		t.Errorf("disabled: slices %s", got)
	}
	if c := x.ctr(); c.ID != id || c.Labels[labelConfig] != label {
		t.Errorf("the proxy was made again: id %s label %s", c.ID, c.Labels[labelConfig])
	}
	for _, e := range x.events() {
		if !strings.HasPrefix(e, "table ") {
			t.Errorf("an enable or a disable did more than write the table: %q", x.events())
			break
		}
	}
	// Control: the same calls do change the container when its shape changes.
	dashcfg.Limits.Proxy.MaxConns++
	x.ensure(t, a, b)
	if x.ctr().ID == id {
		t.Error("a changed ceiling did not make the proxy again: the label check above proves nothing")
	}
}

// ───────── the service round ─────────

// An error of the list is returned before anything is touched: no Docker
// call that changes something, no table, no env file.
func TestEnsureServices_ListErrorChangesNothing(t *testing.T) {
	x := newSvcFix(t)
	boom := errors.New("listing failed")
	// A shared container in use: a list that failed must not read as "nobody
	// uses it".
	x.ensureSvc(t, withStorage(x.project(3)))
	x.f.resetLog()
	x.pmu.Lock()
	x.tables = nil
	x.pmu.Unlock()
	x.rounds = nil
	err := x.a.EnsureServices(context.Background(), func(context.Context) ([]Spec, error) { return nil, boom })
	if !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
	if m := x.f.mutations(); len(m) != 0 || len(x.tables) != 0 || len(x.rounds) != 0 {
		t.Errorf("changed with a failed list: %q, tables %q, rounds %q", m, x.tables, x.rounds)
	}
	if x.f.ctrs[svccfg.StorageName] == nil {
		t.Error("sp-storage removed after a failed list")
	}
	if _, err := os.Stat(x.a.svcEnvFile(svccfg.StorageName)); err != nil {
		t.Errorf("env file: %v", err)
	}
	// Control: the same call with a list that holds no Storage project does act.
	x.ensureSvc(t, x.project(3))
	if x.f.ctrs[svccfg.StorageName] != nil {
		t.Error("nothing changed with a list either")
	}
	// A nil list is refused.
	if err := x.a.EnsureServices(context.Background(), nil); err == nil {
		t.Error("a nil list was accepted")
	}
}

// A shared container exists while one live project uses its service and is
// removed, with its env file, when none does; a container of that name that
// is not the platform's is left, and is an error.
func TestEnsureServices_UnusedSharedContainerRemoved(t *testing.T) {
	x := newSvcFix(t)
	a, b := x.project(3), x.project(7)
	x.ensureSvc(t, withStorage(a), b)
	st := x.f.ctrs[svccfg.StorageName]
	if st == nil || !st.Running || st.Labels[labelRole] != "storage" {
		t.Fatalf("sp-storage: %+v", st)
	}
	if _, ok := x.f.ctrs[svccfg.RealtimeName]; ok {
		t.Error("sp-realtime made while no project uses Realtime")
	}
	fi, err := os.Stat(x.a.svcEnvFile(svccfg.StorageName))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("env file: %v %v", fi, err)
	}
	// The round does not write the proxy's table: the proxy's own ensure, on
	// the same list, does, once a round.
	if len(x.tables) != 0 {
		t.Errorf("the service round wrote the proxy's table %d times", len(x.tables))
	}
	if !slices.Equal(x.rounds, []string{"storage 2"}) {
		t.Errorf("rounds %q, want Storage's alone, given every live project", x.rounds)
	}
	// Another project still uses it: kept.
	x.f.resetLog()
	x.ensureSvc(t, a, withStorage(b))
	if x.f.ctrs[svccfg.StorageName] == nil || x.f.ctrs[svccfg.StorageName].ID != st.ID {
		t.Error("sp-storage made again or removed while a project uses it")
	}
	// None does: removed.
	x.ensureSvc(t, a, b)
	if _, ok := x.f.ctrs[svccfg.StorageName]; ok {
		t.Error("sp-storage kept while no project uses Storage")
	}
	if _, err := os.Stat(x.a.svcEnvFile(svccfg.StorageName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("env file kept: %v", err)
	}
	// Not the platform's: left, and an error.
	x.f.ctr(fakeCtr{Name: svccfg.StorageName, Running: true})
	if err := x.a.EnsureServices(context.Background(), listed([]Spec{a, b})); err == nil || !strings.Contains(err.Error(), "not the platform's") {
		t.Errorf("a foreign sp-storage: %v", err)
	}
	if _, ok := x.f.ctrs[svccfg.StorageName]; !ok {
		t.Error("a foreign sp-storage was removed")
	}
}

// The services' round never starts or removes a function runtime: the
// daemon's round keeps them in a step of its own. Control: the same round
// with a project with Storage does its part.
func TestEnsureServices_LeavesTheRuntimesAlone(t *testing.T) {
	x := newSvcFix(t)
	x.f.ctr(fakeCtr{Name: "fn-0123456789abcdef", Running: true, Labels: map[string]string{"supapace.role": "fn", "supapace.ref": "aaaaaaaaaa0123456789"}})
	x.f.resetLog()
	x.ensureSvc(t, withFunctions(x.project(3)))
	for _, m := range x.f.mutations() {
		if strings.Contains(m, "fn-") {
			t.Errorf("the services' round touched a runtime: %s", m)
		}
	}
	if _, ok := x.f.ctrs["fn-0123456789abcdef"]; !ok {
		t.Error("a runtime was removed by the services' round")
	}
}

// ───────── the frame ─────────

// A description that lacks a mandatory setting, names a forbidden one or
// holds a malformed one is refused before anything is written.
func TestSvcContainer_RefusedBeforeAnythingIsWritten(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(env map[string]string)
		want string
	}{
		{"missing", func(env map[string]string) { delete(env, "DB_ENC_KEY_GCM") }, "mandatory setting DB_ENC_KEY_GCM"},
		{"empty", func(env map[string]string) { env["BIND_IP"] = "" }, "mandatory setting BIND_IP"},
		{"forbidden", func(env map[string]string) { env["DB_ENC_KEY"] = "x" }, "DB_ENC_KEY must not be set"},
		{"line break", func(env map[string]string) { env["SLOT_NAME_SUFFIX"] = "a\nDB_ENC_KEY=x" }, "control character"},
		{"name", func(env map[string]string) { env["lower"] = "x" }, "not an environment name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newSvcFix(t)
			tc.mod(x.env[svccfg.RealtimeName])
			x.project(3)
			err := x.a.EnsureServices(context.Background(), listed([]Spec{withRealtime(x.spec(3))}))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			if _, ok := x.f.ctrs[svccfg.RealtimeName]; ok {
				t.Error("created")
			}
			if _, err := os.Stat(x.a.svcEnvFile(svccfg.RealtimeName)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("env file written: %v", err)
			}
		})
	}
	// Control: the description as given is created.
	x := newSvcFix(t)
	x.ensureSvc(t, withRealtime(x.project(3)))
	if c := x.f.ctrs[svccfg.RealtimeName]; c == nil || !c.Running {
		t.Error("a complete description was not created")
	}
}

// The values reach the container through the root-only env file alone:
// neither the arguments nor the configuration label carry one. A changed
// value rewrites the file and makes the container again; unchanged, it is
// kept.
func TestSvcContainer_ValuesOnlyInTheEnvFile(t *testing.T) {
	x := newSvcFix(t)
	s := withStorage(x.project(3))
	x.ensureSvc(t, s)
	c := x.f.ctrs[svccfg.StorageName]
	argv := strings.Join(c.Argv, " ")
	for n, v := range x.env[svccfg.StorageName] {
		if strings.Contains(argv, v) || strings.Contains(c.Labels[labelConfig], v) {
			t.Errorf("the value of %s is in the arguments or the label", n)
		}
	}
	if flagValue(c.Argv, "--memory") != "256m" || flagValue(c.Argv, "--memory-swap") != "256m" || flagValue(c.Argv, "--pids-limit") != "64" {
		t.Errorf("limits %q", c.Argv)
	}
	if flagValue(c.Argv, "--env-file") != x.a.svcEnvFile(svccfg.StorageName) || flagValue(c.Argv, "--user") != "65520:65520" ||
		flagValue(c.Argv, "--ip") != svccfg.Static(x.a.cfg).Storage.String() || !slices.Contains(c.Argv, "--read-only") {
		t.Errorf("argv %q", c.Argv)
	}
	b, err := os.ReadFile(x.a.svcEnvFile(svccfg.StorageName))
	if err != nil || !strings.Contains(string(b), "SERVER_HOST=value-of-server_host\n") {
		t.Fatalf("env file %q %v", b, err)
	}
	id := c.ID
	x.ensureSvc(t, s)
	if x.f.ctrs[svccfg.StorageName].ID != id {
		t.Error("made again with nothing changed")
	}
	x.env[svccfg.StorageName]["AUTH_ENCRYPTION_KEY"] = "another value"
	x.ensureSvc(t, s)
	if c := x.f.ctrs[svccfg.StorageName]; c == nil || c.ID == id {
		t.Error("a changed value did not make the container again")
	}
	if b, _ := os.ReadFile(x.a.svcEnvFile(svccfg.StorageName)); !strings.Contains(string(b), "AUTH_ENCRYPTION_KEY=another value\n") {
		t.Errorf("env file not rewritten: %q", b)
	}
}

// ───────── the node check's rows ─────────

func TestCheckSvcContainers_Rows(t *testing.T) {
	x := newSvcFix(t)
	rows := func() map[string]string {
		m := map[string]string{}
		for _, r := range x.a.CheckSvcContainers(context.Background()) {
			m[r.Name] = strconv.FormatBool(r.OK) + " " + r.Detail
		}
		return m
	}
	if r := rows(); len(r) != 0 {
		t.Errorf("rows on a node without services: %v", r)
	}
	x.ensureSvc(t, withStorage(x.project(3)))
	if r := rows(); len(r) != 1 || !strings.HasPrefix(r["svc-storage"], "true") {
		t.Errorf("a running sp-storage: %v", r)
	}
	// Caught by the restart rule.
	x.mu.Lock()
	x.restarting[svccfg.StorageName] = true
	x.mu.Unlock()
	if r := rows(); !strings.Contains(r["svc-storage"], "is restarting") {
		t.Errorf("a restarting sp-storage: %v", r)
	}
	x.mu.Lock()
	x.restarting[svccfg.StorageName] = false
	x.mu.Unlock()
	// Wanted and gone.
	x.f.mu.Lock()
	delete(x.f.ctrs, svccfg.StorageName)
	x.f.mu.Unlock()
	if r := rows(); !strings.HasPrefix(r["svc-storage"], "false") || !strings.Contains(r["svc-storage"], "absent") {
		t.Errorf("a wanted sp-storage absent: %v", r)
	}
	// Exists while nobody uses it.
	x.ensureSvc(t, x.project(3))
	x.f.ctr(fakeCtr{Name: svccfg.RealtimeName, Running: true, Labels: map[string]string{labelRole: "realtime"}})
	if r := rows(); !strings.HasPrefix(r["svc-realtime"], "false") || !strings.Contains(r["svc-realtime"], "no project") {
		t.Errorf("an unused sp-realtime: %v", r)
	}
	// Another configuration.
	x.f.mu.Lock()
	delete(x.f.ctrs, svccfg.RealtimeName)
	x.f.mu.Unlock()
	x.ensureSvc(t, withStorage(x.project(3)))
	x.f.mu.Lock()
	x.f.ctrs[svccfg.StorageName].Labels[labelConfig] = "other"
	x.f.mu.Unlock()
	if r := rows(); !strings.Contains(r["svc-storage"], "another configuration") {
		t.Errorf("another configuration: %v", r)
	}
}

// ───────── the route writer ─────────

func TestRouteRewriter_OnlyTheDaemonsWriter(t *testing.T) {
	x := newProxyFix(t, "studio.test")
	saved := routeRewriter.Load()
	t.Cleanup(func() { routeRewriter.Store(saved) })
	routeRewriter.Store(nil)
	if _, err := x.a.rewriteRoute(context.Background(), "proxy000000000000003"); err == nil {
		t.Error("no writer given, and no error")
	}
	x.a.SetRouteRewriter(nil)
	if _, err := x.a.rewriteRoute(context.Background(), "proxy000000000000003"); err == nil {
		t.Error("a nil writer given, and no error")
	}
	var got string
	x.a.SetRouteRewriter(func(_ context.Context, ref string) (bool, error) { got = ref; return true, nil })
	if ok, err := x.a.rewriteRoute(context.Background(), "proxy000000000000003"); !ok || err != nil || got != "proxy000000000000003" {
		t.Errorf("written %t, err %v, ref %q", ok, err, got)
	}
}

// A description without its address, uid, limits or image is refused, and
// so is a list holding a specification that is not one of this node's.
func TestSvcContainer_IncompleteDescriptionAndForeignSpecRefused(t *testing.T) {
	x := newSvcFix(t)
	s := withStorage(x.project(3))
	for _, mod := range []func(*svcContainer){
		func(c *svcContainer) { c.Addr = netip.Addr{} }, func(c *svcContainer) { c.UID = 0 },
		func(c *svcContainer) { c.MemMB = 0 }, func(c *svcContainer) { c.Pids = 0 }, func(c *svcContainer) { c.Image = "" },
	} {
		def, _ := sharedSvcs[0].container(x.a, context.Background())
		mod(&def)
		if err := x.a.ensureSvcContainer(context.Background(), def); err == nil {
			t.Errorf("an incomplete description was created: %+v", def)
		}
	}
	bad := s
	bad.SubnetIndex = x.a.cfg.Slices()
	if err := x.a.EnsureServices(context.Background(), listed([]Spec{bad})); err == nil || len(x.f.mutations()) != 0 {
		t.Errorf("a specification out of range: %v, changes %q", err, x.f.mutations())
	}
	// Control: the description as given, the specification as given.
	x.ensureSvc(t, s)
	if x.f.ctrs[svccfg.StorageName] == nil {
		t.Error("the complete description was not created")
	}
}

// ───────── refusals of the round and the frame ─────────

// On a node that is not contained the round is refused whole, whoever calls
// it: the list is not read, nothing is made, started or removed.
func TestEnsureServices_RefusedOnANodeThatIsNotContained(t *testing.T) {
	x := newSvcFix(t)
	s := withStorage(x.project(3))
	x.a.SetContainmentFailed(true)
	t.Cleanup(func() { x.a.SetContainmentFailed(false) })
	x.f.resetLog()
	read := false
	err := x.a.EnsureServices(context.Background(), func(context.Context) ([]Spec, error) { read = true; return []Spec{s}, nil })
	if !errors.Is(err, ErrContainment) {
		t.Fatalf("err %v, want the containment refusal", err)
	}
	if m := x.f.mutations(); read || len(m) != 0 || x.f.ctrs[svccfg.StorageName] != nil {
		t.Errorf("on a node that is not contained: list read %t, changes %q", read, m)
	}
	// Control: the same call on the same node once it is contained.
	x.a.SetContainmentFailed(false)
	x.ensureSvc(t, s)
	if c := x.f.ctrs[svccfg.StorageName]; c == nil || !c.Running {
		t.Error("contained, and sp-storage was not made")
	}
}

// A slice never names a class the table does not hold: a project with a
// service attached to a table an earlier build wrote keeps the table valid
// (the next round writes this build's), instead of having it refused whole.
func TestProxyTable_SliceNamesOnlyClassesOfTheTable(t *testing.T) {
	x := newProxyFix(t, "studio.test")
	a := x.project(3)
	x.ensure(t, a)
	old, err := x.a.renderProxyTable(x.ad)
	if err != nil {
		t.Fatal(err)
	}
	old.Classes, old.MaxConns = old.Classes[:1], dashcfg.Limits.Proxy.MaxConns // meta alone
	old.Slices = map[string]map[string]int{"3": {proxyClass: dashcfg.Limits.Proxy.ConnsPerProject}}
	if err := x.a.writeProxyTable(old); err != nil {
		t.Fatal(err)
	}
	b := withStorage(withRealtime(x.project(7)))
	if err := x.a.AttachProxy(context.Background(), b); err != nil {
		t.Fatalf("attach to a table without the service classes: %v", err)
	}
	if got := x.slices(t); got != `{"3":{"meta":5},"7":{"meta":5}}` {
		t.Errorf("slices %s", got)
	}
	// Control: this build's table gives the same project its allowances.
	x.ensure(t, a, b)
	if got := x.slices(t); got != `{"3":{"meta":5},"7":{"meta":5,"realtime":15,"storage":10}}` {
		t.Errorf("this build's table: slices %s", got)
	}
}

// The names without which a shared container is never created are its
// service's own list, whatever its description names as mandatory.
func TestSvcContainer_MandatoryNamesAreTheServicesOwn(t *testing.T) {
	x := newSvcFix(t)
	for i := range sharedSvcs {
		inner := sharedSvcs[i].container
		sharedSvcs[i].container = func(a *Agent, ctx context.Context) (svcContainer, error) {
			c, err := inner(a, ctx)
			c.Mandatory = nil
			return c, err
		}
	}
	s := withRealtime(x.project(3))
	delete(x.env[svccfg.RealtimeName], "ERL_ZFLAGS")
	err := x.a.EnsureServices(context.Background(), listed([]Spec{s}))
	if err == nil || !strings.Contains(err.Error(), "mandatory setting ERL_ZFLAGS") {
		t.Fatalf("err %v, want the missing heap cap refused", err)
	}
	if _, ok := x.f.ctrs[svccfg.RealtimeName]; ok {
		t.Error("sp-realtime made without its heap cap")
	}
	// Control: the same description with the setting.
	x.env[svccfg.RealtimeName]["ERL_ZFLAGS"] = svccfg.RealtimeZFlags
	x.ensureSvc(t, s)
	if c := x.f.ctrs[svccfg.RealtimeName]; c == nil || !c.Running {
		t.Error("the complete environment was not created")
	}
}

// A shared container is made with the platform containers' hardening, on
// the platform network alone, with nothing published, no capability, no
// other namespace and no mount it was not given.
func TestSvcContainer_HardenedOnPlatformAlone(t *testing.T) {
	x := newSvcFix(t)
	x.ensureSvc(t, withRealtime(x.project(3)))
	c := x.f.ctrs[svccfg.RealtimeName]
	if c == nil {
		t.Fatal("sp-realtime not made")
	}
	argv := c.Argv
	if i := slices.Index(argv, "--"); i >= 0 {
		argv = argv[:i]
	}
	sec := flagValues(argv, "--security-opt")
	if flagValue(argv, "--cap-drop") != "ALL" || !slices.Contains(sec, "no-new-privileges") ||
		!slices.Contains(sec, "seccomp="+x.a.seccompFile()) || !slices.Contains(argv, "--read-only") ||
		flagValue(argv, "--restart") != "unless-stopped" || flagValue(argv, "--ipc") != "private" {
		t.Errorf("hardening: %q", argv)
	}
	if n := flagValues(argv, "--network"); !slices.Equal(n, []string{platformNet}) {
		t.Errorf("networks %q, want %s alone", n, platformNet)
	}
	if flagValue(argv, "--label") != labelRole+"=realtime" || !strings.HasPrefix(flagValue(argv, "--tmpfs"), "/tmp:") {
		t.Errorf("label or tmpfs: %q", argv)
	}
	for _, a := range argv {
		for _, bad := range []string{"--privileged", "--cap-add", "--pid", "--uts", "--userns", "--device", "-p", "--publish",
			"--publish-all", "-P", "-v", "--volume", "--mount", "--volumes-from", "-e", "--env", "--add-host", "--link"} {
			if a == bad {
				t.Errorf("argument %s in %q", bad, argv)
			}
		}
		if strings.Contains(a, "docker.sock") || strings.HasPrefix(a, "--network=") || strings.HasPrefix(a, "--net") && a != "--network" {
			t.Errorf("argument %q", a)
		}
	}
}

// A container made from other values goes before the new values are
// written: when it cannot be removed the file still holds the old ones, so
// the next round sees the difference again.
func TestSvcContainer_OldContainerGoesBeforeTheNewValuesAreWritten(t *testing.T) {
	x := newSvcFix(t)
	s := withStorage(x.project(3))
	x.ensureSvc(t, s)
	id := x.f.ctrs[svccfg.StorageName].ID
	x.env[svccfg.StorageName]["AUTH_ENCRYPTION_KEY"] = "another value"
	x.f.mu.Lock()
	x.f.ctrs[svccfg.StorageName].Labels[labelRole] = "other" // not removable: not the platform's
	x.f.mu.Unlock()
	if err := x.a.EnsureServices(context.Background(), listed([]Spec{s})); err == nil {
		t.Fatal("a container that cannot be removed, and no error")
	}
	if b, _ := os.ReadFile(x.a.svcEnvFile(svccfg.StorageName)); strings.Contains(string(b), "another value") {
		t.Error("the new values were written while the container made from the old ones is still there")
	}
	// Control: removable again, it is made again from the new values.
	x.f.mu.Lock()
	x.f.ctrs[svccfg.StorageName].Labels[labelRole] = "storage"
	x.f.mu.Unlock()
	x.ensureSvc(t, s)
	b, _ := os.ReadFile(x.a.svcEnvFile(svccfg.StorageName))
	if c := x.f.ctrs[svccfg.StorageName]; c == nil || c.ID == id || !strings.Contains(string(b), "another value") {
		t.Error("not made again from the new values")
	}
}
