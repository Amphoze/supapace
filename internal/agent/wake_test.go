package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// wkAgent is a running, served project: its PostgREST up, its route
// active, a gateway at the route file's generation once lag health calls
// have answered one behind it, and a probe that passes.
func wkAgent(t *testing.T, lag int32) (*Agent, *fakeHost, Spec, *atomic.Int32) {
	t.Helper()
	a, f, s := prAgent(t, 14)
	prRunning(t, a, f, s)
	r := a.RouteFor(s, "active")
	if _, err := a.SetRoute(context.Background(), s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	prGateway(t, a, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		gen := prReadRoutes(t, a).Generation
		if calls.Add(1) <= lag {
			gen--
		}
		fmt.Fprintf(w, `{"generation":%d}`, gen)
	}))
	t.Cleanup(swap(&wakePoll, time.Millisecond))
	t.Cleanup(swap(&restReady, func(context.Context, string) error { return nil }))
	f.resetLog()
	return a, f, s, &calls
}

func routeState(t *testing.T, a *Agent, ref string) string {
	t.Helper()
	st, err := a.RouteState(ref)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestSleep_RouteAsleepBeforeTheContainerStops(t *testing.T) {
	a, f, s, calls := wkAgent(t, 3)
	var atStop []string
	f.before = func(args []string) {
		if len(args) > 0 && args[0] == "stop" {
			atStop = append(atStop, routeState(t, a, s.Ref), fmt.Sprint(calls.Load()))
		}
	}
	if err := a.SleepPostgREST(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	// Three answers one generation behind, the fourth at it: only then the stop.
	if !slices.Equal(atStop, []string{"asleep", "4"}) {
		t.Fatalf("at the stop: route and gateway calls %q, want asleep after 4", atStop)
	}
	if m := f.mutations(); !slices.Equal(m, []string{"docker stop -t 10 -- postgrest-" + s.Ref, "docker rm -- postgrest-" + s.Ref}) {
		t.Fatalf("mutations: %q", m)
	}
	if routeState(t, a, s.Ref) != "asleep" || f.ctrs["postgrest-"+s.Ref] != nil {
		t.Fatal("not asleep with its container gone")
	}
}

// A gateway that never reaches the generation: the container keeps running
// (stopping it would leave the gateway forwarding to nothing).
func TestSleep_GatewayBehindStopsNothing(t *testing.T) {
	a, f, s, _ := wkAgent(t, 1<<30)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := a.SleepPostgREST(ctx, s); err == nil {
		t.Fatal("sleep succeeded with the gateway behind")
	}
	if m := f.mutations(); len(m) != 0 || f.ctrs["postgrest-"+s.Ref] == nil {
		t.Fatalf("mutations %q; container present %v", m, f.ctrs["postgrest-"+s.Ref] != nil)
	}
	if routeState(t, a, s.Ref) != "asleep" {
		t.Fatal("route not asleep")
	}
}

func TestSleepAndWake_StoppedProjectRefused(t *testing.T) {
	a, f, s, _ := wkAgent(t, 0)
	s.Stopped = true
	if a.SleepPostgREST(context.Background(), s) == nil || a.WakePostgREST(context.Background(), s) == nil {
		t.Fatal("a stopped project slept or woke")
	}
	if m := f.mutations(); len(m) != 0 || routeState(t, a, s.Ref) != "active" {
		t.Fatalf("mutations %q, route %s", m, routeState(t, a, s.Ref))
	}
}

// writesOf lists the files written, by base name, in order.
func writesOf(f *fakeHost, from int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, l := range f.log[from:] {
		if p, ok := strings.CutPrefix(l, "write "); ok {
			p, _, _ = strings.Cut(p, " ")
			out = append(out, filepath.Base(p))
		}
	}
	return out
}

func TestSleepAndWake_GoThroughEnsureAndStopOnly(t *testing.T) {
	a, f, s, _ := wkAgent(t, 0)
	if err := a.SleepPostgREST(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if w := writesOf(f, 0); !slices.Equal(w, []string{routeFile}) {
		t.Fatalf("the sleep wrote %q, want the route file alone", w)
	}
	if m := f.mutations(); !slices.Equal(m, []string{"docker stop -t 10 -- postgrest-" + s.Ref, "docker rm -- postgrest-" + s.Ref}) {
		t.Fatalf("the sleep: %q, want StopPostgREST's calls alone", m)
	}

	// The wake: exactly what EnsurePostgREST does on this node, then the route.
	f.resetLog()
	if err := a.WakePostgREST(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	wakeM, wakeW := f.mutations(), writesOf(f, 0)
	if routeState(t, a, s.Ref) != "active" || f.ctrs["postgrest-"+s.Ref] == nil || !f.ctrs["postgrest-"+s.Ref].Running {
		t.Fatal("not woken")
	}
	if err := a.StopPostgREST(context.Background(), s.Ref); err != nil {
		t.Fatal(err)
	}
	f.resetLog()
	if err := a.EnsurePostgREST(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	ensM, ensW := f.mutations(), writesOf(f, 0)
	if !slices.Equal(wakeM, ensM) {
		t.Fatalf("the wake's calls differ from EnsurePostgREST's:\n wake %q\nensure %q", wakeM, ensM)
	}
	if !slices.Equal(wakeW, append(ensW, routeFile)) {
		t.Fatalf("the wake wrote %q; EnsurePostgREST writes %q, then the route file", wakeW, ensW)
	}
	if !slices.Contains(ensW, postgrestKeys) {
		t.Fatal("control: the ensure writes no key set")
	}
	for _, m := range append(wakeM, ensM...) {
		if strings.Contains(m, " kill ") || strings.Contains(m, "SIGHUP") {
			t.Fatalf("a signal: %q", m)
		}
	}
}

func TestWake_BoundedAndStoppedAgainOnFailure(t *testing.T) {
	a, f, s, _ := wkAgent(t, 0)
	if err := a.SleepPostgREST(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	var probes atomic.Int32
	// The bound ends at the second probe, however slow the machine is.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	restReady = func(context.Context, string) error {
		if probes.Add(1) == 2 {
			cancel()
		}
		return errors.New("503")
	}
	// As Docker does, the fake refuses a call whose context has ended: the
	// stop after the bound needs a context of its own.
	run, inspect := dockerRun, dockerInspectContainer
	t.Cleanup(swap(&dockerRun, func(ctx context.Context, args ...string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return run(ctx, args...)
	}))
	t.Cleanup(swap(&dockerInspectContainer, func(ctx context.Context, name string) (*dockerx.Container, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return inspect(ctx, name)
	}))
	f.resetLog()
	start := time.Now()
	err := a.WakePostgREST(ctx, s)
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("a wake whose probe never passes: %v", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("not bounded by its context: %v", took)
	}
	if probes.Load() < 2 {
		t.Fatalf("probed %d times", probes.Load())
	}
	m := f.mutations()
	if prIndex(m, "docker start -- postgrest-"+s.Ref) < 0 || !slices.Equal(m[len(m)-2:], []string{"docker stop -t 10 -- postgrest-" + s.Ref, "docker rm -- postgrest-" + s.Ref}) {
		t.Fatalf("not started and stopped again: %q", m)
	}
	if routeState(t, a, s.Ref) != "asleep" || f.ctrs["postgrest-"+s.Ref] != nil {
		t.Fatal("not asleep with its container gone")
	}
	// Control: the probe passes on its third try.
	restReady = func(context.Context, string) error {
		if probes.Add(1)%3 != 0 {
			return errors.New("503")
		}
		return nil
	}
	probes.Store(0)
	if err := a.WakePostgREST(context.Background(), s); err != nil || routeState(t, a, s.Ref) != "active" || probes.Load() != 3 {
		t.Fatalf("control: %v, route %s, %d probes", err, routeState(t, a, s.Ref), probes.Load())
	}
}

// A refused route write is a failure too: the container is stopped again.
func TestWake_RouteRefusedStopsTheContainer(t *testing.T) {
	a, f, s, _ := wkAgent(t, 0)
	if err := a.SleepPostgREST(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	a.SetContainmentFailed(true)
	if err := a.WakePostgREST(context.Background(), s); err == nil {
		t.Fatal("woken while containment failed")
	}
	if f.ctrs["postgrest-"+s.Ref] != nil || routeState(t, a, s.Ref) != "asleep" {
		t.Fatal("container left or route changed")
	}
}

func TestRoute_AsleepAcceptedAndIdleStopWritten(t *testing.T) {
	a, _, _ := newTestAgent(t)
	if _, err := a.SetRoute(context.Background(), prRef(3), prRoute(t, a, 3, "asleep")); err != nil {
		t.Fatalf("asleep refused: %v", err)
	}
	if _, err := a.SetRoute(context.Background(), prRef(4), prRoute(t, a, 4, "dozing")); err == nil {
		t.Fatal("an unknown state accepted")
	}
	if f := prReadRoutes(t, a); f.IdleStopS != 0 {
		t.Fatalf("idle_stop_s %d without the setting", f.IdleStopS)
	}
	b, _ := os.ReadFile(prRoutePath(a))
	if strings.Contains(string(b), "idle_stop_s") {
		t.Fatal("the member written without the setting")
	}
	a.cfg.RestIdleStopS = 600
	if _, err := a.DrainAllRoutes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f := prReadRoutes(t, a); f.IdleStopS != 600 || f.Projects[prRef(3)].State != "draining" {
		t.Fatalf("idle_stop_s %d, state %s", f.IdleStopS, f.Projects[prRef(3)].State)
	}
	if st, err := a.RouteState(prRef(9)); st != "" || err != nil {
		t.Fatalf("no entry: %q %v", st, err)
	}
}

func TestCheckHost_ASleepingProjectIsNotAFailure(t *testing.T) {
	row := func(rows []nodecfg.CheckResult, name string) nodecfg.CheckResult {
		for _, r := range rows {
			if r.Name == name {
				return r
			}
		}
		t.Fatalf("no row %s in %+v", name, rows)
		return nodecfg.CheckResult{}
	}
	a, _, s, _ := wkAgent(t, 0)
	setState := func(state string) {
		r := a.RouteFor(s, state)
		if _, err := a.SetRoute(context.Background(), s.Ref, &r); err != nil {
			t.Fatal(err)
		}
	}
	// Asleep with its container: rest-container fails, route passes.
	setState("asleep")
	rows := a.CheckHost(context.Background(), s)
	if r := row(rows, "rest-container"); r.OK || !strings.Contains(r.Detail, "asleep") {
		t.Fatalf("asleep with a container: %+v", r)
	}
	if r := row(rows, "route"); !r.OK {
		t.Fatalf("route asleep: %+v", r)
	}
	// Asleep without: both pass.
	if err := a.StopPostgREST(context.Background(), s.Ref); err != nil {
		t.Fatal(err)
	}
	rows = a.CheckHost(context.Background(), s)
	if !row(rows, "rest-container").OK || !row(rows, "route").OK {
		t.Fatalf("asleep: %+v", rows)
	}
	// Neither asleep nor stopped: judged as before.
	for _, st := range []string{"draining", "active"} {
		setState(st)
		rows = a.CheckHost(context.Background(), s)
		if r := row(rows, "rest-container"); r.OK || !strings.Contains(r.Detail, "absent") {
			t.Fatalf("%s without a container: %+v", st, r)
		}
		if r := row(rows, "route"); r.OK != (st == "active") {
			t.Fatalf("route %s: %+v", st, r)
		}
	}
}

func TestGateway_WithoutWakeDirIsCreatedAsBuilt(t *testing.T) {
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	delete(f.ctrs, "sp-gateway")
	writeTLS(t, a)
	a.SetWakeDir("")
	if err := a.EnsureGateway(context.Background()); err != nil {
		t.Fatal(err)
	}
	opts, cmd, before, err := a.gatewayConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := slices.Concat(opts, []string{"--label", labelConfig + "=" + before, "--"}, cmd); !slices.Equal(prCreateArgv(t, f), want) {
		t.Fatalf("argv %q, want %q", prCreateArgv(t, f), want)
	}
	argv := prCreateArgv(t, f)
	if strings.Contains(strings.Join(argv, " "), "/run/wake") || strings.Count(strings.Join(argv, "\x00"), "\x00-v\x00") != 1 {
		t.Fatalf("argv: %q", argv)
	}
	if l := argLabel(argv); l != before {
		t.Fatalf("label %s, as built %s", l, before)
	}
}

// argLabel is the configuration label of a create's argv.
func argLabel(argv []string) string {
	for i, a := range argv {
		if v, ok := strings.CutPrefix(a, labelConfig+"="); ok && i > 0 && argv[i-1] == "--label" {
			return v
		}
	}
	return ""
}

func TestGatewayLabel_ChangesOnceForTheMount(t *testing.T) {
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	delete(f.ctrs, "sp-gateway")
	writeTLS(t, a)
	ensure := func() int {
		t.Helper()
		f.resetLog()
		if err := a.EnsureGateway(context.Background()); err != nil {
			t.Fatal(err)
		}
		return len(f.argv("create"))
	}
	if ensure() != 1 || ensure() != 0 {
		t.Fatal("as built: not created once and then adopted")
	}
	_, _, plain, _ := a.gatewayConfig(context.Background())
	dir := a.p.WakeDir()
	a.SetWakeDir(dir)
	if ensure() != 1 {
		t.Fatal("the mount did not re-create the gateway")
	}
	argv := prCreateArgv(t, f)
	if !prPair(argv, "-v", dir+":/run/wake:ro") {
		t.Fatalf("no read-only mount of %s at /run/wake: %q", dir, argv)
	}
	if l := argLabel(argv); l == plain || l == "" {
		t.Fatal("label unchanged by the mount")
	}
	for range 2 {
		if ensure() != 0 {
			t.Fatal("re-created again")
		}
	}
}

// Every rewrite of the entry keeps the audiences and the rate.
func TestSleep_EntryKeepsAudiencesAndRate(t *testing.T) {
	a, _, s, _ := wkAgent(t, 0)
	s.Aud = []string{"app"}
	s.Rate = &Rate{RPS: 5, Burst: 10}
	if err := a.SleepPostgREST(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	p := prReadRoutes(t, a).Projects[s.Ref]
	b, _ := json.Marshal(p)
	if !slices.Equal(p.Aud, []string{"app"}) || p.Rate == nil || *p.Rate != (routes.Rate{RPS: 5, Burst: 10}) {
		t.Fatalf("entry: %s", b)
	}
}

// The row wake-socket fails, without blocking and with its remedy, while the
// gateway's uid cannot reach the socket: the directory not traversable, the
// socket absent or not open to it.
func TestNodeCheck_WakeSocketRow(t *testing.T) {
	a, _ := goodNode(t)
	if _, ok := rows(t, a)[rowWakeSocket]; ok {
		t.Fatal("a wake-socket row without a wake directory")
	}
	dir := a.p.WakeDir()
	a.SetWakeDir(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(dir, wakesock.SocketName))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	sock := filepath.Join(dir, wakesock.SocketName)
	for _, c := range []struct {
		dirMode, sockMode os.FileMode
		ok                bool
	}{
		{0o700, 0o666, false}, // the directory, as the daemon made it under umask 0077
		{0o755, 0o600, false}, // the test runs as neither root nor the gateway: other's bits decide
		{0o755, 0o666, true},
	} {
		if err := os.Chmod(dir, c.dirMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sock, c.sockMode); err != nil {
			t.Fatal(err)
		}
		r := rows(t, a)[rowWakeSocket]
		if r.OK != c.ok || Blocking(r) || (!r.OK && !strings.Contains(r.Detail, "systemctl restart supapaced")) {
			t.Errorf("directory %v, socket %v: %+v", c.dirMode, c.sockMode, r)
		}
	}
	l.Close()
	os.Remove(sock)
	if r := rows(t, a)[rowWakeSocket]; r.OK {
		t.Errorf("no socket: %+v", r)
	}
	// A link where the directory belongs: the start refuses it, so the remedy
	// is to remove it first.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), dir); err != nil {
		t.Fatal(err)
	}
	if r := rows(t, a)[rowWakeSocket]; r.OK || Blocking(r) || !strings.Contains(r.Detail, "remove it") {
		t.Errorf("a link for the directory: %+v", r)
	}
}

// gatewayMay judges by the one class the kernel picks: owner, else group,
// else other.
func TestGatewayMay_Classes(t *testing.T) {
	for _, c := range []struct {
		uid, gid uint32
		mode     os.FileMode
		want     os.FileMode
		ok       bool
	}{
		{0, gatewayUID, 0o660, 0o6, true},  // the socket as served
		{0, gatewayUID, 0o606, 0o6, false}, // other's bits do not count for the group
		{0, 0, 0o755, 0o1, true},           // the directory
		{0, 0, 0o700, 0o1, false},
		{gatewayUID, 0, 0o066, 0o6, false}, // the owner's class alone
	} {
		fi := statInfo{mode: c.mode, st: &syscall.Stat_t{Uid: c.uid, Gid: c.gid}}
		if got := gatewayMay(fi, c.want); got != c.ok {
			t.Errorf("%d:%d %v want %o: %v", c.uid, c.gid, c.mode, c.want, got)
		}
	}
}

type statInfo struct {
	mode os.FileMode
	st   *syscall.Stat_t
}

func (s statInfo) Name() string       { return "x" }
func (s statInfo) Size() int64        { return 0 }
func (s statInfo) Mode() os.FileMode  { return s.mode }
func (s statInfo) ModTime() time.Time { return time.Time{} }
func (s statInfo) IsDir() bool        { return false }
func (s statInfo) Sys() any           { return s.st }
