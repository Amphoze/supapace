//go:build reach

package agent

// The REST service re-reads its key set on the reload signal, against real
// Docker, the pinned PostgREST and cluster images and the tables of a bare
// node, as root. A bump of the REST service's pin runs this test again.

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nft"
	"github.com/Amphoze/supapace/internal/nsdial"
	"github.com/Amphoze/supapace/internal/pgsock"
)

// rkNode is clNode on a node whose operator turned the flow-limit table off
// (SP_LIMITS=0 in the node's environment): the cluster, its project network
// and the platform networks for one project, all removed at cleanup.
func rkNode(t *testing.T, ref string, slice, uid int) (*Agent, Spec) {
	t.Helper()
	a := nodeAgent(t)
	a.cfg.NoFlowLimits = os.Getenv("SP_LIMITS") == "0"
	ctx := context.Background()
	exe := os.Getenv("CL_SUPAPACED")
	if fi, err := os.Stat(exe); err != nil || fi.Mode()&0o111 == 0 {
		t.Fatalf("CL_SUPAPACED must name the daemon binary: %q %v", exe, err)
	}
	t.Cleanup(swap(&daemonExe, func() (string, error) { return exe, nil }))
	if err := os.MkdirAll(filepath.Dir(a.p.NftFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	dropTables := func() {
		for _, tb := range [][2]string{{"inet", "supapace"}, {"bridge", "supapace"}, {"inet", "supapace_limit"}} {
			exec.Command("nft", "delete", "table", tb[0], tb[1]).Run()
		}
		for _, f := range []string{a.p.NftFile(), a.p.NftLimitFile(), a.p.NftSum()} {
			os.Remove(f)
		}
	}
	t.Cleanup(dropTables)
	// The table check reads the setting from the node file: a bare node has
	// none, so the test writes one and removes it.
	if _, err := os.Stat(a.p.NodeJSON()); a.cfg.NoFlowLimits && os.IsNotExist(err) {
		b, err := json.Marshal(a.cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(a.p.NodeJSON(), b, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(a.p.NodeJSON()) })
	}
	if _, err := nft.EnsureRules(ctx, a.p, a.cfg, true); err != nil {
		t.Fatal(err)
	}
	dek := []byte(clRandom(t, 32))
	s := Spec{Ref: ref, Epoch: 1, Generation: 1, UID: uid, GID: uid, SubnetIndex: slice, DiskQuotaMB: 1024, MemMB: 512, Pids: 512, FirstBoot: true,
		Secrets: bootstrap.Secrets{SupabaseAdminPassword: clRandom(t, 32), PostgresPassword: clRandom(t, 32),
			AuthenticatorPassword: clRandom(t, 32), PgsodiumRootKey: clRandom(t, 32), ScramSalts: map[string][]byte{}}}
	var err error
	for _, r := range []string{"supabase_admin", "postgres", "authenticator"} {
		if s.Secrets.ScramSalts[r], err = pgsock.ScramSalt(dek, ref, r); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		ctx := context.Background()
		nodeDockerQuiet("rm", "-f", postgrestName(ref))
		a.StopCluster(ctx, ref)
		for _, k := range []string{"wipe", "prevalidate", "purge"} {
			nodeDockerQuiet("rm", "-f", "task-"+ref+"-"+k)
		}
		a.RemoveNetwork(ctx, ref)
		os.RemoveAll(a.p.ProjectDir(ref))
		setQuota(a.p, uid, 0)
		a.RemoveRender(ctx, ref)
		os.Remove(a.routePath())
		nodeDockerQuiet("network", "rm", platformNet, ingressNet)
		dropTables()
	})
	for _, step := range []func(context.Context) error{a.EnsurePlatformNetworks, a.EnsureImageFiles} {
		if err := step(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.EnsureDir(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := a.EnsureNetwork(ctx, s); err != nil {
		t.Fatal(err)
	}
	return a, s
}

// rkKey is a new key of class and a token of role signed with it.
func rkKey(t *testing.T, ref string, class jwtx.Class) (jwtx.Key, string) {
	t.Helper()
	priv, kid, err := jwtx.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tok, err := jwtx.Sign(priv, kid, map[string]any{"role": string(class), "iss": "supapace", "ref": ref,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return jwtx.Key{KID: kid, Class: class, Pub: &priv.PublicKey}, tok
}

// rkStatus is the status code of GET / with token as bearer, sent from inside
// the REST container's own network namespace to its port on loopback —
// upstream of any gateway.
func rkStatus(t *testing.T, ref, token string) int {
	t.Helper()
	name := postgrestName(ref)
	target := func(ctx context.Context) (nsdial.Target, error) {
		c, err := dockerInspectContainer(ctx, name)
		if err != nil || c == nil || !c.Running {
			return nsdial.Target{}, os.ErrNotExist
		}
		return nsdial.TargetOf(c.Pid)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tg, err := target(ctx)
	if err != nil {
		return 0
	}
	conn, err := nsdial.DialTCP(ctx, tg, target, netip.MustParseAddrPort("127.0.0.1:3000"))
	if err != nil {
		return 0
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer "+token+"\r\nConnection: close\r\n\r\n")
	line, err := bufio.NewReader(io.LimitReader(conn, 256)).ReadString('\n')
	if err != nil {
		return 0
	}
	f := strings.Fields(line)
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(f[1])
	return n
}

type rkCtr struct{ id, started, config, generation string }

func rkInspect(t *testing.T, ref string) rkCtr {
	t.Helper()
	f := strings.Fields(nodeDocker(t, "container", "inspect", "--format",
		`{{.Id}} {{.State.StartedAt}} {{index .Config.Labels "supapace.config"}} {{index .Config.Labels "supapace.generation"}}`, "--", postgrestName(ref)))
	if len(f) != 4 {
		t.Fatalf("inspect: %q", f)
	}
	return rkCtr{f[0], f[1], f[2], f[3]}
}

func rkThreads(t *testing.T, ref string) int {
	t.Helper()
	pid := nodeDocker(t, "container", "inspect", "--format", "{{.State.Pid}}", "--", postgrestName(ref))
	ents, err := os.ReadDir("/proc/" + pid + "/task")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}

// TestNode_PostgRESTRereadsKeySet: a PostgREST made by EnsurePostgREST with
// its own arguments, its route active. After SyncKeySet (the file replaced
// by rename, then the signal) the new service_role key is served within a
// second and the old one refused, a token of it used a moment before
// included; a key that stayed is served throughout. Ten rotations keep the
// same container, process start and labels, under the pids limit; the next
// ensure adopts it. The window from the route file's write to the first
// request served with the new key is measured. A signal in the container's
// first second is recorded, and SyncKeySet is shown not to send it.
func TestNode_PostgRESTRereadsKeySet(t *testing.T) {
	ref := "nodetest0keyset00001"
	a, s := rkNode(t, ref, 11, 790011)
	ctx := context.Background()
	clTwoPhases(t, a, s)
	s.FirstBoot = false

	anon, anonTok := rkKey(t, ref, "anon")
	svc, svcTok := rkKey(t, ref, "service_role")
	var mu sync.Mutex
	keys := []jwtx.Key{anon, svc}
	a.SetKeySource(func(context.Context, string) ([]jwtx.Key, error) {
		mu.Lock()
		defer mu.Unlock()
		return append([]jwtx.Key{}, keys...), nil
	})
	if err := a.EnsurePostgREST(ctx, s); err != nil {
		t.Fatal(err)
	}
	r := a.RouteFor(s, "active")
	if _, err := a.SetRoute(ctx, ref, &r); err != nil {
		t.Fatal(err)
	}
	served := func(tok string, want int, within time.Duration) time.Duration {
		t.Helper()
		start := time.Now()
		for {
			got := rkStatus(t, ref, tok)
			if got == want {
				return time.Since(start)
			}
			if time.Since(start) > within {
				t.Fatalf("status %d, want %d within %v", got, want, within)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	served(anonTok, 200, 60*time.Second) // the service is up
	served(svcTok, 200, time.Second)

	// A young container is not signalled: the rule's control, on a container
	// made again just now.
	nodeDocker(t, "rm", "-f", "--", postgrestName(ref))
	if err := a.EnsurePostgREST(ctx, s); err != nil {
		t.Fatal(err)
	}
	a.OweKeySetSignal(ref)
	before := rkInspect(t, ref)
	if o, err := a.SyncKeySet(ctx, ref); err != nil || o != KeySetOwed {
		t.Fatalf("a container younger than 5 s: %q %v", o, err)
	}
	if c := rkInspect(t, ref); c != before {
		t.Fatalf("SyncKeySet touched a young container: %+v, was %+v", c, before)
	}
	// What a signal in the first second does, recorded: the process ends (no
	// restart policy) or survives.
	nodeDocker(t, "kill", "-s", "SIGUSR2", "--", postgrestName(ref))
	age := time.Since(mustTime(t, before.started))
	time.Sleep(500 * time.Millisecond)
	running := nodeDocker(t, "container", "inspect", "--format", "{{.State.Running}}", "--", postgrestName(ref))
	t.Logf("a reload signal %v after the start: running=%s", age.Round(time.Millisecond), running)
	if running != "true" {
		// The next round of a contained node starts it again, and it reads the file.
		if err := a.EnsurePostgREST(ctx, s); err != nil {
			t.Fatal(err)
		}
		served(anonTok, 200, 60*time.Second)
	}
	a.OweKeySetSignal(ref) // owed again, also after a start
	// Wait out the rule's age (5 s), then the owed signal goes.
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		o, err := a.SyncKeySet(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		if o == KeySetDone {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the owed signal not sent: %q", o)
		}
	}
	first := rkInspect(t, ref)

	var windows []time.Duration
	for i := range 10 {
		served(svcTok, 200, time.Second) // used a moment before
		newKey, newTok := rkKey(t, ref, "service_role")
		mu.Lock()
		keys = []jwtx.Key{anon, newKey}
		mu.Unlock()
		swapped := time.Now()
		if _, changed, err := a.SwapRouteKeys(ctx, ref); err != nil || !changed {
			t.Fatalf("rotation %d: swap %v %v", i, changed, err)
		}
		if o, err := a.SyncKeySet(ctx, ref); err != nil || o != KeySetDone {
			t.Fatalf("rotation %d: %q %v", i, o, err)
		}
		served(newTok, 200, time.Second)
		windows = append(windows, time.Since(swapped))
		if got := rkStatus(t, ref, svcTok); got != 401 {
			t.Fatalf("rotation %d: the old key answers %d, want 401", i, got)
		}
		if got := rkStatus(t, ref, anonTok); got != 200 {
			t.Fatalf("rotation %d: the key that stayed answers %d", i, got)
		}
		if c := rkInspect(t, ref); c != first {
			t.Fatalf("rotation %d: container %+v, was %+v", i, c, first)
		}
		if n := rkThreads(t, ref); n >= 64 {
			t.Fatalf("rotation %d: %d threads, pids limit 64", i, n)
		}
		svcTok = newTok
	}
	var worst time.Duration
	for _, w := range windows {
		worst = max(worst, w)
	}
	t.Logf("window from the route file's write to the first request served with the new key, ten rotations: %v; largest %v", windows, worst)

	if err := a.EnsurePostgREST(ctx, s); err != nil {
		t.Fatal(err)
	}
	if c := rkInspect(t, ref); c != first {
		t.Fatalf("the ensure after the rotations: %+v, was %+v", c, first)
	}
	if got := rkStatus(t, ref, svcTok); got != 200 {
		t.Fatalf("after the ensure the current key answers %d", got)
	}
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}
