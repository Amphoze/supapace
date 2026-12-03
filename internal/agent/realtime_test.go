package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/deploy/realtime"
	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/rtadmin"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// ───────── fixture: a dashboard node, a project, a fake Realtime ─────────

type rtFix struct {
	a *Agent
	s Spec

	mu        sync.Mutex
	rows      map[string]rtadmin.Registered // tenant rows of the fake Realtime
	putCode   int                           // status of a PUT; 0: 200
	keepRow   bool                          // a PUT that fails writes the row all the same
	dropRow   bool                          // a PUT that succeeds writes no row
	delCode   int                           // status of a DELETE; 0: 204
	delKeep   bool                          // a DELETE removes no row
	partsIn   time.Duration                 // the partitions appear this long after the join
	srvAddr   string
	calls     []string // "PUT <ref>", "DELETE <ref>", "GET <ref>", "socket <host> <apikey>", "join <payload>"
	bodies    [][]byte
	regKeys   json.RawMessage // the registry's key set; nil: no row
	parts     int             // partitions of realtime.messages
	drop      bool            // what the cluster's side reports: sockets to drop
	rtConns   int             // sessions of Realtime's login on the cluster
	connectAt int             // the join after which Realtime connects; 0: the first
	count     int             // realtime.schema_migrations rows
	major     int
	dumpErr   error
	cluster   []string // "migrations", "dump", "enable <service role>", "disable", "partitions"
	upgrade   int      // status of the socket upgrade; 0: 101
	sessions  int
}

func newRtFix(t *testing.T) *rtFix {
	t.Helper()
	x := &rtFix{rows: map[string]rtadmin.Registered{}, major: 17, count: svccfg.RealtimeMigrations}
	d := newDashFix(t, "studio.test")
	x.a = d.a
	var k secrets.KEK
	k[3] = 5
	t.Cleanup(swap(&loadKEK, func(string) (secrets.KEK, error) { return k, nil }))
	priv, kid, err := jwtx.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	x.s = Spec{Ref: testRef, Epoch: 1, Generation: 1, UID: 700005, GID: 700005, SubnetIndex: 14,
		Keys:    []jwtx.Key{{KID: kid, Class: "issuer", Pub: &priv.PublicKey}},
		SvcSpec: SvcSpec{Realtime: &RealtimeSpec{MaxSockets: 200, LoginPassword: "login-password", AnonToken: "anon.key.token"}}}
	x.reserve(t, true)
	if err := x.a.writeState(testRef, State{Epoch: 1, Generation: 1, Phase: PhaseB}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(x.serve))
	t.Cleanup(srv.Close)
	x.srvAddr = srv.Listener.Addr().String()
	t.Cleanup(swap(&rtDialHook, func(_ *Agent, ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}))
	t.Cleanup(swap(&rtRegistryKeys, func(_ *Agent, _ context.Context, ref string) (json.RawMessage, bool, error) {
		x.mu.Lock()
		defer x.mu.Unlock()
		return x.regKeys, x.regKeys != nil, nil
	}))
	t.Cleanup(swap(&rtSessionHook, func(_ *Agent, _ context.Context, _ Spec, f func(*pgx.Conn) (int, int, error)) (int, int, error) {
		x.mu.Lock()
		x.sessions++
		x.mu.Unlock()
		return f(nil)
	}))
	rec := func(s string) { x.mu.Lock(); x.cluster = append(x.cluster, s); x.mu.Unlock() }
	t.Cleanup(swap(&bootstrapRealtimeMigrations, func(context.Context, *pgx.Conn) (int, int, error) {
		rec("migrations")
		x.mu.Lock()
		defer x.mu.Unlock()
		return x.count, x.major, nil
	}))
	t.Cleanup(swap(&realtimeDump, func(context.Context, string) ([]byte, error) { return []byte("the dump"), nil }))
	t.Cleanup(swap(&loadRealtimeDump, func(context.Context, *pgx.Conn, []byte) error {
		rec("dump")
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.dumpErr == nil {
			x.count = svccfg.RealtimeMigrations
		}
		return x.dumpErr
	}))
	t.Cleanup(swap(&bootstrapEnableRealtime, func(_ context.Context, _ *pgx.Conn, v string, sr bool) (bool, error) {
		if !strings.HasPrefix(v, "SCRAM-SHA-256$4096:") {
			t.Errorf("the login's password is given as %q", v)
		}
		rec(fmt.Sprintf("enable %t", sr))
		x.mu.Lock()
		defer x.mu.Unlock()
		return x.drop, nil
	}))
	t.Cleanup(swap(&rtDrop, &dropSet{refs: map[string]bool{}}))
	t.Cleanup(swap(&rtReloadHook, func(_ *Agent, _ context.Context, ref string) error { rec("reload " + ref); return nil }))
	t.Cleanup(swap(&bootstrapDisableRealtime, func(context.Context, *pgx.Conn) error { rec("disable"); return nil }))
	t.Cleanup(swap(&bootstrapRealtimePartitions, func(context.Context, *pgx.Conn) (int, error) {
		x.mu.Lock()
		defer x.mu.Unlock()
		return x.parts, nil
	}))
	t.Cleanup(swap(&bootstrapRealtimeSessions, func(context.Context, *pgx.Conn) (int, error) {
		x.mu.Lock()
		defer x.mu.Unlock()
		return x.rtConns, nil
	}))
	return x
}

// reserve writes the cluster's extension file, reserving Realtime's login or not.
func (x *rtFix) reserve(t *testing.T, login bool) {
	roles := "supabase_admin, supapace_backup, supapace_pooler"
	if login {
		roles += ", supapace_realtime"
	}
	dir := x.a.p.RenderDir(testRef)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b := "supautils.policy_grants = '{}'\nsupautils.reserved_roles = '" + roles + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "supautils.conf"), []byte(b), 0o444&0o600|0o600); err != nil {
		t.Fatal(err)
	}
}

func (x *rtFix) serve(w http.ResponseWriter, r *http.Request) {
	ref := strings.TrimPrefix(r.URL.Path, "/api/tenants/")
	if r.URL.Path == "/socket/websocket" {
		x.socket(w, r)
		return
	}
	if r.URL.Path == "/healthcheck" {
		return
	}
	body, _ := io.ReadAll(r.Body)
	x.mu.Lock()
	defer x.mu.Unlock()
	x.calls = append(x.calls, r.Method+" "+ref)
	switch r.Method {
	case "GET":
		row, ok := x.rows[ref]
		if !ok {
			w.WriteHeader(404)
			return
		}
		fmt.Fprintf(w, `{"data":{"external_id":%q,"max_concurrent_users":%d,"max_channels_per_client":%d}}`, ref, row.MaxSockets, row.MaxChannels)
	case "PUT":
		x.bodies = append(x.bodies, body)
		code := max(x.putCode, 200)
		if code < 300 && !x.dropRow || x.keepRow {
			var doc struct {
				Tenant struct {
					Users    int             `json:"max_concurrent_users"`
					Channels int             `json:"max_channels_per_client"`
					JWKS     json.RawMessage `json:"jwt_jwks"`
				} `json:"tenant"`
			}
			json.Unmarshal(body, &doc)
			if _, have := x.rows[ref]; doc.Tenant.Users == 0 && !have {
				w.WriteHeader(500) // a write of the key set alone for a ref without a row
				return
			} else if doc.Tenant.Users != 0 {
				x.rows[ref] = rtadmin.Registered{MaxSockets: doc.Tenant.Users, MaxChannels: doc.Tenant.Channels}
			}
			x.regKeys = doc.Tenant.JWKS
		}
		w.WriteHeader(code)
	case "DELETE":
		if !x.delKeep {
			delete(x.rows, ref)
			x.regKeys = nil
		}
		w.WriteHeader(max(x.delCode, 204))
	}
}

// socket answers an upgrade and records each client frame; the partitions
// of the project's table appear once a join arrives, Realtime's session at
// the join connectAt.
func (x *rtFix) socket(w http.ResponseWriter, r *http.Request) {
	x.mu.Lock()
	x.calls = append(x.calls, "socket "+r.Host+" "+r.URL.Query().Get("apikey"))
	code := x.upgrade
	x.mu.Unlock()
	if code != 0 {
		w.WriteHeader(code)
		return
	}
	c, brw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	brw.Flush()
	for n := 1; ; n++ {
		payload, err := readClientFrame(brw.Reader)
		if err != nil {
			return
		}
		x.mu.Lock()
		x.calls = append(x.calls, "join "+payload)
		wait, connect := x.partsIn, n >= x.connectAt
		x.mu.Unlock()
		time.Sleep(wait)
		x.mu.Lock()
		x.parts = 5
		if connect {
			x.rtConns = 1
		}
		x.mu.Unlock()
	}
}

func readClientFrame(r *bufio.Reader) (string, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return "", err
	}
	n := int(h[1] & 0x7f)
	if n == 126 {
		var b [2]byte
		io.ReadFull(r, b[:])
		n = int(binary.BigEndian.Uint16(b[:]))
	}
	if h[0] != 0x81 || h[1]&0x80 == 0 {
		return "", errors.New("not a masked text frame")
	}
	var mask [4]byte
	io.ReadFull(r, mask[:])
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return "", err
	}
	for i := range p {
		p[i] ^= mask[i%4]
	}
	return string(p), nil
}

func (x *rtFix) log() ([]string, []string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return slices.Clone(x.calls), slices.Clone(x.cluster)
}

func (x *rtFix) reset() {
	x.mu.Lock()
	x.calls, x.cluster, x.bodies, x.sessions = nil, nil, nil, 0
	x.mu.Unlock()
}

func (x *rtFix) enable() error { return x.a.EnableRealtime(context.Background(), x.s) }

// ───────── the enable ─────────

// TestEnableRealtime_PushesKeysOnlyWhenTheyDiffer: a project registered with
// its key set and limits is not written again (writing them disconnects
// every socket of the project); a key set or a limit that differs, or a row
// the registry does not hold, is written.
func TestEnableRealtime_PushesKeysOnlyWhenTheyDiffer(t *testing.T) {
	x := newRtFix(t)
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	if calls, _ := x.log(); !slices.Equal(calls[:3], []string{"GET " + testRef, "PUT " + testRef, "GET " + testRef}) {
		t.Fatalf("first enable: %q", calls)
	}
	x.reset()
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	if calls, _ := x.log(); slices.Contains(calls, "PUT "+testRef) {
		t.Fatalf("an unchanged row was written again: %q", calls)
	}
	priv, kid, _ := jwtx.GenerateKey()
	for name, change := range map[string]func(){
		"key set": func() { x.s.Keys = append(x.s.Keys, jwtx.Key{KID: kid, Class: "issuer", Pub: &priv.PublicKey}) },
		"sockets": func() { x.s.Realtime.MaxSockets = 50 },
		"registry": func() {
			x.mu.Lock()
			x.regKeys = nil
			x.mu.Unlock()
		},
		"channels": func() {
			x.mu.Lock()
			x.rows[testRef] = rtadmin.Registered{MaxSockets: x.s.Realtime.MaxSockets, MaxChannels: 7}
			x.mu.Unlock()
		},
	} {
		change()
		x.reset()
		if err := x.enable(); err != nil {
			t.Fatal(err)
		}
		if calls, _ := x.log(); !slices.Contains(calls, "PUT "+testRef) {
			t.Errorf("%s differs: not written (%q)", name, calls)
		}
	}
}

// TestEnableRealtime_CreationIsJudgedByTheRowReadBack: a 401 from the
// creation (Realtime's migration check, which its login may not run) is not
// a failure when the row is there; a 200 or a 401 without the row is.
func TestEnableRealtime_CreationIsJudgedByTheRowReadBack(t *testing.T) {
	x := newRtFix(t)
	x.putCode, x.keepRow = 401, true
	if err := x.enable(); err != nil {
		t.Fatalf("401 with the row written: %v", err)
	}
	for _, code := range []int{401, 200} {
		x := newRtFix(t)
		x.putCode, x.dropRow = code, true
		if err := x.enable(); err == nil || !strings.Contains(err.Error(), "absent after its creation") {
			t.Fatalf("%d without the row: %v", code, err)
		}
	}
}

// TestEnableRealtime_FailedCreationDeletesTheRow: a creation that fails
// otherwise than by the 401 deletes whatever it wrote.
func TestEnableRealtime_FailedCreationDeletesTheRow(t *testing.T) {
	x := newRtFix(t)
	x.putCode, x.keepRow = 500, true
	if err := x.enable(); err == nil {
		t.Fatal("a failed creation succeeded")
	}
	calls, _ := x.log()
	if !slices.Equal(calls, []string{"GET " + testRef, "PUT " + testRef, "DELETE " + testRef}) {
		t.Fatalf("calls %q", calls)
	}
	if _, ok := x.rows[testRef]; ok {
		t.Fatal("the row written by the failed creation is left")
	}
}

// TestEnableRealtime_RefusalsTouchNothing: each refusal comes before any
// change: a node without the wire proxy, a cluster whose extension file does
// not reserve the login (no session at all), another major, a schema that is
// neither empty nor the pinned one, a dump the cluster refuses. Control: an
// empty schema is loaded once, then the cluster's side and the row follow.
func TestEnableRealtime_RefusalsTouchNothing(t *testing.T) {
	for _, tc := range []struct {
		name     string
		edit     func(t *testing.T, x *rtFix)
		sessions bool
	}{
		{"no proxy", func(t *testing.T, x *rtFix) { x.a.cfg.StudioDomain = "" }, false},
		{"login not reserved", func(t *testing.T, x *rtFix) { x.reserve(t, false) }, false},
		{"major 15", func(t *testing.T, x *rtFix) { x.major = 15 }, true},
		{"another schema", func(t *testing.T, x *rtFix) { x.count = 50 }, true},
		{"dump refused", func(t *testing.T, x *rtFix) {
			x.count, x.dumpErr = 0, fmt.Errorf("%w: left-over objects", errDumpFailed)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newRtFix(t)
			tc.edit(t, x)
			err := x.enable()
			if !errors.Is(err, ErrRealtimeRefused) {
				t.Fatalf("err %v", err)
			}
			calls, cluster := x.log()
			if len(calls) != 0 || slices.ContainsFunc(cluster, func(c string) bool { return strings.HasPrefix(c, "enable") }) {
				t.Fatalf("touched: %q %q", calls, cluster)
			}
			if (x.sessions > 0) != tc.sessions {
				t.Fatalf("%d sessions", x.sessions)
			}
		})
	}
	x := newRtFix(t)
	x.count = 0
	x.s.Realtime.ServiceRole = true
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	if _, cluster := x.log(); !slices.Equal(cluster[:4], []string{"migrations", "dump", "migrations", "enable true"}) {
		t.Fatalf("cluster steps %q", cluster)
	}
	x.reset()
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	if _, cluster := x.log(); slices.Contains(cluster, "dump") {
		t.Fatalf("the dump was loaded again: %q", cluster)
	}
}

// TestEnableRealtime_FirstSocketBeforeReady: on a cluster without a
// partition of realtime.messages the enable opens one public socket with the
// project's anon key on its host and returns once a partition is there; with
// partitions it opens none. An upgrade that is refused fails the enable.
func TestEnableRealtime_FirstSocketBeforeReady(t *testing.T) {
	x := newRtFix(t)
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	calls, _ := x.log()
	i := slices.Index(calls, "socket "+testRef+".sp.test anon.key.token")
	if i < 0 || i+1 >= len(calls) || !strings.HasPrefix(calls[i+1], `join {"topic":"realtime:supapace-warmup","event":"phx_join"`) {
		t.Fatalf("calls %q", calls)
	}
	x.reset()
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	if calls, _ := x.log(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "socket") }) {
		t.Fatalf("a socket with partitions present: %q", calls)
	}
	y := newRtFix(t)
	y.upgrade = 401
	if err := y.enable(); err == nil || !strings.Contains(err.Error(), "first socket") {
		t.Fatalf("a refused upgrade: %v", err)
	}
}

// ───────── the container ─────────

// rtContainerFix is a service node whose Realtime container is the real
// description, edited by edit.
func rtContainerFix(t *testing.T, edit func(map[string]string)) *svcFix {
	x := newSvcFix(t)
	var k secrets.KEK
	k[1] = 9
	t.Cleanup(swap(&loadKEK, func(string) (secrets.KEK, error) { return k, nil }))
	img, err := nodecfg.RealtimeImage()
	if err != nil {
		t.Fatal(err)
	}
	x.f.mu.Lock()
	x.f.images[img] = "sha256:" + strings.Repeat("6", 64)
	x.f.mu.Unlock()
	for i := range sharedSvcs {
		if sharedSvcs[i].role == realtimeRole {
			sharedSvcs[i].container = func(a *Agent, ctx context.Context) (svcContainer, error) {
				c, err := a.realtimeContainer(ctx)
				if err == nil && edit != nil {
					edit(c.Env)
				}
				return c, err
			}
		}
	}
	return x
}

// TestRealtime_MandatoryEnvRefusesCreation: the real description of
// sp-realtime is created as it is; without any one of its mandatory names,
// or with DB_ENC_KEY (a registry value without the authenticated cipher's
// prefix would be read under the unauthenticated one), nothing is created.
func TestRealtime_MandatoryEnvRefusesCreation(t *testing.T) {
	names := append(slices.Clone(svccfg.RealtimeEnv), "DB_ENC_KEY")
	for _, n := range names {
		t.Run(n, func(t *testing.T) {
			x := rtContainerFix(t, func(env map[string]string) {
				if n == "DB_ENC_KEY" {
					env[n] = strings.Repeat("k", 16)
				} else {
					delete(env, n)
				}
			})
			if err := x.a.EnsureServices(context.Background(), listed([]Spec{withRealtime(x.project(3))})); err == nil || !strings.Contains(err.Error(), n) {
				t.Fatalf("err %v", err)
			}
			if _, ok := x.f.ctrs[svccfg.RealtimeName]; ok {
				t.Fatal("created")
			}
		})
	}
	x := rtContainerFix(t, nil)
	x.ensureSvc(t, withRealtime(x.project(3)))
	c := x.f.ctrs[svccfg.RealtimeName]
	if c == nil || !c.Running {
		t.Fatal("the description as made was not created")
	}
}

// TestRealtime_HeapCapListenersAndRegistryInTheEnvironment: the 64 MiB heap
// cap is ERL_ZFLAGS (ERL_AFLAGS carries none: the image's own arguments set
// the cap again after it); every Erlang listener is on loopback and the HTTP
// listener on Realtime's platform address through the overlay; the registry
// is the platform database's, with the authenticated cipher's key alone; no
// cluster discovery or dashboard credential is set. The env file holds them
// root-only; the overlay is mounted read-only.
func TestRealtime_HeapCapListenersAndRegistryInTheEnvironment(t *testing.T) {
	x := rtContainerFix(t, nil)
	c, err := x.a.realtimeContainer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	sa := svccfg.Static(x.a.cfg)
	env := c.Env
	want := map[string]string{"ERL_ZFLAGS": "+hmax 8000000", "ERL_EPMD_ADDRESS": "127.0.0.1", "GEN_RPC_SOCKET_IP": "127.0.0.1",
		"BIND_IP": sa.Realtime.String(), "DB_ENC_WRITE_GCM": "true", "SEED_SELF_HOST": "false", "DB_NAME": "realtime",
		"DB_USER": "realtime_meta", "DB_PORT": "5432", "PORT": "4000", "CLUSTER_STRATEGIES": "NONE", "RUN_JANITOR": "true", "SLOT_NAME_SUFFIX": slotSuffix(x.a.cfg.NodeID)}
	for n, v := range want {
		if env[n] != v {
			t.Errorf("%s = %q, want %q", n, env[n], v)
		}
	}
	if !strings.Contains(env["ERL_AFLAGS"], "inet_dist_use_interface {127,0,0,1}") || !strings.Contains(env["ERL_AFLAGS"], "-start_epmd false") ||
		strings.Contains(env["ERL_AFLAGS"], "hmax") {
		t.Errorf("ERL_AFLAGS %q", env["ERL_AFLAGS"])
	}
	if len(env["SLOT_NAME_SUFFIX"]) != 12 || len(env["DB_ENC_KEY_GCM"]) != 32 || len(env["RELEASE_COOKIE"]) > 63 {
		t.Errorf("suffix %q, GCM key of %d, cookie of %d", env["SLOT_NAME_SUFFIX"], len(env["DB_ENC_KEY_GCM"]), len(env["RELEASE_COOKIE"]))
	}
	for _, n := range svccfg.RealtimeEnvForbidden {
		if _, ok := env[n]; ok {
			t.Errorf("%s is set", n)
		}
	}
	if c.UID != svccfg.RealtimeUID || c.Addr != sa.Realtime || c.MemMB != svccfg.RealtimeMemMB || len(c.Mounts) != 1 ||
		!strings.HasSuffix(c.Mounts[0], ":"+realtime.RuntimeExsPath+":ro") {
		t.Fatalf("container %+v", c)
	}
	b, err := os.ReadFile(strings.Split(c.Mounts[0], ":")[0])
	if err != nil || string(b) != string(realtime.RuntimeExs) {
		t.Fatalf("overlay on disk: %v", err)
	}
	x.ensureSvc(t, withRealtime(x.project(3)))
	f, err := os.ReadFile(x.a.svcEnvFile(svccfg.RealtimeName))
	if err != nil || !strings.Contains(string(f), "\nERL_ZFLAGS=+hmax 8000000\n") {
		t.Fatalf("env file: %v", err)
	}
}

// ───────── the round, the disable, the row ─────────

// TestRoundRealtime_RestartsAHungContainerAfterThreeMisses: a container that
// answered once and then misses three rounds in a row is unpaused and
// restarted, once; one that never answered since it started is not
// restarted however many rounds it misses.
func TestRoundRealtime_RestartsAHungContainerAfterThreeMisses(t *testing.T) {
	x := newRtFix(t)
	id := "ctr-1"
	t.Cleanup(swap(&dockerInspectContainer, func(context.Context, string) (*dockerx.Container, error) {
		return &dockerx.Container{ID: id, Running: true, Pid: 42, Labels: map[string]string{labelRole: realtimeRole}}, nil
	}))
	var runs []string
	t.Cleanup(swap(&dockerRun, func(_ context.Context, args ...string) (string, error) {
		runs = append(runs, args[0])
		return "", nil
	}))
	healthy := true
	dial := rtDialHook
	t.Cleanup(swap(&rtDialHook, func(a *Agent, ctx context.Context) (net.Conn, error) {
		if !healthy {
			return nil, errors.New("no answer")
		}
		return dial(a, ctx)
	}))
	rtHealth.id, rtHealth.misses = "", 0
	round := func() error { return x.a.roundRealtime(context.Background(), nil) }
	healthy = false
	for range 6 {
		round()
	}
	if len(runs) != 0 {
		t.Fatalf("a container that never answered was restarted: %q", runs)
	}
	healthy = true
	if err := round(); err != nil {
		t.Fatal(err)
	}
	healthy = false
	for i := 1; i <= 3; i++ {
		if err := round(); err == nil {
			t.Fatalf("miss %d reported nothing", i)
		}
		if want := i == 3; slices.Contains(runs, "restart") != want {
			t.Fatalf("after miss %d: %q", i, runs)
		}
	}
	if !slices.Equal(runs, []string{"unpause", "restart"}) {
		t.Fatalf("runs %q", runs)
	}
	for range 5 {
		round()
	}
	if len(runs) != 2 {
		t.Fatalf("restarted again before it answered: %q", runs)
	}
}

// TestDisableRealtime_RowDeletedAndReadBackThenTheLogin: the tenant row is
// deleted and read back absent, then the cluster's side runs; a row that
// stays fails the disable before the cluster is touched. Without a running
// sp-realtime only the cluster's side runs; without a cluster in phase B, or
// one that is not running, nothing of it.
func TestDisableRealtime_RowDeletedAndReadBackThenTheLogin(t *testing.T) {
	x := newRtFix(t)
	running := true
	pgRunning := true
	t.Cleanup(swap(&dockerInspectContainer, func(_ context.Context, name string) (*dockerx.Container, error) {
		if name == clusterName(testRef) {
			return &dockerx.Container{ID: "pg", Running: pgRunning, Pid: 43}, nil
		}
		return &dockerx.Container{ID: "c", Running: running, Pid: 42, Labels: map[string]string{labelRole: realtimeRole}}, nil
	}))
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	x.reset()
	if err := x.a.DisableRealtime(context.Background(), x.s); err != nil {
		t.Fatal(err)
	}
	calls, cluster := x.log()
	if !slices.Equal(calls, []string{"DELETE " + testRef, "GET " + testRef}) || !slices.Equal(cluster, []string{"disable"}) {
		t.Fatalf("%q %q", calls, cluster)
	}
	// A row that stays.
	x.reset()
	x.mu.Lock()
	x.rows[testRef] = rtadmin.Registered{}
	x.mu.Unlock()
	t.Cleanup(swap(&rtDialHook, func(a *Agent, ctx context.Context) (net.Conn, error) {
		x.mu.Lock()
		x.rows[testRef] = rtadmin.Registered{} // put back after each call: the delete did not take
		x.mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, "tcp", x.srvAddr)
	}))
	if err := x.a.DisableRealtime(context.Background(), x.s); err == nil {
		t.Fatal("a row that stays was not reported")
	}
	if _, cluster := x.log(); len(cluster) != 0 {
		t.Fatalf("the cluster was touched: %q", cluster)
	}
	running = false
	x.reset()
	if err := x.a.DisableRealtime(context.Background(), x.s); err != nil {
		t.Fatal(err)
	}
	if calls, cluster := x.log(); len(calls) != 0 || !slices.Equal(cluster, []string{"disable"}) {
		t.Fatalf("without sp-realtime: %q %q", calls, cluster)
	}
	// A cluster that is not running: nothing of it, and no error.
	pgRunning = false
	x.reset()
	if err := x.a.DisableRealtime(context.Background(), x.s); err != nil || x.sessions != 0 {
		t.Fatalf("a cluster that is not running: %v, %d sessions", err, x.sessions)
	}
	pgRunning = true
	if err := x.a.writeState(testRef, State{Epoch: 1, Generation: 1, Phase: PhaseADone}); err != nil {
		t.Fatal(err)
	}
	x.reset()
	if err := x.a.DisableRealtime(context.Background(), x.s); err != nil || x.sessions != 0 {
		t.Fatalf("a cluster not in phase B: %v, %d sessions", err, x.sessions)
	}
}

// TestRemoveRealtimeTenant_AsksNothingOfTheCluster: the delete's part deletes
// the row and reads it back, and opens no session to the cluster (control:
// the disable, TestDisableRealtime_RowDeletedAndReadBackThenTheLogin, does);
// a row that stays is an error; without a running sp-realtime nothing is asked.
func TestRemoveRealtimeTenant_AsksNothingOfTheCluster(t *testing.T) {
	x := newRtFix(t)
	running := true
	t.Cleanup(swap(&dockerInspectContainer, func(_ context.Context, name string) (*dockerx.Container, error) {
		if name == clusterName(testRef) {
			return &dockerx.Container{ID: "pg", Running: true, Pid: 43}, nil
		}
		return &dockerx.Container{ID: "c", Running: running, Pid: 42, Labels: map[string]string{labelRole: realtimeRole}}, nil
	}))
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	x.reset()
	x.mu.Lock()
	x.sessions = 0
	x.mu.Unlock()
	if err := x.a.RemoveRealtimeTenant(context.Background(), testRef); err != nil {
		t.Fatal(err)
	}
	if calls, cluster := x.log(); !slices.Equal(calls, []string{"DELETE " + testRef, "GET " + testRef}) || len(cluster) != 0 || x.sessions != 0 {
		t.Fatalf("calls %q, cluster %q, sessions %d", calls, cluster, x.sessions)
	}
	x.mu.Lock()
	x.rows[testRef] = rtadmin.Registered{}
	x.mu.Unlock()
	t.Cleanup(swap(&rtDialHook, func(a *Agent, ctx context.Context) (net.Conn, error) {
		x.mu.Lock()
		x.rows[testRef] = rtadmin.Registered{}
		x.mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, "tcp", x.srvAddr)
	}))
	if err := x.a.RemoveRealtimeTenant(context.Background(), testRef); err == nil {
		t.Fatal("a row that stays was not reported")
	}
	running = false
	x.reset()
	if err := x.a.RemoveRealtimeTenant(context.Background(), testRef); err != nil {
		t.Fatal(err)
	}
	if calls, _ := x.log(); len(calls) != 0 {
		t.Fatalf("without sp-realtime: %q", calls)
	}
}

// TestCheckRealtime_Rows: enabled and registered passes; enabled and not
// registered, or sp-realtime not running, fails; disabled with a row left
// fails; disabled and clean, or without sp-realtime, has no row.
func TestCheckRealtime_Rows(t *testing.T) {
	x := newRtFix(t)
	running := true
	t.Cleanup(swap(&dockerInspectContainer, func(context.Context, string) (*dockerx.Container, error) {
		return &dockerx.Container{ID: "c", Running: running, Pid: 42, Labels: map[string]string{labelRole: realtimeRole}}, nil
	}))
	ctx := context.Background()
	off := x.s
	off.Realtime = nil
	row := func(s Spec) string {
		r := x.a.checkRealtime(ctx, s)
		switch {
		case len(r) == 0:
			return "none"
		case r[0].OK:
			return "ok"
		}
		return r[0].Detail
	}
	if got := row(x.s); got != "the project is not registered with sp-realtime" {
		t.Errorf("enabled, not registered: %q", got)
	}
	if got := row(off); got != "none" {
		t.Errorf("disabled, clean: %q", got)
	}
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	if got := row(x.s); got != "ok" {
		t.Errorf("enabled and registered: %q", got)
	}
	if got := row(off); got != "a tenant row of the project is left in sp-realtime" {
		t.Errorf("disabled, row left: %q", got)
	}
	running = false
	if got := row(x.s); got != "sp-realtime is not running" {
		t.Errorf("enabled, not running: %q", got)
	}
	if got := row(off); got != "none" {
		t.Errorf("disabled, not running: %q", got)
	}
}

// TestRoundRealtime_NeverStartsAStoppedContainerOrOneOfAnUncontainedNode: a
// stopped sp-realtime, or any on a node whose containment failed, is not
// restarted by the round however many rounds it misses.
func TestRoundRealtime_NeverStartsAStoppedContainerOrOneOfAnUncontainedNode(t *testing.T) {
	for _, tc := range []string{"stopped", "uncontained"} {
		t.Run(tc, func(t *testing.T) {
			x := newRtFix(t)
			running := true
			t.Cleanup(swap(&dockerInspectContainer, func(context.Context, string) (*dockerx.Container, error) {
				return &dockerx.Container{ID: "ctr-2", Running: running, Pid: 42, Labels: map[string]string{labelRole: realtimeRole}}, nil
			}))
			var runs []string
			t.Cleanup(swap(&dockerRun, func(_ context.Context, args ...string) (string, error) {
				runs = append(runs, args[0])
				return "", nil
			}))
			healthy := true
			dial := rtDialHook
			t.Cleanup(swap(&rtDialHook, func(a *Agent, ctx context.Context) (net.Conn, error) {
				if !healthy {
					return nil, errors.New("no answer")
				}
				return dial(a, ctx)
			}))
			rtHealth.id, rtHealth.misses = "", 0
			if err := x.a.roundRealtime(context.Background(), nil); err != nil {
				t.Fatal(err)
			}
			healthy = false
			if tc == "stopped" {
				running = false
			} else {
				x.a.failed.Store(true)
				t.Cleanup(func() { x.a.failed.Store(false) })
			}
			for range 5 {
				x.a.roundRealtime(context.Background(), nil)
			}
			if len(runs) != 0 {
				t.Fatalf("%s: %q", tc, runs)
			}
		})
	}
}

// TestRealtimeDump_RefusedUnlessItIsThePinsOwn: the schema read from the
// image is refused when its hash differs from the one recorded for the pin;
// where the image is present, its own file is taken.
func TestRealtimeDump_RefusedUnlessItIsThePinsOwn(t *testing.T) {
	img, err := nodecfg.RealtimeImage()
	if err != nil {
		t.Fatal(err)
	}
	real := dockerRun
	t.Cleanup(swap(&dockerRun, func(_ context.Context, args ...string) (string, error) { return "create table x();", nil }))
	if _, err := imageRealtimeDump(context.Background(), img); err == nil || !strings.Contains(err.Error(), "not the one recorded") {
		t.Fatalf("another schema: %v", err)
	}
	dockerRun = real
	if exec.Command("docker", "image", "inspect", img).Run() != nil {
		t.Skipf("%s not present: the control is not run", img)
	}
	if b, err := imageRealtimeDump(context.Background(), img); err != nil || len(b) == 0 {
		t.Fatalf("control: the pin's own schema: %d bytes, %v", len(b), err)
	}
}

// ───────── further refusals, bounds and orderings ─────────

// TestEnableRealtime_TheRowNamesTheProjectsOwnPortOfTheProxy: the tenant row
// names the wire proxy's platform address and the port of the proxy's
// Realtime class that is this project's alone (the class's first port plus
// the project's slice), never a cluster; and the cluster's side is made
// without the opt-in unless the settings carry it.
func TestEnableRealtime_TheRowNamesTheProjectsOwnPortOfTheProxy(t *testing.T) {
	x := newRtFix(t)
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	ad, ok, err := x.a.dashAddrs()
	if !ok || err != nil {
		t.Fatal(err)
	}
	sa := svccfg.Static(x.a.cfg)
	x.mu.Lock()
	body := string(x.bodies[0])
	x.mu.Unlock()
	for _, want := range []string{`"db_host":"` + ad.Pgcap.String() + `"`, fmt.Sprintf(`"db_port":"%d"`, sa.RtPortLo+x.s.SubnetIndex),
		`"external_id":"` + testRef + `"`, `"max_concurrent_users":200`} {
		if !strings.Contains(body, want) {
			t.Errorf("the row %s lacks %s", body, want)
		}
	}
	if x.s.SubnetIndex == 0 || strings.Contains(body, "jwt_secret") {
		t.Fatalf("slice %d; row %s", x.s.SubnetIndex, body)
	}
	if _, cluster := x.log(); !slices.Contains(cluster, "enable false") {
		t.Fatalf("the cluster's side without the opt-in: %q", cluster)
	}
}

// TestEnableRealtime_RefusedWithoutItsSettingsOrAProjectRef: an enable
// without the login's password, the anon key or a socket cap, or for a ref
// that is not one, is refused before a session or a call; so is a disable
// for such a ref, also where no container is asked.
func TestEnableRealtime_RefusedWithoutItsSettingsOrAProjectRef(t *testing.T) {
	for name, edit := range map[string]func(s *Spec){
		"no settings": func(s *Spec) { s.Realtime = nil },
		"no password": func(s *Spec) { s.Realtime.LoginPassword = "" },
		"no anon key": func(s *Spec) { s.Realtime.AnonToken = "" },
		"no cap":      func(s *Spec) { s.Realtime.MaxSockets = 0 },
		"no ref":      func(s *Spec) { s.Ref = testRef + "/../" + testRef },
	} {
		x := newRtFix(t)
		rs := *x.s.Realtime
		x.s.Realtime = &rs
		edit(&x.s)
		err := x.enable()
		calls, cluster := x.log()
		if err == nil || errors.Is(err, ErrRealtimeRefused) || len(calls) != 0 || len(cluster) != 0 || x.sessions != 0 {
			t.Errorf("%s: %v, calls %q, cluster %q, %d sessions", name, err, calls, cluster, x.sessions)
		}
	}
	x := newRtFix(t)
	t.Cleanup(swap(&dockerInspectContainer, func(context.Context, string) (*dockerx.Container, error) {
		return &dockerx.Container{ID: "c", Running: false, Pid: 42, Labels: map[string]string{labelRole: realtimeRole}}, nil
	}))
	x.s.Ref = testRef + "?x"
	err := x.a.DisableRealtime(context.Background(), x.s)
	if calls, cluster := x.log(); err == nil || len(calls) != 0 || len(cluster) != 0 {
		t.Fatalf("a disable for a ref that is not one: %v, %q %q", err, calls, cluster)
	}
}

// TestEnableRealtime_ReservationIsTheLoginsExactName: an extension file that
// reserves a longer name holding the login's, or names the login outside
// the list of reserved roles, does not reserve it.
func TestEnableRealtime_ReservationIsTheLoginsExactName(t *testing.T) {
	for _, file := range []string{
		"supautils.reserved_roles = 'supabase_admin, supapace_realtime_x, x_supapace_realtime'\n",
		"supautils.reserved_memberships = 'supapace_realtime'\nsupautils.reserved_roles = 'supabase_admin'\n",
		"# supautils.reserved_roles = 'supapace_realtime'\n",
		"supautils.reserved_roles = 'supabase_admin,supapace_realtime\n",
	} {
		x := newRtFix(t)
		if err := os.WriteFile(filepath.Join(x.a.p.RenderDir(testRef), "supautils.conf"), []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := x.enable(); !errors.Is(err, ErrRealtimeRefused) || x.sessions != 0 {
			t.Errorf("%q: %v, %d sessions", file, err, x.sessions)
		}
	}
}

// TestEnableRealtime_ReturnsOnceThePartitionIsThere: on a cluster without a
// partition the enable does not return at the join: it waits for Realtime to
// have made one.
func TestEnableRealtime_ReturnsOnceThePartitionIsThere(t *testing.T) {
	x := newRtFix(t)
	x.partsIn = 700 * time.Millisecond
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.parts == 0 {
		t.Fatal("the enable returned before a partition was there")
	}
}

// TestRealtimeDump_ReadWithoutNetworkWritesOrRights: the schema is read in a
// container of the pinned image that is never pulled, has no network, no
// capability, no writable root and Realtime's uid, and runs cat alone.
func TestRealtimeDump_ReadWithoutNetworkWritesOrRights(t *testing.T) {
	var got []string
	t.Cleanup(swap(&dockerRun, func(_ context.Context, args ...string) (string, error) {
		got = args
		return "", nil
	}))
	imageRealtimeDump(context.Background(), "the-image@sha256:0")
	line := strings.Join(got, " ")
	uid := fmt.Sprint(svccfg.RealtimeUID)
	for _, want := range []string{"run --rm ", " --network none ", " --read-only ", " --cap-drop ALL ", " --security-opt no-new-privileges ",
		" --user " + uid + ":" + uid + " ", " --pull never ", " --entrypoint cat -- the-image@sha256:0 " + realtime.TenantDumpPath} {
		if !strings.Contains(line, want) {
			t.Errorf("docker %s: lacks %q", line, want)
		}
	}
	for _, never := range []string{"-v", "--volume", "--mount", "--privileged", "--cap-add", "--pid", "-e", "--env"} {
		if slices.Contains(got, never) {
			t.Errorf("docker %s: carries %s", line, never)
		}
	}
}

// TestRealtime_DistributionFlagsAndOverlayMode: the distribution's flags are
// exactly the loopback interface, no port mapper and the one fixed port; the
// overlay on disk is read-only for everyone.
func TestRealtime_DistributionFlagsAndOverlayMode(t *testing.T) {
	x := rtContainerFix(t, nil)
	c, err := x.a.realtimeContainer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := c.Env["ERL_AFLAGS"], "-proto_dist inet_tcp -kernel inet_dist_use_interface {127,0,0,1} -start_epmd false -erl_epmd_port 4370"; got != want {
		t.Errorf("ERL_AFLAGS %q, want %q", got, want)
	}
	fi, err := os.Stat(strings.Split(c.Mounts[0], ":")[0])
	if err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("overlay on disk: %v, %v", fi.Mode(), err)
	}
	if c.Pids != 512 || len(c.Cmd) != 0 {
		t.Errorf("pids %d, command %q", c.Pids, c.Cmd)
	}
}

// TestRoundRealtime_AnAnswerForgetsTheMisses: misses count in a row only:
// two, an answer, and two more restart nothing.
func TestRoundRealtime_AnAnswerForgetsTheMisses(t *testing.T) {
	x := newRtFix(t)
	t.Cleanup(swap(&dockerInspectContainer, func(context.Context, string) (*dockerx.Container, error) {
		return &dockerx.Container{ID: "ctr-3", Running: true, Pid: 42, Labels: map[string]string{labelRole: realtimeRole}}, nil
	}))
	var runs []string
	t.Cleanup(swap(&dockerRun, func(_ context.Context, args ...string) (string, error) {
		runs = append(runs, args[0])
		return "", nil
	}))
	healthy := true
	dial := rtDialHook
	t.Cleanup(swap(&rtDialHook, func(a *Agent, ctx context.Context) (net.Conn, error) {
		if !healthy {
			return nil, errors.New("no answer")
		}
		return dial(a, ctx)
	}))
	rtHealth.id, rtHealth.misses = "", 0
	for _, h := range []bool{true, false, false, true, false, false, true} {
		healthy = h
		if err := x.a.roundRealtime(context.Background(), nil); (err == nil) != h {
			t.Fatalf("a round with healthy %t: %v", h, err)
		}
	}
	if len(runs) != 0 {
		t.Fatalf("restarted without three misses in a row: %q", runs)
	}
}

// TestDisableRealtime_JudgedByTheRowReadBack: a deletion Realtime answers
// with an error although the row is gone (it does so when the project's
// database does not answer) is a disable that went through; control: with
// the row still there the same answer fails it and the cluster is not
// touched. A container of that name that is not the platform's is not called.
func TestDisableRealtime_JudgedByTheRowReadBack(t *testing.T) {
	x := newRtFix(t)
	labels := map[string]string{labelRole: realtimeRole}
	t.Cleanup(swap(&dockerInspectContainer, func(context.Context, string) (*dockerx.Container, error) {
		return &dockerx.Container{ID: "c", Running: true, Pid: 42, Labels: labels}, nil
	}))
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	x.reset()
	x.mu.Lock()
	x.delCode = 500
	x.mu.Unlock()
	if err := x.a.DisableRealtime(context.Background(), x.s); err != nil {
		t.Fatalf("an error answer with the row gone: %v", err)
	}
	if calls, cluster := x.log(); !slices.Equal(calls, []string{"DELETE " + testRef, "GET " + testRef}) || !slices.Equal(cluster, []string{"disable"}) {
		t.Fatalf("%q %q", calls, cluster)
	}
	x.reset()
	x.mu.Lock()
	x.rows[testRef], x.delKeep = rtadmin.Registered{}, true
	x.mu.Unlock()
	err := x.a.DisableRealtime(context.Background(), x.s)
	if err == nil || !strings.Contains(err.Error(), "still there") || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("control: an error answer with the row left: %v", err)
	}
	if _, cluster := x.log(); len(cluster) != 0 {
		t.Fatalf("the cluster was touched: %q", cluster)
	}
	labels = map[string]string{}
	x.reset()
	if err := x.a.DisableRealtime(context.Background(), x.s); err != nil {
		t.Fatal(err)
	}
	if calls, cluster := x.log(); len(calls) != 0 || !slices.Equal(cluster, []string{"disable"}) {
		t.Fatalf("a container that is not the platform's: %q %q", calls, cluster)
	}
	x.reset()
	r := x.a.checkRealtime(context.Background(), x.s)
	if calls, _ := x.log(); len(calls) != 0 || len(r) != 1 || r[0].OK || !strings.Contains(r[0].Detail, "is not running") {
		t.Fatalf("the check's row beside a container that is not the platform's: %+v, calls %q", r, calls)
	}
}

// TestEnableRealtime_WaitsForRealtimesSessionOnTheCluster: a cluster with
// partitions but no session of Realtime's login (the wire proxy does not
// carry its sessions yet) gets the warm-up socket, which joins again until
// Realtime connects; with both there is no socket (control).
func TestEnableRealtime_WaitsForRealtimesSessionOnTheCluster(t *testing.T) {
	x := newRtFix(t)
	x.parts, x.connectAt = 5, 2
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	calls, _ := x.log()
	joins := 0
	for _, c := range calls {
		if strings.HasPrefix(c, "join ") {
			joins++
		}
	}
	if joins < 2 || x.rtConns != 1 {
		t.Fatalf("joins %d, sessions %d: %q", joins, x.rtConns, calls)
	}
	x.reset()
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	if calls, _ := x.log(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "socket") }) {
		t.Fatalf("control: a socket with Realtime connected: %q", calls)
	}
}

// ───────── the key set after a rotation ─────────

// TestSyncKeySet_BringsRealtimesKeySetToTheStores: a key the store no longer
// holds leaves the project's tenant row at the next key-set sync — the key
// set alone is written, read back, and not written again; the registry is
// asked only after a change. Controls: an unchanged set, a project without a
// row, a node whose projects do not use Realtime and a Realtime that is not
// running write nothing; a failed write is an error and is made up.
func TestSyncKeySet_BringsRealtimesKeySetToTheStores(t *testing.T) {
	x := newRtFix(t)
	ctx := context.Background()
	running := true
	t.Cleanup(swap(&dockerInspectContainer, func(_ context.Context, name string) (*dockerx.Container, error) {
		if name != svccfg.RealtimeName {
			return nil, nil // no REST container: that part is skipped
		}
		return &dockerx.Container{ID: "c", Running: running, Pid: 42, Labels: map[string]string{labelRole: realtimeRole}}, nil
	}))
	asked := 0
	read := rtRegistryKeys
	t.Cleanup(swap(&rtRegistryKeys, func(a *Agent, ctx context.Context, ref string) (json.RawMessage, bool, error) {
		asked++
		return read(a, ctx, ref)
	}))
	keys := slices.Clone(x.s.Keys)
	x.a.SetKeySource(func(context.Context, string) ([]jwtx.Key, error) { return slices.Clone(keys), nil })
	sync := func() error {
		x.reset()
		asked = 0
		_, err := x.a.SyncKeySet(ctx, x.s.Ref)
		return err
	}
	puts := func() int {
		calls, _ := x.log()
		n := 0
		for _, c := range calls {
			if strings.HasPrefix(c, "PUT ") {
				n++
			}
		}
		return n
	}
	rotate := func() string {
		priv, kid, err := jwtx.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		old := keys[len(keys)-1].KID
		keys = append(slices.Clone(keys[:len(keys)-1]), jwtx.Key{KID: kid, Class: "issuer", Pub: &priv.PublicKey})
		return old
	}

	// A node whose projects do not use Realtime: the source is not even asked.
	if err := sync(); err != nil || asked != 0 || puts() != 0 {
		t.Fatalf("no shared Realtime wanted: %v, registry asked %d, %d writes", err, asked, puts())
	}
	if err := os.MkdirAll(x.a.svcEnvDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(x.a.svcEnvFile(svccfg.RealtimeName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// No row yet: nothing is written, and the registry is not asked twice.
	if err := sync(); err != nil || asked != 1 || puts() != 0 {
		t.Fatalf("no row: %v, registry asked %d, %d writes", err, asked, puts())
	}
	if err := sync(); err != nil || asked != 0 {
		t.Fatalf("no row, again: %v, registry asked %d", err, asked)
	}
	// The read that found no row names the project as missing, without a read of its own.
	if m, err := x.a.RealtimeMissing(ctx, []string{x.s.Ref, "other0000000000000000"}); err != nil || !slices.Equal(m, []string{x.s.Ref}) || asked != 0 {
		t.Fatalf("missing after a read without a row: %q %v, registry asked %d", m, err, asked)
	}
	// Enabled with the store's keys: asked once more (the enable wrote the row), nothing written.
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	if err := sync(); err != nil || asked != 1 || puts() != 0 {
		t.Fatalf("control, an unchanged key set: %v, registry asked %d, %d writes", err, asked, puts())
	}
	if m, _ := x.a.RealtimeMissing(ctx, []string{x.s.Ref}); len(m) != 0 {
		t.Fatalf("control: missing after the row was found: %q", m)
	}
	// A rotation: the old key leaves the row; limits and the rest stay.
	old := rotate()
	if err := sync(); err != nil || puts() != 1 {
		calls, _ := x.log()
		t.Fatalf("after a rotation: %v, calls %q", err, calls)
	}
	x.mu.Lock()
	body, reg, row := string(x.bodies[0]), string(x.regKeys), x.rows[testRef]
	x.mu.Unlock()
	var doc map[string]map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &doc); err != nil || len(doc) != 1 || len(doc["tenant"]) != 1 || doc["tenant"]["jwt_jwks"] == nil {
		t.Fatalf("the write carries more than the key set: %s", body)
	}
	if strings.Contains(reg, old) || !strings.Contains(reg, keys[len(keys)-1].KID) || row.MaxSockets != 200 {
		t.Fatalf("registry %s (old key %s), row %+v", reg, old, row)
	}
	if err := sync(); err != nil || asked != 0 || puts() != 0 {
		t.Fatalf("after the write, again: %v, registry asked %d, %d writes", err, asked, puts())
	}
	// A write that fails is an error and is made again.
	rotate()
	x.mu.Lock()
	x.putCode = 500
	x.mu.Unlock()
	if err := sync(); err == nil || puts() != 1 {
		t.Fatalf("a failed write: %v, %d writes", err, puts())
	}
	x.mu.Lock()
	x.putCode = 0
	x.mu.Unlock()
	if err := sync(); err != nil || puts() != 1 {
		t.Fatalf("the write made up: %v, %d writes", err, puts())
	}
	// Realtime not running: nothing, no error; made up once it runs.
	rotate()
	running = false
	if err := sync(); err != nil || asked != 0 || puts() != 0 {
		t.Fatalf("not running: %v, registry asked %d, %d writes", err, asked, puts())
	}
	running = true
	if err := sync(); err != nil || puts() != 1 {
		t.Fatalf("running again: %v, %d writes", err, puts())
	}
	// A write Realtime answers well but does not keep is an error.
	rotate()
	x.mu.Lock()
	x.dropRow = true
	x.mu.Unlock()
	if err := sync(); err == nil || !strings.Contains(err.Error(), "after its write") {
		t.Fatalf("a write that was not kept: %v", err)
	}
}

// TestRealtime_JanitorOneProjectATask: the janitor is on with one project a
// task and room for as many tasks as the wire proxy's class has ports.
func TestRealtime_JanitorOneProjectATask(t *testing.T) {
	x := rtContainerFix(t, nil)
	c, err := x.a.realtimeContainer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range map[string]string{"RUN_JANITOR": "true", "JANITOR_CHUNK_SIZE": "1", "JANITOR_MAX_CHILDREN": "4096", "CLUSTER_STRATEGIES": "NONE"} {
		if c.Env[n] != want {
			t.Errorf("%s = %q, want %q", n, c.Env[n], want)
		}
	}
	// No discovery of other nodes is a setting the container is not made without.
	if !slices.Contains(svccfg.RealtimeEnv, "CLUSTER_STRATEGIES") || slices.Contains(svccfg.RealtimeEnvForbidden, "CLUSTER_STRATEGIES") {
		t.Errorf("CLUSTER_STRATEGIES: mandatory %q, forbidden %q", svccfg.RealtimeEnv, svccfg.RealtimeEnvForbidden)
	}
}

// TestDisableRealtime_AClusterThatTakesNoSessionIsLeft: a running cluster
// that does not take the platform's session does not fail the disable — the
// tenant row is deleted first and the login is left, as for a cluster that
// is not running; control: a session that opens and whose statements fail
// is the disable's error.
func TestDisableRealtime_AClusterThatTakesNoSessionIsLeft(t *testing.T) {
	x := newRtFix(t)
	t.Cleanup(swap(&dockerInspectContainer, func(_ context.Context, name string) (*dockerx.Container, error) {
		if name == clusterName(testRef) {
			return &dockerx.Container{ID: "pg", Running: true, Pid: 43}, nil
		}
		return &dockerx.Container{ID: "c", Running: true, Pid: 42, Labels: map[string]string{labelRole: realtimeRole}}, nil
	}))
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	fail := fmt.Errorf("agent: %s: %w: connection refused", testRef, errRtNoSession)
	t.Cleanup(swap(&rtSessionHook, func(*Agent, context.Context, Spec, func(*pgx.Conn) (int, int, error)) (int, int, error) {
		return 0, 0, fail
	}))
	x.reset()
	if err := x.a.DisableRealtime(context.Background(), x.s); err != nil {
		t.Fatalf("a cluster that takes no session: %v", err)
	}
	if calls, _ := x.log(); !slices.Equal(calls, []string{"DELETE " + testRef, "GET " + testRef}) {
		t.Fatalf("the tenant row: %q", calls)
	}
	fail = errors.New("permission denied")
	if err := x.a.DisableRealtime(context.Background(), x.s); err == nil {
		t.Fatal("control: a failed statement was not the disable's error")
	}
}

// TestRegistryKeys_OwnRoleAndCapped: the read of a tenant
// row's key set opens its session on the platform database's socket as the
// registry's own role, to the registry's database, and its statement takes
// at most 64 KiB of one row. (The test's name is short: the socket's path
// under the test's directory must fit a socket address.)
func TestRegistryKeys_OwnRoleAndCapped(t *testing.T) {
	if !strings.Contains(sqlRegistryKeys, "pg_catalog.left(jwt_jwks::text, 65536)") || !strings.HasSuffix(sqlRegistryKeys, " limit 1") {
		t.Fatalf("the statement is not capped: %s", sqlRegistryKeys)
	}
	x := newRtFix(t)
	sock := filepath.Join(x.a.pdbDir(), "sock")
	if err := os.MkdirAll(sock, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(sock, ".s.PGSQL.5432"))
	if err != nil {
		t.Skipf("no socket at the test's path (%v)", err)
	}
	defer ln.Close()
	startup := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		head := make([]byte, 8)
		if _, err := io.ReadFull(c, head); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(head[:4])-8)
		io.ReadFull(c, body)
		startup <- strings.ReplaceAll(string(body), "\x00", " ")
	}()
	if _, _, err := x.a.registryKeys(context.Background(), testRef); err == nil {
		t.Fatal("a server that only hangs up answered")
	}
	select {
	case got := <-startup:
		if !strings.Contains(" "+got, " user realtime_meta ") || !strings.Contains(" "+got, " database realtime ") {
			t.Fatalf("the session asked for: %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no session reached the platform database's socket")
	}
}

// TestEnableRealtime_ASessionWithoutAPartitionIsNotReady: a cluster that
// shows a session of Realtime's login but no partition of realtime.messages
// still gets the warm-up socket.
func TestEnableRealtime_ASessionWithoutAPartitionIsNotReady(t *testing.T) {
	x := newRtFix(t)
	x.rtConns = 1
	if err := x.enable(); err != nil {
		t.Fatal(err)
	}
	if calls, _ := x.log(); !slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "socket ") }) {
		t.Fatalf("no socket for a cluster without a partition: %q", calls)
	}
}

// TestRoundRealtime_GuardsEachProjectOnceAProcess: the round makes the guard
// of realtime.subscription on the running phase-B cluster of each project
// with Realtime on, once a process. A project without Realtime, or without a
// phase-B state, is not asked; one whose cluster is stopped is asked again
// at the next round. A cluster that took no session, or on which the guard
// could not be made, never fails the round (other projects' steps wait for
// it) and is asked again only after rtGuardRetry.
func TestRoundRealtime_GuardsEachProjectOnceAProcess(t *testing.T) {
	x := newRtFix(t)
	t.Cleanup(swap(&rtDrop, &dropSet{refs: map[string]bool{}}))
	t.Cleanup(swap(&rtGuarded, map[string]bool{}))
	t.Cleanup(swap(&rtGuardAfter, map[string]time.Time{}))
	running := false
	t.Cleanup(swap(&dockerInspectContainer, func(_ context.Context, name string) (*dockerx.Container, error) {
		if name == clusterName(testRef) {
			return &dockerx.Container{ID: "pg", Running: running, Pid: 43}, nil
		}
		return nil, nil
	}))
	specs := []Spec{x.s, {Ref: "aaaaaaaaaaaaaaaaaaa2"}, {Ref: "aaaaaaaaaaaaaaaaaaa3", SvcSpec: SvcSpec{Realtime: &RealtimeSpec{}}}}
	var asked int
	var fail error
	t.Cleanup(swap(&rtSessionHook, func(_ *Agent, _ context.Context, s Spec, f func(*pgx.Conn) (int, int, error)) (int, int, error) {
		if s.Ref != testRef {
			t.Errorf("asked %s", s.Ref)
		}
		asked++
		if fail != nil {
			return 0, 0, fail
		}
		return f(nil)
	}))
	var made int
	t.Cleanup(swap(&bootstrapEnsureRealtimeGuard, func(context.Context, *pgx.Conn) (bool, error) { made++; return made == 1, nil }))
	var reloads int
	var reloadErr error
	t.Cleanup(swap(&rtReloadHook, func(_ *Agent, _ context.Context, ref string) error {
		if ref != testRef {
			t.Errorf("reload of %s", ref)
		}
		reloads++
		return reloadErr
	}))
	round := func() error { return x.a.guardRealtime(context.Background(), specs) }
	if err := round(); err != nil || asked != 0 {
		t.Fatalf("a stopped cluster: asked %d: %v", asked, err)
	}
	running, fail = true, fmt.Errorf("agent: %s: %w", testRef, errRtNoSession)
	if err := round(); err != nil || asked != 1 || made != 0 {
		t.Fatalf("a cluster that took no session: asked %d, made %d: %v", asked, made, err)
	}
	fail = nil
	if err := round(); err != nil || asked != 1 {
		t.Fatalf("asked again at once after a failure: asked %d: %v", asked, err)
	}
	delete(rtGuardAfter, testRef)
	fail = errors.New("permission denied")
	if err := round(); err != nil || asked != 2 || made != 0 || !time.Now().Before(rtGuardAfter[testRef]) {
		t.Fatalf("a failed statement on a project's cluster: asked %d, made %d, the round's error: %v", asked, made, err)
	}
	if reloads != 0 {
		t.Fatalf("reloads before the guard was made: %d", reloads)
	}
	delete(rtGuardAfter, testRef)
	fail, reloadErr = nil, errors.New("sp-realtime: no answer")
	if err := round(); err != nil || made != 1 || reloads != 1 {
		t.Fatalf("made %d, reloads %d: %v", made, reloads, err)
	}
	reloadErr = nil
	if err := round(); err != nil || asked != 3 || made != 1 || reloads != 2 {
		t.Fatalf("asked again once made, or the failed reload not tried again: asked %d, made %d, reloads %d: %v", asked, made, reloads, err)
	}
	if err := round(); err != nil || reloads != 2 {
		t.Fatalf("a reload with nothing to drop: %d: %v", reloads, err)
	}
	// A guard found as made (another process, the same cluster) drops nothing.
	t.Cleanup(swap(&rtGuarded, map[string]bool{}))
	if err := round(); err != nil || made != 2 || reloads != 2 {
		t.Fatalf("a guard already in place: made %d, reloads %d: %v", made, reloads, err)
	}
	// The guard made and its read-back failed: the sockets are dropped all the
	// same (the next try finds the guard in place and reports nothing).
	t.Cleanup(swap(&rtGuarded, map[string]bool{}))
	t.Cleanup(swap(&bootstrapEnsureRealtimeGuard, func(context.Context, *pgx.Conn) (bool, error) {
		return true, errors.New("the session was cut")
	}))
	if err := round(); err != nil || reloads != 3 || rtGuarded[testRef] {
		t.Fatalf("a guard made in a session that failed after it: reloads %d, guarded %t: %v", reloads, rtGuarded[testRef], err)
	}
}

// TestEnableRealtime_DropsTheSocketsWhenTheClusterSaysSo: when the cluster's
// side reports subscriptions the guard would refuse, the enable has Realtime
// reload the tenant after the tenant row; otherwise not. A reload that fails
// fails the enable and is tried again by the next enable even though the
// cluster's side reports nothing then.
func TestEnableRealtime_DropsTheSocketsWhenTheClusterSaysSo(t *testing.T) {
	x := newRtFix(t)
	reloads := func() (n int) {
		_, cluster := x.log()
		for _, c := range cluster {
			if c == "reload "+testRef {
				n++
			}
		}
		return n
	}
	if err := x.enable(); err != nil || reloads() != 0 {
		t.Fatalf("nothing to drop: %d reloads: %v", reloads(), err)
	}
	x.mu.Lock()
	x.drop = true
	x.mu.Unlock()
	fail := errors.New("sp-realtime: no answer")
	t.Cleanup(swap(&rtReloadHook, func(*Agent, context.Context, string) error { return fail }))
	if err := x.enable(); !errors.Is(err, fail) {
		t.Fatalf("a failed reload: %v", err)
	}
	x.mu.Lock()
	x.drop = false
	x.mu.Unlock()
	var n int
	t.Cleanup(swap(&rtReloadHook, func(_ *Agent, _ context.Context, ref string) error { n++; return nil }))
	if err := x.enable(); err != nil || n != 1 {
		t.Fatalf("the next enable: %d reloads: %v", n, err)
	}
	if err := x.enable(); err != nil || n != 1 {
		t.Fatalf("an enable after it: %d reloads: %v", n, err)
	}
	// The cluster's side failed after it reported the drop (the revoke made,
	// the read-back cut): the next enable, which finds nothing to report,
	// still has the sockets dropped.
	cut := errors.New("the session was cut")
	back := swap(&bootstrapEnableRealtime, func(context.Context, *pgx.Conn, string, bool) (bool, error) { return true, cut })
	err := x.enable()
	back()
	if !errors.Is(err, cut) || n != 1 {
		t.Fatalf("a cluster side that failed after the drop: %d reloads: %v", n, err)
	}
	if err := x.enable(); err != nil || n != 2 {
		t.Fatalf("the enable after a cut one: %d reloads: %v", n, err)
	}
}

// TestEnableRealtime_TakeBackReloadsAfterARestart: the step that takes
// service_role back is killed between the revoke and the reload; retried by
// a fresh process (no mark in memory, the cluster reporting nothing since the
// revoke is done), it still reloads, from the operation's own TakeBack. A
// repeated enable that keeps the opt-in does not.
func TestEnableRealtime_TakeBackReloadsAfterARestart(t *testing.T) {
	x := newRtFix(t)
	var n int
	t.Cleanup(swap(&rtReloadHook, func(*Agent, context.Context, string) error { n++; return nil }))
	t.Cleanup(swap(&rtDrop, &dropSet{refs: map[string]bool{}})) // the fresh process
	if err := x.enable(); err != nil || n != 0 {
		t.Fatalf("an enable that takes nothing back: %d reloads: %v", n, err)
	}
	x.s.Realtime.TakeBack = true
	if err := x.enable(); err != nil || n != 1 {
		t.Fatalf("the retried take-back: %d reloads: %v", n, err)
	}
}
