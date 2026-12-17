package agent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/deploy/edge"
	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// fnAgent is newTestAgent with functions on, the seccomp profile and the
// main service on disk (the configuration label reads both) and the
// functions network as EnsureEdgeNetwork makes it.
func fnAgent(t *testing.T) (*Agent, *fakeHost, Spec) {
	t.Helper()
	a, f, s := newTestAgent(t)
	s.Functions = &FunctionsSpec{EnvGen: 3}
	t.Cleanup(swap(&loadKEK, func(string) (secrets.KEK, error) { return fnTestKEK, nil }))
	for _, d := range []string{a.fnDir(s.Ref), a.fnRenderDir(s.Ref)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for path, data := range map[string][]byte{a.seccompFile(): []byte("{}"), filepath.Join(a.edgeDir(), "main", "index.ts"): edge.Main} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.EnsureEdgeNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	return a, f, s
}

func TestRuntimeArgs_Hardening(t *testing.T) {
	a, _, s := fnAgent(t)
	flags, tail, err := a.runtimeArgs(s, fnTestName(s.Ref))
	if err != nil {
		t.Fatal(err)
	}
	addr := svccfg.RuntimeAddr(a.cfg, s.SubnetIndex).String()
	joined := " " + strings.Join(flags, " ") + " "
	for _, want := range []string{"--pull never", "--user 700005:700005", "--cap-drop ALL", "--security-opt no-new-privileges",
		"--security-opt seccomp=" + a.seccompFile(), "--read-only", "--tmpfs /tmp:rw,noexec,nosuid,size=128m",
		"--memory 512m", "--memory-swap 512m", "--cpus 1", "--pids-limit 256", "--ulimit core=0", "--ulimit nofile=4096:4096",
		"--no-healthcheck", "--ipc private", "--network edge", "--ip " + addr, "--sysctl net.ipv6.conf.all.disable_ipv6=1",
		"--add-host " + s.Ref + ".sp.test:10.212.16.2", "--label supapace.role=fn", "--label supapace.ref=" + s.Ref, "-e DENO_DIR=/tmp/deno",
		"--name " + fnTestName(s.Ref), "--hostname " + fnTestName(s.Ref), "--dns-search .", "--dns 1.1.1.1", "--dns 9.9.9.9"} {
		if !strings.Contains(joined, " "+want+" ") {
			t.Errorf("missing %q", want)
		}
	}
	for _, never := range []string{"--restart", "--privileged", "--cap-add", "--inspect", "--event-worker", "--network-alias", "-p", "--publish"} {
		if slices.ContainsFunc(flags, func(x string) bool { return strings.HasPrefix(x, never) }) {
			t.Errorf("has %s", never)
		}
	}
	if strings.Count(joined, " --network ") != 1 {
		t.Error("more than one network")
	}
	want := []string{"--", "public.ecr.aws/supabase/edge-runtime@sha256:185b4039d8e8ffe0a3a41b425bd299a51100a590d04e05aa4c2be1d66d09cb5d",
		"start", "--main-service", "/srv/main", "-p", "9000", "-i", addr}
	if !slices.Equal(tail, want) {
		t.Errorf("tail %q, want %q", tail, want)
	}
	// Every mount is a read-only directory: a file replaced by rename behind a
	// file mount is not seen.
	mounts := flagValues(flags, "-v")
	if len(mounts) != 3 {
		t.Fatalf("mounts %q", mounts)
	}
	if want := []string{filepath.Join(a.edgeDir(), "main") + ":/srv/main:ro", a.fnDir(s.Ref) + ":/srv/functions:ro",
		a.fnRenderDir(s.Ref) + ":/srv/fn:ro"}; !slices.Equal(mounts, want) {
		t.Errorf("mounts %q, want %q", mounts, want)
	}
	for _, m := range mounts {
		src, rest, _ := strings.Cut(m, ":")
		if !strings.HasSuffix(rest, ":ro") || strings.Contains(filepath.Base(src), ".") {
			t.Errorf("mount %q is not a read-only directory", m)
		}
	}
	if slices.Contains(flags, "SSL_CERT_FILE=/srv/ca/ca.pem") {
		t.Error("the node CA without a node CA")
	}

	// The project's memory figure, and the node CA where the node has one.
	s.Functions.MemMB = 768
	if err := os.MkdirAll(a.p.CADir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.nodeCA(), []byte(testCACert), 0o444); err != nil {
		t.Fatal(err)
	}
	flags, _, err = a.runtimeArgs(s, fnTestName(s.Ref))
	if err != nil {
		t.Fatal(err)
	}
	joined = " " + strings.Join(flags, " ") + " "
	for _, want := range []string{"--memory 768m", "--memory-swap 768m", "-e DENO_TLS_CA_STORE=mozilla,system", "-e SSL_CERT_FILE=/srv/ca/ca.pem",
		"-v " + filepath.Join(a.edgeDir(), "ca") + ":/srv/ca:ro"} {
		if !strings.Contains(joined, " "+want+" ") {
			t.Errorf("missing %q", want)
		}
	}
}

// mainCreate is the main's worker creation call: the object passed to
// userWorkers.create.
func mainCreate(t *testing.T, src string) string {
	t.Helper()
	i := strings.Index(src, "EdgeRuntime.userWorkers.create({")
	if i < 0 || strings.Count(src, "userWorkers.create(") != 1 {
		t.Fatal("the main does not create its workers in one place")
	}
	j := strings.Index(src[i:], "\n    });")
	if j < 0 {
		t.Fatal("end of the create call not found")
	}
	return src[i : i+j]
}

// The main never lets the runtime build a worker from a directory: the
// bundle is read first (a missing one answers 404 before any worker is
// made) and always passed as maybeEszip.
func TestRuntime_NeverGivenASourcePath(t *testing.T) {
	src := string(edge.Main)
	call := mainCreate(t, src)
	if !regexp.MustCompile(`(?m)^\s*maybeEszip,\s*$`).MatchString(call) {
		t.Error("the create call does not always pass maybeEszip")
	}
	read := regexp.MustCompile(`try \{ maybeEszip = await Deno\.readFile\(` + "`" + `\$\{dir\}/bundle\.eszip` + "`" + `\); \} catch \{ return j\(404, "not_found"\); \}`)
	if loc := read.FindStringIndex(src); loc == nil || loc[0] > strings.Index(src, call) {
		t.Error("the bundle is not read, with a 404 when missing, before the worker is created")
	}
	if !strings.Contains(call, "allowRemoteModules: false") {
		t.Error("remote modules allowed")
	}
}

// Every permission class a worker is not granted is null: an empty list
// grants the whole class. Only env (the passed map) and net (the network is
// the control) are all; read and write are the worker's /tmp.
func TestMain_NoEmptyPermissionList(t *testing.T) {
	call := mainCreate(t, string(edge.Main))
	i := strings.Index(call, "permissions: {")
	if i < 0 {
		t.Fatal("no permissions")
	}
	block := call[i:]
	block = block[:strings.Index(block, "}")]
	got := map[string]string{}
	for _, m := range regexp.MustCompile(`(allow_\w+): ([^,]+),`).FindAllStringSubmatch(block, -1) {
		got[m[1]] = m[2]
	}
	want := map[string]string{"allow_env": "[]", "allow_net": "[]", "allow_read": `["/tmp"]`, "allow_write": `["/tmp"]`,
		"allow_run": "null", "allow_ffi": "null", "allow_sys": "null", "allow_import": "null"}
	if len(got) != len(want) {
		t.Errorf("classes %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

// The guards and bounds of the main as shipped.
func TestMain_GuardsAsShipped(t *testing.T) {
	src := string(edge.Main)
	for _, want := range []string{
		`const HDR = "x-supapace-fn";`,
		`const MAX_INFLIGHT = 32, MAX_QUEUE = 32, QUEUE_WAIT_MS = 5_000;`,
		`const LIMITS = { memoryLimitMb: 150, cpuTimeSoftLimitMs: 1_000, cpuTimeHardLimitMs: 2_000, workerTimeoutMs: 400_000 };`,
		`const TMP_QUOTA = 16 << 20;`,
		`tmpFsConfig: { quota: TMP_QUOTA },`,
		"poolKey: `${env.ref}:${slug}:${f.version}:${env.gen}`,",
		`if (!(await fromGateway(req))) return j(403, "forbidden");`,
		`fwd.headers.delete(HDR);`,
		`const SLUG = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;`,
		`Object.hasOwn(man, slug)`,
		`if (f.verify_jwt !== false && !(await verifyJWT(req, env))) return j(401, "invalid_jwt");`,
		`if (cur.length < 16) throw new Error("gateway secret missing");`,
		// The previous generation's secret: in constant time, from the file's
		// second line only, for PREV_GRACE_MS after the file was written.
		`const PREV_GRACE_MS = 5_000;`,
		`return { cur, prev: prev && prev.length >= 16 ? prev : undefined, written: st.mtime?.getTime() ?? 0 };`,
		`return s.prev !== undefined && now >= s.written && now - s.written < PREV_GRACE_MS && eq(got, s.prev);`,
		// Every request is decided on the file read for it: no cached secret
		// outlives the file's rewrite (a key rotation, the grace's end).
		"const got = te.encode(req.headers.get(HDR) ?? \"\");\n  let s: Secrets;\n  try { s = await readSecrets(); } catch { return false; }\n  return accepts(got, s, Date.now());\n}",
		`if (h?.alg !== "RS256" || typeof p?.exp !== "number" || p.exp * 1000 < Date.now()) return false;`,
		`if (await crypto.subtle.verify(alg, key, sig, data)) return true;`,
		`if (!(await admit())) return j(429, "too_many_requests");`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("the main lacks %s", want)
		}
	}
	// The header check is the first statement of the handler: health and
	// routing come after it.
	h := src[strings.Index(src, "Deno.serve(async (req: Request) => {"):]
	if strings.Index(h, "fromGateway(req)") > strings.Index(h, "/_internal/health") {
		t.Error("health is answered before the header check")
	}
	// The slug pattern is the route file's.
	if fnSlugRE.String() != `^[A-Za-z][A-Za-z0-9_-]{0,63}$` {
		t.Error("the manifest's slug pattern is not the main's")
	}
}

func TestFnFiles_ModesOwnersAndContent(t *testing.T) {
	a, _, s := fnAgent(t)
	s.Keys = prKeys(t)
	dash, kid, err := jwtx.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s.Keys = append(s.Keys, jwtx.Key{KID: kid, Class: jwtx.ClassDashboard, Pub: &dash.PublicKey})
	s.Functions.Env = map[string]string{"MY_VAR": "own", "SUPABASE_ANON_KEY": "anon-token", "SUPABASE_SERVICE_ROLE_KEY": "service-token"}
	key := svccfg.Secret(secrets.KEK{7}, "node", svccfg.FnKeyName, 32)
	files, err := a.fnFiles(s, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatalf("%d files", len(files))
	}
	for _, f := range files {
		if f.dir != a.fnRenderDir(s.Ref) || f.mode != 0o400 || f.uid != s.UID || f.gid != s.GID {
			t.Errorf("%s/%s %o %d:%d, want 0400 at the project's uid in %s", f.dir, f.name, f.mode, f.uid, f.gid, a.fnRenderDir(s.Ref))
		}
	}
	if files[1].name != "gw" || string(files[1].data) != svccfg.FnHeader(key, s.Ref, 3) {
		t.Errorf("gw holds %q", files[1].data)
	}
	var env fnEnv
	if err := json.Unmarshal(files[0].data, &env); err != nil || files[0].name != "env.json" {
		t.Fatal(files[0].name, err)
	}
	wantVars := map[string]string{"SUPABASE_URL": "https://" + s.Ref + ".sp.test", "MY_VAR": "own",
		"SUPABASE_ANON_KEY": "anon-token", "SUPABASE_SERVICE_ROLE_KEY": "service-token"}
	if env.Gen != 3 || env.Ref != s.Ref || len(env.Vars) != len(wantVars) {
		t.Errorf("env %+v", env)
	}
	for k, v := range wantVars {
		if env.Vars[k] != v {
			t.Errorf("%s = %q", k, env.Vars[k])
		}
	}
	keys, err := jwtx.ParseJWKS(env.JWKS, "issuer")
	if err != nil || len(keys) != 3 {
		t.Fatalf("jwks: %v, %d keys", err, len(keys))
	}
	for _, k := range keys {
		if k.KID == kid {
			t.Error("the dashboard's key is among a project's keys")
		}
	}
}

// gw is the current generation's header secret alone, or with PrevGen set
// that and the previous one's on a second line; a previous generation that is
// not below the current one is refused.
func TestFnFiles_PreviousGeneration(t *testing.T) {
	a, _, s := fnAgent(t)
	key := svccfg.Secret(secrets.KEK{7}, "node", svccfg.FnKeyName, 32)
	gw := func() (string, error) {
		files, err := a.fnFiles(s, key)
		if err != nil {
			return "", err
		}
		return string(files[1].data), nil
	}
	if got, err := gw(); err != nil || got != svccfg.FnHeader(key, s.Ref, 3) {
		t.Errorf("no previous: %q %v", got, err)
	}
	for _, p := range []int64{2, 0} {
		s.Functions.PrevGen = &p
		if got, err := gw(); err != nil || got != svccfg.FnHeader(key, s.Ref, 3)+"\n"+svccfg.FnHeader(key, s.Ref, p) {
			t.Errorf("previous %d: %q %v", p, got, err)
		}
	}
	for _, p := range []int64{3, 4, -1} {
		s.Functions.PrevGen = &p
		if _, err := gw(); err == nil {
			t.Errorf("previous %d of 3 accepted", p)
		}
	}
}

func TestFnFiles_EnvironmentRefusals(t *testing.T) {
	a, _, s := fnAgent(t)
	key := []byte("k")
	for name, env := range map[string]map[string]string{
		"platform prefix":       {"SUPABASE_URL": "x"},
		"platform prefix lower": {"supabase_db_url": "x"},
		"node prefix":           {"SP_X": "x"},
		"node prefix lower":     {"sp_x": "x"},
		"bad name":              {"A-B": "x"},
		"empty name":            {"": "x"},
		"NUL":                   {"A": "x\x00y"},
		"too large":             {"A": strings.Repeat("x", svccfg.EnvMaxBytes)},
	} {
		s.Functions.Env = env
		if _, err := a.fnFiles(s, key); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	s.Functions.Env = map[string]string{"A": strings.Repeat("x", svccfg.EnvMaxBytes-3), "_b": ""}
	if _, err := a.fnFiles(s, key); err != nil {
		t.Errorf("control: %v", err)
	}
	s.Functions.EnvGen = -1
	if _, err := a.fnFiles(s, key); err == nil {
		t.Error("a negative generation accepted")
	}
}

func TestFnManifest_Refusals(t *testing.T) {
	b, err := fnManifestJSON([]Fn{{Slug: "hello", Version: 2, VerifyJWT: true}, {Slug: "open-1", Version: 1}})
	if err != nil || string(b) != `{"hello":{"version":2,"verify_jwt":true},"open-1":{"version":1,"verify_jwt":false}}` {
		t.Fatalf("%s %v", b, err)
	}
	if b, err := fnManifestJSON(nil); err != nil || string(b) != "{}" {
		t.Errorf("empty: %s %v", b, err)
	}
	many := make([]Fn, svccfg.FnMax+1)
	for i := range many {
		many[i] = Fn{Slug: fmt.Sprintf("f%d", i), Version: 1}
	}
	for name, fns := range map[string][]Fn{
		"__proto__":     {{Slug: "__proto__", Version: 1}},
		"dot segment":   {{Slug: "..", Version: 1}},
		"slash":         {{Slug: "a/b", Version: 1}},
		"version 0":     {{Slug: "a", Version: 0}},
		"twice":         {{Slug: "a", Version: 1}, {Slug: "a", Version: 2}},
		"too many":      many,
		"long":          {{Slug: "a" + strings.Repeat("b", 64), Version: 1}},
		"internal path": {{Slug: "_internal", Version: 1}},
	} {
		if _, err := fnManifestJSON(fns); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := fnManifestJSON(many[:svccfg.FnMax]); err != nil {
		t.Errorf("control, %d functions: %v", svccfg.FnMax, err)
	}
}

// The functions network's member rule for the start of s's runtime: each
// refusal with its control on the same path.
func TestGate_EdgeMembers(t *testing.T) {
	a, _, s := fnAgent(t)
	own := svccfg.RuntimeAddr(a.cfg, s.SubnetIndex).String()
	other := svccfg.RuntimeAddr(a.cfg, s.SubnetIndex+1).String()
	const b = "bbbbbbbbbb0123456789"
	member := func(name, role, ref, addr string) ctrConf {
		var c ctrConf
		c.Name, c.Labels = "/"+name, map[string]string{"supapace.role": role, "supapace.ref": ref}
		c.Networks = map[string]struct {
			IPAMConfig *struct{ IPv4Address string }
			IPAddress  string
		}{"edge": {IPAddress: addr}}
		return c
	}
	for _, tc := range []struct {
		what string
		c    ctrConf
		ok   bool
	}{
		{"own runtime at its address", member(fnTestName(s.Ref), "fn", s.Ref, own), true},
		{"own runtime at another project's address", member(fnTestName(s.Ref), "fn", s.Ref, other), false},
		{"another runtime at its address", member(fnTestName(b), "fn", b, other), true},
		{"a runtime named by its ref", member("fn-"+b, "fn", b, other), false},
		{"another runtime at this project's address", member(fnTestName(b), "fn", b, own), false},
		{"a runtime with another ref label", member(fnTestName(b), "fn", s.Ref, other), false},
		{"a runtime without the role", member(fnTestName(b), "cluster", b, other), false},
		{"a runtime of a malformed ref", member("fn-B", "fn", "B", other), false},
		{"a runtime below the range", member(fnTestName(b), "fn", b, "10.212.16.15"), false},
		{"a runtime past the range", member(fnTestName(b), "fn", b, svccfg.RuntimeAddr(a.cfg, a.cfg.Slices()-1).Next().String()), false},
		{"the gateway at its address", member("sp-gateway", "gateway", "", "10.212.16.2"), true},
		{"the gateway elsewhere", member("sp-gateway", "gateway", "", "10.212.16.4"), false},
		{"the pooler at its address", member("sp-pooler", "pooler", "", "10.212.16.3"), true},
		{"the pooler at the gateway's", member("sp-pooler", "pooler", "", "10.212.16.2"), false},
		{"a cluster", member("pg-"+s.Ref, "cluster", s.Ref, "10.212.16.5"), false},
		{"anything else", member("x", "", "", "10.212.16.6"), false},
	} {
		why := a.edgeViolation(tc.c, s)
		if (why == "") != tc.ok {
			t.Errorf("%s: %q", tc.what, why)
		}
	}
	var off ctrConf
	off.Name = "/x"
	if why := a.edgeViolation(off, s); why != "" {
		t.Errorf("a container off the network: %q", why)
	}
}

// StartRuntime creates the runtime, passes it through its gate and starts
// it; a refusal removes it unstarted. A running runtime of the current
// configuration is left as it is.
func TestStartRuntime_GateThenStart(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	f.ctr(fakeCtr{Name: fnTestName("bbbbbbbbbb0123456789"), Running: true, CapDrop: []string{"ALL"},
		Labels: map[string]string{"supapace.role": "fn", "supapace.ref": "bbbbbbbbbb0123456789"},
		Nets:   map[string]string{"edge": svccfg.RuntimeAddr(a.cfg, s.SubnetIndex).String()}})
	err := a.StartRuntime(ctx, s)
	if !errors.Is(err, ErrContainment) || !strings.Contains(err.Error(), "the address of the runtime of "+s.Ref) {
		t.Fatalf("a runtime at this project's address: %v", err)
	}
	if c, _ := dockerInspectContainer(ctx, fnTestName(s.Ref)); c != nil {
		t.Error("the refused runtime was left")
	}
	if len(f.argv("start")) != 0 {
		t.Error("started despite the refusal")
	}

	// Control: the squatter gone, the same start passes.
	f.ctrs[fnTestName("bbbbbbbbbb0123456789")].Nets["edge"] = svccfg.RuntimeAddr(a.cfg, s.SubnetIndex+1).String()
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	c, _ := dockerInspectContainer(ctx, fnTestName(s.Ref))
	if c == nil || !c.Running {
		t.Fatal("not running")
	}
	if err := a.StartRuntime(ctx, s); err != nil || len(f.argv("create")) != 2 {
		t.Errorf("a second start made it again: %v, %d creates", err, len(f.argv("create")))
	}

	// Any of the gate's conditions refuses: a member that adds a capability.
	f.ctr(fakeCtr{Name: fnTestName("cccccccccc0123456789"), Running: true, CapDrop: []string{"ALL"}, CapAdd: []string{"NET_ADMIN"},
		Labels: map[string]string{"supapace.role": "fn", "supapace.ref": "cccccccccc0123456789"},
		Nets:   map[string]string{"edge": svccfg.RuntimeAddr(a.cfg, s.SubnetIndex+2).String()}})
	f.ctrs[fnTestName(s.Ref)].Running = false
	if err := a.StartRuntime(ctx, s); !errors.Is(err, ErrContainment) {
		t.Errorf("a member with a capability: %v", err)
	}
	delete(f.ctrs, fnTestName("cccccccccc0123456789"))
	f.nftErr = errors.New("tables differ")
	if err := a.StartRuntime(ctx, s); !errors.Is(err, ErrContainment) {
		t.Errorf("unverified tables: %v", err)
	}
	f.nftErr = nil
	a.SetContainmentFailed(true)
	if err := a.StartRuntime(ctx, s); !errors.Is(err, ErrContainment) {
		t.Errorf("containment_failed: %v", err)
	}
	a.SetContainmentFailed(false)
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Errorf("control: %v", err)
	}
}

func TestEnsureEdgeNetwork_ForeignRefused(t *testing.T) {
	a, f, _ := newTestAgent(t)
	ctx := context.Background()
	f.net(fakeNet{Network: dockerx.Network{Name: "edge", Internal: true, Subnet: a.cfg.Edge(), BridgeName: "spx0",
		Options: map[string]string{"com.docker.network.bridge.name": "spx0"}}})
	if err := a.EnsureEdgeNetwork(ctx); !errors.Is(err, ErrContainment) {
		t.Errorf("internal: %v", err)
	}
	f.nets["edge"].Internal = false
	f.nets["edge"].Subnet = "10.212.40.0/21"
	if err := a.EnsureEdgeNetwork(ctx); !errors.Is(err, ErrContainment) {
		t.Errorf("another subnet: %v", err)
	}
	f.nets["edge"].Subnet = a.cfg.Edge()
	f.nets["edge"].IPv6 = true
	if err := a.EnsureEdgeNetwork(ctx); !errors.Is(err, ErrContainment) {
		t.Errorf("IPv6: %v", err)
	}
	f.nets["edge"].IPv6 = false
	if err := a.EnsureEdgeNetwork(ctx); err != nil {
		t.Errorf("control: %v", err)
	}
	if len(f.argv("network", "create")) != 0 {
		t.Error("an existing network was made again")
	}
}

// fnState scripts `{{.State.Running}} {{.State.ExitCode}}` of the fake's
// containers: a stopped one exits with code.
func fnState(f *fakeHost, code map[string]string) {
	f.onRun = func(args []string, _ []byte) (string, error, bool) {
		if len(args) < 4 || args[0] != "container" || flagValue(args, "--format") != "{{.State.Running}} {{.State.ExitCode}}" {
			return "", nil, false
		}
		name := positional(args)[0]
		f.mu.Lock()
		defer f.mu.Unlock()
		c, ok := f.ctrs[name]
		switch {
		case !ok:
			return "", errors.New("docker: no such container"), true
		case c.Running:
			return "true 0\n", nil, true
		}
		return "false " + code[name] + "\n", nil, true
	}
}

// Exit 137 is read as out of memory (Docker's flag stays false on cgroup
// v2); any other ending is not.
func TestRuntimeEnded_Exit137IsOutOfMemory(t *testing.T) {
	_, f, s := fnAgent(t)
	ctx := context.Background()
	codes := map[string]string{}
	fnState(f, codes)
	if ended, oom, err := runtimeEnded(ctx, s.Ref); err != nil || ended || oom {
		t.Errorf("absent: %v %v %v", ended, oom, err)
	}
	c := f.ctr(fakeCtr{Name: fnTestName(s.Ref), Running: true, Labels: map[string]string{"supapace.role": "fn", "supapace.ref": s.Ref}})
	if ended, oom, _ := runtimeEnded(ctx, s.Ref); ended || oom {
		t.Error("running read as ended")
	}
	c.Running = false
	for code, want := range map[string]bool{"137": true, "0": false, "1": false, "143": false} {
		codes[fnTestName(s.Ref)] = code
		if ended, oom, err := runtimeEnded(ctx, s.Ref); err != nil || !ended || oom != want {
			t.Errorf("exit %s: ended %v oom %v %v", code, ended, oom, err)
		}
	}
	codes[fnTestName(s.Ref)] = "x"
	if _, _, err := runtimeEnded(ctx, s.Ref); err == nil {
		t.Error("an unreadable state accepted")
	}
}

// The round keeps the runtime of every project with functions running —
// starting again one that ended — and removes every other of the role:
// a project without functions, a stopped one, one no longer listed. An
// asleep member's runtime is not the round's to remove.
func TestRoundFunctions_KeepsWantedRemovesOthers(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	fnState(f, map[string]string{fnTestName(s.Ref): "137"})
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	f.ctrs[fnTestName(s.Ref)].Running = false // ended out of memory
	off := Spec{Ref: "bbbbbbbbbb0123456789", SubnetIndex: 15}
	stopped := Spec{Ref: "cccccccccc0123456789", SubnetIndex: 16}
	stopped.Functions = &FunctionsSpec{}
	stopped.Stopped = true
	asleep := Spec{Ref: "eeeeeeeeee0123456789", SubnetIndex: 18}
	asleep.Functions = &FunctionsSpec{Asleep: true}
	for i, ref := range []string{off.Ref, stopped.Ref, "dddddddddd0123456789", asleep.Ref} {
		f.ctr(fakeCtr{Name: fnTestName(ref), Running: true, CapDrop: []string{"ALL"}, Labels: map[string]string{"supapace.role": "fn", "supapace.ref": ref},
			Nets: map[string]string{"edge": svccfg.RuntimeAddr(a.cfg, 15+i).String()}})
	}
	pg := f.ctr(fakeCtr{Name: clusterName(off.Ref), Running: true, Labels: map[string]string{"supapace.role": "cluster", "supapace.ref": off.Ref}})
	if err := a.roundFunctions(ctx, []Spec{s, off, stopped, asleep}); err != nil {
		t.Fatal(err)
	}
	var names []string
	for n := range f.ctrs {
		names = append(names, n)
	}
	slices.Sort(names)
	// The asleep member's runtime stays: a wake or an idle stop owns it.
	want := []string{fnTestName(s.Ref), fnTestName(asleep.Ref), clusterName(off.Ref)}
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Errorf("containers %q", names)
	}
	if c := f.ctrs[fnTestName(s.Ref)]; c == nil || !c.Running {
		t.Error("the runtime that ended was not started again")
	}
	if !pg.Running {
		t.Error("another role touched")
	}
	if !slices.ContainsFunc(f.calls(), func(c string) bool { return strings.HasPrefix(c, "docker start -- "+fnTestName(s.Ref)) }) {
		t.Error("no start")
	}
}

// DisableFunctions removes the runtime and the environment and header
// secret; the deployed bundles stay.
func TestDisableFunctions_RemovesRuntimeAndSecrets(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	dir := a.fnRenderDir(s.Ref)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "gw"), []byte("x"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := a.DisableFunctions(ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.ctrs[fnTestName(s.Ref)]; ok {
		t.Error("the runtime is left")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the secrets are left: %v", err)
	}
	if err := a.DisableFunctions(ctx, s); err != nil {
		t.Errorf("again: %v", err)
	}
}

// The runtime's gate refuses an fn-<ref> that is on another network too, has
// a restart policy or shares a namespace, and a functions network that is
// absent; each with its control.
func TestCheckRuntime_RefusesWhatTheStartNeverMakes(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	addr := svccfg.RuntimeAddr(a.cfg, s.SubnetIndex).String()
	put := func(c fakeCtr) {
		c.Name, c.CapDrop = fnTestName(s.Ref), []string{"ALL"}
		c.Labels = map[string]string{"supapace.role": "fn", "supapace.ref": s.Ref}
		if c.Nets == nil {
			c.Nets = map[string]string{"edge": addr}
		}
		delete(f.ctrs, c.Name)
		f.ctr(c)
	}
	put(fakeCtr{})
	if err := a.checkRuntime(ctx, s); err != nil {
		t.Fatalf("control: %v", err)
	}
	for what, c := range map[string]fakeCtr{
		"restart policy":  {Restart: "always"},
		"another network": {Nets: map[string]string{"edge": addr, "platform": "10.212.0.40"}},
		"shared netns":    {NetMode: "container:abc"},
	} {
		put(c)
		if err := a.checkRuntime(ctx, s); !errors.Is(err, ErrContainment) {
			t.Errorf("%s: %v", what, err)
		}
	}
	put(fakeCtr{})
	delete(f.nets, "edge")
	if err := a.checkRuntime(ctx, s); !errors.Is(err, ErrContainment) {
		t.Errorf("no functions network: %v", err)
	}
}

// A changed seccomp profile or main service makes the runtime again; an
// unchanged one leaves it.
func TestStartRuntime_NewConfigurationMakesItAgain(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := a.StartRuntime(ctx, s); err != nil || len(f.argv("create")) != 1 {
		t.Fatalf("control: %v, %d creates", err, len(f.argv("create")))
	}
	main := filepath.Join(a.edgeDir(), "main", "index.ts")
	if err := os.Remove(main); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(main, []byte("changed"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := a.StartRuntime(ctx, s); err != nil || len(f.argv("create")) != 2 {
		t.Errorf("a changed main: %v, %d creates", err, len(f.argv("create")))
	}
	f.ctrs[fnTestName(s.Ref)].Nets["edge"] = svccfg.RuntimeAddr(a.cfg, s.SubnetIndex+1).String()
	if err := a.StartRuntime(ctx, s); err != nil || len(f.argv("create")) != 3 {
		t.Errorf("another address: %v, %d creates", err, len(f.argv("create")))
	}
}

// The manifest goes into a directory of the project, never through a link.
func TestWriteManifest_RefusesALink(t *testing.T) {
	a, _, s := fnAgent(t)
	s.UID, s.GID = os.Getuid(), os.Getgid()
	if err := os.Remove(a.fnDir(s.Ref)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(a.p.ProjectDir(s.Ref), 0o700); err != nil {
		t.Fatal(err)
	}
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, a.fnDir(s.Ref)); err != nil {
		t.Fatal(err)
	}
	if err := a.writeManifest(s, []byte("{}")); err == nil {
		t.Error("written through a link")
	}
	if _, err := os.Stat(filepath.Join(elsewhere, "manifest.json")); err == nil {
		t.Error("the manifest landed behind the link")
	}
	if err := os.Remove(a.fnDir(s.Ref)); err != nil {
		t.Fatal(err)
	}
	if err := a.writeManifest(s, []byte("{}")); err != nil {
		t.Fatalf("control: %v", err)
	}
	fi, err := os.Stat(filepath.Join(a.fnDir(s.Ref), "manifest.json"))
	if err != nil || fi.Mode().Perm() != 0o400 {
		t.Errorf("manifest: %v %v", fi, err)
	}
}

// Without a project (the node check's view) a runtime is judged by its name,
// labels and range only.
func TestGate_EdgeMembersWithoutAProject(t *testing.T) {
	a, _, _ := fnAgent(t)
	var c ctrConf
	c.Name, c.Labels = "/"+fnTestName("bbbbbbbbbb0123456789"), map[string]string{"supapace.role": "fn", "supapace.ref": "bbbbbbbbbb0123456789"}
	c.Networks = map[string]struct {
		IPAMConfig *struct{ IPv4Address string }
		IPAddress  string
	}{"edge": {IPAddress: svccfg.RuntimeAddr(a.cfg, 0).String()}}
	if why := a.edgeViolation(c, Spec{}); why != "" {
		t.Errorf("a runtime at slice 0's address: %q", why)
	}
	c.Networks["edge"] = struct {
		IPAMConfig *struct{ IPv4Address string }
		IPAddress  string
	}{IPAddress: "10.212.16.5"}
	if why := a.edgeViolation(c, Spec{}); why == "" {
		t.Error("a runtime outside the range")
	}
}

// On a containment failure a function runtime is a tenant's container like a
// cluster: disconnected from the functions network, then killed (it runs a
// tenant's code and holds no state). Control: the gateway, on the same
// network, is neither disconnected nor stopped.
func TestStopAllTenants_KillsFunctionRuntimes(t *testing.T) {
	a, f, s := fnAgent(t)
	healthy(a, f, s)
	tenants(a, f, s)
	f.ctrs["sp-gateway"].Nets["edge"] = svccfg.Static(a.cfg).GatewayEdge.String()
	f.ctr(fakeCtr{Name: fnTestName(s.Ref), Running: true, CapDrop: []string{"ALL"},
		Labels: map[string]string{"supapace.role": "fn", "supapace.ref": s.Ref},
		Nets:   map[string]string{"edge": svccfg.RuntimeAddr(a.cfg, s.SubnetIndex).String()}})
	f.ctr(fakeCtr{Name: fnTestName("bbbbbbbbbb0123456789"), Labels: map[string]string{"supapace.role": "fn", "supapace.ref": "bbbbbbbbbb0123456789"}})
	if err := a.StopAllTenants(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := f.ctrs[fnTestName(s.Ref)]; c.Running || len(c.Nets) != 0 {
		t.Errorf("the runtime: running %v, networks %v", c.Running, c.Nets)
	}
	if k := f.argv("kill"); !slices.ContainsFunc(k, func(x []string) bool { return slices.Equal(x, []string{"kill", "--", fnTestName(s.Ref)}) }) {
		t.Errorf("kills %q: the runtime was not killed", k)
	}
	if g := f.ctrs["sp-gateway"]; !g.Running || g.Nets["edge"] == "" {
		t.Errorf("control, the gateway: running %v, networks %v", g.Running, g.Nets)
	}
	for _, m := range f.mutations() {
		if strings.Contains(m, "sp-gateway") || strings.Contains(m, "bbbbbbbbbb") || (strings.HasPrefix(m, "docker stop") && strings.Contains(m, fnTestName(s.Ref))) {
			t.Errorf("unexpected call %q", m)
		}
	}
}

// A runtime is never created over a mount source that is not there (Docker
// would make it, empty and root-owned, where a removed project's files
// were): no create, nothing made on disk. Control: fnAgent's directories.
func TestStartRuntime_NotRenderedMakesNothing(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	for _, d := range []string{a.fnRenderDir(s.Ref), a.fnDir(s.Ref)} {
		if err := os.Remove(d); err != nil {
			t.Fatal(err)
		}
		if err := a.StartRuntime(ctx, s); err == nil || !strings.Contains(err.Error(), "not rendered") || len(f.argv("create")) != 0 {
			t.Fatalf("without %s: %v, creates %q", d, err, f.argv("create"))
		}
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.StartRuntime(ctx, s); err != nil || len(f.argv("create")) != 1 {
		t.Fatalf("control: %v, creates %q", err, f.argv("create"))
	}
}

// fnTestKEK is the node key fnAgent's agent derives its function key from.
var fnTestKEK = secrets.KEK{9, 8, 7}

// fnTestName is runtimeName under fnTestKEK.
func fnTestName(ref string) string {
	m := hmac.New(sha256.New, svccfg.Secret(fnTestKEK, nodecfg.Default("sp.test").NodeID, svccfg.FnKeyName, 32))
	m.Write([]byte("supapace/fn-name/" + ref))
	return "fn-" + hex.EncodeToString(m.Sum(nil)[:8])
}

// The runtime's resolvers are the node file's, never the host's, with no
// search domain.
func TestRuntimeArgs_Resolvers(t *testing.T) {
	a, _, s := fnAgent(t)
	flags, _, err := a.runtimeArgs(s, fnTestName(s.Ref))
	if err != nil {
		t.Fatal(err)
	}
	if got := flagValues(flags, "--dns"); !slices.Equal(got, nodecfg.DefaultFunctionsDNS) {
		t.Errorf("default resolvers %q", got)
	}
	if got := flagValues(flags, "--dns-search"); !slices.Equal(got, []string{"."}) {
		t.Errorf("search domains %q", got)
	}
	a.cfg.FunctionsDNS = []string{"198.51.100.53"}
	if flags, _, err = a.runtimeArgs(s, fnTestName(s.Ref)); err != nil || !slices.Equal(flagValues(flags, "--dns"), []string{"198.51.100.53"}) {
		t.Errorf("the node's resolvers: %q %v", flagValues(flags, "--dns"), err)
	}
	for _, x := range flags {
		if strings.HasPrefix(x, "--dns-opt") || x == "--network-alias" {
			t.Errorf("has %s", x)
		}
	}
}

// A runtime's name says nothing of its ref: it is an HMAC under the node's
// function key, other for another ref and another node.
func TestRuntimeName_OpaquePerRefAndNode(t *testing.T) {
	a, _, s := fnAgent(t)
	n, err := a.runtimeName(s.Ref)
	if err != nil || n != fnTestName(s.Ref) || !runtimeNameRE.MatchString(n) {
		t.Fatalf("%q %v", n, err)
	}
	if strings.Contains(n, s.Ref[:6]) {
		t.Errorf("%q holds the ref", n)
	}
	if other, _ := a.runtimeName("bbbbbbbbbb0123456789"); other == n {
		t.Error("another ref, the same name")
	}
	a.cfg.NodeID = "another-node"
	if other, _ := a.runtimeName(s.Ref); other == n {
		t.Error("another node, the same name")
	}
	t.Cleanup(swap(&loadKEK, func(string) (secrets.KEK, error) { return secrets.KEK{}, errors.New("no key") }))
	if _, err := a.runtimeName(s.Ref); err == nil {
		t.Error("a name without the node key")
	}
}

// A runtime is found by its labels: one of another name (an earlier one
// named after its ref) is removed and the new one made; the gate refuses a
// runtime of the project under another name, and two of them.
func TestStartRuntime_FindsRuntimesByLabel(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	old := "fn-" + s.Ref
	f.ctr(fakeCtr{Name: old, Running: true, CapDrop: []string{"ALL"}, Labels: map[string]string{"supapace.role": "fn", "supapace.ref": s.Ref},
		Nets: map[string]string{"edge": svccfg.RuntimeAddr(a.cfg, s.SubnetIndex).String()}})
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, left := f.ctrs[old]; left {
		t.Error("the runtime of another name is left")
	}
	if c := f.ctrs[fnTestName(s.Ref)]; c == nil || !c.Running {
		t.Fatal("the runtime under its name does not run")
	}
	if err := a.checkRuntime(ctx, s); err != nil {
		t.Fatalf("control: %v", err)
	}
	f.ctr(fakeCtr{Name: "fn-0123456789abcdef", CapDrop: []string{"ALL"}, Labels: map[string]string{"supapace.role": "fn", "supapace.ref": s.Ref},
		Nets: map[string]string{"edge": svccfg.RuntimeAddr(a.cfg, s.SubnetIndex).String()}})
	if err := a.checkRuntime(ctx, s); !errors.Is(err, ErrContainment) || !strings.Contains(err.Error(), "2 runtimes") {
		t.Errorf("two runtimes of the project: %v", err)
	}
	delete(f.ctrs, fnTestName(s.Ref))
	if err := a.checkRuntime(ctx, s); !errors.Is(err, ErrContainment) || !strings.Contains(err.Error(), "is named") {
		t.Errorf("the project's runtime under another name: %v", err)
	}
	pg := f.ctr(fakeCtr{Name: clusterName(s.Ref), Running: true, Labels: map[string]string{"supapace.role": "cluster", "supapace.ref": s.Ref}})
	if err := a.StopRuntime(ctx, s.Ref); err != nil || len(f.ctrs) != 1 {
		t.Errorf("stop by label: %v, left %d", err, len(f.ctrs))
	}
	if !pg.Running {
		t.Error("the stop touched the cluster")
	}
}

// The node check knows the functions network, and its row edge-members
// refuses what the member rule refuses.
func TestNodeCheck_EdgeMembers(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	if err := a.checkNetworks([]dockerNet{{"edge", "bridge"}}, nil); err != nil {
		t.Errorf("edge: %v", err)
	}
	if err := a.checkNetworks([]dockerNet{{"edge2", "bridge"}}, nil); err == nil {
		t.Error("control: edge2 known")
	}
	if err := a.checkEdgeMembers(ctx); err != nil {
		t.Errorf("an empty network: %v", err)
	}
	f.ctr(fakeCtr{Name: fnTestName(s.Ref), Running: true, CapDrop: []string{"ALL"}, Labels: map[string]string{"supapace.role": "fn", "supapace.ref": s.Ref},
		Nets: map[string]string{"edge": svccfg.RuntimeAddr(a.cfg, s.SubnetIndex).String()}})
	if err := a.checkEdgeMembers(ctx); err != nil {
		t.Errorf("control, a runtime: %v", err)
	}
	stranger := f.ctr(fakeCtr{Name: "sp-test-x", Running: true, CapDrop: []string{"ALL"}, Nets: map[string]string{"edge": "10.212.16.5"}})
	if err := a.checkEdgeMembers(ctx); err == nil {
		t.Error("a stranger on the network")
	}
	stranger.Nets = map[string]string{}
	f.ctrs[fnTestName(s.Ref)].CapAdd = []string{"NET_RAW"}
	if err := a.checkEdgeMembers(ctx); err == nil {
		t.Error("a runtime with a capability")
	}
	f.ctrs[fnTestName(s.Ref)].CapAdd = nil
	f.nets["edge"].Internal = true
	if err := a.checkEdgeMembers(ctx); err == nil {
		t.Error("another network named edge")
	}
	delete(f.nets, "edge")
	if err := a.checkEdgeMembers(ctx); err != nil {
		t.Errorf("no network: %v", err)
	}
}

// The start gate of a project's containers judges the functions network's
// members too: a cluster there is refused, a runtime at its address is not.
func TestCheckContainment_EdgeMembers(t *testing.T) {
	a, f, s := fnAgent(t)
	healthy(a, f, s)
	ctx := context.Background()
	f.ctr(fakeCtr{Name: fnTestName(s.Ref), Running: true, CapDrop: []string{"ALL"}, Labels: map[string]string{"supapace.role": "fn", "supapace.ref": s.Ref},
		Nets: map[string]string{"edge": svccfg.RuntimeAddr(a.cfg, s.SubnetIndex).String()}})
	if err := a.CheckContainment(ctx, s); err != nil {
		t.Fatalf("control: %v", err)
	}
	f.ctr(fakeCtr{Name: clusterName(s.Ref), CapDrop: []string{"ALL"}, Labels: map[string]string{"supapace.role": "cluster", "supapace.ref": s.Ref},
		Nets: map[string]string{"edge": "10.212.16.6", networkName(s.Ref): a.cfg.ClusterAddr(s.SubnetIndex).String()}})
	if err := a.CheckContainment(ctx, s); !errors.Is(err, ErrContainment) || !strings.Contains(err.Error(), "edge") {
		t.Errorf("a cluster on the functions network: %v", err)
	}
}

// A running runtime of the current configuration at its address, but of
// another name, is not adopted: it is made again under its name.
func TestStartRuntime_AnotherNameIsMadeAgain(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	c := *f.ctrs[fnTestName(s.Ref)]
	delete(f.ctrs, c.Name)
	c.Name, c.ID = "fn-0000000000000000", ""
	f.ctr(c)
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, left := f.ctrs["fn-0000000000000000"]; left || f.ctrs[fnTestName(s.Ref)] == nil {
		t.Errorf("a runtime of another name was adopted: %v", slices.Collect(maps.Keys(f.ctrs)))
	}
}

// A stranger on the functions network refuses a project's start; the gate
// finds it among the network's members.
func TestCheckContainment_StrangerOnTheFunctionsNetwork(t *testing.T) {
	a, f, s := fnAgent(t)
	healthy(a, f, s)
	ctx := context.Background()
	if err := a.CheckContainment(ctx, s); err != nil {
		t.Fatalf("control: %v", err)
	}
	f.ctr(fakeCtr{Name: "sp-test-x", Running: true, CapDrop: []string{"ALL"}, Nets: map[string]string{"edge": "10.212.16.6"}})
	if err := a.CheckContainment(ctx, s); !errors.Is(err, ErrContainment) || !strings.Contains(err.Error(), "sp-test-x") {
		t.Errorf("a stranger on the functions network: %v", err)
	}
}

// The round leaves a wanted runtime that runs alone: nothing is removed,
// made or started. Control: TestRoundFunctions_KeepsWantedRemovesOthers,
// where the same round starts one that ended.
func TestRoundFunctions_LeavesARunningRuntimeAlone(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	fnState(f, nil)
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	before := f.mutations()
	if err := a.roundFunctions(ctx, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	if after := f.mutations(); len(after) != len(before) {
		t.Errorf("the round touched a running runtime: %q", after[len(before):])
	}
	if c := f.ctrs[fnTestName(s.Ref)]; c == nil || !c.Running {
		t.Error("the runtime does not run")
	}
}

// Two runtimes of one project are never left, whichever Docker lists first:
// all go and one is made under the project's name. Control: the single
// runtime before, which a second start leaves alone.
func TestStartRuntime_TwoOfAProjectAreMadeAgain(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := a.StartRuntime(ctx, s); err != nil || len(f.argv("create")) != 1 {
		t.Fatalf("control, one runtime: %v, %d creates", err, len(f.argv("create")))
	}
	for i, n := range []string{"fn-0000000000000000", "fn-ffffffffffffffff"} {
		f.ctr(fakeCtr{Name: n, Running: true, CapDrop: []string{"ALL"}, Labels: map[string]string{"supapace.role": "fn", "supapace.ref": s.Ref},
			Nets: map[string]string{"edge": svccfg.RuntimeAddr(a.cfg, s.SubnetIndex+1+i).String()}})
	}
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	cs, err := runtimesOf(ctx, s.Ref)
	if err != nil || len(cs) != 1 || cs[0].Name != fnTestName(s.Ref) || !cs[0].Running || len(f.argv("create")) != 2 {
		t.Errorf("after a start with three runtimes: %v %v, %d creates", cs, err, len(f.argv("create")))
	}
}
