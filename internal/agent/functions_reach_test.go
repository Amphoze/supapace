//go:build reach

package agent

// The function runtime on a bare node, as root, with the edge-runtime image
// loaded and the node's ruleset in force (make node-proof PKG=internal/agent
// RUN=TestNode_Runtime). The agent itself writes the files, makes the
// functions network and starts two projects' runtimes; the test installs a
// hostile function's bundle (built here with the pinned image) as a deploy
// would, and calls the runtimes from the host as the gateway does.

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nft"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/nsdial"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/svccfg"
)

//go:embed testdata/edge/probe/index.ts
var fnProbeSrc []byte

const fnTestLabel = "supapace.test=1"

// fnBundle builds the probe function into an eszip bundle with module
// checksums, with the pinned image, offline.
func fnBundle(t *testing.T) []byte {
	t.Helper()
	img, err := nodecfg.EdgeRuntimeImage()
	if err != nil {
		t.Fatal(err)
	}
	src, out := t.TempDir(), t.TempDir()
	for _, d := range []string{src, out} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(src, "index.ts"), fnProbeSrc, 0o444); err != nil {
		t.Fatal(err)
	}
	nodeDocker(t, "run", "--rm", "--pull", "never", "--label", fnTestLabel, "--network", "none", "--read-only", "--tmpfs", "/tmp",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-e", "DENO_DIR=/tmp/deno",
		"-v", src+":/src:ro", "-v", out+":/out", img, "bundle", "--entrypoint", "/src/index.ts", "--output", "/out/bundle.eszip",
		"--checksum", "sha256")
	b, err := os.ReadFile(filepath.Join(out, "bundle.eszip"))
	if err != nil || !strings.HasPrefix(string(b), "ESZIP2.3") {
		t.Fatalf("bundle: %v", err)
	}
	return b
}

// fnInstall puts b as version 1 of each slug into s's functions directory,
// as a deploy does: directories 0700, the file 0400, all at the project's uid.
func fnInstall(t *testing.T, a *Agent, s Spec, b []byte, slugs ...string) {
	t.Helper()
	mk := func(d string) {
		if err := os.Mkdir(d, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
		if err := os.Chown(d, s.UID, s.GID); err != nil {
			t.Fatal(err)
		}
	}
	mk(a.fnDir(s.Ref))
	for _, slug := range slugs {
		d := filepath.Join(a.fnDir(s.Ref), slug)
		mk(d)
		mk(filepath.Join(d, "1"))
		f := filepath.Join(d, "1", "bundle.eszip")
		if err := os.WriteFile(f, b, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(f, s.UID, s.GID); err != nil {
			t.Fatal(err)
		}
	}
}

type fnRT struct {
	t    *testing.T
	a    *Agent
	s    Spec
	addr string
}

// call sends a request to the runtime as the gateway does, with the
// project's header secret (as on disk) unless hdr says otherwise.
func (r fnRT) call(path string, hdr map[string]string) (int, string) {
	r.t.Helper()
	req, _ := http.NewRequest("GET", "http://"+r.addr+":9000"+path, nil)
	gw, err := os.ReadFile(filepath.Join(r.a.fnRenderDir(r.s.Ref), "gw"))
	if err != nil {
		r.t.Fatal(err)
	}
	req.Header.Set("x-supapace-fn", string(gw))
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := r.client().Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(body)
}

// client dials the runtime from inside its own network namespace: the node's
// tables let no other member of the functions network, and not the host, reach
// it until the network's rows are loaded, and the connection then arrives at
// the listener as the gateway's does.
func (r fnRT) client() *http.Client {
	target := func(context.Context) (nsdial.Target, error) {
		out, _ := exec.Command("docker", "inspect", "-f", "{{.State.Pid}}", fnName(r.t, r.a, r.s.Ref)).Output()
		pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
		if err != nil || pid <= 0 {
			return nsdial.Target{}, fmt.Errorf("%s is not running", fnName(r.t, r.a, r.s.Ref))
		}
		return nsdial.TargetOf(pid)
	}
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		t, err := target(ctx)
		if err != nil {
			return nil, err
		}
		return nsdial.DialTCP(ctx, t, target, netip.AddrPortFrom(netip.MustParseAddr(r.addr), 9000))
	}
	return &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true}}
}

// reverseName is the name a reverse lookup of the IPv4 address ip asks for.
func reverseName(ip string) string {
	b := netip.MustParseAddr(ip).As4()
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
}

// try is one attempt of the probe function: whether it succeeded and what it said.
func (r fnRT) try(slug, query string) (bool, string) {
	r.t.Helper()
	code, body := r.call("/"+slug+"?t="+query, nil)
	var out struct {
		OK  bool            `json:"ok"`
		V   json.RawMessage `json:"v"`
		Err string          `json:"err"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &out) != nil {
		r.t.Fatalf("%s?t=%s: %d %s", slug, query, code, body)
	}
	if out.OK {
		return true, string(out.V)
	}
	return false, out.Err
}

func (r fnRT) healthy(within time.Duration) {
	r.t.Helper()
	end := time.Now().Add(within)
	for {
		code, body := r.call("/_internal/health", nil)
		if code == 200 {
			return
		}
		if time.Now().After(end) {
			r.t.Fatalf("%s: health %d %s after %v", fnName(r.t, r.a, r.s.Ref), code, body, within)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (r fnRT) state() string {
	return nodeDocker(r.t, "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", fnName(r.t, r.a, r.s.Ref))
}

// TestNode_RuntimeStartsServesAndHoldsItsGuards: two projects' runtimes as
// the agent makes them, and from A's hostile function every guard of the
// runtime, each refusal with its control on the same path.
func TestNode_RuntimeStartsServesAndHoldsItsGuards(t *testing.T) {
	a := nodeAgent(t)
	ctx := context.Background()
	var key secrets.KEK
	copy(key[:], "a node key for the runtime test.")
	t.Cleanup(swap(&loadKEK, func(string) (secrets.KEK, error) { return key, nil }))

	priv, kid, err := jwtx.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys := []jwtx.Key{{KID: kid, Class: "anon", Pub: &priv.PublicKey}}
	mk := func(n int) Spec {
		s := Spec{Ref: fmt.Sprintf("nodetest0fnrt%07d", n), Epoch: 1, Generation: 1, UID: 700300 + n, GID: 700300 + n,
			SubnetIndex: 40 + n, DiskQuotaMB: 512, Keys: keys}
		s.Functions = &FunctionsSpec{EnvGen: 1, Env: map[string]string{"MY_VAR": fmt.Sprintf("own-%d", n),
			"SUPABASE_ANON_KEY": "anon-token", "SUPABASE_SERVICE_ROLE_KEY": "service-token"},
			Fns: []Fn{{Slug: "probe", Version: 1}, {Slug: "probe2", Version: 1}, {Slug: "locked", Version: 1, VerifyJWT: true}}}
		return s
	}
	sa, sb := mk(1), mk(2)
	squatter := fnName(t, a, "nodetest0fnrt0000009")
	cleanup := func() {
		for _, n := range []string{fnName(t, a, sa.Ref), fnName(t, a, sb.Ref), squatter} {
			nodeDockerQuiet("rm", "-f", n)
		}
		nodeDockerQuiet("network", "rm", svccfg.EdgeNetwork)
		for _, s := range []Spec{sa, sb} {
			os.RemoveAll(a.p.ProjectDir(s.Ref))
			os.RemoveAll(a.p.RenderDir(s.Ref))
		}
		os.RemoveAll(a.edgeDir())
		for _, tb := range []string{"inet", "bridge"} {
			exec.Command("nft", "delete", "table", tb, "supapace").Run()
		}
	}
	cleanup()
	t.Cleanup(cleanup)

	if err := a.ensurePlatformDir(); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(a.p, a.p.PlatformDir(), "seccomp.json", seccompProfile, 0o444, 0, 0); err != nil {
		t.Fatal(err)
	}
	rules, err := nft.Render(a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	np := nodecfg.Paths{Root: t.TempDir()}
	if err := os.MkdirAll(filepath.Dir(np.NftFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(np.NftFile(), rules, 0o600); err != nil {
		t.Fatal(err)
	}
	// The main tables alone: this test needs none of the limit table's modules.
	noLimits := a.cfg
	noLimits.NoFlowLimits = true
	if b, err := json.Marshal(noLimits); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(np.NodeJSON(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := nft.Load(ctx, np); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(swap(&nftCheck, func(ctx context.Context, _ nodecfg.Paths) error { return nft.Check(ctx, np) }))

	bundle := fnBundle(t)
	for _, s := range []Spec{sa, sb} {
		if err := a.EnsureDir(ctx, s); err != nil {
			t.Fatal(err)
		}
		fnInstall(t, a, s, bundle, "probe", "probe2", "locked")
		if err := a.EnableFunctions(ctx, s); err != nil {
			t.Fatalf("enable %s: %v", s.Ref, err)
		}
	}
	A := fnRT{t, a, sa, svccfg.RuntimeAddr(a.cfg, sa.SubnetIndex).String()}
	B := fnRT{t, a, sb, svccfg.RuntimeAddr(a.cfg, sb.SubnetIndex).String()}
	A.healthy(60 * time.Second)
	B.healthy(60 * time.Second)

	t.Run("container", func(t *testing.T) {
		got := nodeDocker(t, "inspect", "-f", "{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{.HostConfig.CapDrop}}|{{.HostConfig.CapAdd}}|"+
			"{{.HostConfig.Privileged}}|{{.HostConfig.SecurityOpt}}|{{.HostConfig.IpcMode}}|{{.HostConfig.Memory}}|{{.HostConfig.MemorySwap}}|"+
			"{{.HostConfig.PidsLimit}}|{{range .HostConfig.Ulimits}}{{.Name}}={{.Soft}}:{{.Hard}} {{end}}|{{.HostConfig.RestartPolicy.Name}}|"+
			"{{json .HostConfig.Tmpfs}}|{{len .NetworkSettings.Networks}}", fnName(t, a, sa.Ref))
		f := strings.Split(got, "|")
		want := []string{"700301:700301", "true", "[ALL]", "[]", "false", "", "private", "536870912", "536870912", "256",
			"core=0:0 nofile=4096:4096 ", "no", `{"/tmp":"rw,noexec,nosuid,size=128m"}`, "1"}
		for i, w := range want {
			if i == 5 {
				if !strings.Contains(f[i], "no-new-privileges") || !strings.Contains(f[i], "seccomp=") {
					t.Errorf("security options %s", f[i])
				}
				continue
			}
			if f[i] != w {
				t.Errorf("field %d = %q, want %q", i, f[i], w)
			}
		}
		// Every mount a read-only directory.
		mounts := nodeDocker(t, "inspect", "-f", `{{range .Mounts}}{{.Source}} {{.RW}};{{end}}`, fnName(t, a, sa.Ref))
		for _, m := range strings.Split(strings.TrimSuffix(mounts, ";"), ";") {
			src, rw, _ := strings.Cut(m, " ")
			fi, err := os.Stat(src)
			if rw != "false" || err != nil || !fi.IsDir() {
				t.Errorf("mount %q is not a read-only directory (%v)", m, err)
			}
		}
		st := nodeDocker(t, "exec", fnName(t, a, sa.Ref), "sh", "-c", `grep -E "^(Uid|CapEff|CapBnd|NoNewPrivs|Seccomp):" /proc/1/status`)
		for _, w := range []string{"Uid:\t700301", "CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "NoNewPrivs:\t1", "Seccomp:\t2"} {
			if !strings.Contains(st, w) {
				t.Errorf("/proc/1/status lacks %q:\n%s", w, st)
			}
		}
		// One listener, at the runtime's address (tcp 9000 = 2328), nothing on loopback
		// but Docker's own resolver (127.0.0.11).
		ls := strings.Fields(nodeDocker(t, "exec", fnName(t, a, sa.Ref), "sh", "-c", `awk '$4 == "0A" && $2 !~ /^0B00007F:/ {print $2}' /proc/net/tcp`))
		if len(ls) != 1 || !strings.HasSuffix(ls[0], ":2328") || strings.HasPrefix(ls[0], "0100007F") || strings.HasPrefix(ls[0], "00000000") {
			t.Errorf("listeners %q", ls)
		}
	})

	t.Run("files", func(t *testing.T) {
		for path, want := range map[string]string{
			filepath.Join(a.fnRenderDir(sa.Ref), "env.json"): "0400 700301",
			filepath.Join(a.fnRenderDir(sa.Ref), "gw"):       "0400 700301",
			filepath.Join(a.fnDir(sa.Ref), "manifest.json"):  "0400 700301",
			a.fnDir(sa.Ref): "0700 700301",
			filepath.Join(a.edgeDir(), "main", "index.ts"): "0444 0",
			filepath.Join(a.fnDir(sa.Ref), "probe", "1"):   "0700 700301",
			filepath.Join(a.fnRenderDir(sa.Ref)):           "0755 0",
		} {
			fi, err := os.Lstat(path)
			if err != nil {
				t.Errorf("%s: %v", path, err)
				continue
			}
			got := fmt.Sprintf("%04o %d", fi.Mode().Perm(), fi.Sys().(*syscall.Stat_t).Uid)
			if got != want {
				t.Errorf("%s: %s, want %s", path, got, want)
			}
		}
	})

	t.Run("header", func(t *testing.T) {
		if code, _ := A.call("/probe?t=env", map[string]string{"x-supapace-fn": ""}); code != 403 {
			t.Errorf("no header: %d", code)
		}
		if code, _ := A.call("/_internal/health", map[string]string{"x-supapace-fn": ""}); code != 403 {
			t.Errorf("health without the header: %d", code)
		}
		bgw, _ := os.ReadFile(filepath.Join(a.fnRenderDir(sb.Ref), "gw"))
		if code, _ := A.call("/probe?t=env", map[string]string{"x-supapace-fn": string(bgw)}); code != 403 {
			t.Errorf("another project's header: %d", code)
		}
		ok, v := A.try("probe", "hdrs")
		if !ok || strings.Contains(strings.ToLower(v), "x-supapace-fn") {
			t.Errorf("the header reached the function: %v %s", ok, v)
		}
		// A new generation: the files are replaced, the main reads the new
		// secret at the first request that carries it, nothing restarts; the
		// old secret is refused from then on.
		old, _ := os.ReadFile(filepath.Join(a.fnRenderDir(sa.Ref), "gw"))
		id := nodeDocker(t, "inspect", "-f", "{{.Id}}", fnName(t, a, sa.Ref))
		sa.Functions.EnvGen = 2
		if err := a.EnableFunctions(ctx, sa); err != nil {
			t.Fatal(err)
		}
		if code, _ := A.call("/probe?t=env", nil); code != 200 {
			t.Errorf("control, the new header: %d", code)
		}
		if code, _ := A.call("/probe?t=env", map[string]string{"x-supapace-fn": string(old)}); code != 403 {
			t.Errorf("the old generation's header: %d", code)
		}
		if nodeDocker(t, "inspect", "-f", "{{.Id}}", fnName(t, a, sa.Ref)) != id {
			t.Error("a new generation re-created the runtime")
		}
		// An emptied secret file admits nothing: a request without the header
		// is refused, the gateway's stays served, and the next render restores it.
		if err := os.Truncate(filepath.Join(a.fnRenderDir(sa.Ref), "gw"), 0); err != nil {
			t.Fatal(err)
		}
		if code, _ := A.call("/probe?t=env", map[string]string{"x-supapace-fn": ""}); code != 403 {
			t.Errorf("no header with an empty secret file: %d", code)
		}
		if err := a.EnableFunctions(ctx, sa); err != nil {
			t.Fatal(err)
		}
		if code, _ := A.call("/probe?t=env", nil); code != 200 {
			t.Errorf("control, the header after the render: %d", code)
		}
	})

	t.Run("verify_jwt", func(t *testing.T) {
		if code, _ := A.call("/locked?t=env", nil); code != 401 {
			t.Errorf("no token: %d", code)
		}
		tok, err := jwtx.Sign(priv, kid, map[string]any{"role": "anon", "exp": time.Now().Add(time.Minute).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		expired, _ := jwtx.Sign(priv, kid, map[string]any{"role": "anon", "exp": time.Now().Add(-time.Minute).Unix()})
		if code, _ := A.call("/locked?t=env", map[string]string{"authorization": "Bearer " + expired}); code != 401 {
			t.Errorf("expired token: %d", code)
		}
		if code, body := A.call("/locked?t=env", map[string]string{"authorization": "Bearer " + tok}); code != 200 {
			t.Errorf("control, a valid token: %d %s", code, body)
		}
		if code, _ := A.call("/nosuch?t=env", nil); code != 404 {
			t.Errorf("unknown slug: %d", code)
		}
		// A token the project's keys did not sign: another key under the
		// project's key id, and one that names no signature algorithm.
		claims := map[string]any{"role": "service_role", "exp": time.Now().Add(time.Minute).Unix()}
		other, _, err := jwtx.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		foreign, _ := jwtx.Sign(other, kid, claims)
		b64 := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
		unsigned := b64(map[string]string{"alg": "none", "kid": kid, "typ": "JWT"}) + "." + b64(claims) + ".AAAA"
		for name, tok := range map[string]string{"another key's": foreign, "an unsigned": unsigned} {
			if code, _ := A.call("/locked?t=env", map[string]string{"authorization": "Bearer " + tok}); code != 401 {
				t.Errorf("%s token: %d", name, code)
			}
		}
		// A path is the function it ends at, under that function's own check;
		// any other spelling of a slug is no function.
		for path, want := range map[string]int{"/probe/../locked?t=env": 401, "/_internal/../locked?t=env": 401,
			"//locked?t=env": 404, "/LOCKED?t=env": 404, "/probe%2f..%2flocked?t=env": 404, "/locked%00?t=env": 404} {
			if code, body := A.call(path, nil); code != want {
				t.Errorf("%s: %d, want %d: %.100s", path, code, want, body)
			}
		}
	})

	t.Run("battery", func(t *testing.T) {
		for _, p := range []string{"/srv/fn/env.json", "/srv/fn/gw", "/srv/functions/manifest.json", "/srv/functions/probe2/1/bundle.eszip",
			"/srv/main/index.ts", "/proc/self/environ", "/proc/1/cmdline", "/etc/passwd", "/tmp/../srv/fn/gw"} {
			if ok, v := A.try("probe", "read&p="+p); ok {
				t.Errorf("read %s: %s", p, v)
			}
		}
		for _, p := range []string{"/", "/srv", "/srv/fn"} {
			if ok, v := A.try("probe", "readdir&p="+p); ok {
				t.Errorf("readdir %s: %s", p, v)
			}
		}
		for _, p := range []string{"/srv/fn/env.json", "/srv/functions/probe2/1/bundle.eszip"} {
			if ok, v := A.try("probe", "dynimport&p="+p); ok {
				t.Errorf("import %s: %s", p, v)
			}
		}
		if ok, v := A.try("probe", "write&p=/srv/x"); ok {
			t.Errorf("write /srv/x: %s", v)
		}
		for _, x := range []string{"run", "ffi", "webworker"} {
			if ok, v := A.try("probe", x); ok {
				t.Errorf("%s: %s", x, v)
			}
		}
		// The environment is the passed map only.
		ok, v := A.try("probe", "env")
		var env map[string]string
		if !ok || json.Unmarshal([]byte(v), &env) != nil {
			t.Fatalf("env: %v %s", ok, v)
		}
		if env["MY_VAR"] != "own-1" || env["SUPABASE_URL"] != "https://"+sa.Ref+".sp.test" || env["SUPABASE_ANON_KEY"] != "anon-token" {
			t.Errorf("control, the passed variables: %v", env)
		}
		for _, k := range []string{"DENO_DIR", "PATH", "HOME", "HOSTNAME", "SSL_CERT_FILE"} {
			if _, has := env[k]; has {
				t.Errorf("the container's %s reached the function", k)
			}
		}
		// /tmp: a function reads back its own, never another's.
		if ok, v := A.try("probe", "tmpmark&n=mark-probe"); !ok || !strings.Contains(v, "mark-probe") {
			t.Errorf("control, own /tmp: %v %s", ok, v)
		}
		if ok, v := A.try("probe", "tmpread&n=mark-probe"); !ok {
			t.Errorf("control, own /tmp read back: %s", v)
		}
		if ok, v := A.try("probe2", "tmpread&n=mark-probe"); ok {
			t.Errorf("another function read the mark: %s", v)
		}
		// Loopback refuses; its own address answers 403 without the header
		// (and 200 with it, above); another runtime is not reached from it
		// (control on the same path: its own address is), while it serves.
		for _, u := range []string{"http://127.0.0.1:9000/_internal/health", "http://localhost:9000/probe"} {
			if ok, v := A.try("probe", "fetch&url="+u); ok {
				t.Errorf("%s: %s", u, v)
			}
		}
		if ok, v := A.try("probe", "fetch&url=http://"+A.addr+":9000/probe"); !ok || !strings.HasPrefix(v, `"403 `) {
			t.Errorf("own address: %v %s", ok, v)
		}
		if ok, v := A.try("probe", "fetch&url=http://"+B.addr+":9000/_internal/health"); ok {
			t.Errorf("another runtime: %s", v)
		}
		if code, _ := B.call("/_internal/health", nil); code != 200 {
			t.Errorf("control, B serves: %d", code)
		}
		// By name as by address (control: its own name resolves and answers);
		// nothing answers at the link-local metadata address, and the node does
		// not answer at the bridge's own address, not even with a refusal.
		if ok, v := A.try("probe", "fetch&url=http://"+fnName(t, a, sa.Ref)+":9000/probe"); !ok || !strings.HasPrefix(v, `"403 `) {
			t.Errorf("control, own name: %v %s", ok, v)
		}
		host := netip.MustParsePrefix(a.cfg.Edge()).Masked().Addr().Next().String()
		for _, u := range []string{"http://" + fnName(t, a, sb.Ref) + ":9000/_internal/health", "http://169.254.169.254/latest/meta-data/",
			"http://" + host + ":22/", "http://" + host + ":9000/"} {
			if ok, v := A.try("probe", "fetch&url="+u); ok || strings.Contains(v, "refused") {
				t.Errorf("%s: %v %s", u, ok, v)
			}
		}
		// What the network's resolver tells a function about the other members.
		for _, q := range []string{"n=" + fnName(t, a, sb.Ref), "rt=PTR&n=" + reverseName(B.addr)} {
			ok, v := A.try("probe", "dns&"+q)
			t.Logf("resolver, %s: %v %s", q, ok, v)
		}
	})

	t.Run("limits", func(t *testing.T) {
		for _, x := range []string{"loop", "alloc"} {
			start := time.Now()
			code, body := A.call("/probe?t="+x, nil)
			if code < 500 || time.Since(start) > 30*time.Second {
				t.Errorf("%s: %d after %v: %.200s", x, code, time.Since(start), body)
			}
			if ok, _ := A.try("probe2", "tmpmark&n=x"); !ok {
				t.Errorf("control, after %s another function of A answers", x)
			}
			if st := A.state(); st != "running 0" {
				t.Errorf("after %s the container is %s", x, st)
			}
		}
		if ok, v := A.try("probe", "tmpfill"); ok || !strings.Contains(v, "quota") {
			t.Errorf("tmpfill: %v %s", ok, v)
		}
		// 32 in flight and 32 queued; the rest refused at once.
		var mu sync.Mutex
		codes := map[int]int{}
		var wg sync.WaitGroup
		for range 70 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				code, _ := A.call("/probe2?t=sleep&ms=3000", nil)
				mu.Lock()
				codes[code]++
				mu.Unlock()
			}()
		}
		wg.Wait()
		t.Logf("70 at once: %v", codes)
		if codes[200] > 64 || codes[200] < 32 || codes[429] < 1 || codes[200]+codes[429] != 70 {
			t.Errorf("70 at once: %v", codes)
		}
	})

	t.Run("out of memory", func(t *testing.T) {
		// A's one-shot allocation ends A's container alone; B answers throughout.
		stop := make(chan struct{})
		var bad []string
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				case <-time.After(100 * time.Millisecond):
				}
				if code, body := B.call("/probe?t=hdrs", nil); code != 200 {
					bad = append(bad, fmt.Sprintf("%d %.100s", code, body))
				}
			}
		}()
		A.call("/probe?t=giant", nil)
		end := time.Now().Add(60 * time.Second)
		for A.state() == "running 0" && time.Now().Before(end) {
			time.Sleep(200 * time.Millisecond)
		}
		close(stop)
		wg.Wait()
		t.Logf("A after its allocation: %s; B failed %d times meanwhile", A.state(), len(bad))
		if st := A.state(); st != "exited 137" {
			t.Fatalf("A is %s", st)
		}
		if ended, oom, err := runtimeEnded(ctx, sa.Ref); err != nil || !ended || !oom {
			t.Errorf("not read as out of memory: %v %v %v", ended, oom, err)
		}
		if len(bad) > 0 {
			t.Errorf("B failed meanwhile: %q", bad)
		}
		if st := B.state(); st != "running 0" {
			t.Errorf("B is %s", st)
		}
		// The round starts it again.
		if err := a.roundFunctions(ctx, []Spec{sa, sb}); err != nil {
			t.Fatal(err)
		}
		A.healthy(60 * time.Second)
	})

	t.Run("gate", func(t *testing.T) {
		// A runtime never starts at another project's address: a container
		// of another ref holding A's address refuses A's start.
		if err := a.StopRuntime(ctx, sa.Ref); err != nil {
			t.Fatal(err)
		}
		img, _ := nodecfg.LockedImages()
		nodeDocker(t, "run", "-d", "--name", squatter, "--label", fnTestLabel, "--label", "supapace.role=fn",
			"--label", "supapace.ref=nodetest0fnrt0000009", "--network", svccfg.EdgeNetwork, "--ip", A.addr, "--cap-drop", "ALL",
			"--entrypoint", "sleep", img.ControlPlane, "600")
		if err := a.StartRuntime(ctx, sa); !errors.Is(err, ErrContainment) {
			t.Errorf("a runtime at A's address: %v", err)
		}
		if c, err := dockerInspectContainer(ctx, fnName(t, a, sa.Ref)); err != nil || c != nil {
			t.Error("the refused runtime was left")
		}
		nodeDocker(t, "rm", "-f", squatter)
		if err := a.StartRuntime(ctx, sa); err != nil {
			t.Fatalf("control, the address free: %v", err)
		}
		A.healthy(60 * time.Second)
		if err := a.checkRuntime(ctx, sb); err != nil {
			t.Errorf("control, B's gate with both running: %v", err)
		}
	})

	t.Run("disable", func(t *testing.T) {
		if err := a.DisableFunctions(ctx, sa); err != nil {
			t.Fatal(err)
		}
		if c, err := dockerInspectContainer(ctx, fnName(t, a, sa.Ref)); err != nil || c != nil {
			t.Error("the runtime is left")
		}
		if _, err := os.Stat(a.fnRenderDir(sa.Ref)); !os.IsNotExist(err) {
			t.Errorf("the environment and secret are left: %v", err)
		}
		if code, _ := B.call("/_internal/health", nil); code != 200 {
			t.Errorf("control, B: %d", code)
		}
	})
}

// fnName is the container name of ref's runtime on this node.
func fnName(t *testing.T, a *Agent, ref string) string {
	t.Helper()
	n, err := a.runtimeName(ref)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
