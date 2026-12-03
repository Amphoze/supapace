//go:build reach

package reach

// Edge Functions on a node started with SVC=1 and the functions bridge's
// rows: enable, deploy and invoke through the real gateway container; what a
// function reaches and what it does not; a stop and a delete.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// fnSource is the test's function: ?t=env, hdrs, fetch&url=, dns&n=, sleep&ms=, and a
// WebSocket echo.
const fnSource = `
async function attempt(f) {
  try { const v = await f(); return { ok: true, v: typeof v === "string" ? v.slice(0, 300) : v }; }
  catch (e) { return { ok: false, err: (e?.constructor?.name ?? "") + ": " + String(e?.message ?? e).slice(0, 200) }; }
}
const MARK = "__MARK__";
const T = {
  mark: () => MARK,
  svc: async () => { const r = await fetch(Deno.env.get("SUPABASE_URL") + "/rest/v1/", { headers: { apikey: Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") }, signal: AbortSignal.timeout(8000) }); await r.body?.cancel(); return String(r.status); },
  env: () => ({ my: Deno.env.get("MY_VAR") ?? null, url: Deno.env.get("SUPABASE_URL") }),
  hdrs: (_u, req) => [...req.headers.keys()],
  fetch: async (u) => { const r = await fetch(u.searchParams.get("url"), { signal: AbortSignal.timeout(8000) }); await r.body?.cancel(); return String(r.status); },
  dns: (u) => Deno.resolveDns(u.searchParams.get("n"), "A"),
  sleep: async (u) => { await new Promise((ok) => setTimeout(ok, Math.min(Number(u.searchParams.get("ms")) || 0, 28000))); return "slept"; },
};
Deno.serve(async (req) => {
  if (req.headers.get("upgrade") === "websocket") {
    const { socket, response } = Deno.upgradeWebSocket(req);
    socket.onmessage = (e) => socket.send(e.data);
    return response;
  }
  const u = new URL(req.url);
  const t = u.searchParams.get("t") ?? "env";
  if (!Object.hasOwn(T, t)) return Response.json({ tests: Object.keys(T) }, { status: 400 });
  return Response.json(await attempt(() => T[t](u, req)));
});
`

// fnBuildBundle bundles fnSource with the pinned runtime image, offline,
// with module checksums.
func fnBuildBundle(t *testing.T) string { return fnBuildMarked(t, "first") }

// fnBuildMarked is fnBuildBundle whose ?t=mark answers mark.
func fnBuildMarked(t *testing.T, mark string) string {
	t.Helper()
	return fnBuildSource(t, strings.Replace(fnSource, "__MARK__", mark, 1))
}

// fnBuildSource bundles src as fnBuildBundle does.
func fnBuildSource(t *testing.T, src string) string {
	t.Helper()
	img, err := nodecfg.EdgeRuntimeImage()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	if err := os.WriteFile(filepath.Join(dir, "index.ts"), []byte(src), 0o444); err != nil {
		t.Fatal(err)
	}
	docker(t, "run", "--rm", "--pull", "never", "--label", "supapace.test=1", "--network", "none", "--read-only", "--tmpfs", "/tmp",
		"--cap-drop", "ALL", "-e", "DENO_DIR=/tmp/deno", "-v", dir+":/src", img,
		"bundle", "--entrypoint", "/src/index.ts", "--output", "/src/bundle.eszip", "--checksum", "sha256")
	return filepath.Join(dir, "bundle.eszip")
}

// fnCall is one function request through the gateway: status and the
// function's {ok, v, err}.
func fnCall(t *testing.T, p Project, path string, h map[string]string) (int, string) {
	t.Helper()
	hh := hdr()
	for k, v := range h {
		hh.Set(k, v)
	}
	resp := gatewayDo(t, p, "GET", path, hh, nil)
	return resp.StatusCode, string(bodyOf(resp))
}

// runtimesOf lists the runtime containers of ref by their labels.
func runtimesOf(t *testing.T, ref string) []string {
	t.Helper()
	out := strings.TrimSpace(docker(t, "ps", "-a", "--filter", "label=supapace.role=fn", "--filter", "label=supapace.ref="+ref, "--format", "{{.Names}}"))
	if out == "" {
		return nil
	}
	return strings.Fields(out)
}

func cliOK(t *testing.T, args ...string) string {
	t.Helper()
	out, code := cliWithin(t, 10*time.Minute, args...)
	if code != 0 {
		t.Fatalf("supapace %s: exit %d: %s", strings.Join(args, " "), code, brief(out))
	}
	return out
}

func serviceOp(t *testing.T, ref, verb string) {
	t.Helper()
	out := cliOK(t, "service", verb, ref, "functions", "--no-wait")
	var m mutationJSON
	decode(t, "service "+verb, out, &m)
	if op := waitOp(t, m.OperationID); op.State != "done" {
		t.Fatalf("service %s functions %s: %s at %q: %s", verb, ref, op.State, op.Step, op.LastError)
	}
}

func TestReach81_FunctionsOnDemand(t *testing.T) {
	needSvcNode(t)
	conf := nodeConf(t)
	_, B := fixtureAB(t)
	S := fixtureScratch(t)
	serviceOp(t, S.Ref, "enable")
	serviceOp(t, B.Ref, "enable")
	t.Cleanup(func() { cli(t, "service", "disable", B.Ref, "functions") })

	bundle := fnBuildBundle(t)
	for _, p := range []Project{S, B} {
		cliOK(t, "functions", "deploy", p.Ref, "open", "--bundle", bundle, "--no-verify-jwt")
		cliOK(t, "functions", "deploy", p.Ref, "locked", "--bundle", bundle)
	}
	var list struct {
		Functions []struct {
			Slug      string `json:"slug"`
			VerifyJWT bool   `json:"verify_jwt"`
		} `json:"functions"`
	}
	decode(t, "functions list", cliOK(t, "functions", "list", S.Ref), &list)
	if len(list.Functions) != 2 {
		t.Fatalf("functions list %+v", list)
	}
	key := map[string]string{"apikey": S.AnonKey}
	ok := func(t *testing.T, name string, p Project, path string, h map[string]string, want int) string {
		t.Helper()
		var code int
		var body string
		for i := 0; i < 30; i++ { // the route's new generation and the runtime's first start
			if code, body = fnCall(t, p, path, h); code == want || code != 503 && code != 404 {
				break
			}
			time.Sleep(time.Second)
		}
		if code != want {
			t.Fatalf("%s: %d %s, want %d", name, code, brief(body), want)
		}
		return body
	}

	t.Run("invoke", func(t *testing.T) {
		ok(t, "verify_jwt on, the key", S, "/functions/v1/locked?t=hdrs", key, 200)
		if code, _ := fnCall(t, S, "/functions/v1/locked?t=hdrs", nil); code != 401 {
			t.Errorf("verify_jwt on, no key: %d", code)
		}
		if code, _ := fnCall(t, S, "/functions/v1/locked?t=hdrs", map[string]string{"apikey": B.AnonKey}); code != 401 {
			t.Errorf("verify_jwt on, B's key on S: %d", code)
		}
		ok(t, "verify_jwt on, the key as the bearer alone", S, "/functions/v1/locked?t=hdrs", map[string]string{"Authorization": bearer(S.AnonKey)}, 200)
		if code, _ := fnCall(t, S, "/functions/v1/locked?t=hdrs", map[string]string{"Authorization": bearer(B.AnonKey)}); code != 401 {
			t.Errorf("verify_jwt on, B's key as the bearer alone on S: %d", code)
		}
		body := ok(t, "verify_jwt off, no key", S, "/functions/v1/open?t=hdrs", map[string]string{"X-Supapace-Fn": "forged"}, 200)
		if strings.Contains(body, "x-supapace-fn") {
			t.Errorf("the header secret reached the function: %s", body)
		}
		if code, _ := fnCall(t, S, "/functions/v1/nope", key); code != 404 {
			t.Errorf("unknown function: %d", code)
		}
	})

	t.Run("env_bump", func(t *testing.T) {
		cliOK(t, "functions", "env", "set", S.Ref, "MY_VAR=first")
		ok(t, "first", S, "/functions/v1/open?t=env", nil, 200)
		cliOK(t, "functions", "env", "set", S.Ref, "MY_VAR=second")
		if body := ok(t, "after the bump", S, "/functions/v1/open?t=env", nil, 200); !strings.Contains(body, `"my":"second"`) {
			t.Errorf("after the bump: %s", body)
		}
		out := cliOK(t, "functions", "env", "list", S.Ref)
		if strings.Contains(out, "second") {
			t.Error("env list shows a value")
		}
		if _, code := cli(t, "functions", "env", "set", S.Ref, "SUPABASE_URL=x"); code == 0 {
			t.Error("a platform name was set")
		}
	})

	t.Run("websocket", func(t *testing.T) {
		echo := func(target string) (int, string) {
			c := gatewayConn(t, S, netip.Addr{})
			c.SetDeadline(time.Now().Add(30 * time.Second))
			fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s.%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", target, S.Ref, conf.Domain)
			br := bufio.NewReader(c)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("upgrade: %v", err)
			}
			if resp.StatusCode != 101 {
				return resp.StatusCode, ""
			}
			msg := []byte("echo through the gateway")
			frame := []byte{0x81, 0x80 | byte(len(msg)), 1, 2, 3, 4}
			for i, b := range msg {
				frame = append(frame, b^byte(i%4+1))
			}
			c.Write(frame)
			var h [2]byte
			if _, err := io.ReadFull(br, h[:]); err != nil {
				t.Fatalf("echo: %v", err)
			}
			p := make([]byte, h[1]&0x7f)
			io.ReadFull(br, p)
			return 101, string(p)
		}
		if code, got := echo("/functions/v1/locked?apikey=" + S.AnonKey); code != 101 || got != "echo through the gateway" {
			t.Errorf("echo: %d %q", code, got)
		}
		if code, _ := echo("/functions/v1/locked"); code != 401 {
			t.Errorf("a keyless upgrade: %d", code)
		}
	})

	ad := svccfg.Static(conf)
	bAddr := strings.TrimPrefix(routeFile(t).Projects[B.Ref].Functions.Addr, "http://")
	try := func(target string) (bool, string) {
		_, body := fnCall(t, S, "/functions/v1/open?"+target, nil)
		var r struct {
			OK  bool            `json:"ok"`
			V   json.RawMessage `json:"v"`
			Err string          `json:"err"`
		}
		json.Unmarshal([]byte(body), &r)
		return r.OK, string(r.V) + r.Err
	}
	t.Run("reach", func(t *testing.T) {
		// Its own API through the functions network (SUPABASE_URL, the node CA).
		if okk, v := try("t=fetch&url=https://" + S.Ref + "." + conf.Domain + "/rest/v1/"); !okk || v != `"401"` {
			t.Errorf("own API: %v %s", okk, v)
		}
		if okk, v := try("t=fetch&url=http://" + bAddr + "/"); okk {
			t.Errorf("B's runtime from S's function: %s", v)
		}
		if okk, v := try(fmt.Sprintf("t=fetch&url=https://%s:8443/", ad.GatewayEdge)); okk {
			t.Errorf("the gateway's 8443 from a function: %s", v)
		}
		dnsOK, dnsV := try("t=dns&n=example.com")
		fetchOK, fetchV := try("t=fetch&url=https://example.com/")
		t.Logf("outside name: resolve %v %s; fetch %v %s", dnsOK, brief(dnsV), fetchOK, brief(fetchV))
	})

	t.Run("gateway_default_route", func(t *testing.T) {
		pid := strings.TrimSpace(docker(t, "inspect", "-f", "{{.State.Pid}}", "sp-gateway"))
		route, err := os.ReadFile("/proc/" + pid + "/net/route")
		if err != nil {
			t.Fatal(err)
		}
		b := netip.MustParsePrefix(conf.IngressSubnet).Addr().Next().As4()
		want := fmt.Sprintf("%02X%02X%02X%02X", b[3], b[2], b[1], b[0])
		for _, l := range strings.Split(string(route), "\n") {
			if f := strings.Fields(l); len(f) > 2 && f[1] == "00000000" && f[2] != want {
				t.Errorf("default route via %s, not the ingress network's %s", f[2], want)
			}
		}
	})

	t.Run("stop_and_delete", func(t *testing.T) {
		cliOK(t, "project", "stop", S.Ref)
		if rs := runtimesOf(t, S.Ref); len(rs) != 0 {
			t.Errorf("a stopped project keeps its runtime %v", rs)
		}
		if len(runtimesOf(t, B.Ref)) != 1 {
			t.Error("control: B's runtime is gone")
		}
		cliOK(t, "project", "start", S.Ref)
		ok(t, "after the start", S, "/functions/v1/open?t=env", nil, 200)
		cliOK(t, "project", "delete", S.Ref)
		if rs := runtimesOf(t, S.Ref); len(rs) != 0 {
			t.Errorf("a deleted project keeps its runtime %v", rs)
		}
		if _, err := os.Stat(filepath.Join(paths.RenderDir(S.Ref), "fn")); err == nil {
			t.Error("a deleted project keeps its function environment")
		}
		if _, present := routeFile(t).Projects[S.Ref]; present {
			t.Error("a deleted project keeps its route")
		}
	})
}
