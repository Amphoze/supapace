//go:build reach

package agent

// Deploy and invoke on a bare node, as root, with the edge-runtime image and
// the gateway's image loaded (make node-proof PKG=internal/agent
// RUN=TestNode_FnInvoke). Before the functions network's rows are in the node
// ruleset nothing reaches a runtime from outside its namespace: the gateway
// runs here, in this process, and dials each runtime from inside the
// runtime's own network namespace; everything else is the agent's and the
// gateway's own code against real runtimes.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/gateway"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nft"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/nsdial"
	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/svccfg"
	"github.com/Amphoze/supapace/internal/wakesock"
)

//go:embed testdata/edge/ws/index.ts
var fnWSSrc []byte

// fnBuild bundles src with the pinned image, with module checksums.
func fnBuild(t *testing.T, src []byte) []byte {
	t.Helper()
	img, err := nodecfg.EdgeRuntimeImage()
	if err != nil {
		t.Fatal(err)
	}
	in, out := t.TempDir(), t.TempDir()
	for _, d := range []string{in, out} {
		os.Chmod(d, 0o755)
	}
	if err := os.WriteFile(filepath.Join(in, "index.ts"), src, 0o444); err != nil {
		t.Fatal(err)
	}
	nodeDocker(t, "run", "--rm", "--pull", "never", "--label", fnTestLabel, "--network", "none", "--read-only", "--tmpfs", "/tmp",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-e", "DENO_DIR=/tmp/deno",
		"-v", in+":/src:ro", "-v", out+":/out", img, "bundle", "--entrypoint", "/src/index.ts", "--output", "/out/bundle.eszip",
		"--checksum", "sha256")
	b, err := os.ReadFile(filepath.Join(out, "bundle.eszip"))
	if err != nil {
		t.Fatal(err)
	}
	if err := svccfg.CheckBundle(b, svccfg.BundleCap(svccfg.RuntimeMemMB)); err != nil {
		t.Fatalf("the pinned image's bundle is refused: %v", err)
	}
	return b
}

// fnNSDial dials a runtime's address from inside the namespace of the
// runtime that holds it (found by its labels and address).
func fnNSDial(ctx context.Context, _, addr string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}
	target := func(ctx context.Context) (nsdial.Target, error) {
		cs, err := dockerListContainers(ctx, labelRole+"="+fnRole)
		if err != nil {
			return nsdial.Target{}, err
		}
		for _, c := range cs {
			if c.Running && c.IPs[svccfg.EdgeNetwork] == ap.Addr().String() {
				return nsdial.TargetOf(c.Pid)
			}
		}
		return nsdial.Target{}, fmt.Errorf("no runtime at %s", ap.Addr())
	}
	tg, err := target(ctx)
	if err != nil {
		return nil, err
	}
	return nsdial.DialTCP(ctx, tg, target, ap)
}

// fnWakeHandler is the daemon's half of the wake socket for the test: the
// agent's StartRuntime and RuntimeHealthy, then the route made active, as
// the daemon's wake does them.
type fnWakeHandler struct {
	t       *testing.T
	a       *Agent
	spec    func(ref string) Spec
	route   func(ref, state string) // writes the member's state
	mu      sync.Mutex
	wakes   []string
	started []string
}

func (h *fnWakeHandler) Wake(context.Context, string) error { return wakesock.ErrFailed }
func (h *fnWakeHandler) Idle(context.Context, []string)     {}
func (h *fnWakeHandler) IdleFn(context.Context, []string)   {}
func (h *fnWakeHandler) WakeFn(ctx context.Context, ref string) error {
	h.mu.Lock()
	h.wakes = append(h.wakes, ref)
	h.mu.Unlock()
	s := h.spec(ref)
	if err := h.a.StartRuntime(ctx, s); err != nil {
		return err
	}
	for h.a.RuntimeHealthy(ctx, s) != nil {
		if err := pause(ctx, 100*time.Millisecond); err != nil {
			h.a.StopRuntime(context.WithoutCancel(ctx), ref)
			return err
		}
	}
	h.route(ref, "active")
	return nil
}

func (h *fnWakeHandler) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.wakes)
}

func TestNode_FnInvoke(t *testing.T) {
	a := nodeAgent(t)
	if os.Getenv("SP_LIMITS") == "0" { // a node set up without the flow-limit table (no kernel modules for it)
		a.cfg.NoFlowLimits = true
	}
	ctx := context.Background()
	var key secrets.KEK
	copy(key[:], "a node key for the invoke test..")
	t.Cleanup(swap(&loadKEK, func(string) (secrets.KEK, error) { return key, nil }))
	// projectKeys are a project's own anon and service keys, and its anon token.
	projectKeys := func() ([]jwtx.Key, string) {
		var ks []jwtx.Key
		var tok string
		for _, class := range []jwtx.Class{"anon", "service_role"} {
			priv, kid, err := jwtx.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			ks = append(ks, jwtx.Key{KID: kid, Class: class, Pub: &priv.PublicKey})
			if class == "anon" {
				if tok, err = jwtx.Sign(priv, kid, map[string]any{"role": "anon", "exp": time.Now().Add(time.Hour).Unix()}); err != nil {
					t.Fatal(err)
				}
			}
		}
		return ks, tok
	}
	keysA, anon := projectKeys()
	keysB, _ := projectKeys()
	fns := []Fn{{Slug: "probe", Version: 1}, {Slug: "locked", Version: 1, VerifyJWT: true}, {Slug: "ws", Version: 1, VerifyJWT: true}}
	mk := func(n int) Spec {
		s := Spec{Ref: fmt.Sprintf("nodetest0fninv%06d", n), Epoch: 1, Generation: 1, UID: 700400 + n, GID: 700400 + n,
			SubnetIndex: 50 + n, DiskQuotaMB: 512, Keys: map[int][]jwtx.Key{1: keysA, 2: keysB}[n]}
		s.Functions = &FunctionsSpec{EnvGen: 1, Env: map[string]string{"MY_VAR": fmt.Sprintf("own-%d", n),
			"SUPABASE_ANON_KEY": anon, "SUPABASE_SERVICE_ROLE_KEY": "service-token"}, Fns: append([]Fn(nil), fns...)}
		return s
	}
	var mu sync.Mutex
	specs := map[string]*Spec{}
	sa, sb := mk(1), mk(2)
	specs[sa.Ref], specs[sb.Ref] = &sa, &sb
	cleanup := func() {
		for _, s := range []Spec{sa, sb} {
			a.StopRuntime(ctx, s.Ref)
			os.RemoveAll(a.p.ProjectDir(s.Ref))
			os.RemoveAll(a.p.RenderDir(s.Ref))
		}
		nodeDockerQuiet("rm", "-f", gatewayName)
		for _, n := range []string{svccfg.EdgeNetwork, platformNet, ingressNet} {
			nodeDockerQuiet("network", "rm", n)
		}
		os.RemoveAll(a.edgeDir())
		os.RemoveAll(a.p.GatewayDir())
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
	os.MkdirAll(filepath.Dir(np.NftFile()), 0o700)
	if err := os.WriteFile(np.NftFile(), rules, 0o600); err != nil {
		t.Fatal(err)
	}
	if nj, err := json.Marshal(a.cfg); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(np.NodeJSON(), nj, 0o600); err != nil { // the load reads no_flow_limits there
		t.Fatal(err)
	}
	if err := nft.Load(ctx, np); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(swap(&nftCheck, func(ctx context.Context, _ nodecfg.Paths) error { return nft.Check(ctx, np) }))

	probe, wsb := fnBuild(t, fnProbeSrc), fnBuild(t, fnWSSrc)
	for _, s := range []Spec{sa, sb} {
		if err := a.EnsureDir(ctx, s); err != nil {
			t.Fatal(err)
		}
		if err := a.EnableFunctions(ctx, s); err != nil { // the files, then the runtime, with no bundle yet
			t.Fatalf("enable %s: %v", s.Ref, err)
		}
		for slug, b := range map[string][]byte{"probe": probe, "locked": probe, "ws": wsb} {
			if err := a.WriteBundle(s, slug, 1, b); err != nil { // the deploy's own writer
				t.Fatalf("deploy %s %s: %v", s.Ref, slug, err)
			}
		}
		if err := a.RenderFunctionFiles(s); err != nil {
			t.Fatal(err)
		}
	}

	// The route file and an in-process gateway on it.
	dir := t.TempDir()
	routeFile := filepath.Join(dir, "routes.json")
	var gen int64
	state := map[string]string{sa.Ref: "active", sb.Ref: "active"}
	writeRoutes := func() {
		mu.Lock()
		defer mu.Unlock()
		gen++
		f := routes.File{Generation: gen, Domain: a.cfg.Domain, Projects: map[string]routes.Project{}}
		for ref, s := range specs {
			r := a.RouteFor(*s, "active")
			r.Functions.State = state[ref]
			f.Projects[ref] = r
		}
		b, err := f.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(routeFile+".tmp", b, 0o444)
		os.Rename(routeFile+".tmp", routeFile)
	}
	writeRoutes()
	tbl := gateway.NewTable(routeFile)
	reload := func() {
		if err := tbl.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	reload()
	gw := gateway.New(tbl)
	fk, err := a.fnKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.SetFunctionsKey(fk); err != nil {
		t.Fatal(err)
	}
	gw.SetFunctionsDial(fnNSDial)
	h := &fnWakeHandler{t: t, a: a, spec: func(ref string) Spec { mu.Lock(); defer mu.Unlock(); return *specs[ref] },
		route: func(ref, st string) { mu.Lock(); state[ref] = st; mu.Unlock(); writeRoutes(); reload() }}
	sock := filepath.Join(dir, wakesock.SocketName)
	sctx, scancel := context.WithCancel(ctx)
	t.Cleanup(scancel)
	go wakesock.Serve(sctx, sock, os.Getuid(), h)
	for i := 0; i < 200; i++ {
		if fi, err := os.Stat(sock); err == nil && fi.Mode().Perm() == 0o660 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	gw.SetWake(wakesock.NewClient(sock))
	srv := httptest.NewServer(gw)
	t.Cleanup(srv.Close)
	host := func(s Spec) string { return s.Ref + "." + a.cfg.Domain }
	call := func(s Spec, method, path string, hdr map[string]string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, nil)
		req.Host = host(s)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, string(b)
	}
	keyed := map[string]string{"apikey": anon}
	A := fnRT{t, a, sa, svccfg.RuntimeAddr(a.cfg, sa.SubnetIndex).String()}
	A.healthy(60 * time.Second)
	fnRT{t, a, sb, svccfg.RuntimeAddr(a.cfg, sb.SubnetIndex).String()}.healthy(60 * time.Second)

	t.Run("invoke", func(t *testing.T) {
		if code, body := call(sa, "GET", "/functions/v1/locked?t=hdrs", nil); code != 401 {
			t.Errorf("verify_jwt on without a key: %d %s", code, body)
		}
		code, body := call(sa, "GET", "/functions/v1/locked?t=hdrs", map[string]string{"apikey": anon, "X-Supapace-Fn": "forged"})
		if code != 200 || !strings.Contains(body, "authorization") || strings.Contains(body, "x-supapace-fn") {
			t.Errorf("verify_jwt on with the key: %d %s", code, body)
		}
		if code, body := call(sa, "GET", "/functions/v1/probe?t=hdrs", nil); code != 200 {
			t.Errorf("verify_jwt off without a key: %d %s", code, body)
		}
		// A's function on B's host is B's: B lists it too, so it runs in B's
		// runtime with B's variables.
		code, body = call(sb, "GET", "/functions/v1/probe?t=env", nil)
		if code != 200 || !strings.Contains(body, "own-2") || strings.Contains(body, "own-1") {
			t.Errorf("B's host: %d %s", code, body)
		}
		if code, _ := call(sb, "GET", "/functions/v1/locked?t=env", keyed); code != 401 {
			t.Errorf("A's key on B's host: %d", code)
		}
		if code, body := call(sa, "GET", "/functions/v1/nope", keyed); code != 404 {
			t.Errorf("unknown function: %d %s", code, body)
		}
		resp, err := http.Get(srv.URL + "/functions/v1/probe?t=hdrs") // Host is the server's: no project
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != 404 {
				t.Errorf("no project's host: %d", resp.StatusCode)
			}
		}
	})

	t.Run("env_and_version", func(t *testing.T) {
		id := nodeDocker(t, "inspect", "-f", "{{.Id}}", fnName(t, a, sa.Ref))
		mu.Lock()
		sa.Functions.Env["MY_VAR"], sa.Functions.EnvGen = "changed", 2
		mu.Unlock()
		if err := a.RenderFunctionFiles(sa); err != nil {
			t.Fatal(err)
		}
		writeRoutes()
		reload()
		if code, body := call(sa, "GET", "/functions/v1/probe?t=env", nil); code != 200 || !strings.Contains(body, `"MY_VAR":"changed"`) {
			t.Errorf("after the bump: %d %s", code, body)
		}
		if err := a.WriteBundle(sa, "ws", 2, wsb); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		sa.Functions.Fns[2].Version = 2
		mu.Unlock()
		if err := a.RenderFunctionFiles(sa); err != nil {
			t.Fatal(err)
		}
		if code, body := call(sa, "GET", "/functions/v1/ws", keyed); code != 200 || !strings.Contains(body, `"my":"changed"`) {
			t.Errorf("version 2: %d %s", code, body)
		}
		if now := nodeDocker(t, "inspect", "-f", "{{.Id}}", fnName(t, a, sa.Ref)); now != id {
			t.Error("a deploy or an environment change re-created the runtime")
		}
	})

	t.Run("websocket", func(t *testing.T) {
		c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(30 * time.Second))
		k := make([]byte, 16)
		rand.Read(k)
		wsKey := base64.StdEncoding.EncodeToString(k)
		fmt.Fprintf(c, "GET /functions/v1/ws?apikey=%s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", anon, host(sa), wsKey)
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != 101 {
			t.Fatalf("upgrade: %v %v", resp, err)
		}
		sum := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		if resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
			t.Fatal("accept key")
		}
		msg := []byte("echo through the gateway")
		frame := []byte{0x81, 0x80 | byte(len(msg)), 1, 2, 3, 4}
		for i, b := range msg {
			frame = append(frame, b^[]byte{1, 2, 3, 4}[i%4])
		}
		c.Write(frame)
		var h [2]byte
		if _, err := io.ReadFull(br, h[:]); err != nil {
			t.Fatal(err)
		}
		p := make([]byte, h[1]&0x7f)
		io.ReadFull(br, p)
		if string(p) != string(msg) {
			t.Errorf("echo %q", p)
		}
	})

	t.Run("cold_start_and_idle_stop", func(t *testing.T) {
		// The idle stop as the daemon makes it: the member asleep, then the stop.
		h.route(sa.Ref, "asleep")
		if err := a.StopRuntime(ctx, sa.Ref); err != nil {
			t.Fatal(err)
		}
		if code, _ := call(sa, "GET", "/functions/v1/locked?t=hdrs", nil); code != 401 || h.count() != 0 {
			t.Fatalf("a keyless request: %d, %d wakes", code, h.count())
		}
		if code, _ := call(sa, "GET", "/functions/v1/nope", keyed); code != 404 || h.count() != 0 {
			t.Fatalf("an unknown function: %d, %d wakes", code, h.count())
		}
		start := time.Now()
		var wg sync.WaitGroup
		codes := make([]int, 6)
		for i := range codes {
			wg.Add(1)
			go func() { defer wg.Done(); codes[i], _ = call(sa, "GET", "/functions/v1/locked?t=hdrs", keyed) }()
		}
		wg.Wait()
		t.Logf("cold start of 6 concurrent first requests: %v, codes %v", time.Since(start).Round(time.Millisecond), codes)
		for _, c := range codes {
			if c != 200 {
				t.Errorf("a first request answered %d", c)
			}
		}
		if h.count() != 1 {
			t.Errorf("%d wakes for concurrent first requests, want 1", h.count())
		}
	})

	t.Run("gateway_default_route", func(t *testing.T) {
		// The real gateway on the node: its default route by ingress, and its
		// listener on the functions network's address, port 443.
		if out, err := exec.Command("docker", "image", "inspect", a.cfg.Images.Gateway).CombinedOutput(); err != nil {
			t.Fatalf("the gateway's image is not loaded: %s", out)
		}
		if err := a.EnsurePlatformNetworks(ctx); err != nil {
			t.Fatal(err)
		}
		os.MkdirAll(a.p.TLSDir(), 0o700)
		cert, key := selfSignedPEM(t, "*."+a.cfg.Domain)
		os.WriteFile(filepath.Join(a.p.TLSDir(), "cert.pem"), cert, 0o600)
		os.WriteFile(filepath.Join(a.p.TLSDir(), "key.pem"), key, 0o600)
		if err := a.EnsureGateway(ctx); err != nil {
			t.Fatal(err)
		}
		var pid string
		for i := 0; i < 100; i++ {
			pid = nodeDocker(t, "inspect", "-f", "{{.State.Pid}}", gatewayName)
			if pid != "0" && fileHas("/proc/"+pid+"/net/tcp", fmt.Sprintf("%s:01BB", hexIP(svccfg.Static(a.cfg).GatewayEdge))) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		route, err := os.ReadFile("/proc/" + pid + "/net/route")
		if err != nil {
			t.Fatal(err)
		}
		ingressGW := hexIP(netip.MustParsePrefix(a.cfg.IngressSubnet).Addr().Next())
		def := ""
		for _, l := range strings.Split(string(route), "\n") {
			if f := strings.Fields(l); len(f) > 2 && f[1] == "00000000" {
				def = f[2]
			}
		}
		t.Logf("gateway default route via %s (ingress gateway %s); networks %s", def, ingressGW,
			nodeDocker(t, "inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}", gatewayName))
		if def != ingressGW {
			t.Errorf("the gateway's default route is via %s, not the ingress network's %s", def, ingressGW)
		}
		if !fileHas("/proc/"+pid+"/net/tcp", fmt.Sprintf("%s:01BB", hexIP(svccfg.Static(a.cfg).GatewayEdge))) {
			t.Errorf("no listener on %s:443", svccfg.Static(a.cfg).GatewayEdge)
		}
		if mem := nodeDocker(t, "inspect", "-f", "{{.HostConfig.Memory}}", gatewayName); mem != strconv.Itoa(1<<30) {
			t.Errorf("gateway memory %s", mem)
		}
	})
}

// hexIP is an IPv4 address as /proc/net/{route,tcp} print it.
func hexIP(a netip.Addr) string {
	b := a.As4()
	return fmt.Sprintf("%02X%02X%02X%02X", b[3], b[2], b[1], b[0])
}

func fileHas(path, s string) bool {
	b, err := os.ReadFile(path)
	return err == nil && strings.Contains(string(b), s)
}

func selfSignedPEM(t *testing.T, name string) (cert, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}
