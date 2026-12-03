package gateway

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/svccfg"
)

const (
	fnUpA = "10.212.16.30:9000"
	fnUpB = "10.212.16.31:9000"
)

var fnKey = []byte("0123456789abcdef0123456789abcdef")

// fnFile is file with functions on for both projects: A has "locked"
// (verify_jwt on) and "open" (off), B has "bonly" (off).
func fnFile(gen int64, inFlight int) routes.File {
	f := file(gen, "active")
	for ref, c := range map[string]struct {
		up  string
		fns map[string]routes.Fn
	}{refA: {fnUpA, map[string]routes.Fn{"locked": {VerifyJWT: true}, "open": {}}}, refB: {fnUpB, map[string]routes.Fn{"bonly": {}}}} {
		p := f.Projects[ref]
		p.Functions = &routes.FunctionsRoute{State: "active", Addr: "http://" + c.up, EnvGen: gen, InFlight: inFlight, Fns: c.fns}
		f.Projects[ref] = p
	}
	return f
}

// fnRuntime stands in for the runtimes: it records each request with the
// address it was dialled at, and answers as respond says (default: 200).
type fnRuntime struct {
	srv     *httptest.Server
	respond func(w http.ResponseWriter, r *http.Request)

	mu     sync.Mutex
	got    []seen
	dialed []string
}

func (u *fnRuntime) requests() []seen {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]seen(nil), u.got...)
}

func (u *fnRuntime) dials() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.dialed...)
}

// fnEnv serves f with every runtime connection landing on one fnRuntime.
func fnEnv(t *testing.T, f routes.File) (*env, *fnRuntime) {
	t.Helper()
	return fnEnvOn(t, newEnv(t, &f))
}

// fnEnvOn gives e's gateway the functions' key and one fnRuntime.
func fnEnvOn(t *testing.T, e *env) (*env, *fnRuntime) {
	t.Helper()
	u := &fnRuntime{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.got = append(u.got, seen{r.Method, r.URL.Path, r.URL.RawPath, r.URL.RawQuery, r.Host, r.Header.Clone(), b})
		respond := u.respond
		u.mu.Unlock()
		if respond != nil {
			respond(w, r)
			return
		}
		io.WriteString(w, `{"fn":true}`)
	}))
	t.Cleanup(u.srv.Close)
	e.gw.SetFunctionsDial(func(ctx context.Context, _, addr string) (net.Conn, error) {
		u.mu.Lock()
		u.dialed = append(u.dialed, addr)
		u.mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, "tcp", u.srv.Listener.Addr().String())
	})
	if err := e.gw.SetFunctionsKey(fnKey); err != nil {
		t.Fatal(err)
	}
	return e, u
}

func fnHost(ref string) string { return ref + ".sp.test" }

// verify_jwt on takes the key rule and forwards the accepted credential;
// off passes the request's own headers with no key. A function is invoked
// only on its own project's host, and an unknown one is told only past the
// key, before anything is dialled. Controls on the same paths.
func TestFn_VerifyJWTOnNeedsTheKey_OffPassesHeaders(t *testing.T) {
	a, b, _ := keys()
	anonA, anonB := a.anon.token(t, "anon"), b.anon.token(t, "anon")
	e, u := fnEnv(t, fnFile(1, 64))
	call := func(name, host, path, key string, hdr map[string]string, status int, code string) {
		t.Helper()
		before := len(u.requests())
		r := req("POST", host, path, strings.NewReader("in"))
		if key != "" {
			r = withKey(r, key)
		}
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := e.do(r)
		if w.Code != status || code != "" && !strings.Contains(w.Body.String(), `"`+code+`"`) {
			t.Errorf("%s: %d %s, want %d %s", name, w.Code, w.Body, status, code)
		}
		if reached := len(u.requests()) > before; reached != (status == 200) {
			t.Errorf("%s: reached the runtime %v", name, reached)
		}
	}
	call("verify on, no key", hostA, "/functions/v1/locked", "", nil, 401, "")
	call("verify on, another project's key", hostA, "/functions/v1/locked", anonB, nil, 401, "")
	call("control: verify on, the key", hostA, "/functions/v1/locked/sub/path?x=1", anonA, nil, 200, "")
	got := u.requests()[len(u.requests())-1]
	if got.Path != "/locked/sub/path" || got.RawQuery != "x=1" || got.Header.Get("Authorization") != "Bearer "+anonA || string(got.Body) != "in" {
		t.Errorf("verify on forwarded %s ?%s auth %q body %q", got.Path, got.RawQuery, got.Header.Get("Authorization"), got.Body)
	}
	call("verify off, no key, own headers", hostA, "/functions/v1/open", "", map[string]string{"Authorization": "Bearer own-scheme", "X-Mine": "1"}, 200, "")
	got = u.requests()[len(u.requests())-1]
	if got.Header.Get("Authorization") != "Bearer own-scheme" || got.Header.Get("X-Mine") != "1" || got.Path != "/open" {
		t.Errorf("verify off forwarded %s auth %q mine %q", got.Path, got.Header.Get("Authorization"), got.Header.Get("X-Mine"))
	}
	call("unknown function, no key", hostA, "/functions/v1/nope", "", nil, 401, "")
	call("unknown function, the key", hostA, "/functions/v1/nope", anonA, nil, 404, "not_found")
	call("A's function on B's host, no key", fnHost(refB), "/functions/v1/open", "", nil, 401, "")
	call("A's function on B's host, B's key", fnHost(refB), "/functions/v1/open", anonB, nil, 404, "not_found")
	call("control: B's own function on B's host", fnHost(refB), "/functions/v1/bonly", "", nil, 200, "")
	for _, d := range u.dials() {
		if d != fnUpA && d != fnUpB {
			t.Errorf("dialled %s", d)
		}
	}
	if d := u.dials(); d[len(d)-1] != fnUpB {
		t.Errorf("B's function served from %s", d[len(d)-1])
	}
	for _, p := range []string{"/functions/v1/", "/functions/v1", "/functions/v1/open/", "/functions/v1/%2e%2e/open", "/functions/v1/a%2Fb",
		"/functions/v1/open/%00", "/functions/v1/open/a%252e%252e", "/functions/v1/open/%2500"} {
		call("unclean or empty "+p, hostA, p, anonA, nil, 404, "not_found")
	}
	f := file(2, "active") // functions off
	writeFile(t, e.path, f)
	if err := e.gw.table.Reload(); err != nil {
		t.Fatal(err)
	}
	call("functions off", hostA, "/functions/v1/open", anonA, nil, 404, "not_found")
}

// A bearer alone on the functions route is the apikey. Upstream's functions
// gateway (supabase/docker/volumes/functions/main/index.ts, VERIFY_JWT)
// reads only Authorization and verifies it against the project's keys; the
// column says what it does with the same request. Where it differs, this
// gateway keeps its key rule.
func TestFn_BearerAloneIsTheKey(t *testing.T) {
	a, b, stranger := keys()
	anon, svc, user := a.anon.token(t, "anon"), a.svc.token(t, "service_role"), a.iss.token(t, "authenticated")
	e, u := fnEnv(t, fnFile(1, 64))
	for _, c := range []struct {
		name, upstream string
		apikey, auth   string
		path           string
		status         int
		code           string
	}{
		{"anon key as bearer alone", "accepted", "", "Bearer " + anon, "/functions/v1/locked", 200, ""},
		{"service key as bearer alone", "accepted", "", "Bearer " + svc, "/functions/v1/locked", 200, ""},
		{"lower-case scheme", "accepted", "", "bearer " + anon, "/functions/v1/locked", 200, ""},
		{"another project's key alone", "refused", "", "Bearer " + b.anon.token(t, "anon"), "/functions/v1/locked", 401, "invalid_apikey"},
		{"a rotated-out key alone (unknown kid)", "refused", "", "Bearer " + stranger.token(t, "anon"), "/functions/v1/locked", 401, "invalid_apikey"},
		{"anon key signing service_role, alone", "refused", "", "Bearer " + a.anon.token(t, "service_role"), "/functions/v1/locked", 401, "invalid_apikey"},
		{"not a token, alone", "refused", "", "Bearer x", "/functions/v1/locked", 401, "invalid_apikey"},
		{"user token alone", "accepted (differs: the project's key is required)", "", "Bearer " + user, "/functions/v1/locked", 401, "no_apikey"},
		{"not a bearer, alone", "refused", "", "Basic " + anon, "/functions/v1/locked", 401, "no_apikey"},
		{"nothing", "refused", "", "", "/functions/v1/locked", 401, "no_apikey"},
		{"user token with the key", "accepted", anon, "Bearer " + user, "/functions/v1/locked", 200, ""},
		{"apikey alone", "refused (differs: the apikey is the key)", anon, "", "/functions/v1/locked", 200, ""},
		{"a wrong bearer beside the key", "refused", anon, "Bearer " + b.iss.token(t, "authenticated"), "/functions/v1/locked", 401, "invalid_token"},
		{"unknown function, bearer alone", "not found", "", "Bearer " + anon, "/functions/v1/nope", 404, "not_found"},
		{"control: REST, bearer alone", "(another route)", "", "Bearer " + anon, "/rest/v1/", 401, "no_apikey"},
	} {
		before := len(u.requests())
		r := req("POST", hostA, c.path, strings.NewReader("in"))
		if c.apikey != "" {
			r = withKey(r, c.apikey)
		}
		if c.auth != "" {
			r.Header.Set("Authorization", c.auth)
		}
		w := e.do(r)
		if w.Code != c.status || c.code != "" && !strings.Contains(w.Body.String(), `"`+c.code+`"`) {
			t.Errorf("%s (upstream: %s): %d %s, want %d %s", c.name, c.upstream, w.Code, w.Body, c.status, c.code)
		}
		reqs := u.requests()
		if reached := len(reqs) > before; reached != (c.status == 200) {
			t.Errorf("%s: reached the runtime %v", c.name, reached)
		}
		if c.status == 200 && len(reqs) > before {
			want := c.auth
			if want == "" {
				want = "Bearer " + c.apikey
			}
			if got := reqs[len(reqs)-1].Header.Get("Authorization"); !strings.EqualFold(got, want) {
				t.Errorf("%s: forwarded Authorization %q, want %q", c.name, got, want)
			}
		}
	}
}

// A bearer is the key only when it is alone. Beside an apikey, in the header
// or in the query, the apikey is the key and the bearer the token, as on
// every other route; two Authorization headers are never one bearer; and a
// function with verify_jwt off is asked for no key at all.
func TestFn_BearerBesideAnApikeyIsNotTheKey(t *testing.T) {
	a, b, _ := keys()
	anon, user := a.anon.token(t, "anon"), a.iss.token(t, "authenticated")
	e, u := fnEnv(t, fnFile(1, 64))
	for _, c := range []struct {
		name, path string
		auth       []string
		status     int
		code, sent string
	}{
		{"a user token beside the key in the query", "/functions/v1/locked?apikey=" + anon, []string{"Bearer " + user}, 200, "", "Bearer " + user},
		{"the key as bearer beside another project's key in the query", "/functions/v1/locked?apikey=" + b.anon.token(t, "anon"),
			[]string{"Bearer " + anon}, 401, "invalid_apikey", ""},
		{"the key as bearer beside an apikey that is no token", "/functions/v1/locked?apikey=x", []string{"Bearer " + anon}, 401, "invalid_apikey", ""},
		{"the key as bearer beside an empty apikey", "/functions/v1/locked?apikey=", []string{"Bearer " + anon}, 401, "invalid_apikey", ""},
		{"the key twice, in two Authorization headers", "/functions/v1/locked", []string{"Bearer " + anon, "Bearer " + anon}, 401, "no_apikey", ""},
		{"verify_jwt off, a user token alone", "/functions/v1/open", []string{"Bearer " + user}, 200, "", "Bearer " + user},
	} {
		before := len(u.requests())
		r := req("POST", hostA, c.path, strings.NewReader("in"))
		r.Header["Authorization"] = c.auth
		w := e.do(r)
		if w.Code != c.status || c.code != "" && !strings.Contains(w.Body.String(), `"`+c.code+`"`) {
			t.Errorf("%s: %d %s, want %d %s", c.name, w.Code, w.Body, c.status, c.code)
		}
		reqs := u.requests()
		if reached := len(reqs) > before; reached != (c.status == 200) {
			t.Errorf("%s: reached the runtime %v", c.name, reached)
		} else if reached && reqs[len(reqs)-1].Header.Get("Authorization") != c.sent {
			t.Errorf("%s: forwarded Authorization %q, want %q", c.name, reqs[len(reqs)-1].Header.Get("Authorization"), c.sent)
		}
	}
}

// The runtime gets exactly the gateway's header secret for the project and
// generation, whatever a client sent under that name; no other upstream
// gets a client's copy either; without the key nothing is forwarded.
func TestFn_HeaderSetAndClientCopyRemoved(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	e, u := fnEnv(t, fnFile(7, 64))
	r := withKey(req("GET", hostA, "/functions/v1/locked", nil), anon)
	r.Header["X-Supapace-Fn"] = []string{"forged"}
	r.Header["x-supapace-fn"] = []string{"forged-too"}
	if w := e.do(r); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	got := u.requests()[0].Header
	if vs := got.Values("X-Supapace-Fn"); len(vs) != 1 || vs[0] != svccfg.FnHeader(fnKey, refA, 7) {
		t.Errorf("runtime got %q, want the secret of generation 7", vs)
	}
	if len(got["x-supapace-fn"]) != 0 {
		t.Error("a client's spelling arrived")
	}
	// REST: the client's copy is removed too; control: another header passes.
	r = withKey(req("GET", hostA, "/rest/v1/t", nil), anon)
	r.Header.Set("X-Supapace-Fn", "forged")
	r.Header.Set("X-Other", "kept")
	e.reset()
	e.do(r)
	if h := e.last(t).Header; h.Get("X-Supapace-Fn") != "" || h.Get("X-Other") != "kept" {
		t.Errorf("REST upstream got fn %q other %q", h.Get("X-Supapace-Fn"), h.Get("X-Other"))
	}
	// No key: 503 and nothing dialled.
	e2, u2 := fnEnv(t, fnFile(1, 64))
	e2.gw.fn.key = nil
	keyFile := filepath.Join(t.TempDir(), "key")
	e2.gw.SetFunctionsKeyFile(keyFile)
	if w := e2.do(withKey(req("GET", hostA, "/functions/v1/locked", nil), anon)); w.Code != 503 || len(u2.requests()) != 0 {
		t.Errorf("without the key: %d, %d requests", w.Code, len(u2.requests()))
	}
	if err := os.WriteFile(keyFile, fnKey, 0o400); err != nil {
		t.Fatal(err)
	}
	if w := e2.do(withKey(req("GET", hostA, "/functions/v1/locked", nil), anon)); w.Code != 200 {
		t.Errorf("control: the key file written since: %d", w.Code)
	}
	if err := e2.gw.SetFunctionsKey([]byte("short")); err == nil {
		t.Error("a short key accepted")
	}
}

// Whatever the runtime answers, the client gets the sandbox headers, no
// Server header and no cookie for the parent domain; a body past the bound
// is cut, never passed off as complete; the project's in-flight cap refuses
// before the runtime is dialled.
func TestFn_HostileRuntimeBounded(t *testing.T) {
	keys()
	e, u := fnEnv(t, fnFile(1, 2))
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Server", "runtime/1")
		h.Set("Content-Security-Policy", "default-src *")
		h.Set("X-Content-Type-Options", "sniff")
		h.Add("Set-Cookie", "s=1; Domain=sp.test")
		h.Add("Set-Cookie", "own=1")
		if r.URL.Path == "/open/big" {
			chunk := make([]byte, 1<<20)
			for i := 0; i <= fnMaxResponse>>20; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			return
		}
		if r.URL.Path == "/open/hold" {
			<-r.Context().Done()
			return
		}
		io.WriteString(w, "<script>x</script>")
	}
	w := e.do(req("GET", hostA, "/functions/v1/open", nil))
	h := w.Header()
	if w.Code != 200 || h.Get("Content-Security-Policy") != "sandbox" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Server") != "" || len(h.Values("Set-Cookie")) != 1 || h.Get("Set-Cookie") != "own=1" {
		t.Errorf("answer %d %v", w.Code, h)
	}

	addr := e.serve(t, false, nil)
	big, _ := http.NewRequest("GET", "http://"+addr+"/functions/v1/open/big", nil)
	big.Host = hostA
	resp, err := http.DefaultClient.Do(big)
	if err == nil {
		if resp.StatusCode != 200 {
			t.Errorf("big: %d", resp.StatusCode)
		}
		n, rerr := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if rerr == nil || n > fnMaxResponse {
			t.Errorf("a body over the bound: %d bytes, end %v", n, rerr)
		}
	}

	// The cap: two held, the third refused without a dial.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { recover() }() // the client gone: the handler aborts, as under a server
			r := req("GET", hostA, "/functions/v1/open/hold", nil).WithContext(ctx)
			e.do(r)
		}()
	}
	waitFor(t, "two requests held", func() bool { return countPath(u, "/open/hold") == 2 })
	before := len(u.dials())
	if w := e.do(req("GET", hostA, "/functions/v1/open/hold", nil)); w.Code != 429 || len(u.dials()) != before {
		t.Errorf("over the cap: %d, dials %d → %d", w.Code, before, len(u.dials()))
	}
	cancel()
	wg.Wait()
	if w := e.do(req("GET", hostA, "/functions/v1/open", nil)); w.Code != 200 {
		t.Errorf("control after the held ones ended: %d", w.Code)
	}
}

func countPath(u *fnRuntime, path string) int {
	n := 0
	for _, s := range u.requests() {
		if s.Path == path {
			n++
		}
	}
	return n
}

// fnWSEnv serves f with every runtime connection landing on a wsUpstream.
func fnWSEnv(t *testing.T, f routes.File) (*env, *wsUpstream, string, *clock) {
	t.Helper()
	e := newEnv(t, &f)
	u := newWSUpstream(t)
	e.gw.SetFunctionsDial(func(ctx context.Context, _, addr string) (net.Conn, error) {
		if addr != fnUpA {
			return nil, fmt.Errorf("dialled %s", addr)
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", u.srv.Listener.Addr().String())
	})
	if err := e.gw.SetFunctionsKey(fnKey); err != nil {
		t.Fatal(err)
	}
	clk := newClock(e) // before the server: its handlers read the clock
	return e, u, e.serve(t, false, nil), clk
}

// A function's socket: the gateway's refusals (the key, the project's
// socket cap) answer before the runtime is dialled; a runtime that refuses
// the upgrade with an empty 502 reaches the client as the gateway's 502 with
// its own body; a session the runtime ends (its worker's wall time) ends the
// client's socket. Control: a socket within the caps echoes, and the runtime
// got the header secret and the accepted credential.
func TestFn_UpgradeRefusalsStayInTheGateway(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	e, u, addr, clk := fnWSEnv(t, fnFile(3, 1))

	resp, _ := dialWS(t, addr, "", "/functions/v1/locked")
	wantStatus(t, "no key", resp, 401, "")
	if len(u.requests()) != 0 {
		t.Fatalf("a keyless upgrade reached the runtime")
	}

	resp, ws := dialWS(t, addr, "", "/functions/v1/locked/ws?apikey="+anon+"&room=1")
	if resp.StatusCode != 101 || ws == nil {
		t.Fatalf("control: %d", resp.StatusCode)
	}
	if got := ws.echo(t, "hello"); got != "hello" {
		t.Errorf("echo %q", got)
	}
	// A function's socket draws on its project's one byte budget, as Realtime's
	// sockets do, and counts against the same socket caps.
	e.gw.mu.Lock()
	budget, counted := e.gw.socks.pace[refA], e.gw.socks.byRef[refA]
	e.gw.mu.Unlock()
	if budget == nil || counted != 1 {
		t.Errorf("budget %v, sockets counted %d", budget, counted)
	}
	got := u.requests()[0]
	if got.Path != "/locked/ws" || got.RawQuery != "room=1" || got.Header.Get("X-Supapace-Fn") != svccfg.FnHeader(fnKey, refA, 3) ||
		got.Header.Get("Authorization") != "Bearer "+anon {
		t.Errorf("runtime got %s ?%s fn %q auth %q", got.Path, got.RawQuery, got.Header.Get("X-Supapace-Fn"), got.Header.Get("Authorization"))
	}

	resp, _ = dialWS(t, addr, "", "/functions/v1/open")
	wantStatus(t, "over the project's socket cap", resp, 429, "too_many_sockets")
	if len(u.requests()) != 1 {
		t.Errorf("a refused socket reached the runtime: %d requests", len(u.requests()))
	}
	clk.add(time.Hour)
	closedAt := clk.ns.Load()
	ws.c.Close()
	waitFor(t, "the first socket released", func() bool { return u.sockets() == 0 })
	waitFor(t, "the socket's end noted", func() bool {
		e.gw.wake.mu.Lock()
		defer e.gw.wake.mu.Unlock()
		return e.gw.wake.fnLast[refA].UnixNano() == closedAt
	})

	// The runtime refuses the upgrade with an empty 502.
	u.mu.Lock()
	u.mode = func(w http.ResponseWriter, r *http.Request) bool { w.WriteHeader(http.StatusBadGateway); return true }
	u.mu.Unlock()
	waitFor(t, "the socket slot free", func() bool {
		resp, _ := dialWS(t, addr, "", "/functions/v1/open")
		return resp.StatusCode != 429
	})
	resp, _ = dialWS(t, addr, "", "/functions/v1/open")
	wantStatus(t, "refused by the runtime", resp, 502, "upstream_unavailable")

	// The runtime ends the session (its worker's wall time): the client's ends.
	u.mu.Lock()
	u.mode = func(w http.ResponseWriter, r *http.Request) bool {
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return true
		}
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: "+acceptKey(r.Header.Get("Sec-WebSocket-Key"))+"\r\n\r\n")
		writeFrame(c, 0x81, []byte("bye"), false)
		c.Close()
		return true
	}
	u.mu.Unlock()
	resp, ws = dialWS(t, addr, "", "/functions/v1/open")
	if resp.StatusCode != 101 || ws == nil {
		t.Fatalf("wall-time session: %d", resp.StatusCode)
	}
	ws.c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, p, _, err := readFrame(ws.br); err != nil || string(p) != "bye" {
		t.Fatalf("first frame %q, %v", p, err)
	}
	ws.closed(t) // fails the test if the socket outlives the runtime's end
}

// The functions network's handler serves no studio host; control: the
// public handler serves the same request, and a project host is served by
// both.
func TestProjectAPI_NoStudioHost(t *testing.T) {
	a, _, _ := keys()
	e := newDashEnv(t, active(), true)
	api := e.gw.ProjectAPI()
	studio := func() *http.Request { return rawReq("GET", "studio."+studioDom, "/") }
	w := httptest.NewRecorder()
	api.ServeHTTP(w, studio())
	if w.Code != 404 || e.fwd != nil || e.auth != nil {
		t.Errorf("studio host on the functions listener: %d, seams %d %d", w.Code, len(e.fwd), len(e.auth))
	}
	w = httptest.NewRecorder()
	api.ServeHTTP(w, rawReq("GET", dhostA, "/"))
	if w.Code != 404 {
		t.Errorf("a project's dashboard host on the functions listener: %d", w.Code)
	}
	w = httptest.NewRecorder()
	e.gw.ServeHTTP(w, rawReq("GET", dhostA, "/"))
	if w.Code == 404 {
		t.Errorf("control: the public handler answered the studio host 404")
	}
	w = httptest.NewRecorder()
	api.ServeHTTP(w, withKey(req("GET", hostA, "/rest/v1/t", nil), a.anon.token(t, "anon")))
	if w.Code != 200 {
		t.Errorf("project host on the functions listener: %d", w.Code)
	}
}

// A browser's preflight of a verify_jwt function is answered by the gateway
// without a key and never reaches the runtime, and one of a name the project
// does not list is answered the same (it tells no function's name); any
// other keyless OPTIONS is refused; a function with verify_jwt off gets its
// preflight itself; a project without functions answers none.
func TestFn_PreflightOfAVerifiedFunctionStaysInTheGateway(t *testing.T) {
	keys()
	e, u := fnEnv(t, fnFile(1, 64))
	pre := func(path string) *http.Request {
		r := req("OPTIONS", hostA, path, nil)
		r.Header.Set("Origin", "https://app.example")
		r.Header.Set("Access-Control-Request-Method", "POST")
		return r
	}
	w := e.do(pre("/functions/v1/locked"))
	if w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != "*" || len(u.requests()) != 0 {
		t.Errorf("preflight: %d %v, %d requests", w.Code, w.Header(), len(u.requests()))
	}
	if w := e.do(req("OPTIONS", hostA, "/functions/v1/locked", nil)); w.Code != 401 || len(u.requests()) != 0 {
		t.Errorf("keyless OPTIONS without a preflight's header: %d", w.Code)
	}
	if w := e.do(pre("/functions/v1/nope")); w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("preflight of an unknown function: %d, want the listed one's answer", w.Code)
	}
	if w := e.do(pre("/functions/v1/no%00pe")); w.Code != 401 {
		t.Errorf("preflight of a name of another form: %d", w.Code)
	}
	if w := e.do(pre("/functions/v1/open")); w.Code != 200 || len(u.requests()) != 1 {
		t.Errorf("control: verify_jwt off forwards the preflight: %d, %d requests", w.Code, len(u.requests()))
	}
	writeFile(t, e.path, file(2, "active")) // functions off
	if err := e.gw.table.Reload(); err != nil {
		t.Fatal(err)
	}
	if w := e.do(pre("/functions/v1/locked")); w.Code != 401 {
		t.Errorf("preflight on a project without functions: %d", w.Code)
	}
}

// A new environment generation in the route changes the header secret the
// runtime gets; control: the same generation, the same secret.
func TestEnv_RouteGenerationChangesTheHeader(t *testing.T) {
	keys()
	e, u := fnEnv(t, fnFile(4, 64))
	e.do(req("GET", hostA, "/functions/v1/open", nil))
	e.do(req("GET", hostA, "/functions/v1/open", nil))
	writeFile(t, e.path, fnFile(5, 64))
	if err := e.gw.table.Reload(); err != nil {
		t.Fatal(err)
	}
	e.do(req("GET", hostA, "/functions/v1/open", nil))
	got := u.requests()
	h := func(i int) string { return got[i].Header.Get("X-Supapace-Fn") }
	if len(got) != 3 || h(0) != h(1) || h(1) == h(2) || h(2) != svccfg.FnHeader(fnKey, refA, 5) {
		t.Errorf("headers %q %q %q", h(0), h(1), h(2))
	}
}
