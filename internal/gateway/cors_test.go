package gateway

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/routes"
)

// REST's and Auth's preflights are the gateway's: no key, no upstream, the
// same answer for every path and project (Auth on or off); the requested
// header list is echoed only when well formed and within its bounds.
func TestCORS_Preflight(t *testing.T) {
	e := gotrueEnv(t, nil)
	hostB := refB + ".sp.test"
	pre := func(host, target string, h ...string) *httptest.ResponseRecorder {
		r := req("OPTIONS", host, target, nil)
		r.Header.Set("Origin", "https://app.example.test")
		r.Header.Set("Access-Control-Request-Method", "POST")
		for i := 0; i < len(h); i += 2 {
			r.Header.Add(h[i], h[i+1])
		}
		e.reset()
		w := e.do(r)
		if len(e.requests()) != 0 {
			t.Errorf("%s: a preflight reached the upstream", target)
		}
		return w
	}
	var first http.Header
	for _, c := range []struct{ host, target string }{{hostA, "/rest/v1/todos"}, {hostA, "/graphql/v1"}, {hostA, "/auth/v1/token?grant_type=password"},
		{hostA, "/auth/v1/admin/users"}, {hostB, "/auth/v1/signup"}, {hostB, "/rest/v1/"}, {hostA, "/storage/v1/x"}} {
		w := pre(c.host, c.target, "Access-Control-Request-Headers", "authorization,X-Client-Info, apikey ,content-type")
		h := w.Header()
		if w.Code != 204 || h.Get("Access-Control-Allow-Origin") != "*" || len(h.Values("Access-Control-Allow-Origin")) != 1 ||
			h.Get("Access-Control-Allow-Methods") != "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS" || h.Get("Access-Control-Max-Age") != "600" ||
			h.Get("Access-Control-Allow-Headers") != "authorization, x-client-info, apikey, content-type" || h.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s %s: %d %v", c.host, c.target, w.Code, h)
		}
		if first == nil {
			first = h
		} else if !equalHeader(first, h) {
			t.Errorf("%s %s answers otherwise: %v", c.host, c.target, h)
		}
	}
	for name, h := range map[string][]string{
		"none":         nil,
		"bad char":     {"Access-Control-Request-Headers", "apikey, x(y)"},
		"empty name":   {"Access-Control-Request-Headers", "apikey,,content-type"},
		"two lines":    {"Access-Control-Request-Headers", "apikey", "Access-Control-Request-Headers", "x-a"},
		"65 names":     {"Access-Control-Request-Headers", strings.Repeat("x-a,", 64) + "x-a"},
		"over 1 KiB":   {"Access-Control-Request-Headers", strings.Repeat("x", 1025)},
		"a line break": {"Access-Control-Request-Headers", "apikey\r\nset-cookie: x"},
	} {
		if got := pre(hostA, "/rest/v1/todos", h...).Header().Get("Access-Control-Allow-Headers"); got != corsDefaultHeaders {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := pre(hostA, "/auth/v1/user", "Access-Control-Request-Headers", strings.Repeat("x-a,", 63)+"x-a").Header().Get("Access-Control-Allow-Headers"); got == corsDefaultHeaders {
		t.Error("64 names: not echoed")
	}
	// An OPTIONS that is no preflight, or names two methods, is as before.
	e.expect(t, "options", req("OPTIONS", hostA, "/rest/v1/todos", nil), 401, "no_apikey")
	r := req("OPTIONS", hostA, "/auth/v1/token", nil)
	r.Header.Add("Access-Control-Request-Method", "POST")
	r.Header.Add("Access-Control-Request-Method", "GET")
	e.expect(t, "two methods", r, 401, "no_apikey")
}

func equalHeader(a, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !slices.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

// The gateway's own answers on a project host carry the origin and the
// exposed headers once; a Studio host's carry none.
func TestCORS_OwnAnswers(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	e := gotrueEnv(t, func(f *routes.File) {
		p := f.Projects[refA]
		p.Rate = &routes.Rate{RPS: 1, Burst: 1}
		f.Projects[refA] = p
	})
	check := func(name string, w *httptest.ResponseRecorder, status int) {
		t.Helper()
		h := w.Header()
		if w.Code != status || !slices.Equal(h.Values("Access-Control-Allow-Origin"), []string{"*"}) ||
			h.Get("Access-Control-Expose-Headers") != corsExpose || h.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s: %d %v", name, w.Code, h)
		}
	}
	check("rest no key", e.do(req("GET", hostA, "/rest/v1/todos", nil)), 401)
	check("auth no key", e.do(req("GET", hostA, "/auth/v1/user", nil)), 401)
	check("fn no key", e.do(req("POST", hostA, "/functions/v1/x", nil)), 401)
	check("auth admin anon", e.do(withKey(req("GET", hostA, "/auth/v1/admin/users", nil), anon)), 401)
	check("served", e.do(withKey(req("GET", hostA, "/auth/v1/user", nil), anon)), 200)
	check("over the bucket", e.do(withKey(req("GET", hostA, "/auth/v1/user", nil), anon)), 429)
	check("unknown path", e.do(withKey(req("GET", refB+".sp.test", "/nothing/x", nil), b(t))), 404)

	d := newDashEnv(t, active(), true)
	if w := d.do(rawReq("GET", dhostA, "/api/x")); w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("a Studio host answered with CORS: %v", w.Header())
	}
}

func b(t *testing.T) string { _, b, _ := keys(); return b.anon.token(t, "anon") }

// An upstream's answer: REST's and Auth's get the gateway's headers in the
// place of their own (one origin, no credentials); a function's keep their
// own, and none is added to one that sets none.
func TestCORS_UpstreamAnswers(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/bare") {
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", "https://app.example.test")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Expose-Headers", "x-up")
	}))
	t.Cleanup(up.Close)
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", up.Listener.Addr().String())
	}
	f := fnFile(1, 8)
	withAuth(&f)
	e := newEnv(t, &f)
	e.gw.transport.DialContext, e.gw.svcTransport.DialContext = dial, dial
	e.gw.SetFunctionsDial(dial)
	if err := e.gw.SetFunctionsKey(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/rest/v1/todos", "/auth/v1/user", "/auth/v1/verify", "/rest/v1/bare"} {
		r := withKey(req("GET", hostA, target, nil), anon)
		r.Header.Set("Origin", "https://app.example.test")
		w := e.do(r)
		h := w.Header()
		if w.Code != 200 || !slices.Equal(h.Values("Access-Control-Allow-Origin"), []string{"*"}) ||
			!slices.Equal(h.Values("Access-Control-Expose-Headers"), []string{corsExpose}) || h.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s: %d %v", target, w.Code, h)
		}
	}
	for target, want := range map[string][]string{"/functions/v1/open": {"https://app.example.test"}, "/functions/v1/open/bare": nil} {
		w := e.do(req("GET", hostA, target, nil))
		if h := w.Header(); w.Code != 200 || !slices.Equal(h.Values("Access-Control-Allow-Origin"), want) ||
			want == nil && h.Get("Access-Control-Expose-Headers") != "" {
			t.Errorf("%s: %d %v", target, w.Code, h)
		}
	}
}

// A relayed 1xx carries none of the gateway's CORS headers and does not
// lose them for the final answer, nor let the upstream's through.
func TestCORS_AfterInformational(t *testing.T) {
	a, _, _ := keys()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</a>")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.Header().Set("Access-Control-Allow-Origin", "https://app.example.test")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}))
	t.Cleanup(up.Close)
	e := newEnv(t, active())
	e.gw.transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", up.Listener.Addr().String())
	}
	addr := e.serve(t, false, nil)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "GET /rest/v1/t HTTP/1.1\r\nHost: "+hostA+"\r\napikey: "+a.anon.token(t, "anon")+"\r\nConnection: close\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	b, _ := io.ReadAll(c)
	hint, final, _ := strings.Cut(string(b), "\r\n\r\nHTTP/1.1 200 OK\r\n")
	if !strings.HasPrefix(hint, "HTTP/1.1 103") || strings.Contains(hint, "Access-Control") ||
		strings.Count(final, "Access-Control-Allow-Origin: *\r\n") != 1 || strings.Count(final, "Access-Control-Allow-Origin") != 1 ||
		strings.Contains(final, "Credentials") || !strings.Contains(final, "Access-Control-Expose-Headers: "+corsExpose) {
		t.Fatalf("%q", b)
	}
}
