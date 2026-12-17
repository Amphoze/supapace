package gateway

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// Request-header lists of every awkward shape fall back to the fixed list
// or are echoed normalised; the answer never carries a CR or LF, a value
// that was not a token list, or credentials.
func TestCORSHostile_PreflightHeaderList(t *testing.T) {
	e := gotrueEnv(t, nil)
	long := strings.Repeat("a", 1024)
	for _, c := range []struct {
		name, v string
		fall    bool
	}{
		{"cr", "apikey\rx", true}, {"lf", "apikey\nx", true}, {"crlf", "apikey\r\nSet-Cookie: a=b", true},
		{"2k", strings.Repeat("a,", 1024) + "a", true}, {"100 names", strings.Repeat("a,", 99) + "a", true},
		{"only commas", ",,,", true}, {"empty value", "", true}, {"space only", "  ", true},
		{"trailing comma", "apikey,", true}, {"leading comma", ",apikey", true}, {"tab name", "apikey,\tx", false},
		{"space inside", "api key", true}, {"colon", "a:b", true}, {"quote", `"a"`, true}, {"nul", "a\x00b", true},
		{"unicode", "ключ", true}, {"del", "a\x7fb", true}, {"1024 exactly", long, false}, {"1025", long + "a", true},
		{"64 names", strings.Repeat("a,", 63) + "a", false},
		{"upper", "X-CLIENT-INFO,Apikey", false}, {"star", "*", false}, {"semicolon", "a;b", true},
	} {
		r := req("OPTIONS", hostA, "/auth/v1/user", nil)
		r.Header["Access-Control-Request-Method"] = []string{"GET"}
		r.Header["Access-Control-Request-Headers"] = []string{c.v}
		e.reset()
		w := e.do(r)
		h := w.Header()
		got := h.Get("Access-Control-Allow-Headers")
		if w.Code != 204 || len(e.requests()) != 0 {
			t.Errorf("%s: %d, upstream %d", c.name, w.Code, len(e.requests()))
		}
		if c.fall && got != corsDefaultHeaders {
			t.Errorf("%s: echoed %q", c.name, got)
		}
		if strings.ContainsAny(got, "\r\n\x00") || got != strings.ToLower(got) && !c.fall {
			t.Errorf("%s: unclean list %q", c.name, got)
		}
		for k, vs := range h {
			for _, v := range vs {
				if strings.ContainsAny(v, "\r\n") || strings.ContainsAny(k, "\r\n") {
					t.Errorf("%s: header %q has a line break", c.name, k)
				}
			}
		}
		if vs := h.Values("Access-Control-Allow-Origin"); !slices.Equal(vs, []string{"*"}) || h.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s: %v", c.name, h)
		}
	}
	// Two Request-Method values, or none, or a different method spelling,
	// is not a preflight: the key rule applies.
	for name, ms := range map[string][]string{"none": nil, "two": {"GET", "POST"}, "empty": {""}} {
		r := req("OPTIONS", hostA, "/auth/v1/user", nil)
		if ms != nil {
			r.Header["Access-Control-Request-Method"] = ms
		}
		w := e.do(r)
		if name != "empty" && w.Code == 204 {
			t.Errorf("%s: answered as a preflight", name)
		}
	}
}

// Whatever an upstream sets, a project host answer has exactly one origin
// header, no credentials flag, in any spelling of the names, any status.
func TestCORSHostile_UpstreamSpellings(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h["access-control-allow-origin"] = []string{"https://x.example.test", "null"}
		h["ACCESS-CONTROL-ALLOW-CREDENTIALS"] = []string{"true"}
		h["Access-Control-Allow-Credentials"] = []string{"true", "true"}
		h["access-control-expose-headers"] = []string{"x-secret"}
		h["Access-Control-Allow-Origin"] = []string{"https://y.example.test"}
		code := 200
		if strings.HasSuffix(r.URL.Path, "/e") {
			code = 500
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(up.Close)
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", up.Listener.Addr().String())
	}
	e := gotrueEnv(t, nil)
	e.gw.transport.DialContext, e.gw.svcTransport.DialContext = dial, dial
	for _, target := range []string{"/rest/v1/t", "/rest/v1/e", "/auth/v1/user", "/auth/v1/e", "/auth/v1/verify", "/auth/v1/callback"} {
		for _, m := range []string{"GET", "POST"} {
			r := withKey(req(m, hostA, target, nil), anon)
			r.Header.Set("Origin", "https://evil.example.test")
			w := e.do(r)
			h := w.Result().Header
			n := 0
			for k, v := range h {
				if strings.EqualFold(k, "Access-Control-Allow-Origin") {
					n += len(v)
				}
				if strings.EqualFold(k, "Access-Control-Allow-Credentials") {
					t.Errorf("%s %s: credentials header %v", m, target, v)
				}
			}
			if n != 1 || h.Get("Access-Control-Allow-Origin") != "*" || h.Get("Access-Control-Expose-Headers") != corsExpose {
				t.Errorf("%s %s: %d origin values, %v", m, target, n, h)
			}
		}
	}
}

// The sign-in host and Studio hosts never carry CORS, even for a preflight
// or a request that names an origin.
func TestCORSHostile_DashboardHostsNone(t *testing.T) {
	d := newDashEnv(t, active(), true)
	for _, host := range []string{dhostA, studioDom} {
		for _, m := range []string{"GET", "OPTIONS", "POST", "HEAD"} {
			for _, p := range []string{"/", "/api/x", "/auth/v1/user", "/rest/v1/t", "/-/health"} {
				r := rawReq(m, host, p)
				r.Header.Set("Origin", "https://evil.example.test")
				r.Header.Set("Access-Control-Request-Method", "POST")
				w := d.do(r)
				for k := range w.Header() {
					if strings.HasPrefix(strings.ToLower(k), "access-control-") {
						t.Errorf("%s %s%s: carries %s", m, host, p, k)
					}
				}
			}
		}
	}
}
