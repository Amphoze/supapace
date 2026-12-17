package gateway

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/routes"
)

const authUpA = "10.212.24.16:9999"

var (
	authSignerOnce sync.Once
	authSignerA    signer
)

// authSigner is the key project A's Auth server signs its users' tokens with.
func authSigner() signer {
	authSignerOnce.Do(func() { authSignerA = newSigner() })
	return authSignerA
}

// withAuthKey lists A's Auth key; withAuth also gives A its Auth server.
func withAuthKey(f *routes.File) {
	p := f.Projects[refA]
	p.Keys = append(p.Keys, authSigner().jwk("auth"))
	f.Projects[refA] = p
}

func withAuth(f *routes.File) {
	withAuthKey(f)
	p := f.Projects[refA]
	p.Auth = &routes.AuthRoute{Addr: "http://" + authUpA}
	f.Projects[refA] = p
}

// gotrueEnv serves a file with Auth on for A only; the Auth server is the
// echo server, dialled only at A's Auth address.
func gotrueEnv(t *testing.T, mod func(*routes.File)) *env {
	t.Helper()
	f := file(1, "active")
	withAuth(&f)
	if mod != nil {
		mod(&f)
	}
	e := newEnv(t, &f)
	echo := e.gw.transport.DialContext
	e.gw.transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
		t.Error("an Auth request reached the REST transport")
		return nil, net.ErrClosed
	}
	e.gw.svcTransport.DialContext = func(ctx context.Context, n, addr string) (net.Conn, error) {
		if addr != authUpA {
			t.Errorf("dialled %s", addr)
		}
		return echo(ctx, n, addr)
	}
	return e
}

// The open paths, exactly: no apikey is asked for, and no credential the
// client sent reaches the server.
func TestAuthClass_OpenPaths(t *testing.T) {
	e := gotrueEnv(t, nil)
	for _, c := range []struct{ method, path string }{
		{"GET", "/verify"}, {"GET", "/callback"}, {"POST", "/callback"}, {"GET", "/authorize"},
		{"GET", "/.well-known/jwks.json"}, {"GET", "/.well-known/openid-configuration"},
	} {
		r := req(c.method, hostA, "/auth/v1"+c.path+"?token=t&apikey=x&type=signup", nil)
		r.Header.Set("Authorization", "Bearer garbage")
		r.Header.Set("apikey", "garbage")
		e.expect(t, c.method+" "+c.path, r, 200, "")
		s := e.last(t)
		if s.Path != c.path || s.RawQuery != "token=t&type=signup" || s.Host != hostA {
			t.Errorf("%s: upstream %s %q host %s", c.path, s.Path, s.RawQuery, s.Host)
		}
		if s.Header.Get("Authorization") != "" || s.Header.Get("apikey") != "" {
			t.Errorf("%s: a client credential was forwarded: %v", c.path, s.Header)
		}
	}
}

// No other spelling, method or path is open: each takes the key rule.
func TestAuthClass_NotOpen(t *testing.T) {
	e := gotrueEnv(t, nil)
	for _, c := range []struct{ method, target string }{
		{"POST", "/auth/v1/verify"}, {"HEAD", "/auth/v1/verify"}, {"PUT", "/auth/v1/callback"},
		{"POST", "/auth/v1/authorize"}, {"POST", "/auth/v1/.well-known/jwks.json"},
		{"GET", "/auth/v1/Verify"}, {"GET", "/auth/v1/VERIFY"}, {"GET", "/auth/v1/%76erify"},
		{"GET", "/auth/v1/verify/"}, {"GET", "/auth/v1/verify/x"}, {"GET", "/auth/v1/verify%2f"},
		{"GET", "/auth/v1//verify"}, {"GET", "/auth/v1/./verify"}, {"GET", "/auth/v1/x/../verify"},
		{"GET", "/auth/v1/x/%2e%2e/verify"}, {"GET", "/auth/v1/.well-known/JWKS.json"},
		{"GET", "/auth/v1/.well-known/oauth-authorization-server"}, {"GET", "/auth/v1/user"},
		{"POST", "/auth/v1/token?grant_type=password"}, {"POST", "/auth/v1/signup"},
		{"GET", "/auth/v1/settings"}, {"GET", "/auth/v1/health"}, {"GET", "/auth/v1"}, {"GET", "/auth/v1/"},
		{"GET", "/auth/verify"}, {"GET", "/AUTH/v1/verify"},
	} {
		e.expect(t, c.method+" "+c.target, req(c.method, hostA, c.target, nil), 401, "no_apikey")
	}
}

// The admin API takes the project's service_role key as the forwarded
// credential, whatever the spelling of its path; everything else of the
// server takes the key rule.
func TestAuthClass_AdminRule(t *testing.T) {
	a, b, _ := keys()
	anon, svc, user := a.anon.token(t, "anon"), a.svc.token(t, "service_role"), authSigner().token(t, "authenticated")
	e := gotrueEnv(t, nil)
	refused := []string{"/admin/users", "/admin", "/ADMIN/users", "/Admin", "/%61dmin/users", "/%41DMIN",
		"/admin/users/x/factors", "/admin/generate_link", "/invite", "/INVITE", "/Invite/x", "/inv%69te",
		"/x/admin", "/sso/admin", "/admin/", "/admin//users", "/admin%2fusers", "/x/../admin", "/./admin"}
	for _, p := range refused {
		for name, h := range map[string][]string{
			"anon":                    {"apikey", anon},
			"anon and user bearer":    {"apikey", anon, "Authorization", "Bearer " + user},
			"service and anon bearer": {"apikey", svc, "Authorization", "Bearer " + anon},
			"service and user bearer": {"apikey", svc, "Authorization", "Bearer " + user},
			"other project's service": {"apikey", b.svc.token(t, "service_role")},
			"none":                    nil,
		} {
			r := req("POST", hostA, "/auth/v1"+p, strings.NewReader("{}"))
			for i := 0; i < len(h); i += 2 {
				r.Header.Set(h[i], h[i+1])
			}
			e.reset()
			if w := e.do(r); w.Code == 200 || len(e.requests()) != 0 {
				t.Errorf("%s with %s: %d %s, reached %d", p, name, w.Code, w.Body, len(e.requests()))
			}
		}
	}
	e.expect(t, "admin anon", withKey(req("GET", hostA, "/auth/v1/admin/users", nil), anon), 401, "invalid_token")
	for name, h := range map[string][]string{
		"service apikey":             {"apikey", svc},
		"service apikey in query":    nil,
		"anon and service bearer":    {"apikey", anon, "Authorization", "Bearer " + svc},
		"service and service bearer": {"apikey", svc, "Authorization", "Bearer " + svc},
	} {
		target := "/auth/v1/admin/users?page=1"
		if h == nil {
			target += "&apikey=" + svc
		}
		r := req("GET", hostA, target, nil)
		for i := 0; i < len(h); i += 2 {
			r.Header.Set(h[i], h[i+1])
		}
		e.expect(t, name, r, 200, "")
		if s := e.last(t); s.Path != "/admin/users" || s.RawQuery != "page=1" || s.Header.Get("Authorization") != "Bearer "+svc {
			t.Errorf("%s: upstream %s %q %v", name, s.Path, s.RawQuery, s.Header["Authorization"])
		}
	}
	// A segment that only begins so is not the admin API.
	e.expect(t, "administrator", withKey(req("GET", hostA, "/auth/v1/administrator", nil), anon), 200, "")
}

// The key rule elsewhere: the apikey must be this project's anon or
// service_role key; a user's bearer is verified and forwarded; with none, the
// apikey is the bearer.
func TestAuthClass_KeyRule(t *testing.T) {
	a, b, stranger := keys()
	anon, user := a.anon.token(t, "anon"), authSigner().token(t, "authenticated")
	e := gotrueEnv(t, nil)
	e.expect(t, "anon", withKey(req("GET", hostA, "/auth/v1/user", nil), anon), 200, "")
	if s := e.last(t); s.Path != "/user" || s.Header.Get("Authorization") != "Bearer "+anon || s.Header.Get("apikey") != "" {
		t.Errorf("anon: %s %v", s.Path, s.Header)
	}
	r := withKey(req("GET", hostA, "/auth/v1/user", nil), anon)
	r.Header.Set("Authorization", "Bearer "+user)
	e.expect(t, "user", r, 200, "")
	if s := e.last(t); s.Header.Get("Authorization") != "Bearer "+user {
		t.Errorf("user: %v", s.Header)
	}
	e.expect(t, "user token as apikey", withKey(req("GET", hostA, "/auth/v1/user", nil), user), 401, "invalid_apikey")
	e.expect(t, "other project", withKey(req("GET", hostA, "/auth/v1/user", nil), b.anon.token(t, "anon")), 401, "invalid_apikey")
	e.expect(t, "stranger", withKey(req("GET", hostA, "/auth/v1/user", nil), stranger.token(t, "anon")), 401, "invalid_apikey")
	r = withKey(req("GET", hostA, "/auth/v1/user", nil), anon)
	r.Header.Set("Authorization", "Bearer "+authSigner().token(t, "service_role"))
	e.expect(t, "auth key's service_role", r, 401, "invalid_token")
}

// The peer is the only address the server sees; every header a client
// could name another with, the audience header, and the internal ones, are
// gone; hop-by-hop headers go as for every class.
func TestAuthClass_ForwardedHeaders(t *testing.T) {
	a, _, _ := keys()
	e := gotrueEnv(t, nil)
	r := req("POST", hostA, "/auth/v1/token?grant_type=password&apikey="+a.anon.token(t, "anon"), strings.NewReader(`{"a":1}`))
	spoof := []string{"X-Forwarded-For", "Forwarded", "X-Real-IP", "True-Client-IP", "CF-Connecting-IP", "X-Client-IP",
		"Client-IP", "X-Cluster-Client-IP", "Fastly-Client-IP", "X-Original-Forwarded-For", "X-Originating-IP",
		"X-Remote-IP", "X-Remote-Addr", "X-Envoy-External-Address", "X-Forwarded-Host", "X-Forwarded-Proto",
		"Sb-Forwarded-For", "X-JWT-AUD", "X-Supapace-Fn", "X-Pg-Application-Name", "x-marker"}
	for _, h := range spoof {
		r.Header.Add(h, "203.0.113.9")
	}
	r.Header["x-forwarded-for"] = []string{"203.0.113.8"} // a non-canonical second spelling
	r.Header.Set("Connection", "x-marker")
	e.expect(t, "spoof", r, 200, "")
	s := e.last(t)
	if s.Path != "/token" || s.RawQuery != "grant_type=password" || string(s.Body) != `{"a":1}` {
		t.Errorf("upstream %s %q %q", s.Path, s.RawQuery, s.Body)
	}
	if got := s.Header.Values("X-Forwarded-For"); !slices.Equal(got, []string{peerIP}) {
		t.Errorf("X-Forwarded-For %q, want the peer only", got)
	}
	for _, h := range spoof[1:] {
		if v := s.Header.Values(h); len(v) != 0 {
			t.Errorf("%s reached the server: %q", h, v)
		}
	}
}

// The server's redirects pass unchanged, status and Location.
func TestAuthClass_RedirectsPass(t *testing.T) {
	e := gotrueEnv(t, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := map[string]int{"/verify": 303, "/callback": 303, "/authorize": 302}[r.URL.Path]
		w.Header().Set("Location", "https://app.example.test/cb?x=1#access_token=t&type="+r.URL.Path[1:])
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)
	e.gw.svcTransport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	for path, code := range map[string]int{"/verify": 303, "/callback": 303, "/authorize": 302} {
		w := e.do(req("GET", hostA, "/auth/v1"+path+"?token=x", nil))
		if want := "https://app.example.test/cb?x=1#access_token=t&type=" + path[1:]; w.Code != code || w.Header().Get("Location") != want {
			t.Errorf("%s: %d %q", path, w.Code, w.Header().Get("Location"))
		}
	}
}

// A project without Auth answers every path of the class as an unknown
// path: the key rule, then 404.
func TestAuthClass_ProjectWithoutAuth(t *testing.T) {
	_, b, _ := keys()
	anonB := b.anon.token(t, "anon")
	e := gotrueEnv(t, nil)
	hostB := refB + ".sp.test"
	for _, p := range []string{"/verify", "/callback", "/.well-known/jwks.json", "/user", "/admin/users"} {
		e.expect(t, "no key "+p, req("GET", hostB, "/auth/v1"+p, nil), 401, "no_apikey")
		e.expect(t, "key "+p, withKey(req("GET", hostB, "/auth/v1"+p, nil), anonB), 404, "not_found")
	}
	e.expect(t, "unknown path no key", req("GET", hostB, "/nothing/v1/verify", nil), 401, "no_apikey")
	e.expect(t, "unknown path key", withKey(req("GET", hostB, "/nothing/v1/verify", nil), anonB), 404, "not_found")
}

// The body cap and the project's request bucket hold on the open paths too.
func TestAuthClass_BodyCapAndBucket(t *testing.T) {
	e := gotrueEnv(t, func(f *routes.File) {
		p := f.Projects[refA]
		p.Rate = &routes.Rate{RPS: 1, Burst: 2}
		f.Projects[refA] = p
	})
	r := req("POST", hostA, "/auth/v1/callback", strings.NewReader("x"))
	r.ContentLength = maxBody + 1
	e.expect(t, "too large", r, 413, "body_too_large")
	e.expect(t, "second", req("GET", hostA, "/auth/v1/verify", nil), 200, "")
	e.expect(t, "over the bucket", req("GET", hostA, "/auth/v1/verify", nil), 429, "too_many_requests")
}

// An Auth user's token works on REST, Realtime and Functions as the bearer
// beside the project's key, with the role authenticated only: never as the
// apikey, never alone, never with another role (Realtime's reserved ones
// included), and without the issuer's audience check.
func TestAuthToken_OnOtherClasses(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	user := authSigner().token(t, "authenticated")
	bearer := func(r *http.Request, tok string) *http.Request {
		r.Header.Set("Authorization", "Bearer "+tok)
		return r
	}

	// REST, on a project whose issuer tokens must carry an audience.
	f := file(1, "active")
	withAuthKey(&f)
	p := f.Projects[refA]
	p.Aud = []string{"app.example.test"}
	f.Projects[refA] = p
	e := newEnv(t, &f)
	e.expect(t, "rest user", bearer(withKey(req("GET", hostA, "/rest/v1/todos", nil), anon), user), 200, "")
	if s := e.last(t); s.Header.Get("Authorization") != "Bearer "+user {
		t.Errorf("rest: %v", s.Header["Authorization"])
	}
	e.expect(t, "rest user as apikey", withKey(req("GET", hostA, "/rest/v1/todos", nil), user), 401, "invalid_apikey")
	e.expect(t, "rest user alone", bearer(req("GET", hostA, "/rest/v1/todos", nil), user), 401, "no_apikey")
	for _, role := range []string{"service_role", "anon", "postgres", "supabase_auth_admin"} {
		e.expect(t, "rest auth "+role, bearer(withKey(req("GET", hostA, "/rest/v1/todos", nil), anon), authSigner().token(t, role)), 401, "invalid_token")
	}

	// Realtime.
	rf := rtFile(1, "active", 4, 1<<20)
	withAuthKey(&rf)
	re, u, _ := rtEnv(t, rf)
	before := len(u.requests())
	w := re.do(bearer(withKey(req("POST", hostA, "/realtime/v1/api/broadcast", strings.NewReader("{}")), anon), user))
	if got := u.requests(); w.Code != 200 || len(got) != before+1 || got[len(got)-1].Header.Get("Authorization") != "Bearer "+user {
		t.Errorf("realtime user: %d, %d requests", w.Code, len(got)-before)
	}
	for _, role := range []string{"supabase_realtime_admin", "supapace_realtime", "none", "service_role"} {
		re.expect(t, "realtime auth "+role, bearer(withKey(req("POST", hostA, "/realtime/v1/api/broadcast", strings.NewReader("{}")), anon),
			authSigner().token(t, role)), 401, "invalid_token")
	}

	// Functions, verify_jwt on.
	ff := fnFile(1, 8)
	withAuthKey(&ff)
	fe, rt := fnEnv(t, ff)
	fe.expect(t, "fn user alone", bearer(req("POST", hostA, "/functions/v1/locked", nil), user), 401, "no_apikey")
	fe.expect(t, "fn user as apikey", withKey(req("POST", hostA, "/functions/v1/locked", nil), user), 401, "invalid_apikey")
	fe.expect(t, "fn auth service_role", bearer(withKey(req("POST", hostA, "/functions/v1/locked", nil), anon), authSigner().token(t, "service_role")), 401, "invalid_token")
	w = fe.do(bearer(withKey(req("POST", hostA, "/functions/v1/locked", nil), anon), user))
	if got := rt.requests(); w.Code != 200 || len(got) != 1 || got[0].Header.Get("Authorization") != "Bearer "+user {
		t.Errorf("fn user: %d, %d requests", w.Code, len(got))
	}
}
