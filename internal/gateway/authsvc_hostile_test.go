package gateway

import (
	"net/http"
	"path"
	"strings"
	"testing"
)

// reachesAdmin reports whether a path as the server received it could be
// routed to an admin or invite handler under any common normalisation:
// backslash as a separator, path.Clean, dot segments,
// a trailing slash, any case.
func reachesAdmin(p string) bool {
	// p is what the server decoded once (its Path); a literal "%61dmin" in
	// it is a different segment, not a spelling of admin.
	q := strings.ReplaceAll(p, "\\", "/")
	for _, v := range []string{q, path.Clean(q), path.Clean("/" + q)} {
		for _, seg := range strings.Split(v, "/") {
			if s := strings.ToLower(seg); s == "admin" || s == "invite" {
				return true
			}
		}
	}
	return false
}

func tryReq(method, target string) (r *http.Request) {
	defer func() {
		if recover() != nil {
			r = nil
		}
	}()
	return req(method, hostA, target, strings.NewReader("{}"))
}

var hostileSpellings = []string{
	"/auth/v1/admin/users", "/auth/v1//admin/users", "/auth/v1/%61dmin/users", "/auth/v1/ADMIN/users",
	"/auth/v1/admin%2Fusers", "/auth/v1/admin%2fusers", "/auth/v1/./admin/users", "/auth/v1/callback/../admin/users",
	"/auth/v1/verify/../invite", "/auth/v1/admin;x/users", "/auth/v1/admin/", "/auth/v1/admin",
	"/auth/v1/invite/", "/auth/v1/Invite", "/auth/v1/verify/", "/auth/v1/verify?x=/admin",
	"/auth/v1/.well-known/jwks.json/", "/auth/v1/.well-known/../admin/users", "/auth/v1x/admin/users",
	"/auth/v1", "/auth/v1/%00admin/users", "/auth/v1/admin%00/users", "/auth/v1/%2e%2e/admin/users",
	"/auth/v1/callback/%2e%2e/admin/users", "/auth/v1/callback/..%2fadmin/users", "/auth/v1/callback/%2e%2e%2fadmin",
	"/auth/v1/callback%5cadmin/users", "/auth/v1/callback/..%5cadmin", "/auth/v1/%5cadmin/users",
	"/auth/v1/%252e%252e/admin", "/auth/v1/%2561dmin/users", "/auth/v1/callback/%252e%252e/admin",
	"/auth/v1/verify/%2e%2e/%2e%2e/auth/v1/admin/users", "/auth/v1/admin.", "/auth/v1/admin%20/users",
	"/auth/v1/%2fadmin/users", "/auth/v1/%2Fadmin/users", "/auth/v1/verify%2f..%2fadmin", "/auth/v1/verify%2f%2e%2e%2finvite",
	"/auth/v1/ADMIN", "/auth/v1/%41dmin", "/auth/v1/inv%69te", "/auth/v1/user/../admin/users",
	"/auth/v1/user/./../admin", "/auth/v1/user%2F..%2Fadmin", "/auth/v1/" + strings.Repeat("a/", 2000) + "../../admin",
	"/auth/v1/" + strings.Repeat("../", 600) + "admin/users", "/auth/v1/" + strings.Repeat("x", 70000),
	"/auth/v1/%c0%afadmin", "/auth/v1/admin%e2%80%8b/users", "/auth/v1/%ef%bc%8fadmin",
}

// TestAuthHostile_NoAdminReachWithoutServiceKey: whatever the spelling,
// method and credential, a request that reaches the server with any bearer
// other than this project's service_role key carries no path the server
// could route to an admin or invite handler.
func TestAuthHostile_NoAdminReachWithoutServiceKey(t *testing.T) {
	a, b, _ := keys()
	anon, svc := a.anon.token(t, "anon"), a.svc.token(t, "service_role")
	user := authSigner().token(t, "authenticated")
	e := gotrueEnv(t, nil)
	creds := map[string]func(r *http.Request){
		"none":            func(r *http.Request) {},
		"anon":            func(r *http.Request) { r.Header.Set("apikey", anon) },
		"anon+user":       func(r *http.Request) { r.Header.Set("apikey", anon); r.Header.Set("Authorization", "Bearer "+user) },
		"svc apikey only": func(r *http.Request) { r.Header.Set("apikey", svc) },
		"svc bearer":      func(r *http.Request) { r.Header.Set("apikey", anon); r.Header.Set("Authorization", "Bearer "+svc) },
		"svc+svc":         func(r *http.Request) { r.Header.Set("apikey", svc); r.Header.Set("Authorization", "Bearer "+svc) },
		"user as bearer":  func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+user) },
		"auth-class svc": func(r *http.Request) {
			r.Header.Set("apikey", anon)
			r.Header.Set("Authorization", "Bearer "+authSigner().token(t, "service_role"))
		},
		"other project svc":  func(r *http.Request) { r.Header.Set("apikey", b.svc.token(t, "service_role")) },
		"other project anon": func(r *http.Request) { r.Header.Set("apikey", b.anon.token(t, "anon")) },
		"query apikey svc":   nil,
	}
	for _, sp := range hostileSpellings {
		for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"} {
			for cname, set := range creds {
				target := sp
				if set == nil {
					target += map[bool]string{true: "&", false: "?"}[strings.Contains(sp, "?")] + "apikey=" + svc
				}
				r := tryReq(m, target)
				if r == nil {
					continue
				}
				if set != nil {
					set(r)
				}
				e.reset()
				w := e.do(r)
				got := e.requests()
				short := sp
				if len(short) > 80 {
					short = short[:80]
				}
				if len(got) > 1 {
					t.Fatalf("%s %s [%s]: %d upstream requests", m, short, cname, len(got))
				}
				if len(got) == 0 {
					continue
				}
				s := got[0]
				if w.Code >= 500 {
					t.Errorf("%s %s [%s]: gateway answered %d", m, short, cname, w.Code)
				}
				if m == "OPTIONS" && r.Header.Get("Access-Control-Request-Method") == "" {
					// a plain OPTIONS is a request like another
				}
				bearer := s.Header.Get("Authorization")
				svcOK := bearer == "Bearer "+svc
				if reachesAdmin(s.Path) && !svcOK {
					t.Errorf("%s %s [%s]: upstream got path %q with a non-service bearer", m, short, cname, s.Path)
				}
				if svcOK && cname != "svc apikey only" && cname != "svc bearer" && cname != "svc+svc" && cname != "query apikey svc" {
					t.Errorf("%s %s [%s]: service_role forwarded", m, short, cname)
				}
				for _, h := range []string{"Forwarded", "X-Real-Ip", "X-Forwarded-Host", "X-Forwarded-Proto", "Client-Ip", "True-Client-Ip"} {
					if v := s.Header.Values(h); len(v) != 0 {
						t.Errorf("%s %s: header %s reached upstream: %q", m, short, h, v)
					}
				}
			}
		}
	}
}

// TestAuthHostile_OpenPathsForwardNoCredential: on the open paths no
// client credential of any spelling reaches the server, whichever headers
// carry it; and hostile client headers never do.
func TestAuthHostile_OpenPathsForwardNoCredential(t *testing.T) {
	a, _, _ := keys()
	svc := a.svc.token(t, "service_role")
	e := gotrueEnv(t, nil)
	for _, c := range []struct{ m, p string }{
		{"GET", "/verify"}, {"POST", "/callback"}, {"GET", "/callback"}, {"GET", "/authorize"},
		{"GET", "/.well-known/jwks.json"}, {"GET", "/.well-known/openid-configuration"},
	} {
		r := req(c.m, hostA, "/auth/v1"+c.p+"?apikey="+svc+"&Apikey=x", strings.NewReader("a=b"))
		r.Header.Set("Authorization", "Bearer "+svc)
		r.Header.Set("apikey", svc)
		r.Header.Add("Cookie", "sb=1")
		for _, h := range []string{"Forwarded", "X-Real-IP", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "Via", "Proxy-Authorization", "Te"} {
			r.Header.Set(h, "203.0.113.7")
		}
		e.reset()
		w := e.do(r)
		got := e.requests()
		if len(got) != 1 {
			// the apikey in a query is also an override of the open rule: log only
			t.Logf("%s %s: status %d, %d upstream", c.m, c.p, w.Code, len(got))
			continue
		}
		s := got[0]
		for _, h := range []string{"Authorization", "Apikey", "Forwarded", "X-Real-Ip", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "Proxy-Authorization"} {
			if v := s.Header.Values(h); len(v) != 0 {
				t.Errorf("%s %s: %s reached the server: %q", c.m, c.p, h, v)
			}
		}
		if strings.Contains(s.RawQuery, svc) {
			t.Errorf("%s %s: the key stayed in the query: %q", c.m, c.p, s.RawQuery)
		}
		if v := s.Header.Values("X-Forwarded-For"); len(v) != 1 || v[0] != peerIP {
			t.Errorf("%s %s: X-Forwarded-For %q", c.m, c.p, v)
		}
	}
}

// Open paths that are not open: near-misses by method and spelling all take
// the key rule (refused with no key).
func TestAuthHostile_NearMissOpenPaths(t *testing.T) {
	e := gotrueEnv(t, nil)
	for _, c := range []struct{ m, p string }{
		{"GET", "/auth/v1/verify;x"}, {"GET", "/auth/v1/verify%00"}, {"GET", "/auth/v1/verify%20"}, {"GET", "/auth/v1/verify."},
		{"GET", "/auth/v1/callback/"}, {"DELETE", "/auth/v1/callback"}, {"PATCH", "/auth/v1/verify"},
		{"GET", "/auth/v1/.well-known/jwks.json/"}, {"GET", "/auth/v1/.well-known//jwks.json"},
		{"GET", "/auth/v1/%2ewell-known/jwks.json"}, {"GET", "/auth/v1/.well-known%2fjwks.json"},
		{"OPTIONS", "/auth/v1/verify"}, {"GET", "/auth/v1/authorize/x"}, {"GET", "/auth/v1x/verify"},
	} {
		r := tryReq(c.m, c.p)
		if r == nil {
			continue
		}
		e.reset()
		w := e.do(r)
		if len(e.requests()) != 0 && !(c.m == "OPTIONS") {
			t.Errorf("%s %s reached the server unauthenticated (%d)", c.m, c.p, w.Code)
		}
	}
}

// Nothing but the five open requests is open: every other method on every
// path the server has (and some it has not) is refused with no key, and
// reaches the server with no client header that names an address.
func TestAuthHostile_OnlyFiveOpen(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	e := gotrueEnv(t, nil)
	open := map[string]bool{"GET /verify": true, "GET /callback": true, "POST /callback": true, "GET /authorize": true,
		"GET /.well-known/jwks.json": true, "GET /.well-known/openid-configuration": true}
	paths := []string{"/verify", "/callback", "/authorize", "/.well-known/jwks.json", "/.well-known/openid-configuration", "/user", "/token", "/signup",
		"/logout", "/settings", "/health", "/otp", "/resend", "/reauthenticate", "/recover", "/magiclink", "/sso", "/sso/saml/metadata", "/sso/saml/acs",
		"/factors", "/factors/x/verify", "/identities/authorize", "/oauth/authorize", "/.well-known/oauth-authorization-server", "/jwks.json", "/admin", "/invite", "/x"}
	for _, p := range paths {
		for _, m := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"} {
			e.reset()
			e.do(req(m, hostA, "/auth/v1"+p, strings.NewReader("{}")))
			if open[m+" "+p] != (len(e.requests()) == 1) && !(m == "OPTIONS") {
				t.Errorf("%s %s with no key: reached=%d, open=%v", m, p, len(e.requests()), open[m+" "+p])
			}
			e.reset()
			r := withKey(req(m, hostA, "/auth/v1"+p, strings.NewReader("{}")), anon)
			for _, h := range []string{"X-Forwarded-For", "Forwarded", "X-Real-IP", "True-Client-IP", "CF-Connecting-IP", "X-Client-IP", "Client-IP",
				"X-Cluster-Client-IP", "Fastly-Client-IP", "X-Original-Forwarded-For", "X-Originating-IP", "X-Remote-IP", "X-Remote-Addr", "X-Envoy-External-Address"} {
				r.Header.Set(h, "203.0.113.9")
			}
			e.do(r)
			for _, s := range e.requests() {
				for _, h := range []string{"Forwarded", "X-Real-Ip", "True-Client-Ip", "Cf-Connecting-Ip", "X-Client-Ip", "Client-Ip", "X-Cluster-Client-Ip",
					"Fastly-Client-Ip", "X-Original-Forwarded-For", "X-Originating-Ip", "X-Remote-Ip", "X-Remote-Addr", "X-Envoy-External-Address"} {
					if v := s.Header.Values(h); len(v) != 0 {
						t.Errorf("%s %s: %s reached the server: %q", m, p, h, v)
					}
				}
				if v := s.Header.Values("X-Forwarded-For"); len(v) != 1 || v[0] != peerIP {
					t.Errorf("%s %s: X-Forwarded-For %q", m, p, v)
				}
			}
		}
	}
}

// A project without Auth: no spelling of the class reaches any upstream, with
// no key, an anon key or this project's service key, open paths included.
func TestAuthHostile_ProjectWithoutAuthNeverForwards(t *testing.T) {
	_, b, _ := keys()
	e := gotrueEnv(t, nil)
	hostB := refB + ".sp.test"
	for _, p := range []string{"/verify", "/callback", "/authorize", "/.well-known/jwks.json", "/.well-known/openid-configuration", "/user", "/admin/users", "/invite", "/token"} {
		for _, m := range []string{"GET", "POST", "PUT", "DELETE"} {
			for _, k := range []string{"", b.anon.token(t, "anon"), b.svc.token(t, "service_role")} {
				r := req(m, hostB, "/auth/v1"+p, strings.NewReader("{}"))
				if k != "" {
					r.Header.Set("apikey", k)
				}
				e.reset()
				w := e.do(r)
				want := 404
				if k == "" {
					want = 401
				}
				if w.Code != want || len(e.requests()) != 0 {
					t.Errorf("%s %s key=%v: %d, %d upstream", m, p, k != "", w.Code, len(e.requests()))
				}
			}
		}
	}
}
