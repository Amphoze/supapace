package gateway

import (
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/routes"
)

// The platform address serves the Auth class to Studio's server under the
// public listener's rules: the key rule, the admin API for this project's
// service_role key only, the project's bucket, the header stripping (the
// forwarded address is Studio's), and a project without Auth answers 404.
func TestPlatformAddress_Auth(t *testing.T) {
	a, b, _ := keys()
	anon, svc, svcB := a.anon.token(t, "anon"), a.svc.token(t, "service_role"), b.svc.token(t, "service_role")
	e := gotrueEnv(t, func(f *routes.File) {
		p := f.Projects[refA]
		p.Rate = &routes.Rate{RPS: 1, Burst: 8}
		f.Projects[refA] = p
	})
	plat, studio := netip.MustParseAddr("10.212.0.2"), netip.MustParseAddr("10.212.0.5")
	e.gw.SetPlatform(plat, studio)
	hostB := refB + ".sp.test"
	do := func(method, host, target, src string, h ...string) *httptest.ResponseRecorder {
		r := platformReq(method, host, target, src, plat)
		for i := 0; i < len(h); i += 2 {
			r.Header.Set(h[i], h[i+1])
		}
		e.reset()
		w := httptest.NewRecorder()
		e.gw.ServeHTTP(w, r)
		return w
	}
	// Control: the dashboard's user create, as its server sends it.
	w := do("POST", hostA, "/auth/v1/admin/users", "10.212.0.5", "apikey", svc, "Authorization", "Bearer "+svc, "X-Forwarded-For", "203.0.113.9")
	if w.Code != 200 || len(e.requests()) != 1 {
		t.Fatalf("control: %d %s", w.Code, w.Body)
	}
	if s := e.last(t); s.Path != "/admin/users" || s.Header.Get("Authorization") != "Bearer "+svc ||
		!slices.Equal(s.Header.Values("X-Forwarded-For"), []string{"10.212.0.5"}) || s.Header.Get("apikey") != "" {
		t.Errorf("upstream: %s %v", s.Path, s.Header)
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("CORS on the platform address: %v", w.Header())
	}
	if w := do("GET", hostA, "/auth/v1/health", "10.212.0.5", "apikey", svc); w.Code != 200 {
		t.Errorf("health: %d %s", w.Code, w.Body)
	}
	for _, c := range []struct {
		name, method, host, target, src string
		h                               []string
		status                          int
		code                            string
	}{
		{"no key", "POST", hostA, "/auth/v1/admin/users", "10.212.0.5", nil, 401, "no_apikey"},
		{"anon on admin", "POST", hostA, "/auth/v1/admin/users", "10.212.0.5", []string{"apikey", anon}, 401, "invalid_token"},
		{"anon on invite", "POST", hostA, "/auth/v1/invite", "10.212.0.5", []string{"apikey", anon}, 401, "invalid_token"},
		{"anon key, service bearer of B", "POST", hostA, "/auth/v1/admin/users", "10.212.0.5", []string{"apikey", anon, "Authorization", "Bearer " + svcB}, 401, "invalid_token"},
		{"B's service key on A", "POST", hostA, "/auth/v1/admin/users", "10.212.0.5", []string{"apikey", svcB}, 401, "invalid_apikey"},
		{"B, Auth off", "POST", hostB, "/auth/v1/admin/users", "10.212.0.5", []string{"apikey", svcB}, 404, "not_found"},
		{"another source", "POST", hostA, "/auth/v1/admin/users", "10.212.0.6", []string{"apikey", svc}, 403, "forbidden"},
		{"an unclean path", "POST", hostA, "/auth/v1//admin/users", "10.212.0.5", []string{"apikey", svc}, 404, "not_found"},
		{"an upgrade", "GET", hostA, "/auth/v1/user", "10.212.0.5", []string{"apikey", svc, "Upgrade", "websocket", "Connection", "Upgrade"}, 400, "upgrade_not_supported"},
	} {
		w := do(c.method, c.host, c.target, c.src, c.h...)
		if w.Code != c.status || !strings.Contains(w.Body.String(), `"code":"`+c.code+`"`) || len(e.requests()) != 0 {
			t.Errorf("%s: %d %s, reached %d", c.name, w.Code, w.Body, len(e.requests()))
		}
	}
	// The project's bucket is the public listener's: spent here, it is spent there.
	for i := 0; i < 10; i++ {
		do("GET", hostA, "/auth/v1/health", "10.212.0.5", "apikey", svc)
	}
	if w := do("GET", hostA, "/auth/v1/health", "10.212.0.5", "apikey", svc); w.Code != 429 {
		t.Errorf("bucket on the platform address: %d", w.Code)
	}
	r := withKey(req("GET", hostA, "/auth/v1/health", nil), svc)
	if w := e.do(r); w.Code != 429 {
		t.Errorf("bucket on the public listener after the platform address spent it: %d", w.Code)
	}
}
