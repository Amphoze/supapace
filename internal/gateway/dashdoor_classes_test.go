package gateway

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/routes"
)

// The platform address's class list is closed: a class the project does
// carry and the public listener serves — Realtime's broadcast, with the
// project's key — is no path there, and nothing of it reaches the service.
// Control: the same request on the public listener reaches Realtime.
func TestPlatformAddress_ClassListIsClosed(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	f := fnFile(1, 64)
	f.Realtime = rtUp
	p := f.Projects[refA]
	p.Realtime = &routes.RealtimeRoute{Sockets: 50, BytesPerS: 1 << 20}
	f.Projects[refA] = p
	e, u, _ := rtEnv(t, f)
	plat, studio, pub := netip.MustParseAddr("10.212.0.2"), netip.MustParseAddr("10.212.0.5"), netip.MustParseAddr("10.212.8.2")
	e.gw.SetPlatform(plat, studio)
	do := func(local netip.Addr) *httptest.ResponseRecorder {
		r := withKey(platformReq("POST", hostA, "/realtime/v1/api/broadcast", "10.212.0.5", local), anon)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		e.gw.ServeHTTP(w, r)
		return w
	}
	if w := do(pub); w.Code != http.StatusOK || len(u.requests()) != 1 {
		t.Fatalf("control, the public listener: %d %s, Realtime reached %d times", w.Code, w.Body, len(u.requests()))
	}
	if w := do(plat); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), `"code":"not_found"`) || len(u.requests()) != 1 {
		t.Errorf("the platform address: %d %s, Realtime reached %d times; want 404 and once", w.Code, w.Body, len(u.requests()))
	}
}
