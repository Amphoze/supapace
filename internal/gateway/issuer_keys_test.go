package gateway

import (
	"net/http"
	"strings"
	"testing"
)

// When a project's issuer key set is replaced, the route entry carries the
// new set and a token signed by a key that is no longer in it is refused
// from the next request on, whatever its dates; the new key's tokens and the
// platform's keys pass.
func TestIssuerKeysReplaced_TokensOfARemovedKeyRefused(t *testing.T) {
	a, _, _ := keys()
	e := newEnv(t, active())
	anon := a.anon.token(t, "anon")
	rest := func(tok string) *http.Request {
		return bearer(withKey(req("GET", hostA, "/rest/v1/items", nil), anon), tok)
	}
	old := a.iss.token(t, "authenticated")
	e.expect(t, "control: before the replacement", rest(old), 200, "")

	next := newSigner()
	f := file(2, "active")
	p := f.Projects[refA]
	p.Keys = append(p.Keys[:2:2], next.jwk("issuer"))
	f.Projects[refA] = p
	writeFile(t, e.path, f)
	if err := e.gw.table.Reload(); err != nil || e.gw.table.Generation() != 2 {
		t.Fatalf("reload: %v, generation %d", err, e.gw.table.Generation())
	}
	e.reset()
	w := e.do(rest(old))
	if w.Code != 401 || !strings.Contains(w.Body.String(), "token kid is not a key of this project") || len(e.requests()) != 0 {
		t.Fatalf("a token of the removed key: %d %s", w.Code, w.Body)
	}
	e.expect(t, "a token of the new key", rest(next.token(t, "authenticated")), 200, "")
	e.expect(t, "the anon key", withKey(req("GET", hostA, "/rest/v1/items", nil), anon), 200, "")
	e.expect(t, "the service key", rest(a.svc.token(t, "service_role")), 200, "")
}
