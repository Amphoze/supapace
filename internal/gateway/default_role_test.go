package gateway

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/routes"
)

// The role of an issuer token that carries none (a project's default_role).

// claims signs a token of five minutes with exactly these claims beside exp.
func (s signer) claims(t *testing.T, c map[string]any) string {
	t.Helper()
	c["exp"] = time.Now().Unix() + 300
	tok, err := jwtx.Sign(s.priv, s.kid, c)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// appAud is the audience of project A's own client: a default role is in
// force only beside an audience list.
const appAud = "app-of-project-a"

// withDefault is f with project A's user roles and default role replaced and
// appAud as its audience list; B keeps its own, without a default.
func withDefault(f routes.File, roles []string, def string) routes.File {
	p := f.Projects[refA]
	p.UserRoles, p.DefaultRole, p.Aud = roles, def, []string{appAud}
	f.Projects[refA] = p
	return f
}

func bearer(r *http.Request, tok string) *http.Request {
	r.Header.Set("Authorization", "Bearer "+tok)
	return r
}

// Off — the default — a token of the issuer without a role is refused with
// today's words on REST; with the setting, it passes and is forwarded byte
// for byte, the anon key beside it never sent upstream.
func TestDefaultRole_REST_OffRefuses_OnForwardsTheTokenUnchanged(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	noRole := a.iss.claims(t, map[string]any{"sub": "user-1", "aud": appAud})
	get := func() *http.Request { return bearer(withKey(req("GET", hostA, "/rest/v1/items", nil), anon), noRole) }

	e := newEnv(t, active())
	e.reset()
	w := e.do(get())
	if w.Code != 401 || !strings.Contains(w.Body.String(), `"invalid_token"`) || !strings.Contains(w.Body.String(), "token has no role") || len(e.requests()) != 0 {
		t.Fatalf("off: %d %s, %d upstream requests", w.Code, w.Body, len(e.requests()))
	}

	f := withDefault(file(1, "active"), []string{"authenticated", "editor"}, "editor")
	e = newEnv(t, &f)
	e.expect(t, "on", get(), 200, "")
	if h := e.last(t).Header; len(h.Values("Authorization")) != 1 || h.Get("Authorization") != "Bearer "+noRole || h.Get("apikey") != "" {
		t.Errorf("forwarded Authorization %q, apikey %q", h.Values("Authorization"), h.Get("apikey"))
	}
	// GraphQL is REST's route too.
	e.expect(t, "on, graphql", bearer(withKey(req("POST", hostA, "/graphql/v1", strings.NewReader(`{}`)), anon), noRole), 200, "")
	// The other project has no default: the same shape of token is refused there.
	_, b, _ := keys()
	e.expect(t, "another project without the setting", bearer(withKey(req("GET", refB+".sp.test", "/rest/v1/items", nil), b.anon.token(t, "anon")),
		b.iss.claims(t, map[string]any{"sub": "user-1"})), 401, "invalid_token")
}

// The default is for a token without a role signed by an issuer key, and
// for nothing else: not for a platform key's token, not for a role that is
// present in any form, not in place of a claimed role the project does not
// list. Each refusal beside its control.
func TestDefaultRole_AppliesToNothingElse(t *testing.T) {
	a, b, stranger := keys()
	f := withDefault(file(1, "active"), []string{"authenticated", "editor"}, "editor")
	e := newEnv(t, &f)
	anon := a.anon.token(t, "anon")
	rest := func(apikey, tok string) *http.Request {
		r := withKey(req("GET", hostA, "/rest/v1/items", nil), apikey)
		if tok != "" {
			r = bearer(r, tok)
		}
		return r
	}
	sub := map[string]any{"sub": "u", "aud": appAud}
	e.expect(t, "control: issuer token without a role", rest(anon, a.iss.claims(t, sub)), 200, "")
	e.expect(t, "control: anon key alone", rest(anon, ""), 200, "")
	e.expect(t, "control: service_role key as bearer", rest(anon, a.svc.token(t, "service_role")), 200, "")
	e.expect(t, "control: a listed role claimed", rest(anon, a.iss.claims(t, map[string]any{"sub": "u", "aud": appAud, "role": "authenticated"})), 200, "")

	// Platform keys: the apikey and the bearer alike must name their own role.
	e.expect(t, "anon key without a role, as apikey", rest(a.anon.claims(t, map[string]any{}), ""), 401, "invalid_apikey")
	e.expect(t, "service_role key without a role, as apikey", rest(a.svc.claims(t, map[string]any{}), ""), 401, "invalid_apikey")
	e.expect(t, "anon key without a role, as bearer", rest(anon, a.anon.claims(t, sub)), 401, "invalid_token")
	e.expect(t, "service_role key without a role, as bearer", rest(anon, a.svc.claims(t, sub)), 401, "invalid_token")
	e.expect(t, "anon key claiming the default role", rest(anon, a.anon.token(t, "editor")), 401, "invalid_token")
	e.expect(t, "service_role key claiming the default role", rest(anon, a.svc.token(t, "editor")), 401, "invalid_token")
	e.expect(t, "an issuer token without a role is no apikey", rest(a.iss.claims(t, sub), ""), 401, "invalid_apikey")

	// A role that is present is judged as before, never replaced.
	e.expect(t, "a claimed role the project does not list", rest(anon, a.iss.claims(t, map[string]any{"sub": "u", "aud": appAud, "role": "admin"})), 401, "invalid_token")
	e.expect(t, "a claimed platform role", rest(anon, a.iss.claims(t, map[string]any{"sub": "u", "aud": appAud, "role": "service_role"})), 401, "invalid_token")
	for name, role := range map[string]any{"null": nil, "an empty text": "", "a number": 7, "a list": []string{"editor"}, "an object": map[string]any{"a": 1}} {
		e.expect(t, "a role that is "+name, rest(anon, a.iss.claims(t, map[string]any{"sub": "u", "aud": appAud, "role": role})), 401, "invalid_token")
	}

	// Keys of elsewhere, and the token's other checks, as before.
	e.expect(t, "another project's issuer", rest(anon, b.iss.claims(t, sub)), 401, "invalid_token")
	e.expect(t, "a stranger's key", rest(anon, stranger.claims(t, sub)), 401, "invalid_token")
	expired, _ := jwtx.Sign(a.iss.priv, a.iss.kid, map[string]any{"sub": "u", "aud": appAud, "exp": time.Now().Unix() - 10})
	e.expect(t, "expired", rest(anon, expired), 401, "invalid_token")
	noExp, _ := jwtx.Sign(a.iss.priv, a.iss.kid, map[string]any{"sub": "u", "aud": appAud})
	e.expect(t, "no exp", rest(anon, noExp), 401, "invalid_token")
}

// The audience list is checked for a token without a role as for any other
// issuer token: with a one-key issuer it is what tells this project's tokens
// from those made for another client.
func TestDefaultRole_AudienceStillChecked(t *testing.T) {
	a, _, _ := keys()
	f := withDefault(file(1, "active"), []string{"authenticated"}, "authenticated")
	p := f.Projects[refA]
	p.Aud = []string{"client-of-this-project"}
	f.Projects[refA] = p
	e := newEnv(t, &f)
	anon := a.anon.token(t, "anon")
	rest := func(tok string) *http.Request {
		return bearer(withKey(req("GET", hostA, "/rest/v1/items", nil), anon), tok)
	}
	e.expect(t, "control: the listed audience", rest(a.iss.claims(t, map[string]any{"sub": "u", "aud": "client-of-this-project"})), 200, "")
	e.expect(t, "control: a list holding it", rest(a.iss.claims(t, map[string]any{"sub": "u", "aud": []string{"x", "client-of-this-project"}})), 200, "")
	e.expect(t, "another client's token", rest(a.iss.claims(t, map[string]any{"sub": "u", "aud": "another-client"})), 401, "invalid_token")
	e.expect(t, "no audience", rest(a.iss.claims(t, map[string]any{"sub": "u"})), 401, "invalid_token")
	e.expect(t, "control: the anon key carries none and needs none", withKey(req("GET", hostA, "/rest/v1/items", nil), anon), 200, "")
}

// Without an audience list the default role is in force for no token,
// however the route file came to name it: the admin API refuses the pair,
// and a file written another way (a document stored before that rule) still
// parses and loads — the project's other traffic is served — but a token
// without a role is refused as if the setting were off, whatever audience
// it carries. The control differs in the list alone.
func TestDefaultRole_NotInForceWithoutAnAudienceList(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	rest := func(tok string) *http.Request {
		return bearer(withKey(req("GET", hostA, "/rest/v1/items", nil), anon), tok)
	}
	f := withDefault(file(1, "active"), []string{"authenticated"}, "authenticated")
	p := f.Projects[refA]
	p.Aud = nil
	f.Projects[refA] = p
	if _, err := f.Marshal(); err != nil {
		t.Fatalf("the route file must still be one a writer can install: %v", err)
	}
	e := newEnv(t, &f)
	for name, c := range map[string]map[string]any{
		"another client's ID token": {"sub": "u", "aud": "another-client"},
		"this client's ID token":    {"sub": "u", "aud": appAud},
		"no audience":               {"sub": "u"},
	} {
		e.reset()
		w := e.do(rest(a.iss.claims(t, c)))
		if w.Code != 401 || !strings.Contains(w.Body.String(), "token has no role") || len(e.requests()) != 0 {
			t.Errorf("%s: %d %s, %d upstream requests", name, w.Code, w.Body, len(e.requests()))
		}
	}
	// What has no list has no audience check: a token that names a listed
	// role, and the platform keys, are served as before.
	e.expect(t, "a claimed role, no list", rest(a.iss.token(t, "authenticated")), 200, "")
	e.expect(t, "the anon key alone", withKey(req("GET", hostA, "/rest/v1/items", nil), anon), 200, "")
	// Control: the same file with a list.
	g := withDefault(file(1, "active"), []string{"authenticated"}, "authenticated")
	e = newEnv(t, &g)
	e.expect(t, "control: with the list, this client's ID token", rest(a.iss.claims(t, map[string]any{"sub": "u", "aud": appAud})), 200, "")
	e.expect(t, "control: with the list, another client's", rest(a.iss.claims(t, map[string]any{"sub": "u", "aud": "another-client"})), 401, "invalid_token")
}

// A default role that is not one of the project's user roles never comes
// into force: the route file that names it is refused whole (the last good
// table stays), and a forbidden role, though listed, gives no token a role.
func TestDefaultRole_MustBeARegisteredUserRole(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	noRole := a.iss.claims(t, map[string]any{"sub": "u", "aud": appAud})
	e := newEnv(t, active())
	for name, f := range map[string]routes.File{
		"not listed":         withDefault(file(2, "active"), []string{"authenticated"}, "editor"),
		"no roles at all":    withDefault(file(2, "active"), nil, "authenticated"),
		"another's spelling": withDefault(file(2, "active"), []string{"authenticated"}, "Authenticated"),
	} {
		if _, err := f.Marshal(); err == nil {
			t.Errorf("%s: the route file validates", name)
		}
		b, err := json.Marshal(f) // as a writer that skipped the file's own check would write it
		if err != nil {
			t.Fatal(err)
		}
		if _, err := routes.Parse(b); err == nil {
			t.Errorf("%s: the route file parses", name)
		}
		writeRaw(t, e.path, b)
		if err := e.gw.table.Reload(); err == nil || e.gw.table.Generation() != 1 {
			t.Errorf("%s: reload %v, generation %d", name, err, e.gw.table.Generation())
		}
		e.expect(t, name, bearer(withKey(req("GET", hostA, "/rest/v1/items", nil), anon), noRole), 401, "invalid_token")
	}
	// Listed and yet forbidden: the file parses (a role list is the agent's
	// to keep clean), and the role is still given to nothing.
	for _, role := range []string{"service_role", "anon", "postgres", "supabase_admin", "authenticator", "pg_read_all_data"} {
		f := withDefault(file(3, "active"), []string{"authenticated", role}, role)
		e := newEnv(t, &f)
		e.expect(t, "forbidden default "+role, bearer(withKey(req("GET", hostA, "/rest/v1/items", nil), anon), noRole), 401, "invalid_token")
	}
}

// Realtime takes the role from the token and has no default: a token without
// a role is refused at its door, on the socket's path and on the broadcast
// path, with its own words; the project's other credentials pass as before.
func TestDefaultRole_Realtime_NotServed(t *testing.T) {
	a, _, _ := keys()
	f := withDefault(rtFile(1, "active", 8, 1<<20), []string{"authenticated"}, "authenticated")
	e, u, _ := rtEnv(t, f)
	anon := a.anon.token(t, "anon")
	noRole := a.iss.claims(t, map[string]any{"sub": "u", "aud": appAud})
	post := func(tok string) *http.Request {
		return bearer(withKey(req("POST", hostA, "/realtime/v1/api/broadcast", strings.NewReader(`{"messages":[]}`)), anon), tok)
	}
	for name, r := range map[string]*http.Request{
		"broadcast": post(noRole),
		"socket":    bearer(req("GET", hostA, "/realtime/v1/websocket?apikey="+url.QueryEscape(anon)+"&vsn=1.0.0", nil), noRole),
	} {
		w := e.do(r)
		if w.Code != 401 || !strings.Contains(w.Body.String(), `"invalid_token"`) || !strings.Contains(w.Body.String(), "token has no role, which Realtime requires") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if n := len(u.requests()); n != 0 {
		t.Fatalf("Realtime was reached %d times by a token without a role", n)
	}
	// Controls: the same token passes on REST; a token with a role and the
	// anon key pass at Realtime's door.
	e.expect(t, "control: REST", bearer(withKey(req("GET", hostA, "/rest/v1/items", nil), anon), noRole), 200, "")
	for name, r := range map[string]*http.Request{
		"a claimed role": post(a.iss.claims(t, map[string]any{"sub": "u", "aud": appAud, "role": "authenticated"})),
		"the anon key":   withKey(req("POST", hostA, "/realtime/v1/api/broadcast", strings.NewReader(`{"messages":[]}`)), anon),
	} {
		before := len(u.requests())
		if w := e.do(r); w.Code != 200 || len(u.requests()) != before+1 {
			t.Errorf("control, %s: %d %s", name, w.Code, w.Body)
		}
	}
}

// Edge Functions: a function with verify_jwt accepts a token without a role
// when the project has the setting, and is handed that token unchanged; off,
// the token is refused before the runtime. A function without verify_jwt
// passes either way, as it always did.
func TestDefaultRole_Functions(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	noRole := a.iss.claims(t, map[string]any{"sub": "u", "aud": appAud})
	call := func(e *env, path string) (int, string) {
		w := e.do(bearer(withKey(req("POST", hostA, path, strings.NewReader("in")), anon), noRole))
		return w.Code, w.Body.String()
	}
	off, uOff := fnEnv(t, fnFile(1, 64))
	if code, body := call(off, "/functions/v1/locked"); code != 401 || !strings.Contains(body, "token has no role") || len(uOff.requests()) != 0 {
		t.Errorf("off, verify_jwt: %d %s", code, body)
	}
	if code, _ := call(off, "/functions/v1/open"); code != 200 {
		t.Errorf("off, no verify_jwt: %d", code)
	}
	on, uOn := fnEnv(t, withDefault(fnFile(1, 64), []string{"authenticated"}, "authenticated"))
	if code, body := call(on, "/functions/v1/locked"); code != 200 {
		t.Fatalf("on, verify_jwt: %d %s", code, body)
	}
	got := uOn.requests()
	if len(got) != 1 || got[0].Header.Get("Authorization") != "Bearer "+noRole {
		t.Errorf("the runtime was handed %q", got[0].Header.Values("Authorization"))
	}
	// A token without a role alone is still no apikey: the project's key is
	// needed beside it, and a platform key without a role is refused.
	w := on.do(bearer(req("POST", hostA, "/functions/v1/locked", strings.NewReader("in")), noRole))
	if w.Code != 401 || !strings.Contains(w.Body.String(), `"no_apikey"`) {
		t.Errorf("a user token alone: %d %s", w.Code, w.Body)
	}
	w = on.do(bearer(req("POST", hostA, "/functions/v1/locked", strings.NewReader("in")), a.anon.claims(t, map[string]any{})))
	if w.Code != 401 {
		t.Errorf("an anon key without a role alone: %d %s", w.Code, w.Body)
	}
	if len(uOn.requests()) != 1 {
		t.Errorf("a refused request reached the runtime")
	}
}
