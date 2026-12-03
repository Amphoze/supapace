package gateway

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// One provider, one signing key, two clients: the dashboard's and an
// application's that calls a project's API. The key verifies both clients'
// ID tokens everywhere, so the signature separates nothing; these two tests
// are the checks that do, one direction each.

const (
	appClient       = "app-client"
	dashboardClient = clientID // the dashboard's client at the provider
)

// idTokenOf is an ID token of the shared provider for one of its clients.
func idTokenOf(t *testing.T, s signer, aud, nonce string) string {
	t.Helper()
	now := time.Now().Unix()
	return s.claims(t, map[string]any{"iss": issuer, "aud": aud, "sub": subOwnerA, "name": "Ada", "nonce": nonce, "iat": now, "auth_time": now})
}

// A dashboard ID token on the project API: the project takes tokens without
// a role (default_role) and lists the application's client as its only
// audience. The dashboard's token carries the dashboard's client as aud and
// is refused by the audience list — the one check in this direction, which
// is why the default role is in force for nothing without a list.
func TestSharedIssuer_DashboardTokenOnTheProjectAPI_RefusedByTheAudienceList(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	rest := func(tok string) *http.Request {
		return bearer(withKey(req("GET", hostA, "/rest/v1/items", nil), anon), tok)
	}
	with := func(aud []string) *env {
		f := withDefault(file(1, "active"), []string{"authenticated"}, "authenticated")
		p := f.Projects[refA]
		p.Aud = aud
		f.Projects[refA] = p
		return newEnv(t, &f)
	}
	dashTok, appTok := idTokenOf(t, a.iss, dashboardClient, "n"), idTokenOf(t, a.iss, appClient, "n")

	e := with([]string{appClient})
	e.reset()
	w := e.do(rest(dashTok))
	if w.Code != 401 || !strings.Contains(w.Body.String(), `"invalid_token"`) || len(e.requests()) != 0 {
		t.Fatalf("the dashboard's ID token: %d %s, %d upstream requests", w.Code, w.Body, len(e.requests()))
	}
	e.expect(t, "control: the application's ID token", rest(appTok), 200, "")
	// A token made for both clients is the provider saying so: it passes.
	both := a.iss.claims(t, map[string]any{"iss": issuer, "aud": []string{dashboardClient, appClient}, "sub": subOwnerA})
	e.expect(t, "control: an audience list holding the application's client", rest(both), 200, "")
	// Without the list nothing would tell the two apart, so neither is
	// given the role.
	e = with(nil)
	e.expect(t, "no audience list: the dashboard's ID token", rest(dashTok), 401, "invalid_token")
	e.expect(t, "no audience list: the application's ID token", rest(appTok), 401, "invalid_token")
}

// An application's ID token at the dashboard: posted to the callback, which
// relays without judging, and then to the session endpoint, where it is
// refused for its audience — also when it carries the attempt's own nonce,
// and also when the dashboard's client is not its only audience but another
// client is the authorised party. The control differs in the audience alone.
func TestSharedIssuer_AppTokenAtTheDashboard_RefusedByItsAudience(t *testing.T) {
	e := newAuthEnv(t)
	for name, c := range map[string]struct {
		claims func(c map[string]any)
		ok     bool
	}{
		"the application's client":                   {func(c map[string]any) { c["aud"] = appClient }, false},
		"both clients, the application's authorised": {func(c map[string]any) { c["aud"] = []string{clientID, appClient}; c["azp"] = appClient }, false},
		"both clients, no authorised party":          {func(c map[string]any) { c["aud"] = []string{clientID, appClient} }, false},
		"the dashboard's client, another authorised": {func(c map[string]any) { c["azp"] = appClient }, false},
		"control: the dashboard's client":            {func(map[string]any) {}, true},
	} {
		at := e.login(t, dhostA, "")
		claims := idClaims(subOwnerA, at.nonce)
		c.claims(claims)
		tok := idToken(t, issuerSigner, claims)
		// The callback relays it as it relays any token of the right form.
		w := e.askAction(t, post(signInH, "/-/auth/callback", form(tok, at.state), "Sec-Fetch-Site", "cross-site", "Origin", "null"), "https://"+dhostA)
		action, fields := relayOf(t, w)
		u, err := url.Parse(action)
		if err != nil || u.Host != dhostA {
			t.Fatalf("%s: relay to %q", name, action)
		}
		w = e.sessionPost(t, dhostA, fields.Get("id_token"), fields.Get("state"), at.cookie)
		if c.ok {
			e.signedIn(t, name, w, at, refA, subOwnerA)
			e.signInLines(t)
			continue
		}
		if w.Code != 401 || sessionSet(w) {
			t.Errorf("%s: %d, session %v", name, w.Code, sessionSet(w))
		}
		if l := e.signInLines(t); l[refA] != countsOf(map[string]int{"token_claim": 1}) {
			t.Errorf("%s: counted %v, want token_claim", name, l)
		}
	}
}
