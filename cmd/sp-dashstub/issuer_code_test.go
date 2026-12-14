package main

import (
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/jwtx"
)

const tVerifier = "verifier-verifier-verifier-verifier-verifie" // 43

// tAuthorizeCode is an authorization request of the code flow.
func tAuthorizeCode(state, nonce, verifier string, extra ...string) string {
	q := url.Values{"response_type": {"code"}, "response_mode": {"query"}, "client_id": {tClient}, "redirect_uri": {tRedirect},
		"scope": {"openid"}, "nonce": {nonce}, "state": {state}, "code_challenge": {s256(verifier)}, "code_challenge_method": {"S256"}}
	for i := 0; i+1 < len(extra); i += 2 {
		q.Set(extra[i], extra[i+1])
	}
	return "https://issuer.test/authorize?" + q.Encode()
}

// tCode asks for an authorization and returns its page and its code.
func tCode(t *testing.T, s *issuerStub, state, nonce string, hdr ...string) (page, code string) {
	t.Helper()
	r := tReq(s, "GET", tAuthorizeCode(state, nonce, tVerifier), nil, hdr...)
	page = tBody(t, r)
	_, f := tForm(t, page)
	if r.StatusCode != 200 || f.Get("code") == "" {
		t.Fatalf("authorize: %d %q", r.StatusCode, page)
	}
	return page, f.Get("code")
}

// tRedeem posts to the token endpoint and returns the status, the error
// code and the ID token.
func tRedeem(t *testing.T, s *issuerStub, form url.Values, hdr ...string) (int, string, string) {
	t.Helper()
	r := tReq(s, "POST", "https://issuer.test/token", form, hdr...)
	var a struct {
		Error   string `json:"error"`
		IDToken string `json:"id_token"`
	}
	body := tBody(t, r)
	if err := json.Unmarshal([]byte(body), &a); err != nil || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("the token endpoint's answer is not JSON: %d %q", r.StatusCode, body)
	}
	return r.StatusCode, a.Error, a.IDToken
}

func tGrant(code, verifier string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {tRedirect}, "code_verifier": {verifier}, "client_id": {tClient}}
}

// The code flow: the page's form is a GET to the redirect URI with a code
// and the state, never a token; the token endpoint redeems the code for an
// ID token of the authorization's nonce and subject. The page submits
// itself, and waits under hold=1, as the form_post page does.
func TestIssuerStub_CodeFlow(t *testing.T) {
	s, keys := tIssuerStub(t)
	state := "c1._.AAECAwQFBgc.0.Lw"
	page, code := tCode(t, s, state, "n-1")
	action, fields := tForm(t, page)
	if html.UnescapeString(action) != tRedirect || !strings.Contains(page, `method="get"`) || fields.Get("state") != state ||
		fields.Has("id_token") || len(fields) != 3 || !strings.Contains(page, "<script>document.forms[0].submit()</script>") {
		t.Fatalf("the code page: %q", page)
	}
	status, _, tok := tRedeem(t, s, tGrant(code, tVerifier))
	c, err := jwtx.VerifyID(tok, keys, jwtx.IDCheck{Issuer: tIss, ClientID: tClient, Nonce: "n-1"}, time.Now())
	if status != 200 || err != nil || c.Sub != "user-1" || c.Exp-c.Iat != 300 || c.AuthTime == 0 {
		t.Fatalf("the redemption: %d, %+v, %v", status, c, err)
	}
	if held, _ := tCode(t, s, state, "n-1", "Cookie", "hold=1"); strings.Contains(held, "submit()") || !strings.Contains(held, "<button>") {
		t.Errorf("with hold=1 the code page is %q", held)
	}
	// A second line of the subject file is the token's name.
	write(t, s.subjectFile, "user-2\n<b>Ada</b>\n")
	_, code = tCode(t, s, state, "n-2")
	_, _, tok = tRedeem(t, s, tGrant(code, tVerifier))
	if c, err := jwtx.VerifyID(tok, keys, jwtx.IDCheck{Issuer: tIss, ClientID: tClient, Nonce: "n-2"}, time.Now()); err != nil || c.Sub != "user-2" || c.Name != "<b>Ada</b>" {
		t.Errorf("subject and name: %+v, %v", c, err)
	}
	// The form_post flow is what it was beside it.
	if _, f := tForm(t, tBody(t, tReq(s, "GET", tAuthorize(tRedirect, "v1._.AAECAwQFBgc.0.Lw"), nil))); f.Get("id_token") == "" || f.Has("code") {
		t.Errorf("the form_post page changed: %v", f)
	}
}

// A code is redeemed once, within a minute, for its verifier and its
// redirect URI; any presentation uses it up. Each refusal beside the control.
func TestIssuerStub_TokenEndpointRefusals(t *testing.T) {
	s, _ := tIssuerStub(t)
	clock := time.Now()
	s.now = func() time.Time { return clock }
	fresh := func() string { _, c := tCode(t, s, "c1._.AAECAwQFBgc.0.Lw", "n-1"); return c }
	want := func(name string, status int, code string, form url.Values, hdr ...string) {
		t.Helper()
		if st, e, tok := tRedeem(t, s, form, hdr...); st != status || e != code || tok != "" {
			t.Errorf("%s: %d %q, token %v; want %d %q", name, st, e, tok != "", status, code)
		}
	}
	ok := func(name string, form url.Values) {
		t.Helper()
		if st, _, tok := tRedeem(t, s, form); st != 200 || tok == "" {
			t.Errorf("control, %s: %d", name, st)
		}
	}
	c := fresh()
	ok("the first redemption", tGrant(c, tVerifier))
	want("the same code again", 400, "invalid_grant", tGrant(c, tVerifier))

	c = fresh()
	want("another verifier", 400, "invalid_grant", tGrant(c, strings.Repeat("x", 43)))
	want("the right verifier after a wrong one", 400, "invalid_grant", tGrant(c, tVerifier))

	c = fresh()
	g := tGrant(c, "")
	g.Del("code_verifier")
	want("no verifier", 400, "invalid_grant", g)

	c = fresh()
	g = tGrant(c, tVerifier)
	g.Set("redirect_uri", "https://sign-in.elsewhere.test/-/auth/callback")
	want("another redirect URI", 400, "invalid_grant", g)

	want("a code never given", 400, "invalid_grant", tGrant("never-given", tVerifier))

	c = fresh()
	clock = clock.Add(61 * time.Second)
	want("a code of more than a minute", 400, "invalid_grant", tGrant(c, tVerifier))
	c = fresh()
	clock = clock.Add(59 * time.Second)
	ok("a code of under a minute", tGrant(c, tVerifier))

	c = fresh()
	g = tGrant(c, tVerifier)
	g.Set("grant_type", "implicit")
	want("another grant", 400, "invalid_request", g)
	g = tGrant(c, tVerifier)
	g.Set("client_id", "another")
	want("another client", 401, "invalid_client", g)
	want("a public client that sends Basic", 401, "invalid_client", tGrant(c, tVerifier), "Authorization", "Basic ZGFzaGJvYXJkOng=")
	ok("the code survived the client's refusals", tGrant(c, tVerifier))
	if r := tReq(s, "GET", "https://issuer.test/token", nil); r.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /token: %d", r.StatusCode)
	}

	// An authorization request of the code flow that is not whole is refused.
	for name, extra := range map[string][]string{
		"no challenge":            {"code_challenge", ""},
		"a plain challenge":       {"code_challenge_method", "plain"},
		"a challenge of no S256":  {"code_challenge", "short"},
		"form_post":               {"response_mode", "form_post"},
		"a redirect with a query": {"redirect_uri", tRedirect + "?x=1"},
		"another client":          {"client_id", "another"},
		"no nonce":                {"nonce", ""},
	} {
		if r := tReq(s, "GET", tAuthorizeCode("s", "n", tVerifier, extra...), nil); r.StatusCode != http.StatusBadRequest {
			t.Errorf("authorize, %s: %d", name, r.StatusCode)
		}
	}
}

// Started with a client secret the token endpoint takes the client's id and
// secret as HTTP Basic and nothing else.
func TestIssuerStub_ClientSecret(t *testing.T) {
	s, keys := tIssuerStub(t)
	s.secret = "s3cret/+value"
	basic := func(id, secret string) []string {
		r, _ := http.NewRequest("POST", "/", nil)
		r.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
		return []string{"Authorization", r.Header.Get("Authorization")}
	}
	noID := func(code string) url.Values { g := tGrant(code, tVerifier); g.Del("client_id"); return g }
	_, code := tCode(t, s, "c1._.AAECAwQFBgc.0.Lw", "n-1")
	for name, c := range map[string]struct {
		form url.Values
		hdr  []string
	}{
		"no Basic":                    {tGrant(code, tVerifier), nil},
		"another secret":              {noID(code), basic(tClient, "another")},
		"another client":              {noID(code), basic("another", s.secret)},
		"the secret in the form too":  {url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {tRedirect}, "code_verifier": {tVerifier}, "client_secret": {s.secret}}, basic(tClient, s.secret)},
		"the secret in the form only": {url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {tRedirect}, "code_verifier": {tVerifier}, "client_id": {tClient}, "client_secret": {s.secret}}, nil},
	} {
		if st, e, tok := tRedeem(t, s, c.form, c.hdr...); st != 401 || e != "invalid_client" || tok != "" {
			t.Errorf("%s: %d %q", name, st, e)
		}
	}
	st, _, tok := tRedeem(t, s, noID(code), basic(tClient, s.secret)...)
	if _, err := jwtx.VerifyID(tok, keys, jwtx.IDCheck{Issuer: tIss, ClientID: tClient, Nonce: "n-1"}, time.Now()); st != 200 || err != nil {
		t.Fatalf("control: %d, %v", st, err)
	}
}

// max_age is honoured by the code flow as by the form_post flow: a session
// older than asked authenticates again — the page waits for its button — and
// the token redeemed says when.
func TestIssuerStub_CodeFlow_NewAuthentication(t *testing.T) {
	s, keys := tIssuerStub(t)
	if err := os.Chtimes(s.subjectFile, time.Unix(1000, 0), time.Unix(1000, 0)); err != nil {
		t.Fatal(err)
	}
	clock := int64(5000)
	s.now = func() time.Time { return time.Unix(clock, 0) }
	for i, c := range []struct {
		maxAge string
		at     int64
		waits  bool
	}{{"", 1000, false}, {"9999", 1000, false}, {"60", 5000, true}, {"60", 5000, false}} {
		extra := []string{}
		if c.maxAge != "" {
			extra = []string{"max_age", c.maxAge}
		}
		page := tBody(t, tReq(s, "GET", tAuthorizeCode("s", "n-1", tVerifier, extra...), nil))
		_, f := tForm(t, page)
		_, _, tok := tRedeem(t, s, tGrant(f.Get("code"), tVerifier))
		claims, err := jwtx.VerifyID(tok, keys, jwtx.IDCheck{Issuer: tIss, ClientID: tClient, Nonce: "n-1"}, time.Unix(clock, 0))
		if waits := !strings.Contains(page, "submit()"); err != nil || claims.AuthTime != c.at || waits != c.waits {
			t.Errorf("request %d (max_age %q): auth_time %d waits %v, %v; want %d %v", i, c.maxAge, claims.AuthTime, waits, err, c.at, c.waits)
		}
	}
}

// login_hint is a test's own client: the hint is the subject, stub_name the
// name, the authentication its own — now, or as stub_auth_time says — and
// the stand-in's session, which the browser's requests share, is untouched.
func TestIssuerStub_LoginHint(t *testing.T) {
	s, keys := tIssuerStub(t)
	if err := os.Chtimes(s.subjectFile, time.Unix(1000, 0), time.Unix(1000, 0)); err != nil {
		t.Fatal(err)
	}
	clock := int64(5000)
	s.now = func() time.Time { return time.Unix(clock, 0) }
	redeem := func(extra ...string) jwtx.IDClaims {
		t.Helper()
		page := tBody(t, tReq(s, "GET", tAuthorizeCode("s", "n-1", tVerifier, extra...), nil))
		_, f := tForm(t, page)
		_, _, tok := tRedeem(t, s, tGrant(f.Get("code"), tVerifier))
		c, err := jwtx.VerifyID(tok, keys, jwtx.IDCheck{Issuer: tIss, ClientID: tClient, Nonce: "n-1"}, time.Unix(clock, 0))
		if err != nil || !strings.Contains(page, "submit()") {
			t.Fatalf("%v: %v, page %q", extra, err, page)
		}
		return c
	}
	if c := redeem("login_hint", "user-9", "stub_name", "Nine", "max_age", "1"); c.Sub != "user-9" || c.Name != "Nine" || c.AuthTime != 5000 {
		t.Errorf("hinted: %+v", c)
	}
	if c := redeem("login_hint", "user-9", "stub_email", "nine@reach.test"); c.Email != "nine@reach.test" || c.Name != "" {
		t.Errorf("stub_email: %+v", c)
	}
	if c := redeem("login_hint", "user-9", "stub_auth_time", "4000"); c.AuthTime != 4000 {
		t.Errorf("stub_auth_time: %+v", c)
	}
	if c := redeem("login_hint", "user-9", "stub_auth_time", "0"); c.AuthTime != 0 {
		t.Errorf("stub_auth_time 0: %+v", c)
	}
	// The session of the subject file is as it was: its subject, its time.
	if c := redeem(); c.Sub != "user-1" || c.AuthTime != 1000 {
		t.Errorf("the stand-in's session after hinted requests: %+v", c)
	}
	// The form_post flow takes the hint too.
	_, f := tForm(t, tBody(t, tReq(s, "GET", tAuthorize(tRedirect, "v1._.AAECAwQFBgc.0.Lw")+"&login_hint=user-8", nil)))
	if c, err := jwtx.VerifyID(f.Get("id_token"), keys, jwtx.IDCheck{Issuer: tIss, ClientID: tClient, Nonce: "n-1"}, time.Unix(clock, 0)); err != nil || c.Sub != "user-8" {
		t.Errorf("form_post with a hint: %+v, %v", c, err)
	}
}
