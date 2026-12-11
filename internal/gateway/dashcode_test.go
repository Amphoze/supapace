package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// The dashboard's authorization-code flow. The fixture's issuer stands on
// both ends: authorize is its authorization endpoint (what a browser would
// be answered), Exchange its token endpoint as the gateway reaches it — the
// daemon's call in between is tested where it is made.

// grant is what the issuer keeps of an authorization.
type grant struct {
	challenge, nonce, sub string
	authTime              int64 // 0: the token says none
	used                  bool
}

type codeIssuer struct {
	t  *testing.T
	mu sync.Mutex

	grants map[string]*grant
	n      int
	asked  []string // the codes its token endpoint was asked for, in order
	sent   []string // the verifiers that came with them

	noPKCE bool                   // a token endpoint that does not check the verifier
	claims func(c map[string]any) // changes a token's claims before it is signed
	signer signer                 // zero: the fixture's
	err    error                  // answered instead of redeeming
	hold   chan struct{}          // when set, a redemption waits on it
}

func newCodeIssuer(t *testing.T) *codeIssuer {
	return &codeIssuer{t: t, grants: map[string]*grant{}, signer: issuerSigner}
}

// authorize is the authorization endpoint: it checks the request a code-flow
// login redirects to and returns the code a browser would be sent back with.
func (i *codeIssuer) authorize(loc *url.URL, sub string) string {
	i.t.Helper()
	q := loc.Query()
	for k, want := range map[string]string{"response_type": "code", "response_mode": "query", "scope": "openid", "client_id": clientID,
		"redirect_uri": signInO + "/-/auth/callback", "code_challenge_method": "S256"} {
		if got := q[k]; len(got) != 1 || got[0] != want {
			i.t.Fatalf("authorization request: %s = %q, want %q", k, got, want)
		}
	}
	if len(q.Get("code_challenge")) != 43 || len(q.Get("nonce")) != 43 || q.Get("state") == "" {
		i.t.Fatalf("authorization request: challenge %q, nonce %q, state %q", q.Get("code_challenge"), q.Get("nonce"), q.Get("state"))
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.n++
	code := fmt.Sprintf("code-%d_%s", i.n, strings.Repeat("x", 20))
	i.grants[code] = &grant{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), sub: sub}
	return code
}

// Exchange is the token endpoint: one redemption per code, the verifier's
// S256 equal to the authorization's challenge, then an ID token for the
// authorization's nonce.
func (i *codeIssuer) Exchange(ctx context.Context, code, verifier string) (string, error) {
	i.mu.Lock()
	i.asked, i.sent = append(i.asked, code), append(i.sent, verifier)
	hold, err := i.hold, i.err
	g := i.grants[code]
	sum := sha256.Sum256([]byte(verifier))
	ok := g != nil && !g.used && (i.noPKCE || base64.RawURLEncoding.EncodeToString(sum[:]) == g.challenge)
	if g != nil {
		g.used = true
	}
	i.mu.Unlock()
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return "", wakesock.ErrUnavailable
		}
	}
	if err != nil {
		return "", err
	}
	if !ok {
		return "", wakesock.ErrRefused
	}
	c := idClaims(g.sub, g.nonce)
	if g.authTime != 0 {
		c["auth_time"] = g.authTime
	}
	if i.claims != nil {
		i.claims(c)
	}
	return idToken(i.t, i.signer, c), nil
}

func (i *codeIssuer) calls() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return len(i.asked)
}

// codeEnv is authEnv with the issuer registered for the code flow.
type codeEnv struct {
	*authEnv
	iss *codeIssuer
}

func newCodeEnv(t *testing.T) *codeEnv {
	t.Helper()
	e := &codeEnv{authEnv: newAuthEnv(t), iss: newCodeIssuer(t)}
	e.setTable(t, func(f *dashfile.File) { f.Issuer.Flow = dashfile.FlowCode })
	e.d.SetCodeExchange(e.iss)
	return e
}

// callback sends the issuer's redirect to the sign-in host and returns the
// relay page's answer.
func (e *codeEnv) callback(t *testing.T, query string) *httptest.ResponseRecorder {
	t.Helper()
	return e.askAction(t, get(signInH, "/-/auth/callback?"+query, navTo("cross-site")...), "https://"+dhostA)
}

// codePost posts a code and a state to host's session endpoint.
func (e *codeEnv) codePost(t *testing.T, host, code, state, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	r := post(host, "/-/auth/session?at="+strconv.FormatInt(time.Now().Unix(), 10),
		url.Values{"code": {code}, "state": {state}, "browser": {testBid}}.Encode(), "Sec-Fetch-Site", "cross-site", "Origin", "null")
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	return e.ask(t, r)
}

// notIn fails when the answer carries any of the strings.
func notIn(t *testing.T, name string, w *httptest.ResponseRecorder, secrets ...string) {
	t.Helper()
	all := w.Body.String() + fmt.Sprint(w.Header())
	for _, s := range secrets {
		if s != "" && strings.Contains(all, s) {
			t.Errorf("%s: the answer carries %q", name, s)
		}
	}
}

func s256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// The login of a code-flow issuer asks for a code by query with a PKCE
// challenge; the state is the code flow's; the nonce is the code flow's, not
// the implicit one of the same secret; and the verifier — which the gateway
// alone can compute — is in no header and no body of the answer.
func TestCode_Login_AsksForACodeWithAChallenge(t *testing.T) {
	e := newCodeEnv(t)
	at := e.login(t, dhostA, "?return=%2Fp")
	q := at.loc.Query()
	verifier := e.d.verifier(at.a, at.r)
	if len(verifier) != 43 || q.Get("code_challenge") != s256(verifier) || q.Get("code_challenge_method") != "S256" ||
		q.Get("response_type") != "code" || q.Get("response_mode") != "query" {
		t.Errorf("authorization request %v", q)
	}
	if !strings.HasPrefix(at.state, "c1."+refA+"."+at.a+".0.") || statePath(t, at.state[1:]) != "/p" {
		t.Errorf("state %q", at.state)
	}
	if at.nonce != nonceOf("c1."+at.r) || at.nonce == nonceOf(at.r) {
		t.Errorf("nonce %q is not the code flow's", at.nonce)
	}
	if strings.Contains(at.loc.String(), verifier) || strings.Contains(at.cookie, verifier) || q.Has("code_verifier") {
		t.Error("the verifier left the gateway")
	}
	e.iss.authorize(at.loc, subOwnerA) // the issuer's own reading of the request
	// Two attempts never share a verifier, nor two gateways one attempt's.
	other := e.login(t, dhostA, "")
	if e.d.verifier(other.a, other.r) == verifier {
		t.Error("two attempts, one verifier")
	}
	e2 := newCodeEnv(t)
	if e2.d.verifier(at.a, at.r) == verifier {
		t.Error("another gateway's key gives the same verifier")
	}
	// Control: the implicit issuer's login is what it was.
	e.setTable(t, nil)
	im := e.login(t, dhostA, "")
	if q := im.loc.Query(); q.Get("response_type") != "id_token" || q.Get("response_mode") != "form_post" || q.Has("code_challenge") ||
		!strings.HasPrefix(im.state, "v1.") || im.nonce != nonceOf(im.r) {
		t.Errorf("implicit login changed: %v", q)
	}
}

// A whole sign-in: the issuer's redirect is relayed once, unredeemed, to the
// host that began the attempt; that host's cookie binds it; the code is
// redeemed once with the attempt's verifier; the token signs the member in.
func TestCode_SignIn(t *testing.T) {
	e := newCodeEnv(t)
	at := e.login(t, dhostA, "?return=%2Fp%3Fq%3D1")
	code := e.iss.authorize(at.loc, subOwnerA)
	w := e.callback(t, url.Values{"code": {code}, "state": {at.state}, "session_state": {"ignored"}}.Encode())
	action, fields := relayOf(t, w)
	if !strings.HasPrefix(action, "https://"+dhostA+"/-/auth/session?at=") || len(fields) != 3 || fields.Get("code") != code || fields.Get("state") != at.state || fields.Get("browser") != browserOf(t, w) {
		t.Fatalf("relay to %q with %v", action, fields)
	}
	if len(w.Header().Values("Set-Cookie")) != 1 || e.iss.calls() != 0 {
		t.Fatalf("the callback set a cookie but the browser id's or redeemed the code (%d calls)", e.iss.calls())
	}
	w = e.codePost(t, dhostA, code, at.state, at.cookie)
	_, next := e.signedIn(t, "code flow", w, at, refA, subOwnerA)
	if next != "/p?q=1" {
		t.Errorf("next %q", next)
	}
	if e.iss.calls() != 1 || e.iss.asked[0] != code || e.iss.sent[0] != e.d.verifier(at.a, at.r) {
		t.Errorf("token endpoint asked %v with %v", e.iss.asked, e.iss.sent)
	}
	notIn(t, "session answer", w, code, e.iss.sent[0])
	if l := e.signInLines(t); l[refA] != countsOf(map[string]int{"ok": 1}) {
		t.Errorf("counts %v", l)
	}
}

// The callback of a code-flow issuer takes the issuer's redirect and nothing
// else, redeems nothing and reads no cookie; each refusal is a 400 page
// without a redirect.
func TestCode_Callback_Refusals(t *testing.T) {
	e := newCodeEnv(t)
	at := e.login(t, dhostA, "")
	code := e.iss.authorize(at.loc, subOwnerA)
	implicit := "v1" + at.state[2:]
	for name, c := range map[string]struct{ query, cause string }{
		"the issuer's error":          {"error=access_denied&state=" + at.state, "issuer_error"},
		"an error beside a code":      {"error=x&code=" + code + "&state=" + at.state, "issuer_error"},
		"no code":                     {"state=" + at.state, "token_form"},
		"two codes":                   {"code=" + code + "&code=" + code + "&state=" + at.state, "token_form"},
		"no state":                    {"code=" + code, "token_form"},
		"two states":                  {"code=" + code + "&state=" + at.state + "&state=" + at.state, "token_form"},
		"a code with a space":         {"code=a%20b&state=" + at.state, "token_form"},
		"a code with a line break":    {"code=a%0Ab&state=" + at.state, "token_form"},
		"a code too long":             {"code=" + strings.Repeat("a", wakesock.MaxCode+1) + "&state=" + at.state, "token_form"},
		"a query that does not parse": {"code=%zz&state=" + at.state, "token_form"},
		"an ID token, no code":        {"id_token=a.b.c&state=" + at.state, "token_form"},
		"the implicit flow's state":   {"code=" + code + "&state=" + implicit, "state"},
		"a state of no host":          {"code=" + code + "&state=c1." + refD + "." + at.a + ".0.Lw", "state"},
		"a state that is none":        {"code=" + code + "&state=c1.x", "state"},
	} {
		w := e.ask(t, get(signInH, "/-/auth/callback?"+c.query, navTo("cross-site")...))
		if w.Code != 400 || !isPage(w) || w.Header().Get("Location") != "" || len(w.Header().Values("Set-Cookie")) != 0 ||
			!strings.Contains(w.Body.String(), textDidNotComplete) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		if l := e.signInLines(t); l["_"] != countsOf(map[string]int{c.cause: 1}) {
			t.Errorf("%s: counted %v, want %s", name, l, c.cause)
		}
		notIn(t, name, w, code)
	}
	// It takes no post, and a dashboard host has no callback.
	if w := e.do(post(signInH, "/-/auth/callback", url.Values{"code": {code}, "state": {at.state}}.Encode())); w.Code == 200 {
		t.Errorf("a post to the code flow's callback: %d %s", w.Code, w.Body)
	}
	if w := e.do(get(dhostA, "/-/auth/callback?code="+code+"&state="+at.state, navTo("cross-site")...)); w.Code != 404 {
		t.Errorf("a callback on a dashboard host: %d", w.Code)
	}
	// Not as a subresource of another site: only a navigation is the issuer's redirect.
	if w := e.do(get(signInH, "/-/auth/callback?code="+code+"&state="+at.state, "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors")); w.Code != 403 {
		t.Errorf("a cross-site subresource request: %d", w.Code)
	}
	if e.iss.calls() != 0 {
		t.Errorf("a callback redeemed a code: %d calls", e.iss.calls())
	}
}

// A code is sent to the token endpoint once. The same post again — the same
// browser, its cookie put back — is refused before anything leaves the
// gateway, and so is the code under any other attempt.
func TestCode_ReplayedCode_NotSentAgain(t *testing.T) {
	e := newCodeEnv(t)
	at := e.login(t, dhostA, "")
	code := e.iss.authorize(at.loc, subOwnerA)
	e.signedIn(t, "first", e.codePost(t, dhostA, code, at.state, at.cookie), at, refA, subOwnerA)
	e.signInLines(t)
	w := e.codePost(t, dhostA, code, at.state, at.cookie)
	if w.Code != 401 || sessionSet(w) || !strings.Contains(w.Body.String(), textFailed) {
		t.Errorf("the replay: %d, session %v, %s", w.Code, sessionSet(w), w.Body)
	}
	other := e.login(t, dhostA, "")
	if w := e.codePost(t, dhostA, code, other.state, other.cookie); w.Code != 401 || sessionSet(w) {
		t.Errorf("the code under another attempt: %d, session %v", w.Code, sessionSet(w))
	}
	if e.iss.calls() != 1 {
		t.Errorf("the token endpoint was asked %d times, want once", e.iss.calls())
	}
	if l := e.signInLines(t); l[refA] != countsOf(map[string]int{"code_replayed": 2}) {
		t.Errorf("counts %v", l)
	}
	// Control: the same browser's next attempt, with its own code, signs in.
	at2 := e.login(t, dhostA, "")
	e.signedIn(t, "a new attempt", e.codePost(t, dhostA, e.iss.authorize(at2.loc, subOwnerA), at2.state, at2.cookie), at2, refA, subOwnerA)
}

// The gateway's memory of the codes it sent is bounded in size and in time:
// past either bound the oldest is forgotten, and nothing else is.
func TestCode_UsedCodes_Bounded(t *testing.T) {
	e := newCodeEnv(t)
	now := time.Now()
	if !e.d.firstUse("first", now) || e.d.firstUse("first", now) {
		t.Fatal("first use, then a second")
	}
	for i := 0; i < maxUsedCodes-1; i++ {
		e.d.firstUse("c"+strconv.Itoa(i), now)
	}
	if e.d.firstUse("first", now) || len(e.d.usedCodes) != maxUsedCodes || len(e.d.usedOrder) != maxUsedCodes {
		t.Fatalf("at the bound: %d kept", len(e.d.usedCodes))
	}
	e.d.firstUse("one more", now)
	if len(e.d.usedCodes) != maxUsedCodes || !e.d.firstUse("first", now) {
		t.Errorf("past the bound the oldest is not forgotten: %d kept", len(e.d.usedCodes))
	}
	if e.d.firstUse("c5", now.Add(usedCodeSecs*time.Second)) || !e.d.firstUse("c5", now.Add((usedCodeSecs+1)*time.Second)) {
		t.Error("a code is remembered for usedCodeSecs and no longer")
	}
	if len(e.d.usedCodes) > 2 || len(e.d.usedCodes) != len(e.d.usedOrder) {
		t.Errorf("expired codes kept: %d and %d", len(e.d.usedCodes), len(e.d.usedOrder))
	}
}

// A code obtained for one browser's attempt is of no use under another's
// state and cookie. With an issuer that checks the PKCE verifier the token
// endpoint refuses it; with one that does not, the token it gives carries
// the first attempt's nonce, and the gateway refuses that.
func TestCode_AnotherBrowsersCode(t *testing.T) {
	for _, noPKCE := range []bool{false, true} {
		e := newCodeEnv(t)
		e.iss.noPKCE = noPKCE
		victim := e.login(t, dhostA, "")
		stolen := e.iss.authorize(victim.loc, subOwnerA)
		attacker := e.login(t, dhostA, "") // the attacker's own attempt, in the attacker's browser
		w := e.codePost(t, dhostA, stolen, attacker.state, attacker.cookie)
		if sessionSet(w) || w.Code == 200 && !noPKCE {
			t.Errorf("PKCE ignored %v: %d, session %v", noPKCE, w.Code, sessionSet(w))
		}
		want := "exchange_refused"
		if noPKCE {
			want = "binding" // the nonce: the one retry page, never a session
		}
		if l := e.signInLines(t); l[refA] != countsOf(map[string]int{want: 1}) {
			t.Errorf("PKCE ignored %v: counted %v, want %s", noPKCE, l, want)
		}
		// The victim's state with the attacker's cookie, and the reverse: the
		// state names its own cookie, which the other browser does not hold.
		code2 := e.iss.authorize(victim.loc, subOwnerA)
		if w := e.codePost(t, dhostA, code2, victim.state, attacker.cookie); sessionSet(w) {
			t.Error("the victim's state with the attacker's cookie signed in")
		}
		if e.iss.calls() != 1 {
			t.Errorf("PKCE ignored %v: a code was sent without its attempt's cookie (%d calls)", noPKCE, e.iss.calls())
		}
	}
}

// The verifier is the attempt's: a cookie of the attempt's name with another
// secret, or the attempt's secret under another attempt's name, gives another
// verifier, which the token endpoint refuses. Nothing signs in.
func TestCode_MismatchedPKCE(t *testing.T) {
	e := newCodeEnv(t)
	at := e.login(t, dhostA, "")
	other := e.login(t, dhostA, "")
	for name, c := range map[string]struct{ state, cookie string }{
		"another secret under the attempt's name": {at.state, at.name + "=" + other.r},
		"the attempt's secret under another name": {other.state, other.name + "=" + at.r},
	} {
		code := e.iss.authorize(at.loc, subOwnerA)
		before := e.iss.calls()
		w := e.codePost(t, dhostA, code, c.state, c.cookie)
		if w.Code != 401 || sessionSet(w) || e.iss.calls() != before+1 || e.iss.sent[before] == e.d.verifier(at.a, at.r) {
			t.Errorf("%s: %d, session %v", name, w.Code, sessionSet(w))
		}
		if l := e.signInLines(t); l[refA] != countsOf(map[string]int{"exchange_refused": 1}) {
			t.Errorf("%s: counted %v", name, l)
		}
	}
	// Without the attempt's cookie at all the code is never sent: the binding
	// fails first, as it does for a posted token.
	code := e.iss.authorize(at.loc, subOwnerA)
	before := e.iss.calls()
	for _, cookie := range []string{"", at.name + "=short", at.cookie + "; " + at.cookie} {
		if w := e.codePost(t, dhostA, code, at.state, cookie); sessionSet(w) || e.iss.calls() != before {
			t.Errorf("cookie %q: session %v, %d calls", cookie, sessionSet(w), e.iss.calls()-before)
		}
	}
}

// The two flows do not mix. Under a code-flow issuer an ID token posted to
// the session endpoint is not read, whatever state comes with it — also a
// token that is good in every claim for this very attempt; under an
// implicit issuer a code is not read and nothing is redeemed. A state of one
// flow is no state of the other, also after the registration changed between
// an attempt's two ends.
func TestCode_FlowsDoNotMix(t *testing.T) {
	e := newCodeEnv(t)
	at := e.login(t, dhostA, "")
	code := e.iss.authorize(at.loc, subOwnerA)
	implicitState := "v1" + at.state[2:]
	for name, tok := range map[string]string{
		"a token for the code flow's nonce":     idToken(t, issuerSigner, idClaims(subOwnerA, at.nonce)),
		"a token for the implicit flow's nonce": idToken(t, issuerSigner, idClaims(subOwnerA, nonceOf(at.r))),
	} {
		for _, state := range []string{at.state, implicitState} {
			if w := e.sessionPost(t, dhostA, tok, state, at.cookie); w.Code != 400 || sessionSet(w) {
				t.Errorf("code-flow issuer, %s, state %.2s: %d, session %v", name, state, w.Code, sessionSet(w))
			}
			// Both fields at once: the code is read, the token is not, and the
			// implicit state is still no state here.
			body := url.Values{"id_token": {tok}, "code": {"not-" + code}, "state": {state}, "browser": {testBid}}.Encode()
			r := post(dhostA, "/-/auth/session?at=1", body, "Sec-Fetch-Site", "cross-site", "Origin", "null", "Cookie", at.cookie)
			if w := e.ask(t, r); sessionSet(w) {
				t.Errorf("code-flow issuer, %s beside a bad code: signed in", name)
			}
		}
	}
	if w := e.codePost(t, dhostA, code, implicitState, at.cookie); w.Code != 400 || sessionSet(w) {
		t.Errorf("a code under the implicit state: %d", w.Code)
	}
	// Of all these posts one reached the token endpoint: the first that carried
	// a code under the code flow's state. Its repeat is a replay; no token did.
	if n := e.iss.calls(); n != 1 || e.iss.asked[0] != "not-"+code {
		t.Errorf("token endpoint asked for %v, want the one bad code once", e.iss.asked)
	}

	// The registration becomes implicit while an attempt is under way: its
	// state is none any more, at the callback and at the session endpoint,
	// and its code is not sent.
	at = e.login(t, dhostA, "")
	code = e.iss.authorize(at.loc, subOwnerA)
	before := e.iss.calls()
	e.setTable(t, nil)
	if w := e.do(get(signInH, "/-/auth/callback?code="+code+"&state="+at.state, navTo("cross-site")...)); w.Code == 200 {
		t.Errorf("implicit issuer: the code callback answered %d", w.Code)
	}
	if w := e.codePost(t, dhostA, code, at.state, at.cookie); w.Code != 400 || sessionSet(w) {
		t.Errorf("implicit issuer, a code: %d", w.Code)
	}
	for _, tok := range []string{idToken(t, issuerSigner, idClaims(subOwnerA, at.nonce)), idToken(t, issuerSigner, idClaims(subOwnerA, nonceOf(at.r)))} {
		if w := e.sessionPost(t, dhostA, tok, at.state, at.cookie); w.Code != 400 || sessionSet(w) {
			t.Errorf("implicit issuer, the code flow's state: %d", w.Code)
		}
		if w := e.ask(t, post(signInH, "/-/auth/callback", form(tok, at.state), "Sec-Fetch-Site", "cross-site", "Origin", "null")); w.Code != 400 {
			t.Errorf("implicit issuer, the code flow's state at the callback: %d", w.Code)
		}
	}
	if e.iss.calls() != before {
		t.Errorf("an implicit issuer's gateway redeemed a code")
	}
	// Control: the implicit flow itself still signs in, and the other way
	// round its attempt is nothing once the issuer is the code flow's.
	im := e.login(t, dhostA, "")
	e.signedIn(t, "implicit", e.sessionPost(t, dhostA, goodToken(t, im), im.state, im.cookie), im, refA, subOwnerA)
	im = e.login(t, dhostA, "")
	e.setTable(t, func(f *dashfile.File) { f.Issuer.Flow = dashfile.FlowCode })
	if w := e.sessionPost(t, dhostA, goodToken(t, im), im.state, im.cookie); w.Code != 400 || sessionSet(w) {
		t.Errorf("code-flow issuer, an implicit attempt: %d", w.Code)
	}
}

// The token that comes back from the token endpoint is checked exactly as a
// posted one: a token for another client, another nonce, another issuer,
// another key, out of its time or without a subject signs nobody in.
func TestCode_TokenFromTheTokenEndpoint_SameChecks(t *testing.T) {
	now := time.Now().Unix()
	stranger := newSigner()
	for _, c := range []struct {
		name   string
		claims func(map[string]any)
		signer *signer
		cause  string // "": signs in
	}{
		{"the control", nil, nil, ""},
		{"an audience list holding the client, azp the client", func(c map[string]any) { c["aud"] = []string{clientID, "other"}; c["azp"] = clientID }, nil, ""},
		{"another client", func(c map[string]any) { c["aud"] = "another-client" }, nil, "token_claim"},
		{"an audience list, azp another client", func(c map[string]any) { c["aud"] = []string{clientID, "other"}; c["azp"] = "other" }, nil, "token_claim"},
		{"another issuer", func(c map[string]any) { c["iss"] = "https://another.example.test" }, nil, "token_claim"},
		{"another nonce", func(c map[string]any) { c["nonce"] = nonceOf("another") }, nil, "binding"},
		{"no nonce", func(c map[string]any) { delete(c, "nonce") }, nil, "binding"},
		{"the implicit flow's nonce", nil, nil, "binding"}, // filled in below
		{"expired", func(c map[string]any) { c["exp"] = now - 120 }, nil, "token_time"},
		{"issued long ago", func(c map[string]any) { c["iat"] = now - 3600 }, nil, "token_time"},
		{"not yet valid", func(c map[string]any) { c["nbf"] = now + 600 }, nil, "token_time"},
		{"no subject", func(c map[string]any) { delete(c, "sub") }, nil, "token_claim"},
		{"a key that is not the issuer's", nil, &stranger, "token_key"},
	} {
		e := newCodeEnv(t)
		at := e.login(t, dhostA, "")
		e.iss.claims = c.claims
		if c.name == "the implicit flow's nonce" {
			e.iss.claims = func(m map[string]any) { m["nonce"] = nonceOf(at.r) }
		}
		if c.signer != nil {
			e.iss.signer = *c.signer
		}
		w := e.codePost(t, dhostA, e.iss.authorize(at.loc, subOwnerA), at.state, at.cookie)
		if c.cause == "" {
			e.signedIn(t, c.name, w, at, refA, subOwnerA)
			continue
		}
		if sessionSet(w) || e.iss.calls() != 1 {
			t.Errorf("%s: session %v after %d calls", c.name, sessionSet(w), e.iss.calls())
		}
		if l := e.signInLines(t); l[refA] != countsOf(map[string]int{c.cause: 1}) {
			t.Errorf("%s: counted %v, want %s", c.name, l, c.cause)
		}
	}
}

// After a log-out the login asks for a new authentication (max_age) and the
// token redeemed must say when it was made: one of the issuer's older
// session, or without auth_time, is refused and the marker kept.
func TestCode_AuthTimeAfterALogOut(t *testing.T) {
	now := time.Now().Unix()
	mark := reauthCookie + "=" + strconv.FormatInt(now-10, 10)
	for name, c := range map[string]struct {
		authTime int64
		ok       bool
	}{
		"the issuer's older session": {now - 3600, false},
		"no auth_time":               {0, false},
		"a new authentication":       {now, true},
	} {
		e := newCodeEnv(t)
		at := e.login(t, dhostA, "", "Cookie", mark)
		// Ten seconds since the log-out, one more, and the second the test may cross.
		if m := at.loc.Query().Get("max_age"); m != "11" && m != "12" {
			t.Fatalf("%s: max_age %q, want 11", name, m)
		}
		code := e.iss.authorize(at.loc, subOwnerA)
		e.iss.grants[code].authTime = c.authTime
		w := e.codePost(t, dhostA, code, at.state, at.cookie+"; "+mark)
		if c.ok {
			e.signedIn(t, name, w, at, refA, subOwnerA)
			if l := reauthLines(w); len(l) != 1 || l[0] != clearReauthLine {
				t.Errorf("%s: the marker is not cleared: %q", name, l)
			}
			continue
		}
		if w.Code != 401 || sessionSet(w) || len(reauthLines(w)) != 0 || !strings.Contains(w.Body.String(), "did not confirm a new authentication") {
			t.Errorf("%s: %d, session %v, marker %q", name, w.Code, sessionSet(w), reauthLines(w))
		}
		if l := e.signInLines(t); l[refA] != countsOf(map[string]int{"token_auth_time": 1}) {
			t.Errorf("%s: counted %v", name, l)
		}
	}
}

// When the code cannot be redeemed — nobody to ask, no answer, too many at
// once — the answer is one fixed page, 503; when the token endpoint refuses
// it, one fixed page, 401. Neither carries a byte of what the other side
// said, of the code or of the verifier.
func TestCode_ExchangeFailures_FixedPages(t *testing.T) {
	const marker = "ISSUER-SAID-THIS"
	for _, c := range []struct {
		name   string
		set    func(e *codeEnv)
		status int
		cause  string
	}{
		{"refused", func(e *codeEnv) { e.iss.err = fmt.Errorf("%w: %s", wakesock.ErrRefused, marker) }, 401, "exchange_refused"},
		{"no answer", func(e *codeEnv) { e.iss.err = fmt.Errorf("%w: %s", wakesock.ErrUnavailable, marker) }, 503, "exchange_unavailable"},
		{"any other error", func(e *codeEnv) { e.iss.err = errors.New(marker) }, 503, "exchange_unavailable"},
		{"nobody to ask", func(e *codeEnv) { e.d.exchange = nil }, 503, "exchange_unavailable"},
	} {
		e := newCodeEnv(t)
		c.set(e)
		at := e.login(t, dhostA, "?return=%2Fp")
		code := e.iss.authorize(at.loc, subOwnerA)
		w := e.codePost(t, dhostA, code, at.state, at.cookie)
		sc := cookies(w)
		page := w
		if c.status == 503 { // Post/Redirect/Get: the page is the redirect's
			page = e.unavailable(t, c.name, dhostA, at, w)
		} else if w.Code != c.status || !isPage(w) {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
		if sessionSet(w) || len(sc) != 1 || sc[0] != clearLoginLine(at.name) || linkOf(t, page) != "/-/auth/login?return=%2Fp" {
			t.Errorf("%s: %d, cookies %q, %s", c.name, w.Code, sc, page.Body)
		}
		notIn(t, c.name, w, marker, code, e.d.verifier(at.a, at.r))
		notIn(t, c.name+" page", page, marker, code, e.d.verifier(at.a, at.r))
		if l := e.signInLines(t); l[refA] != countsOf(map[string]int{c.cause: 1}) {
			t.Errorf("%s: counted %v", c.name, l)
		}
	}
}

// codePostFrom is codePost from the address addr.
func (e *codeEnv) codePostFrom(t *testing.T, addr, host, code, state, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	r := post(host, "/-/auth/session?at="+strconv.FormatInt(time.Now().Unix(), 10),
		url.Values{"code": {code}, "state": {state}, "browser": {testBid}}.Encode(), "Sec-Fetch-Site", "cross-site", "Origin", "null", "Cookie", cookie)
	r.RemoteAddr = addr
	return e.ask(t, r)
}

// The redemptions of the whole gateway share one bucket: past its burst the
// answer is the fixed 503 and the token endpoint is not asked, however many
// attempts — each with its own cookie, its own code and its own address —
// are made.
func TestCode_ExchangesPaced(t *testing.T) {
	e := newCodeEnv(t)
	e.iss.err = wakesock.ErrRefused
	served := 0
	for i := 0; i < exchangeRate.Burst+10; i++ {
		at := e.login(t, dhostA, "")
		addr := fmt.Sprintf("198.51.100.%d:4321", i+1)
		switch w := e.codePostFrom(t, addr, dhostA, e.iss.authorize(at.loc, subOwnerA), at.state, at.cookie); w.Code {
		case 401:
			served++
		case 303: // the unavailable page
		default:
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	// The burst, and what a second or two of the test refilled.
	if served < exchangeRate.Burst || served > exchangeRate.Burst+9 || e.iss.calls() != served {
		t.Errorf("%d redemptions reached the token endpoint (%d calls), want the burst of %d", served, e.iss.calls(), exchangeRate.Burst)
	}
	// A code refused for the pace was never sent, so it is not remembered:
	// presented again once the pace allows, it is sent, not called a replay.
	if kept := len(e.d.usedCodes); kept != served {
		t.Errorf("%d codes remembered for %d sent", kept, served)
	}
}

// One address cannot spend the shared bucket. Nothing of a real attempt is
// needed to reach the token endpoint — a made-up cookie and a state that
// names it, on the sign-in host itself, with any code — so a flood of those
// from one address is held to that address's own bucket: past its burst it is
// answered the 503 and the token endpoint is not asked, the codes it sent
// are not even remembered, and a member who signs in from another address
// during the flood is served.
func TestCode_ExchangesPaced_OneSourceLeavesTheOthersTheirs(t *testing.T) {
	e := newCodeEnv(t)
	const a = "AAAAAAAAAAA"
	forged, state := loginPrefix+a+"="+strings.Repeat("B", 43), "c1._."+a+".0.Lw"
	flood := 3 * exchangeRate.Burst
	for i := 0; i < flood; i++ {
		if w := e.codePostFrom(t, "203.0.113.9:1000", signInH, "made-up-"+strconv.Itoa(i), state, forged); w.Code != 401 && w.Code != 303 {
			t.Fatalf("forged attempt %d: %d", i, w.Code)
		}
	}
	// Its burst, and what the seconds of the test refilled.
	if n := e.iss.calls(); n < exchangeSourceRate.Burst || n > exchangeSourceRate.Burst+5 || n >= exchangeRate.Burst {
		t.Fatalf("%d of one address's %d forged attempts reached the token endpoint, want its burst of %d", n, flood, exchangeSourceRate.Burst)
	}
	if kept := len(e.d.usedCodes); kept != e.iss.calls() {
		t.Errorf("%d codes remembered for %d sent: a refused flood fills the memory", kept, e.iss.calls())
	}
	at := e.login(t, dhostA, "")
	w := e.codePostFrom(t, "198.51.100.7:4321", dhostA, e.iss.authorize(at.loc, subOwnerA), at.state, at.cookie)
	e.signedIn(t, "a member from another address, during the flood", w, at, refA, subOwnerA)
	// Control: the flooding address itself is still told to try again.
	at = e.login(t, dhostA, "")
	before := e.iss.calls()
	for i := 0; i < 3; i++ { // more than a second of the test could have refilled
		w = e.codePostFrom(t, "203.0.113.9:1000", dhostA, e.iss.authorize(at.loc, subOwnerA), at.state, at.cookie)
	}
	if w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), "/-/auth/unavailable?") || e.iss.calls() > before+2 {
		t.Errorf("the flooding address: %d after %d more calls", w.Code, e.iss.calls()-before)
	}
	// An IPv6 source is its /64: every host of one network shares one bucket.
	// On a gateway of its own, whose shared bucket is full: counted a host,
	// these twenty would all be sent.
	e6 := newCodeEnv(t)
	for i := 0; i < exchangeRate.Burst; i++ {
		e6.codePostFrom(t, fmt.Sprintf("[2001:db8:1:2::%x]:1000", i+1), signInH, "v6-"+strconv.Itoa(i), state, forged)
	}
	if n := e6.iss.calls(); n < exchangeSourceRate.Burst || n > exchangeSourceRate.Burst+5 {
		t.Errorf("%d redemptions for %d hosts of one IPv6 /64, want its burst of %d", n, exchangeRate.Burst, exchangeSourceRate.Burst)
	}
	// Control: another /64 has its own.
	at = e6.login(t, dhostA, "")
	w = e6.codePostFrom(t, "[2001:db8:1:3::1]:1000", dhostA, e6.iss.authorize(at.loc, subOwnerA), at.state, at.cookie)
	e6.signedIn(t, "a member from another IPv6 network", w, at, refA, subOwnerA)
}

// At most maxExchanges redemptions are in flight: one more waits for its turn
// and takes it when one ends in time; when none does it is answered 503
// without the token endpoint being asked. A request that ends is a
// redemption, or a wait, that ends.
func TestCode_ExchangesBounded(t *testing.T) {
	old := exchangeWait
	exchangeWait = 300 * time.Millisecond
	defer func() { exchangeWait = old }()
	e := newCodeEnv(t)
	e.iss.hold = make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < maxExchanges; i++ {
		at := e.login(t, dhostA, "")
		code := e.iss.authorize(at.loc, subOwnerA)
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := post(dhostA, "/-/auth/session?at=1", url.Values{"code": {code}, "state": {at.state}, "browser": {testBid}}.Encode(), "Cookie", at.cookie)
			if w := e.do(r); !sessionSet(w) {
				t.Errorf("a held redemption: %d", w.Code)
			}
		}()
	}
	for deadline := time.Now().Add(5 * time.Second); e.iss.calls() < maxExchanges; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d redemptions in flight, want %d", e.iss.calls(), maxExchanges)
		}
	}
	at := e.login(t, dhostA, "")
	start := time.Now()
	if w := e.codePost(t, dhostA, e.iss.authorize(at.loc, subOwnerA), at.state, at.cookie); w.Code != 303 || e.iss.calls() != maxExchanges ||
		time.Since(start) < exchangeWait {
		t.Errorf("one more than the bound: %d after %d calls and %v", w.Code, e.iss.calls(), time.Since(start))
	}
	// One that waits takes the place of one that ends within its wait.
	exchangeWait = 10 * time.Second
	at = e.login(t, dhostA, "")
	code := e.iss.authorize(at.loc, subOwnerA)
	waited := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		waited <- e.do(post(dhostA, "/-/auth/session?at=1", url.Values{"code": {code}, "state": {at.state}, "browser": {testBid}}.Encode(), "Cookie", at.cookie))
	}()
	time.Sleep(100 * time.Millisecond)
	if n := e.iss.calls(); n != maxExchanges {
		t.Errorf("a waiting redemption reached the token endpoint: %d calls", n)
	}
	close(e.iss.hold)
	wg.Wait()
	if w := <-waited; !sessionSet(w) {
		t.Errorf("the redemption that waited: %d", w.Code)
	}
	exchangeWait = 300 * time.Millisecond
	// A request that ends is a redemption that ends.
	e.iss.hold = make(chan struct{})
	defer close(e.iss.hold)
	at = e.login(t, dhostA, "")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	r := post(dhostA, "/-/auth/session?at=1", url.Values{"code": {e.iss.authorize(at.loc, subOwnerA)}, "state": {at.state}, "browser": {testBid}}.Encode(), "Cookie", at.cookie)
	if w := e.do(r.WithContext(ctx)); w.Code != 303 || len(e.d.exchanges) != 0 {
		t.Errorf("a cancelled request: %d, %d still in flight", w.Code, len(e.d.exchanges))
	}
}

// A sign-in begun while the token endpoint cannot be reached, whose answer
// page is then reloaded — once while it still cannot, once after it can
// again — is a re-sent relay post: its login cookie was cleared by the first
// answer and its code was already taken. That is not a browser that refuses
// cookies: the page says the step was used and its link begins a clean
// attempt, which signs in. Nothing is redeemed twice.
func TestCode_ReloadedAfterAnOutage_StartsAgain(t *testing.T) {
	e := newCodeEnv(t)
	e.iss.err = wakesock.ErrUnavailable // the daemon is down
	at := e.login(t, dhostA, "?return=%2Fp")
	code := e.iss.authorize(at.loc, subOwnerA)
	e.unavailable(t, "while down", dhostA, at, e.codePost(t, dhostA, code, at.state, at.cookie))
	// reload: the browser follows what it is answered, as a browser does.
	state := at.state
	reload := func() *httptest.ResponseRecorder {
		w := e.codePost(t, dhostA, code, state, "") // its cookie was cleared by the answer reloaded
		if w.Code == 200 && !sessionSet(w) {        // the retry page: a new attempt, its own cookie
			next := e.login(t, dhostA, strings.TrimPrefix(nextOf(t, w), "/-/auth/login"))
			c := e.iss.authorize(next.loc, subOwnerA)
			w = e.codePost(t, dhostA, c, next.state, next.cookie)
			code, state = c, next.state
		}
		return w
	}
	w := reload() // still down
	if strings.Contains(w.Body.String(), html.EscapeString(textNoCookie)) {
		t.Fatalf("reloaded while down: %s", w.Body)
	}
	e.iss.err = nil // the daemon is back
	calls := e.iss.calls()
	w = reload()
	if strings.Contains(w.Body.String(), html.EscapeString(textNoCookie)) || sessionSet(w) || e.iss.calls() != calls {
		t.Fatalf("reloaded after the outage: %d, session %v, %d calls: %s", w.Code, sessionSet(w), e.iss.calls(), w.Body)
	}
	link := refusal(t, "reloaded", w, 400, textUsedStep)
	if link != "/-/auth/login?return=%2Fp" {
		t.Fatalf("link %q", link)
	}
	again := e.login(t, dhostA, strings.TrimPrefix(link, "/-/auth/login"))
	if !strings.Contains(again.state, ".0.") {
		t.Errorf("start again is a retry: %q", again.state)
	}
	w = e.codePost(t, dhostA, e.iss.authorize(again.loc, subOwnerA), again.state, again.cookie)
	if _, next := e.signedIn(t, "start again", w, again, refA, subOwnerA); next != "/p" {
		t.Errorf("next %q", next)
	}
}

// The check stays: a browser that keeps no login cookie, its code never
// taken, gets the one retry and then the page that names the cookie.
func TestCode_NoCookieKept_StillNamed(t *testing.T) {
	e := newCodeEnv(t)
	at := e.login(t, dhostA, "?return=%2Fp")
	w := e.codePost(t, dhostA, e.iss.authorize(at.loc, subOwnerA), at.state, "")
	retry := e.login(t, dhostA, strings.TrimPrefix(retried(t, "first", w), "/-/auth/login"))
	w = e.codePost(t, dhostA, e.iss.authorize(retry.loc, subOwnerA), retry.state, "")
	refusal(t, "no cookie", w, 401, textNoCookie)
	if e.iss.calls() != 0 {
		t.Errorf("a code was redeemed without its cookie: %d", e.iss.calls())
	}
}

// unavailable checks a session post's answer when its code could not be
// redeemed — a 303 to the unavailable page of the same host, the login
// cookie cleared, no session — and returns that page as its GET answers it.
func (e *codeEnv) unavailable(t *testing.T, name, host string, at attemptT, w *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	loc := w.Header().Get("Location")
	if w.Code != 303 || !strings.HasPrefix(loc, "/-/auth/unavailable?return=") || sessionSet(w) ||
		!slices.Contains(cookies(w), clearLoginLine(at.name)) {
		t.Fatalf("%s: %d to %q, cookies %q, %s", name, w.Code, loc, cookies(w), w.Body)
	}
	return e.unavailablePage(t, name, host, loc)
}

// unavailablePage GETs the unavailable page at target and checks it: 503,
// the fixed words and one link, no cookie set.
func (e *codeEnv) unavailablePage(t *testing.T, name, host, target string) *httptest.ResponseRecorder {
	t.Helper()
	w := e.ask(t, get(host, target, navTo("cross-site")...))
	refusal(t, name, w, 503, textExchangeUnavailable)
	if len(cookies(w)) != 0 || !strings.Contains(w.Body.String(), ">Try again<") {
		t.Errorf("%s: cookies %q, %s", name, cookies(w), w.Body)
	}
	return w
}

// A post whose code cannot be redeemed for now — paced, the daemon down, no
// exchange at all — is redirected to a GET page: reloading it twice shows it
// again and posts nothing, and its link signs in once redemption is possible.
// A paced code is still not remembered.
func TestCode_Unavailable_PostRedirectGet(t *testing.T) {
	for _, c := range []struct {
		name       string
		down, back func(e *codeEnv)
	}{
		{"paced", func(e *codeEnv) {
			for e.d.exchanged.allow("from "+source(netip.MustParseAddr(peerIP)).String(), exchangeSourceRate, time.Now()) {
			}
		}, func(*codeEnv) { time.Sleep(1100 * time.Millisecond) }},
		{"daemon down", func(e *codeEnv) { e.iss.err = wakesock.ErrUnavailable }, func(e *codeEnv) { e.iss.err = nil }},
		{"no exchange", func(e *codeEnv) { e.d.exchange = nil }, func(e *codeEnv) { e.d.SetCodeExchange(e.iss) }},
	} {
		e := newCodeEnv(t)
		c.down(e)
		at := e.login(t, dhostA, "?return=%2Fp%3Fq%3D1")
		w := e.codePost(t, dhostA, e.iss.authorize(at.loc, subOwnerA), at.state, at.cookie)
		page := e.unavailable(t, c.name, dhostA, at, w)
		calls, kept := e.iss.calls(), len(e.d.usedCodes)
		loc := w.Header().Get("Location")
		for i := range 2 {
			if r := e.unavailablePage(t, c.name+" reloaded", dhostA, loc); r.Body.String() != page.Body.String() {
				t.Errorf("%s: reload %d differs", c.name, i)
			}
		}
		if e.iss.calls() != calls || len(e.d.usedCodes) != kept {
			t.Errorf("%s: the page redeemed or recorded", c.name)
		}
		if c.name == "paced" && kept != 0 {
			t.Errorf("paced: %d codes remembered", kept)
		}
		if l := e.signInLines(t); l[refA] != countsOf(map[string]int{"exchange_unavailable": 1}) {
			t.Errorf("%s: counted %v", c.name, l)
		}
		c.back(e)
		link := linkOf(t, page)
		if link != "/-/auth/login?return=%2Fp%3Fq%3D1" {
			t.Fatalf("%s: link %q", c.name, link)
		}
		again := e.login(t, dhostA, strings.TrimPrefix(link, "/-/auth/login"))
		w = e.codePost(t, dhostA, e.iss.authorize(again.loc, subOwnerA), again.state, again.cookie)
		if _, next := e.signedIn(t, c.name+": try again", w, again, refA, subOwnerA); next != "/p?q=1" {
			t.Errorf("%s: next %q", c.name, next)
		}
	}
}

// The unavailable page takes its return path as the login does: anything
// that is not a path of this origin becomes "/".
func TestCode_UnavailablePage_HostileReturn(t *testing.T) {
	e := newCodeEnv(t)
	for _, q := range []string{"return=https%3A%2F%2Fevil.example.test%2F", "return=%2F%2Fevil.example.test", "return=%5Cevil",
		"return=%2F%5Cevil", "return=evil.example.test", "return=%2F-%2Fauth%2Flogout", "return=%2Fapi%2Fx", "return=%2Fa&return=%2Fb",
		"return=%zz", "return=%252F%252Fevil", ""} {
		if l := linkOf(t, e.unavailablePage(t, q, dhostA, "/-/auth/unavailable?"+q)); l != "/-/auth/login?return=%2F" {
			t.Errorf("%q: link %q", q, l)
		}
	}
	// Control: a path of this origin is kept, on the sign-in host too.
	if l := linkOf(t, e.unavailablePage(t, "kept", signInH, "/-/auth/unavailable?return=%2Fx")); l != "/-/auth/login?return=%2Fx" {
		t.Errorf("kept: %q", l)
	}
}
