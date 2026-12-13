package gateway

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
)

var reauthLineRE = regexp.MustCompile(`^__Host-sp-reauth=([0-9]+); Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=None$`)

const clearReauthLine = "__Host-sp-reauth=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=None"

// TestReauth_LogOutMarksEveryHostItEnds: a log-out that ends a session
// marks the host it starts on, every hop and the signed-out page with the
// log-out's time; a log-out that ends nothing, a refused ticket and the
// picker mark nothing (the signed-out page they lead to does).
func TestReauth_LogOutMarksEveryHostItEnds(t *testing.T) {
	e := newAuthEnv(t)
	e.setTable(t, func(f *dashfile.File) { member(f, subOwnerA, refC, refB) })
	marked := func(name string, w *httptest.ResponseRecorder) {
		t.Helper()
		l := reauthLines(w)
		if len(l) != 1 {
			t.Errorf("%s: marker lines %q", name, l)
			return
		}
		m := reauthLineRE.FindStringSubmatch(l[0])
		if n, _ := strconv.ParseInt(m[1], 10, 64); m == nil || n < time.Now().Unix()-30 || n > time.Now().Unix() {
			t.Errorf("%s: marker %q", name, l[0])
		}
	}
	for name, start := range map[string]struct{ host, cookie string }{
		"from a project": {dhostA, e.sessionOf(t, refA, subOwnerA)},
		"from sign-in":   {signInH, e.sessionOf(t, "_", subOwnerA)},
	} {
		hops, end := e.chainW(t, start.host, start.cookie)
		if len(hops) < 3 {
			t.Fatalf("%s: %d hops", name, len(hops))
		}
		for i, w := range hops {
			marked(name+" hop "+strconv.Itoa(i), w)
		}
		marked(name+" signed-out page", end)
	}
	hops, end := e.chainW(t, dhostA, "")
	if len(hops) != 1 || len(reauthLines(hops[0])) != 0 {
		t.Errorf("a log-out that ended nothing marks its host: %q", reauthLines(hops[0]))
	}
	marked("the page after a log-out that ended nothing", end)
	for name, r := range map[string]*http.Request{
		"a refused ticket": get(dhostA, "/-/auth/logout?t=x", navTo("same-origin")...),
		"the picker":       get(signInH, "/", append(navTo("same-origin"), "Cookie", e.sessionOf(t, "_", subOwnerA))...),
		"a login":          get(dhostA, "/-/auth/login", navTo("same-origin")...),
	} {
		if l := reauthLines(e.ask(t, r)); len(l) != 0 {
			t.Errorf("%s marks: %q", name, l)
		}
	}
}

// chainW is chain with every redirecting answer kept whole.
func (e *authEnv) chainW(t *testing.T, host, cookie string) (hops []*httptest.ResponseRecorder, end *httptest.ResponseRecorder) {
	t.Helper()
	u := "https://" + host + "/-/auth/logout"
	pairs := navTo("same-origin")
	if cookie != "" {
		pairs = append(pairs, "Cookie", cookie)
	}
	for range 40 {
		pu, _ := url.Parse(u)
		w := e.ask(t, get(pu.Host, pu.RequestURI(), pairs...))
		if w.Code != 302 {
			return hops, w
		}
		hops = append(hops, w)
		u = w.Header().Get("Location")
		pairs = navTo("cross-site")
	}
	t.Fatal("the chain does not end")
	return nil, nil
}

// TestReauth_TheNextSignInAuthenticatesAgain: on a marked host the login asks
// the issuer for an authentication no older than the log-out (max_age, the
// seconds since it; no prompt), and the session endpoint takes only a token
// that says it was made after the log-out — auth_time present, not before
// the log-out, not ahead of the clock; a good one signs in and clears the
// marker. One authentication after the log-out serves every marked host. Unmarked, nothing changes: no parameter,
// and a token without auth_time signs in.
func TestReauth_TheNextSignInAuthenticatesAgain(t *testing.T) {
	e := newAuthEnv(t)
	now := time.Now().Unix()
	logout := now - 120
	mark := reauthCookie + "=" + strconv.FormatInt(logout, 10)

	plain := e.login(t, dhostA, "?return=%2Fp")
	if q := plain.loc.Query(); q.Has("prompt") || q.Has("max_age") {
		t.Errorf("an unmarked login asks for re-authentication: %s", plain.loc)
	}
	w := e.sessionPost(t, dhostA, goodToken(t, plain), plain.state, plain.cookie)
	e.signedIn(t, "unmarked, no auth_time", w, plain, refA, subOwnerA)
	if l := reauthLines(w); len(l) != 0 {
		t.Errorf("an unmarked sign-in sets %q", l)
	}

	for _, host := range []string{dhostA, signInH} {
		at := e.login(t, host, "?return=%2Fp", "Cookie", mark)
		q := at.loc.Query()
		if n, err := strconv.ParseInt(q.Get("max_age"), 10, 64); err != nil || n < 121 || n > 126 || len(q["max_age"]) != 1 || q.Has("prompt") {
			t.Errorf("%s: a marked login: %s", host, at.loc)
		}
	}

	for name, c := range map[string]struct {
		authTime any // nil: absent
		ok       bool
	}{
		"no auth_time":                    {nil, false},
		"before the log-out":              {logout - 61, false},
		"ahead of the clock":              {now + 120, false},
		"a string":                        {strconv.FormatInt(now, 10), false},
		"just now":                        {now, true},
		"just after the log-out":          {logout + 1, true},
		"within the leeway of the clock":  {now + 30, true},
		"a minute before the log-out, ok": {logout - 59, true},
	} {
		at := e.login(t, dhostA, "?return=%2Fp", "Cookie", mark)
		claims := idClaims(subOwnerA, at.nonce)
		if c.authTime != nil {
			claims["auth_time"] = c.authTime
		}
		w := e.sessionPost(t, dhostA, idToken(t, issuerSigner, claims), at.state, at.cookie+"; "+mark)
		if !c.ok {
			if link := refusal(t, name, w, 401, map[bool]string{true: textFailed, false: textNotReauthenticated}[name == "a string"]); link != "/-/auth/login?return=%2Fp" {
				t.Errorf("%s: link %q", name, link)
			}
			if name != "a string" && !strings.Contains(w.Body.String(), ">Try again</a>") {
				t.Errorf("%s: no Try again: %s", name, w.Body)
			}
			if l := reauthLines(w); len(l) != 0 {
				t.Errorf("%s: a refused sign-in changes the marker: %q", name, l)
			}
			continue
		}
		e.signedIn(t, name, w, at, refA, subOwnerA)
		if l := reauthLines(w); len(l) != 1 || l[0] != clearReauthLine {
			t.Errorf("%s: the marker is not cleared: %q", name, l)
		}
	}
	// A log-out an hour ago: an authentication after it serves, however long
	// before this attempt; one before it does not.
	old := reauthCookie + "=" + strconv.FormatInt(now-3600, 10)
	for authTime, ok := range map[int64]bool{now - 3600 - 61: false, now - 1800: true} {
		at := e.login(t, dhostA, "?return=%2Fp", "Cookie", old)
		claims := idClaims(subOwnerA, at.nonce)
		claims["auth_time"] = authTime
		w := e.sessionPost(t, dhostA, idToken(t, issuerSigner, claims), at.state, at.cookie+"; "+old)
		if ok {
			e.signedIn(t, "an old log-out, an authentication since", w, at, refA, subOwnerA)
		} else {
			refusal(t, "an old log-out, a token from before it", w, 401, textNotReauthenticated)
		}
	}
	// A marker whose value is not a number counts as a log-out now.
	bad := reauthCookie + "=x"
	at := e.login(t, dhostA, "?return=%2Fp", "Cookie", bad)
	if at.loc.Query().Get("max_age") != "1" {
		t.Errorf("a marker of another value does not ask: %s", at.loc)
	}
	claims := idClaims(subOwnerA, at.nonce)
	claims["auth_time"] = now - 30
	e.signedIn(t, "a marker of another value", e.sessionPost(t, dhostA, idToken(t, issuerSigner, claims), at.state, at.cookie+"; "+bad), at, refA, subOwnerA)
}

// TestRefusalPage_NavigationsOnly: a browser's navigation refused on a
// dashboard host gets a page in plain words with the projects and Log out;
// the same request as a fetch gets the JSON body it always got, byte for
// byte; nothing of the request appears on the page.
func TestRefusalPage_NavigationsOnly(t *testing.T) {
	e := newAuthEnv(t)
	const marker = "zz<b>evil</b>zz"
	nav := append(navTo("same-origin"), "Accept", "text/html")
	fetch := []string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty", "Accept", "*/*"}
	for name, c := range map[string]struct {
		host, target, cookie string
		status               int
		code                 string
		local                bool
	}{
		"not a member":      {dhostB, "/project/x?" + marker, e.sessionOf(t, refB, subROA), 403, "not_a_member", true},
		"a foreign ref":     {dhostA, "/project/" + refB + "?" + marker, e.sessionOf(t, refA, subOwnerA), 404, "not_found", true},
		"an unknown host":   {"zzzzzzzzzzzzzzzzzzzz." + studioDom, "/" + "?" + marker, "", 404, "not_found", false},
		"rule 0":            {dhostA, "/a/../b?" + marker, "", 400, "bad_request", true},
		"the studio domain": {studioDom, "/x?" + marker, "", 404, "not_found", false},
	} {
		page := e.ask(t, get(c.host, c.target, append(nav, "Cookie", c.cookie)...))
		if page.Code != c.status {
			t.Errorf("%s: %d, want %d", name, page.Code, c.status)
			continue
		}
		refusedPage(t, name, page, c.code)
		if strings.Contains(page.Body.String(), "evil") || strings.Contains(page.Body.String(), refB) {
			t.Errorf("%s: the page shows what the request held: %s", name, page.Body)
		}
		wantOut := "https://sign-in." + studioDom + "/-/auth/logout"
		if c.local {
			wantOut = "/-/auth/logout"
		}
		if !strings.Contains(page.Body.String(), `href="`+html.EscapeString(wantOut)+`"`) {
			t.Errorf("%s: Log out is not %s", name, wantOut)
		}
		js := e.do(get(c.host, c.target, append(fetch, "Cookie", c.cookie)...))
		if js.Code != c.status || js.Body.String() != `{"code":"`+c.code+`"}` || js.Header().Get("Content-Type") != "application/json" {
			t.Errorf("%s as a fetch: %d %s %s", name, js.Code, js.Header().Get("Content-Type"), js.Body)
		}
	}
}

// TestPicker_WhoAndRoles: the picker shows the display name escaped, each
// project with its role, and for a principal of no project the sentence that
// says what to do — and Log out on every one.
func TestPicker_WhoAndRoles(t *testing.T) {
	e := newAuthEnv(t)
	e.setTable(t, func(f *dashfile.File) { member(f, subOwnerA, refB) })
	w := e.ask(t, get(signInH, "/", append(navTo("same-origin"), "Cookie", e.sessionOf(t, "_", subOwnerA))...))
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "<code>"+refA+`</code><span class="role owner">Owner</span>`) || !strings.Contains(body, `href="/-/auth/logout"`) ||
		strings.Contains(body, textNoProject) {
		t.Errorf("the picker of a member: %d %s", w.Code, body)
	}
	if !strings.Contains(body, "<code>"+refB+"</code>") {
		t.Errorf("the picker lacks B: %s", body)
	}
	w = e.ask(t, get(signInH, "/", append(navTo("same-origin"), "Cookie", e.sessionOf(t, "_", "nobody"))...))
	body = w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "<p>"+textNoProject+"</p>") || !strings.Contains(body, `href="/-/auth/logout"`) || strings.Contains(body, "<li>") {
		t.Errorf("the picker of no project: %d %s", w.Code, body)
	}
	// A role of read_only reads as words.
	e.setTable(t, nil)
	w = e.ask(t, get(signInH, "/", append(navTo("same-origin"), "Cookie", e.sessionOf(t, "_", subROA))...))
	if !strings.Contains(w.Body.String(), `<span class="role read-only">Read-only</span>`) {
		t.Errorf("the picker of a read_only member: %s", w.Body)
	}
}

// TestRefusalPages_LogOut: the pages a signed-in member can meet offer Log
// out — a log-out address no longer valid and the 405 of the two posts —
// and a sign-in failure, met before any session, does not.
func TestRefusalPages_LogOut(t *testing.T) {
	e := newAuthEnv(t)
	logOut := `<a href="/-/auth/logout">Log out</a>`
	for name, r := range map[string]*http.Request{
		"a log-out address no longer valid": get(dhostA, "/-/auth/logout?t=x", navTo("same-origin")...),
		"GET of the session endpoint":       get(dhostA, "/-/auth/session", navTo("same-origin")...),
		"GET of the callback":               get(signInH, "/-/auth/callback", navTo("same-origin")...),
	} {
		if w := e.ask(t, r); !strings.Contains(w.Body.String(), logOut) {
			t.Errorf("%s: no Log out: %d %s", name, w.Code, w.Body)
		}
	}
	at := e.login(t, dhostA, "?return=%2Fp")
	if w := e.sessionPost(t, dhostA, "x.y.z", at.state, at.cookie); w.Code != 401 || strings.Contains(w.Body.String(), logOut) {
		t.Errorf("a sign-in failure: %d %s", w.Code, w.Body)
	}
}
