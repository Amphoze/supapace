package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/dashtok"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// fakeChanger is the daemon's half of the member change: it records every
// change and answers res and err; with block set it waits on it first.
type fakeChanger struct {
	mu      sync.Mutex
	calls   []wakesock.MemberChange
	res     wakesock.MemberResult
	err     error
	block   chan struct{}
	entered chan struct{}
}

func (f *fakeChanger) ChangeMember(ctx context.Context, m wakesock.MemberChange) (wakesock.MemberResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, m)
	block, entered := f.block, f.entered
	f.mu.Unlock()
	if entered != nil {
		entered <- struct{}{}
	}
	if block != nil {
		<-block
	}
	return f.res, f.err
}

func (f *fakeChanger) n() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// adminEnv is the sign-in env with subOwnerA a dashboard admin and a daemon
// that grants.
func adminEnv(t *testing.T) (*authEnv, *fakeChanger) {
	t.Helper()
	e := newAuthEnv(t)
	e.setTable(t, func(f *dashfile.File) { f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}} })
	fc := &fakeChanger{res: wakesock.MemberResult{Result: "granted", InForce: true}}
	e.d.SetMemberChange(fc)
	return e, fc
}

// tokenOf is the form token of a session cookie line (name=value), computed
// here as the contract states it.
func tokenOf(cookie string) string {
	_, v, _ := strings.Cut(cookie, "=")
	sum := sha256.Sum256([]byte("supapace admin form\n" + v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// sameOrigin is the header pairs of the page's own form post.
func sameOrigin(cookie string) []string {
	return []string{"Origin", signInO, "Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document", "Cookie", cookie}
}

func adminForm(token string, kv ...string) string {
	v := url.Values{}
	if token != "" {
		v.Set("token", token)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Add(kv[i], kv[i+1])
	}
	return v.Encode()
}

func grantForm(token string) string {
	return adminForm(token, "ref", refB, "subject", "new-person", "role", "developer")
}

var noteRE = regexp.MustCompile(`<p class="note( bad)?" role="status">([^<]*)</p>`)

// TestAdminPage_ModuleForAdminsOnly_Policy: an admin's page carries the
// access module with its form token and form-action 'self'; any other
// viewer's page has no module, no token and form-action 'none', whatever
// the query says. The page's own style and script are admitted by hash.
func TestAdminPage_ModuleForAdminsOnly_Policy(t *testing.T) {
	e, _ := adminEnv(t)
	admin := e.sessionOf(t, "_", subOwnerA)
	w := e.askAction(t, get(signInH, "/", append(navTo("none"), "Cookie", admin)...), "'self'")
	body := w.Body.String()
	if w.Code != 200 || !isPage(w) || !strings.Contains(body, `<section id="access">`) ||
		!strings.Contains(body, `<input type="hidden" name="token" value="`+tokenOf(admin)+`">`) {
		t.Fatalf("the admin's page: %d %s", w.Code, body)
	}
	want := "default-src 'none'; script-src " + hashOf(pickerScript) + "; style-src " + hashOf(pickerStyle) +
		"; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	if got := w.Header().Get("Content-Security-Policy"); got != want {
		t.Errorf("admin policy %q\nwant %q", got, want)
	}
	if noteRE.MatchString(body) {
		t.Errorf("a notice without ?done: %s", body)
	}
	for _, c := range []struct{ sub, query string }{{subOwnerB, ""}, {subOwnerB, "?done=granted"}, {"nobody", "?done=not_admin"}, {subDevA, "?done=unavailable"}} {
		w := e.ask(t, get(signInH, "/"+c.query, append(navTo("none"), "Cookie", e.sessionOf(t, "_", c.sub))...))
		body := w.Body.String()
		if w.Code != 200 || strings.Contains(body, `id="access"`) || strings.Contains(body, `name="token"`) || noteRE.MatchString(body) ||
			strings.Contains(body, "<form") || strings.Contains(body, "Manage access") {
			t.Errorf("%s%s: the module shown to a non-admin: %d %s", c.sub, c.query, w.Code, body)
		}
		want := "default-src 'none'; script-src " + hashOf(pickerScript) + "; style-src " + hashOf(pickerStyle) +
			"; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
		if got := w.Header().Get("Content-Security-Policy"); got != want {
			t.Errorf("%s: policy %q", c.sub, got)
		}
	}
	// An admin under another issuer is no admin of this one.
	e.setTable(t, func(f *dashfile.File) { f.Admins = []dashfile.Admin{{Iss: "https://other.test", Sub: subOwnerA}} })
	if body := e.ask(t, get(signInH, "/", append(navTo("none"), "Cookie", admin)...)).Body.String(); strings.Contains(body, `id="access"`) {
		t.Errorf("an admin of another issuer sees the module: %s", body)
	}
}

// TestAdminPage_Notices: each known code shows its fixed words, a failure
// marked; an unknown, doubled or hostile code shows nothing, and nothing of
// the query is ever on the page.
func TestAdminPage_Notices(t *testing.T) {
	e, _ := adminEnv(t)
	admin := e.sessionOf(t, "_", subOwnerA)
	page := func(q string) string {
		return e.askAction(t, get(signInH, "/"+q, append(navTo("none"), "Cookie", admin)...), "'self'").Body.String()
	}
	failed := map[string]bool{"not_admin": true, "no_project": true, "not_member": true, "containment": true, "busy": true, "invalid": true, "unavailable": true}
	for _, c := range []string{"granted", "changed", "removed", "unchanged", "pending", "not_admin", "no_project", "not_member", "containment", "busy", "invalid", "unavailable"} {
		m := noteRE.FindStringSubmatch(page("?done=" + c))
		if m == nil || html.UnescapeString(m[2]) != doneText[c] || doneText[c] == "" || (m[1] != "") != failed[c] {
			t.Errorf("%s: notice %q", c, m)
		}
	}
	const hostile = `<script>alert(1)</script>"'`
	for _, q := range []string{"?done=x", "?done=GRANTED", "?done=granted&done=granted", "?done=" + url.QueryEscape(hostile), "?done", "?done=%zz", "?x=" + url.QueryEscape(hostile)} {
		body := page(q)
		if noteRE.MatchString(body) || strings.Contains(body, "alert(1)") || strings.Contains(body, "GRANTED") {
			t.Errorf("%s: %s", q, body)
		}
	}
}

// TestAdminPage_EscapesEverything: a hostile project name, display name and
// member subject are text on the page and whole values in its attributes;
// the page holds no script but its own.
func TestAdminPage_EscapesEverything(t *testing.T) {
	e, _ := adminEnv(t)
	const name = `</b><img src=x onerror=alert(1)>"'&`
	const sub = `"><script>alert(2)</script>' onclick=x`
	const display = `<i>Ada</i>" onmouseover="x`
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}}
		p := f.Projects[refB]
		p.Name = name
		p.Members = append(p.Members, dashfile.Member{Iss: issuer, Sub: sub, Role: "read_only"})
		f.Projects[refB] = p
		member(f, subOwnerA, refB)
	})
	cookie := sessionCookie + "=" + e.sessionNamed(t, subOwnerA, display)
	w := e.askAction(t, get(signInH, "/", append(navTo("none"), "Cookie", cookie)...), "'self'")
	body := w.Body.String()
	if w.Code != 200 || strings.Contains(body, "<img") || strings.Contains(body, "<i>") || strings.Contains(body, "alert(2)</script>") ||
		strings.Count(body, "<script") != 1 || strings.Contains(body, `" onclick`) || strings.Contains(body, `" onmouseover`) {
		t.Fatalf("unescaped: %s", body)
	}
	if !strings.Contains(body, html.EscapeString(name)) || !strings.Contains(body, html.EscapeString(display)) {
		t.Errorf("the name or the display name is not shown as text: %s", body)
	}
	// The member's forms carry the subject whole, as the value of a hidden
	// field.
	var subs []string
	for _, m := range hiddenRE.FindAllStringSubmatch(body, -1) {
		if m[1] == "subject" {
			subs = append(subs, html.UnescapeString(m[2]))
		}
	}
	if !slices.Contains(subs, sub) {
		t.Errorf("the subject's hidden fields %q", subs)
	}
}

// sessionNamed is a sign-in host session of sub with a display name.
func (e *authEnv) sessionNamed(t *testing.T, sub, name string) string {
	t.Helper()
	now := time.Now().Unix()
	tok, err := dashtok.SignSession(e.priv, dashtok.Session{Iss: issuer, Sub: sub, Name: name, Ref: "_", Bid: testBid, Iat: now - 10, Exp: now + 3590})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// TestAdminPage_Order: the viewer's projects and the admin's projects by
// name, then ref; members by role (owners first), then subject; a member of
// another issuer and the viewer are marked.
func TestAdminPage_Order(t *testing.T) {
	e, _ := adminEnv(t)
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}}
		f.Projects[refC] = dashfile.Project{Name: "A", Members: []dashfile.Member{
			{Iss: issuer, Sub: "zed", Role: "read_only"}, {Iss: issuer, Sub: "yan", Role: "developer"},
			{Iss: "https://earlier.test", Sub: "bob", Role: "developer"}, {Iss: issuer, Sub: "xia", Role: "owner"},
			{Iss: issuer, Sub: subOwnerA, Role: "read_only"}}}
		p := f.Projects[refB]
		p.Name = "0 first"
		f.Projects[refB] = p
	})
	data := e.pickerDataOf(t, subOwnerA)
	if data.Admin == nil {
		t.Fatal("no admin module")
	}
	var refs []string
	for _, p := range data.Admin.Projects {
		refs = append(refs, p.Ref)
	}
	if want := []string{refB, refA, refC}; !slices.Equal(refs, want) {
		t.Errorf("admin projects %q, want %q", refs, want)
	}
	var mine []string
	for _, p := range data.Projects {
		mine = append(mine, p.Ref+" "+p.Role)
	}
	if want := []string{refA + " owner", refC + " read-only"}; !slices.Equal(mine, want) {
		t.Errorf("own projects %q, want %q", mine, want)
	}
	var members []string
	for _, m := range data.Admin.Projects[2].Members {
		s := m.Role + " " + m.Sub
		if m.Other {
			s += " other"
		}
		if m.You {
			s += " you"
		}
		members = append(members, s)
	}
	if want := []string{"owner xia", "developer bob other", "developer yan", "read_only " + subOwnerA + " you", "read_only zed"}; !slices.Equal(members, want) {
		t.Errorf("members %q, want %q", members, want)
	}
	if data.Node != "local" || data.Subject != subOwnerA || data.Admin.Token == "" {
		t.Errorf("data %+v", data)
	}
}

// pickerDataOf is the page data the gateway builds for sub's session.
func (e *authEnv) pickerDataOf(t *testing.T, sub string) pickerData {
	t.Helper()
	cookie := e.sessionOf(t, "_", sub)
	r := get(signInH, "/", append(navTo("none"), "Cookie", cookie)...)
	s := &signIn{w: httptest.NewRecorder(), r: r, d: e.d, dt: e.d.table.cur.Load(), ref: "_"}
	s.is = s.dt.file.Issuer
	sess, ok := e.d.session(r, s.dt, "_", time.Now())
	if !ok {
		t.Fatal("no session")
	}
	return s.pickerData(sess, "")
}

// post of the admin form, as the page's own form sends it.
func (e *authEnv) adminPost(t *testing.T, body string, pairs ...string) *httptest.ResponseRecorder {
	t.Helper()
	return e.ask(t, post(signInH, adminMemberPath, body, pairs...))
}

// TestAdminMember_Refusals: every check of the post refuses on its own, in
// order, and none of them reaches the daemon.
func TestAdminMember_Refusals(t *testing.T) {
	e, fc := adminEnv(t)
	admin := e.sessionOf(t, "_", subOwnerA)
	other := e.sessionOf(t, "_", subOwnerA) // the same principal, another browser
	tok := tokenOf(admin)
	big := grantForm(tok) + "&pad=" + strings.Repeat("x", 4096)
	type c struct {
		name   string
		r      *http.Request
		status int
		done   string // the outcome of a 303
	}
	withCT := func(r *http.Request, ct string) *http.Request { r.Header.Set("Content-Type", ct); return r }
	noHdr := func(r *http.Request, k string) *http.Request { r.Header.Del(k); return r }
	setHdr := func(r *http.Request, k, v string) *http.Request { r.Header.Set(k, v); return r }
	p := func(body string) *http.Request { return post(signInH, adminMemberPath, body, sameOrigin(admin)...) }
	cases := []c{
		{"GET", hdr(rawReq("GET", signInH, adminMemberPath), sameOrigin(admin)...), 405, ""},
		{"GET with a query", hdr(rawReq("GET", signInH, adminMemberPath+"?"+grantForm(tok)), sameOrigin(admin)...), 405, ""},
		{"PUT", setHdr(p(grantForm(tok)), "X-Method", "PUT"), 405, ""},
		{"text/plain", withCT(p(grantForm(tok)), "text/plain"), 400, ""},
		{"multipart", withCT(p(grantForm(tok)), "multipart/form-data; boundary=x"), 400, ""},
		{"no Content-Type", noHdr(p(grantForm(tok)), "Content-Type"), 400, ""},
		{"over 4 KiB", p(big), 413, ""},
		{"a body that does not parse", p("token=" + tok + "&ref=%zz"), 400, ""},
		{"no Origin", noHdr(p(grantForm(tok)), "Origin"), 403, ""},
		{"Origin of another site", setHdr(p(grantForm(tok)), "Origin", "https://evil.test"), 403, ""},
		{"Origin of a project host", setHdr(p(grantForm(tok)), "Origin", "https://"+dhostA), 403, ""},
		{"Origin null", setHdr(p(grantForm(tok)), "Origin", "null"), 403, ""},
		{"Origin twice", hdr(p(grantForm(tok)), "Origin", signInO), 403, ""},
		{"cross-site", setHdr(p(grantForm(tok)), "Sec-Fetch-Site", "cross-site"), 403, ""},
		{"same-site", setHdr(p(grantForm(tok)), "Sec-Fetch-Site", "same-site"), 403, ""},
		{"Sec-Fetch-Site none", setHdr(p(grantForm(tok)), "Sec-Fetch-Site", "none"), 403, ""},
		{"no session", noHdr(p(grantForm(tok)), "Cookie"), 401, ""},
		{"a project host's session", setHdr(p(grantForm(tokenOf(e.sessionOf(t, refA, subOwnerA)))), "Cookie", e.sessionOf(t, refA, subOwnerA)), 401, ""},
		{"no token", p(grantForm("")), 403, ""},
		{"a wrong token", p(grantForm(tok[:len(tok)-1] + "x")), 403, ""},
		{"the token of another browser's session", p(grantForm(tokenOf(other))), 403, ""},
		{"the token twice", p(grantForm(tok) + "&token=" + tok), 403, ""},
		{"the cookie's value as the token", p(grantForm(strings.SplitN(admin, "=", 2)[1])), 403, ""},
		{"a bad ref", p(adminForm(tok, "ref", "x", "subject", "s", "role", "owner")), 303, "invalid"},
		{"no ref", p(adminForm(tok, "subject", "s", "role", "owner")), 303, "invalid"},
		{"two refs", p(adminForm(tok, "ref", refA, "ref", refB, "subject", "s", "role", "owner")), 303, "invalid"},
		{"no subject", p(adminForm(tok, "ref", refA, "role", "owner")), 303, "invalid"},
		{"an empty subject", p(adminForm(tok, "ref", refA, "subject", "", "role", "owner")), 303, "invalid"},
		{"a subject of 256 bytes", p(adminForm(tok, "ref", refA, "subject", strings.Repeat("s", 256), "role", "owner")), 303, "invalid"},
		{"a subject with a line end", p(adminForm(tok, "ref", refA, "subject", "a\nb", "role", "owner")), 303, "invalid"},
		{"a subject not ASCII", p(adminForm(tok, "ref", refA, "subject", "é", "role", "owner")), 303, "invalid"},
		{"an issuer with a tab", p(adminForm(tok, "ref", refA, "issuer", "a\tb", "subject", "s", "role", "owner")), 303, "invalid"},
		{"two issuers", p(adminForm(tok, "ref", refA, "issuer", issuer, "issuer", issuer, "subject", "s", "role", "owner")), 303, "invalid"},
		{"a bad role", p(adminForm(tok, "ref", refA, "subject", "s", "role", "admin")), 303, "invalid"},
		{"an empty role", p(adminForm(tok, "ref", refA, "subject", "s", "role", "")), 303, "invalid"},
		{"read-only spelled as shown", p(adminForm(tok, "ref", refA, "subject", "s", "role", "read-only")), 303, "invalid"},
		{"an unknown field", p(adminForm(tok, "ref", refA, "subject", "s", "role", "owner", "actor_sub", "x")), 303, "invalid"},
	}
	for _, c := range cases {
		if c.r.Header.Get("X-Method") != "" {
			c.r.Method = c.r.Header.Get("X-Method")
		}
		w := e.ask(t, c.r)
		if w.Code != c.status {
			t.Errorf("%s: %d %s, want %d", c.name, w.Code, w.Body, c.status)
			continue
		}
		loc := w.Header().Get("Location")
		switch {
		case c.done != "" && loc != "/?done="+c.done+"#access":
			t.Errorf("%s: Location %q", c.name, loc)
		case c.done == "" && loc != "":
			t.Errorf("%s: a redirect %q", c.name, loc)
		}
		if strings.Contains(w.Body.String(), "new-person") || len(cookies(w)) != 0 {
			t.Errorf("%s: the request echoed or a cookie set: %s %q", c.name, w.Body, cookies(w))
		}
	}
	if n := fc.n(); n != 0 {
		t.Errorf("the daemon was asked %d times on refusals", n)
	}
	// Controls: the same post with the page's headers and token is sent.
	if w := e.adminPost(t, grantForm(tok), sameOrigin(admin)...); w.Code != 303 || w.Header().Get("Location") != "/?done=granted#access" || fc.n() != 1 {
		t.Errorf("control: %d %q, %d calls", w.Code, w.Header().Get("Location"), fc.n())
	}
	// Without Sec-Fetch-Site (an older browser) the Origin alone does.
	if w := e.adminPost(t, grantForm(tok), "Origin", signInO, "Cookie", admin); w.Code != 303 || fc.n() != 2 {
		t.Errorf("control without Sec-Fetch-Site: %d, %d calls", w.Code, fc.n())
	}
}

// TestAdminMember_NotAdmin_RefusedAndCounted: a non-admin with the right
// token of its own session is refused 403 and counted; so is a token that
// is not the session's. Neither reaches the daemon.
func TestAdminMember_NotAdmin_RefusedAndCounted(t *testing.T) {
	e, fc := adminEnv(t)
	e.signInLines(t) // the counts so far
	dev := e.sessionOf(t, "_", subOwnerB)
	for range 2 {
		if w := e.adminPost(t, grantForm(tokenOf(dev)), sameOrigin(dev)...); w.Code != 403 || !isPage(w) || w.Header().Get("Location") != "" {
			t.Errorf("a non-admin: %d %s", w.Code, w.Body)
		}
	}
	admin := e.sessionOf(t, "_", subOwnerA)
	if w := e.adminPost(t, grantForm(tokenOf(dev)), sameOrigin(admin)...); w.Code != 403 {
		t.Errorf("another session's token: %d", w.Code)
	}
	if fc.n() != 0 {
		t.Errorf("the daemon was asked %d times", fc.n())
	}
	got := e.signInLines(t)["_"]
	if !strings.Contains(got, " admin_not_admin 2 ") || !strings.Contains(got, " admin_token 1 ") || !strings.Contains(got, " admin_change 0") {
		t.Errorf("counts %q", got)
	}
}

// TestAdminMember_Outcomes: the change sent is the form's, the actor the
// session's principal; every answer of the daemon is its code.
func TestAdminMember_Outcomes(t *testing.T) {
	e, fc := adminEnv(t)
	admin := e.sessionOf(t, "_", subOwnerA)
	tok := tokenOf(admin)
	for _, c := range []struct {
		res  wakesock.MemberResult
		err  error
		done string
	}{
		{wakesock.MemberResult{Result: "granted", InForce: true}, nil, "granted"},
		{wakesock.MemberResult{Result: "changed", InForce: true}, nil, "changed"},
		{wakesock.MemberResult{Result: "removed", InForce: true}, nil, "removed"},
		{wakesock.MemberResult{Result: "unchanged", InForce: true}, nil, "unchanged"},
		{wakesock.MemberResult{Result: "granted"}, nil, "pending"},
		{wakesock.MemberResult{Result: "removed"}, nil, "pending"},
		{wakesock.MemberResult{Result: "other", InForce: true}, nil, "unavailable"},
		{wakesock.MemberResult{}, wakesock.ErrNotAdmin, "not_admin"},
		{wakesock.MemberResult{}, wakesock.ErrNoProject, "no_project"},
		{wakesock.MemberResult{}, wakesock.ErrNotMember, "not_member"},
		{wakesock.MemberResult{}, wakesock.ErrBusy, "busy"},
		{wakesock.MemberResult{}, wakesock.ErrContainment, "containment"},
		{wakesock.MemberResult{}, wakesock.ErrUnavailable, "unavailable"},
		{wakesock.MemberResult{}, errors.New("x"), "unavailable"},
		{wakesock.MemberResult{}, context.DeadlineExceeded, "unavailable"},
	} {
		fc.res, fc.err = c.res, c.err
		w := e.adminPost(t, grantForm(tok), sameOrigin(admin)...)
		if w.Code != 303 || w.Header().Get("Location") != "/?done="+c.done+"#access" || w.Body.Len() != 0 {
			t.Errorf("%+v %v: %d %q", c.res, c.err, w.Code, w.Header().Get("Location"))
		}
	}
	fc.res, fc.err = wakesock.MemberResult{Result: "removed", InForce: true}, nil
	e.adminPost(t, adminForm(tok, "ref", refA, "issuer", "https://earlier.test", "subject", "s p", "role", "none"), sameOrigin(admin)...)
	e.adminPost(t, adminForm(tok, "ref", refA, "issuer", "", "subject", "s", "role", "read_only"), sameOrigin(admin)...)
	got := fc.calls[len(fc.calls)-3:]
	want := []wakesock.MemberChange{
		{ActorIss: issuer, ActorSub: subOwnerA, Ref: refB, Iss: "", Sub: "new-person", Role: "developer"},
		{ActorIss: issuer, ActorSub: subOwnerA, Ref: refA, Iss: "https://earlier.test", Sub: "s p", Role: ""},
		{ActorIss: issuer, ActorSub: subOwnerA, Ref: refA, Iss: "", Sub: "s", Role: "read_only"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("changes %+v\nwant %+v", got, want)
	}
	// Nobody to ask: unavailable.
	e.d.SetMemberChange(nil)
	if w := e.adminPost(t, grantForm(tok), sameOrigin(admin)...); w.Header().Get("Location") != "/?done=unavailable#access" {
		t.Errorf("no daemon: %q", w.Header().Get("Location"))
	}
}

// TestAdminMember_OneInFlight: a change while another is in flight is busy
// and not sent.
func TestAdminMember_OneInFlight(t *testing.T) {
	e, fc := adminEnv(t)
	admin := e.sessionOf(t, "_", subOwnerA)
	fc.block, fc.entered = make(chan struct{}), make(chan struct{})
	done := make(chan *httptest.ResponseRecorder)
	go func() { done <- e.do(post(signInH, adminMemberPath, grantForm(tokenOf(admin)), sameOrigin(admin)...)) }()
	<-fc.entered
	fc.mu.Lock()
	fc.entered = nil
	fc.mu.Unlock()
	if w := e.adminPost(t, grantForm(tokenOf(admin)), sameOrigin(admin)...); w.Header().Get("Location") != "/?done=busy#access" {
		t.Errorf("the second: %d %q", w.Code, w.Header().Get("Location"))
	}
	close(fc.block)
	if w := <-done; w.Header().Get("Location") != "/?done=granted#access" {
		t.Errorf("the first: %d %q", w.Code, w.Header().Get("Location"))
	}
	if fc.n() != 1 {
		t.Errorf("%d changes sent", fc.n())
	}
	if w := e.adminPost(t, grantForm(tokenOf(admin)), sameOrigin(admin)...); w.Header().Get("Location") != "/?done=granted#access" {
		t.Errorf("after: %q", w.Header().Get("Location"))
	}
}

// TestAdminMember_LogLine: one line per change, with the actor, the ref, the
// principal changed, the role and the outcome; none for a refusal.
func TestAdminMember_LogLine(t *testing.T) {
	e, fc := adminEnv(t)
	admin := e.sessionOf(t, "_", subOwnerA)
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(io.Discard)
	fc.res = wakesock.MemberResult{Result: "granted"}
	e.adminPost(t, grantForm(tokenOf(admin)), sameOrigin(admin)...)
	e.adminPost(t, grantForm(tokenOf(admin)), sameOrigin(e.sessionOf(t, "_", subOwnerB))...)
	e.adminPost(t, adminForm(tokenOf(admin), "ref", "x\ny", "subject", "s", "role", "owner"), sameOrigin(admin)...)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines %q", lines)
	}
	want := `gateway: dashboard member change by "` + issuer + `" "` + subOwnerA + `": ref ` + refB + ` issuer "" subject "new-person" role "developer": pending`
	if !strings.HasSuffix(lines[0], want) {
		t.Errorf("line %q\nwant suffix %q", lines[0], want)
	}
	if !strings.HasSuffix(lines[1], `gateway: dashboard member change by "`+issuer+`" "`+subOwnerA+`": invalid`) || strings.Contains(lines[1], "x\ny") {
		t.Errorf("invalid line %q", lines[1])
	}
}

// TestAdminMember_ProjectHost: a project host answers the path as any other
// path under /-/ it does not serve; the daemon is never asked.
func TestAdminMember_ProjectHost(t *testing.T) {
	e, fc := adminEnv(t)
	cookie := e.sessionOf(t, refA, subOwnerA)
	pairs := []string{"Origin", "https://" + dhostA, "Sec-Fetch-Site", "same-origin", "Cookie", cookie}
	w := e.do(post(dhostA, adminMemberPath, grantForm(tokenOf(cookie)), pairs...))
	e.resetSeams()
	ctl := e.do(post(dhostA, "/-/x", grantForm(tokenOf(cookie)), pairs...))
	if w.Code != ctl.Code || w.Body.String() != ctl.Body.String() || fc.n() != 0 {
		t.Errorf("the project host: %d %s, an unknown /-/ path %d %s, %d changes", w.Code, w.Body, ctl.Code, ctl.Body, fc.n())
	}
}

// TestAdminPage_GrantProjectNamedByRef: two projects of one name are two
// different choices of the grant form's project list.
func TestAdminPage_GrantProjectNamedByRef(t *testing.T) {
	e, _ := adminEnv(t)
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}}
		for _, ref := range []string{refA, refB} {
			p := f.Projects[ref]
			p.Name = "app"
			f.Projects[ref] = p
		}
	})
	body := e.askAction(t, get(signInH, "/", append(navTo("none"), "Cookie", e.sessionOf(t, "_", subOwnerA))...), "'self'").Body.String()
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`<option value="[a-z0-9]{20}">([^<]*)</option>`).FindAllStringSubmatch(body, -1) {
		if seen[m[1]] {
			t.Errorf("two projects read %q in the grant form", m[1])
		}
		seen[m[1]] = true
	}
	if len(seen) < 2 {
		t.Fatalf("project options %v: %s", seen, body)
	}
}

// A pasted subject with a space at either end is refused for a grant and a
// role change; a member so named can still be removed.
func TestMemberChange_SpaceAtAnEnd(t *testing.T) {
	form := func(sub, iss, role string) url.Values {
		return url.Values{"token": {"t"}, "ref": {"aaaaaaaaaaaaaaaaaaaa"}, "subject": {sub}, "issuer": {iss}, "role": {role}}
	}
	for _, c := range []struct {
		sub, iss, role string
		ok             bool
	}{
		{"alice", "", "developer", true},
		{"alice smith", "", "developer", true},
		{"alice ", "", "developer", false},
		{" alice", "", "owner", false},
		{"alice", "https://issuer.example.test ", "read_only", false},
		{"alice ", "", "none", true},
		{" alice", " https://issuer.example.test", "none", true},
	} {
		if _, ok := memberChange(form(c.sub, c.iss, c.role)); ok != c.ok {
			t.Errorf("subject %q issuer %q role %q: ok = %v, want %v", c.sub, c.iss, c.role, ok, c.ok)
		}
	}
}

// The sign-in host serves the page's fonts to anyone, and nothing else
// under their path; a project host serves none.
func TestFonts(t *testing.T) {
	e, _ := adminEnv(t)
	if got := slices.Sorted(maps.Keys(fonts)); !slices.Equal(got, []string{"inter.woff2", "manrope.woff2", "source-code-pro.woff2"}) {
		t.Errorf("fonts = %q", got)
	}
	for name, b := range fonts {
		if len(b) < 1000 || string(b[:4]) != "wOF2" {
			t.Errorf("%s is no font file: %d bytes", name, len(b))
		}
		w := e.do(get(signInH, fontPath+name))
		if w.Code != 200 || w.Header().Get("Content-Type") != "font/woff2" || !bytes.Equal(w.Body.Bytes(), b) ||
			w.Header().Get("Cache-Control") != "public, max-age=86400" ||
			w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
		if !strings.Contains(pickerStyle, "url("+fontPath+name+")") {
			t.Errorf("the page's style names no %s", name)
		}
		// As a browser asks for a font of the page, and as another site's page would.
		if w := e.do(get(signInH, fontPath+name, "Origin", "https://"+signInH, "Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "font")); w.Code != 200 {
			t.Errorf("%s: the page's own request: %d", name, w.Code)
		}
		if w := e.do(get(signInH, fontPath+name, "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "font")); w.Code != 403 {
			t.Errorf("%s: another site's request: %d", name, w.Code)
		}
		if w := e.do(get(dhostA, fontPath+name)); w.Code == 200 && w.Header().Get("Content-Type") == "font/woff2" {
			t.Errorf("a project host serves %s", name)
		}
		if w := e.do(post(signInH, fontPath+name, "")); w.Code == 200 {
			t.Errorf("%s: a post is answered: %d", name, w.Code)
		}
	}
	// Each family the page's text uses has its face.
	for _, f := range []string{"font-family:Inter;", "font-family:Manrope;", `font-family:"Source Code Pro";`} {
		if !strings.Contains(pickerStyle, "@font-face{"+f) {
			t.Errorf("the page's style has no face %s", f)
		}
	}
	for _, p := range []string{fontPath, fontPath + "x.woff2", fontPath + "inter.woff2/", fontPath + "../fonts/inter.woff2", "/-/font", fontPath + "OFL-inter.txt",
		fontPath + "manrope-latin-ext-wght-normal.woff2", fontPath + "Manrope.woff2", fontPath + "OFL-manrope.txt", fontPath + "OFL-source-code-pro.txt"} {
		if w := e.do(get(signInH, p)); w.Code != 404 && w.Code != 400 {
			t.Errorf("GET %s: %d", p, w.Code)
		}
	}
}

// writingChanger is a daemon that writes the dashboard file, as the daemon
// does before it answers, and then answers granted and in force.
type writingChanger struct{ write func() }

func (c writingChanger) ChangeMember(context.Context, wakesock.MemberChange) (wakesock.MemberResult, error) {
	c.write()
	return wakesock.MemberResult{Result: "granted", InForce: true}, nil
}

// The page a change redirects to shows the change: the gateway reads the
// file the daemon wrote before it answers, not at its next reload.
func TestAdminMember_ThePageThatFollowsShowsTheChange(t *testing.T) {
	e, _ := adminEnv(t)
	cookie := e.sessionOf(t, "_", subOwnerA)
	e.d.SetMemberChange(writingChanger{func() {
		f := dfile(e.gen + 1)
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}}
		member(&f, "new-person", refB)
		writeDashFile(t, e.path(), f)
	}})
	page := func() string {
		return e.askAction(t, get(signInH, "/", append(navTo("none"), "Cookie", cookie)...), "'self'").Body.String()
	}
	if strings.Contains(page(), "new-person") {
		t.Fatal("the fixture already holds the member")
	}
	w := e.ask(t, post(signInH, adminMemberPath, grantForm(tokenOf(cookie)), sameOrigin(cookie)...))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/?done=granted#access" {
		t.Fatalf("the grant: %d %q", w.Code, w.Header().Get("Location"))
	}
	if !strings.Contains(page(), "<code>new-person</code>") {
		t.Error("the page after the grant does not list the new member")
	}
}
