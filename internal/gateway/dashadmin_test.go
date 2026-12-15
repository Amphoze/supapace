package gateway

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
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

// pickerWant is the pages' policy with form-action action.
func pickerWant(action string) string {
	return "default-src 'none'; script-src " + hashOf(pickerScript) + "; style-src " + hashOf(pickerStyle) +
		"; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action " + action
}

// teamOf is GET /team on the sign-in host as a navigation with cookie.
func (e *authEnv) teamOf(t *testing.T, cookie, query string) *httptest.ResponseRecorder {
	t.Helper()
	return e.askAction(t, get(signInH, "/team"+query, append(navTo("none"), "Cookie", cookie)...), "'self'")
}

// TestTeamPage_AdminsOnly_Policy: /team is an admin's page with the form
// token and form-action 'self'; / carries no form and form-action 'none' for
// everyone, an admin included, whose sidebar alone names Team. A signed-in
// non-admin is sent to /; without a session /team answers as / does and the
// sign-in returns to /team; a project host has no /team.
func TestTeamPage_AdminsOnly_Policy(t *testing.T) {
	e, _ := adminEnv(t)
	admin := e.sessionOf(t, "_", subOwnerA)
	w := e.teamOf(t, admin, "")
	body := w.Body.String()
	if w.Code != 200 || !isPage(w) || !strings.Contains(body, `<h1>Team</h1>`) ||
		!strings.Contains(body, `<input type="hidden" name="token" value="`+tokenOf(admin)+`">`) ||
		!strings.Contains(body, `<a class="nav" href="/team" aria-current="page">`) || !strings.Contains(body, `<a class="nav" href="/">`) ||
		!strings.Contains(body, `<a href="/-/auth/logout">Log out</a>`) {
		t.Fatalf("the admin's Team page: %d %s", w.Code, body)
	}
	if got := w.Header().Get("Content-Security-Policy"); got != pickerWant("'self'") {
		t.Errorf("Team policy %q", got)
	}
	if noteRE.MatchString(body) {
		t.Errorf("a notice without ?done: %s", body)
	}
	// / for the admin: the projects only, no form, no token.
	w = e.ask(t, get(signInH, "/", append(navTo("none"), "Cookie", admin)...))
	body = w.Body.String()
	if w.Code != 200 || strings.Contains(body, "<form") || strings.Contains(body, `name="token"`) || strings.Contains(body, tokenOf(admin)) ||
		strings.Contains(body, `id="invite"`) || !strings.Contains(body, `<a class="nav" href="/team">`) ||
		!strings.Contains(body, `<a class="nav" href="/" aria-current="page">`) || w.Header().Get("Content-Security-Policy") != pickerWant("'none'") {
		t.Errorf("/ for an admin: %d %q %s", w.Code, w.Header().Get("Content-Security-Policy"), body)
	}
	for _, c := range []struct{ sub, query string }{{subOwnerB, ""}, {subOwnerB, "?done=granted"}, {"nobody", "?done=not_admin"}, {subDevA, "?done=unavailable"}} {
		cookie := e.sessionOf(t, "_", c.sub)
		w := e.ask(t, get(signInH, "/team"+c.query, append(navTo("none"), "Cookie", cookie)...))
		if w.Code != 303 || w.Header().Get("Location") != "/" || w.Body.Len() != 0 {
			t.Errorf("%s /team%s: %d %q %s", c.sub, c.query, w.Code, w.Header().Get("Location"), w.Body)
		}
		w = e.ask(t, get(signInH, "/"+c.query, append(navTo("none"), "Cookie", cookie)...))
		body := w.Body.String()
		if w.Code != 200 || strings.Contains(body, `name="token"`) || noteRE.MatchString(body) || strings.Contains(body, "<form") ||
			strings.Contains(body, `href="/team"`) || w.Header().Get("Content-Security-Policy") != pickerWant("'none'") {
			t.Errorf("%s /%s: %d %s", c.sub, c.query, w.Code, body)
		}
	}
	// No session: the answer / gives, and the sign-in returns to /team.
	if w := e.ask(t, get(signInH, "/team", navTo("none")...)); w.Code != 302 || w.Header().Get("Location") != "/-/auth/login?return=%2Fteam" {
		t.Errorf("/team without a session: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := e.ask(t, get(signInH, "/", navTo("none")...)); w.Code != 302 || w.Header().Get("Location") != "/-/auth/login" {
		t.Errorf("/ without a session: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := e.ask(t, get(signInH, "/team")); w.Code != 401 || code(w) != "login_required" {
		t.Errorf("/team, a fetch without a session: %d %s", w.Code, w.Body)
	}
	if at := e.login(t, signInH, "?return=%2Fteam"); statePath(t, at.state) != "/team" {
		t.Errorf("the sign-in does not return to /team: %q", statePath(t, at.state))
	}
	// A project host has no /team: it is any path there.
	pc := e.sessionOf(t, refA, subOwnerA)
	if w := e.do(get(dhostA, "/team", append(navTo("none"), "Cookie", pc)...)); strings.Contains(w.Body.String(), "<h1>Team</h1>") || w.Header().Get("Content-Security-Policy") == pickerWant("'self'") {
		t.Errorf("a project host serves the Team page: %d %s", w.Code, w.Body)
	}
	// An admin under another issuer is no admin of this one.
	e.setTable(t, func(f *dashfile.File) { f.Admins = []dashfile.Admin{{Iss: "https://other.test", Sub: subOwnerA}} })
	if w := e.ask(t, get(signInH, "/team", append(navTo("none"), "Cookie", admin)...)); w.Code != 303 || w.Header().Get("Location") != "/" {
		t.Errorf("an admin of another issuer: %d %q", w.Code, w.Header().Get("Location"))
	}
}

// TestTeamPage_Notices: each known code shows its fixed words at the top of
// /team, a failure marked; an unknown, doubled or hostile code shows nothing,
// and nothing of the query is ever on the page.
func TestTeamPage_Notices(t *testing.T) {
	e, _ := adminEnv(t)
	admin := e.sessionOf(t, "_", subOwnerA)
	page := func(q string) string { return e.teamOf(t, admin, q).Body.String() }
	failed := map[string]bool{"not_admin": true, "no_project": true, "not_member": true, "containment": true, "busy": true, "invalid": true, "unavailable": true}
	codes := []string{"granted", "changed", "removed", "unchanged", "invited", "cancelled", "pending", "not_admin", "no_project", "not_member", "containment", "busy", "invalid", "unavailable",
		"changed_key", "removed_key", "pending_key", "changed_db", "removed_db", "pending_db", "changed_key_db", "removed_key_db", "pending_key_db"}
	if len(codes) != len(doneText) {
		t.Errorf("%d codes tested, %d known", len(codes), len(doneText))
	}
	for _, c := range codes {
		body := page("?done=" + c)
		m := noteRE.FindStringSubmatch(body)
		if m == nil || html.UnescapeString(m[2]) != doneText[c] || doneText[c] == "" || (m[1] != "") != failed[c] ||
			strings.Index(body, `class="note`) > strings.Index(body, "<h1>Team</h1>") {
			t.Errorf("%s: notice %q", c, m)
		}
	}
	for _, c := range []string{"changed_db", "removed_db", "pending_db", "changed_key_db", "removed_key_db", "pending_key_db"} {
		if !strings.HasSuffix(doneText[c], ` The database password this person knew stays valid: an owner can change it with "Reset database password" under Database Settings in the dashboard.`) ||
			strings.Contains(c, "_key") != strings.Contains(doneText[c], "service_role key") {
			t.Errorf("%s: %q", c, doneText[c])
		}
	}
	for _, c := range []string{"changed_key", "removed_key", "pending_key"} {
		if !strings.Contains(doneText[c], "service_role key, which this person could read, stays valid") ||
			!strings.Contains(doneText[c], "'supapace project rotate-key <project ref> --service'") {
			t.Errorf("%s: %q", c, doneText[c])
		}
	}
	if doneText["invited"] != "Invitation saved. It takes effect the next time they sign in." {
		t.Errorf("invited: %q", doneText["invited"])
	}
	const hostile = `<script>alert(1)</script>"'`
	for _, q := range []string{"?done=x", "?done=GRANTED", "?done=granted&done=granted", "?done=" + url.QueryEscape(hostile), "?done", "?done=%zz", "?x=" + url.QueryEscape(hostile)} {
		body := page(q)
		if noteRE.MatchString(body) || strings.Contains(body, "alert(1)") || strings.Contains(body, "GRANTED") {
			t.Errorf("%s: %s", q, body)
		}
	}
}

// TestTeamPage_EscapesEverything: hostile project names, display names,
// subjects and e-mails are text on both pages and whole values in their
// attributes; the pages hold no script but their own, and no element id is
// made of them.
func TestTeamPage_EscapesEverything(t *testing.T) {
	e, _ := adminEnv(t)
	const name = `</b><img src=x onerror=alert(1)>"'&`
	const sub = `"><script>alert(2)</script>' onclick=x`
	const display = `<i>Ada</i>" onmouseover="x`
	mails := []string{`"><script>alert(3)</script>@x.test`, `javascript:alert(4)@x.test`, `a'onfocus='alert(5)'@x.test`, `<svg/onload=alert(6)>@x.test`}
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA, Email: "admin@x.test"}}
		p := f.Projects[refB]
		p.Name = name
		p.Members = append(p.Members, dashfile.Member{Iss: issuer, Sub: sub, Role: "read_only"})
		for i, m := range mails[:2] {
			p.Members = append(p.Members, dashfile.Member{Iss: issuer, Sub: fmt.Sprint("m", i), Role: "developer", Email: m})
		}
		for _, m := range mails[2:] {
			p.Invites = append(p.Invites, dashfile.Invite{Iss: issuer, Email: m, Role: "owner", Exp: time.Now().Unix() + 3600})
		}
		f.Projects[refB] = p
		member(f, subOwnerA, refB)
	})
	for _, m := range mails {
		if f, ok := dashfile.Email(m); !ok || f != m {
			t.Fatalf("the fixture's %q is no e-mail in its form", m)
		}
	}
	cookie := sessionCookie + "=" + e.sessionNamed(t, subOwnerA, display)
	team, home := e.teamOf(t, cookie, ""), e.ask(t, get(signInH, "/", append(navTo("none"), "Cookie", cookie)...))
	for which, w := range map[string]*httptest.ResponseRecorder{"/team": team, "/": home} {
		body := w.Body.String()
		if w.Code != 200 || strings.Contains(body, "<img") || strings.Contains(body, "<i>") || strings.Contains(body, "alert(2)</script>") ||
			strings.Contains(body, "alert(3)</script>") || strings.Contains(body, "<svg/") || strings.Count(body, "<script") != 1 ||
			strings.Contains(body, `" onclick`) || strings.Contains(body, `" onmouseover`) || strings.Contains(body, `'onfocus='`) {
			t.Fatalf("%s unescaped: %s", which, body)
		}
		if m := inlineRE.FindString(body); m != "" {
			t.Errorf("%s: an inline handler, style or script address: %s", which, m)
		}
		for _, m := range regexp.MustCompile(`\sid="([^"]*)"`).FindAllStringSubmatch(body, -1) {
			if !regexp.MustCompile(`^(q|none|fold|copy|subject|invite|invite-t|role-t|p-[0-9]+|p-[0-9]+-t)$`).MatchString(m[1]) {
				t.Errorf("%s: an element id %q", which, m[1])
			}
		}
		if !strings.Contains(body, html.EscapeString(name)) || !strings.Contains(body, "Signed in as <bdi>"+html.EscapeString(display)+"</bdi>") {
			t.Errorf("%s: the name or the display name is not shown as text: %s", which, body)
		}
	}
	body := team.Body.String()
	for _, m := range mails {
		if !strings.Contains(body, "<bdi>"+html.EscapeString(m)+"</bdi>") {
			t.Errorf("the e-mail %q is not shown as text", m)
		}
	}
	// The forms carry the subject and the invitations' e-mails whole, as the
	// values of hidden fields.
	got := map[string][]string{}
	for _, m := range hiddenRE.FindAllStringSubmatch(body, -1) {
		got[m[1]] = append(got[m[1]], html.UnescapeString(m[2]))
	}
	if !slices.Contains(got["subject"], sub) || !slices.Contains(got["email"], mails[2]) || !slices.Contains(got["email"], mails[3]) {
		t.Errorf("the hidden fields %q", got)
	}
}

// sessionNamed is a sign-in host session of sub with a display name.
func (e *authEnv) sessionNamed(t *testing.T, sub, name string) string {
	t.Helper()
	return e.sessionFull(t, dashtok.Session{Iss: issuer, Sub: sub, Name: name})
}

// sessionFull is a sign-in host session as s says, its times and browser
// the tests'.
func (e *authEnv) sessionFull(t *testing.T, s dashtok.Session) string {
	t.Helper()
	now := time.Now().Unix()
	s.Ref, s.Bid, s.Iat, s.Exp = "_", testBid, now-10, now+3590
	tok, err := dashtok.SignSession(e.priv, s)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// TestTeamPage_People: one row per person over every project, by e-mail,
// people without one last by subject; their access chips, two shown and the
// rest counted; the viewer and the admins marked; a member without an e-mail
// shown by subject with the note; the invitations after the people; each
// person's sheet with one form per project, the current role chosen.
func TestTeamPage_People(t *testing.T) {
	e, _ := adminEnv(t)
	exp := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC).Unix()
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA, Email: "zed@x.test"}, {Iss: issuer, Sub: "lone-admin"}}
		f.Projects = map[string]dashfile.Project{
			refA: {Name: "Alpha", Members: []dashfile.Member{{Iss: issuer, Sub: "s-many", Role: "owner", Email: "many@x.test"}, {Iss: issuer, Sub: subOwnerA, Role: "owner", Email: "zed@x.test"},
				{Iss: issuer, Sub: "s-nomail", Role: "read_only"}},
				Invites: []dashfile.Invite{{Iss: issuer, Email: "new@x.test", Role: "developer", Exp: exp}, {Iss: issuer, Email: "old@x.test", Role: "owner", Exp: 1}}},
			refB: {Name: "Beta", Members: []dashfile.Member{{Iss: issuer, Sub: "s-many", Role: "developer", Email: "many@x.test"}, {Iss: issuer, Sub: "s-bea", Role: "developer", Email: "bea@x.test"}}},
			refC: {Name: "Gamma", Members: []dashfile.Member{{Iss: issuer, Sub: "s-many", Role: "read_only", Email: "many@x.test"}, {Iss: "https://earlier.test", Sub: "s-old", Role: "developer"}}},
		}
	})
	admin := e.sessionFull(t, dashtok.Session{Iss: issuer, Sub: subOwnerA, Name: "Zed", Email: "zed@x.test"})
	data := e.pickerDataOf(t, sessionCookie+"="+admin, true)
	if data.T == nil || data.Who != "zed@x.test" || data.Projects != nil {
		t.Fatalf("data %+v", data)
	}
	var rows []string
	for _, p := range data.T.People {
		r := p.ID + " " + cmp.Or(p.Email, p.Sub)
		for _, a := range p.Access {
			r += " " + a.Ref[:1] + ":" + a.Role
		}
		if p.You {
			r += " you"
		}
		if p.Admin {
			r += " admin"
		}
		if p.Other {
			r += " other"
		}
		rows = append(rows, r)
	}
	want := []string{"p-0 bea@x.test b:developer", "p-1 many@x.test a:owner b:developer c:read_only", "p-2 zed@x.test a:owner you admin",
		"p-3 lone-admin admin", "p-4 s-nomail a:read_only", "p-5 s-old c:developer other"}
	if !slices.Equal(rows, want) {
		t.Errorf("rows\n%q\nwant\n%q", rows, want)
	}
	if len(data.T.Invites) != 1 || data.T.Invites[0] != (teamInvite{Email: "new@x.test", Initial: "N", Role: "developer", Name: "Alpha", Ref: refA, Expires: "2 Jan 2030", Find: "new@x.test Alpha"}) {
		t.Errorf("invitations %+v", data.T.Invites)
	}
	body := e.teamOf(t, sessionCookie+"="+admin, "").Body.String()
	if n := strings.Count(body, "<tr data-find="); n != 7 {
		t.Errorf("%d rows, want 6 people and 1 invitation", n)
	}
	for _, s := range []string{
		`<span class="chip owner">Owner · Alpha</span><span class="chip developer">Developer · Beta</span><span class="chip">+1 more</span>`, // the highest roles first,
		`<bdi>zed@x.test</bdi><span class="tag">you</span><span class="tag">admin</span>`,
		`<code>s-nomail</code><small>has not signed in since e-mails are recorded</small>`,
		`<code>lone-admin</code><span class="tag">admin</span><small>`,
		`<bdi>new@x.test</bdi><span class="tag">invited</span>`, `Developer · Alpha</span></div><small>Invitation expires 2 Jan 2030</small>`,
		`<input type="hidden" name="email" value="new@x.test"><input type="hidden" name="role" value="none"><button>Cancel invitation`,
		`<a class="btn" href="#p-1">Manage access<span class="vh"> of many@x.test</span></a>`,
		`<h2 id="p-1-t">Manage access — many@x.test</h2>`, `<a class="btn go" href="#invite">`,
		`<span class="av" aria-hidden="true">M</span>`,
		`<p class="soft">If this address already has a role in the project, the role changes at once;`,       // the invite sheet says what it does to a member
		`the invitation gives that member the role the next time they sign in with it, in the same way.</p>`, // and to a member whose address is not recorded
	} {
		if !strings.Contains(body, s) {
			t.Errorf("the page lacks %s", s)
		}
	}
	if strings.Contains(body, "old@x.test") || strings.Contains(body, ">s-many<") || strings.Contains(body, "zed-subject") {
		t.Error("an expired invitation, or the subject of a person with an e-mail, is shown")
	}
	// The sheet of many@x.test: one form per project, its role chosen.
	sheet := body[strings.Index(body, `<div class="sheet" id="p-1"`):]
	sheet = sheet[:strings.Index(sheet[1:], `<div class="sheet"`)+1]
	if strings.Count(sheet, `<form method="post" action="/-/admin/member" autocomplete="off">`) != 3 || strings.Count(sheet, " selected>") != 3 ||
		!strings.Contains(sheet, `<option value="owner" selected>Owner</option>`) || !strings.Contains(sheet, `<option value="read_only" selected>Read-only</option>`) ||
		!strings.Contains(sheet, `role="dialog" aria-labelledby="p-1-t"`) || !strings.Contains(sheet, textCostOwner) ||
		!strings.Contains(sheet, textLowered) || strings.Count(sheet, `name="subject" value="s-many"`) != 3 {
		t.Errorf("the sheet of many@x.test: %s", sheet)
	}
	// A person of no project: No access chosen everywhere.
	sheet = body[strings.Index(body, `<div class="sheet" id="p-3"`):]
	sheet = sheet[:strings.Index(sheet[1:], `<div class="sheet"`)+1]
	if strings.Count(sheet, `<option value="none" selected>No access</option>`) != 3 {
		t.Errorf("the sheet of lone-admin: %s", sheet)
	}
	// The ids are unique.
	ids := map[string]int{}
	for _, m := range regexp.MustCompile(`\sid="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		ids[m[1]]++
	}
	for id, n := range ids {
		if n != 1 {
			t.Errorf("id %q %d times", id, n)
		}
	}
}

// pickerDataOf is the page data the gateway builds for a sign-in host
// session cookie (name=value).
func (e *authEnv) pickerDataOf(t *testing.T, cookie string, team bool) pickerData {
	t.Helper()
	r := get(signInH, "/", append(navTo("none"), "Cookie", cookie)...)
	s := &signIn{w: httptest.NewRecorder(), r: r, d: e.d, dt: e.d.table.cur.Load(), ref: "_", now: time.Now()}
	s.is = s.dt.file.Issuer
	sess, ok := e.d.session(r, s.dt, "_", time.Now())
	if !ok {
		t.Fatal("no session")
	}
	return s.pickerData(sess, "", team)
}

// TestPicker_Email: the header names the e-mail, else the name, else the
// subject; with an e-mail no subject is shown, and a person of no project is
// told to ask for an invitation of that address.
func TestPicker_Email(t *testing.T) {
	e, _ := adminEnv(t)
	nav := navTo("none")
	for _, c := range []struct {
		s       dashtok.Session
		who     string
		subject bool
	}{
		{dashtok.Session{Iss: issuer, Sub: "nobody", Name: "Ada", Email: "ada@x.test"}, "ada@x.test", false},
		{dashtok.Session{Iss: issuer, Sub: "nobody", Name: "Ada"}, "Ada", true},
		{dashtok.Session{Iss: issuer, Sub: "nobody"}, "nobody", true},
	} {
		body := e.ask(t, get(signInH, "/", append(nav, "Cookie", sessionCookie+"="+e.sessionFull(t, c.s))...)).Body.String()
		if !strings.Contains(body, "Signed in as <bdi>"+c.who+"</bdi>") || strings.Contains(body, `id="subject"`) != c.subject {
			t.Errorf("%+v: %s", c.s, body)
		}
		invite := "No project is shared with <bdi>ada@x.test</bdi> yet. Ask an admin of this node to invite this address; if you were just invited, reload in a few seconds, and if it is still not shared, log out and sign in again."
		if strings.Contains(body, invite) != (c.s.Email != "") || strings.Contains(body, textNoProject) == (c.s.Email != "") {
			t.Errorf("%+v: the empty text: %s", c.s, body)
		}
	}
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
		case c.done != "" && loc != "/team?done="+c.done:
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
	if w := e.adminPost(t, grantForm(tok), sameOrigin(admin)...); w.Code != 303 || w.Header().Get("Location") != "/team?done=granted" || fc.n() != 1 {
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
		{wakesock.MemberResult{Result: "changed", InForce: true, KeyKept: true}, nil, "changed_key"},
		{wakesock.MemberResult{Result: "removed", InForce: true, KeyKept: true}, nil, "removed_key"},
		{wakesock.MemberResult{Result: "removed", KeyKept: true}, nil, "pending_key"},
		{wakesock.MemberResult{Result: "granted", InForce: true, KeyKept: true}, nil, "granted"},
		{wakesock.MemberResult{Result: "removed", InForce: true, DBStillValid: "x"}, nil, "removed_db"},
		{wakesock.MemberResult{Result: "changed", InForce: true, KeyKept: true, DBStillValid: "x"}, nil, "changed_key_db"},
		{wakesock.MemberResult{Result: "removed", KeyKept: true, DBStillValid: "x"}, nil, "pending_key_db"},
		{wakesock.MemberResult{Result: "removed", DBStillValid: "x"}, nil, "pending_db"},
		{wakesock.MemberResult{Result: "granted", InForce: true, DBStillValid: "x"}, nil, "granted"},
		{wakesock.MemberResult{Result: "other", InForce: true, KeyKept: true}, nil, "unavailable"},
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
		if w.Code != 303 || w.Header().Get("Location") != "/team?done="+c.done || w.Body.Len() != 0 {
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
	if w := e.adminPost(t, grantForm(tok), sameOrigin(admin)...); w.Header().Get("Location") != "/team?done=unavailable" {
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
	if w := e.adminPost(t, grantForm(tokenOf(admin)), sameOrigin(admin)...); w.Header().Get("Location") != "/team?done=busy" {
		t.Errorf("the second: %d %q", w.Code, w.Header().Get("Location"))
	}
	close(fc.block)
	if w := <-done; w.Header().Get("Location") != "/team?done=granted" {
		t.Errorf("the first: %d %q", w.Code, w.Header().Get("Location"))
	}
	if fc.n() != 1 {
		t.Errorf("%d changes sent", fc.n())
	}
	if w := e.adminPost(t, grantForm(tokenOf(admin)), sameOrigin(admin)...); w.Header().Get("Location") != "/team?done=granted" {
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
	body := e.askAction(t, get(signInH, "/team", append(navTo("none"), "Cookie", e.sessionOf(t, "_", subOwnerA))...), "'self'").Body.String()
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
		return e.askAction(t, get(signInH, "/team", append(navTo("none"), "Cookie", cookie)...), "'self'").Body.String()
	}
	if strings.Contains(page(), "new-person") {
		t.Fatal("the fixture already holds the member")
	}
	w := e.ask(t, post(signInH, adminMemberPath, grantForm(tokenOf(cookie)), sameOrigin(cookie)...))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/team?done=granted" {
		t.Fatalf("the grant: %d %q", w.Code, w.Header().Get("Location"))
	}
	if !strings.Contains(page(), "<code>new-person</code>") {
		t.Error("the page after the grant does not list the new member")
	}
}

// TestTeamPage_CostTexts: before a change, the page says what a removal or a
// lowered role does: an owner's or a developer's database password stays
// valid, and how an owner changes it; the read-only login's is replaced.
func TestTeamPage_CostTexts(t *testing.T) {
	const kept = `The database password this person knows stays valid: an owner can change it with "Reset database password" under Database Settings in the dashboard.`
	for name, text := range map[string]string{"owner": textCostOwner, "developer": textCostDeveloper} {
		if !strings.Contains(text, kept) || strings.Contains(text, "database password that role was given") {
			t.Errorf("%s: %q", name, text)
		}
	}
	if !strings.Contains(textCostReadOnly, "The read-only database password is replaced") {
		t.Errorf("read_only: %q", textCostReadOnly)
	}
	for _, s := range []string{textInviteMember, textCostIntro} {
		if strings.Contains(s, "replaces what") {
			t.Errorf("says a removal replaces everything: %q", s)
		}
	}
}
