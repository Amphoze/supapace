//go:build reach && dash

package reach

// A dashboard admin on the sign-in host's page: the access module appears
// once the operator names the admin, and its forms grant, change and remove
// a member of a project the admin is not a member of; the person given
// access sees it on their own page and in the project's dashboard. Refused:
// a person who is not an admin, a post of another origin or of none, an
// unknown project, a non-member's removal, and an admin removed by the
// operator.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

const (
	dashAdminSub   = "reach-admin-28"   // becomes an admin; a member of nothing
	dashGranteeSub = "reach-grantee-28" // given access by the admin
)

// dashFormToken is the access forms' token of a session cookie, as the
// gateway derives it.
func dashFormToken(session *http.Cookie) string {
	sum := sha256.Sum256([]byte("supapace admin form\n" + session.Value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// dashProjectPage is the sign-in host's page for the session.
func dashProjectPage(t testing.TB, session *http.Cookie) *http.Response {
	t.Helper()
	si := dash(t, "_", session)
	r := dashDo(t, si.H1, "GET", si.Origin+"/", "", "Accept", "text/html")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("the project page: %s", describe(r))
	}
	return r
}

// dashPageUntil fetches the session's project page until ok holds of its
// body, within pushBound, and returns the body.
func dashPageUntil(t testing.TB, what string, session *http.Cookie, ok func(string) bool) string {
	t.Helper()
	for deadline := time.Now().Add(pushBound); ; time.Sleep(250 * time.Millisecond) {
		body := string(bodyOf(dashProjectPage(t, session)))
		if ok(body) {
			return body
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %v; the page: %s", what, pushBound, brief(body))
		}
	}
}

// dashAccessOf is the page's access module, "" when it has none.
func dashAccessOf(body string) string {
	i := strings.Index(body, `<section id="access">`)
	if i < 0 {
		return ""
	}
	j := strings.Index(body[i:], "</section>")
	if j < 0 {
		return body[i:]
	}
	return body[i : i+j]
}

// dashAccessLists reports whether the module offers ref: an option of the
// grant form's project, and the ref shown as text.
func dashAccessLists(access, ref string) bool {
	return strings.Contains(access, `<option value="`+ref+`">`) && strings.Contains(access, ">"+ref+"</code>")
}

var (
	dashFormRE     = regexp.MustCompile(`(?s)<form .*?</form>`)
	dashSelectedRE = regexp.MustCompile(`<option value="([a-z_]+)" selected>`)
	dashTagRE      = regexp.MustCompile(`<[^>]*>`)
)

// dashAccessMember is the role the module's role form for sub on ref has
// selected, "" when the module has no such form (sub is not listed there).
func dashAccessMember(access, ref, sub string) string {
	for _, f := range dashFormRE.FindAllString(access, -1) {
		if strings.Contains(f, `name="ref" value="`+ref+`"`) && strings.Contains(f, `name="subject" value="`+sub+`"`) &&
			strings.Contains(f, `<select name="role"`) {
			if m := dashSelectedRE.FindStringSubmatch(f); m != nil {
				return m[1]
			}
			return "?"
		}
	}
	return ""
}

// dashCard is the role a person's own list shows on the link to ref's
// dashboard ("Owner", "Developer", "Read-only"; "?" for other text), ""
// when the page has no such link.
func dashCard(body, ref string) string {
	m := regexp.MustCompile(`(?s)<a [^>]*href="https://` + regexp.QuoteMeta(ref) + `\.[^"]*/"[^>]*>(.*?)</a>`).FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	text := dashTagRE.ReplaceAllString(m[1], " ")
	for _, r := range []string{"Read-only", "Developer", "Owner"} {
		if strings.HasSuffix(strings.TrimSpace(text), r) {
			return r
		}
	}
	return "?"
}

// dashPageToken is the token of the module's forms on the page.
func dashPageToken(t testing.TB, access string) string {
	t.Helper()
	m := regexp.MustCompile(`name="token" value="([^"]+)"`).FindStringSubmatch(access)
	if m == nil {
		t.Fatalf("the access module has no form token: %s", brief(access))
	}
	return m[1]
}

// dashAdminPost posts form to the access module's address with the session,
// as the page's own form does, and returns the answer.
func dashAdminPost(t testing.TB, session *http.Cookie, form url.Values, h ...string) *http.Response {
	t.Helper()
	si := dash(t, "_", session)
	return dashDo(t, si.H1, "POST", si.Origin+"/-/admin/member", form.Encode(), h...)
}

// dashDone is the outcome code of a 303 the module answers, "" for any
// other answer.
func dashDone(r *http.Response) string {
	loc := r.Header.Get("Location")
	if r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/?done=") || !strings.HasSuffix(loc, "#access") {
		return ""
	}
	return strings.TrimSuffix(strings.TrimPrefix(loc, "/?done="), "#access")
}

// dashAdminCLI runs supapace dashboard admin VERB --subject sub.
func dashAdminCLI(t testing.TB, verb, sub string) (string, int) {
	t.Helper()
	return cli(t, "dashboard", "admin", verb, "--subject", sub)
}

// dashChange posts one member change and expects outcome want (granted,
// changed, removed) or pending, then waits until the daemon's store holds
// role ("" none) for sub on ref.
func dashChange(t testing.TB, admin *http.Cookie, token, ref, sub, role, want, stored string) {
	t.Helper()
	form := url.Values{"token": {token}, "ref": {ref}, "subject": {sub}, "role": {role}}
	if want != "granted" { // the member's own forms carry the issuer; the grant form does not
		form.Set("issuer", issuer(t).Iss)
	}
	r := dashAdminPost(t, admin, form)
	shown := func(b string) bool { return dashAccessMember(dashAccessOf(b), ref, sub) == stored }
	switch done := dashDone(r); done {
	case want:
		// The gateway takes the change in before it answers: the page the
		// answer sends to shows the notice and the member list as changed.
		si := dash(t, "_", admin)
		page := dashDo(t, si.H1, "GET", si.Origin+r.Header.Get("Location"), "", "Accept", "text/html")
		body := string(bodyOf(page))
		if page.StatusCode != http.StatusOK || !strings.Contains(body, `role="status">`+dashDoneNotice[want]) {
			t.Errorf("the page after %s: %s, no notice %q: %s", want, describe(page), dashDoneNotice[want], brief(dashAccessOf(body)))
		}
		if !shown(body) {
			t.Errorf("the page after %s shows %s on %s as %q at once, want %q", want, sub, ref, dashAccessMember(dashAccessOf(body), ref, sub), stored)
		}
	case "pending":
		t.Logf("%s of %s on %s: pending", role, sub, ref)
		inForceWithin(t, dashRound)
		dashPageUntil(t, "the member list after a pending change", admin, shown)
	default:
		t.Fatalf("%s of %s on %s: %s, Location %q; want 303 to /?done=%s#access", role, sub, ref, describe(r), r.Header.Get("Location"), want)
	}
	if got := dashRole(t, ref, issuer(t).Iss, sub); got != stored {
		t.Fatalf("%s of %s on %s: the store holds %q, want %q", role, sub, ref, got, stored)
	}
}

// dashDoneNotice is the first sentence of the page's notice of an outcome.
var dashDoneNotice = map[string]string{"granted": "Access granted.", "changed": "Role changed.", "removed": "Access removed."}

// TestDash28_AdminAccess: an admin grants, changes and removes a person's
// access from the project page; every refusal changes nothing.
func TestDash28_AdminAccess(t *testing.T) {
	needDash(t)
	A, B := fixtureAB(t)
	S := scratchServed(t)
	iss := issuer(t).Iss
	gatewayHasIssuer(t, "_")
	t.Cleanup(func() {
		// Best effort: the scratch project's cleanup removes its members.
		dashAdminCLI(t, "remove", dashAdminSub)
	})

	admin := signIn(t, "_", dashAdminSub)

	t.Log("1. not yet an admin: no module, form-action 'none', a post is refused")
	r := dashProjectPage(t, admin)
	if body := string(bodyOf(r)); dashAccessOf(body) != "" || strings.Contains(body, `href="#access"`) {
		t.Fatalf("a person who is not an admin sees the access module: %s", brief(body))
	}
	if csp := r.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'none'") {
		t.Errorf("the page of a person who is not an admin: policy %q, want form-action 'none'", csp)
	}
	grant := url.Values{"token": {dashFormToken(admin)}, "ref": {S.Ref}, "subject": {dashGranteeSub}, "role": {"developer"}}
	if r := dashAdminPost(t, admin, grant); r.StatusCode != http.StatusForbidden || dashDone(r) != "" {
		t.Errorf("a grant by a person who is not an admin: %s, want 403", describe(r))
	}
	if role := dashRole(t, S.Ref, iss, dashGranteeSub); role != "" {
		t.Fatalf("a refused grant made %s a %s", dashGranteeSub, role)
	}

	t.Log("2. the operator names the admin: the module lists every project and its members")
	if out, code := dashAdminCLI(t, "add", dashAdminSub); code != 0 {
		t.Fatalf("dashboard admin add: exit %d: %s", code, brief(out))
	}
	if out, code := cli(t, "dashboard", "admin", "list"); code != 0 || !strings.Contains(out, `"subject":"`+dashAdminSub+`"`) {
		t.Fatalf("dashboard admin list: exit %d: %s", code, brief(out))
	}
	body := dashPageUntil(t, "the access module after admin add", admin, func(b string) bool { return dashAccessOf(b) != "" })
	access := dashAccessOf(body)
	for _, ref := range []string{A.Ref, B.Ref, S.Ref} {
		if !dashAccessLists(access, ref) {
			t.Errorf("the module does not list project %s", ref)
		}
	}
	for _, m := range []struct{ ref, sub, role string }{
		{A.Ref, dashOwnerA, "owner"}, {A.Ref, dashDeveloperA, "developer"}, {A.Ref, dashReadOnlyA, "read_only"}, {B.Ref, dashOwnerB, "owner"},
	} {
		if got := dashAccessMember(access, m.ref, m.sub); got != m.role {
			t.Errorf("the module shows %s on %s as %q, want %q", m.sub, m.ref, got, m.role)
		}
	}
	if dashCard(body, S.Ref) != "" || dashCard(body, A.Ref) != "" {
		t.Error("the admin's own list shows a project it is not a member of")
	}
	r = dashProjectPage(t, admin)
	if csp := r.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self'") {
		t.Errorf("the admin's page: policy %q, want form-action 'self'", csp)
	}
	token := dashPageToken(t, access)
	if token != dashFormToken(admin) {
		t.Errorf("the page's form token is not the session's")
	}

	t.Log("3. the admin grants the person developer on the scratch project")
	dashChange(t, admin, token, S.Ref, dashGranteeSub, "developer", "granted", dashcfg.RoleDeveloper)

	t.Log("4. the person signs in: their page lists the project as Developer; its dashboard opens")
	grantee := signIn(t, "_", dashGranteeSub)
	if got := dashCard(string(bodyOf(dashProjectPage(t, grantee))), S.Ref); got != "Developer" {
		t.Fatalf("the grantee's page shows the project as %q, want Developer", got)
	}
	if dashAccessOf(string(bodyOf(dashProjectPage(t, grantee)))) != "" {
		t.Error("the grantee, not an admin, sees the access module")
	}
	gatewayHasIssuer(t, S.Ref)
	open := signIn(t, S.Ref, dashGranteeSub)
	for deadline := time.Now().Add(pushBound); ; time.Sleep(100 * time.Millisecond) {
		code, b := door(t, S.Ref, open, "select 1 as reach_ok")
		if code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the grantee's dashboard of %s: %d %s", S.Ref, code, brief(b))
		}
	}

	t.Log("5. the admin changes the person to read_only")
	dashChange(t, admin, token, S.Ref, dashGranteeSub, "read_only", "changed", dashcfg.RoleReadOnly)
	if got := dashCard(string(bodyOf(dashProjectPage(t, grantee))), S.Ref); got != "Read-only" {
		t.Errorf("the grantee's page after the change shows the project as %q, want Read-only", got)
	}
	// A read-only member's statement does not write (TestDash03_ReadOnly).
	for deadline := time.Now().Add(pushBound); ; time.Sleep(250 * time.Millisecond) {
		code, b := door(t, S.Ref, open, "create table public.reach_admin_ro (v int)")
		if code != http.StatusOK {
			break
		}
		sqlAs(t, S, "postgres", "drop table if exists public.reach_admin_ro")
		if time.Now().After(deadline) {
			t.Fatalf("the member changed to read_only still creates a table: %d %s", code, brief(b))
		}
	}
	if code, b := door(t, S.Ref, open, "select 1 as reach_ok"); code != http.StatusOK {
		t.Fatalf("control: the read-only member's read: %d %s", code, brief(b))
	}

	t.Log("6. the admin removes the person")
	dashChange(t, admin, token, S.Ref, dashGranteeSub, "none", "removed", "")
	if got := dashCard(string(bodyOf(dashProjectPage(t, grantee))), S.Ref); got != "" {
		t.Errorf("the grantee's page after the removal still lists the project, as %q", got)
	}
	refusedWithin(t, S.Ref, open, pushBound)

	t.Log("7. refusals")
	t.Run("not_an_admin", func(t *testing.T) {
		own := url.Values{"token": {dashFormToken(grantee)}, "ref": {S.Ref}, "subject": {dashGranteeSub}, "role": {"owner"}}
		if r := dashAdminPost(t, grantee, own); r.StatusCode != http.StatusForbidden || dashDone(r) != "" {
			t.Errorf("a grant to themself by a person who is not an admin: %s, want 403", describe(r))
		}
		if role := dashRole(t, S.Ref, iss, dashGranteeSub); role != "" {
			t.Errorf("a refused self-grant made the person a %s", role)
		}
	})
	t.Run("origin", func(t *testing.T) {
		form := url.Values{"token": {token}, "ref": {S.Ref}, "subject": {dashGranteeSub}, "role": {"developer"}}
		for name, h := range map[string][]string{
			"another_site":           {"Origin", "https://elsewhere.example.test", "Sec-Fetch-Site", "cross-site"},
			"a_project_origin":       {"Origin", dash(t, S.Ref).Origin, "Sec-Fetch-Site", "same-site"},
			"same_origin_said_cross": {"Sec-Fetch-Site", "cross-site"},
		} {
			if r := dashAdminPost(t, admin, form, h...); r.StatusCode != http.StatusForbidden || dashDone(r) != "" {
				t.Errorf("%s: %s, want 403", name, describe(r))
			}
		}
		// No Origin and no fetch metadata at all: the transport under dashFetch.
		si := dash(t, "_")
		req, err := http.NewRequest("POST", si.Origin+"/-/admin/member", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(admin)
		r, err := si.H1.Transport.(dashFetch).base.RoundTrip(req)
		if err != nil {
			t.Fatalf("a post without Origin: %s", errText(err))
		}
		if err := buffer(r); err != nil {
			t.Fatal(err)
		}
		if r.StatusCode != http.StatusForbidden || dashDone(r) != "" {
			t.Errorf("a post without Origin: %s, want 403", describe(r))
		}
		if role := dashRole(t, S.Ref, iss, dashGranteeSub); role != "" {
			t.Errorf("a refused post made the person a %s", role)
		}
	})
	t.Run("unknown_project", func(t *testing.T) {
		form := url.Values{"token": {token}, "ref": {"reachnoprojectxxxxxx"}, "subject": {dashGranteeSub}, "role": {"developer"}}
		if r := dashAdminPost(t, admin, form); dashDone(r) != "no_project" {
			t.Errorf("a grant on an unknown project: %s, Location %q; want done=no_project", describe(r), r.Header.Get("Location"))
		}
	})
	t.Run("subject_with_spaces", func(t *testing.T) {
		for _, sub := range []string{" " + dashGranteeSub, dashGranteeSub + " "} {
			form := url.Values{"token": {token}, "ref": {S.Ref}, "subject": {sub}, "role": {"developer"}}
			if r := dashAdminPost(t, admin, form); dashDone(r) != "invalid" {
				t.Errorf("a grant to %q: %s, Location %q; want done=invalid", sub, describe(r), r.Header.Get("Location"))
			}
		}
		if role := dashRole(t, S.Ref, iss, dashGranteeSub); role != "" {
			t.Errorf("an invalid grant made the person a %s", role)
		}
	})
	t.Run("not_a_member", func(t *testing.T) {
		form := url.Values{"token": {token}, "ref": {S.Ref}, "issuer": {iss}, "subject": {dashGranteeSub}, "role": {"none"}}
		if r := dashAdminPost(t, admin, form); dashDone(r) != "not_member" {
			t.Errorf("removing a non-member: %s, Location %q; want done=not_member", describe(r), r.Header.Get("Location"))
		}
	})

	t.Log("8. the operator removes the admin: the module goes, the next post is refused")
	if out, code := dashAdminCLI(t, "remove", dashAdminSub); code != 0 {
		t.Fatalf("dashboard admin remove: exit %d: %s", code, brief(out))
	}
	dashPageUntil(t, "the page after admin remove", admin, func(b string) bool { return dashAccessOf(b) == "" })
	r = dashAdminPost(t, admin, url.Values{"token": {token}, "ref": {S.Ref}, "subject": {dashGranteeSub}, "role": {"developer"}})
	if done := dashDone(r); r.StatusCode != http.StatusForbidden && done != "not_admin" {
		t.Errorf("a grant by a removed admin: %s, Location %q; want 403 or done=not_admin", describe(r), r.Header.Get("Location"))
	}
	if role := dashRole(t, S.Ref, iss, dashGranteeSub); role != "" {
		t.Errorf("a removed admin's grant made the person a %s", role)
	}
}

// TestDash28_AdminAccess_Browser: in each engine an admin who is a member of
// no project grants, changes and removes a person's access with the page's
// own forms, each answer's page showing the change without a reload; the
// page's script, style and fonts load under its policy; the admin's log-out
// is recorded, and a copy of the old session cookie is refused.
func TestDash28_AdminAccess_Browser(t *testing.T) {
	e := dashBrowserEnv(t)
	C := fixtureScratch(t)
	for _, engine := range dashEngines {
		t.Run(engine, func(t *testing.T) { dashPaceFull(); dashAdminEngine(t, e, C.Ref, engine) })
	}
}

func dashAdminEngine(t *testing.T, e *dashEnv, ref, engine string) {
	defer e.explain(t, time.Now())
	admin, grantee := "dash-browser-admin-"+engine+"-"+dashRun, "dash-browser-grantee-"+engine+"-"+dashRun
	iss := e.iss.Iss
	if out, code := dashAdminCLI(t, "add", admin); code != 0 {
		t.Fatalf("dashboard admin add: exit %d: %s", code, brief(out))
	}
	t.Cleanup(func() {
		dashAdminCLI(t, "remove", admin)
		if dashRole(t, ref, iss, grantee) != "" {
			cli(t, "member", "remove", ref, "--subject", grantee)
		}
	})
	// The gateway reads the pushed file once a second: the browser opens the
	// page once the admin's own client sees the module there.
	dashPageUntil(t, "the access module after admin add", signIn(t, "_", admin), func(b string) bool { return dashAccessOf(b) != "" })
	e.iss.SetSubject(t, admin)
	t.Cleanup(func() { e.iss.SetSubject(t, dashOwnerA) })

	js := dashJS
	role := `document.querySelector('#access select[aria-label="Role of ` + grantee + `"]')`
	// pick sets a select's value as a person's choice does, and returns the
	// chosen option's text.
	pick := func(sel, value string) dashStep {
		return dashStep{"op": "eval", "expr": `(s => { s.value = ` + js(value) + `; s.dispatchEvent(new Event("change", {bubbles: true})); return s.selectedOptions[0].textContent })(` + sel + `)`}
	}
	// state is what a person sees of the change: the notice, the role the
	// grantee's row has selected ("" when there is no row), and whether the
	// row is shown on screen.
	state := dashStep{"op": "eval", "expr": `JSON.stringify({notice: (n => n ? n.textContent : "")(document.querySelector('#access [role="status"]')),` +
		` role: (s => s ? s.value : "")(` + role + `), shown: (s => !!s && !s.closest("details:not([open])") && s.getClientRects().length > 0)(` + role + `), url: location.pathname + location.search + location.hash})`}
	project := dashClick(0, `#access details > summary:has-text(`+js(ref)+`)`)

	var b dashScript
	b.add(dashGoto(e.picker()), dashWait(e.picker()), dashSecure(0))
	page := b.add(dashStep{"op": "eval", "expr": `JSON.stringify({access: (h => h ? h.textContent : "")(document.querySelector("section#access h2")),` +
		` search: (q => !!q && !q.hidden && getComputedStyle(q).display !== "none")(document.getElementById("q")),` +
		` margin: getComputedStyle(document.body).marginTop, logout: [...document.querySelectorAll('a[href="/-/auth/logout"]')].map(a => a.textContent).join("|")})`})
	// The body, heading and code fonts load, and a heading and a project's ref use them
	// (an engine may quote a family name with a space; WebKit does not).
	font := b.add(dashStep{"op": "eval", "expr": `Promise.all(["14px Inter", "500 24px Manrope", '12px "Source Code Pro"'].map(f => document.fonts.load(f)))` +
		`.then(ls => JSON.stringify({loaded: ls.map(l => l.length > 0 && l.every(f => f.status === "loaded")),` +
		` heading: getComputedStyle(document.querySelector("h1")).fontFamily.split(",")[0],` +
		` ref: (c => c ? getComputedStyle(c).fontFamily.split(",")[0].replace(/"/g, "") : "")(document.querySelector("#access summary code"))}))`})
	// Grant: the project, the subject, the role, the button.
	option := b.add(pick(`document.querySelector('#access select[name="ref"]')`, ref))
	b.add(dashStep{"op": "fill", "selector": `#access input[name="subject"]`, "value": grantee})
	b.add(pick(`document.querySelector('#access select[name="role"]')`, "developer"))
	b.add(dashClick(0, `#access button:text-is("Grant access")`), dashWaitHas(e.picker()+"?done=granted"))
	granted := b.add(state)
	b.add(project)
	grantedOpen := b.add(state)
	// Change the role with the row's own form.
	b.add(pick(role, "read_only"), dashClick(0, `button[aria-label="Change role of `+grantee+`"]`), dashWaitHas(e.picker()+"?done=changed"))
	changed := b.add(state)
	// Remove: open the row's disclosure, then confirm.
	b.add(project, dashClick(0, `#access summary:has-text(`+js("Remove "+grantee)+`)`),
		dashClick(0, `#access li:has(code:text-is(`+js(grantee)+`)) button:text-is("Remove access")`), dashWaitHas(e.picker()+"?done=removed"))
	removed := b.add(state)
	errs := b.add(dashStep{"op": "errors"})
	// Log out, keeping a copy of the cookies held before.
	before := b.add(dashCookies())
	b.add(dashClick(0, `a[href="/-/auth/logout"]`), dashWaitHas("https://"+e.signIn+"/-/auth/signed-out?o="))
	out := b.add(dashText())
	after := b.add(dashCookies())
	r := e.scene(t, engine, true, b.s...)

	var p struct {
		Access, Margin, Logout string
		Search                 bool
	}
	json.Unmarshal([]byte(dashStr(r.Steps[page])), &p)
	if p.Access != "Access" {
		t.Errorf("the admin's page has no Access section: %+v", p)
	}
	if !p.Search {
		t.Error("the search box is hidden: the page's script did not run")
	}
	if p.Margin != "0px" {
		t.Errorf("the body's margin is %q: the page's style was not applied", p.Margin)
	}
	if p.Logout != "Log out" {
		t.Errorf("the page's log-out links: %q, want one Log out", p.Logout)
	}
	var fl struct {
		Loaded       []bool
		Heading, Ref string
	}
	if err := json.Unmarshal([]byte(dashStr(r.Steps[font])), &fl); err != nil {
		t.Errorf("the page's fonts: %v (%v)", err, r.Steps[font])
	} else if !slices.Equal(fl.Loaded, []bool{true, true, true}) || fl.Heading != "Manrope" || fl.Ref != "Source Code Pro" {
		t.Errorf("the page's fonts (Inter, Manrope, Source Code Pro loaded; heading; ref): %+v", fl)
	}
	if got := dashStr(r.Steps[option]); !strings.Contains(got, "("+ref+")") {
		t.Errorf("the grant form's option for %s reads %q, want the name and (ref)", ref, got)
	}
	type seen struct {
		Notice, Role, URL string
		Shown             bool
	}
	read := func(i int) seen {
		var s seen
		json.Unmarshal([]byte(dashStr(r.Steps[i])), &s)
		return s
	}
	for _, c := range []struct {
		name          string
		i             int
		notice, role  string
		shown, closed bool
	}{
		{"granted", granted, "Access granted.", "developer", false, true},
		{"granted, the project opened", grantedOpen, "Access granted.", "developer", true, false},
		{"changed", changed, "Role changed.", "read_only", false, true},
		{"removed", removed, "Access removed.", "", false, false},
	} {
		s := read(c.i)
		if !strings.HasPrefix(s.Notice, c.notice) || s.Role != c.role || (!c.closed && s.Shown != c.shown) {
			t.Errorf("%s: the page shows %+v; want the notice %q and the row's role %q (shown %v)", c.name, s, c.notice, c.role, c.shown)
		}
		if !strings.HasSuffix(s.URL, "#access") {
			t.Errorf("%s: the page is at %q, want the access section", c.name, s.URL)
		}
	}
	if s := read(granted); s.Shown {
		t.Logf("FACT %s: after a grant the project's member list is open", engine)
	} else {
		t.Logf("FACT %s: after a grant the project's member list is closed; the new row shows once it is opened", engine)
	}
	if es, _ := r.Steps[errs]["errors"].([]any); len(es) != 0 {
		t.Errorf("the page's errors: %v", es)
	}
	if got := dashRole(t, ref, iss, grantee); got != "" {
		t.Errorf("after the removal the store holds %s as %q", grantee, got)
	}

	// The log-out of an admin who is a member of no project is recorded, and
	// a copy of the old session is refused: no page, no change.
	if got := dashClaims(dashStr(r.Steps[out])); got != dashTextSignedOut {
		t.Errorf("the signed-out page claims %q, want the log-out recorded: %q", got, dashStr(r.Steps[out]))
	}
	dashNoSession(t, dashJarOf(t, r.Steps[after]))
	copied := e.copyOf(dashJarOf(t, r.Steps[before]), e.signIn)
	var session *http.Cookie
	for _, c := range copied {
		if c.Name == dashSessionName {
			session = c
		}
	}
	if session == nil {
		t.Fatalf("no session cookie of %s was held before the log-out", e.signIn)
	}
	si := dash(t, "_", copied...)
	old := dashDo(t, si.H1, "GET", si.Origin+"/", "", "Accept", "text/html")
	if old.StatusCode == http.StatusOK || dashAccessOf(string(bodyOf(old))) != "" {
		t.Errorf("the copy of the old session on the page: %s, want it refused and no access module", describe(old))
	}
	post := dashDo(t, si.H1, "POST", si.Origin+"/-/admin/member",
		url.Values{"token": {dashFormToken(session)}, "ref": {ref}, "subject": {grantee}, "role": {"owner"}}.Encode())
	if post.StatusCode == http.StatusSeeOther || dashDone(post) != "" {
		t.Errorf("a post with the copy of the old session: %s, Location %q; want it refused", describe(post), post.Header.Get("Location"))
	}
	if got := dashRole(t, ref, iss, grantee); got != "" {
		t.Errorf("a post with the copy of the old session made %s a %s", grantee, got)
	}
}
