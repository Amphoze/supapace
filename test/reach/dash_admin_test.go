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
	"html"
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

// dashTeam is the sign-in host's Team page for the session: its answer.
func dashTeam(t testing.TB, session *http.Cookie) *http.Response {
	t.Helper()
	si := dash(t, "_", session)
	return dashDo(t, si.H1, "GET", si.Origin+"/team", "", "Accept", "text/html")
}

// dashTeamOf is the Team page's body when r is that page (200, its heading),
// "" for any other answer (a person who is not an admin is sent to /).
func dashTeamOf(r *http.Response) string {
	body := string(bodyOf(r))
	if r.StatusCode != http.StatusOK || !strings.Contains(body, "<h1>Team</h1>") {
		return ""
	}
	return body
}

// dashTeamUntil fetches the session's Team page until ok holds of its body
// ("" when the page is not served), within pushBound, and returns the body.
func dashTeamUntil(t testing.TB, what string, session *http.Cookie, ok func(string) bool) string {
	t.Helper()
	for deadline := time.Now().Add(pushBound); ; time.Sleep(250 * time.Millisecond) {
		body := dashTeamOf(dashTeam(t, session))
		if ok(body) {
			return body
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %v; the Team page: %s", what, pushBound, brief(body))
		}
	}
}

// dashAccessLists reports whether the Team page offers ref: an option of the
// invitation's project, and the ref shown as code in a person's sheet or
// the option's text.
func dashAccessLists(team, ref string) bool {
	return strings.Contains(team, `<option value="`+ref+`">`) && strings.Contains(team, "("+ref+")</option>")
}

var (
	dashFormRE     = regexp.MustCompile(`(?s)<form .*?</form>`)
	dashSelectedRE = regexp.MustCompile(`<option value="([a-z_]+)" selected>`)
	dashTagRE      = regexp.MustCompile(`<[^>]*>`)
	dashRowRE      = regexp.MustCompile(`(?s)<tr data-find=.*?</tr>`)
	dashSpaceRE    = regexp.MustCompile(`\s+`)
)

// dashAccessMember is the role the Team page's sheet of sub has selected for
// ref ("" for No access, or when the page has no sheet of sub).
func dashAccessMember(team, ref, sub string) string {
	for _, f := range dashFormRE.FindAllString(team, -1) {
		if strings.Contains(f, `name="ref" value="`+ref+`"`) && strings.Contains(f, `name="subject" value="`+sub+`"`) &&
			strings.Contains(f, `<select name="role"`) {
			if m := dashSelectedRE.FindStringSubmatch(f); m != nil && m[1] != "none" {
				return m[1]
			}
			return ""
		}
	}
	return ""
}

// dashTeamRow is the text of the Team page's row of a person or invitation
// shown as label (an e-mail, or the subject of a person without one), ""
// when none. Tags are lowered as the page writes them (its style uppers
// them).
func dashTeamRow(team, label string) string {
	for _, r := range dashRowRE.FindAllString(team, -1) {
		if strings.Contains(r, "<bdi>"+label+"</bdi>") || strings.Contains(r, "<code>"+label+"</code>") {
			return strings.TrimSpace(dashSpaceRE.ReplaceAllString(html.UnescapeString(dashTagRE.ReplaceAllString(r, " ")), " "))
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

// dashPageToken is the token of the Team page's forms.
func dashPageToken(t testing.TB, team string) string {
	t.Helper()
	m := regexp.MustCompile(`name="token" value="([^"]+)"`).FindStringSubmatch(team)
	if m == nil {
		t.Fatalf("the Team page has no form token: %s", brief(team))
	}
	return m[1]
}

// dashAdminPost posts form to the Team page's address with the session,
// as the page's own forms do, and returns the answer.
func dashAdminPost(t testing.TB, session *http.Cookie, form url.Values, h ...string) *http.Response {
	t.Helper()
	si := dash(t, "_", session)
	return dashDo(t, si.H1, "POST", si.Origin+"/-/admin/member", form.Encode(), h...)
}

// dashDone is the outcome code of a 303 the Team page's forms answer, ""
// for any other answer.
func dashDone(r *http.Response) string {
	loc := r.Header.Get("Location")
	if r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/team?done=") {
		return ""
	}
	return strings.TrimPrefix(loc, "/team?done=")
}

// dashAdminCLI runs supapace dashboard admin VERB --subject sub.
func dashAdminCLI(t testing.TB, verb, sub string) (string, int) {
	t.Helper()
	return cli(t, "dashboard", "admin", verb, "--subject", sub)
}

// dashChange posts one member change as a person's sheet does (the issuer
// and the subject) and expects outcome want (granted, changed, removed) or
// pending, then waits until the daemon's store holds role ("" none) for sub
// on ref.
func dashChange(t testing.TB, admin *http.Cookie, token, ref, sub, role, want, stored string) {
	t.Helper()
	form := url.Values{"token": {token}, "ref": {ref}, "issuer": {issuer(t).Iss}, "subject": {sub}, "role": {role}}
	r := dashAdminPost(t, admin, form)
	shown := func(b string) bool { return dashAccessMember(b, ref, sub) == stored }
	switch done := dashDone(r); {
	case done == want:
		// The gateway takes the change in before it answers: the page the
		// answer sends to shows the notice and the person's sheet as changed.
		si := dash(t, "_", admin)
		page := dashDo(t, si.H1, "GET", si.Origin+r.Header.Get("Location"), "", "Accept", "text/html")
		body := string(bodyOf(page))
		if page.StatusCode != http.StatusOK || !strings.Contains(body, `role="status">`+dashDoneNotice[want]) {
			t.Errorf("the page after %s: %s, no notice %q: %s", want, describe(page), dashDoneNotice[want], brief(body))
		}
		if strings.Contains(want, "_key") && (!strings.Contains(body, dashKeyStaysValid) || !strings.Contains(body, dashRotateServiceCmd)) {
			t.Errorf("the page after %s does not say the service key stays valid (%q) and how to rotate it (%q)", want, dashKeyStaysValid, dashRotateServiceCmd)
		}
		if db := strings.HasSuffix(want, "_db"); db != strings.Contains(body, dashDBKept) || db && !strings.Contains(body, dashDBResetHint) {
			t.Errorf("the page after %s: says the database password stays valid %v, want %v (with %q)", want, strings.Contains(body, dashDBKept), db, dashDBResetHint)
		}
		if !shown(body) {
			t.Errorf("the page after %s shows %s on %s as %q at once, want %q", want, sub, ref, dashAccessMember(body, ref, sub), stored)
		}
	case strings.HasPrefix(done, "pending"):
		t.Logf("%s of %s on %s: %s", role, sub, ref, done)
		inForceWithin(t, dashRound)
		dashTeamUntil(t, "the person's sheet after a pending change", admin, shown)
	default:
		t.Fatalf("%s of %s on %s: %s, Location %q; want 303 to /team?done=%s", role, sub, ref, describe(r), r.Header.Get("Location"), want)
	}
	if got := dashRole(t, ref, issuer(t).Iss, sub); got != stored {
		t.Fatalf("%s of %s on %s: the store holds %q, want %q", role, sub, ref, got, stored)
	}
}

// A developer's exit keeps the project's service key valid; the Team page's
// notice and the CLI's answer say so and name the rotation.
const (
	dashKeyStaysValid    = "stays valid"
	dashRotateServiceCmd = "supapace project rotate-key"
)

// dashDoneNotice is the first sentence of the page's notice of an outcome.
var dashDoneNotice = func() map[string]string {
	m := map[string]string{"granted": "Access granted.", "changed": "Role changed.", "removed": "Access removed.",
		"changed_key": "Role changed.", "removed_key": "Access removed.", "pending": "The change is recorded.", "pending_key": "The change is recorded.",
		"invited": "Invitation saved.", "cancelled": "Invitation cancelled.", "not_member": "That person is not a member of that project",
		"invalid": "That request was not valid."}
	for _, c := range []string{"changed", "removed", "pending", "changed_key", "removed_key", "pending_key"} {
		m[c+"_db"] = m[c]
	}
	return m
}()

// dashDBKept is what an outcome with "_db" adds: the database password the
// person knew stays valid, and how an owner changes it.
const (
	dashDBKept      = "The database password this person knew stays valid"
	dashDBResetHint = "Reset database password"
)

// dashDB is code as the Team page answers a change that keeps the postgres
// password of a member who no longer uses it: with "_db" on a node with a
// pooler (where that password is issued), code itself otherwise.
func dashDB(t testing.TB, code string) string {
	t.Helper()
	if poolerLabel(t) != "" {
		return code + "_db"
	}
	return code
}

// TestDash28_AdminAccess: an admin grants, changes and removes a person's
// access from the Team page's forms (by subject, as a person's sheet posts);
// every refusal changes nothing.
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

	t.Log("1. not yet an admin: /team sends to /, no Team link, form-action 'none', a post is refused")
	r := dashProjectPage(t, admin)
	if body := string(bodyOf(r)); strings.Contains(body, `href="/team"`) || strings.Contains(body, "<form") {
		t.Fatalf("the page of a person who is not an admin links the Team page or holds a form: %s", brief(body))
	}
	if csp := r.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'none'") {
		t.Errorf("the page of a person who is not an admin: policy %q, want form-action 'none'", csp)
	}
	if r := dashTeam(t, admin); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/" {
		t.Errorf("/team for a person who is not an admin: %s, Location %q; want 303 to /", describe(r), r.Header.Get("Location"))
	}
	grant := url.Values{"token": {dashFormToken(admin)}, "ref": {S.Ref}, "subject": {dashGranteeSub}, "role": {"developer"}}
	if r := dashAdminPost(t, admin, grant); r.StatusCode != http.StatusForbidden || dashDone(r) != "" {
		t.Errorf("a grant by a person who is not an admin: %s, want 403", describe(r))
	}
	if role := dashRole(t, S.Ref, iss, dashGranteeSub); role != "" {
		t.Fatalf("a refused grant made %s a %s", dashGranteeSub, role)
	}

	t.Log("2. the operator names the admin: the Team page offers every project and shows its members")
	if out, code := dashAdminCLI(t, "add", dashAdminSub); code != 0 {
		t.Fatalf("dashboard admin add: exit %d: %s", code, brief(out))
	}
	if out, code := cli(t, "dashboard", "admin", "list"); code != 0 || !strings.Contains(out, `"subject":"`+dashAdminSub+`"`) {
		t.Fatalf("dashboard admin list: exit %d: %s", code, brief(out))
	}
	team := dashTeamUntil(t, "the Team page after admin add", admin, func(b string) bool { return b != "" })
	for _, ref := range []string{A.Ref, B.Ref, S.Ref} {
		if !dashAccessLists(team, ref) {
			t.Errorf("the Team page does not offer project %s", ref)
		}
	}
	for _, m := range []struct{ ref, sub, role string }{
		{A.Ref, dashOwnerA, "owner"}, {A.Ref, dashDeveloperA, "developer"}, {A.Ref, dashReadOnlyA, "read_only"}, {B.Ref, dashOwnerB, "owner"},
	} {
		if got := dashAccessMember(team, m.ref, m.sub); got != m.role {
			t.Errorf("the Team page shows %s on %s as %q, want %q", m.sub, m.ref, got, m.role)
		}
	}
	body := string(bodyOf(dashProjectPage(t, admin)))
	if dashCard(body, S.Ref) != "" || dashCard(body, A.Ref) != "" {
		t.Error("the admin's own list shows a project it is not a member of")
	}
	if !strings.Contains(body, `href="/team"`) || strings.Contains(body, "<form") {
		t.Errorf("the admin's project page: a Team link %v, a form %v; want the link and no form",
			strings.Contains(body, `href="/team"`), strings.Contains(body, "<form"))
	}
	if csp := dashTeam(t, admin).Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self'") {
		t.Errorf("the admin's Team page: policy %q, want form-action 'self'", csp)
	}
	token := dashPageToken(t, team)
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
	if r := dashTeam(t, grantee); r.StatusCode != http.StatusSeeOther {
		t.Errorf("the grantee, not an admin, is served the Team page: %s", describe(r))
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
	// A developer lowered: the notice says the key they could read stays valid.
	dashChange(t, admin, token, S.Ref, dashGranteeSub, "read_only", dashDB(t, "changed_key"), dashcfg.RoleReadOnly)
	if got := dashCard(string(bodyOf(dashProjectPage(t, grantee))), S.Ref); got != "Read-only" {
		t.Errorf("the grantee's page after the change shows the project as %q, want Read-only", got)
	}
	dashWritesRefused(t, S, open)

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
		dashRefusedOrigins(t, admin, S.Ref, form)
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

	t.Log("8. the operator removes the admin: /team sends to /, the next post is refused")
	if out, code := dashAdminCLI(t, "remove", dashAdminSub); code != 0 {
		t.Fatalf("dashboard admin remove: exit %d: %s", code, brief(out))
	}
	dashTeamUntil(t, "the Team page after admin remove", admin, func(b string) bool { return b == "" })
	if r := dashTeam(t, admin); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/" {
		t.Errorf("/team for a removed admin: %s, Location %q; want 303 to /", describe(r), r.Header.Get("Location"))
	}
	r = dashAdminPost(t, admin, url.Values{"token": {token}, "ref": {S.Ref}, "subject": {dashGranteeSub}, "role": {"developer"}})
	if done := dashDone(r); r.StatusCode != http.StatusForbidden && done != "not_admin" {
		t.Errorf("a grant by a removed admin: %s, Location %q; want 403 or done=not_admin", describe(r), r.Header.Get("Location"))
	}
	if role := dashRole(t, S.Ref, iss, dashGranteeSub); role != "" {
		t.Errorf("a removed admin's grant made the person a %s", role)
	}
}

// dashWritesRefused waits until a read-only member's statement no longer
// writes on S (TestDash03_ReadOnly), and checks that it still reads.
func dashWritesRefused(t testing.TB, S Project, open *http.Cookie) {
	t.Helper()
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
}

// dashRefusedOrigins posts form as the admin from another site, from
// ref's origin, as a same-origin request that says cross-site, and with
// neither Origin nor fetch metadata: each is refused 403.
func dashRefusedOrigins(t *testing.T, admin *http.Cookie, ref string, form url.Values) {
	t.Helper()
	S := dash(t, ref)
	for name, h := range map[string][]string{
		"another_site":           {"Origin", "https://elsewhere.example.test", "Sec-Fetch-Site", "cross-site"},
		"a_project_origin":       {"Origin", S.Origin, "Sec-Fetch-Site", "same-site"},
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
}

// TestDash28_AdminAccess_Browser: in each engine an admin who is a member of
// no project grants a person who has signed in before by e-mail from the
// invitation sheet, changes and removes that access from the person's sheet,
// each answer's page showing the change without a reload; the page's script,
// style and fonts load under its policy; the admin's log-out is recorded,
// and a copy of the old session cookie is refused.
func TestDash28_AdminAccess_Browser(t *testing.T) {
	e := dashBrowserEnv(t)
	C := fixtureScratch(t)
	for _, engine := range dashEngines {
		t.Run(engine, func(t *testing.T) { dashPaceFull(); dashAdminEngine(t, e, C.Ref, engine) })
	}
}

// dashFormOf is a page expression: the form of ref for sub (a person's
// sheet's row), undefined when the page has none.
func dashFormOf(ref, sub string) string {
	return `[...document.forms].find(f => f.elements.ref && f.elements.ref.value === ` + dashJS(ref) +
		` && f.elements.subject && f.elements.subject.value === ` + dashJS(sub) + `)`
}

// dashPick sets a select's value as a person's choice does, and returns the
// chosen option's text.
func dashPick(sel, value string) dashStep {
	return dashStep{"op": "eval", "expr": `(s => { s.value = ` + dashJS(value) + `; s.dispatchEvent(new Event("change", {bubbles: true})); return s.selectedOptions[0].textContent })(` + sel + `)`}
}

// dashRowExpr is a page expression: the text of the Team page's row that
// shows label, "" when none.
func dashRowExpr(label string) string {
	return `(r => r ? r.innerText.replace(/\s+/g, " ").trim() : "")([...document.querySelectorAll("tr[data-find]")].find(r => [...r.querySelectorAll("bdi, code")].some(e => e.textContent === ` + dashJS(label) + `)))`
}

func dashAdminEngine(t *testing.T, e *dashEnv, ref, engine string) {
	defer e.explain(t, time.Now())
	admin, grantee := "dash-browser-admin-"+engine+"-"+dashRun, "dash-browser-grantee-"+engine+"-"+dashRun
	mail := dashEmail(grantee)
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
	// The grantee has signed in once: the node knows the address, and a
	// grant to it is made at once.
	signIn(t, "_", grantee)
	// The gateway reads the pushed file once a second: the browser opens the
	// page once the admin's own client is served it.
	dashTeamUntil(t, "the Team page after admin add", signIn(t, "_", admin), func(b string) bool { return b != "" })
	e.iss.SetSubject(t, admin)
	t.Cleanup(func() { e.iss.SetSubject(t, dashOwnerA) })

	team := "https://" + e.signIn + "/team"
	form := dashFormOf(ref, grantee)
	// state is what a person sees of the change: the notice, the role the
	// grantee's sheet has selected for ref ("" when the person is not
	// listed), the grantee's row, and the address.
	state := dashStep{"op": "eval", "expr": `JSON.stringify({notice: (n => n ? n.textContent : "")(document.querySelector('[role="status"]')),` +
		` role: (f => f ? f.elements.role.value : "")(` + form + `), row: ` + dashRowExpr(mail) + `, url: location.pathname + location.search + location.hash})`}
	manage := dashClick(0, `tr:has(bdi:text-is(`+dashJS(mail)+`)) a:has-text("Manage access")`)
	save := dashClick(0, `.sheet:target form:has(input[name="ref"][value="`+ref+`"]) button`)

	var b dashScript
	b.add(dashGoto(e.picker()), dashWait(e.picker()), dashSecure(0), dashClick(0, `nav.side a[href="/team"]`), dashWait(team))
	page := b.add(dashStep{"op": "eval", "expr": `JSON.stringify({heading: document.querySelector("h1").textContent,` +
		` search: (q => !!q && !q.hidden && getComputedStyle(q).display !== "none")(document.getElementById("q")),` +
		` margin: getComputedStyle(document.body).marginTop, logout: [...document.querySelectorAll('a[href="/-/auth/logout"]')].map(a => a.textContent).join("|")})`})
	// The body, heading and code fonts load, and a heading and a project's ref use them
	// (an engine may quote a family name with a space; WebKit does not).
	font := b.add(dashStep{"op": "eval", "expr": `Promise.all(["14px Inter", "500 24px Manrope", '12px "Source Code Pro"'].map(f => document.fonts.load(f)))` +
		`.then(ls => JSON.stringify({loaded: ls.map(l => l.length > 0 && l.every(f => f.status === "loaded")),` +
		` heading: getComputedStyle(document.querySelector("h1")).fontFamily.split(",")[0],` +
		` ref: (c => c ? getComputedStyle(c).fontFamily.split(",")[0].replace(/"/g, "") : "")(document.querySelector(".pn code"))}))`})
	// Grant: the invitation sheet, the project, the e-mail, the role, the button.
	b.add(dashClick(0, `a:has-text("Invite member")`), dashWaitHas("/team#invite"))
	option := b.add(dashPick(`document.querySelector('#invite select[name="ref"]')`, ref))
	b.add(dashStep{"op": "fill", "selector": `#invite input[name="email"]`, "value": mail})
	b.add(dashClick(0, `#invite label.rc:has-text("Developer")`))
	b.add(dashClick(0, `#invite button:text-is("Send invitation")`), dashWaitHas(team+"?done=granted"))
	granted := b.add(state)
	// Change the role from the person's sheet.
	b.add(manage, dashPick(`(`+form+`).elements.role`, "read_only"), save, dashWaitHas(team+"?done=changed"))
	changed := b.add(state)
	// Remove: No access, Save.
	b.add(manage, dashPick(`(`+form+`).elements.role`, "none"), save, dashWaitHas(team+"?done=removed"))
	removed := b.add(state)
	errs := b.add(dashStep{"op": "errors"})
	// Log out, keeping a copy of the cookies held before.
	before := b.add(dashCookies())
	b.add(dashClick(0, `a[href="/-/auth/logout"]`), dashWaitHas("https://"+e.signIn+"/-/auth/signed-out?o="))
	out := b.add(dashText())
	after := b.add(dashCookies())
	r := e.scene(t, engine, true, b.s...)

	var p struct {
		Heading, Margin, Logout string
		Search                  bool
	}
	json.Unmarshal([]byte(dashStr(r.Steps[page])), &p)
	if p.Heading != "Team" {
		t.Errorf("the admin's Team page has no Team heading: %+v", p)
	}
	if !p.Search {
		t.Error("the filter box is hidden: the page's script did not run")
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
		t.Errorf("the invitation's option for %s reads %q, want the name and (ref)", ref, got)
	}
	type seen struct{ Notice, Role, Row, URL string }
	read := func(i int) seen {
		var s seen
		json.Unmarshal([]byte(dashStr(r.Steps[i])), &s)
		return s
	}
	for _, c := range []struct {
		name, notice, role, row string
		i                       int
	}{
		{"granted", "Access granted.", "developer", "Developer · " + scratchName, granted},
		{"changed", "Role changed.", "read_only", "Read-only · " + scratchName, changed},
		{"removed", "Access removed.", "", "", removed},
	} {
		s := read(c.i)
		if !strings.HasPrefix(s.Notice, c.notice) || s.Role != c.role || (c.row == "") != (s.Row == "") || !strings.Contains(s.Row, c.row) {
			t.Errorf("%s: the page shows %+v; want the notice %q, the sheet's role %q, the row with %q", c.name, s, c.notice, c.role, c.row)
		}
		if !strings.HasPrefix(s.URL, "/team?done=") || strings.Contains(s.URL, "#") {
			t.Errorf("%s: the page is at %q, want /team?done=… with no sheet open", c.name, s.URL)
		}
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
	old := dashDo(t, si.H1, "GET", si.Origin+"/team", "", "Accept", "text/html")
	if dashTeamOf(old) != "" {
		t.Errorf("the copy of the old session on the Team page: %s, want it refused", describe(old))
	}
	post := dashDo(t, si.H1, "POST", si.Origin+"/-/admin/member",
		url.Values{"token": {dashFormToken(session)}, "ref": {ref}, "email": {mail}, "role": {"owner"}}.Encode())
	if post.StatusCode == http.StatusSeeOther || dashDone(post) != "" {
		t.Errorf("a post with the copy of the old session: %s, Location %q; want it refused", describe(post), post.Header.Get("Location"))
	}
	if got := dashRole(t, ref, iss, grantee); got != "" {
		t.Errorf("a post with the copy of the old session made %s a %s", grantee, got)
	}
}
