//go:build reach && dash

package reach

// The Team page and invitations by e-mail, as people use them: the operator
// names an admin by the address of a sign-in; the admin invites an address
// the node has never seen, and the invitation is applied when that person
// first signs in; a known address is granted at once; roles are changed and
// removed from the person's sheet; an invitation is cancelled; refusals
// change nothing; a person whose sign-in states no e-mail is shown by
// subject; an invitation outlives a restart of the daemon.

import (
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

// dashApplyBound is how long an invited person's page may take to list the
// project after their first sign-in.
const dashApplyBound = 20 * time.Second

// dashCLIAll runs the supapace CLI and returns its stdout, stderr and exit
// status.
func dashCLIAll(t testing.TB, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	r, err := run(cliTimeout, nil, append([]string{cliBin}, args...)...)
	if err != nil {
		t.Fatalf("supapace %s: %v", strings.Join(args[:min(2, len(args))], " "), err)
	}
	return r.stdout, r.stderr, r.code
}

// dashDBKnows is what the sheet says an owner's or a developer's lower role
// or removal leaves of the database password.
const dashDBKnows = "The database password this person knows stays valid"

// dashCostOf is the text of the sheet's cost entry of role (Owner, Developer,
// Read-only), "" when there is none.
func dashCostOf(page, role string) string {
	_, after, ok := strings.Cut(page, `<div class="cost">`)
	if !ok {
		return ""
	}
	_, dd, ok := strings.Cut(after, "<dt>"+role+"</dt><dd>")
	if !ok {
		return ""
	}
	dd, _, _ = strings.Cut(dd, "</dd>")
	return html.UnescapeString(dd)
}

// dashInvites is supapace member invites REF: role by e-mail.
func dashInvites(t testing.TB, ref string) map[string]string {
	t.Helper()
	out, code := cli(t, "member", "invites", ref)
	if code != 0 {
		t.Fatalf("member invites %s: exit %d: %s", ref, code, brief(out))
	}
	var d struct {
		Invites []struct{ Email, Role string }
	}
	decode(t, "member invites", out, &d)
	m := map[string]string{}
	for _, in := range d.Invites {
		m[in.Email] = in.Role
	}
	return m
}

// dashByEmail posts a change by e-mail as the invitation sheet and an
// invitation's cancel button do.
func dashByEmail(t testing.TB, admin *http.Cookie, token, ref, email, role string) *http.Response {
	t.Helper()
	return dashAdminPost(t, admin, url.Values{"token": {token}, "ref": {ref}, "email": {email}, "role": {role}})
}

// dashExpect checks that r is the 303 of outcome want and returns the Team
// page it sends to, which must carry want's notice.
func dashExpect(t testing.TB, admin *http.Cookie, what string, r *http.Response, want string) string {
	t.Helper()
	if got := dashDone(r); got != want {
		t.Fatalf("%s: %s, Location %q; want 303 to /team?done=%s", what, describe(r), r.Header.Get("Location"), want)
	}
	si := dash(t, "_", admin)
	body := dashTeamOf(dashDo(t, si.H1, "GET", si.Origin+r.Header.Get("Location"), "", "Accept", "text/html"))
	if !strings.Contains(body, `role="status">`+dashDoneNotice[want]) {
		t.Errorf("%s: the page it sends to has no notice %q: %s", what, dashDoneNotice[want], brief(body))
	}
	return body
}

// dashListedWithin fetches the person's project page until it lists ref as
// role, within d, and returns how long that took and how many fetches
// (reloads) it needed; it fails the test with the last page otherwise.
func dashListedWithin(t testing.TB, who string, session *http.Cookie, ref, role string, d time.Duration) (time.Duration, int) {
	t.Helper()
	start := time.Now()
	for n := 1; ; n++ {
		body := string(bodyOf(dashProjectPage(t, session)))
		if got := dashCard(body, ref); got == role {
			return time.Since(start), n
		} else if time.Since(start) > d {
			t.Fatalf("%s's page does not list %s as %s within %v (%d fetches): it shows %q; the page: %s", who, ref, role, d, n, got, brief(dashPlain(body)))
		}
		time.Sleep(250 * time.Millisecond)
	}
}

var dashStyleRE = regexp.MustCompile(`(?s)<(style|script)>.*?</(style|script)>`)

// dashPlain is a page's text: style, script and tags removed, spaces folded.
func dashPlain(body string) string {
	body = dashStyleRE.ReplaceAllString(body, " ")
	return strings.TrimSpace(dashSpaceRE.ReplaceAllString(dashTagRE.ReplaceAllString(body, " "), " "))
}

// TestDash29_Team: the Team page and invitations by e-mail over HTTP, as the
// pages' own forms post.
func TestDash29_Team(t *testing.T) {
	needDash(t)
	P := scratchServed(t)
	iss := issuer(t).Iss
	gatewayHasIssuer(t, "_")
	who := func(x string) string { return "reach-team-" + x + "-" + dashRun }
	subA, subB, subC, subD, subE, subF, subN := who("a"), who("b"), who("c"), who("d"), who("e"), who("f"), who("n")
	mailA, mailB, mailC, mailD, mailF, mailN := dashEmail(subA), dashEmail(subB), dashEmail(subC), dashEmail(subD), dashEmail(subF), dashEmail(subN)
	t.Cleanup(func() { dashAdminCLI(t, "remove", subA) })
	access := func(role string) string { // a row's access chip, as the page's text has it
		return map[string]string{"owner": "Owner", "developer": "Developer", "read_only": "Read-only"}[role] + " · " + scratchName
	}

	t.Log("a. the operator names A by e-mail: refused before A signs in, then A's row is shown with YOU and ADMIN")
	// The CLI's error is its one JSON document, on stdout.
	if e, _, code := dashCLIAll(t, "dashboard", "admin", "add", "--email", mailA); code == 0 || !strings.Contains(e, "nobody has signed in") {
		t.Fatalf("dashboard admin add --email of an address never signed in: exit %d: %s; want an error that the person has not signed in", code, brief(e))
	} else {
		t.Logf("RECORD admin add before sign-in: exit %d: %s", code, strings.TrimSpace(e))
	}
	A := signIn(t, "_", subA)
	if out, code := cli(t, "dashboard", "admin", "add", "--email", mailA); code != 0 {
		t.Fatalf("dashboard admin add --email after the sign-in: exit %d: %s", code, brief(out))
	}
	if out, code := cli(t, "dashboard", "admin", "list"); code != 0 || !strings.Contains(out, `"email":"`+mailA+`"`) {
		t.Errorf("dashboard admin list does not carry A's e-mail: exit %d: %s", code, brief(out))
	}
	team := dashTeamUntil(t, "A's Team page", A, func(b string) bool { return b != "" })
	if row := dashTeamRow(team, mailA); !strings.Contains(row, "you") || !strings.Contains(row, "admin") || strings.Contains(row, subA) {
		t.Errorf("A's own row: %q; want the e-mail with YOU and ADMIN, no subject", row)
	}
	if !strings.Contains(team, "Signed in as <bdi>"+mailA+"</bdi>") {
		t.Errorf("the Team page's header does not name A by e-mail")
	}
	if strings.Contains(dashPlain(team), subA) {
		t.Errorf("A's subject is shown on the Team page")
	}
	if p := string(bodyOf(dashProjectPage(t, A))); strings.Contains(p, "<form") || strings.Contains(dashPlain(p), subA) {
		t.Errorf("A's project page holds a form or shows A's subject: %s", brief(dashPlain(p)))
	}
	token := dashPageToken(t, team)

	t.Log("b. A invites B's address, never seen, as developer on P")
	body := dashExpect(t, A, "the invitation of B", dashByEmail(t, A, token, P.Ref, mailB, "developer"), "invited")
	if row := dashTeamRow(body, mailB); !strings.Contains(row, "invited") || !strings.Contains(row, access("developer")) || !strings.Contains(row, "Invitation expires") {
		t.Errorf("B's invitation row: %q", row)
	} else {
		t.Logf("RECORD the invitation row: %q", row)
	}
	if got := dashInvites(t, P.Ref)[mailB]; got != dashcfg.RoleDeveloper {
		t.Errorf("member invites lists B as %q, want developer", got)
	}
	_, invOut, _ := dashCLIAll(t, "member", "invites", P.Ref)
	t.Logf("RECORD member invites: %s", strings.TrimSpace(invOut))
	if got := dashRole(t, P.Ref, iss, subB); got != "" {
		t.Errorf("B is a %s of P before signing in", got)
	}

	t.Log("c. B signs in for the first time: B's page lists P within seconds, B's dashboard opens")
	t0 := time.Now()
	B := signIn(t, "_", subB)
	t1 := time.Now()
	first := string(bodyOf(dashProjectPage(t, B)))
	t.Logf("RECORD B's first page, %v after the sign-in ended (the sign-in took %v): listed %q; text: %s",
		time.Since(t1).Round(time.Millisecond), t1.Sub(t0).Round(time.Millisecond), dashCard(first, P.Ref), brief(dashPlain(first)))
	_, n := dashListedWithin(t, "B", B, P.Ref, "Developer", dashApplyBound)
	t.Logf("RECORD B's page listed P as Developer %v after the sign-in ended, at fetch %d after the first page (each fetch a reload)",
		time.Since(t1).Round(time.Millisecond), n)
	gatewayHasIssuer(t, P.Ref)
	open := signIn(t, P.Ref, subB)
	for deadline := time.Now().Add(pushBound); ; time.Sleep(100 * time.Millisecond) {
		code, b := door(t, P.Ref, open, "select 1 as reach_ok")
		if code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("B's dashboard of P: %d %s", code, brief(b))
		}
	}
	team = dashTeamUntil(t, "B's row in place of the invitation", A, func(b string) bool {
		r := dashTeamRow(b, mailB)
		return strings.Contains(r, access("developer")) && !strings.Contains(r, "invited")
	})
	// The applied invitation leaves the Team page as it leaves the store: the
	// push that carries the member's row is followed by the one without the
	// invitation, and the gateway reads a pushed file within a second.
	for start := time.Now(); ; time.Sleep(250 * time.Millisecond) {
		b := dashTeamOf(dashTeam(t, A))
		if b != "" && !strings.Contains(b, `name="email" value="`+mailB+`"`) {
			t.Logf("RECORD the applied invitation left the Team page %v after B's row was there", time.Since(start).Round(time.Millisecond))
			break
		}
		if time.Since(start) > pushBound {
			t.Errorf("%v after B's row was on the Team page the page still lists B's applied invitation, with its Cancel invitation button,"+
				" while member invites lists none", pushBound)
			break
		}
	}
	if _, ok := dashInvites(t, P.Ref)[mailB]; ok {
		t.Errorf("member invites still lists B after B's sign-in")
	}

	t.Log("d. A grants C, who has signed in before, by e-mail in mixed case: granted at once")
	C := signIn(t, "_", subC)
	if got := dashCard(string(bodyOf(dashProjectPage(t, C))), P.Ref); got != "" {
		t.Fatalf("C's page lists P before the grant, as %q", got)
	}
	local, domain, _ := strings.Cut(mailC, "@")
	mixed := strings.ToUpper(local[:1]) + local[1:] + "@" + strings.ToUpper(domain)
	body = dashExpect(t, A, "the grant to C ("+mixed+")", dashByEmail(t, A, token, P.Ref, mixed, "read_only"), "granted")
	if got := dashRole(t, P.Ref, iss, subC); got != dashcfg.RoleReadOnly {
		t.Errorf("after the grant to %s the store holds C as %q, want read_only", mixed, got)
	}
	if _, ok := dashInvites(t, P.Ref)[mailC]; ok {
		t.Errorf("a grant to a known address wrote an invitation")
	}
	if row := dashTeamRow(body, mailC); !strings.Contains(row, access("read_only")) {
		t.Errorf("C's row after the grant: %q", row)
	}
	took, n := dashListedWithin(t, "C", C, P.Ref, "Read-only", pushBound)
	t.Logf("RECORD C's page listed P %v after the grant's answer, at fetch %d", took.Round(time.Millisecond), n)

	t.Log("e. from B's sheet: read-only, then No access")
	if got := dashAccessMember(team, P.Ref, subB); got != dashcfg.RoleDeveloper {
		t.Errorf("B's sheet selects %q for P, want developer", got)
	}
	if !strings.Contains(team, "Manage access — "+mailB+"</h2>") {
		t.Errorf("B's sheet is not titled by B's e-mail")
	}
	// What a lower role or a removal does, before the change: the database
	// password an owner or a developer knows stays valid; the read-only
	// login's is replaced.
	for role, want := range map[string]string{"Owner": dashDBKnows, "Developer": dashDBKnows, "Read-only": "The read-only database password is replaced"} {
		if dd := dashCostOf(team, role); !strings.Contains(dd, want) || role != "Read-only" && (strings.Contains(dd, "database password is replaced") || !strings.Contains(dd, dashDBResetHint)) {
			t.Errorf("the sheet's cost of %s reads %q, want %q", role, dd, want)
		}
	}
	dashChange(t, A, token, P.Ref, subB, "read_only", dashDB(t, "changed_key"), dashcfg.RoleReadOnly) // a developer could read the key and knew the password
	dashWritesRefused(t, P, open)
	dashChange(t, A, token, P.Ref, subB, "none", "removed", "")
	refusedWithin(t, P.Ref, open, pushBound)

	t.Log("f. A invites D, then cancels; a second cancel finds nothing")
	dashExpect(t, A, "the invitation of D", dashByEmail(t, A, token, P.Ref, mailD, "owner"), "invited")
	body = dashExpect(t, A, "the cancel of D's invitation", dashByEmail(t, A, token, P.Ref, mailD, "none"), "cancelled")
	if row := dashTeamRow(body, mailD); row != "" {
		t.Errorf("D's row after the cancel: %q", row)
	}
	if got := dashInvites(t, P.Ref); len(got) != 0 {
		t.Errorf("member invites after the cancel: %v, want none", got)
	}
	dashExpect(t, A, "a second cancel of D's invitation", dashByEmail(t, A, token, P.Ref, mailD, "none"), "not_member")

	t.Log("g. refusals: nothing written")
	t.Run("not_an_admin", func(t *testing.T) {
		if r := dashTeam(t, C); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/" {
			t.Errorf("/team for C, not an admin: %s, Location %q; want 303 to /", describe(r), r.Header.Get("Location"))
		}
		if r := dashByEmail(t, C, dashFormToken(C), P.Ref, mailN, "owner"); r.StatusCode != http.StatusForbidden || dashDone(r) != "" {
			t.Errorf("an invitation by C, not an admin: %s, want 403", describe(r))
		}
		if r := dashByEmail(t, C, dashFormToken(C), P.Ref, mailC, "owner"); r.StatusCode != http.StatusForbidden || dashDone(r) != "" {
			t.Errorf("C raising themself by e-mail: %s, want 403", describe(r))
		}
		if got := dashRole(t, P.Ref, iss, subC); got != dashcfg.RoleReadOnly {
			t.Errorf("C's role after the refusals: %q", got)
		}
	})
	t.Run("origin", func(t *testing.T) {
		dashRefusedOrigins(t, A, P.Ref, url.Values{"token": {token}, "ref": {P.Ref}, "email": {mailN}, "role": {"developer"}})
	})
	t.Run("email_and_subject", func(t *testing.T) {
		form := url.Values{"token": {token}, "ref": {P.Ref}, "email": {mailN}, "subject": {subN}, "role": {"developer"}}
		if r := dashAdminPost(t, A, form); dashDone(r) != "invalid" {
			t.Errorf("e-mail and subject together: %s, Location %q; want done=invalid", describe(r), r.Header.Get("Location"))
		}
	})
	t.Run("invalid_email", func(t *testing.T) {
		for _, e := range []string{"not-an-address", "@reach.test", "x@", "two@at@reach.test", "space in@reach.test", "", strings.Repeat("x", 250) + "@reach.test"} {
			if r := dashByEmail(t, A, token, P.Ref, e, "developer"); dashDone(r) != "invalid" {
				t.Errorf("an invitation of %q: %s, Location %q; want done=invalid", e, describe(r), r.Header.Get("Location"))
			}
		}
	})
	if got := dashInvites(t, P.Ref); len(got) != 0 {
		t.Errorf("member invites after the refusals: %v, want none", got)
	}
	if got := dashRole(t, P.Ref, iss, subN); got != "" {
		t.Errorf("the refusals made N a %s", got)
	}

	t.Log("h. E, whose sign-in states no e-mail: the subject as before, and on the Team page with the note")
	dashWithoutEmail(t, subE)
	E := signIn(t, "_", subE)
	if p := string(bodyOf(dashProjectPage(t, E))); !strings.Contains(p, `<code id="subject">`+subE+`</code>`) || !strings.Contains(p, "Signed in as <bdi>"+subE+"</bdi>") {
		t.Errorf("E's page does not show E's subject in the header and the footer: %s", brief(dashPlain(p)))
	}
	addMember(t, P.Ref, subE, dashcfg.RoleDeveloper)
	team = dashTeamUntil(t, "E's row", A, func(b string) bool { return strings.Contains(dashTeamRow(b, subE), access("developer")) })
	if row := dashTeamRow(team, subE); !strings.Contains(row, "has not signed in since e-mails are recorded") {
		t.Errorf("E's row: %q; want the subject and the note", row)
	} else {
		t.Logf("RECORD E's row: %q", row)
	}

	t.Log("i. an invitation pending over a restart of the daemon is still applied at the sign-in")
	dashExpect(t, A, "the invitation of F", dashByEmail(t, A, token, P.Ref, mailF, "developer"), "invited")
	restartDaemon(t)
	if got := dashInvites(t, P.Ref)[mailF]; got != dashcfg.RoleDeveloper {
		t.Fatalf("after the restart member invites lists F as %q", got)
	}
	dashTeamUntil(t, "F's invitation after the restart", A, func(b string) bool { return strings.Contains(dashTeamRow(b, mailF), "invited") })
	F := signIn(t, "_", subF)
	took, n = dashListedWithin(t, "F", F, P.Ref, "Developer", dashApplyBound)
	t.Logf("RECORD after the restart F's page listed P %v after the sign-in, at fetch %d", took.Round(time.Millisecond), n)
	if _, ok := dashInvites(t, P.Ref)[mailF]; ok {
		t.Errorf("member invites still lists F after F's sign-in")
	}
}

// TestDash29_Team_Browser: in each engine an admin uses the sidebar (Projects
// and Team, folded and unfolded, the fold kept over a reload), invites an
// address with the sheet's role card, project and e-mail, closes and reopens
// a person's sheet and saves a role there; the page shows e-mails, never a
// subject of a person who has one, and the projects page holds no form.
func TestDash29_Team_Browser(t *testing.T) {
	e := dashBrowserEnv(t)
	C := fixtureScratch(t)
	for _, engine := range dashEngines {
		t.Run(engine, func(t *testing.T) { dashPaceFull(); dashTeamEngine(t, e, C.Ref, engine) })
	}
}

func dashTeamEngine(t *testing.T, e *dashEnv, ref, engine string) {
	defer e.explain(t, time.Now())
	admin, known := "dash-team-admin-"+engine+"-"+dashRun, "dash-team-known-"+engine+"-"+dashRun
	mailAdmin, mailKnown := dashEmail(admin), dashEmail(known)
	invitee := dashEmail("dash-team-invitee-" + engine + "-" + dashRun)
	iss := e.iss.Iss
	t.Cleanup(func() {
		dashAdminCLI(t, "remove", admin)
		cli(t, "member", "uninvite", ref, "--email", invitee)
		if dashRole(t, ref, iss, known) != "" {
			cli(t, "member", "remove", ref, "--subject", known)
		}
	})
	// The admin and the known person have signed in once; the operator names
	// the admin and gives the known person developer, both by e-mail.
	signIn(t, "_", known)
	adminSession := signIn(t, "_", admin)
	if out, code := cli(t, "dashboard", "admin", "add", "--email", mailAdmin); code != 0 {
		t.Fatalf("dashboard admin add --email: exit %d: %s", code, brief(out))
	}
	if _, errOut, code := dashCLIAll(t, "member", "add", ref, "--email", mailKnown, "--role", dashcfg.RoleDeveloper); code != 0 || !strings.Contains(errOut, "granted") {
		t.Fatalf("member add --email of a known person: exit %d: %s", code, brief(errOut))
	}
	dashTeamUntil(t, "the Team page with the known person", adminSession, func(b string) bool {
		return strings.Contains(dashTeamRow(b, mailKnown), "Developer · "+scratchName)
	})
	e.iss.SetSubject(t, admin)
	t.Cleanup(func() { e.iss.SetSubject(t, dashOwnerA) })

	team := "https://" + e.signIn + "/team"
	form := dashFormOf(ref, known)
	nav := `JSON.stringify({fold: document.body.classList.contains("fold"), expanded: document.getElementById("fold").getAttribute("aria-expanded"),` +
		` width: Math.round(document.querySelector("nav.side").getBoundingClientRect().width),` +
		` current: (a => a ? a.textContent : "")(document.querySelector('nav.side a[aria-current="page"]')), path: location.pathname})`
	sheet := `JSON.stringify({hash: location.hash, open: [...document.querySelectorAll(".sheet")].filter(s => getComputedStyle(s).display !== "none").map(s => s.id),` +
		` title: (h => h ? h.textContent : "")(document.querySelector(".sheet:target h2"))})`
	state := dashStep{"op": "eval", "expr": `JSON.stringify({notice: (n => n ? n.textContent : "")(document.querySelector('[role="status"]')),` +
		` invited: ` + dashRowExpr(invitee) + `, known: ` + dashRowExpr(mailKnown) + `, role: (f => f ? f.elements.role.value : "")(` + form + `), url: location.pathname + location.search + location.hash})`}

	var b dashScript
	b.add(dashGoto(e.picker()), dashWait(e.picker()), dashSecure(0))
	projects := b.add(dashStep{"op": "eval", "expr": `JSON.stringify({forms: document.forms.length, text: document.body.innerText})`})
	b.add(dashClick(0, `nav.side a:has-text("Team")`), dashWait(team))
	onTeam := b.add(dashStep{"op": "eval", "expr": nav})
	b.add(dashClick(0, `nav.side a:has-text("Projects")`), dashWait(e.picker()))
	onProjects := b.add(dashStep{"op": "eval", "expr": nav})
	b.add(dashClick(0, `nav.side a:has-text("Team")`), dashWait(team))
	// Fold the sidebar; it stays folded over a reload.
	b.add(dashClick(0, "#fold"), dashStep{"op": "pause", "ms": 400})
	folded := b.add(dashStep{"op": "eval", "expr": nav})
	b.add(dashStep{"op": "reload"}, dashWait(team), dashStep{"op": "pause", "ms": 400})
	reloaded := b.add(dashStep{"op": "eval", "expr": nav})
	text := b.add(dashText())
	font := b.add(dashStep{"op": "eval", "expr": `Promise.all(["14px Inter", "500 24px Manrope", '12px "Source Code Pro"'].map(f => document.fonts.load(f)))` +
		`.then(ls => JSON.stringify(ls.map(l => l.length > 0 && l.every(f => f.status === "loaded"))))`})
	// Invite, folded: the button, a role card, the project, the address.
	b.add(dashClick(0, `a:has-text("Invite member")`), dashWaitHas("/team#invite"))
	inviteOpen := b.add(dashStep{"op": "eval", "expr": sheet})
	b.add(dashClick(0, `#invite label.rc:has-text("Read-only")`))
	b.add(dashPick(`document.querySelector('#invite select[name="ref"]')`, ref))
	b.add(dashStep{"op": "fill", "selector": `#invite input[name="email"]`, "value": invitee})
	b.add(dashClick(0, `#invite button:text-is("Send invitation")`), dashWaitHas(team+"?done=invited"))
	invited := b.add(state)
	// A person's sheet: opened, closed by its close link, opened again, a role saved.
	b.add(dashClick(0, `tr:has(bdi:text-is(`+dashJS(mailKnown)+`)) a:has-text("Manage access")`), dashWaitHas("#p-"))
	personOpen := b.add(dashStep{"op": "eval", "expr": sheet})
	b.add(dashClick(0, ".sheet:target a.x"), dashStep{"op": "pause", "ms": 200})
	closed := b.add(dashStep{"op": "eval", "expr": sheet})
	b.add(dashClick(0, `tr:has(bdi:text-is(`+dashJS(mailKnown)+`)) a:has-text("Manage access")`), dashWaitHas("#p-"))
	b.add(dashPick(`(`+form+`).elements.role`, "read_only"))
	b.add(dashClick(0, `.sheet:target form:has(input[name="ref"][value="`+ref+`"]) button`), dashWaitHas(team+"?done=changed"))
	changed := b.add(state)
	// Unfold.
	b.add(dashClick(0, "#fold"), dashStep{"op": "pause", "ms": 400})
	unfolded := b.add(dashStep{"op": "eval", "expr": nav})
	errs := b.add(dashStep{"op": "errors"})
	r := e.scene(t, engine, true, b.s...)

	var pj struct {
		Forms int
		Text  string
	}
	json.Unmarshal([]byte(dashStr(r.Steps[projects])), &pj)
	if pj.Forms != 0 {
		t.Errorf("the projects page holds %d forms, want none", pj.Forms)
	}
	type navState struct {
		Fold                    bool
		Expanded, Current, Path string
		Width                   int
	}
	navOf := func(i int) navState {
		var n navState
		json.Unmarshal([]byte(dashStr(r.Steps[i])), &n)
		return n
	}
	if n := navOf(onTeam); n.Current != "Team" || n.Path != "/team" || n.Fold {
		t.Errorf("after the Team link: %+v", n)
	}
	if n := navOf(onProjects); n.Current != "Projects" || n.Path != "/" {
		t.Errorf("after the Projects link: %+v", n)
	}
	open := navOf(onTeam).Width
	for name, i := range map[string]int{"folded": folded, "folded, after a reload": reloaded} {
		if n := navOf(i); !n.Fold || n.Expanded != "false" || n.Width >= open {
			t.Errorf("%s: %+v; want folded, aria-expanded false, narrower than %d px", name, n, open)
		}
	}
	if n := navOf(unfolded); n.Fold || n.Expanded != "true" || n.Width != open {
		t.Errorf("unfolded: %+v; want %d px wide", n, open)
	}
	t.Logf("FACT %s: the sidebar is %d px open, %d px folded", engine, open, navOf(folded).Width)
	for _, s := range []string{admin, known} {
		for name, txt := range map[string]string{"the Team page": dashStr(r.Steps[text]), "the projects page": pj.Text} {
			if strings.Contains(txt, s) {
				t.Errorf("%s shows the subject %s of a person with an e-mail", name, s)
			}
		}
	}
	if txt := dashStr(r.Steps[text]); !strings.Contains(txt, mailAdmin) || !strings.Contains(strings.ToUpper(txt), "YOU") {
		t.Errorf("the Team page does not show the admin's e-mail and YOU: %q", brief(txt))
	}
	var loaded []bool
	if json.Unmarshal([]byte(dashStr(r.Steps[font])), &loaded); !slices.Equal(loaded, []bool{true, true, true}) {
		t.Errorf("the page's fonts (Inter, Manrope, Source Code Pro): %v", r.Steps[font])
	}
	type sheetState struct {
		Hash, Title string
		Open        []string
	}
	sheetOf := func(i int) sheetState {
		var s sheetState
		json.Unmarshal([]byte(dashStr(r.Steps[i])), &s)
		return s
	}
	if s := sheetOf(inviteOpen); s.Hash != "#invite" || !slices.Equal(s.Open, []string{"invite"}) || s.Title != "Invite a team member" {
		t.Errorf("the invitation sheet: %+v", s)
	}
	if s := sheetOf(personOpen); !strings.HasPrefix(s.Hash, "#p-") || len(s.Open) != 1 || s.Title != "Manage access — "+mailKnown {
		t.Errorf("the person's sheet: %+v", s)
	}
	if s := sheetOf(closed); len(s.Open) != 0 || (s.Hash != "" && s.Hash != "#") {
		t.Errorf("after the close link: %+v; want no sheet open", s)
	}
	type seen struct{ Notice, Invited, Known, Role, URL string }
	read := func(i int) seen {
		var s seen
		json.Unmarshal([]byte(dashStr(r.Steps[i])), &s)
		return s
	}
	if s := read(invited); !strings.HasPrefix(s.Notice, "Invitation saved.") || !strings.Contains(strings.ToUpper(s.Invited), "INVITED") ||
		!strings.Contains(s.Invited, "Read-only · "+scratchName) {
		t.Errorf("after the invitation: %+v", s)
	}
	if s := read(changed); !strings.HasPrefix(s.Notice, "Role changed.") || s.Role != "read_only" || !strings.Contains(s.Known, "Read-only · "+scratchName) {
		t.Errorf("after Save: %+v", s)
	}
	if es, _ := r.Steps[errs]["errors"].([]any); len(es) != 0 {
		t.Errorf("the page's errors: %v", es)
	}
	if got := dashInvites(t, ref)[invitee]; got != dashcfg.RoleReadOnly {
		t.Errorf("member invites lists the invitee as %q, want read_only", got)
	}
	if got := dashRole(t, ref, iss, known); got != dashcfg.RoleReadOnly {
		t.Errorf("the store holds the known person as %q, want read_only", got)
	}
}
