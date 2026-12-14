package gateway

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/dashtok"
	"github.com/Amphoze/supapace/internal/mailaddr"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// thEmailForm is a change by e-mail of the page's own shape.
func thEmailForm(tok string) string {
	return adminForm(tok, "ref", refB, "email", "new@x.test", "role", "developer")
}

// TestTeamHostile_EmailPost_EarlierCheckWins: with the e-mail form, a post
// failing several checks is refused by the earliest of them, and nothing of
// it reaches the daemon.
func TestTeamHostile_EmailPost_EarlierCheckWins(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	dev := e.sessionOf(t, "_", subOwnerB)
	good := thEmailForm(tok)
	bad := adminForm(tokenOf(dev), "ref", "x", "email", "not-an-address", "role", "admin") // fields bad, token of a non-admin
	pad := func(s string, n int) string { return s + strings.Repeat("&", n-len(s)) }
	set := func(pairs []string, kv ...string) []string {
		out := slices.Clone(pairs)
		for j := 0; j < len(kv); j += 2 {
			found := false
			for i := 0; i < len(out); i += 2 {
				if out[i] == kv[j] {
					out[i+1], found = kv[j+1], true
				}
			}
			if !found {
				out = append(out, kv[j], kv[j+1])
			}
		}
		return out
	}
	drop := func(pairs []string, k string) []string {
		var out []string
		for i := 0; i < len(pairs); i += 2 {
			if pairs[i] != k {
				out = append(out, pairs[i], pairs[i+1])
			}
		}
		return out
	}
	evil := set(sameOrigin(dev), "Origin", "https://evil.test")
	for _, c := range []struct {
		name, method, ct, body string
		pairs                  []string
		status                 int
		text                   string // a part of the refusal's words
	}{
		{"a GET, all else wrong", "GET", "text/plain", pad(bad, 5000), drop(evil, "Cookie"), 405, ""},
		{"PUT", "PUT", "", good, sameOrigin(cookie), 405, ""},
		{"text/plain, from another site, no session", "POST", "text/plain", bad, drop(evil, "Cookie"), 400, ""},
		{"4097 bytes, from another site", "POST", "", pad(good, 4097), evil, 413, ""},
		{"no Origin, no session", "POST", "", bad, drop(drop(sameOrigin(dev), "Origin"), "Cookie"), 403, ""},
		{"Origin null", "POST", "", good, set(sameOrigin(cookie), "Origin", "null"), 403, ""},
		{"Origin of a project host", "POST", "", good, set(sameOrigin(cookie), "Origin", "https://"+dhostA), 403, ""},
		{"same-site", "POST", "", good, set(sameOrigin(cookie), "Sec-Fetch-Site", "same-site"), 403, ""},
		{"cross-site", "POST", "", good, set(sameOrigin(cookie), "Sec-Fetch-Site", "cross-site"), 403, ""},
		{"Sec-Fetch-Site none", "POST", "", good, set(sameOrigin(cookie), "Sec-Fetch-Site", "none"), 403, ""},
		{"no session, the token of a non-admin", "POST", "", bad, drop(sameOrigin(dev), "Cookie"), 401, ""},
		{"a project host's session", "POST", "", good, set(sameOrigin(cookie), "Cookie", e.sessionOf(t, refA, subOwnerA)), 401, ""},
		{"an admin with a non-admin's token and bad fields", "POST", "", bad, sameOrigin(cookie), 403, "not one of this session"},
		{"a non-admin with its own token and bad fields", "POST", "", bad, sameOrigin(dev), 403, "not an admin"},
	} {
		r := post(signInH, adminMemberPath, c.body, c.pairs...)
		r.Method = c.method
		if c.ct != "" {
			r.Header.Set("Content-Type", c.ct)
		}
		w := e.ask(t, r)
		notReached(t, c.name, w, fc, c.status)
		if c.text != "" && !strings.Contains(w.Body.String(), c.text) {
			t.Errorf("%s: not the expected refusal: %s", c.name, w.Body)
		}
		if strings.Contains(w.Body.String(), "new@x.test") || strings.Contains(w.Body.String(), "not-an-address") {
			t.Errorf("%s: the form is echoed", c.name)
		}
	}
	// 4096 bytes are taken.
	if w := e.ask(t, post(signInH, adminMemberPath, pad(good, 4096), sameOrigin(cookie)...)); w.Code != 303 || w.Header().Get("Location") != "/team?done=granted" || fc.n() != 1 {
		t.Errorf("4096 bytes: %d %q %d", w.Code, w.Header().Get("Location"), fc.n())
	}
}

// TestTeamHostile_EmailPost_EndedSessions: an expired session, one logged
// out, and an admin dropped from the file between the page and the post are
// refused before the daemon.
func TestTeamHostile_EmailPost_EndedSessions(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	now := time.Now().Unix()
	expired := sessionCookie + "=" + e.session(t, "_", issuer, subOwnerA, now-40000, 3600)
	loggedOut := sessionCookie + "=" + e.session(t, "_", issuer, subOwnerA, now-60, 3600)
	page := e.teamOf(t, cookie, "")
	if !strings.Contains(page.Body.String(), tok) {
		t.Fatal("no page to start from")
	}
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}}
		f.LoggedOut = []dashfile.LogOut{{Iss: issuer, Sub: subOwnerA, Browser: testBid, NotBefore: now - 5}}
	})
	notReached(t, "expired", e.ask(t, post(signInH, adminMemberPath, thEmailForm(tokenOf(expired)), sameOrigin(expired)...)), fc, 401)
	notReached(t, "logged out", e.ask(t, post(signInH, adminMemberPath, thEmailForm(tokenOf(loggedOut)), sameOrigin(loggedOut)...)), fc, 401)
	e.setTable(t, func(f *dashfile.File) { f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerB}} })
	notReached(t, "no longer an admin", e.ask(t, post(signInH, adminMemberPath, thEmailForm(tok), sameOrigin(cookie)...)), fc, 403)
}

// TestTeamHostile_EmailFields: what the daemon gets of each form by e-mail,
// exactly; a refused form reaches it not at all.
func TestTeamHostile_EmailFields(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	tail := "@x.test"
	max := strings.Repeat("a", mailaddr.MaxBytes-len(tail)) + tail
	raw := func(kv string) string { return "token=" + tok + "&" + kv } // kv is wire-encoded
	q := url.QueryEscape
	sent := func(ref, role, email string) *wakesock.MemberChange {
		return &wakesock.MemberChange{ActorIss: issuer, ActorSub: subOwnerA, Ref: ref, Role: role, Email: email}
	}
	for _, c := range []struct {
		name, body string
		want       *wakesock.MemberChange // nil: invalid
	}{
		{"mixed case", raw("ref=" + refA + "&email=MiXeD.Case%40X.TeSt&role=owner"), sent(refA, "owner", "mixed.case@x.test")},
		{"254 bytes", raw("ref=" + refA + "&email=" + q(max) + "&role=owner"), sent(refA, "owner", max)},
		{"255 bytes", raw("ref=" + refA + "&email=" + q("a"+max) + "&role=owner"), nil},
		{"three bytes", raw("ref=" + refA + "&email=a%40b&role=read_only"), sent(refA, "read_only", "a@b")},
		{"markup and quotes", raw("ref=" + refA + "&email=" + q(`"<a>'`+"`"+tail) + "&role=owner"), sent(refA, "owner", `"<a>'`+"`"+tail)},
		{"a leading space", raw("ref=" + refA + "&email=+a%40x.test&role=owner"), nil},
		{"a trailing space", raw("ref=" + refA + "&email=a%40x.test+&role=owner"), nil},
		{"a leading tab", raw("ref=" + refA + "&email=%09a%40x.test&role=owner"), nil},
		{"a NUL", raw("ref=" + refA + "&email=a%00%40x.test&role=owner"), nil},
		{"a trailing NUL", raw("ref=" + refA + "&email=a%40x.test%00&role=owner"), nil},
		{"CR LF in the e-mail", raw("ref=" + refA + "&email=a%40x.test%0d%0aBcc%3Ab%40x.test&role=owner"), nil},
		{"LF in the e-mail", raw("ref=" + refA + "&email=a%40x.test%0a&role=owner"), nil},
		{"CR LF in the ref", raw("ref=" + refA + "%0d%0a&email=a%40x.test&role=owner"), nil},
		{"CR LF in the role", raw("ref=" + refA + "&email=a%40x.test&role=owner%0d%0a"), nil},
		{"DEL", raw("ref=" + refA + "&email=a%7f%40x.test&role=owner"), nil},
		{"full-width letter", raw("ref=" + refA + "&email=" + q("ａ@x.test") + "&role=owner"), nil},
		{"Cyrillic look-alike", raw("ref=" + refA + "&email=" + q("a@x.tеst") + "&role=owner"), nil},
		{"right-to-left override", raw("ref=" + refA + "&email=" + q("a‮@x.test") + "&role=owner"), nil},
		{"invalid UTF-8", raw("ref=" + refA + "&email=a%ff%40x.test&role=owner"), nil},
		{"no local part", raw("ref=" + refA + "&email=%40x.test&role=owner"), nil},
		{"no domain", raw("ref=" + refA + "&email=a%40&role=owner"), nil},
		{"the e-mail twice, the same", raw("ref=" + refA + "&email=a%40x.test&email=a%40x.test&role=owner"), nil},
		{"the e-mail twice, one empty", raw("ref=" + refA + "&email=&email=a%40x.test&role=owner"), nil},
		{"the e-mail field's name capitalised", raw("ref=" + refA + "&Email=a%40x.test&role=owner"), nil},
		{"e-mail and an empty subject", raw("ref=" + refA + "&email=a%40x.test&subject=&role=owner"), nil},
		{"e-mail and subject, removal", raw("ref=" + refA + "&email=a%40x.test&subject=s&role=none"), nil},
		{"the issuer is not read", raw("ref=" + refA + "&issuer=https%3A%2F%2Fevil.test&email=a%40x.test&role=owner"), sent(refA, "owner", "a@x.test")},
		{"the issuer with CR LF is not read", raw("ref=" + refA + "&issuer=a%0d%0ab&email=a%40x.test&role=owner"), sent(refA, "owner", "a@x.test")},
		{"the issuer with a NUL is not read", raw("ref=" + refA + "&issuer=%00&email=a%40x.test&role=owner"), sent(refA, "owner", "a@x.test")},
		{"the issuer twice", raw("ref=" + refA + "&issuer=x&issuer=x&email=a%40x.test&role=owner"), nil},
		{"role none: a cancel", raw("ref=" + refA + "&email=a%40x.test&role=none"), sent(refA, "", "a@x.test")},
		{"role None", raw("ref=" + refA + "&email=a%40x.test&role=None"), nil},
		{"role none with a space", raw("ref=" + refA + "&email=a%40x.test&role=none+"), nil},
		{"role Owner", raw("ref=" + refA + "&email=a%40x.test&role=Owner"), nil},
		{"role read-only", raw("ref=" + refA + "&email=a%40x.test&role=read-only"), nil},
		{"role admin", raw("ref=" + refA + "&email=a%40x.test&role=admin"), nil},
		{"role empty", raw("ref=" + refA + "&email=a%40x.test&role="), nil},
		{"role absent", raw("ref=" + refA + "&email=a%40x.test"), nil},
		{"ref absent", raw("email=a%40x.test&role=owner"), nil},
		{"ref upper case", raw("ref=" + strings.ToUpper(refA) + "&email=a%40x.test&role=owner"), nil},
		{"ref not of the table", raw("ref=" + refD + "&email=a%40x.test&role=owner"), sent(refD, "owner", "a@x.test")},
		{"an actor in the form", raw("ref=" + refA + "&email=a%40x.test&role=owner&actor_sub=" + subOwnerB), nil},
	} {
		before := fc.n()
		w := e.ask(t, post(signInH, adminMemberPath, c.body, sameOrigin(cookie)...))
		loc := w.Header().Get("Location")
		switch {
		case c.want == nil && w.Code == 400 && fc.n() == before: // a body that does not parse
		case c.want == nil:
			if w.Code != 303 || loc != "/team?done=invalid" || fc.n() != before {
				t.Errorf("%s: %d %q, %d sent", c.name, w.Code, loc, fc.n()-before)
			}
		case w.Code != 303 || loc != "/team?done=granted" || fc.n() != before+1:
			t.Errorf("%s: %d %q, %d sent", c.name, w.Code, loc, fc.n()-before)
		case fc.calls[before] != *c.want:
			t.Errorf("%s: sent %+v, want %+v", c.name, fc.calls[before], *c.want)
		}
	}
	// A CR LF in the token is no token.
	n := fc.n()
	w := e.ask(t, post(signInH, adminMemberPath, "token="+tok+"%0d%0a&ref="+refA+"&email=a%40x.test&role=owner", sameOrigin(cookie)...))
	notReachedSince(t, "CR LF in the token", w, fc, n, 403)
}

// notReachedSince is notReached for a daemon asked n times before.
func notReachedSince(t *testing.T, name string, w *httptest.ResponseRecorder, fc *fakeChanger, n, status int) {
	t.Helper()
	if w.Code != status || w.Header().Get("Location") != "" || fc.n() != n {
		t.Errorf("%s: %d %q, %d sent", name, w.Code, w.Header().Get("Location"), fc.n()-n)
	}
}

// TestTeamHostile_EmailOutcomes: every answer of the daemon to a change by
// e-mail is one code of the closed set, the Location exactly /team?done=
// and that code, and /team shows that code's fixed words.
func TestTeamHostile_EmailOutcomes(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	for _, c := range []struct {
		res  wakesock.MemberResult
		err  error
		done string
	}{
		{wakesock.MemberResult{Result: "invited", InForce: true}, nil, "invited"},
		{wakesock.MemberResult{Result: "invited"}, nil, "pending"},
		{wakesock.MemberResult{Result: "cancelled", InForce: true}, nil, "cancelled"},
		{wakesock.MemberResult{Result: "cancelled"}, nil, "pending"},
		{wakesock.MemberResult{Result: "granted", InForce: true}, nil, "granted"},
		{wakesock.MemberResult{Result: "changed", InForce: true}, nil, "changed"},
		{wakesock.MemberResult{Result: "removed", InForce: true}, nil, "removed"},
		{wakesock.MemberResult{Result: "unchanged", InForce: true}, nil, "unchanged"},
		{wakesock.MemberResult{Result: "Invited", InForce: true}, nil, "unavailable"},
		{wakesock.MemberResult{Result: "invited ", InForce: true}, nil, "unavailable"},
		{wakesock.MemberResult{Result: "invited\r\nSet-Cookie: x=1", InForce: true}, nil, "unavailable"},
		{wakesock.MemberResult{Result: "cancelled#", InForce: true}, nil, "unavailable"},
		{wakesock.MemberResult{Result: "not_member", InForce: true}, nil, "unavailable"},
		{wakesock.MemberResult{Result: "invited", InForce: true}, wakesock.ErrNotMember, "not_member"},
		{wakesock.MemberResult{}, wakesock.ErrNotAdmin, "not_admin"},
		{wakesock.MemberResult{}, wakesock.ErrNoProject, "no_project"},
		{wakesock.MemberResult{}, wakesock.ErrBusy, "busy"},
		{wakesock.MemberResult{}, wakesock.ErrContainment, "containment"},
		{wakesock.MemberResult{}, wakesock.ErrUnavailable, "unavailable"},
		{wakesock.MemberResult{}, context.DeadlineExceeded, "unavailable"},
		{wakesock.MemberResult{}, errors.New("invited"), "unavailable"},
	} {
		fc.res, fc.err = c.res, c.err
		for _, role := range []string{"developer", "none"} {
			w := e.ask(t, post(signInH, adminMemberPath, adminForm(tok, "ref", refB, "email", "a@x.test", "role", role), sameOrigin(cookie)...))
			l := w.Header().Values("Location")
			if w.Code != 303 || len(l) != 1 || l[0] != "/team?done="+c.done || len(w.Header().Values("Set-Cookie")) != 0 || w.Body.Len() != 0 {
				t.Errorf("%+v %v %s: %d %q", c.res, c.err, role, w.Code, l)
				continue
			}
			if _, ok := doneText[c.done]; !ok {
				t.Errorf("%s is no code of the set", c.done)
			}
		}
		page := e.teamOf(t, cookie, "?done="+c.done).Body.String()
		if m := noteRE.FindStringSubmatch(page); m == nil || html.UnescapeString(m[2]) != doneText[c.done] {
			t.Errorf("/team?done=%s: notice %q", c.done, m)
		}
	}
}

// TestTeamHostile_DoneIsNeverEchoed: a done value that is not exactly one
// known code shows no notice and nothing of itself.
func TestTeamHostile_DoneIsNeverEchoed(t *testing.T) {
	e, _, cookie, _ := hostileEnv(t)
	for _, q := range []string{
		"?done=__proto__", "?done=constructor", "?done=toString", "?done=granted%00", "?done=granted%0a", "?done=%20granted",
		"?done=granted%20", "?done=%E2%80%AEgranted", "?done=granted;x", "?done=granted&done=", "?done=&done=granted", "?Done=granted",
		"?done%3Dgranted", "?done=granted%23x", "?done=ZqMarker%3Cb%3E", "?done=" + strings.Repeat("ZqLong", 2000),
	} {
		body := e.teamOf(t, cookie, q).Body.String()
		if noteRE.MatchString(body) || strings.Contains(body, "ZqMarker") || strings.Contains(body, "ZqLong") || strings.Contains(body, "__proto__") {
			t.Errorf("%.60s: a notice or an echo", q)
		}
	}
}

// thTable is a table with e-mail labels on every person but the fixture's
// read-only member, and an invitation.
func thTable(f *dashfile.File) {
	f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA, Email: "admin@x.test"}}
	a := f.Projects[refA]
	for i := range a.Members {
		if a.Members[i].Sub != subROA {
			a.Members[i].Email = a.Members[i].Sub + "@mail.test"
		}
	}
	a.Invites = []dashfile.Invite{{Iss: issuer, Email: "zq-invited@x.test", Role: "developer", Exp: time.Now().Unix() + 3600}}
	f.Projects[refA] = a
	b := f.Projects[refB]
	b.Members[0].Email = subOwnerB + "@mail.test"
	f.Projects[refB] = b
}

// TestTeamHostile_CallerKinds: /team and / for every kind of caller: the
// answer, its policy and cache headers (ask checks them), and what / never
// holds — a form, a token, another person's e-mail or, with an e-mail in the
// session, the subject.
func TestTeamHostile_CallerKinds(t *testing.T) {
	e, fc := adminEnv(t)
	e.setTable(t, thTable)
	others := []string{"admin@x.test", subOwnerA + "@mail.test", subDevA + "@mail.test", subOwnerB + "@mail.test", "zq-invited@x.test", "@mail.test"}
	type caller struct {
		name, cookie, mail, sub string
		admin, signedIn         bool
	}
	withMail := func(sub, mail string) string {
		return sessionCookie + "=" + e.sessionFull(t, dashtok.Session{Iss: issuer, Sub: sub, Name: "N", Email: mail})
	}
	for _, c := range []caller{
		{"an admin with an e-mail", withMail(subOwnerA, "admin@x.test"), "admin@x.test", subOwnerA, true, true},
		{"an admin without one", e.sessionOf(t, "_", subOwnerA), "", subOwnerA, true, true},
		{"a member", withMail(subDevA, subDevA+"@mail.test"), subDevA + "@mail.test", subDevA, false, true},
		{"a member without an e-mail", e.sessionOf(t, "_", subROA), "", subROA, false, true},
		{"of no project", withMail("nobody", "nobody@x.test"), "nobody@x.test", "nobody", false, true},
		{"no session", "", "", "", false, false},
		{"a project host's session", e.sessionOf(t, refA, subOwnerA), "", "", false, false},
	} {
		pairs := navTo("none")
		if c.cookie != "" {
			pairs = append(pairs, "Cookie", c.cookie)
		}
		// /
		w := e.ask(t, get(signInH, "/", pairs...))
		body := w.Body.String()
		switch {
		case !c.signedIn:
			if w.Code != 302 || w.Header().Get("Location") != "/-/auth/login" {
				t.Errorf("%s /: %d %q", c.name, w.Code, w.Header().Get("Location"))
			}
		case w.Code != 200 || strings.Contains(body, "<form") || strings.Contains(body, `name="token"`) || strings.Contains(body, `class="sheet"`):
			t.Errorf("%s /: %d %s", c.name, w.Code, body)
		}
		for _, o := range others {
			if o != c.mail && strings.Contains(body, o) && !(o == "@mail.test" && strings.HasSuffix(c.mail, o)) {
				t.Errorf("%s /: another person's e-mail %q", c.name, o)
			}
		}
		if c.mail != "" {
			if strings.Contains(body, ">"+c.sub+"<") || strings.Contains(body, `id="subject"`) {
				t.Errorf("%s /: the subject is shown beside an e-mail", c.name)
			}
		}
		if strings.Contains(body, `href="/team"`) != c.admin {
			t.Errorf("%s /: the Team link", c.name)
		}
		// /team
		w = e.do(get(signInH, "/team", pairs...))
		if c.admin {
			w = e.teamOf(t, c.cookie, "")
			if w.Code != 200 || !strings.Contains(w.Body.String(), "<h1>Team</h1>") {
				t.Errorf("%s /team: %d", c.name, w.Code)
			}
			continue
		}
		e.ask(t, get(signInH, "/team", pairs...)) // the policy and cache headers of the answer
		switch {
		case !c.signedIn && (w.Code != 302 || w.Header().Get("Location") != "/-/auth/login?return=%2Fteam"):
			t.Errorf("%s /team: %d %q", c.name, w.Code, w.Header().Get("Location"))
		case c.signedIn && (w.Code != 303 || w.Header().Get("Location") != "/" || w.Body.Len() != 0):
			t.Errorf("%s /team: %d %q", c.name, w.Code, w.Header().Get("Location"))
		}
	}
	// Other methods and spellings of /team, an admin's session with them:
	// never the page, never its token, never the daemon.
	admin := e.sessionOf(t, "_", subOwnerA)
	for _, m := range []string{"HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"} {
		r := hdr(rawReq(m, signInH, "/team"), sameOrigin(admin)...)
		w := e.ask(t, r)
		if w.Code == 200 || strings.Contains(w.Body.String(), tokenOf(admin)) || strings.Contains(w.Body.String(), "<h1>Team</h1>") {
			t.Errorf("%s /team: %d", m, w.Code)
		}
	}
	for _, p := range []string{"/team/", "/TEAM", "/Team", "/team/x", "//team", "/team%2f", "/%74eam", "/team;x", "/./team", "/team."} {
		w := e.ask(t, get(signInH, p, append(navTo("none"), "Cookie", admin)...))
		if w.Code == 200 || strings.Contains(w.Body.String(), tokenOf(admin)) {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if fc.n() != 0 {
		t.Errorf("the daemon was asked %d times", fc.n())
	}
}

var (
	thTagRE  = regexp.MustCompile(`<(/?[a-zA-Z][a-zA-Z0-9-]*)((?:\s+[a-zA-Z-]+(?:="[^"<>]*")?)*)\s*/?>`)
	thAttrRE = regexp.MustCompile(`\s([a-zA-Z-]+)(?:="([^"]*)")?`)
	thIDRE   = regexp.MustCompile(`^(q|none|fold|copy|subject|invite|invite-t|role-t|p-[0-9]+|p-[0-9]+-t)$`)
	thFragRE = regexp.MustCompile(`^#(invite|p-[0-9]+)?$`)
)

// thShape is the page outside its one style and one script: every tag with
// its attribute names, in order, and every attribute value by name. A raw
// '<' outside a tag fails the test.
func thShape(t *testing.T, name, body string) (shape []string, attrs map[string][]string) {
	t.Helper()
	if !strings.HasPrefix(body, "<!doctype html>") {
		t.Errorf("%s: not a page", name)
	}
	body = strings.TrimPrefix(body, "<!doctype html>")
	body = styleRE.ReplaceAllString(body, "<style></style>")
	body = scriptRE.ReplaceAllString(body, "<script></script>")
	attrs = map[string][]string{}
	rest := thTagRE.ReplaceAllStringFunc(body, func(tag string) string {
		m := thTagRE.FindStringSubmatch(tag)
		s := strings.ToLower(m[1])
		for _, a := range thAttrRE.FindAllStringSubmatch(m[2], -1) {
			s += " " + strings.ToLower(a[1])
			attrs[strings.ToLower(a[1])] = append(attrs[strings.ToLower(a[1])], html.UnescapeString(a[2]))
		}
		shape = append(shape, s)
		return ""
	})
	if i := strings.IndexAny(rest, "<>"); i >= 0 {
		t.Errorf("%s: markup outside a tag: %.80q", name, rest[max(i-40, 0):])
	}
	return shape, attrs
}

// thRefsOK checks a page's references: ids of the fixed set, unique; every
// in-page link to an id that is there; every aria-labelledby too; every
// other address this origin's, or a project's origin; a style that loads
// only this origin's fonts.
func thRefsOK(t *testing.T, name, body string, attrs map[string][]string) {
	t.Helper()
	ids := map[string]int{}
	for _, id := range attrs["id"] {
		ids[id]++
		if !thIDRE.MatchString(id) {
			t.Errorf("%s: id %q", name, id)
		}
	}
	for id, n := range ids {
		if n != 1 {
			t.Errorf("%s: id %q %d times", name, id, n)
		}
	}
	for _, h := range attrs["href"] {
		switch {
		case strings.HasPrefix(h, "#"):
			if !thFragRE.MatchString(h) || h != "#" && ids[h[1:]] != 1 {
				t.Errorf("%s: link %q", name, h)
			}
		case h == "/" || h == "/team" || h == "/-/auth/logout":
		case regexp.MustCompile(`^https://[a-z0-9]{20}\.` + regexp.QuoteMeta(studioDom) + `/$`).MatchString(h):
		default:
			t.Errorf("%s: an address %q", name, h)
		}
	}
	for _, a := range attrs["aria-labelledby"] {
		if ids[a] != 1 {
			t.Errorf("%s: aria-labelledby %q", name, a)
		}
	}
	for _, a := range append(slices.Clone(attrs["action"]), attrs["formaction"]...) {
		if a != adminMemberPath {
			t.Errorf("%s: a form posts to %q", name, a)
		}
	}
	for _, k := range []string{"src", "srcset", "style", "background", "poster", "data", "ping", "xlink:href"} {
		if len(attrs[k]) != 0 {
			t.Errorf("%s: an attribute %s %q", name, k, attrs[k])
		}
	}
	for k := range attrs {
		if strings.HasPrefix(k, "on") {
			t.Errorf("%s: a handler %s", name, k)
		}
	}
	for _, k := range []string{"href", "action", "formaction"} {
		for _, v := range attrs[k] {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "javascript:") {
				t.Errorf("%s: a script address %q", name, v)
			}
		}
	}
	st := styleRE.FindAllStringSubmatch(body, -1)
	if len(st) != 1 || strings.Count(body, "<style") != 1 || strings.Count(body, "<script") != 1 || len(scriptRE.FindAllString(body, -1)) != 1 {
		t.Fatalf("%s: not one style and one script", name)
	}
	for _, u := range regexp.MustCompile(`url\(([^)]*)\)`).FindAllStringSubmatch(st[0][1], -1) {
		if !strings.HasPrefix(u[1], "/-/font/") {
			t.Errorf("%s: the style loads %q", name, u[1])
		}
	}
	if strings.Contains(st[0][1], "@import") {
		t.Errorf("%s: the style imports", name)
	}
}

// thHostile are strings to put wherever the file lets them be.
var thHostileNames = []string{
	`</style><script>alert(1)</script>`, `"><img src=x onerror=alert(2)>`, `'&amp;&lt;b&gt;` + "`${x}`",
	"‮gnp.exe</title>", `javascript:alert(3)`, strings.Repeat("W", 64),
}
var thHostileMails = []string{
	`"><img/src=x/onerror=alert(4)>@x.test`, `</script><script>alert(5)//@x.test`, "`${alert(6)}`@x.test",
	`'onfocus='alert(7)'@x.test`, `</style>@x.test`, `javascript:alert(8)@x.test`, `#p-0@x.test`,
	strings.Repeat("m", mailaddr.MaxBytes-len("@x.test")) + "@x.test",
}
var thHostileSubs = []string{`"><svg onload=alert(9)>`, `p-1`, `#invite`, `</textarea></select><b>`, strings.Repeat("s", 255), " spaced "}

// thTeamTable fills a table with people of the hostile strings, or of plain
// ones of the same sizes and order; every person has the same flags and one
// access, so the two pages differ in text only.
func thTeamTable(hostile bool) func(f *dashfile.File) {
	return func(f *dashfile.File) {
		names, mails, subs := thHostileNames, thHostileMails, thHostileSubs
		if !hostile {
			names, mails, subs = nil, nil, nil
			for i := range thHostileNames {
				names = append(names, fmt.Sprintf("name%d", i))
			}
			for i := range thHostileMails {
				mails = append(mails, fmt.Sprintf("m%d@x.test", i))
			}
			for i := range thHostileSubs {
				subs = append(subs, fmt.Sprintf("sub%d", i))
			}
		}
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA, Email: "admin@x.test"}}
		f.Projects = map[string]dashfile.Project{}
		for i, n := range names {
			ref := fmt.Sprintf("p%019d", i)
			p := dashfile.Project{Name: n}
			if i < len(mails) {
				p.Members = append(p.Members, dashfile.Member{Iss: issuer, Sub: fmt.Sprintf("m%d", i), Role: "developer", Email: mails[i]})
				p.Invites = append(p.Invites, dashfile.Invite{Iss: issuer, Email: mails[i], Role: "owner", Exp: time.Now().Unix() + 3600})
			}
			if i < len(subs) {
				p.Members = append(p.Members, dashfile.Member{Iss: issuer, Sub: subs[i], Role: "read_only"})
			}
			f.Projects[ref] = p
		}
		for i := len(names); i < len(mails); i++ { // the e-mails beyond the names: in the first project
			p := f.Projects[fmt.Sprintf("p%019d", 0)]
			p.Members = append(p.Members, dashfile.Member{Iss: issuer, Sub: fmt.Sprintf("m%d", i), Role: "developer", Email: mails[i]})
			p.Invites = append(p.Invites, dashfile.Invite{Iss: issuer, Email: mails[i], Role: "owner", Exp: time.Now().Unix() + 3600})
			f.Projects[fmt.Sprintf("p%019d", 0)] = p
		}
	}
}

// TestTeamHostile_RenderShape: hostile e-mails, subjects, project names and
// display names change the text of /team and / and nothing of their shape:
// the same tags with the same attributes as a page of plain strings; no id
// or in-page link made of them; each shown as text.
func TestTeamHostile_RenderShape(t *testing.T) {
	render := func(hostile bool) (team, home *httptest.ResponseRecorder) {
		e, _ := adminEnv(t)
		e.setTable(t, thTeamTable(hostile))
		display, mail := "Plain", "admin@x.test"
		if hostile {
			display = "‮<script>alert(10)</script>\"'"
		}
		cookie := sessionCookie + "=" + e.sessionFull(t, dashtok.Session{Iss: issuer, Sub: subOwnerA, Name: display, Email: mail})
		bare := sessionCookie + "=" + e.sessionFull(t, dashtok.Session{Iss: issuer, Sub: subOwnerA, Name: display})
		e.setTable(t, func(f *dashfile.File) {
			thTeamTable(hostile)(f)
			for ref, p := range f.Projects { // the admin a member of each, for /
				p.Members = append(p.Members, dashfile.Member{Iss: issuer, Sub: subOwnerA, Role: "owner", Email: mail})
				f.Projects[ref] = p
			}
		})
		return e.teamOf(t, cookie, "?done=invited"), e.ask(t, get(signInH, "/", append(navTo("none"), "Cookie", bare)...))
	}
	ht, hh := render(true)
	pt, ph := render(false)
	for _, c := range []struct {
		name         string
		hostile, pln *httptest.ResponseRecorder
	}{{"/team", ht, pt}, {"/", hh, ph}} {
		if c.hostile.Code != 200 || c.pln.Code != 200 {
			t.Fatalf("%s: %d %d", c.name, c.hostile.Code, c.pln.Code)
		}
		hs, ha := thShape(t, c.name, c.hostile.Body.String())
		ps, _ := thShape(t, c.name+" plain", c.pln.Body.String())
		// The rows sort by their text, so the tags are compared as a set.
		slices.Sort(hs)
		slices.Sort(ps)
		if !slices.Equal(hs, ps) {
			for i := range min(len(hs), len(ps)) {
				if hs[i] != ps[i] {
					t.Errorf("%s: the tags differ: %q, plain %q", c.name, hs[i], ps[i])
					break
				}
			}
			t.Errorf("%s: %d tags, plain %d", c.name, len(hs), len(ps))
		}
		thRefsOK(t, c.name, c.hostile.Body.String(), ha)
		body := c.hostile.Body.String()
		for _, n := range thHostileNames {
			if !strings.Contains(body, html.EscapeString(n)) {
				t.Errorf("%s: the name %q is not text", c.name, n)
			}
		}
		if !strings.Contains(body, "<bdi>"+html.EscapeString("‮<script>alert(10)</script>\"'")+"</bdi>") && c.name == "/" {
			t.Errorf("/: the display name is not isolated text")
		}
	}
	body := ht.Body.String()
	for _, m := range thHostileMails {
		if !strings.Contains(body, "<bdi>"+html.EscapeString(m)+"</bdi>") {
			t.Errorf("the e-mail %.40q is not text", m)
		}
	}
	for _, s := range thHostileSubs {
		if !strings.Contains(body, "<code>"+html.EscapeString(s)+"</code>") {
			t.Errorf("the subject %.40q is not text", s)
		}
	}
}

// thSheet is the sheet of id on a Team page.
func thSheet(t *testing.T, body, id string) string {
	t.Helper()
	i := strings.Index(body, `<div class="sheet" id="`+id+`"`)
	if i < 0 {
		t.Fatalf("no sheet %s", id)
	}
	s := body[i:]
	if j := strings.Index(s[1:], `<div class="sheet"`); j >= 0 {
		s = s[:j+1]
	}
	return s
}

// TestTeamHostile_ManyPeople: with 1, 2 and 300 people every row opens its
// own sheet and every sheet is a row's; no id repeats.
func TestTeamHostile_ManyPeople(t *testing.T) {
	for _, n := range []int{1, 2, 300} {
		e, _ := adminEnv(t)
		e.setTable(t, func(f *dashfile.File) {
			f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA, Email: "admin@x.test"}}
			f.Projects = map[string]dashfile.Project{refA: {Name: "A"}, refB: {Name: "B"}}
			for i := 1; i < n; i++ { // the admin is the first
				ref := []string{refA, refB}[i%2]
				p := f.Projects[ref]
				m := dashfile.Member{Iss: issuer, Sub: fmt.Sprintf("s%03d", i), Role: "developer"}
				if i%3 != 0 {
					m.Email = fmt.Sprintf("p%03d@x.test", i)
				}
				p.Members = append(p.Members, m)
				f.Projects[ref] = p
			}
		})
		w := e.teamOf(t, e.sessionOf(t, "_", subOwnerA), "")
		body := w.Body.String()
		_, attrs := thShape(t, fmt.Sprint(n), body)
		thRefsOK(t, fmt.Sprint(n), body, attrs)
		var rows, sheets []string
		for _, h := range attrs["href"] {
			if strings.HasPrefix(h, "#p-") {
				rows = append(rows, h[1:])
			}
		}
		for _, id := range attrs["id"] {
			if regexp.MustCompile(`^p-[0-9]+$`).MatchString(id) {
				sheets = append(sheets, id)
			}
		}
		if len(rows) != n || !slices.Equal(rows, sheets) || strings.Count(body, "<tr data-find=") != n {
			t.Errorf("%d people: %d rows, %d sheets", n, len(rows), len(sheets))
		}
		if got := strings.Count(body, `<form method="post" action="/-/admin/member"`); got != 1+2*n {
			t.Errorf("%d people: %d forms, want the invitation's and two a person", n, got)
		}
	}
}

// TestTeamHostile_SameEmailTwoPeople: two subjects with one e-mail label,
// and one subject under two issuers, are each their own row and sheet, and
// each sheet's forms name its own principal.
func TestTeamHostile_SameEmailTwoPeople(t *testing.T) {
	e, fc, cookie, _ := hostileEnv(t)
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}}
		f.Projects = map[string]dashfile.Project{
			refA: {Name: "A", Members: []dashfile.Member{
				{Iss: issuer, Sub: "s-one", Role: "owner", Email: "same@x.test"},
				{Iss: issuer, Sub: "s-two", Role: "read_only", Email: "same@x.test"},
				{Iss: "https://earlier.test", Sub: "s-one", Role: "developer", Email: "same@x.test"},
			}},
		}
	})
	data := e.pickerDataOf(t, cookie, true)
	type pr struct{ iss, sub, role string }
	var got []pr
	for _, p := range data.T.People {
		if p.Email == "same@x.test" {
			got = append(got, pr{p.Iss, p.Sub, p.roles[refA]})
		}
	}
	want := []pr{{issuer, "s-one", "owner"}, {"https://earlier.test", "s-one", "developer"}, {issuer, "s-two", "read_only"}}
	slices.SortFunc(got, func(a, b pr) int { return strings.Compare(a.sub+a.iss, b.sub+b.iss) })
	slices.SortFunc(want, func(a, b pr) int { return strings.Compare(a.sub+a.iss, b.sub+b.iss) })
	if !slices.Equal(got, want) {
		t.Fatalf("rows %+v, want %+v", got, want)
	}
	body := e.teamOf(t, cookie, "").Body.String()
	if n := strings.Count(body, "<bdi>same@x.test</bdi>"); n != 3 {
		t.Errorf("%d rows labelled same@x.test, want 3", n)
	}
	// Each sheet's Save, as it stands, sends its own principal and role.
	thSubmitAll(t, e, fc, cookie, body)
}

var thSelRE = regexp.MustCompile(`<option value="([a-z_]+)"( selected)?>`)

// thForms reads every form of a Team page but the invitation sheet's, whose
// e-mail is typed: its hidden fields and the role it sends as it stands.
func thForms(t *testing.T, body string) []url.Values {
	t.Helper()
	var out []url.Values
	for _, part := range strings.Split(body, `<form method="post" action="/-/admin/member"`)[1:] {
		f := part[:strings.Index(part, "</form>")]
		if strings.Contains(f, `type="email"`) {
			continue
		}
		v := url.Values{}
		for _, m := range hiddenRE.FindAllStringSubmatch(f, -1) {
			v.Add(m[1], html.UnescapeString(m[2]))
		}
		if strings.Contains(f, "<select") {
			var chosen []string
			for _, m := range thSelRE.FindAllStringSubmatch(f, -1) {
				if m[2] != "" {
					chosen = append(chosen, m[1])
				}
			}
			if len(chosen) != 1 {
				t.Errorf("a select with %q chosen: %s", chosen, f)
				continue
			}
			v.Add("role", chosen[0])
		}
		out = append(out, v)
	}
	return out
}

// thSubmitAll posts every form of a Team page as it stands and checks that
// each sends the person's current role in that project, or a removal of a
// person who has none, and the cancel of a listed invitation.
func thSubmitAll(t *testing.T, e *authEnv, fc *fakeChanger, cookie, body string) {
	t.Helper()
	f := e.d.table.cur.Load().file
	for _, form := range thForms(t, body) {
		if got := form["token"]; len(got) != 1 || got[0] != tokenOf(cookie) {
			t.Errorf("a form without the session's token: %v", form)
			continue
		}
		before := fc.n()
		w := e.ask(t, post(signInH, adminMemberPath, form.Encode(), sameOrigin(cookie)...))
		if w.Code != 303 || fc.n() != before+1 {
			t.Errorf("%v: %d %q", form, w.Code, w.Header().Get("Location"))
			continue
		}
		m := fc.calls[before]
		p, ok := f.Projects[m.Ref]
		if !ok {
			t.Errorf("a form of no project: %+v", m)
			continue
		}
		if m.Email != "" {
			found := false
			for _, in := range p.Invites {
				found = found || in.Email == m.Email && m.Role == ""
			}
			if !found {
				t.Errorf("a cancel of no invitation: %+v", m)
			}
			continue
		}
		cur := ""
		for _, x := range p.Members {
			if x.Iss == cmp.Or(m.Iss, issuer) && x.Sub == m.Sub {
				cur = x.Role
			}
		}
		if m.Role != cur {
			t.Errorf("a Save as it stands changes %s in %s from %q to %q", m.Sub, m.Ref, cur, m.Role)
		}
	}
}

// TestTeamHostile_SheetsAsTheyStand: on a page of many people, roles and
// projects, every form carries the session's token, every select has
// exactly one choice, and a Save of a form left as it is asks for no change.
func TestTeamHostile_SheetsAsTheyStand(t *testing.T) {
	e, fc, cookie, _ := hostileEnv(t)
	e.setTable(t, func(f *dashfile.File) {
		thTable(f)
		f.Admins = append(f.Admins, dashfile.Admin{Iss: issuer, Sub: "admin-of-nothing"})
		c := f.Projects[refA]
		c.Members = append(c.Members, dashfile.Member{Iss: "https://earlier.test", Sub: subDevA, Role: "owner"})
		f.Projects[refA] = c
		f.Projects[refC] = dashfile.Project{Name: "C", Members: []dashfile.Member{{Iss: issuer, Sub: subDevA, Role: "read_only", Email: subDevA + "@mail.test"}}}
	})
	body := e.teamOf(t, cookie, "").Body.String()
	forms := thForms(t, body)
	if len(forms) < 10 {
		t.Fatalf("%d forms", len(forms))
	}
	if n := strings.Count(body, `name="token"`); n != strings.Count(body, "<form ") || n != strings.Count(body, `<input type="hidden" name="token" value="`+tokenOf(cookie)+`">`) {
		t.Errorf("forms %d, tokens %d", strings.Count(body, "<form "), n)
	}
	thSubmitAll(t, e, fc, cookie, body)
}

// TestTeamHostile_InvitationExpiry: an invitation is listed while its
// expiry is after now, and not at or after it.
func TestTeamHostile_InvitationExpiry(t *testing.T) {
	e, _ := adminEnv(t)
	now := time.Unix(1_900_000_000, 0)
	e.setTable(t, func(f *dashfile.File) {
		p := f.Projects[refA]
		p.Invites = []dashfile.Invite{
			{Iss: issuer, Email: "before@x.test", Role: "owner", Exp: now.Unix() - 1},
			{Iss: issuer, Email: "at@x.test", Role: "owner", Exp: now.Unix()},
			{Iss: issuer, Email: "after@x.test", Role: "owner", Exp: now.Unix() + 1},
		}
		f.Projects[refA] = p
	})
	dt := e.d.table.cur.Load()
	s := &signIn{w: httptest.NewRecorder(), r: get(signInH, "/team", "Cookie", e.sessionOf(t, "_", subOwnerA)), d: e.d, dt: dt, ref: "_", now: now, is: dt.file.Issuer}
	var got []string
	for _, in := range s.teamData(principal{issuer, subOwnerA}, "").Invites {
		got = append(got, in.Email)
	}
	if !slices.Equal(got, []string{"after@x.test"}) {
		t.Errorf("listed %q", got)
	}
}

// TestTeamHostile_InvitationOfAnotherIssuer: an invitation under an issuer
// that is not the node's current one can neither take effect (sign-ins are
// reported under the current issuer) nor be cancelled from the page (a
// cancel by e-mail names the current issuer): it is not offered as pending.
func TestTeamHostile_InvitationOfAnotherIssuer(t *testing.T) {
	e, _, cookie, _ := hostileEnv(t)
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}}
		p := f.Projects[refA]
		p.Invites = []dashfile.Invite{{Iss: "https://earlier.test", Email: "stale@x.test", Role: "owner", Exp: time.Now().Unix() + 3600}}
		f.Projects[refA] = p
	})
	if body := e.teamOf(t, cookie, "").Body.String(); strings.Contains(body, "stale@x.test") {
		t.Error("an invitation of an earlier issuer is offered as pending")
	}
}

// TestTeamHostile_SeenWaitIsTheContract: the bound of the sign-in report is
// the contract's.
func TestTeamHostile_SeenWaitIsTheContract(t *testing.T) {
	if seenWait != wakesock.SeenWait {
		t.Errorf("seenWait %v, want %v", seenWait, wakesock.SeenWait)
	}
}

// TestTeamHostile_SessionEmailForms: whatever the ID token's email claim,
// the session's e-mail is "" or an address in its kept form, and the report
// to the daemon carries exactly that e-mail, or there is none.
func TestTeamHostile_SessionEmailForms(t *testing.T) {
	e := newAuthEnv(t)
	fs := &fakeSeen{}
	e.d.SetSeen(fs)
	tail := "@x.test"
	max := strings.Repeat("a", mailaddr.MaxBytes-len(tail)) + tail
	for i, c := range []struct {
		email, verified any
		want            string
	}{
		{"A@X.TEST", nil, "a@x.test"},
		{max, nil, max},
		{"A" + max, nil, ""},
		{" a@x.test", nil, ""},
		{"a@x.test ", nil, ""},
		{"a@x.test\n", nil, ""},
		{"a@x.test\r\nx", nil, ""},
		{"a\x00@x.test", nil, ""},
		{"ａ@x.test", nil, ""},
		{"a‮@x.test", nil, ""},
		{"a@b@x.test", nil, ""},
		{"@x.test", nil, ""},
		{"", nil, ""},
		{42, nil, ""},
		{[]any{"a@x.test"}, nil, ""},
		{map[string]any{"a": "a@x.test"}, nil, ""},
		{true, nil, ""},
		{"a@x.test", false, ""},
		{"a@x.test", "false", ""},
		{"a@x.test", true, "a@x.test"},
		{"a@x.test", "true", "a@x.test"},
		{`"><script>@x.test`, nil, `"><script>@x.test`},
	} {
		before := len(fs.got())
		at, tok := e.signInWith(t, signInH, subOwnerA, func(m map[string]any) {
			m["email"] = c.email
			if c.verified != nil {
				m["email_verified"] = c.verified
			}
		})
		w := e.sessionPost(t, signInH, tok, at.state, at.cookie)
		s, _ := e.signedIn(t, fmt.Sprint(i), w, *at, "_", subOwnerA)
		if f, ok := mailaddr.Form(s.Email); s.Email != c.want || s.Email != "" && (!ok || f != s.Email) {
			t.Errorf("%#v: session e-mail %q, want %q", c.email, s.Email, c.want)
		}
		var want []wakesock.Seen
		if c.want != "" {
			want = []wakesock.Seen{{Iss: issuer, Sub: subOwnerA, Email: c.want}}
		}
		if got := fs.got()[before:]; !slices.Equal(got, want) {
			t.Errorf("%#v: reports %+v, want %+v", c.email, got, want)
		}
	}
}

// TestTeamHostile_SeenOnlyOnASignIn: a refused sign-in and a replayed one
// report nothing; the one sign-in reports once.
func TestTeamHostile_SeenOnlyOnASignIn(t *testing.T) {
	e := newAuthEnv(t)
	fs := &fakeSeen{}
	e.d.SetSeen(fs)
	mail := func(m map[string]any) { m["email"] = "ada@x.test" }
	// Refused: a token of another key, of another nonce, expired, and a state
	// without its cookie.
	at, _ := e.signInWith(t, signInH, subOwnerA, nil)
	for name, tok := range map[string]string{
		"another key": idToken(t, newSigner(), func() map[string]any { c := idClaims(subOwnerA, at.nonce); mail(c); return c }()),
		"another nonce": idToken(t, issuerSigner, func() map[string]any {
			c := idClaims(subOwnerA, map[bool]string{true: "y", false: "x"}[at.nonce[0] == 'x']+at.nonce[1:])
			mail(c)
			return c
		}()),
		"expired": idToken(t, issuerSigner, func() map[string]any {
			c := idClaims(subOwnerA, at.nonce)
			mail(c)
			c["exp"], c["iat"] = time.Now().Unix()-3600, time.Now().Unix()-7200
			return c
		}()),
	} {
		if w := e.sessionPost(t, signInH, tok, at.state, at.cookie); w.Code == 200 && len(cookies(w)) == 2 {
			t.Errorf("%s: signed in", name)
		}
	}
	at2, tok2 := e.signInWith(t, signInH, subOwnerA, mail)
	if w := e.sessionPost(t, signInH, tok2, at2.state, ""); len(cookies(w)) == 2 {
		t.Error("signed in without the attempt's cookie")
	}
	if n := len(fs.got()); n != 0 {
		t.Fatalf("%d reports of refused sign-ins", n)
	}
	// One sign-in of the code flow, then its code replayed.
	c := newCodeEnv(t)
	cs := &fakeSeen{}
	c.d.SetSeen(cs)
	c.iss.claims = mail
	at3 := c.login(t, dhostA, "")
	code := c.iss.authorize(at3.loc, subOwnerA)
	c.signedIn(t, "the one", c.codePost(t, dhostA, code, at3.state, at3.cookie), at3, refA, subOwnerA)
	for range 3 {
		if w := c.codePost(t, dhostA, code, at3.state, at3.cookie); sessionSet(w) {
			t.Error("a replay signed in")
		}
	}
	if got := cs.got(); len(got) != 1 || got[0] != (wakesock.Seen{Iss: issuer, Sub: subOwnerA, Email: "ada@x.test"}) {
		t.Errorf("reports %+v", got)
	}
}

// thSilentSocket is a wake socket that takes connections and never answers;
// it holds them until the test ends.
func thSilentSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ws")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		l.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
		os.RemoveAll(dir)
	})
	return path
}

// TestTeamHostile_SilentDaemon: with the real wake-socket client and a
// daemon that never answers, a sign-in ends within the wait and a margin
// with its session set; 200 at once leave no goroutine behind.
func TestTeamHostile_SilentDaemon(t *testing.T) {
	e := newAuthEnv(t)
	old := seenWait
	seenWait = 300 * time.Millisecond
	t.Cleanup(func() { seenWait = old })
	e.d.SetSeen(wakesock.NewClient(thSilentSocket(t)))
	mail := func(m map[string]any) { m["email"] = "ada@x.test" }
	e.signInLines(t)
	at, tok := e.signInWith(t, signInH, subOwnerA, mail)
	start := time.Now()
	w := e.sessionPost(t, signInH, tok, at.state, at.cookie)
	if took := time.Since(start); took < seenWait || took > seenWait+time.Second {
		t.Errorf("the sign-in took %v", took)
	}
	if s, _ := e.signedIn(t, "silent", w, *at, "_", subOwnerA); s.Email != "ada@x.test" {
		t.Errorf("session %+v", s)
	}
	const n = 200
	type pending struct {
		at  *attemptT
		tok string
	}
	var ps []pending
	for range n {
		at, tok := e.signInWith(t, signInH, subOwnerA, mail)
		ps = append(ps, pending{at, tok})
	}
	runtime.GC()
	base := runtime.NumGoroutine()
	var wg sync.WaitGroup
	codes := make(chan int, n)
	start = time.Now()
	for _, p := range ps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := e.sessionPost(t, signInH, p.tok, p.at.state, p.at.cookie)
			ok := 0
			if w.Code == 200 && len(cookies(w)) == 2 && sessionLineRE.MatchString(cookies(w)[1]) {
				ok = 1
			}
			codes <- ok
		}()
	}
	wg.Wait()
	took := time.Since(start)
	close(codes)
	ok := 0
	for c := range codes {
		ok += c
	}
	if ok != n || took > seenWait+10*time.Second {
		t.Errorf("%d of %d signed in, in %v", ok, n, took)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > base+5 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if g := runtime.NumGoroutine(); g > base+5 {
		t.Errorf("%d goroutines after the sign-ins, %d before", g, base)
	}
	// Every sign-in either sent its report, which the silent daemon never
	// answered, or found the reports in flight at their cap and sent none.
	var sent, skipped int
	got := e.signInLines(t)["_"]
	if i := strings.Index(got, " seen_unavailable "); i < 0 {
		t.Fatalf("counts %q", got)
	} else if _, err := fmt.Sscanf(got[i:], " seen_unavailable %d seen_skipped %d", &sent, &skipped); err != nil || sent < 1 || sent+skipped != n+1 {
		t.Errorf("counts %q: %d sent, %d skipped, want %d in all (%v)", got, sent, skipped, n+1, err)
	}
}

// TestTeamHostile_NoDaemonSocket: a wake socket that is not there fails the
// report at once and the sign-in not at all.
func TestTeamHostile_NoDaemonSocket(t *testing.T) {
	e := newAuthEnv(t)
	e.d.SetSeen(wakesock.NewClient(filepath.Join(t.TempDir(), "absent")))
	at, tok := e.signInWith(t, signInH, subOwnerA, func(m map[string]any) { m["email"] = "ada@x.test" })
	start := time.Now()
	w := e.sessionPost(t, signInH, tok, at.state, at.cookie)
	if took := time.Since(start); took > time.Second {
		t.Errorf("the sign-in took %v", took)
	}
	e.signedIn(t, "no socket", w, *at, "_", subOwnerA)
}
