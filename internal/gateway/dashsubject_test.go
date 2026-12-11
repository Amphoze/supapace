package gateway

import (
	"html"
	"regexp"
	"strings"
	"testing"
)

var subjectRE = regexp.MustCompile(`(?s)<code>(.*?)</code>`)

// shownSubject is the subject a page shows, unescaped, and whether it shows one.
func shownSubject(body string) (string, bool) {
	m := subjectRE.FindAllStringSubmatch(body, -1)
	if len(m) != 1 {
		return "", len(m) > 1
	}
	return html.UnescapeString(m[0][1]), true
}

// TestSubject_ShownToASignedInNonMember: the picker of a principal of no
// project, and the not-a-member refusal of a dashboard host, show the
// subject of the verified session, escaped and whole, with no-store; a
// member's picker and another refusal show none.
func TestSubject_ShownToASignedInNonMember(t *testing.T) {
	e := newAuthEnv(t)
	// The longest subject a session can hold (dashtok: 255 bytes of
	// printable ASCII), markup and both quotes in it.
	hostile := `<script>alert("x")</script>'& `
	hostile += strings.Repeat("s", 255-len(hostile))
	nav := navTo("same-origin")
	for _, sub := range []string{"nobody", hostile} {
		for name, w := range map[string]func() (int, string, string){
			"picker": func() (int, string, string) {
				w := e.ask(t, get(signInH, "/?sub=fromquery", append(nav, "Cookie", e.sessionOf(t, "_", sub))...))
				return w.Code, w.Body.String(), w.Header().Get("Cache-Control")
			},
			"not a member": func() (int, string, string) {
				w := e.ask(t, get(dhostA, "/project/x?sub=fromquery", append(nav, "Cookie", e.sessionOf(t, refA, sub))...))
				return w.Code, w.Body.String(), w.Header().Get("Cache-Control")
			},
		} {
			code, body, cache := w()
			got, ok := shownSubject(body)
			if !ok || got != sub {
				t.Errorf("%s of %.20q: subject %q shown %v: %d %s", name, sub, got, ok, code, body)
			}
			if strings.Contains(body, "<script>") || strings.Contains(body, "fromquery") || cache != "no-store" {
				t.Errorf("%s of %.20q: unescaped, the query, or cached (%q): %s", name, sub, cache, body)
			}
		}
	}
	// A member's picker, and a refusal that is not about membership, show none.
	for name, r := range map[string]func() string{
		"member's picker": func() string {
			return e.ask(t, get(signInH, "/", append(nav, "Cookie", e.sessionOf(t, "_", subOwnerA))...)).Body.String()
		},
		"not found": func() string {
			return e.ask(t, get(dhostA, "/project/"+refB, append(nav, "Cookie", e.sessionOf(t, refA, subOwnerA))...)).Body.String()
		},
	} {
		if body := r(); strings.Contains(body, "<code>") {
			t.Errorf("%s shows a subject: %s", name, body)
		}
	}
}

// TestSubject_NotShownWithoutAVerifiedSession: signed out, a session cookie
// that fails verification, or one of another host: no subject anywhere.
func TestSubject_NotShownWithoutAVerifiedSession(t *testing.T) {
	e := newAuthEnv(t)
	const sub = "unverified-subject"
	good := e.sessionOf(t, "_", sub)
	forged := good[:len(good)-2] + "AA"
	if forged == good {
		forged = good[:len(good)-2] + "BB"
	}
	nav := navTo("same-origin")
	for name, c := range map[string]struct{ host, cookie string }{
		"signed out":        {signInH, ""},
		"forged on sign-in": {signInH, forged},
		"forged on a host":  {dhostA, strings.Replace(e.sessionOf(t, refA, sub), "=", "=x", 1)},
		"another host's":    {dhostA, good},
	} {
		w := e.do(get(c.host, "/?sub="+sub, append(nav, "Cookie", c.cookie)...))
		if body := w.Body.String(); strings.Contains(body, sub) || strings.Contains(body, "<code>") {
			t.Errorf("%s: a subject is shown: %d %s %s", name, w.Code, w.Header(), body)
		}
	}
}
