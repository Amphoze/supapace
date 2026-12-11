package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

// The gateway's own pages are constant templates. A page has at most one
// script and one style, both constants, each admitted by its hash in the
// page's policy; nothing of a request is ever inside either. The untrusted
// strings a page shows — a display name, a subject, a project's name, a return path —
// go through the template's escaping, a path only as an attribute's value.

const (
	relayScript = `document.forms[0].submit()`
	nextScript  = `location.replace(document.getElementById("next").getAttribute("href"))`
	pageStyle   = `body{font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem}code{overflow-wrap:anywhere}`
)

// The pages' words. None holds anything of a request.
const (
	textDidNotComplete = "Sign-in did not complete."
	textFailed         = "Sign-in could not be completed."
	textNoCookie       = "This browser did not keep the sign-in cookie. Allow cookies for this site, then start again."
	// textUnpresented is what a navigation without a session that comes from this host's session
	// page is told. Back after a log-out and a browser that dropped the new cookie look the same to
	// the gateway (no cookie, the session page as Referer), and nothing stored in the browser tells
	// them apart: the page is true for both, and never shows the project.
	textUnpresented         = "You are not signed in on this page. If you have just logged out, that is why: sign in again to continue. If you were signing in, this browser did not send back the session cookie it was given: allow cookies for this site, then sign in again."
	textNotReauthenticated  = "Sign-in could not be completed: the sign-in service did not confirm a new authentication. Tell the platform's operator."
	textMethod              = "This address takes the sign-in form and nothing else."
	textExchangeUnavailable = "Sign-in is not available at the moment. Try again shortly."
	textUsedStep            = "This sign-in step has already been used and cannot be repeated. Start again to sign in."
	textBadTicket           = "Log out did not complete: this log-out address is not valid or is no longer valid."
	textSignedOut           = "You are signed out. The sessions this browser held on this node's dashboards, made since it kept its sign-in cookie, are ended on the server: a copy of their cookies is refused too."
	textNoProject           = "You are signed in, but you are not a member of any project. Ask the platform's operator to add you."
	textEnded               = "The session of this sign-in page is ended in this browser. A session still open on a dashboard is ended by Log out from a page of that dashboard."
	textMore                = "Some of your projects were not visited by this log-out: their cookies stay in this browser, but their sessions are ended as well."
	textNotRecorded         = "The node has not yet recorded this log-out; it keeps trying. Until it has, a restart of the node's gateway would let a copy of this browser's session cookies work again until they expire. The platform's operator can end every session of yours with 'supapace dashboard revoke'."
	textRefused             = "You are signed out in this browser, but the node did not record this log-out: a copy of this browser's session cookies keeps working until the session ends. Ask the platform's operator to end your sessions with 'supapace dashboard revoke'."
	textSubject             = "Your subject at the sign-in service, which the platform's operator needs to add you:"
)

var pages = template.Must(template.New("").Parse(`
{{define "head"}}<!doctype html><html lang="en"><meta name="viewport" content="width=device-width"><title>{{.}}</title><style>` + pageStyle + `</style>{{end}}
{{define "relay"}}{{template "head" "Signing in"}}<form method="post" action="{{.Action}}"><input type="hidden" name="{{.Field}}" value="{{.Token}}"><input type="hidden" name="state" value="{{.State}}"><input type="hidden" name="browser" value="{{.Browser}}"><button>Continue</button></form><script>` + relayScript + `</script>{{end}}
{{define "next"}}{{template "head" "Signing in"}}<noscript><meta http-equiv="refresh" content="0;url={{.}}"></noscript><p><a id="next" href="{{.}}">Continue</a></p><script>` + nextScript + `</script>{{end}}
{{define "refusal"}}{{template "head" "Dashboard"}}<p>{{.Text}}</p>{{if .Link}}<p><a href="{{.Link}}">{{or .LinkText "Start again"}}</a></p>{{end}}{{if .LogOut}}<p><a href="/-/auth/logout">Log out</a></p>{{end}}{{end}}
{{define "signedout"}}{{template "head" "Signed out"}}<h1>Signed out</h1>{{if eq .Result "recorded" "pending"}}
<p>` + textSignedOut + `</p>{{if .More}}<p>` + textMore + `</p>{{end}}{{if eq .Result "pending"}}<p>` + textNotRecorded + `</p>{{end}}{{else if eq .Result "refused"}}<p>` + textRefused + `</p>{{else}}<p>` + textEnded + `</p>{{end}}<p><a href="/">Sign in again</a></p>{{if .EndSession}}<p><a href="{{.EndSession}}">Sign out at the identity provider</a></p>{{end}}{{end}}
{{define "picker"}}{{template "head" "Your projects"}}<h1>Your projects</h1>{{if .Name}}<p>Signed in as <bdi>{{.Name}}</bdi>.</p>{{end}}{{if .Projects}}<ul>{{range .Projects}}<li><a href="{{.URL}}">{{.Name}}</a> <small>{{.Ref}}, {{.Role}}</small></li>{{end}}</ul>{{else}}<p>` + textNoProject + `</p>{{template "subject" .Subject}}{{end}}<p><a href="/-/auth/logout">Log out</a></p>{{end}}
{{define "subject"}}<p>` + textSubject + `</p><p><code>{{.}}</code></p>{{end}}
{{define "refused"}}{{template "head" "Dashboard"}}<p>{{.Text}}</p>{{if .Subject}}{{template "subject" .Subject}}{{end}}<p><a href="{{.Projects}}">Your projects</a></p><p><a href="{{.LogOut}}">Log out</a></p>{{end}}
`))

// cspHash is the policy's source expression for an inline script or style.
func cspHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

var relayHash, nextHash, styleHash = cspHash(relayScript), cspHash(nextScript), cspHash(pageStyle)

// headers sets what every answer of the sign-in handler carries: the
// dashboard's headers, no-store, and the policy of the gateway's own pages
// in place of the dashboard's — nothing loads, script is the one hash given
// ('none' for an answer without a script), and a form posts only to
// formAction. Every answer of the sign-in host asks for an origin-keyed
// agent cluster: the relay page and a project origin's script may be
// same-site.
func (s *signIn) headers(script, formAction string) {
	h := s.w.Header()
	dashHeaders(h)
	h.Set("Content-Security-Policy", pagesPolicy(script, formAction))
	h.Set("Cache-Control", "no-store")
	if s.ref == "_" {
		h.Set("Origin-Agent-Cluster", "?1")
	}
}

// pagesPolicy is the content policy of the gateway's own pages.
func pagesPolicy(script, formAction string) string {
	return "default-src 'none'; script-src " + script + "; style-src " + styleHash +
		"; frame-ancestors 'none'; base-uri 'none'; form-action " + formAction
}

// page writes one of the pages.
func (s *signIn) page(status int, name string, data any, script, formAction string) {
	var b bytes.Buffer
	if err := pages.ExecuteTemplate(&b, name, data); err != nil {
		s.refuse(http.StatusServiceUnavailable, "unavailable") // a template that cannot run; never half a page
		return
	}
	s.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.headers(script, formAction)
	s.w.WriteHeader(status)
	s.w.Write(b.Bytes())
}

// refusal writes a refusal page: fixed words and, when link is set, one link
// to start again. It leads nowhere of its own accord.
func (s *signIn) refusal(status int, text, link string) { s.refusalLink(status, text, link, "") }

// refusalOut is a refusal page a signed-in member can meet: it offers Log out.
func (s *signIn) refusalOut(status int, text string) {
	s.page(status, "refusal", struct {
		Text, Link, LinkText string
		LogOut               bool
	}{Text: text, LogOut: true}, "'none'", "'none'")
}

// refusalLink is refusal with the link's own words (empty: Start again).
func (s *signIn) refusalLink(status int, text, link, words string) {
	s.page(status, "refusal", struct {
		Text, Link, LinkText string
		LogOut               bool
	}{Text: text, Link: link, LinkText: words}, "'none'", "'none'")
}

// refuse writes a refusal that is not a page: the gateway's error body; to a
// browser's navigation, the refusal page with the projects and Log out.
func (s *signIn) refuse(status int, code string) {
	if navigation(s.r) {
		s.d.refuse(s.w, s.r, status, code, s.dt != nil && s.hosted(s.ref))
		return
	}
	h := s.w.Header()
	h.Set("Content-Type", "application/json")
	if status == http.StatusServiceUnavailable {
		h.Set("Retry-After", "5")
	}
	s.headers("'none'", "'none'")
	s.w.WriteHeader(status)
	fmt.Fprintf(s.w, `{"code":%q}`, code)
}

func (s *signIn) redirect(location string) { s.redirectWith(http.StatusFound, location) }

// seeOther answers a post with the GET of location (303).
func (s *signIn) seeOther(location string) { s.redirectWith(http.StatusSeeOther, location) }

func (s *signIn) redirectWith(status int, location string) {
	s.w.Header().Set("Location", location)
	s.headers("'none'", "'none'")
	s.w.WriteHeader(status)
}

// refusedText is what a refusal shown to a browser's navigation says: what
// happened, in plain words, and nothing of the request.
var refusedText = map[string]string{
	"not_a_member":         "You are not a member of this project. Ask its owner or the platform's operator to add you.",
	"not_found":            "There is no such page here.",
	"cross_origin":         "This address cannot be opened from another site. Open it from your projects.",
	"read_only":            "Your role on this project lets you read, not change.",
	"unavailable":          "The dashboard is not available at the moment. Try again shortly.",
	"too_many_requests":    "Too many requests at once. Try again shortly.",
	"misdirected":          "This address cannot be opened on this connection. Open it again from your projects.",
	"upstream_unavailable": "This project's dashboard is not answering. Try again shortly.",
	"upstream_timeout":     "This project's dashboard is not answering. Try again shortly.",
}

// refuse answers a refusal on a dashboard host or the sign-in host. A
// browser's navigation gets a page: the refusal in plain words, a link to
// the projects of whoever is signed in and one to Log out — this host's own
// when local, else the sign-in host's. Anything else gets the gateway's
// error body, unchanged. The status and the headers of a refusal are the
// same either way; the page carries the policy of the gateway's pages.
func (d *Dashboard) refuse(w http.ResponseWriter, r *http.Request, status int, code string, local bool) {
	d.refuseTo(w, r, status, code, local, "")
}

// refuseTo is refuse whose page also shows sub, the subject of the request's
// verified session, when it is not empty.
func (d *Dashboard) refuseTo(w http.ResponseWriter, r *http.Request, status int, code string, local bool, sub string) {
	if !navigation(r) {
		writeDash(w, status, code)
		return
	}
	text, ok := refusedText[code]
	if !ok {
		text = "This address is not one the dashboard serves."
	}
	signIn := "https://" + dashcfg.SignInLabel + "." + d.domain
	data := struct{ Text, Projects, LogOut, Subject string }{text, signIn + "/", signIn + "/-/auth/logout", sub}
	if local {
		data.LogOut = "/-/auth/logout"
	}
	var b bytes.Buffer
	if err := pages.ExecuteTemplate(&b, "refused", data); err != nil {
		writeDash(w, status, code)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	refusalHeaders(h, status)
	h.Set("Content-Security-Policy", pagesPolicy("'none'", "'none'"))
	w.WriteHeader(status)
	w.Write(b.Bytes())
}
