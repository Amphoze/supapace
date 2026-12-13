package gateway

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Amphoze/supapace/internal/wakesock"
)

// The access module of the sign-in host's page. The gateway shows it by the
// dashboard file's admins and posts an admin's change to the daemon over the
// wake socket, naming the session's principal as the actor; the daemon
// decides again from its store whether that principal is an admin.

// memberChanger makes a dashboard admin's member change (wakesock.Client).
type memberChanger interface {
	ChangeMember(ctx context.Context, m wakesock.MemberChange) (wakesock.MemberResult, error)
}

// SetMemberChange gives d what makes an admin's member change; call before
// serving. nil: every change is answered unavailable.
func (d *Dashboard) SetMemberChange(x memberChanger) {
	if d != nil {
		d.changer = x
	}
}

// maxAdminBody is the largest form the access module's post takes.
const maxAdminBody = 4 << 10

// The words of the module's refusals. None holds anything of a request.
const (
	textAdminMethod  = "This address takes the access form and nothing else."
	textAdminForm    = "That request was not valid. Nothing was changed."
	textAdminSession = "You are not signed in on this page, so nothing was changed. Sign in again, then make the change again."
	textAdminToken   = "This form is not one of this session's pages, so nothing was changed. Open your projects again, then make the change again."
	textAdminNot     = "You are not an admin of this node, so nothing was changed."
)

// doneText is what the page says of a change's outcome (?done=<code>).
var doneText = map[string]string{
	"granted":     "Access granted. It can take a few seconds to reach the project's dashboard.",
	"changed":     "Role changed. It can take a few seconds to reach the project's dashboard.",
	"removed":     "Access removed. It can take a few seconds to reach the project's dashboard.",
	"unchanged":   "Nothing changed: that person already has that role.",
	"pending":     "The change is recorded. The node is still applying it to the running project: check the member list again in a minute.",
	"not_admin":   "You are no longer an admin of this node.",
	"no_project":  "That project is not on this node any more.",
	"not_member":  "That person is not a member of that project.",
	"containment": "The node cannot verify its isolation right now, so it grants no new access. Removing access still works. Tell the platform's operator.",
	"busy":        "Another change is in progress, or that project already has as many members as it can hold. Try again in a moment.",
	"invalid":     "That request was not valid. Check the subject and try again.",
	"unavailable": "The node did not answer. Nothing was changed, as far as this page knows; check the member list before trying again.",
}

// changeResults are the daemon's results of a committed change.
var changeResults = map[string]bool{"granted": true, "changed": true, "removed": true, "unchanged": true}

// doneOK are the outcomes that are not a refusal or a failure.
var doneOK = map[string]bool{"granted": true, "changed": true, "removed": true, "unchanged": true, "pending": true}

// formToken is the access forms' token of a session cookie's value: of the
// cookie alone, so a page of another session, or another browser, has
// another.
func formToken(cookie string) string {
	sum := sha256.Sum256([]byte("supapace admin form\n" + cookie))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// sessionValue is the value of the request's one session cookie; the caller
// has verified the session.
func (s *signIn) sessionValue() string { return s.r.CookiesNamed(sessionCookie)[0].Value }

var roleRank = map[string]int{"owner": 0, "developer": 1, "read_only": 2}

// adminData is the access module of admin me: every project of the table
// by name, then ref, each with its members by role, then subject; and the
// notice of the query's done, when it is there exactly once and known.
func (s *signIn) adminData(me principal, query string) *pickerAdmin {
	a := &pickerAdmin{Token: formToken(s.sessionValue())}
	if q, err := url.ParseQuery(query); err == nil && len(q["done"]) == 1 {
		if t, ok := doneText[q["done"][0]]; ok {
			a.Notice, a.Failed = t, !doneOK[q["done"][0]]
		}
	}
	for ref, p := range s.dt.file.Projects {
		ap := adminProject{Name: p.Name, Ref: ref}
		for _, m := range p.Members {
			ap.Members = append(ap.Members, adminMember{Iss: m.Iss, Sub: m.Sub, Role: m.Role,
				Other: m.Iss != s.is.Iss, You: principal{m.Iss, m.Sub} == me})
		}
		slices.SortFunc(ap.Members, func(x, y adminMember) int {
			return cmp.Or(cmp.Compare(roleRank[x.Role], roleRank[y.Role]), strings.Compare(x.Sub, y.Sub), strings.Compare(x.Iss, y.Iss))
		})
		a.Projects = append(a.Projects, ap)
	}
	slices.SortFunc(a.Projects, func(x, y adminProject) int {
		return cmp.Or(strings.Compare(x.Name, y.Name), strings.Compare(x.Ref, y.Ref))
	})
	return a
}

// adminRefusal is a refusal page of the module: fixed words, the projects
// and Log out.
func (s *signIn) adminRefusal(status int, text string) {
	s.page(status, "refusal", struct {
		Text, Link, LinkText string
		LogOut               bool
	}{text, "/", "Your projects", true}, "'none'", "'none'")
}

// adminMember is POST /-/admin/member on the sign-in host: an admin's
// change of one member of a project. Checked in order: the method, the
// body's type and size; the origin; the session; the form token; that the
// session's principal is an admin; the fields; one change in flight. The
// change is the daemon's; the answer is a 303 to the page with its outcome.
func (s *signIn) adminMember() {
	r := s.r
	if r.Method != http.MethodPost {
		s.w.Header().Set("Allow", http.MethodPost)
		s.refusalOut(http.StatusMethodNotAllowed, textAdminMethod)
		return
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		s.refusalOut(http.StatusBadRequest, textAdminForm)
		return
	}
	if r.ContentLength > maxAdminBody {
		s.refusalOut(http.StatusRequestEntityTooLarge, textAdminForm)
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(s.w, r.Body, maxAdminBody))
	if mb := (*http.MaxBytesError)(nil); errors.As(err, &mb) {
		s.refusalOut(http.StatusRequestEntityTooLarge, textAdminForm)
		return
	}
	f, perr := url.ParseQuery(string(b))
	if err != nil || perr != nil {
		s.refusalOut(http.StatusBadRequest, textAdminForm)
		return
	}
	// The page's own post: its origin, and, when the browser says, a
	// same-origin request.
	origins, sites := r.Header.Values("Origin"), r.Header.Values("Sec-Fetch-Site")
	if len(origins) != 1 || origins[0] != s.origin("_") || len(sites) > 1 || len(sites) == 1 && sites[0] != "same-origin" {
		s.count(causeCrossOrigin)
		s.refuse(http.StatusForbidden, "cross_origin")
		return
	}
	sess, ok := s.d.session(r, s.dt, "_", s.now)
	if !ok {
		s.refusalLink(http.StatusUnauthorized, textAdminSession, "/-/auth/login", "Sign in again")
		return
	}
	if t := f["token"]; len(t) != 1 || subtle.ConstantTimeCompare([]byte(t[0]), []byte(formToken(s.sessionValue()))) != 1 {
		s.count(causeAdminToken)
		s.adminRefusal(http.StatusForbidden, textAdminToken)
		return
	}
	actor := principal{sess.Iss, sess.Sub}
	if _, ok := s.dt.admins[actor]; !ok {
		s.count(causeAdminNotAdmin)
		s.adminRefusal(http.StatusForbidden, textAdminNot)
		return
	}
	s.count(causeAdminChange)
	m, ok := memberChange(f)
	if !ok {
		log.Printf("gateway: dashboard member change by %q %q: invalid", actor.iss, actor.sub)
		s.seeOther("/?done=invalid#access")
		return
	}
	m.ActorIss, m.ActorSub = actor.iss, actor.sub
	done := s.d.changeMember(r.Context(), m)
	log.Printf("gateway: dashboard member change by %q %q: ref %s issuer %q subject %q role %q: %s", m.ActorIss, m.ActorSub, m.Ref, m.Iss, m.Sub, m.Role, done)
	s.seeOther("/?done=" + done + "#access")
}

// memberChange reads the change of a form: ref, subject and role exactly
// once, issuer at most once, token, and nothing else. The issuer, when not
// empty, and the subject are principal strings; role none is a removal.
// A grant or a role change takes no subject or issuer with a space at an end.
func memberChange(f url.Values) (wakesock.MemberChange, bool) {
	for k, v := range f {
		if len(v) != 1 || !slices.Contains([]string{"token", "ref", "issuer", "subject", "role"}, k) {
			return wakesock.MemberChange{}, false
		}
	}
	m := wakesock.MemberChange{Ref: f.Get("ref"), Iss: f.Get("issuer"), Sub: f.Get("subject"), Role: f.Get("role")}
	switch m.Role {
	case "owner", "developer", "read_only":
	case "none":
		m.Role = ""
	default:
		return m, false
	}
	// A space at either end of a pasted subject would name a person who never
	// signs in and reads as the intended one; such a member can still be removed.
	if m.Role != "" && (strings.TrimSpace(m.Sub) != m.Sub || strings.TrimSpace(m.Iss) != m.Iss) {
		return m, false
	}
	return m, refRE.MatchString(m.Ref) && principalOK(m.Sub) && (m.Iss == "" || principalOK(m.Iss))
}

// principalOK: 1 to 255 bytes of printable ASCII, as an issuer and a
// subject of the dashboard file are.
func principalOK(s string) bool {
	return s != "" && len(s) <= 255 && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r > 0x7e })
}

// changeMember sends m to the daemon, one change in flight per gateway,
// and returns its outcome's code. A change is not cut short by the
// browser leaving: it waits for the answer for wakesock.MemberWait. After a
// change in force the table is read again before the outcome is returned.
func (d *Dashboard) changeMember(ctx context.Context, m wakesock.MemberChange) string {
	if !d.changing.TryLock() {
		return "busy"
	}
	defer d.changing.Unlock()
	if d.changer == nil {
		return "unavailable"
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), wakesock.MemberWait)
	defer cancel()
	res, err := d.changer.ChangeMember(ctx, m)
	switch {
	case err == nil && changeResults[res.Result] && !res.InForce:
		return "pending"
	case err == nil && changeResults[res.Result]:
		// The daemon wrote the dashboard file before it answered: read it now,
		// so that the page the answer redirects to shows the change.
		if err := d.Reload(); err != nil {
			log.Printf("gateway: dashboard file ignored, last good table kept: %s", err)
		}
		return res.Result
	case errors.Is(err, wakesock.ErrNotAdmin):
		return "not_admin"
	case errors.Is(err, wakesock.ErrNoProject):
		return "no_project"
	case errors.Is(err, wakesock.ErrNotMember):
		return "not_member"
	case errors.Is(err, wakesock.ErrBusy):
		return "busy"
	case errors.Is(err, wakesock.ErrContainment):
		return "containment"
	}
	return "unavailable"
}
