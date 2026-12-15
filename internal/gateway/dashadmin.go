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
	"strconv"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// The sign-in host's Team page (/team) and its post. The gateway shows the
// page to the dashboard file's admins and posts an admin's change to the
// daemon over the wake socket, naming the session's principal as the actor;
// the daemon decides again from its store whether that principal is an admin.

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
	"invited":     "Invitation saved. It takes effect the next time they sign in.",
	"cancelled":   "Invitation cancelled.",
	"not_member":  "That person is not a member of that project, and has no invitation to it.",
	"containment": "The node cannot verify its isolation right now, so it grants no new access. Removing access still works. Tell the platform's operator.",
	"busy":        "Another change is in progress, or that project already has as many members as it can hold. Try again in a moment.",
	"invalid":     "That request was not valid. Check the e-mail address and try again.",
	"unavailable": "The node did not answer. Nothing was changed, as far as this page knows; check the member list before trying again.",
	// A developer removed or lowered: the key it could read stays valid.
	"changed_key": "Role changed. It can take a few seconds to reach the project's dashboard. " + textKeyKept,
	"removed_key": "Access removed. It can take a few seconds to reach the project's dashboard. " + textKeyKept,
	"pending_key": "The change is recorded. The node is still applying it to the running project: check the member list again in a minute. " + textKeyKept,
}

// The codes with "_db": the database password the member knew stays valid
// (the daemon's db_still_valid), after the key's words when both.
func init() {
	for _, c := range []string{"changed", "removed", "pending", "changed_key", "removed_key", "pending_key"} {
		doneText[c+"_db"] = doneText[c] + " " + textDBKept
		doneOK[c+"_db"] = true
	}
}

// textKeyKept is what a change says that leaves valid the service_role key
// the member could read.
const textKeyKept = "The project's service_role key, which this person could read, stays valid until the platform's operator rotates it with 'supapace project rotate-key <project ref> --service'."

// textDBKept is what a change says that leaves valid the database password
// the member knew. The page shows these fixed words, never the daemon's.
const textDBKept = `The database password this person knew stays valid: an owner can change it with "Reset database password" under Database Settings in the dashboard.`

// changeResults are the daemon's results of a committed change.
var changeResults = map[string]bool{"granted": true, "changed": true, "removed": true, "unchanged": true, "invited": true, "cancelled": true}

// doneOK are the outcomes that are not a refusal or a failure.
var doneOK = map[string]bool{"granted": true, "changed": true, "removed": true, "unchanged": true, "invited": true, "cancelled": true, "pending": true,
	"changed_key": true, "removed_key": true, "pending_key": true}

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

// teamData is the Team page of admin me: every project of the table by name,
// then ref; one row per person (issuer, subject) who is a member of one or an
// admin, by e-mail, people without one last by subject; the unexpired
// invitations by e-mail, then project; and the notice of the query's done,
// when it is there exactly once and known.
func (s *signIn) teamData(me principal, query string) *teamData {
	t := &teamData{Token: formToken(s.sessionValue())}
	if q, err := url.ParseQuery(query); err == nil && len(q["done"]) == 1 {
		if text, ok := doneText[q["done"][0]]; ok {
			t.Notice, t.Failed = text, !doneOK[q["done"][0]]
		}
	}
	f := s.dt.file
	for ref, p := range f.Projects {
		t.Projects = append(t.Projects, adminProject{Name: p.Name, Ref: ref})
	}
	slices.SortFunc(t.Projects, func(x, y adminProject) int {
		return cmp.Or(strings.Compare(x.Name, y.Name), strings.Compare(x.Ref, y.Ref))
	})
	people := map[principal]*teamPerson{}
	person := func(iss, sub, email string) *teamPerson {
		k := principal{iss, sub}
		p := people[k]
		if p == nil {
			_, admin := s.dt.admins[k]
			p = &teamPerson{Iss: iss, Sub: sub, You: k == me, Admin: admin, Other: iss != s.is.Iss, roles: map[string]string{}}
			people[k] = p
		}
		if p.Email == "" {
			p.Email = email
		}
		return p
	}
	for _, a := range f.Admins {
		person(a.Iss, a.Sub, a.Email)
	}
	now := s.now.Unix()
	for _, pr := range t.Projects {
		p := f.Projects[pr.Ref]
		for _, m := range p.Members {
			x := person(m.Iss, m.Sub, m.Email)
			x.Access = append(x.Access, teamAccess{pr.Name, pr.Ref, m.Role})
			x.roles[pr.Ref] = m.Role
		}
		for _, in := range p.Invites {
			if in.Exp > now && in.Iss == s.is.Iss { // another issuer's can no longer be taken up, nor cancelled from here
				t.Invites = append(t.Invites, teamInvite{Email: in.Email, Initial: initial(in.Email), Role: in.Role, Name: pr.Name, Ref: pr.Ref,
					Expires: time.Unix(in.Exp, 0).UTC().Format("2 Jan 2006"), Find: in.Email + " " + pr.Name})
			}
		}
	}
	for _, p := range people {
		t.People = append(t.People, *p)
	}
	unlabelled := func(p teamPerson) int { // people without an e-mail last
		if p.Email == "" {
			return 1
		}
		return 0
	}
	slices.SortFunc(t.People, func(x, y teamPerson) int {
		return cmp.Or(cmp.Compare(unlabelled(x), unlabelled(y)), strings.Compare(x.Email, y.Email), strings.Compare(x.Sub, y.Sub), strings.Compare(x.Iss, y.Iss))
	})
	// Each sheet offers every project while the forms of all of them stay
	// within maxTeamForms; past it only the person's own projects, and access
	// to another is given by Invite member.
	all := len(t.People)*len(t.Projects) <= maxTeamForms
	t.Partial = !all
	for i := range t.People {
		p := &t.People[i]
		p.ID = "p-" + strconv.Itoa(i) // never anything of the file: the sheet's fragment
		p.Initial = initial(cmp.Or(p.Email, p.Sub))
		slices.SortStableFunc(p.Access, func(x, y teamAccess) int { return cmp.Compare(roleRank[x.Role], roleRank[y.Role]) }) // by name within a role
		p.More = max(len(p.Access)-2, 0)
		find := []string{p.Email, p.Sub}
		for _, pr := range t.Projects {
			if all || p.roles[pr.Ref] != "" {
				p.Roles = append(p.Roles, teamAccess{pr.Name, pr.Ref, p.roles[pr.Ref]})
			}
			if p.roles[pr.Ref] != "" {
				find = append(find, pr.Name)
			}
		}
		p.Find = strings.Join(find, " ")
	}
	slices.SortFunc(t.Invites, func(x, y teamInvite) int {
		return cmp.Or(strings.Compare(x.Email, y.Email), strings.Compare(x.Name, y.Name), strings.Compare(x.Ref, y.Ref))
	})
	return t
}

// maxTeamForms bounds the role forms of the Team page's sheets when each
// offers every project (people × projects): about 700 bytes each.
const maxTeamForms = 8192

// initial is the avatar's letter of an e-mail or a subject: its first byte
// when an ASCII letter (upper-cased) or digit, else "?".
func initial(s string) string {
	if s == "" {
		return "?"
	}
	c := s[0]
	if 'a' <= c && c <= 'z' {
		c -= 'a' - 'A'
	}
	if 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' {
		return string(c)
	}
	return "?"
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
// change of one member, or one invitation, of a project. Checked in order: the method, the
// body's type and size; the origin; the session; the form token; that the
// session's principal is an admin; the fields; one change in flight. The
// change is the daemon's; the answer is a 303 to the Team page with its
// outcome.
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
		s.seeOther("/team?done=invalid")
		return
	}
	m.ActorIss, m.ActorSub = actor.iss, actor.sub
	done := s.d.changeMember(r.Context(), m)
	if m.Email != "" {
		log.Printf("gateway: dashboard member change by %q %q: ref %s e-mail %q role %q: %s", m.ActorIss, m.ActorSub, m.Ref, m.Email, m.Role, done)
	} else {
		log.Printf("gateway: dashboard member change by %q %q: ref %s issuer %q subject %q role %q: %s", m.ActorIss, m.ActorSub, m.Ref, m.Iss, m.Sub, m.Role, done)
	}
	s.seeOther("/team?done=" + done)
}

// memberChange reads the change of a form: ref and role exactly once,
// exactly one of subject and email, issuer at most once, token, and nothing
// else. The issuer, when not empty, and the subject are principal strings;
// role none is a removal, or with email the cancelling of an invitation. A
// grant or a role change takes no subject or issuer with a space at an end.
// An e-mail is kept in its form (dashfile.Email); with it the issuer is not
// read: the change names the node's sign-in issuer (Iss "").
func memberChange(f url.Values) (wakesock.MemberChange, bool) {
	for k, v := range f {
		if len(v) != 1 || !slices.Contains([]string{"token", "ref", "issuer", "subject", "email", "role"}, k) {
			return wakesock.MemberChange{}, false
		}
	}
	_, bySub := f["subject"]
	_, byEmail := f["email"]
	if bySub == byEmail {
		return wakesock.MemberChange{}, false
	}
	m := wakesock.MemberChange{Ref: f.Get("ref"), Role: f.Get("role")}
	switch m.Role {
	case "owner", "developer", "read_only":
	case "none":
		m.Role = ""
	default:
		return m, false
	}
	if byEmail {
		e, ok := dashfile.Email(f.Get("email"))
		m.Email = e
		return m, ok && refRE.MatchString(m.Ref)
	}
	m.Iss, m.Sub = f.Get("issuer"), f.Get("subject")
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
	key := ""
	if res.KeyKept {
		key = "_key"
	}
	if res.DBStillValid != "" {
		key += "_db"
	}
	switch {
	case err == nil && changeResults[res.Result] && !res.InForce:
		return "pending" + key
	case err == nil && changeResults[res.Result]:
		// The daemon wrote the dashboard file before it answered: read it now,
		// so that the page the answer redirects to shows the change.
		if err := d.Reload(); err != nil {
			log.Printf("gateway: dashboard file ignored, last good table kept: %s", err)
		}
		if res.Result == "changed" || res.Result == "removed" {
			return res.Result + key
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
