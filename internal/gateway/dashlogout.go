package gateway

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/Amphoze/supapace/internal/dashtok"
)

// Log out is a chain of top-level navigations. The host it starts on holds
// the session, so it knows the principal: it clears its own cookies and
// redirects to the first of the principal's other project hosts with a
// signed ticket naming the hosts still to visit. Each hop needs no cookie —
// between sites a browser sends none — only the ticket: it clears its own
// session cookie and passes a ticket for the rest on, under the first
// ticket's times. The last hop redirects to the sign-in host's signed-out
// page, which clears that host's cookie. The sign-in host is never a hop.
// The start host also signs the log-out's outcome (dashtok.Outcome), which
// every hop passes on unread as o and the signed-out page verifies: the page
// says what the node made of the log-out only with that proof.

const (
	maxHops       = 16 // project hosts one chain visits
	ticketSeconds = 60
)

// logout: GET /-/auth/logout, with the ticket t on a hop.
func (s *signIn) logout(query string) {
	q, err := url.ParseQuery(query)
	ts, hop := q["t"]
	// A query that does not parse may have meant a ticket; a ticket is one
	// parameter, and the sign-in host takes none.
	if err != nil || hop && (len(ts) != 1 || s.ref == "_") {
		s.count(causeTicket)
		s.refusalOut(http.StatusBadRequest, textBadTicket)
		return
	}
	signedOut := s.origin("_") + "/-/auth/signed-out"
	var t dashtok.Ticket
	var out string // the signed outcome, passed on to the signed-out page
	if os := q["o"]; len(os) == 1 {
		out = os[0]
	}
	if hop {
		// This host must be the ticket's next ref, and every ref it names a
		// ref of the table: the redirect below names no other host.
		t, err = dashtok.VerifyTicket(s.d.pub, ts[0], s.now)
		if err != nil || t.Refs[0] != s.ref || !s.allHosted(t.Refs) {
			s.count(causeTicket)
			s.refusalOut(http.StatusBadRequest, textBadTicket)
			return
		}
		s.clearSession()    // without needing one in the request
		t.Refs = t.Refs[1:] // Pending as the start host set it; the start host recorded the log-out
	} else if sess, ok := s.endable(); ok {
		now := s.now.Unix()
		p := principal{sess.Iss, sess.Sub}
		// A session made in the second of an earlier log-out of its browser
		// is issued at that log-out's not-before, ahead of the clock: this
		// log-out ends that session too, from the second after its issue.
		res := s.d.endLogOut(s.r.Context(), s.dt, p, sess.Bid, max(now, sess.Iat))
		t = dashtok.Ticket{Iss: sess.Iss, Sub: sess.Sub, Refs: s.projects(p, s.ref),
			Pending: res != logOutRecorded, Iat: now, Exp: now + ticketSeconds}
		s.clearSession()
		if len(t.Refs) > maxHops {
			t.Refs, t.More = t.Refs[:maxHops], true
		}
		out, _ = dashtok.SignOutcome(s.d.priv, dashtok.Outcome{Iss: sess.Iss, Sub: sess.Sub, Bid: sess.Bid,
			More: t.More, Result: res, Iat: now, Exp: now + ticketSeconds}) // a failure: the page's neutral words
	} else {
		// No session of this host was shown, so none is ended and no chain is
		// built: never an error, and no cookie cleared that was not shown.
		if len(s.r.CookiesNamed(sessionCookie)) > 0 {
			s.clearSession()
		}
		s.clearShownLogins()
		s.clearCache()
		s.redirect(signedOut + "?ended=0")
		return
	}
	s.clearShownLogins()
	if out != "" {
		out = "o=" + url.QueryEscape(out)
	}
	if len(t.Refs) == 0 {
		if out != "" {
			signedOut += "?" + out
		}
		s.clearCache()
		s.markReauth() // the next sign-in here authenticates again
		s.redirect(signedOut)
		return
	}
	tok, err := dashtok.SignTicket(s.d.priv, t)
	if err != nil {
		s.refuse(http.StatusServiceUnavailable, "unavailable")
		return
	}
	s.clearCache()
	s.markReauth() // the next sign-in here authenticates again
	next := s.origin(t.Refs[0]) + "/-/auth/logout?t=" + tok
	if out != "" {
		next += "&" + out
	}
	s.redirect(next)
}

// endable returns the session a log-out on this host ends: the request's
// live session, or else exactly one session cookie of this host and issuer,
// signed here, run out and issued less than the longest session ago and not
// itself ended by a log-out or a revocation, so that a log-out from a page
// left open past its session still ends the browser's other sessions. Each
// such cookie ends them once: the log-out it causes ends it too. With 8 h
// sessions an expired cookie therefore starts none.
func (s *signIn) endable() (dashtok.Session, bool) {
	if sess, ok := s.d.session(s.r, s.dt, s.ref, s.now); ok {
		return sess, true
	}
	cs := s.r.CookiesNamed(sessionCookie)
	if len(cs) != 1 {
		return dashtok.Session{}, false
	}
	sess, err := dashtok.OpenSession(s.d.pub, cs[0].Value)
	// Issued the longest session or more ago: what ended it may be gone — a
	// revocation's row lives that long, a log-out's a minute more — so it
	// could end the browser's later sessions once more.
	if err != nil || sess.Ref != s.ref || sess.Iss != s.is.Iss || sess.Exp <= s.now.Unix()-maxSessionSeconds ||
		s.now.Unix()-sess.Iat >= maxSessionSeconds ||
		sess.Iat < s.d.endedNotBefore(s.dt, principal{sess.Iss, sess.Sub}, sess.Bid) {
		return dashtok.Session{}, false
	}
	return sess, true
}

// clearCache asks the browser to drop what it cached of this host, so that
// Back after log-out brings no page of it back. Not "cookies" or "storage":
// the chain clears its own cookies, and Studio's storage is its own.
func (s *signIn) clearCache() { s.w.Header().Set("Clear-Site-Data", `"cache"`) }

func (s *signIn) allHosted(refs []string) bool {
	for _, ref := range refs {
		if _, ok := s.dt.file.Projects[ref]; !ok {
			return false
		}
	}
	return true
}

// signedOut is the sign-in host's page a chain ends on. It clears that
// host's session cookie and the login cookies it is shown on every visit,
// whoever asks and whatever the query. Anyone can send a browser here, so
// the page says what the node made of a log-out only on the proof of it: one
// parameter o, an outcome this gateway signed, unexpired, of the browser
// whose id cookie this host is shown (when it is shown one). Without that
// proof it says only that this page's session is ended. Nothing of the query
// is rendered.
func (s *signIn) signedOut(query string) {
	s.clearSession()
	s.clearShownLogins()
	s.clearCache()
	s.markReauth() // the next sign-in here authenticates again
	data := struct {
		Result     string // "" without a proof
		More       bool
		EndSession string
	}{}
	q, _ := url.ParseQuery(query)
	if os := q["o"]; len(os) == 1 {
		o, err := dashtok.VerifyOutcome(s.d.pub, os[0], s.now)
		bs := s.r.CookiesNamed(browserCookie)
		if err == nil && (len(bs) == 0 || len(bs) == 1 && bs[0].Value == o.Bid) {
			data.Result, data.More = o.Result, o.More
		}
	}
	if u := s.is.EndSessionURL; strings.HasPrefix(u, "https://") {
		data.EndSession = u
	}
	s.page(http.StatusOK, "signedout", data, "'none'", "'none'")
}
