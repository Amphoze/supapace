package gateway

import (
	"crypto/tls"
	"net/http"
	"strings"
	"testing"
)

// TestDashZone_OneConnectionManyHosts: a browser reuses one HTTP/2 connection
// for every host of the studio domain (one certificate covers them). On the
// connection made for project A, a request for project B, for the sign-in
// host or for the studio domain is judged by its Host alone: B's rules and
// B's session — A's session cookie is never one of B — the picker of the
// sign-in host's session, the studio domain's redirect. A Host outside the
// zone, and a server name outside it, are 421: the refusal page to a
// navigation, the error body to anything else. The projects' API zone keeps
// its own rule.
func TestDashZone_OneConnectionManyHosts(t *testing.T) {
	e := newAuthEnv(t)
	onA := func(r *http.Request) *http.Request { r.TLS = &tls.ConnectionState{ServerName: dhostA}; return r }
	sessA, sessB := e.sessionOf(t, refA, subOwnerA), e.sessionOf(t, refB, subOwnerB)

	// B on A's connection with A's cookie: no session of B.
	w := e.do(onA(get(dhostB, "/project/x", append(navTo("same-origin"), "Cookie", sessA)...)))
	if w.Code != 302 || w.Header().Get("Location") != "/-/auth/login?return=%2Fproject%2Fx" {
		t.Errorf("B on A's connection with A's session: %d %q, want the redirect to B's sign-in", w.Code, w.Header().Get("Location"))
	}
	w = e.do(onA(get(dhostB, "/api/x", "Sec-Fetch-Site", "same-origin", "Cookie", sessA)))
	if w.Code != 401 || code(w) != "login_required" {
		t.Errorf("B's API on A's connection with A's session: %d %s", w.Code, w.Body)
	}
	// With B's session (a browser sends each host its own), B is served, as B.
	e.resetSeams()
	w = e.do(onA(get(dhostB, "/project/x", append(navTo("same-origin"), "Cookie", sessB)...)))
	f, _ := e.seams()
	if w.Code != 200 || f != 1 {
		t.Fatalf("B on A's connection with B's session: %d, forwarded %d", w.Code, f)
	}
	e.mu.Lock()
	last := e.fwd[len(e.fwd)-1]
	e.mu.Unlock()
	if last.Ref != refB || last.Session.Sub != subOwnerB {
		t.Errorf("B on A's connection with B's session: %d, forwarded %d", w.Code, f)
	}
	// The sign-in host and the studio domain on A's connection.
	if w := e.do(onA(get(signInH, "/", append(navTo("same-origin"), "Cookie", e.sessionOf(t, "_", subOwnerA))...))); w.Code != 200 {
		t.Errorf("the picker on A's connection: %d", w.Code)
	}
	if w := e.do(onA(get(studioDom, "/"))); w.Code != 302 {
		t.Errorf("the studio domain on A's connection: %d", w.Code)
	}

	// A server name outside the zone: 421, a page to a navigation.
	out := func(r *http.Request) *http.Request { r.TLS = &tls.ConnectionState{ServerName: hostA}; return r }
	page := e.do(out(get(dhostA, "/", append(navTo("same-origin"), "Accept", "text/html", "Cookie", sessA)...)))
	if page.Code != 421 || code(page) != "misdirected" || page.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("a navigation, server name outside the zone: %d %s", page.Code, page.Body)
	}
	js := e.do(out(get(dhostA, "/api/x", "Sec-Fetch-Site", "same-origin", "Cookie", sessA)))
	if js.Code != 421 || js.Body.String() != `{"code":"misdirected"}` {
		t.Errorf("a fetch, server name outside the zone: %d %s", js.Code, js.Body)
	}
	// A Host outside the zone on A's connection: the projects' API host is
	// judged by its own rule — 421 — and never as a studio host.
	if w := e.do(onA(withKey(req("GET", hostA, "/rest/v1/x", nil), "k"))); w.Code != 421 {
		t.Errorf("the projects' API host on A's connection: %d %s", w.Code, w.Body)
	}
}

// TestDashZone_ServerNameForms: the server name is read as the certificate
// choice reads it — in any letter case — and is in the zone when it is the
// studio domain or exactly one label under it, whatever the label; a client
// that sent none is judged by its Host. A name that only ends like the studio
// domain, has an empty label, a second label, a port, a trailing dot, or is
// an address is outside it. The page of the 421 offers the sign-in host's Log
// out, never this connection's own.
func TestDashZone_ServerNameForms(t *testing.T) {
	e := newDashEnv(t, active(), true)
	sn := func(name string) *http.Request {
		r := e.as(t, rawReq("GET", dhostA, "/"), refA, subOwnerA)
		r.TLS = &tls.ConnectionState{ServerName: name}
		return r
	}
	for _, in := range []string{"", studioDom, strings.ToUpper(dhostB), strings.ToUpper(studioDom), signInH, "no-such-label." + studioDom} {
		if dr := e.passes(t, "server name "+in, sn(in)); dr.Ref != refA {
			t.Errorf("server name %q: judged as %s, want %s", in, dr.Ref, refA)
		}
	}
	for _, out := range []string{"." + studioDom, "x." + dhostB, "x" + studioDom, studioDom + ".other.test", dhostB + ":443",
		dhostB + ".", "192.0.2.1", hostA} {
		e.dexpect(t, "server name "+out, sn(out), 421, "misdirected")
	}
	r := sn(hostA)
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Accept", "text/html")
	w := e.do(r)
	if w.Code != 421 || !strings.Contains(w.Body.String(), `href="https://`+signInH+`/-/auth/logout"`) || strings.Contains(w.Body.String(), `href="/-/auth/logout"`) {
		t.Errorf("the page of a 421: %d %s", w.Code, w.Body)
	}
}
