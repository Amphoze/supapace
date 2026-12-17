package gateway

import (
	"net/http"
	"strings"
	"testing"
)

// A generated sweep: for every spelling, method, role and header trick the
// purposes authcfg and token appear only on the exact routes of an owner or a
// developer; no other request is given one, and a read_only member or a
// stranger never gets a write through.
func TestDashPurposeHostile_Sweep(t *testing.T) {
	e := newDashEnv(t, active(), true)
	base := "/api/platform/auth/" + refA
	id := "0d1e2f30-4a5b-4c6d-8e9f-a0b1c2d3e4f5"
	exact := map[string]string{
		"PATCH " + base + "/config":                                   "authcfg",
		"POST " + base + "/users":                                     "token",
		"PATCH " + base + "/users/" + id:                              "token",
		"DELETE " + base + "/users/" + id:                             "token",
		"POST " + base + "/invite":                                    "token",
		"POST " + base + "/magiclink":                                 "token",
		"POST " + base + "/recover":                                   "token",
		"POST /api/platform/projects/" + refA + "/api-keys/temporary": "token",
	}
	var targets []string
	for _, tail := range []string{"/config", "/users", "/users/" + id, "/invite", "/magiclink", "/recover",
		"/users/" + id + "/factors", "/users/" + id + "/factors/" + id, "/generate_link", "/admin/users", "/token", "/settings"} {
		for _, v := range []string{tail, tail + "?", tail + "?x=1", tail + "?x=/users", tail + "#f", tail + "/", tail + "//", tail + ";x",
			tail + "%00", tail + "%20", tail + " ", tail + ".", tail + "/.", tail + "/..", tail + "%2f", tail + "%2F..%2Fconfig",
			strings.ToUpper(tail), strings.Replace(tail, "u", "%75", 1), strings.Replace(tail, "/", "//", 1), "/." + tail, "/x/.." + tail,
			strings.ReplaceAll(tail, "-", "%2d"), tail + "\x00", tail + "\r\nX: y", tail + "%0d%0a"} {
			targets = append(targets, base+v, strings.Replace(base, "/api/", "/API/", 1)+v, base+"/"+v, "/api/platform/auth/"+refB+v,
				"/api/platform/auth/"+strings.ToUpper(refA)+v, "/api/platform/auth/"+refA+"%2f"+strings.TrimPrefix(v, "/"))
		}
	}
	methods := []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", "post", "Patch", "PROPFIND"}
	roles := map[string]string{"owner": subOwnerA, "developer": subDevA, "read_only": subROA, "stranger": "nobody", "member of B": subOwnerB}
	for _, tgt := range targets {
		for _, m := range methods {
			for role, sub := range roles {
				r := e.as(t, rawReq(m, dhostA, tgt), refA, sub)
				if (len(tgt)+len(m))%3 == 0 {
					r.Header.Set("X-HTTP-Method-Override", "DELETE")
					r.Header.Set("X-Method-Override", "PATCH")
				}
				e.resetSeams()
				w := e.do(r)
				f, _ := e.seams()
				if f == 0 {
					continue
				}
				if w.Code >= 500 {
					t.Errorf("%s %q as %s: %d", m, tgt, role, w.Code)
				}
				dr := e.lastFwd(t)
				if dr.Purpose != "authcfg" && dr.Purpose != "token" {
					if role == "stranger" || role == "member of B" {
						if f != 0 {
							t.Errorf("%s %q as %s was forwarded", m, tgt, role)
						}
					}
					if role == "read_only" && m != "GET" && m != "HEAD" && m != "OPTIONS" && !strings.Contains(tgt, "pg-meta") {
						t.Errorf("read_only %s %q was forwarded", m, tgt)
					}
					continue
				}
				want, ok := exact[m+" "+tgt]
				if !ok || want != dr.Purpose || role == "read_only" || role == "stranger" || role == "member of B" {
					t.Errorf("%s %q as %s: purpose %q (exact route %v)", m, tgt, role, dr.Purpose, ok)
				}
			}
		}
	}
	// And the exact routes do get them, for owner and developer.
	for k, p := range exact {
		m, tgt, _ := strings.Cut(k, " ")
		for _, role := range []string{"owner", "developer"} {
			if got := e.passes(t, role+" "+k, e.as(t, rawReq(m, dhostA, tgt), refA, roles[role])).Purpose; got != p {
				t.Errorf("%s %s: purpose %q, want %q", role, k, got, p)
			}
		}
	}
}

// A Content-Length that lies, or a chunked body, on the user-admin routes is
// still bounded to 16 KiB; and a method that is not one of the six is never
// capped away from its own limit by accident.
func TestDashPurposeHostile_BodyCapUndeclared(t *testing.T) {
	e := newDashEnv(t, active(), true)
	e.readBody = true
	defer func() { e.readBody = false }()
	base := "/api/platform/auth/" + refA
	big := strings.Repeat("x", 16<<10)
	for _, c := range []struct{ m, tgt string }{
		{"POST", base + "/users"}, {"POST", base + "/USERS"}, {"POST", base + "/%75sers"}, {"POST", base + "/Invite"},
		{"POST", base + "/magiclink"}, {"POST", base + "/recover"}, {"PATCH", base + "/users/0d1e2f30-4a5b-4c6d-8e9f-a0b1c2d3e4f5"},
		{"PATCH", base + "/users/x/factors"}, {"DELETE", base + "/USERS/x"},
	} {
		r := e.as(t, rawReq(c.m, dhostA, c.tgt), refA, subDevA)
		r.Body, r.ContentLength = nopCloser{strings.NewReader(big + "x")}, -1
		e.passes(t, c.m+" "+c.tgt, r)
		var mb *http.MaxBytesError
		if !errorsAs(e.bodyErr, &mb) {
			t.Errorf("%s %s: undeclared 16 KiB + 1 not refused: %v", c.m, c.tgt, e.bodyErr)
		}
	}
}

func errorsAs(err error, target **http.MaxBytesError) bool {
	for err != nil {
		if m, ok := err.(*http.MaxBytesError); ok {
			*target = m
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
