package gateway

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

// Every role on every spelling near the reveal and the database password
// routes: the purpose is reveal only for an owner's or a developer's exact
// GET with the one query reveal=true, dbpass only for an owner's exact PATCH
// with no query; a developer's exact PATCH (any query) is refused; a target
// that is not in normal form never reaches the rules.
func TestDashPurpose_ParityTable(t *testing.T) {
	e := newDashEnv(t, active(), true)
	keys := "/api/v1/projects/" + refA + "/api-keys"
	db := "/api/platform/projects/" + refA + "/db-password"
	ac := "/api/platform/auth/" + refA + "/config"
	subs := map[string]string{"owner": subOwnerA, "developer": subDevA, "read_only": subROA}
	// A purpose, "!code" for a refusal of the rules, or "?" for a target the
	// gateway refuses as malformed (400 bad_request) before any rule.
	type want struct{ owner, developer, readOnly string }
	for _, c := range []struct {
		method, target string
		want
	}{
		{"GET", keys + "?reveal=true", want{"reveal", "reveal", ""}},
		{"GET", keys + "/k1?reveal=true", want{"reveal", "reveal", ""}},
		{"GET", keys + "?reveal=true&reveal=false", want{"", "", ""}},
		{"GET", keys + "?reveal=true&reveal=true", want{"", "", ""}},
		{"GET", keys + "?reveal=1", want{"", "", ""}},
		{"GET", keys + "?reveal=true;x", want{"", "", ""}},
		{"GET", keys + "?reveal=true%00", want{"", "", ""}},
		{"GET", keys + "?%72eveal=true", want{"", "", ""}},
		{"GET", keys + "??reveal=true", want{"", "", ""}},
		{"GET", "/" + keys + "?reveal=true", want{"?", "?", "?"}},
		{"GET", keys + "/k1/x?reveal=true", want{"", "", ""}},
		{"GET", keys + "%2Fk1?reveal=true", want{"?", "?", "?"}},
		{"GET", "/api/v1/projects/" + refA + "/./api-keys?reveal=true", want{"?", "?", "?"}},
		{"GET", "http://" + dhostA + keys + "?reveal=true", want{"?", "?", "?"}},
		{"HEAD", keys + "?reveal=true", want{"", "", ""}},
		{"OPTIONS", keys + "?reveal=true", want{"", "", ""}},
		{"POST", keys + "?reveal=true", want{"", "", "!read_only"}},
		{"PATCH", keys + "?reveal=true", want{"", "", "!read_only"}},
		{"PATCH", db, want{"dbpass", "!owner_only", "!read_only"}},
		{"PATCH", db + "?reveal=true", want{"", "!owner_only", "!read_only"}},
		{"PATCH", db + "?", want{"", "!owner_only", "!read_only"}},
		{"PATCH", db + "/", want{"?", "?", "?"}},
		{"PATCH", db + "%2F", want{"?", "?", "?"}},
		{"PATCH", "/" + db, want{"?", "?", "?"}},
		{"PATCH", "/api/platform/projects/" + refA + "/./db-password", want{"?", "?", "?"}},
		{"PATCH", "/api/platform/projects/" + refA + "/db-password/../db-password", want{"?", "?", "?"}},
		{"PATCH", "http://" + dhostA + db, want{"?", "?", "?"}},
		{"patch", db, want{"", "", "!read_only"}},
		{"POST", db, want{"", "", "!read_only"}},
		{"PUT", db, want{"", "", "!read_only"}},
		{"GET", db, want{"", "", ""}},
		{"HEAD", db, want{"", "", ""}},
		{"POST", "/api/platform/projects/" + refA + "/api-keys/temporary", want{"token", "token", "!read_only"}},
		{"PATCH", ac, want{"authcfg", "authcfg", "!read_only"}},
		{"PATCH", ac + "?x=1", want{"", "", "!read_only"}},
		{"PATCH", ac + "?", want{"", "", "!read_only"}},
		{"PATCH", "/API/platform/auth/" + refA + "/config", want{"", "", "!read_only"}},
		{"PATCH", "/api/platform/auth/" + refA + "/Config", want{"", "", "!read_only"}},
		{"PATCH", "/api/platform/auth/" + refA + "/c%6Fnfig", want{"", "", "!read_only"}},
		{"PATCH", ac + "/", want{"?", "?", "?"}},
		{"PATCH", ac + "%2F", want{"?", "?", "?"}},
		{"PATCH", "/" + ac, want{"?", "?", "?"}},
		{"PATCH", "/api/platform/auth/" + refA + "/./config", want{"?", "?", "?"}},
		{"PATCH", "/api/platform/auth/" + refA + "/x/../config", want{"?", "?", "?"}},
		{"PATCH", ac + "/x", want{"", "", "!read_only"}},
		{"PATCH", "/api/platform/auth/config", want{"", "", "!read_only"}},
		{"PATCH", "/api/v1/projects/" + refA + "/config/auth", want{"", "", "!read_only"}},
		{"patch", ac, want{"", "", "!read_only"}},
		{"POST", ac, want{"", "", "!read_only"}},
		{"PUT", ac, want{"", "", "!read_only"}},
		{"DELETE", ac, want{"", "", "!read_only"}},
		{"GET", ac, want{"", "", ""}},
	} {
		for role, w := range map[string]string{"owner": c.owner, "developer": c.developer, "read_only": c.readOnly} {
			name := role + " " + c.method + " " + c.target
			r := e.as(t, rawReq(c.method, dhostA, c.target), refA, subs[role])
			if w == "?" {
				e.dexpect(t, name, r, 400, "bad_request")
				continue
			}
			if len(w) > 0 && w[0] == '!' {
				e.dexpect(t, name, r, 403, w[1:])
				continue
			}
			if p := e.passes(t, name, r).Purpose; p != w {
				t.Errorf("%s: purpose %q, want %q", name, p, w)
			}
		}
	}
}

// The role is read from the table on every request: an owner lowered to
// developer between two PATCHes is refused the second; a developer raised to
// owner gets dbpass on the next; a developer lowered to read_only loses
// reveal on the next GET.
func TestDashPurpose_RoleChangeBetweenRequests(t *testing.T) {
	e := newDashEnv(t, active(), true)
	keys := "/api/v1/projects/" + refA + "/api-keys?reveal=true"
	db := "/api/platform/projects/" + refA + "/db-password"
	f := dfile(1)
	setRole := func(sub, role string) {
		f.Generation++
		p := f.Projects[refA]
		for i := range p.Members {
			if p.Members[i].Sub == sub {
				p.Members[i].Role = role
			}
		}
		f.Projects[refA] = p
		e.retable(t, f)
	}
	if p := e.passes(t, "owner first", e.as(t, rawReq("PATCH", dhostA, db), refA, subOwnerA)).Purpose; p != "dbpass" {
		t.Fatalf("owner first: %q", p)
	}
	setRole(subOwnerA, "developer")
	e.dexpect(t, "owner lowered", e.as(t, rawReq("PATCH", dhostA, db), refA, subOwnerA), 403, "owner_only")
	if p := e.passes(t, "owner lowered, reveal", e.as(t, rawReq("GET", dhostA, keys), refA, subOwnerA)).Purpose; p != "reveal" {
		t.Fatalf("owner lowered to developer, reveal: %q", p)
	}
	setRole(subDevA, "owner")
	if p := e.passes(t, "developer raised", e.as(t, rawReq("PATCH", dhostA, db), refA, subDevA)).Purpose; p != "dbpass" {
		t.Fatalf("developer raised: %q", p)
	}
	setRole(subOwnerA, "read_only")
	if p := e.passes(t, "lowered to read_only", e.as(t, rawReq("GET", dhostA, keys), refA, subOwnerA)).Purpose; p != "" {
		t.Fatalf("lowered to read_only, reveal: %q", p)
	}
	e.dexpect(t, "lowered to read_only, PATCH", e.as(t, rawReq("PATCH", dhostA, db), refA, subOwnerA), 403, "read_only")
	f.Generation++
	p := f.Projects[refA]
	p.Members = p.Members[1:] // the owner (now read_only) removed
	f.Projects[refA] = p
	e.retable(t, f)
	e.dexpect(t, "removed", e.as(t, rawReq("PATCH", dhostA, db), refA, subOwnerA), 403, "")
}

// The database password's PATCH carries at most 1 KiB at every hop: the
// gateway refuses a larger one before it reaches the dashboard.
func TestDashPurpose_DBPassBodyCap(t *testing.T) {
	e := newDashEnv(t, active(), true)
	r := e.as(t, rawReq("PATCH", dhostA, "/api/platform/projects/"+refA+"/db-password"), refA, subOwnerA)
	body := `{"password":"` + strings.Repeat("a", 1012) + `"}`
	r.Body, r.ContentLength = nopCloser{strings.NewReader(body)}, int64(len(body))
	e.dexpect(t, "1025 bytes", r, 413, "body_too_large")
}

// The authcfg route: a non-member and a member of another project are
// refused on every spelling; its body cap is 64 KiB on every spelling a
// server may route as it, declared or not.
func TestDashPurpose_AuthConfig(t *testing.T) {
	e := newDashEnv(t, active(), true)
	ac := "/api/platform/auth/" + refA + "/config"
	for _, target := range []string{ac, ac + "?x=1", "/API/platform/auth/" + refA + "/Config", "/api/platform/auth/" + refA + "/c%6Fnfig"} {
		for name, sub := range map[string]string{"stranger": "nobody", "member of B": subOwnerB} {
			e.dexpect(t, name+" "+target, e.as(t, rawReq("PATCH", dhostA, target), refA, sub), 403, "not_a_member")
		}
	}
	e.dexpect(t, "another ref", e.as(t, rawReq("PATCH", dhostA, "/api/platform/auth/"+refB+"/config"), refA, subOwnerA), 404, "not_found")
	with := func(target, body string, length int64) *http.Request {
		r := e.as(t, rawReq("PATCH", dhostA, target), refA, subDevA)
		r.Body, r.ContentLength = nopCloser{strings.NewReader(body)}, length
		return r
	}
	cap := strings.Repeat("x", 64<<10)
	for _, target := range []string{ac, "/API/platform/auth/" + refA + "/Config", ac + "?x=1"} {
		e.dexpect(t, "declared above 64 KiB "+target, with(target, cap+"x", 64<<10+1), 413, "body_too_large")
	}
	e.readBody = true
	defer func() { e.readBody = false }()
	for _, c := range []struct {
		name, target, body string
		tooLarge           bool
	}{{"at 64 KiB", ac, cap, false}, {"undeclared above", ac, cap + "x", true}, {"undeclared above, capitals", "/API/platform/auth/" + refA + "/CONFIG", cap + "x", true}} {
		e.passes(t, c.name, with(c.target, c.body, -1))
		var mb *http.MaxBytesError
		if got := errors.As(e.bodyErr, &mb); got != c.tooLarge {
			t.Errorf("%s: body error %v", c.name, e.bodyErr)
		}
	}
}

// No dashboard route gives a read_only member a purpose under which the
// socket releases a service_role key or token, or changes a setting: every
// write but the two statement paths is refused (rule 8), and the reveal is
// an owner's or a developer's.
func TestDashPurpose_ReadOnlyGetsNone(t *testing.T) {
	e := newDashEnv(t, active(), true)
	for _, target := range []string{
		"/api/platform/projects/" + refA + "/api-keys/temporary", "/api/edge-functions/test",
		"/api/v1/projects/" + refA + "/api-keys?reveal=true", "/api/v1/projects/" + refA + "/api-keys/k1?reveal=true",
		"/api/platform/projects/" + refA + "/db-password", "/api/platform/auth/" + refA + "/config",
		"/api/platform/auth/" + refA + "/users", "/api/platform/auth/" + refA + "/invite",
		"/api/platform/pg-meta/" + refA + "/query", "/api/parse-query",
	} {
		for _, m := range []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"} {
			e.resetSeams()
			e.do(e.as(t, rawReq(m, dhostA, target), refA, subROA))
			e.mu.Lock()
			for _, dr := range e.fwd {
				if dr.Purpose != "" {
					t.Errorf("read_only %s %s: purpose %q", m, target, dr.Purpose)
				}
			}
			e.mu.Unlock()
		}
	}
}

// The Auth user-admin routes carry the token purpose for an owner's or a
// developer's request spelled exactly with no query; read_only and
// non-members are refused on every spelling; a near miss passes with no
// purpose (the socket then issues no token); the body cap is 16 KiB.
func TestDashPurpose_AuthUserAdmin(t *testing.T) {
	e := newDashEnv(t, active(), true)
	base := "/api/platform/auth/" + refA
	id := "0d1e2f30-4a5b-4c6d-8e9f-a0b1c2d3e4f5"
	routes := [][2]string{{"POST", base + "/users"}, {"PATCH", base + "/users/" + id}, {"DELETE", base + "/users/" + id},
		{"POST", base + "/invite"}, {"POST", base + "/magiclink"}, {"POST", base + "/recover"}}
	near := [][2]string{
		{"POST", base + "/users/"}, {"POST", base + "/Users"}, {"POST", "/API/platform/auth/" + refA + "/invite"},
		{"POST", base + "/users?x=1"}, {"POST", base + "/users?"}, {"POST", base + "/invite/x"}, {"POST", base + "/recover%2fx"},
		{"POST", base + "/%75sers"}, {"PUT", base + "/users"}, {"GET", base + "/users"}, {"DELETE", base + "/users"},
		{"POST", base + "/users/" + id}, {"PATCH", base + "/users/" + strings.ToUpper(id)}, {"PATCH", base + "/users/" + id[:35]},
		{"PATCH", base + "/users/" + id + "x"}, {"DELETE", base + "/users/" + id + "/factors"},
		{"DELETE", base + "/users/" + id + "/factors/" + id}, {"PATCH", base + "/users/" + id + "/"},
		{"PATCH", base + "/users/" + strings.ReplaceAll(id, "-", "")}, {"POST", "/api/platform/auth/invite"},
		{"POST", "/api/v1/projects/" + refA + "/auth/invite"},
	}
	for _, c := range append(routes, near...) {
		exact := false
		for _, r := range routes {
			exact = exact || r == c
		}
		for role, sub := range map[string]string{"owner": subOwnerA, "developer": subDevA, "read_only": subROA, "stranger": "nobody", "member of B": subOwnerB} {
			name := role + " " + c[0] + " " + c[1]
			r := e.as(t, rawReq(c[0], dhostA, c[1]), refA, sub)
			switch {
			case strings.HasSuffix(c[1], "/") && !strings.HasSuffix(c[1], "?") || strings.Contains(c[1], "%2f"):
				e.dexpect(t, name, r, 400, "bad_request") // not in normal form: refused before any rule
			case role == "stranger" || role == "member of B":
				e.dexpect(t, name, r, 403, "not_a_member")
			case role == "read_only" && c[0] != "GET":
				e.dexpect(t, name, r, 403, "read_only")
			default:
				want := ""
				if exact && role != "read_only" {
					want = "token"
				}
				if p := e.passes(t, name, r).Purpose; p != want {
					t.Errorf("%s: purpose %q, want %q", name, p, want)
				}
			}
		}
	}
	e.dexpect(t, "another ref", e.as(t, rawReq("POST", dhostA, "/api/platform/auth/"+refB+"/invite"), refA, subOwnerA), 404, "not_found")
	big := strings.Repeat("x", 16<<10)
	for _, target := range []string{base + "/users", base + "/users/" + id, "/API/platform/auth/" + refA + "/INVITE", base + "/users/" + id + "/factors"} {
		r := e.as(t, rawReq("PATCH", dhostA, target), refA, subDevA)
		r.Body, r.ContentLength = nopCloser{strings.NewReader(big + "x")}, 16<<10+1
		e.dexpect(t, "above 16 KiB "+target, r, 413, "body_too_large")
	}
	r := e.as(t, rawReq("POST", dhostA, base+"/users"), refA, subDevA)
	r.Body, r.ContentLength = nopCloser{strings.NewReader(big)}, 16<<10
	if p := e.passes(t, "at 16 KiB", r).Purpose; p != "token" {
		t.Errorf("at 16 KiB: purpose %q", p)
	}
}
