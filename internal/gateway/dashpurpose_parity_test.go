package gateway

import (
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
