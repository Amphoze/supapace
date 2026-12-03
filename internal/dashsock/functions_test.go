package dashsock

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

// The functions of a project with Functions on, to every member role: the
// slugs and the environment's names, never a value; with Functions off, 409
// and the store is not read. A member of another project gets nothing of A.
func TestFunctions_ListAndNames(t *testing.T) {
	r := newRig(t)
	st, b := r.call("/v1/functions", r.assertion(refA, "owner-1", dashcfg.RoleOwner, ""))
	if st != 409 || !strings.Contains(string(b), `"code":"no_service"`) {
		t.Fatalf("Functions off: %d %s", st, b)
	}
	for _, c := range r.f.take() {
		if strings.HasPrefix(c, "Functions") {
			t.Fatalf("the store was read with Functions off: %v", c)
		}
	}
	r.f.mu.Lock()
	fa := r.f.facts[refA]
	fa.Services.Functions = true
	r.f.facts[refA] = fa
	r.f.fns = []Function{{Slug: "hello", Version: 3, VerifyJWT: true, CreatedAt: "2026-12-01T00:00:00Z"}}
	r.f.envNames = []string{"API_TOKEN"}
	r.f.mu.Unlock()
	for _, who := range [][2]string{{"owner-1", dashcfg.RoleOwner}, {"dev-1", dashcfg.RoleDeveloper}, {"ro-1", dashcfg.RoleReadOnly}} {
		st, b := r.call("/v1/functions", r.assertion(refA, who[0], who[1], ""))
		if st != 200 {
			t.Fatalf("%s: %d %s", who[1], st, b)
		}
		var a FunctionsAnswer
		d := json.NewDecoder(strings.NewReader(string(b)))
		d.DisallowUnknownFields()
		if err := d.Decode(&a); err != nil || len(a.Functions) != 1 || a.Functions[0].Slug != "hello" ||
			a.Functions[0].Version != 3 || !a.Functions[0].VerifyJWT || strings.Join(a.SecretNames, ",") != "API_TOKEN" {
			t.Fatalf("%s: %v %s", who[1], err, b)
		}
		// the answer is these members and no other; the store was read for this project alone
		if want := `{"functions":[{"slug":"hello","version":3,"verify_jwt":true,"created_at":"2026-12-01T00:00:00Z"}],"secret_names":["API_TOKEN"]}`; strings.TrimSpace(string(b)) != want {
			t.Fatalf("%s: answered %s, want %s", who[1], b, want)
		}
		for _, c := range r.f.take() {
			if strings.HasPrefix(c, "Functions") && c != "Functions "+refA {
				t.Fatalf("%s: the store was read as %q", who[1], c)
			}
		}
	}
	// none deployed: empty lists, not null
	r.f.mu.Lock()
	r.f.fns, r.f.envNames = nil, nil
	r.f.mu.Unlock()
	if st, b := r.call("/v1/functions", r.assertion(refA, "dev-1", dashcfg.RoleDeveloper, "")); st != 200 ||
		string(b) != `{"functions":[],"secret_names":[]}`+"\n" && string(b) != `{"functions":[],"secret_names":[]}` {
		t.Fatalf("none deployed: %d %q", st, b)
	}
	// a role the member does not hold
	st, b = r.call("/v1/functions", r.assertion(refA, "ro-1", dashcfg.RoleOwner, ""))
	wantRefusal(t, st, b, 403, "not_a_member")
	// a member of another project only, and a member removed: nothing of A, and the store is not read
	r.f.mu.Lock()
	r.f.members[[3]string{refB, iss, "b-only"}] = dashcfg.RoleOwner
	delete(r.f.members, [3]string{refA, iss, "dev-1"})
	r.f.fns, r.f.envNames = []Function{{Slug: "hello", Version: 3}}, []string{"API_TOKEN"}
	r.f.mu.Unlock()
	r.f.take()
	for _, who := range [][2]string{{"b-only", dashcfg.RoleOwner}, {"dev-1", dashcfg.RoleDeveloper}} {
		st, b = r.call("/v1/functions", r.assertion(refA, who[0], who[1], ""))
		wantRefusal(t, st, b, 403, "not_a_member")
	}
	for _, c := range r.f.take() {
		if strings.HasPrefix(c, "Functions") {
			t.Fatalf("the store was read for no member: %v", c)
		}
	}
}
