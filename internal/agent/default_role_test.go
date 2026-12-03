package agent

import (
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/routes"
)

// A project's default role reaches both readers of a token from one field:
// the route entry's default_role, which the gateway applies, and the REST
// service's db-anon-role. A role that is not one of the project's own user
// roles, or that no user token may carry, is rendered into neither file.
func TestDefaultRole_RouteAndRESTFromTheSpec(t *testing.T) {
	a, _, s := prAgent(t, 15)
	s.UserRoles = []string{"authenticated", "editor"}
	conf := func(s Spec) string {
		t.Helper()
		files, err := a.postgrestFiles(s)
		if err != nil {
			t.Fatal(err)
		}
		return string(files[1].data)
	}
	if c, r := conf(s), a.RouteFor(s, "active"); !strings.Contains(c, "db-anon-role = \"anon\"\n") || r.DefaultRole != "" {
		t.Fatalf("no default: route %q, configuration\n%s", r.DefaultRole, c)
	}
	s.DefaultRole = "editor"
	c, r := conf(s), a.RouteFor(s, "active")
	if !strings.Contains(c, "db-anon-role = \"editor\"\n") || strings.Contains(c, `"anon"`) || r.DefaultRole != "editor" {
		t.Fatalf("default editor: route %q, configuration\n%s", r.DefaultRole, c)
	}
	// The entry is one the route file takes.
	r.Keys = []routes.Key{{KID: "a", Class: "anon", Kty: "RSA"}, {KID: "s", Class: "service_role", Kty: "RSA"}}
	if _, err := (routes.File{Generation: 1, Domain: "sp.test", Projects: map[string]routes.Project{s.Ref: r}}).Marshal(); err != nil {
		t.Fatalf("the route file refuses the entry: %v", err)
	}
	for name, mod := range map[string]func(*Spec){
		"not a user role of the project": func(s *Spec) { s.DefaultRole = "admin" },
		"the project lists none":         func(s *Spec) { s.UserRoles = nil },
		"service_role, though listed":    func(s *Spec) { s.UserRoles, s.DefaultRole = []string{"service_role"}, "service_role" },
		"anon, though listed":            func(s *Spec) { s.UserRoles, s.DefaultRole = []string{"anon"}, "anon" },
		"a platform role, though listed": func(s *Spec) { s.UserRoles, s.DefaultRole = []string{"supabase_admin"}, "supabase_admin" },
	} {
		bad := s
		mod(&bad)
		if files, err := a.postgrestFiles(bad); err == nil {
			t.Errorf("%s: rendered\n%s", name, files[1].data)
		}
	}
}
