package pgconf

import (
	"net/netip"
	"strings"
	"testing"
)

// The role of a request whose token names none is db-anon-role: "anon" as
// built, the project's default role when it has one. Only a role name is
// rendered: nothing that could leave the quoted value or add a line.
func TestPostgREST_NoRoleRole(t *testing.T) {
	base := PostgRESTConfig{ClusterAddr: netip.MustParseAddr("10.213.3.66"), AuthenticatorPassword: "synthetic-test-password-0000"}
	plain, err := PostgREST(base)
	if err != nil || strings.Count(string(plain), "db-anon-role = \"anon\"\n") != 1 {
		t.Fatalf("as built: %v\n%s", err, plain)
	}
	c := base
	c.NoRoleRole = "editor_1"
	got, err := PostgREST(c)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(string(plain), `db-anon-role = "anon"`, `db-anon-role = "editor_1"`, 1); string(got) != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	for _, bad := range []string{`a"`, "1a", "a,b", "a, b", "A", "a\nb", "$x", `x" db-config = "true`, "a b", "a-b", strings.Repeat("a", 64), " "} {
		c.NoRoleRole = bad
		if out, err := PostgREST(c); err == nil {
			t.Errorf("%q rendered:\n%s", bad, out)
		}
	}
}
