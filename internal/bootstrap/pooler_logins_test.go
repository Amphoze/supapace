package bootstrap

import (
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/pgconf"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// TestPoolerHelper_PlatformLoginsAreNamedByTheRule: every database login the
// platform makes for itself — the ones the cluster's reserved-role list adds,
// and the shared services' — is named supapace_*, which the helper refuses
// (the manager's row apart), or is in the helper's list. A new platform login
// named otherwise fails here.
func TestPoolerHelper_PlatformLoginsAreNamedByTheRule(t *testing.T) {
	out, err := pgconf.Supautils([]byte("supautils.reserved_roles = 'x'\nsupautils.privileged_extensions = 'y'"), false)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.SplitN(string(out), "\n", 2)[0]
	logins := []string{svccfg.RealtimeLogin, svccfg.StorageLogin}
	for _, r := range strings.Split(strings.Trim(strings.SplitN(line, "=", 2)[1], " '"), ",") {
		if r = strings.TrimSpace(r); r != "x" {
			logins = append(logins, r)
		}
	}
	listed := helperExcluded(t)
	for _, l := range logins {
		if !strings.HasPrefix(l, "supapace_") && !contains(listed, l) {
			t.Errorf("platform login %s is neither supapace_* nor in the helper's list", l)
		}
	}
	if len(logins) < 4 {
		t.Fatalf("control: read %v", logins)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// TestHelper_ReturnsNothingForAPlatformLogin: a login named supapace_* —
// Realtime's per-project login, and one the platform may add later — is
// never returned, whatever its password; on the same path a project's own
// login and the manager are.
func TestHelper_ReturnsNothingForAPlatformLogin(t *testing.T) {
	c := startPoolerCluster(t)
	adm := c.dial("supabase_admin")
	rows := func(role string) string {
		c.exec(adm, "do $$ begin create role "+role+"; exception when duplicate_object then null; end $$")
		c.exec(adm, "alter role "+role+" login password '"+rnd(12)+"'")
		return c.str(adm, "select count(*)::text from supapace_pooler.get_auth($1)", role)
	}
	for _, role := range []string{svccfg.RealtimeLogin, "supapace_later"} {
		if n := rows(role); n != "0" {
			t.Errorf("%s: %s rows", role, n)
		}
	}
	for _, role := range []string{"t_project_login", "supapace_pooler"} {
		if role == "supapace_pooler" {
			if n := c.str(adm, "select count(*)::text from supapace_pooler.get_auth($1)", role); n != "1" {
				t.Errorf("control %s: %s rows", role, n)
			}
			continue
		}
		if n := rows(role); n != "1" {
			t.Errorf("control %s: %s rows", role, n)
		}
	}
}
