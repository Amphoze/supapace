package adminapi

import (
	"strings"
	"testing"
)

// rotate_db_password on a change that owes no re-key (a role raised, or the
// role the member has) is refused with nothing changed: an asked rotation is
// never dropped in silence. The service key's pair refuses an owner who stays
// an owner the same way.
func TestMemberChange_RotateDBPasswordNotOwedIsRefused(t *testing.T) {
	for _, c := range []struct{ name, from, to string }{
		{"developer to owner", "developer", "owner"},
		{"read_only to developer", "read_only", "developer"},
		{"developer stays developer", "developer", "developer"},
		{"read_only stays read_only", "read_only", "read_only"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.withDashCreds(t)
			e.active(t, demoRef)
			e.setIssuer(t)
			e.memberOf(t, "a", c.from)
			eb := e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/members/role",
				`{"subject":"a","role":"`+c.to+`","rotate_db_password":true}`, 400, "bad_request")
			if !strings.Contains(eb.Message, "rotate_db_password") || !strings.Contains(eb.Message, "supapace project reset-password "+demoRef) {
				t.Fatalf("%q", eb.Message)
			}
			if got := e.role(t, dashIss, "a"); got != c.from || len(rekeyOps(t, e, demoRef)) != 0 {
				t.Fatalf("changed: role %q, %d re-keys", got, len(rekeyOps(t, e, demoRef)))
			}
			// Control: the same change without the field is served, and keep_db_password stays a no-op.
			e.wantOK(t, "POST", "/v1/projects/"+demoRef+"/members/role", `{"subject":"a","role":"`+c.to+`","keep_db_password":true}`, 200)
		})
	}
}
