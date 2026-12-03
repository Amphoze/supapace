package store

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// default_role is one role name a user token may carry: the document refuses
// a platform role and anything that is not a name. Whether the project lists
// it is the API's check, which knows the project. Absent, the document is
// what it was.
func TestProjectSettings_DefaultRole(t *testing.T) {
	for _, ok := range []string{"", "authenticated", "editor", "_x9"} {
		if err := (ProjectSettings{DefaultRole: ok}).Validate(nodecfg.Config{}, nil, 120); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"anon", "service_role", "authenticator", "postgres", "supabase_admin", "supabase_x", "pg_monitor", "supapace_backup",
		"Editor", "a b", "a,b", `a"`, "1a", "a-b", "a\nb", " "} {
		if err := (ProjectSettings{DefaultRole: bad}).Validate(nodecfg.Config{}, nil, 120); !errors.Is(err, ErrConflict) {
			t.Errorf("%q: %v, want a conflict", bad, err)
		}
	}
	b, err := json.Marshal(ProjectSettings{})
	if err != nil || string(b) != `{}` {
		t.Errorf("an empty document marshals as %s", b)
	}
	if b, _ = json.Marshal(ProjectSettings{DefaultRole: "editor"}); string(b) != `{"default_role":"editor"}` {
		t.Errorf("%s", b)
	}
}
