package adminapi

import (
	"strings"
	"testing"
)

// default_role is accepted only beside an audience list, whichever of the
// two a request changes: the role without a list is a 400, and so is the
// list's removal while the role is set. Controls on the same path: the pair
// together, the role onto a stored list, the list changed but kept, both
// removed together, and the list removed once the role is gone.
func TestSettings_DefaultRole_NeedsAnAudienceList(t *testing.T) {
	e, s := newSettingsEnv(t)
	e.active(t, demoRef)
	path := "/v1/projects/" + demoRef + "/settings"
	submitted := func() (n int) {
		for _, c := range s.Calls() {
			if strings.HasPrefix(c, "submit settings ") {
				n++
			}
		}
		return n
	}
	refused := func(name, body string) {
		t.Helper()
		before, stored := submitted(), e.stored(t, demoRef)
		eb := e.wantCode(t, "PATCH", path, body, 400, "bad_request")
		if !strings.Contains(eb.Message, "default_role needs an audience list") {
			t.Errorf("%s: %q", name, eb.Message)
		}
		if after := e.stored(t, demoRef); submitted() != before || after.DefaultRole != stored.DefaultRole || len(after.Aud) != len(stored.Aud) {
			t.Fatalf("%s: the refused change was submitted or stored", name)
		}
	}
	// Setting the role: no list anywhere.
	refused("the role alone", `{"default_role":"authenticated"}`)
	refused("the role with an empty list", `{"default_role":"authenticated","aud":[]}`)
	refused("the role with the list removed in the same call", `{"default_role":"authenticated","aud":null}`)
	// Controls: the pair in one call; and the role onto a list already stored.
	e.wantOK(t, "PATCH", path, `{"default_role":"authenticated","aud":["app-client"]}`, 202)
	e.wantOK(t, "PATCH", path, `{"default_role":null}`, 202)
	if got := e.stored(t, demoRef); got.DefaultRole != "" || len(got.Aud) != 1 {
		t.Fatalf("stored %+v", got)
	}
	e.wantOK(t, "PATCH", path, `{"default_role":"authenticated"}`, 202)

	// Clearing the list while the role is set.
	refused("the list removed", `{"aud":null}`)
	refused("the list emptied", `{"aud":[]}`)
	// Controls: the list changed but not emptied; another setting beside the
	// pair; both removed together; then the list alone, the role being gone.
	e.wantOK(t, "PATCH", path, `{"aud":["app-client","second-client"]}`, 202)
	e.wantOK(t, "PATCH", path, `{"api":{"max_rows":10}}`, 202)
	e.wantOK(t, "PATCH", path, `{"default_role":null,"aud":null}`, 202)
	if got := e.stored(t, demoRef); got.DefaultRole != "" || len(got.Aud) != 0 {
		t.Fatalf("stored %+v", got)
	}
	e.wantOK(t, "PATCH", path, `{"aud":["app-client"]}`, 202)
	e.wantOK(t, "PATCH", path, `{"aud":null}`, 202)
}
