package adminapi

import (
	"context"
	"strings"
	"testing"
)

// default_role names one of the roles the project was created with, and
// nothing else: a role the project does not list is refused before anything
// is submitted, and so is a role no user token may carry. A listed one is
// submitted as a settings change, and null removes it.
func TestSettings_DefaultRole_OnlyARegisteredUserRole(t *testing.T) {
	e, s := newSettingsEnv(t)
	e.active(t, demoRef)
	path := "/v1/projects/" + demoRef + "/settings"
	p, err := e.st.GetProject(context.Background(), demoRef)
	must(t, err)
	if len(p.UserRoles) != 1 || p.UserRoles[0] != "authenticated" {
		t.Fatalf("the fixture's user roles: %v", p.UserRoles)
	}
	for name, body := range map[string]string{
		"a role the project does not list": `{"default_role":"editor"}`,
		"service_role":                     `{"default_role":"service_role"}`,
		"anon":                             `{"default_role":"anon"}`,
		"postgres":                         `{"default_role":"postgres"}`,
		"another spelling":                 `{"default_role":"Authenticated"}`,
		"a list":                           `{"default_role":["authenticated"]}`,
		"a number":                         `{"default_role":1}`,
	} {
		code, b := e.do(t, "PATCH", path, body)
		if code != 400 && code != 409 {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}
	submitted := func() (n int) {
		for _, c := range s.Calls() {
			if strings.HasPrefix(c, "submit settings ") {
				n++
			}
		}
		return n
	}
	if submitted() != 0 || e.stored(t, demoRef).DefaultRole != "" {
		t.Fatalf("a refused default role was submitted (%d) or stored", submitted())
	}
	eb := e.wantCode(t, "PATCH", path, `{"default_role":"editor"}`, 400, "bad_request")
	if !strings.Contains(eb.Message, "not one of the project's user roles") || !strings.Contains(eb.Message, "authenticated") {
		t.Errorf("the refusal: %q", eb.Message)
	}

	e.wantOK(t, "PATCH", path, `{"default_role":"authenticated","aud":["client-1"]}`, 202)
	got := s.lastSettings(t)
	if got.Base.DefaultRole != "" || got.Target.DefaultRole != "authenticated" || len(got.Target.Aud) != 1 {
		t.Fatalf("submitted %+v", got)
	}
	if e.stored(t, demoRef).DefaultRole != "authenticated" {
		t.Fatalf("stored %+v", e.stored(t, demoRef))
	}
	// Removed by null, the rest of the document kept.
	e.wantOK(t, "PATCH", path, `{"default_role":null}`, 202)
	if got = s.lastSettings(t); got.Base.DefaultRole != "authenticated" || got.Target.DefaultRole != "" || len(got.Target.Aud) != 1 {
		t.Fatalf("removal submitted %+v", got)
	}
}
