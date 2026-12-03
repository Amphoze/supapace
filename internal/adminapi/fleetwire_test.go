package adminapi

import "testing"

// The admin API as the daemon builds it serves the node's own fleet routes
// beside the enrolment's. Control: a path that is no route is not found.
func TestNew_ServesTheFleetOwnRoutes(t *testing.T) {
	o := &ownOps{member: true}
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/v1/fleet/self", ""},
		{"GET", "/v1/fleet/pending", ""},
		{"POST", "/v1/fleet/published", `{"keys":[]}`},
	} {
		if code, v := fleetCall(t, o, c.method, c.path, c.body); code != 200 {
			t.Errorf("%s %s: %d %v", c.method, c.path, code, v)
		}
	}
	if code, _ := fleetCall(t, o, "GET", "/v1/fleet/nothing", ""); code != 404 {
		t.Errorf("control: %d", code)
	}
}

// The admin API as the daemon builds it serves the routes of a move's target
// side. Control: with operations that have none of them, they are not found.
func TestNew_ServesTheFleetImportRoutes(t *testing.T) {
	path := "/v1/fleet/import/" + importRef + "/give-back"
	if code, v := fleetCall(t, &importOps{}, "POST", path, `{}`); code != 200 {
		t.Errorf("give-back: %d %v", code, v)
	}
	if code, _ := fleetCall(t, &ownOps{member: true}, "POST", path, `{}`); code != 404 {
		t.Errorf("control: %d", code)
	}
}

// And the routes of the side a project leaves. Control: as above.
func TestNew_ServesTheMoveRoutes(t *testing.T) {
	path := "/v1/projects/" + moveRef + "/move/preflight"
	if code, v := fleetCall(t, &moveOps{}, "GET", path, ""); code != 200 || v["state"] != "active" {
		t.Errorf("preflight: %d %v", code, v)
	}
	if code, _ := fleetCall(t, &ownOps{member: true}, "GET", path, ""); code != 404 {
		t.Errorf("control: %d", code)
	}
}

// The list takes the states a fleet adds to a project's life. Control: a
// word that is no state is still refused.
func TestAPI_ListTakesTheFleetStates(t *testing.T) {
	e := newEnv(t)
	for _, s := range []string{"parked", "moved", "importing", "fenced"} {
		e.wantOK(t, "GET", "/v1/projects?state="+s, "", 200)
	}
	e.wantCode(t, "GET", "/v1/projects?state=gone", "", 400, "bad_request")
}

// A request the node refuses because it is declared lost answers node_lost.
func TestAPI_ANodeDeclaredLostAnswersNodeLost(t *testing.T) {
	e := newEnv(t)
	e.active(t, demoRef)
	e.ops.submitErr = ErrNodeLost
	if eb := e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/restart", `{}`, 409, "node_lost"); eb.Message != ErrNodeLost.Error() {
		t.Fatalf("message %q", eb.Message)
	}
}
