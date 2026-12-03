package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type ownOps struct {
	fakeOps
	member bool
	asked  []string
}

func (o *ownOps) FleetSelf(context.Context) (FleetSelf, error) {
	if !o.member {
		return FleetSelf{}, ErrNotInFleet
	}
	return FleetSelf{Node: "a", Fleet: "f1", Image: "sha256:ab", Arch: "amd64", Schema: 11,
		Services: FleetServices{Realtime: true, Issuer: "https://i.example\x00"}, Admission: FleetAdmissionOut{MemAllocMB: 8, FreeSlices: 3}}, nil
}

func (o *ownOps) FleetPending(context.Context) ([]FleetPendingToken, error) {
	if !o.member {
		return nil, ErrNotInFleet
	}
	return nil, nil
}

func (o *ownOps) FleetPublished(_ context.Context, keys []string) ([]FleetKeyState, error) {
	if !o.member {
		return nil, ErrNotInFleet
	}
	o.asked = keys
	var out []FleetKeyState
	for _, k := range keys {
		out = append(out, FleetKeyState{Key: k, State: "valid"})
	}
	return out, nil
}

// ownCall serves one request on a mux holding only the three routes: the
// registration in New is the integration's.
func ownCall(t *testing.T, ops Ops, method, path, body string) (int, map[string]any) {
	t.Helper()
	m := http.NewServeMux()
	(&api{ops: ops}).routeFleetOwn(m)
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	var v map[string]any
	json.Unmarshal(w.Body.Bytes(), &v)
	return w.Code, v
}

const claimKey = "owners/abcdefghij0123456789/1.claim"

func TestFleetOwnRoutes_Answers(t *testing.T) {
	o := &ownOps{member: true}
	code, v := ownCall(t, o, "GET", "/v1/fleet/self", "")
	adm, _ := v["admission"].(map[string]any)
	svc, _ := v["services"].(map[string]any)
	if code != 200 || v["node"] != "a" || v["schema"] != float64(11) || adm["free_slices"] != float64(3) ||
		svc["realtime"] != true || strings.Contains(svc["issuer"].(string), "\x00") {
		t.Errorf("self: %d %v", code, v)
	}
	if code, v = ownCall(t, o, "GET", "/v1/fleet/pending", ""); code != 200 || v["tokens"] == nil {
		t.Errorf("pending: %d %v (a list, never null)", code, v)
	}
	code, v = ownCall(t, o, "POST", "/v1/fleet/published", `{"keys":["`+claimKey+`","nodes/a.enrol","lost/a.lost"]}`)
	if rows, _ := v["read"].([]any); code != 200 || len(rows) != 3 || len(o.asked) != 3 {
		t.Errorf("published: %d %v", code, v)
	}
	if code, v = ownCall(t, o, "POST", "/v1/fleet/published", `{"keys":[]}`); code != 200 || v["read"] == nil {
		t.Errorf("no keys: %d %v", code, v)
	}
}

func TestFleetOwnRoutes_Refusals(t *testing.T) {
	o := &ownOps{member: true}
	many := func(n int) string {
		return `{"keys":[` + strings.TrimSuffix(strings.Repeat(`"`+claimKey+`",`, n), ",") + `]}`
	}
	// The control: 64 well-formed keys; the refusals: one more, and each form wrong.
	if code, v := ownCall(t, o, "POST", "/v1/fleet/published", many(maxPublishedKeys)); code != 200 {
		t.Errorf("64 keys: %d %v", code, v)
	}
	o.asked = nil
	bad := []string{many(maxPublishedKeys + 1),
		`{"keys":["owners/abcdefghij0123456789/0.claim"]}`, `{"keys":["owners/abcdefghij0123456789/1.other"]}`,
		`{"keys":["owners/short/1.claim"]}`, `{"keys":["owners/abcdefghij0123456789/1.claim/"]}`, `{"keys":["../nodes/a.enrol"]}`,
		`{"keys":["nodes/A.enrol"]}`, `{"keys":["nodes/a.lost"]}`, `{"keys":["` + claimKey + `\n"]}`, `{"keys":[""]}`,
		`{"keys":["` + claimKey + `"],"x":1}`, `{"keys":"` + claimKey + `"}`, `[]`, ``}
	for _, b := range bad {
		if code, v := ownCall(t, o, "POST", "/v1/fleet/published", b); code != 400 {
			t.Errorf("%.70q: %d %v", b, code, v)
		}
	}
	if len(o.asked) != 0 {
		t.Errorf("a refused call reached the node: %v", o.asked)
	}
	// Outside a fleet: 409; an Ops without the interface: 404.
	o.member = false
	for _, c := range [][3]string{{"GET", "/v1/fleet/self", ""}, {"GET", "/v1/fleet/pending", ""}, {"POST", "/v1/fleet/published", `{"keys":[]}`}} {
		if code, v := ownCall(t, o, c[0], c[1], c[2]); code != http.StatusConflict || v["code"] != "not_in_fleet" {
			t.Errorf("%s: %d %v", c[1], code, v)
		}
		if code, _ := ownCall(t, &fakeOps{}, c[0], c[1], c[2]); code != 404 {
			t.Errorf("%s without ops: %d", c[1], code)
		}
	}
}
