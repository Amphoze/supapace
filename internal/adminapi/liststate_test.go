package adminapi

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The list by state returns exactly the projects in the fleet's states
// named, one state or several, beside an active one that none of them
// takes; a moved row with its target and retention date is listed as any
// other. Control: with no state every project is listed.
func TestAPI_ListFiltersByTheFleetStates(t *testing.T) {
	e := newEnv(t)
	states := []string{"parked", "moved", "importing", "fenced"}
	refs := map[string]string{}
	for i, s := range append([]string{"active"}, states...) {
		r := fmt.Sprintf("liststatesproj%06d", i)
		e.active(t, r)
		refs[s] = r
		switch s {
		case "active":
		case "moved":
			e.sql(t, fmt.Sprintf("update project set state = 'moved', moved_to = 'node-b', keep_until = now() where ref = '%s'", r))
		default:
			e.sql(t, fmt.Sprintf("update project set state = '%s' where ref = '%s'", s, r))
		}
	}
	list := func(query string) []string {
		t.Helper()
		var out struct {
			Projects []struct {
				Ref   string `json:"ref"`
				State string `json:"state"`
			} `json:"projects"`
		}
		if err := json.Unmarshal(e.wantOK(t, "GET", "/v1/projects"+query, "", 200), &out); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range out.Projects {
			if strings.HasPrefix(p.Ref, "liststatesproj") {
				got = append(got, p.State+":"+p.Ref)
			}
		}
		slices.Sort(got)
		return got
	}
	for _, s := range states {
		if got := list("?state=" + s); !slices.Equal(got, []string{s + ":" + refs[s]}) {
			t.Errorf("state %s: %q", s, got)
		}
	}
	if got := list("?state=moved&state=fenced"); !slices.Equal(got, []string{"fenced:" + refs["fenced"], "moved:" + refs["moved"]}) {
		t.Errorf("two states: %q", got)
	}
	if got := list(""); len(got) != 5 {
		t.Errorf("control, no state: %q", got)
	}
	for _, q := range []string{"?state=Moved", "?state=moved,fenced", "?state=moved&ref=x", "?state="} {
		e.wantCode(t, "GET", "/v1/projects"+q, "", 400, "bad_request")
	}
}
