package adminapi

import (
	"encoding/base64"
	"testing"

	"github.com/Amphoze/supapace/internal/fleet"
)

// Bounds at their edge: an offer of exactly MaxObject bytes is taken; a
// record at the record bound is served whole and one byte more is refused.
func TestFleetMoveOutRoutes_Bounds(t *testing.T) {
	base := "/v1/projects/" + moveRef + "/move/"
	f := &moveOps{}
	offer := base64.StdEncoding.EncodeToString(make([]byte, fleet.MaxObject))
	if code, v, _, _ := moveCall(t, f, "POST", base+"out", `{"target":"node-b","offer":"`+offer+`"}`); code != 202 {
		t.Errorf("an offer at its bound: %d %v", code, v)
	}
	const head = len("half a record\n")
	f.record = fleet.MaxRecord - head
	if code, _, raw, _ := moveCall(t, f, "GET", base+"record", ""); code != 200 || len(raw) != fleet.MaxRecord {
		t.Errorf("a record at its bound: %d, %d bytes", code, len(raw))
	}
	f.record++
	if code, _, raw, _ := moveCall(t, f, "GET", base+"record", ""); code != 409 || len(raw) > 4096 {
		t.Errorf("a record over its bound: %d, %d bytes", code, len(raw))
	}
	// Each source route refuses a ref out of shape before the daemon is asked.
	f.asked = nil
	for _, c := range [][2]string{{"GET", "preflight"}, {"GET", "bundle"}, {"GET", "record"}, {"POST", "release"}, {"POST", "resume"}, {"POST", "cleanup"}, {"POST", "take-back"}, {"POST", "out"}} {
		if code, _, _, _ := moveCall(t, f, c[0], "/v1/projects/ABCDEFGHIJ0123456789/move/"+c[1], "{}"); code != 400 {
			t.Errorf("%s with an upper-case ref: %d", c[1], code)
		}
	}
	if code, _, _, _ := moveCall(t, f, "POST", "/v1/fleet/resume/abcdefghij012345678", "{}"); code != 400 {
		t.Errorf("the override with a 19-character ref: %d", code)
	}
	if len(f.asked) != 0 {
		t.Errorf("asked %q", f.asked)
	}
}
