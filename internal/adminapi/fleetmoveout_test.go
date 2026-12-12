package adminapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/store"
)

const moveRef = "abcdefghij0123456789"

// moveOps is a fake of the daemon's side of the move routes: it records what
// it was asked and answers err when set.
type moveOps struct {
	fakeOps
	err    error
	asked  []string
	bundle []byte
	record int // bytes of the record it writes
}

func (f *moveOps) ask(what string) error {
	f.asked = append(f.asked, what)
	return f.err
}

func (f *moveOps) MovePreflight(_ context.Context, ref string) (MovePreflight, error) {
	return MovePreflight{State: "active", OwnerEpoch: 1, Set: "20261118-104332F", RecordRows: 3,
		Refusals: []MoveRefusal{{"read_only", "the project is read-only\x00"}}, Uses: MoveUses{Realtime: true, Functions: 2, Issuer: "https://issuer.test"}}, f.ask("preflight " + ref)
}
func (f *moveOps) MoveOut(_ context.Context, ref, target string, offer []byte) (int64, error) {
	return 7, f.ask(fmt.Sprintf("out %s %s %s", ref, target, offer))
}
func (f *moveOps) MoveBundle(_ context.Context, ref string, w io.Writer) error {
	if err := f.ask("bundle " + ref); err != nil {
		return err
	}
	_, err := w.Write(f.bundle)
	return err
}
func (f *moveOps) MoveRecord(_ context.Context, ref string, w io.Writer) error {
	if err := f.ask("record " + ref); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "half a record\n"); err != nil {
		return err
	}
	_, err := w.Write(make([]byte, f.record))
	return err
}
func (f *moveOps) MoveRelease(_ context.Context, ref, target string) (MoveRelease, error) {
	return MoveRelease{Key: "owners/" + ref + "/1.release", Hash: strings.Repeat("ab", 32), Body: []byte("signed release"), Operation: 7},
		f.ask("release " + ref + " " + target)
}
func (f *moveOps) MoveResume(_ context.Context, ref string) (int64, error) {
	return 8, f.ask("resume " + ref)
}
func (f *moveOps) MoveCleanup(_ context.Context, ref string) (int64, error) {
	return 9, f.ask("cleanup " + ref)
}
func (f *moveOps) MoveTakeBack(_ context.Context, ref string) (int64, error) {
	return 10, f.ask("take-back " + ref)
}
func (f *moveOps) FleetResume(_ context.Context, ref string) (FleetResumed, error) {
	return FleetResumed{Operation: 11, NotChecked: []string{"owners/" + ref + "/1.release"}}, f.ask("fleet-resume " + ref)
}

// moveCall sends one request to the move routes alone, as the API's mux
// would carry it once they are registered.
func moveCall(t *testing.T, ops Ops, method, path, body string) (int, map[string]any, []byte, string) {
	t.Helper()
	a := &api{ops: ops}
	m := http.NewServeMux()
	a.routeFleetMoveOut(m)
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	var v map[string]any
	json.Unmarshal(w.Body.Bytes(), &v)
	return w.Code, v, w.Body.Bytes(), w.Header().Get("Content-Type")
}

func TestFleetMoveOutRoutes(t *testing.T) {
	f := &moveOps{bundle: []byte("a sealed bundle\x00\xff")}
	base := "/v1/projects/" + moveRef + "/move/"

	code, v, _, _ := moveCall(t, f, "GET", base+"preflight", "")
	uses, _ := v["uses"].(map[string]any)
	refusals, _ := v["refusals"].([]any)
	if code != 200 || v["state"] != "active" || v["owner_epoch"] != 1.0 || v["set"] != "20261118-104332F" || v["record_rows"] != 3.0 ||
		uses["realtime"] != true || uses["functions"] != 2.0 || uses["storage"] != false || uses["issuer"] != "https://issuer.test" ||
		len(refusals) != 1 || refusals[0].(map[string]any)["detail"] != "the project is read-only" {
		t.Errorf("preflight: %d %v", code, v)
	}

	offer := base64.StdEncoding.EncodeToString([]byte("offer"))
	code, v, _, _ = moveCall(t, f, "POST", base+"out", `{"target":"node-b","offer":"`+offer+`"}`)
	if code != 202 || len(v) != 1 || v["operation"] != 7.0 {
		t.Errorf("out: %d %v", code, v)
	}
	code, v, _, _ = moveCall(t, f, "POST", base+"release", `{"target":"node-b"}`)
	if code != 200 || v["key"] != "owners/"+moveRef+"/1.release" || v["hash"] != strings.Repeat("ab", 32) ||
		v["body"] != base64.StdEncoding.EncodeToString([]byte("signed release")) || v["operation"] != 7.0 {
		t.Errorf("release: %d %v", code, v)
	}
	for route, id := range map[string]float64{"resume": 8, "cleanup": 9, "take-back": 10} {
		for _, body := range []string{"{}", "", " {} \n"} {
			if code, v, _, _ := moveCall(t, f, "POST", base+route, body); code != 202 || len(v) != 1 || v["operation"] != id {
				t.Errorf("%s with body %q: %d %v", route, body, code, v)
			}
		}
	}
	code, v, _, _ = moveCall(t, f, "POST", "/v1/fleet/resume/"+moveRef, "{}")
	if code != 202 || v["operation"] != 11.0 || len(v["not_checked"].([]any)) != 1 {
		t.Errorf("fleet resume: %d %v", code, v)
	}
	want := []string{"preflight " + moveRef, "out " + moveRef + " node-b offer", "release " + moveRef + " node-b"}
	if got := f.asked[:3]; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("asked %q", got)
	}

	// The two blobs: raw bytes, not JSON.
	code, _, raw, ct := moveCall(t, f, "GET", base+"bundle", "")
	if code != 200 || string(raw) != string(f.bundle) || ct != "application/octet-stream" {
		t.Errorf("bundle: %d %q %s", code, raw, ct)
	}
	code, _, raw, ct = moveCall(t, f, "GET", base+"record", "")
	if code != 200 || string(raw) != "half a record\n" || ct != "application/octet-stream" {
		t.Errorf("record: %d %q %s", code, raw, ct)
	}
}

func TestFleetMoveOutRoutes_Refusals(t *testing.T) {
	f := &moveOps{}
	base := "/v1/projects/" + moveRef + "/move/"
	offer := base64.StdEncoding.EncodeToString([]byte("offer"))
	big := base64.StdEncoding.EncodeToString(make([]byte, fleet.MaxObject+1))
	for name, c := range map[string]struct {
		method, path, body string
		status             int
	}{
		"a malformed ref":             {"GET", "/v1/projects/nope/move/preflight", "", 400},
		"a body on the preflight":     {"GET", base + "preflight", "{}", 400},
		"a target that is no name":    {"POST", base + "out", `{"target":"Node B","offer":"` + offer + `"}`, 400},
		"no offer":                    {"POST", base + "out", `{"target":"node-b"}`, 400},
		"an offer that is not base64": {"POST", base + "out", `{"target":"node-b","offer":"***"}`, 400},
		"an offer over its bound":     {"POST", base + "out", `{"target":"node-b","offer":"` + big + `"}`, 400},
		"an unknown member":           {"POST", base + "out", `{"target":"node-b","offer":"` + offer + `","force":true}`, 400},
		"a release without a target":  {"POST", base + "release", `{}`, 400},
		"a body on a resume":          {"POST", base + "resume", `{"epoch":3}`, 400},
		"a body on the override":      {"POST", "/v1/fleet/resume/" + moveRef, `{"ledger_unreadable":false}`, 400},
		"a body on a blob":            {"GET", base + "bundle", "x", 400},
		"the override by GET":         {"GET", "/v1/fleet/resume/" + moveRef, "", 405},
	} {
		if code, v, _, _ := moveCall(t, f, c.method, c.path, c.body); code != c.status {
			t.Errorf("%s: %d %v, want %d", name, code, v, c.status)
		}
	}
	if len(f.asked) != 0 {
		t.Errorf("refused requests reached the daemon: %q", f.asked)
	}

	// The daemon's refusals keep their own codes; a failed blob answers JSON
	// and no byte of a blob.
	for err, want := range map[error]string{
		ErrNotInFleet: "not_in_fleet", ErrLedgerAnswers: "ledger_answers",
		fmt.Errorf("%w: it is active at epoch 1", store.ErrNotParked): "not_parked",
		fmt.Errorf("%w; a take-back needs more", store.ErrReleased):   "released",
		fmt.Errorf("%w: at owner epoch 34", store.ErrEpochCeiling):    "epoch_ceiling",
		fmt.Errorf("%w: operation 4 is running", store.ErrConflict):   "conflict",
	} {
		f.err = err
		for _, c := range [][3]string{{"POST", base + "resume", "{}"}, {"POST", "/v1/fleet/resume/" + moveRef, ""}, {"GET", base + "record", ""},
			{"POST", base + "release", `{"target":"node-b"}`}} {
			code, v, raw, ct := moveCall(t, f, c[0], c[1], c[2])
			if code != http.StatusConflict || v["code"] != want || ct != "application/json" || strings.Contains(string(raw), "half a record") {
				t.Errorf("%s %s on %v: %d %s, want 409 %s", c[0], c[1], err, code, raw, want)
			}
		}
	}
	f.err = errors.New("the store is away: secret detail")
	if code, v, raw, _ := moveCall(t, f, "GET", base+"bundle", ""); code != 500 || v["code"] != "internal" || strings.Contains(string(raw), "secret detail") {
		t.Errorf("an internal error: %d %s", code, raw)
	}
	if msg, _ := func() (string, error) {
		f.err = fmt.Errorf("%w: it is active at epoch 1", store.ErrNotParked)
		_, v, _, _ := moveCall(t, f, "POST", base+"resume", "{}")
		s, _ := v["message"].(string)
		return s, nil
	}(); !strings.HasPrefix(msg, "the project is not parked") {
		t.Errorf("not_parked message %q", msg)
	}
	f.err = nil

	// A blob over its route's bound is refused whole (at the bound: served).
	f.bundle = make([]byte, fleet.MaxBundle)
	if code, _, raw, _ := moveCall(t, f, "GET", base+"bundle", ""); code != 200 || len(raw) != fleet.MaxBundle {
		t.Errorf("a bundle at its bound: %d, %d bytes", code, len(raw))
	}
	f.bundle = make([]byte, fleet.MaxBundle+1)
	if code, v, raw, _ := moveCall(t, f, "GET", base+"bundle", ""); code != http.StatusConflict || len(raw) > 4096 {
		t.Errorf("a bundle over its bound: %d %v", code, v)
	}

	// Mutations wait for the node's containment; the read and the blobs do not.
	f.failed = true
	if code, v, _, _ := moveCall(t, f, "POST", base+"resume", "{}"); code != http.StatusServiceUnavailable || v["code"] != "containment_failed" {
		t.Errorf("a resume with containment unverified: %d %v", code, v)
	}
	if code, _, _, _ := moveCall(t, f, "GET", base+"preflight", ""); code != 200 {
		t.Errorf("a preflight with containment unverified: %d", code)
	}
	// An Ops without the move's: 404.
	if code, _, _, _ := moveCall(t, &fakeOps{}, "GET", base+"preflight", ""); code != 404 {
		t.Errorf("without move ops: %d", code)
	}
}
