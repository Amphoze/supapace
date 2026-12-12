package adminapi

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/store"
)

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

// On a node declared lost every request that queues or starts work for a
// project is refused as node_lost before anything is written: a create
// leaves no row, nothing is submitted. Control: not lost, a restart is taken.
func TestAPI_ANodeDeclaredLostTakesNoWork(t *testing.T) {
	e := newEnv(t)
	e.active(t, demoRef)
	e.ops.mu.Lock()
	e.ops.lost = true
	e.ops.mu.Unlock()
	before := len(e.ops.Calls())
	other := "bbbbbbbbbbbbbbbbbbbb"
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/v1/projects", `{"name":"x","ref":"` + other + `"}`},
		{"POST", "/v1/projects/" + demoRef + "/restart", `{}`},
		{"POST", "/v1/projects/" + demoRef + "/restore", `{}`},
		{"DELETE", "/v1/projects/" + demoRef, ``},
		{"PUT", "/v1/projects/" + demoRef + "/services/storage", `{"enabled":true}`},
		{"PATCH", "/v1/projects/" + demoRef + "/settings", `{}`},
		{"POST", "/v1/projects/" + demoRef + "/start", `{}`},
		{"POST", "/v1/projects/" + demoRef + "/stop", `{}`},
		{"POST", "/v1/projects/" + demoRef + "/password", `{}`},
		{"POST", "/v1/fleet/import/" + other + "/offer", `{}`},
		{"POST", "/v1/fleet/import/" + other + "/rows", `{}`},
		{"POST", "/v1/fleet/import/" + other + "/promote", `{}`},
		{"POST", "/v1/fleet/import/" + other + "/admission", `{"mem_mb":1,"pids":1}`},
		{"POST", "/v1/projects/" + demoRef + "/move/out", `{}`},
		{"POST", "/v1/projects/" + demoRef + "/move/release", `{}`},
		{"POST", "/v1/projects/" + demoRef + "/move/resume", `{}`},
		{"POST", "/v1/projects/" + demoRef + "/move/take-back", `{}`},
		{"POST", "/v1/fleet/resume/" + demoRef, `{}`},
	} {
		e.wantCode(t, c.method, c.path, c.body, 409, "node_lost")
	}
	if _, err := e.st.GetProject(context.Background(), other); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a refused create left a row: %v", err)
	}
	if calls := e.ops.Calls()[before:]; len(calls) != 0 {
		t.Fatalf("calls after the refusals: %v", calls)
	}
	e.ops.mu.Lock()
	e.ops.lost = false
	e.ops.mu.Unlock()
	if got, b := e.do(t, "POST", "/v1/projects/"+demoRef+"/restart", `{}`); got != 202 {
		t.Fatalf("control: restart %d %s", got, b)
	}
}

// On a node declared lost a retry of an operation the worker would end
// node_lost is refused as node_lost and leaves the operation failed. Control:
// not lost, the same retry is taken.
func TestAPI_ANodeDeclaredLostRefusesARetry(t *testing.T) {
	e := newEnv(t)
	e.active(t, demoRef)
	ctx := context.Background()
	op, err := e.st.SubmitOperation(ctx, demoRef, "restart", nil, 1, time.Now())
	must(t, err)
	must(t, e.st.SetProjectState(ctx, demoRef, "restarting"))
	e.failed(t, op, "node_lost: x")
	path := "/v1/operations/" + strconv.FormatInt(op, 10) + "/retry"
	e.ops.mu.Lock()
	e.ops.lost = true
	e.ops.mu.Unlock()
	e.wantCode(t, "POST", path, "", 409, "node_lost")
	if o := e.op(t, op); o.State != "failed" {
		t.Fatalf("a refused retry left the operation %s", o.State)
	}
	e.ops.mu.Lock()
	e.ops.lost = false
	e.ops.mu.Unlock()
	e.wantOK(t, "POST", path, "", 202)
}

// Where whether the node is declared lost could not be read, every request
// that queues or starts work is refused as ledger_unreadable (503), never
// taken as "not lost" nor as node_lost; a retry too. Control: once it reads
// "not lost", the retry is taken.
func TestAPI_LostUnknownRefusesAsUnreadable(t *testing.T) {
	e := newEnv(t)
	e.active(t, demoRef)
	ctx := context.Background()
	op, err := e.st.SubmitOperation(ctx, demoRef, "restart", nil, 1, time.Now())
	must(t, err)
	must(t, e.st.SetProjectState(ctx, demoRef, "restarting"))
	e.failed(t, op, "internal: x")
	e.ops.mu.Lock()
	e.ops.lostErr = errors.New("store down")
	e.ops.mu.Unlock()
	before := len(e.ops.Calls())
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/v1/projects", `{"name":"x","ref":"bbbbbbbbbbbbbbbbbbbb"}`},
		{"POST", "/v1/projects/" + demoRef + "/restart", `{}`},
		{"DELETE", "/v1/projects/" + demoRef, ``},
		{"POST", "/v1/fleet/import/bbbbbbbbbbbbbbbbbbbb/rows", `{}`},
		{"POST", "/v1/fleet/import/bbbbbbbbbbbbbbbbbbbb/admission", `{"mem_mb":1,"pids":1}`},
		{"POST", "/v1/projects/" + demoRef + "/move/out", `{}`},
		{"POST", "/v1/operations/" + strconv.FormatInt(op, 10) + "/retry", ``},
	} {
		e.wantCode(t, c.method, c.path, c.body, 503, "ledger_unreadable")
	}
	if calls := e.ops.Calls()[before:]; len(calls) != 0 {
		t.Fatalf("calls after the refusals: %v", calls)
	}
	e.ops.mu.Lock()
	e.ops.lostErr = nil
	e.ops.mu.Unlock()
	e.wantOK(t, "POST", "/v1/operations/"+strconv.FormatInt(op, 10)+"/retry", "", 202)
}

// A service change and a password change of a project claimed in a fleet and
// not yet adopted are refused as a restart is, with the same code, and
// nothing is submitted. Control: once adopted both are taken; a project with
// no claim (a node in no fleet) is taken while not yet adopted, as before.
func TestAPI_ServiceAndPasswordWaitForTheAdoptionOfAClaimedProject(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name             string
		claimed, pending bool
		code             int
	}{
		{"claimed, not adopted", true, true, 409},
		{"claimed, adopted", true, false, 202},
		{"not claimed, not adopted", false, true, 202},
	} {
		e := newEnv(t)
		e.nodeFile(t, "db")
		e.active(t, demoRef)
		if c.claimed {
			must(t, e.st.SetOwnerEpoch(ctx, demoRef, 1))
		}
		e.ops.mu.Lock()
		e.ops.pending = c.pending
		e.ops.mu.Unlock()
		for _, r := range []struct{ method, path, body string }{
			{"PUT", "/v1/projects/" + demoRef + "/services/storage", `{"enabled":true}`},
			{"POST", "/v1/projects/" + demoRef + "/password", `{"login":"postgres"}`},
		} {
			if c.code == 409 {
				if eb := e.wantCode(t, r.method, r.path, r.body, 409, "conflict"); !strings.Contains(eb.Message, "not yet adopted") {
					t.Fatalf("%s: %s: message %q", c.name, r.path, eb.Message)
				}
				continue
			}
			e.wantOK(t, r.method, r.path, r.body, c.code)
		}
		ops, err := e.st.ListOperations(ctx, demoRef)
		must(t, err)
		n := 0
		for _, o := range ops {
			if o.Kind == "service" || o.Kind == "rekey-login" {
				n++
			}
		}
		queued, err := e.st.PendingRekeys(ctx) // a re-key beside the open service change waits in this list
		must(t, err)
		n += len(queued)
		if want := map[int]int{409: 0, 202: 2}[c.code]; n != want {
			t.Fatalf("%s: %d operations submitted, want %d", c.name, n, want)
		}
	}
}
