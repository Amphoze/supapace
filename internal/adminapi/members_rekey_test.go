package adminapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

// withDashCreds is withDash's every capability and the credentials one.
func (e *env) withDashCreds(t *testing.T) *dash {
	t.Helper()
	d := e.withDash(t, "dprj")
	e.h = New(e.st, e.kek, struct {
		*fakeOps
		domainCap
		pushCap
		rotCap
		jobsCap
		credCap
	}{e.ops, domainCap{d}, pushCap{d}, rotCap{d}, jobsCap{d}, credCap{new(error), new(int)}}, "sp.test", e.p)
	return d
}

// change posts a member write and returns its db_password member (nil when
// absent).
func (e *env) change(t *testing.T, path, body string) *rekeyJSON {
	t.Helper()
	var m struct {
		DBPassword *rekeyJSON `json:"db_password"`
	}
	must(t, json.Unmarshal(e.wantOK(t, "POST", "/v1/projects/"+demoRef+path, body, 200), &m))
	return m.DBPassword
}

func (e *env) memberOf(t *testing.T, subject, role string) {
	t.Helper()
	e.wantOK(t, "POST", "/v1/projects/"+demoRef+"/members", `{"subject":"`+subject+`","role":"`+role+`"}`, 200)
}

// finishRekeys ends the project's open re-keys, as the worker would.
func (e *env) finishRekeys(t *testing.T) {
	t.Helper()
	for _, o := range rekeyOps(t, e, demoRef) {
		if o.State == "pending" {
			must(t, e.st.StartOperation(context.Background(), o.ID))
			must(t, e.st.FinishOperation(context.Background(), o.ID, "done", ""))
		}
	}
}

func TestMemberRemove_SubmitsTheRekeyOfThatRolesLogin(t *testing.T) {
	e := newEnv(t)
	e.withDashCreds(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	for _, c := range []struct{ role, login string }{{"owner", "postgres"}, {"developer", "postgres"}, {"read_only", dashcfg.LoginRO}} {
		e.memberOf(t, "m-"+c.role, c.role)
		rk := e.change(t, "/members/remove", `{"subject":"m-`+c.role+`","service_key":"keep"}`)
		if rk == nil || rk.Login != c.login || rk.OperationID == 0 {
			t.Fatalf("%s: %+v", c.role, rk)
		}
		ops := rekeyOps(t, e, demoRef)
		if ops[0].ID != rk.OperationID || ops[0].State != "pending" {
			t.Fatalf("%s: %+v", c.role, ops[0])
		}
		e.finishRekeys(t)
	}
}

// A member's removal on a project claimed in a fleet that the daemon has not
// adopted yet is taken, its re-key submitted: a revocation waits for the
// adoption no more than for containment. Control: the explicit reset of the
// same project's password is refused until then.
func TestMemberRemove_DoesNotWaitForTheAdoptionOfAClaimedProject(t *testing.T) {
	e := newEnv(t)
	e.withDashCreds(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	must(t, e.st.SetOwnerEpoch(context.Background(), demoRef, 1))
	e.memberOf(t, "a", "developer")
	e.ops.mu.Lock()
	e.ops.pending = true
	e.ops.mu.Unlock()
	e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/password", `{"login":"postgres"}`, 409, "conflict")
	if rk := e.change(t, "/members/remove", `{"subject":"a","service_key":"keep"}`); rk == nil || rk.OperationID == 0 {
		t.Fatalf("removal: %+v", rk)
	}
}

func TestMemberDemote_SubmitsTheRekeyOfTheFormerRolesLogin(t *testing.T) {
	e := newEnv(t)
	e.withDashCreds(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	e.memberOf(t, "a", "read_only")
	// A raised role re-keys nothing.
	if rk := e.change(t, "/members/role", `{"subject":"a","role":"owner"}`); rk != nil {
		t.Fatalf("raised: %+v", rk)
	}
	if rk := e.change(t, "/members/role", `{"subject":"a","role":"developer","service_key":"keep"}`); rk == nil || rk.Login != "postgres" {
		t.Fatalf("owner to developer: %+v", rk)
	}
	e.finishRekeys(t)
	if rk := e.change(t, "/members/role", `{"subject":"a","role":"read_only"}`); rk == nil || rk.Login != "postgres" {
		t.Fatalf("developer to read_only: %+v", rk)
	}
}

func TestMemberRemove_OpenOperationQueuesAndTheRemovalStillCommits(t *testing.T) {
	e := newEnv(t)
	b := logs(t)
	e.withDashCreds(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	e.memberOf(t, "a", "developer")
	e.memberOf(t, "b", "read_only")
	if rk := e.change(t, "/members/remove", `{"subject":"a"}`); rk == nil || rk.Queued || rk.OperationID == 0 {
		t.Fatalf("first: %+v", rk)
	}
	rk := e.change(t, "/members/remove", `{"subject":"b"}`)
	if rk == nil || !rk.Queued || rk.OperationID != 0 || rk.Login != dashcfg.LoginRO {
		t.Fatalf("beside an open operation: %+v", rk)
	}
	if !strings.Contains(b.String(), "db_password=queued") {
		t.Fatalf("the queued re-key is not in the change's log line: %s", b.String())
	}
	ms, err := e.st.ListMembers(context.Background(), demoRef)
	must(t, err)
	if len(ms) != 0 {
		t.Fatalf("members left %+v", ms)
	}
	l, err := e.st.PendingRekeys(context.Background())
	must(t, err)
	if len(l) != 1 || l[0].Login != dashcfg.LoginRO {
		t.Fatalf("pending %+v", l)
	}
}

func TestMemberRemove_KeepDbPasswordSubmitsNothing(t *testing.T) {
	e := newEnv(t)
	e.withDashCreds(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	e.memberOf(t, "a", "developer")
	e.memberOf(t, "b", "developer")
	b := logs(t)
	// Kept: nothing is submitted; the answer and the change's log line say it.
	rk := e.change(t, "/members/remove", `{"subject":"a","keep_db_password":true}`)
	if rk == nil || !rk.Kept || rk.Login != "postgres" || rk.OperationID != 0 || rk.Queued || len(rekeyOps(t, e, demoRef)) != 0 {
		t.Fatalf("kept: %+v", rk)
	}
	if !strings.Contains(b.String(), "db_password=kept") {
		t.Fatalf("the kept password is not logged: %s", b.String())
	}
	b.Reset()
	// Control: without the flag the same removal submits.
	if rk := e.change(t, "/members/remove", `{"subject":"b"}`); rk == nil || rk.Kept || len(rekeyOps(t, e, demoRef)) != 1 {
		t.Fatalf("control: %+v", rk)
	}
	if !strings.Contains(b.String(), "db_password=submitted") {
		t.Fatalf("the submitted re-key is not in the change's log line: %s", b.String())
	}
	// A raised role owes none: nothing kept is claimed.
	e.memberOf(t, "c", "read_only")
	b.Reset()
	if rk := e.change(t, "/members/role", `{"subject":"c","role":"developer","keep_db_password":true}`); rk != nil ||
		!strings.Contains(b.String(), "db_password=unchanged") {
		t.Fatalf("raised: %+v %s", rk, b.String())
	}
}

func TestMemberRemove_WithoutTheCapabilityIsAsBefore(t *testing.T) {
	e := newEnv(t)
	e.withDash(t, "dprj")
	e.active(t, demoRef)
	e.setIssuer(t)
	e.memberOf(t, "a", "owner")
	if m := e.member(t, "/members/remove", `{"subject":"a"}`, 200); m.PreviousRole == nil || *m.PreviousRole != "owner" {
		t.Fatalf("%+v", m)
	}
	if n := len(rekeyOps(t, e, demoRef)); n != 0 {
		t.Fatalf("%d re-keys", n)
	}
}

// TestMemberRemove_OnANodeWithoutAPoolerSubmitsNothing: such a node issues
// no connection string, so no member holds a database password there and a
// removal changes none: no operation, nothing queued, no db_password in the
// answer. Control: the same removal on a node with a pooler label submits.
func TestMemberRemove_OnANodeWithoutAPoolerSubmitsNothing(t *testing.T) {
	e := newEnv(t)
	e.nodeFile(t, "")
	e.withDashCreds(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	e.memberOf(t, "a", "developer")
	e.memberOf(t, "b", "developer")
	b := logs(t)
	if rk := e.change(t, "/members/remove", `{"subject":"a"}`); rk != nil || len(rekeyOps(t, e, demoRef)) != 0 {
		t.Fatalf("no pooler: %+v, %d re-keys", rk, len(rekeyOps(t, e, demoRef)))
	}
	l, err := e.st.PendingRekeys(context.Background())
	must(t, err)
	if len(l) != 0 || !strings.Contains(b.String(), "db_password=unchanged") {
		t.Fatalf("no pooler: pending %+v, log %s", l, b.String())
	}
	e.nodeFile(t, "db")
	e.withDashCreds(t)
	if rk := e.change(t, "/members/remove", `{"subject":"b"}`); rk == nil || rk.OperationID == 0 {
		t.Fatalf("control, a pooler node: %+v", rk)
	}
}

// TestMemberSetRole_TheSameRoleSubmitsNothing: a role set to what it is
// lowers nothing, so no password is changed.
func TestMemberSetRole_TheSameRoleSubmitsNothing(t *testing.T) {
	e := newEnv(t)
	e.withDashCreds(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	e.memberOf(t, "a", "developer")
	if rk := e.change(t, "/members/role", `{"subject":"a","role":"developer"}`); rk != nil || len(rekeyOps(t, e, demoRef)) != 0 {
		t.Fatalf("the same role: %+v, %d re-keys", rk, len(rekeyOps(t, e, demoRef)))
	}
}

// TestMemberRemove_RekeysWhileContainmentIsNotVerified: with the node's
// containment not verified an explicit password reset is refused, and a
// member's removal still submits its re-key — a revocation does not wait.
func TestMemberRemove_RekeysWhileContainmentIsNotVerified(t *testing.T) {
	e := newEnv(t)
	e.withDashCreds(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	e.memberOf(t, "a", "developer")
	e.ops.mu.Lock()
	e.ops.failed = true
	e.ops.mu.Unlock()
	e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/password", `{"login":"postgres"}`, 503, "containment_failed")
	if n := len(rekeyOps(t, e, demoRef)); n != 0 {
		t.Fatalf("the refused reset submitted %d", n)
	}
	if rk := e.change(t, "/members/remove", `{"subject":"a"}`); rk == nil || rk.OperationID == 0 {
		t.Fatalf("removal while not contained: %+v", rk)
	}
}
