package adminapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// dbChange posts a member write and returns its db_password and
// db_still_valid members.
func (e *env) dbChange(t *testing.T, path, body string) (*rekeyJSON, *string) {
	t.Helper()
	var m struct {
		DBPassword   *rekeyJSON `json:"db_password"`
		DBStillValid *string    `json:"db_still_valid"`
	}
	must(t, json.Unmarshal(e.wantOK(t, "POST", "/v1/projects/"+demoRef+path, body, 200), &m))
	return m.DBPassword, m.DBStillValid
}

func dbStillValid(who string) string {
	return "the database password of the postgres login of project " + demoRef + ", which this " + who + " knew, stays valid: " +
		"it connects to the project's database until it is changed (by an owner: 'Reset database password' under Database " +
		"Settings in the dashboard; by the operator: 'supapace project reset-password " + demoRef + " --login postgres')"
}

// The defaults by login: the postgres login (an owner or a developer removed
// or lowered) is kept unless the request rotates it, and the answer says what
// stays valid; the read-only login is rotated unless the request keeps it.
func TestMemberChange_DBPasswordDefaultsByLogin(t *testing.T) {
	for _, c := range []struct {
		name, from, path, body string
		login                  string
		kept                   bool
		stillValid             string // who knew it; "" no sentence
	}{
		{"owner removed", "owner", "/members/remove", `{"subject":"a","service_key":"keep"}`, "postgres", true, "owner"},
		{"developer removed", "developer", "/members/remove", `{"subject":"a"}`, "postgres", true, "developer"},
		{"developer to read_only", "developer", "/members/role", `{"subject":"a","role":"read_only"}`, "postgres", true, "developer"},
		{"owner to read_only", "owner", "/members/role", `{"subject":"a","role":"read_only","service_key":"keep"}`, "postgres", true, "owner"},
		{"owner to developer", "owner", "/members/role", `{"subject":"a","role":"developer","service_key":"keep"}`, "postgres", true, ""},
		{"developer removed, kept named", "developer", "/members/remove", `{"subject":"a","keep_db_password":true}`, "postgres", true, "developer"},
		{"developer removed, rotated", "developer", "/members/remove", `{"subject":"a","rotate_db_password":true}`, "postgres", false, ""},
		{"owner removed, rotated", "owner", "/members/remove", `{"subject":"a","service_key":"keep","rotate_db_password":true}`, "postgres", false, ""},
		{"owner to developer, rotated", "owner", "/members/role", `{"subject":"a","role":"developer","service_key":"keep","rotate_db_password":true}`, "postgres", false, ""},
		{"read_only removed", "read_only", "/members/remove", `{"subject":"a"}`, dashcfg.LoginRO, false, ""},
		{"read_only removed, rotate named", "read_only", "/members/remove", `{"subject":"a","rotate_db_password":true}`, dashcfg.LoginRO, false, ""},
		{"read_only removed, kept", "read_only", "/members/remove", `{"subject":"a","keep_db_password":true}`, dashcfg.LoginRO, true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.withDashCreds(t)
			e.active(t, demoRef)
			e.setIssuer(t)
			e.memberOf(t, "a", c.from)
			b := logs(t)
			rk, sv := e.dbChange(t, c.path, c.body)
			ops := len(rekeyOps(t, e, demoRef))
			switch {
			case rk == nil || rk.Login != c.login || rk.Kept != c.kept:
				t.Fatalf("db_password %+v", rk)
			case c.kept && (ops != 0 || rk.OperationID != 0 || !strings.Contains(b.String(), "db_password=kept")):
				t.Fatalf("kept, yet %d re-keys: %+v", ops, rk)
			case !c.kept && (ops != 1 || rk.OperationID == 0 || !strings.Contains(b.String(), "db_password=submitted")):
				t.Fatalf("rotated, yet %d re-keys: %+v", ops, rk)
			case (sv != nil) != (c.stillValid != ""):
				t.Fatalf("db_still_valid %v", sv)
			case sv != nil && *sv != dbStillValid(c.stillValid):
				t.Fatalf("db_still_valid %q", *sv)
			case sv != nil && !strings.Contains(b.String(), "knew, stays valid"):
				t.Fatalf("the kept password is not in the change's log line: %s", b.String())
			}
		})
	}
}

// Both fields: refused, nothing changed.
func TestMemberChange_KeepAndRotateDBPasswordExcludeEachOther(t *testing.T) {
	e := newEnv(t)
	e.withDashCreds(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	e.memberOf(t, "a", "developer")
	for _, path := range []string{"/members/remove", "/members/role"} {
		body := `{"subject":"a","role":"read_only","keep_db_password":true,"rotate_db_password":true}`
		if path == "/members/remove" {
			body = `{"subject":"a","keep_db_password":true,"rotate_db_password":true}`
		}
		eb := e.wantCode(t, "POST", "/v1/projects/"+demoRef+path, body, 400, "bad_request")
		if !strings.Contains(eb.Message, "keep_db_password and rotate_db_password exclude each other") {
			t.Fatalf("%s: %q", path, eb.Message)
		}
	}
	ms, err := e.st.ListMembers(context.Background(), demoRef)
	must(t, err)
	if len(ms) != 1 || ms[0].Role != "developer" || len(rekeyOps(t, e, demoRef)) != 0 {
		t.Fatalf("changed: %+v", ms)
	}
}

// The Team page's path follows the same defaults: a developer's removal keeps
// the postgres password, a read_only member's rotates the read-only login's.
func TestMemberChanger_DBPasswordDefaults(t *testing.T) {
	e := newEnv(t)
	d := e.withDash(t, "dprj")
	c := NewMemberChanger(e.st, e.kek, struct {
		*fakeOps
		domainCap
		pushCap
		rotCap
		jobsCap
		credCap
	}{e.ops, domainCap{d}, pushCap{d}, rotCap{d}, jobsCap{d}, credCap{new(error), new(int)}}, "sp.test", e.p, nodecfg.Default("sp.test").NodeID)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	e.memberOf(t, "dev", "developer")
	e.memberOf(t, "ro", "read_only")
	ch := func(sub string) wakesock.MemberChange {
		return wakesock.MemberChange{ActorIss: dashIss, ActorSub: "boss", Ref: demoRef, Sub: sub}
	}
	// The kept password crosses the wake socket in the admin API's words.
	if r, err := c.ChangeMember(ctx, ch("dev")); err != nil || len(rekeyOps(t, e, demoRef)) != 0 || r.DBStillValid != dbStillValid("developer") || !r.KeyKept {
		t.Fatalf("developer removed: %+v %v, %d re-keys", r, err, len(rekeyOps(t, e, demoRef)))
	}
	if r, err := c.ChangeMember(ctx, ch("ro")); err != nil || r.DBStillValid != "" {
		t.Fatalf("read_only removed: %+v %v", r, err)
	}
	if ops := rekeyOps(t, e, demoRef); len(ops) != 1 || !strings.Contains(string(ops[0].Params), dashcfg.LoginRO) {
		t.Fatalf("read_only removed: %+v", ops)
	}
}
