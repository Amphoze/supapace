package adminapi

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/pooler"
	"github.com/Amphoze/supapace/internal/store"
)

// credCap is the daemon's credentials capability: PoolerUnban answers err
// and counts its calls.
type credCap struct {
	err   *error
	calls *int
}

func (c credCap) PoolerUnban(context.Context, string) error {
	*c.calls++
	return *c.err
}

// withCreds gives the env's Ops the credentials capability, and the studio
// domain's when domain is not nil.
func (e *env) withCreds(domain *string) (unbanErr *error, calls *int) {
	unbanErr, calls = new(error), new(int)
	c := credCap{unbanErr, calls}
	if domain == nil {
		e.h = New(e.st, e.kek, struct {
			*fakeOps
			credCap
		}{e.ops, c}, "sp.test", e.p)
		return
	}
	e.h = New(e.st, e.kek, struct {
		*fakeOps
		credCap
		domainCap
	}{e.ops, c, domainCap{&dash{domain: *domain}}}, "sp.test", e.p)
	return
}

func TestConnection_WithoutTheCapabilityRefusedPlainly(t *testing.T) {
	e := newEnv(t)
	e.nodeFile(t, "db")
	e.h = New(e.st, e.kek, e.ops, "sp.test", e.p) // no capability
	e.active(t, demoRef)
	e.seedSecrets(t, demoRef, allSecrets)
	for _, role := range []string{"owner", "read_only"} {
		if eb := e.wantCode(t, "GET", connPath(role, ""), "", 409, "conflict"); eb.Message != noCredentials {
			t.Fatalf("%s: %q", role, eb.Message)
		}
	}
	if eb := e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/password", `{"login":"postgres"}`, 409, "conflict"); eb.Message != noCredentials {
		t.Fatalf("password: %q", eb.Message)
	}
	if eb := e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/pooler-unban", "", 409, "conflict"); eb.Message != noCredentials {
		t.Fatalf("unban: %q", eb.Message)
	}
	if len(e.issued(t, demoRef)) != 0 || len(rekeyOps(t, e, demoRef)) != 0 {
		t.Fatal("something was changed")
	}
	// Control: with it, issued.
	e.withCreds(nil)
	e.wantOK(t, "GET", connPath("owner", ""), "", 200)
}

func rekeyOps(t *testing.T, e *env, ref string) []store.Operation {
	t.Helper()
	ops, err := e.st.ListOperations(context.Background(), ref)
	must(t, err)
	var out []store.Operation
	for _, o := range ops {
		if o.Kind == "rekey-login" {
			out = append(out, o)
		}
	}
	return out
}

func TestPassword_SubmitsOrQueuesBesideAnOpenOperation(t *testing.T) {
	e := newEnv(t)
	e.nodeFile(t, "db")
	e.active(t, demoRef)
	path := "/v1/projects/" + demoRef + "/password"
	for _, bad := range []string{`{"login":"supabase_admin"}`, `{"login":"x"}`, `{}`, `{"login":"postgres","password":"p"}`} {
		e.wantCode(t, "POST", path, bad, 400, "bad_request")
	}
	if len(rekeyOps(t, e, demoRef)) != 0 {
		t.Fatal("a refused request submitted")
	}
	var got rekeyJSON
	strict(t, e.wantOK(t, "POST", path, `{"login":"postgres"}`, 202), &got)
	if got.OperationID == 0 || got.Queued || got.Login != "postgres" {
		t.Fatalf("%+v", got)
	}
	// Beside the open re-key the next is queued, and says so.
	got = rekeyJSON{}
	strict(t, e.wantOK(t, "POST", path, `{"login":"`+dashcfg.LoginRO+`"}`, 202), &got)
	if got.OperationID != 0 || !got.Queued {
		t.Fatalf("beside an open operation: %+v", got)
	}
	l, err := e.st.PendingRekeys(context.Background())
	must(t, err)
	if len(l) != 1 || l[0].Login != dashcfg.LoginRO {
		t.Fatalf("pending %+v", l)
	}
	e.wantCode(t, "POST", "/v1/projects/zzzzzzzzzzzzzzzzzzzz/password", `{"login":"postgres"}`, 404, "not_found")
}

func TestPoolerUnban_CallsTheAgent(t *testing.T) {
	e := newEnv(t)
	e.nodeFile(t, "db")
	e.active(t, demoRef)
	_, calls := e.withCreds(nil)
	code, body := e.do(t, "POST", "/v1/projects/"+demoRef+"/pooler-unban", "")
	if code != 204 || *calls != 1 {
		t.Fatalf("%d %s, %d calls", code, body, *calls)
	}
}

func TestPoolerUnban_ConflictsAndNeverUnavailable(t *testing.T) {
	e := newEnv(t)
	e.nodeFile(t, "db")
	e.active(t, demoRef)
	unbanErr, calls := e.withCreds(nil)
	path := "/v1/projects/" + demoRef + "/pooler-unban"
	for _, c := range []struct {
		err  error
		want string
	}{{fmt.Errorf("agent: %w", pooler.ErrRefused), poolerRefused}, {pooler.ErrTooLarge, bansTooLong}} {
		*unbanErr = c.err
		if eb := e.wantCode(t, "POST", path, "", 409, "conflict"); eb.Message != c.want {
			t.Fatalf("%v: %q", c.err, eb.Message)
		}
	}
	n := *calls
	// A stopped project, and one that is not active: no tenant, no call.
	e.sql(t, "update project set settings = '{\"stopped\":true}' where ref = '"+demoRef+"'")
	if eb := e.wantCode(t, "POST", path, "", 409, "conflict"); eb.Message != noTenant {
		t.Fatalf("stopped: %q", eb.Message)
	}
	e.sql(t, "update project set settings = '{}', state = 'restarting' where ref = '"+demoRef+"'")
	if eb := e.wantCode(t, "POST", path, "", 409, "conflict"); eb.Message != noTenant {
		t.Fatalf("restarting: %q", eb.Message)
	}
	if *calls != n {
		t.Fatal("the agent was called for a project without a tenant")
	}
	// A node without a pooler label: refused, no call.
	e.sql(t, "update project set state = 'active' where ref = '"+demoRef+"'")
	e.nodeFile(t, "")
	e.withCreds(nil)
	if eb := e.wantCode(t, "POST", path, "", 409, "conflict"); !strings.Contains(eb.Message, "no pooler") {
		t.Fatalf("no label: %q", eb.Message)
	}
}
