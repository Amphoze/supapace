package adminapi

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
)

// nodeFile writes the env's node file, with the pooler label given.
func (e *env) nodeFile(t *testing.T, label string) {
	t.Helper()
	c := nodecfg.Default("sp.test")
	c.MemAllocMB, c.PidsAlloc, c.Uplinks = 1<<20, 1<<20, nil
	c.PoolerLabel = label
	b, err := json.Marshal(c)
	must(t, err)
	must(t, os.MkdirAll(filepath.Dir(e.p.NodeJSON()), 0o700))
	must(t, os.WriteFile(e.p.NodeJSON(), b, 0o600))
}

// withStudio gives the env's Ops the studio domain's capability (domain may be
// empty).
func (e *env) withStudio(domain string) {
	e.h = New(e.st, e.kek, struct {
		*fakeOps
		domainCap
	}{e.ops, domainCap{&dash{domain: domain}}}, "sp.test", e.p)
}

// seedSecrets seals the named secrets of ref under a fresh data key.
func (e *env) seedSecrets(t *testing.T, ref string, kv map[string]string) {
	t.Helper()
	ctx := context.Background()
	dek := make([]byte, 32)
	rand.Read(dek)
	nonce, wrapped, err := secrets.WrapDEK(e.kek, ref, dek)
	must(t, err)
	must(t, e.st.PutDEK(ctx, ref, "kek", nonce, wrapped))
	for name, v := range kv {
		n, ct, err := secrets.Seal(dek, ref, name, []byte(v))
		must(t, err)
		must(t, e.st.PutSecret(ctx, ref, name, n, ct))
	}
}

// issued counts the issuance rows of ref.
func (e *env) issued(t *testing.T, ref string) []string {
	t.Helper()
	out, err := exec.Command("docker", "exec", dbName, "psql", "-X", "-q", "-A", "-t", "-U", "supapaced", "-d", "supapaced",
		"-c", "select login || ' ' || role || ' ' || asked_by from issuance where ref = '"+ref+"' order by 1").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return strings.Fields(strings.ReplaceAll(strings.TrimSpace(string(out)), " ", "_"))
}

var allSecrets = map[string]string{"pg.postgres.password": "pg-password", poolcfg.SecretManagerPassword: "manager-password",
	dashcfg.SecretROPassword: "ro-password"}

func connPath(role, mode string) string {
	p := "/v1/projects/" + demoRef + "/connection?role=" + role
	if mode != "" {
		p += "&mode=" + mode
	}
	return p
}

func TestConnection_RecordsIssuanceBeforeAnswering(t *testing.T) {
	e := newEnv(t)
	e.nodeFile(t, "db")
	e.active(t, demoRef)
	e.seedSecrets(t, demoRef, allSecrets)
	var got connectionJSON
	strict(t, e.wantOK(t, "GET", connPath("owner", "transaction"), "", 200), &got)
	want := connectionJSON{Host: demoRef + ".db.sp.test", Port: 6543, Database: "postgres", User: "postgres." + demoRef,
		Password: "pg-password", URI: "postgresql://postgres." + demoRef + "@" + demoRef + ".db.sp.test:6543/postgres?sslmode=verify-full"}
	if got != want {
		t.Fatalf("%+v\nwant %+v", got, want)
	}
	if rows := e.issued(t, demoRef); len(rows) != 1 || rows[0] != "postgres_owner_operator" {
		t.Fatalf("issuance %v", rows)
	}
	strict(t, e.wantOK(t, "GET", connPath("developer", ""), "", 200), &got)
	if got.Port != 5432 || got.User != "postgres."+demoRef {
		t.Fatalf("%+v", got)
	}
	// A refused request records nothing.
	e.wantCode(t, "GET", connPath("owner", "copy"), "", 400, "bad_request")
	e.wantCode(t, "GET", connPath("admin", ""), "", 400, "bad_request")
	e.wantCode(t, "GET", connPath("owner", "")+"&x=1", "", 400, "bad_request")
	e.wantCode(t, "GET", connPath("owner", "")+"&role=developer", "", 400, "bad_request")
	if rows := e.issued(t, demoRef); len(rows) != 2 {
		t.Fatalf("issuance %v", rows)
	}
}

func TestConnection_ReadOnlyNeedsItsSecret(t *testing.T) {
	e := newEnv(t)
	e.nodeFile(t, "db")
	e.withStudio("studio.example.test")
	e.active(t, demoRef)
	e.seedSecrets(t, demoRef, map[string]string{"pg.postgres.password": "pg", poolcfg.SecretManagerPassword: "m"})
	eb := e.wantCode(t, "GET", connPath("read_only", ""), "", 409, "conflict")
	if !strings.Contains(eb.Message, dashcfg.LoginRO) || len(e.issued(t, demoRef)) != 0 {
		t.Fatalf("%q, issuance %v", eb.Message, e.issued(t, demoRef))
	}
	// Control: owner is issued on the same project.
	e.wantOK(t, "GET", connPath("owner", ""), "", 200)
}

func TestConnection_NoPoolerLabelIsConflict(t *testing.T) {
	e := newEnv(t)
	e.nodeFile(t, "")
	e.active(t, demoRef)
	e.seedSecrets(t, demoRef, allSecrets)
	for _, role := range []string{"owner", "developer", "read_only"} {
		if eb := e.wantCode(t, "GET", connPath(role, ""), "", 409, "conflict"); eb.Message != noPoolerHere {
			t.Fatalf("%s: %q", role, eb.Message)
		}
	}
	if len(e.issued(t, demoRef)) != 0 {
		t.Fatal("recorded")
	}
	// Control: with a label the same project is issued a string.
	e.nodeFile(t, "db")
	e.wantOK(t, "GET", connPath("owner", ""), "", 200)
}

func TestConnection_ProjectWithoutAManagerSecretSaysRestart(t *testing.T) {
	e := newEnv(t)
	e.nodeFile(t, "db")
	e.withStudio("studio.example.test")
	e.active(t, demoRef)
	e.seedSecrets(t, demoRef, map[string]string{"pg.postgres.password": "pg", dashcfg.SecretROPassword: "ro"})
	for _, role := range []string{"owner", "developer", "read_only"} {
		if eb := e.wantCode(t, "GET", connPath(role, ""), "", 409, "conflict"); eb.Message != noPooledPath {
			t.Fatalf("%s: %q", role, eb.Message)
		}
	}
	// After a restart the project has the secret (its R7): issued.
	ctx := context.Background()
	dn, dw, err := e.st.GetDEK(ctx, demoRef)
	must(t, err)
	dek, err := secrets.UnwrapDEK(e.kek, demoRef, dn, dw)
	must(t, err)
	n, ct, err := secrets.Seal(dek, demoRef, poolcfg.SecretManagerPassword, []byte("m"))
	must(t, err)
	must(t, e.st.PutSecret(ctx, demoRef, poolcfg.SecretManagerPassword, n, ct))
	for _, role := range []string{"owner", "developer", "read_only"} {
		e.wantOK(t, "GET", connPath(role, ""), "", 200)
	}
}

func TestConnection_ReadOnlyRefusedWithoutAStudioDomain(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(e *env)
	}{{"capability absent", func(*env) {}}, {"domain empty", func(e *env) { e.withStudio("") }}} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.nodeFile(t, "db")
			c.set(e)
			e.active(t, demoRef)
			e.seedSecrets(t, demoRef, allSecrets)
			if eb := e.wantCode(t, "GET", connPath("read_only", ""), "", 409, "conflict"); eb.Message != readOnlyDashOnly {
				t.Fatalf("%q", eb.Message)
			}
			if len(e.issued(t, demoRef)) != 0 {
				t.Fatal("recorded")
			}
			e.wantOK(t, "GET", connPath("owner", ""), "", 200)
			// Control: with a studio domain the read-only string is issued.
			e.withStudio("studio.example.test")
			var got connectionJSON
			strict(t, e.wantOK(t, "GET", connPath("read_only", ""), "", 200), &got)
			if got.User != dashcfg.LoginRO+"."+demoRef || got.Password != "ro-password" {
				t.Fatalf("%+v", got)
			}
		})
	}
	// The label's refusal comes first: no label and no studio domain.
	e := newEnv(t)
	e.nodeFile(t, "")
	e.active(t, demoRef)
	if eb := e.wantCode(t, "GET", connPath("read_only", ""), "", 409, "conflict"); eb.Message != noPoolerHere {
		t.Fatalf("%q", eb.Message)
	}
}

// ───────── admission at a restart ─────────

func restartMC(e *env, t *testing.T, mc string) (int, []byte) {
	return e.do(t, "POST", "/v1/projects/"+demoRef+"/restart", `{"set":{"max_connections":"`+mc+`"}}`)
}

func TestRestart_MaxConnectionsBelowTheBudgetRefusedWithFigures(t *testing.T) {
	e := newEnv(t)
	e.active(t, demoRef)
	eb := e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/restart", `{"set":{"max_connections":"75"}}`, 409, "conflict")
	if !strings.Contains(eb.Message, "pool size 5 needs max_connections 76") {
		t.Fatalf("%q", eb.Message)
	}
	// A larger pool size in the settings raises the bound.
	e.sql(t, `update project set settings = '{"pooler":{"pool_size":6}}' where ref = '`+demoRef+`'`)
	eb = e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/restart", `{"set":{"max_connections":"76"}}`, 409, "conflict")
	if !strings.Contains(eb.Message, "pool size 6 needs max_connections 80") {
		t.Fatalf("%q", eb.Message)
	}
	e.sql(t, `update project set settings = '{}' where ref = '`+demoRef+`'`)
	if code, b := restartMC(e, t, "76"); code != 202 {
		t.Fatalf("76: %d %s", code, b)
	}
	// The value outside the setting's range keeps its as-built message.
	eb = e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/restart", `{"set":{"max_connections":"5"}}`, 400, "bad_request")
	if strings.Contains(eb.Message, "pool size") {
		t.Fatalf("%q", eb.Message)
	}
}

func TestRestart_LargerShareRefusedAtTheNodeCeiling(t *testing.T) {
	e := newEnv(t)
	e.active(t, demoRef)
	// Room for the default share and 79 more: 200 needs 80 more.
	must(t, e.st.SetNodeAllocs(context.Background(), 128+72+79, 1<<40))
	eb := e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/restart", `{"set":{"max_connections":"200"}}`, 409, "node_full")
	if !strings.Contains(eb.Message, "a project needs 152") {
		t.Fatalf("%q", eb.Message)
	}
	// Control: with that connection the restart is accepted.
	must(t, e.st.SetNodeAllocs(context.Background(), 128+72+80, 1<<40))
	if code, b := restartMC(e, t, "200"); code != 202 {
		t.Fatalf("%d %s", code, b)
	}
}

func TestRestart_SameShareNeedsNoHeadroom(t *testing.T) {
	e := newEnv(t)
	e.active(t, demoRef)
	// A node already over its ceiling: a restart that keeps the share passes.
	must(t, e.st.SetNodeAllocs(context.Background(), 128+71, 1<<40))
	if code, b := e.do(t, "POST", "/v1/projects/"+demoRef+"/restart", `{"set":{"work_mem":"8MB"}}`); code != 202 {
		t.Fatalf("%d %s", code, b)
	}
}

func TestCreate_RefusedAtTheConnectionCeilingBurnsNoRef(t *testing.T) {
	e := newEnv(t)
	e.active(t, demoRef)
	must(t, e.st.SetNodeAllocs(context.Background(), 128+72+71, 1<<40))
	e.wantCode(t, "POST", "/v1/projects", createBody(t, ""), 409, "node_full")
	ps, err := e.st.ListProjects(context.Background())
	must(t, err)
	if len(ps) != 1 {
		t.Fatalf("%d projects after the refusal, want 1", len(ps))
	}
	if _, err := e.st.GetProject(context.Background(), "full0000000000000000"); err != store.ErrNotFound && err == nil {
		t.Fatal("a row for the refused create")
	}
}
