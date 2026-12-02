//go:build reach && dash

package reach

// TestDash00_Smoke: the daemon serves a dashboard node end to end, and keeps
// its wire proxy: a member signs in and reaches its own project's database
// through Studio, the proxy comes back after it is removed, stopped or put
// on a network that is no project's, and a membership change the file does
// not carry yet answers not in force until a round writes it.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

// dashRound is the longest a round takes to come (the retry period) and run.
const dashRound = 150 * time.Second

// sqlDoor sends sql through the SQL door of ref's origin with the session
// cookie and returns the answer.
func sqlDoor(t testing.TB, ref string, session *http.Cookie, sql string) (int, string) {
	t.Helper()
	c := dash(t, ref, session)
	body, _ := json.Marshal(map[string]string{"query": sql})
	r := dashDo(t, c.H1, "POST", c.Origin+"/api/platform/pg-meta/"+ref+"/query", string(body), "Content-Type", "application/json")
	return r.StatusCode, string(bodyOf(r))
}

// proxyNets is the networks sp-pgcap is attached to, nil when it is absent
// or not running.
func proxyNets(t testing.TB) []string {
	t.Helper()
	r, err := run(cmdTimeout, nil, "docker", "inspect", "-f", "{{.State.Running}} {{json .NetworkSettings.Networks}}", dashcfg.PgcapName)
	if err != nil || r.code != 0 {
		return nil
	}
	running, nets, _ := strings.Cut(strings.TrimSpace(r.stdout), " ")
	var m map[string]json.RawMessage
	if running != "true" || json.Unmarshal([]byte(nets), &m) != nil {
		return nil
	}
	var out []string
	for n := range m {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// proxyServes waits within d until the proxy runs on exactly the platform
// network and A's and B's, and a statement reaches each through Studio.
func proxyServes(t testing.TB, what string, A, B Project, a, b *http.Cookie, d time.Duration) {
	t.Helper()
	want := []string{"platform", "proj-" + A.Ref, "proj-" + B.Ref}
	slices.Sort(want)
	var got []string
	for deadline := time.Now().Add(d); ; time.Sleep(2 * time.Second) {
		if got = proxyNets(t); slices.Equal(got, want) {
			ca, _ := sqlDoor(t, A.Ref, a, "select 1 as reach_ok")
			cb, _ := sqlDoor(t, B.Ref, b, "select 1 as reach_ok")
			if ca == http.StatusOK && cb == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: within %v the proxy is on %q (want %q) or does not serve A and B", what, d, got, want)
		}
	}
}

// gatewayHasIssuer waits until the gateway sends a login on ref's origin to the
// issuer dashSetup registered: the gateway reads the file it was pushed in
// once a second.
func gatewayHasIssuer(t testing.TB, ref string) {
	t.Helper()
	c := dash(t, ref)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		r := dashDo(t, c.H1, "GET", c.Origin+"/-/auth/login?return=%2F", "", "Accept", "text/html")
		if loc, err := r.Location(); r.StatusCode == http.StatusFound && err == nil && strings.HasPrefix(loc.String(), issuer(t).AuthorizeURL+"?") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the gateway does not send a login to the registered issuer within 30 s: %s", describe(r))
		}
	}
}

// restartDaemon kills the daemon and waits for its supervisor's next one.
func restartDaemon(t testing.TB) {
	t.Helper()
	waitDaemonBack(t, killDaemon(t), 4*time.Minute)
}

func TestDash00_Smoke(t *testing.T) {
	needDash(t)
	issuer(t) // dashSetup passed: the issuer is set, the fixture members are added and in force
	A, B := fixtureAB(t)
	for _, p := range []Project{A, B} {
		marker := "reach_dash_" + map[string]string{A.Ref: "a", B.Ref: "b"}[p.Ref]
		if _, err := sqlAs(t, p, "postgres", "create table if not exists public."+marker+" (id int)"); err != nil {
			t.Fatalf("the marker table of %s: %v", p.Ref, err)
		}
	}

	gatewayHasIssuer(t, A.Ref)
	// A member signs in through the gateway and reaches A's database alone.
	a, b := signIn(t, A.Ref, dashOwnerA), signIn(t, B.Ref, dashOwnerB)
	const tables = "select table_name from information_schema.tables where table_name like 'reach_dash_%'"
	if code, body := sqlDoor(t, A.Ref, a, tables); code != http.StatusOK || !strings.Contains(body, "reach_dash_a") || strings.Contains(body, "reach_dash_b") {
		t.Fatalf("A's SQL door: %d %s", code, brief(body))
	}
	if code, body := sqlDoor(t, B.Ref, b, tables); code != http.StatusOK || !strings.Contains(body, "reach_dash_b") || strings.Contains(body, "reach_dash_a") {
		t.Fatalf("B's SQL door (control): %d %s", code, brief(body))
	}

	// The proxy removed by hand is back, attached and serving, after a round.
	docker(t, "rm", "-f", dashcfg.PgcapName)
	proxyServes(t, "removed by hand", A, B, a, b, dashRound)

	// Stopped by hand, then a daemon restart: the start's round starts it.
	docker(t, "stop", dashcfg.PgcapName)
	restartDaemon(t)
	proxyServes(t, "stopped, after a daemon restart", A, B, a, b, dashRound)

	// Attached by hand to a network that is no project's: the start removes it
	// before any tenant is stopped, and a round makes it again.
	docker(t, "network", "connect", "bridge", dashcfg.PgcapName)
	before := tenants(t, A, B)
	off := logSize(t)
	restartDaemon(t)
	proxyServes(t, "on a foreign network, after a daemon restart", A, B, a, b, dashRound)
	wantSameTenants(t, "the start that removed the proxy", before, tenants(t, A, B))
	if l := logSince(t, off); !strings.Contains(l, "boot: removing sp-pgcap for a containment finding: proxy-networks: ") ||
		!strings.Contains(l, "boot: after removing sp-pgcap: cleared") {
		t.Errorf("the start's log does not name the removal and its verdict:\n%s", brief(l))
	}

	// A membership change the file cannot carry yet answers not in force and
	// exits non-zero; once the file can be written a round puts it in force.
	const sub = "reach-smoke-member"
	if dashRole(t, A.Ref, issuer(t).Iss, sub) == "" {
		addMember(t, A.Ref, sub, dashcfg.RoleDeveloper)
	}
	file := dashcfg.PathsFor(paths).DashboardFile()
	if err := os.Rename(file, file+".reach"); err != nil {
		t.Fatal(err)
	}
	// A directory that is not empty in the file's place: the writer's rename
	// over it fails, whatever the writer's privileges.
	if err := os.MkdirAll(filepath.Join(file, "blocked"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Once: by the cleanup's turn the daemon has written the file again, and
	// removing it then would close every dashboard until its next round.
	restore := func() {
		if _, err := os.Lstat(file + ".reach"); err != nil {
			return
		}
		os.RemoveAll(file)
		if _, err := os.Lstat(file); err != nil {
			os.Rename(file+".reach", file)
		}
		os.Remove(file + ".reach")
	}
	t.Cleanup(restore)
	out, code := cli(t, "member", "remove", A.Ref, "--subject", sub)
	if code == 0 || !strings.Contains(out, "not_in_force") {
		t.Fatalf("member remove with the file unwritable: exit %d: %s", code, brief(out))
	}
	restore()
	for deadline := time.Now().Add(dashRound); ; time.Sleep(2 * time.Second) {
		out, code := cli(t, "dashboard", "show")
		var d struct {
			InForce bool `json:"in_force"`
		}
		json.Unmarshal([]byte(out), &d)
		if code == 0 && d.InForce && dashRole(t, A.Ref, issuer(t).Iss, sub) == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the removal is not in force within a round: exit %d: %s", code, brief(out))
		}
	}

	// A password the database refuses, through the wire proxy: the answer is
	// the refused login — FATAL, 28P01 — and Studio logs its security line.
	S := fixtureScratch(t)
	addMember(t, S.Ref, dashOwnerA, dashcfg.RoleOwner)
	gatewayHasIssuer(t, S.Ref)
	s := signIn(t, S.Ref, dashOwnerA)
	if code, body := sqlDoor(t, S.Ref, s, "select 1 as reach_ok"); code != http.StatusOK {
		t.Fatalf("the scratch project's SQL door (control): %d %s", code, brief(body))
	}
	if _, err := sqlAs(t, S, "supabase_admin", "alter role postgres password 'reach-not-the-stored-one'"); err != nil {
		t.Fatal(err)
	}
	code, body := sqlDoor(t, S.Ref, s, "select 1 as reach_ok")
	if code == http.StatusOK || !strings.Contains(body, "28P01") || !strings.Contains(body, "FATAL") {
		t.Fatalf("a refused password: %d %s, want the refused login (FATAL, 28P01)", code, brief(body))
	}
	line := "supapace: security: the database of " + S.Ref + " at port "
	if r, err := run(cmdTimeout, nil, "docker", "logs", "--tail", "200", dashcfg.StudioName); err != nil || !strings.Contains(r.stdout+r.stderr, line) {
		t.Fatalf("Studio's log lacks %q (%v)", line, err)
	}
}
