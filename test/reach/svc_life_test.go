//go:build reach

package reach

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/svccfg"
	"github.com/jackc/pgx/v5"
)

// bControl turns Realtime on for B and returns the check of the control:
// B's socket with its anon key joins a public topic and B's API answers its
// service key. It is run before and after what the test does to another
// project.
func bControl(t *testing.T) func(what string) {
	t.Helper()
	_, B := fixtureAB(t)
	realtimeOn(t, B)
	check := func(what string) {
		t.Helper()
		s, resp := rtOpen(t, B, B.AnonKey)
		if s == nil {
			t.Fatalf("%s: control: B's socket: %s", what, describe(resp))
		}
		defer s.ws.rw.Close()
		s.send(t, rtJoin("life", "1", false, B.AnonKey, ""))
		if !s.wait(30*time.Second, joinOK("1")) {
			t.Fatalf("%s: control: B's join: %s", what, brief(s.text()))
		}
		wantRole(t, what+": control: B's API", gatewayDo(t, B, "GET", whoamiPath, hdr("apikey", B.ServiceKey, "Authorization", bearer(B.ServiceKey)), nil), "service_role")
	}
	check("before")
	return check
}

// servicesOnWithFunction turns Realtime and Functions on for p and deploys a
// function that answers without a token.
func servicesOnWithFunction(t *testing.T, p Project) {
	t.Helper()
	realtimeOp(t, "enable", p)
	serviceOp(t, p.Ref, "enable")
	cliOK(t, "functions", "deploy", p.Ref, "open", "--bundle", fnBuildBundle(t), "--no-verify-jwt")
}

// servesRealtime requires p's socket to join a public topic.
func servesRealtime(t *testing.T, what string, p Project) {
	t.Helper()
	// After a daemon start the gateway answers 503 while the project is taken
	// back: the socket is asked again for up to two minutes, and how long the
	// 503 lasted is logged (it is what a client of the project meets).
	start := time.Now()
	s, resp := rtOpen(t, p, p.AnonKey)
	first := ""
	for end := start.Add(2 * time.Minute); s == nil && resp != nil && resp.StatusCode == http.StatusServiceUnavailable && time.Now().Before(end); {
		if first == "" {
			first = describe(resp)
		}
		time.Sleep(3 * time.Second)
		s, resp = rtOpen(t, p, p.AnonKey)
	}
	if first != "" {
		t.Logf("%s: the gateway answered 503 for %v before the socket opened (first: %s)", what, time.Since(start).Round(time.Second), first)
	}
	if s == nil {
		t.Fatalf("%s: the socket: %s", what, describe(resp))
	}
	defer s.ws.rw.Close()
	s.send(t, rtJoin("life", "1", false, p.AnonKey, ""))
	if !s.wait(30*time.Second, joinOK("1")) {
		t.Fatalf("%s: the join: %s", what, brief(s.text()))
	}
}

// servesBoth requires p's socket to join a public topic and its function to
// answer 200.
func servesBoth(t *testing.T, what string, p Project) {
	t.Helper()
	servesRealtime(t, what, p)
	var code int
	var body string
	for range 30 { // the route's new generation and the runtime's first start
		if code, body = fnCall(t, p, "/functions/v1/open", map[string]string{"apikey": p.AnonKey}); code == 200 || code != 503 && code != 404 {
			break
		}
		time.Sleep(time.Second)
	}
	if code != 200 {
		t.Fatalf("%s: the function: %d %s", what, code, brief(body))
	}
}

// registrySQL runs one statement in Realtime's registry database as the
// platform database's own role over its socket.
func registrySQL(t *testing.T, sql string, args ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User = filepath.Join(paths.PlatformDir(), "pdb", "sock"), 5432, svccfg.RegistryRealtime, "postgres"
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("Realtime's registry: %v", err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// TestReach83_RegistryLossRehydrates: a tenant row Realtime's registry lost
// is found by the key sync's read after a daemon start and written again by
// the services round, and the project's socket joins again; A, with Realtime
// off, gets no row. Then the platform database made again from empty with
// sp-realtime running: Realtime is restarted and every row comes back.
// Control: B's socket and API throughout.
func TestReach83_RegistryLossRehydrates(t *testing.T) {
	needSvcNode(t)
	control := bControl(t)
	A, B := fixtureAB(t)
	S := fixtureScratch(t)
	realtimeOn(t, S)
	if tenantRows(t, S) != 1 {
		t.Fatal("control: no tenant row after the enable")
	}
	registrySQL(t, "delete from public.tenants where external_id = $1", S.Ref)
	if tenantRows(t, S) != 0 {
		t.Fatal("control: the row is still there")
	}
	waitDaemonBack(t, killDaemon(t), 4*time.Minute)
	waitFor(t, "the tenant row written again", 5*time.Minute, func() bool { return tenantRows(t, S) == 1 })
	servesRealtime(t, "after the row came back", S)
	if n := tenantRows(t, A); n != 0 {
		t.Errorf("A, with Realtime off, has %d tenant rows", n)
	}
	control("after")

	// The platform database made again from empty (its data gone) with
	// sp-realtime running: Realtime is restarted once and both rows come back.
	pdbID := func() string {
		r, err := run(cmdTimeout, nil, "docker", "inspect", "-f", "{{.Id}}", "sp-platform-db")
		if err != nil {
			return ""
		}
		return strings.TrimSpace(r.stdout)
	}
	before := pdbID()
	if err := os.Remove(filepath.Join(paths.PlatformDir(), "pdb", "data", "PG_VERSION")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the platform database made again", 5*time.Minute, func() bool { id := pdbID(); return id != "" && id != before })
	waitFor(t, "both tenant rows written again", 8*time.Minute, func() bool {
		return tryTenantRows(S) == 1 && tryTenantRows(B) == 1
	})
	servesRealtime(t, "after the platform database was made again", S)
	control("after the platform database was made again")
}

// tryTenantRows is tenantRows that answers -1 while the registry cannot be read.
func tryTenantRows(p Project) int {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return -1
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User = filepath.Join(paths.PlatformDir(), "pdb", "sock"), 5432, svccfg.RegistryRealtime, svccfg.RegistryRealtime+"_meta"
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return -1
	}
	defer conn.Close(ctx)
	var n int
	if conn.QueryRow(ctx, "select count(*)::int from public.tenants where external_id = $1", p.Ref).Scan(&n) != nil {
		return -1
	}
	return n
}

// TestReach84_RestoreWithServices: a project with Realtime and Functions on,
// restored to a time before their enable, serves both again (each enabled
// again on the restored database, the settings of now deciding), and its
// Realtime login has the platform's password (a socket of Realtime opens
// the restored database). Control: B's socket and API throughout.
func TestReach84_RestoreWithServices(t *testing.T) {
	needSvcNode(t)
	needBackups(t)
	control := bControl(t)
	S := restoreScratch(t)
	addRow(t, S, "a")
	at := between()
	servicesOnWithFunction(t, S)
	t.Cleanup(func() { cli(t, "service", "disable", S.Ref, "realtime") })
	servesBoth(t, "before the restore", S)
	switchWAL(t, S)
	waitPush(t, S.Ref)
	restoreDone(t, S, "--to", utc(at))
	if got := rows(t, S); got != "a" {
		t.Fatalf("the restore to before the enable: rows %q, want a", got)
	}
	if n := tenantRows(t, S); n != 1 {
		t.Fatalf("tenant rows after the restore: %d", n)
	}
	servesBoth(t, "after the restore", S)
	control("after")
}

// TestReach85_RotationWithARestoreOpen: a service-key rotation while a
// restore of a project with Realtime and its service-role opt-in on is open
// is in force once the restore is done: an upgrade with the old key is
// refused and the new key joins a private topic, as the old one did before.
// Control: B's socket and API throughout.
func TestReach85_RotationWithARestoreOpen(t *testing.T) {
	needSvcNode(t)
	needBackups(t)
	control := bControl(t)
	S := restoreScratch(t)
	// The service-role opt-in: without it no service token joins a private topic.
	out, code := cli(t, "service", "enable", S.Ref, "realtime", "--service-role", "--no-wait")
	var m mutationJSON
	decode(t, "service enable", out, &m)
	if code != 0 {
		t.Fatalf("service enable --service-role: exit %d", code)
	}
	if op := waitOp(t, m.OperationID); op.State != "done" {
		t.Fatalf("service enable --service-role: %s at %q: %s", op.State, op.Step, op.LastError)
	}
	t.Cleanup(func() { cli(t, "service", "disable", S.Ref, "realtime") })
	if !rtPrivJoin(t, S, "life", S.ServiceKey) {
		t.Fatal("control: before the rotation the service key joins")
	}
	waitPush(t, S.Ref)
	old := S.ServiceKey
	op, e := submitRestore(t, S.Ref, "--to", "latest")
	if op == 0 {
		t.Fatalf("restore refused: %s %q", e.Code, hide(e.Message))
	}
	if out, code := cli(t, "project", "rotate-key", S.Ref, "--service"); code != 0 {
		t.Fatalf("rotate-key with a restore open: exit %d: %s", code, brief(out))
	}
	if st := endOf(t, op, restoreWait); st.State != "done" {
		t.Fatalf("the open restore: %s at %q: %s", st.State, st.Step, st.LastError)
	}
	n := rtKeys(t, S)
	if n.ServiceKey == old {
		t.Fatal("the service key did not change")
	}
	waitFor(t, "the old key refused at the upgrade", 2*time.Minute, func() bool {
		s, resp := rtOpen(t, n, old)
		if s != nil {
			s.ws.rw.Close()
		}
		return s == nil && resp != nil && resp.StatusCode == http.StatusUnauthorized
	})
	if !rtPrivJoin(t, n, "life", n.ServiceKey) {
		t.Error("the new service key does not join after the restore")
	}
	control("after")
}

// TestReach86_DeleteAndPurgeWithServices: the delete of a project with
// Realtime and Functions on leaves no tenant row and no runtime; the purge
// leaves no project tree (the deployed functions with it). A project that
// never had Realtime is deleted and purged while sp-realtime is paused (it
// is not asked). Control: B's socket and API throughout.
func TestReach86_DeleteAndPurgeWithServices(t *testing.T) {
	needSvcNode(t)
	control := bControl(t)
	t.Run("realtime_project", func(t *testing.T) { deleteWithServices(t) })
	t.Run("plain_project_with_realtime_paused", func(t *testing.T) {
		if _, err := run(cmdTimeout, nil, "docker", "pause", svccfg.RealtimeName); err != nil {
			t.Fatal(err)
		}
		unpaused := false
		unpause := func() {
			if !unpaused {
				unpaused = true
				if _, err := run(cmdTimeout, nil, "docker", "unpause", svccfg.RealtimeName); err != nil {
					t.Error(err)
				}
			}
		}
		t.Cleanup(unpause)
		P := fixtureScratch(t)
		if out, code := cli(t, "project", "delete", P.Ref); code != 0 {
			t.Fatalf("project delete with sp-realtime paused: exit %d: %s", code, brief(out))
		}
		waitFor(t, "the plain project deleted", 5*time.Minute, func() bool { return projectState(t, P.Ref) == "deleted" })
		if out, code := cli(t, "project", "purge", P.Ref); code != 0 {
			t.Fatalf("project purge with sp-realtime paused: exit %d: %s", code, brief(out))
		}
		waitFor(t, "the plain project purged", 5*time.Minute, func() bool { return projectState(t, P.Ref) == "purged" })
		unpause()
	})
	control("after")
}

func deleteWithServices(t *testing.T) {
	S := fixtureScratch(t)
	servicesOnWithFunction(t, S)
	servesBoth(t, "before the delete", S)
	if tenantRows(t, S) != 1 || len(runtimesOf(t, S.Ref)) != 1 {
		t.Fatal("control: no tenant row or no runtime before the delete")
	}
	if _, err := os.Stat(filepath.Join(paths.ProjectDir(S.Ref), "functions")); err != nil {
		t.Fatalf("control: the function tree: %v", err)
	}
	if out, code := cli(t, "project", "delete", S.Ref); code != 0 {
		t.Fatalf("project delete: exit %d: %s", code, brief(out))
	}
	waitFor(t, "the project deleted", 5*time.Minute, func() bool { return projectState(t, S.Ref) == "deleted" })
	if n := tenantRows(t, S); n != 0 {
		t.Errorf("tenant rows after the delete: %d", n)
	}
	if rs := runtimesOf(t, S.Ref); len(rs) != 0 {
		t.Errorf("runtimes after the delete: %q", rs)
	}
	if out, code := cli(t, "project", "purge", S.Ref); code != 0 {
		t.Fatalf("project purge: exit %d: %s", code, brief(out))
	}
	waitFor(t, "the project purged", 5*time.Minute, func() bool { return projectState(t, S.Ref) == "purged" })
	if _, err := os.Stat(paths.ProjectDir(S.Ref)); !os.IsNotExist(err) {
		t.Errorf("the project tree after the purge: %v", err)
	}
}
