//go:build reach

package reach

// The reconciler on a node: orphans reported and left, drift reported (and,
// for what is derived and outside a cluster, put back), and the quota's
// read-only signal.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/poolcfg"
)

// passWait bounds a wait for the reconciler: a pass a minute, a pass's own
// bound, and a margin for a loaded machine.
const passWait = 8 * time.Minute

// cpConn is a session in the control-plane database, as cpExec opens it.
func cpConn(t testing.TB) *pgx.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User = filepath.Join(paths.CPDir(), "sock"), 5432, "supapaced", "supapaced"
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// alertRow is (subject, code)'s alert row: its count, and whether it is open
// (count 0: no row).
func alertRow(t testing.TB, subject, code string) (count int64, open bool) {
	t.Helper()
	c := cpConn(t)
	defer c.Close(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := c.QueryRow(ctx, "select count, open from alert where subject = $1 and code = $2", subject, code).Scan(&count, &open)
	if err == pgx.ErrNoRows {
		return 0, false
	}
	if err != nil {
		t.Fatalf("control plane: %v", err)
	}
	return count, open
}

// waitAlert waits until (subject, code) is open with a count of at least n
// (each pass that finds it again raises it once more); it returns the count.
func waitAlert(t testing.TB, subject, code string, n int64) int64 {
	t.Helper()
	var c int64
	var open bool
	if !waitUntil(passWait, func() bool { c, open = alertRow(t, subject, code); return open && c >= n }) {
		t.Fatalf("alert %s of %s: count %d, open %v after %v; want open at %d", code, subject, c, open, passWait, n)
	}
	return c
}

// waitCleared waits until (subject, code) is no longer open.
func waitCleared(t testing.TB, subject, code string) {
	t.Helper()
	if !waitUntil(passWait, func() bool { _, open := alertRow(t, subject, code); return !open }) {
		t.Fatalf("alert %s of %s still open after %v", code, subject, passWait)
	}
}

// An orphan's ref: twenty characters of a ref, of no project.
const orphanRef = "zzzzreconcile0000000"

func TestReach42_ConcurrencyAndReaper(t *testing.T) {
	t.Run("orphans_reported_nothing_removed", func(t *testing.T) {
		ctr := scratchContainer(t, "sp-test-reconcile-orphan", "--network", "none", "--label", "supapace.ref="+orphanRef,
			"--label", "supapace.role=cluster")
		net := scratchNet(t, "proj-"+orphanRef, "--internal")
		dir := filepath.Join(paths.ProjectsDir(), orphanRef)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(dir) })
		base := map[string]int64{}
		for _, code := range []string{"orphan-container", "orphan-network", "orphan-directory"} {
			base[code], _ = alertRow(t, "node", code)
		}
		// Three passes that each found them: each row raised three times.
		for code, n := range base {
			waitAlert(t, "node", code, n+3)
		}
		if out := docker(t, "inspect", "-f", "{{.State.Running}}", ctr); strings.TrimSpace(out) != "true" {
			t.Errorf("the orphan container after three passes: running %s", out)
		}
		docker(t, "network", "inspect", net)
		if _, err := os.Stat(dir); err != nil {
			t.Errorf("the orphan directory after three passes: %v", err)
		}
		// Gone: the rows are cleared by the next pass.
		rmIgnoringAbsent(t, "rm", "-f", "-v", ctr)
		rmIgnoringAbsent(t, "network", "rm", net)
		os.Remove(dir)
		for code := range base {
			waitCleared(t, "node", code)
		}
	})
	t.Run("healthy_node_has_no_orphan", func(t *testing.T) {
		fixtureAB(t)
		passed(t)
		// The pass that reported the mark found it alone.
		if n := found(t, "node", "orphan-directory"); n != 1 {
			t.Errorf("the pass found %d orphan directories, want the mark alone", n)
		}
		for _, code := range []string{"orphan-container", "orphan-network", "orphan-route", "orphan-slice", "orphan-tenant"} {
			if _, open := alertRow(t, "node", code); open {
				t.Errorf("%s is open on a node whose every object is a project's", code)
			}
		}
	})
}

// registryExec runs one statement in the pooler's registry as its own role.
func registryExec(t testing.TB, sql string, args ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User = filepath.Join(paths.PlatformDir(), "pdb", "sock"), 5432, poolcfg.RegistryDB, poolcfg.RegistryRole
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	if _, err := c.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("registry: %v", err)
	}
}

// registryPoolSize is ref's pool size in the registry.
func registryPoolSize(t testing.TB, ref string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User = filepath.Join(paths.PlatformDir(), "pdb", "sock"), 5432, poolcfg.RegistryDB, poolcfg.RegistryRole
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	var n int
	if err := c.QueryRow(ctx, "select default_pool_size from _supavisor.tenants where external_id = $1", ref).Scan(&n); err != nil {
		t.Fatalf("registry: %v", err)
	}
	return n
}

func TestReach51_RateLimitsAndDrift(t *testing.T) {
	A, _ := fixtureAB(t)
	t.Run("rendered_file_reported_not_rewritten", func(t *testing.T) {
		f := filepath.Join(paths.RenderDir(A.Ref), "conf.d", "reach-added.conf")
		base, _ := alertRow(t, A.Ref, "rendered-file-drift")
		if err := os.WriteFile(f, []byte("# reach\n"), 0o444); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(f) })
		waitAlert(t, A.Ref, "rendered-file-drift", base+1)
		if _, err := os.Stat(f); err != nil {
			t.Errorf("the added file was removed: %v", err)
		}
		os.Remove(f)
		waitCleared(t, A.Ref, "rendered-file-drift")
	})
	t.Run("registry_row_reported_and_put_back", func(t *testing.T) {
		needPooler(t)
		want := registryPoolSize(t, A.Ref)
		base, _ := alertRow(t, A.Ref, "tenant-row-drift")
		registryExec(t, "update _supavisor.tenants set default_pool_size = default_pool_size + 1 where external_id = $1", A.Ref)
		waitAlert(t, A.Ref, "tenant-row-drift", base+1)
		if got := registryPoolSize(t, A.Ref); got != want {
			t.Errorf("the row's pool size after the pass: %d, want %d put back", got, want)
		}
		waitCleared(t, A.Ref, "tenant-row-drift")
	})
	t.Run("membership_inside_a_cluster_is_no_alert", func(t *testing.T) {
		before, _ := checkProject(t, A.Ref)
		if _, err := sqlAs(t, A, "supabase_admin", "create role reach_drift_member; grant reach_drift_member to dashboard_user"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			sqlAs(t, A, "supabase_admin", "revoke reach_drift_member from dashboard_user; drop role if exists reach_drift_member")
		})
		after, _ := checkProject(t, A.Ref)
		if after.OK == before.OK && slices.Equal(after.driftNames(), before.driftNames()) {
			t.Errorf("project check does not show the membership: drift %v", after.driftNames())
		}
		passed(t)
		if n := openAlerts(t, A.Ref); n != 0 {
			t.Errorf("%d open alerts of A after a change inside its cluster: the pass reads no cluster", n)
		}
	})
}

func TestReach48_QuotaStops(t *testing.T) {
	needPooler(t)
	S := fixtureScratch(t, "--disk-quota", "1g")
	readOnly := func() map[string]string {
		got := map[string]string{}
		v, err := sqlAs(t, S, "postgres", "show default_transaction_read_only")
		got["direct"] = fmt.Sprint(v, err)
		for name, port := range map[string]int{"session": poolcfg.SessionPort, "transaction": poolcfg.TxnPort} {
			v, err := pool(t, S.Ref, "postgres", S.PostgresPassword, port, "show default_transaction_read_only")
			got[name] = fmt.Sprint(v, err)
		}
		return got
	}
	check := func(want string) {
		t.Helper()
		for k, v := range readOnly() {
			if v != want+"<nil>" {
				t.Errorf("%s session: default_transaction_read_only %q, want %s", k, v, want)
			}
		}
	}
	check("off")
	// Fill the project's quota to 92 % with one file of its uid.
	used := quotaOf(t, S.UID).BlocksUsed << 10
	fill := filepath.Join(paths.ProjectDir(S.Ref), "reach-quota-fill")
	size := int64(1<<30)*92/100 - used
	f, err := os.OpenFile(fill, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(fill) })
	err = syscall.Fallocate(int(f.Fd()), 0, 0, size)
	if err == nil {
		err = f.Chown(S.UID, S.UID)
	}
	f.Close()
	if err != nil {
		t.Fatalf("filling the quota: %v", err)
	}
	waitAlert(t, S.Ref, "disk-soft", 1)
	if !waitUntil(time.Minute, func() bool { return readOnly()["direct"] == "on<nil>" }) {
		t.Fatalf("after the signal: %v", readOnly())
	}
	check("on")
	// Below 80 %: removed, and new sessions write again.
	os.Remove(fill)
	waitCleared(t, S.Ref, "disk-soft")
	check("off")
}

// passed returns once a whole pass has run after its call: it plants an
// orphan directory, waits for the pass that reports it, and removes it.
func passed(t testing.TB) {
	t.Helper()
	dir := filepath.Join(paths.ProjectsDir(), "zzzzpassmark00000000")
	n, _ := alertRow(t, "node", "orphan-directory")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dir)
	waitAlert(t, "node", "orphan-directory", n+1)
}

// openAlerts is the number of open alert rows of subject.
func openAlerts(t testing.TB, subject string) int {
	t.Helper()
	c := cpConn(t)
	defer c.Close(context.Background())
	var n int
	if err := c.QueryRow(context.Background(), "select count(*) from alert where subject = $1 and open", subject).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// found is the figure "found" of (subject, code)'s row: what its last raise
// counted.
func found(t testing.TB, subject, code string) int64 {
	t.Helper()
	c := cpConn(t)
	defer c.Close(context.Background())
	var n int64
	if err := c.QueryRow(context.Background(), "select coalesce((figures->>'found')::bigint, 0) from alert where subject = $1 and code = $2",
		subject, code).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestPool_QueuedRekeySubmittedByAPass: a second password change inside the
// first re-key's settle window is queued — the password then in force stays
// valid — and once the first has ended, a pass of the reconciler submits it:
// it runs, and the password the first gave stops working on both ports.
func TestPool_QueuedRekeySubmittedByAPass(t *testing.T) {
	needPooler(t)
	S := fixtureScratch(t)
	reset := func() (id int64, queued bool) {
		t.Helper()
		out, code := cli(t, "project", "reset-password", S.Ref, "--login", "postgres")
		var rk struct {
			OperationID int64 `json:"operation_id"`
			Queued      bool  `json:"queued"`
		}
		decode(t, "reset-password", out, &rk)
		if code != 0 {
			t.Fatalf("reset-password: exit %d: %s", code, brief(out))
		}
		return rk.OperationID, rk.Queued
	}
	settling := func(id int64) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(time.Second) {
			op, res := opDoc(t, id)
			if op.State == "pending" && op.Step == "L4" && res["settle_after"] != nil {
				return
			}
			if time.Now().After(deadline) || op.State == "failed" {
				t.Fatalf("re-key %d never began its wait: %+v", id, op)
			}
		}
	}
	first, queued := reset()
	if first == 0 || queued {
		t.Fatalf("the first reset: operation %d, queued %v", first, queued)
	}
	settling(first)
	mid := connection(t, S.Ref, "owner", "session").Password
	if _, queued := reset(); !queued {
		t.Fatal("a reset inside the settle window was not queued")
	}
	if err := pooledLogin(t, S.Ref, "postgres", mid, poolcfg.TxnPort); err != nil {
		t.Fatalf("the password in force while the second is queued: %v", err)
	}
	if op, ok := pollOp(t, first, time.Now().Add(13*time.Minute)); !ok || op.State != "done" {
		t.Fatalf("the first re-key: %+v", op)
	}
	// The pass submits the queued one: a re-key of S newer than the first.
	var second int64
	if !waitUntil(passWait, func() bool {
		for id, o := range opListing(t) {
			if o.Ref == S.Ref && o.Kind == "rekey-login" && id > first {
				second = id
				return true
			}
		}
		return false
	}) {
		t.Fatal("no pass submitted the queued re-key")
	}
	settling(second)
	for _, port := range []int{poolcfg.SessionPort, poolcfg.TxnPort} {
		if err := pooledLogin(t, S.Ref, "postgres", mid, port); err == nil {
			t.Errorf("the first re-key's password is still accepted on %d", port)
		}
	}
	if err := pooledLogin(t, S.Ref, "postgres", connection(t, S.Ref, "owner", "transaction").Password, poolcfg.TxnPort); err != nil {
		t.Errorf("the second re-key's password: %v", err)
	}
	if op, ok := pollOp(t, second, time.Now().Add(13*time.Minute)); !ok || op.State != "done" {
		t.Errorf("the second re-key: %+v", op)
	}
}
