package saga

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/store"
)

// poolerEnv is an environment whose node has a pooler label and a wire proxy.
func poolerEnv(t *testing.T) *env {
	c := testConfig()
	c.PoolerLabel = "db"
	e := newEnvWith(t, c)
	e.ag.pooler, e.ag.withProxy = true, true
	return e
}

// conns is the project's stored share of the proxy's ceiling.
func (e *env) conns(ref string) int {
	e.t.Helper()
	ctx := context.Background()
	cfg, err := pgx.ParseConfig("")
	must(e.t, err)
	cfg.Host, cfg.Port, cfg.Database, cfg.User = sockDir, 5432, "supapaced", "supapaced"
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	c, err := pgx.ConnectConfig(ctx, cfg)
	must(e.t, err)
	defer c.Close(ctx)
	var n int
	must(e.t, c.QueryRow(ctx, "select conns from project where ref = $1", ref).Scan(&n))
	return n
}

// hasSecret reports whether ref has the secret name.
func (e *env) hasSecret(ref, name string) bool {
	_, _, err := e.st.GetSecret(context.Background(), ref, name)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		e.t.Fatal(err)
	}
	return err == nil
}

// gucs is a configuration at max_connections mc.
func gucs(mc string) store.ProjectConfig {
	c := defaultConfig
	c.GUC = map[string]string{"max_connections": mc}
	return c
}

// allowances are the pooler allowances of every AttachProxy since the last
// reset of the fake.
func (e *env) allowances(ref string) []int {
	var out []int
	e.ag.locked(func() {
		for _, s := range e.ag.asked {
			if s.Ref == ref {
				out = append(out, s.PoolerAllowance)
			}
		}
	})
	return out
}

func callsBefore(t *testing.T, m []string, a, b string) {
	t.Helper()
	i, j := slices.Index(m, a), slices.Index(m, b)
	if i < 0 || j < 0 || i > j {
		t.Fatalf("%s not before %s: %v", a, b, m)
	}
}

func TestCreate_Step8AfterTheProxyAttachBeforeREST(t *testing.T) {
	e := poolerEnv(t)
	ref, id := e.create()
	e.start(e.runner())
	e.waitState(id, "done")
	e.summaries(id, 1) // the last step's line is written after the state
	wantSeq(t, e.steps(id), createIDs)
	m := e.ag.methods(ref)
	callsBefore(t, m, "AttachProxy", "RegisterPoolerTenant")
	callsBefore(t, m, "RegisterPoolerTenant", "EnsurePostgREST")
	s, ok := e.ag.tenant(ref)
	if !ok || s.PoolerAllowance != 70 || s.Secrets.PoolerPassword != e.secret(ref, poolcfg.SecretManagerPassword) {
		t.Fatalf("tenant %v: allowance %d", ok, s.PoolerAllowance)
	}
}

func TestSteps_WithoutLabelEnteredAndCompleteAtOnce(t *testing.T) {
	e := newEnv(t)
	r := e.runner()
	ref := e.active()
	e.start(r)
	id := e.restart(r, ref, defaultConfig)
	e.waitState(id, "done")
	del, _ := e.deleted(r, ref)
	aref, aid := e.create()
	e.ag.setErr(failOn("EnsurePostgREST"))
	e.waitState(aid, "failed")
	e.ag.setErr(nil)
	_, err := r.Abort(context.Background(), aref)
	must(t, err)
	e.waitState(aid, "aborted")
	for _, c := range []struct {
		id   int64
		step string
	}{{id, "R7"}, {del, "D1p"}, {aid, "8"}} {
		if !slices.Contains(e.steps(c.id), c.step) {
			t.Fatalf("operation %d: step %s not recorded: %v", c.id, c.step, e.steps(c.id))
		}
	}
	if !slices.Contains(e.ag.methods(aref), "RemovePoolerTenant") || !slices.Contains(e.ag.methods(ref), "RemovePoolerTenant") ||
		!slices.Contains(e.ag.methods(aref), "RegisterPoolerTenant") {
		t.Fatalf("pooler methods not asked: %v %v", e.ag.methods(ref), e.ag.methods(aref))
	}
	if len(e.ag.callsOf(ref, "SetPoolerLogin")) != 0 || len(e.ag.tenants) != 0 {
		t.Fatalf("logins %v tenants %v", e.ag.callsOf(ref, "SetPoolerLogin"), e.ag.tenants)
	}
	if e.hasSecret(ref, poolcfg.SecretManagerPassword) {
		t.Fatal("a manager secret on a node without a pooler label")
	}
}

func TestAbort_RemovesTheTenantBeforeTheCluster(t *testing.T) {
	e := poolerEnv(t)
	ref, id := e.create()
	e.ag.setErr(failOn("EnsurePostgREST"))
	r := e.runner()
	e.start(r)
	if op := e.waitState(id, "failed"); op.Step != "8" {
		t.Fatalf("failed after %s", op.Step)
	}
	if _, ok := e.ag.tenant(ref); !ok {
		t.Fatal("control: no tenant before the abort")
	}
	e.ag.setErr(nil)
	e.ag.reset()
	_, err := r.Abort(context.Background(), ref)
	must(t, err)
	e.waitState(id, "aborted")
	m := e.ag.methods(ref)
	callsBefore(t, m, "SetRoute", "RemovePoolerTenant")
	callsBefore(t, m, "RemovePoolerTenant", "StopPostgREST")
	callsBefore(t, m, "RemovePoolerTenant", "StopCluster")
	callsBefore(t, m, "RemovePoolerTenant", "RemoveNetwork")
	if _, ok := e.ag.tenant(ref); ok {
		t.Fatal("tenant left after the abort")
	}
}

func TestDelete_TerminateThenDeleteAfterTheRoute(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	e.start(r)
	e.deleted(r, ref)
	m := e.ag.methods(ref)
	callsBefore(t, m, "SetRoute", "RemovePoolerTenant")
	callsBefore(t, m, "RemovePoolerTenant", "StopPostgREST")
	callsBefore(t, m, "RemovePoolerTenant", "StopCluster")
	if _, ok := e.ag.tenant(ref); ok || slices.Contains(m, "TerminatePoolerTenant") {
		t.Fatalf("tenant left %v, calls %v", ok, m)
	}
}

func TestDelete_TenantRemovedBeforeTheSliceLeavesTheTable(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	e.start(r)
	del, _ := e.deleted(r, ref)
	callsBefore(t, e.ag.methods(ref), "RemovePoolerTenant", "RemoveNetwork")
	if op := e.op(del); op.State != "done" || op.LastError != "" {
		t.Fatalf("%+v", op)
	}
}

func TestRestart_DrainTerminatesAndLowersTheAllowance(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	e.start(r)
	e.waitState(e.restart(r, ref, gucs("200")), "done")
	e.ag.reset()
	e.ag.locked(func() { e.ag.asked = nil })
	e.waitState(e.restart(r, ref, gucs("120")), "done")
	m := e.ag.methods(ref)
	callsBefore(t, m, "TerminatePoolerTenant", "AttachProxy")
	callsBefore(t, m, "AttachProxy", "StopCluster")
	if a := e.allowances(ref); !slices.Equal(a, []int{70, 70}) {
		t.Fatalf("allowances %v: R2 lowers from 150 to 70, R5 keeps 70", a)
	}
}

func TestRestart_ResumeRaisesTheAllowanceOnlyAfterHealth(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	e.start(r)
	e.ag.locked(func() { e.ag.asked = nil })
	e.waitState(e.restart(r, ref, gucs("200")), "done")
	if a := e.allowances(ref); !slices.Equal(a, []int{70, 150}) {
		t.Fatalf("allowances %v, want 70 at R2 and 150 at R5", a)
	}
	m := e.ag.methods(ref)
	if i, j := slices.Index(m, "VerifyCluster"), lastIndex(m, "AttachProxy"); i < 0 || j < i {
		t.Fatalf("the raised allowance before the health check: %v", m)
	}
}

func TestRestart_RollForwardRendersThePreviousAllowance(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	e.start(r)
	e.ag.locked(func() { e.ag.asked = nil })
	e.ag.setErr(func(c call) error {
		if c.Method == "VerifyCluster" && c.Gen == 2 {
			return errBoom
		}
		return nil
	})
	op := e.waitState(e.restart(r, ref, gucs("200")), "aborted")
	if a := e.allowances(ref); len(a) == 0 || a[len(a)-1] != 70 || slices.Contains(a, 150) {
		t.Fatalf("allowances %v (%s): the roll-forward renders 70 and never 150", a, op.LastError)
	}
	if e.conns(ref) != 72 {
		t.Fatalf("share %d after the roll-forward, want 72", e.conns(ref))
	}
}

func TestRestart_ConnsReservedThenSettled(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	e.start(r)
	var atStop []int
	e.ag.setHook(func(_ context.Context, c call) {
		if c.Method == "StopCluster" {
			atStop = append(atStop, e.conns(ref))
		}
	})
	e.waitState(e.restart(r, ref, gucs("200")), "done")
	if got := e.conns(ref); got != 152 {
		t.Fatalf("share %d after 120 → 200, want 152", got)
	}
	e.waitState(e.restart(r, ref, gucs("120")), "done")
	if got := e.conns(ref); got != 72 {
		t.Fatalf("share %d after 200 → 120, want 72", got)
	}
	e.ag.setHook(nil)
	if !slices.Equal(atStop, []int{152, 152}) {
		t.Fatalf("shares during the stop %v, want the larger both times", atStop)
	}
}

// labelled turns a node without a pooler label into one with it: a project
// made before has no manager secret.
func (e *env) labelled() *Runner {
	e.cfg.PoolerLabel = "db"
	e.ag.pooler = true
	return e.runner()
}

func TestRestart_R7_SecretStoredOnlyAfterTheLogin(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r := e.labelled()
	e.start(r)
	e.ag.locked(func() { e.ag.loginErr = errBoom })
	id := e.restart(r, ref, defaultConfig)
	if op := e.waitState(id, "failed"); op.Step != "R6" {
		t.Fatalf("failed after %s", op.Step)
	}
	if e.hasSecret(ref, poolcfg.SecretManagerPassword) {
		t.Fatal("secret stored though the login was not set")
	}
	var first string
	e.ag.locked(func() { first = e.ag.logins[0].Secrets.PoolerPassword })
	if first == "" || strings.Contains(string(e.op(id).Params), first) {
		t.Fatal("no password tried, or one in the operation's parameters")
	}
	e.ag.locked(func() { e.ag.loginErr = nil })
	e.ag.reset()
	e.waitState(e.restart(r, ref, defaultConfig), "done")
	pw := e.secret(ref, poolcfg.SecretManagerPassword)
	var last string
	e.ag.locked(func() { last = e.ag.logins[len(e.ag.logins)-1].Secrets.PoolerPassword })
	if pw == first || pw != last {
		t.Fatal("the stored secret is not the fresh password the login was set with")
	}
	m := e.ag.methods(ref)
	callsBefore(t, m, "RemovePoolerTenant", "SetPoolerLogin")
	if s, ok := e.ag.tenant(ref); !ok || s.Secrets.PoolerPassword != pw {
		t.Fatal("tenant not registered with the stored password")
	}
}

func TestRestart_R7_SetsAttributesBackEveryTime(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	e.start(r)
	pw := e.secret(ref, poolcfg.SecretManagerPassword)
	for range 2 {
		e.waitState(e.restart(r, ref, defaultConfig), "done")
	}
	e.ag.locked(func() {
		if len(e.ag.logins) != 2 || e.ag.logins[0].Secrets.PoolerPassword != pw || e.ag.logins[1].Secrets.PoolerPassword != pw {
			t.Fatalf("%d logins, want two with the stored password", len(e.ag.logins))
		}
	})
	if slices.Contains(e.ag.methods(ref), "RemovePoolerTenant") {
		t.Fatal("a project with its secret had its tenant removed")
	}
}

var errForeignGrant = errors.New("bootstrap: helper supapace_pooler.get_auth may be executed by \"x\"")

func TestRestart_R7_AHelperWithAForeignGrantFailsTheStepAndNothingElse(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	stop := e.start(r)
	e.ag.locked(func() { e.ag.loginErr = errForeignGrant })
	id := e.restart(r, ref, defaultConfig)
	op := e.waitState(id, "failed")
	if op.Step != "R6" || !strings.Contains(op.LastError, "may be executed by") {
		t.Fatalf("%+v", op)
	}
	if p := e.project(ref); p.State != "active" || e.ag.route[ref].State != "active" {
		t.Fatalf("project %s route %+v", p.State, e.ag.route[ref])
	}
	if len(e.ag.callsOf(ref, "RegisterPoolerTenant")) != 0 {
		t.Fatal("a tenant registered after the login failed")
	}

	stop()

	// The same at T11: the restore fails before the route is activated.
	x := newRx(t)
	x.r.cfg.PoolerLabel, x.ag.pooler = "db", true
	x.putManager()
	x.ag.locked(func() { x.ag.loginErr = errForeignGrant })
	rop := x.run("latest", 0, "")
	if rop.State != "failed" || rop.Step != "T10s" {
		t.Fatalf("%+v", rop)
	}
	if x.e.ag.route[x.ref].State == "active" || len(x.ag.callsOf(x.ref, "RegisterPoolerTenant")) != 0 {
		t.Fatalf("route %+v after a failed login", x.e.ag.route[x.ref])
	}
}

// putManager gives the restore fixture's project a manager secret.
func (x *rx) putManager() {
	ctx := context.Background()
	dek, err := x.r.dek(ctx, x.ref, false)
	must(x.e.t, err)
	must(x.e.t, x.r.putSecret(ctx, dek, x.ref, poolcfg.SecretManagerPassword, []byte("a-manager-password")))
}

func TestCreate_ManagerPasswordIsRandomPerProjectWithItsSalt(t *testing.T) {
	e := poolerEnv(t)
	a, b := e.active(), e.active()
	pa, pb := e.secret(a, poolcfg.SecretManagerPassword), e.secret(b, poolcfg.SecretManagerPassword)
	if pa == pb || len(pa) < 32 {
		t.Fatal("two projects share a manager password, or it is short")
	}
	for _, ref := range []string{a, b} {
		pw := e.secret(ref, poolcfg.SecretManagerPassword)
		for _, m := range secretMakers {
			if e.secret(ref, m.name) == pw {
				t.Fatalf("the manager's password equals %s", m.name)
			}
		}
		s, err := e.runner().SpecFor(context.Background(), ref)
		must(t, err)
		if s.Secrets.PoolerPassword != pw || len(s.Secrets.ScramSalts[poolcfg.ManagerRole]) != 16 {
			t.Fatalf("spec: password %v, salt %d bytes", s.Secrets.PoolerPassword == pw, len(s.Secrets.ScramSalts[poolcfg.ManagerRole]))
		}
	}
}

func (e *env) stopped(ref string) {
	sql(e.t, `update project set settings = '{"stopped":true}' where ref = $1`, ref)
}

func TestRestart_StoppedProjectStaysStoppedAtThePooler(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	e.stopped(ref)
	e.start(r)
	e.waitState(e.restart(r, ref, defaultConfig), "done")
	e.ag.locked(func() {
		if n := len(e.ag.registered); n != 1 || !e.ag.registered[0].Stopped {
			t.Fatalf("%d registrations, the last not stopped", n)
		}
	})
	if _, ok := e.ag.tenant(ref); ok {
		t.Fatal("a stopped project is registered")
	}
}

func TestRestore_StoppedProjectStaysStoppedAtThePooler(t *testing.T) {
	x := newRx(t)
	x.r.cfg.PoolerLabel, x.ag.pooler = "db", true
	x.putManager()
	x.e.stopped(x.ref)
	if op := x.run("latest", 0, ""); op.State != "done" {
		t.Fatalf("%+v", op)
	}
	x.ag.locked(func() {
		if n := len(x.ag.registered); n != 1 || !x.ag.registered[0].Stopped {
			t.Fatalf("%d registrations, the last not stopped", n)
		}
	})
}

func TestRestore_T11_ReEnablesBeforeTheRoute(t *testing.T) {
	x := newRx(t)
	x.r.cfg.PoolerLabel, x.ag.pooler = "db", true
	x.putManager()
	if op := x.run("latest", 0, ""); op.State != "done" {
		t.Fatalf("%+v", op)
	}
	m := x.ag.methods(x.ref)
	callsBefore(t, m, "TerminatePoolerTenant", "StopCluster")
	last := lastIndex(m, "SetRoute")
	if i, j := slices.Index(m, "SetPoolerLogin"), slices.Index(m, "RegisterPoolerTenant"); i < 0 || j < i || last < j {
		t.Fatalf("calls %v", m)
	}
	if _, ok := x.ag.tenant(x.ref); !ok {
		t.Fatal("no tenant after the restore")
	}
}

func TestSpecFor_AllowanceWhileRestartingIsTheLesser(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	e.start(r)
	for _, to := range []string{"200", "120"} {
		got := -1
		e.ag.setHook(func(ctx context.Context, c call) {
			if c.Method == "StopCluster" && got < 0 {
				s, err := r.SpecFor(ctx, ref)
				must(t, err)
				got = s.PoolerAllowance
			}
		})
		e.waitState(e.restart(r, ref, gucs(to)), "done")
		e.ag.setHook(nil)
		s, err := r.SpecFor(context.Background(), ref)
		must(t, err)
		want := map[string]int{"120": 70, "200": 150}[to]
		if got != 70 || s.PoolerAllowance != want {
			t.Fatalf("to %s: %d while restarting, %d after; want 70 and %d", to, got, s.PoolerAllowance, want)
		}
	}
}

func TestSpecFor_AlwaysFillsIO(t *testing.T) {
	e := newEnv(t)
	r := e.runner()
	ref := e.active()
	s, err := r.SpecFor(context.Background(), ref)
	must(t, err)
	if d := store.DefaultIO; s.IO != (agent.IOLimits{ReadBPS: d.ReadBPS, WriteBPS: d.WriteBPS, ReadIOPS: d.ReadIOPS, WriteIOPS: d.WriteIOPS}) {
		t.Fatalf("IO %+v without a configuration's, want the default", s.IO)
	}
	sql(t, `update project set config = config || '{"io":{"read_bps":1,"write_bps":2,"read_iops":3,"write_iops":4}}' where ref = $1`, ref)
	s, err = r.SpecFor(context.Background(), ref)
	must(t, err)
	if s.IO != (agent.IOLimits{ReadBPS: 1, WriteBPS: 2, ReadIOPS: 3, WriteIOPS: 4}) {
		t.Fatalf("IO %+v, want the configuration's", s.IO)
	}
}

func TestSpecFor_AnUnparsableAllowListIsAnErrorNotTheOpenList(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	e.start(r)
	for _, doc := range []string{`{"pooler":{"allow_list":["not-a-prefix"]}}`, `{"pooler":{"pool_size":"five"}}`} {
		sql(t, `update project set settings = $2::jsonb where ref = $1`, ref, doc)
		if _, err := r.SpecFor(context.Background(), ref); err == nil || !strings.Contains(err.Error(), ref) {
			t.Fatalf("%s: %v", doc, err)
		}
		e.ag.reset()
		op := e.waitState(e.restart(r, ref, defaultConfig), "failed")
		if len(e.ag.callsOf(ref, "RegisterPoolerTenant")) != 0 {
			t.Fatalf("%s: registered (%s)", doc, op.LastError)
		}
		sql(t, `update project set state = 'active' where ref = $1`, ref)
	}
	// Control: a stored empty list is an empty list in the specification.
	sql(t, `update project set settings = '{"pooler":{"allow_list":[]}}' where ref = $1`, ref)
	s, err := r.SpecFor(context.Background(), ref)
	must(t, err)
	if s.AllowList != nil {
		t.Fatalf("allow list %v", s.AllowList)
	}
}

func TestDrain_UnreachablePoolerDoesNotFailTheRestart(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	e.start(r)
	e.ag.setErr(failOn("TerminatePoolerTenant"))
	op := e.waitState(e.restart(r, ref, defaultConfig), "done")
	if op.Attempts != 1 || !strings.Contains(e.logs.String(), "terminating the pooler tenant") {
		t.Fatalf("%+v; the failure not logged", op)
	}
}

func lastIndex(m []string, v string) int {
	for i := len(m) - 1; i >= 0; i-- {
		if m[i] == v {
			return i
		}
	}
	return -1
}

func TestPoolerAllowance_FromTheStoreByTheRestartRule(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	e.start(r)
	got := -1
	e.ag.setHook(func(ctx context.Context, c call) {
		if c.Method == "StopCluster" && got < 0 {
			a, err := PoolerAllowance(ctx, e.st, e.project(ref))
			must(t, err)
			got = a
		}
	})
	e.waitState(e.restart(r, ref, gucs("200")), "done")
	e.ag.setHook(nil)
	a, err := PoolerAllowance(context.Background(), e.st, e.project(ref))
	must(t, err)
	full, err := r.SpecFor(context.Background(), ref)
	must(t, err)
	if got != 70 || a != 150 || full.PoolerAllowance != a {
		t.Fatalf("while restarting %d, after %d, SpecFor %d; want 70, 150, 150", got, a, full.PoolerAllowance)
	}
}

// Two restarts are accepted for the node's last room, the second before the
// first has reserved it: one is applied, the other ends node_full at its
// drain with nothing of its project touched — still active, served and at
// its share.
func TestRestart_TwoAtTheLastRoomAdmitOne(t *testing.T) {
	e := poolerEnv(t)
	a, b := e.active(), e.active()
	must(t, e.st.SetNodeAllocs(context.Background(), poolcfg.ProxyFixedConns+2*72+80, 1<<40))
	r := e.runner()
	gen := e.project(b).Generation
	ida, idb := e.restart(r, a, gucs("200")), e.restart(r, b, gucs("200"))
	e.start(r)
	e.waitState(ida, "done")
	op := e.waitState(idb, "failed")
	if want := "node_full: admission ceiling reached: 1 projects hold 152 of the node's 352 connections through the proxy; a project needs 152"; op.LastError != want {
		t.Fatalf("the second restart: %q, want %q", op.LastError, want)
	}
	if p := e.project(b); p.State != "active" || p.Generation != gen || e.conns(b) != 72 || e.conns(a) != 152 {
		t.Fatalf("the refused project is %s at generation %d (was %d); shares %d and %d", p.State, p.Generation, gen, e.conns(a), e.conns(b))
	}
	if m := e.ag.methods(b); slices.Contains(m, "SetRoute") || slices.Contains(m, "TerminatePoolerTenant") || slices.Contains(m, "StopCluster") {
		t.Fatalf("the refused restart touched its project: %v", m)
	}
	// Control: the same restart once the first project has given the room back.
	e.waitState(e.restart(r, a, gucs("120")), "done")
	e.waitState(e.restart(r, b, gucs("200")), "done")
	if e.conns(a) != 72 || e.conns(b) != 152 {
		t.Fatalf("shares %d and %d after the room moved", e.conns(a), e.conns(b))
	}
}

// A stop through the settings operation removes the tenant of a project
// that has one; the start registers it again, with the manager's password
// SpecFor fills; a change that leaves the pooler's part alone calls nothing.
func TestSettings_StopRemovesTheTenantAndStartRegistersIt(t *testing.T) {
	e := poolerEnv(t)
	r := e.runner()
	ref := e.active()
	e.start(r)
	if _, ok := e.ag.tenant(ref); !ok {
		t.Fatal("control: no tenant after the create")
	}
	e.ag.reset()
	if op := e.settings(r, ref, store.ProjectSettings{Stopped: true}); op.State != "done" {
		t.Fatalf("stop %+v", op)
	}
	if _, ok := e.ag.tenant(ref); ok {
		t.Fatal("the stopped project's tenant is still registered")
	}
	if op := e.settings(r, ref, store.ProjectSettings{}); op.State != "done" {
		t.Fatalf("start %+v", op)
	}
	s, ok := e.ag.tenant(ref)
	if !ok || s.Secrets.PoolerPassword != e.secret(ref, poolcfg.SecretManagerPassword) || s.PoolerAllowance != 70 {
		t.Fatalf("after the start: registered %v", ok)
	}
	n := len(e.ag.callsOf(ref, "RegisterPoolerTenant"))
	if op := e.settings(r, ref, store.ProjectSettings{Aud: []string{"app"}}); op.State != "done" {
		t.Fatalf("aud %+v", op)
	}
	if got := len(e.ag.callsOf(ref, "RegisterPoolerTenant")); got != n {
		t.Fatal("a change that leaves the pooler alone called the registration")
	}
}
