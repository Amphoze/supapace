package agent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/jackc/pgx/v5"
)

// sessFakes fakes the session calls of sessions.go and the reset; each
// records itself in the fake host's log. errs maps a log line to the error
// that call returns.
func sessFakes(t *testing.T, f *fakeHost, errs map[string]error) (verifiers *[]string) {
	t.Helper()
	var vs []string
	rec := func(s string) error {
		f.record(s)
		return errs[s]
	}
	for _, r := range []func(){
		swap(&bootstrapEnsurePoolerLogin, func(ctx context.Context, c *pgx.Conn, s bootstrap.Secrets) error {
			if s.PoolerPassword == "" {
				t.Error("pooler login without a password")
			}
			return rec("ensure pooler login")
		}),
		swap(&bootstrapWriteCanary, func(ctx context.Context, c *pgx.Conn) error { return rec("write canary") }),
		swap(&bootstrapRekeyLogin, func(ctx context.Context, c *pgx.Conn, role, v string) (bootstrap.RekeyResult, error) {
			vs = append(vs, v)
			return bootstrap.RekeyResult{Terminated: 2}, rec("rekey " + role)
		}),
		swap(&bootstrapSetReadOnlySignal, func(ctx context.Context, c *pgx.Conn, on bool) error {
			if on {
				return rec("read-only on")
			}
			return rec("read-only off")
		}),
		swap(&bootstrapCreateRestorePoint, func(ctx context.Context, c *pgx.Conn, name string) (string, error) {
			return "0/3000060", rec("restore point " + name)
		}),
		swap(&bootstrapReadTimeline, func(ctx context.Context, c *pgx.Conn) (int, error) { return 3, rec("read timeline") }),
		swap(&bootstrapResetStatementStats, func(ctx context.Context, c *pgx.Conn) (bool, error) {
			return true, rec("reset statement stats")
		}),
	} {
		t.Cleanup(r)
	}
	return &vs
}

func sessSetup(t *testing.T, errs map[string]error) (*Agent, *fakeHost, Spec, *clPG, *[]string) {
	t.Helper()
	a, f, s, pg := clSetup(t)
	s.FirstBoot = false
	s.Secrets.PoolerPassword = "pw-manager-0123456789"
	clToPhaseB(t, a, f, s)
	vs := sessFakes(t, f, errs)
	pg.targets = nil
	return a, f, s, pg, vs
}

// sessionCalls are the five calls, each with the log line of its statement.
func sessionCalls(a *Agent, s Spec) []struct {
	stmt string
	call func(context.Context) error
} {
	return []struct {
		stmt string
		call func(context.Context) error
	}{
		{"ensure pooler login", func(ctx context.Context) error { return a.SetPoolerLogin(ctx, s) }},
		{"write canary", func(ctx context.Context) error { return a.WriteCanary(ctx, s) }},
		{"rekey postgres", func(ctx context.Context) error {
			_, err := a.RekeyLogin(ctx, s, "postgres", "pw-new-0123456789")
			return err
		}},
		{"read-only on", func(ctx context.Context) error { return a.SetReadOnly(ctx, s, true) }},
		{"restore point rp1", func(ctx context.Context) error { _, _, err := a.CreateRestorePoint(ctx, s, "rp1"); return err }},
	}
}

// TestSessions_CarryTheSuperuserStartupList: each call is one SCRAM session
// as supabase_admin with the superuser startup list and the platform's
// password and salt, never trust, to the recorded postmaster; its statement
// first and the reset last.
func TestSessions_CarryTheSuperuserStartupList(t *testing.T) {
	a, f, s, pg, _ := sessSetup(t, nil)
	st := clReadState(t, a, s)
	for _, c := range sessionCalls(a, s) {
		pg.targets = nil
		f.resetLog()
		if err := c.call(context.Background()); err != nil {
			t.Fatalf("%s: %v", c.stmt, err)
		}
		if len(pg.targets) != 1 {
			t.Fatalf("%s: %d sessions", c.stmt, len(pg.targets))
		}
		tg := pg.targets[0]
		if !tg.Superuser || tg.AllowTrust || tg.User != "supabase_admin" || tg.Password != s.Secrets.SupabaseAdminPassword ||
			string(tg.ScramSalt) != string(s.Secrets.ScramSalts["supabase_admin"]) || tg.PostmasterPid != st.PMPid ||
			tg.LockTimeout != 0 || tg.StatementTimeout != 0 {
			t.Fatalf("%s: target %+v", c.stmt, tg)
		}
		var sent []string
		for _, l := range f.calls() {
			if !strings.HasPrefix(l, "dial ") && !strings.HasPrefix(l, "inspect ") {
				sent = append(sent, l)
			}
		}
		want := []string{c.stmt, "reset statement stats"}
		if c.stmt == "restore point rp1" {
			want = []string{c.stmt, "read timeline", "reset statement stats"}
		}
		if !slices.Equal(sent, want) {
			t.Fatalf("%s: sent %q", c.stmt, sent)
		}
	}
	// The superuser list is what pgsock sends for such a target.
	if p := pgsock.StartupParams(true); p["event_triggers"] != "off" || p["search_path"] != "pg_catalog,pg_temp" {
		t.Fatalf("startup list %v", p)
	}
}

// TestSessions_OneFreshSessionPerCallAndDeadAfterAnError: two calls are two
// sessions; a statement that fails ends the call: nothing more is sent on
// that session, the reset neither, and the error is the statement's,
// cleaned.
func TestSessions_OneFreshSessionPerCallAndDeadAfterAnError(t *testing.T) {
	a, f, s, pg, _ := sessSetup(t, nil)
	ctx := context.Background()
	for range 2 {
		if err := a.WriteCanary(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if len(pg.targets) != 2 {
		t.Fatalf("%d sessions for two calls", len(pg.targets))
	}
	for _, c := range sessionCalls(a, s) {
		sessFakes(t, f, map[string]error{c.stmt: &pgsock.ServerError{Code: "42501", Message: "permission denied\nforged line"}})
		f.resetLog()
		pg.targets = nil
		err := c.call(ctx)
		var se *pgsock.ServerError
		if err == nil || !errors.As(err, &se) || strings.Contains(err.Error(), "\n") {
			t.Fatalf("%s: %v", c.stmt, err)
		}
		var sent []string
		for _, l := range f.calls() {
			if !strings.HasPrefix(l, "dial ") && !strings.HasPrefix(l, "inspect ") {
				sent = append(sent, l)
			}
		}
		if !slices.Equal(sent, []string{c.stmt}) || len(pg.targets) != 1 {
			t.Fatalf("%s: after the error %q, %d sessions", c.stmt, sent, len(pg.targets))
		}
	}
	// The restore point's second statement failing is the call's error too.
	sessFakes(t, f, map[string]error{"read timeline": errors.New("statement failed")})
	f.resetLog()
	if lsn, tli, err := a.CreateRestorePoint(ctx, s, "rp1"); err == nil || lsn != "" || tli != 0 ||
		slices.Contains(f.calls(), "reset statement stats") {
		t.Fatalf("failed timeline read: %q %d %v %q", lsn, tli, err, f.calls())
	}
	// A session that cannot be opened sends nothing.
	sessFakes(t, f, nil)
	f.resetLog()
	pg.dialErrs = []error{pgsock.ErrPeer}
	if err := a.WriteCanary(ctx, s); !errors.Is(err, pgsock.ErrPeer) || slices.Contains(f.calls(), "write canary") {
		t.Fatalf("failed dial: %v %q", err, f.calls())
	}
	// A cluster not in phase B is not dialled.
	clState(t, a, s, State{Epoch: s.Epoch, Generation: s.Generation, Phase: PhaseADone})
	pg.targets = nil
	if err := a.WriteCanary(ctx, s); err == nil || len(pg.targets) != 0 {
		t.Fatalf("A-done: %v, %d dials", err, len(pg.targets))
	}
}

// TestWriteCanary_AFailureIsNotRetriedInTheCall: the table held locked (the
// write runs out of its statement budget): one attempt, the error, no second.
func TestWriteCanary_AFailureIsNotRetriedInTheCall(t *testing.T) {
	a, f, s, pg, _ := sessSetup(t, map[string]error{"write canary": pgsock.ErrBudget})
	err := a.WriteCanary(context.Background(), s)
	if !errors.Is(err, pgsock.ErrBudget) {
		t.Fatalf("locked table: %v", err)
	}
	n := 0
	for _, l := range f.calls() {
		if l == "write canary" {
			n++
		}
	}
	if n != 1 || len(pg.targets) != 1 {
		t.Fatalf("%d attempts in %d sessions", n, len(pg.targets))
	}
}

// TestSetReadOnly_TerminatesTheTenantOnceAfterTheStatement: the signal, then
// one terminate of the tenant; a signal that fails terminates nothing; the
// value given is the value sent.
func TestSetReadOnly_TerminatesTheTenantOnceAfterTheStatement(t *testing.T) {
	a, f, s, _, _ := sessSetup(t, nil)
	x := tenantsOn(t, a, f, s)
	s = x.s
	ctx := context.Background()
	for _, on := range []bool{true, false} {
		x.reset()
		if err := a.SetReadOnly(ctx, s, on); err != nil {
			t.Fatal(err)
		}
		stmt := map[bool]string{true: "read-only on", false: "read-only off"}[on]
		calls := f.calls()
		si, ii := slices.Index(calls, stmt), slices.Index(calls, "inspect container sp-pooler")
		if si < 0 || ii < si {
			t.Fatalf("on=%v: order %q", on, calls)
		}
		if got := x.requests(); !slices.Equal(got, []string{"GET " + x.path("/terminate")}) {
			t.Fatalf("on=%v: requests %q", on, got)
		}
	}
	sessFakes(t, f, map[string]error{"read-only on": errors.New("permission denied")})
	x.reset()
	if err := a.SetReadOnly(ctx, s, true); err == nil || len(x.requests()) != 0 {
		t.Fatalf("failed signal: %v, %q", err, x.requests())
	}
	// A pooler that does not answer is the call's error: the caller tries again.
	sessFakes(t, f, nil)
	x.reset()
	x.status["GET "+x.path("/terminate")] = 503
	if err := a.SetReadOnly(ctx, s, true); err == nil {
		t.Fatal("a failed terminate passed")
	}
}

// TestCheckCluster_ServiceRowsOnlyWithAManagerPassword: with a manager
// password the service-logins rows follow the assertion's; without one the
// check is not run.
func TestCheckCluster_ServiceRowsOnlyWithAManagerPassword(t *testing.T) {
	a, f, s, pg := clSetup(t)
	s.FirstBoot = false
	clToPhaseB(t, a, f, s)
	pg.findings = []nodecfg.CheckResult{{Name: "roles", Detail: "drift"}}
	var asked []bool
	t.Cleanup(swap(&bootstrapAssertServices, func(ctx context.Context, c *pgx.Conn, pooler bool) ([]nodecfg.CheckResult, error) {
		asked = append(asked, pooler)
		return []nodecfg.CheckResult{{Name: "service-logins", Detail: "helper supapace_pooler.get_auth is absent"}}, nil
	}))
	rows, err := a.CheckCluster(context.Background(), s)
	if err != nil || len(asked) != 0 || slices.ContainsFunc(rows, func(r nodecfg.CheckResult) bool { return r.Name == "service-logins" }) {
		t.Fatalf("without a password: %v %v %v", rows, err, asked)
	}
	s.Secrets.PoolerPassword = "pw-manager-0123456789"
	rows, err = a.CheckCluster(context.Background(), s)
	if err != nil || !slices.Equal(asked, []bool{true}) || len(rows) < 2 || rows[len(rows)-1].Name != "service-logins" || rows[0].Name != "roles" {
		t.Fatalf("with a password: %v %v %v", rows, err, asked)
	}
	// An error of the check is the call's, with the rows before it.
	t.Cleanup(swap(&bootstrapAssertServices, func(ctx context.Context, c *pgx.Conn, pooler bool) ([]nodecfg.CheckResult, error) {
		return nil, errors.New("statement failed")
	}))
	if rows, err = a.CheckCluster(context.Background(), s); err == nil || len(rows) == 0 {
		t.Fatalf("failed check: %v %v", rows, err)
	}
}

// TestRekeyLogin_SendsThePlatformsVerifier: the verifier sent is the
// platform's of the password with the role's salt; a role without a salt
// sends nothing.
func TestRekeyLogin_SendsThePlatformsVerifier(t *testing.T) {
	a, f, s, pg, vs := sessSetup(t, nil)
	res, err := a.RekeyLogin(context.Background(), s, "postgres", "pw-new-0123456789")
	if err != nil || res.Terminated != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	want, err := pgsock.ScramVerifier("pw-new-0123456789", s.Secrets.ScramSalts["postgres"])
	if err != nil || len(*vs) != 1 || (*vs)[0] != want {
		t.Fatalf("verifier %q, want %q (%v)", *vs, want, err)
	}
	pg.targets = nil
	f.resetLog()
	if _, err := a.RekeyLogin(context.Background(), s, "supabase_read_only_user", "pw-new-0123456789"); err == nil || len(pg.targets) != 0 {
		t.Fatalf("no salt: %v, %d sessions", err, len(pg.targets))
	}
	// The caller's role text is cleaned before it is in an error.
	if _, err := a.RekeyLogin(context.Background(), s, "x\nforged line", "pw-new-0123456789"); err == nil || strings.Contains(err.Error(), "\n") {
		t.Fatalf("role text: %q", err)
	}
	// A failed re-key returns the zero result beside its error.
	sessFakes(t, f, map[string]error{"rekey postgres": errors.New("statement failed")})
	if res, err := a.RekeyLogin(context.Background(), s, "postgres", "pw-new-0123456789"); err == nil || res != (bootstrap.RekeyResult{}) {
		t.Fatalf("failed re-key: %+v %v", res, err)
	}
}
