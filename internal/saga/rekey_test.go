package saga

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/store"
)

func (f *fakeAgent) RekeyLogin(ctx context.Context, s agent.Spec, role, password string) (bootstrap.RekeyResult, error) {
	if err := f.enter(ctx, sc("RekeyLogin", s), &s); err != nil {
		return bootstrap.RekeyResult{}, err
	}
	return bootstrap.RekeyResult{Terminated: 2, LargeObjects: 1}, nil
}

// rekeyAgent records each RekeyLogin that took effect: the role, the
// password, and that the specification carried the role's salt.
type rekeyAgent struct {
	*fakeAgent
	mu    sync.Mutex
	calls []rekeyCall
	crash atomic.Bool // the worker ends after the next call took effect, before its step is recorded
}

type rekeyCall struct {
	role, password string
	at             time.Time
}

func (a *rekeyAgent) RekeyLogin(ctx context.Context, s agent.Spec, role, password string) (bootstrap.RekeyResult, error) {
	res, err := a.fakeAgent.RekeyLogin(ctx, s, role, password)
	if err == nil && len(s.Secrets.ScramSalts[role]) == 0 {
		return res, errBoom
	}
	if err == nil {
		a.mu.Lock()
		a.calls = append(a.calls, rekeyCall{role, password, time.Now()})
		a.mu.Unlock()
		if a.crash.CompareAndSwap(true, false) {
			runtime.Goexit()
		}
	}
	return res, err
}

func (a *rekeyAgent) rekeys() []rekeyCall {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]rekeyCall(nil), a.calls...)
}

// rekeyRunner is a runner on a pooler node whose re-keys wait settle.
func (e *env) rekeyRunner(settle time.Duration) (*Runner, *rekeyAgent) {
	e.t.Helper()
	ra := &rekeyAgent{fakeAgent: e.ag}
	r := e.runner()
	r.ag = ra
	must(e.t, r.SetRekeySettle(settle))
	e.t.Cleanup(func() { rekeySettle.Store(0) })
	return r, ra
}

func (e *env) submitRekey(ref, login string) int64 {
	e.t.Helper()
	id, queued, err := e.st.SubmitRekey(context.Background(), ref, login)
	must(e.t, err)
	if queued {
		e.t.Fatal("the re-key was queued")
	}
	return id
}

func (e *env) ended(id int64) store.Operation {
	e.t.Helper()
	return e.wait(id, "ended", func(op store.Operation) bool {
		return op.State == "done" || op.State == "failed" || op.State == "aborted" || op.State == "superseded"
	})
}

func (e *env) waiting(id int64) store.Operation {
	e.t.Helper()
	return e.wait(id, "settling", func(op store.Operation) bool { return op.Settling() })
}

func resultOf(t *testing.T, op store.Operation) map[string]any {
	t.Helper()
	m := map[string]any{}
	if len(op.Result) > 0 {
		must(t, json.Unmarshal(op.Result, &m))
	}
	return m
}

func TestRekey_StepsAndCrashBetweenL2AndL3RepeatsWithTheSamePassword(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	old := e.secret(ref, "pg.postgres.password")
	r, ra := e.rekeyRunner(50 * time.Millisecond)
	id := e.submitRekey(ref, "postgres")
	ra.crash.Store(true)
	<-e.run(r)
	if op := e.op(id); op.Step != "L1" {
		t.Fatalf("after the crash: %+v", op)
	}
	r2, ra2 := e.rekeyRunner(50 * time.Millisecond)
	e.start(r2)
	op := e.ended(id)
	if op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	wantSeq(t, e.steps(id), []string{"L1", "L2", "L3", "L4", "L5"})
	first, rest := ra.rekeys(), ra2.rekeys()
	if len(first) != 1 || len(rest) != 2 || first[0].password != rest[0].password || rest[0].password != rest[1].password {
		t.Fatalf("re-keys %+v then %+v", first, rest)
	}
	now := e.secret(ref, "pg.postgres.password")
	if now == old || now != rest[0].password || e.hasSecret(ref, "pg.postgres.password.next") {
		t.Fatal("the stored secret is not the re-key's password, or .next is left")
	}
	// The pooler tenant is terminated after the verifier changed, once.
	m := e.ag.methods(ref)
	if i, j := strings.Index(strings.Join(m, " "), "RekeyLogin"), strings.Index(strings.Join(m, " "), "TerminatePoolerTenant"); i < 0 || j < i {
		t.Fatalf("calls %v", m)
	}
	res := resultOf(t, op)
	if res["terminated"] != float64(2) || res["rekeyed_at"] == nil || res["second_termination"] != "done" || res["settle_after"] == nil {
		t.Fatalf("result %v", res)
	}
	if strings.Contains(string(op.Params)+string(op.Result)+op.LastError, now) || strings.Contains(e.logs.String(), now) {
		t.Fatal("the password is in the operation or the log")
	}
}

func TestRekey_L5WaitsTheSettleTimeThenTerminatesAgain(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	const settle = 1500 * time.Millisecond
	r, ra := e.rekeyRunner(settle)
	id := e.submitRekey(ref, "postgres")
	e.start(r)
	op := e.waiting(id)
	if got := ra.rekeys(); len(got) != 1 {
		t.Fatalf("before the settle time: %d re-keys", len(got))
	}
	if op.Attempts != 0 { // the wait holds no attempt
		t.Fatalf("attempts %d", op.Attempts)
	}
	op = e.ended(id)
	got := ra.rekeys()
	if op.State != "done" || len(got) != 2 || got[1].at.Sub(got[0].at) < settle || got[1].password != e.secret(ref, "pg.postgres.password") {
		t.Fatalf("op %+v, re-keys %+v", op, got)
	}

	// A crash at L5's second entry repeats it.
	id = e.submitRekey(ref, "postgres")
	e.waiting(id)
	e.failpoint("rekey-login:L5")
	// The worker exits at the failpoint; a new one resumes.
	e.wait(id, "crashed", func(store.Operation) bool { return !e.exists(e.p.Failpoint()) })
	r2, ra2 := e.rekeyRunner(settle)
	e.start(r2)
	if op := e.ended(id); op.State != "done" || len(ra2.rekeys()) != 1 {
		t.Fatalf("after a crash in L5: %+v %d", op, len(ra2.rekeys()))
	}

	// L5 failing to the end of its attempts leaves the operation failed.
	id = e.submitRekey(ref, "postgres")
	n := 0
	e.ag.setErr(func(c call) error {
		if c.Method == "RekeyLogin" {
			if n++; n > 1 {
				return errBoom
			}
		}
		return nil
	})
	if op := e.ended(id); op.State != "failed" || op.Step != "L4" {
		t.Fatalf("L5 failing: %+v", op)
	}
}

func (e *env) exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestRekey_SecondTerminationOwesTheReadOnlyCleanUpAgain(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, ra := e.rekeyRunner(time.Second)
	e.start(r)
	id := e.submitRekey(ref, dashcfg.LoginRO)
	e.waiting(id)
	// L3's record worked off meanwhile.
	sql(t, "delete from readonly_cleanup")
	if op := e.ended(id); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	got := ra.rekeys()
	due := time.UnixMicro(sqlInt(t, "select (extract(epoch from due) * 1000000)::bigint from readonly_cleanup where ref = $1 and due_fixed", ref))
	if len(got) != 2 || due.Before(got[1].at.Add(-time.Second)) {
		t.Fatalf("record due %v; re-keys %+v", due, got)
	}
	// For postgres no record.
	sql(t, "delete from readonly_cleanup")
	if op := e.ended(e.submitRekey(ref, "postgres")); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	if n := sqlInt(t, "select count(*) from readonly_cleanup"); n != 0 {
		t.Fatalf("%d records after a re-key of postgres", n)
	}
}

func TestRekey_TheWaitingRowIsSettling(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, _ := e.rekeyRunner(time.Hour)
	e.start(r)
	op := e.waiting(e.submitRekey(ref, "postgres"))
	var p map[string]any
	must(t, json.Unmarshal(op.Params, &p))
	if op.Step != "L4" || op.State != "pending" || p["settle_after"] == nil || p["settle_generation"] != float64(1) {
		t.Fatalf("row %+v", op)
	}
	if sqlInt(t, `select count(*) from operation where id = $1 and kind = 'rekey-login' and state = 'pending' and step = 'L4' and params ? 'settle_after'`, op.ID) != 1 {
		t.Fatal("the store's clause does not take the row")
	}
	if !op.NotBefore.After(time.Now().Add(50 * time.Minute)) {
		t.Fatalf("not before %v", op.NotBefore)
	}
}

// standIn runs a re-key of postgres whose wait sees during(ref) run beside
// it, and returns the re-key's end and how many RekeyLogin calls it made.
func standIn(t *testing.T, during func(e *env, r *Runner, ref string)) (store.Operation, int) {
	e := newEnv(t)
	ref := e.active()
	r, ra := e.rekeyRunner(1500 * time.Millisecond)
	defer e.start(r)()
	id := e.submitRekey(ref, "postgres")
	e.waiting(id)
	during(e, r, ref)
	op := e.ended(id)
	return op, len(ra.rekeys())
}

func TestRekey_ARestartStandsInForTheSecondTermination(t *testing.T) {
	op, n := standIn(t, func(e *env, r *Runner, ref string) {
		if op := e.ended(e.restart(r, ref, withGUC("max_connections", "130"))); op.State != "done" {
			t.Fatalf("restart %+v", op)
		}
	})
	if res := resultOf(t, op); op.State != "done" || n != 1 || res["second_termination"] != "restart" {
		t.Fatalf("re-key %+v, %d calls", op, n)
	}
	// Controls: the administrative stop, and no operation at all.
	op, n = standIn(t, func(e *env, r *Runner, ref string) {
		if op := e.settings(r, ref, store.ProjectSettings{Stopped: true}); op.State != "done" {
			t.Fatalf("stop %+v", op)
		}
	})
	if res := resultOf(t, op); op.State != "done" || n != 2 || res["second_termination"] != "done" {
		t.Fatalf("beside a stop: %s, %d calls", op.Result, n)
	}
	op, n = standIn(t, func(*env, *Runner, string) {})
	if res := resultOf(t, op); n != 2 || res["second_termination"] != "done" {
		t.Fatalf("alone: %+v, %d calls", op, n)
	}
	// A restart that ended failed before its stop stands in for nothing.
	op, n = standIn(t, func(e *env, r *Runner, ref string) {
		e.ag.setErr(func(c call) error {
			if c.Method == "Prevalidate" {
				return final("internal", errBoom)
			}
			return nil
		})
		if op := e.ended(e.restart(r, ref, withGUC("max_connections", "130"))); op.State != "failed" {
			t.Fatalf("restart %+v", op)
		}
		e.ag.setErr(nil)
	})
	if res := resultOf(t, op); n != 2 || res["second_termination"] != "done" {
		t.Fatalf("beside a failed restart: %+v, %d calls", op, n)
	}
}

func TestRekey_ARolledBackRestartStandsIn(t *testing.T) {
	op, n := standIn(t, func(e *env, r *Runner, ref string) {
		e.ag.setErr(func(c call) error {
			if c.Method == "VerifyCluster" && c.Gen == 2 {
				return errBoom
			}
			return nil
		})
		if op := e.ended(e.restart(r, ref, withGUC("max_connections", "130"))); op.State != "aborted" {
			t.Fatalf("restart %+v", op)
		}
		e.ag.setErr(nil)
	})
	if res := resultOf(t, op); n != 1 || res["second_termination"] != "restart" {
		t.Fatalf("re-key %+v, %d calls", op, n)
	}
}

func TestRekey_ARestartBeforeTheVerifierChangeStandsInForNothing(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, ra := e.rekeyRunner(time.Second)
	e.ag.setErr(func(c call) error {
		if c.Method == "RekeyLogin" {
			return final("internal", errBoom)
		}
		return nil
	})
	e.start(r)
	id := e.submitRekey(ref, "postgres")
	if op := e.ended(id); op.State != "failed" || op.Step != "L1" {
		t.Fatalf("re-key %+v", op)
	}
	e.ag.setErr(nil)
	if op := e.ended(e.restart(r, ref, withGUC("max_connections", "130"))); op.State != "done" {
		t.Fatalf("restart %+v", op)
	}
	must(t, e.st.RetryOperation(context.Background(), id))
	op := e.ended(id)
	if res := resultOf(t, op); op.State != "done" || len(ra.rekeys()) != 2 || res["second_termination"] != "done" {
		t.Fatalf("re-key %+v, %d calls", op, len(ra.rekeys()))
	}
}

func TestRekey_ARestartResumedPastItsStopStandsInForNothing(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, ra := e.rekeyRunner(time.Second)
	fail := true
	var mu sync.Mutex
	e.ag.setErr(func(c call) error {
		mu.Lock()
		defer mu.Unlock()
		if c.Method == "RekeyLogin" && fail || c.Method == "EnsurePostgREST" && c.Gen == 2 && fail {
			return final("internal", errBoom)
		}
		return nil
	})
	e.start(r)
	rk := e.submitRekey(ref, "postgres")
	e.ended(rk)
	rs := e.restart(r, ref, withGUC("max_connections", "130"))
	if op := e.ended(rs); op.State != "failed" || op.Step != "R4" {
		t.Fatalf("restart %+v", op)
	}
	mu.Lock()
	fail = false
	mu.Unlock()
	// The re-key is retried and waits: settle_generation is the restart's.
	must(t, e.st.RetryOperation(context.Background(), rk))
	e.waiting(rk)
	must(t, e.st.RetryOperation(context.Background(), rs))
	if op := e.ended(rs); op.State != "done" || e.project(ref).AppliedGen != 2 {
		t.Fatalf("restart %+v", op)
	}
	op := e.ended(rk)
	if res := resultOf(t, op); op.State != "done" || len(ra.rekeys()) != 2 || res["second_termination"] != "done" {
		t.Fatalf("re-key %+v, %d calls", op, len(ra.rekeys()))
	}
}

func TestRekey_RecoveredThenRetriedTerminates(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, ra := e.rekeyRunner(time.Second)
	stop := e.start(r)
	id := e.submitRekey(ref, "postgres")
	e.waiting(id)
	stop()
	_, err := e.st.EnterNewEpoch(context.Background(), 0, 1)
	must(t, err)
	if op := e.op(id); op.State != "failed" {
		t.Fatalf("after a recovery %+v", op)
	}
	must(t, e.st.RetryOperation(context.Background(), id))
	r2, ra2 := e.rekeyRunner(time.Second)
	e.start(r2)
	if op := e.ended(id); op.State != "done" || len(ra.rekeys()) != 1 || len(ra2.rekeys()) != 1 {
		t.Fatalf("re-key %+v", op)
	}
}

func TestRekey_TheWaitSurvivesADaemonRestart(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, ra := e.rekeyRunner(2 * time.Second)
	stop := e.start(r)
	id := e.submitRekey(ref, "postgres")
	op := e.waiting(id)
	stop()
	r2, ra2 := e.rekeyRunner(2 * time.Second)
	e.start(r2)
	op = e.ended(id)
	got := ra2.rekeys()
	var p rekeyParams
	must(t, json.Unmarshal(op.Params, &p))
	until, err := time.Parse(time.RFC3339Nano, p.SettleAfter)
	must(t, err)
	if op.State != "done" || len(ra.rekeys()) != 1 || len(got) != 1 || got[0].at.Before(until) {
		t.Fatalf("op %+v; first %d, second %+v", op, len(ra.rekeys()), got)
	}
}

func TestRekey_AStoppedProjectIsReKeyedAndNothingElseIsCalled(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r, ra := e.rekeyRunner(100 * time.Millisecond)
	e.start(r)
	if op := e.settings(r, ref, store.ProjectSettings{Stopped: true}); op.State != "done" {
		t.Fatalf("stop %+v", op)
	}
	e.ag.reset()
	if op := e.ended(e.submitRekey(ref, "postgres")); op.State != "done" || len(ra.rekeys()) != 2 {
		t.Fatalf("re-key of a stopped project: %+v", op)
	}
	for _, m := range e.ag.methods(ref) {
		if m != "RekeyLogin" && m != "TerminatePoolerTenant" {
			t.Fatalf("the re-key of a stopped project called %s", m)
		}
	}
}

func TestRekeySettle_IsTheAuthenticationTimeoutsMaximumAndAMargin(t *testing.T) {
	if RekeySettle < 615*time.Second {
		t.Fatalf("RekeySettle %v", RekeySettle)
	}
	// Without the development marker a non-zero value is refused and the
	// constant stays; with it, it is taken.
	r := New(nil, newFake(), [32]byte{}, testConfig(), nodecfg.Paths{Root: t.TempDir()})
	if err := r.SetRekeySettle(time.Second); err == nil || settleTime() != RekeySettle {
		t.Fatalf("no marker: %v, %v", err, settleTime())
	}
	must(t, r.SetRekeySettle(0))
	if settleTime() != RekeySettle {
		t.Fatal("zero is not the constant")
	}
}

func TestRestart_LastStepLeavesALoginWithAPendingRekeyAlone(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r := e.runner()
	stop := e.start(r)
	// A re-key of the read-only login failed between L2 and L3: the secret
	// gone, the pending one there.
	pending := e.secret(ref, dashcfg.SecretROPassword)
	sql(t, "update secret set name = name || '.next' where name = '"+dashcfg.SecretROPassword+"'")
	e.ag.reset()
	if op := e.ended(e.restart(r, ref, withGUC("max_connections", "130"))); op.State != "done" {
		t.Fatalf("restart %+v", op)
	}
	if e.hasSecret(ref, dashcfg.SecretROPassword) || len(e.ag.callsOf(ref, "SetReadOnlyLogin")) != 0 {
		t.Fatal("R6 set the login beside a pending re-key")
	}
	// The retried re-key leaves verifier and secret equal (one worker at a time).
	stop()
	rr, ra := e.rekeyRunner(50 * time.Millisecond)
	stop = e.start(rr)
	if op := e.ended(e.submitRekey(ref, dashcfg.LoginRO)); op.State != "done" {
		t.Fatalf("re-key %+v", op)
	}
	if got := ra.rekeys(); len(got) != 2 || got[0].password != pending || e.secret(ref, dashcfg.SecretROPassword) != pending {
		t.Fatalf("verifier and secret differ: %d calls, %v", len(got), len(got) > 0 && got[0].password == pending)
	}
	stop()
	r = e.runner()
	e.start(r)
	// Control: without the pending one the step sets both.
	sql(t, "delete from secret where name = '"+dashcfg.SecretROPassword+"'")
	if op := e.ended(e.restart(r, ref, withGUC("max_connections", "140"))); op.State != "done" {
		t.Fatalf("restart %+v", op)
	}
	if !e.hasSecret(ref, dashcfg.SecretROPassword) || len(e.ag.callsOf(ref, "SetReadOnlyLogin")) != 1 {
		t.Fatal("R6 did not set the login of a project without its secret")
	}
}
