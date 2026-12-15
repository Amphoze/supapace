package saga

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashsock"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
)

const chosenPW = "Owner-Chosen-Pw-42"

// chosenSetup is an active project with an owner and a developer, and the
// dashboard's view of it.
func (e *env) chosenSetup() (string, dashsock.DBPassword) {
	e.t.Helper()
	ref := e.active()
	ctx := context.Background()
	must(e.t, e.st.AddMember(ctx, store.Member{Ref: ref, Issuer: "https://issuer.test", Subject: "own", Role: "owner"}))
	must(e.t, e.st.AddMember(ctx, store.Member{Ref: ref, Issuer: "https://issuer.test", Subject: "dev", Role: "developer"}))
	return ref, e.runner().DashProjects().(dashsock.DBPassword)
}

// nextSecret opens name + ".next", sealed under name as L1 seals it.
func (e *env) nextSecret(ref, name string) string {
	e.t.Helper()
	ctx := context.Background()
	n, w, err := e.st.GetDEK(ctx, ref)
	must(e.t, err)
	dek, err := secrets.UnwrapDEK(e.kek, ref, n, w)
	must(e.t, err)
	sn, ct, err := e.st.GetSecret(ctx, ref, name+".next")
	must(e.t, err)
	plain, err := secrets.Open(dek, ref, name, sn, ct)
	must(e.t, err)
	return string(plain)
}

// The chosen password is the one every step uses: L2 sets the verifier to
// it, a worker that stops after L2 took effect (as a daemon restart) sets it
// again, L3 stores it, L5 terminates with it. No log line, error or result
// holds it.
func TestChosenRekey_EveryStepUsesTheChosenPassword(t *testing.T) {
	e := newEnv(t)
	ref, db := e.chosenSetup()
	old := e.secret(ref, "pg.postgres.password")
	// A developer is refused by the store's own read of the role.
	if _, err := db.SetDBPassword(context.Background(), ref, "https://issuer.test", "dev", chosenPW); !errors.Is(err, dashsock.ErrNotMember) {
		t.Fatalf("developer: %v", err)
	}
	id, err := db.SetDBPassword(context.Background(), ref, "https://issuer.test", "own", chosenPW)
	must(t, err)
	if e.nextSecret(ref, "pg.postgres.password") != chosenPW || e.secret(ref, "pg.postgres.password") != old {
		t.Fatal("the chosen password is not the pending secret, or the secret changed")
	}
	// A second reset while the first is open: busy.
	if _, err := db.SetDBPassword(context.Background(), ref, "https://issuer.test", "own", chosenPW+"x"); !errors.Is(err, dashsock.ErrBusy) {
		t.Fatalf("second: %v", err)
	}
	// The daemon was not running when the transaction committed; its worker
	// takes the operation up, and stops once L2 took effect.
	r, ra := e.rekeyRunner(50 * time.Millisecond)
	ra.crash.Store(true)
	<-e.run(r)
	r2, ra2 := e.rekeyRunner(50 * time.Millisecond)
	e.start(r2)
	op := e.ended(id)
	if op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	calls := append(ra.rekeys(), ra2.rekeys()...)
	if len(calls) != 3 {
		t.Fatalf("re-keys %+v", calls)
	}
	for _, c := range calls {
		if c.role != "postgres" || c.password != chosenPW {
			t.Fatalf("a re-key with another password: %+v", c)
		}
	}
	if e.secret(ref, "pg.postgres.password") != chosenPW || e.hasSecret(ref, "pg.postgres.password.next") {
		t.Fatal("the stored secret is not the chosen password, or .next is left")
	}
	for _, s := range []string{e.logs.String(), string(op.Result), string(op.Params), op.LastError} {
		if strings.Contains(s, chosenPW) {
			t.Fatalf("the chosen password is in a log line, the result, the parameters or the error:\n%s", s)
		}
	}
}

// A member change's re-key asked while the chosen password is pending is
// queued, not absorbed: once the chosen re-key ends, the queued one runs with
// a password of its own.
func TestChosenRekey_AMemberChangeAfterItIsNotAdopted(t *testing.T) {
	e := newEnv(t)
	ref, db := e.chosenSetup()
	id, err := db.SetDBPassword(context.Background(), ref, "https://issuer.test", "own", chosenPW)
	must(t, err)
	if n, queued, err := e.st.SubmitRekey(context.Background(), ref, "postgres"); err != nil || !queued || n != 0 {
		t.Fatalf("the member change's re-key: %d %v %v", n, queued, err)
	}
	r, ra := e.rekeyRunner(20 * time.Millisecond)
	stop := e.start(r)
	if op := e.ended(id); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	stop()
	if p, _ := e.st.PendingRekeys(context.Background()); len(p) != 1 || p[0].Login != "postgres" {
		t.Fatalf("the member change's re-key is not queued after the chosen one: %+v", p)
	}
	// As the reconciler does: it submits the queued re-key.
	n := e.submitRekey(ref, "postgres")
	r2, ra2 := e.rekeyRunner(20 * time.Millisecond)
	e.start(r2)
	if op := e.ended(n); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	after := ra2.rekeys()
	if len(ra.rekeys()) == 0 || len(after) == 0 || after[0].password == chosenPW || e.secret(ref, "pg.postgres.password") == chosenPW {
		t.Fatal("the member change's re-key kept the chosen password")
	}
	if p, _ := e.st.PendingRekeys(context.Background()); len(p) != 0 {
		t.Fatalf("still pending: %+v", p)
	}
}

// A chosen re-key that failed leaves its pending secret; the next re-key of
// that login (an operator's reset or a member change) makes its own.
func TestChosenRekey_AFailedOnesPasswordIsNotAdoptedLater(t *testing.T) {
	e := newEnv(t)
	ref, db := e.chosenSetup()
	ctx := context.Background()
	id, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", chosenPW)
	must(t, err)
	must(t, e.st.StartOperation(ctx, id))
	must(t, e.st.FinishOperation(ctx, id, "failed", "internal: boom"))
	if !e.hasSecret(ref, "pg.postgres.password.next") {
		t.Fatal("control: the pending secret is gone")
	}
	n := e.submitRekey(ref, "postgres")
	r, ra := e.rekeyRunner(20 * time.Millisecond)
	e.start(r)
	if op := e.ended(n); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	calls := ra.rekeys()
	if len(calls) == 0 || calls[0].password == chosenPW || e.secret(ref, "pg.postgres.password") == chosenPW {
		t.Fatal("a later re-key adopted the chosen password")
	}
}

// A chosen re-key whose pending secret is gone fails; it never makes a
// password the owner did not choose.
func TestChosenRekey_WithoutItsSecretFails(t *testing.T) {
	e := newEnv(t)
	ref, db := e.chosenSetup()
	ctx := context.Background()
	id, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", chosenPW)
	must(t, err)
	must(t, e.st.PromoteNextSecret(ctx, ref, "pg.postgres.password", "postgres", true))
	r, ra := e.rekeyRunner(20 * time.Millisecond)
	e.start(r)
	op := e.ended(id)
	if op.State != "failed" || len(ra.rekeys()) != 0 {
		t.Fatalf("op %+v, re-keys %+v", op, ra.rekeys())
	}
}

// A password another platform login has is refused, nothing written: a
// restore's re-key refuses two logins with one password, and that login
// would log in as postgres.
func TestChosenRekey_AnotherLoginsPasswordIsRefused(t *testing.T) {
	e := newEnv(t)
	ref, db := e.chosenSetup()
	ctx := context.Background()
	for _, name := range []string{dashcfg.SecretROPassword, "pg.supabase_admin.password", "pg.authenticator.password"} {
		pw := e.secret(ref, name)
		if pw == "" {
			t.Fatalf("%s: no secret", name)
		}
		if _, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", pw); !errors.Is(err, dashsock.ErrPasswordInUse) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if e.hasSecret(ref, "pg.postgres.password.next") {
		t.Fatal("a refused password was stored")
	}
	ops, err := e.st.ListOperations(ctx, ref)
	must(t, err)
	for _, op := range ops {
		if op.Kind == "rekey-login" {
			t.Fatalf("a refused password submitted %+v", op)
		}
	}
	if _, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", chosenPW); err != nil {
		t.Fatal(err)
	}
}

// Every other platform login's password is refused, those a project gets
// later (Realtime's, the pooler manager's) among them: the names are listed
// here, not read from distinctFromPostgres.
func TestChosenRekey_EveryOtherLoginIsCompared(t *testing.T) {
	e := newEnv(t)
	ref, db := e.chosenSetup()
	ctx := context.Background()
	n, w, err := e.st.GetDEK(ctx, ref)
	must(t, err)
	dek, err := secrets.UnwrapDEK(e.kek, ref, n, w)
	must(t, err)
	for i, name := range []string{"pg.supabase_admin.password", "pg.authenticator.password", dashcfg.SecretROPassword,
		"pg.supapace_realtime.password", poolcfg.SecretManagerPassword} {
		pw := fmt.Sprintf("Another-Login-Pw-%02d", i)
		if e.hasSecret(ref, name) {
			pw = e.secret(ref, name)
		} else {
			sn, ct, err := secrets.Seal(dek, ref, name, []byte(pw))
			must(t, err)
			must(t, e.st.PutSecret(ctx, ref, name, sn, ct))
		}
		if _, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", pw); !errors.Is(err, dashsock.ErrPasswordInUse) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if e.hasSecret(ref, "pg.postgres.password.next") {
		t.Fatal("a refused password was stored")
	}
}

// A reset that failed for good at each step, then a new reset: the new one is
// accepted (its operation replaces the abandoned pending secret), runs every
// step, and ends with the cluster's password and the stored one both the new
// choice, whatever step the failed one reached; the failed one is not retried
// (store.RetryOperation refuses a re-key that is not its login's newest).
func TestChosenRekey_AFailedResetAtEachStep(t *testing.T) {
	const second = "Second-Owner-Pw-77"
	for _, step := range []string{"L1", "L2", "L3", "L4", "L5"} {
		t.Run("failed before "+step, func(t *testing.T) {
			e := newEnv(t)
			ref, db := e.chosenSetup()
			ctx := context.Background()
			old := e.secret(ref, "pg.postgres.password")
			a, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", chosenPW)
			must(t, err)
			e.failpoint("rekey-login:" + step)
			r, ra := e.rekeyRunner(20 * time.Millisecond)
			<-e.run(r)
			// Its attempts spent: the operation ends failed where it stopped.
			if op, err := e.st.GetOperation(ctx, a); err != nil || op.State == "pending" {
				must(t, err)
				must(t, e.st.StartOperation(ctx, a))
			}
			must(t, e.st.FinishOperation(ctx, a, "failed", "internal: boom"))
			// Control: where the failed one left the cluster and the store.
			calls := ra.rekeys()
			stored := e.secret(ref, "pg.postgres.password")
			switch step {
			case "L1", "L2":
				if len(calls) != 0 || stored != old {
					t.Fatalf("control: %d re-keys, stored changed", len(calls))
				}
			case "L3": // after L2: the cluster has the abandoned choice, the store the old one
				if len(calls) == 0 || calls[len(calls)-1].password != chosenPW || stored != old {
					t.Fatalf("control: %d re-keys, stored is the choice: %v", len(calls), stored == chosenPW)
				}
			default:
				if stored != chosenPW || e.hasSecret(ref, "pg.postgres.password.next") {
					t.Fatal("control: not promoted")
				}
			}

			b, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", second)
			if err != nil {
				t.Fatalf("a reset after one that failed before %s: %v", step, err)
			}
			r2, ra2 := e.rekeyRunner(20 * time.Millisecond)
			stop := e.start(r2)
			if op := e.ended(b); op.State != "done" {
				t.Fatalf("op %+v", op)
			}
			stop()
			calls = ra2.rekeys()
			if len(calls) < 2 {
				t.Fatalf("re-keys %+v", calls)
			}
			for _, c := range calls {
				if c.password != second {
					t.Fatal("the new reset set a password other than its own")
				}
			}
			if e.secret(ref, "pg.postgres.password") != second || e.hasSecret(ref, "pg.postgres.password.next") {
				t.Fatal("the stored secret is not the new choice, or .next is left")
			}
			if err := e.st.RetryOperation(ctx, a); !errors.Is(err, store.ErrConflict) {
				t.Fatalf("the failed reset retried: %v", err)
			}
			if op, err := e.st.GetOperation(ctx, a); err != nil || op.State != "failed" {
				t.Fatalf("the failed reset: %+v %v", op, err)
			}
		})
	}
}

// A reset beside an open re-key is busy for a password change, with the
// settle time in force (the store tests the other causes).
func TestChosenRekey_BusyNamesItsCause(t *testing.T) {
	e := newEnv(t)
	ref, db := e.chosenSetup()
	ctx := context.Background()
	_, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", chosenPW)
	must(t, err)
	var pb dashsock.PasswordBusy
	_, err = db.SetDBPassword(ctx, ref, "https://issuer.test", "own", "Another-Owner-Pw-88")
	if !errors.As(err, &pb) || pb.Queued || pb.Settle != RekeySettle {
		t.Fatalf("a reset beside an open one: %#v", err)
	}
}
