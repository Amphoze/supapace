package saga

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashsock"
	"github.com/jackc/pgx/v5"
)

// dumpAll is every row of every table of the control plane, as text, bytea
// columns in hex.
func dumpAll(t *testing.T) string {
	t.Helper()
	cfg, err := pgx.ParseConfig("")
	must(t, err)
	cfg.Host, cfg.Port, cfg.Database, cfg.User, cfg.Password = sockDir, 5432, "supapaced", "supapaced", ""
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	ctx := context.Background()
	c, err := pgx.ConnectConfig(ctx, cfg)
	must(t, err)
	defer c.Close(ctx)
	rows, err := c.Query(ctx, "select table_name from information_schema.tables where table_schema = 'public' and table_type = 'BASE TABLE'")
	must(t, err)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	must(t, err)
	var b strings.Builder
	for _, tb := range tables {
		var s string
		must(t, c.QueryRow(ctx, "select coalesce(string_agg(x::text, E'\\n'), '') from "+pgx.Identifier{tb}.Sanitize()+" x").Scan(&s))
		b.WriteString(tb + ":\n" + s + "\n")
	}
	return b.String()
}

// noCanary fails when pw, as text or as hex, is anywhere in the control
// plane's tables or in the worker's log.
func (e *env) noCanary(pw, when string) {
	e.t.Helper()
	all := dumpAll(e.t) + e.logs.String()
	if strings.Contains(all, pw) || strings.Contains(all, hex.EncodeToString([]byte(pw))) || strings.Contains(all, pw[:10]) {
		e.t.Fatalf("%s: the chosen password is stored or logged in the clear", when)
	}
	if !strings.Contains(all, "dashboard") {
		e.t.Fatalf("%s: control: the dump holds no record", when)
	}
}

// The chosen password is in no row of any table (the operation, its result,
// the record, the queue) and no log line: after a refusal, after the
// acceptance and after the re-key ends.
func TestChosenParity_TheCanaryIsStoredSealedOnly(t *testing.T) {
	e := newEnv(t)
	ref, db := e.chosenSetup()
	ctx := context.Background()
	const canary = "Canary-7f3e-Pw!xyz"
	id, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", canary)
	must(t, err)
	if _, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", canary+"2"); !errors.Is(err, dashsock.ErrBusy) {
		t.Fatalf("second: %v", err)
	}
	if _, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "dev", canary+"3"); !errors.Is(err, dashsock.ErrNotMember) {
		t.Fatalf("developer: %v", err)
	}
	e.noCanary(canary, "accepted")
	r, ra := e.rekeyRunner(20 * time.Millisecond)
	e.start(r)
	if op := e.ended(id); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	if got := ra.rekeys(); len(got) == 0 || got[len(got)-1].password != canary || e.secret(ref, "pg.postgres.password") != canary {
		t.Fatal("control: the canary is not the password")
	}
	e.noCanary(canary, "done")
}

// A daemon that stops at each step boundary of a chosen re-key and starts
// again: every verifier set is the chosen password, and the stored secret is
// that password at the end.
func TestChosenParity_CrashAtEachStep(t *testing.T) {
	for _, step := range []string{"L1", "L2", "L3", "L4", "L5"} {
		t.Run(step, func(t *testing.T) {
			e := newEnv(t)
			ref, db := e.chosenSetup()
			id, err := db.SetDBPassword(context.Background(), ref, "https://issuer.test", "own", chosenPW)
			must(t, err)
			e.failpoint("rekey-login:" + step)
			r, ra := e.rekeyRunner(20 * time.Millisecond)
			<-e.run(r)
			r2, ra2 := e.rekeyRunner(20 * time.Millisecond)
			e.start(r2)
			if op := e.ended(id); op.State != "done" {
				t.Fatalf("op %+v", op)
			}
			calls := append(ra.rekeys(), ra2.rekeys()...)
			if len(calls) < 2 {
				t.Fatalf("re-keys %+v", calls)
			}
			for _, c := range calls {
				if c.password != chosenPW {
					t.Fatalf("a verifier set to another password: %+v", calls)
				}
			}
			if e.secret(ref, "pg.postgres.password") != chosenPW || e.hasSecret(ref, "pg.postgres.password.next") {
				t.Fatal("the stored secret is not the chosen password, or .next is left")
			}
		})
	}
}

// A reset whose L2 fails to the end of its attempts leaves its pending
// secret: an ordinary re-key of the login that runs next makes its own
// password; after it the cluster's password and the stored one are equal and
// neither is the abandoned choice; then a reset is accepted again and
// adopted. (A reset in place of the ordinary re-key: TestChosenRekey_AFailedResetAtEachStep.)
func TestChosenParity_FailedResetThenReKeyThenReset(t *testing.T) {
	e := newEnv(t)
	ref, db := e.chosenSetup()
	ctx := context.Background()
	e.ag.setErr(func(c call) error {
		if c.Method == "RekeyLogin" {
			return errBoom
		}
		return nil
	})
	id, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", chosenPW)
	must(t, err)
	r, _ := e.rekeyRunner(20 * time.Millisecond)
	stop := e.start(r)
	if op := e.ended(id); op.State != "failed" {
		t.Fatalf("op %+v", op)
	}
	stop()
	e.ag.setErr(nil)
	n := e.submitRekey(ref, "postgres")
	r2, ra2 := e.rekeyRunner(20 * time.Millisecond)
	stop2 := e.start(r2)
	if op := e.ended(n); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	stop2()
	calls := ra2.rekeys()
	stored := e.secret(ref, "pg.postgres.password")
	if len(calls) == 0 || calls[len(calls)-1].password != stored || stored == chosenPW || e.hasSecret(ref, "pg.postgres.password.next") {
		t.Fatalf("after the ordinary re-key: calls %+v, stored differs or is the abandoned choice", len(calls))
	}
	const again = "Second-Choice-Pw-9"
	id2, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", again)
	must(t, err)
	r3, ra3 := e.rekeyRunner(20 * time.Millisecond)
	e.start(r3)
	if op := e.ended(id2); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	for _, c := range ra3.rekeys() {
		if c.password != again {
			t.Fatalf("the second reset set %q", c.password)
		}
	}
	if e.secret(ref, "pg.postgres.password") != again {
		t.Fatal("the second reset is not stored")
	}
	if p, _ := e.st.PendingRekeys(ctx); len(p) != 0 {
		t.Fatalf("pending %+v", p)
	}
}

// A reset whose L4 (the pooler tenant) fails to the end of its attempts has
// already stored the chosen password: the cluster's and the stored one are
// equal, nothing is pending, and the next reset is accepted.
func TestChosenParity_FailedAfterPromotion(t *testing.T) {
	e := newEnv(t)
	ref, db := e.chosenSetup()
	ctx := context.Background()
	e.ag.setErr(func(c call) error {
		if c.Method == "TerminatePoolerTenant" {
			return errBoom
		}
		return nil
	})
	id, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", chosenPW)
	must(t, err)
	r, ra := e.rekeyRunner(20 * time.Millisecond)
	stop := e.start(r)
	op := e.ended(id)
	stop()
	if op.State != "failed" || op.Step != "L3" {
		t.Fatalf("op %+v", op)
	}
	calls := ra.rekeys()
	if len(calls) == 0 || calls[len(calls)-1].password != chosenPW || e.secret(ref, "pg.postgres.password") != chosenPW ||
		e.hasSecret(ref, "pg.postgres.password.next") {
		t.Fatalf("calls %d; the stored secret is not the chosen one, or .next is left", len(calls))
	}
	e.ag.setErr(nil)
	if _, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", chosenPW+"-b"); err != nil {
		t.Fatalf("a reset after one that failed past its promotion: %v", err)
	}
}

// Member changes queued during a chosen re-key, of both logins: each runs
// after it with a password of its own; the queue drains; the chosen password
// is replaced by the postgres one.
func TestChosenParity_QueueDrainsAfterTheChosenReKey(t *testing.T) {
	e := newEnv(t)
	ref, db := e.chosenSetup()
	ctx := context.Background()
	id, err := db.SetDBPassword(ctx, ref, "https://issuer.test", "own", chosenPW)
	must(t, err)
	for _, login := range []string{"postgres", "supabase_read_only_user", "postgres"} {
		if n, queued, err := e.st.SubmitRekey(ctx, ref, login); err != nil || !queued || n != 0 {
			t.Fatalf("%s: %d %v %v", login, n, queued, err)
		}
	}
	r, _ := e.rekeyRunner(20 * time.Millisecond)
	stop := e.start(r)
	if op := e.ended(id); op.State != "done" {
		t.Fatalf("op %+v", op)
	}
	stop()
	p, _ := e.st.PendingRekeys(ctx)
	if len(p) != 2 {
		t.Fatalf("pending after the chosen re-key: %+v", p)
	}
	for _, q := range p {
		n := e.submitRekey(ref, q.Login)
		r, _ := e.rekeyRunner(20 * time.Millisecond)
		stop := e.start(r)
		if op := e.ended(n); op.State != "done" {
			t.Fatalf("%s: op %+v", q.Login, op)
		}
		stop()
	}
	if p, _ := e.st.PendingRekeys(ctx); len(p) != 0 {
		t.Fatalf("still pending: %+v", p)
	}
	if e.secret(ref, "pg.postgres.password") == chosenPW {
		t.Fatal("the member change's re-key kept the chosen password")
	}
}
