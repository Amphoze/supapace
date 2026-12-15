package saga

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
)

// The operation rekey-login: a new password for one platform login, postgres
// or the read-only login. Its parameters are {"login"}, and "chosen" when an
// owner chose the password in the dashboard (store.SubmitChosenRekey stored
// it as ".next" before the operation was submitted); the steps add
// settle_generation and settle_after.
//
//	L1 a new password, sealed and stored under the login's secret name + ".next"
//	   (one left by an earlier attempt is kept: it may already be the verifier;
//	   but one a chosen re-key left is dropped first: a chosen password is
//	   adopted by its own re-key only). A chosen re-key makes none: it keeps
//	   the one stored, and fails without it;
//	L2 the cluster's verifier set to it and the role's sessions terminated
//	   (the read-only login's large objects removed); the counts and
//	   rekeyed_at go into the result;
//	L3 the secret replaced by ".next", the login out of the pending re-keys
//	   (for the read-only login the clean-up owed again), one transaction; a
//	   chosen re-key leaves the pending re-keys, which were asked after the
//	   password was chosen and must replace it;
//	L4 the pooler tenant terminated, so its cached credential goes now;
//	L5 the second termination, RekeySettle after its first entry: a login in
//	   its authentication exchange at L2 completes with the old password, and
//	   only a termination after the server's longest authentication timeout
//	   ends every such session.
//
// While it waits in L5 the operation is pending with L4 as its last step
// (store.Operation.Settling): a restart, a delete and a settings operation
// are accepted beside it and run first. Nothing of the project is woken and
// nothing waits on a stopped project's tenant, which it does not have: the
// cluster runs while a project is stopped or asleep, and the steps speak to
// the cluster alone.
var rekeySteps = []step{
	{"L1", (*job).rekeyNewPassword},
	{"L2", (*job).rekeyVerifier},
	{"L3", (*job).rekeyPromote},
	{"L4", (*job).rekeyTenant},
	{"L5", (*job).rekeySecond},
}

func init() { tables["rekey-login"] = rekeySteps }

// RekeySettle is the wait between a re-key's verifier change and its second
// termination: the server's authentication_timeout at its maximum, 600 s, and
// a margin. No cluster setting moves it and no answer of a cluster is read
// for it.
const RekeySettle = 615 * time.Second

// rekeySettle is the wait in force; zero is RekeySettle.
var rekeySettle atomic.Int64

// SetRekeySettle shortens the wait on a development node (the dev-mode
// marker beside node.json); zero is the constant. Call it before Run.
func (r *Runner) SetRekeySettle(d time.Duration) error {
	if d != 0 {
		if fi, err := os.Lstat(filepath.Join(filepath.Dir(r.p.NodeJSON()), "dev-mode")); err != nil || !fi.Mode().IsRegular() || d < 0 {
			return errors.New("a re-key's settle time is set only on a development node")
		}
	}
	rekeySettle.Store(int64(d))
	return nil
}

func settleTime() time.Duration {
	if d := time.Duration(rekeySettle.Load()); d > 0 {
		return d
	}
	return RekeySettle
}

// rekeySecrets are the logins a re-key takes, with their secret's name.
var rekeySecrets = map[string]string{"postgres": "pg.postgres.password", dashcfg.LoginRO: dashcfg.SecretROPassword}

type rekeyParams struct {
	Login            string `json:"login"`
	Chosen           bool   `json:"chosen"`
	SettleAfter      string `json:"settle_after"`
	SettleGeneration int64  `json:"settle_generation"`
}

func (x *job) rekeyParams() (p rekeyParams, secret string, err error) {
	if err := json.Unmarshal(x.op.Params, &p); err != nil {
		return p, "", final("internal", errors.New("re-key parameters do not parse"))
	}
	secret = rekeySecrets[p.Login]
	if secret == "" {
		return p, "", final("internal", errors.New("a re-key takes the login postgres or supabase_read_only_user"))
	}
	return p, secret, nil
}

// result merges members into the operation's result document.
func (x *job) result(ctx context.Context, kv map[string]any) error {
	m := map[string]any{}
	if len(x.op.Result) > 0 {
		if err := json.Unmarshal(x.op.Result, &m); err != nil {
			return err
		}
	}
	for k, v := range kv {
		m[k] = v
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := x.r.st.SetOperationResult(ctx, x.op.ID, b); err != nil {
		return err
	}
	x.op.Result = b
	return nil
}

// L1: a new password under ".next", unless one is there.
func (x *job) rekeyNewPassword(ctx context.Context) error {
	p, secret, err := x.rekeyParams()
	if err != nil {
		return err
	}
	if !p.Chosen {
		if err := x.r.st.DropChosenNext(ctx, x.op.Ref, secret, p.Login, x.op.ID); err != nil {
			return err
		}
	}
	if _, _, err := x.r.st.GetSecret(ctx, x.op.Ref, secret+".next"); !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if p.Chosen {
		return final("internal", errors.New("the password chosen in the dashboard is no longer stored"))
	}
	plain, err := password()
	if err != nil {
		return err
	}
	defer clear(plain)
	dek, err := x.r.dek(ctx, x.op.Ref, false)
	if err != nil {
		return err
	}
	defer clear(dek)
	// Sealed under the secret's own name: L3 moves the row as it is.
	n, ct, err := secrets.Seal(dek, x.op.Ref, secret, plain)
	if err != nil {
		return err
	}
	return x.r.st.PutSecret(ctx, x.op.Ref, secret+".next", n, ct)
}

// rekeyCall sets the login's verifier to the password stored under row
// (sealed under the secret's name) and terminates its sessions.
func (x *job) rekeyCall(ctx context.Context, login, secret, row string) (bootstrap.RekeyResult, error) {
	s, err := x.current(ctx)
	if err != nil {
		return bootstrap.RekeyResult{}, err
	}
	dek, err := x.r.dek(ctx, x.op.Ref, false)
	if err != nil {
		return bootstrap.RekeyResult{}, err
	}
	n, ct, err := x.r.st.GetSecret(ctx, x.op.Ref, row)
	var plain []byte
	if err == nil {
		plain, err = secrets.Open(dek, x.op.Ref, secret, n, ct)
	}
	clear(dek)
	if err != nil {
		return bootstrap.RekeyResult{}, err
	}
	defer clear(plain)
	return x.r.ag.RekeyLogin(ctx, s, login, string(plain))
}

// L2: the verifier, the termination; the cluster's counts and the time.
func (x *job) rekeyVerifier(ctx context.Context) error {
	p, secret, err := x.rekeyParams()
	if err != nil {
		return err
	}
	res, err := x.rekeyCall(ctx, p.Login, secret, secret+".next")
	if err != nil {
		return err
	}
	return x.result(ctx, map[string]any{"terminated": res.Terminated, "large_objects": res.LargeObjects,
		"large_objects_left": res.LargeObjectsLeft, "large_objects_error": res.LargeObjectsError,
		"rekeyed_at": time.Now().UTC().Format(time.RFC3339)})
}

// L3: the secret replaced, in one transaction.
func (x *job) rekeyPromote(ctx context.Context) error {
	p, secret, err := x.rekeyParams()
	if err != nil {
		return err
	}
	return x.r.st.PromoteNextSecret(ctx, x.op.Ref, secret, p.Login, p.Chosen)
}

// L4: the tenant's pools ended; nil where there is none (a stopped project,
// a node without a pooler label).
func (x *job) rekeyTenant(ctx context.Context) error {
	return x.r.ag.TerminatePoolerTenant(ctx, x.op.Ref)
}

// L5: the second termination. Its first entry writes settle_generation, the
// project's desired generation now, then settle_after, and waits. Entered
// again at or after settle_after: when the project's applied generation is
// above settle_generation, a restart stopped the cluster after L2 and stands
// in — nothing is terminated; otherwise the role's sessions are terminated
// again with the stored password. For the read-only login one run of the
// clean-up is then owed in either case.
func (x *job) rekeySecond(ctx context.Context) error {
	p, secret, err := x.rekeyParams()
	if err != nil {
		return err
	}
	if p.SettleAfter == "" {
		pr, err := x.r.st.GetProject(ctx, x.op.Ref)
		if err != nil {
			return err
		}
		// settle_after is written last: it is what makes the row a settling re-key.
		if err := x.r.patchParams(ctx, &x.op, "settle_generation", pr.Generation); err != nil {
			return err
		}
		at := time.Now().Add(settleTime()).UTC().Format(time.RFC3339Nano)
		if err := x.r.patchParams(ctx, &x.op, "settle_after", at); err != nil {
			return err
		}
		if err := x.result(ctx, map[string]any{"settle_after": at}); err != nil {
			return err
		}
		return &later{d: settleTime(), first: true}
	}
	until, err := time.Parse(time.RFC3339Nano, p.SettleAfter)
	if err != nil {
		return final("internal", errors.New("settle_after does not parse"))
	}
	if d := time.Until(until); d > 0 { // an op retry before its time
		return &later{d: d}
	}
	pr, err := x.r.st.GetProject(ctx, x.op.Ref)
	if err != nil {
		return err
	}
	how := "restart"
	if pr.AppliedGen <= p.SettleGeneration {
		res, err := x.rekeyCall(ctx, p.Login, secret, secret)
		if err != nil {
			return fmt.Errorf("second termination: %w", err)
		}
		how = "done"
		if err := x.result(ctx, map[string]any{"second_terminated": res.Terminated, "second_large_objects": res.LargeObjects}); err != nil {
			return err
		}
	}
	if p.Login == dashcfg.LoginRO {
		if err := x.r.st.OweReadOnlyCleanupOnce(ctx, x.op.Ref); err != nil {
			return err
		}
	}
	return x.result(ctx, map[string]any{"second_termination": how})
}
