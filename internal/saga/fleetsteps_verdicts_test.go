package saga

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/store"
)

// seqFleet is a scripted saga.Fleet: every signed body is distinct (a
// counter is in it), so that a second signature of one object cannot pass
// for the first; judge and gate are told how many times they were asked.
// The hooks run without the fake's lock, so they may use the store.
type seqFleet struct {
	mu     sync.Mutex
	self   string
	signed []fleet.Object
	bodies [][]byte
	judgeN int
	gateN  int
	gates  []uint64

	onSign func(ctx context.Context, o fleet.Object, body []byte)
	judge  func(n int, key string) (fleet.Verdict, bool, error) // false: no answer for key
	gate   func(n int, ref string, epoch uint64) (fleet.GateResult, error)
}

func (f *seqFleet) Member() bool { return true }
func (f *seqFleet) Self() string { return f.self }

func (f *seqFleet) Sign(ctx context.Context, o fleet.Object) ([]byte, error) {
	f.mu.Lock()
	o.Fleet, o.Signer = "test", f.self
	f.signed = append(f.signed, o)
	body := fmt.Appendf(nil, "%s|%s|%s|%d|%s|#%d", o.Type, o.Key, o.Ref, o.Epoch, o.Auth, len(f.signed))
	f.bodies = append(f.bodies, body)
	hook := f.onSign
	f.mu.Unlock()
	if hook != nil {
		hook(ctx, o, body)
	}
	return body, nil
}

func (f *seqFleet) Judge(_ context.Context, keys ...string) (map[string]fleet.Verdict, error) {
	f.mu.Lock()
	f.judgeN++
	n, fn := f.judgeN, f.judge
	f.mu.Unlock()
	out := map[string]fleet.Verdict{}
	if fn == nil {
		return out, nil
	}
	for _, k := range keys {
		v, ok, err := fn(n, k)
		if err != nil {
			return nil, err
		}
		if ok {
			out[k] = v
		}
	}
	return out, nil
}

func (f *seqFleet) Gate(_ context.Context, ref string, epoch uint64) (fleet.GateResult, error) {
	f.mu.Lock()
	f.gateN++
	f.gates = append(f.gates, epoch)
	n, fn := f.gateN, f.gate
	f.mu.Unlock()
	if fn == nil {
		return fleet.GateResult{State: fleet.GatePass}, nil
	}
	return fn(n, ref, epoch)
}

func (f *seqFleet) count(typ fleet.Type) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, o := range f.signed {
		if o.Type == typ {
			n++
		}
	}
	return n
}

func (f *seqFleet) gateAsked() int { f.mu.Lock(); defer f.mu.Unlock(); return f.gateN }

func (f *seqFleet) setJudge(fn func(n int, key string) (fleet.Verdict, bool, error)) {
	f.mu.Lock()
	f.judge = fn
	f.mu.Unlock()
}

func (f *seqFleet) setGate(fn func(n int, ref string, epoch uint64) (fleet.GateResult, error)) {
	f.mu.Lock()
	f.gate = fn
	f.mu.Unlock()
}

func (e *env) seqRunner() (*Runner, *seqFleet) {
	f := &seqFleet{self: "node-a"}
	r := e.runner()
	r.SetFleet(f)
	return r, f
}

// ownStored judges the claim of ref stored on this node valid and its own;
// absent while none is stored.
func (e *env) ownStored(f *seqFleet) func(int, string) (fleet.Verdict, bool, error) {
	return func(_ int, key string) (fleet.Verdict, bool, error) {
		t, err := e.st.GetFleetToken(context.Background(), keyRef(key), 1, "claim")
		if err != nil {
			return fleet.Verdict{State: fleet.Absent}, true, nil
		}
		return validBy(f.self, t.Body), true, nil
	}
}

func answer(v fleet.Verdict) func(int, string) (fleet.Verdict, bool, error) {
	return func(int, string) (fleet.Verdict, bool, error) { return v, true, nil }
}

func gateIs(g fleet.GateResult) func(int, string, uint64) (fleet.GateResult, error) {
	return func(int, string, uint64) (fleet.GateResult, error) { return g, nil }
}

// claimJob is the create operation id as step 10f's attempt sees it.
func (e *env) claimJob(r *Runner, id int64) *job {
	return &job{r: r, op: e.op(id), held: func(context.Context) error { return nil }, step: "9"}
}

func isLater(err error) bool { var l *later; return errors.As(err, &l) }

// notOwnedYet: the claim is stored and unpublished, owner_epoch 0, provisioning.
func (e *env) notOwnedYet(ref string) {
	e.t.Helper()
	tok, ok := e.token(ref, 1, "claim")
	if !ok || tok.PublishedAt != nil {
		e.t.Fatalf("claim stored %v, published %v", ok, tok.PublishedAt)
	}
	if p := e.project(ref); p.OwnerEpoch != 0 || p.State != "provisioning" {
		e.t.Fatalf("project %s at epoch %d before its claim was read back valid", p.State, p.OwnerEpoch)
	}
}

func (e *env) fenceOps(ref string) int {
	e.t.Helper()
	ops, err := e.st.ListOperations(context.Background(), ref)
	must(e.t, err)
	n := 0
	for _, o := range ops {
		if o.Kind == "fence" {
			n++
		}
	}
	return n
}

// ───────── create 10f: every answer of the ledger ─────────

func TestClaim_AbsentAbsentThenOwn(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref, id := e.create()
	ctx := context.Background()
	x := e.claimJob(r, id)
	f.setJudge(answer(fleet.Verdict{State: fleet.Absent}))
	for i := range 2 {
		if err := x.fleetClaim(ctx); !isLater(err) {
			t.Fatalf("round %d on an absent claim: %v", i, err)
		}
		e.notOwnedYet(ref)
	}
	if f.gateAsked() != 0 {
		t.Fatal("gate asked before the claim was read back valid")
	}
	f.setJudge(e.ownStored(f))
	must(t, x.fleetClaim(ctx))
	tok, _ := e.token(ref, 1, "claim")
	if tok.PublishedAt == nil || e.project(ref).OwnerEpoch != 1 || f.gateAsked() != 1 {
		t.Fatalf("published %v, epoch %d, gate asked %d", tok.PublishedAt, e.project(ref).OwnerEpoch, f.gateAsked())
	}
	if got := f.count(fleet.TypeClaim); got != 1 {
		t.Fatalf("claim signed %d times", got)
	}
	o := f.signed[0]
	if o.Kind != fleet.KindCreate || o.Epoch != 1 || o.Ref != ref || o.Key != fleet.ProjectKey(fleet.TypeClaim, ref, 1) {
		t.Fatalf("claim signed as %+v", o)
	}
}

func TestClaim_UnreadForever(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref, id := e.create()
	ctx := context.Background()
	x := e.claimJob(r, id)
	for i := range 25 { // no answer for the key at all
		if err := x.fleetClaim(ctx); !isLater(err) {
			t.Fatalf("round %d unread: %v", i, err)
		}
	}
	f.setJudge(answer(fleet.Verdict{State: fleet.Unknown}))
	for range 5 {
		if err := x.fleetClaim(ctx); !isLater(err) {
			t.Fatalf("unknown: %v", err)
		}
	}
	// A read that fails is not an answer either: an error, nothing decided.
	f.setJudge(func(int, string) (fleet.Verdict, bool, error) { return fleet.Verdict{}, false, errBoom })
	if err := x.fleetClaim(ctx); !errors.Is(err, errBoom) {
		t.Fatalf("judge error: %v", err)
	}
	e.notOwnedYet(ref)
	if f.count(fleet.TypeClaim) != 1 || f.gateAsked() != 0 {
		t.Fatalf("signed %d, gate asked %d", f.count(fleet.TypeClaim), f.gateAsked())
	}
}

func TestClaim_InvalidOrMalformedVerdictWaits(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref, id := e.create()
	ctx := context.Background()
	x := e.claimJob(r, id)
	must(t, func() error { // round 1 stores the claim
		if err := x.fleetClaim(ctx); !isLater(err) {
			return fmt.Errorf("first round: %v", err)
		}
		return nil
	}())
	own, _ := e.token(ref, 1, "claim")
	mine := validBy("node-a", own.Body)
	theirs := validBy("node-b", []byte("theirs"))
	for name, v := range map[string]fleet.Verdict{
		"invalid, own bytes":         {State: fleet.Invalid, Obj: mine.Obj, Hash: mine.Hash},
		"invalid, another's":         {State: fleet.Invalid, Obj: theirs.Obj, Hash: theirs.Hash},
		"unknown carrying an object": {State: fleet.Unknown, Obj: mine.Obj, Hash: mine.Hash},
		"absent carrying an object":  {State: fleet.Absent, Obj: theirs.Obj, Hash: theirs.Hash},
		"valid without an object":    {State: fleet.Valid, Hash: mine.Hash},
	} {
		f.setJudge(answer(v))
		if err := x.fleetClaim(ctx); !isLater(err) {
			t.Fatalf("%s: %v", name, err)
		}
		e.notOwnedYet(ref)
	}
	if f.gateAsked() != 0 || f.count(fleet.TypeClaim) != 1 {
		t.Fatalf("gate asked %d, signed %d", f.gateAsked(), f.count(fleet.TypeClaim))
	}
}

// The own claim read back valid but the gate does not pass: published and
// at epoch 1 (the claim is the ledger's now), never past 10f; the create's
// wait is never passed by an operator's recheck mark.
func TestClaim_OwnValidGateRefuses(t *testing.T) {
	for _, c := range []struct {
		name string
		gate fleet.GateResult
		code string // "" waits
	}{
		{"wait on the own claim", fleet.GateResult{State: fleet.GateWait, Cause: ownClaim}, ""},
		{"wait on an unread key", fleet.GateResult{State: fleet.GateWait, Cause: fleet.LostKey("node-a")}, ""},
		{"fence", fleet.GateResult{State: fleet.GateFence, Cause: fleet.LostKey("node-a")}, "fenced"},
		{"foreign", fleet.GateResult{State: fleet.GateForeign}, "foreign_claim"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			r, f := e.seqRunner()
			ref, id := e.create()
			ctx := context.Background()
			f.setJudge(e.ownStored(f))
			f.setGate(gateIs(c.gate))
			// The operator's mark at epoch 1 is there: a create takes no override.
			must(t, e.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 1, Kind: "recheck", Body: []byte("1")}))
			x := e.claimJob(r, id)
			for range 3 { // retried: the same answer, nothing more done
				err := x.fleetClaim(ctx)
				if c.code == "" && !isLater(err) || c.code != "" && code(err) != c.code {
					t.Fatalf("gate %v: %v", c.gate.State, err)
				}
				var fl *failure
				if c.code != "" && (!errors.As(err, &fl) || !fl.final) {
					t.Fatalf("not final: %v", err)
				}
			}
			p := e.project(ref)
			if p.State != "provisioning" || p.OwnerEpoch != 1 {
				t.Fatalf("project %s epoch %d", p.State, p.OwnerEpoch)
			}
			if e.fenceOps(ref) != 0 || e.routed(ref) {
				t.Fatalf("a create's project fenced (%d) or routed", e.fenceOps(ref))
			}
			if f.count(fleet.TypeClaim) != 1 {
				t.Fatalf("claim signed %d times", f.count(fleet.TypeClaim))
			}
			for _, ep := range f.gates {
				if ep != 1 {
					t.Fatalf("gate asked at epoch %d", ep)
				}
			}
		})
	}
}

func TestClaim_GateErrorIsNotAPass(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	_, id := e.create()
	f.setJudge(e.ownStored(f))
	f.setGate(func(int, string, uint64) (fleet.GateResult, error) {
		return fleet.GateResult{State: fleet.GatePass}, errBoom
	})
	if err := e.claimJob(r, id).fleetClaim(context.Background()); !errors.Is(err, errBoom) {
		t.Fatalf("gate error: %v", err)
	}
	f.setGate(gateIs(fleet.GateResult{}))
	if err := e.claimJob(r, id).fleetClaim(context.Background()); err == nil || isLater(err) {
		t.Fatalf("a zero gate answer: %v", err)
	}
}

// Crash and resume at each point of 10f: the claim stored is signed once.
func TestClaim_CrashResumeSignsOnce(t *testing.T) {
	t.Run("between sign and store", func(t *testing.T) {
		e := newEnv(t)
		r, f := e.seqRunner()
		ref, id := e.create()
		ctx, cancel := context.WithCancel(context.Background())
		f.onSign = func(context.Context, fleet.Object, []byte) { cancel() } // the process dies after signing
		if err := e.claimJob(r, id).fleetClaim(ctx); err == nil || isLater(err) {
			t.Fatalf("store after a crash: %v", err)
		}
		if _, ok := e.token(ref, 1, "claim"); ok {
			t.Fatal("a claim stored by a dead attempt")
		}
		f.onSign = nil
		f.setJudge(e.ownStored(f))
		must(t, e.claimJob(r, id).fleetClaim(context.Background()))
		// A signature that never reached the store left the node: only one is kept.
		tok, _ := e.token(ref, 1, "claim")
		if string(tok.Body) != string(f.bodies[len(f.bodies)-1]) || f.count(fleet.TypeClaim) != 2 {
			t.Fatalf("stored %q, signed %d", tok.Body, f.count(fleet.TypeClaim))
		}
	})
	for _, c := range []struct {
		name  string
		judge func(e *env, f *seqFleet) func(int, string) (fleet.Verdict, bool, error)
		gate  func(int, string, uint64) (fleet.GateResult, error)
	}{
		{"between store and judge", func(*env, *seqFleet) func(int, string) (fleet.Verdict, bool, error) {
			return func(int, string) (fleet.Verdict, bool, error) { return fleet.Verdict{}, false, errBoom }
		}, nil},
		{"after publish, at the gate", (*env).ownStored, func(int, string, uint64) (fleet.GateResult, error) {
			return fleet.GateResult{}, errBoom
		}},
		{"gate waits", (*env).ownStored, gateIs(fleet.GateResult{State: fleet.GateWait, Cause: ownClaim})},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			r, f := e.seqRunner()
			ref, id := e.create()
			ctx := context.Background()
			f.setJudge(c.judge(e, f))
			f.setGate(c.gate)
			if err := e.claimJob(r, id).fleetClaim(ctx); err == nil {
				t.Fatal("first round passed")
			}
			first, _ := e.token(ref, 1, "claim")
			f.setJudge(e.ownStored(f))
			f.setGate(nil)
			must(t, e.claimJob(r, id).fleetClaim(ctx))
			must(t, e.claimJob(r, id).fleetClaim(ctx)) // the step run once more after it ended
			tok, _ := e.token(ref, 1, "claim")
			if f.count(fleet.TypeClaim) != 1 || string(tok.Body) != string(first.Body) {
				t.Fatalf("claim signed %d times", f.count(fleet.TypeClaim))
			}
			if first.PublishedAt != nil && !tok.PublishedAt.Equal(*first.PublishedAt) {
				t.Fatal("published_at moved on a resume")
			}
			if e.project(ref).OwnerEpoch != 1 || tok.PublishedAt == nil {
				t.Fatal("not owned after the resume")
			}
		})
	}
	t.Run("published, owner_epoch not yet set", func(t *testing.T) {
		e := newEnv(t)
		r, f := e.seqRunner()
		ref, id := e.create()
		ctx := context.Background()
		if err := e.claimJob(r, id).fleetClaim(ctx); !isLater(err) {
			t.Fatal(err)
		}
		must(t, e.st.MarkFleetTokenPublished(ctx, ref, 1, "claim"))
		f.setJudge(e.ownStored(f))
		must(t, e.claimJob(r, id).fleetClaim(ctx))
		if e.project(ref).OwnerEpoch != 1 || f.count(fleet.TypeClaim) != 1 {
			t.Fatalf("epoch %d, signed %d", e.project(ref).OwnerEpoch, f.count(fleet.TypeClaim))
		}
	})
}

// A ledger that names this node's claim with other bytes, or another node's
// with this node's bytes, is not this create's claim: the ref is taken.
func TestClaim_RefTakenEveryWay(t *testing.T) {
	for _, c := range []struct {
		name   string
		absent int // rounds answered absent first (this node's token stored meanwhile)
		v      func(own []byte) fleet.Verdict
	}{
		{"another node, at once", 0, func([]byte) fleet.Verdict { return validBy("node-b", []byte("theirs")) }},
		{"another node, after own token stored", 3, func([]byte) fleet.Verdict { return validBy("node-b", []byte("theirs")) }},
		{"another node, own bytes", 1, func(own []byte) fleet.Verdict { return validBy("node-b", own) }},
		{"this node, other bytes", 1, func([]byte) fleet.Verdict { return validBy("node-a", []byte("an earlier life")) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			r, f := e.seqRunner()
			ref, id := e.create()
			f.setJudge(func(n int, key string) (fleet.Verdict, bool, error) {
				if n <= c.absent {
					return fleet.Verdict{State: fleet.Absent}, true, nil
				}
				tok, err := e.st.GetFleetToken(context.Background(), keyRef(key), 1, "claim")
				if err != nil { // already removed: the ledger still names the other
					tok.Body = []byte("gone")
				}
				return c.v(tok.Body), true, nil
			})
			var routedEarly bool
			e.ag.setHook(func(_ context.Context, cl call) {
				if cl.Method == "SetRoute" && cl.State != "" {
					routedEarly = true
				}
			})
			e.start(r)
			op := e.waitState(id, "aborted")
			if !strings.HasPrefix(op.LastError, "ref_taken:") {
				t.Fatalf("last_error %q", op.LastError)
			}
			if routedEarly || f.gateAsked() != 0 || e.project(ref).State != "aborted" || e.project(ref).OwnerEpoch != 0 {
				t.Fatalf("routed %v, gate asked %d, project %+v", routedEarly, f.gateAsked(), e.project(ref))
			}
			for _, k := range []string{"claim", "tomb"} {
				if _, ok := e.token(ref, 1, k); ok {
					t.Fatalf("a %s token is left", k)
				}
			}
			pend, err := e.st.PendingFleetTokens(context.Background())
			must(t, err)
			if len(pend) != 0 || f.count(fleet.TypeClaim) != 1 || f.count(fleet.TypeTomb) != 0 {
				t.Fatalf("pending %d, claims signed %d, tombs %d", len(pend), f.count(fleet.TypeClaim), f.count(fleet.TypeTomb))
			}
		})
	}
}

// Through the worker: no route is set before the own claim is published,
// owner_epoch is 1 and the gate has passed.
func TestClaim_RoutedOnlyAfterClaimAndPass(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref, id := e.create()
	own := e.ownStored(f)
	f.setJudge(func(n int, key string) (fleet.Verdict, bool, error) {
		switch {
		case n <= 2:
			return fleet.Verdict{State: fleet.Absent}, true, nil
		case n <= 4:
			return fleet.Verdict{}, false, nil
		case n <= 5:
			return fleet.Verdict{State: fleet.Invalid}, true, nil
		}
		return own(n, key)
	})
	var mu sync.Mutex
	passed := false
	f.setGate(func(n int, _ string, _ uint64) (fleet.GateResult, error) {
		if n <= 3 {
			return fleet.GateResult{State: fleet.GateWait, Cause: ownClaim}, nil
		}
		mu.Lock()
		passed = true
		mu.Unlock()
		return fleet.GateResult{State: fleet.GatePass}, nil
	})
	var bad []string
	e.ag.setHook(func(_ context.Context, cl call) {
		if cl.Ref != ref || cl.Method != "SetRoute" || cl.State == "" {
			return
		}
		tok, err := e.st.GetFleetToken(context.Background(), ref, 1, "claim")
		p, perr := e.st.GetProject(context.Background(), ref)
		mu.Lock()
		if err != nil || tok.PublishedAt == nil || perr != nil || p.OwnerEpoch != 1 || !passed {
			bad = append(bad, fmt.Sprintf("route %s with claim %v published %v epoch %d pass %v", cl.State, err, tok.PublishedAt, p.OwnerEpoch, passed))
		}
		mu.Unlock()
	})
	e.start(r)
	e.waitState(id, "done")
	mu.Lock()
	defer mu.Unlock()
	if len(bad) != 0 || !e.routed(ref) || e.project(ref).State != "active" {
		t.Fatalf("%v, routed %v, %s", bad, e.routed(ref), e.project(ref).State)
	}
	if f.count(fleet.TypeClaim) != 1 {
		t.Fatalf("claim signed %d times", f.count(fleet.TypeClaim))
	}
}

// ───────── abort C7 and delete D5: the tombstone ─────────

// waitingAt10f runs a create with r until it waits at 10f, then stops r.
func (e *env) waitingAt10f(r *Runner) (string, int64) {
	ref, id := e.create()
	stop := e.start(r)
	e.waitsAt10f(ref, id)
	stop()
	return ref, id
}

func TestAbort_NoClaimNoTomb(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref, id := e.create()
	_, err := r.Abort(context.Background(), ref) // before 10f ever ran
	must(t, err)
	e.start(r)
	e.waitState(id, "aborted")
	if _, ok := e.token(ref, 1, "tomb"); ok || len(f.signed) != 0 {
		t.Fatalf("a tombstone without a claim: signed %+v", f.signed)
	}
}

func TestAbort_ClaimWithoutMembershipNeverAbortsBare(t *testing.T) {
	e := newEnv(t)
	r, _ := e.seqRunner()
	ref, id := e.waitingAt10f(r)
	plain := e.runner() // the node's membership is not loaded
	_, err := plain.Abort(context.Background(), ref)
	must(t, err)
	e.start(plain)
	e.wait(id, "compensation failed at C7", func(op store.Operation) bool {
		return op.State != "aborting" && op.State != "running" || strings.Contains(op.LastError, "fleet")
	})
	if e.project(ref).State == "aborted" {
		t.Fatal("aborted with a claim and no tombstone")
	}
	if _, ok := e.token(ref, 1, "tomb"); ok {
		t.Fatal("tomb without a signer")
	}
}

// injectTomb makes another writer's bytes land at the tombstone's key
// between its signature and its store, once.
func (e *env) injectTomb(f *seqFleet, ref string, epoch int64) {
	once := true
	f.onSign = func(_ context.Context, o fleet.Object, body []byte) {
		if o.Type == fleet.TypeTomb && once {
			once = false
			must(e.t, e.st.PutFleetToken(context.Background(), store.FleetToken{Ref: ref, Epoch: epoch, Kind: "tomb", Body: append([]byte("x"), body...)}))
		}
	}
}

// A tombstone that cannot be stored keeps the project out of aborted, and the
// next run takes the stored one, never a second signature.
func TestAbort_TombAtomicAndSignedOnce(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref, id := e.waitingAt10f(r)
	_, err := r.Abort(context.Background(), ref)
	must(t, err)
	e.failpoint("create:C7")
	<-e.run(r)
	x := &job{r: r, op: e.op(id), held: func(context.Context) error { return nil }}
	e.injectTomb(f, ref, 1)
	if err := x.markAborted(context.Background()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("C7 with a refused tombstone: %v", err)
	}
	if s := e.project(ref).State; s != "provisioning" {
		t.Fatalf("project %s while its tombstone was refused", s)
	}
	f.onSign = nil
	must(t, x.markAborted(context.Background()))
	must(t, x.markAborted(context.Background()))
	if e.project(ref).State != "aborted" || f.count(fleet.TypeTomb) != 1 {
		t.Fatalf("project %s, tombstone signed %d times", e.project(ref).State, f.count(fleet.TypeTomb))
	}
}

func TestAbort_RetryAfterAbortedSignsNothing(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref, id := e.waitingAt10f(r)
	_, err := r.Abort(context.Background(), ref)
	must(t, err)
	e.start(r)
	e.waitState(id, "aborted")
	before, _ := e.token(ref, 1, "tomb")
	x := &job{r: r, op: e.op(id), held: func(context.Context) error { return nil }}
	must(t, x.markAborted(context.Background())) // C7 resumed after its write
	after, _ := e.token(ref, 1, "tomb")
	if f.count(fleet.TypeTomb) != 1 || string(before.Body) != string(after.Body) {
		t.Fatalf("tomb signed %d times", f.count(fleet.TypeTomb))
	}
}

// activeOwned is a project created through 10f with r: active at epoch 1.
func (e *env) activeOwned(r *Runner, f *seqFleet) string {
	e.t.Helper()
	f.setJudge(e.ownStored(f))
	ref, id := e.create()
	stop := e.start(r)
	e.waitState(id, "done")
	stop()
	return ref
}

func TestDelete_TombAtomicAndSignedOnce(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref := e.activeOwned(r, f)
	del, err := r.Submit(context.Background(), "delete", ref, nil)
	must(t, err)
	e.failpoint("delete:D5")
	<-e.run(r)
	if s := e.project(ref).State; s != "deleting" {
		t.Fatalf("before D5: %s", s)
	}
	x := &job{r: r, op: e.op(del), held: func(context.Context) error { return nil }}
	e.injectTomb(f, ref, 1)
	if err := x.markDeleted(context.Background()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("D5 with a refused tombstone: %v", err)
	}
	if s := e.project(ref).State; s != "deleting" || e.hasAlert(ref, "fleet-tomb-unpublished") {
		t.Fatalf("project %s (alert %v) while its tombstone was refused", s, e.hasAlert(ref, "fleet-tomb-unpublished"))
	}
	if _, ok := e.resultOf(del)["fleet"]; ok {
		t.Fatal("fleet note on a refused D5")
	}
	f.onSign = nil
	must(t, x.markDeleted(context.Background()))
	must(t, x.markDeleted(context.Background())) // D5 resumed after its write
	if e.project(ref).State != "deleted" || f.count(fleet.TypeTomb) != 1 || !e.hasAlert(ref, "fleet-tomb-unpublished") {
		t.Fatalf("project %s, tombstone signed %d times", e.project(ref).State, f.count(fleet.TypeTomb))
	}
	if got := e.resultOf(del)["fleet"]; got != fleetDeleted {
		t.Fatalf("result fleet %q", got)
	}
}

func TestDelete_NoClaimNoTomb(t *testing.T) {
	e := newEnv(t)
	ref := e.active() // created on a node in no fleet
	r, f := e.seqRunner()
	e.start(r)
	del, _ := e.deleted(r, ref)
	if _, ok := e.token(ref, 1, "tomb"); ok || len(f.signed) != 0 || e.hasAlert(ref, "fleet-tomb-unpublished") {
		t.Fatalf("a tombstone without a claim: %+v", f.signed)
	}
	if _, ok := e.resultOf(del)["fleet"]; ok {
		t.Fatal("fleet note without a claim")
	}
}

func TestDelete_ClaimWithoutMembershipNotDeleted(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref := e.activeOwned(r, f)
	plain := e.runner()
	del, err := plain.Submit(context.Background(), "delete", ref, nil)
	must(t, err)
	e.start(plain)
	e.wait(del, "D5 refused", func(op store.Operation) bool { return op.State == "failed" || op.LastError != "" })
	if s := e.project(ref).State; s == "deleted" || s == "purged" {
		t.Fatalf("deleted (%s) with a claim and no tombstone", s)
	}
}

func TestDelete_TombAtOwnedEpoch(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref := e.activeOwned(r, f)
	ctx := context.Background()
	must(t, e.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 2, Kind: "claim", Body: []byte("claim-2")}))
	must(t, e.st.SetOwnerEpoch(ctx, ref, 2))
	e.start(r)
	e.deleted(r, ref)
	if _, ok := e.token(ref, 1, "tomb"); ok {
		t.Fatal("tombstone of an epoch no longer owned")
	}
	if _, ok := e.token(ref, 2, "tomb"); !ok {
		t.Fatal("no tombstone at the owned epoch")
	}
	last := f.signed[len(f.signed)-1]
	if last.Type != fleet.TypeTomb || last.Epoch != 2 || last.Auth != fleet.HashOf([]byte("claim-2")) ||
		last.Key != fleet.ProjectKey(fleet.TypeTomb, ref, 2) || last.Ref != ref {
		t.Fatalf("tomb signed as %+v", last)
	}
}

// ───────── restore T10g ─────────

func TestGate_RecheckOnlyOfRightEpochAndRef(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref := e.active()
	other := e.active()
	ctx := context.Background()
	must(t, e.st.SetOwnerEpoch(ctx, ref, 3))
	x := &job{r: r, op: store.Operation{Ref: ref, Kind: "restore"}}
	unread := fleet.GateResult{State: fleet.GateWait, Cause: fleet.ProjectKey(fleet.TypeRelease, ref, 3)}
	f.setGate(gateIs(unread))
	put := func(ref string, epoch int64) {
		must(t, e.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: epoch, Kind: "recheck", Body: []byte("1")}))
	}
	for _, m := range []struct {
		ref   string
		epoch int64
	}{{ref, 2}, {ref, 4}, {ref, 0}, {other, 3}, {"", 3}, {"", 0}} {
		put(m.ref, m.epoch)
		if err := x.fleetGate(ctx); !isLater(err) {
			t.Fatalf("a mark of %q epoch %d passed: %v", m.ref, m.epoch, err)
		}
	}
	put(ref, 3)
	for _, cause := range []string{ownClaim} {
		f.setGate(gateIs(fleet.GateResult{State: fleet.GateWait, Cause: cause}))
		if err := x.fleetGate(ctx); !isLater(err) {
			t.Fatalf("own-claim wait passed by a mark: %v", err)
		}
	}
	f.setGate(gateIs(unread))
	must(t, x.fleetGate(ctx))
	for _, ep := range f.gates {
		if ep != 3 {
			t.Fatalf("gate asked at epoch %d", ep)
		}
	}
	// A mark passes a wait only: never a fence nor a foreign claim.
	f.setGate(gateIs(fleet.GateResult{State: fleet.GateForeign}))
	if err := x.fleetGate(ctx); code(err) != "foreign_claim" {
		t.Fatalf("foreign with a mark: %v", err)
	}
	if e.project(ref).State != "active" || e.fenceOps(ref) != 0 {
		t.Fatal("foreign changed the row")
	}
	f.setGate(func(int, string, uint64) (fleet.GateResult, error) {
		return fleet.GateResult{State: fleet.GatePass}, errBoom
	})
	if err := x.fleetGate(ctx); !errors.Is(err, errBoom) {
		t.Fatalf("gate error: %v", err)
	}
	f.setGate(gateIs(fleet.GateResult{}))
	if err := x.fleetGate(ctx); err == nil || isLater(err) {
		t.Fatalf("zero gate answer: %v", err)
	}
}

func TestGate_FenceQueuedOnceOnRetries(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref := e.active()
	ctx := context.Background()
	must(t, e.st.SetOwnerEpoch(ctx, ref, 2))
	must(t, e.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 2, Kind: "recheck", Body: []byte("1")}))
	f.setGate(gateIs(fleet.GateResult{State: fleet.GateFence, Cause: fleet.ProjectKey(fleet.TypeClaim, ref, 3)}))
	x := &job{r: r, op: store.Operation{Ref: ref, Kind: "restore"}}
	for i := range 4 {
		err := x.fleetGate(ctx)
		var fl *failure
		if code(err) != "fenced" || !errors.As(err, &fl) || !fl.final {
			t.Fatalf("retry %d: %v", i, err)
		}
	}
	if e.project(ref).State != "fenced" || e.fenceOps(ref) != 1 {
		t.Fatalf("state %s, fence operations %d", e.project(ref).State, e.fenceOps(ref))
	}
}

func TestGate_NoMembershipIsNotAPass(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	ctx := context.Background()
	must(t, e.st.SetOwnerEpoch(ctx, ref, 1))
	x := &job{r: e.runner(), op: store.Operation{Ref: ref, Kind: "restore"}}
	if err := x.fleetGate(ctx); err == nil {
		t.Fatal("a restore of an owned project passed with no fleet membership")
	}
	if err := (&job{r: e.runner(), op: store.Operation{Ref: "saga9999999999999999", Kind: "restore"}}).fleetGate(ctx); err == nil {
		t.Fatal("a missing project passed")
	}
}

// A fence the store refuses (the row is in no state that can be fenced) is
// not reported as fenced: the step fails with the store's refusal and the
// row is left as it is.
func TestGate_RefusedFenceIsNotFenced(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref := e.active()
	ctx := context.Background()
	must(t, e.st.SetOwnerEpoch(ctx, ref, 2))
	sql(t, "update project set state = 'deleting' where ref = $1", ref)
	f.setGate(gateIs(fleet.GateResult{State: fleet.GateFence, Cause: fleet.ProjectKey(fleet.TypeClaim, ref, 3)}))
	err := (&job{r: r, op: store.Operation{Ref: ref, Kind: "restore"}}).fleetGate(ctx)
	if !errors.Is(err, store.ErrConflict) || code(err) == "fenced" {
		t.Fatalf("refused fence: %v", err)
	}
	if e.project(ref).State != "deleting" || e.fenceOps(ref) != 0 {
		t.Fatalf("state %s, fence operations %d", e.project(ref).State, e.fenceOps(ref))
	}
}

// A claim lookup that fails is not "no claim": no tombstone-less nil.
func TestTomb_ClaimReadErrorIsNotNoClaim(t *testing.T) {
	e := newEnv(t)
	r, f := e.seqRunner()
	ref := e.activeOwned(r, f)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tomb, err := (&job{r: r, op: store.Operation{Ref: ref}}).fleetTomb(ctx, e.project(ref))
	if err == nil {
		t.Fatalf("a failed claim read answered tomb %v, no error", tomb)
	}
}
