package saga

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/store"
)

// fakeFleet is saga.Fleet for the steps: Sign writes a readable body, Judge
// answers what judge says (nil: unknown), Gate what gate says (nil: pass).
type fakeFleet struct {
	mu     sync.Mutex
	self   string
	lost   bool  // the node stores its own valid loss declaration
	lostEr error // the declaration could not be read
	signed []fleet.Object
	judge  func(key string) fleet.Verdict
	gate   func(ref string, epoch uint64) fleet.GateResult
}

func (f *fakeFleet) Member() bool { return true }

func (f *fakeFleet) Lost(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lost, f.lostEr
}
func (f *fakeFleet) Self() string { return f.self }

func (f *fakeFleet) Sign(_ context.Context, o fleet.Object) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o.Fleet, o.Signer = "test", f.self
	f.signed = append(f.signed, o)
	return fmt.Appendf(nil, "%s|%s|%s|%d|%s", o.Type, o.Key, o.Ref, o.Epoch, o.Auth), nil
}

func (f *fakeFleet) Judge(_ context.Context, keys ...string) (map[string]fleet.Verdict, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]fleet.Verdict{}
	for _, k := range keys {
		if f.judge != nil {
			out[k] = f.judge(k)
		}
	}
	return out, nil
}

func (f *fakeFleet) Gate(_ context.Context, ref string, epoch uint64) (fleet.GateResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gate == nil {
		return fleet.GateResult{State: fleet.GatePass}, nil
	}
	return f.gate(ref, epoch), nil
}

func (f *fakeFleet) set(fn func()) { f.mu.Lock(); fn(); f.mu.Unlock() }

// validBy answers a valid object at key signed by signer, hashed over body.
func validBy(signer string, body []byte) fleet.Verdict {
	return fleet.Verdict{State: fleet.Valid, Obj: &fleet.Object{Signer: signer}, Hash: fleet.HashOf(body)}
}

// ownValid makes the fake judge every stored token of this node valid and its own.
func (e *env) ownValid(f *fakeFleet) {
	f.set(func() {
		f.judge = func(key string) fleet.Verdict {
			t, err := e.st.GetFleetToken(context.Background(), keyRef(key), 1, "claim")
			if err != nil {
				return fleet.Verdict{State: fleet.Absent}
			}
			return validBy(f.self, t.Body)
		}
	})
}

func keyRef(key string) string { return strings.Split(key, "/")[1] }

func (e *env) fleetRunner() (*Runner, *fakeFleet) {
	f := &fakeFleet{self: "node-a"}
	r := e.runner()
	r.SetFleet(f)
	return r, f
}

func (e *env) routed(ref string) bool {
	for _, c := range e.ag.callsOf(ref, "SetRoute") {
		if c.State != "" {
			return true
		}
	}
	return false
}

func (e *env) token(ref string, epoch int64, kind string) (store.FleetToken, bool) {
	e.t.Helper()
	t, err := e.st.GetFleetToken(context.Background(), ref, epoch, kind)
	if errors.Is(err, store.ErrNotFound) {
		return t, false
	}
	must(e.t, err)
	return t, true
}

func (e *env) hasAlert(ref, code string) bool {
	e.t.Helper()
	as, err := e.st.OpenAlerts(context.Background(), ref)
	must(e.t, err)
	for _, a := range as {
		if a.Code == code {
			return true
		}
	}
	return false
}

// waitsAt10f waits until create id waits after step 9 with its claim stored.
func (e *env) waitsAt10f(ref string, id int64) {
	e.t.Helper()
	e.wait(id, "waiting at 10f", func(op store.Operation) bool {
		_, ok := e.token(ref, 1, "claim")
		return op.Step == "9" && ok && op.State == "pending"
	})
	time.Sleep(50 * time.Millisecond) // several rounds of the wait
}

func TestFleetClaim_WaitsThenRoutes(t *testing.T) {
	e := newEnv(t)
	r, f := e.fleetRunner()
	ref, id := e.create()
	e.start(r)

	// Refusal: the claim is not read back valid (unread) — not routed.
	e.waitsAt10f(ref, id)
	if e.routed(ref) || e.op(id).Step != "9" {
		t.Fatalf("routed or past 10f with its claim unpublished: %+v", e.op(id))
	}
	tok, _ := e.token(ref, 1, "claim")
	if tok.PublishedAt != nil || e.project(ref).OwnerEpoch != 0 {
		t.Fatalf("claim published or owner_epoch set before the claim was read valid")
	}
	if len(f.signed) != 1 || f.signed[0].Kind != fleet.KindCreate || f.signed[0].Key != fleet.ProjectKey(fleet.TypeClaim, ref, 1) {
		t.Fatalf("signed %+v", f.signed)
	}
	// Garbage at the key decides nothing either.
	f.set(func() { f.judge = func(string) fleet.Verdict { return fleet.Verdict{State: fleet.Invalid} } })
	time.Sleep(30 * time.Millisecond)
	if e.routed(ref) {
		t.Fatal("routed on an invalid claim")
	}

	// Control: read back valid and its own — published, epoch 1, routed.
	e.ownValid(f)
	e.waitState(id, "done")
	if !e.routed(ref) || e.project(ref).State != "active" || e.project(ref).OwnerEpoch != 1 {
		t.Fatalf("not active and routed at epoch 1: %+v", e.project(ref))
	}
	if tok, _ := e.token(ref, 1, "claim"); tok.PublishedAt == nil {
		t.Fatal("claim not marked published")
	}
	if len(f.signed) != 1 {
		t.Fatalf("claim signed again: %d", len(f.signed))
	}
}

func TestFleetClaim_NoFleet(t *testing.T) {
	e := newEnv(t)
	ref, id := e.create()
	e.start(e.runner())
	e.waitState(id, "done")
	if _, ok := e.token(ref, 1, "claim"); ok || e.project(ref).OwnerEpoch != 0 {
		t.Fatal("a node in no fleet stored a claim")
	}
	wantSeq(t, e.steps(id), []string{"2", "3", "4a", "4", "6", "7", "7a", "8", "9", "10f", "11", "12"})
}

func TestFleetClaim_GateAfterClaim(t *testing.T) {
	for _, c := range []struct {
		name  string
		gate  fleet.GateResult
		state string // the create's end; "" waits
		code  string
	}{
		{"own declaration fences", fleet.GateResult{State: fleet.GateFence, Cause: fleet.LostKey("node-a")}, "failed", "fenced"},
		{"unread waits", fleet.GateResult{State: fleet.GateWait, Cause: fleet.LostKey("node-a")}, "", ""},
		{"pass routes", fleet.GateResult{State: fleet.GatePass}, "done", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			r, f := e.fleetRunner()
			e.ownValid(f)
			f.set(func() { f.gate = func(string, uint64) fleet.GateResult { return c.gate } })
			ref, id := e.create()
			e.start(r)
			if c.state == "" {
				e.waitsAt10f(ref, id)
				if e.routed(ref) {
					t.Fatal("routed while the gate waits")
				}
				return
			}
			op := e.waitState(id, c.state)
			if got := e.routed(ref); got != (c.state == "done") {
				t.Fatalf("routed %v, create %s", got, c.state)
			}
			if c.code != "" && !strings.HasPrefix(op.LastError, c.code+":") {
				t.Fatalf("last_error %q", op.LastError)
			}
		})
	}
}

func TestFleetClaim_RefTaken(t *testing.T) {
	for _, c := range []struct {
		name   string
		taken  bool
		signer string
	}{{"another node", true, "node-b"}, {"own key, other bytes", true, "node-a"}, {"own claim", false, ""}} {
		taken := c.taken
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			r, f := e.fleetRunner()
			if taken {
				f.set(func() { f.judge = func(string) fleet.Verdict { return validBy(c.signer, []byte("theirs")) } })
			} else {
				e.ownValid(f)
			}
			ref, id := e.create()
			e.start(r)
			if !taken {
				e.waitState(id, "done")
				if e.project(ref).State != "active" {
					t.Fatalf("own claim: %s", e.project(ref).State)
				}
				return
			}
			op := e.waitState(id, "aborted")
			if !strings.HasPrefix(op.LastError, "ref_taken:") {
				t.Fatalf("last_error %q", op.LastError)
			}
			if e.project(ref).State != "aborted" || e.routed(ref) {
				t.Fatalf("project %s, routed %v", e.project(ref).State, e.routed(ref))
			}
			for _, k := range []string{"claim", "tomb"} {
				if _, ok := e.token(ref, 1, k); ok {
					t.Fatalf("a %s token is left", k)
				}
			}
			pend, err := e.st.PendingFleetTokens(context.Background())
			must(t, err)
			if len(pend) != 0 {
				t.Fatalf("pending %+v", pend)
			}
		})
	}
}

func TestFleetTomb_InDeletedTransaction(t *testing.T) {
	e := newEnv(t)
	r, f := e.fleetRunner()
	e.ownValid(f)
	active := func() string {
		ref, id := e.create()
		stop := e.start(r)
		e.waitState(id, "done")
		stop()
		return ref
	}

	// Refusal: a delete that fails before D5 leaves no tombstone.
	ref := active()
	e.ag.setErr(failOn("StopCluster"))
	del, err := r.Submit(context.Background(), "delete", ref, nil)
	must(t, err)
	stop := e.start(r)
	e.waitState(del, "failed")
	stop()
	if _, ok := e.token(ref, 1, "tomb"); ok || e.hasAlert(ref, "fleet-tomb-unpublished") {
		t.Fatal("a failed delete left a tombstone")
	}

	// Control: a delete that completes leaves one, its alert and the note.
	e.ag.setErr(nil)
	ref2 := active()
	e.start(r)
	del2, _ := e.deleted(r, ref2)
	tomb, ok := e.token(ref2, 1, "tomb")
	if !ok || tomb.PublishedAt != nil || e.project(ref2).State != "deleted" {
		t.Fatalf("no unpublished tombstone (%v) or project %s", ok, e.project(ref2).State)
	}
	claim, _ := e.token(ref2, 1, "claim")
	last := f.signed[len(f.signed)-1]
	if last.Type != fleet.TypeTomb || last.Epoch != 1 || last.Auth != fleet.HashOf(claim.Body) {
		t.Fatalf("tombstone signed as %+v", last)
	}
	if !e.hasAlert(ref2, "fleet-tomb-unpublished") {
		t.Fatal("no fleet-tomb-unpublished alert")
	}
	if got := e.resultOf(del2)["fleet"]; got != fleetDeleted {
		t.Fatalf("result fleet %q", got)
	}
	// A resumed D5 or C7 takes the stored tombstone: never a second signature.
	n := len(f.signed)
	x := &job{r: r, op: store.Operation{Ref: ref2, Kind: "delete"}}
	again, err := x.fleetTomb(context.Background(), e.project(ref2))
	must(t, err)
	if again == nil || string(again.Body) != string(tomb.Body) || len(f.signed) != n {
		t.Fatalf("tombstone signed again (%d signatures)", len(f.signed)-n)
	}
}

func TestAbort_TombWheneverAClaimToken(t *testing.T) {
	for _, c := range []struct {
		name      string
		fleet     bool
		published bool
	}{
		{"unpublished claim", true, false},
		{"published claim", true, true},
		{"no claim token", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			r := e.runner()
			var f *fakeFleet
			if c.fleet {
				r, f = e.fleetRunner()
				if c.published {
					e.ownValid(f)
					f.set(func() {
						f.gate = func(string, uint64) fleet.GateResult { return fleet.GateResult{State: fleet.GateWait} }
					})
				}
			}
			ref, id := e.create()
			if c.fleet { // a create on a node in no fleet is aborted before it starts
				stop := e.start(r)
				e.waitsAt10f(ref, id)
				stop()
			}
			if c.published {
				if tok, _ := e.token(ref, 1, "claim"); tok.PublishedAt == nil {
					t.Fatal("claim not published")
				}
			}
			_, err := r.Abort(context.Background(), ref)
			must(t, err)
			e.start(r)
			e.waitState(id, "aborted")
			tomb, ok := e.token(ref, 1, "tomb")
			if ok != c.fleet {
				t.Fatalf("tombstone stored %v", ok)
			}
			if ok {
				claim, _ := e.token(ref, 1, "claim")
				pend, err := e.st.PendingFleetTokens(context.Background())
				must(t, err)
				var kinds []string
				for _, p := range pend {
					kinds = append(kinds, p.Kind)
				}
				want := []string{"claim", "tomb"}
				if c.published {
					want = []string{"tomb"}
				}
				wantSeq(t, kinds, want)
				if !strings.Contains(string(tomb.Body), fleet.HashOf(claim.Body).String()) {
					t.Fatal("the tombstone does not name its claim")
				}
			}
		})
	}
}

func TestFleetGate_Step(t *testing.T) {
	e := newEnv(t)
	r, f := e.fleetRunner()
	ref := e.active()
	ctx := context.Background()
	x := &job{r: r, op: store.Operation{Ref: ref, Kind: "restore"}}

	// owner_epoch 0: nothing asked.
	f.set(func() { f.gate = func(string, uint64) fleet.GateResult { panic("gate asked at epoch 0") } })
	must(t, x.fleetGate(ctx))
	must(t, e.st.SetOwnerEpoch(ctx, ref, 2))

	gate := func(g fleet.GateResult) error {
		f.set(func() {
			f.gate = func(_ string, epoch uint64) fleet.GateResult {
				if epoch != 2 {
					t.Errorf("gate at epoch %d", epoch)
				}
				return g
			}
		})
		return x.fleetGate(ctx)
	}
	isLater := func(err error) bool { var l *later; return errors.As(err, &l) }
	unread := fleet.GateResult{State: fleet.GateWait, Cause: fleet.ProjectKey(fleet.TypeRelease, ref, 2)}
	own := fleet.GateResult{State: fleet.GateWait, Cause: "own-claim"}

	must(t, gate(fleet.GateResult{State: fleet.GatePass}))
	if err := gate(unread); !isLater(err) {
		t.Fatalf("unreadable ledger: %v", err)
	}
	if err := gate(own); !isLater(err) {
		t.Fatalf("own claim: %v", err)
	}
	// The operator's recheck mark passes the unread wait, not the own claim's.
	must(t, e.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 2, Kind: "recheck", Body: []byte("1")}))
	must(t, gate(unread))
	if err := gate(own); !isLater(err) {
		t.Fatalf("own claim with a recheck mark: %v", err)
	}
	// A mark of another epoch passes nothing.
	must(t, e.st.DeleteFleetToken(ctx, ref, 2, "recheck"))
	must(t, e.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 1, Kind: "recheck", Body: []byte("1")}))
	if err := gate(unread); !isLater(err) {
		t.Fatalf("a mark of another epoch passed: %v", err)
	}

	if err := gate(fleet.GateResult{State: fleet.GateForeign}); code(err) != "foreign_claim" || e.project(ref).State != "active" {
		t.Fatalf("foreign: %v, %s", err, e.project(ref).State)
	}
	if err := gate(fleet.GateResult{State: fleet.GateFence, Cause: fleet.ProjectKey(fleet.TypeRelease, ref, 2)}); code(err) != "fenced" {
		t.Fatalf("fence: %v", err)
	}
	if e.project(ref).State != "fenced" || !e.hasAlert(ref, "fenced") {
		t.Fatalf("not fenced: %s", e.project(ref).State)
	}
	ops, err := e.st.ListOperations(ctx, ref)
	must(t, err)
	if ops[0].Kind != "fence" || ops[0].State != "pending" {
		t.Fatalf("no queued fence: %+v", ops[0])
	}
}
