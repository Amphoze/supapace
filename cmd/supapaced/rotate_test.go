package main

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
)

// The real types have the capabilities the daemon asserts at use.
var (
	_ keyAgent  = (*agent.Agent)(nil)
	_ keyRunner = (*saga.Runner)(nil)
	_ rotStore  = (*store.Store)(nil)
	_           = interface {
		ChangeMemberRotating(context.Context, string, string, string, string, string) (adminapi.RotationOutcome, error)
		RotateServiceKey(context.Context, string) (adminapi.RotationOutcome, error)
	}(ops{})
)

// keyDB is the fakes' shared state: the stored service_role kid of each
// project (the store), and what is on disk — the gateway entry's kid and the
// key set's kid of each project, which outlive a daemon.
type keyDB struct {
	mu        sync.Mutex
	kids      map[string]string
	gw, set   map[string]string
	n         int
	commitErr error
}

func (k *keyDB) kid(ref string) string { k.mu.Lock(); defer k.mu.Unlock(); return k.kids[ref] }
func (k *keyDB) disk(ref string) (gw, set string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.gw[ref], k.set[ref]
}

// keyFake is the dashboard fake with the agent's key methods, on the rule
// of the real one: a signal only while contained, the container running and
// the route active; owed in memory.
type keyFake struct {
	*dashFake
	db       *keyDB
	km       sync.Mutex
	src      func(context.Context, string) ([]jwtx.Key, error)
	owed     map[string]bool
	signals  []string
	block    chan struct{} // set: SwapRouteKeys waits for it
	syncErr  error
	syncHold chan struct{} // set: SyncKeySet waits for it
	gwBehind bool          // set: the gateway serves a generation older than the swap's
}

// GatewayGeneration is the generation the gateway serves: the swap's (3), or
// an older one while gwBehind is set.
func (a *keyFake) GatewayGeneration(context.Context) (int64, error) {
	a.c.add("GatewayGeneration")
	a.km.Lock()
	defer a.km.Unlock()
	if a.gwBehind {
		return 2, nil
	}
	return 3, nil
}

func (a *keyFake) SetKeySource(f func(context.Context, string) ([]jwtx.Key, error)) {
	a.km.Lock()
	a.src = f
	a.km.Unlock()
}
func (a *keyFake) source(ctx context.Context, ref string) (string, error) {
	a.km.Lock()
	src := a.src
	a.km.Unlock()
	if src == nil {
		return "", errors.New("no source")
	}
	keys, err := src(ctx, ref)
	if err != nil || len(keys) != 1 {
		return "", fmt.Errorf("source: %v", err)
	}
	return keys[0].KID, nil
}
func (a *keyFake) SwapRouteKeys(ctx context.Context, ref string) (int64, bool, error) {
	a.c.add("SwapRouteKeys:" + ref)
	a.km.Lock()
	block := a.block
	a.km.Unlock()
	if block != nil {
		<-block // a step that does not return, whatever its context
	}
	if a.route(ref) == "" {
		return 0, false, nil
	}
	kid, err := a.source(ctx, ref)
	if err != nil {
		return 0, false, err
	}
	a.db.mu.Lock()
	defer a.db.mu.Unlock()
	changed := a.db.gw[ref] != kid
	a.db.gw[ref] = kid
	return 3, changed, nil
}
func (a *keyFake) SyncKeySet(ctx context.Context, ref string) (agent.KeySetOutcome, error) {
	a.c.add("SyncKeySet:" + ref)
	a.km.Lock()
	hold, syncErr := a.syncHold, a.syncErr
	a.km.Unlock()
	if hold != nil {
		<-hold
	}
	if syncErr != nil {
		return "", syncErr
	}
	a.mu.Lock()
	up := a.up["postgrest-"+ref]
	a.mu.Unlock()
	a.km.Lock()
	defer a.km.Unlock()
	if !up {
		delete(a.owed, ref)
		return agent.KeySetNoService, nil
	}
	a.km.Unlock()
	kid, err := a.source(ctx, ref)
	a.km.Lock()
	if err != nil {
		return "", err
	}
	a.db.mu.Lock()
	if a.db.set[ref] != kid {
		a.db.set[ref] = kid
		a.owed[ref] = true
	}
	a.db.mu.Unlock()
	switch {
	case !a.owed[ref]:
		return agent.KeySetUnchanged, nil
	case a.failed.Load() || a.route(ref) != "active":
		return agent.KeySetOwed, nil
	}
	a.signals = append(a.signals, ref)
	a.c.add("signal:" + ref)
	delete(a.owed, ref)
	return agent.KeySetDone, nil
}
func (a *keyFake) OweKeySetSignal(ref string) {
	a.c.add("OweKeySetSignal:" + ref)
	a.km.Lock()
	a.owed[ref] = true
	a.km.Unlock()
}
func (a *keyFake) isOwed(ref string) bool { a.km.Lock(); defer a.km.Unlock(); return a.owed[ref] }
func (a *keyFake) sent() []string         { a.km.Lock(); defer a.km.Unlock(); return slices.Clone(a.signals) }

// keyRunnerFake is the dashboard runner with the worker's key methods.
type keyRunnerFake struct {
	dashRunnerFake
	db        *keyDB
	failpoint func(string)
}

func (r keyRunnerFake) RouteKeys(_ context.Context, ref string) ([]jwtx.Key, error) {
	kid := r.db.kid(ref)
	if kid == "" {
		return nil, store.ErrNotFound
	}
	return []jwtx.Key{{KID: kid, Class: "service_role"}}, nil
}
func (r keyRunnerFake) NewRotation(_ context.Context, ref string) (store.Rotation, error) {
	r.c.add("NewRotation:" + ref)
	r.db.mu.Lock()
	defer r.db.mu.Unlock()
	if r.db.kids[ref] == "" {
		return store.Rotation{}, store.ErrNotFound
	}
	r.db.n++
	return store.Rotation{Ref: ref, DropKID: r.db.kids[ref], NewKey: store.KeyRow{Ref: ref, KID: fmt.Sprintf("k%d", r.db.n), Class: "service_role"}}, nil
}
func (r keyRunnerFake) Failpoint(name string) {
	if r.failpoint != nil {
		r.failpoint(name)
	}
}

// keyStore is the dashboard store with the rotation's commit.
type keyStore struct {
	*dashStore
	db *keyDB
}

func (s *keyStore) commit(r store.Rotation) error {
	s.db.mu.Lock()
	defer s.db.mu.Unlock()
	if s.db.commitErr != nil {
		return s.db.commitErr
	}
	if s.db.kids[r.Ref] != r.DropKID {
		return fmt.Errorf("%w: not the current key", store.ErrConflict)
	}
	s.db.kids[r.Ref] = r.NewKey.KID
	return nil
}
func (s *keyStore) RotateServiceKey(_ context.Context, r store.Rotation) error {
	s.c.add("RotateServiceKey:" + r.Ref)
	return s.commit(r)
}
func (s *keyStore) ChangeMemberRotating(_ context.Context, ref, iss, sub, from, to string, r store.Rotation) error {
	s.c.add("ChangeMemberRotating:" + ref + ":" + sub + ":" + from + "->" + to)
	return s.commit(r)
}

type keyWorld struct {
	*dashWorld
	db  *keyDB
	kag *keyFake
	krn keyRunnerFake
	kst *keyStore
}

func newKeyWorld(t *testing.T) *keyWorld {
	t.Helper()
	x := newDashWorld(t)
	k := &keyWorld{dashWorld: x, db: &keyDB{kids: map[string]string{}, gw: map[string]string{}, set: map[string]string{}}}
	k.kag = &keyFake{dashFake: x.dag, db: k.db, owed: map[string]bool{}}
	k.krn = keyRunnerFake{dashRunnerFake: x.drn, db: k.db}
	k.kst = &keyStore{dashStore: x.dst, db: k.db}
	k.wire()
	return k
}

// wire gives the daemon the key fakes, as boot leaves them and as connect
// returns them, and the key source as the constructor sets it.
func (k *keyWorld) wire() {
	d := k.d
	d.ag = k.kag
	d.st, d.rn = k.kst, k.krn
	d.connect = func(context.Context) (*backend, error) {
		k.c.add("connect")
		return k.keyBackend(), nil
	}
	d.be = k.keyBackend()
	d.setKeySource()
}

func (k *keyWorld) keyBackend() *backend {
	b := k.dashWorld.backend()
	b.st, b.rn = k.kst, k.krn
	return b
}

// project adds ref in state with a slice, its stored kid "k0-<ref>", and
// (running) its REST container up.
func (k *keyWorld) project(i int, state string, running bool) string {
	ref := refN(i)
	k.st.add(ref, state)
	k.st.mu.Lock()
	p := k.st.projects[ref]
	slice := i
	p.SubnetIndex = &slice
	k.st.projects[ref] = p
	k.st.mu.Unlock()
	k.db.mu.Lock()
	k.db.kids[ref] = "k0-" + ref
	k.db.mu.Unlock()
	k.kag.setUp("postgrest-"+ref, running)
	return ref
}

func (k *keyWorld) setRoute(ref, state string) {
	k.kag.mu.Lock()
	k.kag.routes[ref] = state
	k.kag.mu.Unlock()
}

// ───────── the admin request ─────────

func TestOps_Rotate_CommitThenSwapThenKeySet(t *testing.T) {
	ctx := context.Background()
	k := newKeyWorld(t)
	ref := k.project(1, "active", true)
	k.setRoute(ref, "active")
	o := ops{k.d}

	got, err := o.RotateServiceKey(ctx, ref)
	if err != nil || got.Gateway != "done" || got.Rest != "done" || got.Err != nil {
		t.Fatalf("outcome %+v, %v", got, err)
	}
	before(t, k.c, "NewRotation:"+ref, "RotateServiceKey:"+ref, "SwapRouteKeys:"+ref, "SyncKeySet:"+ref, "signal:"+ref)
	if gw, set := k.db.disk(ref); gw != k.db.kid(ref) || set != k.db.kid(ref) || gw == "k0-"+ref {
		t.Fatalf("on disk gateway %s, key set %s; stored %s", gw, set, k.db.kid(ref))
	}

	// The route held draining by an operation: owed, a 200's outcome.
	k.setRoute(ref, "draining")
	got, err = o.ChangeMemberRotating(ctx, ref, "https://issuer.test", "user-1", "owner", "")
	if err != nil || got.Gateway != "done" || got.Rest != string(agent.KeySetOwed) || got.Err != nil {
		t.Fatalf("owed: %+v, %v", got, err)
	}
	if k.c.index("ChangeMemberRotating:"+ref+":user-1:owner->") < 0 {
		t.Fatalf("the member change was not the commit: %q", k.c.all())
	}

	// No running service: skipped.
	k.kag.setUp("postgrest-"+ref, false)
	got, err = o.RotateServiceKey(ctx, ref)
	if err != nil || got.Rest != string(agent.KeySetNoService) || got.Err != nil {
		t.Fatalf("stopped: %+v, %v", got, err)
	}

	// A failure of step 3 after the commit: an outcome with Err, never an error.
	k.kag.setUp("postgrest-"+ref, true)
	k.kag.set(func() { k.kag.syncErr = errors.New("render failed") })
	kid := k.db.kid(ref)
	got, err = o.RotateServiceKey(ctx, ref)
	if err != nil || got.Gateway != "done" || got.Err == nil || !strings.Contains(got.Rest, "render failed") {
		t.Fatalf("step 3 failing: %+v, %v", got, err)
	}
	if k.db.kid(ref) == kid {
		t.Fatal("the commit did not stand")
	}
	k.kag.set(func() { k.kag.syncErr = nil })

	// A failed commit: an error, and nothing of steps 2 and 3.
	k.db.commitErr = fmt.Errorf("%w: raced", store.ErrConflict)
	n := k.c.count("SwapRouteKeys:" + ref)
	if _, err := o.RotateServiceKey(ctx, ref); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("failed commit: %v", err)
	}
	if k.c.count("SwapRouteKeys:"+ref) != n {
		t.Fatal("a failed commit swapped the gateway's keys")
	}
	k.db.commitErr = nil
	if _, err := o.RotateServiceKey(ctx, refN(9)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("no project: %v", err)
	}

	// A daemon whose agent cannot rotate: refused, nothing committed.
	k.d.ag = k.dag
	kid = k.db.kid(ref)
	if _, err := o.RotateServiceKey(ctx, ref); !errors.Is(err, store.ErrConflict) || !strings.Contains(err.Error(), rotationNotHere) {
		t.Fatalf("without the capability: %v", err)
	}
	if k.db.kid(ref) != kid {
		t.Fatal("committed without the capability")
	}
}

func TestRotate_Steps2And3_BoundedAt30s(t *testing.T) {
	ctx := context.Background()
	old := rotateMax
	rotateMax = 200 * time.Millisecond
	t.Cleanup(func() { rotateMax = old })
	if old != 30*time.Second {
		t.Fatalf("the bound is %v, want 30s", old)
	}
	k := newKeyWorld(t)
	ref := k.project(1, "active", true)
	k.setRoute(ref, "active")
	o := ops{k.d}
	// The gateway's swap does not return.
	k.kag.set(func() { k.kag.block = make(chan struct{}) })
	start := time.Now()
	got, err := o.RotateServiceKey(ctx, ref)
	if err != nil || got.Err == nil || !strings.Contains(got.Err.Error(), "gateway route entry did not return within") {
		t.Fatalf("swap hanging: %+v, %v", got, err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("returned after %v", took)
	}
	k.kag.set(func() { close(k.kag.block) })
	k.kag.set(func() { k.kag.block = nil })
	// The key set's rendering does not return.
	k.kag.set(func() { k.kag.syncHold = make(chan struct{}) })
	committed := k.db.kid(ref)
	got, err = o.RotateServiceKey(ctx, ref)
	if err != nil || got.Gateway != "done" || got.Err == nil || !strings.Contains(got.Err.Error(), "key set did not return within") {
		t.Fatalf("key set hanging: %+v, %v", got, err)
	}
	if k.db.kid(ref) == committed {
		t.Fatal("the commit of step 1 did not stand")
	}
	k.kag.set(func() { close(k.kag.syncHold) })
	k.kag.set(func() { k.kag.syncHold = nil })
	// Through the admin API: not in force, step "service-key rotation".
	k.kag.set(func() { k.kag.syncErr = errors.New("render failed") })
	rec := adminRotate(t, k, ref)
	if !strings.Contains(rec, `"code":"not_in_force"`) || !strings.Contains(rec, "service-key rotation") {
		t.Fatalf("admin answer %s", rec)
	}
}

// ───────── the converger ─────────

func TestConverge_Keys_EveryLiveProject(t *testing.T) {
	ctx := context.Background()
	k := newKeyWorld(t)
	act := k.project(1, "active", true)
	rst := k.project(2, "restarting", true)
	del := k.project(3, "deleting", true)
	stp := k.project(4, "active", false) // stopped: no container
	k.setRoute(act, "active")
	k.setRoute(rst, "draining")
	k.setRoute(del, "active")
	if err := k.d.keysConverger(ctx, true); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{act, rst, stp} {
		if k.c.index("OweKeySetSignal:"+ref) < 0 || k.c.index("SwapRouteKeys:"+ref) < 0 || k.c.index("SyncKeySet:"+ref) < 0 {
			t.Fatalf("live %s not converged: %q", ref, k.c.all())
		}
	}
	if k.c.index("OweKeySetSignal:"+del) >= 0 || k.c.index("SyncKeySet:"+del) >= 0 {
		t.Fatalf("a deleting project converged: %q", k.c.all())
	}
	// What the start owes: the active route's sent; the restarting one's kept.
	if s := k.kag.sent(); !slices.Equal(s, []string{act}) || !k.kag.isOwed(rst) {
		t.Fatalf("signals %v, restarting owed %v", s, k.kag.isOwed(rst))
	}
	// A later round with nothing replaced and nothing owed sends nothing.
	k.setRoute(rst, "active")
	must(t, k.d.keysConverger(ctx, false))
	must(t, k.d.keysConverger(ctx, false))
	if s := k.kag.sent(); !slices.Equal(s, []string{act, rst}) {
		t.Fatalf("signals %v", s)
	}
	if k.c.count("OweKeySetSignal:"+act) != 1 {
		t.Fatal("a later round owed again")
	}
	// The registered converger, through the round: the first round's flag.
	resetCalls(k.c)
	k.d.conv = k.d.convergers() // a new daemon value: the first round again
	k.d.ensureActive(ctx)
	if k.c.index("OweKeySetSignal:"+act) < 0 {
		t.Fatalf("the round did not run the converger as the first: %q", k.c.all())
	}
}

func TestConverge_Keys_NotContained_SwapAndRenderNoSignal(t *testing.T) {
	ctx := context.Background()
	k := newKeyWorld(t)
	ref := k.project(1, "active", true)
	k.setRoute(ref, "active")
	must(t, k.d.keysConverger(ctx, false))
	sent := len(k.kag.sent())
	k.db.mu.Lock()
	k.db.kids[ref] = "k-rotated"
	k.db.mu.Unlock()
	k.kag.failed.Store(true)
	k.d.ensureActive(ctx) // the convergers run before the containment check
	if gw, set := k.db.disk(ref); gw != "k-rotated" || set != "k-rotated" {
		t.Fatalf("not contained: gateway %s, key set %s", gw, set)
	}
	if len(k.kag.sent()) != sent || !k.kag.isOwed(ref) {
		t.Fatalf("not contained: signals %v, owed %v", k.kag.sent(), k.kag.isOwed(ref))
	}
	k.kag.failed.Store(false)
	k.d.ensureActive(ctx)
	if s := k.kag.sent(); len(s) != sent+1 || k.kag.isOwed(ref) {
		t.Fatalf("contained again: signals %v, owed %v", s, k.kag.isOwed(ref))
	}
}

// TestRotate_StoppedBetweenSwapAndKeySet_ConvergesAtStart: the rotation is
// stopped at rotate:after-swap; a new daemon (its first-round flag and the
// agent's owed marks gone, the files on disk kept) drains every route at
// its start, renders the key set in its first round and sends nothing, the
// adoption makes the route active, and the round after sends the owed
// signal. The same with the stop between the key set's rename and its
// signal: the file is new and the signal was never sent.
func TestRotate_StoppedBetweenSwapAndKeySet_ConvergesAtStart(t *testing.T) {
	for _, at := range []string{"after the swap", "after the rename"} {
		t.Run(at, func(t *testing.T) {
			ctx := context.Background()
			k := newKeyWorld(t)
			ref := k.project(1, "active", true)
			k.d.retryEvery = 50 * time.Millisecond
			stop := k.start()
			eventually(t, 5*time.Second, "adopted", func() bool { return k.ag.route(ref) == "active" })
			eventually(t, 5*time.Second, "the start's signal", func() bool { return len(k.kag.sent()) == 1 })
			stop()
			// A converger may outlive serve; the daemon value is rewired below.
			eventually(t, 5*time.Second, "the convergers at rest", k.d.conv.Idle)

			// The rotation, stopped.
			switch at {
			case "after the swap":
				k.krn.failpoint = func(string) { runtime.Goexit() }
				k.d.rn = k.krn
				got, _ := ops{k.d}.RotateServiceKey(ctx, ref)
				if got.Gateway != "done" || got.Err == nil {
					t.Fatalf("the stopped rotation: %+v", got)
				}
			case "after the rename":
				k.db.mu.Lock()
				k.db.kids[ref], k.db.gw[ref], k.db.set[ref] = "k-new", "k-new", "k-new"
				k.db.mu.Unlock()
			}
			if gw, set := k.db.disk(ref); gw != k.db.kid(ref) || (at == "after the swap" && set == k.db.kid(ref)) {
				t.Fatalf("at the stop: gateway %s, key set %s, stored %s", gw, set, k.db.kid(ref))
			}

			// A new daemon value: what lived in memory is gone.
			k.kag.km.Lock()
			k.kag.owed, k.kag.signals = map[string]bool{}, nil
			k.kag.km.Unlock()
			k.krn.failpoint = nil
			k.d.conv = k.d.convergers() // a new daemon value: the first round again
			k.wire()
			resetCalls(k.c)
			k.d.retryEvery = 50 * time.Millisecond
			k.start()
			eventually(t, 5*time.Second, "the owed signal", func() bool { return len(k.kag.sent()) == 1 })
			before(t, k.c, "DrainAllRoutes", "OweKeySetSignal:"+ref, "SyncKeySet:"+ref, "SetRoute:"+ref+":active", "signal:"+ref)
			if gw, set := k.db.disk(ref); gw != k.db.kid(ref) || set != k.db.kid(ref) {
				t.Fatalf("after the start: gateway %s, key set %s, stored %s", gw, set, k.db.kid(ref))
			}
		})
	}
}

// adminRotate sends the rotation through the admin API over the daemon's ops
// and returns the answer's body.
func adminRotate(t *testing.T, k *keyWorld, ref string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	adminapi.New(nil, secrets.KEK{}, k.d.adminOps(), k.d.cfg.Domain, k.d.p).ServeHTTP(rec,
		httptest.NewRequest("POST", "/v1/projects/"+ref+"/service-key/rotate", nil))
	return rec.Body.String()
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// resetCalls forgets the calls recorded so far.
func resetCalls(c *calls) { c.mu.Lock(); c.log = nil; c.mu.Unlock() }

// set changes the fake's settings under its lock: steps abandoned at the
// bound may still read them.
func (a *keyFake) set(f func()) { a.km.Lock(); f(); a.km.Unlock() }

// TestRotate_GatewayDone_OnlyOnceItServesTheSwap: "gateway: done" is
// answered only once the gateway serves the generation of the swap — before
// it, the gateway (which reads its route file once a second) still accepts
// the old key. A gateway that never gets there is a failure at the bound.
func TestRotate_GatewayDone_OnlyOnceItServesTheSwap(t *testing.T) {
	ctx := context.Background()
	old := rotateMax
	rotateMax = 300 * time.Millisecond
	t.Cleanup(func() { rotateMax = old })
	k := newKeyWorld(t)
	ref := k.project(1, "active", true)
	k.setRoute(ref, "active")
	o := ops{k.d}

	k.kag.set(func() { k.kag.gwBehind = true })
	got, err := o.RotateServiceKey(ctx, ref)
	if err != nil || got.Err == nil || got.Gateway == "done" || k.c.count("SyncKeySet:"+ref) != 0 {
		t.Fatalf("gateway behind: %+v, %v", got, err)
	}

	// The gateway catches up while the rotation waits: done, in order.
	rotateMax = 10 * time.Second
	resetCalls(k.c)
	go func() { time.Sleep(200 * time.Millisecond); k.kag.set(func() { k.kag.gwBehind = false }) }()
	got, err = o.RotateServiceKey(ctx, ref)
	if err != nil || got.Err != nil || got.Gateway != "done" || got.Rest != "done" {
		t.Fatalf("gateway catching up: %+v, %v", got, err)
	}
	before(t, k.c, "SwapRouteKeys:"+ref, "GatewayGeneration", "SyncKeySet:"+ref)
}

// TestConverge_Keys_ARoundCutByItsDeadlineResumesWhereItStopped: a round
// that ends in the middle of the list leaves the rest to the next, which
// begins with the project the cut one was taking, not at the head.
func TestConverge_Keys_ARoundCutByItsDeadlineResumesWhereItStopped(t *testing.T) {
	k := newKeyWorld(t)
	var refs []string
	for i := 1; i <= 3; i++ {
		refs = append(refs, k.project(i, "active", true))
		k.setRoute(refs[i-1], "active")
	}
	hold := make(chan struct{})
	k.kag.set(func() { k.kag.syncHold = hold })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); k.d.keysConverger(ctx, false) }()
	eventually(t, 5*time.Second, "the first project's key set", func() bool { return k.c.index("SyncKeySet:"+refs[0]) >= 0 })
	hold <- struct{}{}
	eventually(t, 5*time.Second, "the second project's key set", func() bool { return k.c.index("SyncKeySet:"+refs[1]) >= 0 })
	cancel() // the deadline, while the second is taken
	hold <- struct{}{}
	<-done
	if k.c.index("SwapRouteKeys:"+refs[2]) >= 0 {
		t.Fatalf("the round went on past its deadline: %q", k.c.all())
	}
	k.kag.set(func() { k.kag.syncHold = nil })
	resetCalls(k.c)
	must(t, k.d.keysConverger(context.Background(), false))
	var order []string
	for _, c := range k.c.all() {
		if r, ok := strings.CutPrefix(c, "SwapRouteKeys:"); ok {
			order = append(order, r)
		}
	}
	if want := []string{refs[1], refs[2], refs[0]}; !slices.Equal(order, want) {
		t.Fatalf("the next round's order %q, want %q", order, want)
	}
}

// TestConverge_Keys_AProjectCutFirstDoesNotHoldTheRestBehindIt: a project
// whose turn alone outlasts the deadline is cut at the head of its round;
// the next round begins after it, so the others are still taken.
func TestConverge_Keys_AProjectCutFirstDoesNotHoldTheRestBehindIt(t *testing.T) {
	k := newKeyWorld(t)
	var refs []string
	for i := 1; i <= 3; i++ {
		refs = append(refs, k.project(i, "active", true))
		k.setRoute(refs[i-1], "active")
	}
	k.d.keysAfter = refs[0] // the round begins with the second
	hold := make(chan struct{})
	k.kag.set(func() { k.kag.syncHold = hold })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); k.d.keysConverger(ctx, false) }()
	eventually(t, 5*time.Second, "the second project's key set", func() bool { return k.c.index("SyncKeySet:"+refs[1]) >= 0 })
	cancel() // the deadline, while the round's first is taken
	hold <- struct{}{}
	<-done
	k.kag.set(func() { k.kag.syncHold = nil })
	resetCalls(k.c)
	must(t, k.d.keysConverger(context.Background(), false))
	var order []string
	for _, c := range k.c.all() {
		if r, ok := strings.CutPrefix(c, "SwapRouteKeys:"); ok {
			order = append(order, r)
		}
	}
	if want := []string{refs[2], refs[0], refs[1]}; !slices.Equal(order, want) {
		t.Fatalf("the next round's order %q, want %q", order, want)
	}
}
