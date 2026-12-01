package agent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/routes"
)

// ───────── helpers (prefix ks) ─────────

// ksSource is a key source whose answer the test changes; before, when set,
// runs at the start of every call (the moment a writer asks).
type ksSource struct {
	mu     sync.Mutex
	keys   []jwtx.Key
	err    error
	calls  int
	before func()
}

func (k *ksSource) get(ctx context.Context, ref string) ([]jwtx.Key, error) {
	k.mu.Lock()
	before := k.before
	k.mu.Unlock()
	if before != nil {
		before()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls++
	return slices.Clone(k.keys), k.err
}

func (k *ksSource) set(keys []jwtx.Key) { k.mu.Lock(); k.keys = keys; k.mu.Unlock() }

// ksRotated is keys with its service_role key replaced by a new one.
func ksRotated(t testing.TB, keys []jwtx.Key) []jwtx.Key {
	t.Helper()
	priv, kid, err := jwtx.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	out := slices.Clone(keys)
	for i, k := range out {
		if k.Class == "service_role" {
			out[i] = jwtx.Key{KID: kid, Class: "service_role", Pub: &priv.PublicKey}
		}
	}
	return out
}

func ksServiceKID(keys []jwtx.Key) string {
	for _, k := range keys {
		if k.Class == "service_role" {
			return k.KID
		}
	}
	return ""
}

// ksAgent is prAgent with a key source holding the spec's keys, the start
// time of every container an hour ago, and PostgREST running.
func ksAgent(t *testing.T, i int) (*Agent, *fakeHost, Spec, *ksSource, *time.Time) {
	t.Helper()
	a, f, s := prAgent(t, i)
	src := &ksSource{keys: s.Keys}
	a.SetKeySource(src.get)
	at := time.Now().Add(-time.Hour)
	t.Cleanup(swap(&containerStarted, func(context.Context, string) (time.Time, error) { return at, nil }))
	prRunning(t, a, f, s)
	return a, f, s, src, &at
}

// ksFileKIDs is the service_role kid of ref's key-set file on disk.
func ksFileKID(t testing.TB, a *Agent, ref string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(a.postgrestDir(ref), postgrestKeys))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := jwtx.ParseJWKS(b, "issuer")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 {
		t.Fatalf("key set holds %d keys", len(keys))
	}
	return keys[1].KID // anon, service_role, issuer: the source's order
}

func ksKills(f *fakeHost) int { return len(f.argv("kill")) }

func ksOwed(a *Agent, ref string) bool {
	ks := a.keys()
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.owed[ref]
}

func ksRoute(t testing.TB, a *Agent, s Spec, state string) {
	t.Helper()
	r := a.RouteFor(s, state)
	if _, err := a.SetRoute(context.Background(), s.Ref, &r); err != nil {
		t.Fatal(err)
	}
}

func ksSync(t testing.TB, a *Agent, ref string, want KeySetOutcome) {
	t.Helper()
	got, err := a.SyncKeySet(context.Background(), ref)
	if err != nil || got != want {
		t.Fatalf("SyncKeySet = %q, %v; want %q", got, err, want)
	}
}

func ksRouteKID(t testing.TB, a *Agent, ref string) (kid, state string) {
	t.Helper()
	p := prReadRoutes(t, a).Projects[ref]
	for _, k := range p.Keys {
		if k.Class == "service_role" {
			return k.KID, p.State
		}
	}
	return "", p.State
}

// ───────── the route file ─────────

func TestSetRoute_KeysFromTheSource_UnderTheLock(t *testing.T) {
	a, _, s, src, _ := ksAgent(t, 21)
	stale := a.RouteFor(s, "active") // built from the specification read before the rotation
	newer := ksRotated(t, s.Keys)
	src.set(newer)
	// Asked while the route file's lock is held: a write that waits behind
	// it is not done when the source is asked.
	held := make(chan bool, 1)
	src.before = func() {
		ok := routeMu.TryLock()
		if ok {
			routeMu.Unlock()
		}
		held <- !ok
	}
	if _, err := a.SetRoute(context.Background(), s.Ref, &stale); err != nil {
		t.Fatal(err)
	}
	if !<-held {
		t.Fatal("the source was asked outside the route file's lock")
	}
	if kid, state := ksRouteKID(t, a, s.Ref); kid != ksServiceKID(newer) || state != "active" {
		t.Fatalf("route entry %s %s, want the store's key %s (stale %s)", kid, state, ksServiceKID(newer), ksServiceKID(s.Keys))
	}
	if stale.Keys[1].KID != ksServiceKID(s.Keys) {
		t.Fatal("the caller's entry was changed")
	}
}

func TestSetRoute_SourceError_FailsTheWrite(t *testing.T) {
	a, _, s, src, _ := ksAgent(t, 22)
	ksRoute(t, a, s, "draining")
	before := prReadRoutes(t, a)
	src.err = errors.New("store down")
	r := a.RouteFor(s, "active")
	if _, err := a.SetRoute(context.Background(), s.Ref, &r); err == nil || !strings.Contains(err.Error(), "store down") {
		t.Fatalf("SetRoute with a failing source: %v", err)
	}
	if after := prReadRoutes(t, a); after.Generation != before.Generation || after.Projects[s.Ref].State != "draining" {
		t.Fatalf("the file changed: %+v", after.Projects[s.Ref])
	}
	// A removal needs no keys.
	if _, err := a.SetRoute(context.Background(), s.Ref, nil); err != nil {
		t.Fatalf("removal with a failing source: %v", err)
	}
}

func TestSetRoute_NoSource_AsBuilt(t *testing.T) {
	a, _, s := prAgent(t, 23)
	r := a.RouteFor(s, "draining")
	if _, err := a.SetRoute(context.Background(), s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	if kid, _ := ksRouteKID(t, a, s.Ref); kid != ksServiceKID(s.Keys) {
		t.Fatalf("route key %s, want the specification's %s", kid, ksServiceKID(s.Keys))
	}
	if _, _, err := a.SwapRouteKeys(context.Background(), s.Ref); err == nil {
		t.Fatal("a swap without a source")
	}
	if _, err := a.SyncKeySet(context.Background(), s.Ref); err == nil {
		t.Fatal("a key-set sync without a source")
	}
}

func TestSwapRouteKeys_StateUntouched_NoEntryNoWrite_EqualNoWrite(t *testing.T) {
	a, _, s, src, _ := ksAgent(t, 24)
	ctx := context.Background()
	// No entry: nothing written.
	gen, changed, err := a.SwapRouteKeys(ctx, s.Ref)
	if err != nil || changed {
		t.Fatalf("no entry: %d %v %v", gen, changed, err)
	}
	if _, err := os.Stat(prRoutePath(a)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a swap of no entry wrote the file: %v", err)
	}
	for _, state := range []string{"draining", "active", "stopped", "asleep"} {
		ksRoute(t, a, s, state)
		before := prReadRoutes(t, a)
		// Equal keys: nothing written.
		if g, changed, err := a.SwapRouteKeys(ctx, s.Ref); err != nil || changed || g != before.Generation {
			t.Fatalf("%s, equal keys: %d %v %v", state, g, changed, err)
		}
		if prReadRoutes(t, a).Generation != before.Generation {
			t.Fatalf("%s: equal keys rewrote the file", state)
		}
		newer := ksRotated(t, s.Keys)
		src.set(newer)
		a.SetContainmentFailed(true) // a swap is no activation: also while not contained
		g, changed, err := a.SwapRouteKeys(ctx, s.Ref)
		a.SetContainmentFailed(false)
		if err != nil || !changed || g != before.Generation+1 {
			t.Fatalf("%s, new keys: %d %v %v", state, g, changed, err)
		}
		after := prReadRoutes(t, a)
		got := after.Projects[s.Ref]
		want := before.Projects[s.Ref]
		want.Keys = routeKeys(newer)
		if kid, st := ksRouteKID(t, a, s.Ref); kid != ksServiceKID(newer) || st != state {
			t.Fatalf("%s: entry %s %s", state, kid, st)
		}
		if !routesEqual(got, want) {
			t.Fatalf("%s: a member other than the keys changed:\n%+v\nwant\n%+v", state, got, want)
		}
		src.set(s.Keys)
		ksRoute(t, a, s, "draining")
	}
}

func routesEqual(a, b routes.Project) bool {
	x, _ := (routes.File{Generation: 1, Domain: "d.test", Projects: map[string]routes.Project{"r": a}}).Marshal()
	y, _ := (routes.File{Generation: 1, Domain: "d.test", Projects: map[string]routes.Project{"r": b}}).Marshal()
	return string(x) == string(y)
}

// ───────── the key set ─────────

func TestSyncKeySet_RendersFromTheSourceUnderItsLock(t *testing.T) {
	a, _, s, src, _ := ksAgent(t, 25)
	ctx := context.Background()
	newer := ksRotated(t, s.Keys)
	// Each writer read the store before the rotation (its specification
	// holds the older keys) and writes after the rotation took the lock.
	writers := map[string]func(Spec) error{
		"ensure":          func(st Spec) error { return a.EnsurePostgREST(ctx, st) },
		"a restore's end": func(st Spec) error { return a.EnsurePostgREST(ctx, st) },
		"second rotation": func(Spec) error { _, err := a.SyncKeySet(ctx, s.Ref); return err },
	}
	for name, write := range writers {
		src.set(s.Keys)
		if _, err := a.SyncKeySet(ctx, s.Ref); err != nil {
			t.Fatal(err)
		}
		stale := s // read before the rotation
		// The rotation commits while the writer is about to ask the source:
		// whoever holds the lock asks then, never earlier.
		src.before = func() { src.set(newer) }
		if err := write(stale); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		src.before = nil
		if got := ksFileKID(t, a, s.Ref); got != ksServiceKID(newer) {
			t.Fatalf("%s wrote the older set (%s), want %s", name, got, ksServiceKID(newer))
		}
		// A rotation's own sync after it does not write the older set back.
		if _, err := a.SyncKeySet(ctx, s.Ref); err != nil {
			t.Fatal(err)
		}
		if got := ksFileKID(t, a, s.Ref); got != ksServiceKID(newer) {
			t.Fatalf("after %s: %s", name, got)
		}
	}
	// The lock is the key-set lock: a sync waits for a rendering that holds it.
	ks := a.keys()
	ks.mu.Lock()
	done := make(chan struct{})
	go func() { a.SyncKeySet(ctx, s.Ref); close(done) }()
	select {
	case <-done:
		t.Fatal("SyncKeySet ran while the key-set lock was held")
	case <-time.After(100 * time.Millisecond):
	}
	ks.mu.Unlock()
	<-done
}

func TestSyncKeySet_SignalsOnlyWhereTheRuleAllows(t *testing.T) {
	a, f, s, src, at := ksAgent(t, 26)
	ksRoute(t, a, s, "active")
	rotate := func() { src.set(ksRotated(t, s.Keys)) }

	// All four conditions: the signal, and nothing owed after it.
	rotate()
	ksSync(t, a, s.Ref, KeySetDone)
	if ksKills(f) != 1 || ksOwed(a, s.Ref) {
		t.Fatalf("kills %d, owed %v", ksKills(f), ksOwed(a, s.Ref))
	}
	if k := f.argv("kill")[0]; !slices.Equal(k, []string{"kill", "-s", "SIGUSR2", "--", "postgrest-" + s.Ref}) {
		t.Fatalf("signal %q", k)
	}
	if c := f.ctrs["postgrest-"+s.Ref]; !c.Running {
		t.Fatal("the signal stopped the container")
	}

	missing := map[string]struct{ set, reset func() }{
		"route draining": {func() { ksRoute(t, a, s, "draining") }, func() { ksRoute(t, a, s, "active") }},
		"route absent":   {func() { a.SetRoute(context.Background(), s.Ref, nil) }, func() { ksRoute(t, a, s, "active") }},
		"started 2s ago": {func() { *at = time.Now().Add(-2 * time.Second) }, func() { *at = time.Now().Add(-time.Hour) }},
		"not contained":  {func() { a.SetContainmentFailed(true) }, func() { a.SetContainmentFailed(false) }},
	}
	for name, m := range missing {
		m.set()
		rotate()
		kills := ksKills(f)
		ksSync(t, a, s.Ref, KeySetOwed)
		ksSync(t, a, s.Ref, KeySetOwed) // repeated: still owed, still not sent
		if ksKills(f) != kills || !ksOwed(a, s.Ref) {
			t.Fatalf("%s: kills %d→%d, owed %v", name, kills, ksKills(f), ksOwed(a, s.Ref))
		}
		m.reset()
		ksSync(t, a, s.Ref, KeySetDone) // the control: the condition back, the owed signal goes
		if ksKills(f) != kills+1 || ksOwed(a, s.Ref) {
			t.Fatalf("%s, restored: kills %d, owed %v", name, ksKills(f), ksOwed(a, s.Ref))
		}
	}

	// No container: skipped, nothing sent, nothing owed, nothing rendered.
	rotate()
	a.OweKeySetSignal(s.Ref)
	if err := a.StopPostgREST(context.Background(), s.Ref); err != nil {
		t.Fatal(err)
	}
	before := ksFileKID(t, a, s.Ref)
	kills := ksKills(f)
	ksSync(t, a, s.Ref, KeySetNoService)
	if ksKills(f) != kills || ksOwed(a, s.Ref) || ksFileKID(t, a, s.Ref) != before {
		t.Fatalf("no container: kills %d→%d, owed %v", kills, ksKills(f), ksOwed(a, s.Ref))
	}
}

func TestSyncKeySet_OwedWhileDraining_SentWhenActive(t *testing.T) {
	a, f, s, src, _ := ksAgent(t, 27)
	ksRoute(t, a, s, "draining") // an operation drained it
	src.set(ksRotated(t, s.Keys))
	ksSync(t, a, s.Ref, KeySetOwed)
	// The operation ends without re-creating the container; the route
	// returns to active by adoption.
	id := f.ctrs["postgrest-"+s.Ref].ID
	if err := a.EnsurePostgREST(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if f.ctrs["postgrest-"+s.Ref].ID != id {
		t.Fatal("the container was re-created")
	}
	ksRoute(t, a, s, "active")
	ksSync(t, a, s.Ref, KeySetDone) // the file equals the store: the owed signal is sent
	ksSync(t, a, s.Ref, KeySetUnchanged)
	if ksKills(f) != 1 {
		t.Fatalf("%d signals, want 1", ksKills(f))
	}
}

func TestEnsurePostgREST_AdoptAfterReplace_Owes(t *testing.T) {
	ctx := context.Background()
	t.Run("replace then adopt owes", func(t *testing.T) {
		a, f, s, src, _ := ksAgent(t, 28)
		id := f.ctrs["postgrest-"+s.Ref].ID
		src.set(ksRotated(t, s.Keys))
		if err := a.EnsurePostgREST(ctx, s); err != nil {
			t.Fatal(err)
		}
		if f.ctrs["postgrest-"+s.Ref].ID != id || !ksOwed(a, s.Ref) {
			t.Fatalf("adopted %v, owed %v", f.ctrs["postgrest-"+s.Ref].ID == id, ksOwed(a, s.Ref))
		}
		ksRoute(t, a, s, "active")
		ksSync(t, a, s.Ref, KeySetDone)
	})
	t.Run("equal bytes then adopt owes nothing", func(t *testing.T) {
		a, _, s, _, _ := ksAgent(t, 29)
		if err := a.EnsurePostgREST(ctx, s); err != nil {
			t.Fatal(err)
		}
		if ksOwed(a, s.Ref) {
			t.Fatal("a rendering of equal bytes owed a signal")
		}
	})
	t.Run("create and start owe nothing", func(t *testing.T) {
		a, f, s, src, _ := ksAgent(t, 30)
		if ksOwed(a, s.Ref) {
			t.Fatal("owed after the first create and start")
		}
		src.set(ksRotated(t, s.Keys))
		f.ctrs["postgrest-"+s.Ref].Running = false // stopped: not adoptable, made again
		if err := a.EnsurePostgREST(ctx, s); err != nil {
			t.Fatal(err)
		}
		if ksOwed(a, s.Ref) {
			t.Fatal("owed after a create and start that read the new file")
		}
	})
	t.Run("replaced while the start is in flight stays owed", func(t *testing.T) {
		a, f, s, src, _ := ksAgent(t, 31)
		f.ctrs["postgrest-"+s.Ref].Running = false
		newer := ksRotated(t, s.Keys)
		f.before = func(args []string) {
			if args[0] == "start" {
				f.before = nil
				src.set(newer)
				if _, err := a.SyncKeySet(ctx, s.Ref); err != nil {
					t.Error(err)
				}
			}
		}
		if err := a.EnsurePostgREST(ctx, s); err != nil {
			t.Fatal(err)
		}
		if !ksOwed(a, s.Ref) {
			t.Fatal("a replacement during the start was cleared by it")
		}
	})
}

func TestOweKeySetSignal_MarksAndIsClearedOnlyByDeliveryStartOrAbsence(t *testing.T) {
	ctx := context.Background()
	a, f, s, _, _ := ksAgent(t, 32)
	a.OweKeySetSignal(s.Ref)
	if !ksOwed(a, s.Ref) {
		t.Fatal("not marked")
	}
	// Not cleared by an adoption, a route write, a swap or an unchanged file.
	if err := a.EnsurePostgREST(ctx, s); err != nil {
		t.Fatal(err)
	}
	ksRoute(t, a, s, "draining")
	a.SwapRouteKeys(ctx, s.Ref)
	ksSync(t, a, s.Ref, KeySetOwed)
	if !ksOwed(a, s.Ref) {
		t.Fatal("cleared by something other than delivery, start or absence")
	}
	// Delivery.
	ksRoute(t, a, s, "active")
	ksSync(t, a, s.Ref, KeySetDone)
	if ksOwed(a, s.Ref) {
		t.Fatal("still owed after delivery")
	}
	// A start.
	a.OweKeySetSignal(s.Ref)
	f.ctrs["postgrest-"+s.Ref].Running = false
	if err := a.EnsurePostgREST(ctx, s); err != nil {
		t.Fatal(err)
	}
	if ksOwed(a, s.Ref) {
		t.Fatal("still owed after a start")
	}
	// Absence.
	a.OweKeySetSignal(s.Ref)
	if err := a.StopPostgREST(ctx, s.Ref); err != nil {
		t.Fatal(err)
	}
	ksSync(t, a, s.Ref, KeySetNoService)
	if ksOwed(a, s.Ref) {
		t.Fatal("still owed without a container")
	}
	// Another project's mark is its own.
	a.OweKeySetSignal(prRef(99))
	if !ksOwed(a, prRef(99)) || ksOwed(a, s.Ref) {
		t.Fatal("marks are not per project")
	}
}

func TestSyncKeySet_UnchangedAndNothingOwed_SendsNothing(t *testing.T) {
	a, f, s, _, _ := ksAgent(t, 33)
	ksRoute(t, a, s, "active")
	f.resetLog()
	ksSync(t, a, s.Ref, KeySetUnchanged)
	ksSync(t, a, s.Ref, KeySetUnchanged)
	for _, c := range f.calls() {
		if strings.HasPrefix(c, "write ") || strings.HasPrefix(c, "docker kill") {
			t.Fatalf("an unchanged sync did %q", c)
		}
	}
}

func TestSyncKeySet_SignalFails_ErrorAndStillOwed(t *testing.T) {
	a, f, s, src, _ := ksAgent(t, 34)
	ksRoute(t, a, s, "active")
	src.set(ksRotated(t, s.Keys))
	f.onRun = func(args []string, _ []byte) (string, error, bool) {
		if args[0] == "kill" {
			return "", errors.New("docker: kill failed"), true
		}
		return "", nil, false
	}
	if o, err := a.SyncKeySet(context.Background(), s.Ref); err == nil || !strings.Contains(err.Error(), "kill failed") {
		t.Fatalf("a failed signal: %q, %v", o, err)
	}
	if !ksOwed(a, s.Ref) {
		t.Fatal("not owed after a failed signal")
	}
	f.onRun = nil
	ksSync(t, a, s.Ref, KeySetDone) // the next call signals again
	if ksKills(f) != 2 {
		t.Fatalf("%d signal attempts, want 2", ksKills(f))
	}
}

// ───────── an operation and a restore around a rotation ─────────

// TestInterleave_OperationOpenAtTheCommit_ItsRouteWriteCarriesTheNewKey: an
// operation read its project before the rotation's commit and writes the
// route after it — its write carries the store's key, at both files.
func TestInterleave_OperationOpenAtTheCommit_ItsRouteWriteCarriesTheNewKey(t *testing.T) {
	a, _, s, src, _ := ksAgent(t, 35)
	ctx := context.Background()
	ksRoute(t, a, s, "draining")
	opSpec := s // the operation's specification, read before the commit
	newer := ksRotated(t, s.Keys)
	src.set(newer) // the commit
	// The rotation's own steps: the swap and the sync, while the route is
	// drained by the operation.
	if _, _, err := a.SwapRouteKeys(ctx, s.Ref); err != nil {
		t.Fatal(err)
	}
	ksSync(t, a, s.Ref, KeySetOwed)
	// The operation's last steps, from its stale specification.
	if err := a.EnsurePostgREST(ctx, opSpec); err != nil {
		t.Fatal(err)
	}
	r := a.RouteFor(opSpec, "active")
	if _, err := a.SetRoute(ctx, s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	if kid, _ := ksRouteKID(t, a, s.Ref); kid != ksServiceKID(newer) {
		t.Fatalf("the operation's route write carries %s, want %s", kid, ksServiceKID(newer))
	}
	if kid := ksFileKID(t, a, s.Ref); kid != ksServiceKID(newer) {
		t.Fatalf("the key set holds %s", kid)
	}
	ksSync(t, a, s.Ref, KeySetDone) // the owed signal, now that the route is active
}

// TestRestore_LastStepAfterTheCommit_RendersTheNewKey: a restore parked on
// the project ends after the rotation's commit; its last step (the REST
// service ensured, the route made active, both from the specification it
// built earlier) renders the new key.
func TestRestore_LastStepAfterTheCommit_RendersTheNewKey(t *testing.T) {
	a, f, s, src, _ := ksAgent(t, 36)
	ctx := context.Background()
	ksRoute(t, a, s, "draining")
	if err := a.StopPostgREST(ctx, s.Ref); err != nil { // a restore stops the service
		t.Fatal(err)
	}
	restoreSpec := s
	newer := ksRotated(t, s.Keys)
	src.set(newer)
	if _, _, err := a.SwapRouteKeys(ctx, s.Ref); err != nil {
		t.Fatal(err)
	}
	ksSync(t, a, s.Ref, KeySetNoService) // the rotation starts nothing
	if _, ok := f.ctrs["postgrest-"+s.Ref]; ok {
		t.Fatal("the rotation started the service")
	}
	if err := a.EnsurePostgREST(ctx, restoreSpec); err != nil {
		t.Fatal(err)
	}
	r := a.RouteFor(restoreSpec, "active")
	if _, err := a.SetRoute(ctx, s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	if kid := ksFileKID(t, a, s.Ref); kid != ksServiceKID(newer) {
		t.Fatalf("the restore rendered %s, want %s", kid, ksServiceKID(newer))
	}
	if kid, _ := ksRouteKID(t, a, s.Ref); kid != ksServiceKID(newer) {
		t.Fatalf("the restore's route carries %s", kid)
	}
	if ksOwed(a, s.Ref) {
		t.Fatal("owed after a start that read the new set")
	}
}

// TestReplaceRoute_KeysFromTheSource_StateKept: a rewrite of an entry by a
// writer that is not an operation (a service's switch) built from a
// specification read before a rotation carries the store's key, and keeps
// the entry's state — stopped and asleep included; without a source it
// carries the specification's (control).
func TestReplaceRoute_KeysFromTheSource_StateKept(t *testing.T) {
	a, _, s, src, _ := ksAgent(t, 37)
	ctx := context.Background()
	for _, state := range []string{"active", "stopped", "asleep"} {
		ksRoute(t, a, s, state)
		stale := a.RouteFor(s, state)
		newer := ksRotated(t, s.Keys)
		src.set(newer)
		if _, ok, err := a.ReplaceRoute(ctx, s.Ref, stale); err != nil || !ok {
			t.Fatalf("%s: %v %v", state, ok, err)
		}
		if kid, st := ksRouteKID(t, a, s.Ref); kid != ksServiceKID(newer) || st != state {
			t.Fatalf("%s: entry %s %s, want the store's key %s", state, kid, st, ksServiceKID(newer))
		}
		src.err = errors.New("store down")
		gen := prReadRoutes(t, a).Generation
		if _, ok, err := a.ReplaceRoute(ctx, s.Ref, stale); err == nil || ok || prReadRoutes(t, a).Generation != gen {
			t.Fatalf("%s: a failing source: %v %v", state, ok, err)
		}
		src.err = nil
		src.set(s.Keys)
	}
	b, _, sb := prAgent(t, 38)
	r := b.RouteFor(sb, "active")
	if _, err := b.SetRoute(ctx, sb.Ref, &r); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := b.ReplaceRoute(ctx, sb.Ref, r); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if kid, _ := ksRouteKID(t, b, sb.Ref); kid != ksServiceKID(sb.Keys) {
		t.Fatalf("control: without a source %s, want the specification's", kid)
	}
}

// TestSleeping_RotationWakesNothing_TheWakeServesTheNewKey: a project asleep
// (route asleep, no container) is rotated: the entry keeps "asleep" and takes
// the new key, the key set is skipped, no container is started or signalled;
// the wake, from a specification read before the rotation, renders the new
// key set and makes the route active with the new key, and owes nothing.
func TestSleeping_RotationWakesNothing_TheWakeServesTheNewKey(t *testing.T) {
	a, f, s, _ := wkAgent(t, 0)
	src := &ksSource{keys: s.Keys}
	a.SetKeySource(src.get)
	ctx := context.Background()
	if err := a.SleepPostgREST(ctx, s); err != nil {
		t.Fatal(err)
	}
	newer := ksRotated(t, s.Keys)
	src.set(newer)
	f.resetLog()
	if _, changed, err := a.SwapRouteKeys(ctx, s.Ref); err != nil || !changed {
		t.Fatalf("swap of a sleeping project: %v %v", changed, err)
	}
	ksSync(t, a, s.Ref, KeySetNoService)
	if m, w := f.mutations(), writesOf(f, 0); len(m) != 0 || !slices.Equal(w, []string{routeFile}) {
		t.Fatalf("the rotation of a sleeping project: calls %q, writes %q", m, w)
	}
	if kid, st := ksRouteKID(t, a, s.Ref); kid != ksServiceKID(newer) || st != "asleep" {
		t.Fatalf("entry %s %s, want the new key, asleep", kid, st)
	}
	if err := a.WakePostgREST(ctx, s); err != nil {
		t.Fatal(err)
	}
	if got := ksFileKID(t, a, s.Ref); got != ksServiceKID(newer) {
		t.Fatalf("the wake rendered %s, want %s", got, ksServiceKID(newer))
	}
	if kid, st := ksRouteKID(t, a, s.Ref); kid != ksServiceKID(newer) || st != "active" {
		t.Fatalf("after the wake: entry %s %s", kid, st)
	}
	if ksOwed(a, s.Ref) {
		t.Fatal("owed after the wake's start")
	}
}

// TestSwapRouteKeys_KeyOutsideItsBounds_NothingWritten: a stored key the
// gateway would refuse (it then ignores the whole file, every project's
// entry) is refused before the write.
func TestSwapRouteKeys_KeyOutsideItsBounds_NothingWritten(t *testing.T) {
	a, _, s, src, _ := ksAgent(t, 39)
	ksRoute(t, a, s, "active")
	gen := prReadRoutes(t, a).Generation
	small, err := rsa.GenerateKey(rand.Reader, 1024) // below the gateway's 2048 bits
	if err != nil {
		t.Fatal(err)
	}
	bad := slices.Clone(s.Keys)
	for i, k := range bad {
		if k.Class == "service_role" {
			bad[i] = jwtx.Key{KID: "small", Class: "service_role", Pub: &small.PublicKey}
		}
	}
	src.set(bad)
	if _, changed, err := a.SwapRouteKeys(context.Background(), s.Ref); err == nil || changed {
		t.Fatalf("a key outside its bounds: %v %v", changed, err)
	}
	if prReadRoutes(t, a).Generation != gen {
		t.Fatal("the route file was written")
	}
}

// TestEnsurePostgREST_RendersUnderTheKeySetLock: the ensure's rendering asks
// the source only while it holds the key-set lock, so it cannot write a set
// older than one a rotation's sync wrote meanwhile.
func TestEnsurePostgREST_RendersUnderTheKeySetLock(t *testing.T) {
	a, _, s, src, _ := ksAgent(t, 40)
	ks := a.keys()
	src.mu.Lock()
	calls := src.calls
	src.mu.Unlock()
	ks.mu.Lock()
	done := make(chan error, 1)
	go func() { done <- a.EnsurePostgREST(context.Background(), s) }()
	time.Sleep(100 * time.Millisecond)
	src.mu.Lock()
	asked := src.calls != calls
	src.mu.Unlock()
	ks.mu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if asked {
		t.Fatal("the ensure asked the key source while the key-set lock was held elsewhere")
	}
}

// TestSyncKeySet_ContainerNotRunning_OwedNoSignal: a container that exists
// but is not running is rendered for and stays owed; no signal is tried.
func TestSyncKeySet_ContainerNotRunning_OwedNoSignal(t *testing.T) {
	a, f, s, src, _ := ksAgent(t, 41)
	ksRoute(t, a, s, "active")
	src.set(ksRotated(t, s.Keys))
	f.mu.Lock()
	f.ctrs["postgrest-"+s.Ref].Running = false
	f.mu.Unlock()
	ksSync(t, a, s.Ref, KeySetOwed)
	if ksKills(f) != 0 || !ksOwed(a, s.Ref) {
		t.Fatalf("kills %d, owed %v", ksKills(f), ksOwed(a, s.Ref))
	}
}
