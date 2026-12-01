package saga

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/store"
)

// The runtime reads the manifest and the environment separately, so a
// request during a delete's first render can pool a worker of the removed
// code under that render's generation. The delete therefore renders a later
// generation once the bundles are gone: no worker of it can be made from a
// removed bundle, and a later deploy of the name runs under it or a later
// one.
func TestDeleteFunction_LastGenerationRenderedAfterTheBundlesAreGone(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.fnActive()
	r := e.runner()
	files := &fakeFiles{}
	if _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("x")); err != nil {
		t.Fatal(err)
	}
	gen0 := files.last().Functions.EnvGen
	files.log = nil
	if err := r.DeleteFunction(ctx, files, ref, "hello"); err != nil {
		t.Fatal(err)
	}
	// A generation above the deploy's is in force before the bundles go (a
	// delete that ends there still leaves the name under a new generation),
	// and one above that after.
	want := []string{"render " + string(rune('0'+gen0+1)), "remove hello", "render " + string(rune('0'+gen0+2))}
	if !slices.Equal(files.log, want) {
		t.Fatalf("delete ran %q, want %q", files.log, want)
	}
	if _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("y")); err != nil {
		t.Fatal(err)
	}
	if s := files.last(); s.Functions.EnvGen != gen0+2 || s.Functions.Fns[0].Version != 1 {
		t.Errorf("the next deploy of the name: version %d under generation %d", s.Functions.Fns[0].Version, s.Functions.EnvGen)
	}
	if gen, _, err := r.FunctionEnvNames(ctx, ref); err != nil || gen != gen0+2 {
		t.Errorf("stored generation %d, %v", gen, err)
	}
}

// A project that is not active takes no deploy, delete or environment
// change (an operation owns it, or it serves nothing); control: active
// again, the deploy is taken.
func TestDeploy_RefusedUnlessTheProjectIsActive(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.fnActive()
	r := e.runner()
	files := &fakeFiles{}
	sql(t, `update project set state = 'restarting' where ref = $1`, ref)
	if _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("x")); !errors.Is(err, store.ErrConflict) || errors.Is(err, ErrFnBusy) {
		t.Errorf("deploy on a restarting project: %v", err)
	}
	if _, _, err := r.SetFunctionEnv(ctx, files, ref, map[string]string{"A": "1"}, nil); !errors.Is(err, store.ErrConflict) {
		t.Errorf("environment change on a restarting project: %v", err)
	}
	if len(files.written) != 0 || len(files.rendered) != 0 || len(e.ag.methods(ref)) != 0 {
		t.Fatalf("a refused call wrote %v, rendered %d, agent %v", files.written, len(files.rendered), e.ag.methods(ref))
	}
	sql(t, `update project set state = 'active' where ref = $1`, ref)
	if _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("x")); err != nil {
		t.Errorf("control: %v", err)
	}
}

// A wake or an idle stop writes the route only over an entry that is active
// or asleep: a draining entry is an operation's, and the wake stops the
// runtime it started.
func TestFn_WakeAndStopRefuseADrainingRoute(t *testing.T) {
	_, r, rt, ref := fnRuntimeEnv(t)
	ctx := context.Background()
	rt.route = "draining"
	if err := r.SleepFunctionsLocked(ctx, rt, ref); err == nil {
		t.Error("an idle stop wrote over a draining entry")
	}
	if got := rt.entries(); slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "ReplaceRoute") || strings.HasPrefix(s, "stop") }) {
		t.Errorf("the idle stop ran %q", got)
	}
	if err := r.WakeFunctionsLocked(ctx, rt, ref); err == nil { // asleep by the stop's fact
		t.Error("a wake wrote over a draining entry")
	}
	got := rt.entries()
	if slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "ReplaceRoute") }) || !strings.HasPrefix(got[len(got)-1], "stop") {
		t.Errorf("the wake ran %q, want no route and the runtime stopped again", got)
	}
}
