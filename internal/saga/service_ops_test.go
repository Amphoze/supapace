package saga

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/store"
)

var storageOn = store.ProjectSettings{Services: store.ServiceSettings{Storage: &store.StorageSettings{}}}

// svcSubmit queues a service operation of ref onto its stored settings.
func (e *env) svcSubmit(ref, service string, enable bool) int64 {
	e.t.Helper()
	ctx := context.Background()
	base, err := e.st.GetSettings(ctx, ref)
	must(e.t, err)
	target := base
	switch {
	case service == "storage" && enable:
		target.Services.Storage = &store.StorageSettings{}
	case service == "storage":
		target.Services.Storage = nil
	case service == "functions" && enable:
		target.Services.Functions = &store.FunctionsSettings{}
	}
	id, err := e.st.SubmitService(ctx, ref, service, base, target)
	must(e.t, err)
	return id
}

// svcCalls are the agent calls of the service operations, in order.
func (e *env) svcCalls() []string {
	var out []string
	for _, m := range e.ag.methods("") {
		if slices.Contains([]string{"ServiceImage", "EnsureServices", "EnableStorage", "DisableStorage", "EnableFunctions", "SetRoute", "ProbeService"}, m) {
			out = append(out, m)
		}
	}
	return out
}

func (e *env) member(ref string) (storage, present bool) {
	e.ag.locked(func() {
		r, ok := e.ag.route[ref]
		storage, present = r.Storage != nil, ok
	})
	return storage, present
}

// An enable runs its steps in order — admission, node side, cluster side,
// route and probe, store — and each again after a failure of each call:
// the outcome is the same.
func TestService_StepsInOrderAndIdempotent(t *testing.T) {
	e := newSvcEnv(t)
	ref := e.active()
	r := e.runner()
	e.start(r)
	id := e.svcSubmit(ref, "storage", true)
	e.waitState(id, "done")
	if got, want := e.steps(id), []string{"V1", "V2", "V3", "V4", "V5", "W1", "W2", "W3", "W4"}; !slices.Equal(got, want) {
		t.Errorf("steps %v, want %v", got, want)
	}
	if got, want := e.svcCalls(), []string{"ServiceImage", "EnsureServices", "EnableStorage", "SetRoute", "ProbeService", "SetRoute"}; !slices.Equal(got, want) {
		t.Errorf("calls %v, want %v", got, want)
	}
	if st, _ := e.member(ref); !st {
		t.Error("no storage member in the route")
	}
	if set, err := e.st.GetSettings(context.Background(), ref); err != nil || set.Services.Storage == nil {
		t.Errorf("settings %+v, %v", set, err)
	}
	// The project's own spec reached the node side with the service on.
	e.ag.locked(func() {
		for _, c := range e.ag.calls {
			if c.Method == "EnsureServices" && c.Token != ref {
				t.Errorf("EnsureServices saw services of %q", c.Token)
			}
		}
	})

	// Every node, cluster and probe call failing once: each step retried,
	// the same outcome. (A missing image ends the enable: it is final.)
	ref2 := e.active()
	failed := map[string]bool{}
	e.ag.setErr(func(c call) error {
		if strings.HasPrefix(c.Method, "Ensure") || strings.HasPrefix(c.Method, "Enable") || c.Method == "ProbeService" {
			if !failed[c.Method] {
				failed[c.Method] = true
				return errors.New("transient")
			}
		}
		return nil
	})
	id = e.svcSubmit(ref2, "storage", true)
	e.waitState(id, "done")
	e.ag.setErr(nil)
	if st, _ := e.member(ref2); !st || len(failed) != 3 {
		t.Errorf("after retries: member %v, failed once %v", st, failed)
	}
	if n := sqlInt(t, "select count(*) from project where svc_admit ? 'storage'"); n != 2 {
		t.Errorf("%d admissions, want 2", n)
	}
}

// An enable whose cluster side fails (a service not built) ends failed at
// once, with no member in the route and the settings as they were; another
// project is not touched. An enable whose probe never passes takes its
// member out again. Control: the other project's route and calls.
func TestService_FailedEnableLeavesNoRoute(t *testing.T) {
	e := newSvcEnv(t)
	b := e.active()
	a := e.active()
	e.ag.setErr(func(c call) error {
		if c.Method == "EnableStorage" {
			return agent.ErrNotBuilt
		}
		return nil
	})
	e.start(e.runner())
	id := e.svcSubmit(a, "storage", true)
	op := e.waitState(id, "failed")
	if !strings.HasPrefix(op.LastError, "not_built: ") || op.Step != "V2" || op.Attempts != 1 {
		t.Errorf("op %+v", op)
	}
	if st, present := e.member(a); st || !present {
		t.Errorf("a: member %v, entry %v", st, present)
	}
	if set, _ := e.st.GetSettings(context.Background(), a); set.Services.Storage != nil {
		t.Error("a: settings show storage on")
	}
	// Nothing of an unbuilt service is on the node: its admission is given back.
	if adm, err := e.st.AdmittedServices(context.Background(), a); err != nil || len(adm) != 0 {
		t.Errorf("a: admission kept for a service that is not built: %v, %v", adm, err)
	}
	if slices.Contains(e.ag.methods(b), "SetRoute") || slices.Contains(e.ag.methods(b), "EnableStorage") {
		t.Errorf("b was touched: %v", e.ag.methods(b))
	}
	if st, present := e.member(b); st || !present {
		t.Errorf("control b: member %v, entry %v", st, present)
	}

	// The probe never passes: the member is written, then taken out.
	c := e.active()
	e.ag.setErr(func(cl call) error {
		if cl.Method == "ProbeService" {
			return errors.New("probe: status 404")
		}
		return nil
	})
	id = e.svcSubmit(c, "storage", true)
	op = e.waitState(id, "failed")
	if op.Step != "V3" {
		t.Errorf("probe failure: op %+v", op)
	}
	if st, _ := e.member(c); st {
		t.Error("probe failure: the member stayed in the route")
	}
	// Control of the release above: a built service's failed enable keeps
	// its admission (its parts are on the node until a disable).
	if adm, err := e.st.AdmittedServices(context.Background(), c); err != nil || !slices.Equal(adm, []string{"storage"}) {
		t.Errorf("probe failure: admission %v, %v", adm, err)
	}
}

// An enable whose route step fails after its write for another reason than
// the probe — here the gateway never answers for the generation written —
// takes its member out as well. Control: the member was written.
func TestService_FailedRouteStepLeavesNoRoute(t *testing.T) {
	e := newSvcEnv(t)
	ref := e.active()
	var wrote, member atomic.Bool
	e.ag.setErr(func(c call) error {
		if c.Method == "ProbeService" {
			t.Error("probed without the gateway at the generation")
		}
		if c.Method == "SetRoute" && c.Ref == ref {
			wrote.Store(true)
		}
		if c.Method == "GatewayGeneration" && wrote.Load() {
			if st, _ := e.member(ref); st {
				member.Store(true)
			}
			return errors.New("gateway: no answer")
		}
		return nil
	})
	r := e.runner()
	r.stepDeadline = 100 * time.Millisecond
	e.start(r)
	op := e.waitState(e.svcSubmit(ref, "storage", true), "failed")
	e.ag.setErr(nil)
	if op.Step != "V3" {
		t.Errorf("op %+v", op)
	}
	if !member.Load() {
		t.Error("control: the member was never written")
	}
	if st, present := e.member(ref); st || !present {
		t.Errorf("member %v, entry %v", st, present)
	}

	// The same for an enable that fails at its last step, after the probe.
	ref2 := e.active()
	var probed atomic.Bool
	e.ag.setErr(func(c call) error {
		if c.Method == "ProbeService" {
			probed.Store(true)
		}
		if c.Method == "SetRoute" && c.Ref == ref2 && probed.CompareAndSwap(true, false) {
			return final("internal", errors.New("route file"))
		}
		return nil
	})
	op = e.waitState(e.svcSubmit(ref2, "storage", true), "failed")
	e.ag.setErr(nil)
	if op.Step != "V4" {
		t.Errorf("last step: op %+v", op)
	}
	if st, present := e.member(ref2); st || !present {
		t.Errorf("last step: member %v, entry %v", st, present)
	}
	if set, _ := e.st.GetSettings(context.Background(), ref2); set.Services.Storage != nil {
		t.Error("last step: settings show storage on")
	}
}

// A disable that failed after its route step and is retried after another
// operation wrote the route from the stored settings (a restart does): it
// ends with the member out. Control: the member was back before the retry.
func TestService_RetriedDisableLeavesNoMember(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	ref := e.active()
	r := e.runner()
	stop := e.start(r)
	e.waitState(e.svcSubmit(ref, "storage", true), "done")
	var on routes.Project
	e.ag.locked(func() { on = e.ag.route[ref] })
	e.ag.setErr(func(c call) error {
		if c.Method == "EnsureServices" {
			return final("internal", errors.New("node side"))
		}
		return nil
	})
	id := e.svcSubmit(ref, "storage", false)
	e.waitState(id, "failed")
	stop()
	e.ag.setErr(nil)
	e.ag.locked(func() { e.ag.route[ref] = on }) // what a restart writes: the settings still show the service on
	if st, _ := e.member(ref); !st {
		t.Fatal("control: the member is not back")
	}
	must(t, e.st.RetryOperation(ctx, id))
	e.start(r)
	e.waitState(id, "done")
	if st, _ := e.member(ref); st {
		t.Error("the disable ended done with its member in the route")
	}
}

// A shared service a project is admitted for counts as used on the node
// side while its settings still show it off (an enable in flight, or failed
// and waiting for its retry): another project's disable, and the round's
// list, keep it. Control: without the admission the node side sees nobody.
func TestService_AdmittedSharedServiceStaysOnTheNodeSide(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	a, b := e.active(), e.active()
	r := e.runner()
	e.start(r)
	seen := func() string {
		var tok string
		e.ag.locked(func() {
			for _, c := range e.ag.calls {
				if c.Method == "EnsureServices" {
					tok = c.Token
				}
			}
		})
		return tok
	}
	e.waitState(e.svcSubmit(a, "storage", false), "done")
	if got := seen(); got != "" {
		t.Fatalf("control: the node side saw services of %q", got)
	}
	must(t, e.st.AdmitService(ctx, b, "storage", 0, 0))
	e.waitState(e.svcSubmit(a, "storage", false), "done")
	if got := seen(); got != b {
		t.Errorf("the node side saw services of %q, want the admitted project %s", got, b)
	}
	live, err := r.LiveServices(ctx)
	must(t, err)
	for _, s := range live {
		if (s.Ref == b) != (s.Storage != nil) || s.Realtime != nil || s.Functions != nil {
			t.Errorf("round's list: %s storage %v realtime %v functions %v", s.Ref, s.Storage != nil, s.Realtime != nil, s.Functions != nil)
		}
	}
	if len(live) != 2 {
		t.Errorf("round's list holds %d projects, want 2", len(live))
	}
}

// A disable undoes every step of an enable: the member out of the route,
// the cluster side, the node side without the project, the settings off and
// the admission released.
func TestService_DisableUndoesEveryStep(t *testing.T) {
	e := newSvcEnv(t)
	ref := e.active()
	e.start(e.runner())
	e.waitState(e.svcSubmit(ref, "storage", true), "done")
	e.ag.reset()
	id := e.svcSubmit(ref, "storage", false)
	e.waitState(id, "done")
	if got, want := e.svcCalls(), []string{"SetRoute", "DisableStorage", "EnsureServices", "SetRoute"}; !slices.Equal(got, want) {
		t.Errorf("calls %v, want %v", got, want)
	}
	if st, _ := e.member(ref); st {
		t.Error("member left in the route")
	}
	if set, _ := e.st.GetSettings(context.Background(), ref); set.Services != (store.ServiceSettings{}) {
		t.Errorf("settings %+v", set)
	}
	if n := sqlInt(t, "select count(*) from project where svc_admit <> '{}'"); n != 0 {
		t.Error("admission left")
	}
	e.ag.locked(func() {
		for _, c := range e.ag.calls {
			if c.Method == "EnsureServices" && c.Token != "" {
				t.Errorf("the node side still saw services of %q", c.Token)
			}
		}
	})
}

// A disable runs every step when the settings already show the service off
// (a failed enable may have left its parts): the cluster side is given the
// service's member.
func TestService_DisableRunsWhenTheDocumentShowsItOff(t *testing.T) {
	e := newSvcEnv(t)
	ref := e.active()
	e.start(e.runner())
	id := e.svcSubmit(ref, "storage", false)
	e.waitState(id, "done")
	if got, want := e.svcCalls(), []string{"SetRoute", "DisableStorage", "EnsureServices", "SetRoute"}; !slices.Equal(got, want) {
		t.Errorf("calls %v, want %v", got, want)
	}
	e.ag.locked(func() {
		for _, s := range e.ag.specs {
			if s.Ref == ref && s.Storage == nil {
				t.Error("DisableStorage was given no storage member")
			}
		}
	})
}

// A disable that fails after its route step: no route writer outside an
// operation puts the member back while that operation is the project's
// newest service operation and failed. Controls: once it is retried to
// done, a writer writes again; and a failed enable — refused at its
// admission, nothing changed — holds no writer off (the project's other
// services keep their writers).
func TestRouteWriters_NoneAfterAFailedServiceOperation(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	ref := e.active()
	r := e.runner()
	stop := e.start(r)
	e.waitState(e.svcSubmit(ref, "storage", true), "done")
	e.ag.setErr(func(c call) error {
		if c.Method == "ServiceImage" {
			return errors.New("no image")
		}
		return nil
	})
	e.waitState(e.svcSubmit(ref, "functions", true), "failed")
	e.ag.setErr(nil)
	stop()
	if ok, err := r.RewriteRoute(ctx, ref); !ok || err != nil {
		t.Errorf("after a failed enable: written %v, %v", ok, err)
	}
	if st, _ := e.member(ref); !st {
		t.Error("after a failed enable: the enabled service's member is gone")
	}
	stop = e.start(r)
	e.ag.setErr(func(c call) error {
		if c.Method == "DisableStorage" {
			return agent.ErrNotBuilt
		}
		return nil
	})
	id := e.svcSubmit(ref, "storage", false)
	e.waitState(id, "failed")
	stop()
	if st, _ := e.member(ref); st {
		t.Fatal("the member is still routed after W1")
	}
	if ok, err := r.RewriteRoute(ctx, ref); ok || err != nil {
		t.Errorf("after a failed disable: written %v, %v", ok, err)
	}
	if st, _ := e.member(ref); st {
		t.Error("the member was put back")
	}
	e.ag.setErr(nil)
	must(t, e.st.RetryOperation(ctx, id))
	stop = e.start(r)
	e.waitState(id, "done")
	stop() // "done" is written before the worker lets go of the project's lock
	if ok, err := r.RewriteRoute(ctx, ref); !ok || err != nil {
		t.Errorf("control: written %v, %v", ok, err)
	}
}

// newSvcEnv is an environment on a node that hosts services (a studio
// domain: its wire proxy is wanted).
func newSvcEnv(t *testing.T) *env {
	c := testConfig()
	c.StudioDomain = "studio.test"
	return newEnvWith(t, c)
}

// A node whose wire proxy is not wanted refuses an enable at its admission:
// nothing admitted, no node or cluster call. Control: TestService_StepsInOrder…
// on a node with a studio domain.
func TestService_NodeWithoutAProxyRefusedAtAdmission(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	e.start(e.runner())
	op := e.waitState(e.svcSubmit(ref, "storage", true), "failed")
	if !strings.Contains(op.LastError, "no wire proxy") || op.Step != "" {
		t.Errorf("op %+v", op)
	}
	if calls := e.svcCalls(); len(calls) != 0 {
		t.Errorf("calls %v", calls)
	}
	if n := sqlInt(t, "select count(*) from project where svc_admit <> '{}'"); n != 0 {
		t.Error("admitted")
	}
}

// Admission refuses at once, admitting nothing and calling no node or
// cluster side: a node whose configuration cannot host the services
// (svccfg.For) and a node without the service's image. Control: the same
// enable on the same node with the image (TestService_StepsInOrder…).
func TestService_AdmissionRefusals(t *testing.T) {
	c := testConfig()
	c.StudioDomain = "studio.test"
	c.UIDBase = 65000 // the project uid range holds the services' uids
	e := newEnvWith(t, c)
	ref := e.active()
	e.start(e.runner())
	op := e.waitState(e.svcSubmit(ref, "storage", true), "failed")
	if !strings.Contains(op.LastError, "cannot host services") || op.Attempts != 1 {
		t.Errorf("uid range: op %+v", op)
	}

}

// The image missing: see TestService_AdmissionRefusals.
func TestService_AdmissionRefusesAMissingImage(t *testing.T) {
	e2 := newSvcEnv(t)
	ref := e2.active()
	e2.ag.setErr(func(c call) error {
		if c.Method == "ServiceImage" {
			return errors.New("the image of storage is not in the node's image store")
		}
		return nil
	})
	e2.start(e2.runner())
	op := e2.waitState(e2.svcSubmit(ref, "storage", true), "failed")
	if !strings.HasPrefix(op.LastError, "conflict: ") || op.Attempts != 1 || op.Step != "" {
		t.Errorf("image: op %+v", op)
	}
	if calls := e2.svcCalls(); !slices.Equal(calls, []string{"ServiceImage"}) {
		t.Errorf("image: calls %v", calls)
	}
	if n := sqlInt(t, "select count(*) from project where svc_admit <> '{}'"); n != 0 {
		t.Error("image: admitted")
	}
}
