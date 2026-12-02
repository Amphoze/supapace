package saga

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/store"
)

// membersConfig is defaultConfig with an image of its own, the outbound
// option and IO limits.
func membersConfig() store.ProjectConfig {
	s := defaultConfig
	s.GUC = map[string]string{}
	s.Image = "sp.test/postgres-copy@sha256:" + strings.Repeat("2", 64)
	v, err := nodecfg.LockedPostgresVersion()
	if err != nil {
		panic(err)
	}
	s.ImageVersion = v
	s.Outbound = true
	s.IO = &store.IOLimits{ReadBPS: 2 << 20, WriteBPS: 3 << 20, ReadIOPS: 300, WriteIOPS: 200}
	return s
}

// specsAt are the specifications the agent was given for ref at gen.
func (e *env) specsAt(ref string, gen int64) []agent.Spec {
	e.t.Helper()
	var out []agent.Spec
	e.ag.locked(func() {
		for _, s := range e.ag.specs {
			if s.Ref == ref && s.Generation == gen {
				out = append(out, s)
			}
		}
	})
	if len(out) == 0 {
		e.t.Fatalf("no specification of %s at generation %d", ref, gen)
	}
	return out
}

// The image, its version, the outbound option and the IO limits reach every
// specification of the restarted generation, and a restart back carries none
// of them. The members are no part of the pooler's: the tenant registered at
// R7 is the row registered before, so the registration makes no call that
// would cut pooled sessions. Control: a pool size that differs gives another
// row.
func TestRestart_MembersReachTheClusterAndLeaveThePoolersRow(t *testing.T) {
	ctx := context.Background()
	e := poolerEnv(t)
	ref := e.active()
	r := e.runner()
	e.start(r)
	before, err := r.SpecFor(ctx, ref)
	must(t, err)
	next := membersConfig()
	if op := e.waitState(e.restart(r, ref, next), "done"); op.LastError != "" {
		t.Fatalf("restart %+v", op)
	}
	specs := e.specsAt(ref, 2)
	if len(specs) == 0 || len(e.ag.callsOf(ref, "EnsureCluster")) == 0 {
		t.Fatal("no specification at generation 2")
	}
	for _, s := range specs {
		if s.Image != next.Image || s.ImageVersion != next.ImageVersion || !s.Outbound || s.IO != ioLimits(next) {
			t.Fatalf("a specification without the members: image %q version %q outbound %v io %+v", s.Image, s.ImageVersion, s.Outbound, s.IO)
		}
	}
	after, ok := e.ag.tenant(ref)
	if !ok {
		t.Fatal("no tenant registered at R7")
	}
	ag := agent.New(testConfig(), e.p)
	if !reflect.DeepEqual(ag.DesiredPoolerTenant(before), ag.DesiredPoolerTenant(after)) {
		t.Fatalf("the members changed the pooler's row:\n%+v\n%+v", ag.DesiredPoolerTenant(before), ag.DesiredPoolerTenant(after))
	}
	changed := after
	changed.PoolSize = 7
	if reflect.DeepEqual(ag.DesiredPoolerTenant(before), ag.DesiredPoolerTenant(changed)) {
		t.Fatal("control: a pool size that differs gives the same row")
	}
	// Back onto the node's image, without the option, at the default limits.
	if op := e.waitState(e.restart(r, ref, defaultConfig), "done"); op.LastError != "" {
		t.Fatalf("restart back %+v", op)
	}
	for _, s := range e.specsAt(ref, 3) {
		if s.Image != "" || s.ImageVersion != "" || s.Outbound || s.IO != ioLimits(defaultConfig) {
			t.Fatalf("restart back: image %q version %q outbound %v io %+v", s.Image, s.ImageVersion, s.Outbound, s.IO)
		}
	}
}

// A stopped project takes the members as any restart: they are stored and
// reach the cluster, which a stop keeps running; the project stays stopped —
// nothing probed, the tenant removed, never registered.
func TestRestart_MembersOnAStoppedProject(t *testing.T) {
	e := poolerEnv(t)
	ref := e.active()
	r := e.runner()
	e.start(r)
	if op := e.settings(r, ref, store.ProjectSettings{Stopped: true}); op.State != "done" {
		t.Fatalf("stop %+v", op)
	}
	e.ag.reset()
	next := membersConfig()
	if op := e.waitState(e.restart(r, ref, next), "done"); op.LastError != "" {
		t.Fatalf("restart %+v", op)
	}
	if p := e.project(ref); !sameConfig(p.Config, next) {
		t.Fatalf("stored %+v", p.Config)
	}
	for _, s := range e.specsAt(ref, 2) {
		if !s.Stopped || s.Image != next.Image || !s.Outbound {
			t.Fatalf("specification %+v", s)
		}
	}
	// The agent writes the route stopped for a stopped specification (its RouteFor).
	if _, ok := e.ag.tenant(ref); ok || len(e.ag.callsOf(ref, "ProbeREST")) != 0 {
		t.Fatalf("tenant registered %v, probes %d", ok, len(e.ag.callsOf(ref, "ProbeREST")))
	}
}

// A sleeping project's restart starts its REST service like any restart:
// it ends active with its route active, and sleeps again after the idle
// period. The members reach its cluster.
func TestRestart_MembersOnASleepingProject(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r := e.runner()
	e.start(r)
	e.setRouteState(ref, "asleep")
	e.ag.locked(func() { delete(e.ag.pgrest, ref) })
	next := membersConfig()
	if op := e.waitState(e.restart(r, ref, next), "done"); op.LastError != "" {
		t.Fatalf("restart %+v", op)
	}
	if e.routeState(ref) != "active" || len(e.ag.callsOf(ref, "EnsurePostgREST")) == 0 {
		t.Fatalf("route %q, ensures %d", e.routeState(ref), len(e.ag.callsOf(ref, "EnsurePostgREST")))
	}
	for _, s := range e.specsAt(ref, 2) {
		if s.Image != next.Image {
			t.Fatalf("specification %+v", s)
		}
	}
}

// A project with a shared service keeps its route member through a restart
// onto the members, and the restart makes no service call: the service's
// node side and a functions runtime are not the restart's.
func TestRestart_MembersKeepTheServicesRoute(t *testing.T) {
	e := newSvcEnv(t)
	ref := e.active()
	r := e.runner()
	e.start(r)
	e.waitState(e.svcSubmit(ref, "storage", true), "done")
	e.ag.reset()
	if op := e.waitState(e.restart(r, ref, membersConfig()), "done"); op.LastError != "" {
		t.Fatalf("restart %+v", op)
	}
	if st, storage := e.routeOf(ref); st != "active" || !storage {
		t.Fatalf("route %q, storage member %v", st, storage)
	}
	for _, m := range []string{"EnsureServices", "EnableStorage", "DisableStorage", "DisableFunctions", "StopRuntime", "StartRuntime"} {
		if n := len(e.ag.callsOf(ref, m)); n != 0 {
			t.Errorf("the restart called %s %d times", m, n)
		}
	}
}
