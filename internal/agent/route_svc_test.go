package agent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/svccfg"
)

func svcSpec(s Spec) Spec {
	s.SvcSpec = SvcSpec{
		Storage:   &StorageSpec{FileSizeLimitMB: 50, SignKID: "sign-1", ReadOnly: true, JWTSecret: "x"},
		Realtime:  &RealtimeSpec{MaxSockets: 200},
		Functions: &FunctionsSpec{EnvGen: 4, Fns: []Fn{{Slug: "hello", VerifyJWT: true}, {Slug: "open"}}},
	}
	return s
}

// RouteFor carries each service's member from the specification and none
// for a service that is off; the file carries the node's upstreams while an
// entry has the member.
func TestRouteFor_ServiceMembersFromTheSpec(t *testing.T) {
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	s.Keys = prKeys(t)
	off := a.RouteFor(s, "active")
	if off.Storage != nil || off.Realtime != nil || off.Functions != nil || off.Auth != nil {
		t.Fatalf("control: members for services that are off: %+v", off)
	}
	on := s
	on.Auth = &AuthSpec{}
	if au := a.RouteFor(on, "active").Auth; au == nil || au.Addr != "http://"+svccfg.AuthAddr(a.cfg, s.SubnetIndex).String()+":9999" {
		t.Errorf("auth member %+v", au)
	}
	r := a.RouteFor(svcSpec(s), "active")
	if st := r.Storage; st == nil || st.State != "read_only" || st.SignKID != "sign-1" || st.BodyMB != 50 || st.Resumable != svccfg.ResumableMax {
		t.Errorf("storage member %+v", r.Storage)
	}
	if rt := r.Realtime; rt == nil || rt.Sockets != 200 || rt.BytesPerS != rtBytesPerS {
		t.Errorf("realtime member %+v", r.Realtime)
	}
	want := "http://" + svccfg.RuntimeAddr(a.cfg, s.SubnetIndex).String() + ":9000"
	if fn := r.Functions; fn == nil || fn.Addr != want || fn.EnvGen != 4 || fn.State != "active" || len(fn.Fns) != 2 ||
		!fn.Fns["hello"].VerifyJWT || fn.Fns["open"].VerifyJWT {
		t.Errorf("functions member %+v", r.Functions)
	}
	idle := svcSpec(s)
	idle.Functions.Asleep = true
	if fn := a.RouteFor(idle, "active").Functions; fn == nil || fn.State != "asleep" {
		t.Errorf("an idle runtime's member %+v", fn)
	}
	if _, err := a.SetRoute(context.Background(), s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	file := readRouteFile(t, a)
	ad := svccfg.Static(a.cfg)
	if file.Storage != "http://"+ad.Storage.String()+":5000" || file.Realtime != "http://"+ad.Realtime.String()+":4000" {
		t.Errorf("upstreams %q %q", file.Storage, file.Realtime)
	}
	// The services off again: the members and the upstreams go.
	if _, err := a.SetRoute(context.Background(), s.Ref, &off); err != nil {
		t.Fatal(err)
	}
	if file := readRouteFile(t, a); file.Storage != "" || file.Realtime != "" || file.Projects[s.Ref].Functions != nil {
		t.Errorf("after the services went off: %+v", file)
	}
}

// A functions member that names another slice's runtime is refused; the
// slice's own is accepted.
func TestSetRoute_FunctionsMemberOnlyAtTheSlicesRuntime(t *testing.T) {
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	s.Keys = prKeys(t)
	r := a.RouteFor(svcSpec(s), "active")
	if _, err := a.SetRoute(context.Background(), s.Ref, &r); err != nil {
		t.Fatalf("control: %v", err)
	}
	r.Functions.Addr = "http://" + svccfg.RuntimeAddr(a.cfg, s.SubnetIndex+1).String() + ":9000"
	if _, err := a.SetRoute(context.Background(), s.Ref, &r); err == nil || !strings.Contains(err.Error(), "runtime") {
		t.Errorf("another slice's runtime: %v", err)
	}
	if got := readRouteFile(t, a).Projects[s.Ref].Functions.Addr; got == r.Functions.Addr {
		t.Error("the refused entry was written")
	}
	// The Auth member likewise: the slice's own server, no other address.
	on := s
	on.Auth = &AuthSpec{}
	r = a.RouteFor(on, "active")
	if _, err := a.SetRoute(context.Background(), s.Ref, &r); err != nil || readRouteFile(t, a).Projects[s.Ref].Auth == nil {
		t.Fatalf("control: an entry with the slice's Auth server: %v", err)
	}
	for _, addr := range []string{svccfg.AuthUpstream(a.cfg, s.SubnetIndex+1), "http://" + a.cfg.ClusterAddr(s.SubnetIndex).String() + ":9999"} {
		r.Auth = &routes.AuthRoute{Addr: addr}
		if _, err := a.SetRoute(context.Background(), s.Ref, &r); err == nil || !strings.Contains(err.Error(), "Auth server") {
			t.Errorf("auth at %s: %v", addr, err)
		}
	}
}

// ReplaceRoute writes over an entry that is there, not draining and in the
// new entry's state, and writes nothing where the entry is absent, draining
// or in another state: a stopped entry is not made active (control: it
// takes a stopped entry).
func TestReplaceRoute_NeverUndoesADrainOrARemoval(t *testing.T) {
	ctx := context.Background()
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	s.Keys = prKeys(t)
	r := a.RouteFor(svcSpec(s), "active")
	if _, ok, err := a.ReplaceRoute(ctx, s.Ref, r); ok || err != nil {
		t.Fatalf("absent entry: ok %v, %v", ok, err)
	}
	if _, err := os.Stat(a.routePath()); !os.IsNotExist(err) {
		t.Fatalf("absent entry: the file was written (%v)", err)
	}
	for _, state := range []string{"draining", "active", "stopped"} {
		cur := a.RouteFor(s, state)
		if _, err := a.SetRoute(ctx, s.Ref, &cur); err != nil {
			t.Fatal(err)
		}
		_, ok, err := a.ReplaceRoute(ctx, s.Ref, r)
		got := readRouteFile(t, a).Projects[s.Ref]
		if state == "draining" {
			if ok || err != nil || got.State != "draining" || got.Functions != nil {
				t.Errorf("draining entry: ok %v, %v, %+v", ok, err, got)
			}
			continue
		}
		if state == "stopped" {
			if ok || err != nil || got.State != "stopped" || got.Functions != nil {
				t.Errorf("stopped entry, active replacement: ok %v, %v, %+v", ok, err, got)
			}
			same := r
			same.State = "stopped"
			_, ok, err = a.ReplaceRoute(ctx, s.Ref, same)
			if got = readRouteFile(t, a).Projects[s.Ref]; !ok || err != nil || got.State != "stopped" || got.Functions == nil {
				t.Errorf("stopped entry (control): ok %v, %v, %+v", ok, err, got)
			}
			continue
		}
		if !ok || err != nil || got.State != "active" || got.Functions == nil {
			t.Errorf("%s entry (control): ok %v, %v, %+v", state, ok, err, got)
		}
	}
	// Removed: nothing is written back.
	if _, err := a.SetRoute(ctx, s.Ref, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := a.ReplaceRoute(ctx, s.Ref, r); ok || err != nil {
		t.Errorf("removed entry: ok %v, %v", ok, err)
	}
	if _, there := readRouteFile(t, a).Projects[s.Ref]; there {
		t.Error("a removed entry was written back")
	}
}

func readRouteFile(t *testing.T, a *Agent) routes.File {
	t.Helper()
	b, err := os.ReadFile(a.routePath())
	if err != nil {
		t.Fatal(err)
	}
	f, err := routes.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// The agent derives a service secret from the node key file and the node
// id, as svccfg renders it; without a readable key nothing is derived.
func TestSvcSecret_DerivedFromTheNodeKeyFile(t *testing.T) {
	a, _, _ := newTestAgent(t)
	var k secrets.KEK
	k[0], k[31] = 7, 9
	old := loadKEK
	t.Cleanup(func() { loadKEK = old })
	loadKEK = func(path string) (secrets.KEK, error) {
		if path != a.p.KEK() {
			t.Errorf("key read from %s", path)
		}
		return k, nil
	}
	got, err := a.svcSecret("realtime.cookie")
	if err != nil || got != svccfg.Render(k, a.cfg.NodeID, "realtime.cookie") || len(got) != 43 {
		t.Errorf("secret of %d characters, %v", len(got), err)
	}
	key, err := a.fnKey()
	if err != nil || len(key) != 32 || !bytes.Equal(key, svccfg.Secret(k, a.cfg.NodeID, svccfg.FnKeyName, 32)) {
		t.Errorf("function key of %d bytes, %v", len(key), err)
	}
	loadKEK = func(string) (secrets.KEK, error) { return secrets.KEK{}, errors.New("no key") }
	if s, err := a.svcSecret("realtime.cookie"); err == nil || s != "" {
		t.Errorf("without the key: %d characters, %v", len(s), err)
	}
	if key, err := a.fnKey(); err == nil || key != nil {
		t.Errorf("without the key: a function key of %d bytes, %v", len(key), err)
	}
}

// The function runtimes' idle period of the node file reaches the route
// file only on a development node (the dev-mode marker): on any other the
// gateway keeps its own. Control: the same write with the marker.
func TestWriteRoutes_FnIdleStopOnlyOnADevelopmentNode(t *testing.T) {
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	s.Keys = prKeys(t)
	a.cfg.FnIdleStopS = 15
	r := a.RouteFor(svcSpec(s), "active")
	if _, err := a.SetRoute(context.Background(), s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	if got := readRouteFile(t, a).FnIdleStopS; got != 0 {
		t.Errorf("written without the marker: %d", got)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(a.p.NodeJSON()), "dev-mode"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetRoute(context.Background(), s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	if got := readRouteFile(t, a).FnIdleStopS; got != 15 {
		t.Errorf("with the marker: %d, want 15", got)
	}
	// The marker gone: the next write takes the value out of the file again.
	if err := os.Remove(filepath.Join(filepath.Dir(a.p.NodeJSON()), "dev-mode")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetRoute(context.Background(), s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	if got := readRouteFile(t, a).FnIdleStopS; got != 0 {
		t.Errorf("after the marker was removed: %d", got)
	}
}
