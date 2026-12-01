package agent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A wake starts the runtime before it records the member awake, and an idle
// stop records it asleep before the gateway has stopped sending: the round,
// which holds no project lock, must not remove the runtime of an asleep
// member, nor start one. Controls: the same runtime is removed once its
// project is stopped or gone from the round's projects.
func TestRoundFunctions_LeavesTheRuntimeOfAnAsleepMember(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	if err := a.StartRuntime(ctx, s); err != nil { // as the wake does, the member still asleep
		t.Fatal(err)
	}
	asleep := s
	asleep.Functions = &FunctionsSpec{EnvGen: 3, Asleep: true}
	before := len(f.calls())
	if err := a.roundFunctions(ctx, []Spec{asleep}); err != nil {
		t.Fatal(err)
	}
	if c := f.ctrs[fnTestName(s.Ref)]; c == nil || !c.Running {
		t.Fatal("the round removed the runtime a wake had started")
	}
	for _, c := range f.calls()[before:] {
		if strings.HasPrefix(c, "docker rm ") || strings.HasPrefix(c, "docker create ") || strings.HasPrefix(c, "docker start ") {
			t.Errorf("the round ran %q for an asleep member", c)
		}
	}
	// An asleep member without a runtime gets none.
	other := Spec{Ref: "eeeeeeeeee0123456789", SubnetIndex: 18}
	other.Functions = &FunctionsSpec{Asleep: true}
	if err := a.roundFunctions(ctx, []Spec{asleep, other}); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.ctrs[fnTestName(other.Ref)]; ok {
		t.Error("a runtime was started for an asleep member")
	}
	stopped := asleep
	stopped.Stopped = true
	if err := a.roundFunctions(ctx, []Spec{stopped}); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.ctrs[fnTestName(s.Ref)]; ok {
		t.Error("control: a stopped project's runtime was left")
	}
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := a.roundFunctions(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.ctrs[fnTestName(s.Ref)]; ok {
		t.Error("control: the runtime of a project the round was not given was left")
	}
}

// The row svc-functions: a member asleep has no runtime, or one whose wake
// or stop is under way, and is in order either way.
func TestCheckFunctions_Rows(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	row := func(s Spec) (bool, string) {
		t.Helper()
		rows := a.checkFunctions(ctx, s)
		if len(rows) != 1 || rows[0].Name != "svc-functions" {
			t.Fatalf("rows %+v", rows)
		}
		return rows[0].OK, rows[0].Detail
	}
	off, asleep := s, s
	off.Functions = nil
	asleep.Functions = &FunctionsSpec{EnvGen: 3, Asleep: true}
	for _, c := range []struct {
		name string
		s    Spec
		ok   bool
	}{{"off, no runtime", off, true}, {"on, no runtime", s, false}, {"asleep, no runtime", asleep, true}} {
		if ok, detail := row(c.s); ok != c.ok {
			t.Errorf("%s: %v %q", c.name, ok, detail)
		}
	}
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		s    Spec
		ok   bool
	}{{"off, a runtime", off, false}, {"on, running", s, true}, {"asleep, still running", asleep, true}} {
		if ok, detail := row(c.s); ok != c.ok {
			t.Errorf("%s: %v %q", c.name, ok, detail)
		}
	}
	f.ctrs[fnTestName(s.Ref)].Running = false
	fnState(f, map[string]string{fnTestName(s.Ref): "1"})
	if ok, detail := row(s); ok {
		t.Errorf("on, ended: in order (%q)", detail)
	}
	if ok, detail := row(asleep); !ok {
		t.Errorf("asleep, a stopped container left: %q", detail)
	}
}

// The pause before an ended runtime's next restart doubles from ten seconds
// and stops growing at ten minutes.
func TestFnRestarts_BackoffDoublesToItsCeiling(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	t.Cleanup(swap(&fnNow, func() time.Time { return now }))
	var r fnRestarts
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second,
		320 * time.Second, 10 * time.Minute, 10 * time.Minute}
	for i, d := range want {
		r.started("ref")
		now = now.Add(d - time.Second)
		if r.due("ref") {
			t.Fatalf("restart %d: due %v after it, want %v", i+1, d-time.Second, d)
		}
		now = now.Add(time.Second)
		if !r.due("ref") {
			t.Fatalf("restart %d: not due %v after it", i+1, d)
		}
	}
	for range 64 { // no overflow however long it goes on
		r.started("ref")
	}
	if r.due("ref") {
		t.Error("after many restarts: due at once")
	}
	now = now.Add(fnBackoffMax)
	if !r.due("ref") {
		t.Error("after many restarts: not due ten minutes later")
	}
}

// The functions key the gateway reads is a secret of every runtime's
// header: in the gateway's directory, readable by the gateway's uid alone.
func TestGatewayFnKeyFile_ForTheGatewayAlone(t *testing.T) {
	a, _, _ := fnAgent(t)
	f := a.gatewayFnKeyFile([]byte("k"))
	if f.dir != filepath.Join(a.p.GatewayDir(), "fn") || f.name != "key" || f.mode != 0o400 || f.uid != gatewayUID || f.gid != gatewayUID {
		t.Errorf("%s/%s %o %d:%d", f.dir, f.name, f.mode, f.uid, f.gid)
	}
}
