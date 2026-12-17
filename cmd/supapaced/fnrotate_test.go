package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/saga"
)

// fnKeyRunnerFake answers a rotation's functions step with out, err.
type fnKeyRunnerFake struct {
	keyRunnerFake
	out string
	err error
}

func (r fnKeyRunnerFake) RefreshFunctionKeys(_ context.Context, _ saga.FnKeyFiles, ref string) (string, error) {
	r.c.add("RefreshFunctionKeys:" + ref)
	return r.out, r.err
}

// fnKeyAgentFake is keyFake with the function files.
type fnKeyAgentFake struct{ *keyFake }

func (fnKeyAgentFake) WriteBundle(agent.Spec, string, int64, []byte) error { return nil }
func (fnKeyAgentFake) RemoveBundles(agent.Spec, string) error              { return nil }
func (fnKeyAgentFake) RenderFunctionFiles(agent.Spec) error                { return nil }
func (fnKeyAgentFake) FunctionKeysCurrent(agent.Spec) (bool, error)        { return false, nil }

// A rotation brings the function files after the key set and says so in its
// answer; a failure there is owed, not a failed rotation (the gateway already
// refuses the old key); the keys' converger does the step for a live project
// with functions, and not for one without.
func TestRotate_FunctionsStepAfterTheKeySet(t *testing.T) {
	ctx := context.Background()
	k := newKeyWorld(t)
	ref := k.project(1, "active", true)
	k.setRoute(ref, "active")
	k.d.ag = fnKeyAgentFake{k.kag}
	o := ops{k.d}
	for _, c := range []struct {
		out  string
		err  error
		want string
	}{
		{saga.FnKeysNotEnabled, nil, "skipped: not enabled"},
		{saga.FnKeysDone, nil, "done"},
		{saga.FnKeysOwed, nil, "owed"},
		{"", errors.New("render failed"), "owed: render failed"},
	} {
		k.d.rn = fnKeyRunnerFake{k.krn, c.out, c.err}
		got, err := o.RotateServiceKey(ctx, ref)
		if err != nil || got.Err != nil || got.Gateway != "done" || got.Functions != c.want {
			t.Errorf("%q: %+v, %v", c.want, got, err)
		}
	}
	before(t, k.c, "SyncKeySet:"+ref, "RefreshFunctionKeys:"+ref)

	// Without the capability: nothing to bring.
	k.d.ag, k.d.rn = k.kag, k.krn
	if got, _ := o.RotateServiceKey(ctx, ref); got.Functions != saga.FnKeysNotEnabled {
		t.Errorf("without the capability: %q", got.Functions)
	}

	// The converger: only the live projects with functions.
	plain := k.project(2, "active", true)
	k.d.ag = fnKeyAgentFake{k.kag}
	k.d.rn = fnKeyRunnerFake{k.krn, saga.FnKeysDone, nil}
	k.krn.svcs = map[string]agent.SvcSpec{ref: {Functions: &agent.FunctionsSpec{}}}
	resetCalls(k.c)
	if err := k.d.keysConverger(ctx, false); err != nil {
		t.Fatal(err)
	}
	if k.c.count("RefreshFunctionKeys:"+ref) != 1 || k.c.count("RefreshFunctionKeys:"+plain) != 0 {
		t.Errorf("converger: %q", strings.Join(k.c.all(), " "))
	}
}

// A project's logs take its function runtime by its labels, under the name
// "functions" (its container's name is never shown); a project without one
// gets a note only when the runtime was asked for.
func TestProjectLogs_TheRuntimeByItsLabels(t *testing.T) {
	ctx := context.Background()
	h := fakeLogHost(t)
	h.add("id-a-fn", "fn-0123456789abcdef", labels("supapace.ref", refA, "supapace.role", "fn"), line(1, "runtime line"))
	got, err := projectLogs(ctx, refA, "functions", 100)
	if err != nil || len(got.Lines) != 1 || got.Lines[0].Container != "functions" || got.Lines[0].Text != "runtime line" {
		t.Fatalf("functions: %+v %v", got, err)
	}
	got, err = projectLogs(ctx, refB, "", 100)
	if err != nil || slices.ContainsFunc(got.Notes, func(n string) bool { return strings.HasPrefix(n, "functions") }) {
		t.Errorf("a project without a runtime, all containers: %+v %v", got.Notes, err)
	}
	got, _ = projectLogs(ctx, refB, "functions", 100)
	if len(got.Notes) != 1 || !strings.HasPrefix(got.Notes[0], "functions: no runtime") {
		t.Errorf("a project without a runtime, asked for it: %q", got.Notes)
	}
}

// A rotation whose key-set step or gateway step failed says nothing of the
// functions and does not run their step: "owed" is an answer of a rotation
// that is in force at the gateway and the REST service, never beside a
// failed one. Control: the same rotation with the step healthy is "done".
func TestRotate_NoFunctionsAnswerBesideAFailedStep(t *testing.T) {
	ctx := context.Background()
	k := newKeyWorld(t)
	ref := k.project(1, "active", true)
	k.setRoute(ref, "active")
	k.d.ag = fnKeyAgentFake{k.kag}
	k.d.rn = fnKeyRunnerFake{k.krn, saga.FnKeysDone, nil}
	o := ops{k.d}
	saved := rotateMax
	rotateMax = 300 * time.Millisecond // the gateway that never follows is waited for this long
	t.Cleanup(func() { rotateMax = saved })
	for name, fail := range map[string]func(bool){
		"key set": func(on bool) {
			k.kag.set(func() { k.kag.syncErr = map[bool]error{true: errors.New("render failed")}[on] })
		},
		"gateway not there": func(on bool) { k.kag.set(func() { k.kag.gwBehind = on }) },
	} {
		fail(true)
		resetCalls(k.c)
		got, err := o.RotateServiceKey(ctx, ref)
		if err != nil || got.Err == nil || got.Functions != "" || k.c.count("RefreshFunctionKeys") != 0 {
			t.Errorf("%s failed: functions %q, err %v, %d functions steps", name, got.Functions, got.Err, k.c.count("RefreshFunctionKeys"))
		}
		fail(false)
		if got, err := o.RotateServiceKey(ctx, ref); err != nil || got.Err != nil || got.Functions != saga.FnKeysDone {
			t.Errorf("control after %s: %+v %v", name, got, err)
		}
	}
}

// A functions step that has not returned when the rotation's bound ends is
// owed, and the rotation itself is in force: its two steps are done.
func TestRotate_AFunctionsStepStillRunningIsOwed(t *testing.T) {
	k := newKeyWorld(t)
	ref := k.project(1, "active", true)
	k.setRoute(ref, "active")
	saved := rotateMax
	rotateMax = 300 * time.Millisecond
	t.Cleanup(func() { rotateMax = saved })
	got := rotateSteps(context.Background(), k.kag, k.krn, ref, func(ctx context.Context, _ string) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}, nil)
	if got.Err != nil || got.Gateway != "done" || got.Functions != saga.FnKeysOwed {
		t.Errorf("%+v", got)
	}
}
