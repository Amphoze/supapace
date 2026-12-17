package saga

import (
	"context"
	"testing"
	"time"
)

// A rotation's steps wait for a project's lock that another session holds
// (WaitLock): held for 300 ms, the functions step and the Auth step are
// done, not owed; held past the context's bound they are owed, as without
// the wait, and nothing was rendered or applied. Controls: without the
// rotation's context the first miss is the answer; an open operation is
// owed at once also with it (an operation is not waited for).
func TestRotationSteps_WaitForTheProjectLock(t *testing.T) {
	ctx := context.Background()
	const hold = 300 * time.Millisecond
	// held takes ref's lock and releases it after d (for d 0: when t ends,
	// before t's store is closed).
	held := func(t *testing.T, e *env, ref string, d time.Duration) {
		t.Helper()
		unlock, err := e.st.LockRef(ctx, ref)
		must(t, err)
		if d > 0 {
			time.AfterFunc(d, unlock)
		} else {
			t.Cleanup(unlock)
		}
	}
	bounded := func(d time.Duration) context.Context {
		c, cancel := context.WithTimeout(ctx, d)
		t.Cleanup(cancel)
		return WaitLock(c)
	}
	t.Run("functions", func(t *testing.T) {
		e := newEnv(t)
		r := e.runner()
		ref := e.fnActive()
		files := &keyFiles{fakeFiles: &fakeFiles{}}
		held(t, e, ref, hold)
		at := time.Now()
		if out, err := r.RefreshFunctionKeys(ctx, files, ref); out != FnKeysOwed || err != nil || time.Since(at) > hold/2 {
			t.Fatalf("control, no wait: %q %v after %s", out, err, time.Since(at))
		}
		if out, err := r.RefreshFunctionKeys(bounded(30*time.Second), files, ref); out != FnKeysDone || err != nil || time.Since(at) < hold {
			t.Fatalf("a lock held for %s: %q %v after %s, %d renders", hold, out, err, time.Since(at), len(files.rendered))
		}
		files.rendered = nil
		held(t, e, ref, 0)
		at = time.Now()
		if out, err := r.RefreshFunctionKeys(bounded(hold), files, ref); out != FnKeysOwed || err != nil || time.Since(at) < hold || len(files.rendered) != 0 {
			t.Fatalf("a lock held past the bound: %q %v after %s, %d renders", out, err, time.Since(at), len(files.rendered))
		}
	})
	t.Run("functions, an open operation", func(t *testing.T) {
		e := newEnv(t)
		r := e.runner()
		ref := e.fnActive()
		files := &keyFiles{fakeFiles: &fakeFiles{}}
		e.restart(r, ref, defaultConfig) // no worker runs: it stays pending
		at := time.Now()
		if out, err := r.RefreshFunctionKeys(bounded(30*time.Second), files, ref); out != FnKeysOwed || err != nil || time.Since(at) > 5*time.Second {
			t.Fatalf("%q %v after %s", out, err, time.Since(at))
		}
	})
	t.Run("auth", func(t *testing.T) {
		e := newSvcEnv(t)
		ref := e.active()
		r := e.runner()
		stop := e.start(r)
		e.setAuth(t, r, ref, AuthWrite{Enable: true})
		stop()
		rotate := func() {
			t.Helper()
			rot, err := r.NewRotation(ctx, ref)
			must(t, err)
			must(t, e.st.RotateServiceKey(ctx, rot))
		}
		rotate()
		held(t, e, ref, hold)
		at := time.Now()
		if out, err := r.ReapplyAuth(ctx, ref); out != AuthOwed || err != nil || time.Since(at) > hold/2 {
			t.Fatalf("control, no wait: %q %v after %s", out, err, time.Since(at))
		}
		if out, err := r.ReapplyAuth(bounded(30*time.Second), ref); out != AuthReapplied || err != nil || time.Since(at) < hold {
			t.Fatalf("a lock held for %s: %q %v after %s", hold, out, err, time.Since(at))
		}
		rotate()
		e.ag.reset()
		held(t, e, ref, 0)
		at = time.Now()
		if out, err := r.ReapplyAuth(bounded(hold), ref); out != AuthOwed || err != nil || time.Since(at) < hold || len(e.ag.methods(ref)) != 0 {
			t.Fatalf("a lock held past the bound: %q %v after %s, calls %v", out, err, time.Since(at), e.ag.methods(ref))
		}
	})
}
