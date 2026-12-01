package saga

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// TestRekey_EnteredBeforeItsTimeWaitsForIt: a re-key that waits for its
// second termination, failed by a recovery and retried at once, is entered
// before settle_after; it terminates nothing until that time has come.
func TestRekey_EnteredBeforeItsTimeWaitsForIt(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	const settle = 3 * time.Second
	r, ra := e.rekeyRunner(settle)
	stop := e.start(r)
	id := e.submitRekey(ref, "postgres")
	e.waiting(id)
	stop()
	_, err := e.st.EnterNewEpoch(context.Background(), 0, 1)
	must(t, err)
	must(t, e.st.RetryOperation(context.Background(), id))
	retried := time.Now()
	r2, ra2 := e.rekeyRunner(settle)
	e.start(r2)
	op := e.ended(id)
	var p rekeyParams
	must(t, json.Unmarshal(op.Params, &p))
	until, err := time.Parse(time.RFC3339Nano, p.SettleAfter)
	must(t, err)
	// settle_after is the settle time after the first termination, not sooner.
	if first := ra.rekeys(); len(first) != 1 || until.Sub(first[0].at) < settle {
		t.Fatalf("settle_after %v is less than %v after the first termination (%d made)", until, settle, len(first))
	}
	if !retried.Before(until) {
		t.Skipf("the retry came after the settle time (%v): nothing shown", retried.Sub(until))
	}
	got := ra2.rekeys()
	if op.State != "done" || len(ra.rekeys()) != 1 || len(got) != 1 || got[0].at.Before(until) {
		t.Fatalf("operation %s; %d re-keys before the recovery, %d after it, the last before settle_after %v: %v",
			op.State, len(ra.rekeys()), len(got), until, len(got) == 1 && got[0].at.Before(until))
	}
}

// TestRekeySettle_TheMarkerIsARegularFile: the development marker is a
// regular file beside the node file; anything else in its place — here a
// directory — leaves the constant in force. Control: the file is taken.
func TestRekeySettle_TheMarkerIsARegularFile(t *testing.T) {
	p := nodecfg.Paths{Root: t.TempDir()}
	r := New(nil, newFake(), [32]byte{}, testConfig(), p)
	t.Cleanup(func() { rekeySettle.Store(0) })
	marker := filepath.Join(filepath.Dir(p.NodeJSON()), "dev-mode")
	must(t, os.MkdirAll(marker, 0o700))
	if err := r.SetRekeySettle(time.Second); err == nil || settleTime() != RekeySettle {
		t.Fatalf("a directory as the marker: %v, %v", err, settleTime())
	}
	must(t, os.Remove(marker))
	must(t, os.WriteFile(marker, nil, 0o600))
	if err := r.SetRekeySettle(time.Second); err != nil || settleTime() != time.Second {
		t.Fatalf("control, the marker file: %v, %v", err, settleTime())
	}
}
