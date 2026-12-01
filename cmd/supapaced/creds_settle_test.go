package main

import (
	"testing"
	"time"
)

type settleRunner struct {
	runner
	got *time.Duration
}

func (r settleRunner) SetRekeySettle(d time.Duration) error { *r.got = d; return nil }

// TestStartCreds_GivesTheWorkerTheNodeFilesSettleTime: rekey_settle_s of the
// node file reaches the worker in seconds; absent, zero does (the constant).
func TestStartCreds_GivesTheWorkerTheNodeFilesSettleTime(t *testing.T) {
	w := newWorld(t)
	got := time.Duration(-1)
	w.d.rn = settleRunner{w.d.rn, &got}
	w.d.startCreds()
	if got != 0 {
		t.Fatalf("without the member: %v", got)
	}
	w.d.cfg.RekeySettleS = 7
	w.d.startCreds()
	if got != 7*time.Second {
		t.Fatalf("rekey_settle_s 7: %v", got)
	}
}
