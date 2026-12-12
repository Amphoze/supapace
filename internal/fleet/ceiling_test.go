package fleet

import "testing"

// With nothing known, a claim is judged down its whole chain within one
// judgement's reads up to MaxClaimEpoch, and no further: the claim at
// MaxClaimEpoch is valid, the one above it is unknown (never absent, never
// invalid). The coordinator and a source node refuse a move that would need a
// claim above it.
func TestJudge_MaxClaimEpoch(t *testing.T) {
	w := newWorld(t)
	w.chain(MaxClaimEpoch + 4)
	for epoch, want := range map[uint64]State{MaxClaimEpoch - 1: Valid, MaxClaimEpoch: Valid, MaxClaimEpoch + 1: Unknown, MaxClaimEpoch + 2: Unknown} {
		k := ProjectKey(TypeClaim, ref, epoch)
		f := &fetcher{w: w}
		if got := w.judge(f, nil, k)[k]; got.State != want {
			t.Errorf("the claim at epoch %d, nothing known: %v after %d reads, want %v", epoch, got.State, f.calls, want)
		}
	}
}
