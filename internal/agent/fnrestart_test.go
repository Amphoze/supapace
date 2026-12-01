package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// A runtime that ends after each restart is started again only once its
// back-off has passed, and reported once (ErrRuntimeFailing) at the third
// restart in a row, not at every round; found running, its record resets.
func TestRoundFunctions_RestartBackoffAndOneAlert(t *testing.T) {
	a, f, s := fnAgent(t)
	ctx := context.Background()
	fnState(f, map[string]string{fnTestName(s.Ref): "137"})
	now := time.Unix(1_000_000, 0)
	t.Cleanup(swap(&fnNow, func() time.Time { return now }))
	if err := a.StartRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	starts := func() int {
		n := 0
		for _, c := range f.calls() {
			if strings.HasPrefix(c, "docker start -- "+fnTestName(s.Ref)) {
				n++
			}
		}
		return n
	}
	alerts := 0
	round := func() {
		f.ctrs[fnTestName(s.Ref)].Running = false // it ended again
		if err := a.roundFunctions(ctx, []Spec{s}); errors.Is(err, ErrRuntimeFailing) {
			alerts++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	base := starts()
	round() // restart 1
	round() // within its back-off: not started
	if got := starts() - base; got != 1 {
		t.Fatalf("%d restarts within the back-off, want 1", got)
	}
	for i := 0; i < 4; i++ { // restarts 2 to 5, each after its back-off
		now = now.Add(fnBackoffMax)
		round()
	}
	if got := starts() - base; got != 5 || alerts != 1 {
		t.Fatalf("%d restarts, %d alerts; want 5 and one", got, alerts)
	}
	// Found running: the record resets, and three more ends alert once again.
	if err := a.roundFunctions(ctx, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		now = now.Add(fnBackoffMax)
		round()
	}
	if alerts != 2 {
		t.Errorf("%d alerts after a reset and three more ends, want 2", alerts)
	}
}
