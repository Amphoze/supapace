package reconcile

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

type recorder struct {
	mu  sync.Mutex
	got []string
}

func (r *recorder) conv(name string, last bool, err error) Converger {
	return Converger{Name: name, Last: last, Run: func(_ context.Context, first bool) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		f := ""
		if first {
			f = " first"
		}
		r.got = append(r.got, name+f)
		return err
	}}
}

func (r *recorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	g := r.got
	r.got = nil
	return g
}

func TestConverge_InOrder_FirstFlagOnce_AFailureDoesNotStopTheRest(t *testing.T) {
	var cs Convergers
	var r recorder
	cs.Add(r.conv("a", false, errors.New("x")))
	cs.Add(r.conv("z", true, nil))
	cs.Add(r.conv("b", false, nil))
	cs.Converge(context.Background())
	if got := r.take(); !slices.Equal(got, []string{"a first", "b first"}) {
		t.Fatalf("first round %q", got)
	}
	cs.Converge(context.Background())
	if got := r.take(); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("second round %q", got)
	}
	if !slices.Equal(cs.Names(false), []string{"a", "b"}) || !slices.Equal(cs.Names(true), []string{"z"}) {
		t.Errorf("names %q %q", cs.Names(false), cs.Names(true))
	}
}

func TestConvergeLast_RunsOnlyTheConvergersRegisteredLast(t *testing.T) {
	var cs Convergers
	var r recorder
	cs.Add(r.conv("a", false, nil))
	cs.Add(r.conv("z", true, nil))
	cs.ConvergeLast(context.Background())
	cs.ConvergeLast(context.Background())
	if got := r.take(); !slices.Equal(got, []string{"z first", "z"}) {
		t.Fatalf("%q", got)
	}
}

// TestConverge_AHangingConvergerCostsItsDeadlineOnly: the call returns at
// the deadline, the next converger has run, the hanging one is not started
// again while it still runs; five of them cost five deadlines.
func TestConverge_AHangingConvergerCostsItsDeadlineOnly(t *testing.T) {
	const d = 100 * time.Millisecond
	cs := Convergers{deadline: d}
	var r recorder
	release := make(chan struct{})
	var starts int
	var mu sync.Mutex
	cs.Add(Converger{Name: "hang", Run: func(context.Context, bool) error {
		mu.Lock()
		starts++
		mu.Unlock()
		<-release // ignores its context
		return nil
	}})
	cs.Add(r.conv("next", false, nil))
	start := time.Now()
	cs.Converge(context.Background())
	if took := time.Since(start); took < d || took > 5*time.Second {
		t.Fatalf("the round took %v", took)
	}
	cs.Converge(context.Background())
	mu.Lock()
	if starts != 1 {
		t.Errorf("the hanging converger started %d times", starts)
	}
	mu.Unlock()
	if got := r.take(); !slices.Equal(got, []string{"next first", "next"}) {
		t.Errorf("the next converger: %q", got)
	}
	close(release)
	// Once it has returned it is started again.
	ok := false
	for i := 0; i < 100 && !ok; i++ {
		cs.mu.Lock()
		ok = len(cs.running) == 0
		cs.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	cs.Converge(context.Background())
	mu.Lock()
	if starts != 2 {
		t.Errorf("not started again after it returned: %d", starts)
	}
	mu.Unlock()

	// Five that never return: five deadlines, then the round ends.
	cs5 := Convergers{deadline: d}
	block := make(chan struct{})
	defer close(block)
	for range 5 {
		cs5.Add(Converger{Name: "h", Run: func(ctx context.Context, _ bool) error { <-block; return nil }})
	}
	start = time.Now()
	cs5.Converge(context.Background())
	if took := time.Since(start); took < 5*d || took > 10*time.Second {
		t.Errorf("five hanging convergers took %v", took)
	}
}

// TestConverge_RunsWhileNotContained_PassDoesNot: the convergers know no
// containment flag (the type holds no agent); a pass reads it and does
// nothing while it is set.
func TestConverge_RunsWhileNotContained_PassDoesNot(t *testing.T) {
	w := newWorld(t, 1)
	w.ag.failed = true
	var cs Convergers
	var r recorder
	cs.Add(r.conv("push", false, nil))
	cs.Add(r.conv("keys", false, nil))
	cs.Converge(context.Background())
	if got := r.take(); !slices.Equal(got, []string{"push first", "keys first"}) {
		t.Fatalf("%q", got)
	}
	if rep := w.pass(); len(w.ag.calls) != 0 || len(w.st.tried) != 0 || rep.Projects != 0 {
		t.Errorf("the pass acted on a node not contained: %q", w.ag.calls)
	}
	if ConvergerDeadline != 30*time.Second {
		t.Error("the deadline moved: the read-only clean-up's 20 s must stay under it")
	}
}
