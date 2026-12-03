package alert

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/store"
)

// A healthy node round between two periods pings once a period; a failing
// or stuck round does not ping; a receiver that is down is recorded, not
// fatal.
func TestDeadman_PingsAtThePeriodOnlyWhileTheRoundIsHealthy(t *testing.T) {
	s := newSink(t, true)
	n := newTestNode(t, false)
	tok := token()
	if err := Save(n.p, n.k, s.decl(tok)); err != nil {
		t.Fatal(err)
	}
	var healthy time.Time
	var last DeadmanState
	snd := NewSender(nil, "node-a", n.load)
	snd.SetDeadman("node-a", func() time.Time { return healthy }, func(st DeadmanState) { last = st })
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	at := func(periods float64) time.Time { return t0.Add(time.Duration(periods * float64(deadmanEvery))) }
	want := func(step string, n int) {
		t.Helper()
		if got := len(s.got()); got != n {
			t.Fatalf("%s: %d requests, want %d", step, got, n)
		}
	}

	healthy = at(-0.1)
	snd.deadmanTick(ctx, at(0))
	want("healthy", 1)
	if r := s.got()[0]; r.Method != "GET" || r.URI != "/ping/"+tok+"/node-a?k="+tok {
		t.Fatalf("request %+v", r)
	}
	if last.LastOK != at(0).Format(time.RFC3339) || last.Held != "" || last.Error != "" {
		t.Fatalf("state %+v", last)
	}
	snd.deadmanTick(ctx, at(0.5))
	want("within the period", 1)
	healthy = at(0.6)
	snd.deadmanTick(ctx, at(1))
	want("the next period", 2)

	// The round fails: no ping.
	healthy = time.Time{}
	snd.deadmanTick(ctx, at(2))
	want("round failing", 2)
	if !strings.Contains(last.Held, "no healthy node round") || last.LastOK != at(1).Format(time.RFC3339) {
		t.Fatalf("state %+v", last)
	}
	// The round is stuck: its last healthy end is before the previous try.
	healthy = at(1.5)
	snd.deadmanTick(ctx, at(3))
	want("round stuck", 2)
	// Healthy again.
	healthy = at(3.5)
	snd.deadmanTick(ctx, at(4))
	want("healthy again", 3)

	// The receiver is down: recorded, no crash.
	s.Close()
	healthy = at(4.5)
	snd.deadmanTick(ctx, at(5))
	if last.LastFail != at(5).Format(time.RFC3339) || last.Error == "" || last.LastOK != at(4).Format(time.RFC3339) {
		t.Fatalf("receiver down: %+v", last)
	}
	if strings.Contains(last.Error, tok) {
		t.Fatalf("the error shows the address's token: %q", last.Error)
	}

	// No dead-man address declared: said so, nothing requested.
	d := s.decl(tok)
	d.DeadmanURL = ""
	if err := Save(n.p, n.k, d); err != nil {
		t.Fatal(err)
	}
	healthy = at(5.5)
	snd.deadmanTick(ctx, at(6))
	if !strings.Contains(last.Held, "no dead-man address") {
		t.Fatalf("undeclared: %+v", last)
	}
}

// A sender without SetDeadman never pings.
func TestDeadman_OffWithoutSetDeadman(t *testing.T) {
	s := newSink(t, true)
	n := newTestNode(t, false)
	if err := Save(n.p, n.k, s.decl(token())); err != nil {
		t.Fatal(err)
	}
	NewSender(nil, "node-a", n.load).deadmanTick(context.Background(), time.Now())
	if len(s.got()) != 0 {
		t.Fatal("pinged without SetDeadman")
	}
}

func TestDeadmanState_SavedAndLoaded(t *testing.T) {
	p := nodecfg.Paths{Root: t.TempDir()}
	if st, err := LoadDeadmanState(p); err != nil || st != (DeadmanState{}) {
		t.Fatalf("absent: %+v %v", st, err)
	}
	want := DeadmanState{LastOK: "2026-01-01T10:00:00Z", Held: "x"}
	if err := SaveDeadmanState(p, want); err != nil {
		t.Fatal(err)
	}
	if st, err := LoadDeadmanState(p); err != nil || st != want {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestDeadmanStanza(t *testing.T) {
	for in, want := range map[string]string{"node-a": "node-a", "local": "local", "Node A": "node", "": "node", strings.Repeat("a", 64): "node"} {
		if got := DeadmanStanza(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// failStore is a Store that cannot be read.
type failStore struct{ memStore }

func (*failStore) PendingAlerts(context.Context, time.Duration, int) ([]store.Alert, error) {
	return nil, errors.New("the control-plane database does not answer")
}

// A sender that cannot read its pending alerts would deliver none: the
// dead-man request stops too, whatever the node round says; and within a
// period a second healthy round makes no second request.
func TestDeadman_HeldWhileTheSenderCannotReadItsAlerts(t *testing.T) {
	s := newSink(t, true)
	n := newTestNode(t, false)
	if err := Save(n.p, n.k, s.decl(token())); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	at := func(periods float64) time.Time { return t0.Add(time.Duration(periods * float64(deadmanEvery))) }
	var healthy time.Time
	var last DeadmanState
	snd := NewSender(&memStore{}, "node-a", n.load)
	snd.SetDeadman("node-a", func() time.Time { return healthy }, func(st DeadmanState) { last = st })

	snd.round(ctx)
	healthy = at(-0.1)
	snd.deadmanTick(ctx, at(0))
	healthy = at(0.4)
	snd.deadmanTick(ctx, at(0.5))
	if got := len(s.got()); got != 1 {
		t.Fatalf("one period, two healthy rounds: %d requests, want 1", got)
	}

	snd.st = &failStore{}
	snd.round(ctx)
	healthy = at(0.9)
	snd.deadmanTick(ctx, at(1))
	if got := len(s.got()); got != 1 || !strings.Contains(last.Held, "cannot read the pending alerts") {
		t.Fatalf("store unreadable: %d requests, state %+v", got, last)
	}

	snd.st = &memStore{}
	snd.round(ctx)
	healthy = at(1.9)
	snd.deadmanTick(ctx, at(2))
	if got := len(s.got()); got != 2 || last.Held != "" {
		t.Fatalf("store readable again: %d requests, state %+v", got, last)
	}
}
