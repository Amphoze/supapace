package main

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/store"
)

// A project at owner epoch 34 or more is refused up front: a move takes the
// next epoch and must leave the one after for the project to be given back,
// and no claim is judged past epoch 35. Control: epoch 33.
func TestMovePreflight_EpochCeiling(t *testing.T) {
	ctx := context.Background()
	e := newMvEnv(t)
	e.st.project.OwnerEpoch = 33
	if p, err := e.o.MovePreflight(ctx, mvRef); err != nil || len(p.Refusals) != 0 {
		t.Fatalf("epoch 33: %+v %v", p, err)
	}
	for _, epoch := range []int64{34, 35} {
		e.st.project.OwnerEpoch = epoch
		if p, err := e.o.MovePreflight(ctx, mvRef); err != nil || codes(p) != "epoch_ceiling" {
			t.Fatalf("epoch %d moves: %+v %v", epoch, p, err)
		}
	}
}

// The override with a release stored refuses a restore too; and a restore
// operation at its end of another project state is not one it answers.
func TestFleetResume_MoreRefusals(t *testing.T) {
	ctx := context.Background()
	for name, spoil := range map[string]func(e *mvEnv){
		"a restore at its end with a release stored": func(e *mvEnv) {
			e.st.project.State = "restoring"
			e.st.opsOf = []store.Operation{{ID: 50, Kind: "restore", State: "pending", Step: resumeGateStep}}
			e.st.tokens[mvKey(mvRef, 1, "release")] = []byte("r")
		},
		"a restore at its end of an active project": func(e *mvEnv) {
			e.st.project.State = "active"
			e.st.opsOf = []store.Operation{{ID: 50, Kind: "restore", State: "pending", Step: resumeGateStep}}
		},
		"a restore at its end that failed": func(e *mvEnv) {
			e.st.project.State = "restoring"
			e.st.opsOf = []store.Operation{{ID: 50, Kind: "restore", State: "failed", Step: resumeGateStep}}
		},
		"an importing project": func(e *mvEnv) { e.st.project.State = "importing" },
	} {
		e := newMvEnv(t)
		e.parked()
		e.fl.gate = unread()
		spoil(e)
		if res, err := e.o.FleetResume(ctx, mvRef); err == nil || len(e.st.calls) != 0 {
			t.Errorf("%s: %+v %v, writes %v", name, res, err, e.st.calls)
		}
	}
}

// The command takes the flag once and one ref: given twice, or two refs, it
// asks nothing.
func TestFleetResume_CommandArguments(t *testing.T) {
	asked := 0
	adminSocket(t, httpCount(&asked))
	for _, args := range [][]string{
		{mvRef, "--ledger-unreadable", "--ledger-unreadable"},
		{mvRef, mvRef, "--ledger-unreadable"},
		{mvRef, "--ledger-unreadable=true"},
		{mvRef, "-ledger-unreadable"},
		{strings.ToUpper(mvRef), "--ledger-unreadable"},
	} {
		if code, out, _ := runResume(resumeConfirm+"\n", args...); code != 2 || out != "" {
			t.Errorf("%q: exit %d, %q", args, code, out)
		}
	}
	if asked != 0 {
		t.Fatalf("the daemon was asked %d times", asked)
	}
}

func httpCount(n *int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { *n++; w.WriteHeader(500) })
}

// racingStore commits another target's release under the call: the commit
// it is asked for is refused, the row is then moved to node-c.
type racingStore struct{ *mvStore }

func (s racingStore) CommitRelease(_ context.Context, ref, _ string, t store.FleetToken) error {
	s.tokens[mvKey(ref, t.Epoch, "release")] = []byte("node-c's release")
	s.project.State, s.project.MovedTo = "moved", "node-c"
	return store.ErrConflict
}

// A release asked for node-b while another call released the project to
// node-c: refused; node-c's release is never handed out as node-b's.
func TestMoveRelease_LostRaceToAnotherTarget(t *testing.T) {
	e := newMvEnv(t)
	e.parked()
	e.d.st = racingStore{e.st}
	rel, err := e.o.MoveRelease(context.Background(), mvRef, "node-b")
	if err == nil || rel.Body != nil {
		t.Fatalf("answered %+v %v", rel, err)
	}
}
