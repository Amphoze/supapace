package saga

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/store"
)

// The stop position at its edges: a checkpoint one byte either side of a
// segment's first record, in a log file with a non-zero high part; a record
// before exactly at the start of the checkpoint's segment and one byte under
// it, across a log file. Each refusal is final at M3; each pass signs what
// the cluster said, with the final segment named across the log file.
func TestMoveOut_StopPositionEdges(t *testing.T) {
	for name, c := range map[string]struct{ lsn, prev string }{
		"one byte after the first record":       {"0/6000029", movePrev},
		"one byte before the first record":      {"0/6000027", movePrev},
		"high part, one byte after":             {"1/29", "0/FFFFFF60"},
		"high part, record before at seg0(L)":   {"1/28", "1/0"},
		"high part, record before above":        {"1/28", "1/20"},
		"record before in a later log file":     {"0/6000028", "1/0"},
		"record before at seg0(L), padded form": {"00000000/06000028", "00000000/06000000"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMoveEnv(t)
			ref := m.claimed()
			m.mag.cd.CheckpointLSN, m.mag.prev = c.lsn, c.prev
			id := m.moveOut(ref)
			m.start(m.runner())
			op := m.waitState(id, "failed")
			if op.Step != "M2" || !strings.HasPrefix(op.LastError, "stop_position:") || m.sl.seals != 0 || m.hasToken(ref, 1, "bundle") {
				t.Fatalf("%+v, seals %d", op, m.sl.seals)
			}
		})
	}
	for name, c := range map[string]struct{ lsn, prev, seg string }{
		"across a log file":          {"1/28", "0/FFFFFFFF", "0000000100000000000000FF"},
		"a padded checkpoint":        {"00000000/06000028", "00000000/05FFFFFF", moveFinalSeg},
		"high parts both non-zero":   {"2/7000028", "2/6FFFFF8", "000000010000000200000006"},
		"the last segment of a file": {"3/28", "2/FFFFFFE0", "0000000100000002000000FF"},
		"record before far below it": {"0/6000028", "0/28", moveFinalSeg},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMoveEnv(t)
			ref := m.claimed()
			m.mag.cd.CheckpointLSN, m.mag.prev = c.lsn, c.prev
			if c.seg != moveFinalSeg {
				m.recordSegment(ref, c.seg, "v9")
			}
			id := m.moveOut(ref)
			m.start(m.runner())
			op := m.waitState(id, "done")
			var res store.MoveOutResult
			must(t, json.Unmarshal(op.Result, &res))
			if res.LSN != c.lsn || res.Prev != c.prev || res.Segment != c.seg || res.Timeline != 1 || len(res.Offer) != 64 ||
				m.sl.header.LSN != c.lsn || m.sl.header.Prev != c.prev || m.sl.header.Segment != c.seg {
				t.Fatalf("result %+v header %+v", res, m.sl.header)
			}
		})
	}
}

// The result as the coordinator reads it: offer as hex SHA-256 of the
// offer's bytes, lsn a string, timeline and record rows numbers, prev present.
func TestMoveOut_ResultShape(t *testing.T) {
	m := newMoveEnv(t)
	ref := m.claimed()
	m.mag.cd.Timeline = 2
	m.mag.cd.CheckpointLSN, m.mag.prev = "0/6000028", movePrev
	m.recordSegment(ref, "000000020000000000000005", "v2")
	id := m.moveOut(ref)
	m.start(m.runner())
	op := m.waitState(id, "done")
	var raw map[string]json.RawMessage
	must(t, json.Unmarshal(op.Result, &raw))
	given := sha256.Sum256([]byte("the offer of node-b"))
	for k, want := range map[string]string{
		"offer":    `"` + hex.EncodeToString(given[:]) + `"`,
		"lsn":      `"0/6000028"`,
		"timeline": `2`,
		"prev":     `"` + movePrev + `"`,
		"epoch":    `1`,
	} {
		if got := string(raw[k]); got != want {
			t.Errorf("%s = %s, want %s", k, got, want)
		}
	}
	var rec struct {
		Hash string `json:"hash"`
		Rows int    `json:"rows"`
	}
	if err := json.Unmarshal(raw["record"], &rec); err != nil || rec.Rows != 3 || len(rec.Hash) != 64 {
		t.Errorf("record %s", raw["record"])
	}
}

// A purge of a moved row taken up again after its crash at each later step
// ends as it would have: keys destroyed once, no off-site mark, purged.
func TestMovedPurge_ResumedAtEachStep(t *testing.T) {
	for _, after := range []string{"P1", "Ps", "P2", "P3", "P4"} {
		t.Run("after "+after, func(t *testing.T) {
			m := newMoveEnv(t)
			ctx := context.Background()
			ref := m.claimed()
			m.claim2(ref, "node-b", m.moved(ref))
			stop := m.start(m.runner())
			id, err := m.st.SubmitMoveCleanup(ctx, ref)
			must(t, err)
			m.waitState(id, "done")
			stop()
			ops, err := m.st.ListOperations(ctx, ref)
			must(t, err)
			purge := ops[0].ID
			if after >= "P2" && after != "Ps" {
				must(t, m.st.DestroyKeys(ctx, ref)) // P2 had run
			}
			sql(t, "update project set keep_until = now(), purge_after = now() where ref = $1", ref)
			sql(t, "update operation set state = 'pending', attempts = 0, step = $2, not_before = now() where id = $1", purge, after)
			m.ag.reset()
			stop = m.start(m.runner())
			op := m.waitState(purge, "done")
			stop()
			p := m.project(ref)
			if p.State != "purged" || m.offsitePurge(ref) || !errors.Is(m.keys(ref), store.ErrDestroyed) {
				t.Fatalf("%+v; project %s, off-site mark %v, keys %v", op, p.State, m.offsitePurge(ref), m.keys(ref))
			}
		})
	}
	// P5 again after its commit: done, nothing marked.
	m := newMoveEnv(t)
	ctx := context.Background()
	ref := m.claimed()
	m.claim2(ref, "node-b", m.moved(ref))
	stop := m.start(m.runner())
	id, err := m.st.SubmitMoveCleanup(ctx, ref)
	must(t, err)
	m.waitState(id, "done")
	stop()
	ops, err := m.st.ListOperations(ctx, ref)
	must(t, err)
	purge := ops[0].ID
	must(t, m.st.DestroyKeys(ctx, ref))
	sql(t, "update project set keep_until = now(), purge_after = now() where ref = $1", ref)
	must(t, m.st.MarkMovedPurged(ctx, ref))
	sql(t, "update operation set state = 'pending', attempts = 0, step = 'P4', not_before = now() where id = $1", purge)
	stop = m.start(m.runner())
	m.waitState(purge, "done")
	stop()
	if m.project(ref).State != "purged" || m.offsitePurge(ref) {
		t.Fatalf("project %s, off-site mark %v", m.project(ref).State, m.offsitePurge(ref))
	}
}

// A cleanup taken up again at K2 and at K3 after a crash: done, one purge
// queued, keys kept, nothing marked off-site.
func TestMoveCleanup_ResumedAtEachStep(t *testing.T) {
	for _, after := range []string{"K1", "K2"} {
		t.Run("after "+after, func(t *testing.T) {
			m := newMoveEnv(t)
			ctx := context.Background()
			ref := m.claimed()
			m.claim2(ref, "node-b", m.moved(ref))
			stop := m.start(m.runner())
			id, err := m.st.SubmitMoveCleanup(ctx, ref)
			must(t, err)
			m.waitState(id, "done")
			stop()
			sql(t, "update operation set state = 'pending', attempts = 0, step = $2, not_before = now() where id = $1", id, after)
			stop = m.start(m.runner())
			m.waitState(id, "done")
			stop()
			n := 0
			ops, err := m.st.ListOperations(ctx, ref)
			must(t, err)
			for _, op := range ops {
				if op.Kind == "purge" {
					n++
				}
			}
			if n != 1 || m.keys(ref) != nil || m.offsitePurge(ref) || m.project(ref).State != "moved" {
				t.Fatalf("purges %d, keys %v, mark %v, project %s", n, m.keys(ref), m.offsitePurge(ref), m.project(ref).State)
			}
		})
	}
}

// The operator's mark is of the owner epoch: one of another epoch does not
// pass a wait at the gate.
func TestMoveResume_MarkOfAnotherEpoch(t *testing.T) {
	m := newMoveEnv(t)
	ctx := context.Background()
	ref := m.claimed()
	m.parked(ref)
	m.fl.gate = fleet.GateResult{State: fleet.GateWait, Cause: "owners/" + ref + "/1.release"}
	for _, e := range []int64{0, 2} {
		must(t, m.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: e, Kind: "recheck", Body: []byte("1")}))
	}
	id, err := m.st.SubmitMoveResume(ctx, ref, 1)
	must(t, err)
	m.start(m.runner())
	m.waitingAt(id, "R2")
	time.Sleep(30 * time.Millisecond)
	if slices.Contains(m.ag.methods(ref), "EnsureCluster") || m.project(ref).State != "parked" {
		t.Fatalf("served on a mark of another epoch: %v", m.ag.methods(ref))
	}
}

// A take-back fenced at its gate: the moved row stays moved, nothing
// started, no fence operation, and the claim it signed stays published.
func TestTakeBack_FencedAtTheGate(t *testing.T) {
	m := newMoveEnv(t)
	ctx := context.Background()
	ref := m.claimed()
	m.moved(ref)
	rel := signAs(t, "node-b", fleet.Object{Type: fleet.TypeRelease, Ref: ref, Epoch: 2, Target: "node-a", Record: fleet.Hash{1}, LSN: "0/1"})
	m.fl.publish(t, rel)
	m.fl.gate = fleet.GateResult{State: fleet.GateFence, Cause: "owners/" + ref + "/4.claim"}
	// The claim of epoch 3 as an earlier attempt signed it, already in the ledger.
	claim, err := m.fl.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 3, Kind: fleet.KindMove, Auth: fleet.HashOf(rel)})
	must(t, err)
	must(t, m.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: 3, Kind: "claim", Body: claim}))
	m.fl.publish(t, claim)
	id, err := m.st.SubmitMoveResume(ctx, ref, 3)
	must(t, err)
	m.start(m.runner())
	op := m.waitState(id, "failed")
	p := m.project(ref)
	tok, err := m.st.GetFleetToken(ctx, ref, 3, "claim")
	must(t, err)
	if !strings.HasPrefix(op.LastError, "fenced:") || p.State != "moved" || slices.Contains(m.ag.methods(ref), "EnsureCluster") ||
		!bytes.Equal(tok.Body, claim) || tok.PublishedAt == nil || p.OwnerEpoch != 3 {
		t.Fatalf("%+v, project %+v, calls %v", op, p, m.ag.methods(ref))
	}
	for _, o := range mustOps(t, m, ref) {
		if o.Kind == "fence" {
			t.Fatalf("a moved row got a fence operation: %+v", o)
		}
	}
}

// A take-back whose epoch-3 claim this node stored differs from the one the
// ledger holds valid: refused, nothing started, the row at its old epoch.
func TestTakeBack_LedgerHoldsAnotherClaim(t *testing.T) {
	m := newMoveEnv(t)
	ctx := context.Background()
	ref := m.claimed()
	m.moved(ref)
	rel := signAs(t, "node-b", fleet.Object{Type: fleet.TypeRelease, Ref: ref, Epoch: 2, Target: "node-a", Record: fleet.Hash{1}, LSN: "0/1"})
	m.fl.publish(t, rel)
	m.fl.publish(t, signAs(t, "node-c", fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 3, Kind: fleet.KindMove, Auth: fleet.HashOf(rel)}))
	id, err := m.st.SubmitMoveResume(ctx, ref, 3)
	must(t, err)
	m.start(m.runner())
	op := m.waitState(id, "failed")
	if p := m.project(ref); !strings.HasPrefix(op.LastError, "ref_taken:") || p.State != "moved" || p.OwnerEpoch != 1 || len(m.ag.methods(ref)) != 0 {
		t.Fatalf("%+v, project %+v, calls %v", op, p, m.ag.methods(ref))
	}
}

func mustOps(t *testing.T, m *moveEnv, ref string) []store.Operation {
	t.Helper()
	ops, err := m.st.ListOperations(context.Background(), ref)
	must(t, err)
	return ops
}

// Only "shut down" is a clean stop: states that begin with those words, or
// differ by case or spacing, end the move at M3.
func TestMoveOut_OnlyShutDownExactly(t *testing.T) {
	for _, state := range []string{"shut down in recovery", "shutting down", "Shut down", "shut down ", ""} {
		t.Run(state, func(t *testing.T) {
			m := newMoveEnv(t)
			ref := m.claimed()
			m.mag.cd.State = state
			id := m.moveOut(ref)
			m.start(m.runner())
			op := m.waitState(id, "failed")
			if !strings.HasPrefix(op.LastError, "not_shut_down:") || m.sl.seals != 0 {
				t.Fatalf("%+v", op)
			}
		})
	}
}

// A record of no row carries nothing: refused at M7 with nothing sealed.
// Control: one row at the bound's other end, MaxRecordRows, passes.
func TestMoveOut_RecordRowBounds(t *testing.T) {
	for rows, ok := range map[int]bool{0: false, 1: true, fleet.MaxRecordRows: true, fleet.MaxRecordRows + 1: false} {
		t.Run(fmt.Sprint(rows), func(t *testing.T) {
			m := newMoveEnv(t)
			ref := m.claimed()
			m.rec.rows = rows
			id := m.moveOut(ref)
			m.start(m.runner())
			if ok {
				m.waitState(id, "done")
				return
			}
			op := m.waitState(id, "failed")
			if !strings.HasPrefix(op.LastError, "record_too_large:") || m.sl.seals != 0 || m.hasToken(ref, 1, "bundle") {
				t.Errorf("%d rows: %+v", rows, op)
			}
		})
	}
}

// A resume whose row is fenced while it starts the project (the periodic
// check fenced it under the running step): the store refuses the finish and
// the route the step opened is drained again, never left active.
func TestMoveResume_FencedWhileStarting(t *testing.T) {
	m := newMoveEnv(t)
	ctx := context.Background()
	ref := m.claimed()
	m.parked(ref)
	id, err := m.st.SubmitMoveResume(ctx, ref, 1)
	must(t, err)
	m.ag.setHook(func(_ context.Context, c call) {
		if c.Method == "ProbeREST" && c.Ref == ref {
			sql(t, "update project set state = 'fenced' where ref = $1", ref)
		}
	})
	m.start(m.runner())
	op := m.waitState(id, "failed")
	if st, _ := m.routeOf(ref); st == "active" || !strings.HasPrefix(op.LastError, "conflict:") || m.project(ref).State != "fenced" {
		t.Fatalf("route %q, %+v, project %s", st, op, m.project(ref).State)
	}
}

// A take-back whose epoch is not the row's owner epoch + 2 (parameters
// written another way than the store's submission) signs nothing.
func TestTakeBack_EpochNotTwoAhead(t *testing.T) {
	m := newMoveEnv(t)
	ctx := context.Background()
	ref := m.claimed()
	m.moved(ref)
	m.fl.publish(t, signAs(t, "node-b", fleet.Object{Type: fleet.TypeRelease, Ref: ref, Epoch: 2, Target: "node-a", Record: fleet.Hash{1}, LSN: "0/1"}))
	m.fl.publish(t, signAs(t, "node-b", fleet.Object{Type: fleet.TypeRelease, Ref: ref, Epoch: 4, Target: "node-a", Record: fleet.Hash{1}, LSN: "0/1"}))
	id, err := m.st.SubmitMoveResume(ctx, ref, 3)
	must(t, err)
	sql(t, `update operation set params = params || '{"epoch":5}' where id = $1`, id)
	m.start(m.runner())
	op := m.waitState(id, "failed")
	if !strings.HasPrefix(op.LastError, "conflict:") || m.hasToken(ref, 5, "claim") || m.project(ref).OwnerEpoch != 1 {
		t.Fatalf("%+v", op)
	}
}

// A purge taken up for a moved row whose end was never set (its files not
// removed, a take-back still open) destroys nothing.
func TestPurge_RefusesAMovedRowWithoutItsEnd(t *testing.T) {
	m := newMoveEnv(t)
	ref := m.claimed()
	m.moved(ref)
	sql(t, `insert into operation (ref, kind, state, epoch, generation)
		values ($1, 'purge', 'pending', (select epoch from cp_meta), (select generation from project where ref = $1))`, ref)
	purge := mustOps(t, m, ref)[0].ID
	m.ag.reset()
	m.start(m.runner())
	op := m.waitState(purge, "failed")
	if !strings.HasPrefix(op.LastError, "conflict:") || m.keys(ref) != nil || len(m.ag.methods(ref)) != 0 || m.project(ref).State != "moved" {
		t.Fatalf("%+v, keys %v, calls %v", op, m.keys(ref), m.ag.methods(ref))
	}
}
