package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
)

// Single conditions of a move, each with the case one side of it and the
// case the other.

var (
	hBundle   = nodeA + " GET " + hProj + "/move/bundle"
	hPromote  = nodeB + " POST " + hImp + "/promote"
	hWipe     = nodeB + " POST " + hImp + "/wipe"
	hTakeBack = nodeA + " POST " + hProj + "/move/take-back"
)

// A ref whose only claim is the target's was created there: no verb takes
// it for a move that arrived.
func TestCreatedOnTarget(t *testing.T) {
	for _, verb := range []string{"start", "resume", "abort", "give-back", "confirm"} {
		w := newWorld(t)
		w.l.claim(mvRef, 1, nodeB)
		if _, errOut, code := w.move(verb); code == 0 || !strings.Contains(errOut, "is already on "+nodeB) || len(w.calls) != 0 {
			t.Errorf("%s: %d %s %q", verb, code, errOut, w.calls)
		}
	}
}

// The move-out and the import name the same offer, but not an offer's
// identity (no hash, or none at all): a later resume never asks for the release.
func TestSameNonOfferOnBoth(t *testing.T) {
	for name, offer := range map[string]any{"not a hash": "zz", "none": nil} {
		h := newHWorld(t)
		h.editOut(map[string]any{"offer": offer})
		h.importSays = map[string]any{"offer": offer}
		h.move("start")
		_, errOut, code := h.move("resume")
		h.noRelease(t, name, code, errOut)
	}
}

// The source names no stop position and the target says it holds 0/0; or
// the target's low part is over 32 bits, the same number as the source's
// stop: never released.
func TestPositionEdges(t *testing.T) {
	for name, c := range map[string]struct{ out, imp map[string]any }{
		"source names no lsn": {map[string]any{"lsn": nil}, map[string]any{"lsn": "0/0", "min_recovery_lsn": "0/0"}},
		"low part over 32 bits, same number": {map[string]any{"lsn": "1/3000060"},
			map[string]any{"lsn": "0/103000060", "min_recovery_lsn": "1/3000000"}},
	} {
		h := newHWorld(t)
		h.editOut(c.out)
		h.importSays = c.imp
		_, errOut, code := h.move("start")
		h.noRelease(t, name, code, errOut)
	}
}

// After an abort (the source active again, its finished move-out kept), a
// resume finds no move under way: nothing is carried again.
func TestResumeAfterAbort(t *testing.T) {
	h := newHWorld(t)
	h.cutOnce[nodeB+" POST "+hImp+"/rows"] = true
	h.move("start")
	if _, errOut, code := h.move("abort"); code != 0 || h.state[nodeA] != "active" {
		t.Fatalf("abort: %d %s", code, errOut)
	}
	_, errOut, code := h.move("resume")
	h.noRelease(t, "resume after abort", code, errOut)
	if h.delivered(hBundle) != 1 {
		t.Errorf("bundle read %d times", h.delivered(hBundle))
	}
}

// The target's import of this offer ended ready, but the target is no
// longer importing (wiped): resume carries the move again from the transfer,
// and with the target refusing it, the release is not asked for.
func TestTargetNotImporting(t *testing.T) {
	h := newHWorld(t)
	h.cutOnce[nodeA+" POST "+hProj+"/move/release"] = true
	h.move("start")
	h.state[nodeB] = "aborted"
	h.lie = func(c hCall) (int, []byte, bool) {
		if c.node == nodeB && c.method == "PUT" {
			return hJSON(409, map[string]string{"code": "conflict"})
		}
		return 0, nil, false
	}
	_, errOut, code := h.move("resume")
	h.noRelease(t, "target wiped", code, errOut)
}

// The release is published, the target is no longer importing: no promotion.
func TestPromoteNeedsImport(t *testing.T) {
	h := newHWorld(t)
	h.cutOnce[hPromote] = true
	h.move("start")
	h.state[nodeB] = "aborted"
	if _, errOut, code := h.move("resume"); code == 0 || h.delivered(hPromote) != 0 {
		t.Errorf("%d %s", code, errOut)
	}
}

// A valid release at N naming a third node, the target importing: resume
// refuses; nothing is promoted.
func TestResumeOnForeignRelease(t *testing.T) {
	h := newHWorld(t)
	h.cutOnce[nodeB+" POST "+hImp+"/rows"] = true
	h.move("start")
	h.state[nodeB] = "importing"
	h.l.v[hRel1] = fleet.Verdict{State: fleet.Valid, Obj: &fleet.Object{Type: fleet.TypeRelease, Ref: mvRef, Epoch: 1, Signer: nodeA, Target: "node-c"}}
	if _, errOut, code := h.move("resume"); code == 0 || h.delivered(hPromote) != 0 {
		t.Errorf("%d %s", code, errOut)
	}
}

// The target's claim is published but it answers it is not active: the move
// is not reported done.
func TestFinishNeedsActive(t *testing.T) {
	h := newHWorld(t)
	h.lie = func(c hCall) (int, []byte, bool) {
		if c.String() == nodeB+" GET "+hProj && h.delivered(hPromote) > 0 {
			return hJSON(200, map[string]string{"ref": mvRef, "state": "importing"})
		}
		return 0, nil, false
	}
	if out, errOut, code := h.move("start"); code == 0 || strings.Contains(out, `"state":"active"`) {
		t.Errorf("%d %s %s", code, out, errOut)
	}
}

// confirm: a target that is not active is not confirmed; a cleanup already
// running on the source is joined, not asked for again.
func TestConfirm(t *testing.T) {
	w := newWorld(t)
	w.move("start")
	w.state[nodeB] = "importing"
	if _, errOut, code := w.move("confirm", "--yes"); code == 0 || w.count(nodeA+" POST "+hProj+"/move/cleanup") != 0 {
		t.Errorf("target importing: %d %s", code, errOut)
	}
	w = newWorld(t)
	w.move("start")
	w.newOp(nodeA, "move-cleanup", nil, nil, nil)
	if _, errOut, code := w.move("confirm", "--yes"); code != 0 || w.count(nodeA+" POST "+hProj+"/move/cleanup") != 0 {
		t.Errorf("open cleanup: %d %s", code, errOut)
	}
}

// abort: a move-out still open in any open state (the source not parked
// yet) is waited for, the target untouched; a resume already running on the
// source is joined; a source that committed its release is not aborted.
func TestAbort(t *testing.T) {
	for _, st := range []string{"pending", "running", "waiting_job", "aborting"} {
		w := newWorld(t)
		w.ops[w.newOp(nodeA, "move-out", nil, nil, nil)].op.State = st
		if _, errOut, code := w.move("abort"); code == 0 || w.count(hWipe) != 0 {
			t.Errorf("move-out %s: %d %s", st, code, errOut)
		}
	}
	w := newWorld(t)
	w.state[nodeA] = "parked"
	w.newOp(nodeA, "move-resume", nil, nil, func() { w.state[nodeA] = "active" })
	if _, errOut, code := w.move("abort"); code != 0 || w.count(nodeA+" POST "+hProj+"/move/resume") != 0 {
		t.Errorf("open resume: %d %s", code, errOut)
	}
	w = newWorld(t)
	w.state[nodeA] = "moved"
	if _, errOut, code := w.move("abort"); code == 0 || !strings.Contains(errOut, "release is committed") || w.count(hWipe) != 0 {
		t.Errorf("source moved: %d %s", code, errOut)
	}
}

// A wipe the target refuses (409, not 404) is not reported as wiped.
func TestWipeRefused(t *testing.T) {
	h := newHWorld(t)
	h.cutOnce[nodeB+" POST "+hImp+"/rows"] = true
	h.move("start")
	h.lie = func(c hCall) (int, []byte, bool) {
		if c.String() == hWipe {
			return hJSON(409, map[string]string{"code": "conflict"})
		}
		return 0, nil, false
	}
	if out, errOut, code := h.move("abort"); code != 0 || !strings.Contains(out, `"target_wiped":false`) {
		t.Errorf("%d %s %s", code, out, errOut)
	}
}

// A give-back the target recorded before answers 409; what it signed then
// waits among its pending tokens and is published.
func TestGiveBackRecordedBefore(t *testing.T) {
	h := newHWorld(t)
	h.cutOnce[hPromote] = true
	h.move("start")
	h.pending[nodeB] = []moveToken{h.token(nodeB, fleet.TypeClaim, mvRef, 2, fleet.KindMove, ""), h.token(nodeB, fleet.TypeRelease, mvRef, 2, "", nodeA)}
	h.lie = func(c hCall) (int, []byte, bool) {
		if c.String() == nodeB+" POST "+hImp+"/give-back" {
			return hJSON(409, map[string]string{"code": "conflict"})
		}
		return 0, nil, false
	}
	if _, errOut, code := h.move("give-back"); code != 0 || h.state[nodeA] != "active" {
		t.Errorf("%d %s %q", code, errOut, h.published())
	}
}

// An invalid object at the target's give-back release: the source takes the
// ref back only behind a valid release of the target's naming it.
func TestGiveBackOverInvalidRelease(t *testing.T) {
	h := newHWorld(t)
	h.cutOnce[hPromote] = true
	h.move("start")
	h.l.v[hRel2] = fleet.Verdict{State: fleet.Invalid, Reason: "bad signature"}
	h.move("give-back")
	if h.delivered(hTakeBack) != 0 {
		if v := h.l.Read(t.Context(), hRel2); v.State != fleet.Valid || v.Obj.Signer != nodeB || v.Obj.Target != nodeA {
			t.Errorf("taken back over %s %s", hRel2, v.State)
		}
	}
}

// The source's take-back claim at N+2 is published but the source still
// says moved (the take-back cut): a give-back that reads the target's release
// at N+1 unknown asks the source for nothing; one naming a third node runs
// no other take-back and publishes nothing.
func TestGivenBackChecks(t *testing.T) {
	for name, plant := range map[string]func(h *hWorld){
		"release unknown": func(h *hWorld) {
			h.unknown = func(key string, _ int) bool { return key == hRel2 }
		},
		"release to a third node": func(h *hWorld) {
			h.l.v[hRel2] = fleet.Verdict{State: fleet.Valid, Obj: &fleet.Object{Type: fleet.TypeRelease, Ref: mvRef, Epoch: 2, Signer: nodeB, Target: "node-c"}}
		},
	} {
		h := newHWorld(t)
		h.cutOnce[hPromote] = true
		h.move("start")
		if _, errOut, code := h.move("give-back"); code != 0 {
			t.Fatalf("%s: give-back: %d %s", name, code, errOut)
		}
		h.state[nodeA] = "moved"
		plant(h)
		rel, tb, pubs := h.delivered(hRelease), h.delivered(hTakeBack), len(h.published())
		_, errOut, code := h.move("give-back")
		if code == 0 || (name == "release unknown" && h.delivered(hRelease) != rel) || h.delivered(hTakeBack) != tb || len(h.published()) != pubs {
			t.Errorf("%s: %d %s", name, code, errOut)
		}
	}
}

// An enrolment that is present but invalid gives its node no records.
func TestDNSInvalidEnrolment(t *testing.T) {
	const rB = "bbbbbbbbbb0000000002"
	w := newWorld(t)
	o := *w.l.v[fleet.EnrolKey(nodeB)].Obj
	w.l.v[fleet.EnrolKey(nodeB)] = fleet.Verdict{State: fleet.Invalid, Reason: "bad signature", Obj: &o}
	w.l.claim(rB, 1, nodeB)
	if out, _, _ := runCLI("fleet", "dns", "list", "--dir", w.dir); strings.Contains(out, "192.0.2.20") {
		t.Errorf("invalid enrolment used: %s", out)
	}
}

// A give-back after an abort (or with no move ever started) is refused: the
// source is active, but the ledger shows no give-back. Control: a give-back
// after a committed release ends active, and run again it answers the same.
func TestGiveBackOnlyAfterRelease(t *testing.T) {
	h := newHWorld(t)
	h.cutOnce[nodeB+" POST "+hImp+"/rows"] = true
	h.move("start")
	if _, errOut, code := h.move("abort"); code != 0 || h.state[nodeA] != "active" {
		t.Fatalf("abort: %d %s", code, errOut)
	}
	pubs := len(h.published())
	if out, errOut, code := h.move("give-back"); code == 0 || !strings.Contains(errOut, "a give-back follows a committed release") ||
		len(h.published()) != pubs || h.delivered(hTakeBack) != 0 {
		t.Errorf("give-back after abort: %d %s %s", code, out, errOut)
	}
	h = newHWorld(t)
	if _, errOut, code := h.move("give-back"); code == 0 || !strings.Contains(errOut, "a give-back follows a committed release") {
		t.Errorf("give-back with no move: %d %s", code, errOut)
	}
	h = newHWorld(t)
	h.cutOnce[nodeB+" POST "+hImp+"/promote"] = true
	h.move("start")
	for i := range 2 {
		if out, errOut, code := h.move("give-back"); code != 0 || h.state[nodeA] != "active" || !strings.Contains(out, `"state":"active"`) {
			t.Errorf("give-back after release, run %d: %d %s %s", i, code, out, errOut)
		}
	}
}

// An interrupted start says where the project is left (parked on the source,
// importing on the target) and the two commands that end it; exit 130.
func TestMoveStart_InterruptSaysStateAndNext(t *testing.T) {
	h := newHWorld(t)
	h.pre = func(c hCall) (int, []byte, bool) {
		if c.String() == nodeB+" POST "+hImp+"/rows" {
			syscall.Kill(os.Getpid(), syscall.SIGINT)
			time.Sleep(100 * time.Millisecond)
		}
		return 0, nil, false
	}
	_, errOut, code := h.move("start")
	for _, want := range []string{"interrupted", "is parked on " + nodeA + " and importing on " + nodeB, "it is offline",
		"supapace fleet move resume --dir ", "supapace fleet move abort --dir "} {
		if !strings.Contains(errOut, want) {
			t.Errorf("no %q in %s", want, errOut)
		}
	}
	if code != 130 || strings.Contains(errOut, "context canceled") {
		t.Errorf("%d %s", code, errOut)
	}
}

// The source's daemon gone mid-move: a readable line, the state this
// command last left the project in, and what to run once it is back.
func TestMoveStart_SourceDaemonGone(t *testing.T) {
	h := newHWorld(t)
	var gone atomic.Bool
	inner := runChannel
	runChannel = func(ctx context.Context, n nodeFile, in io.Reader, out io.Writer) error {
		if gone.Load() && n.Exec[0] == nodeA {
			return errors.New("the node's channel: exit status 1: supapace fleet-rpc: the daemon could not be reached: dial unix /run/x/admin.sock: connect: no such file or directory")
		}
		return inner(ctx, n, in, out)
	}
	h.pre = func(c hCall) (int, []byte, bool) {
		if c.String() == nodeB+" POST "+hImp+"/rows" {
			gone.Store(true)
		}
		return 0, nil, false
	}
	_, errOut, code := h.move("start")
	for _, want := range []string{"a node's daemon did not answer (stopped or restarting?)", nodeA + " did not answer",
		"last left " + mvRef + " parked there", "supapace fleet move resume --dir ", "supapace fleet move abort --dir "} {
		if !strings.Contains(errOut, want) {
			t.Errorf("no %q in %s", want, errOut)
		}
	}
	if code != 1 {
		t.Errorf("%d %s", code, errOut)
	}
}

// A long step names itself once, then says it still runs every
// progressEvery; nothing after stop.
func TestStep_SaysItStillRuns(t *testing.T) {
	old := progressEvery
	t.Cleanup(func() { progressEvery = old })
	progressEvery = 5 * time.Millisecond
	var b strings.Builder
	stop := fleetCall{verb: "fleet root init", stderr: &b}.step("running the store probe")
	time.Sleep(30 * time.Millisecond)
	stop()
	n := len(b.String())
	time.Sleep(15 * time.Millisecond)
	if !strings.HasPrefix(b.String(), "supapace: fleet root init: running the store probe\n") ||
		!strings.Contains(b.String(), "supapace: fleet root init: still running the store probe (") || len(b.String()) != n {
		t.Errorf("%q", b.String())
	}
}

// The source's daemon gone right after it took an ask whose answer was lost:
// where the project is on it is unknown, and only resume, which reads where
// the move stands, is advised (no abort after a release it may have
// committed, no give-back before one it may not have).
func TestMoveStart_SourceGoneAfterAnAsk(t *testing.T) {
	for _, ask := range []string{"/move/out", "/move/release"} {
		h := newHWorld(t)
		var gone atomic.Bool
		inner := runChannel
		t.Cleanup(func() { runChannel = inner })
		runChannel = func(ctx context.Context, n nodeFile, in io.Reader, out io.Writer) error {
			if gone.Load() && n.Exec[0] == nodeA {
				return errors.New("the node's channel: exit status 1: supapace fleet-rpc: the daemon could not be reached: dial unix /run/x/admin.sock: connect: no such file or directory")
			}
			return inner(ctx, n, in, out)
		}
		call := nodeA + " POST " + hProj + ask
		h.after, h.cutOnce[call] = true, true
		h.post = func(c hCall) {
			if c.String() == call {
				gone.Store(true)
			}
		}
		_, errOut, code := h.move("start")
		if code != 1 || !strings.Contains(errOut, "where "+mvRef+" is on it is unknown") || !strings.Contains(errOut, "supapace fleet move resume --dir ") ||
			strings.Contains(errOut, "fleet move abort --dir") || strings.Contains(errOut, "fleet move give-back --dir") {
			t.Errorf("%s: %d %s", ask, code, errOut)
		}
		runChannel = inner
	}
}

// history writes the ledger of the moves the ref made before, one owner per
// epoch from 1, the last the source: each release names the next owner at a
// position of its own (a node that served the project stops it later), or,
// where back is set at an epoch, at its source's release's own record and
// position (a give-back: that owner never served it).
func (w *world) history(back map[uint64]bool, owners ...string) {
	var last *fleet.Object
	for i, n := range owners {
		e := uint64(i + 1)
		w.l.claim(mvRef, e, n)
		if i+1 == len(owners) {
			break
		}
		rel := &fleet.Object{Type: fleet.TypeRelease, Ref: mvRef, Epoch: e, Signer: n, Target: owners[i+1],
			LSN: fmt.Sprintf("0/%X000060", e), Record: fleet.Hash{byte(e)}}
		if back[e] {
			rel.LSN, rel.Record = last.LSN, last.Record
		}
		w.l.v[fleet.ProjectKey(fleet.TypeRelease, mvRef, e)] = fleet.Verdict{State: fleet.Valid, Obj: rel}
		last = rel
	}
	w.base = uint64(len(owners))
	w.pf.OwnerEpoch = w.base
}

// Give-back on a ref of any history: it is a give-back of the move under
// way, never of an earlier move back to the source (same keys, same
// signers). Refused with nothing under way, after an abort and with the
// target serving; after a committed release (published or not) it gives the
// project back, and run again it answers the same.
func TestGiveBackOfThisMove(t *testing.T) {
	histories := []struct {
		name   string
		back   map[uint64]bool
		owners []string
	}{
		{"never moved", nil, []string{nodeA}},
		{"moved there and back", nil, []string{nodeA, nodeB, nodeA}},
		{"moved several times", nil, []string{nodeA, nodeB, nodeA, nodeB, nodeA}},
		{"given back before", map[uint64]bool{2: true}, []string{nodeA, nodeB, nodeA}},
	}
	refused := func(t *testing.T, name string, h *hWorld) {
		t.Helper()
		pubs := len(h.published())
		_, errOut, code := h.move("give-back")
		if code == 0 || len(h.published()) != pubs || h.delivered(hTakeBack) != 0 || h.delivered(nodeB+" POST "+hImp+"/give-back") != 0 {
			t.Errorf("%s: %d %s", name, code, errOut)
		}
	}
	gives := func(t *testing.T, name string, h *hWorld) {
		t.Helper()
		for i := range 2 {
			out, errOut, code := h.move("give-back")
			want := fmt.Sprintf(`"epoch":%d`, h.base+2)
			if code != 0 || h.state[nodeA] != "active" || !strings.Contains(out, want) ||
				h.l.Read(context.Background(), fleet.ProjectKey(fleet.TypeClaim, mvRef, h.base+2)).State != fleet.Valid {
				t.Errorf("%s, run %d: %d %s %s", name, i, code, out, errOut)
			}
		}
	}
	for _, hi := range histories {
		set := func() *hWorld { h := newHWorld(t); h.history(hi.back, hi.owners...); return h }

		h := set()
		refused(t, hi.name+": no move", h)

		h = set()
		h.cutOnce[nodeB+" POST "+hImp+"/rows"] = true
		h.move("start")
		if _, errOut, code := h.move("abort"); code != 0 {
			t.Fatalf("%s: abort: %d %s", hi.name, code, errOut)
		}
		refused(t, hi.name+": after an abort", h)

		h = set()
		h.cutOnce[nodeB+" POST "+hImp+"/promote"] = true
		h.move("start")
		gives(t, hi.name+": release published", h)

		h = set()
		h.after = true
		h.cutOnce[nodeA+" POST "+hProj+"/move/release"] = true
		h.move("start")
		if h.state[nodeA] != "moved" {
			t.Fatalf("%s: the release was not committed: %s", hi.name, h.state[nodeA])
		}
		gives(t, hi.name+": release committed, not published", h)

		h = set()
		if _, errOut, code := h.move("start"); code != 0 {
			t.Fatalf("%s: start: %d %s", hi.name, code, errOut)
		}
		refused(t, hi.name+": target serving", h)
	}
}

// A target that cannot admit the project refuses plan and start before the
// source is asked anything (the shortfall named). When its import refuses
// later (room taken meanwhile), the advice is the abort, never a resume.
func TestMoveToFullTarget(t *testing.T) {
	const short = "admission ceiling reached: 4 projects hold 3072 of the node's 3072 MiB; a project needs 768 MiB"
	for _, verb := range []string{"plan", "start"} {
		h := newHWorld(t)
		h.full = short
		_, errOut, code := h.move(verb)
		if code != 1 || !strings.Contains(errOut, nodeB+" cannot admit "+mvRef+": "+short) || h.state[nodeA] != "active" ||
			h.delivered(nodeA+" POST "+hProj+"/move/out") != 0 || h.delivered(nodeB+" POST "+hImp+"/offer") != 0 {
			t.Errorf("%s: %d %s", verb, code, errOut)
		}
	}
	h := newHWorld(t)
	h.failKind["import"], h.failSays = true, map[string]string{"import": "node_full: " + short}
	_, errOut, code := h.move("start")
	if code != 1 || !strings.Contains(errOut, "fleet move abort --dir") || strings.Contains(errOut, "fleet move resume --dir") {
		t.Errorf("start, import refused: %d %s", code, errOut)
	}
	_, errOut, code = h.move("resume")
	if code != 1 || !strings.Contains(errOut, "fleet move abort") || strings.Contains(errOut, "fleet move resume --dir") {
		t.Errorf("resume, import refused: %d %s", code, errOut)
	}
	if _, errOut, code := h.move("abort"); code != 0 || h.state[nodeA] != "active" {
		t.Errorf("abort: %d %s", code, errOut)
	}
}

// A move to the node that holds the ref after a confirmed move: plan and
// start say it is already there, from the ledger's owner; nothing is asked
// of either node, and no give-back is advised (the old copy is gone).
func TestMoveToCurrentOwner(t *testing.T) {
	for _, verb := range []string{"plan", "start"} {
		h := newHWorld(t)
		if _, errOut, code := h.move("start"); code != 0 {
			t.Fatalf("start: %d %s", code, errOut)
		}
		if _, errOut, code := h.move("confirm", "--yes"); code != 0 {
			t.Fatalf("confirm: %d %s", code, errOut)
		}
		n := len(h.events())
		_, errOut, code := h.move(verb)
		if code != 1 || !strings.Contains(errOut, mvRef+" is already on "+nodeB) || strings.Contains(errOut, "give-back") ||
			strings.Contains(errOut, "from "+nodeA) || slices.ContainsFunc(h.events()[n:], mutating) {
			t.Errorf("%s: %d %s", verb, code, errOut)
		}
	}
}

// A move to the wildcard's node has no record to change: the end of the
// move says so, and never "change the records".
func TestMoveEnd_NoRecords(t *testing.T) {
	w := newWorld(t)
	w.l.mod[fleet.EnrolKey(nodeB)] = time.Unix(50, 0) // the first enrolled: the wildcard's
	out, errOut, code := w.move("start")
	if code != 0 || !strings.Contains(out, `"dns":[]`) || strings.Contains(errOut, "change the records") ||
		!strings.Contains(errOut, "no DNS record to change: run supapace fleet move confirm") {
		t.Errorf("%d %s %s", code, out, errOut)
	}
	w = newWorld(t)
	if _, errOut, _ := w.move("start"); !strings.Contains(errOut, `change the records in "dns", then run supapace fleet move confirm`) {
		t.Errorf("with records: %s", errOut)
	}
}

// A give-back whose target already published its release naming the source
// ends on the source without the target: the target, down since, is not asked.
func TestGiveBack_TargetDownAfterItsRelease(t *testing.T) {
	h := newHWorld(t)
	h.cutOnce[nodeB+" POST "+hImp+"/promote"] = true
	h.move("start")
	h.cutOnce[hTakeBack] = true
	if _, errOut, code := h.move("give-back"); code == 0 {
		t.Fatalf("cut give-back: %s", errOut)
	}
	if h.l.Read(context.Background(), fleet.ProjectKey(fleet.TypeRelease, mvRef, 2)).State != fleet.Valid {
		t.Fatal("the target's release is not published")
	}
	h.down[nodeB] = true
	out, errOut, code := h.move("give-back")
	if code != 0 || h.state[nodeA] != "active" || !strings.Contains(out, `"epoch":3`) {
		t.Errorf("%d %s %s", code, out, errOut)
	}
}

// A target that cannot be asked for its admission (here a node without the
// route) is not read as admitting: plan and start are refused with the other
// refusals found, and the source is asked nothing.
func TestMove_AdmissionUnasked(t *testing.T) {
	for _, verb := range []string{"plan", "start"} {
		h := newHWorld(t)
		h.pf.Set = ""
		h.pre = func(c hCall) (int, []byte, bool) {
			if c.node == nodeB && strings.HasSuffix(c.path, "/admission") {
				return 404, []byte(`{"code":"not_found","message":"no such route"}`), true
			}
			return 0, nil, false
		}
		_, errOut, code := h.move(verb)
		if code != 1 || !strings.Contains(errOut, "whether "+nodeB+" admits "+mvRef+" could not be asked") ||
			!strings.Contains(errOut, "has no backup set") || h.state[nodeA] != "active" ||
			h.delivered(nodeA+" POST "+hProj+"/move/out") != 0 || h.delivered(nodeB+" POST "+hImp+"/offer") != 0 {
			t.Errorf("%s: %d %s", verb, code, errOut)
		}
	}
}

// A move that ends after the target serves the project (here its records
// could not be listed) advises only the resume: a give-back is refused then.
func TestMoveEnd_TargetServes(t *testing.T) {
	h := newHWorld(t)
	h.post = func(c hCall) {
		if c.String() == nodeB+" POST "+hImp+"/promote" {
			h.l.mu.Lock()
			h.l.listFail = errors.New("Client.Timeout exceeded while awaiting headers")
			h.l.mu.Unlock()
		}
	}
	_, errOut, code := h.move("start")
	if code != 1 || h.state[nodeB] != "active" || !strings.Contains(errOut, nodeB+" serves it: supapace fleet move resume --dir ") ||
		strings.Contains(errOut, "fleet move give-back --dir") {
		t.Errorf("%d %s", code, errOut)
	}
}
