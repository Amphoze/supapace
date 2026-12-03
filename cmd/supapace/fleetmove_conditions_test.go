package main

import (
	"strings"
	"testing"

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
		if _, errOut, code := w.move(verb); code == 0 || !strings.Contains(errOut, "created on") || len(w.calls) != 0 {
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
	if _, errOut, code := w.move("confirm"); code == 0 || w.count(nodeA+" POST "+hProj+"/move/cleanup") != 0 {
		t.Errorf("target importing: %d %s", code, errOut)
	}
	w = newWorld(t)
	w.move("start")
	w.newOp(nodeA, "move-cleanup", nil, nil, nil)
	if _, errOut, code := w.move("confirm"); code != 0 || w.count(nodeA+" POST "+hProj+"/move/cleanup") != 0 {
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
