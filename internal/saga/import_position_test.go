package saga

import (
	"context"
	"crypto/ed25519"
	"runtime"
	"slices"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/store"
)

// The import, the promotion and the wipe at their edges: where a replay is asked to
// stop and what proves it got there, at the edges of the arithmetic; a
// promotion never on less than a valid release naming this import and its
// own valid claim; a step repeated after a crash has no second effect; a
// wipe never removes a project in service.

// seg0 clears the low 24 bits of the whole 64-bit position, the high part
// included; held compares against it exactly.
func TestHeldArithmeticEdges(t *testing.T) {
	for lsn, want := range map[string]uint64{
		"0/9000028":   0x9000000,
		"1/28":        1 << 32,
		"1/1000028":   1<<32 | 0x1000000,
		"2A/FF000028": 0x2A<<32 | 0xFF000000,
		"0/28":        0,
	} {
		if got := seg0(lsn); got != want {
			t.Errorf("seg0(%s) = %#x, want %#x", lsn, got, want)
		}
	}
	cd := func(min string, mtl, tl int) agent.ControlData {
		return agent.ControlData{State: heldState, CheckpointLSN: "0/1000080", Timeline: tl, MinRecoveryLSN: min, MinRecoveryTimeline: mtl}
	}
	for _, c := range []struct {
		name string
		cd   agent.ControlData
		lsn  string
		tl   int
		want stop
	}{
		{"high part: exactly seg0", cd("1/0", 3, 3), "1/28", 3, stopHeld},
		{"high part: just below seg0", cd("0/FFFFFFFF", 3, 3), "1/28", 3, stopShort},
		{"high part: one past seg0", cd("1/1", 3, 3), "1/28", 3, stopWrong},
		{"high part: low word equal, high word lower", cd("0/1000000", 1, 1), "1/1000028", 1, stopShort},
		{"high part: low word equal, high word higher", cd("2/1000000", 1, 1), "1/1000028", 1, stopWrong},
		{"timeline 0 signed", cd("0/9000000", 0, 0), finalLSN, 0, stopHeld},
		{"min timeline right, checkpoint timeline wrong", cd("1/0", 3, 2), "1/28", 3, stopWrong},
		{"min timeline wrong, checkpoint timeline right", cd("1/0", 2, 3), "1/28", 3, stopWrong},
		{"state with a trailing space", agent.ControlData{State: heldState + " ", Timeline: 1, MinRecoveryLSN: heldLSN, MinRecoveryTimeline: 1}, finalLSN, 1, stopUnknown},
		{"empty control data", agent.ControlData{}, finalLSN, 1, stopUnknown},
		{"minimum with a 9-digit word", cd("0/109000000", 1, 1), finalLSN, 1, stopWrong},
		{"minimum with a sign", cd("0/+9000000", 1, 1), finalLSN, 1, stopWrong},
	} {
		if got := held(c.cd, c.lsn, c.tl); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// The first step refuses every final position that is not the first record
// of its segment and every record before it that is not in an earlier
// segment, with the high part of the position non-zero; it takes the ones
// that are, holds at the record before and proves the stop at seg0.
func TestImportOpen_PositionEdges(t *testing.T) {
	for _, c := range []struct{ lsn, prev string }{
		{"1/28", "1/0"},              // prev == seg0(L), high part non-zero
		{"1/1000028", "1/1000000"},   // prev == seg0(L), mid-word segment
		{"1/1000028", "1/1000001"},   // prev above seg0(L)
		{"1/1000028", "1/1000028"},   // prev == L
		{"1/1000028", "2/0"},         // prev above L
		{"0/9000029", prevLSN},       // L one past 0x28
		{"0/9000027", prevLSN},       // L one before 0x28
		{"0/9000000", prevLSN},       // L at offset 0
		{"0/28", "0/0"},              // segment 0: nothing is before it
		{"0/109000028", prevLSN},     // nine digits
		{"1/1000028", "0/FFFFFFFFF"}, // nine-digit prev
	} {
		t.Run(c.lsn+"_"+c.prev, func(t *testing.T) {
			x := newIx(t)
			x.sl.hdr.LSN, x.sl.hdr.Prev = c.lsn, c.prev
			op := x.imported()
			wantCode(t, op, "failed", "bundle_refused")
			if len(x.kinds(op.ID)) != 0 || x.e.project(x.ref).UID != nil {
				t.Fatalf("a refused position placed or fetched: %v", x.kinds(op.ID))
			}
		})
	}
	// Taken: a high part, and a segment that is not the first of its word.
	for _, c := range []struct{ lsn, prev, min string }{
		{"1/28", "0/FFFFFF00", "1/0"},
		{"2A/FF000028", "2A/FEFFFFF0", "2A/FF000000"},
	} {
		t.Run("taken_"+c.lsn, func(t *testing.T) {
			x := newIx(t)
			x.sl.hdr.LSN, x.sl.hdr.Prev = c.lsn, c.prev
			x.set(func() { x.stops = func(int) (string, int) { return c.min, 1 } })
			op := x.imported()
			if op.State != "done" {
				t.Fatalf("%+v", op)
			}
			res := x.result(op.ID)
			if raw(res, "ready") != "true" || raw(res, "lsn") != `"`+c.lsn+`"` || raw(res, "min_recovery_lsn") != `"`+c.min+`"` {
				t.Fatalf("result %s", op.Result)
			}
			if j := x.jobs(op.ID, "I6")[0]; j.Params["hold"] != true || j.Params["target"].(map[string]any)["lsn"] != c.prev {
				t.Fatalf("hold %v", j.Params)
			}
			if j := x.jobs(op.ID, "I3")[0]; j.Params["to"] != "lsn:"+c.prev {
				t.Fatalf("fetch %v", j.Params)
			}
		})
	}
}

// Header values the first step refuses before anything is placed:
// timeline 0, no set, a source other than the import's location, a record
// of 0 rows over 0 loaded rows. A stanza that is not this node's ends the
// import at placement, before any fetch.
func TestImportOpen_BadHeader(t *testing.T) {
	for name, c := range map[string]struct {
		arrange func(x *ix)
		code    string
	}{
		"timeline 0":                {func(x *ix) { x.sl.hdr.Timeline = 0 }, "bundle_refused"},
		"negative timeline":         {func(x *ix) { x.sl.hdr.Timeline = -1 }, "bundle_refused"},
		"no set":                    {func(x *ix) { x.sl.hdr.Set = "" }, "bundle_refused"},
		"another source":            {func(x *ix) { x.sl.hdr.Source = "node-c" }, "bundle_refused"},
		"another ref":               {func(x *ix) { x.sl.hdr.Ref = "zzzzzzzzzzzzzzzzzzzz" }, "bundle_refused"},
		"epoch of the claim itself": {func(x *ix) { x.sl.hdr.Epoch = 2 }, "bundle_refused"},
		"empty record": {func(x *ix) {
			sql(x.e.t, "delete from foreign_object where subject = $1", x.ref)
			x.sl.hdr.RecordRows = 0
		}, "record_missing"},
		"claim signed by this node": {func(x *ix) {
			x.fl.verdicts[fleet.ProjectKey(fleet.TypeClaim, x.ref, 1)] = fleet.Verdict{State: fleet.Valid, Obj: &fleet.Object{Type: fleet.TypeClaim, Signer: selfNode}}
		}, "not_owner"},
	} {
		t.Run(name, func(t *testing.T) {
			x := newIx(t)
			c.arrange(x)
			op := x.imported()
			wantCode(t, op, "failed", c.code)
			if len(x.kinds(op.ID)) != 0 || x.e.project(x.ref).UID != nil {
				t.Fatalf("a refused header placed or fetched: %v", x.kinds(op.ID))
			}
		})
	}
	x := newIx(t)
	x.sl.hdr.Stanza = x.ref + "-9"
	op := x.imported()
	wantCode(t, op, "failed", "stanza_mismatch")
	if len(x.kinds(op.ID)) != 0 {
		t.Fatalf("fetched under another stanza: %v", x.kinds(op.ID))
	}
	// The release key unread alone (the claim read valid) waits too.
	x = newIx(t)
	rk := fleet.ProjectKey(fleet.TypeRelease, x.ref, 1)
	x.fl.set(func() { x.fl.verdicts[rk] = fleet.Verdict{State: fleet.Unknown} })
	id := x.submitImport()
	x.waits(id, "")
	x.fl.set(func() { delete(x.fl.verdicts, rk) })
	if op := x.finish(id); op.State != "done" {
		t.Fatalf("%+v", op)
	}
}

// The lower bound: short, short, then at seg0 on the third hold is ready —
// the second extra pass is allowed. Short then beyond is final at once, and
// short then another timeline too: neither is held again.
func TestHoldAgain_Boundaries(t *testing.T) {
	x := newIx(t)
	x.set(func() {
		x.stops = func(n int) (string, int) {
			if n < 3 {
				return "0/8FFFFFF", 1
			}
			return heldLSN, 1
		}
	})
	op := x.imported()
	if op.State != "done" || countOf(x.kinds(op.ID), "I6/recover") != 3 || countOf(x.kinds(op.ID), "I5/restore") != 1 {
		t.Fatalf("%+v %v", op, x.kinds(op.ID))
	}
	for name, then := range map[string]struct {
		lsn string
		tl  int
	}{"beyond": {"0/9000001", 1}, "other timeline": {heldLSN, 2}, "beyond in a later word": {"1/0", 1}} {
		x = newIx(t)
		x.set(func() {
			x.stops = func(n int) (string, int) {
				if n == 1 {
					return "0/80020F8", 1
				}
				return then.lsn, then.tl
			}
		})
		op := x.imported()
		wantCode(t, op, "failed", "replay_short")
		if countOf(x.kinds(op.ID), "I6/recover") != 2 || raw(x.result(op.ID), "ready") == "true" {
			t.Fatalf("%s: %v, result %s, op %s %q", name, x.kinds(op.ID), op.Result, op.State, op.LastError)
		}
	}
}

// The promotion's authority: a release key the ledger does not answer for
// (alone) waits and promotes nothing — no claim, no start, no re-key; read
// invalid then, it ends.
func TestPromote_UnknownReleaseWaitsInvalidEnds(t *testing.T) {
	x := newIx(t)
	if op := x.imported(); op.State != "done" {
		t.Fatalf("%+v", op)
	}
	x.rx.ag.reset()
	rk := fleet.ProjectKey(fleet.TypeRelease, x.ref, 1)
	x.fl.set(func() {
		x.fl.published = true
		x.fl.verdicts[rk] = fleet.Verdict{State: fleet.Unknown, Reason: fleet.ReasonUnreadable}
	})
	id := x.submitPromote()
	x.waits(id, "")
	if _, ok := x.token(2, "claim"); ok || slices.Contains(x.calls(), "Rekey") || slices.Contains(x.calls(), "EnsureCluster") || len(x.kinds(id)) != 0 {
		t.Fatalf("promoted on an unread release: %v %v", x.calls(), x.kinds(id))
	}
	x.fl.set(func() {
		x.fl.verdicts[rk] = fleet.Verdict{State: fleet.Invalid, Reason: fleet.ReasonWrongSigner,
			Obj: &fleet.Object{Type: fleet.TypeRelease, Signer: srcNode, Target: selfNode, Record: x.record, LSN: finalLSN}}
	})
	wantCode(t, x.finish(id), "failed", "no_release")
	if _, ok := x.token(2, "claim"); ok || x.e.project(x.ref).State != "importing" {
		t.Fatal("an invalid release promoted")
	}
}

// Another claim is the valid object of the epoch this node claims: the
// promotion ends, nothing is served, the row stays importing.
func TestPromote_AnotherClaimWins(t *testing.T) {
	x := newIx(t)
	x.imported()
	x.release(selfNode, x.record, finalLSN)
	x.fl.set(func() {
		x.fl.verdicts[fleet.ProjectKey(fleet.TypeClaim, x.ref, 2)] = fleet.Verdict{State: fleet.Valid, Hash: fleet.HashOf([]byte("someone else's claim")),
			Obj: &fleet.Object{Type: fleet.TypeClaim, Signer: "node-c"}}
	})
	wantCode(t, x.finish(x.submitPromote()), "failed", "claim_lost")
	if p := x.e.project(x.ref); p.State != "importing" || p.OwnerEpoch != 0 || slices.Contains(x.calls(), "SetRoute") {
		t.Fatalf("%+v %v", p, x.calls())
	}
	if tok, _ := x.token(2, "claim"); tok.PublishedAt != nil {
		t.Fatal("this node's claim was marked published while another is the valid object")
	}
}

// crashFleet ends the worker the first time it is asked about this node's
// claim after storing it: the step is repeated by the next worker.
type crashFleet struct {
	*importFleet
	key     string
	mu      sync.Mutex
	crashed bool
}

func (f *crashFleet) Judge(ctx context.Context, keys ...string) (map[string]fleet.Verdict, error) {
	f.mu.Lock()
	crash := !f.crashed && slices.Contains(keys, f.key)
	f.crashed = f.crashed || crash
	f.mu.Unlock()
	if crash {
		runtime.Goexit()
	}
	return f.importFleet.Judge(ctx, keys...)
}

// A crash after the claim is stored, before it is read back: the repeated
// step signs nothing anew and the promotion ends served at the one claim.
func TestPromote_CrashAfterClaimStored(t *testing.T) {
	x := newIx(t)
	x.imported()
	x.release(selfNode, x.record, finalLSN)
	x.fl.set(func() { x.fl.published = true })
	cf := &crashFleet{importFleet: x.fl, key: fleet.ProjectKey(fleet.TypeClaim, x.ref, 2)}
	x.r.SetFleet(cf)
	id := x.submitPromote()
	x.stopWorker()
	x.stopWorker = nil
	<-x.e.run(x.r)
	if _, ok := x.token(2, "claim"); !ok {
		t.Fatalf("not crashed after the claim: %+v", x.e.op(id))
	}
	x.stopWorker = x.e.start(x.r)
	op := x.finish(id)
	if op.State != "done" || x.e.project(x.ref).State != "active" {
		t.Fatalf("%+v", op)
	}
	var claims int
	x.fl.set(func() {
		for _, o := range x.fl.signed {
			if o.Type == fleet.TypeClaim {
				claims++
			}
		}
	})
	if claims != 1 {
		t.Fatalf("%d claims signed", claims)
	}
}

// A crash after the row entered service, before the route: the repeated
// step opens the route; the row stays active at the claimed epoch.
func TestPromote_CrashAfterFinishBeforeRoute(t *testing.T) {
	x := newIx(t)
	x.imported()
	x.release(selfNode, x.record, finalLSN)
	x.fl.set(func() { x.fl.published = true })
	crashed := false
	x.ag.setHook(func(ctx context.Context, c call) {
		if c.Method == "SetRoute" && !crashed && x.e.project(x.ref).State == "active" {
			crashed = true
			runtime.Goexit()
		}
	})
	id := x.submitPromote()
	x.stopWorker()
	x.stopWorker = nil
	<-x.e.run(x.r)
	if !crashed {
		t.Fatalf("not crashed at the route: %+v", x.e.op(id))
	}
	x.stopWorker = x.e.start(x.r)
	op := x.finish(id)
	if p := x.e.project(x.ref); op.State != "done" || p.State != "active" || p.OwnerEpoch != 2 {
		t.Fatalf("%+v %+v", op, p)
	}
	x.e.ag.locked(func() {
		if rt := x.e.ag.route[x.ref]; rt.State != "active" {
			t.Errorf("route %+v", rt)
		}
	})
}

// crashSealer ends the worker the first time the import's secrets are
// destroyed.
type crashSealer struct {
	*fakeSealer
	mu      sync.Mutex
	crashed bool
}

func (s *crashSealer) Forget(ctx context.Context, ref string) error {
	s.mu.Lock()
	crash := !s.crashed
	s.crashed = true
	s.mu.Unlock()
	if crash {
		runtime.Goexit()
	}
	return s.fakeSealer.Forget(ctx, ref)
}

// A wipe that crashes in its last step, after the keys are destroyed and the
// row ended: repeated, it ends done, aborted, with no key row and the
// secrets destroyed.
func TestWipe_CrashInLastStep(t *testing.T) {
	x := newIx(t)
	x.imported()
	id, err := x.e.st.SubmitImportWipe(context.Background(), x.ref)
	must(t, err)
	x.r.SetSealer(&crashSealer{fakeSealer: x.sl})
	x.stopWorker()
	x.stopWorker = nil
	<-x.e.run(x.r)
	x.stopWorker = x.e.start(x.r)
	op := x.finish(id)
	if op.State != "done" || x.e.project(x.ref).State != "aborted" || x.keyRows() != 0 || !slices.Contains(x.sl.forgot(), x.ref) {
		t.Fatalf("%+v, %s, %d key rows, forgotten %v", op, x.e.project(x.ref).State, x.keyRows(), x.sl.forgot())
	}
}

// A wipe queued while the promotion's last step runs, and the row then
// entered service (FinishImport committed first): the wipe must remove
// nothing of a project in service — not its route, its cluster, its files or
// its keys. Either the entry is refused while the wipe is open, or the wipe
// refuses a row that is not an import.
func TestWipe_NeverRemovesAProjectInService(t *testing.T) {
	x := newIx(t)
	x.imported()
	ctx := context.Background()
	id, err := x.e.st.SubmitImportWipe(ctx, x.ref)
	must(t, err)
	tok := store.FleetToken{Ref: x.ref, Epoch: 2, Kind: "claim", Body: []byte("this node's claim of epoch 2")}
	must(t, x.e.st.PutFleetToken(ctx, tok))
	must(t, x.e.st.MarkFleetTokenPublished(ctx, x.ref, 2, "claim"))
	if err := x.e.st.FinishImport(ctx, x.ref, 2); err != nil {
		return // refused while the wipe is open: nothing to remove
	}
	keys := x.keyRows()
	x.rx.ag.reset()
	x.finish(id)
	if p := x.e.project(x.ref); p.State != "active" {
		t.Errorf("the wipe ended a project in service: %s", p.State)
	}
	if n := x.keyRows(); n != keys {
		t.Errorf("the wipe destroyed %d key rows of a project in service", keys-n)
	}
	for _, m := range []string{"StopCluster", "PurgeDir", "PurgeRepo", "RemoveNetwork"} {
		if slices.Contains(x.agentSeq(), m) {
			t.Errorf("the wipe called %s on a project in service", m)
		}
	}
}

// A recover job that failed, leaving a stop below the proof's position, is
// not the lower bound of a done replay: it starts a new pass from the wipe,
// never a further hold on the same directory.
func TestHoldAgain_OnlyAfterADoneJob(t *testing.T) {
	x := newIx(t)
	x.set(func() {
		prev := x.onJob
		x.onJob = func(j store.Job, n int) (jobEnd, bool) {
			out, ok := prev(j, n)
			if j.Kind == "recover" && n == 1 {
				x.ia.setCD(agent.ControlData{State: heldState, CheckpointLSN: "0/7000080", Timeline: 1, MinRecoveryLSN: "0/80020F8", MinRecoveryTimeline: 1})
				return failEnd("recovery_failed"), true
			}
			return out, ok
		}
	})
	op := x.imported()
	if op.State != "done" || countOf(x.kinds(op.ID), "I5/restore") != 2 || countOf(x.agentSeq(), "WipeData") != 2 {
		t.Fatalf("%+v %v %v", op, x.kinds(op.ID), x.agentSeq())
	}
}

// gateFleet runs once, inside the gate of the entry into service, what the
// test gives it: a give-back that commits while P5 runs.
type gateFleet struct {
	*importFleet
	once sync.Once
	at   func()
}

func (f *gateFleet) Gate(ctx context.Context, ref string, epoch uint64) (fleet.GateResult, error) {
	f.once.Do(f.at)
	return f.importFleet.Gate(ctx, ref, epoch)
}

// A give-back that commits while the entry into service runs: the row is
// moved, the entry is refused, and the route is never opened for it.
func TestPromote_NoRouteWhenTheEntryIsRefused(t *testing.T) {
	x := newIx(t)
	x.imported()
	x.release(selfNode, x.record, finalLSN)
	x.fl.set(func() { x.fl.published = true })
	_, key, err := ed25519.GenerateKey(nil)
	must(t, err)
	gf := &gateFleet{importFleet: x.fl, at: func() {
		ctx := context.Background()
		c, err := x.e.st.GetFleetToken(ctx, x.ref, 2, "claim")
		if err != nil {
			t.Error(err)
			return
		}
		rel, err := fleet.Sign(key, fleet.Object{Type: fleet.TypeRelease, Fleet: "f1", Ref: x.ref, Epoch: 2, Signer: selfNode,
			Auth: fleet.HashOf(c.Body), Target: srcNode, Record: x.record, LSN: finalLSN})
		if err != nil {
			t.Error(err)
			return
		}
		if err := x.e.st.GiveBack(ctx, x.ref, c, store.FleetToken{Ref: x.ref, Epoch: 2, Kind: "release", Body: rel}); err != nil {
			t.Error(err)
		}
	}}
	x.r.SetFleet(gf)
	x.rx.ag.reset()
	id := x.submitPromote()
	x.e.wait(id, "ended", func(op store.Operation) bool { return op.State == "done" || op.State == "failed" })
	x.stopWorker()
	x.stopWorker = nil
	if p := x.e.project(x.ref); p.State != "moved" {
		t.Fatalf("project %s", p.State)
	}
	if slices.Contains(x.calls(), "SetRoute") {
		t.Errorf("the route of a given-back project was set: %v", x.agentSeq())
	}
	if op := x.e.op(id); op.State != "failed" {
		t.Errorf("the promotion of a given-back project ended %s", op.State)
	}
}

// The seed's stanza is recorded as existing by the import itself, so that
// nothing on this node creates it over the source's.
func TestImportSeed_RecordsTheStanza(t *testing.T) {
	x := newIx(t)
	sql(t, "update backup_state set stanza_created = false where subject = $1", x.ref)
	op := x.imported()
	bs, err := x.e.st.GetBackupState(context.Background(), x.ref)
	must(t, err)
	if op.State != "done" || !bs.StanzaCreated || slices.Contains(x.kinds(op.ID), "I4/stanza-create") {
		t.Fatalf("%+v, stanza recorded %v, %v", op, bs.StanzaCreated, x.kinds(op.ID))
	}
}
