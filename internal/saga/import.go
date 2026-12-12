package saga

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/store"
)

// The target side of a move, in three operations.
//
// An import restores the project here from the source node's location: the
// set and the archive the source's signed record names, fetched with the
// import's transfer credential, replayed to the position the source signed
// and stopped there, before promotion. It ends ready with nothing started
// and nothing claimed: until the source's release is in the ledger the
// source may still resume, and this copy is wiped.
//
// A promotion takes the held copy into service, on the authority of the
// source's valid release naming this node and this import (its record and
// its position): promotion to a new timeline, the re-key, the start, the
// services, this node's claim read back valid from the ledger, a full backup
// into this node's own location, the gate, and only then the row active and
// the route.
//
// A wipe removes everything an import made on this node, keys included.
//
// Everything read from the ledger is judged by the node's fleet engine: only
// a valid object decides; a read the ledger did not answer waits.
var (
	importSteps = []step{
		{id: "I1", do: (*job).importOpen},
		{id: "I2", do: (*job).importPlace},
		{id: "I3", do: (*job).restoreFetch},
		{id: "I4", do: (*job).importSeed},
		{id: "I5", do: (*job).importFiles},
		{id: "I6", do: (*job).importHold},
	}
	promoteSteps = []step{
		{id: "P1", do: (*job).promoteAuthority},
		{id: "P2f", do: (*job).promoteFiles},
		{id: "P2h", do: (*job).promoteHold},
		{id: "P2", do: (*job).promoteRecover},
		{id: "P2k", do: (*job).restoreRekey},
		{id: "P2s", do: (*job).restoreStart},
		{id: "P2v", do: (*job).restoreServices},
		{id: "P3", do: (*job).promoteClaim},
		{id: "P4p", do: (*job).pushEmpty},
		{id: "P4r", do: (*job).replicate},
		{id: "P4c", do: func(x *job, ctx context.Context) error {
			return x.awaitFinal(ctx, "check", restoredLink, "tablespace", "symlink")
		}},
		{id: "P4b", do: func(x *job, ctx context.Context) error {
			return x.awaitFinal(ctx, "backup", restoredLink, "tablespace", "symlink")
		}},
		{id: "P4s", do: (*job).replicate},
		{id: "P5", do: (*job).promoteServe},
	}
	wipeSteps = []step{
		{id: "W1", do: (*job).wipeFiles},
		{id: "W2", do: (*job).wipeKeys},
	}
)

func init() {
	tables["import"] = importSteps
	tables["import-promote"] = promoteSteps
	tables["import-wipe"] = wipeSteps
}

// stepAlias gives, for an import and a promotion, the step of their own
// table that stands where the restore's functions name one of the restore's:
// the fetch (T5a), the wipe before the restore job (T5) and the stop that
// begins a new pass (T3).
var stepAlias = map[string]map[string]string{
	"import":         {"T5a": "I3", "T5": "I5", "T3": "I5"},
	"import-promote": {"T5a": "P2f", "T5": "P2f", "T3": "P2f"},
}

// at is the id, in the running operation's table, of the restore step id.
func (x *job) at(id string) string {
	if alias, ok := stepAlias[x.op.Kind][id]; ok {
		return alias
	}
	return id
}

// importParams are what an import's first step writes from the bundle's
// header, beside the restore's own members (set, to, timeline, from); a
// promotion carries them over.
type importParams struct {
	Loc     string `json:"loc"`   // the source node: its location, and the record's rows
	Epoch   uint64 `json:"epoch"` // the source's epoch N; this node claims N+1
	LSN     string `json:"lsn"`   // the final position the source signed: its shutdown checkpoint
	Prev    string `json:"prev"`  // the record before it: where the replay is asked to stop
	Again   int    `json:"hold_again"`
	Record  string `json:"record"` // the record's hash
	Release string `json:"release_hash"`
}

func (x *job) ip() (importParams, restoreParams, error) {
	var p importParams
	rp, err := x.rp()
	if err == nil && json.Unmarshal(x.op.Params, &p) != nil {
		err = final("internal", errors.New("the import's parameters do not parse"))
	}
	return p, rp, err
}

var signedLSNRE = regexp.MustCompile(`^[0-9A-F]{1,8}/[0-9A-F]{1,8}$`)

// engine returns the node's fleet membership, its sealer and its records; a
// node without them runs no import.
func (x *job) engine() (Fleet, Sealer, Records, error) {
	fl := x.r.fleet()
	if fl == nil || x.r.sl == nil || x.r.rec == nil {
		return nil, nil, nil, final("not_in_fleet", errors.New("this node is in no fleet"))
	}
	return fl, x.r.sl, x.r.rec, nil
}

// judged reads keys through the fleet engine; a key it did not answer for is
// unknown.
func judged(ctx context.Context, fl Fleet, keys ...string) (map[string]fleet.Verdict, error) {
	m, err := fl.Judge(ctx, keys...)
	if err != nil {
		return nil, err
	}
	out := map[string]fleet.Verdict{}
	for _, k := range keys {
		out[k] = m[k] // absent from the answer: the zero verdict, unknown
	}
	return out, nil
}

// I1: the stored bundle opened — its seal is the source's, by the source's
// valid enrolment, and it names this node and this node's offer — and its
// header written into the parameters; the ledger read: the source's claim at
// the header's epoch is valid and its own, and no valid release of that
// epoch exists yet (a release found here is an earlier attempt's: this
// bundle is not the one it names). The record's rows are those the header
// counts: the source signed it after its last replication, so the fetch
// starts on what the location holds — never on an offer alone. A read the
// ledger did not answer waits.
func (x *job) importOpen(ctx context.Context) error {
	fl, sl, _, err := x.engine()
	if err != nil {
		return err
	}
	loc := param(x.op.Params, "loc")
	claim, err := x.r.st.ImportEpoch(ctx, x.op.Ref)
	if errors.Is(err, store.ErrNotFound) {
		return final("no_offer", errors.New("this node holds no offer for the project"))
	}
	if err != nil {
		return err
	}
	// Which offer this import is of, by its hash, before anything is judged:
	// whoever carried the offer tells this attempt from an earlier one by it.
	offer, err := x.r.st.GetFleetToken(ctx, x.op.Ref, claim, "offer")
	if err != nil {
		return err
	}
	if err := x.result(ctx, map[string]any{"offer": fleet.HashOf(offer.Body).String()}); err != nil {
		return err
	}
	tok, err := x.r.st.GetFleetToken(ctx, x.op.Ref, claim-1, "bundle")
	if errors.Is(err, store.ErrNotFound) {
		return final("no_bundle", errors.New("this node holds no bundle for its offer"))
	}
	if err != nil {
		return err
	}
	h, body, err := sl.Open(ctx, tok.Body)
	clear(body)
	if err != nil {
		return final("bundle_refused", fmt.Errorf("the bundle does not open: %w", err))
	}
	switch {
	case h.Ref != x.op.Ref || h.Target != fl.Self() || h.Source != loc || int64(h.Epoch)+1 != claim:
		return final("bundle_refused", errors.New("the bundle is not of this project, from its source, to this node's offer"))
	case !signedLSNRE.MatchString(h.LSN) || !signedLSNRE.MatchString(h.Prev) || h.Timeline < 1 || h.Set == "":
		return final("bundle_refused", errors.New("the bundle's header names no set, timeline or position"))
	case lsnValue(h.LSN)-seg0(h.LSN) != firstRecord || lsnValue(h.Prev) >= seg0(h.LSN):
		return final("bundle_refused", errors.New("the bundle's final position is not the first record of its segment, or the record before it is not in an earlier one"))
	}
	ck, rk := fleet.ProjectKey(fleet.TypeClaim, h.Ref, h.Epoch), fleet.ProjectKey(fleet.TypeRelease, h.Ref, h.Epoch)
	v, err := judged(ctx, fl, ck, rk)
	if err != nil {
		return err
	}
	switch {
	case v[ck].State == fleet.Unknown || v[rk].State == fleet.Unknown:
		return &later{d: x.r.waitEvery}
	case v[ck].State != fleet.Valid || v[ck].Obj.Signer != h.Source:
		return final("not_owner", fmt.Errorf("the ledger does not show %s as the project's owner at epoch %d", h.Source, h.Epoch))
	case v[rk].State == fleet.Valid:
		return final("released", fmt.Errorf("the ledger already holds a release of epoch %d: this bundle is not the one it names", h.Epoch))
	}
	rows, err := x.r.st.ForeignRows(ctx, x.op.Ref, loc, func(jobio.PlanRow) error { return nil })
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if rows == 0 || rows != h.RecordRows {
		return final("record_missing", fmt.Errorf("the source's record is not loaded: %d rows of %d", rows, h.RecordRows))
	}
	// The fetch and the replay reach the record before the signed position:
	// that position's own segment is in no archive.
	return x.patch(ctx, map[string]any{"from": "offsite", "set": h.Set, "to": "lsn:" + h.Prev, "timeline": h.Timeline,
		"epoch": h.Epoch, "lsn": h.LSN, "prev": h.Prev, "record": h.Record.String(), "stanza": h.Stanza})
}

// I2: the project placed (a uid, a slice, after admission), its directory,
// repository directory and network made and its platform files rendered, as
// a restore does on a node that holds nothing of the project; and the
// stanza the source names is the one this node's jobs will use. No stanza is
// created here: the seed brings the source's.
func (x *job) importPlace(ctx context.Context) error {
	if _, err := x.r.st.PlaceImport(ctx, x.op.Ref); errors.Is(err, store.ErrNodeFull) {
		return final("node_full", err)
	} else if err != nil {
		return err
	}
	s, err := x.current(ctx)
	if err != nil {
		return err
	}
	if s.Layout != 2 {
		return final("internal", errors.New("the imported project has no backups: nothing to restore it from"))
	}
	for _, f := range []func(context.Context, agent.Spec) error{x.r.ag.EnsureDir, x.r.ag.EnsureRepoDir, x.r.ag.EnsureNetwork, x.r.ag.RenderCluster} {
		if err := f(ctx, s); err != nil {
			return err
		}
	}
	if err := x.r.st.EnsureBackupState(ctx, x.op.Ref); err != nil {
		return err
	}
	bs, err := x.r.st.GetBackupState(ctx, x.op.Ref)
	if err != nil {
		return err
	}
	if want := param(x.op.Params, "stanza"); want != x.op.Ref+"-"+bs.Incarnation {
		return final("stanza_mismatch", fmt.Errorf("the source's stanza %.64q is not this node's %s-%s", want, x.op.Ref, bs.Incarnation))
	}
	return nil
}

// I4: the restore's seed; then the stanza recorded as existing, so that
// nothing on this node ever creates it over the source's.
func (x *job) importSeed(ctx context.Context) error {
	if err := x.restoreSeed(ctx); err != nil {
		return err
	}
	return x.r.st.MarkStanza(ctx, x.op.Ref)
}

// I5 (and a promotion's second pass): the data directory emptied before each
// restore job of a pass, then the restore's own step. A step re-entered with
// its job ended wipes nothing.
func (x *job) importFiles(ctx context.Context) error {
	if _, ok, err := x.latestJob(ctx); err != nil {
		return err
	} else if !ok {
		s, err := x.current(ctx)
		if err != nil {
			return err
		}
		if err := x.r.ag.WipeData(ctx, s); err != nil {
			return err
		}
		// A new directory: its holds are counted anew.
		if err := x.patch(ctx, map[string]any{"hold_again": 0}); err != nil {
			return err
		}
	}
	return x.restoreFiles(ctx)
}

// heldState is what pg_controldata says of a cluster stopped by its recovery
// at the target, before promotion.
const heldState = "shut down in recovery"

// A server that archives switches segment before its shutdown checkpoint: the
// signed position is the first record of a segment no archive holds, at
// firstRecord past the segment's start. A replay can only be asked to stop
// at the record before it, and proves that it consumed everything up to the
// signed position by where its minimum recovery position then stands: the
// start of that segment.
const (
	firstRecord = 0x28
	holdAgain   = 2 // further holds of one directory whose minimum stood below the proof's
)

// seg0 is the start of the segment lsn lies in (16 MiB segments).
func seg0(lsn string) uint64 { return lsnValue(lsn) &^ (1<<24 - 1) }

// stop is where a stopped cluster's control data says its replay ended,
// against the position the source signed.
type stop int

const (
	stopUnknown stop = iota // not cleanly stopped in recovery: it proves no position
	stopShort               // below the proof's position; a lower bound, the replay may have gone further
	stopHeld                // the held copy
	stopWrong               // beyond it, or on another timeline: this directory is never the held copy
)

// held judges the control data of a stopped cluster: the held copy is
// stopped in recovery with its minimum recovery position at the start of the
// signed position's segment, on the signed timeline, its latest checkpoint
// on that timeline too. Where the latest checkpoint is proves nothing: it is
// some earlier one of the archive.
func held(cd agent.ControlData, lsn string, timeline int) stop {
	at, want := lsnValue(cd.MinRecoveryLSN), seg0(lsn)
	switch {
	case cd.State != heldState:
		return stopUnknown
	case !signedLSNRE.MatchString(cd.MinRecoveryLSN) || at > want || cd.MinRecoveryTimeline != timeline || cd.Timeline != timeline:
		return stopWrong
	case at < want:
		return stopShort
	}
	return stopHeld
}

// I6 (and a promotion's second pass): the recover job with hold — replay to
// the record before the signed position, then stop instead of promoting.
// Whatever the job reports, the step believes the stopped cluster's own
// control data: ready only when it is the held copy's. A stop below the
// proof's position after a done job is a lower bound: the same hold runs
// again on the same directory, holdAgain times at most. A stop beyond it or
// on another timeline, a replay the archive could not carry there, or a job
// that ended done elsewhere, is final (the record is what the source signed:
// no further pass reads another); any other end, a job that did not end done
// on a cluster whose control data cannot be read included, is a new pass
// from the wipe. A read that fails after a job that ran the replay (done, or
// stopped short of the target) is an error: the step reads again.
func (x *job) importHold(ctx context.Context) error {
	p, rp, err := x.ip()
	if err != nil {
		return err
	}
	j, ok, err := x.latestJob(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return x.submitParams(ctx, "recover", map[string]any{"hold": true,
			"target": map[string]any{"lsn": p.Prev, "timeline": strconv.Itoa(rp.Timeline)}})
	}
	if err := x.r.ag.StopCluster(ctx, x.op.Ref); err != nil {
		return err
	}
	cd, err := x.r.ag.ControlData(ctx, x.op.Ref)
	if err != nil && (j.State == "done" || j.Code == "target_not_reached") {
		return err
	}
	// A job that ended otherwise may have ended before its cluster started
	// (no applied state, nothing to read): that proves no position, as an
	// unclean stop proves none.
	at := stopUnknown
	if err == nil {
		at = held(cd, p.LSN, rp.Timeline)
	}
	short := final("replay_short", fmt.Errorf("the replay stopped with its minimum recovery position at %.32q on timeline %d (%.32q, "+
		"latest checkpoint on timeline %d), not as the copy held before %s on timeline %d; this import is not ready: "+
		"submit its rows again to replay on, or abort the move",
		cd.MinRecoveryLSN, cd.MinRecoveryTimeline, cd.State, cd.Timeline, p.LSN, rp.Timeline))
	switch {
	case at == stopHeld && x.op.Kind != "import":
		return nil
	case at == stopHeld:
		return x.result(ctx, map[string]any{"ready": true, "lsn": p.LSN, "timeline": rp.Timeline,
			"min_recovery_lsn": cd.MinRecoveryLSN, "min_recovery_timeline": cd.MinRecoveryTimeline})
	case at == stopShort && j.State == "done" && p.Again < holdAgain:
		if err := x.patch(ctx, map[string]any{"hold_again": p.Again + 1}); err != nil {
			return err
		}
		return &rewind{to: x.step, cause: short}
	case at == stopWrong || j.State == "done" || j.Code == "target_not_reached":
		return short
	}
	cause, counted := jobCause(j)
	return &rewind{to: x.at("T5"), cause: cause, counted: counted}
}

// P1: the authority. The source's release of the import's epoch is valid in
// the ledger, names this node, and names this import: its record and its
// final position are the ones this node holds. A release of another attempt
// (another record or position) promotes nothing. No release, or one that is
// not valid, ends the promotion (it is submitted again once the release is
// published); a read the ledger did not answer waits.
func (x *job) promoteAuthority(ctx context.Context) error {
	fl, _, _, err := x.engine()
	if err != nil {
		return err
	}
	p, _, err := x.ip()
	if err != nil {
		return err
	}
	if p.Epoch == 0 || p.Record == "" || !signedLSNRE.MatchString(p.LSN) || !signedLSNRE.MatchString(p.Prev) {
		return final("internal", errors.New("the promotion's parameters name no import"))
	}
	rk := fleet.ProjectKey(fleet.TypeRelease, x.op.Ref, p.Epoch)
	v, err := judged(ctx, fl, rk)
	if err != nil {
		return err
	}
	rel := v[rk]
	switch {
	case rel.State == fleet.Unknown:
		return &later{d: x.r.waitEvery}
	case rel.State != fleet.Valid:
		return final("no_release", fmt.Errorf("the ledger holds no valid release of epoch %d (%s): nothing is promoted without it", p.Epoch, rel.State))
	case rel.Obj.Target != fl.Self():
		return final("release_mismatch", fmt.Errorf("the release of epoch %d names %s, not this node", p.Epoch, rel.Obj.Target))
	case rel.Obj.Record.String() != p.Record || lsnValue(rel.Obj.LSN) != lsnValue(p.LSN):
		return final("release_mismatch", fmt.Errorf("the release of epoch %d names another import: its record or final position is not the one this node holds", p.Epoch))
	}
	return x.patch(ctx, map[string]any{"release_hash": rel.Hash.String()})
}

// heldNow reports whether the project's stopped cluster is the held copy.
func (x *job) heldNow(ctx context.Context) (bool, error) {
	p, rp, err := x.ip()
	if err != nil {
		return false, err
	}
	if err := x.r.ag.StopCluster(ctx, x.op.Ref); err != nil {
		return false, err
	}
	// A directory that cannot be read (emptied by a wipe that did not finish)
	// is not the held copy.
	cd, err := x.r.ag.ControlData(ctx, x.op.Ref)
	return err == nil && held(cd, p.LSN, rp.Timeline) == stopHeld, nil
}

// P2f and P2h: only when the held copy is no longer what the data directory
// holds (a promotion or a re-key that failed part-way): the import's restore
// and its replay to the signed position, again, from the seeded repository.
func (x *job) promoteFiles(ctx context.Context) error {
	if ok, err := x.heldNow(ctx); err != nil || ok {
		return err
	}
	return x.importFiles(ctx)
}

func (x *job) promoteHold(ctx context.Context) error {
	if ok, err := x.heldNow(ctx); err != nil || ok {
		return err
	}
	return x.importHold(ctx)
}

// P2: the timeline this promotion will create chosen, then the recover job
// to the record the copy is held at, without the hold: the recovery promotes
// there. Never without a target: that one replays whatever the archive
// holds. A failed job is a new pass.
func (x *job) promoteRecover(ctx context.Context) error {
	p, rp, err := x.ip()
	if err != nil {
		return err
	}
	j, ok, err := x.latestJob(ctx)
	if err != nil {
		return err
	}
	if ok && j.State == "done" {
		return x.recovered(ctx, rp, j)
	}
	if ok {
		cause, counted := jobCause(j)
		return &rewind{to: x.at("T3"), cause: cause, counted: counted}
	}
	bs, err := x.r.st.GetBackupState(ctx, x.op.Ref)
	if err != nil {
		return err
	}
	_, err = x.r.st.BeginRecoveryAttempt(ctx, x.op.Ref, x.op.Ref+"-"+bs.Incarnation, x.op.ID, heldTimelines(rp.Histories))
	if errors.Is(err, store.ErrTimelineConflict) {
		return final("timeline_conflict", err)
	}
	if err != nil {
		return err
	}
	return x.submitParams(ctx, "recover", map[string]any{"target": map[string]any{"lsn": p.Prev, "timeline": strconv.Itoa(rp.Timeline)}})
}

// P3: this node's claim of the next epoch, kind move, authorised by the
// release P1 read; stored for the coordinator to publish, and done only once
// the ledger shows it as the valid object of its key. Until then the step
// waits: it never fails on a claim not yet published.
func (x *job) promoteClaim(ctx context.Context) error {
	fl, _, _, err := x.engine()
	if err != nil {
		return err
	}
	p, _, err := x.ip()
	if err != nil {
		return err
	}
	epoch := p.Epoch + 1
	tok, err := x.r.st.GetFleetToken(ctx, x.op.Ref, int64(epoch), "claim")
	if errors.Is(err, store.ErrNotFound) {
		var auth fleet.Hash
		if b, err := hex.DecodeString(p.Release); err != nil || copy(auth[:], b) != len(auth) {
			return final("internal", errors.New("the promotion read no release"))
		}
		body, serr := fl.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: x.op.Ref, Epoch: epoch, Kind: fleet.KindMove, Auth: auth})
		if serr != nil {
			return serr
		}
		tok = store.FleetToken{Ref: x.op.Ref, Epoch: int64(epoch), Kind: "claim", Body: body}
		// Refused once the import's wipe was queued: this attempt began before it.
		if err = x.r.st.PutImportClaim(ctx, tok); errors.Is(err, store.ErrConflict) {
			return final("conflict", err)
		}
	}
	if err != nil {
		return err
	}
	ck := fleet.ProjectKey(fleet.TypeClaim, x.op.Ref, epoch)
	v, err := judged(ctx, fl, ck)
	if err != nil {
		return err
	}
	switch c := v[ck]; {
	case c.State == fleet.Valid && c.Hash == fleet.HashOf(tok.Body):
		return x.r.st.MarkFleetTokenPublished(ctx, x.op.Ref, int64(epoch), "claim")
	case c.State == fleet.Valid:
		return final("claim_lost", fmt.Errorf("another claim is the valid object of epoch %d", epoch))
	}
	first := param(x.op.Params, "claim_wait") == ""
	if first {
		if err := x.r.patchParams(ctx, &x.op, "claim_wait", "unpublished"); err != nil {
			return err
		}
	}
	return &later{d: x.r.waitEvery, first: first}
}

// P5: the gate for the transition into service, at the claimed epoch — pass:
// on; a read the ledger did not answer, or the claim not yet valid: wait, with
// no override; a valid object that gives the project to another: the row
// fenced (its queued fence stops the started cluster) and the promotion
// ended; a claim that is not this node's: an alert, nothing served. Then the
// row active — from here a give-back is refused, and until here the route is
// closed —, the import's key and transfer credential destroyed, and only
// then the pooler tenant, PostgREST and the route.
func (x *job) promoteServe(ctx context.Context) error {
	fl, sl, _, err := x.engine()
	if err != nil {
		return err
	}
	p, _, err := x.ip()
	if err != nil {
		return err
	}
	epoch := p.Epoch + 1
	g, err := fl.Gate(ctx, x.op.Ref, epoch)
	if err != nil {
		return err
	}
	switch g.State {
	case fleet.GatePass:
	case fleet.GateWait:
		return &later{d: x.r.waitEvery}
	case fleet.GateFence:
		if _, err := x.r.st.SetFenced(ctx, x.op.Ref, g.Cause); err != nil {
			return err
		}
		x.r.log.Warn("fenced at the end of its import", "op", x.op.ID, "ref", x.op.Ref, "cause", g.Cause)
		// This copy is never promoted: its transfer credential does not stay.
		if err := x.forget(ctx, sl); err != nil {
			return err
		}
		return final("fenced", fmt.Errorf("the ledger gives the project to another node (%.128s)", g.Cause))
	default:
		if err := x.r.st.RaiseAlert(context.WithoutCancel(ctx), x.op.Ref, "fleet-foreign-claim", "page", nil); err != nil {
			x.r.log.Error("raising an alert", "op", x.op.ID, "ref", x.op.Ref, "err", x.r.text(err))
		}
		return final("foreign_claim", errors.New("the project's claim at this epoch is not this node's: it is not served"))
	}
	if err := x.record(ctx); err != nil {
		return err
	}
	if err := x.r.st.FinishImport(ctx, x.op.Ref, int64(epoch)); errors.Is(err, store.ErrConflict) {
		return final("conflict", err)
	} else if err != nil {
		return err
	}
	x.admitted(ctx)
	if err := x.forget(ctx, sl); err != nil {
		return err
	}
	return x.serveRestored(ctx)
}

// RecordFile is where an import's record waits between its upload and the
// write of its rows.
func RecordFile(p nodecfg.Paths, ref string) string {
	return filepath.Join(p.FleetImportDir(), ref+".record")
}

// forget destroys the import's key and transfer credential and removes a
// record file left behind.
func (x *job) forget(ctx context.Context, sl Sealer) error {
	if err := os.Remove(RecordFile(x.r.p, x.op.Ref)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return sl.Forget(ctx, x.op.Ref)
}

// toWipe reports whether the project still holds an import for this wipe to
// remove; a project in any state a wipe does not take — one in service above
// all — ends the wipe before anything is stopped, removed or destroyed (W1, W2).
func (x *job) toWipe(ctx context.Context) (bool, error) {
	todo, err := x.r.st.ImportToWipe(ctx, x.op.Ref)
	if errors.Is(err, store.ErrConflict) {
		return false, final("conflict", err)
	}
	return todo, err
}

// W1: everything the import and its promotion made on this node stopped and
// removed, each a no-op when absent: the project's jobs, its route, its
// pooler tenant, what its services left, PostgREST, the cluster, its
// network, its rendered files, its project tree and its repository at the
// project's uid.
func (x *job) wipeFiles(ctx context.Context) error {
	if todo, err := x.toWipe(ctx); err != nil {
		return err
	} else if !todo {
		return final("conflict", errors.New("the project is no import of this node: there is nothing to wipe"))
	}
	if err := x.cancelSubject(ctx); err != nil {
		return err
	}
	gen, err := x.r.ag.SetRoute(ctx, x.op.Ref, nil)
	if err != nil {
		return err
	}
	if err := x.r.waitGateway(ctx, gen); err != nil {
		return err
	}
	if err := x.r.ag.RemovePoolerTenant(ctx, x.op.Ref); err != nil {
		return err
	}
	if err := x.svcLeftovers(ctx); err != nil {
		return err
	}
	for _, stop := range []func(context.Context, string) error{x.r.ag.StopPostgREST, x.r.ag.StopCluster, x.r.ag.RemoveNetwork, x.r.ag.RemoveRender} {
		if err := stop(ctx, x.op.Ref); err != nil {
			return err
		}
	}
	if err := x.purgeDir(ctx); err != nil {
		return err
	}
	return x.purgeRepo(ctx)
}

// W2: nothing when the row is ended already; else the keys the import wrote
// destroyed as a purge destroys them (the data
// key, the secrets, the public keys), the import's key, transfer credential
// and record file removed, and only then the row ended (aborted; a row given
// back stays moved) and its offer removed: a new offer of the ref waits for
// this wipe while the old offer stands, so what it seals is never what this
// step removes.
func (x *job) wipeKeys(ctx context.Context) error {
	if todo, err := x.toWipe(ctx); err != nil {
		return err
	} else if !todo {
		// This step, again, after it ended the row: done. The secrets are gone
		// since before that, and a later offer's are not this wipe's to destroy.
		return nil
	}
	if err := x.r.st.DestroyKeys(ctx, x.op.Ref); err != nil {
		return err
	}
	if x.r.sl != nil {
		if err := x.forget(ctx, x.r.sl); err != nil {
			return err
		}
	}
	if err := x.r.st.MarkImportWiped(ctx, x.op.Ref); err != nil {
		return err
	}
	if x.r.sl == nil {
		return final("not_in_fleet", errors.New("this node is in no fleet"))
	}
	return nil
}
