package saga

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/store"
)

// A project's move to another node, on the node it leaves: three operations.
//
// move-out parks the project and makes what its new node needs. The order is
// the guarantee: the project is parked and its route draining (M2) before its
// cluster is stopped (M3), the stopped cluster's spool is pushed empty (M4)
// and one replication is complete (M5) before the final segment is looked for
// in this node's own record (M6), and only then is the record read and the
// bundle sealed (M7): the record lists the location as it is after that last
// replication, and nothing is written for the project after it (a parked
// project takes no job that no operation owns). Nothing is signed for the
// ledger here: the release is signed and stored only after this operation is
// done, in the transaction that makes the project moved.
//
// move-resume starts the project here again: a parked one whose move was
// given up, or a moved one taken back from the node that released it to this
// one (R1). It serves only through the gate (R2).
//
// move-cleanup removes a moved project's files once the new owner's claim is
// valid in the ledger (K1). It destroys no key and frees no slice: the row
// keeps both until keep_until, when the purge it queues ends them, so that the
// project's host answers 503 here until then.
var (
	moveOutSteps = []step{
		{"M1", (*job).moveTarget},
		{"M2", (*job).movePark},
		{"M3", (*job).moveStop},
		{"M4", (*job).movePush},
		{"M5", (*job).moveReplicate},
		{"M6", (*job).moveSegment},
		{"M7", (*job).moveSeal},
	}
	moveResumeSteps = []step{
		{"R1", (*job).resumeClaim},
		{"R2", (*job).resumeGate},
		{"R3", (*job).resumeServe},
	}
	moveCleanupSteps = []step{
		{"K1", (*job).cleanupAuthority},
		{"K2", (*job).cleanupFiles},
		{"K3", (*job).cleanupRow},
	}
)

func init() {
	tables["move-out"] = moveOutSteps
	tables["move-resume"] = moveResumeSteps
	tables["move-cleanup"] = moveCleanupSteps
}

// moveParams are the parameters of the three operations as their steps read
// them; written member by member (patch).
type moveParams struct {
	Target   string `json:"target"`    // move-out: the node the project goes to
	Offer    string `json:"offer"`     // move-out: that node's signed offer, base64
	Epoch    int64  `json:"epoch"`     // move-out: the owner epoch; move-resume: the epoch it serves at
	Stanza   string `json:"stanza"`    // M1
	Timeline int    `json:"timeline"`  // M3
	LSN      string `json:"lsn"`       // M3: the stopped cluster's last checkpoint
	Prev     string `json:"prev"`      // M3: the record before it, the last one the archive holds
	Segment  string `json:"segment"`   // M3: the last segment its archive must hold
	TakeBack bool   `json:"take_back"` // move-resume from moved
	MovedTo  string `json:"moved_to"`  // move-cleanup
}

func (x *job) mp() (moveParams, error) {
	var p moveParams
	if err := json.Unmarshal(x.op.Params, &p); err != nil {
		return p, final("internal", errors.New("the move's parameters do not parse"))
	}
	return p, nil
}

// moveProject is the operation's project, refused, final, in any state but
// those given: a step taken up again after the project went another way (a
// fence, an import over a moved row) changes nothing.
func (x *job) moveProject(ctx context.Context, states ...string) (store.Project, error) {
	p, err := x.r.st.GetProject(ctx, x.op.Ref)
	if err == nil && !slices.Contains(states, p.State) {
		err = final("conflict", fmt.Errorf("the project is %s; this step takes one that is %s", p.State, strings.Join(states, " or ")))
	}
	return p, err
}

// moveFleet is the node's membership; a node in no fleet moves nothing.
func (x *job) moveFleet() (Fleet, error) {
	if f := x.r.fleet(); f != nil {
		return f, nil
	}
	return nil, final("not_in_fleet", errors.New("this node is in no fleet"))
}

// ownClaim is the project's stored claim at epoch, which this node signed.
func (x *job) ownClaim(ctx context.Context, fl Fleet, epoch int64) (*fleet.Object, fleet.Hash, error) {
	t, err := x.r.st.GetFleetToken(ctx, x.op.Ref, epoch, "claim")
	if errors.Is(err, store.ErrNotFound) {
		return nil, fleet.Hash{}, final("foreign_claim", fmt.Errorf("this node holds no claim of the project at epoch %d", epoch))
	} else if err != nil {
		return nil, fleet.Hash{}, err
	}
	o, err := fleet.Decode(t.Body)
	if err != nil || o.Type != fleet.TypeClaim || o.Ref != x.op.Ref || int64(o.Epoch) != epoch || o.Signer != fl.Self() {
		return nil, fleet.Hash{}, final("foreign_claim", fmt.Errorf("the stored claim at epoch %d is not this node's claim of the project", epoch))
	}
	return o, fleet.HashOf(t.Body), nil
}

// ledgerWait ends the attempt of a step that waits for the ledger: taken
// again later, its attempt given back; the step's first round is logged.
func (x *job) ledgerWait(ctx context.Context) error {
	first := param(x.op.Params, "ledger_wait") != x.step
	if first {
		if err := x.r.patchParams(ctx, &x.op, "ledger_wait", x.step); err != nil {
			return err
		}
	}
	return &later{d: x.r.waitEvery, first: first}
}

// ───────── move-out ─────────

// M1: what the move needs is here, and the target and the stanza recorded;
// nothing is changed. Each refusal is final: a retry would find the same.
func (x *job) moveTarget(ctx context.Context) error {
	mp, err := x.mp()
	if err != nil {
		return err
	}
	fl, err := x.moveFleet()
	if err != nil {
		return err
	}
	p, err := x.moveProject(ctx, "active")
	if err != nil {
		return err
	}
	jobs, err := x.jobRunner()
	if err != nil {
		return err
	}
	switch {
	case x.r.sl == nil || x.r.rec == nil:
		return final("internal", errors.New("this node seals no bundle"))
	case !fleet.ValidName(mp.Target) || mp.Target == fl.Self():
		return final("bad_target", fmt.Errorf("%.63q is not another node", mp.Target))
	case p.OwnerEpoch == 0 || p.OwnerEpoch != mp.Epoch:
		return final("conflict", fmt.Errorf("the project is at owner epoch %d, the move was asked at %d", p.OwnerEpoch, mp.Epoch))
	case p.Config.Layout != 2:
		return final("conflict", errors.New("the project has no backups: only a project with backups moves"))
	case jobs.Offsite() != "declared":
		return final("conflict", errors.New("this node's off-site store is not declared"))
	}
	if _, _, err := x.ownClaim(ctx, fl, p.OwnerEpoch); err != nil {
		return err
	}
	if _, err := base64.StdEncoding.DecodeString(mp.Offer); err != nil || mp.Offer == "" {
		return final("internal", errors.New("the move's offer does not parse"))
	}
	bs, err := x.r.st.GetBackupState(ctx, x.op.Ref)
	if errors.Is(err, store.ErrNotFound) || err == nil && !bs.StanzaCreated {
		return final("conflict", errors.New("the project has no backup yet"))
	} else if err != nil {
		return err
	}
	return x.patch(ctx, map[string]any{"stanza": x.op.Ref + "-" + bs.Incarnation})
}

// M2: parked first — from here a resume undoes whatever of this step has
// happened —, the project's jobs cancelled and its running one stopped, the
// route draining with the gateway at that route file, then the registries:
// Realtime's tenant row, the pooler's tenant, the functions' runtime, the
// services' node side made without the project; PostgREST stopped. Nothing of
// the project's settings or admissions is cleared, as a delete would: they
// travel, and a resume starts from them.
func (x *job) movePark(ctx context.Context) error {
	if _, err := x.moveProject(ctx, "active", "parked"); err != nil {
		return err
	}
	if err := x.r.st.SetParked(ctx, x.op.Ref); err != nil {
		return err
	}
	if err := x.cancelSubject(ctx); err != nil {
		return err
	}
	return x.quiesce(ctx)
}

// quiesce is everything of a project that serves except its cluster, taken
// down: the route draining, the registries drained, PostgREST stopped.
func (x *job) quiesce(ctx context.Context) error {
	s, err := x.current(ctx)
	if err != nil {
		return err
	}
	rt := x.r.ag.RouteFor(s, "draining")
	gen, err := x.r.ag.SetRoute(ctx, x.op.Ref, &rt)
	if err != nil {
		return err
	}
	if err := x.r.waitGateway(ctx, gen); err != nil {
		return err
	}
	if had, err := x.hadRealtime(ctx); err != nil {
		return err
	} else if had {
		if err := x.r.ag.RemoveRealtimeTenant(ctx, x.op.Ref); err != nil {
			return err
		}
	}
	x.terminateTenant(ctx)
	if err := x.r.ag.RemovePoolerTenant(ctx, x.op.Ref); err != nil {
		return err
	}
	if s.Functions != nil {
		if err := x.r.ag.DisableFunctions(ctx, s); err != nil && !errors.Is(err, agent.ErrNotBuilt) {
			return err
		}
	}
	// A parked project is not live: the node side is made without it.
	if err := x.r.ag.EnsureServices(ctx, x.r.LiveServices); err != nil && !errors.Is(err, agent.ErrNotBuilt) {
		return err
	}
	return x.r.ag.StopPostgREST(ctx, x.op.Ref)
}

// walSegment and walFirstRecord: the size of a WAL segment (the agent's read
// refuses a cluster of another) and where a segment's first record begins,
// after its first page's header.
const (
	walSegment     = 16 << 20
	walFirstRecord = 0x28
)

// finalSegment is the last segment the archive of a cluster stopped cleanly
// at checkpoint lsn of timeline tli holds. A server that archives switches
// to a new segment before it writes its shutdown checkpoint, so that every
// record before it is archived; the checkpoint record itself, the first of
// that new segment, is not archived and carries no change. Then the last
// archived segment is the one before the checkpoint's. A checkpoint that is
// not its segment's first record has records before it in a segment that was
// never archived: that segment is named, and no record holds it (M3 refuses
// such a stop before it comes to that).
func finalSegment(tli int, lsn string) (string, error) {
	hi, lo, ok := strings.Cut(lsn, "/")
	h, err1 := strconv.ParseUint(hi, 16, 32)
	l, err2 := strconv.ParseUint(lo, 16, 32)
	pos := h<<32 | l
	seg := pos / walSegment
	if !ok || err1 != nil || err2 != nil || tli < 1 || seg == 0 {
		return "", fmt.Errorf("checkpoint %.32q of timeline %d names no segment", lsn, tli)
	}
	if pos%walSegment == walFirstRecord {
		seg--
	}
	return fmt.Sprintf("%08X%08X%08X", tli, seg>>8, seg&0xff), nil
}

// lsnPos is a location "hi/lo" in hexadecimal as a position.
func lsnPos(lsn string) (uint64, bool) {
	hi, lo, ok := strings.Cut(lsn, "/")
	h, err1 := strconv.ParseUint(hi, 16, 32)
	l, err2 := strconv.ParseUint(lo, 16, 32)
	return h<<32 | l, ok && err1 == nil && err2 == nil
}

// movePosition is the position a move signs, read off a clean stop here and
// nowhere else: the checkpoint's location (the result's, the bundle header's
// and the release's lsn), the location of the record before it, and the last
// segment the archive holds.
//
// A server that archives switches segment before its shutdown checkpoint, so
// the checkpoint is the first record of a segment that is never archived and
// the record before it — the switch — is the last one of the archive: a
// replay of the archive is told to stop after that one, and ends at the
// start of the checkpoint's segment. A stop that did not go so is refused,
// final: a checkpoint elsewhere in its segment, or a record before it in the
// same segment, has records before it that the archive does not hold.
func (x *job) movePosition(ctx context.Context, cd agent.ControlData) (lsn, prev, segment string, err error) {
	refuse := func(format string, args ...any) (string, string, string, error) {
		return "", "", "", final("stop_position", fmt.Errorf(format+"; resume the project on this node and move it again", args...))
	}
	at, ok := lsnPos(cd.CheckpointLSN)
	if !ok || at%walSegment != walFirstRecord {
		return refuse("the stopped cluster's last checkpoint %.32q is not the first record of its segment: records before it are not archived", cd.CheckpointLSN)
	}
	if prev, err = x.r.ag.CheckpointPrev(ctx, x.op.Ref, cd.Timeline, cd.CheckpointLSN); err != nil {
		return "", "", "", err
	}
	if p, ok := lsnPos(prev); !ok || p >= at-walFirstRecord {
		return refuse("the record before the stopped cluster's last checkpoint %s is at %.32q, not in an earlier segment", cd.CheckpointLSN, prev)
	}
	if segment, err = finalSegment(cd.Timeline, cd.CheckpointLSN); err != nil {
		return "", "", "", final("internal", err)
	}
	return cd.CheckpointLSN, prev, segment, nil
}

// M3: the cluster stopped, then its control data read: refused unless it
// says "shut down" (a stop that was not clean leaves records that were never
// archived: start the project again with a resume and move it then). The
// timeline and the position the move signs are recorded.
func (x *job) moveStop(ctx context.Context) error {
	if _, err := x.moveProject(ctx, "parked"); err != nil {
		return err
	}
	if err := x.r.ag.StopCluster(ctx, x.op.Ref); err != nil {
		return err
	}
	cd, err := x.r.ag.ControlData(ctx, x.op.Ref)
	if err != nil {
		return err
	}
	if cd.State != "shut down" {
		return final("not_shut_down", fmt.Errorf("the stopped cluster's state is %.40q, not \"shut down\": its last records may not be archived; "+
			"resume the project on this node and move it again", cd.State))
	}
	lsn, prev, seg, err := x.movePosition(ctx, cd)
	if err != nil {
		return err
	}
	return x.patch(ctx, map[string]any{"timeline": cd.Timeline, "lsn": lsn, "prev": prev, "segment": seg})
}

// M4: push jobs until the stopped cluster's spool is empty.
func (x *job) movePush(ctx context.Context) error {
	if _, err := x.moveProject(ctx, "parked"); err != nil {
		return err
	}
	return x.pushEmpty(ctx)
}

// M5: replication until a copy is complete. An off-site store no longer
// declared is a failure here, never a step passed over.
func (x *job) moveReplicate(ctx context.Context) error {
	if _, err := x.moveProject(ctx, "parked"); err != nil {
		return err
	}
	if jobs, err := x.jobRunner(); err != nil {
		return err
	} else if jobs.Offsite() != "declared" {
		return final("conflict", errors.New("this node's off-site store is no longer declared"))
	}
	return x.replicate(ctx)
}

// M6: the final segment is in this node's own record, replicated, and its
// row carries a version id. Otherwise the operation goes back to M4, an
// attempt counted: a push and a replication more, then the same check.
func (x *job) moveSegment(ctx context.Context) error {
	if _, err := x.moveProject(ctx, "parked"); err != nil {
		return err
	}
	mp, err := x.mp()
	if err != nil {
		return err
	}
	ok, err := x.r.st.SegmentReplicated(ctx, x.op.Ref, mp.Segment)
	if err != nil {
		return err
	}
	version, found, err := x.r.st.SegmentVersion(ctx, x.op.Ref, mp.Segment)
	if err != nil {
		return err
	}
	if !ok || !found || version == "" {
		return &rewind{to: "M4", cause: &failure{code: "segment_missing", err: fmt.Errorf("the final segment %s is not in this node's "+
			"off-site record with a version id (replicated %v, recorded %v)", mp.Segment, ok, found)}}
	}
	return nil
}

// M7: the carried rows exported, the record read for the set they name, the
// bundle sealed to the target's offer and stored, the result written. The
// set is the exported body's and no other. The body holds the project's data
// key in clear: it is sealed at once and cleared, and never logged.
func (x *job) moveSeal(ctx context.Context) error {
	p, err := x.moveProject(ctx, "parked")
	if err != nil {
		return err
	}
	mp, err := x.mp()
	if err != nil {
		return err
	}
	fl, err := x.moveFleet()
	if err != nil {
		return err
	}
	claim, _, err := x.ownClaim(ctx, fl, p.OwnerEpoch)
	if err != nil {
		return err
	}
	if x.r.sl == nil || x.r.rec == nil || p.OwnerEpoch != mp.Epoch {
		return final("internal", errors.New("this node seals no bundle, or the project's owner epoch changed under the move"))
	}
	offer, err := base64.StdEncoding.DecodeString(mp.Offer)
	if err != nil {
		return final("internal", errors.New("the move's offer does not parse"))
	}
	issuer, err := x.r.st.GetDashboardIssuer(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	body, err := x.r.rec.ExportBody(ctx, x.op.Ref)
	defer clear(body)
	if err != nil {
		return err
	}
	var carried struct {
		Set string `json:"set"`
	}
	if err := json.Unmarshal(body, &carried); err != nil || carried.Set == "" {
		return final("internal", errors.New("the exported rows name no backup set"))
	}
	hash, rows, err := x.r.rec.WriteRecord(ctx, x.op.Ref, carried.Set, io.Discard)
	if errors.Is(err, store.ErrRecordUnhashed) {
		return final("set_unpinned", err)
	} else if err != nil {
		return err
	}
	if rows < 1 || rows > fleet.MaxRecordRows {
		return final("record_too_large", fmt.Errorf("the record has %d rows; a move carries 1 to %d", rows, fleet.MaxRecordRows))
	}
	_, digest, _ := strings.Cut(cmp.Or(p.Config.Image, x.r.cfg.Images.Postgres), "@")
	h := fleet.BundleHeader{Format: fleet.BundleFormat, Schema: store.SchemaVersion(), Fleet: claim.Fleet, Ref: x.op.Ref,
		Epoch: uint64(p.OwnerEpoch), Source: fl.Self(), Target: mp.Target, Stanza: mp.Stanza, Timeline: mp.Timeline,
		LSN: mp.LSN, Prev: mp.Prev, Segment: mp.Segment, Set: carried.Set, Image: digest, Arch: runtime.GOARCH, Issuer: issuer.Issuer,
		Record: hash, RecordRows: rows}
	bundle, err := x.r.sl.Seal(ctx, h, body, offer)
	clear(body)
	if err != nil {
		return err
	}
	if len(bundle) == 0 || len(bundle) > fleet.MaxBundle {
		return final("bundle_too_large", fmt.Errorf("the sealed bundle is %d bytes; a move carries at most %d", len(bundle), fleet.MaxBundle))
	}
	// A seal is new each time: an earlier attempt's bundle is replaced, and
	// the result below is this one's.
	if err := x.r.st.DeleteFleetToken(ctx, x.op.Ref, p.OwnerEpoch, "bundle"); err != nil {
		return err
	}
	if err := x.r.st.PutFleetToken(ctx, store.FleetToken{Ref: x.op.Ref, Epoch: p.OwnerEpoch, Kind: "bundle", Body: bundle}); err != nil {
		return err
	}
	given := sha256.Sum256(offer)
	res := store.MoveOutResult{Epoch: p.OwnerEpoch, Stanza: mp.Stanza, Timeline: mp.Timeline, LSN: mp.LSN, Prev: mp.Prev, Segment: mp.Segment,
		Set: carried.Set, BundleBytes: len(bundle), Offer: hex.EncodeToString(given[:])}
	res.Record.Hash, res.Record.Rows = hash.String(), rows
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	if err := x.r.st.SetOperationResult(ctx, x.op.ID, b); err != nil {
		return err
	}
	x.op.Result = b
	return nil
}

// ───────── move-resume ─────────

// notReleased refuses, final, to serve a project this node has released at
// epoch: the release stored here is this node's word that another node may
// serve it, whatever the gate reads meanwhile (the release may not be in the
// ledger yet) and whatever put the operation back in the queue. A take-back
// passes: its claim raised the owner epoch past the release it answers.
func (x *job) notReleased(ctx context.Context, epoch int64) error {
	_, err := x.r.st.GetFleetToken(ctx, x.op.Ref, epoch, "release")
	switch {
	case err == nil:
		return final("released", fmt.Errorf("this node released the project at owner epoch %d; only a take-back serves it here again", epoch))
	case errors.Is(err, store.ErrNotFound):
		return nil
	}
	return err
}

// R1, a take-back only: the node this project was released to has released
// it back — a valid release at the epoch after this node's, naming this node
// — so this node signs the claim of the epoch after that, by the move rule,
// and waits until the ledger holds it valid; then the row's owner epoch is
// that one. An unread key waits; anything else than that release is final.
func (x *job) resumeClaim(ctx context.Context) error {
	mp, err := x.mp()
	if err != nil || !mp.TakeBack {
		return err
	}
	fl, err := x.moveFleet()
	if err != nil {
		return err
	}
	p, err := x.moveProject(ctx, "moved")
	if err != nil {
		return err
	}
	switch {
	case p.OwnerEpoch == mp.Epoch:
		return nil // an earlier pass raised it
	case p.OwnerEpoch+2 != mp.Epoch:
		return final("conflict", fmt.Errorf("the project is at owner epoch %d; this take-back claims %d", p.OwnerEpoch, mp.Epoch))
	}
	relKey := fleet.ProjectKey(fleet.TypeRelease, x.op.Ref, uint64(mp.Epoch-1))
	claimKey := fleet.ProjectKey(fleet.TypeClaim, x.op.Ref, uint64(mp.Epoch))
	v, err := fl.Judge(ctx, relKey, claimKey)
	if err != nil {
		return err
	}
	rel := v[relKey]
	switch {
	case rel.State == fleet.Unknown:
		return x.ledgerWait(ctx)
	case rel.State != fleet.Valid || rel.Obj == nil || rel.Obj.Target != fl.Self():
		return final("no_release", fmt.Errorf("the ledger holds no valid release of the project at epoch %d naming this node (%s)", mp.Epoch-1, rel.State))
	}
	t, err := x.r.st.GetFleetToken(ctx, x.op.Ref, mp.Epoch, "claim")
	if errors.Is(err, store.ErrNotFound) {
		t = store.FleetToken{Ref: x.op.Ref, Epoch: mp.Epoch, Kind: "claim"}
		if t.Body, err = fl.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: x.op.Ref, Epoch: uint64(mp.Epoch), Kind: fleet.KindMove,
			Auth: rel.Hash}); err != nil {
			return err
		}
		err = x.r.st.PutFleetToken(ctx, t)
	}
	if err != nil {
		return err
	}
	switch c := v[claimKey]; {
	case c.State == fleet.Valid && c.Hash == fleet.HashOf(t.Body):
	case c.State == fleet.Valid:
		return final("ref_taken", fmt.Errorf("the ledger holds another claim of the project at epoch %d", mp.Epoch))
	default: // not published yet, or not read: the coordinator publishes it
		return x.ledgerWait(ctx)
	}
	if err := x.r.st.MarkFleetTokenPublished(ctx, x.op.Ref, mp.Epoch, "claim"); err != nil {
		return err
	}
	return x.r.st.SetOwnerEpoch(ctx, x.op.Ref, mp.Epoch)
}

// R2: the gate. Nothing is started before this step.
func (x *job) resumeGate(ctx context.Context) error {
	p, err := x.moveProject(ctx, "parked", "moved")
	if err != nil {
		return err
	}
	if mp, err := x.mp(); err != nil {
		return err
	} else if p.OwnerEpoch != mp.Epoch {
		return final("conflict", fmt.Errorf("the project is at owner epoch %d, the resume was asked at %d", p.OwnerEpoch, mp.Epoch))
	}
	return x.gateResume(ctx, p)
}

// gateResume is the gate of a project that is not served yet, read now: R2,
// and again R3 at each of its attempts, so that nothing is started on an
// answer of an earlier attempt. A release stored here ends it first. Pass:
// on. Wait: again later — unless the operator has marked the project (a
// recheck token) and what waits is a key the ledger did not answer, never the
// project's own claim. Fence: a parked project is fenced (a moved one has
// nothing started: the operation ends); a claim that is not this node's ends
// it too.
func (x *job) gateResume(ctx context.Context, p store.Project) error {
	fl, err := x.moveFleet()
	if err != nil {
		return err
	}
	if err := x.notReleased(ctx, p.OwnerEpoch); err != nil {
		return err
	}
	g, err := fl.Gate(ctx, x.op.Ref, uint64(p.OwnerEpoch))
	if err != nil {
		return err
	}
	if len(g.Reported) > 0 {
		x.r.log.Warn("ledger keys present and not valid", "op", x.op.ID, "ref", x.op.Ref, "keys", strings.Join(g.Reported, " "))
	}
	switch g.State {
	case fleet.GatePass:
		x.admitted(ctx)
		return nil
	case fleet.GateWait:
		if g.Cause != ownClaim {
			if _, err := x.r.st.GetFleetToken(ctx, x.op.Ref, p.OwnerEpoch, "recheck"); err == nil {
				x.r.log.Warn("resumed on the operator's word with the ledger unread", "op", x.op.ID, "ref", x.op.Ref, "waits_on", g.Cause)
				return nil
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		return x.ledgerWait(ctx)
	case fleet.GateFence:
		x.r.log.Warn("fenced at its resume", "op", x.op.ID, "ref", x.op.Ref, "by", g.Cause)
		if p.State == "parked" {
			if _, err := x.r.st.SetFenced(ctx, x.op.Ref, g.Cause); err != nil {
				return err
			}
		}
		return final("fenced", fmt.Errorf("the fleet's ledger says this node no longer owns the project (%.200s)", g.Cause))
	case fleet.GateForeign:
		return final("foreign_claim", errors.New("the project's claim is not this node's"))
	}
	return final("internal", fmt.Errorf("the gate answered %d", g.State))
}

// R3: the gate once more, then the cluster started and verified, the
// services' node side made with the project and its services enabled again,
// the pooler tenant, PostgREST, the active route and the end-to-end probe;
// then active — refused by the store if a release has been stored meanwhile —
// and the move's bundle gone.
// A take-back that does not end served here stops what it started.
func (x *job) resumeServe(ctx context.Context) (err error) {
	p, err := x.moveProject(ctx, "parked", "moved", "active")
	if err != nil {
		return err
	}
	mp, err := x.mp()
	if err != nil {
		return err
	}
	if mp.TakeBack && p.State == "moved" {
		defer func() {
			if err != nil {
				err = x.stopTakeBack(ctx, err)
			}
		}()
	}
	if p.OwnerEpoch != mp.Epoch {
		return final("conflict", fmt.Errorf("the project is at owner epoch %d, the resume was asked at %d", p.OwnerEpoch, mp.Epoch))
	}
	// Before anything is started: this step may be the first of its attempt,
	// and the gate's answer of an earlier one is of any age. A project this
	// operation has made active already is the periodic check's.
	if p.State == "active" {
		err = x.notReleased(ctx, p.OwnerEpoch)
	} else {
		err = x.gateResume(ctx, p)
	}
	if err != nil {
		return err
	}
	s, err := x.current(ctx)
	if err != nil {
		return err
	}
	if err := x.r.ag.EnsureCluster(ctx, s); err != nil {
		return err
	}
	if err := x.r.ag.VerifyCluster(ctx, s); err != nil {
		return err
	}
	if s.SvcSpec != (agent.SvcSpec{}) {
		// A parked project is not live: the node side is made with it first.
		err := x.r.ag.EnsureServices(ctx, func(ctx context.Context) ([]agent.Spec, error) { return x.r.liveSpecs(ctx, s) })
		if err != nil && !onlyNotBuilt(err) {
			return err
		}
	}
	if err := x.restoreServices(ctx); err != nil {
		return err
	}
	if x.r.pooler() && s.Secrets.PoolerPassword != "" {
		if err := x.r.ag.SetPoolerLogin(ctx, s); err != nil {
			return err
		}
		if err := x.r.ag.RegisterPoolerTenant(ctx, s); err != nil {
			return err
		}
	}
	if err := x.r.ag.EnsurePostgREST(ctx, s); err != nil {
		return err
	}
	if err := x.expose(ctx, s); err != nil {
		return err
	}
	if err := x.record(ctx); err != nil {
		return err
	}
	if err := x.r.st.FinishMoveResume(ctx, x.op.ID); err != nil {
		if errors.Is(err, store.ErrConflict) {
			x.drainRoute(ctx, s)
			return final("conflict", err)
		}
		return err
	}
	if mp.TakeBack {
		if err := x.r.st.DeleteFleetToken(ctx, x.op.Ref, mp.Epoch-2, "bundle"); err != nil {
			return err
		}
	}
	return x.r.st.DeleteFleetToken(ctx, x.op.Ref, mp.Epoch, "bundle")
}

// stopTakeBack leaves nothing of a take-back running on a row that is still
// moved, whatever ended the attempt of R3 — a failure, a wait, a gate that
// now refuses. A parked row is fenced and read by the periodic check; a moved
// one takes no fence and no check reads it, so a cluster left on it, with its
// pooler tenant, would serve and write on after the ledger gave the project
// to another node. The cluster first, whatever else fails. It has its own
// bound: the step's context may be over. A stop that fails is the attempt's
// error, not a final one: the next attempt stops again.
func (x *job) stopTakeBack(ctx context.Context, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if p, err := x.r.st.GetProject(ctx, x.op.Ref); err == nil && p.State != "moved" {
		return cause
	}
	if err := errors.Join(x.r.ag.StopCluster(ctx, x.op.Ref), x.quiesce(ctx)); err != nil {
		return fmt.Errorf("stopping a take-back that did not end served: %w (it ended: %v)", err, cause)
	}
	return cause
}

// ───────── move-cleanup ─────────

// cleanupProject is the moved project the cleanup was asked for.
func (x *job) cleanupProject(ctx context.Context) (store.Project, error) {
	p, err := x.moveProject(ctx, "moved")
	if err != nil {
		return p, err
	}
	if mp, err := x.mp(); err != nil {
		return p, err
	} else if p.MovedTo == "" || p.MovedTo != mp.MovedTo {
		return p, final("conflict", fmt.Errorf("the project is moved to %.63q, the cleanup was asked for %.63q", p.MovedTo, mp.MovedTo))
	}
	return p, nil
}

// K1: the authority. The ledger holds a valid claim of the next epoch by the
// node the project was released to, and no release of that epoch: a project
// that node has released back is taken back from the files here. An unread
// key waits; anything else ends the cleanup with the files where they are.
func (x *job) cleanupAuthority(ctx context.Context) error {
	fl, err := x.moveFleet()
	if err != nil {
		return err
	}
	p, err := x.cleanupProject(ctx)
	if err != nil {
		return err
	}
	key := fleet.ProjectKey(fleet.TypeClaim, x.op.Ref, uint64(p.OwnerEpoch+1))
	back := fleet.ProjectKey(fleet.TypeRelease, x.op.Ref, uint64(p.OwnerEpoch+1))
	v, err := fl.Judge(ctx, key, back)
	if err != nil {
		return err
	}
	switch c, r := v[key], v[back]; {
	case c.State == fleet.Unknown || r.State == fleet.Unknown:
		return x.ledgerWait(ctx)
	case c.State != fleet.Valid || c.Obj == nil || c.Obj.Signer != p.MovedTo:
		return final("no_claim", fmt.Errorf("the ledger holds no valid claim of the project at epoch %d by %s (%s)", p.OwnerEpoch+1, p.MovedTo, c.State))
	case r.State != fleet.Absent:
		return final("given_back", fmt.Errorf("the ledger holds a release of the project at epoch %d (%s): its files here are what a take-back starts from",
			p.OwnerEpoch+1, r.State))
	}
	return nil
}

// K2: what a delete and a purge remove on the node — the project's jobs, its
// registries and services, its containers, its network, the render tree, the
// project tree and the repository — and nothing else: no key is destroyed
// (the purge at keep_until does), the route entry stays draining, the
// off-site objects are not marked for purging (the new owner's record names
// them), and the dashboard data stays with the row.
func (x *job) cleanupFiles(ctx context.Context) error {
	if _, err := x.cleanupProject(ctx); err != nil {
		return err
	}
	if err := x.cancelSubject(ctx); err != nil {
		return err
	}
	if err := x.r.ag.RemovePoolerTenant(ctx, x.op.Ref); err != nil {
		return err
	}
	if err := x.svcLeftovers(ctx); err != nil {
		return err
	}
	for _, f := range []func(context.Context, string) error{x.r.ag.StopPostgREST, x.r.ag.StopCluster, x.r.ag.RemoveNetwork, x.r.ag.RemoveRender} {
		if err := f(ctx, x.op.Ref); err != nil {
			return err
		}
	}
	if err := x.purgeDir(ctx); err != nil {
		return err
	}
	return x.purgeRepoLocal(ctx)
}

// K3: keep_until set at the node's retention from now, with the purge
// queued for that time, and the move's bundle gone.
func (x *job) cleanupRow(ctx context.Context) error {
	p, err := x.cleanupProject(ctx)
	if err != nil {
		return err
	}
	retention, err := time.ParseDuration(x.r.cfg.Retention)
	if err != nil {
		return err
	}
	if err := x.r.st.SetKeepUntil(ctx, x.op.Ref, retention); err != nil {
		return err
	}
	return x.r.st.DeleteFleetToken(ctx, x.op.Ref, p.OwnerEpoch, "bundle")
}
