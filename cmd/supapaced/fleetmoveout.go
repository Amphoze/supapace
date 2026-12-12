package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/store"
)

// The daemon's side of a project's move, on the node the project leaves:
// what stands behind the admin API's move routes (adminapi.FleetMoveOutOps).

// moveStore is what those routes need of the store; *store.Store has it.
type moveStore interface {
	GetProject(context.Context, string) (store.Project, error)
	ListOperations(context.Context, string) ([]store.Operation, error)
	GetSettings(context.Context, string) (store.ProjectSettings, error)
	ListFunctions(context.Context, string) ([]store.Function, error)
	MCPOn(context.Context, string) (bool, error)
	GetDashboardIssuer(context.Context) (store.DashboardIssuer, error)
	MoveDuties(context.Context, string) ([]store.MoveDuty, error)
	SubmitMoveOut(ctx context.Context, ref, target string, offer []byte) (int64, error)
	LastMoveOut(ctx context.Context, ref string) (id int64, target string, res store.MoveOutResult, err error)
	CommitRelease(ctx context.Context, ref, target string, release store.FleetToken) error
	SubmitMoveResume(ctx context.Context, ref string, epoch int64) (int64, error)
	SubmitMoveCleanup(ctx context.Context, ref string) (int64, error)
	GetFleetToken(ctx context.Context, ref string, epoch int64, kind string) (store.FleetToken, error)
	PutFleetToken(context.Context, store.FleetToken) error
	RaiseAlert(ctx context.Context, subject, code, severity string, figures map[string]int64) error
}

// move is the store and the node's membership as the move's routes use them;
// adminapi.ErrNotInFleet on a node in no fleet.
func (o ops) move() (moveStore, saga.Fleet, error) {
	ms, ok := o.d.st.(moveStore)
	switch {
	case o.d.fleet == nil || !o.d.fleet.Member():
		return nil, nil, adminapi.ErrNotInFleet
	case !ok:
		return nil, nil, errors.New("the daemon's store carries no move")
	}
	return ms, o.d.fleet, nil
}

// carriedSet is the backup set an exported body names.
func carriedSet(body []byte) (string, error) {
	var b struct {
		Set string `json:"set"`
	}
	if err := json.Unmarshal(body, &b); err != nil || b.Set == "" {
		return "", errors.New("the exported rows name no backup set")
	}
	return b.Set, nil
}

// MovePreflight says, changing nothing, whether the project may move from
// this node now, and what it uses. The set and the record's rows are those a
// move-out begun now would carry: the set the exported rows name.
func (o ops) MovePreflight(ctx context.Context, ref string) (adminapi.MovePreflight, error) {
	ms, _, err := o.move()
	if err != nil {
		return adminapi.MovePreflight{}, err
	}
	p, err := ms.GetProject(ctx, ref)
	if err != nil {
		return adminapi.MovePreflight{}, err
	}
	out := adminapi.MovePreflight{State: p.State, OwnerEpoch: p.OwnerEpoch, Refusals: []adminapi.MoveRefusal{}}
	if a, ok := ms.(interface {
		ImportNeedOf(context.Context, string) (store.ImportNeed, error)
	}); ok {
		n, err := a.ImportNeedOf(ctx, ref)
		if err != nil {
			return out, err
		}
		out.Need = &n
	}
	refuse := func(code, format string, args ...any) {
		out.Refusals = append(out.Refusals, adminapi.MoveRefusal{Code: code, Detail: fmt.Sprintf(format, args...)})
	}
	set, err := ms.GetSettings(ctx, ref)
	if err != nil {
		return out, err
	}
	fns, err := ms.ListFunctions(ctx, ref)
	if err != nil {
		return out, err
	}
	mcp, err := ms.MCPOn(ctx, ref)
	if err != nil {
		return out, err
	}
	issuer, err := ms.GetDashboardIssuer(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return out, err
	}
	out.Uses = adminapi.MoveUses{Realtime: set.Services.Realtime != nil, Pooler: o.d.cfg.PoolerLabel != "", MCP: mcp,
		Storage: set.Services.Storage != nil, Functions: len(fns), Issuer: issuer.Issuer}
	duties, err := ms.MoveDuties(ctx, ref)
	if err != nil {
		return out, err
	}
	switch {
	case p.State != "active":
		refuse("not_active", "the project is %s", p.State)
	case o.d.isPending(ref):
		refuse("not_adopted", "the project is not yet adopted since the daemon started")
	}
	if p.OwnerEpoch == 0 {
		refuse("not_claimed", "the project has no claim in the fleet's ledger")
	}
	if err := store.MoveEpoch(p.OwnerEpoch); err != nil {
		refuse("epoch_ceiling", "%s", clean(err))
	}
	for _, d := range duties {
		refuse(d.Code, "%s", d.Detail)
	}
	if out.Uses.Storage {
		refuse("storage", "the project uses Storage, which does not move")
	}
	if p.Config.Layout != 2 {
		refuse("no_backups", "the project has no backups")
	}
	if st := o.Offsite(); st != "declared" {
		refuse("offsite_"+st, "this node's off-site store is %s", st)
	}
	if len(out.Refusals) > 0 || o.d.records == nil {
		if o.d.records == nil {
			refuse("not_built", "this node exports no project")
		}
		return out, nil
	}
	body, err := o.d.records.ExportBody(ctx, ref)
	if err == nil {
		out.Set, err = carriedSet(body)
	}
	clear(body)
	if err != nil {
		refuse("no_set", "no backup set of the project can be carried: %s", clean(err))
		return out, nil
	}
	// Before the record is counted: a set with a row that pins no content or
	// no version (a record rebuilt from a listing has such rows; a new full
	// backup makes a set without them). The node the project moves to fetches
	// no such row, so the set is refused here, before the project is parked.
	if err := o.d.records.CheckRecord(ctx, ref, out.Set); errors.Is(err, store.ErrRecordUnhashed) {
		refuse("set_unpinned", "the project's off-site record cannot be carried as it is: %s", clean(err))
		return out, nil
	} else if err != nil {
		refuse("no_set", "no backup set of the project can be carried: %s", clean(err))
		return out, nil
	}
	switch _, out.RecordRows, err = o.d.records.WriteRecord(ctx, ref, out.Set, io.Discard); {
	case err != nil:
		refuse("no_set", "no backup set of the project can be carried: %s", clean(err))
	case out.RecordRows > fleet.MaxRecordRows:
		refuse("record_too_large", "the record has %d rows; a move carries at most %d", out.RecordRows, fleet.MaxRecordRows)
	}
	return out, nil
}

// MoveOut queues the project's move-out to target. A project that uses
// Storage is refused here too: its objects would stay behind.
func (o ops) MoveOut(ctx context.Context, ref, target string, offer []byte) (int64, error) {
	ms, fl, err := o.move()
	if err != nil {
		return 0, err
	}
	if target == fl.Self() {
		return 0, conflictf("%s is this node", target)
	}
	o.d.takeUpDeclaration(ctx) // the worker judges by the store's declaration: by the one on disk now
	if o.d.isPending(ref) {
		o.d.signalEnsure()
		return 0, conflictf("not yet adopted")
	}
	set, err := ms.GetSettings(ctx, ref)
	if err != nil {
		return 0, err
	}
	if set.Services.Storage != nil {
		return 0, conflictf("the project uses Storage, which does not move")
	}
	return ms.SubmitMoveOut(ctx, ref, target, offer)
}

// MoveBundle writes the sealed bundle of the project's finished move-out.
func (o ops) MoveBundle(ctx context.Context, ref string, w io.Writer) error {
	ms, _, err := o.move()
	if err != nil {
		return err
	}
	_, _, res, err := ms.LastMoveOut(ctx, ref)
	if err != nil {
		return err
	}
	t, err := ms.GetFleetToken(ctx, ref, res.Epoch, "bundle")
	if errors.Is(err, store.ErrNotFound) || err == nil && len(t.Body) != res.BundleBytes {
		return conflictf("the move-out's bundle is no longer held")
	} else if err != nil {
		return err
	}
	_, err = w.Write(t.Body)
	return err
}

// MoveRecord writes the record of the finished move-out's set, read now:
// refused unless it is still the record that move-out signed for.
func (o ops) MoveRecord(ctx context.Context, ref string, w io.Writer) error {
	ms, _, err := o.move()
	if err != nil {
		return err
	}
	if o.d.records == nil {
		return errors.New("the daemon exports no project")
	}
	_, _, res, err := ms.LastMoveOut(ctx, ref)
	if err != nil {
		return err
	}
	hash, rows, err := o.d.records.WriteRecord(ctx, ref, res.Set, w)
	if err != nil {
		return err
	}
	if hash.String() != res.Record.Hash || rows != res.Record.Rows {
		return conflictf("the project's off-site record changed after its move-out; the move cannot go on from it")
	}
	return nil
}

// MoveRelease signs the release of the project to target — the move-out's
// record and final position, authorised by this node's claim — and commits
// it: moved, with the release stored, in one transaction. Asked again for
// the same target it answers the release it stored.
func (o ops) MoveRelease(ctx context.Context, ref, target string) (adminapi.MoveRelease, error) {
	ms, fl, err := o.move()
	if err != nil {
		return adminapi.MoveRelease{}, err
	}
	p, err := ms.GetProject(ctx, ref)
	if err != nil {
		return adminapi.MoveRelease{}, err
	}
	answer := func(body []byte) (adminapi.MoveRelease, error) {
		id, _, _, _ := ms.LastMoveOut(ctx, ref) // 0 once another operation followed it
		return adminapi.MoveRelease{Key: fleet.ProjectKey(fleet.TypeRelease, ref, uint64(p.OwnerEpoch)), Hash: fleet.HashOf(body).String(),
			Body: body, Operation: id}, nil
	}
	stored := func() (adminapi.MoveRelease, error) {
		t, err := ms.GetFleetToken(ctx, ref, p.OwnerEpoch, "release")
		if err != nil {
			return adminapi.MoveRelease{}, err
		}
		return answer(t.Body)
	}
	if p.State == "moved" {
		if p.MovedTo != target {
			return adminapi.MoveRelease{}, fmt.Errorf("%w (%s)", store.ErrReleased, p.MovedTo)
		}
		return stored()
	}
	_, to, res, err := ms.LastMoveOut(ctx, ref)
	if err != nil {
		return adminapi.MoveRelease{}, err
	}
	if to != target || res.Epoch != p.OwnerEpoch {
		return adminapi.MoveRelease{}, conflictf("the project's move-out is to %s at epoch %d", to, res.Epoch)
	}
	claim, err := ms.GetFleetToken(ctx, ref, p.OwnerEpoch, "claim")
	if err != nil {
		return adminapi.MoveRelease{}, conflictf("this node holds no claim of the project at epoch %d", p.OwnerEpoch)
	}
	var record fleet.Hash
	if n, err := hex.Decode(record[:], []byte(res.Record.Hash)); err != nil || n != len(record) {
		return adminapi.MoveRelease{}, errors.New("the move-out's record hash does not parse")
	}
	body, err := fl.Sign(ctx, fleet.Object{Type: fleet.TypeRelease, Ref: ref, Epoch: uint64(p.OwnerEpoch), Auth: fleet.HashOf(claim.Body),
		Target: target, Record: record, LSN: res.LSN})
	if err != nil {
		return adminapi.MoveRelease{}, err
	}
	err = ms.CommitRelease(ctx, ref, target, store.FleetToken{Ref: ref, Epoch: p.OwnerEpoch, Kind: "release", Body: body})
	if errors.Is(err, store.ErrConflict) {
		// Another call committed between the read and this one: its release is the answer.
		if q, gerr := ms.GetProject(ctx, ref); gerr == nil && q.State == "moved" && q.MovedTo == target {
			return stored()
		}
	}
	if err != nil {
		return adminapi.MoveRelease{}, err
	}
	return answer(body)
}

// MoveResume queues the resume of a parked project at its owner epoch.
func (o ops) MoveResume(ctx context.Context, ref string) (int64, error) {
	return o.moveResume(ctx, ref, 0)
}

// MoveTakeBack queues the take-back of a moved project: the claim of the
// epoch after the release that names this node.
func (o ops) MoveTakeBack(ctx context.Context, ref string) (int64, error) {
	return o.moveResume(ctx, ref, 2)
}

func (o ops) moveResume(ctx context.Context, ref string, ahead int64) (int64, error) {
	ms, _, err := o.move()
	if err != nil {
		return 0, err
	}
	p, err := ms.GetProject(ctx, ref)
	if err != nil {
		return 0, err
	}
	return ms.SubmitMoveResume(ctx, ref, p.OwnerEpoch+ahead)
}

// MoveCleanup queues the removal of a moved project's files.
func (o ops) MoveCleanup(ctx context.Context, ref string) (int64, error) {
	ms, _, err := o.move()
	if err != nil {
		return 0, err
	}
	return ms.SubmitMoveCleanup(ctx, ref)
}
