package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/store"
)

// The target side of a move, as the admin API's import routes call it
// (adminapi.FleetImportOps). An import begins with this node's offer, takes
// the source's bundle and record, writes their rows and queues the import;
// it ends promoted, given back or wiped. What the ledger says is read
// through the node's fleet engine: only a valid object decides, and a read
// the ledger did not answer refuses the request (try again) — it is never
// taken as "no object".

// importStore is what the import routes need of the control-plane store;
// *store.Store has it.
type importStore interface {
	GetProject(context.Context, string) (store.Project, error)
	GetOperation(context.Context, int64) (store.Operation, error)
	PutFleetToken(context.Context, store.FleetToken) error
	GetFleetToken(ctx context.Context, ref string, epoch int64, kind string) (store.FleetToken, error)
	DeleteFleetToken(ctx context.Context, ref string, epoch int64, kind string) error
	ImportEpoch(context.Context, string) (int64, error)
	SubmitImport(context.Context, string, store.ImportOptions) (int64, error)
	SubmitImportPromote(ctx context.Context, ref, authority string) (int64, error)
	PutImportClaim(context.Context, store.FleetToken) error
	GiveBack(ctx context.Context, ref string, claim, release store.FleetToken) error
	GiveBackWiped(ctx context.Context, ref string, claim, release store.FleetToken) error
	SubmitImportWipe(context.Context, string) (int64, error)
	StaleImports(context.Context, time.Duration) ([]string, error)
}

var (
	// importMu: one import route at a time.
	// ponytail: a node-wide lock; a lock a ref if imports ever queue behind
	// one another's rows.
	importMu sync.Mutex
	// How long an offer waits for the wipe of an earlier import of its ref
	// (within the admin socket's write timeout), and how often it looks.
	importWipeWait = 60 * time.Second
	importWipePoll = 500 * time.Millisecond
)

// importer is one import route's view of the daemon.
type importer struct {
	d   *daemon
	st  importStore
	fl  saga.Fleet
	sl  saga.Sealer
	rec saga.Records
}

// importer locks the import routes and returns the engine they use;
// ErrNotInFleet on a node in no fleet.
func (o ops) importer() (*importer, func(), error) {
	st, ok := o.d.st.(importStore)
	if !ok || o.d.fleet == nil || !o.d.fleet.Member() || o.d.sealer == nil || o.d.records == nil {
		return nil, nil, adminapi.ErrNotInFleet
	}
	importMu.Lock()
	return &importer{o.d, st, o.d.fleet, o.d.sealer, o.d.records}, importMu.Unlock, nil
}

func refusal(code, format string, a ...any) error {
	return &adminapi.ImportRefusal{Code: code, Message: fmt.Sprintf(format, a...)}
}

func conflictf(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{store.ErrConflict}, a...)...)
}

// project is ref's row, nil when this node has none.
func (i *importer) project(ctx context.Context, ref string) (*store.Project, error) {
	p, err := i.st.GetProject(ctx, ref)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return &p, err
}

// epoch is the epoch ref's import in flight will claim; no_import without one.
func (i *importer) epoch(ctx context.Context, ref string) (int64, error) {
	e, err := i.st.ImportEpoch(ctx, ref)
	if errors.Is(err, store.ErrNotFound) {
		return 0, refusal("no_import", "this node holds no import of the project: begin with an offer")
	}
	return e, err
}

// has reports whether a token of this node is stored.
func (i *importer) has(ctx context.Context, ref string, epoch int64, kind string) (bool, error) {
	_, err := i.st.GetFleetToken(ctx, ref, epoch, kind)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// released reads the source's release of the epoch before the one this node
// would claim: the valid object, or nil when the key holds no object. A read
// the ledger did not answer is ledger_unreadable; an object that is not
// valid is release_not_valid — it is neither a release nor the absence of
// one (a valid release may stand behind it), and nothing is wiped on it.
func (i *importer) released(ctx context.Context, ref string, claim int64) (*fleet.Verdict, error) {
	key := fleet.ProjectKey(fleet.TypeRelease, ref, uint64(claim-1))
	m, err := i.fl.Judge(ctx, key)
	if err != nil {
		return nil, refusal("ledger_unreadable", "the ledger could not be read: try again")
	}
	switch v := m[key]; v.State {
	case fleet.Valid:
		return &v, nil
	case fleet.Absent:
		return nil, nil
	case fleet.Invalid:
		return nil, refusal("release_not_valid", "the ledger holds an object at %s that is not valid (%s): it decides nothing; "+
			"'supapace fleet ledger check' names it", key, v.Reason)
	}
	return nil, refusal("ledger_unreadable", "the ledger did not answer for %s: try again", key)
}

// owner refuses unless the ledger shows source as the project's owner at
// epoch: its valid claim.
func (i *importer) owner(ctx context.Context, ref string, epoch uint64, source string) error {
	key := fleet.ProjectKey(fleet.TypeClaim, ref, epoch)
	m, err := i.fl.Judge(ctx, key)
	if err != nil {
		return refusal("ledger_unreadable", "the ledger could not be read: try again")
	}
	switch v := m[key]; {
	case v.State == fleet.Unknown:
		return refusal("ledger_unreadable", "the ledger did not answer for %s: try again", key)
	case v.State == fleet.Invalid:
		return refusal("claim_not_valid", "the ledger holds an object at %s that is not valid (%s): it decides nothing", key, v.Reason)
	case v.State != fleet.Valid || v.Obj == nil || v.Obj.Signer != source:
		return refusal("not_owner", "the ledger does not show %s as the project's owner at epoch %d", source, epoch)
	}
	return nil
}

// header opens the stored bundle of ref's import: its header and its body,
// which the caller clears.
func (i *importer) header(ctx context.Context, ref string, claim int64) (fleet.BundleHeader, []byte, error) {
	tok, err := i.st.GetFleetToken(ctx, ref, claim-1, "bundle")
	if errors.Is(err, store.ErrNotFound) {
		return fleet.BundleHeader{}, nil, conflictf("no bundle is stored for this node's offer: upload it first")
	}
	if err != nil {
		return fleet.BundleHeader{}, nil, err
	}
	return i.open(ctx, ref, claim, tok.Body)
}

// open opens a bundle and checks its header against the route's ref and this
// node's offer: of that project, to this node, for the epoch the offer
// claims, of a format and a store schema this release reads.
func (i *importer) open(ctx context.Context, ref string, claim int64, bundle []byte) (fleet.BundleHeader, []byte, error) {
	h, body, err := i.sl.Open(ctx, bundle)
	switch {
	case err != nil:
		err = conflictf("the bundle does not open: %v", err)
	case h.Ref != ref || h.Target != i.fl.Self() || int64(h.Epoch)+1 != claim:
		err = conflictf("the bundle is not of this project, to this node, for the epoch of its offer")
	case h.Format != fleet.BundleFormat || h.Schema > store.SchemaVersion():
		err = conflictf("the bundle is of format %d and store schema %d; this node reads format %d and schema %d: upgrade this node first",
			h.Format, h.Schema, fleet.BundleFormat, store.SchemaVersion())
	}
	if err != nil {
		clear(body)
		return fleet.BundleHeader{}, nil, err
	}
	return h, body, nil
}

// clearImport removes what an import that wrote no rows left: its offer, its
// bundle, its record file, its key and transfer credential.
func (i *importer) clearImport(ctx context.Context, ref string) error {
	for {
		e, err := i.st.ImportEpoch(ctx, ref)
		if errors.Is(err, store.ErrNotFound) {
			break
		}
		if err != nil {
			return err
		}
		if err := i.st.DeleteFleetToken(ctx, ref, e-1, "bundle"); err != nil {
			return err
		}
		if err := i.st.DeleteFleetToken(ctx, ref, e, "offer"); err != nil {
			return err
		}
	}
	// The record file, and one an upload left half-written.
	for _, name := range []string{saga.RecordFile(i.d.p, ref), saga.RecordFile(i.d.p, ref) + ".part"} {
		if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return i.sl.Forget(ctx, ref)
}

// wipe queues the wipe of ref's import and returns its operation; 0 when no
// importing copy of the project is on this node (its rows were never
// written, or the row was fenced), and the import's leftovers were removed
// here. The wipe of an importing copy is refused while the source's valid
// release names this node (the project is this node's to promote or to give
// back) and while the ledger does not answer for that key. An import this
// node gave back is wiped by its give-back: again only from there, or by the
// sweep (again set).
func (i *importer) wipe(ctx context.Context, ref string, again bool) (int64, error) {
	e, err := i.epoch(ctx, ref)
	if err != nil {
		return 0, err
	}
	gave, err := i.has(ctx, ref, e, "release")
	if err != nil {
		return 0, err
	}
	if gave {
		if !again {
			return 0, refusal("given_back", "the project was given back: its wipe is the give-back's")
		}
		return i.st.SubmitImportWipe(ctx, ref)
	}
	p, err := i.project(ctx, ref)
	if err != nil {
		return 0, err
	}
	if p == nil || p.State != "importing" {
		return 0, i.clearImport(ctx, ref)
	}
	rel, err := i.released(ctx, ref, e)
	if err != nil {
		return 0, err
	}
	if rel != nil && rel.Obj.Target == i.fl.Self() {
		return 0, refusal("released_here", "the source released the project to this node: promote it, or give it back")
	}
	id, err := i.st.SubmitImportWipe(ctx, ref)
	if errors.Is(err, store.ErrClaimSigned) {
		return 0, refusal("claim_signed", "this node signed its claim for the import: promote it, or give it back")
	}
	return id, err
}

// FleetImportOffer wipes any earlier import of ref — waiting for its wipe to
// end, within importWipeWait — then makes and stores this node's offer for
// epoch. It is refused while this node holds the project in any state but
// one a move leaves behind.
func (o ops) FleetImportOffer(ctx context.Context, ref string, epoch uint64, src offsite.ImportSecrets) ([]byte, error) {
	i, unlock, err := o.importer()
	if err != nil {
		return nil, err
	}
	defer unlock()
	// The epoch this node would claim leaves room to give the project back:
	// its release there, the source's claim at the next.
	if err := store.MoveEpoch(int64(epoch) - 1); err != nil {
		return nil, refusal("epoch_ceiling", "%s", clean(err))
	}
	if src.Source == i.fl.Self() {
		return nil, conflictf("a node imports nothing from itself")
	}
	if err := i.sourceLocation(ctx, src); err != nil {
		return nil, err
	}
	p, err := i.project(ctx, ref)
	if err != nil {
		return nil, err
	}
	switch {
	case p == nil:
	case p.State == "importing", p.State == "moved", p.State == "aborted", p.State == "fenced", p.State == "purged" && p.MovedTo != "":
		// An import claims an epoch this node never held the project at. At
		// one it did, the offer would stand beside this node's own release of
		// that epoch, and the row it moved away — whose files are the way back
		// until the target has claimed — would pass for an import given back.
		if int64(epoch) <= p.OwnerEpoch {
			return nil, conflictf("this node held the project at epoch %d: an import claims a later one, not %d", p.OwnerEpoch, epoch)
		}
		for _, kind := range []string{"claim", "release"} {
			if signed, err := i.has(ctx, ref, int64(epoch), kind); err != nil {
				return nil, err
			} else if signed {
				return nil, conflictf("this node signed a %s of the project at epoch %d already", kind, epoch)
			}
		}
		// An earlier import of the ref, in flight or given back: wiped first.
		if _, err := i.st.ImportEpoch(ctx, ref); err == nil {
			id, err := i.wipe(ctx, ref, true)
			if err == nil && id != 0 {
				err = i.wiped(ctx, id)
			}
			if err != nil {
				return nil, err
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	default:
		return nil, conflictf("this node holds the project (%s)", p.State)
	}
	if err := i.clearImport(ctx, ref); err != nil {
		return nil, err
	}
	offer, err := i.sl.Offer(ctx, ref, epoch, src)
	if err != nil {
		return nil, err
	}
	if err := i.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: int64(epoch), Kind: "offer", Body: offer}); err != nil {
		// Without its token no sweep finds the import: nothing of it stays sealed.
		if ferr := i.sl.Forget(context.WithoutCancel(ctx), ref); ferr != nil {
			slog.Warn("an offer that was not stored left its sealed secrets", "ref", ref, "err", clean(ferr))
		}
		return nil, err
	}
	return offer, nil
}

// sourceLocation refuses an offer whose location is not the one the source's
// valid enrolment names: the transfer credential is sent where the fleet's
// root says the source keeps its projects, never where the caller says.
func (i *importer) sourceLocation(ctx context.Context, src offsite.ImportSecrets) error {
	key := fleet.EnrolKey(src.Source)
	m, err := i.fl.Judge(ctx, key)
	if err != nil {
		return refusal("ledger_unreadable", "the ledger could not be read: try again")
	}
	switch v := m[key]; {
	case v.State == fleet.Unknown:
		return refusal("ledger_unreadable", "the ledger did not answer for %s: try again", key)
	case v.State != fleet.Valid:
		return refusal("source_not_enrolled", "%s has no valid enrolment in the fleet", src.Source)
	case v.Obj.Endpoint != src.Location.Endpoint || v.Obj.Bucket != src.Location.Bucket || v.Obj.Prefix != src.Location.Prefix:
		return refusal("location_mismatch", "the location given is not the one %s is enrolled with", src.Source)
	}
	return nil
}

// wiped waits until wipe operation id has ended done; import_wiping when it
// has not within importWipeWait, or ended otherwise.
func (i *importer) wiped(ctx context.Context, id int64) error {
	deadline := time.NewTimer(importWipeWait)
	defer deadline.Stop()
	tick := time.NewTicker(importWipePoll)
	defer tick.Stop()
	for {
		op, err := i.st.GetOperation(ctx, id)
		switch {
		case err != nil:
			return err
		case op.State == "done":
			return nil
		case op.State == "failed":
			return refusal("import_wiping", "the wipe of an earlier import of the project failed (operation %d): offer again to retry it", id)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return refusal("import_wiping", "an earlier import of the project is being wiped (operation %d): offer again once it has ended", id)
		case <-tick.C:
		}
	}
}

// FleetImportBundle stores the source's bundle for this node's offer, once it
// opens: sealed by the source the ledger shows enrolled, to this offer.
func (o ops) FleetImportBundle(ctx context.Context, ref string, bundle []byte) error {
	i, unlock, err := o.importer()
	if err != nil {
		return err
	}
	defer unlock()
	e, err := i.epoch(ctx, ref)
	if err != nil {
		return err
	}
	_, body, err := i.open(ctx, ref, e, bundle)
	clear(body)
	if err != nil {
		return err
	}
	return i.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: e - 1, Kind: "bundle", Body: bundle})
}

// FleetImportRecord writes the source's record to <fleet-import>/<ref>.record
// (0600), only when its hash is the one the stored bundle's header names;
// anything else leaves no file.
func (o ops) FleetImportRecord(ctx context.Context, ref string, record io.Reader) error {
	i, unlock, err := o.importer()
	if err != nil {
		return err
	}
	defer unlock()
	e, err := i.epoch(ctx, ref)
	if err != nil {
		return err
	}
	h, body, err := i.header(ctx, ref, e)
	clear(body)
	if err != nil {
		return err
	}
	if p, err := i.project(ctx, ref); err != nil {
		return err
	} else if p != nil && p.State == "importing" {
		return conflictf("the import's rows are written already")
	}
	path := saga.RecordFile(i.d.p, ref)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".part"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(record, fleet.MaxRecord+1))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
	case n > fleet.MaxRecord:
		err = conflictf("the record is over %d bytes", fleet.MaxRecord)
	case fleet.Hash(sum.Sum(nil)) != h.Record:
		err = conflictf("the record is not the one the bundle names: its hash differs")
	default:
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// FleetImportRows writes the bundle's rows (the project importing) and the
// record's, removes the record file and queues the import. Again, it returns
// the import's operation.
func (o ops) FleetImportRows(ctx context.Context, ref string, dropMembers bool) (int64, error) {
	i, unlock, err := o.importer()
	if err != nil {
		return 0, err
	}
	defer unlock()
	e, err := i.epoch(ctx, ref)
	if err != nil {
		return 0, err
	}
	h, body, err := i.header(ctx, ref, e)
	defer clear(body)
	if err != nil {
		return 0, err
	}
	opts := store.ImportOptions{Loc: h.Source, DropMembers: dropMembers}
	p, err := i.project(ctx, ref)
	if err != nil {
		return 0, err
	}
	written := p != nil && p.State == "importing"
	f, err := os.OpenFile(saga.RecordFile(i.d.p, ref), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist) && written:
		// Its rows were loaded by an earlier call, which removed it.
		return i.st.SubmitImport(ctx, ref, opts)
	case errors.Is(err, fs.ErrNotExist):
		return 0, conflictf("no record is stored for this import: upload it first")
	case err != nil:
		return 0, err
	}
	defer f.Close()
	if !written {
		// The rows replace what this node keeps of the project: only once the
		// ledger shows the bundle's source as its owner at the bundle's epoch.
		if err := i.owner(ctx, ref, h.Epoch, h.Source); err != nil {
			return 0, err
		}
		if err := i.rec.ImportBody(ctx, h.Ref, body, opts); err != nil {
			return 0, err
		}
	}
	n, err := i.rec.LoadRecord(ctx, ref, h.Source, f, h.Record)
	if err != nil {
		return 0, err
	}
	if n != h.RecordRows {
		return 0, conflictf("the record holds %d rows, the bundle names %d", n, h.RecordRows)
	}
	if err := os.Remove(f.Name()); err != nil {
		return 0, err
	}
	return i.st.SubmitImport(ctx, ref, opts)
}

// FleetImportPromote queues the promotion; again, the same operation, put
// back in the queue when it had failed.
func (o ops) FleetImportPromote(ctx context.Context, ref, authority string) (int64, error) {
	i, unlock, err := o.importer()
	if err != nil {
		return 0, err
	}
	defer unlock()
	return i.st.SubmitImportPromote(ctx, ref, authority)
}

// FleetImportGiveBack signs the import back to its source: this node's claim
// of the epoch (unless it is stored already) and its release of that epoch
// naming the source, at the import's record and position; records both and
// the row moved in one transaction; and only then queues the wipe. It needs
// the source's valid release naming this node — before it, the move is
// aborted instead. Again, the same tokens.
func (o ops) FleetImportGiveBack(ctx context.Context, ref string) ([]adminapi.FleetSigned, error) {
	i, unlock, err := o.importer()
	if err != nil {
		return nil, err
	}
	defer unlock()
	p, err := i.project(ctx, ref)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, store.ErrNotFound
	}
	e, err := i.st.ImportEpoch(ctx, ref)
	inFlight := err == nil
	switch {
	case err == nil:
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	case p.State == "moved":
		e = p.OwnerEpoch // given back and wiped: the tokens stay
	case p.State == "aborted":
		// Wiped before the source's release was in the ledger.
		w, werr := i.st.GetFleetToken(ctx, ref, 0, store.TokenWiped)
		if errors.Is(werr, store.ErrNotFound) {
			return nil, conflictf("project is %s: there is no import to give back", p.State)
		} else if werr != nil {
			return nil, werr
		}
		if e, err = strconv.ParseInt(string(w.Body), 10, 64); err != nil {
			return nil, err
		}
		if err := i.giveBackWiped(ctx, ref, e); err != nil {
			return nil, err
		}
	default:
		return nil, conflictf("project is %s: there is no import to give back", p.State)
	}
	gave, err := i.has(ctx, ref, e, "release")
	if err != nil {
		return nil, err
	}
	if !gave {
		if !inFlight || p.State != "importing" {
			return nil, conflictf("project is %s: only an import that never entered service is given back", p.State)
		}
		if err := i.giveBack(ctx, ref, e); err != nil {
			return nil, err
		}
	}
	if inFlight {
		if _, err := i.st.SubmitImportWipe(ctx, ref); err != nil {
			return nil, err
		}
	}
	var out []adminapi.FleetSigned
	for _, t := range []fleet.Type{fleet.TypeClaim, fleet.TypeRelease} {
		tok, err := i.st.GetFleetToken(ctx, ref, e, string(t))
		if err != nil {
			return nil, err
		}
		out = append(out, adminapi.FleetSigned{Key: fleet.ProjectKey(t, ref, uint64(e)), Hash: fleet.HashOf(tok.Body).String(), Body: tok.Body})
	}
	return out, nil
}

// giveBack signs and records the give-back of ref's import at epoch e.
func (i *importer) giveBack(ctx context.Context, ref string, e int64) error {
	h, body, err := i.header(ctx, ref, e)
	clear(body)
	if err != nil {
		return err
	}
	rel, err := i.released(ctx, ref, e)
	if err != nil {
		return err
	}
	if rel == nil || rel.Obj.Target != i.fl.Self() {
		return refusal("not_released", "the source has not released the project to this node: abort the move instead")
	}
	claim, err := i.st.GetFleetToken(ctx, ref, e, "claim")
	if errors.Is(err, store.ErrNotFound) {
		claim = store.FleetToken{Ref: ref, Epoch: e, Kind: "claim"}
		claim.Body, err = i.fl.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: uint64(e), Kind: fleet.KindMove, Auth: rel.Hash})
		if err == nil {
			// Stored before the release is signed: the node signs a release
			// only of an epoch whose claim of its own it stores.
			err = i.st.PutImportClaim(ctx, claim)
		}
	}
	if err != nil {
		return err
	}
	release := store.FleetToken{Ref: ref, Epoch: e, Kind: "release"}
	release.Body, err = i.fl.Sign(ctx, fleet.Object{Type: fleet.TypeRelease, Ref: ref, Epoch: uint64(e), Auth: fleet.HashOf(claim.Body),
		Target: h.Source, Record: h.Record, LSN: h.LSN})
	if err != nil {
		return err
	}
	return i.st.GiveBack(ctx, ref, claim, release)
}

// giveBackWiped signs and records the give-back of an import this node has
// already wiped, at the epoch e the wipe kept: the source released the
// project to this node all the same (its release was not in the ledger when
// the import was wiped), so the project is the source's to take back and
// only this node's claim and release let it. Nothing is left here to wipe;
// the release names the source at its own release's record and position,
// where its kept files are.
func (i *importer) giveBackWiped(ctx context.Context, ref string, e int64) error {
	rel, err := i.released(ctx, ref, e)
	if err != nil {
		return err
	}
	if rel == nil || rel.Obj.Target != i.fl.Self() {
		return refusal("not_released", "the source has not released the project to this node: there is nothing to give back")
	}
	claim, err := i.st.GetFleetToken(ctx, ref, e, "claim")
	if errors.Is(err, store.ErrNotFound) {
		claim = store.FleetToken{Ref: ref, Epoch: e, Kind: "claim"}
		claim.Body, err = i.fl.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: uint64(e), Kind: fleet.KindMove, Auth: rel.Hash})
		if err == nil {
			err = i.st.PutFleetToken(ctx, claim)
		}
	}
	if err != nil {
		return err
	}
	release := store.FleetToken{Ref: ref, Epoch: e, Kind: "release"}
	release.Body, err = i.fl.Sign(ctx, fleet.Object{Type: fleet.TypeRelease, Ref: ref, Epoch: uint64(e), Auth: fleet.HashOf(claim.Body),
		Target: rel.Obj.Signer, Record: rel.Obj.Record, LSN: rel.Obj.LSN})
	if err != nil {
		return err
	}
	return i.st.GiveBackWiped(ctx, ref, claim, release)
}

// FleetImportAdmission answers, changing nothing, whether an import of ref
// that needs n would be placed on this node now (store.CheckImportAdmission).
func (o ops) FleetImportAdmission(ctx context.Context, ref string, n store.ImportNeed) error {
	i, unlock, err := o.importer()
	if err != nil {
		return err
	}
	defer unlock()
	a, ok := i.st.(interface {
		CheckImportAdmission(context.Context, string, store.ImportNeed) error
	})
	if !ok {
		return errors.New("the daemon's store answers no admission")
	}
	return a.CheckImportAdmission(ctx, ref, n)
}

// FleetImportWipe queues the wipe of an import no release names.
func (o ops) FleetImportWipe(ctx context.Context, ref string) (int64, error) {
	i, unlock, err := o.importer()
	if err != nil {
		return 0, err
	}
	defer unlock()
	return i.wipe(ctx, ref, false)
}
