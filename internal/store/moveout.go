package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/walname"
)

// A project's move to another node, on the node it leaves. The states:
// parked — stopped here for the move, its files kept, nothing signed yet (a
// resume starts it again); moved — released to moved_to by a signed release
// stored in the same transaction, from which nothing here serves it again
// short of a take-back; and, once the new owner is confirmed, moved with
// keep_until set — its files gone, its row and keys kept until then, when the
// purge queued for that time destroys the keys.

// MoveDuty is one thing a project still owes its node: while any is open the
// project does not move.
type MoveDuty struct{ Code, Detail string }

// ErrNotParked: a resume of a project that is not parked (nothing was changed).
// ErrReleased: the project is released to another node: the move goes forward
// only. Both are ErrConflict.
var (
	ErrNotParked = fmt.Errorf("%w: the project is not parked", ErrConflict)
	ErrReleased  = fmt.Errorf("%w: the project is released to another node", ErrConflict)
)

// ErrEpochCeiling: the project's owner epoch leaves no room for a move.
var ErrEpochCeiling = fmt.Errorf("%w: the project's owner epoch is at the fleet's ceiling", ErrConflict)

// MoveEpoch refuses an owner epoch a move cannot start from. A move from
// epoch n takes n+1, the new node's claim, and must leave n+2, this node's
// claim should the project be given back.
func MoveEpoch(owner int64) error {
	if owner+2 > fleet.MaxClaimEpoch {
		return fmt.Errorf("%w: at owner epoch %d a move needs epochs up to %d, and no claim is judged past %d",
			ErrEpochCeiling, owner, owner+2, fleet.MaxClaimEpoch)
	}
	return nil
}

var moveNodeRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// maxMoveOffer bounds a target's offer as a move-out stores it.
const maxMoveOffer = 16 << 10

// moveDuties reads ref's owed duties under its row lock (the caller holds it).
func moveDuties(ctx context.Context, tx pgx.Tx, ref string) ([]MoveDuty, error) {
	var out []MoveDuty
	var id int64
	var kind, state string
	err := tx.QueryRow(ctx, "select id, kind, state from operation where ref = $1 and state in "+openStates+" order by id limit 1", ref).
		Scan(&id, &kind, &state)
	switch {
	case err == nil:
		out = append(out, MoveDuty{"open_operation", fmt.Sprintf("operation %d (%s) is %s", id, kind, state)})
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, err
	}
	var cleanup, readOnly, rekey, deleted bool
	if err := tx.QueryRow(ctx, `select exists (select 1 from readonly_cleanup c where c.ref = p.ref), read_only_since is not null,
			rekey_pending <> '[]'::jsonb, deleted_at is not null or purge_after is not null from project p where ref = $1`, ref).
		Scan(&cleanup, &readOnly, &rekey, &deleted); err != nil {
		return nil, err
	}
	for _, d := range []struct {
		on           bool
		code, detail string
	}{
		{cleanup, "readonly_cleanup", "a read-only member's sessions are still to be ended"},
		{readOnly, "read_only", "the project is read-only at its disk quota"},
		{rekey, "rekey_pending", "a login's new password is still to be set"},
		{deleted, "deleted", "the project is deleted"},
	} {
		if d.on {
			out = append(out, MoveDuty{d.code, d.detail})
		}
	}
	return out, nil
}

// MoveDuties are ref's owed duties now (none: the project may move).
func (s *Store) MoveDuties(ctx context.Context, ref string) (duties []MoveDuty, err error) {
	err = s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := lockProject(ctx, tx, ref); err != nil {
			return err
		}
		duties, err = moveDuties(ctx, tx, ref)
		return err
	})
	return duties, wrap(err)
}

// lockMove reads what the move's transactions decide by, under the row lock.
func lockMove(ctx context.Context, tx pgx.Tx, ref string) (state string, epoch, gen int64, movedTo string, cleaned bool, err error) {
	err = tx.QueryRow(ctx, `select state, owner_epoch, generation, coalesce(moved_to, ''), keep_until is not null
		from project where ref = $1 for update`, ref).Scan(&state, &epoch, &gen, &movedTo, &cleaned)
	return
}

func hasToken(ctx context.Context, tx pgx.Tx, ref string, epoch int64, kind string) (ok bool, err error) {
	err = tx.QueryRow(ctx, "select exists (select 1 from fleet_token where ref = $1 and epoch = $2 and kind = $3)", ref, epoch, kind).Scan(&ok)
	return
}

func insertOp(ctx context.Context, tx pgx.Tx, ref, kind string, params any, gen int64) (id int64, err error) {
	b, err := json.Marshal(params)
	if err != nil {
		return 0, err
	}
	err = tx.QueryRow(ctx, `insert into operation (ref, kind, state, params, epoch, generation)
		values ($1, $2, 'pending', $3, (select epoch from cp_meta), $4) returning id`, ref, kind, b, gen).Scan(&id)
	return id, err
}

// SubmitMoveOut queues the move-out of an active project to target, with the
// target's signed offer: refused unless the project is claimed in the fleet's
// ledger below the epoch ceiling (ErrEpochCeiling), has no open operation
// and owes no duty. The same target and offer
// again, while that move-out is open or is the project's newest operation and
// done, answers that operation: a move is never begun twice.
func (s *Store) SubmitMoveOut(ctx context.Context, ref, target string, offer []byte) (opID int64, err error) {
	if !moveNodeRE.MatchString(target) || len(offer) == 0 || len(offer) > maxMoveOffer {
		return 0, fmt.Errorf("%w: a move needs a target node and its offer of at most %d bytes", ErrConflict, maxMoveOffer)
	}
	offer64 := base64.StdEncoding.EncodeToString(offer)
	err = s.tx(ctx, func(tx pgx.Tx) error {
		state, epoch, gen, _, _, err := lockMove(ctx, tx, ref)
		if err != nil {
			return err
		}
		var last int64
		var kind, opState string
		var same bool
		err = tx.QueryRow(ctx, `select id, kind, state, coalesce(params->>'target', '') = $2 and coalesce(params->>'offer', '') = $3
			from operation where ref = $1 order by id desc limit 1`, ref, target, offer64).Scan(&last, &kind, &opState, &same)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil && kind == "move-out" && same && (opState == "pending" || opState == "running" || opState == "waiting_job" ||
			opState == "done" && (state == "parked" || state == "moved")) {
			opID = last
			return nil
		}
		switch {
		case state != "active":
			return fmt.Errorf("%w: a move needs an active project; it is %s", ErrConflict, state)
		case epoch == 0:
			return fmt.Errorf("%w: the project has no claim in the fleet's ledger", ErrConflict)
		}
		if err := MoveEpoch(epoch); err != nil {
			return err
		}
		duties, err := moveDuties(ctx, tx, ref)
		if err != nil {
			return err
		}
		if len(duties) > 0 {
			return fmt.Errorf("%w: the project does not move while a duty is open: %s (%s)", ErrConflict, duties[0].Detail, duties[0].Code)
		}
		opID, err = insertOp(ctx, tx, ref, "move-out", map[string]any{"target": target, "epoch": epoch, "offer": offer64}, gen)
		return err
	})
	return opID, wrap(err)
}

// SetParked parks an active project for its open move-out; again is done.
func (s *Store) SetParked(ctx context.Context, ref string) error {
	return wrap(s.tx(ctx, func(tx pgx.Tx) error {
		state, err := lockProject(ctx, tx, ref)
		if err != nil {
			return err
		}
		var open bool
		if err := tx.QueryRow(ctx, "select exists (select 1 from operation where ref = $1 and kind = 'move-out' and state in "+
			openStates+")", ref).Scan(&open); err != nil {
			return err
		}
		switch {
		case !open:
			return fmt.Errorf("%w: no open move-out of the project", ErrConflict)
		case state == "parked":
			return nil
		case state != "active":
			return fmt.Errorf("%w: project is %s", ErrConflict, state)
		}
		_, err = tx.Exec(ctx, "update project set state = 'parked' where ref = $1", ref)
		return err
	}))
}

// MoveOutResult is what a finished move-out recorded, as its release and its
// routes read it.
type MoveOutResult struct {
	Epoch    int64  `json:"epoch"`
	Stanza   string `json:"stanza"`
	Timeline int    `json:"timeline"`
	LSN      string `json:"lsn"`
	Prev     string `json:"prev"` // the record before the one at LSN: where a replay of the archive stops
	Segment  string `json:"segment"`
	Set      string `json:"set"`
	Record   struct {
		Hash string `json:"hash"`
		Rows int    `json:"rows"`
	} `json:"record"`
	BundleBytes int    `json:"bundle_bytes"`
	Offer       string `json:"offer"` // SHA-256 of the offer the move-out was given, hex: which attempt this is
}

// lastMoveOut is ref's newest operation when that is a finished move-out: its
// target and its result. Anything else — an open or failed move-out, or any
// operation accepted after it (a resume, begun or failed) — is ErrConflict.
func lastMoveOut(ctx context.Context, tx pgx.Tx, ref string) (id int64, target string, res MoveOutResult, err error) {
	var kind, state string
	var result []byte
	err = tx.QueryRow(ctx, `select id, kind, state, coalesce(params->>'target', ''), coalesce(result, '{}') from operation
		where ref = $1 order by id desc limit 1`, ref).Scan(&id, &kind, &state, &target, &result)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return 0, "", res, fmt.Errorf("%w: the project has no move-out", ErrConflict)
	case err != nil:
		return 0, "", res, err
	case kind != "move-out" || state != "done":
		return 0, "", res, fmt.Errorf("%w: the project's newest operation is %d (%s, %s), not a finished move-out", ErrConflict, id, kind, state)
	}
	if err := json.Unmarshal(result, &res); err != nil || res.Record.Hash == "" || res.LSN == "" {
		return 0, "", res, fmt.Errorf("%w: move-out %d recorded no result", ErrConflict, id)
	}
	return id, target, res, nil
}

// LastMoveOut is ref's finished move-out when that is its newest operation:
// what its bundle, its record and its release are read from.
func (s *Store) LastMoveOut(ctx context.Context, ref string) (id int64, target string, res MoveOutResult, err error) {
	err = s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := lockProject(ctx, tx, ref); err != nil {
			return err
		}
		id, target, res, err = lastMoveOut(ctx, tx, ref)
		return err
	})
	return id, target, res, wrap(err)
}

// CommitRelease is the move's commit, one transaction: parked → moved,
// moved_to, and the signed release. Refused unless the project is parked, its
// newest operation is its finished move-out to target, and the release is one
// of this project at its owner epoch that names target, the move-out's record
// and its final position, and no operation of the project is open.
// keep_until stays null. The same release again on the row it made moved is
// done; any other is refused.
func (s *Store) CommitRelease(ctx context.Context, ref, target string, release FleetToken) error {
	if release.Kind != "release" || release.Ref != ref {
		return fmt.Errorf("%w: not a release of %s", ErrConflict, ref)
	}
	o, err := fleet.Decode(release.Body)
	if err != nil || o.Type != fleet.TypeRelease || o.Ref != ref || int64(o.Epoch) != release.Epoch || o.Target != target {
		return fmt.Errorf("%w: the token is not a release of %s at epoch %d naming %.63q", ErrConflict, ref, release.Epoch, target)
	}
	return wrap(s.tx(ctx, func(tx pgx.Tx) error {
		state, epoch, _, movedTo, _, err := lockMove(ctx, tx, ref)
		if err != nil {
			return err
		}
		if state == "moved" {
			var body []byte
			err := tx.QueryRow(ctx, "select body from fleet_token where ref = $1 and epoch = $2 and kind = 'release'", ref, epoch).Scan(&body)
			if err == nil && movedTo == target && bytes.Equal(body, release.Body) {
				return nil
			}
			return fmt.Errorf("%w: the project is already released to %s", ErrConflict, movedTo)
		}
		if state != "parked" || release.Epoch != epoch {
			return fmt.Errorf("%w: a release needs the project parked at epoch %d; it is %s at epoch %d", ErrConflict, release.Epoch, state, epoch)
		}
		_, to, res, err := lastMoveOut(ctx, tx, ref)
		if err != nil {
			return err
		}
		if to != target || res.Epoch != epoch || o.Record.String() != res.Record.Hash || o.LSN != res.LSN {
			return fmt.Errorf("%w: the release does not name the move-out's target, record and final position", ErrConflict)
		}
		// The newest operation is not all: a failed resume that was retried is
		// open again under an older id, and would start the project beside
		// the release.
		if err := openOperation(ctx, tx, ref, 0, "release"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "update project set state = 'moved', moved_to = $2 where ref = $1", ref, target); err != nil {
			return err
		}
		return putToken(ctx, tx, release)
	}))
}

// SubmitMoveResume queues the operation that starts a project here again. A
// parked project with no release token at its owner epoch (epoch is that
// epoch): its move-outs, open or failed, end superseded — one taken up again
// later would stop a project that serves — and a move-resume is queued. A
// moved project, for a take-back (epoch is its owner epoch + 2): only while
// its files are still here — no cleanup of this move has begun to remove
// them — and its claim stays under the epoch ceiling; one whose owner epoch an earlier take-back has
// raised already (no release stands at it) goes on at that epoch. Any other
// project is refused and nothing is changed: ErrReleased from the commit on,
// ErrNotParked otherwise (an active
// project among them, whether a move-out of it is open or not).
func (s *Store) SubmitMoveResume(ctx context.Context, ref string, epoch int64) (opID int64, err error) {
	err = s.tx(ctx, func(tx pgx.Tx) error {
		state, owner, gen, _, cleaned, err := lockMove(ctx, tx, ref)
		if err != nil {
			return err
		}
		released, err := hasToken(ctx, tx, ref, owner, "release")
		if err != nil {
			return err
		}
		params := map[string]any{"epoch": epoch}
		switch {
		case state == "moved" && epoch == owner+2:
			// A cleanup of this move that got past its check of the ledger may
			// have removed files, whether it finished (cleaned) or not: its
			// recorded step is written before its first removal begins and
			// stays through its retries. An earlier move's cleanup is older
			// than this move's move-out and does not count.
			var began bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from operation c where c.ref = $1 and c.kind = 'move-cleanup' and c.step <> ''
				and c.id > (select coalesce(max(id), 0) from operation where ref = $1 and kind = 'move-out' and state = 'done'))`,
				ref).Scan(&began); err != nil {
				return err
			}
			if cleaned || began {
				return fmt.Errorf("%w: a cleanup has begun to remove its files on this node; it cannot be taken back", ErrReleased)
			}
			params["take_back"] = true
			switch {
			case !released:
				// An earlier take-back's claim raised the owner epoch, and it
				// failed after: this one goes on from that claim, signs none.
				params["epoch"] = owner
			case epoch > fleet.MaxClaimEpoch: // cannot be, for a move that was let begin
				return fmt.Errorf("%w: a take-back would claim epoch %d, and no claim is judged past %d", ErrEpochCeiling, epoch, fleet.MaxClaimEpoch)
			}
		case released || state == "moved":
			return fmt.Errorf("%w; a take-back needs that node's release and epoch %d", ErrReleased, owner+2)
		case state != "parked" || epoch != owner:
			return fmt.Errorf("%w: it is %s at epoch %d", ErrNotParked, state, owner)
		default:
			rows, err := tx.Query(ctx, `update operation set state = 'superseded', updated_at = now() where ref = $1 and kind = 'move-out'
				and state in ('pending', 'running', 'waiting_job', 'failed') returning id`, ref)
			if err != nil {
				return err
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `update backup_job set state = 'failed', code = 'cancelled', message = 'the move was resumed',
				finished_at = now() where op_id = any($1) and state = 'queued'`, ids); err != nil {
				return err
			}
		}
		if err := openOperation(ctx, tx, ref, 0, "move-resume"); err != nil {
			return err
		}
		opID, err = insertOp(ctx, tx, ref, "move-resume", params, gen)
		return err
	})
	return opID, wrap(err)
}

// FinishMoveResume makes the project of the running move-resume id active
// again, in one transaction: from parked, or from moved for a take-back,
// only while no release token stands at its owner epoch; moved_to is
// cleared. Again on the project it made active is done.
func (s *Store) FinishMoveResume(ctx context.Context, id int64) error {
	return wrap(s.tx(ctx, func(tx pgx.Tx) error {
		var ref, kind, opState string
		if err := tx.QueryRow(ctx, "select ref, kind, state from operation where id = $1", id).Scan(&ref, &kind, &opState); err != nil {
			return err
		}
		state, owner, _, _, _, err := lockMove(ctx, tx, ref)
		if err != nil {
			return err
		}
		released, err := hasToken(ctx, tx, ref, owner, "release")
		switch {
		case err != nil:
			return err
		case kind != "move-resume" || opState != "running":
			return fmt.Errorf("%w: operation %d (%s) is %s", ErrConflict, id, kind, opState)
		case released:
			return fmt.Errorf("%w: the project is released at epoch %d", ErrConflict, owner)
		case state == "active":
			return nil
		case state != "parked" && state != "moved":
			return fmt.Errorf("%w: project is %s", ErrConflict, state)
		}
		_, err = tx.Exec(ctx, "update project set state = 'active', moved_to = null where ref = $1", ref)
		return err
	}))
}

// SubmitMoveCleanup queues the removal of a moved project's files; on a
// project already cleaned it returns that operation.
func (s *Store) SubmitMoveCleanup(ctx context.Context, ref string) (opID int64, err error) {
	err = s.tx(ctx, func(tx pgx.Tx) error {
		state, _, gen, movedTo, cleaned, err := lockMove(ctx, tx, ref)
		switch {
		case err != nil:
			return err
		case state != "moved":
			return fmt.Errorf("%w: a cleanup needs a moved project; it is %s", ErrConflict, state)
		}
		// A finished cleanup is this move's only on a cleaned row: the row of a
		// project that came back and moved again holds the earlier move's.
		err = tx.QueryRow(ctx, `select id from operation where ref = $1 and kind = 'move-cleanup'
			and (state in ('pending', 'running', 'waiting_job') or state = 'done' and $2)
			order by id desc limit 1`, ref, cleaned).Scan(&opID)
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := openOperation(ctx, tx, ref, 0, "move-cleanup"); err != nil {
			return err
		}
		opID, err = insertOp(ctx, tx, ref, "move-cleanup", map[string]any{"moved_to": movedTo}, gen)
		return err
	})
	return opID, wrap(err)
}

// SetKeepUntil gives a moved project its end: keep_until and purge_after at
// now + d, and the purge queued for that time, as a delete queues its own.
// On a project that has one already nothing changes.
func (s *Store) SetKeepUntil(ctx context.Context, ref string, d time.Duration) error {
	return wrap(s.tx(ctx, func(tx pgx.Tx) error {
		state, err := lockProject(ctx, tx, ref)
		if err != nil {
			return err
		}
		if state != "moved" {
			return fmt.Errorf("%w: project is %s", ErrConflict, state)
		}
		_, err = tx.Exec(ctx, `with p as (
				update project set keep_until = now() + $2 * interval '1 microsecond', purge_after = now() + $2 * interval '1 microsecond'
				where ref = $1 and keep_until is null returning ref, generation, keep_until)
			insert into operation (ref, kind, state, epoch, generation, not_before)
			select ref, 'purge', 'pending', (select epoch from cp_meta), generation, keep_until from p`, ref, d.Microseconds())
		return err
	}))
}

// MarkMovedPurged: moved → purged, at keep_until (MarkPurged takes a deleted
// project only). Its slice is freed here and not before: until its route
// entry is gone that entry names the slice's address, and the slice's next
// project could not be routed beside it. The uid stays.
func (s *Store) MarkMovedPurged(ctx context.Context, ref string) error {
	return s.release(ctx, ref, "purged", func(_ pgx.Tx, state string) (bool, error) { return state == "moved", nil })
}

// SegmentVersion is the version id the record holds for segment (its
// timeline, any archive id and hash suffix) of subject's stanza; found is
// false when the record has no such row.
func (s *Store) SegmentVersion(ctx context.Context, subject, segment string) (versionID string, found bool, err error) {
	if !segmentRE.MatchString(segment) {
		return "", false, fmt.Errorf("store: segment %.64q refused", segment)
	}
	var inc string
	if err := s.pool.QueryRow(ctx, "select incarnation from backup_state where subject = $1", subject).Scan(&inc); err != nil {
		return "", false, wrap(err)
	}
	stanza := subject + "-" + inc
	tli, _ := strconv.ParseUint(segment[:8], 16, 32)
	var key string
	err = archiveRows(ctx, s.pool, subject, stanza, segment+"-%", func(k string, _ time.Time) bool {
		kind, t, _, ok := walname.RepoPath(stanza, k)
		if ok && kind == walname.Segment && uint64(t) == tli && strings.HasPrefix(path.Base(k), segment+"-") {
			key = k
		}
		return key == ""
	})
	if err != nil || key == "" {
		return "", false, wrap(err)
	}
	err = s.pool.QueryRow(ctx, "select coalesce(version_id, '') from offsite_object where subject = $1 and key = $2", subject, key).Scan(&versionID)
	return versionID, err == nil, wrap(err)
}
