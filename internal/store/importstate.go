package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/fleet"
)

// An import is a project being restored on this node from another node's
// location, for a move. It begins with an offer (fleet_token kind offer, at
// the epoch this node will claim) and ends in one of three ways: promoted
// (FinishImport: the project active here), given back (GiveBack: the row
// moved, naming the source again) or wiped (MarkImportWiped: the row
// aborted). The offer token exists exactly while an import is in flight or
// given back and not yet wiped: each of the three ends removes it in its own
// transaction. The bundle the source sealed for the offer is kept beside it
// (kind bundle, at the source's epoch).

// ImportEpoch is the epoch the ref's import in flight will claim: its
// offer's. None is ErrNotFound.
func (s *Store) ImportEpoch(ctx context.Context, ref string) (epoch int64, err error) {
	err = s.pool.QueryRow(ctx, "select epoch from fleet_token where ref = $1 and kind = 'offer' order by epoch desc limit 1", ref).Scan(&epoch)
	return epoch, wrap(err)
}

// sinceOffer narrows operations o to those of the ref's import in flight:
// submitted since its offer. Without an offer it matches none.
const sinceOffer = ` and o.created_at >= (select t.created_at from fleet_token t
	where t.ref = o.ref and t.kind = 'offer' order by t.epoch desc limit 1)`

// resubmit returns the newest operation of kind of the ref's import in
// flight, 0 when there is none. One that failed is put back in the queue
// from its recorded step (as RetryOperation does), unless the ref has
// another open operation.
func resubmit(ctx context.Context, tx pgx.Tx, ref, kind string) (id int64, err error) {
	var state string
	err = tx.QueryRow(ctx, "select o.id, o.state from operation o where o.ref = $1 and o.kind = $2"+sinceOffer+
		" order by o.id desc limit 1", ref, kind).Scan(&id, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil || state != "failed" {
		return id, err
	}
	if err := openOperation(ctx, tx, ref, id, kind); err != nil {
		return 0, err
	}
	_, err = tx.Exec(ctx, "update operation set state = 'pending', attempts = 0, params = "+raiseFloor+
		", not_before = now(), updated_at = now() where id = $1", id)
	return id, err
}

// importing locks the project's row and refuses unless it is importing, and
// once a wipe of the import was queued: from then on the wipe is the import's
// only way on.
func importing(ctx context.Context, tx pgx.Tx, ref string) error {
	state, err := lockProject(ctx, tx, ref)
	if err == nil && state != "importing" {
		err = fmt.Errorf("%w: project is %s, not importing", ErrConflict, state)
	}
	if err != nil {
		return err
	}
	return notWiping(ctx, tx, ref)
}

// notWiping refuses when a wipe of ref's import in flight was queued,
// whatever became of it: a wipe that failed part-way has removed what a
// promotion would serve.
func notWiping(ctx context.Context, tx pgx.Tx, ref string) error {
	var id int64
	err := tx.QueryRow(ctx, "select o.id from operation o where o.ref = $1 and o.kind = 'import-wipe'"+sinceOffer+
		" order by o.id desc limit 1", ref).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: the import is being wiped (operation %d)", ErrConflict, id)
}

// endOldPurge ends the purge an earlier move scheduled for the row an import
// now uses, while it waits, and clears the row's keep and purge times: it
// would refuse the import's operations until its own time, and then destroy
// the imported keys. A purge that runs refuses an importing row.
func endOldPurge(ctx context.Context, tx pgx.Tx, ref string) error {
	if _, err := tx.Exec(ctx, `update operation set state = 'superseded', updated_at = now(),
			result = coalesce(result, '{}'::jsonb) || '{"superseded_by":"import"}'
		where ref = $1 and kind = 'purge' and state in ('pending', 'failed')`, ref); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "update project set keep_until = null, purge_after = null where ref = $1", ref)
	return err
}

// SubmitImport queues the import of an importing project whose rows are
// written: the fetch, the seed, the restore and the replay to the signed
// position. Again, it returns the import's operation, put back in the queue
// when it had failed.
func (s *Store) SubmitImport(ctx context.Context, ref string, o ImportOptions) (id int64, err error) {
	params, err := json.Marshal(map[string]any{"loc": o.Loc, "drop_members": o.DropMembers})
	if err != nil {
		return 0, err
	}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		if err := importing(ctx, tx, ref); err != nil {
			return err
		}
		if err := endOldPurge(ctx, tx, ref); err != nil {
			return err
		}
		if id, err = resubmit(ctx, tx, ref, "import"); err != nil || id != 0 {
			return err
		}
		var offered bool
		if err := tx.QueryRow(ctx, "select exists (select 1 from fleet_token where ref = $1 and kind = 'offer')", ref).Scan(&offered); err != nil {
			return err
		}
		if !offered {
			return fmt.Errorf("%w: no offer of this node is stored for the project", ErrConflict)
		}
		if err := openOperation(ctx, tx, ref, 0, "import"); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `insert into operation (ref, kind, state, params, epoch, generation)
			select ref, 'import', 'pending', $2, (select epoch from cp_meta), generation from project where ref = $1 returning id`,
			ref, params).Scan(&id)
	})
	return id, err
}

// SubmitImportPromote queues the promotion of an import that ended ready,
// with the import's parameters and the authority it promotes on. Again, it
// returns the promotion's operation, put back in the queue when it had
// failed: a promotion is retried in place.
func (s *Store) SubmitImportPromote(ctx context.Context, ref, authority string) (id int64, err error) {
	if authority != "release" {
		return 0, fmt.Errorf("%w: a promotion's authority is the source's release", ErrConflict)
	}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		if state, err := lockProject(ctx, tx, ref); err != nil {
			return err
		} else if state == "active" {
			if id, err = promotedBy(ctx, tx, ref); err != nil || id != 0 {
				return err
			}
		}
		if err := importing(ctx, tx, ref); err != nil {
			return err
		}
		if id, err = resubmit(ctx, tx, ref, "import-promote"); err != nil || id != 0 {
			return err
		}
		var imp int64
		var state string
		err := tx.QueryRow(ctx, "select o.id, o.state from operation o where o.ref = $1 and o.kind = 'import'"+sinceOffer+
			" order by o.id desc limit 1", ref).Scan(&imp, &state)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: the project's import has not been submitted", ErrConflict)
		}
		if err != nil {
			return err
		}
		if state != "done" {
			return fmt.Errorf("%w: the import (operation %d) is %s, not ready", ErrConflict, imp, state)
		}
		if err := openOperation(ctx, tx, ref, 0, "import-promote"); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `insert into operation (ref, kind, state, params, epoch, generation)
			select p.ref, 'import-promote', 'pending',
				(o.params - 'requeued' - 'clock' - 'decided' - 'repl_free') || jsonb_build_object('authority', $3::text),
				(select epoch from cp_meta), p.generation from project p, operation o where p.ref = $1 and o.id = $2 returning id`,
			ref, imp, authority).Scan(&id)
	})
	return id, err
}

// promotedBy returns the promotion that made ref active, while it is the
// project's newest operation, 0 otherwise. One that failed — the row was made
// active before its route opened, and the route did not open — is put back in
// the queue: its last step, again, opens the route.
func promotedBy(ctx context.Context, tx pgx.Tx, ref string) (id int64, err error) {
	var kind, state string
	err = tx.QueryRow(ctx, "select id, kind, state from operation where ref = $1 order by id desc limit 1", ref).Scan(&id, &kind, &state)
	switch {
	case errors.Is(err, pgx.ErrNoRows) || err == nil && kind != "import-promote":
		return 0, nil
	case err != nil || state != "failed":
		return id, err
	}
	_, err = tx.Exec(ctx, "update operation set state = 'pending', attempts = 0, params = "+raiseFloor+
		", not_before = now(), updated_at = now() where id = $1", id)
	return id, err
}

// endImportOps ends the open import and promotion of ref failed with why,
// and cancels their queued jobs: a give-back or a wipe does not wait for
// them. A job that runs is the wipe's to stop.
func endImportOps(ctx context.Context, tx pgx.Tx, ref, why string) error {
	if _, err := tx.Exec(ctx, `update backup_job set state = 'failed', code = 'cancelled', message = $2, finished_at = now()
		where state = 'queued' and op_id in (select id from operation where ref = $1 and kind in ('import', 'import-promote')
			and state in `+openStates+`)`, ref, why); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `update operation set state = 'failed', last_error = $2, updated_at = now()
		where ref = $1 and kind in ('import', 'import-promote') and state in `+openStates, ref, why)
	return err
}

// GiveBack records, in one transaction, that this node will not serve the
// project it imported: importing → moved, moved_to the source the release
// names, owner_epoch the tokens' epoch, the claim and the release stored for
// the coordinator to publish, the import's open operations ended. It is
// refused once the project is active (FinishImport): signing the give-back
// and entering service exclude each other on the row. Again with the same
// tokens it is done.
func (s *Store) GiveBack(ctx context.Context, ref string, claim, release FleetToken) error {
	o, err := giveBackRelease(ref, claim, release)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		state, err := lockProject(ctx, tx, ref)
		if err != nil {
			return err
		}
		switch state {
		case "importing":
		case "moved": // again: only what was stored then
			var same bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from fleet_token where ref = $1 and epoch = $2 and kind = 'release' and body = $3)`,
				ref, release.Epoch, release.Body).Scan(&same); err != nil {
				return err
			}
			if !same {
				return fmt.Errorf("%w: project is moved", ErrConflict)
			}
			return nil
		default:
			return fmt.Errorf("%w: project is %s: only an import that never entered service is given back", ErrConflict, state)
		}
		if err := putToken(ctx, tx, claim); err != nil {
			return err
		}
		if err := putToken(ctx, tx, release); err != nil {
			return err
		}
		if err := endImportOps(ctx, tx, ref, "given_back: the project was given back to "+o.Target); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `update project set state = 'moved', moved_to = $2, owner_epoch = greatest(owner_epoch, $3) where ref = $1`,
			ref, o.Target, release.Epoch)
		return err
	})
}

// giveBackRelease is the release of a give-back, decoded: claim and release
// are a claim and a release of ref at one epoch, or ErrConflict.
func giveBackRelease(ref string, claim, release FleetToken) (*fleet.Object, error) {
	o, err := fleet.Decode(release.Body)
	if err != nil || o.Type != fleet.TypeRelease || o.Ref != ref || int64(o.Epoch) != release.Epoch || release.Ref != ref ||
		release.Kind != "release" || claim.Kind != "claim" || claim.Ref != ref || claim.Epoch != release.Epoch {
		return nil, fmt.Errorf("%w: not a claim and a release of %s at one epoch", ErrConflict, ref)
	}
	return o, nil
}

// TokenWiped is the kind of the token, at epoch 0 of a ref, that holds the
// epoch of the import of that ref this node wiped last (MarkImportWiped).
const TokenWiped = "wiped"

// GiveBackWiped records the give-back of an import this node wiped before
// the source's release of the project to it was in the ledger: aborted →
// moved, moved_to the source the release names, owner_epoch the tokens'
// epoch, the claim and the release stored for the coordinator to publish.
// It is refused unless the tokens are of the epoch MarkImportWiped kept: a
// project aborted any other way was never an import.
func (s *Store) GiveBackWiped(ctx context.Context, ref string, claim, release FleetToken) error {
	o, err := giveBackRelease(ref, claim, release)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		state, err := lockProject(ctx, tx, ref)
		if err != nil {
			return err
		}
		var wiped bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from fleet_token where ref = $1 and epoch = 0 and kind = $2
			and body = convert_to($3::bigint::text, 'UTF8'))`, ref, TokenWiped, release.Epoch).Scan(&wiped); err != nil {
			return err
		}
		if state != "aborted" || !wiped {
			return fmt.Errorf("%w: project is %s: no import of it was wiped at epoch %d", ErrConflict, state, release.Epoch)
		}
		if err := putToken(ctx, tx, claim); err != nil {
			return err
		}
		if err := putToken(ctx, tx, release); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "delete from fleet_token where ref = $1 and epoch = 0 and kind = $2", ref, TokenWiped); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `update project set state = 'moved', moved_to = $2, owner_epoch = greatest(owner_epoch, $3) where ref = $1`,
			ref, o.Target, release.Epoch)
		return err
	})
}

// FinishImport makes a promoted import active at epoch, in one transaction:
// importing → active, owner_epoch the epoch, the import's offer and bundle
// removed. It is refused unless the project's claim at that epoch is stored
// and published, and when a release of this node exists at that epoch (the
// project was given back). Again on the active project it is done.
func (s *Store) FinishImport(ctx context.Context, ref string, epoch int64) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		var state string
		var owner int64
		if err := tx.QueryRow(ctx, "select state, owner_epoch from project where ref = $1 for update", ref).Scan(&state, &owner); err != nil {
			return err
		}
		if state == "active" && owner == epoch {
			return nil
		}
		if state != "importing" {
			return fmt.Errorf("%w: project is %s, not importing", ErrConflict, state)
		}
		if err := notWiping(ctx, tx, ref); err != nil {
			return err
		}
		var claimed, released bool
		if err := tx.QueryRow(ctx, `select
				exists (select 1 from fleet_token where ref = $1 and epoch = $2 and kind = 'claim' and published_at is not null),
				exists (select 1 from fleet_token where ref = $1 and epoch = $2 and kind = 'release')`, ref, epoch).
			Scan(&claimed, &released); err != nil {
			return err
		}
		switch {
		case released:
			return fmt.Errorf("%w: the project was given back at epoch %d", ErrConflict, epoch)
		case !claimed:
			return fmt.Errorf("%w: the project's claim at epoch %d is not published", ErrConflict, epoch)
		}
		if _, err := tx.Exec(ctx, "update project set state = 'active', owner_epoch = $2, applied_gen = generation where ref = $1", ref, epoch); err != nil {
			return err
		}
		return dropImportTokens(ctx, tx, ref, epoch)
	})
}

// dropImportTokens removes the offer at epoch and the bundle sealed for it.
func dropImportTokens(ctx context.Context, tx pgx.Tx, ref string, epoch int64) error {
	_, err := tx.Exec(ctx, `delete from fleet_token where ref = $1 and (kind = 'offer' and epoch = $2 or kind = 'bundle' and epoch = $2 - 1)`,
		ref, epoch)
	return err
}

// givenBack reports whether ref's row is an import this node gave back and
// has not wiped yet: an offer and a release of this node at one epoch. (A
// row moved as a source holds no offer at its release's epoch.)
func givenBack(ctx context.Context, tx pgx.Tx, ref string) (yes bool, err error) {
	err = tx.QueryRow(ctx, `select exists (select 1 from fleet_token o join fleet_token r on r.ref = o.ref and r.epoch = o.epoch
		where o.ref = $1 and o.kind = 'offer' and r.kind = 'release')`, ref).Scan(&yes)
	return yes, err
}

// ErrClaimSigned refuses the wipe of an import whose claim this node signed:
// an ErrConflict of its own, because what follows differs — the import is
// promoted or given back, where any other conflict is waited out or final.
var ErrClaimSigned = fmt.Errorf("%w: this node signed its claim for the import: it is promoted or given back, not wiped", ErrConflict)

// PutImportClaim stores this node's claim for ref's import in flight, t, as
// PutFleetToken does, and refuses once a wipe of the import was queued or the
// project is no longer importing: the wipe refuses an import whose claim is
// signed, and on the row's lock exactly one of the two takes effect — no claim
// of a copy being removed is ever there for the coordinator to publish.
func (s *Store) PutImportClaim(ctx context.Context, t FleetToken) error {
	if t.Kind != "claim" {
		return fmt.Errorf("%w: an import's claim, not a %.16q token", ErrConflict, t.Kind)
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		if err := importing(ctx, tx, t.Ref); err != nil {
			return err
		}
		return putToken(ctx, tx, t)
	})
}

// ImportToWipe reports whether ref holds an import for a wipe to remove: an
// importing project, or one this node gave back and has not wiped. An
// aborted project, and one moved away that is no such import, are false:
// wiped already (MarkImportWiped), or never an import — nothing of them is
// touched, and what a later offer of the ref sealed is not this wipe's. Any
// other state is ErrConflict: no step of a wipe removes anything of a project
// in service, whatever queued it.
func (s *Store) ImportToWipe(ctx context.Context, ref string) (yes bool, err error) {
	err = s.tx(ctx, func(tx pgx.Tx) error {
		state, err := lockProject(ctx, tx, ref)
		switch {
		case err != nil:
			return err
		case state == "importing":
			yes = true
			return nil
		case state == "aborted":
			return nil
		case state == "moved":
			yes, err = givenBack(ctx, tx, ref)
			return err
		}
		return fmt.Errorf("%w: project is %s: a wipe takes an import, nothing else", ErrConflict, state)
	})
	return yes, err
}

// SubmitImportWipe queues the wipe of an import: of an importing project, or
// of one this node gave back and has not wiped yet. The import's open
// operations are ended first. Again, it returns the import's wipe, put back
// in the queue when it had failed.
func (s *Store) SubmitImportWipe(ctx context.Context, ref string) (id int64, err error) {
	err = s.tx(ctx, func(tx pgx.Tx) error {
		state, err := lockProject(ctx, tx, ref)
		if err != nil {
			return err
		}
		ok := state == "importing"
		if state == "moved" {
			if ok, err = givenBack(ctx, tx, ref); err != nil {
				return err
			}
		}
		if !ok {
			return fmt.Errorf("%w: project is %s: there is no import to wipe", ErrConflict, state)
		}
		if state == "importing" {
			if err := endOldPurge(ctx, tx, ref); err != nil {
				return err
			}
		}
		if err := endImportOps(ctx, tx, ref, "wiped: the import was wiped"); err != nil {
			return err
		}
		// A wipe that failed goes on from its recorded step: its first step
		// needs the keys its last one destroys.
		if id, err = resubmit(ctx, tx, ref, "import-wipe"); err != nil || id != 0 {
			return err
		}
		if state == "importing" {
			// No wipe was begun, and this node's claim of the import's epoch is
			// signed: the ledger may show the project as this node's, whatever a
			// read says of the release. Nothing above is kept: the error undoes it.
			var claimed bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from fleet_token c join fleet_token o on o.ref = c.ref and o.epoch = c.epoch
				where c.ref = $1 and c.kind = 'claim' and o.kind = 'offer')`, ref).Scan(&claimed); err != nil {
				return err
			}
			if claimed {
				return ErrClaimSigned
			}
		}
		if err := openOperation(ctx, tx, ref, 0, "import-wipe"); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `insert into operation (ref, kind, state, epoch, generation)
			select ref, 'import-wipe', 'pending', (select epoch from cp_meta), generation from project where ref = $1 returning id`,
			ref).Scan(&id)
	})
	return id, err
}

// MarkImportWiped ends a wiped import: importing → aborted; a row GiveBack
// moved stays moved. Either way its slice is freed (the uid stays, retired)
// and its offer and bundle are removed. Again it is done.
func (s *Store) MarkImportWiped(ctx context.Context, ref string) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		state, err := lockProject(ctx, tx, ref)
		if err != nil {
			return err
		}
		to := "aborted"
		switch state {
		case "importing":
		case "aborted":
			return nil
		case "moved":
			gave, err := givenBack(ctx, tx, ref)
			if err != nil || !gave {
				return err // wiped already, or never an import: nothing of it is touched
			}
			to = "moved"
		default:
			return fmt.Errorf("%w: project is %s", ErrConflict, state)
		}
		// As a purge's release: the slice is held while something may still name it.
		if hold := time.Duration(sliceHold.Load()); hold > 0 {
			if _, err := tx.Exec(ctx, `insert into slice_hold (node_id, subnet_index, free_after)
					select node_id, subnet_index, now() + $2 * interval '1 microsecond' from project where ref = $1 and subnet_index is not null
				on conflict (node_id, subnet_index) do update set free_after = greatest(slice_hold.free_after, excluded.free_after)`,
				ref, hold.Microseconds()); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "update project set state = $2, subnet_index = null where ref = $1", ref, to); err != nil {
			return err
		}
		if to == "aborted" {
			// The wiped import's epoch stays: the source may have released the
			// project to this node with its release not yet in the ledger, and
			// only this node's claim and release of that epoch give it back
			// (GiveBackWiped).
			if _, err := tx.Exec(ctx, `insert into fleet_token (ref, epoch, kind, body)
					select ref, 0, $2, convert_to(max(epoch)::text, 'UTF8') from fleet_token where ref = $1 and kind = 'offer' group by ref
				on conflict (ref, epoch, kind) do update set body = excluded.body`, ref, TokenWiped); err != nil {
				return err
			}
			// A claim signed for the wiped import and not published is never
			// published: it would name this node the owner of what it removed.
			if _, err := tx.Exec(ctx, `delete from fleet_token c where c.ref = $1 and c.kind = 'claim' and c.published_at is null and exists
				(select 1 from fleet_token o where o.ref = c.ref and o.kind = 'offer' and o.epoch = c.epoch)`, ref); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `delete from fleet_token t where t.ref = $1 and (t.kind = 'offer' or t.kind = 'bundle' and exists
			(select 1 from fleet_token o where o.ref = t.ref and o.kind = 'offer' and o.epoch = t.epoch + 1))`, ref)
		return err
	})
}

// StaleImports are the refs whose import was offered more than olderThan
// ago and has not ended, in ref order.
func (s *Store) StaleImports(ctx context.Context, olderThan time.Duration) ([]string, error) {
	rows, err := s.pool.Query(ctx, `select distinct ref from fleet_token where kind = 'offer'
		and created_at < now() - $1 * interval '1 microsecond' order by ref`, olderThan.Microseconds())
	if err != nil {
		return nil, wrap(err)
	}
	refs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	return refs, wrap(err)
}

// PlaceImport places an importing project as Place places a provisioning
// one: its uid from the node's counter and the lowest free slice, after
// admission, under the node lock. A project already placed gets its stored
// placement back. The row may be one an earlier move left here (its uid
// retired, its slice freed, a purge scheduled for it): in the same
// transaction that purge is ended and the row's keep and purge times are
// cleared, so that nothing scheduled for the old row destroys the imported
// project's keys, and the project is placed anew, never on the retired uid.
// ponytail: Place's allocation, repeated for the one other state that is
// placed; one function once Place takes the state as an argument.
func (s *Store) PlaceImport(ctx context.Context, ref string) (Placement, error) {
	var pl Placement
	err := s.tx(ctx, func(tx pgx.Tx) error {
		var node, state string
		var uid, slice *int
		var mem, pids int64
		if err := tx.QueryRow(ctx, "select node_id, state, uid, subnet_index, mem_mb, pids from project where ref = $1 for update", ref).
			Scan(&node, &state, &uid, &slice, &mem, &pids); err != nil {
			return err
		}
		if state != "importing" {
			return fmt.Errorf("%w: project is %s", ErrConflict, state)
		}
		if err := endOldPurge(ctx, tx, ref); err != nil {
			return err
		}
		if uid != nil && slice != nil {
			pl = Placement{UID: *uid, GID: *uid, SubnetIndex: *slice}
			return nil
		}
		if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock($1, hashtext($2))", lockClassNode, node); err != nil {
			return err
		}
		var base, count, next, slices int
		var memAlloc, pidsAlloc int64
		if err := tx.QueryRow(ctx, `select uid_base, uid_count, next_uid, mem_alloc_mb, pids_alloc,
				1 << (slice_prefix - masklen(project_block)) from node where id = $1 for update`, node).
			Scan(&base, &count, &next, &memAlloc, &pidsAlloc, &slices); err != nil {
			return err
		}
		if err := admit(ctx, tx, node, ref, false, false, mem, pids, 0, memAlloc, pidsAlloc); err != nil {
			return err
		}
		if next >= base+count {
			return fmt.Errorf("%w: uid range exhausted", ErrNodeFull)
		}
		if _, err := tx.Exec(ctx, "delete from slice_hold where node_id = $1 and free_after <= now()", node); err != nil {
			return err
		}
		var free *int
		if err := tx.QueryRow(ctx, `select min(i) from generate_series(0, $2 - 1) i
			where not exists (select 1 from project where node_id = $1 and subnet_index = i)
			and not exists (select 1 from slice_hold where node_id = $1 and subnet_index = i)`, node, slices).Scan(&free); err != nil {
			return err
		}
		if free == nil {
			return fmt.Errorf("%w: no free slice", ErrNodeFull)
		}
		if _, err := tx.Exec(ctx, "update project set uid = $2, subnet_index = $3 where ref = $1", ref, next, *free); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "update node set next_uid = next_uid + 1 where id = $1", node); err != nil {
			return err
		}
		pl = Placement{UID: next, GID: next, SubnetIndex: *free}
		return nil
	})
	return pl, err
}

// ImportNeed is what a project's import asks of its new node's admission: its
// row's memory, processes and connection share, as the import's row carries
// them over.
type ImportNeed struct {
	MemMB int64 `json:"mem_mb"`
	Pids  int64 `json:"pids"`
	Conns int64 `json:"conns"`
}

// ImportNeedOf is ref's ImportNeed on the node it leaves: the figures an
// import writes into its row from what this node carries (ImportBundle).
func (s *Store) ImportNeedOf(ctx context.Context, ref string) (ImportNeed, error) {
	var cfg ProjectConfig
	n := ImportNeed{Pids: projectPids}
	err := s.pool.QueryRow(ctx, "select config, conns from project where ref = $1", ref).Scan(&cfg, &n.Conns)
	n.MemMB = int64(cfg.MemMB + postgrestMemMB)
	return n, wrap(err)
}

// CheckImportAdmission answers, changing nothing, whether an import of ref
// that needs n would be placed now: the rule PlaceImport applies (placed
// projects other than ref counted: a row ref has here, one an earlier move
// left, is the one its import rewrites). It is advisory: PlaceImport remains
// the authority.
func (s *Store) CheckImportAdmission(ctx context.Context, ref string, n ImportNeed) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		var node string
		var memAlloc, pidsAlloc int64
		if err := tx.QueryRow(ctx, "select id, mem_alloc_mb, pids_alloc from node order by id limit 1").
			Scan(&node, &memAlloc, &pidsAlloc); err != nil {
			return err
		}
		return admit(ctx, tx, node, ref, false, true, n.MemMB, n.Pids, n.Conns, memAlloc, pidsAlloc)
	})
}
