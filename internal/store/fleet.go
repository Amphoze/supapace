package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/jobio"
)

// FleetToken is one row of fleet_token: what this node signed for the
// fleet's ledger (claim, release, tomb), kept until the coordinator has
// published it; and, kept here only: the node's own enrolment as last read
// valid (ref "", epoch 0, kind enrol); its own loss declaration, stored the
// first time any read finds it valid ("", 0, lost); a project's mark to read
// its keys again until the gate answers (recheck); an import's offer and a
// move's bundle.
type FleetToken struct {
	Ref         string
	Epoch       int64
	Kind        string
	Body        []byte
	CreatedAt   time.Time
	PublishedAt *time.Time
}

// ImportOptions are what an import writes beside the record's rows: the
// source node's fleet name (foreign_object.loc) and whether the members are
// left out. The imported row's owner_epoch is 0 until its promotion sets it.
type ImportOptions struct {
	Loc         string
	DropMembers bool
	// OpID: the caller's own import operation, if it has one; ImportBody
	// does not count it as an open operation of the ref.
	OpID int64
}

var tokenKindRE = regexp.MustCompile(`^[a-z]{1,16}$`)

const maxTokenBody = 8 << 20

func checkToken(t FleetToken) error {
	if t.Ref != "" && !refRE.MatchString(t.Ref) || t.Epoch < 0 || !tokenKindRE.MatchString(t.Kind) || len(t.Body) == 0 || len(t.Body) > maxTokenBody {
		return fmt.Errorf("%w: fleet token %.32q/%d/%.16q of %d bytes refused", ErrConflict, t.Ref, t.Epoch, t.Kind, len(t.Body))
	}
	return nil
}

// putToken writes t in tx: the same body again is done; another body at the
// key is ErrConflict.
func putToken(ctx context.Context, tx pgx.Tx, t FleetToken) error {
	if err := checkToken(t); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `insert into fleet_token (ref, epoch, kind, body) values ($1, $2, $3, $4)
		on conflict (ref, epoch, kind) do nothing`, t.Ref, t.Epoch, t.Kind, t.Body); err != nil {
		return err
	}
	var body []byte
	if err := tx.QueryRow(ctx, "select body from fleet_token where ref = $1 and epoch = $2 and kind = $3", t.Ref, t.Epoch, t.Kind).
		Scan(&body); err != nil {
		return err
	}
	if !bytes.Equal(body, t.Body) {
		return fmt.Errorf("%w: another %s is stored at %.32q epoch %d", ErrConflict, t.Kind, t.Ref, t.Epoch)
	}
	return nil
}

// PutFleetToken stores t. The same body again is done; another body at the
// key is ErrConflict.
func (s *Store) PutFleetToken(ctx context.Context, t FleetToken) error {
	return s.tx(ctx, func(tx pgx.Tx) error { return putToken(ctx, tx, t) })
}

const tokenCols = "ref, epoch, kind, body, created_at, published_at"

func scanToken(row pgx.Row) (FleetToken, error) {
	var t FleetToken
	err := row.Scan(&t.Ref, &t.Epoch, &t.Kind, &t.Body, &t.CreatedAt, &t.PublishedAt)
	return t, err
}

// GetFleetToken reads one token; none is ErrNotFound.
func (s *Store) GetFleetToken(ctx context.Context, ref string, epoch int64, kind string) (FleetToken, error) {
	t, err := scanToken(s.pool.QueryRow(ctx, "select "+tokenCols+" from fleet_token where ref = $1 and epoch = $2 and kind = $3",
		ref, epoch, kind))
	return t, wrap(err)
}

// PendingFleetTokens are the tokens the coordinator has not published: claims
// and releases, and tombstones only of a project in deleted, purged or
// aborted (a delete that has not reached deleted publishes nothing). Ordered
// by ref, epoch, then claim, release, tomb: a sync publishes them in order.
func (s *Store) PendingFleetTokens(ctx context.Context) ([]FleetToken, error) {
	rows, err := s.pool.Query(ctx, `select `+tokenCols+` from fleet_token t where published_at is null and (
			kind in ('claim', 'release')
			or kind = 'tomb' and exists (select 1 from project p where p.ref = t.ref and p.state in ('deleted', 'purged', 'aborted')))
		order by ref, epoch, case kind when 'claim' then 1 when 'release' then 2 else 3 end`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (FleetToken, error) { return scanToken(r) })
}

// MarkFleetTokenPublished records that the coordinator published the token;
// again is done. None is ErrNotFound. A tombstone's also clears the project's
// alert fleet-tomb-unpublished.
func (s *Store) MarkFleetTokenPublished(ctx context.Context, ref string, epoch int64, kind string) error {
	if err := s.update(ctx, `update fleet_token set published_at = coalesce(published_at, now())
		where ref = $1 and epoch = $2 and kind = $3`, ref, epoch, kind); err != nil || kind != "tomb" {
		return err
	}
	return s.ClearAlert(ctx, ref, "fleet-tomb-unpublished")
}

// DeleteFleetToken removes an offer, a bundle, a recheck mark, or a claim
// never published (a create whose ref the ledger gave to another); none is
// done. Any other token, a published claim among them, is never removed
// (ErrConflict).
func (s *Store) DeleteFleetToken(ctx context.Context, ref string, epoch int64, kind string) error {
	if kind != "offer" && kind != "bundle" && kind != "recheck" && kind != "claim" {
		return fmt.Errorf("%w: a %.16q token is never removed", ErrConflict, kind)
	}
	tag, err := s.pool.Exec(ctx, `delete from fleet_token where ref = $1 and epoch = $2 and kind = $3
		and (kind <> 'claim' or published_at is null)`, ref, epoch, kind)
	if err == nil && tag.RowsAffected() == 0 && kind == "claim" {
		if _, gerr := s.GetFleetToken(ctx, ref, epoch, kind); gerr == nil {
			return fmt.Errorf("%w: a published claim is never removed", ErrConflict)
		}
	}
	return wrap(err)
}

// SetOwnerEpoch raises the project's owner_epoch to epoch; a lower or equal
// epoch changes nothing. No project is ErrNotFound.
func (s *Store) SetOwnerEpoch(ctx context.Context, ref string, epoch int64) error {
	if epoch < 0 {
		return fmt.Errorf("%w: epoch %d", ErrConflict, epoch)
	}
	var got int64
	err := s.pool.QueryRow(ctx, `update project set owner_epoch = greatest(owner_epoch, $2) where ref = $1 returning owner_epoch`,
		ref, epoch).Scan(&got)
	return wrap(err)
}

// SetFenced fences a project in one transaction: from active, restoring,
// parked or importing to fenced, a page alert "fenced", and a queued fence operation
// (whose steps remove the route and stop the cluster: the state alone stops
// nothing). Again on a fenced row it returns the open fence operation's id;
// with none open, 0 when the last one ended done (the project is stopped),
// and else a new one's (a fence that failed left the project running). Any
// other state is ErrConflict. cause, the fencing key, is the caller's to
// log: an alert's code is fixed text.
func (s *Store) SetFenced(ctx context.Context, ref, cause string) (opID int64, err error) {
	return s.SetFencedBy(ctx, ref, cause, 0)
}

// SetFencedBy is SetFenced for a step of operation by: it also takes a
// restarting row when by is that row's running restart, which fails on the
// fence and so cannot make the row active again. Any other restarting row
// (a restart that runs on) is ErrConflict, as with SetFenced.
func (s *Store) SetFencedBy(ctx context.Context, ref, cause string, by int64) (opID int64, err error) {
	err = s.tx(ctx, func(tx pgx.Tx) error {
		state, err := lockProject(ctx, tx, ref)
		if err != nil {
			return err
		}
		if state == "restarting" && by != 0 {
			var own bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from operation where id = $1 and ref = $2 and kind = 'restart' and state = 'running')`,
				by, ref).Scan(&own); err != nil {
				return err
			}
			if own {
				state = "active" // fenced as an active row is
			}
		}
		switch state {
		case "fenced":
			err := tx.QueryRow(ctx, `select id from operation where ref = $1 and kind = 'fence' and state in `+openStates+`
				order by id desc limit 1`, ref).Scan(&opID)
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			// None open. A fence that ended done stopped the project: nothing
			// to queue. One that failed, or none at all, left it running.
			var done bool
			if err := tx.QueryRow(ctx, `select coalesce((select state = 'done' from operation where ref = $1 and kind = 'fence'
				order by id desc limit 1), false)`, ref).Scan(&done); err != nil || done {
				return err
			}
		case "active", "restoring", "parked", "importing":
			if _, err := tx.Exec(ctx, "update project set state = 'fenced' where ref = $1", ref); err != nil {
				return err
			}
			if err := raiseAlertTx(ctx, tx, ref, "fenced", "page", map[string]int64{}); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: project is %s", ErrConflict, state)
		}
		return tx.QueryRow(ctx, `insert into operation (ref, kind, state, epoch, generation)
			select ref, 'fence', 'pending', (select epoch from cp_meta), generation from project where ref = $1 returning id`, ref).Scan(&opID)
	})
	return opID, wrap(err)
}

// ForeignRows calls fn with each row of foreign_object of subject at loc, in
// the byte order of the keys (the order a record is hashed in, whatever the
// database's collation), and returns how many there were; none is ErrNotFound.
func (s *Store) ForeignRows(ctx context.Context, subject, loc string, fn func(jobio.PlanRow) error) (rows int, err error) {
	rs, err := s.pool.Query(ctx, `select key, version_id, coalesce(encode(sha256, 'hex'), ''), size from foreign_object
		where subject = $1 and loc = $2 order by key collate "C"`, subject, loc)
	if err != nil {
		return 0, wrap(err)
	}
	defer rs.Close()
	for rs.Next() {
		var r jobio.PlanRow
		if err := rs.Scan(&r.Key, &r.VersionID, &r.SHA256, &r.Size); err != nil {
			return rows, err
		}
		if err := fn(r); err != nil {
			return rows, err
		}
		rows++
	}
	if err := rs.Err(); err != nil {
		return rows, wrap(err)
	}
	if rows == 0 {
		return 0, ErrNotFound
	}
	return rows, nil
}

// MarkDeletedTomb is MarkDeleted that also stores tomb, when given, in the
// transaction that sets deleted (a tombstone exists only for a project that
// is deleted), with a warn alert fleet-tomb-unpublished until the coordinator
// has published it (MarkFleetTokenPublished). On a project already deleted
// the tomb is stored if absent.
func (s *Store) MarkDeletedTomb(ctx context.Context, ref string, retention time.Duration, tomb *FleetToken) (purgeOpID int64, err error) {
	if tomb != nil && (tomb.Kind != "tomb" || tomb.Ref != ref) {
		return 0, fmt.Errorf("%w: not a tombstone of %s", ErrConflict, ref)
	}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		purgeOpID, err = markDeletedTx(ctx, tx, ref, retention)
		if err != nil || tomb == nil {
			return err
		}
		if err := putToken(ctx, tx, *tomb); err != nil {
			return err
		}
		var published bool
		if err := tx.QueryRow(ctx, "select published_at is not null from fleet_token where ref = $1 and epoch = $2 and kind = 'tomb'",
			tomb.Ref, tomb.Epoch).Scan(&published); err != nil || published {
			return err
		}
		return raiseAlertTx(ctx, tx, ref, "fleet-tomb-unpublished", "warn", map[string]int64{})
	})
	return purgeOpID, err
}

// MarkAbortedTomb is MarkAborted that also stores tomb, when given, in the
// transaction that sets aborted (a create aborted after its claim was
// published).
func (s *Store) MarkAbortedTomb(ctx context.Context, ref string, tomb *FleetToken) error {
	if tomb != nil && (tomb.Kind != "tomb" || tomb.Ref != ref) {
		return fmt.Errorf("%w: not a tombstone of %s", ErrConflict, ref)
	}
	return s.release(ctx, ref, "aborted", func(_ pgx.Tx, state string) (bool, error) {
		return state == "provisioning", nil
	}, func(tx pgx.Tx) error {
		if tomb == nil {
			return nil
		}
		return putToken(ctx, tx, *tomb)
	})
}

// AdmittedEpoch is the control-plane epoch in which the project last passed
// the fleet's gate; 0 when it never did. No project is ErrNotFound.
func (s *Store) AdmittedEpoch(ctx context.Context, ref string) (epoch int64, err error) {
	err = s.pool.QueryRow(ctx, "select admitted_epoch from project where ref = $1", ref).Scan(&epoch)
	return epoch, wrap(err)
}

// AdmitReader is what NotAdmitted reads; *Store satisfies it.
type AdmitReader interface {
	Epoch(context.Context) (int64, error)
	AdmittedEpoch(ctx context.Context, ref string) (int64, error)
}

// NotAdmitted reports whether p is claimed in a fleet (owner_epoch > 0) and
// has not passed the fleet's gate in the store's control-plane epoch: its row
// is of an earlier epoch and its admitted mark is not of this one. Such a
// project is started, and its route opened, only through the gate. A row with
// no claim never is, and nothing is read for it (a node in no fleet is
// unchanged); a row of the store's epoch, or admitted in it, is not either. An
// epoch that cannot be read is an error with true: the caller starts nothing.
func NotAdmitted(ctx context.Context, st AdmitReader, p Project) (bool, error) {
	if p.OwnerEpoch == 0 {
		return false, nil
	}
	epoch, err := st.Epoch(ctx)
	if err != nil {
		return true, err
	}
	if p.Epoch == epoch {
		return false, nil
	}
	at, err := st.AdmittedEpoch(ctx, p.Ref)
	return err != nil || at != epoch, err
}

// SetAdmittedEpoch records that the project passed the fleet's gate in the
// control-plane epoch: it raises the mark, a lower or equal epoch changes
// nothing. No project is ErrNotFound.
func (s *Store) SetAdmittedEpoch(ctx context.Context, ref string, epoch int64) error {
	if epoch < 0 {
		return fmt.Errorf("%w: epoch %d", ErrConflict, epoch)
	}
	return s.update(ctx, "update project set admitted_epoch = greatest(admitted_epoch, $2) where ref = $1", ref, epoch)
}
