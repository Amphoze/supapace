package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

// ProjectSettings is a project's document of settings that touch no cluster
// (project.settings). It has no generation: the operation settings replaces
// it whole, merged onto the document it was read as.
type ProjectSettings struct {
	API    *APISettings    `json:"api,omitempty"`
	Pooler *PoolerSettings `json:"pooler,omitempty"`
	Rate   *RateSettings   `json:"rate,omitempty"`
	Aud    []string        `json:"aud,omitempty"`
	// DefaultRole: the role of a token of the project's issuer that carries
	// no role claim; empty: such a token is refused. One of the project's
	// user roles (the API checks the list; the route file and the REST
	// service's rendering check it again).
	DefaultRole string          `json:"default_role,omitempty"`
	Backup      *BackupSettings `json:"backup,omitempty"`
	Stopped     bool            `json:"stopped,omitempty"`
	// Services: the services the project has enabled; written by the
	// operation service only.
	Services ServiceSettings `json:"services,omitzero"`
}

// BackupSettings: the hour (UTC) of the project's scheduled backups; nil is
// an hour taken from the ref, so that projects spread over the day.
type BackupSettings struct {
	Hour *int `json:"hour,omitempty"`
}

// ServiceSettings: a nil member is a service that is off.
type ServiceSettings struct {
	Storage   *StorageSettings   `json:"storage,omitempty"`
	Realtime  *RealtimeSettings  `json:"realtime,omitempty"`
	Functions *FunctionsSettings `json:"functions,omitempty"`
	Auth      *AuthSettings      `json:"auth,omitempty"`
}

// AuthSettings: Config holds the non-secret settings (authcfg's keys) the
// project set; a key it does not hold is at its default. Secrets names the
// secret keys that hold a value, each sealed in the project's secret store
// under authcfg.SecretName: never a value here.
type AuthSettings struct {
	Config  authcfg.Config `json:"config,omitempty"`
	Secrets []string       `json:"secrets,omitempty"`
}

// StorageSettings: zero members are the defaults, 1024 and 50.
type StorageSettings struct {
	QuotaMB         int `json:"quota_mb,omitempty"`
	FileSizeLimitMB int `json:"file_size_limit_mb,omitempty"`
}

// RealtimeSettings: a zero MaxSockets is the default, 200.
type RealtimeSettings struct {
	ServiceRole bool `json:"service_role,omitempty"`
	MaxSockets  int  `json:"max_sockets,omitempty"`
}

// FunctionsSettings: a zero MemMB is svccfg.RuntimeMemMB.
type FunctionsSettings struct {
	MemMB int `json:"mem_mb,omitempty"`
}

// APISettings: nil or zero members leave the REST service as built.
type APISettings struct {
	Schemas         []string `json:"schemas,omitempty"`
	ExtraSearchPath []string `json:"extra_search_path,omitempty"`
	MaxRows         int      `json:"max_rows,omitempty"`
}

// PoolerSettings: zero is the pooler's default; an empty list is open.
type PoolerSettings struct {
	PoolSize   int      `json:"pool_size,omitempty"`
	MaxClients int      `json:"max_clients,omitempty"`
	AllowList  []string `json:"allow_list,omitempty"`
}

type RateSettings struct {
	RPS   int `json:"rps"`
	Burst int `json:"burst"`
}

type PendingRekey struct {
	Ref, Login string
	Since      time.Time
}

type RestorePoint struct {
	Ref, Name, LSN string
	TLI            int
	CreatedAt      time.Time
}

var (
	schemaNameRE  = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	loginRE       = schemaNameRE
	pointNameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	lsnRE         = regexp.MustCompile(`^[0-9A-F]{1,8}/[0-9A-F]{1,8}$`)
	reservedNames = map[string]bool{"information_schema": true, "supapace": true, poolcfg.ManagerRole: true}
)

// Bounds of the settings; the route's members are the gateway's.
const (
	maxSchemas      = 16
	maxRows         = 1_000_000
	maxClients      = 1000
	maxRPS          = 100_000
	maxAud          = 8
	maxAudLen       = 255
	maxPendingLogin = 16 // logins queued for a re-key, a project
	maxTextLen      = 255
	readOnlyLogin   = "supabase_read_only_user"
)

func schemaList(what string, l []string) error {
	if len(l) == 0 {
		return nil
	}
	if len(l) > maxSchemas {
		return fmt.Errorf("%w: %d %s, at most %d", ErrConflict, len(l), what, maxSchemas)
	}
	for _, n := range l {
		if !schemaNameRE.MatchString(n) || strings.HasPrefix(n, "pg_") || reservedNames[n] {
			return fmt.Errorf("%w: %s %.64q is not an allowed schema name", ErrConflict, what, n)
		}
	}
	return nil
}

// Validate holds the document to its bounds, given the node file, the node's
// addresses and the project's max_connections. While restrictions are not
// offered an allow list is refused before the addresses are looked at; a
// document without a list never looks at them.
func (p ProjectSettings) Validate(c nodecfg.Config, own []netip.Addr, maxConnections int) error {
	if a := p.API; a != nil {
		if err := schemaList("schemas", a.Schemas); err != nil {
			return err
		}
		if err := schemaList("extra search path", a.ExtraSearchPath); err != nil {
			return err
		}
		if a.MaxRows < 0 || a.MaxRows > maxRows {
			return fmt.Errorf("%w: max_rows %d, want 1 to %d", ErrConflict, a.MaxRows, maxRows)
		}
	}
	if q := p.Pooler; q != nil {
		// The effective size: zero runs at the default, which must fit too.
		size := q.PoolSize
		if size == 0 {
			size = poolcfg.DefaultPoolSize
		}
		if err := poolcfg.Fits(maxConnections, size); err != nil {
			return fmt.Errorf("%w: %v", ErrConflict, err)
		}
		if q.MaxClients < 0 || q.MaxClients > maxClients {
			return fmt.Errorf("%w: max_clients %d, want 1 to %d", ErrConflict, q.MaxClients, maxClients)
		}
		if len(q.AllowList) > 0 {
			if !poolcfg.RestrictionsOffered {
				return fmt.Errorf("%w: network restrictions are not offered", ErrConflict)
			}
			if _, err := poolcfg.ValidAllowListOn(c, own, q.AllowList); err != nil {
				return fmt.Errorf("%w: %v", ErrConflict, err)
			}
		}
	}
	if r := p.Rate; r != nil && (r.RPS < 1 || r.RPS > maxRPS || r.Burst < r.RPS || r.Burst > 10*r.RPS) {
		return fmt.Errorf("%w: rate %d a second with a burst of %d; want 1 to %d, and a burst of the rate to ten times it",
			ErrConflict, r.RPS, r.Burst, maxRPS)
	}
	if b := p.Backup; b != nil && b.Hour != nil && (*b.Hour < 0 || *b.Hour > 23) {
		return fmt.Errorf("%w: backup hour %d, want 0 to 23 (UTC)", ErrConflict, *b.Hour)
	}
	if r := p.DefaultRole; r != "" && (!schemaNameRE.MatchString(r) || jwtx.ForbiddenUserRole(r)) {
		return fmt.Errorf("%w: default_role %.64q is not a role a user token may carry", ErrConflict, r)
	}
	if len(p.Aud) > maxAud {
		return fmt.Errorf("%w: %d audiences, at most %d", ErrConflict, len(p.Aud), maxAud)
	}
	for _, a := range p.Aud {
		if !printable(a, maxAudLen) {
			return fmt.Errorf("%w: an audience must be 1 to %d printable bytes", ErrConflict, maxAudLen)
		}
	}
	return nil
}

// printable: 1 to n bytes of printable ASCII.
func printable(s string, n int) bool {
	return len(s) >= 1 && len(s) <= n && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r > 0x7e })
}

func (s *Store) GetSettings(ctx context.Context, ref string) (ProjectSettings, error) {
	var p ProjectSettings
	err := s.pool.QueryRow(ctx, "select settings from project where ref = $1", ref).Scan(&p)
	return p, wrap(err)
}

// SubmitSettings queues the operation settings for an active project with no
// open operation whose stored document equals base; target is the whole new
// document. The caller has validated target. A target whose services differ
// from base's is refused: the operation service alone switches them.
func (s *Store) SubmitSettings(ctx context.Context, ref string, base, target ProjectSettings) (opID int64, err error) {
	if !reflect.DeepEqual(base.Services, target.Services) {
		return 0, fmt.Errorf("%w: a project's services are switched by the service operation, not by its settings", ErrConflict)
	}
	params, err := json.Marshal(struct {
		Base   ProjectSettings `json:"base"`
		Target ProjectSettings `json:"target"`
	}{base, target})
	if err != nil {
		return 0, err
	}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		var state string
		var same bool
		var gen int64
		if err := tx.QueryRow(ctx, "select state, generation, settings = $2::jsonb from project where ref = $1 for update", ref, base).
			Scan(&state, &gen, &same); err != nil {
			return err
		}
		if err := openOperation(ctx, tx, ref, 0, "settings"); err != nil {
			return err
		}
		if state != "active" {
			return fmt.Errorf("%w: settings need an active project; it is %s", ErrConflict, state)
		}
		if !same {
			return fmt.Errorf("%w: settings changed meanwhile; read them again", ErrConflict)
		}
		return tx.QueryRow(ctx, `insert into operation (ref, kind, state, params, epoch, generation)
			values ($1, 'settings', 'pending', $2, (select epoch from cp_meta), $3) returning id`, ref, params, gen).Scan(&opID)
	})
	return opID, err
}

// StoreSettings writes target as the project's document, for the open
// settings operation opID.
func (s *Store) StoreSettings(ctx context.Context, opID int64, target ProjectSettings) error {
	tag, err := s.pool.Exec(ctx, `update project set settings = $2 where ref = (select ref from operation
		where id = $1 and kind = 'settings' and state in `+openStates+`)`, opID, target)
	if err == nil && tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: operation %d is no open settings operation", ErrConflict, opID)
	}
	return wrap(err)
}

// SubmitRekey queues the operation rekey-login for login when the project is
// active with no open operation; otherwise it records the login as pending,
// once, and returns queued. Both under the project's row lock.
func (s *Store) SubmitRekey(ctx context.Context, ref, login string) (opID int64, queued bool, err error) {
	if !loginRE.MatchString(login) {
		return 0, false, fmt.Errorf("%w: login %.64q", ErrConflict, login)
	}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		var state string
		var gen int64
		var pending int
		var has bool
		if err := tx.QueryRow(ctx, `select state, generation, jsonb_array_length(rekey_pending),
				exists (select 1 from jsonb_array_elements(rekey_pending) e where e->>'login' = $2)
			from project where ref = $1 for update`, ref, login).Scan(&state, &gen, &pending, &has); err != nil {
			return err
		}
		open := openOperation(ctx, tx, ref, 0, "rekey-login")
		if open != nil && !errors.Is(open, ErrConflict) {
			return open
		}
		if state == "active" && open == nil {
			return tx.QueryRow(ctx, `insert into operation (ref, kind, state, params, epoch, generation)
				values ($1, 'rekey-login', 'pending', jsonb_build_object('login', $2::text), (select epoch from cp_meta), $3)
				returning id`, ref, login, gen).Scan(&opID)
		}
		queued = true
		if has {
			return nil
		}
		if pending >= maxPendingLogin {
			return fmt.Errorf("%w: %d logins already wait for a re-key", ErrConflict, pending)
		}
		_, err := tx.Exec(ctx, `update project set rekey_pending = rekey_pending || jsonb_build_array(jsonb_build_object('login', $2::text, 'since', now()))
			where ref = $1`, ref, login)
		return err
	})
	return opID, queued, err
}

// Why SubmitChosenRekey refuses a password while the project is busy; each
// is an ErrConflict.
var (
	// ErrRekeyOpen: a re-key of the project is open (running or settling).
	ErrRekeyOpen = fmt.Errorf("%w: a re-key of the project is open", ErrConflict)
	// ErrRekeyQueued: a re-key of the login is queued to run.
	ErrRekeyQueued = fmt.Errorf("%w: a re-key of the login is queued", ErrConflict)
	// ErrNotActive: the project is not active (an operation left it so).
	ErrNotActive = fmt.Errorf("%w: the project is not active", ErrConflict)
)

// ErrCommitUnknown is what SubmitChosenRekey returns when its commit was sent
// and no answer came: the password and its operation may have been stored.
var ErrCommitUnknown = errors.New("store: the commit's outcome is unknown")

// chosenCommitWait bounds SubmitChosenRekey's commit, which runs past the
// caller's deadline: a commit the database makes is answered as made. It
// fits within the dashboard socket's write timeout.
const chosenCommitWait = time.Second

// chosenBeforeCommit runs before SubmitChosenRekey's commit; tests set it.
var chosenBeforeCommit = func(context.Context, pgx.Tx) {}

// SubmitChosenRekey adopts a password an owner chose in the dashboard for
// login: its secret, sealed by the caller under the secret's name, stored as
// name + ".next"; an issuance naming the member (iss, sub) and the dashboard;
// and the operation rekey-login marked "chosen", whose first step keeps that
// secret and whose promotion leaves the re-keys queued meanwhile. One
// transaction under the project's row lock, never queued; nothing written
// when it refuses: ErrConflict when an operation of another kind is open,
// ErrRekeyOpen when a re-key is, ErrNotActive when the project is not
// active, ErrRekeyQueued when a re-key of login is queued; ErrNotFound when
// (iss, sub) is not an owner of ref now. A name + ".next" left by a re-key
// that failed (none is open or queued, so none will run) is replaced: the
// new operation runs every step, setting the cluster and the stored secret
// to this password whatever step the failed one reached; a retry of that
// one is refused (RetryOperation).
//
// The commit runs past ctx's deadline, for at most chosenCommitWait: once
// the database has the commit, its outcome is the answer. A commit sent
// without an answer is ErrCommitUnknown.
func (s *Store) SubmitChosenRekey(ctx context.Context, ref, login, name string, nonce, ct []byte, iss, sub string) (opID int64, err error) {
	if !loginRE.MatchString(login) {
		return 0, fmt.Errorf("%w: login %.64q", ErrConflict, login)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, wrap(err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx)) // a no-op after the commit
	if opID, err = insertChosen(ctx, tx, ref, login, name, nonce, ct, iss, sub); err != nil {
		return 0, wrap(err)
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), chosenCommitWait)
	defer cancel()
	chosenBeforeCommit(cctx, tx)
	if err := tx.Commit(cctx); err != nil {
		if pe := (*pgconn.PgError)(nil); errors.As(err, &pe) || pgconn.SafeToRetry(err) {
			return 0, wrap(err) // answered, or never sent: not committed
		}
		return 0, fmt.Errorf("%w: %v", ErrCommitUnknown, err)
	}
	return opID, nil
}

func insertChosen(ctx context.Context, tx pgx.Tx, ref, login, name string, nonce, ct []byte, iss, sub string) (opID int64, err error) {
	var state string
	var gen int64
	var queued bool
	if err := tx.QueryRow(ctx, `select state, generation,
			exists (select 1 from jsonb_array_elements(rekey_pending) e where e->>'login' = $2)
		from project where ref = $1 for update`, ref, login).Scan(&state, &gen, &queued); err != nil {
		return 0, err
	}
	var role string
	if err := tx.QueryRow(ctx, "select role from member where ref = $1 and issuer = $2 and subject = $3", ref, iss, sub).Scan(&role); err != nil {
		return 0, err
	}
	if role != "owner" {
		return 0, ErrNotFound
	}
	var openKind string
	err = tx.QueryRow(ctx, "select kind from operation where ref = $1 and state in "+openStates+" order by id limit 1", ref).Scan(&openKind)
	switch {
	case err == nil && openKind == "rekey-login":
		return 0, ErrRekeyOpen
	case err == nil:
		return 0, fmt.Errorf("%w: operation %s of the project is open", ErrConflict, openKind)
	case !errors.Is(err, pgx.ErrNoRows):
		return 0, err
	case state != "active":
		return 0, fmt.Errorf("%w; it is %s", ErrNotActive, state)
	case queued:
		return 0, ErrRekeyQueued
	}
	if _, err := tx.Exec(ctx, `insert into secret (ref, name, nonce, ciphertext) values ($1, $2 || '.next', $3, $4)
		on conflict (ref, name) do update set nonce = excluded.nonce, ciphertext = excluded.ciphertext, created_at = now()`,
		ref, name, nonce, ct); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, "insert into issuance (ref, login, role, asked_by) values ($1, $2, 'owner', $3)",
		ref, login, chosenAskedBy(iss, sub)); err != nil {
		return 0, err
	}
	err = tx.QueryRow(ctx, `insert into operation (ref, kind, state, params, epoch, generation)
		values ($1, 'rekey-login', 'pending', jsonb_build_object('login', $2::text, 'chosen', true), (select epoch from cp_meta), $3)
		returning id`, ref, login, gen).Scan(&opID)
	return opID, err
}

// chosenAskedBy names the member in an issuance: "dashboard", the issuer and
// the subject quoted in ASCII, held to maxTextLen bytes as RecordIssuance
// holds it.
func chosenAskedBy(iss, sub string) string {
	a := fmt.Sprintf("dashboard %+q %+q", iss, sub)
	return a[:min(len(a), maxTextLen)]
}

// DropChosenNext removes name + ".next" when the newest rekey-login of login
// before opID was a chosen one (SubmitChosenRekey): a password chosen in the
// dashboard is adopted by its own re-key only, never by a later one, which
// makes a password of its own.
func (s *Store) DropChosenNext(ctx context.Context, ref, name, login string, opID int64) error {
	_, err := s.pool.Exec(ctx, `delete from secret where ref = $1 and name = $2 || '.next' and coalesce((
			select (params->>'chosen')::boolean from operation where ref = $1 and kind = 'rekey-login' and params->>'login' = $3 and id < $4
			order by id desc limit 1), false)`, ref, name, login, opID)
	return wrap(err)
}

func collectRekeys(rows pgx.Rows, err error) ([]PendingRekey, error) {
	if err != nil {
		return nil, wrap(err)
	}
	l, err := pgx.CollectRows(rows, pgx.RowToStructByPos[PendingRekey])
	return l, wrap(err)
}

// PendingRekeys lists every login waiting for a re-key, by project and time.
func (s *Store) PendingRekeys(ctx context.Context) ([]PendingRekey, error) {
	return collectRekeys(s.pool.Query(ctx, `select p.ref, e->>'login', (e->>'since')::timestamptz
		from project p, jsonb_array_elements(p.rekey_pending) with ordinality as x(e, n) order by p.ref, x.n`))
}

// FailedRekeys lists each project and login whose newest rekey-login
// operation ended failed, with the time it failed.
func (s *Store) FailedRekeys(ctx context.Context) ([]PendingRekey, error) {
	return collectRekeys(s.pool.Query(ctx, `select ref, login, updated_at from (
			select distinct on (ref, params->>'login') ref, params->>'login' as login, state, updated_at
			from operation where kind = 'rekey-login' order by ref, params->>'login', id desc) n
		where state = 'failed' order by ref, login`))
}

// OverdueRekeys lists each project and login with an open rekey-login
// operation whose second termination (settle_after) is more than after past;
// Since is settle_after.
func (s *Store) OverdueRekeys(ctx context.Context, after time.Duration) ([]PendingRekey, error) {
	return collectRekeys(s.pool.Query(ctx, `select ref, params->>'login', (params->>'settle_after')::timestamptz from operation
		where kind = 'rekey-login' and state in `+openStates+` and params ? 'settle_after'
			and (params->>'settle_after')::timestamptz < now() - $1 * interval '1 microsecond'
		order by ref, id`, after.Microseconds()))
}

// PromoteNextSecret replaces the secret name with name + ".next", removes the
// latter and, unless keepQueued, takes login out of the pending re-keys, in
// one transaction; for the read-only login the same transaction owes its
// clean-up again. Without a ".next" it writes nothing. A chosen re-key keeps
// the queue: a re-key queued beside it was asked after its password was
// chosen, and must replace that password.
func (s *Store) PromoteNextSecret(ctx context.Context, ref, name, login string, keepQueued bool) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := lockProject(ctx, tx, ref); err != nil {
			return err
		}
		var nonce, ct []byte
		err := tx.QueryRow(ctx, "delete from secret where ref = $1 and name = $2 returning nonce, ciphertext", ref, name+".next").Scan(&nonce, &ct)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into secret (ref, name, nonce, ciphertext) values ($1, $2, $3, $4)
			on conflict (ref, name) do update set nonce = excluded.nonce, ciphertext = excluded.ciphertext, created_at = now()`,
			ref, name, nonce, ct); err != nil {
			return err
		}
		if !keepQueued {
			if _, err := tx.Exec(ctx, `update project set rekey_pending = coalesce((select jsonb_agg(e order by n)
				from jsonb_array_elements(rekey_pending) with ordinality as x(e, n) where e->>'login' <> $2), '[]') where ref = $1`, ref, login); err != nil {
				return err
			}
		}
		if login == readOnlyLogin {
			return oweReadOnlyCleanupTx(ctx, tx, ref)
		}
		return nil
	})
}

// SetReadOnlySince records when the quota signal set the project read-only;
// nil clears it.
func (s *Store) SetReadOnlySince(ctx context.Context, ref string, at *time.Time) error {
	return s.update(ctx, "update project set read_only_since = $2 where ref = $1", ref, at)
}

// RecordIssuance records that askedBy was given login's password.
func (s *Store) RecordIssuance(ctx context.Context, ref, login, role, askedBy string) error {
	if !printable(login, maxTextLen) || !printable(role, maxTextLen) || !printable(askedBy, maxTextLen) {
		return fmt.Errorf("%w: an issuance names 1 to %d printable bytes each", ErrConflict, maxTextLen)
	}
	_, err := s.pool.Exec(ctx, "insert into issuance (ref, login, role, asked_by) values ($1, $2, $3, $4)", ref, login, role, askedBy)
	return wrap(err)
}

// AddRestorePoint records a restore point at lsn on timeline tli, which must
// be the project's newest recorded timeline. An existing name is ErrConflict.
func (s *Store) AddRestorePoint(ctx context.Context, ref, name, lsn string, tli int) error {
	if !pointNameRE.MatchString(name) || !lsnRE.MatchString(lsn) {
		return fmt.Errorf("%w: restore point %.64q at %.32q refused", ErrConflict, name, lsn)
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := stateOf(ctx, tx, ref); err != nil {
			return err
		}
		var newest *int
		if err := tx.QueryRow(ctx, "select max(tli) from backup_timeline where subject = $1 and state = 'recorded'", ref).Scan(&newest); err != nil {
			return err
		}
		if newest == nil || *newest != tli {
			return fmt.Errorf("%w: timeline %d is not the project's newest recorded timeline", ErrConflict, tli)
		}
		tag, err := tx.Exec(ctx, `insert into restore_point (ref, name, lsn, tli) values ($1, $2, $3::pg_lsn, $4)
			on conflict (ref, name) do nothing`, ref, name, lsn, tli)
		if err == nil && tag.RowsAffected() == 0 {
			err = fmt.Errorf("%w: restore point %s exists", ErrConflict, name)
		}
		return err
	})
}

const pointCols = "ref, name, lsn::text, tli, created_at"

func (s *Store) GetRestorePoint(ctx context.Context, ref, name string) (RestorePoint, error) {
	rows, _ := s.pool.Query(ctx, "select "+pointCols+" from restore_point where ref = $1 and name = $2", ref, name)
	p, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[RestorePoint])
	return p, wrap(err)
}

// ListRestorePoints returns the project's newest 64 restore points, newest first.
func (s *Store) ListRestorePoints(ctx context.Context, ref string) ([]RestorePoint, error) {
	rows, _ := s.pool.Query(ctx, "select "+pointCols+" from restore_point where ref = $1 order by created_at desc, name desc limit 64", ref)
	l, err := pgx.CollectRows(rows, pgx.RowToStructByPos[RestorePoint])
	return l, wrap(err)
}
