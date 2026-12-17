package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// Services is the closed list of a project's services, in their order.
var Services = []string{"storage", "realtime", "functions", "auth"}

// Bounds of the service settings (zero is the default).
const (
	maxObjectQuotaMB  = 1 << 24 // 16 TiB
	maxFileSizeMB     = 5120    // the route's upload cap
	maxSocketsSetting = 2048    // the gateway's socket cap of a node
	minRuntimeMemMB   = 128
	maxRuntimeMemMB   = 4096
)

// Defaults of the service settings.
const (
	DefaultObjectQuotaMB = 1024
	DefaultFileSizeMB    = 50
	DefaultMaxSockets    = 200
)

// member reports whether service is on in s.
func (s ServiceSettings) member(service string) bool {
	switch service {
	case "storage":
		return s.Storage != nil
	case "realtime":
		return s.Realtime != nil
	case "functions":
		return s.Functions != nil
	case "auth":
		return s.Auth != nil
	}
	return false
}

// without is s with service off.
func (s ServiceSettings) without(service string) ServiceSettings {
	switch service {
	case "storage":
		s.Storage = nil
	case "realtime":
		s.Realtime = nil
	case "functions":
		s.Functions = nil
	case "auth":
		s.Auth = nil
	}
	return s
}

// validate holds each member to its bounds.
func (s ServiceSettings) validate() error {
	if st := s.Storage; st != nil && (st.QuotaMB < 0 || st.QuotaMB > maxObjectQuotaMB || st.FileSizeLimitMB < 0 || st.FileSizeLimitMB > maxFileSizeMB) {
		return fmt.Errorf("%w: storage: quota_mb 0 to %d, file_size_limit_mb 0 to %d (0: the default)", ErrConflict, maxObjectQuotaMB, maxFileSizeMB)
	}
	if rt := s.Realtime; rt != nil && (rt.MaxSockets < 0 || rt.MaxSockets > maxSocketsSetting) {
		return fmt.Errorf("%w: realtime: max_sockets 0 to %d (0: the default)", ErrConflict, maxSocketsSetting)
	}
	if fn := s.Functions; fn != nil && fn.MemMB != 0 && (fn.MemMB < minRuntimeMemMB || fn.MemMB > maxRuntimeMemMB) {
		return fmt.Errorf("%w: functions: mem_mb %d to %d (0: the default)", ErrConflict, minRuntimeMemMB, maxRuntimeMemMB)
	}
	if a := s.Auth; a != nil {
		return a.validate()
	}
	return nil
}

// validate: Config holds valid non-secret settings only, Secrets secret keys
// only, each once.
func (a AuthSettings) validate() error {
	for k := range a.Config {
		if authcfg.IsSecret(k) {
			return fmt.Errorf("%w: auth: %s is a secret and is never stored in the settings", ErrConflict, k)
		}
	}
	if err := authcfg.Validate(a.Config); err != nil {
		return fmt.Errorf("%w: auth: %w", ErrConflict, err)
	}
	for i, k := range a.Secrets {
		if !authcfg.IsSecret(k) || slices.Contains(a.Secrets[:i], k) {
			return fmt.Errorf("%w: auth: secrets: %.64q is not a secret setting named once", ErrConflict, k)
		}
	}
	return nil
}

// ServiceParams are the parameters of a service operation.
type ServiceParams struct {
	Service string          `json:"service"`
	Enable  bool            `json:"enable"`
	Base    ProjectSettings `json:"base"`
	Target  ProjectSettings `json:"target"`
}

// SubmitService queues the operation service — the enable or disable of one
// service of an active project with no open operation, whose stored document
// equals base. target is base with that one service's member set (enable) or
// removed (disable); any other difference is refused. A disable is taken also
// when base already shows the service off.
func (s *Store) SubmitService(ctx context.Context, ref, service string, base, target ProjectSettings) (opID int64, err error) {
	params, err := serviceParams(service, base, target)
	if err != nil {
		return 0, err
	}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		opID, err = insertService(ctx, tx, ref, base, params)
		return err
	})
	return opID, err
}

// serviceParams checks a service operation as submitted and returns its
// parameters.
func serviceParams(service string, base, target ProjectSettings) ([]byte, error) {
	if !slices.Contains(Services, service) {
		return nil, fmt.Errorf("%w: service %.32q: want one of %s", ErrConflict, service, strings.Join(Services, ", "))
	}
	if err := target.Services.validate(); err != nil {
		return nil, err
	}
	enable := target.Services.member(service)
	b, t := base, target
	b.Services, t.Services = base.Services.without(service), target.Services.without(service)
	if !reflect.DeepEqual(b, t) {
		return nil, fmt.Errorf("%w: a service operation changes one service and nothing else", ErrConflict)
	}
	if enable && base.Stopped {
		return nil, fmt.Errorf("%w: the project is stopped; start it first (supapace project start) and enable %s then", ErrConflict, service)
	}
	return json.Marshal(ServiceParams{service, enable, base, target})
}

// insertService queues a service operation of params in tx, under the
// project's row lock: no operation open, the project active (ErrNotActive
// otherwise), its stored document still base.
func insertService(ctx context.Context, tx pgx.Tx, ref string, base ProjectSettings, params []byte) (opID int64, err error) {
	var state string
	var same bool
	var gen int64
	if err := tx.QueryRow(ctx, "select state, generation, settings = $2::jsonb from project where ref = $1 for update", ref, base).
		Scan(&state, &gen, &same); err != nil {
		return 0, err
	}
	if err := openOperation(ctx, tx, ref, 0, "service"); err != nil {
		return 0, err
	}
	if state != "active" {
		return 0, fmt.Errorf("%w: a service needs an active project; it is %s", ErrNotActive, state)
	}
	if !same {
		return 0, fmt.Errorf("%w: settings changed meanwhile; read them again", ErrConflict)
	}
	err = tx.QueryRow(ctx, `insert into operation (ref, kind, state, params, epoch, generation)
		values ($1, 'service', 'pending', $2, (select epoch from cp_meta), $3) returning id`, ref, params, gen).Scan(&opID)
	return opID, err
}

// AuthSubmit is one write of a project's Auth settings: the enable of Auth
// with Target's settings (a first enable, or a change of the settings of an
// Auth that is on) and the sealed values of the secret settings it sets.
type AuthSubmit struct {
	Ref          string
	Base, Target ProjectSettings
	// Put are the secret settings given a value, each sealed with the
	// project's data key under authcfg.SecretName of its key; Drop are the
	// secret keys whose stored value is removed.
	Put  []SealedSecret
	Drop []string
	// Issuer and Subject, when set, name the dashboard member who asks: the
	// write is taken only while that member is an owner or a developer of
	// the project.
	Issuer, Subject string
}

// SubmitAuth stores w's sealed secrets and queues the service operation
// that brings w.Target's Auth settings into force, in one transaction under
// the project's row lock: refused as SubmitService refuses, and then nothing
// is stored. Every secret Target names has a value — one Base names or one
// of Put — and Put and Drop name secret settings only. ErrNotFound when the
// member named is neither owner nor developer of the project (or there is no
// such project), ErrNotActive when the project is not active, another
// ErrConflict when an operation is open or the settings changed meanwhile.
// The commit runs past ctx's deadline, as SubmitChosenRekey's does: one sent
// without an answer is ErrCommitUnknown.
func (s *Store) SubmitAuth(ctx context.Context, w AuthSubmit) (opID int64, err error) {
	a := w.Target.Services.Auth
	if a == nil {
		return 0, conflictf("an Auth settings write enables Auth")
	}
	var had []string
	if b := w.Base.Services.Auth; b != nil {
		had = b.Secrets
	}
	put := map[string]bool{}
	for _, p := range w.Put {
		key := strings.TrimPrefix(p.Name, authcfg.SecretName(""))
		if !authcfg.IsSecret(key) || p.Name != authcfg.SecretName(key) || !slices.Contains(a.Secrets, key) || put[key] {
			return 0, conflictf("auth: a sealed value that is not one secret setting the target names")
		}
		put[key] = true
	}
	for _, key := range w.Drop {
		if !authcfg.IsSecret(key) || slices.Contains(a.Secrets, key) {
			return 0, conflictf("auth: a removed value that is not a secret setting the target leaves out")
		}
	}
	for _, key := range a.Secrets {
		if !put[key] && !slices.Contains(had, key) {
			return 0, conflictf("auth: the secret setting %s has no value", key)
		}
	}
	params, err := serviceParams("auth", w.Base, w.Target)
	if err != nil {
		return 0, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, wrap(err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx)) // a no-op after the commit
	if opID, err = insertAuth(ctx, tx, w, params); err != nil {
		return 0, wrap(err)
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), chosenCommitWait)
	defer cancel()
	authBeforeCommit(cctx, tx)
	if err := tx.Commit(cctx); err != nil {
		if pe := (*pgconn.PgError)(nil); errors.As(err, &pe) || pgconn.SafeToRetry(err) {
			return 0, wrap(err) // answered, or never sent: not committed
		}
		return 0, fmt.Errorf("%w: %v", ErrCommitUnknown, err)
	}
	return opID, nil
}

// authBeforeCommit runs before SubmitAuth's commit; tests set it.
var authBeforeCommit = func(context.Context, pgx.Tx) {}

func insertAuth(ctx context.Context, tx pgx.Tx, w AuthSubmit, params []byte) (opID int64, err error) {
	// The project's row first, as every submission locks it: the member's
	// role is read under it.
	if _, err := tx.Exec(ctx, "select 1 from project where ref = $1 for update", w.Ref); err != nil {
		return 0, err
	}
	if w.Issuer != "" || w.Subject != "" {
		var role string
		if err := tx.QueryRow(ctx, "select role from member where ref = $1 and issuer = $2 and subject = $3", w.Ref, w.Issuer, w.Subject).Scan(&role); err != nil {
			return 0, err
		}
		if role != "owner" && role != "developer" {
			return 0, ErrNotFound
		}
	}
	if opID, err = insertService(ctx, tx, w.Ref, w.Base, params); err != nil {
		return 0, err
	}
	for _, p := range w.Put {
		if _, err := tx.Exec(ctx, `insert into secret (ref, name, nonce, ciphertext) values ($1, $2, $3, $4)
			on conflict (ref, name) do update set nonce = excluded.nonce, ciphertext = excluded.ciphertext, created_at = now()`,
			w.Ref, p.Name, p.Nonce, p.Ciphertext); err != nil {
			return 0, err
		}
	}
	for _, key := range w.Drop {
		if _, err := tx.Exec(ctx, "delete from secret where ref = $1 and name = $2", w.Ref, authcfg.SecretName(key)); err != nil {
			return 0, err
		}
	}
	// Every secret setting the target names holds its sealed value now. One
	// named without a value (a write that cleared it and whose operation then
	// failed, so the stored settings still name it) is given again or cleared.
	var missing string
	err = tx.QueryRow(ctx, `select k from unnest($2::text[]) k
		where not exists (select 1 from secret where ref = $1 and name = $3 || k) order by k limit 1`,
		w.Ref, w.Target.Services.Auth.Secrets, authcfg.SecretName("")).Scan(&missing)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return opID, nil
	case err != nil:
		return 0, err
	}
	return 0, &authcfg.KeyError{Key: missing, Reason: "has no stored value: give it again, or clear it"}
}

// DropAuth removes what a project's Auth holds in the store beside its
// settings: its key row (class auth), its sealed secrets — the signing key,
// the login's password, the server's own secret and every secret setting —
// and the stamp of what the node applied. A later enable makes them anew.
// Repeating it changes nothing.
func (s *Store) DropAuth(ctx context.Context, ref string) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "delete from project_key where ref = $1 and class = 'auth'", ref); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "delete from secret where ref = $1 and (name = any($2) or starts_with(name, $3))",
			ref, []string{svccfg.AuthKeySecret, svccfg.AuthLoginSecret, AuthJWTSecret}, authcfg.SecretName("")); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "update project set auth_applied = '' where ref = $1", ref)
		return err
	})
}

// AuthJWTSecret is the sealed secret of the value a project's Auth server
// requires as its symmetric secret and never accepts a token under: made at
// the enable, kept until the disable, so a render never changes it.
const AuthJWTSecret = "auth.jwt_secret"

// AuthApplied is the stamp of the Auth settings ref's node side last
// applied ("" for none), as SetAuthApplied stored it.
func (s *Store) AuthApplied(ctx context.Context, ref string) (string, error) {
	var stamp string
	err := s.pool.QueryRow(ctx, "select auth_applied from project where ref = $1", ref).Scan(&stamp)
	return stamp, wrap(err)
}

// SetAuthApplied records the stamp of the Auth settings ref's node side
// now runs with.
func (s *Store) SetAuthApplied(ctx context.Context, ref, stamp string) error {
	if !printableText(stamp, 64) {
		return fmt.Errorf("%w: a stamp is 1 to 64 printable bytes", ErrConflict)
	}
	return s.setServiceState(ctx, ref, "auth_applied", stamp)
}

// StoreServices writes target as the project's services, for the open
// service operation opID, and releases the admission of that operation's
// service when target has it off — of no other: another service's failed
// enable keeps its admission until it is retried or disabled. A document
// without services keeps no member for them.
func (s *Store) StoreServices(ctx context.Context, opID int64, target ServiceSettings) error {
	doc, err := json.Marshal(target)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `update project p set
			settings = case when $2::jsonb = '{}' then p.settings - 'services' else jsonb_set(p.settings, '{services}', $2::jsonb) end,
			svc_admit = case when $2::jsonb ? (o.params->>'service') then p.svc_admit else p.svc_admit - (o.params->>'service') end
		from operation o where o.id = $1 and o.kind = 'service' and o.state in `+openStates+` and p.ref = o.ref`, opID, doc)
	if err == nil && tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: operation %d is no open service operation", ErrConflict, opID)
	}
	return wrap(err)
}

// ServiceAdmission is what one service of a project holds of the node:
// the project's own share and, for a shared service, the container's.
func ServiceAdmission(service string, set ServiceSettings) (memMB, pids int) {
	switch service {
	case "functions":
		memMB = svccfg.RuntimeMemMB
		if set.Functions != nil && set.Functions.MemMB > 0 {
			memMB = set.Functions.MemMB
		}
		return memMB, svccfg.RuntimePids
	case "auth":
		return svccfg.AuthMemMB, svccfg.AuthPids
	}
	return 0, 0
}

// sharedMemMB is the memory of the shared container of service; 0 for a
// service of one container per project. Shared containers are counted by
// memory alone.
func sharedMemMB(service string) int64 {
	switch service {
	case "storage":
		return svccfg.StorageMemMB
	case "realtime":
		return svccfg.RealtimeMemMB
	}
	return 0
}

// AdmitService admits service for the active project ref, under the node
// lock: the project's share (memMB, pids) and, when no project of the node
// holds the service yet, its shared container. Admitted again with the same
// share it does nothing; ErrNodeFull leaves nothing changed.
func (s *Store) AdmitService(ctx context.Context, ref, service string, memMB, pids int) error {
	if !slices.Contains(Services, service) {
		return fmt.Errorf("%w: service %.32q", ErrConflict, service)
	}
	entry, err := json.Marshal(map[string]int{"mem_mb": memMB, "pids": pids})
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		var node, state string
		var same bool
		if err := tx.QueryRow(ctx, "select node_id, state, coalesce(svc_admit->$2 = $3::jsonb, false) from project where ref = $1 for update", ref, service, entry).
			Scan(&node, &state, &same); err != nil {
			return err
		}
		if state != "active" {
			return fmt.Errorf("%w: a service needs an active project; it is %s", ErrConflict, state)
		}
		if same {
			return nil
		}
		if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock($1, hashtext($2))", lockClassNode, node); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "update project set svc_admit = jsonb_set(svc_admit, array[$2::text], $3::jsonb) where ref = $1",
			ref, service, entry); err != nil {
			return err
		}
		var memAlloc, pidsAlloc, usedMem, usedPids int64
		if err := tx.QueryRow(ctx, `select n.mem_alloc_mb, n.pids_alloc, coalesce(sum(p.mem_mb), 0), coalesce(sum(p.pids), 0)
			from node n left join project p on p.node_id = n.id and p.uid is not null and p.state in `+countedStates+`
			where n.id = $1 group by n.mem_alloc_mb, n.pids_alloc`, node).Scan(&memAlloc, &pidsAlloc, &usedMem, &usedPids); err != nil {
			return err
		}
		svcMem, svcPids, err := svcTerm(ctx, tx, node, false)
		if err != nil {
			return err
		}
		switch {
		case usedMem+svcMem > memAlloc:
			return fmt.Errorf("%w: admission ceiling reached: the projects and services hold %d of the node's %d MiB with %s",
				ErrNodeFull, usedMem+svcMem, memAlloc, service)
		case usedPids+svcPids > pidsAlloc:
			return fmt.Errorf("%w: admission ceiling reached: the projects and services hold %d of the node's %d processes with %s",
				ErrNodeFull, usedPids+svcPids, pidsAlloc, service)
		}
		if err := proxyTerm(ctx, tx, node, service); err != nil {
			return err
		}
		beforeAdmitCommit()
		return nil
	})
}

// countedStates are the project states admission counts.
const countedStates = `('provisioning', 'active', 'restarting', 'restoring', 'deleting')`

// svcTerm is what the services of the projects admission counts hold of the
// node: each project's own shares, and each shared container once while a
// project holds its service. Zero below schema version 5.
func svcTerm(ctx context.Context, tx pgx.Tx, node string, unplaced bool) (mem, pids int64, err error) {
	var v5 bool
	if err := tx.QueryRow(ctx, "select schema_ver >= 5 from cp_meta").Scan(&v5); err != nil || !v5 {
		return 0, 0, err
	}
	var held []string
	if err := tx.QueryRow(ctx, `select coalesce(sum((e.value->>'mem_mb')::bigint), 0), coalesce(sum((e.value->>'pids')::bigint), 0),
			coalesce(array_agg(distinct e.key), '{}')
		from project p, jsonb_each(p.svc_admit) e
		where p.node_id = $1 and (p.uid is not null or $2) and p.state in `+countedStates, node, unplaced).Scan(&mem, &pids, &held); err != nil {
		return 0, 0, err
	}
	for _, svc := range held {
		mem += sharedMemMB(svc)
	}
	return mem, pids, nil
}

// ServiceState is what a project's services record outside its settings:
// the Storage round's verdict, the signing key id of its captured rows, and
// whether its function runtime is stopped for idleness. Each has one writer,
// which records its fact here and then rewrites the route
// ((*saga.Runner).RewriteRoute).
type ServiceState struct {
	StorageReadOnly bool
	StorageSignKID  string
	FunctionsAsleep bool
}

func (s *Store) GetServiceState(ctx context.Context, ref string) (ServiceState, error) {
	var st ServiceState
	err := s.pool.QueryRow(ctx, "select storage_read_only, storage_sign_kid, functions_asleep from project where ref = $1", ref).
		Scan(&st.StorageReadOnly, &st.StorageSignKID, &st.FunctionsAsleep)
	return st, wrap(err)
}

// AdmittedServices lists the services ref holds an admission for, sorted:
// from the first step of an enable until the last step of a disable.
func (s *Store) AdmittedServices(ctx context.Context, ref string) ([]string, error) {
	var out []string
	err := s.pool.QueryRow(ctx, "select array(select jsonb_object_keys(svc_admit) order by 1) from project where ref = $1", ref).Scan(&out)
	return out, wrap(err)
}

// SetStorageReadOnly records the Storage round's verdict for ref.
func (s *Store) SetStorageReadOnly(ctx context.Context, ref string, v bool) error {
	return s.setServiceState(ctx, ref, "storage_read_only", v)
}

// SetStorageSignKID records the signing key id of ref's captured Storage rows.
func (s *Store) SetStorageSignKID(ctx context.Context, ref, kid string) error {
	if !printableText(kid, 255) {
		return fmt.Errorf("%w: a signing key id is 1 to 255 printable bytes", ErrConflict)
	}
	return s.setServiceState(ctx, ref, "storage_sign_kid", kid)
}

// SetFunctionsAsleep records whether ref's function runtime is stopped for idleness.
func (s *Store) SetFunctionsAsleep(ctx context.Context, ref string, v bool) error {
	return s.setServiceState(ctx, ref, "functions_asleep", v)
}

func (s *Store) setServiceState(ctx context.Context, ref, col string, v any) error {
	tag, err := s.pool.Exec(ctx, "update project set "+col+" = $2 where ref = $1", ref, v)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return wrap(err)
}

// printableText: 1 to max bytes of 0x20 to 0x7e.
func printableText(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// proxyUnits are the wire proxy's service classes as its table is sized
// (agent.renderProxyTable): each class counts its allowance and its cancels
// for every project with the service, and the table's ceiling holds
// dashcfg.Limits.ProxyProjects projects of each class.
func proxyUnits() (projects, rt, st int) {
	l := dashcfg.Limits
	return l.ProxyProjects, svccfg.RealtimeConns + l.RealtimeProxy.CancelsPerProject, svccfg.StorageConns + l.StorageProxy.CancelsPerProject
}

// proxyTerm refuses with ErrNodeFull when the projects admission counts
// with Realtime and Storage would take more of the wire proxy's service
// terms than its ceiling holds: the proxy would refuse its whole table.
func proxyTerm(ctx context.Context, tx pgx.Tx, node, service string) error {
	if service != "realtime" && service != "storage" {
		return nil
	}
	var rt, st int
	if err := tx.QueryRow(ctx, `select count(*) filter (where svc_admit ? 'realtime'), count(*) filter (where svc_admit ? 'storage')
		from project where node_id = $1 and uid is not null and state in `+countedStates, node).Scan(&rt, &st); err != nil {
		return err
	}
	projects, rtUnit, stUnit := proxyUnits()
	if rt*rtUnit+st*stUnit > projects*(rtUnit+stUnit) {
		return fmt.Errorf("%w: the wire proxy's ceiling is reached: %d projects with Realtime and %d with Storage", ErrNodeFull, rt, st)
	}
	return nil
}

// beforeAdmitCommit runs once AdmitService has decided, before it commits
// (a seam for the tests).
var beforeAdmitCommit = func() {}

// ClearServices removes what ref's services hold in the store — its
// admissions, the facts they recorded and the services of its settings —
// whatever its state (delete and purge).
func (s *Store) ClearServices(ctx context.Context, ref string) error {
	tag, err := s.pool.Exec(ctx, `update project set svc_admit = '{}', storage_read_only = false, storage_sign_kid = '',
		functions_asleep = false, auth_applied = '', settings = settings - 'services' where ref = $1`, ref)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return wrap(err)
}
