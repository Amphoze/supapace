package store

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// Services is the closed list of a project's services, in their order.
var Services = []string{"storage", "realtime", "functions"}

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
	if !slices.Contains(Services, service) {
		return 0, fmt.Errorf("%w: service %.32q: want one of storage, realtime, functions", ErrConflict, service)
	}
	if err := target.Services.validate(); err != nil {
		return 0, err
	}
	enable := target.Services.member(service)
	b, t := base, target
	b.Services, t.Services = base.Services.without(service), target.Services.without(service)
	if !reflect.DeepEqual(b, t) {
		return 0, fmt.Errorf("%w: a service operation changes one service and nothing else", ErrConflict)
	}
	if enable && base.Stopped {
		return 0, fmt.Errorf("%w: the project is stopped; start it first (supapace project start) and enable %s then", ErrConflict, service)
	}
	params, err := json.Marshal(ServiceParams{service, enable, base, target})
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
		if err := openOperation(ctx, tx, ref, 0, "service"); err != nil {
			return err
		}
		if state != "active" {
			return fmt.Errorf("%w: a service needs an active project; it is %s", ErrConflict, state)
		}
		if !same {
			return fmt.Errorf("%w: settings changed meanwhile; read them again", ErrConflict)
		}
		return tx.QueryRow(ctx, `insert into operation (ref, kind, state, params, epoch, generation)
			values ($1, 'service', 'pending', $2, (select epoch from cp_meta), $3) returning id`, ref, params, gen).Scan(&opID)
	})
	return opID, err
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
	if service == "functions" {
		memMB = svccfg.RuntimeMemMB
		if set.Functions != nil && set.Functions.MemMB > 0 {
			memMB = set.Functions.MemMB
		}
		return memMB, svccfg.RuntimePids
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
			from node n left join project p on p.node_id = n.id and p.uid is not null and `+counted+`
			where n.id = $1 group by n.mem_alloc_mb, n.pids_alloc`, node).Scan(&memAlloc, &pidsAlloc, &usedMem, &usedPids); err != nil {
			return err
		}
		svcMem, svcPids, err := svcTerm(ctx, tx, node, "", false)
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

// counted is the condition of the projects, as p, that admission counts: those
// in a state that holds a cluster's share, and one moved to another node
// until its cleanup gives it a retention date, so that a take-back or a
// give-back never fails for room. The date is read through the row's JSON so
// that the condition also holds on a schema older than the column, which only
// a migration test builds (as atV4): no row is moved there. A moved project
// without its slice is an import given back and wiped: nothing of it is left
// to start here, and it gets no cleanup, so it holds no share.
const counted = `(p.state in ('provisioning', 'active', 'restarting', 'restoring', 'deleting', 'parked', 'importing')
	or p.state = 'moved' and to_jsonb(p) ->> 'keep_until' is null and p.subnet_index is not null)`

// svcTerm is what the services of the projects admission counts, other than
// ref, hold of the node: each project's own shares, and each shared container
// once while a project holds its service. Zero below schema version 5.
func svcTerm(ctx context.Context, tx pgx.Tx, node, ref string, unplaced bool) (mem, pids int64, err error) {
	var v5 bool
	if err := tx.QueryRow(ctx, "select schema_ver >= 5 from cp_meta").Scan(&v5); err != nil || !v5 {
		return 0, 0, err
	}
	var held []string
	if err := tx.QueryRow(ctx, `select coalesce(sum((e.value->>'mem_mb')::bigint), 0), coalesce(sum((e.value->>'pids')::bigint), 0),
			coalesce(array_agg(distinct e.key), '{}')
		from project p, jsonb_each(p.svc_admit) e
		where p.node_id = $1 and p.ref <> $3 and (p.uid is not null or $2) and `+counted, node, unplaced, ref).Scan(&mem, &pids, &held); err != nil {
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
		from project p where node_id = $1 and uid is not null and `+counted, node).Scan(&rt, &st); err != nil {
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
		functions_asleep = false, settings = settings - 'services' where ref = $1`, ref)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return wrap(err)
}
