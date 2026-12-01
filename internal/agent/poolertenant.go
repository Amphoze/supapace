package agent

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nsdial"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/pooler"
	"github.com/jackc/pgx/v5"
)

// Seams of the tenant calls (tests replace them): the namespace dial and
// the registry read.
var (
	nsTargetOf     = nsdial.TargetOf
	nsDialTCP      = nsdial.DialTCP
	poolerRegistry = readRegistry
)

// The registry read: its bound, and the most rows it takes.
const (
	registryBound   = 10 * time.Second
	registryMaxRows = 4096
)

// registryStmt is the one statement of the registry read: the tenant rows'
// plain columns, every relation named with its schema; nothing of the users
// table, which holds the managers' passwords.
const registryStmt = "select t.external_id, t.db_host, t.db_port, t.auth_query, t.sni_hostname, t.default_pool_size, " +
	"t.default_max_clients, t.allow_list, t.require_user, t.enforce_ssl from _supavisor.tenants as t limit 4097"

// PoolerTenantRow is one tenant row of the pooler's registry, as its
// database holds it.
type PoolerTenantRow struct {
	Ref, DBHost, AuthQuery, SNI  string
	DBPort, PoolSize, MaxClients int
	AllowList                    []string
	RequireUser, EnforceSSL      bool
}

// Equal reports whether r and o are the same registry row, every column.
func (r PoolerTenantRow) Equal(o PoolerTenantRow) bool {
	return r.Ref == o.Ref && r.DBHost == o.DBHost && r.AuthQuery == o.AuthQuery && r.SNI == o.SNI && r.DBPort == o.DBPort &&
		r.PoolSize == o.PoolSize && r.MaxClients == o.MaxClients && slices.Equal(r.AllowList, o.AllowList) &&
		r.RequireUser == o.RequireUser && r.EnforceSSL == o.EnforceSSL
}

// desiredTenant is the one builder of s's tenant: the wire proxy's
// platform address and s's slice port, s's pool size and client count or
// poolcfg's defaults where s holds zero, s's allow list or the open one
// where it is empty (an empty list is never sent), and s's manager password.
func (a *Agent) desiredTenant(s Spec) poolcfg.Tenant {
	t := poolcfg.Tenant{DBHost: dashcfg.Static(a.cfg).Pgcap, DBPort: poolcfg.PoolPort(s.SubnetIndex),
		PoolSize: s.PoolSize, MaxClients: s.MaxClients, AllowList: s.AllowList, ManagerPassword: s.Secrets.PoolerPassword}
	if t.PoolSize == 0 {
		t.PoolSize = poolcfg.DefaultPoolSize
	}
	if t.MaxClients == 0 {
		t.MaxClients = poolcfg.DefaultMaxClients
	}
	if len(t.AllowList) == 0 {
		t.AllowList = poolcfg.OpenAllowList()
	}
	return t
}

// DesiredPoolerTenant is the registry row a registration of s is compared
// with: what desiredTenant builds, as the pooler's registry holds it.
func (a *Agent) DesiredPoolerTenant(s Spec) PoolerTenantRow {
	return desiredRow(s.Ref, a.desiredTenant(s))
}

// desiredRow is the registry row the pooler makes of t for ref.
func desiredRow(ref string, t poolcfg.Tenant) PoolerTenantRow {
	list := make([]string, len(t.AllowList))
	for i, p := range t.AllowList {
		list[i] = p.String()
	}
	return PoolerTenantRow{Ref: ref, DBHost: t.DBHost.String(), AuthQuery: poolcfg.AuthQuery, DBPort: t.DBPort,
		PoolSize: t.PoolSize, MaxClients: t.MaxClients, AllowList: list, RequireUser: false, EnforceSSL: true}
}

// RegisterPoolerTenant registers s's tenant with the pooler, or updates it;
// it makes no call when the registry already holds the desired row. Of a
// specification with Stopped it is RemovePoolerTenant: a stopped project is
// never registered. Without a pooler label it does nothing.
func (a *Agent) RegisterPoolerTenant(ctx context.Context, s Spec) error {
	if a.cfg.PoolerLabel == "" {
		return nil
	}
	if s.Stopped {
		return a.RemovePoolerTenant(ctx, s.Ref)
	}
	if err := s.valid(a.cfg); err != nil {
		return err
	}
	want := a.desiredTenant(s)
	row := desiredRow(s.Ref, want)
	rows, err := a.PoolerTenants(ctx)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(rows, row.Equal) {
		return nil
	}
	c, err := a.poolerClient()
	if err != nil {
		return err
	}
	return c.PutTenant(ctx, s.Ref, want)
}

// TerminatePoolerTenant stops ref's pools and cuts its client sessions; a
// statement already running on the cluster runs to its end. Nil when there
// is no tenant, and without a pooler label.
func (a *Agent) TerminatePoolerTenant(ctx context.Context, ref string) error {
	if a.cfg.PoolerLabel == "" {
		return nil
	}
	c, err := a.poolerClient()
	if err != nil {
		return err
	}
	return c.Terminate(ctx, ref)
}

// RemovePoolerTenant terminates ref's tenant, then deletes it (no delete
// after a terminate that failed). Nil when there is no tenant, and without
// a pooler label.
func (a *Agent) RemovePoolerTenant(ctx context.Context, ref string) error {
	if a.cfg.PoolerLabel == "" {
		return nil
	}
	c, err := a.poolerClient()
	if err != nil {
		return err
	}
	return c.Delete(ctx, ref)
}

// ClearPoolerBans clears every network ban of ref's tenant, up to the
// client's read bound; a longer list is pooler.ErrTooLarge and nothing is
// cleared. A tenant that does not exist is pooler.ErrRefused, which a
// refusal of the call is too: the caller judges the project's state first.
// Without a pooler label it does nothing.
func (a *Agent) ClearPoolerBans(ctx context.Context, ref string) error {
	if a.cfg.PoolerLabel == "" {
		return nil
	}
	c, err := a.poolerClient()
	if err != nil {
		return err
	}
	return c.ClearBans(ctx, ref, nil)
}

// PoolerTenants reads the pooler's registry over sp-platform-db's socket,
// sorted by ref. The pooler is never asked. Without a pooler label it
// returns nothing.
func (a *Agent) PoolerTenants(ctx context.Context) ([]PoolerTenantRow, error) {
	if a.cfg.PoolerLabel == "" {
		return nil, nil
	}
	rows, err := poolerRegistry(ctx, filepath.Join(a.pdbDir(), "sock"))
	if err != nil {
		return nil, err
	}
	slices.SortFunc(rows, func(x, y PoolerTenantRow) int { return strings.Compare(x.Ref, y.Ref) })
	return rows, nil
}

// poolerClient is the admin client with the API secret as it is on disk now
// and a dial made afresh for every request.
func (a *Agent) poolerClient() (*pooler.Client, error) {
	secret, err := readPoolerSecret(filepath.Join(a.p.PoolerSecrets(), "api.secret"))
	if err != nil {
		return nil, err
	}
	return pooler.New(poolerAdminDial, []byte(secret)), nil
}

// poolerAdminDial connects to the admin port from inside sp-pooler's
// network namespace: a fresh inspection, the process it names, and the
// same inspection again as the dial's recheck. ctx bounds every part.
func poolerAdminDial(ctx context.Context) (net.Conn, error) {
	recheck := func(ctx context.Context) (nsdial.Target, error) {
		c, err := dockerInspectContainer(ctx, poolcfg.PoolerName)
		if err != nil {
			return nsdial.Target{}, err
		}
		if c == nil || !c.Running || c.Pid == 0 {
			return nsdial.Target{}, fmt.Errorf("agent: %s is not running", poolcfg.PoolerName)
		}
		return nsTargetOf(c.Pid)
	}
	t, err := recheck(ctx)
	if err != nil {
		return nil, err
	}
	return nsDialTCP(ctx, t, recheck, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), poolcfg.AdminPort))
}

// registryMsgMax bounds one message of the registry read (a real row is
// under 1 KiB).
const registryMsgMax = 64 << 10

// registryConfig is the registry read's session over the socket in sock:
// the registry role's own login (peer authentication: root maps to it) to
// its database, with the platform's start-up parameters of a session that
// is no superuser's (the search path among them), the simple protocol and
// at most registryMsgMax bytes a message.
func registryConfig(sock string) (*pgx.ConnConfig, error) {
	if err := pgsock.CheckEnv(); err != nil {
		return nil, err
	}
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return nil, err
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User, cfg.Password = sock, 5432, poolcfg.RegistryDB, poolcfg.RegistryRole, ""
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	cfg.RuntimeParams = pgsock.StartupParams(false)
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	cfg.MaxProtocolMessageBodyLen = registryMsgMax
	return cfg, nil
}

// readRegistry is one session of registryConfig: the read is the registry
// role's own session. Its one statement names everything with its schema;
// registryBound for all of it.
func readRegistry(ctx context.Context, sock string) ([]PoolerTenantRow, error) {
	cfg, err := registryConfig(sock)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, registryBound)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("agent: registry: %w", pgsock.Clean(err))
	}
	defer conn.Close(context.WithoutCancel(ctx))
	rs, err := conn.Query(ctx, registryStmt)
	if err != nil {
		return nil, fmt.Errorf("agent: registry: %w", pgsock.Clean(err))
	}
	defer rs.Close()
	var out []PoolerTenantRow
	for rs.Next() {
		if len(out) == registryMaxRows {
			return nil, fmt.Errorf("agent: registry: more than %d tenant rows", registryMaxRows)
		}
		var r PoolerTenantRow
		var auth, sni *string
		if err := rs.Scan(&r.Ref, &r.DBHost, &r.DBPort, &auth, &sni, &r.PoolSize, &r.MaxClients, &r.AllowList,
			&r.RequireUser, &r.EnforceSSL); err != nil {
			return nil, fmt.Errorf("agent: registry: %w", pgsock.Clean(err))
		}
		r.AuthQuery, r.SNI = deref(auth), deref(sni)
		out = append(out, r)
	}
	if err := rs.Err(); err != nil {
		return nil, fmt.Errorf("agent: registry: %w", pgsock.Clean(err))
	}
	return out, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
