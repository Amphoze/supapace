package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nsdial"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/pooler"
)

// tenantFix is a node with a pooler label whose sp-pooler runs, an API
// secret on disk, a fake admin API behind the namespace dial, and a fake
// registry.
type tenantFix struct {
	a *Agent
	f *fakeHost
	s Spec

	mu      sync.Mutex
	reqs    []string // "METHOD path", in order
	bodies  map[string][]byte
	status  map[string]int    // "METHOD path" → status; 200 when absent
	answer  map[string][]byte // "METHOD path" → body
	dials   []nsdial.Target
	dialCtx []error // ctx.Err() as each dial saw it
	dialTo  []netip.AddrPort
	rows    []PoolerTenantRow
	reads   int
	readErr error
}

func newTenantFix(t *testing.T) *tenantFix {
	t.Helper()
	a, f, s := newTestAgent(t)
	return tenantsOn(t, a, f, s)
}

// tenantsOn gives a's node the label, s a manager password, and the fakes.
func tenantsOn(t *testing.T, a *Agent, f *fakeHost, s Spec) *tenantFix {
	t.Helper()
	a.cfg.PoolerLabel = "db"
	s.Secrets.PoolerPassword = "pw-manager-0123456789"
	x := &tenantFix{a: a, f: f, s: s, bodies: map[string][]byte{}, status: map[string]int{}, answer: map[string][]byte{}}
	if err := os.MkdirAll(a.p.PoolerSecrets(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.p.PoolerSecrets(), "api.secret"), []byte(strings.Repeat("s", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	f.ctr(fakeCtr{Name: poolcfg.PoolerName, Running: true})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		k := r.Method + " " + r.URL.Path
		x.mu.Lock()
		x.reqs = append(x.reqs, k)
		x.bodies[k] = b
		code, ok := x.status[k]
		body := x.answer[k]
		x.mu.Unlock()
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			code, ok = 401, true
		}
		if ok {
			w.WriteHeader(code)
		}
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(swap(&nsTargetOf, func(pid int) (nsdial.Target, error) { return nsdial.Target{PID: pid, StartTicks: uint64(pid) * 3}, nil }))
	t.Cleanup(swap(&nsDialTCP, func(ctx context.Context, tg nsdial.Target, recheck func(context.Context) (nsdial.Target, error), to netip.AddrPort) (net.Conn, error) {
		x.mu.Lock()
		x.dials = append(x.dials, tg)
		x.dialCtx = append(x.dialCtx, ctx.Err())
		x.dialTo = append(x.dialTo, to)
		x.mu.Unlock()
		again, err := recheck(ctx)
		if err != nil {
			return nil, err
		}
		if again != tg {
			return nil, nsdial.ErrChanged
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}))
	t.Cleanup(swap(&poolerRegistry, func(ctx context.Context, sock string) ([]PoolerTenantRow, error) {
		x.mu.Lock()
		defer x.mu.Unlock()
		x.reads++
		if sock != filepath.Join(a.pdbDir(), "sock") {
			t.Errorf("registry read over %s", sock)
		}
		return slices.Clone(x.rows), x.readErr
	}))
	return x
}

func (x *tenantFix) requests() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return slices.Clone(x.reqs)
}

func (x *tenantFix) reset() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.reqs, x.dials, x.dialCtx, x.dialTo, x.reads = nil, nil, nil, nil, 0
	x.f.resetLog()
}

func (x *tenantFix) inspections() int {
	n := 0
	for _, c := range x.f.calls() {
		if c == "inspect container "+poolcfg.PoolerName {
			n++
		}
	}
	return n
}

func (x *tenantFix) path(tail string) string { return "/api/tenants/" + x.s.Ref + tail }

// TestRegisterPoolerTenant_NoCallWhenTheRowIsAsDesired: a registry row equal
// to the desired one makes no admin call and no dial; the control — a row
// that differs in one member, or none for the ref — makes one PUT.
func TestRegisterPoolerTenant_NoCallWhenTheRowIsAsDesired(t *testing.T) {
	x := newTenantFix(t)
	ctx := context.Background()
	want := desiredRow(x.s.Ref, x.a.desiredTenant(x.s))
	other := want
	other.Ref = strings.Repeat("b", 20)
	other.PoolSize = 9
	x.rows = []PoolerTenantRow{other, want}
	if err := x.a.RegisterPoolerTenant(ctx, x.s); err != nil {
		t.Fatal(err)
	}
	if r := x.requests(); len(r) != 0 || len(x.dials) != 0 || x.reads != 1 {
		t.Fatalf("requests %q, %d dials, %d reads", r, len(x.dials), x.reads)
	}
	for _, change := range []func(r *PoolerTenantRow){
		func(r *PoolerTenantRow) { r.PoolSize++ },
		func(r *PoolerTenantRow) { r.AllowList = []string{"203.0.113.0/24"} },
		func(r *PoolerTenantRow) { r.EnforceSSL = false },
		func(r *PoolerTenantRow) { r.SNI = "x" },
		func(r *PoolerTenantRow) { r.Ref = strings.Repeat("c", 20) },
	} {
		x.reset()
		r := want
		r.AllowList = slices.Clone(want.AllowList)
		change(&r)
		x.rows = []PoolerTenantRow{r}
		if err := x.a.RegisterPoolerTenant(ctx, x.s); err != nil {
			t.Fatal(err)
		}
		if got := x.requests(); !slices.Equal(got, []string{"PUT " + x.path("")}) {
			t.Fatalf("row %+v: requests %q", r, got)
		}
	}
	// A registry that cannot be read is the error, and nothing is sent.
	x.reset()
	x.readErr = errors.New("registry down")
	if err := x.a.RegisterPoolerTenant(ctx, x.s); err == nil || len(x.requests()) != 0 {
		t.Fatalf("unreadable registry: %v, %q", err, x.requests())
	}
}

// TestRegister_BodyNamesTheProxyAndTheSlicePort: the PUT's tenant has the
// wire proxy's platform address and the slice's pool port, never the
// cluster's address or its container name.
func TestRegister_BodyNamesTheProxyAndTheSlicePort(t *testing.T) {
	x := newTenantFix(t)
	if err := x.a.RegisterPoolerTenant(context.Background(), x.s); err != nil {
		t.Fatal(err)
	}
	body := x.bodies["PUT "+x.path("")]
	var doc struct {
		Tenant struct {
			DBHost string `json:"db_host"`
			DBPort int    `json:"db_port"`
		} `json:"tenant"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	proxy := dashcfg.Static(x.a.cfg).Pgcap
	if !proxy.IsValid() || doc.Tenant.DBHost != proxy.String() || doc.Tenant.DBPort != poolcfg.PoolPort(x.s.SubnetIndex) {
		t.Fatalf("db_host %s db_port %d, want %s %d", doc.Tenant.DBHost, doc.Tenant.DBPort, proxy, poolcfg.PoolPort(x.s.SubnetIndex))
	}
	for _, no := range []string{x.a.cfg.ClusterAddr(x.s.SubnetIndex).String(), clusterName(x.s.Ref), x.a.cfg.PlatformAddr(x.s.SubnetIndex).String()} {
		if strings.Contains(string(body), no) {
			t.Fatalf("the body names %s", no)
		}
	}
}

// TestDesiredTenant_SubstitutesTheDefaultsAndTheOpenList: zero pool size and
// clients and an empty list become 5, 100 and 0.0.0.0/0 before Body (which
// refuses a zero); the control keeps a specification's own values.
func TestDesiredTenant_SubstitutesTheDefaultsAndTheOpenList(t *testing.T) {
	x := newTenantFix(t)
	ctx := context.Background()
	type body struct {
		Tenant struct {
			Pool    int      `json:"default_pool_size"`
			Clients int      `json:"default_max_clients"`
			List    []string `json:"allow_list"`
		} `json:"tenant"`
	}
	put := func(s Spec) body {
		t.Helper()
		x.reset()
		if err := x.a.RegisterPoolerTenant(ctx, s); err != nil {
			t.Fatal(err)
		}
		var b body
		if err := json.Unmarshal(x.bodies["PUT "+x.path("")], &b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	tn := x.a.desiredTenant(x.s)
	if tn.PoolSize != 5 || tn.MaxClients != 100 || !slices.Equal(tn.AllowList, poolcfg.OpenAllowList()) {
		t.Fatalf("desired %v", tn)
	}
	if b := put(x.s); b.Tenant.Pool != 5 || b.Tenant.Clients != 100 || !slices.Equal(b.Tenant.List, []string{"0.0.0.0/0"}) {
		t.Fatalf("zero specification: %+v", b)
	}
	s := x.s
	s.PoolSize, s.MaxClients = 7, 50
	s.AllowList = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("198.51.100.7/32")}
	if b := put(s); b.Tenant.Pool != 7 || b.Tenant.Clients != 50 || !slices.Equal(b.Tenant.List, []string{"203.0.113.0/24", "198.51.100.7/32"}) {
		t.Fatalf("own values: %+v", b)
	}
	// Without the substitution Body refuses the zero specification.
	raw := tn
	raw.PoolSize, raw.MaxClients, raw.AllowList = 0, 0, nil
	if _, err := raw.Body(); err == nil {
		t.Fatal("Body took a zero tenant")
	}
}

// TestRegisterPoolerTenant_StoppedSpecificationIsARemoval: Stopped is a
// terminate and a delete, and no PUT; the control without Stopped is a PUT.
func TestRegisterPoolerTenant_StoppedSpecificationIsARemoval(t *testing.T) {
	x := newTenantFix(t)
	ctx := context.Background()
	s := x.s
	s.Stopped = true
	if err := x.a.RegisterPoolerTenant(ctx, s); err != nil {
		t.Fatal(err)
	}
	if got := x.requests(); !slices.Equal(got, []string{"GET " + x.path("/terminate"), "DELETE " + x.path("")}) {
		t.Fatalf("requests %q", got)
	}
	// A stopped project is removed even when the registry has its row as desired.
	x.reset()
	x.rows = []PoolerTenantRow{desiredRow(x.s.Ref, x.a.desiredTenant(x.s))}
	if err := x.a.RegisterPoolerTenant(ctx, s); err != nil || slices.Contains(x.requests(), "PUT "+x.path("")) || len(x.requests()) != 2 {
		t.Fatalf("stopped with its row: %v %q", err, x.requests())
	}
	x.reset()
	x.rows = nil
	if err := x.a.RegisterPoolerTenant(ctx, x.s); err != nil {
		t.Fatal(err)
	}
	if got := x.requests(); !slices.Equal(got, []string{"PUT " + x.path("")}) {
		t.Fatalf("control: %q", got)
	}
}

// TestRemovePoolerTenant_TerminateThenDelete: the terminate, then the
// delete; a terminate that fails sends no delete.
func TestRemovePoolerTenant_TerminateThenDelete(t *testing.T) {
	x := newTenantFix(t)
	ctx := context.Background()
	if err := x.a.RemovePoolerTenant(ctx, x.s.Ref); err != nil {
		t.Fatal(err)
	}
	if got := x.requests(); !slices.Equal(got, []string{"GET " + x.path("/terminate"), "DELETE " + x.path("")}) {
		t.Fatalf("requests %q", got)
	}
	x.reset()
	x.status["GET "+x.path("/terminate")] = 500
	if err := x.a.RemovePoolerTenant(ctx, x.s.Ref); !errors.Is(err, pooler.ErrUnavailable) {
		t.Fatalf("failed terminate: %v", err)
	}
	if got := x.requests(); !slices.Equal(got, []string{"GET " + x.path("/terminate")}) {
		t.Fatalf("after a failed terminate: %q", got)
	}
	// An absent tenant is a success.
	x.reset()
	delete(x.status, "GET "+x.path("/terminate"))
	x.status["DELETE "+x.path("")] = 404
	if err := x.a.RemovePoolerTenant(ctx, x.s.Ref); err != nil {
		t.Fatalf("absent tenant: %v", err)
	}
}

// TestTenantCalls_WithoutLabelAreNoOps: without a pooler label every tenant
// call returns nil at once — no inspection, no dial, no read; the control
// with the label makes each call.
func TestTenantCalls_WithoutLabelAreNoOps(t *testing.T) {
	x := newTenantFix(t)
	ctx := context.Background()
	all := func() error {
		rows, err := x.a.PoolerTenants(ctx)
		if err == nil && rows != nil {
			err = errors.New("rows without a label")
		}
		s := x.s
		s.Stopped = true
		return errors.Join(err, x.a.RegisterPoolerTenant(ctx, x.s), x.a.RegisterPoolerTenant(ctx, s),
			x.a.TerminatePoolerTenant(ctx, x.s.Ref), x.a.RemovePoolerTenant(ctx, x.s.Ref), x.a.ClearPoolerBans(ctx, x.s.Ref))
	}
	x.a.cfg.PoolerLabel = ""
	// Even a missing API secret is not read.
	os.Remove(filepath.Join(x.a.p.PoolerSecrets(), "api.secret"))
	if err := all(); err != nil {
		t.Fatal(err)
	}
	if len(x.requests()) != 0 || len(x.dials) != 0 || x.reads != 0 || x.inspections() != 0 {
		t.Fatalf("without a label: %q, %d dials, %d reads, %d inspections", x.requests(), len(x.dials), x.reads, x.inspections())
	}
	x.a.cfg.PoolerLabel = "db"
	if err := all(); err == nil {
		t.Fatal("with the label and no API secret every call passed")
	}
	os.WriteFile(filepath.Join(x.a.p.PoolerSecrets(), "api.secret"), []byte(strings.Repeat("s", 64)), 0o600)
	x.answer["GET "+x.path("/network_bans")] = []byte(`{"banned_ipv4_addresses":[]}`)
	if err := all(); err != nil {
		t.Fatal(err)
	}
	if len(x.requests()) == 0 || x.reads == 0 || x.inspections() == 0 {
		t.Fatalf("control: %q, %d reads, %d inspections", x.requests(), x.reads, x.inspections())
	}
}

// TestPoolerTenants_NeverReadsTheSecretColumn: the registry's one statement
// names the tenants table and its plain columns and nothing of the users
// table (the managers' passwords); every relation carries its schema; the
// role it takes is the registry's. The read on the pinned image is the
// node test's.
func TestPoolerTenants_NeverReadsTheSecretColumn(t *testing.T) {
	low := strings.ToLower(registryStmt)
	for _, no := range []string{"users", "pass", "secret", "encrypted", "*"} {
		if strings.Contains(low, no) {
			t.Fatalf("the statement names %q", no)
		}
	}
	// The control: the columns it reads, and its one relation, with a schema.
	for _, col := range []string{"external_id", "db_host", "db_port", "auth_query", "sni_hostname", "default_pool_size",
		"default_max_clients", "allow_list", "require_user", "enforce_ssl"} {
		if !strings.Contains(low, "t."+col) {
			t.Fatalf("column %s is not read", col)
		}
	}
	rels := regexp.MustCompile(`\b(?:from|join)\s+([a-z_."]+)`).FindAllStringSubmatch(low, -1)
	if len(rels) != 1 || rels[0][1] != "_supavisor.tenants" {
		t.Fatalf("relations %q", rels)
	}
	if !strings.HasSuffix(low, "limit "+strconv.Itoa(registryMaxRows+1)) {
		t.Fatalf("the statement's bound: %q", low)
	}
	if poolcfg.RegistryRole != "supavisor_meta" {
		t.Fatalf("registry role %q", poolcfg.RegistryRole)
	}
	// The rows come back sorted by ref, as the registry gave them otherwise.
	x := newTenantFix(t)
	x.rows = []PoolerTenantRow{{Ref: strings.Repeat("c", 20)}, {Ref: strings.Repeat("a", 20)}}
	rows, err := x.a.PoolerTenants(context.Background())
	if err != nil || len(rows) != 2 || rows[0].Ref > rows[1].Ref {
		t.Fatalf("%v %v", rows, err)
	}
}

// TestClearPoolerBans_CallsTheClient: with no address the tenant's list is
// read and every listed address cleared in one request.
func TestClearPoolerBans_CallsTheClient(t *testing.T) {
	x := newTenantFix(t)
	x.answer["GET "+x.path("/network_bans")] = []byte(`{"banned_ipv4_addresses":[{"banned_address":"192.0.2.7"},{"banned_address":"198.51.100.9"}]}`)
	if err := x.a.ClearPoolerBans(context.Background(), x.s.Ref); err != nil {
		t.Fatal(err)
	}
	if got := x.requests(); !slices.Equal(got, []string{"GET " + x.path("/network_bans"), "DELETE " + x.path("/network_bans")}) {
		t.Fatalf("requests %q", got)
	}
	if b := string(x.bodies["DELETE "+x.path("/network_bans")]); b != `{"ipv4_addresses":["192.0.2.7","198.51.100.9"]}` {
		t.Fatalf("body %s", b)
	}
}

// TestClearPoolerBans_RefusalAndOversizeArePassedUpAsTheyAre: a 404 is
// ErrRefused; a list over the read bound is ErrTooLarge and never
// ErrUnavailable; nothing is cleared in either case.
func TestClearPoolerBans_RefusalAndOversizeArePassedUpAsTheyAre(t *testing.T) {
	x := newTenantFix(t)
	ctx := context.Background()
	get := "GET " + x.path("/network_bans")
	x.status[get] = 404
	if err := x.a.ClearPoolerBans(ctx, x.s.Ref); !errors.Is(err, pooler.ErrRefused) || errors.Is(err, pooler.ErrUnavailable) {
		t.Fatalf("absent tenant: %v", err)
	}
	x.reset()
	delete(x.status, get)
	entry := `{"banned_address":"192.0.2.7","banned_at":"2026-01-01T00:00:00Z"},`
	x.answer[get] = []byte(`{"banned_ipv4_addresses":[` + strings.Repeat(entry, 70<<10/len(entry)) + `{"banned_address":"192.0.2.8"}]}`)
	err := x.a.ClearPoolerBans(ctx, x.s.Ref)
	if !errors.Is(err, pooler.ErrTooLarge) || errors.Is(err, pooler.ErrUnavailable) || errors.Is(err, pooler.ErrRefused) {
		t.Fatalf("oversize: %v", err)
	}
	if got := x.requests(); !slices.Equal(got, []string{get}) {
		t.Fatalf("oversize cleared: %q", got)
	}
}

// TestTenantCalls_EachCallDialsAgainAndTheDialHonoursItsContext: three
// calls are three dials, each after its own inspection and with its own
// recheck — a pooler started again between two calls is dialled at its new
// process —, to the loopback admin port; a context that has ended reaches
// the dial.
func TestTenantCalls_EachCallDialsAgainAndTheDialHonoursItsContext(t *testing.T) {
	x := newTenantFix(t)
	ctx := context.Background()
	for i := range 3 {
		if i == 2 {
			x.f.ctr(fakeCtr{Name: poolcfg.PoolerName, Running: true}) // a new process
		}
		if err := x.a.TerminatePoolerTenant(ctx, x.s.Ref); err != nil {
			t.Fatal(err)
		}
	}
	admin := netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(poolcfg.AdminPort))
	if len(x.dials) != 3 || x.inspections() != 6 || len(x.requests()) != 3 {
		t.Fatalf("%d dials, %d inspections, %d requests", len(x.dials), x.inspections(), len(x.requests()))
	}
	for i, to := range x.dialTo {
		if to != admin || x.dialCtx[i] != nil {
			t.Fatalf("dial %d to %v, ctx %v", i, to, x.dialCtx[i])
		}
	}
	if x.dials[0] != x.dials[1] || x.dials[2] == x.dials[1] {
		t.Fatalf("targets %v", x.dials)
	}
	// A pooler that is not running is never dialled.
	x.reset()
	x.f.ctr(fakeCtr{Name: poolcfg.PoolerName})
	if err := x.a.TerminatePoolerTenant(ctx, x.s.Ref); !errors.Is(err, pooler.ErrUnavailable) || len(x.dials) != 0 {
		t.Fatalf("stopped pooler: %v, %d dials", err, len(x.dials))
	}
	x.f.ctr(fakeCtr{Name: poolcfg.PoolerName, Running: true})
	x.reset()
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if err := x.a.TerminatePoolerTenant(ended, x.s.Ref); err == nil {
		t.Fatal("an ended context passed")
	}
	if len(x.dialCtx) != 1 || !errors.Is(x.dialCtx[0], context.Canceled) {
		t.Fatalf("the dial saw %v", x.dialCtx)
	}
}

// TestReadRegistry_IsTheRegistryRolesOwnSession: the read is the registry
// role's own session: its login is that role, to the registry database, with
// the start-up list of a session that is no superuser's and nothing of the
// superuser's; the one statement is all it sends.
func TestReadRegistry_IsTheRegistryRolesOwnSession(t *testing.T) {
	cfg, err := registryConfig("/run/sock")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.User != poolcfg.RegistryRole || cfg.Database != poolcfg.RegistryDB || cfg.Password != "" || cfg.TLSConfig != nil ||
		len(cfg.Fallbacks) != 0 || cfg.MaxProtocolMessageBodyLen != 64<<10 {
		t.Fatalf("configuration %s to %s, body bound %d", cfg.User, cfg.Database, cfg.MaxProtocolMessageBodyLen)
	}
	f := newFakeRegistry(t)
	f.rows = [][][]byte{registryRow(strings.Repeat("a", 20))}
	if _, err := readRegistry(context.Background(), f.dir); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	p := f.startup[0]
	f.mu.Unlock()
	if p["user"] != poolcfg.RegistryRole || p["database"] != poolcfg.RegistryDB {
		t.Fatalf("login %q to %q", p["user"], p["database"])
	}
	want := pgsock.StartupParams(false)
	for k, v := range want {
		if p[k] != v {
			t.Fatalf("start-up parameter %s is %q, want %q", k, p[k], v)
		}
	}
	for k := range pgsock.StartupParams(true) {
		if _, ok := want[k]; !ok && p[k] != "" {
			t.Fatalf("a superuser's start-up parameter %s was sent", k)
		}
	}
	if got := f.statements(); !slices.Equal(got, []string{registryStmt}) {
		t.Fatalf("statements %q", got)
	}
}
