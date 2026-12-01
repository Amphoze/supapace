package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgcap"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

// The wire proxy's class pooler: on a node with a pooler label the proxy
// carries the pooler's server connections, one port a slice.

// poolerFix is a proxy fixture on a node with the pooler label db and, when
// domain is not empty, a studio domain.
func poolerFix(t *testing.T, domain string) *proxyFix {
	t.Helper()
	x := newProxyFix(t, domain)
	x.a.cfg.PoolerLabel = "db"
	c := x.a.cfg
	x.f.net(fakeNet{Network: dockerx.Network{Name: platformNet, Internal: true, Subnet: c.PlatformSubnet, BridgeName: "spl0",
		Options: map[string]string{optBridgeName: "spl0", optGatewayMode: "isolated"}}, IPRange: c.PlatformIPRange})
	if domain == "" {
		x.ad = dashcfg.Static(x.a.cfg)
	}
	return x
}

// poolProject is a project at slice i with the default allowance.
func (x *proxyFix) poolProject(i int) Spec {
	s := x.project(i)
	s.PoolerAllowance = poolcfg.Allowance(120)
	return s
}

func renderedTable(t *testing.T, x *proxyFix) pgcap.Table {
	t.Helper()
	ad, ok, err := x.a.proxyAddrs()
	if !ok || err != nil {
		t.Fatalf("proxyAddrs: %v %v", ok, err)
	}
	tb, err := x.a.renderProxyTable(ad)
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

func classOf(t *testing.T, tb pgcap.Table, name string) pgcap.Class {
	t.Helper()
	for _, c := range tb.Classes {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no class %s in %+v", name, tb.Classes)
	return pgcap.Class{}
}

func TestTable_PoolerRowLoadsInTheProxysParser(t *testing.T) {
	x := poolerFix(t, "studio.test")
	tb := renderedTable(t, x)
	// The row, member by member, as the class's figures give it; the floor is
	// 1 (the parser refuses 0, and 1 admits every verifier).
	want := `{"name":"pooler","port_base":24096,"peers":["` + poolcfg.Static(x.a.cfg).Pooler.String() + `"],` +
		`"conns_per_peer":0,"cancels_per_project":2,"cancels_per_peer":0,"cancel_ms":5000,` +
		`"conns_per_second":7,"conns_burst":70,"refusals_max":48,"copy_buf_bytes":16384,"sock_buf_bytes":16384,` +
		`"message_bytes":0,"window":"none","window_bytes":0,"stream":null,"dial_ms":3000,"auth_ms":10000,"wall_ms":0,` +
		`"scram_iter_min":1,"scram_iter_max":32768,"param_status_max":64,"row_fields_max":1664,"notices_max":64,"drop_notices":false}`
	got, err := json.Marshal(classOf(t, tb, proxyPoolerClass))
	if err != nil || string(got) != want {
		t.Errorf("the class row:\n got %s\nwant %s", got, want)
	}
	// A two-class slice and a pooler-only one, through the proxy's own parser.
	tb.Slices = map[string]map[string]int{"0": {proxyClass: 5, proxyPoolerClass: 70}, "1": {proxyPoolerClass: 70}}
	b, err := tb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := pgcap.ParseTable(b)
	if err != nil {
		t.Fatalf("the proxy's parser refuses the table: %v", err)
	}
	if back.Slices["0"][proxyPoolerClass] != 70 || back.Slices["0"][proxyClass] != 5 || len(back.Classes) != 4 { // meta, pooler and the two service classes
		t.Errorf("read back %+v", back)
	}
	// Control: the floor the row is written with is the parser's least.
	zero := tb
	zero.Classes = slices.Clone(tb.Classes)
	for i := range zero.Classes {
		if zero.Classes[i].Name == proxyPoolerClass {
			zero.Classes[i].ScramIterMin = 0
		}
	}
	if b, _ := zero.Marshal(); func() error { _, err := pgcap.ParseTable(b); return err }() == nil {
		t.Error("control: a floor of 0 is read")
	}
}

func TestTable_PoolerPoolOfRefusals(t *testing.T) {
	x := poolerFix(t, "studio.test")
	tb := renderedTable(t, x)
	if p, m := classOf(t, tb, proxyPoolerClass).RefusalsMax, classOf(t, tb, proxyClass).RefusalsMax; p != 48 || m != 32 {
		t.Errorf("pools: pooler %d, meta %d; want 48 and 32", p, m)
	}
	// 32 + 48, and 16 for each service class.
	if _, _, r := tb.Terms(); r != 112 {
		t.Errorf("the pools' term %d, want 112", r)
	}
}

func TestTable_NoPoolerClassWithoutLabel(t *testing.T) {
	x := newProxyFix(t, "studio.test")
	tb := renderedTable(t, x)
	if slices.ContainsFunc(tb.Classes, func(c pgcap.Class) bool { return c.Name == proxyPoolerClass }) || tb.Classes[0].Name != proxyClass {
		t.Errorf("a dashboard node's table: %+v", tb)
	}
	s := x.poolProject(3)
	x.ensure(t, s)
	if x.slices(t) != `{"3":{"meta":5}}` {
		t.Errorf("slices %s, want the meta entry alone", x.slices(t))
	}
	// Control: the label brings the class and the entry.
	x.a.cfg.PoolerLabel = "db"
	x.ensure(t, s)
	if x.slices(t) != `{"3":{"meta":5,"pooler":70}}` {
		t.Errorf("with the label: slices %s", x.slices(t))
	}
}

// TestTable_SliceWithoutPoolerEntryAdmitsNone runs the proxy on loopback with
// the rendered class: a slice with a pooler entry has a listening socket of
// the class, one without has none.
func TestTable_SliceWithoutPoolerEntryAdmitsNone(t *testing.T) {
	x := poolerFix(t, "")
	tb := renderedTable(t, x)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	tb.Listen = netip.MustParseAddr("127.0.0.1")
	tb.ProjectBlock = netip.MustParsePrefix("127.211.0.0/16")
	tb.Classes[0].PortBase = base
	tb.Classes[0].Peers = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	tb.Slices = map[string]map[string]int{"0": {proxyPoolerClass: 70}, "1": {}}
	b, err := tb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pgcap.json")
	if err := os.WriteFile(path, b, 0o444); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- pgcap.Run(ctx, path, ioDiscard{}) }()
	defer func() { cancel(); <-done }()
	dial := func(i int) error {
		c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(base+i), 2*time.Second)
		if err == nil {
			c.Close()
		}
		return err
	}
	// The proxy opens its sockets at its start: wait for slice 0's, the control.
	deadline := time.Now().Add(20 * time.Second)
	for dial(0) != nil {
		if time.Now().After(deadline) {
			t.Fatal("control: slice 0's port of the class never opened")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := dial(1); err == nil {
		t.Error("a slice without a pooler entry has a port of the class open")
	}
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }

func TestTable_CeilingMemoryAndOpenFilesFollowTheNodeFile(t *testing.T) {
	x := poolerFix(t, "")
	tb := renderedTable(t, x)
	if tb.MaxConns != poolcfg.DefaultProxyMaxConns || poolcfg.DefaultProxyMaxConns != 2144 {
		t.Errorf("ceiling %d, want 2,144 where the node file gives none", tb.MaxConns)
	}
	x.a.cfg.ProxyMaxConns = 3000
	if tb := renderedTable(t, x); tb.MaxConns != 3000 {
		t.Errorf("ceiling %d, want the node file's 3,000", tb.MaxConns)
	}
	x.a.cfg.ProxyMaxConns = 0
	x.ensure(t)
	args := x.create(t, dashcfg.PgcapName)
	if flagValue(args, "--memory") != "464m" || flagValue(args, "-e") != "GOMEMLIMIT=232MiB" {
		t.Errorf("memory %q, environment %q", flagValue(args, "--memory"), flagValue(args, "-e"))
	}
	// Two descriptors a unit of the ceiling, the pool, a socket a slice, 64.
	if want := "nofile=" + strconv.Itoa(2*2144+48+1024+64); !slices.Contains(flagValues(args, "--ulimit"), want+":"+want[len("nofile="):]) {
		t.Errorf("limits %q, want %s", flagValues(args, "--ulimit"), want)
	}
	// The memory rule judges against the node's limit: 28 default slices fit.
	var all []Spec
	for i := range 28 {
		all = append(all, x.poolProject(i))
	}
	x.ensure(t, all...)
	if need, limit := proxyMemory(x.table(t)), int64(poolcfg.ProxyMemMB)<<20*8/10; need > limit {
		t.Errorf("28 slices need %d, above %d", need, limit)
	}
}

func TestTable_TwentyEightDefaultProjectsFitANodeWithBothLabels(t *testing.T) {
	ctx := context.Background()
	x := poolerFix(t, "studio.test")
	// The pooler's placement alone: the service classes sized for no project
	// (their pools, 32, join the ceiling and the terms alike).
	dashcfg.Limits.ProxyProjects = 0
	var all []Spec
	for i := range 29 {
		all = append(all, x.poolProject(i))
	}
	x.ensure(t, all[:28]...)
	tb := x.table(t)
	if c, k, r := tb.Terms(); c+k+r != 2176 || tb.MaxConns != 2176 {
		t.Errorf("terms %d+%d+%d against %d, want 2,176 at the default ceiling and the service pools", c, k, r, tb.MaxConns)
	}
	if err := x.a.AttachProxy(ctx, all[28]); err == nil || !strings.Contains(err.Error(), "max_conns") {
		t.Errorf("a 29th: %v, want the ceiling's refusal", err)
	}
	// A pooler-only node: 28 × 72 and the pool of 48.
	y := poolerFix(t, "")
	var only []Spec
	for i := range 28 {
		only = append(only, y.poolProject(i))
	}
	y.ensure(t, only...)
	if c, k, r := y.table(t).Terms(); c+k+r != 2064 {
		t.Errorf("a pooler-only node's terms %d, want 2,064", c+k+r)
	}
	// Control: the merged fixed term and ceiling (112 and 2,128) hold 27.
	z := poolerFix(t, "studio.test")
	z.a.cfg.ProxyMaxConns = 2128
	var some []Spec
	for i := range 28 {
		some = append(some, z.poolProject(i))
	}
	z.ensure(t, some[:27]...)
	if err := z.a.AttachProxy(ctx, some[27]); err == nil {
		t.Error("control: at 2,128 the 28th is attached")
	}
}

func TestTable_TermsAboveTheCeilingRefused(t *testing.T) {
	ctx := context.Background()
	x := poolerFix(t, "")
	x.a.cfg.ProxyMaxConns = 48 + 72 + 71
	a, b := x.poolProject(0), x.poolProject(1)
	if err := x.a.AttachProxy(ctx, a); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(x.path)
	x.f.resetLog()
	if err := x.a.AttachProxy(ctx, b); err == nil || !strings.Contains(err.Error(), "max_conns") {
		t.Errorf("a pooler allowance past the ceiling: %v", err)
	}
	if after, _ := os.ReadFile(x.path); string(after) != string(before) || len(x.f.mutations()) != 0 {
		t.Errorf("the refusal changed something: %q", x.f.mutations())
	}
	// Control: one connection more.
	x.a.cfg.ProxyMaxConns++
	if err := x.a.EnsureProxy(ctx, listed([]Spec{a})); err != nil {
		t.Fatal(err)
	}
	if err := x.a.AttachProxy(ctx, b); err != nil {
		t.Errorf("control: %v", err)
	}
}

func TestAttachProxy_RendersTheSpecificationsAllowance(t *testing.T) {
	ctx := context.Background()
	x := poolerFix(t, "")
	a, b := x.poolProject(0), x.poolProject(1)
	for _, s := range []Spec{a, b} {
		if err := x.a.AttachProxy(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if x.slices(t) != `{"0":{"pooler":70},"1":{"pooler":70}}` {
		t.Fatalf("slices %s", x.slices(t))
	}
	a.PoolerAllowance = 40
	x.f.resetLog()
	if err := x.a.AttachProxy(ctx, a); err != nil {
		t.Fatal(err)
	}
	if x.slices(t) != `{"0":{"pooler":40},"1":{"pooler":70}}` {
		t.Errorf("after the second call: slices %s", x.slices(t))
	}
	if m := x.f.mutations(); len(m) != 0 {
		t.Errorf("the second call changed the container or a network: %q", m)
	}
}

func TestProxyWanted_PoolerNodeWithoutStudioDomainGetsTheProxy(t *testing.T) {
	ctx := context.Background()
	x := poolerFix(t, "")
	s, gone := x.poolProject(2), x.poolProject(3)
	if err := x.a.AttachProxy(ctx, gone); err != nil {
		t.Fatal(err)
	}
	x.ensure(t, s, gone)
	if c := x.ctr(); c == nil || c.Nets["proj-"+s.Ref] != x.addr(2) {
		t.Fatalf("the proxy is not at host 4 of slice 2: %+v", c)
	}
	if err := x.a.DetachProxy(ctx, gone.Ref); err != nil {
		t.Fatal(err)
	}
	if x.slices(t) != `{"2":{"pooler":70}}` {
		t.Errorf("slices %s after the detach", x.slices(t))
	}
	if _, on := x.ctr().Nets["proj-"+gone.Ref]; on {
		t.Error("the detach left the proxy on the network")
	}
	confs, err := x.a.existing(ctx, dashcfg.PgcapName)
	if err != nil || len(confs) != 1 {
		t.Fatal(err)
	}
	if why := x.a.memberViolation(confs[0], s.Ref, 2); why != "" {
		t.Errorf("the member rule refuses the proxy at its address: %s", why)
	}
	if err := x.a.checkPlatformMembers(ctx); err != nil {
		t.Errorf("platform-members: %v", err)
	}
	nets, err := dockerNetworks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.a.checkProjectAddresses(ctx, nets); err != nil {
		t.Errorf("project-addresses: %v", err)
	}
}

func TestGate_ProxyRefusedOnANodeWithNeither(t *testing.T) {
	ctx := context.Background()
	x := poolerFix(t, "")
	s := x.poolProject(4)
	x.ensure(t, s)
	confs, err := x.a.existing(ctx, dashcfg.PgcapName)
	if err != nil || len(confs) != 1 {
		t.Fatal(err)
	}
	if why := x.a.memberViolation(confs[0], s.Ref, 4); why != "" {
		t.Fatalf("control: with the label: %s", why)
	}
	x.a.cfg.PoolerLabel = ""
	if why := x.a.memberViolation(confs[0], s.Ref, 4); !strings.Contains(why, dashcfg.PgcapName) {
		t.Errorf("neither label: %q, want the proxy refused", why)
	}
	if err := x.a.checkPlatformMembers(ctx); err == nil || !strings.Contains(err.Error(), dashcfg.PgcapName) {
		t.Errorf("platform-members on a node with neither: %v", err)
	}
}

func TestProxyLabel_UnchangedWithoutPoolerLabel(t *testing.T) {
	x := newProxyFix(t, "studio.test")
	x.ensure(t)
	c := x.ctr()
	conf := c.Labels[labelConfig]
	args := x.create(t, dashcfg.PgcapName)
	if flagValue(args, "--memory") != "640m" || !slices.Contains(flagValues(args, "--ulimit"), "nofile=5048:5048") {
		t.Errorf("a dashboard node's proxy: memory %q, limits %q", flagValue(args, "--memory"), flagValues(args, "--ulimit"))
	}
	if got := proxyShape(mustTable(t, x)); got != `listen=`+x.ad.Pgcap.String()+` block=10.213.0.0/16 slice_prefix=26 max_conns=924 class="meta" port_base=`+
		strconv.Itoa(x.ad.MetaPortLo)+` peers=[`+x.ad.PgMeta0.String()+` `+x.ad.PgMeta1.String()+`] refusals_max=32 copy_buf=65536 sock_buf=32768 class="realtime" port_base=28192 peers=[10.212.0.9] refusals_max=16 copy_buf=16384 sock_buf=16384 class="storage" port_base=32288 peers=[10.212.0.10] refusals_max=16 copy_buf=16384 sock_buf=16384` {
		t.Errorf("shape %s", got)
	}
	x.f.resetLog()
	x.ensure(t)
	if slices.Contains(x.events(), "create") || x.ctr().Labels[labelConfig] != conf {
		t.Errorf("a second ensure re-created the proxy: %q", x.events())
	}
	// Control: the label re-creates it once.
	x.a.cfg.PoolerLabel = "db"
	x.f.resetLog()
	x.ensure(t)
	if !slices.Contains(x.events(), "create") {
		t.Error("control: the label does not re-create the proxy")
	}
}

func TestRemoveDashboard_KeepsTheProxyOnAPoolerNode(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, domain, label string
		removed             []string
		table               bool
	}{
		{"a pooler label alone", "", "db", []string{dashcfg.StudioName, dashcfg.PgMeta0Name, dashcfg.PgMeta1Name}, true},
		{"neither", "", "", []string{dashcfg.StudioName, dashcfg.PgMeta0Name, dashcfg.PgMeta1Name, dashcfg.PgcapName}, false},
		{"both", "studio.test", "db", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := poolerFix(t, "studio.test")
			if err := x.a.EnsureDashboard(ctx); err != nil {
				t.Fatal(err)
			}
			s := x.poolProject(1)
			x.ensure(t, s)
			x.a.cfg.StudioDomain, x.a.cfg.PoolerLabel = c.domain, c.label
			ids := map[string]string{}
			x.f.mu.Lock()
			for name, k := range x.f.ctrs {
				ids[k.ID] = name
			}
			x.f.mu.Unlock()
			x.f.resetLog()
			if err := x.a.RemoveDashboard(ctx); err != nil {
				t.Fatal(err)
			}
			var removed []string
			for _, a := range x.f.argv("rm") {
				removed = append(removed, ids[a[len(a)-1]])
			}
			slices.Sort(removed)
			want := slices.Sorted(slices.Values(c.removed))
			if !slices.Equal(removed, want) {
				t.Errorf("removed %q, want %q", removed, want)
			}
			if _, err := os.Lstat(x.path); (err == nil) != c.table {
				t.Errorf("the table there: %v, want %v", err == nil, c.table)
			}
			if p := x.ctr(); c.table && (p == nil || p.Nets["proj-"+s.Ref] != x.addr(1)) {
				t.Errorf("the proxy or its attachment is gone: %+v", p)
			}
		})
	}
}

func TestNodeCheck_ProxyRowsWhereTheProxyIsWanted(t *testing.T) {
	ctx := context.Background()
	a, f := goodNode(t)
	a.cfg.PoolerLabel = "db"
	all := rows(t, a)
	if r, ok := all[rowProxy]; !ok || r.OK || Blocking(r) || !strings.Contains(r.Detail, "absent") {
		t.Errorf("a pooler node without its proxy: row proxy %+v (present %v)", r, ok)
	}
	if r, ok := all[rowProxyNetworks]; !ok || !r.OK {
		t.Errorf("a pooler node: row proxy-networks %+v (present %v)", r, ok)
	}
	ad := dashcfg.Static(a.cfg)
	f.ctr(fakeCtr{Name: dashcfg.PgcapName, Running: true, CapDrop: []string{"ALL"}, Labels: map[string]string{labelRole: "pgcap"},
		Sysctls: noForward(), Nets: map[string]string{platformNet: ad.Pgcap.String()}})
	if err := a.checkPlatformMembers(ctx); err != nil {
		t.Errorf("platform-members with the proxy: %v", err)
	}
	f.ctr(fakeCtr{Name: dashcfg.StudioName, Running: true, CapDrop: []string{"ALL"}, Labels: map[string]string{labelRole: "studio"},
		Nets: map[string]string{platformNet: ad.Studio.String()}})
	if err := a.checkPlatformMembers(ctx); err == nil || !strings.Contains(err.Error(), dashcfg.StudioName) {
		t.Errorf("sp-studio on a pooler node without a studio domain: %v, want a foreign member", err)
	}
	// Neither label: no proxy row, as merged.
	a.cfg.PoolerLabel = ""
	all = rows(t, a)
	for _, n := range []string{rowProxy, rowProxyNetworks} {
		if _, ok := all[n]; ok {
			t.Errorf("a node with neither has the row %s", n)
		}
	}
}

func TestAttachProxy_OnANodeWithoutAStudioDomainUsesTheStaticAddress(t *testing.T) {
	ctx := context.Background()
	x := poolerFix(t, "")
	s := x.poolProject(0)
	if err := x.a.AttachProxy(ctx, s); err != nil {
		t.Fatal(err)
	}
	args := x.create(t, dashcfg.PgcapName)
	if flagValue(args, "--ip") != dashcfg.Static(x.a.cfg).Pgcap.String() || flagValue(args, "--memory") != "464m" {
		t.Errorf("address %q, memory %q", flagValue(args, "--ip"), flagValue(args, "--memory"))
	}
	sysctls := flagValues(args, "--sysctl")
	for i := 1; i < len(dashcfg.NoForwardArgs()); i += 2 {
		if !slices.Contains(sysctls, dashcfg.NoForwardArgs()[i]) {
			t.Errorf("setting %s missing: %q", dashcfg.NoForwardArgs()[i], sysctls)
		}
	}
	if x.ctr().Labels[labelRole] != "pgcap" {
		t.Errorf("labels %v", x.ctr().Labels)
	}
	// A configuration that gives the proxy no address: the reason, nothing made.
	y := poolerFix(t, "")
	y.a.cfg.GatewayIP = dashcfg.Static(y.a.cfg).Pgcap.String()
	y.f.resetLog()
	err := y.a.AttachProxy(ctx, y.poolProject(0))
	if err == nil || !strings.Contains(err.Error(), "no address") || len(y.f.mutations()) != 0 {
		t.Errorf("no address: %v, calls %q", err, y.f.mutations())
	}
	if _, err := os.Lstat(y.path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a table was written: %v", err)
	}
}

func TestSliceQuarantine_CoversThePoolersCacheLifetime(t *testing.T) {
	if hold := time.Duration(dashcfg.Limits.SliceHoldSecs) * time.Second; hold < poolcfg.SliceHold || poolcfg.SliceHold <= 24*time.Hour {
		t.Errorf("the slice hold %v against the pooler's %v, which must be above its 24 h caches", hold, poolcfg.SliceHold)
	}
}

// A pooler, its database, the proxy or Studio that is down does not make the
// node not contained (that would keep the pooler down); the containment rows do.
func TestBlocking_ServicesOfBothSidesAreReportedNotBlocking(t *testing.T) {
	for _, n := range []string{rowPooler, rowPlatformDB, rowProxy, rowProcessVisibility, dashcfg.StudioName, dashcfg.PgMeta0Name} {
		if Blocking(nodecfg.CheckResult{Name: n, Detail: "down"}) {
			t.Errorf("a failing row %s blocks", n)
		}
	}
	for _, n := range []string{"platform-members", rowProxyNetworks, "project-addresses"} {
		if !Blocking(nodecfg.CheckResult{Name: n, Detail: "x"}) {
			t.Errorf("control: a failing row %s does not block", n)
		}
	}
}
