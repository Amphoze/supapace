package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// On a node without a pooler label the platform database is made once a
// shared service is in use, with the two service registries beside the
// pooler's: each its role and database, its own connection limit and a
// verifier of its own derived secret. Control: without a service in use
// nothing is made.
func TestPlatformDB_OnAServiceNode(t *testing.T) {
	a, f, pf, _ := pdbNode(t)
	a.cfg.PoolerLabel = ""
	ctx := context.Background()
	f.resetLog()
	if err := a.ensurePlatformDB(ctx, false); err != nil || len(f.argv("run", "-d", "--name", poolcfg.PlatformDBName)) != 0 {
		t.Fatalf("control, no service: %v, runs %q", err, f.argv("run"))
	}
	if r := a.CheckPlatformDB(ctx); len(r) != 0 {
		t.Errorf("control, no service: rows %+v", r)
	}
	if err := a.ensurePlatformDB(ctx, true); err != nil {
		t.Fatal(err)
	}
	if n := len(f.argv("run", "-d", "--name", poolcfg.PlatformDBName)); n != 1 {
		t.Fatalf("a service in use: %d runs", n)
	}
	if !hasPair(f.argv("run", "-d", "--name", poolcfg.PlatformDBName)[0], "-c", "max_connections=64") {
		t.Error("max_connections is not 64")
	}
	regs := pf.regs[len(pf.regs)-1]
	type want struct {
		db    string
		limit int
	}
	got := map[string]want{}
	verifiers := map[string]bool{}
	for _, r := range regs {
		got[r.role] = want{r.db, r.limit}
		if !verifierRE.MatchString(r.verifier) {
			t.Errorf("%s: %q is no verifier", r.role, r.verifier)
		}
		verifiers[r.verifier] = true
	}
	if len(regs) != 3 || got["supavisor_meta"] != (want{"supavisor", 30}) || got["realtime_meta"] != (want{"realtime", 10}) ||
		got["storage_meta"] != (want{"storage", 10}) || len(verifiers) != 3 {
		t.Errorf("registries %+v", regs)
	}
	// The registries' passwords are the derived secrets the services are given.
	for _, r := range regs[1:] {
		pw, err := a.svcSecret("registry." + r.db)
		if err != nil || !scramMatches(r.verifier, pw) {
			t.Errorf("%s: the verifier is not of registry.%s (%v)", r.role, r.db, err)
		}
	}
	// The round says so from its list; the row reads it from the env files.
	x := newSvcFix(t)
	x.a.cfg.PoolerLabel = ""
	x.f.resetLog()
	called := 0
	t.Cleanup(swap(&pdbProvision, func(context.Context, string, []pdbRegistry) error { called++; return nil }))
	x.ensureSvc(t, x.project(3))
	if len(x.f.argv("run", "-d", "--name", poolcfg.PlatformDBName)) != 0 {
		t.Error("the round made the platform database with no service in use")
	}
	if !x.a.svcInUse() && len(x.a.CheckPlatformDB(ctx)) != 0 {
		t.Error("a platform-db row with no service in use")
	}
}

// Each service registry has exactly one network access line: its role, to its
// database alone, from its service's static address alone; Realtime's has one
// more, over the socket for the agent alone (its registry read).
func TestPDB_OneAccessLinePerRegistry(t *testing.T) {
	a, _, _, ad := pdbNode(t)
	if err := a.EnsurePlatformDB(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(pdbDirOf(a), "etc", "pg_hba.conf"))
	if err != nil {
		t.Fatal(err)
	}
	sa := svccfg.Static(a.cfg)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	for _, w := range []struct{ role, db, addr string }{{"realtime_meta", "realtime", sa.Realtime.String()}, {"storage_meta", "storage", sa.Storage.String()}} {
		var mine []string
		for _, l := range lines {
			if strings.Contains(l, w.role) || strings.Contains(l, " "+w.db+" ") {
				mine = append(mine, l)
			}
		}
		want := []string{"host " + w.db + " " + w.role + " " + w.addr + "/32 scram-sha-256"}
		if w.db == "realtime" {
			want = append([]string{"local realtime realtime_meta peer map=agent"}, want...)
		}
		if !slices.Equal(mine, want) {
			t.Errorf("%s: lines %q, want only %q", w.role, mine, want)
		}
	}
	// Control: the pooler's line is as before, from the pooler's address.
	if !slices.Contains(lines, "host supavisor supavisor_meta "+ad.Pooler.String()+"/32 scram-sha-256") {
		t.Errorf("the pooler's line is gone: %q", lines)
	}
	// A configuration whose service address cannot be stated has no line for it.
	a.cfg.GatewayIP = sa.Realtime.String()
	if regs := svcRegistries(a.cfg); len(regs) != 1 || regs[0].role != "storage_meta" {
		t.Errorf("registries without Realtime's address: %+v", regs)
	}
}

// Only sp-storage and sp-realtime may hold their platform addresses, on every
// node: another holder refuses the start; the owner there passes.
func TestGate_ForeignHolderOfAServiceAddressRefuses(t *testing.T) {
	for _, label := range []string{"", "db"} {
		a, f, s := newTestAgent(t)
		a.cfg.PoolerLabel = label
		healthy(a, f, s)
		tenants(a, f, s)
		ctx := context.Background()
		sa := svccfg.Static(a.cfg)
		for _, m := range []struct{ name, addr string }{{svccfg.StorageName, sa.Storage.String()}, {svccfg.RealtimeName, sa.Realtime.String()}} {
			f.ctr(fakeCtr{Name: "squatter", Running: true, CapDrop: []string{"ALL"}, Nets: map[string]string{"platform": m.addr}})
			err := a.CheckAdopted(ctx, s)
			wantContainment(t, err, "another name at "+m.addr)
			if errors.Is(err, ErrCheckIncomplete) || !strings.Contains(err.Error(), "squatter holds "+m.addr) || !strings.Contains(err.Error(), m.name) {
				t.Errorf("label %q: %v, want a finding naming the holder, the address and %s", label, err, m.name)
			}
			delete(f.ctrs, "squatter")
			f.ctr(fakeCtr{Name: m.name, Running: true, CapDrop: []string{"ALL"}, Nets: map[string]string{"platform": m.addr}})
			if err := a.CheckAdopted(ctx, s); err != nil {
				t.Errorf("label %q: %s at %s refused: %v", label, m.name, m.addr, err)
			}
			delete(f.ctrs, m.name)
		}
	}
}

// platform-members accepts sp-platform-db, sp-storage and sp-realtime by
// name, static address and role label on a node without a pooler label or a
// dashboard, the store unread; at another address or with another label
// each is a blocking failure.
func TestNodeCheck_ServiceMembersAcceptedWithoutTheStore(t *testing.T) {
	a, f := goodNode(t)
	sa, pa := svccfg.Static(a.cfg), poolcfg.Static(a.cfg)
	members := []struct{ name, role, addr string }{
		{poolcfg.PlatformDBName, pdbRole, pa.PlatformDB.String()}, {svccfg.StorageName, "storage", sa.Storage.String()},
		{svccfg.RealtimeName, "realtime", sa.Realtime.String()}}
	for _, m := range members {
		f.ctr(fakeCtr{Name: m.name, Running: true, Restart: "unless-stopped", CapDrop: []string{"ALL"},
			Labels: map[string]string{labelRole: m.role}, Nets: map[string]string{"platform": m.addr}})
	}
	if r := rows(t, a)["platform-members"]; !r.OK {
		t.Fatalf("the three at their addresses: %+v", r)
	}
	for _, m := range members[1:] {
		c := f.ctrs[m.name]
		c.Nets["platform"] = pa.Pooler.String()
		if r := rows(t, a)["platform-members"]; r.OK || !Blocking(r) || !strings.Contains(r.Detail, m.name) {
			t.Errorf("%s at another address: %+v", m.name, r)
		}
		c.Nets["platform"] = m.addr
		c.Labels[labelRole] = "postgrest"
		if r := rows(t, a)["platform-members"]; r.OK || !Blocking(r) || !strings.Contains(r.Detail, m.name) {
			t.Errorf("%s with another label: %+v", m.name, r)
		}
		c.Labels[labelRole] = m.role
	}
	// The service rows do not block.
	for _, n := range []string{rowSvcStorage, rowSvcRealtime} {
		if r := rows(t, a)[n]; r.Name == "" || Blocking(r) {
			t.Errorf("row %s: %+v, want present and not blocking", n, r)
		}
	}
	// A crashed shared service fails its row, which does not block: the node
	// stays contained.
	f.ctrs[svccfg.StorageName].Running = false
	for name, r := range rows(t, a) {
		if Blocking(r) && (strings.Contains(r.Detail, svccfg.StorageName) || name == rowSvcStorage) {
			t.Errorf("a stopped sp-storage: row %s blocks: %s", name, r.Detail)
		}
	}
	if r := rows(t, a)[rowSvcStorage]; r.OK {
		t.Errorf("a stopped sp-storage: its row passes")
	}
	// A shared container on a project network is a containment failure,
	// through the member rows.
	f.ctrs[svccfg.StorageName].Running = true
	f.ctrs[svccfg.StorageName].Nets[networkName(testRef)] = "10.213.3.140"
	blocked := false
	for _, r := range rows(t, a) {
		blocked = blocked || (Blocking(r) && strings.Contains(r.Detail, svccfg.StorageName))
	}
	if !blocked {
		t.Error("sp-storage on a project network: no blocking row names it")
	}
}

// On a node that is not contained no shared container is started: a
// stopped one stays stopped, an absent one is not made, and the round is
// refused whole. Control: once contained the round starts it.
func TestSvcContainers_NotStartedWhileNotContained(t *testing.T) {
	x := newSvcFix(t)
	x.ensureSvc(t, withStorage(x.project(3)))
	x.f.ctrs[svccfg.StorageName].Running = false
	x.a.SetContainmentFailed(true)
	x.f.resetLog()
	if err := x.a.EnsureServices(context.Background(), listed([]Spec{withStorage(x.spec(3))})); !errors.Is(err, ErrContainment) {
		t.Errorf("not contained: %v", err)
	}
	for _, m := range x.f.mutations() {
		if strings.Contains(m, svccfg.StorageName) {
			t.Errorf("not contained: %q", m)
		}
	}
	if err := x.a.ensureSvcContainer(context.Background(), mustDef(t, x)); err == nil || x.f.ctrs[svccfg.StorageName].Running {
		t.Errorf("the frame on an uncontained node: %v", err)
	}
	x.a.SetContainmentFailed(false)
	x.ensureSvc(t, withStorage(x.spec(3)))
	if c := x.f.ctrs[svccfg.StorageName]; c == nil || !c.Running {
		t.Error("control: contained again, sp-storage not started")
	}
}

// scramMatches: v is the SCRAM-SHA-256 verifier of password pw (its salt
// taken from v).
func scramMatches(v, pw string) bool {
	rest, ok := strings.CutPrefix(v, "SCRAM-SHA-256$4096:")
	salt, _, ok2 := strings.Cut(rest, "$")
	b, err := base64.StdEncoding.DecodeString(salt)
	if !ok || !ok2 || err != nil {
		return false
	}
	w, err := pgsock.ScramVerifier(pw, b)
	return err == nil && w == v
}

func mustDef(t *testing.T, x *svcFix) svcContainer {
	t.Helper()
	def, err := sharedSvcs[0].container(x.a, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return def
}
