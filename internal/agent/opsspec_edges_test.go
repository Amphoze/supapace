package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

// ioSysfs lays out sysfs under the agent's root for a disk <major>:0 with a
// partition <major>:3, as the kernel does: the partition's directory inside
// the disk's, /sys/dev/block/<major:minor> a link to either. What each `dev`
// file holds is the caller's ("" writes none).
func ioSysfs(t *testing.T, a *Agent, major string, diskDev string) {
	t.Helper()
	disk := a.host("/sys/devices/test/disk" + major)
	mkdirs(t, filepath.Join(disk, "p3"), a.host("/sys/dev/block"))
	files := map[string]string{filepath.Join(disk, "p3", "dev"): major + ":3\n", filepath.Join(disk, "p3", "partition"): "3\n"}
	if diskDev != "" {
		files[filepath.Join(disk, "dev")] = diskDev
	}
	for p, v := range files {
		if err := os.WriteFile(p, []byte(v), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{major + ":0": "../../devices/test/disk" + major, major + ":3": "../../devices/test/disk" + major + "/p3"} {
		if err := os.Symlink(to, filepath.Join(a.host("/sys/dev/block"), link)); err != nil {
			t.Fatal(err)
		}
	}
}

// The partition's disk is read from sysfs under the agent's own root: a
// device number no host has is resolved there and nowhere else.
func TestApplyIOLimits_ThePartitionIsLookedUpUnderTheAgentsRoot(t *testing.T) {
	a, f, s := newTestAgent(t)
	pg, _ := tenants(a, f, s)
	pg.ID = strings.Repeat("56", 32)
	path := ioCgroup(t, a, pg, false)
	ioSysfs(t, a, "4000", "4000:0\n")
	t.Cleanup(swap(&statDev, func(string) (uint64, error) { return 4000<<8 | 3, nil }))
	s.IO = testIO
	if err := a.ApplyIOLimits(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if got := string(clRead(t, path)); !strings.HasPrefix(got, "4000:0 ") {
		t.Fatalf("io.max %q, want the disk's line", got)
	}
}

// A partition whose disk cannot be read, and a sysfs entry that cannot be
// examined, are errors: no limit is written for a device that was not
// established.
func TestApplyIOLimits_AnUnreadableDeviceEntryWritesNothing(t *testing.T) {
	for name, arrange := range map[string]func(t *testing.T, a *Agent){
		"a partition without its disk's number": func(t *testing.T, a *Agent) { ioSysfs(t, a, "4001", "") },
		"an entry that is no directory": func(t *testing.T, a *Agent) {
			mkdirs(t, a.host("/sys/dev/block"))
			if err := os.WriteFile(a.host("/sys/dev/block/4001:3"), nil, 0o444); err != nil {
				t.Fatal(err)
			}
		},
	} {
		a, f, s := newTestAgent(t)
		pg, _ := tenants(a, f, s)
		pg.ID = strings.Repeat("78", 32)
		path := ioCgroup(t, a, pg, false)
		arrange(t, a)
		t.Cleanup(swap(&statDev, func(string) (uint64, error) { return 4001<<8 | 3, nil }))
		s.IO = testIO
		if err := a.ApplyIOLimits(context.Background(), s); err == nil {
			t.Errorf("%s: applied", name)
		}
		if b := clRead(t, path); len(b) != 0 {
			t.Errorf("%s: written %q", name, b)
		}
	}
}

// The first boot of a project with the outbound option has no network: a
// start that fails there keeps the container for its logs, as every failed
// start that is no refusal does, and the error does not speak of the
// outbound network.
func TestCluster_OutboundFirstBootStartFailureIsAsAnyOther(t *testing.T) {
	a, f, s, _ := clSetup(t)
	egressNet(a, f)
	s.Outbound = true
	f.failVerb["start"] = errors.New("docker start: exit status 1: Error response from daemon: OCI runtime error")
	err := a.EnsureCluster(context.Background(), s)
	if err == nil || errors.Is(err, ErrContainment) || strings.Contains(err.Error(), nodecfg.EgressNetwork) {
		t.Fatalf("a failed first-boot start: %v", err)
	}
	if c, _ := dockerInspectContainer(context.Background(), "pg-"+s.Ref); c == nil {
		t.Fatal("the first boot's container was removed after a failed start")
	}
}

// A project that is not stopped is judged as before the stop existed: no
// PostgREST is a failure, and so is a route that is stopped or draining.
func TestCheckHost_AProjectThatIsNotStoppedIsJudgedAsBefore(t *testing.T) {
	a, f, s, _ := clSetup(t)
	clToPhaseB(t, a, f, s)
	s.Keys, s.UserRoles = prKeys(t), []string{"authenticated"}
	ctx := context.Background()
	row := func() map[string]nodecfg.CheckResult {
		m := map[string]nodecfg.CheckResult{}
		for _, r := range a.CheckHost(ctx, s) {
			m[r.Name] = r
		}
		return m
	}
	if err := os.MkdirAll(filepath.Dir(prRoutePath(a)), 0o755); err != nil {
		t.Fatal(err)
	}
	// As a stop leaves it: no PostgREST, the route stopped.
	stopped := s
	stopped.Stopped = true
	r := a.RouteFor(stopped, "active")
	if _, err := a.SetRoute(ctx, s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	got := row()
	if got["rest-container"].OK || !strings.Contains(got["rest-container"].Detail, "absent") {
		t.Errorf("no PostgREST, not stopped: %+v", got["rest-container"])
	}
	if got["route"].OK || !strings.Contains(got["route"].Detail, "route stopped: requests answer 503") {
		t.Errorf("a stopped route, not stopped: %+v", got["route"])
	}
	// Control: the PostgREST made and the route active, both pass.
	if err := a.EnsurePostgREST(ctx, s); err != nil {
		t.Fatal(err)
	}
	r = a.RouteFor(s, "active")
	if _, err := a.SetRoute(ctx, s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	if got := row(); !got["rest-container"].OK || !got["route"].OK {
		t.Fatalf("control: %+v %+v", got["rest-container"], got["route"])
	}
	r.State = "draining"
	if _, err := a.SetRoute(ctx, s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	if got := row(); got["route"].OK || !strings.Contains(got["route"].Detail, "route draining: requests answer 503") {
		t.Errorf("a draining route, not stopped: %+v", got["route"])
	}
}

// The row forwarding holds every member of tenant-egress to the member rule:
// a container of the platform there fails it by name, created with the
// settings against forwarding or not; a cluster as an outbound start makes
// it never does, running, created and not started, or stopped.
func TestNodeCheck_OnlyClustersOnTheOutboundNetwork(t *testing.T) {
	a, f, s := fwdNode(t)
	egressNet(a, f)
	member := outboundCluster(a, f, prRef(15))
	pass := func(what string) {
		t.Helper()
		if r := rows(t, a)["forwarding"]; !r.OK {
			t.Fatalf("%s: %+v", what, r)
		}
	}
	pass("a running member")
	member.Running = false
	pass("a stopped member")
	member.Nets[nodecfg.EgressNetwork] = ""
	pass("a member created and not started")
	member.Running, member.Nets[nodecfg.EgressNetwork] = true, "10.212.10.9"

	for name, add := range map[string]func() *fakeCtr{
		"sp-gateway": func() *fakeCtr {
			g := f.ctrs["sp-gateway"]
			g.Nets[nodecfg.EgressNetwork] = "10.212.10.40"
			return g
		},
		dashcfg.PgcapName: func() *fakeCtr {
			p := proxyCtr(a, f, s)
			p.Nets[nodecfg.EgressNetwork] = "10.212.10.41"
			return p
		},
		poolcfg.PlatformDBName: func() *fakeCtr {
			return f.ctr(fakeCtr{Name: poolcfg.PlatformDBName, Running: true, Restart: "unless-stopped", CapDrop: []string{"ALL"},
				Sysctls: noForward(), Labels: map[string]string{"supapace.role": pdbRole},
				Nets: map[string]string{"platform": poolcfg.Static(a.cfg).PlatformDB.String(), nodecfg.EgressNetwork: "10.212.10.42"}})
		},
		"task-" + s.Ref + "-prevalidate": func() *fakeCtr {
			return f.ctr(fakeCtr{Name: "task-" + s.Ref + "-prevalidate", Running: true, CapDrop: []string{"ALL"}, Sysctls: noForward(),
				Labels: map[string]string{"supapace.role": "task", "supapace.ref": s.Ref},
				Nets:   map[string]string{nodecfg.EgressNetwork: "10.212.10.43"}})
		},
		"postgrest-" + s.Ref: func() *fakeCtr {
			p := f.ctrs["postgrest-"+s.Ref]
			p.Nets[nodecfg.EgressNetwork] = "10.212.10.44"
			return p
		},
	} {
		c := add()
		r := rows(t, a)["forwarding"]
		if r.OK || !Blocking(r) || !strings.Contains(r.Detail, name+" is on it, and it is no cluster") {
			t.Errorf("%s on tenant-egress: %+v", name, r)
		}
		delete(c.Nets, nodecfg.EgressNetwork)
		if c.Name == dashcfg.PgcapName || c.Name == poolcfg.PlatformDBName || strings.HasPrefix(c.Name, "task-") {
			delete(f.ctrs, c.Name)
		}
		pass("after " + name + " left")
	}
}

// The start gate of every project refuses the platform database on
// tenant-egress: it is a member of the platform network, which every gate
// reads.
func TestGate_ThePlatformDatabaseNeverOnTheOutboundNetwork(t *testing.T) {
	for _, outbound := range []bool{false, true} {
		a, f, s := newTestAgent(t)
		healthy(a, f, s)
		pg, _ := tenants(a, f, s)
		egressNet(a, f)
		if outbound {
			s.Outbound = true
			pg.Sysctls, pg.Nets[nodecfg.EgressNetwork] = noForward(), "10.212.10.2"
		}
		db := f.ctr(fakeCtr{Name: poolcfg.PlatformDBName, Running: true, Restart: "unless-stopped", CapDrop: []string{"ALL"},
			Sysctls: noForward(), Labels: map[string]string{"supapace.role": pdbRole},
			Nets: map[string]string{"platform": poolcfg.Static(a.cfg).PlatformDB.String()}})
		ctx := context.Background()
		if err := a.CheckContainment(ctx, s); err != nil {
			t.Fatalf("control (outbound %v): %v", outbound, err)
		}
		db.Nets[nodecfg.EgressNetwork] = "10.212.10.42"
		for gate, check := range map[string]func(context.Context, Spec) error{"start": a.CheckContainment, "adoption": a.CheckAdopted} {
			err := check(ctx, s)
			wantContainment(t, err, gate)
			if errors.Is(err, ErrCheckIncomplete) || !strings.Contains(err.Error(), poolcfg.PlatformDBName+" is on it, and it is no cluster") {
				t.Errorf("outbound %v, %s: %v", outbound, gate, err)
			}
		}
	}
}
