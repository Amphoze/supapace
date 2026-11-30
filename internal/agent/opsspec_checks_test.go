package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
)

// No container of the platform is ever accepted on tenant-egress, by the
// gate of a project with the outbound option or without it: the gateway, the
// wire proxy at its own addresses, another project's PostgREST — each as the
// platform makes it, created with every setting against forwarding.
func TestGate_PlatformContainersNeverOnTheOutboundNetwork(t *testing.T) {
	for _, outbound := range []bool{false, true} {
		for name, attach := range map[string]func(a *Agent, f *fakeHost, s Spec) string{
			"the gateway": func(a *Agent, f *fakeHost, s Spec) string {
				g := f.ctrs["sp-gateway"]
				g.Sysctls, g.Nets[nodecfg.EgressNetwork] = noForward(), "10.212.10.30"
				return g.Name
			},
			"the wire proxy": func(a *Agent, f *fakeHost, s Spec) string {
				p := f.ctrs[dashcfg.PgcapName]
				p.Nets[nodecfg.EgressNetwork] = "10.212.10.31"
				return p.Name
			},
			"another project's PostgREST": func(a *Agent, f *fakeHost, s Spec) string {
				other := prRef(15)
				c := f.ctr(fakeCtr{Name: "postgrest-" + other, Running: true, CapDrop: []string{"ALL"}, Sysctls: noForward(),
					Labels: map[string]string{"supapace.role": "postgrest", "supapace.ref": other},
					Nets:   map[string]string{"platform": a.cfg.PlatformAddr(15).String(), nodecfg.EgressNetwork: "10.212.10.32"}})
				return c.Name
			},
		} {
			a, f, s := newTestAgent(t)
			a.cfg.StudioDomain = "studio.test"
			healthy(a, f, s)
			pg, _ := tenants(a, f, s)
			proxyCtr(a, f, s)
			egressNet(a, f)
			if outbound {
				s.Outbound = true
				pg.Sysctls, pg.Nets[nodecfg.EgressNetwork] = noForward(), "10.212.10.2"
			}
			ctx := context.Background()
			if err := a.CheckContainment(ctx, s); err != nil {
				t.Fatalf("control (outbound %v, %s): %v", outbound, name, err)
			}
			who := attach(a, f, s)
			for gate, check := range map[string]func(context.Context, Spec) error{"start": a.CheckContainment, "adoption": a.CheckAdopted} {
				err := check(ctx, s)
				wantContainment(t, err, name+" on tenant-egress, "+gate)
				if errors.Is(err, ErrCheckIncomplete) || !strings.Contains(err.Error(), who) || !strings.Contains(err.Error(), nodecfg.EgressNetwork) {
					t.Errorf("outbound %v, %s, %s: %v", outbound, name, gate, err)
				}
			}
		}
	}
}

// The device of io.max is the kernel's major:minor of the projects
// filesystem, also for a minor that does not fit eight bits (a late
// partition, a device-mapper volume on a large node).
func TestApplyIOLimits_DeviceNumberBeyondEightBits(t *testing.T) {
	a, f, s := newTestAgent(t)
	pg, _ := tenants(a, f, s)
	pg.ID = strings.Repeat("ef", 32)
	path := ioCgroup(t, a, pg, false)
	// The stat form of 259:74565 (minor 0x12345): low eight bits of the minor,
	// the major from bit 8, the rest of the minor from bit 20.
	const major, minor = 259, 0x12345
	t.Cleanup(swap(&statDev, func(string) (uint64, error) {
		return uint64(minor&0xff) | uint64(major)<<8 | uint64(minor&^0xff)<<12, nil
	}))
	s.IO = testIO
	if err := a.ApplyIOLimits(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if got := string(clRead(t, path)); !strings.HasPrefix(got, "259:74565 ") {
		t.Fatalf("io.max %q, want the line of 259:74565", got)
	}
}

// RED until the node check learns the rule: a member of tenant-egress that is
// no cluster fails the node check also when it was created with every
// setting against forwarding — the start gate of an outbound project refuses
// it, and a node on which no such project starts would otherwise never
// report it.
func TestNodeCheck_AStrangerOnTheOutboundNetworkFailsARow(t *testing.T) {
	a, f, _ := fwdNode(t)
	egressNet(a, f)
	f.ctr(fakeCtr{Name: "stranger", Running: true, CapDrop: []string{"ALL"}, Sysctls: noForward(), Labels: map[string]string{},
		Nets: map[string]string{nodecfg.EgressNetwork: "10.212.10.20"}})
	for _, r := range a.NodeCheck(context.Background()) {
		if !r.OK && Blocking(r) && strings.Contains(r.Detail, "stranger") {
			return
		}
	}
	t.Error("no blocking row names a hardened stranger on tenant-egress")
}

// RED until CheckHost learns the stop: a stopped project has no REST
// container and a route that says stopped — the state EnsurePostgREST and
// RouteFor give it — and its host rows say so without failing; a REST
// container that still runs, or a route still active, fails them.
func TestCheckHost_AStoppedProjectIsNotAFailure(t *testing.T) {
	a, f, s, _ := clSetup(t)
	clToPhaseB(t, a, f, s)
	s.Keys, s.UserRoles = prKeys(t), []string{"authenticated"}
	s.Stopped = true
	ctx := context.Background()
	if err := a.EnsurePostgREST(ctx, s); err != nil {
		t.Fatal(err)
	}
	r := a.RouteFor(s, "active")
	if err := os.MkdirAll(filepath.Dir(prRoutePath(a)), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetRoute(ctx, s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	for _, row := range a.CheckHost(ctx, s) {
		if (row.Name == "rest-container" || row.Name == "route") && !row.OK {
			t.Errorf("a stopped project as the agent leaves it: %s: %s", row.Name, row.Detail)
		}
	}
}

// RED until a failed start of an attached cluster removes it: the runtime
// gives an outbound cluster its address on tenant-egress at the start, not at
// the attach, so a full network fails `docker start`. The ensure fails,
// naming the network, and no created container stays behind recorded on both
// networks.
func TestCluster_OutboundStartOnAFullNetworkLeavesNothing(t *testing.T) {
	a, f, s, _ := clSetup(t)
	egressNet(a, f)
	s.Outbound = true
	clState(t, a, s, State{Epoch: s.Epoch, Generation: s.Generation, Phase: PhaseADone})
	f.failVerb["start"] = errStr("Error response from daemon: failed to set up container networking: " +
		"no available IPv4 addresses on this network's address pools: " + nodecfg.EgressNetwork)
	err := a.EnsureCluster(context.Background(), s)
	if err == nil || !strings.Contains(err.Error(), nodecfg.EgressNetwork) {
		t.Fatalf("a start on a full outbound network: %v", err)
	}
	if c, ok := f.ctrs["pg-"+s.Ref]; ok {
		t.Errorf("left behind after the failed start: running %v, networks %v", c.Running, c.Nets)
	}
}

// RED until the device is resolved: the kernel takes an io.max limit for a
// whole disk only and answers "no such device" for a partition's number, and
// the projects filesystem of an installed node is usually on a partition.
// The limit is written, and read back, for the partition's disk, as
// /sys/dev/block names it.
func TestApplyIOLimits_APartitionIsLimitedByItsDisk(t *testing.T) {
	a, f, s := newTestAgent(t)
	pg, _ := tenants(a, f, s)
	pg.ID = strings.Repeat("12", 32)
	path := ioCgroup(t, a, pg, true)
	// sysfs as the kernel lays it out: a partition's directory lies in its
	// disk's, and /sys/dev/block/<major:minor> links to either.
	disk := a.host("/sys/devices/test/disk0")
	mkdirs(t, filepath.Join(disk, "disk0p3"), a.host("/sys/dev/block"))
	for p, v := range map[string]string{
		filepath.Join(disk, "dev"):                  "259:0\n",
		filepath.Join(disk, "disk0p3", "dev"):       "259:3\n",
		filepath.Join(disk, "disk0p3", "partition"): "3\n",
	} {
		if err := os.WriteFile(p, []byte(v), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{"259:0": "../../devices/test/disk0", "259:3": "../../devices/test/disk0/disk0p3"} {
		if err := os.Symlink(to, filepath.Join(a.host("/sys/dev/block"), link)); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(swap(&statDev, func(string) (uint64, error) { return 259<<8 | 3, nil }))
	t.Cleanup(swap(&writeIOMax, func(p string, line []byte) error {
		if strings.HasPrefix(string(line), "259:3 ") {
			return errors.New("no such device") // the kernel's answer for a partition
		}
		return os.WriteFile(p, line, 0o644)
	}))
	s.IO = testIO
	ctx := context.Background()
	if err := a.ApplyIOLimits(ctx, s); err != nil {
		t.Fatalf("a projects filesystem on a partition: %v", err)
	}
	if got := string(clRead(t, path)); !strings.HasPrefix(got, "259:0 ") {
		t.Fatalf("io.max %q, want the disk's line", got)
	}
	if err := a.CheckIOLimits(ctx, s); err != nil {
		t.Fatalf("read back: %v", err)
	}
}

// The blocking assertion of a first start compares the cluster with the
// baseline of the specification's image version, as the create's arguments
// and the task containers do — never with the node's.
func TestCluster_AssertionUsesTheSpecsBaseline(t *testing.T) {
	a, _, s, _ := clSetup(t)
	imageFilesAt(t, a, specImage, "")
	second, err := clusterBaseline()
	if err != nil {
		t.Fatal(err)
	}
	second.Files.IncludeDir = "/etc/postgresql-custom/second.d"
	t.Cleanup(swap(&baselineFor, func(v string) (bootstrap.Baseline, error) {
		if v == "99.1" {
			return second, nil
		}
		return bootstrap.Baseline{}, errors.New("no baseline for " + v)
	}))
	var asserted []string
	inner := bootstrapAssert
	t.Cleanup(swap(&bootstrapAssert, func(ctx context.Context, c *pgx.Conn, want bootstrap.Baseline, conf []byte, names []string) ([]nodecfg.CheckResult, error) {
		asserted = append(asserted, want.Files.IncludeDir)
		return inner(ctx, c, want, conf, names)
	}))
	s.Image, s.ImageVersion = specImage, "99.1"
	clState(t, a, s, State{Epoch: s.Epoch, Generation: s.Generation, Phase: PhaseADone})
	if err := a.EnsureCluster(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if len(asserted) != 1 || asserted[0] != second.Files.IncludeDir {
		t.Fatalf("the first start asserted against %q, want the baseline of the spec's version", asserted)
	}
}

// A member of tenant-egress is a cluster by its whole name: the prefix alone,
// or a ref-shaped name without it, is not one, whatever its labels say.
func TestGate_OutboundMemberIsNamedForARef(t *testing.T) {
	for _, name := range []string{"pg-notaref", "pg-" + strings.ToUpper(prRef(16)), prRef(16)} {
		a, f, s := newTestAgent(t)
		healthy(a, f, s)
		pg, _ := tenants(a, f, s)
		egressNet(a, f)
		s.Outbound = true
		pg.Sysctls, pg.Nets[nodecfg.EgressNetwork] = noForward(), "10.212.10.2"
		if err := a.CheckContainment(context.Background(), s); err != nil {
			t.Fatalf("control: %v", err)
		}
		ref := strings.TrimPrefix(name, "pg-")
		f.ctr(fakeCtr{Name: name, Running: true, CapDrop: []string{"ALL"}, Sysctls: noForward(),
			Labels: map[string]string{"supapace.role": "cluster", "supapace.ref": ref},
			Nets:   map[string]string{nodecfg.EgressNetwork: "10.212.10.9"}})
		err := a.CheckContainment(context.Background(), s)
		wantContainment(t, err, name)
		if !strings.Contains(err.Error(), name+" is on it, and it is no cluster") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The cgroup directory is found from the runtime's full container id only: an
// id of any other form names no directory, wherever it would point.
func TestApplyIOLimits_AnIDThatIsNoFullIDNamesNoDirectory(t *testing.T) {
	a, f, s := newTestAgent(t)
	pg, _ := tenants(a, f, s)
	pg.ID = "../../../../elsewhere"
	elsewhere := a.host("/sys/fs/cgroup/docker/" + pg.ID)
	mkdirs(t, elsewhere)
	if err := os.WriteFile(filepath.Join(elsewhere, "io.max"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(swap(&statDev, func(string) (uint64, error) { return 7<<8 | 3, nil }))
	s.IO = testIO
	err := a.ApplyIOLimits(context.Background(), s)
	if err == nil || !strings.Contains(err.Error(), "no container to limit") {
		t.Fatalf("an id that is no full id: %v", err)
	}
	if b := clRead(t, filepath.Join(elsewhere, "io.max")); len(b) != 0 {
		t.Fatalf("written outside the cgroup tree: %q", b)
	}
}

// A gateway of another configuration is the next ensure's to make again and
// is not judged by the row forwarding — unless it is on tenant-egress:
// whatever is there is judged, whatever its label.
func TestNodeCheck_ForwardingJudgesAnyGatewayOnTheOutboundNetwork(t *testing.T) {
	a, f, _ := fwdNode(t)
	egressNet(a, f)
	g := f.ctrs["sp-gateway"]
	g.Labels["supapace.config"] = "another"
	delete(g.Sysctls, "net.ipv4.ip_forward")
	if r := rows(t, a)["forwarding"]; !r.OK {
		t.Fatalf("control: a gateway of another configuration, on its own two networks: %+v", r)
	}
	g.Nets[nodecfg.EgressNetwork] = "10.212.10.40"
	if r := rows(t, a)["forwarding"]; r.OK || !Blocking(r) || !strings.Contains(r.Detail, "sp-gateway") {
		t.Fatalf("the same gateway on tenant-egress: %+v", r)
	}
}

// A link where the cgroup directory would be is no cgroup directory: the
// limit is never written through it.
func TestApplyIOLimits_ALinkIsNoCgroupDirectory(t *testing.T) {
	a, f, s := newTestAgent(t)
	pg, _ := tenants(a, f, s)
	pg.ID = strings.Repeat("34", 32)
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	mkdirs(t, elsewhere, a.host("/sys/fs/cgroup/docker"))
	if err := os.WriteFile(filepath.Join(elsewhere, "io.max"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, a.host("/sys/fs/cgroup/docker/"+pg.ID)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(swap(&statDev, func(string) (uint64, error) { return 7<<8 | 3, nil }))
	s.IO = testIO
	err := a.ApplyIOLimits(context.Background(), s)
	if err == nil || !strings.Contains(err.Error(), "no cgroup directory") {
		t.Fatalf("a link at the cgroup directory's place: %v", err)
	}
	if b := clRead(t, filepath.Join(elsewhere, "io.max")); len(b) != 0 {
		t.Fatalf("written through the link: %q", b)
	}
}
