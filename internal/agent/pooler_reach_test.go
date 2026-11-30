//go:build reach

package agent

// The pooler against a real Docker and its pinned image on a bare node
// started with the pooler's image, as root (make node-proof PKG=internal/agent
// RUN='TestNode_Pooler' with POOLER=1 on node-bare).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nft"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/nsdial"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/testdocker"
	"github.com/jackc/pgx/v5"
)

const poolerTestPrefix = "sp-test-poolerport-"

// poolerOnNode is pdbOnNode with sp-pooler ensured by EnsurePooler alone:
// the gateway's certificate and the zone's pair are issued here (a bare
// node has had no init). Everything is removed at cleanup.
func poolerOnNode(t *testing.T) (*Agent, poolcfg.Addrs, time.Duration) {
	t.Helper()
	img, err := nodecfg.SupavisorImage()
	if err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("docker", "image", "inspect", img).Run(); err != nil {
		t.Fatalf("the pooler's image %s is not in the node's store (node-bare POOLER=1 with its archive cached)", img)
	}
	a, ad := pdbOnNode(t)
	var made []string
	for _, d := range []string{a.p.TLSDir(), a.p.PoolerTLS()} {
		if _, err := os.Lstat(d); errors.Is(err, os.ErrNotExist) {
			made = append(made, d)
		}
	}
	t.Cleanup(func() {
		nodeDockerQuiet("rm", "-f", poolcfg.PoolerName)
		os.RemoveAll(a.poolerDir())
		for _, d := range made {
			os.RemoveAll(d)
		}
	})
	gc, gk, _ := testPair(t, []string{"*." + a.cfg.Domain}, time.Now().Add(time.Hour), nil, nil, nil)
	writePair(t, a.p.TLSDir(), gc, gk)
	pc, pk, _ := testPair(t, []string{"*." + poolcfg.Zone(a.cfg.Domain, a.cfg.PoolerLabel)}, time.Now().Add(time.Hour), nil, nil, nil)
	writePair(t, a.p.PoolerTLS(), pc, pk)
	start := time.Now()
	ended, err := a.EnsurePooler(context.Background())
	took := time.Since(start)
	if err != nil {
		logs, _ := exec.Command("docker", "logs", "--tail", "30", poolcfg.PoolerName).CombinedOutput()
		t.Fatalf("EnsurePooler: %v\n%s", err, logs)
	}
	if ended {
		t.Fatal("ended at the first creation")
	}
	return a, ad, took
}

type poolerInspect struct {
	State struct {
		Running  bool
		Status   string
		ExitCode int
		Pid      int
	}
	RestartCount int
	Config       struct {
		User string
		Cmd  []string
	}
	HostConfig struct {
		RestartPolicy struct{ Name string }
		LogConfig     struct{ Type string }
		PidMode       string
	}
	NetworkSettings struct {
		Networks map[string]struct{ IPAddress string }
	}
}

func inspectPooler(t *testing.T) poolerInspect {
	t.Helper()
	var insp []poolerInspect
	if err := json.Unmarshal([]byte(nodeDocker(t, "container", "inspect", poolcfg.PoolerName)), &insp); err != nil || len(insp) != 1 {
		t.Fatalf("inspect: %v", err)
	}
	return insp[0]
}

// TestNode_PoolerContainer: the builder's own container comes up and
// answers its health check through the namespace dial within the bound; the
// migrate step made the registry's schema; the container killed by hand is
// not restarted by the runtime and is back after one EnsurePooler, which
// says it found it ended.
func TestNode_PoolerContainer(t *testing.T) {
	a, ad, took := poolerOnNode(t)
	ctx := context.Background()
	t.Logf("EnsurePooler made, started and heard sp-pooler in %v", took.Round(10*time.Millisecond))
	if took > poolerHealthWait {
		t.Fatalf("took %v, over the bound %v", took, poolerHealthWait)
	}
	in := inspectPooler(t)
	want := strconv.Itoa(poolcfg.PoolerUID) + ":" + strconv.Itoa(poolcfg.PoolerUID)
	switch {
	case !in.State.Running:
		t.Fatal("not running")
	case in.Config.User != want:
		t.Fatalf("user %q", in.Config.User)
	case in.HostConfig.RestartPolicy.Name != "no":
		t.Fatalf("restart policy %q", in.HostConfig.RestartPolicy.Name)
	case in.HostConfig.PidMode != "":
		t.Fatalf("process namespace mode %q", in.HostConfig.PidMode)
	case in.NetworkSettings.Networks[ingressNet].IPAddress != ad.PoolerIngress.String() ||
		in.NetworkSettings.Networks[platformNet].IPAddress != ad.Pooler.String() || len(in.NetworkSettings.Networks) != 2:
		t.Fatalf("networks %+v", in.NetworkSettings.Networks)
	}
	t.Logf("log driver %s; command %q", in.HostConfig.LogConfig.Type, in.Config.Cmd)
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	secret, err := readPoolerSecret(filepath.Join(a.p.PoolerSecrets(), "api.secret"))
	if err != nil {
		t.Fatal(err)
	}
	if err := poolerHealthCall(hctx, []byte(secret)); err != nil {
		t.Fatalf("health through the namespace dial: %v", err)
	}
	cancel()
	if r := a.CheckPooler(ctx); len(r) != 1 || !r[0].OK {
		t.Fatalf("row %+v", r)
	}
	// The registry's schema, made by the migrate step.
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User = filepath.Join(a.pdbDir(), "sock"), 5432, poolcfg.RegistryDB, "postgres"
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	sctx, scancel := context.WithTimeout(ctx, 10*time.Second)
	defer scancel()
	conn, err := pgx.ConnectConfig(sctx, cfg)
	if err != nil {
		t.Fatalf("registry session: %v", err)
	}
	var tables int
	var tenants bool
	if err := conn.QueryRow(sctx, "select count(*), bool_or(tablename = 'tenants') from pg_catalog.pg_tables where schemaname = '_supavisor'").Scan(&tables, &tenants); err != nil {
		t.Fatal(err)
	}
	conn.Close(ctx)
	if tables == 0 || !tenants {
		t.Fatalf("the registry holds %d tables of the pooler's schema (tenants %v)", tables, tenants)
	}
	t.Logf("the registry holds %d tables in _supavisor", tables)
	if max, oom, err := a.PoolerMemoryEvents(ctx); err != nil {
		t.Fatalf("memory events: %v", err)
	} else {
		t.Logf("memory.events: max %d, oom_kill %d", max, oom)
	}

	// Killed by hand: the runtime does not start it again.
	nodeDocker(t, "kill", poolcfg.PoolerName)
	deadline := time.Now().Add(30 * time.Second)
	for inspectPooler(t).State.Running && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	// A window in which a restart policy would have acted (it starts the
	// container again at once); with none it stays exited.
	time.Sleep(5 * time.Second)
	if in := inspectPooler(t); in.State.Running || in.RestartCount != 0 || in.State.Status != "exited" {
		t.Fatalf("after the kill: running %v, restarts %d, status %q", in.State.Running, in.RestartCount, in.State.Status)
	}
	if r := a.CheckPooler(ctx); len(r) != 1 || r[0].OK {
		t.Fatalf("row of an exited pooler: %+v", r)
	}
	ended, err := a.EnsurePooler(ctx)
	if err != nil || !ended {
		t.Fatalf("EnsurePooler after the kill: ended %v, %v", ended, err)
	}
	if in := inspectPooler(t); !in.State.Running {
		t.Fatal("not back after one EnsurePooler")
	}
	// Stopped by StopPooler: back without "ended".
	if err := a.StopPooler(ctx); err != nil {
		t.Fatal(err)
	}
	if inspectPooler(t).State.Running {
		t.Fatal("running after StopPooler")
	}
	if ended, err := a.EnsurePooler(ctx); err != nil || ended {
		t.Fatalf("EnsurePooler after StopPooler: ended %v, %v", ended, err)
	}
	if out, err := exec.Command("docker", "logs", "--tail", "200", poolcfg.PoolerName).CombinedOutput(); err == nil {
		so, _ := exec.Command("docker", "logs", "--tail", "200", poolcfg.PoolerName).Output()
		longest := 0
		for _, l := range splitLines(out) {
			longest = max(longest, len(l))
		}
		t.Logf("its log: %d bytes over both streams, %d on standard output, longest line %d bytes", len(out), len(so), longest)
		for _, n := range append(slices.Clone(poolerSecretFiles), "meta.password") {
			v, err := readPoolerSecret(filepath.Join(a.p.PoolerSecrets(), n))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(out, []byte(v)) {
				t.Errorf("its log holds the content of %s", n)
			}
		}
	}
}

func splitLines(b []byte) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		i := 0
		for i < len(b) && b[i] != '\n' {
			i++
		}
		out = append(out, b[:i])
		if i == len(b) {
			break
		}
		b = b[i+1:]
	}
	return out
}

// poolerPorts are the pooler's listening ports: its two published ports,
// the admin API, the distribution's port mapper and listener, the socket
// proxy and the shard ports.
var poolerPorts = []int{poolcfg.SessionPort, poolcfg.TxnPort, poolcfg.AdminPort, 4369, 20000, 12100, 12101, 12102, 12103, 12104, 12105, 12106, 12107}

// TestNode_PoolerPorts: with the node's tables loaded (all three: on a
// machine without the limit table's modules this fails with the loader's
// line), a scratch member of ingress, of platform and of a project network
// reaches no port of the pooler at either of its addresses. Controls: the
// pooler's own namespace answers on its published ports and its admin port,
// and the node itself reaches its published ports.
func TestNode_PoolerPorts(t *testing.T) {
	cfg := nodeAgent(t).cfg
	ctx := context.Background()
	p := nodecfg.Paths{Root: t.TempDir()}
	if err := os.MkdirAll(filepath.Dir(p.NftFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	// Registered before the tables are made: a load that stops half-way
	// leaves the main tables loaded.
	t.Cleanup(func() {
		for _, tb := range [][2]string{{"inet", "supapace"}, {"bridge", "supapace"}, {"inet", "supapace_limit"}} {
			exec.Command("nft", "delete", "table", tb[0], tb[1]).Run()
		}
		for _, f := range []string{p.NftFile(), p.NftLimitFile(), p.NftSum()} {
			os.Remove(f)
		}
	})
	if _, err := nft.EnsureRules(ctx, p, cfg, true); err != nil {
		t.Fatalf("the node's tables: %v", err)
	}
	a, ad, _ := poolerOnNode(t)
	s := Spec{Ref: "nodetest0pooler00001", Epoch: 1, Generation: 1, SubnetIndex: 3}
	t.Cleanup(func() { a.RemoveNetwork(context.Background(), s.Ref) })
	if err := a.EnsureNetwork(ctx, s); err != nil {
		t.Fatal(err)
	}
	members := map[string]int{}
	for name, at := range map[string][2]string{
		"ingress":  {ingressNet, "10.212.8.40"},
		"platform": {platformNet, "10.212.6.40"},
		"project":  {networkName(s.Ref), a.cfg.ClusterAddr(s.SubnetIndex).String()},
	} {
		n := poolerTestPrefix + name
		t.Cleanup(func() { nodeDockerQuiet("rm", "-f", n) })
		members[name] = pxMember(t, n, at[0], at[1], testdocker.Labels(t)[2:]...)
	}
	dial := func(pid int, to netip.AddrPort) error {
		tg, err := nsdial.TargetOf(pid)
		if err != nil {
			return err
		}
		dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		c, err := nsdial.DialTCP(dctx, tg, func(context.Context) (nsdial.Target, error) { return nsdial.TargetOf(pid) }, to)
		if err == nil {
			c.Close()
		}
		return err
	}
	// Controls.
	pid := inspectPooler(t).State.Pid
	for _, port := range []int{poolcfg.SessionPort, poolcfg.TxnPort, poolcfg.AdminPort} {
		if err := dial(pid, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))); err != nil {
			t.Fatalf("control: the pooler's own namespace, port %d: %v", port, err)
		}
	}
	for _, port := range []int{poolcfg.SessionPort, poolcfg.TxnPort} {
		dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		var d net.Dialer
		c, err := d.DialContext(dctx, "tcp", netip.AddrPortFrom(ad.PoolerIngress, uint16(port)).String())
		cancel()
		if err != nil {
			t.Fatalf("control: the node to the published port %d: %v", port, err)
		}
		c.Close()
	}
	for name, mpid := range members {
		for _, addr := range []netip.Addr{ad.PoolerIngress, ad.Pooler} {
			for _, port := range poolerPorts {
				if err := dial(mpid, netip.AddrPortFrom(addr, uint16(port))); err == nil {
					t.Errorf("a member of %s reaches %s:%d", name, addr, port)
				}
			}
		}
	}
	// Control on the same path: with the node's tables gone, the same dial
	// from a member arrives at the pooler's address on the member's own bridge.
	// So the members were alive, and it was the tables that closed the ports.
	for _, tb := range [][2]string{{"inet", "supapace"}, {"bridge", "supapace"}, {"inet", "supapace_limit"}} {
		exec.Command("nft", "delete", "table", tb[0], tb[1]).Run()
	}
	for name, to := range map[string]netip.Addr{"ingress": ad.PoolerIngress, "platform": ad.Pooler} {
		if err := dial(members[name], netip.AddrPortFrom(to, uint16(poolcfg.SessionPort))); err != nil {
			t.Errorf("control: without the node's tables a member of %s does not reach %s:%d: %v", name, to, poolcfg.SessionPort, err)
		}
	}
}

// TestNode_ProcessNamespaceModeIsRead: the runtime's record of a
// container's process-namespace mode, as the gate and the member rows read
// it: empty for its own, "host", and "container:<id>"; the row
// process-visibility names the container with the host's.
func TestNode_ProcessNamespaceModeIsRead(t *testing.T) {
	nodeAgent(t)
	im, err := nodecfg.LockedImages()
	if err != nil {
		t.Fatal(err)
	}
	names := []string{poolerTestPrefix + "own", poolerTestPrefix + "host", poolerTestPrefix + "shared"}
	t.Cleanup(func() {
		for _, n := range names {
			nodeDockerQuiet("rm", "-f", n)
		}
	})
	run := func(name string, extra ...string) string {
		args := slices.Concat([]string{"run", "-d", "--name", name}, testdocker.Labels(t), []string{"--network", "none", "--cap-drop", "ALL"}, extra)
		return nodeDocker(t, append(args, "--entrypoint", "sleep", im.ControlPlane, "600")...)
	}
	own := run(names[0])
	run(names[1], "--pid", "host")
	run(names[2], "--pid", "container:"+names[0])
	confs, err := readConfs(context.Background(), names)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"", "host", "container:" + own}
	for i, c := range confs {
		if c.PidMode != want[i] {
			t.Errorf("%s: mode %q, want %q", c.name(), c.PidMode, want[i])
		}
		if (c.pidViolation() == "") != (i == 0) {
			t.Errorf("%s: violation %q", c.name(), c.pidViolation())
		}
	}
	err = (&Agent{}).checkProcessVisibility(context.Background())
	if err == nil || !strings.Contains(err.Error(), "container "+names[1]+" has the host's process namespace") ||
		strings.Contains(err.Error(), names[2]) {
		t.Fatalf("process-visibility: %v", err)
	}
}
