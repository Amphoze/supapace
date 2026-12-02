package agent

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgconf"
)

// egressNet adds tenant-egress as EnsureEgressNetwork makes it.
func egressNet(a *Agent, f *fakeHost) {
	f.net(fakeNet{Network: dockerx.Network{Name: nodecfg.EgressNetwork, Subnet: a.cfg.Egress(), BridgeName: nodecfg.EgressBridge,
		Options: map[string]string{"com.docker.network.bridge.name": nodecfg.EgressBridge}}})
}

// outboundCluster adds another project's cluster on tenant-egress as an
// outbound start leaves it: role and ref labels, every setting against
// forwarding, an address of the egress subnet.
func outboundCluster(a *Agent, f *fakeHost, ref string) *fakeCtr {
	return f.ctr(fakeCtr{Name: "pg-" + ref, Running: true, CapDrop: []string{"ALL"}, Sysctls: noForward(),
		Labels: map[string]string{"supapace.role": "cluster", "supapace.ref": ref},
		Nets:   map[string]string{nodecfg.EgressNetwork: "10.212.10.9"}})
}

func TestEnsureEgressNetwork_CreatesOursRefusesAnother(t *testing.T) {
	a, f, _ := newTestAgent(t)
	ctx := context.Background()
	if err := a.EnsureEgressNetwork(ctx); err != nil {
		t.Fatal(err)
	}
	c := f.argv("network", "create")
	if len(c) != 1 {
		t.Fatalf("creates: %q", c)
	}
	clWantPairs(t, "egress network", c[0], "--driver", "bridge", "--subnet", a.cfg.Egress(), "-o", "com.docker.network.bridge.name=spe0")
	if !slices.Contains(c[0], "--ipv6=false") || slices.Contains(c[0], "--internal") || clLast(c[0]) != nodecfg.EgressNetwork {
		t.Errorf("create argv %q", c[0])
	}
	// Ours: adopted, nothing made again.
	f.resetLog()
	if err := a.EnsureEgressNetwork(ctx); err != nil || len(f.argv("network", "create")) != 0 {
		t.Fatalf("second call: %v, %q", err, f.argv("network", "create"))
	}
	for name, fault := range map[string]func(n *fakeNet){
		"internal":       func(n *fakeNet) { n.Internal = true },
		"bridge":         func(n *fakeNet) { n.BridgeName = "br-x" },
		"subnet":         func(n *fakeNet) { n.Subnet = "10.212.11.0/24" },
		"another option": func(n *fakeNet) { n.Options["com.docker.network.bridge.enable_icc"] = "true" },
		"ipv6":           func(n *fakeNet) { n.IPv6 = true },
	} {
		egressNet(a, f)
		fault(f.nets[nodecfg.EgressNetwork])
		f.resetLog()
		wantContainment(t, a.EnsureEgressNetwork(ctx), name)
		if len(f.mutations()) != 0 {
			t.Errorf("%s: %q", name, f.mutations())
		}
	}
}

// The outbound start: create on the project network, attach to the outbound
// network, the gate, start — the gate reads the container as attached.
func TestCluster_OutboundConnectsBeforeTheGate(t *testing.T) {
	a, f, s, _ := clSetup(t)
	egressNet(a, f)
	s.Outbound = true
	clState(t, a, s, State{Epoch: s.Epoch, Generation: s.Generation, Phase: PhaseADone})
	if err := a.EnsureCluster(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	calls := f.calls()
	create := clIndex(calls, clIsClusterRun(s.Ref))
	connect := clIndex(calls, clPrefix("docker network connect -- "+nodecfg.EgressNetwork+" pg-"+s.Ref))
	gate := clLastIndex(calls, "nft check")
	start := clIndex(calls, clPrefix("docker start -- pg-"+s.Ref))
	if !(create >= 0 && create < connect && connect < gate && gate < start) {
		t.Fatalf("create %d, connect %d, gate %d, start %d:\n%s", create, connect, gate, start, strings.Join(calls, "\n"))
	}
	if n := len(f.argv("network", "connect")); n != 1 {
		t.Errorf("%d connects", n)
	}
	// The recorded start has the cluster on both networks.
	if c := clCtr(t, f, "pg-"+s.Ref); len(c.Nets) != 2 {
		t.Errorf("networks %v", c.Nets)
	}
	// A failed attach (the network gone meanwhile) removes the container and fails the ensure: nothing
	// half-attached is left, and nothing is started.
	a2, f2, s2, _ := clSetup(t)
	egressNet(a2, f2)
	s2.Outbound = true
	clState(t, a2, s2, State{Epoch: s2.Epoch, Generation: s2.Generation, Phase: PhaseADone})
	f2.failVerb["network connect"] = errStr("no free address")
	err := a2.EnsureCluster(context.Background(), s2)
	if err == nil || !strings.Contains(err.Error(), "no free address") || !strings.Contains(err.Error(), nodecfg.EgressNetwork) {
		t.Fatalf("a failed attach: %v", err)
	}
	if _, ok := f2.ctrs["pg-"+s2.Ref]; ok || clIndex(f2.calls(), clPrefix("docker start -- pg-")) >= 0 {
		t.Fatalf("after a failed attach: %q", f2.calls())
	}
	// Control: without the option there is no attach.
	a3, f3, s3, _ := clSetup(t)
	clState(t, a3, s3, State{Epoch: s3.Epoch, Generation: s3.Generation, Phase: PhaseADone})
	if err := a3.EnsureCluster(context.Background(), s3); err != nil {
		t.Fatal(err)
	}
	if n := len(f3.argv("network", "connect")); n != 0 {
		t.Errorf("a cluster without the option attached %d times", n)
	}
}

type errStr string

func (e errStr) Error() string { return string(e) }

func TestCluster_OutboundCarriesTheForwardingSettings(t *testing.T) {
	a, f, s, _ := clSetup(t)
	egressNet(a, f)
	s.Outbound = true
	if err := a.RenderCluster(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	args, err := a.clusterRunArgs(s, true)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, kv := range dashcfg.NoForwardArgs() {
		if kv != "--sysctl" {
			want = append(want, "--sysctl", kv)
		}
	}
	clWantPairs(t, "outbound", args, want...)
	if n := strings.Count(strings.Join(clFlags(args), "\x00"), "net.ipv6.conf.all.disable_ipv6=1"); n != 1 {
		t.Errorf("the IPv6 setting %d times", n)
	}
	// They are in the label: the same create without them hashes otherwise.
	label := clLabel(args, labelConfig)
	s.Outbound = false
	if err := a.RenderCluster(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	plain, err := a.clusterRunArgs(s, true)
	if err != nil {
		t.Fatal(err)
	}
	if clLabel(plain, labelConfig) == label {
		t.Error("the configuration label does not cover the outbound option")
	}
	for _, kv := range []string{"net.ipv4.ip_forward=0", "net.ipv4.conf.all.rp_filter=1", "net.ipv4.conf.all.arp_ignore=1"} {
		if slices.Contains(plain, kv) {
			t.Errorf("a cluster without the option carries %s", kv)
		}
	}
	// The label also covers the attach: with the same argv and files, an
	// outbound spec hashes otherwise.
	s.Outbound = true
	if err := a.RenderCluster(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	at := slices.Index(args, label) // "--label", label: the create without its label
	bare := slices.Concat(args[:at-1], args[at+1:])
	with, err := a.clusterConfigLabel(s, bare)
	if err != nil {
		t.Fatal(err)
	}
	if "supapace.config="+with != label {
		t.Fatalf("fixture: the label is not of these arguments")
	}
	same, err := a.clusterConfigLabel(Spec{Ref: s.Ref}, bare)
	if err != nil {
		t.Fatal(err)
	}
	if same == with {
		t.Error("the configuration label does not cover the attach")
	}
	// Phase A and the recovery start never carry them.
	pa, err := a.clusterRunArgs(s, false)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(pa, "net.ipv4.ip_forward=0") {
		t.Error("phase A carries the forwarding settings")
	}
}

// The supautils file of an outbound cluster lists the five network
// extensions; any other lists none. Both reserve the manager's and the
// backup role's names, on a node with and without a pooler label.
func TestSupautils_OutboundListsTheFiveExtensions(t *testing.T) {
	for _, label := range []string{"", "db"} {
		for _, outbound := range []bool{false, true} {
			a, f, s, _ := clSetup(t)
			a.cfg.PoolerLabel = label
			egressNet(a, f)
			s.Outbound = outbound
			if err := a.RenderCluster(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			got := string(clRead(t, a.p.RenderDir(s.Ref)+"/supautils.conf"))
			var priv, reserved []string
			for _, l := range strings.Split(got, "\n") {
				if v, ok := strings.CutPrefix(l, "supautils.privileged_extensions = '"); ok {
					priv = strings.Split(strings.TrimSuffix(v, "'"), ", ")
				}
				if v, ok := strings.CutPrefix(l, "supautils.reserved_roles = '"); ok {
					reserved = strings.Split(strings.TrimSuffix(v, "'"), ", ")
				}
			}
			for _, e := range []string{"pg_net", "http", "dblink", "postgres_fdw", "wrappers"} {
				if slices.Contains(priv, e) != outbound {
					t.Errorf("label %q, outbound %v: %s listed %v", label, outbound, e, slices.Contains(priv, e))
				}
			}
			if !slices.Contains(reserved, "supapace_pooler") || !slices.Contains(reserved, "supapace_backup") {
				t.Errorf("label %q, outbound %v: reserved %q", label, outbound, reserved)
			}
		}
	}
}

// The start gate of an outbound project: tenant-egress as made, its members
// clusters created with the settings against forwarding.
func TestGate_EgressNetworkAndMembers(t *testing.T) {
	setup := func(t *testing.T) (*Agent, *fakeHost, Spec) {
		a, f, s := newTestAgent(t)
		healthy(a, f, s)
		pg, _ := tenants(a, f, s)
		egressNet(a, f)
		pg.Sysctls = noForward()
		pg.Nets[nodecfg.EgressNetwork] = "10.212.10.2"
		s.Outbound = true
		outboundCluster(a, f, prRef(15))
		if err := a.CheckContainment(context.Background(), s); err != nil {
			t.Fatalf("control: %v", err)
		}
		if err := a.CheckAdopted(context.Background(), s); err != nil {
			t.Fatalf("control (adopted): %v", err)
		}
		return a, f, s
	}
	for name, fault := range map[string]func(a *Agent, f *fakeHost, s Spec){
		"network absent": func(a *Agent, f *fakeHost, s Spec) { delete(f.nets, nodecfg.EgressNetwork) },
		"another bridge": func(a *Agent, f *fakeHost, s Spec) { f.nets[nodecfg.EgressNetwork].BridgeName = "br-x" },
		"another subnet": func(a *Agent, f *fakeHost, s Spec) { f.nets[nodecfg.EgressNetwork].Subnet = "10.212.11.0/24" },
		"internal":       func(a *Agent, f *fakeHost, s Spec) { f.nets[nodecfg.EgressNetwork].Internal = true },
		"ipv6 on":        func(a *Agent, f *fakeHost, s Spec) { f.nets[nodecfg.EgressNetwork].IPv6 = true },
		"another option": func(a *Agent, f *fakeHost, s Spec) { f.nets[nodecfg.EgressNetwork].Options["x"] = "y" },
		"a stranger": func(a *Agent, f *fakeHost, s Spec) {
			f.ctr(fakeCtr{Name: "probe", Running: true, CapDrop: []string{"ALL"}, Sysctls: noForward(), Labels: map[string]string{},
				Nets: map[string]string{nodecfg.EgressNetwork: "10.212.10.20"}})
		},
		"a cluster-like name, no role": func(a *Agent, f *fakeHost, s Spec) {
			delete(outboundCluster(a, f, prRef(16)).Labels, "supapace.role")
		},
		"a cluster with another ref label": func(a *Agent, f *fakeHost, s Spec) {
			outboundCluster(a, f, prRef(16)).Labels["supapace.ref"] = prRef(17)
		},
		"a member with a capability": func(a *Agent, f *fakeHost, s Spec) {
			f.ctrs["pg-"+prRef(15)].CapAdd = []string{"NET_RAW"}
		},
		"a privileged member": func(a *Agent, f *fakeHost, s Spec) { f.ctrs["pg-"+prRef(15)].Privileged = true },
		"its own PostgREST": func(a *Agent, f *fakeHost, s Spec) {
			f.ctrs["postgrest-"+s.Ref].Nets[nodecfg.EgressNetwork] = "10.212.10.3"
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, f, s := setup(t)
			fault(a, f, s)
			wantContainment(t, a.CheckContainment(context.Background(), s), name)
			wantContainment(t, a.CheckAdopted(context.Background(), s), name+" (adopted)")
		})
	}
	// A member that is no cluster is named.
	a, f, s := setup(t)
	f.ctr(fakeCtr{Name: "probe", Running: true, CapDrop: []string{"ALL"}, Labels: map[string]string{},
		Nets: map[string]string{nodecfg.EgressNetwork: "10.212.10.20"}})
	if err := a.CheckContainment(context.Background(), s); err == nil || !strings.Contains(err.Error(), "probe is on it, and it is no cluster") {
		t.Errorf("a stranger: %v", err)
	}
}

func TestGate_RefusesAnOutboundClusterWithoutTheForwardingSettings(t *testing.T) {
	for k := range noForward() {
		for _, own := range []bool{false, true} {
			a, f, s := newTestAgent(t)
			healthy(a, f, s)
			pg, _ := tenants(a, f, s)
			egressNet(a, f)
			pg.Sysctls, pg.Nets[nodecfg.EgressNetwork] = noForward(), "10.212.10.2"
			s.Outbound = true
			other := outboundCluster(a, f, prRef(15))
			if err := a.CheckContainment(context.Background(), s); err != nil {
				t.Fatalf("control: %v", err)
			}
			target := other
			if own {
				target = pg
			}
			delete(target.Sysctls, k)
			err := a.CheckContainment(context.Background(), s)
			wantContainment(t, err, k)
			if !strings.Contains(err.Error(), target.Name) || !strings.Contains(err.Error(), k) {
				t.Errorf("%s: %v", k, err)
			}
			target.Sysctls[k] = "2"
			wantContainment(t, a.CheckContainment(context.Background(), s), k+" at another value")
		}
	}
}

// A cluster attached to tenant-egress whose project has not the option is
// refused, whatever its settings; so is a PostgREST there.
func TestGate_RefusesAnAttachedClusterWithoutTheOption(t *testing.T) {
	gateRefuses(t, func(a *Agent, f *fakeHost, s Spec) {
		egressNet(a, f)
		c := f.ctrs["pg-"+s.Ref]
		c.Sysctls, c.Nets[nodecfg.EgressNetwork] = noForward(), "10.212.10.2"
	}, true)
	gateRefuses(t, func(a *Agent, f *fakeHost, s Spec) {
		egressNet(a, f)
		f.ctrs["postgrest-"+s.Ref].Nets[nodecfg.EgressNetwork] = "10.212.10.3"
	}, true)
	// Not running (as created, before its start): still refused.
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	pg, _ := tenants(a, f, s)
	egressNet(a, f)
	pg.Running, pg.Sysctls, pg.Nets[nodecfg.EgressNetwork] = false, noForward(), ""
	err := a.CheckContainment(context.Background(), s)
	if err == nil || !strings.Contains(err.Error(), "has no outbound option") {
		t.Fatalf("created, attached, without the option: %v", err)
	}
	// Control: the same project with the option passes.
	s.Outbound = true
	if err := a.CheckContainment(context.Background(), s); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// The recovery start runs without a network, whatever the option.
func TestRecoveryStart_NeverAttachesEgress(t *testing.T) {
	a, f, s, _, _ := rcSetup(t)
	egressNet(a, f)
	s.Outbound = true
	clState(t, a, s, State{Epoch: s.Epoch, Generation: s.Generation, Phase: PhaseB})
	if err := a.EnsureRecovery(context.Background(), s, pgconf.RecoveryTarget{Timeline: "latest"}); err != nil {
		t.Fatal(err)
	}
	run := clOneRun(t, f, "pg-"+s.Ref)
	if flagValue(run, "--network") != "none" || clLabel(run, labelPhase) != labelPhase+"=R" {
		t.Errorf("recovery create %q", run)
	}
	if n := len(f.argv("network", "connect")); n != 0 {
		t.Errorf("the recovery start attached: %q", f.argv("network", "connect"))
	}
	if slices.Contains(run, "net.ipv4.ip_forward=0") {
		t.Error("the recovery start carries the forwarding settings")
	}
}

// The node check reads the settings from every container on tenant-egress
// and from every cluster configured on it; the network itself is the
// platform's.
func TestNodeCheck_ForwardingAndNetworksOverOutboundClusters(t *testing.T) {
	a, f, _ := fwdNode(t)
	egressNet(a, f)
	other := outboundCluster(a, f, prRef(15))
	all := rows(t, a)
	if r := all["forwarding"]; !r.OK {
		t.Fatalf("an outbound cluster as created: %+v", r)
	}
	if r := all["docker-networks"]; !r.OK {
		t.Fatalf("docker-networks with tenant-egress: %+v", r)
	}
	for k := range noForward() {
		delete(other.Sysctls, k)
		if r := rows(t, a)["forwarding"]; r.OK || !Blocking(r) || !strings.Contains(r.Detail, other.Name) {
			t.Fatalf("without %s: %+v", k, r)
		}
		other.Sysctls[k] = noForward()[k]
	}
	// Created, not running: Docker's record of its next start.
	other.Running = false
	delete(other.Sysctls, "net.ipv4.ip_forward")
	if r := rows(t, a)["forwarding"]; r.OK {
		t.Fatalf("a stopped outbound cluster without a setting: %+v", r)
	}
	delete(f.ctrs, other.Name)
	// A running stranger on the network, whatever its labels.
	f.ctr(fakeCtr{Name: "probe", Running: true, CapDrop: []string{"ALL"}, Labels: map[string]string{},
		Nets: map[string]string{nodecfg.EgressNetwork: "10.212.10.20"}})
	if r := rows(t, a)["forwarding"]; r.OK || !strings.Contains(r.Detail, "probe") {
		t.Fatalf("a stranger on tenant-egress: %+v", r)
	}
	delete(f.ctrs, "probe")
	// Control: a cluster that is not on the network is not judged.
	f.ctr(fakeCtr{Name: "pg-" + prRef(16), Running: true, CapDrop: []string{"ALL"},
		Labels: map[string]string{"supapace.role": "cluster", "supapace.ref": prRef(16)},
		Nets:   map[string]string{"proj-" + prRef(16): "10.213.3.194"}})
	if r := rows(t, a)["forwarding"]; !r.OK {
		t.Fatalf("a cluster without the option: %+v", r)
	}
}

// CheckHost: an outbound project's cluster is on its network and on
// tenant-egress at an address of the egress subnet, and its IO limits are
// read back.
func TestCheckHost_OutboundNetworksAndIOLimits(t *testing.T) {
	a, f, s, _ := clSetup(t)
	egressNet(a, f)
	s.Outbound = true
	clToPhaseB(t, a, f, s)
	row := func() map[string]string {
		m := map[string]string{}
		for _, r := range a.CheckHost(context.Background(), s) {
			m[r.Name] = r.Detail
			if r.OK {
				m[r.Name] = "ok"
			}
		}
		return m
	}
	c := clCtr(t, f, "pg-"+s.Ref)
	c.Nets[nodecfg.EgressNetwork] = "10.212.10.5"
	if r := row(); r["cluster-container"] != "ok" || r["io-limits"] != "ok" {
		t.Fatalf("rows %v", r)
	}
	c.Nets[nodecfg.EgressNetwork] = "10.212.11.5"
	if r := row(); r["cluster-container"] == "ok" {
		t.Fatalf("an address outside the egress subnet: %v", r)
	}
	delete(c.Nets, nodecfg.EgressNetwork)
	if r := row(); r["cluster-container"] == "ok" {
		t.Fatalf("an outbound cluster off tenant-egress: %v", r)
	}
}

// Controls of a stopped project's rows: a REST container that is there, or a
// route that is live or draining, still fails.
func TestCheckHost_AStoppedProjectStillFailsWhatIsNotStopped(t *testing.T) {
	a, f, s, _ := clSetup(t)
	clToPhaseB(t, a, f, s)
	s.Keys, s.UserRoles = prKeys(t), []string{"authenticated"}
	ctx := context.Background()
	if err := a.EnsurePostgREST(ctx, s); err != nil { // running, as before the stop
		t.Fatal(err)
	}
	r := a.RouteFor(s, "active")
	if _, err := a.SetRoute(ctx, s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	s.Stopped = true
	rows := map[string]nodecfg.CheckResult{}
	for _, row := range a.CheckHost(ctx, s) {
		rows[row.Name] = row
	}
	if rows["rest-container"].OK || !strings.Contains(rows["rest-container"].Detail, "the project is stopped") {
		t.Errorf("a stopped project with its PostgREST: %+v", rows["rest-container"])
	}
	if rows["route"].OK || !strings.Contains(rows["route"].Detail, "route active") {
		t.Errorf("a stopped project with a live route: %+v", rows["route"])
	}
	r.State = "draining"
	if _, err := a.SetRoute(ctx, s.Ref, &r); err != nil {
		t.Fatal(err)
	}
	for _, row := range a.CheckHost(ctx, s) {
		if row.Name == "route" && row.OK {
			t.Errorf("a stopped project with a draining route passed")
		}
	}
}

// An outbound cluster is created with the node's outbound resolvers as its
// container resolvers, and they are in its configuration label; a cluster
// without the option has none (the engine forwards nothing for a container
// on an internal network alone). On a node without outbound_dns an outbound
// cluster is given its own loopback, never left without a resolver: the
// engine would forward its lookups to the node's resolvers, from the node.
func TestCluster_OutboundResolvers(t *testing.T) {
	a, f, s, _ := clSetup(t)
	egressNet(a, f)
	s.Outbound = true
	if err := a.RenderCluster(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	dns := func() []string {
		t.Helper()
		args, err := a.clusterRunArgs(s, true)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for i, v := range clFlags(args) {
			if v == "--dns" {
				out = append(out, clFlags(args)[i+1])
			}
		}
		return out
	}
	if got := dns(); !slices.Equal(got, []string{"127.0.0.1"}) {
		t.Errorf("a node without outbound_dns: %v, want the cluster's own loopback", got)
	}
	plain, _ := a.clusterRunArgs(s, true)
	a.cfg.OutboundDNS = []string{"192.0.2.53", "203.0.113.53"}
	if got := dns(); !slices.Equal(got, a.cfg.OutboundDNS) {
		t.Errorf("an outbound cluster's resolvers: %v, want %v", got, a.cfg.OutboundDNS)
	}
	with, _ := a.clusterRunArgs(s, true)
	if clLabel(with, labelConfig) == clLabel(plain, labelConfig) {
		t.Error("the configuration label does not cover the resolvers")
	}
	s.Outbound = false
	if err := a.RenderCluster(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if got := dns(); len(got) != 0 {
		t.Errorf("a cluster without the option: %v", got)
	}
}
