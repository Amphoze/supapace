//go:build reach

package reach

// The restart's members beyond the database settings: the outbound option
// (test 2 of the operability phase) and the image bump (test 10), with the IO
// limits read back.

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	oh "github.com/Amphoze/supapace/test/harness/outside"
)

// restartMembers runs `project restart REF ARGS…` and returns the operation
// and the exit status; the CLI waits.
func restartMembers(t testing.TB, ref string, args ...string) (Op, int) {
	t.Helper()
	out, code := cliWithin(t, 10*time.Minute, append([]string{"project", "restart", ref}, args...)...)
	var op Op
	if json.Unmarshal([]byte(out), &op) != nil || op.ID == 0 {
		return Op{LastError: brief(out)}, code
	}
	return op, code
}

// restartDone requires the restart to end done.
func restartDone(t testing.TB, ref string, args ...string) {
	t.Helper()
	if op, code := restartMembers(t, ref, args...); code != 0 || op.State != "done" {
		t.Fatalf("project restart %s %v: exit %d, %s at %q: %s", ref, args, code, op.State, op.Step, op.LastError)
	}
}

// refusedAtSubmit requires a refusal before any operation, naming want.
func refusedAtSubmit(t testing.TB, ref, want string, args ...string) {
	t.Helper()
	out, code := cliWithin(t, 2*time.Minute, append([]string{"project", "restart", ref}, args...)...)
	var e struct{ Code, Message string }
	if code == 0 || json.Unmarshal([]byte(out), &e) != nil || e.Code == "" || !strings.Contains(e.Message, want) {
		t.Errorf("project restart %s %v: exit %d %q, want a refusal naming %q", ref, args, code, brief(out), want)
	}
}

// configOf is the stored configuration's members this file sets.
type memberConfig struct {
	Image        string `json:"image"`
	ImageVersion string `json:"image_version"`
	Outbound     bool   `json:"outbound"`
	IO           *struct {
		ReadIOPS int64 `json:"read_iops"`
	} `json:"io"`
}

func configOf(t testing.TB, ref string) (memberConfig, int64) {
	t.Helper()
	out, code := cli(t, "project", "show", ref)
	var p struct {
		Generation int64        `json:"generation"`
		Config     memberConfig `json:"config"`
	}
	decode(t, "project show", out, &p)
	if code != 0 {
		t.Fatalf("project show %s: exit %d", ref, code)
	}
	return p.Config, p.Generation
}

// egressAddr is the container's address on the outbound network, invalid
// when it is not attached there.
func egressAddr(t testing.TB, name string) netip.Addr {
	t.Helper()
	var nets map[string]struct{ IPAddress string }
	if err := json.Unmarshal([]byte(docker(t, "inspect", "-f", "{{json .NetworkSettings.Networks}}", name)), &nets); err != nil {
		t.Fatal(err)
	}
	a, _ := netip.ParseAddr(nets[nodecfg.EgressNetwork].IPAddress)
	return a
}

// arrived is a probe verdict that reached its destination: it connected, or
// the destination's own kernel refused it.
func arrived(v string) bool {
	return strings.HasPrefix(v, "connected") || strings.HasPrefix(v, "refused")
}

// ───────── test 2 of the operability phase ─────────

// TestReach41_OutboundOptIn: with the option on, from S's cluster at its uid
// a public address is reached (the outside client stands for one), and the
// metadata address, a private address, the node's own addresses, the
// gateway and another project's cluster are not; the cluster carries the
// forwarding settings and node check reports forwarding clean. Past its flow
// count S opens no further flow while B is served (a node with the limit
// table only). With the option off again the network extensions are absent.
// Only TCP passes: that UDP and ICMP are dropped is the node test of
// internal/nft (the suite's lab has no UDP receiver outside the node).
func TestReach41_OutboundOptIn(t *testing.T) {
	needOutside(t)
	_, B := fixtureAB(t)
	S := fixtureScratch(t)
	conf := nodeConf(t)
	pgS := pgName(S)
	client, _, _ := outsideLab(t)
	public := netip.AddrPortFrom(client, oh.Port)

	if egressAddr(t, pgS).IsValid() {
		t.Fatalf("%s is on %s before the option", pgS, nodecfg.EgressNetwork)
	}
	if v := probeVerdict(t, pgS, "tcp", public.String()); arrived(v) {
		t.Fatalf("without the option the public address arrived: %q", v)
	}
	restartDone(t, S.Ref, "--outbound", "on")
	if c, _ := configOf(t, S.Ref); !c.Outbound {
		t.Fatalf("the stored configuration lacks the option: %+v", c)
	}
	egress, err := netip.ParsePrefix(conf.Egress())
	if err != nil {
		t.Fatal(err)
	}
	if a := egressAddr(t, pgS); !egress.Contains(a) {
		t.Fatalf("%s has %v on %s, want an address of %s", pgS, a, nodecfg.EgressNetwork, egress)
	}

	t.Run("public_address", func(t *testing.T) {
		if v := probeVerdict(t, pgS, "tcp", public.String()); !arrived(v) {
			t.Fatalf("the public address %s from %s: %q, want an arrival", public, pgS, v)
		}
	})

	t.Run("not_reached", func(t *testing.T) {
		// The control is public_address: the same path out of the outbound
		// network reaches.
		for _, d := range []struct{ what, addr string }{
			{"the metadata address", "169.254.169.254:80"},
			{"a private address", "10.215.255.254:443"},
			{"a private address", "172.16.0.1:443"},
			{"a private address", "192.168.0.1:443"},
			{"a shared-space address", "100.64.0.1:443"},
			{"the node's uplink address, the gateway's port", netip.AddrPortFrom(nodeAddr(t), 443).String()},
			{"the node's uplink address, the pooler's port", netip.AddrPortFrom(nodeAddr(t), poolcfg.SessionPort).String()},
			{"the node's uplink address, a closed port", netip.AddrPortFrom(nodeAddr(t), 9).String()},
			{"the node's address on the outbound network", netip.AddrPortFrom(egress.Addr().Next(), 9).String()},
			{"the gateway on the platform bridge", netip.AddrPortFrom(gatewayIP(t), 8443).String()},
			{"another project's cluster", netip.AddrPortFrom(conf.ClusterAddr(B.SubnetIndex), 5432).String()},
		} {
			if v := probeVerdict(t, pgS, "tcp", d.addr); arrived(v) {
				t.Errorf("%s (%s) from %s: %q, want no arrival", d.what, d.addr, pgS, v)
			}
		}
	})

	t.Run("forwarding_settings", func(t *testing.T) {
		var sys map[string]string
		if err := json.Unmarshal([]byte(docker(t, "inspect", "-f", "{{json .HostConfig.Sysctls}}", pgS)), &sys); err != nil {
			t.Fatal(err)
		}
		args := dashcfg.NoForwardArgs()
		for i := 1; i < len(args); i += 2 {
			k, v, _ := strings.Cut(args[i], "=")
			if sys[k] != v {
				t.Errorf("%s: %s is %q, want %q", pgS, k, sys[k], v)
			}
		}
		if r := checkRow(t, "forwarding"); !r.OK {
			t.Errorf("node check forwarding: %s", r.Detail)
		}
		// Names: the lab serves none, so the node file names no outbound resolver
		// and the row says the cluster resolves none (internal/nft's node test
		// shows a lookup through an outbound resolver).
		if r := checkRow(t, "outbound-dns"); !r.OK || len(conf.OutboundDNS) == 0 && !strings.Contains(r.Detail, "resolves no names") {
			t.Errorf("node check outbound-dns: %+v", r)
		}
	})

	t.Run("names_without_outbound_dns", func(t *testing.T) {
		// Without outbound_dns the cluster is given its own loopback as its
		// resolver: a name the node itself resolves does not resolve inside.
		// Control on the same network: the same image started by hand
		// without a resolver of its own, whose lookups the engine forwards to
		// the node's resolvers — it answers.
		if len(conf.OutboundDNS) != 0 {
			t.Fatalf("the suite's node file names outbound resolvers %v: this row needs a node without them", conf.OutboundDNS)
		}
		const name = "example.com"
		if r, err := run(cmdTimeout, nil, "getent", "hosts", name); err != nil || r.code != 0 {
			t.Fatalf("the node itself does not resolve %s (exit %d, %v): the row cannot be shown here", name, r.code, err)
		}
		t.Logf("engine %s", strings.TrimSpace(docker(t, "version", "-f", "{{.Server.Version}}")))
		t.Logf("%s: HostConfig.Dns %s; resolv.conf %q", pgS, strings.TrimSpace(docker(t, "inspect", "-f", "{{json .HostConfig.Dns}}", pgS)),
			strings.TrimSpace(docker(t, "exec", pgS, "cat", "/etc/resolv.conf")))
		if got := strings.TrimSpace(docker(t, "inspect", "-f", "{{json .HostConfig.Dns}}", pgS)); got != `["127.0.0.1"]` {
			t.Errorf("%s's resolvers: %s, want its own loopback", pgS, got)
		}
		lookup := func(c string) result {
			r, err := run(cmdTimeout, nil, "docker", "exec", c, "getent", "hosts", name)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		if r := lookup(pgS); r.code == 0 {
			t.Errorf("%s resolved %s without outbound resolvers: %q", pgS, name, strings.TrimSpace(r.stdout))
		}
		driftHold(t) // a stranger on the outbound network until it is removed
		const ctl = "sp-test-r41-names"
		rmIgnoringAbsent(t, "rm", "-f", ctl)
		t.Cleanup(func() { rmIgnoringAbsent(t, "rm", "-f", ctl) })
		docker(t, "run", "-d", "--name", ctl, "--label", "supapace.test=1", "--network", nodecfg.EgressNetwork,
			"--cap-drop", "ALL", "--entrypoint", "sleep", imageOf(t, pgS), "300")
		r := lookup(ctl)
		t.Logf("control: %s on %s without a resolver of its own: exit %d %q", ctl, nodecfg.EgressNetwork, r.code, strings.TrimSpace(r.stdout))
		if r.code != 0 {
			t.Errorf("control: the same image on the same network without --dns did not resolve %s", name)
		}
		rmIgnoringAbsent(t, "rm", "-f", ctl)
	})

	t.Run("flow_count", func(t *testing.T) {
		if conf.NoFlowLimits {
			t.Skip("the node has no flow-limit table (no_flow_limits): the count is not in force")
		}
		pid, _ := containerPid(t, pgS)
		// A SYN to each of as many ports of a lab address that holds no
		// interface: never answered, each flow stays tracked as SYN_SENT (a
		// refused SYN would not do: the reset closes its flow, and a closed
		// flow is not counted). Each socket is closed at once; closing one in
		// SYN_SENT sends nothing. The sockets are made on the thread inNetns
		// switched, so they are the cluster's.
		silent := client.Next().Next().Next().Next().Next()
		life, err := strconv.Atoi(strings.TrimSpace(must(t, cmdTimeout, "cat", "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_syn_sent")))
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		fill, sent := poolcfg.EgressFlowMax+64, 0
		var werr error
		if err := inNetns(pid, func() {
			for i := range fill {
				fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
				if err != nil {
					werr = err
					return
				}
				err = syscall.Connect(fd, &syscall.SockaddrInet4{Port: 20000 + i, Addr: silent.As4()})
				syscall.Close(fd)
				if err != syscall.EINPROGRESS {
					werr = err
					return
				}
				sent++
			}
		}); err != nil || werr != nil || sent != fill {
			t.Fatalf("opening %d flows from %s: %d sent, %v %v", fill, pgS, sent, err, werr)
		}
		if v := probeVerdict(t, pgS, "tcp", public.String()); arrived(v) {
			t.Errorf("at its count %s opened a further flow: %q", pgS, v)
		}
		if err := restOK(t, B); err != nil {
			t.Errorf("B through the gateway while S is at its count: %v", err)
		}
		if conf.PoolerLabel != "" {
			if _, err := pool(t, B.Ref, "postgres", B.PostgresPassword, poolcfg.SessionPort, "select 1"); err != nil {
				t.Errorf("B through the pooler while S is at its count: %v", err)
			}
		}
		withRuleDeleted(t, "inet supapace_limit", "forward", "L3", func() {
			if v := probeVerdict(t, pgS, "tcp", public.String()); !arrived(v) {
				t.Errorf("control: with L3 deleted the further flow: %q", v)
			}
		})
		took := time.Since(start)
		t.Logf("an unanswered SYN's flow is tracked for %d s; fill, probes and control took %v", life, took.Round(time.Millisecond))
		if took >= time.Duration(life)*time.Second {
			t.Errorf("the sub-test took %v, longer than an unanswered flow is tracked (%d s): the count may have drained", took, life)
		}
	})

	t.Run("off_again", func(t *testing.T) {
		restartDone(t, S.Ref, "--outbound", "off")
		if a := egressAddr(t, pgS); a.IsValid() {
			t.Fatalf("%s is still on %s at %v", pgS, nodecfg.EgressNetwork, a)
		}
		netExtensions(t, S)
	})
}

// ───────── test 10 of the operability phase ─────────

// buildImage builds, in the node's Docker, an image from the node's cluster
// image with the lines of a Dockerfile added, and returns it as name@<id>.
func buildImage(t testing.TB, name string, lines ...string) string {
	t.Helper()
	base := nodeConf(t).Images.Postgres
	tag := "sp-test-" + name + ":local"
	t.Cleanup(func() { run(cmdTimeout, nil, "docker", "image", "rm", "-f", tag) })
	r, err := run(10*time.Minute, nil, append([]string{"sh", "-c", `printf '%s\n' "$@" | docker build -q --label supapace.test=1 -t "$0" -`,
		tag, "FROM " + base}, lines...)...)
	if err != nil || r.code != 0 {
		t.Fatalf("docker build %s: %v exit %d: %s", name, err, r.code, brief(r.stderr))
	}
	return "sp-test-" + name + "@" + strings.TrimSpace(docker(t, "image", "inspect", "-f", "{{.Id}}", tag))
}

// TestReach49_ImageBump: on a development node, two local builds of the
// node's cluster image with the version label (a copy, and one whose
// entrypoint exits): S comes up healthy on the copy and B is untouched; the
// failing one is rolled back to a new generation carrying the copy; an image
// without the label, and one whose label names a version without a
// baseline, are refused at submit; a backup taken before the bump is
// restored after it, the recovery start on the current image; S goes back to
// the node's image. Then the IO limits are set and read back.
func TestReach49_ImageBump(t *testing.T) {
	_, B := fixtureAB(t)
	// Where the backup tests run, S is at layout 2: its restore sub-test runs then.
	backups := backupsRun()
	S := fixtureScratch(t, "--layout", map[bool]string{false: "1", true: "2"}[backups])
	conf := nodeConf(t)
	if _, err := os.Stat(filepath.Join(filepath.Dir(paths.NodeJSON()), "dev-mode")); err != nil {
		t.Fatalf("not a development node: the suite's local builds are admitted on one only (%v)", err)
	}
	v, err := nodecfg.LockedPostgresVersion()
	if err != nil {
		t.Fatal(err)
	}
	major, _, _ := strings.Cut(v, ".")
	label := "LABEL supapace.pg_version=" + v
	copyImg := buildImage(t, "reach49-copy", label)
	failing := buildImage(t, "reach49-failing", label, `ENTRYPOINT ["/bin/false"]`)
	unlabelled := buildImage(t, "reach49-nolabel", "LABEL supapace.test.unlabelled=1")
	noBaseline := buildImage(t, "reach49-nobaseline", "LABEL supapace.pg_version="+major+".0.0")
	pgS := pgName(S)
	idOf := func(ref string) string { _, id, _ := strings.Cut(ref, "@"); return id }
	// A local build is admitted by name@<its id>, which the image store must
	// resolve: the node's Docker does; the classic store of an older Docker
	// (as on the host job's runner) answers "No such image". There the image
	// rows cannot be shown, and the node job proves them; anywhere else the
	// store must resolve it.
	byDigest := true
	if r, err := run(cmdTimeout, nil, "docker", "image", "inspect", "-f", "{{.Id}}", "--", copyImg); err != nil || r.code != 0 {
		if os.Getenv("SUPAPACE_HOST") != "1" {
			t.Fatalf("the node's Docker does not resolve the local build %s by its id: %v %s", copyImg, err, brief(r.stderr))
		}
		byDigest = false
	}
	needDigest := func(t *testing.T) {
		t.Helper()
		if !byDigest {
			t.Skip("this host's Docker does not resolve a local build by name@<id> (a classic image store before Docker 29): the node job proves the image rows")
		}
	}

	bID, bGen := containerID(t, pgName(B)), func() int64 { _, g := configOf(t, B.Ref); return g }()

	t.Run("refused_at_submit", func(t *testing.T) {
		refusedAtSubmit(t, S.Ref, "not present", "--image", "sp-test-reach49-absent@sha256:"+strings.Repeat("0", 64))
		if byDigest { // present images, refused for their label alone
			refusedAtSubmit(t, S.Ref, `label "" is no version`, "--image", unlabelled)
			refusedAtSubmit(t, S.Ref, "no baseline for version", "--image", noBaseline)
		}
		if c, g := configOf(t, S.Ref); c.Image != "" || g != 1 {
			t.Fatalf("a refused image changed S: %+v at generation %d", c, g)
		}
	})

	if backups {
		addRow(t, S, "before-bump")
		waitPush(t, S.Ref)
	}

	t.Run("bump", func(t *testing.T) {
		needDigest(t)
		restartDone(t, S.Ref, "--image", copyImg)
		c, _ := configOf(t, S.Ref)
		if c.Image != copyImg || c.ImageVersion != v {
			t.Fatalf("stored %q at %q, want %q at %q", c.Image, c.ImageVersion, copyImg, v)
		}
		if got := strings.TrimSpace(docker(t, "inspect", "-f", "{{.Image}}", pgS)); got != idOf(copyImg) {
			t.Fatalf("%s runs %s, want the copy %s", pgS, got, idOf(copyImg))
		}
		if out, code := cli(t, "project", "check", S.Ref); code != 0 {
			t.Fatalf("project check after the bump: exit %d %s", code, brief(out))
		}
		if containerID(t, pgName(B)) != bID {
			t.Error("B's cluster was made again")
		}
		if _, g := configOf(t, B.Ref); g != bGen {
			t.Errorf("B's generation moved from %d to %d", bGen, g)
		}
	})

	t.Run("failing_digest_rolled_back", func(t *testing.T) {
		needDigest(t)
		_, g0 := configOf(t, S.Ref)
		op, code := restartMembers(t, S.Ref, "--image", failing)
		if code == 0 || op.State != "aborted" || !strings.HasPrefix(op.LastError, "rolled_back:") {
			t.Fatalf("restart onto the failing image: exit %d, %s: %s", code, op.State, op.LastError)
		}
		c, g := configOf(t, S.Ref)
		if c.Image != copyImg || g != g0+2 {
			t.Fatalf("after the rollback: %q at generation %d, want the copy at %d", c.Image, g, g0+2)
		}
		if got := strings.TrimSpace(docker(t, "inspect", "-f", "{{.Image}}", pgS)); got != idOf(copyImg) {
			t.Fatalf("%s runs %s after the rollback, want the copy", pgS, got)
		}
		if err := restOK(t, S); err != nil {
			t.Fatalf("S after the rollback: %v", err)
		}
	})

	t.Run("restore_after_the_bump", func(t *testing.T) {
		needDigest(t)
		if !backups {
			needBackups(t)
		}
		id, e := submitRestore(t, S.Ref, "--to", "latest")
		if id == 0 {
			t.Fatalf("restore refused: %s %q", e.Code, hide(e.Message))
		}
		var seen string
		for deadline := time.Now().Add(20 * time.Minute); seen == ""; time.Sleep(500 * time.Millisecond) {
			if c := phaseR(t, S); c != "" {
				seen = strings.TrimSpace(docker(t, "inspect", "-f", "{{.Image}}", c))
			}
			if op := opListing(t)[id]; op.State == "done" || op.State == "failed" || time.Now().After(deadline) {
				break
			}
		}
		endOf(t, id, restoreWait)
		if seen != "" && seen != idOf(copyImg) {
			t.Errorf("the recovery start ran %s, want the project's image %s", seen, idOf(copyImg))
		}
		if seen == "" {
			t.Log("the recovery start was not caught running; its image is read from the cluster after the restore")
		}
		if got := strings.TrimSpace(docker(t, "inspect", "-f", "{{.Image}}", pgS)); got != idOf(copyImg) {
			t.Errorf("%s runs %s after the restore, want the copy", pgS, got)
		}
		if got := rows(t, S); !strings.Contains(got, "before-bump") {
			t.Errorf("rows after the restore: %q", got)
		}
	})

	t.Run("back_to_the_nodes_image", func(t *testing.T) {
		restartDone(t, S.Ref, "--image", conf.Images.Postgres)
		want := strings.TrimSpace(docker(t, "image", "inspect", "-f", "{{.Id}}", conf.Images.Postgres))
		if got := strings.TrimSpace(docker(t, "inspect", "-f", "{{.Image}}", pgS)); got != want {
			t.Fatalf("%s runs %s, want the node's image %s", pgS, got, want)
		}
	})

	t.Run("io_limits_read_back", func(t *testing.T) {
		restartDone(t, S.Ref, "--io", "read_iops=300", "--io", "write_bps=32")
		id := containerID(t, pgS)
		var b []byte
		for _, p := range []string{"/sys/fs/cgroup/system.slice/docker-" + id + ".scope/io.max", "/sys/fs/cgroup/docker/" + id + "/io.max"} {
			if b, err = os.ReadFile(p); err == nil {
				break
			}
		}
		if err != nil {
			t.Fatalf("io.max of %s: %v", pgS, err)
		}
		line := strings.TrimSpace(string(b))
		for _, want := range []string{"riops=300", "wbps=" + strconv.Itoa(32<<20), "rbps=" + strconv.Itoa(128<<20), "wiops=1000"} {
			if !slices.Contains(strings.Fields(line), want) {
				t.Errorf("io.max of %s is %q, want %s", pgS, line, want)
			}
		}
		if s, _ := configOf(t, S.Ref); s.IO == nil || s.IO.ReadIOPS != 300 {
			t.Errorf("stored io %+v", s.IO)
		}
		out, code := cli(t, "project", "check", S.Ref)
		if code != 0 || strings.Contains(out, `"io-limits"`) {
			t.Errorf("project check with the limits: exit %d %s", code, brief(out))
		}
	})
}
