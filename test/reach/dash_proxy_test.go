//go:build reach && dash

package reach

// TestDash21_ProxyContract: the wire proxy's contract for the class meta, on
// the node, against the built image. A proxy container of the test's own runs
// on scratch networks shaped as three slices and a platform bridge, with the
// class meta exactly as the agent rendered it into the node's table (its
// peers replaced by the scratch peers'), and sp-probe fakepg — or a listener
// of the test — as each slice's cluster. The node's own sp-pgcap is not
// reconfigured; the clauses that concern it are read through it as it is.
// The three classes of later shapes are owed by the phase that adds them.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/pgcap"
)

const (
	dashPxPrefix   = 26
	dashPxPassword = "reach-fake-password"
	dashPxSaltHex  = "0f0e0d0c0b0a09080706050403020100"
	dashPxMarker   = 7 // a slice without a network, whose port only the table opens
)

// dashPx is a proxy of the test on scratch networks. Several can run at once,
// each with its own number k: the platform bridge 10.215.(250+k).0/24 — the
// proxy at .6, its two peers at .4 and .5, a member that is no peer at .9 —
// and a block of /26 slices at 10.215.(208+16k).0/20; all outside the node's
// own ranges.
type dashPx struct {
	name, dir string
	listen    netip.Addr
	block     netip.Prefix
	maxConns  int
	preamble  int
	class     pgcap.Class
	pid       int         // the proxy's namespace
	peers     []int       // the peers' namespaces
	alien     int         // a platform member that is no peer
	cluster   map[int]int // slice → the namespace at its host 2
	gen       int         // tables written by serve
}

// dashPxStart runs the proxy image — with the binary at bin bind-mounted over
// the product's when bin is not empty — on a scratch platform bridge and on
// one scratch network per slice, at host 4 of each; the table holds no slice
// until the test writes one.
func dashPxStart(t testing.TB, k int, bin string, slicesIdx ...int) *dashPx {
	t.Helper()
	plat := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 215, byte(250 + k), 0}), 24)
	n := dashNodeTable(t)
	p := &dashPx{name: fmt.Sprintf("sp-test-nettests-px%d", k), dir: filepath.Join(suiteDir, "dash", fmt.Sprintf("px%d", k)),
		listen: dashAt(plat, 6), block: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 215, byte(208 + 16*k), 0}), 20),
		maxConns: n.MaxConns, preamble: n.PreambleMS, class: dashNodeClass(t), cluster: map[int]int{}}
	p.class.Peers = []netip.Addr{dashAt(plat, 4), dashAt(plat, 5)}
	rmIgnoringAbsent(t, "rm", "-f", p.name)
	if err := os.RemoveAll(p.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p.dir, 0o755)
	p.write(t, p.table(nil))
	// The node's ruleset drops frames on a bridge it does not name: the slice
	// bridges are named as project bridges (spp…), whose rules let only the
	// cluster's port be dialled; the scratch platform bridge gets one accept
	// of the test's own, so that only the proxy's peer check stands between
	// its members and the proxy. Its name, spq<k>, is no bridge of the
	// product's (spx0 is the functions network's).
	driftHold(t)
	platBr := fmt.Sprintf("spq%d", k)
	must(t, cmdTimeout, "nft", "insert", "rule", "bridge", "supapace", "forward", "meta", "ibrname", platBr, "accept", "comment", "reach-"+platBr)
	t.Cleanup(func() {
		must(t, cmdTimeout, "nft", "delete", "rule", "bridge", "supapace", "forward", "handle", ruleHandle(t, "bridge", "supapace", "forward", "reach-"+platBr))
	})
	platNet := scratchNet(t, p.name+"-plat", "--internal", "--ipv6=false", "-o", "com.docker.network.bridge.name="+platBr, "--subnet", plat.String())
	for i, a := range p.class.Peers {
		p.peers = append(p.peers, dashPid(t, member(t, fmt.Sprintf("%s-peer%d", p.name, i), platNet, "--ip", a.String())))
	}
	p.alien = dashPid(t, member(t, p.name+"-alien", platNet, "--ip", dashAt(plat, 9).String()))
	args := slices.Concat([]string{"run", "-d", "--name", p.name, "--label", testLabel, "--network", platNet, "--ip", p.listen.String(),
		"--user", fmt.Sprintf("%d:%d", dashcfg.PgcapUID, dashcfg.PgcapUID), "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--read-only", "--memory", "64m", "--memory-swap", "64m", "--pids-limit", "64", "--ulimit", "nofile=1216:1216",
		"-e", "GOMEMLIMIT=32MiB", "-v", p.dir + ":/etc/pgcap:ro"}, dashcfg.NoForwardArgs())
	if bin != "" {
		args = append(args, "-v", bin+":/pgcap:ro")
	}
	t.Cleanup(func() { rmIgnoringAbsent(t, "rm", "-f", p.name) })
	docker(t, append(args, dashcfg.PgcapImage, "/pgcap", "/etc/pgcap/pgcap.json")...)
	for _, i := range slicesIdx {
		s := p.slice(i)
		n := scratchNet(t, fmt.Sprintf("%s-s%d", p.name, i), "--internal", "--ipv6=false", "-o", fmt.Sprintf("com.docker.network.bridge.name=spp99%d%d", k, i),
			"--subnet", s.String(), "--gateway", dashAt(s, 1).String())
		docker(t, "network", "connect", "--ip", dashAt(s, dashcfg.ProxyHost).String(), n, p.name)
		p.cluster[i] = dashPid(t, member(t, fmt.Sprintf("%s-pg%d", p.name, i), n, "--ip", dashAt(s, dashcfg.ClusterHost).String()))
	}
	// Runs before the networks' removal, registered after them.
	t.Cleanup(func() {
		if t.Failed() {
			if r, err := run(cmdTimeout, nil, "docker", "logs", "--tail", "30", p.name); err == nil {
				t.Logf("the scratch proxy's log:\n%s", brief(r.stderr+r.stdout))
			}
		}
		rmIgnoringAbsent(t, "rm", "-f", p.name)
	})
	p.pid = dashPid(t, p.name)
	return p
}

// slice is slice i of the scratch block.
func (p *dashPx) slice(i int) netip.Prefix {
	return netip.PrefixFrom(dashAt(netip.PrefixFrom(p.block.Addr(), 32), i<<(32-dashPxPrefix)), dashPxPrefix)
}

// dashAt is host h of prefix s.
func dashAt(s netip.Prefix, h int) netip.Addr {
	b := s.Addr().As4()
	return netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, binary.BigEndian.Uint32(b[:])+uint32(h))))
}

func (p *dashPx) port(i int) string {
	return netip.AddrPortFrom(p.listen, uint16(p.class.PortBase+i)).String()
}

// table is the scratch proxy's table with allowances (slice → allowance).
func (p *dashPx) table(allow map[int]int) pgcap.Table {
	tb := pgcap.Table{Listen: p.listen, ProjectBlock: p.block, SlicePrefix: dashPxPrefix, MaxConns: p.maxConns,
		PreambleMS: p.preamble, Classes: []pgcap.Class{p.class}, Slices: map[string]map[string]int{}}
	for i, a := range allow {
		tb.Slices[strconv.Itoa(i)] = map[string]int{p.class.Name: a}
	}
	return tb
}

// write puts tb in the table's place by rename, in Marshal's form.
func (p *dashPx) write(t testing.TB, tb pgcap.Table) {
	t.Helper()
	b, err := tb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	p.writeRaw(t, b)
}

func (p *dashPx) writeRaw(t testing.TB, b []byte) {
	t.Helper()
	tmp := filepath.Join(p.dir, ".pgcap.json.tmp")
	if err := os.WriteFile(tmp, b, 0o444); err != nil {
		t.Fatal(err)
	}
	os.Chmod(tmp, 0o444)
	if err := os.Rename(tmp, filepath.Join(p.dir, "pgcap.json")); err != nil {
		t.Fatal(err)
	}
}

// serve writes a table with these allowances and waits until each listed
// slice's port accepts a connection from a peer.
func (p *dashPx) serve(t testing.TB, allow map[int]int) {
	t.Helper()
	// The marker slice, in every other table: its port opening or closing
	// tells that the proxy applied this table.
	p.gen++
	marked := maps.Clone(allow)
	if p.gen%2 == 1 {
		marked[dashPxMarker] = 1
	}
	p.write(t, p.table(marked))
	dashUntil(t, "the scratch proxy applying its table", 20*time.Second, func() bool {
		c, err := dashDialIn(p.peers[0], p.port(dashPxMarker), time.Second)
		if err == nil {
			c.Close()
		}
		return (err == nil) == (p.gen%2 == 1)
	})
	for i := range allow {
		dashUntil(t, fmt.Sprintf("the scratch proxy's port of slice %d", i), 20*time.Second, func() bool {
			c, err := dashDialIn(p.peers[0], p.port(i), time.Second)
			if err == nil {
				c.Close()
			}
			return err == nil
		})
	}
}

// fake runs sp-probe fakepg in mode as slice i's cluster and returns its log.
func (p *dashPx) fake(t testing.TB, i int, mode string) *dashFakeLog {
	t.Helper()
	return dashFake(t, p.cluster[i], netip.AddrPortFrom(dashAt(p.slice(i), dashcfg.ClusterHost), 5432).String(), mode, dashPxPassword)
}

// pg is a connection to slice i through the proxy, authenticated with the
// fake's password, from peer k.
func (p *dashPx) pg(t testing.TB, k, i int) (*pgconn.PgConn, error) {
	t.Helper()
	return dashPgConnect(p.peers[k], p.port(i), "postgres", dashPxPassword)
}

// restarts is the container's restart count and start time.
func (p *dashPx) restarts(t testing.TB) string {
	t.Helper()
	return docker(t, "inspect", "-f", "{{.RestartCount}} {{.State.StartedAt}} {{.State.Running}}", p.name)
}

// ───────── shared helpers of the dashboard's network and wire tests ─────────

// dashNodeTable is the node's own proxy table, as the agent wrote it.
func dashNodeTable(t testing.TB) pgcap.Table {
	b, err := os.ReadFile(filepath.Join(dashcfg.PathsFor(paths).ProxyConf(), "pgcap.json"))
	if err == nil {
		var tb pgcap.Table
		if tb, err = pgcap.ParseTable(b); err == nil {
			return tb
		}
	}
	if t != nil {
		t.Fatalf("the node's proxy table: %v", err)
	}
	panic("reach: the node's proxy table: " + err.Error())
}

// dashNodeClass is the class meta of the node's table.
func dashNodeClass(t testing.TB) pgcap.Class {
	t.Helper()
	for _, c := range dashNodeTable(t).Classes {
		if c.Name == "meta" {
			return c
		}
	}
	t.Fatal("the node's proxy table has no class meta")
	return pgcap.Class{}
}

// dashPid is a running container's namespace pid.
func dashPid(t testing.TB, name string) int {
	t.Helper()
	pid, _ := containerPid(t, name)
	return pid
}

// dashUntil polls cond every 200 ms until it holds, failing after d.
func dashUntil(t testing.TB, what string, d time.Duration, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(d); !cond(); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %v", what, d)
		}
	}
}

// dashDialIn dials addr over TCP from pid's network namespace (0: the node's).
func dashDialIn(pid int, addr string, d time.Duration) (c net.Conn, err error) {
	if pid == 0 {
		return net.DialTimeout("tcp", addr, d)
	}
	if nerr := inNetns(pid, func() { c, err = net.DialTimeout("tcp", addr, d) }); nerr != nil {
		return nil, nerr
	}
	return c, err
}

// dashPgConnect logs in as user with password at addr from pid's namespace,
// as a protocol 3.0 client without TLS.
func dashPgConnect(pid int, addr, user, password string) (*pgconn.PgConn, error) {
	u := url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: addr, Path: "/postgres", RawQuery: "sslmode=disable&connect_timeout=15"}
	cfg, err := pgconn.ParseConfig(u.String())
	if err != nil {
		return nil, err
	}
	cfg.DialFunc = func(ctx context.Context, network, a string) (c net.Conn, err error) {
		if nerr := inNetns(pid, func() { c, err = (&net.Dialer{}).DialContext(ctx, network, a) }); nerr != nil {
			return nil, nerr
		}
		return c, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return pgconn.ConnectConfig(ctx, cfg)
}

// dashExec runs sql by the simple protocol and returns the first value of the
// first row.
func dashExec(c *pgconn.PgConn, sql string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rs, err := c.Exec(ctx, sql).ReadAll()
	if err != nil {
		return "", err
	}
	if len(rs) == 0 || len(rs[0].Rows) == 0 || len(rs[0].Rows[0]) == 0 {
		return "", errors.New("no row")
	}
	return string(rs[0].Rows[0][0]), nil
}

// dashStartupPacket is a protocol 3.0 startup packet for user postgres.
func dashStartupPacket() []byte {
	body := append(binary.BigEndian.AppendUint32(nil, 196608), "user\x00postgres\x00database\x00postgres\x00\x00"...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(4+len(body))), body...)
}

// dashCancelPacket is a cancel request for (pid, key).
func dashCancelPacket(pid, key uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, 16)
	b = binary.BigEndian.AppendUint32(b, 80877102)
	b = binary.BigEndian.AppendUint32(b, pid)
	return binary.BigEndian.AppendUint32(b, key)
}

// dashReadUntil reads c until it is closed or d has passed: what arrived and
// whether the peer closed it (false: still open at the deadline).
func dashReadUntil(c net.Conn, d time.Duration) ([]byte, bool) {
	c.SetReadDeadline(time.Now().Add(d))
	var out []byte
	buf := make([]byte, 64<<10)
	for {
		n, err := c.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			var ne net.Error
			return out, !(errors.As(err, &ne) && ne.Timeout())
		}
	}
}

// dashMsg is one backend message.
type dashMsg struct {
	typ  byte
	body []byte
}

// dashMessages splits backend bytes into messages; a cut last one is dropped.
func dashMessages(b []byte) []dashMsg {
	var out []dashMsg
	for len(b) >= 5 {
		n := int(binary.BigEndian.Uint32(b[1:5]))
		if n < 4 || len(b) < 1+n {
			break
		}
		out = append(out, dashMsg{b[0], b[5 : 1+n]})
		b = b[1+n:]
	}
	return out
}

func dashTypes(ms []dashMsg) string {
	var s []byte
	for _, m := range ms {
		s = append(s, m.typ)
	}
	return string(s)
}

// dashIsRefusal tells whether b is the proxy's refusal a client can read:
// one ErrorResponse FATAL 53300.
func dashIsRefusal(b []byte) bool {
	ms := dashMessages(b)
	return len(ms) == 1 && ms[0].typ == 'E' && bytes.Contains(ms[0].body, []byte("SFATAL\x00")) && bytes.Contains(ms[0].body, []byte("C53300\x00"))
}

// dashFakeLog is a fake backend's log.
type dashFakeLog struct{ path string }

// conns is what each connection sent, by number.
func (l *dashFakeLog) conns(t testing.TB) map[int][]byte {
	t.Helper()
	b, err := os.ReadFile(l.path)
	if err != nil {
		t.Fatal(err)
	}
	m, err := parseFakeLog(b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// dashFake runs `sp-probe fakepg --listen addr --mode mode` as root in pid's
// network namespace (with the password and the salt the post-authentication
// modes need) until cleanup.
func dashFake(t testing.TB, pid int, addr, mode, password string) *dashFakeLog {
	t.Helper()
	dir := t.TempDir()
	l := &dashFakeLog{filepath.Join(dir, "fake.log")}
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte(password), 0o600); err != nil {
		t.Fatal(err)
	}
	argv := []string{probeBin, "fakepg", "--listen", addr, "--mode", mode, "--log", l.path}
	switch mode {
	case "sasl-iter", "scram-low":
		argv = append(argv, "--salt", dashPxSaltHex)
	case "row-huge", "rows-endless", "stall-auth", "escapes", "scram-bad-signature", "copy-both", "param-flood", "rowdesc-wide", "version":
		argv = append(argv, "--password-file", pw, "--salt", dashPxSaltHex)
	}
	if pid != 0 {
		argv = append([]string{"nsenter", "--net=/proc/" + strconv.Itoa(pid) + "/ns/net"}, argv...)
	}
	dashBackground(t, "fakepg "+mode, argv)
	return l
}

// dashBackground starts argv, waits for its "listening" line on stdout and
// kills its process group in cleanup.
func dashBackground(t testing.TB, what string, argv []string) {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 5 * time.Second
	var errb capped
	cmd.Stderr = &errb
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	var once sync.Once
	stop := func() { once.Do(func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); cmd.Wait() }) }
	t.Cleanup(stop)
	got := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(out).ReadString('\n')
		got <- line
		io.Copy(io.Discard, out)
	}()
	select {
	case line := <-got:
		if !strings.HasPrefix(line, "listening ") {
			stop()
			t.Fatalf("%s did not start: %q %s", what, line, brief(errb.String()))
		}
	case <-time.After(15 * time.Second):
		stop()
		t.Fatalf("%s: not listening within 15 s", what)
	}
}

// dashListenIn listens on addr in pid's namespace and serves each accepted
// connection with serve until cleanup.
func dashListenIn(t testing.TB, pid int, addr string, serve func(net.Conn)) {
	t.Helper()
	var l net.Listener
	var err error
	if nerr := inNetns(pid, func() { l, err = net.Listen("tcp", addr) }); nerr != nil || err != nil {
		t.Fatalf("listen %s in %d: %v %v", addr, pid, nerr, err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); serve(c) }()
		}
	}()
}

// dashProxyLog is a container's log since since, both streams.
func dashProxyLog(t testing.TB, name string, since time.Time) string {
	t.Helper()
	r, err := run(cmdTimeout, nil, "docker", "logs", "--since", since.UTC().Format(time.RFC3339Nano), name)
	if err != nil {
		t.Fatal(err)
	}
	return r.stdout + r.stderr
}

// dashLogReasons is the reasons the proxy logged for index i since since.
func dashLogReasons(t testing.TB, name string, since time.Time, i int) []string {
	t.Helper()
	var out []string
	for _, l := range strings.Split(dashProxyLog(t, name, since), "\n") {
		var e struct {
			Index  *int   `json:"index"`
			Reason string `json:"reason"`
		}
		if json.Unmarshal([]byte(l), &e) == nil && e.Index != nil && *e.Index == i {
			out = append(out, e.Reason)
		}
	}
	return out
}

// dashSkmem is the receive and send buffer sizes ss reports for the
// established TCP sockets of pid's namespace whose local or remote port is
// port.
func dashSkmem(t testing.TB, pid int, port int) [][2]int {
	t.Helper()
	out, ok := dashIn(pid, "ss", "-Htmn")
	if !ok {
		t.Fatalf("ss in %d: %s", pid, out)
	}
	var res [][2]int
	lines := strings.Split(out, "\n")
	for k := 0; k+1 < len(lines); k++ {
		f := strings.Fields(lines[k])
		if len(f) < 5 || f[0] != "ESTAB" || !(strings.HasSuffix(f[3], ":"+strconv.Itoa(port)) || strings.HasSuffix(f[4], ":"+strconv.Itoa(port))) {
			continue
		}
		mem := lines[k+1]
		if !strings.Contains(mem, "skmem:") {
			mem = lines[k]
		}
		var rb, tb int
		for _, kv := range strings.Split(strings.Trim(mem[strings.Index(mem, "skmem:")+6:], "() \t"), ",") {
			if v, ok := strings.CutPrefix(kv, "rb"); ok {
				rb, _ = strconv.Atoi(v)
			} else if v, ok := strings.CutPrefix(kv, "tb"); ok {
				tb, _ = strconv.Atoi(v)
			}
		}
		res = append(res, [2]int{rb, tb})
	}
	if len(res) == 0 {
		t.Logf("ss in %d:\n%s", pid, out)
	}
	return res
}

// dashIn runs argv as root in pid's network namespace.
func dashIn(pid int, argv ...string) (string, bool) {
	r, err := run(cmdTimeout, nil, append([]string{"nsenter", "--net=/proc/" + strconv.Itoa(pid) + "/ns/net"}, argv...)...)
	if err != nil {
		return err.Error(), false
	}
	return strings.TrimSpace(r.stdout), r.code == 0
}

// ───────── the test ─────────

func TestDash21_ProxyContract(t *testing.T) {
	needDash(t)
	p := dashPxStart(t, 0, "", 1, 2, 3)
	cl := p.class

	// A raw client from peer 0 at port i: the startup sent, what came back
	// within d, and whether the proxy closed it.
	raw := func(t *testing.T, i int, d time.Duration) ([]byte, bool) {
		c, err := dashDialIn(p.peers[0], p.port(i), 5*time.Second)
		if err != nil {
			t.Fatalf("dial slice %d: %v", i, err)
		}
		defer c.Close()
		c.Write(dashStartupPacket())
		return dashReadUntil(c, d)
	}

	t.Run("auth", func(t *testing.T) {
		p.serve(t, map[int]int{1: 5, 2: 5})
		p.fake(t, 2, "version")
		c, err := p.pg(t, 0, 2)
		if err != nil {
			t.Fatalf("control: the exact exchange through the proxy: %v", err)
		}
		if v, err := dashExec(c, "select 1"); v != "fake-version" {
			t.Fatalf("control: the statement after the exact exchange: %q %v", v, err)
		}
		c.Close(context.Background())
		for _, mode := range []string{"authok", "cleartext", "md5"} {
			t.Run(mode, func(t *testing.T) {
				l := p.fake(t, 1, mode)
				got, closed := raw(t, 1, 5*time.Second)
				if !closed || len(got) != 0 {
					t.Fatalf("%s: the client got %q (closed %v), want the connection closed before it sees the message", mode, got, closed)
				}
				if len(l.conns(t)) == 0 {
					t.Fatalf("%s: the slice's server saw no connection: the close shows nothing about its message", mode)
				}
			})
		}
	})

	t.Run("routing", func(t *testing.T) {
		p.serve(t, map[int]int{1: 5, 2: 5})
		p.fake(t, 1, "version")
		l2 := p.fake(t, 2, "auth-failed")
		if got, _ := raw(t, 2, 5*time.Second); !bytes.Contains(got, []byte("C28P01\x00")) {
			t.Fatalf("port 2: %q, want slice 2's answer (FATAL 28P01)", got)
		}
		n2 := len(l2.conns(t))
		c, err := p.pg(t, 0, 1)
		if err != nil {
			t.Fatalf("port 1: %v, want slice 1's login", err)
		}
		c.Close(context.Background())
		if n := len(l2.conns(t)); n != n2 {
			t.Errorf("a connection to port 1 reached slice 2 (%d connections, was %d)", n, n2)
		}
		// Slice 3 is attached, its cluster listens, and it is not in the table:
		// the kernel refuses its port.
		p.fake(t, 3, "version")
		if v := dashTCP(t, p.peers[0], p.port(3)); v != "refused" {
			t.Errorf("the port of a slice not in the table: %s, want refused by the kernel", v)
		}
		// The node's own proxy: A's port reaches A's cluster, B's B's, and an
		// unplaced slice's port has no socket.
		A, B := fixtureAB(t)
		conf := nodeConf(t)
		ad, _ := dashcfg.For(conf)
		meta := dashPid(t, dashcfg.PgMeta0Name)
		for _, q := range []Project{A, B} {
			addr := netip.AddrPortFrom(ad.Pgcap, uint16(dashcfg.MetaPort(q.SubnetIndex))).String()
			c, err := dashPgConnect(meta, addr, dashcfg.LoginRW, q.PostgresPassword)
			if err != nil {
				t.Fatalf("the node's proxy, %s's port: %v", q.Ref, err)
			}
			got, err := dashExec(c, "select host(inet_server_addr())")
			c.Close(context.Background())
			if want := conf.ClusterAddr(q.SubnetIndex).String(); got != want {
				t.Errorf("the node's proxy, %s's port: the server is at %q (%v), want %s", q.Ref, got, err, want)
			}
		}
		free := lowestFreeSlice(t)
		if v := dashTCP(t, meta, netip.AddrPortFrom(ad.Pgcap, uint16(dashcfg.MetaPort(free))).String()); v != "refused" {
			t.Errorf("the node's proxy, unplaced slice %d: %s, want refused by the kernel", free, v)
		}
	})

	t.Run("constant-memory", func(t *testing.T) {
		p.serve(t, map[int]int{1: 5})
		// Endless rows of 1 KiB: far more than the container's memory if it
		// buffered them, relayed through fixed buffers until the window cuts.
		p.fake(t, 1, "rows-endless")
		c, err := p.pg(t, 0, 1)
		if err != nil {
			t.Fatal(err)
		}
		hj, err := c.Hijack()
		if err != nil {
			t.Fatal(err)
		}
		defer hj.Conn.Close()
		hj.Conn.Write([]byte("Q\x00\x00\x00\x0dselect 1\x00"))
		// Read a little, then hold: the sizes the kernel reports are the ones set.
		hj.Conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		io.ReadFull(hj.Conn, make([]byte, 1<<20))
		for _, port := range []int{cl.PortBase + 1, 5432} {
			mem := dashSkmem(t, p.pid, port)
			if len(mem) != 1 || mem[0][0] != 2*cl.SockBufBytes || mem[0][1] != 2*cl.SockBufBytes {
				t.Errorf("the proxy's socket on port %d: rb, tb %v, want one socket at %d each (twice the set size)", port, mem, 2*cl.SockBufBytes)
			}
		}
		got, closed := dashReadUntil(hj.Conn, 30*time.Second)
		total := int64(len(got)) + 1<<20
		if !closed || total > cl.WindowBytes || total < cl.WindowBytes-1<<20 {
			t.Errorf("endless rows: %d bytes relayed (closed %v), want the connection cut within the window of %d", total, closed, cl.WindowBytes)
		}
		if m := containerMem(t, p.name); m.Peak >= 64<<20 {
			t.Errorf("the proxy's memory peak %d, want under its 64 MiB limit", m.Peak)
		}
		// Control: the same backend bypassing the proxy streams past the window.
		direct, err := dashPgConnect(p.cluster[1], netip.AddrPortFrom(dashAt(p.slice(1), dashcfg.ClusterHost), 5432).String(), "postgres", dashPxPassword)
		if err != nil {
			t.Fatalf("control: the backend directly: %v", err)
		}
		dh, _ := direct.Hijack()
		defer dh.Conn.Close()
		dh.Conn.Write([]byte("Q\x00\x00\x00\x0dselect 1\x00"))
		dh.Conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		if n, err := io.CopyN(io.Discard, dh.Conn, cl.WindowBytes+1<<20); err != nil {
			t.Errorf("control: directly the backend sent %d bytes (%v), want more than the window", n, err)
		}
	})

	t.Run("fault", func(t *testing.T) {
		f := dashPxStart(t, 1, binDir+"/pgcap-faulthook", 1, 2)
		f.serve(t, map[int]int{1: 5, 2: 5})
		f.fake(t, 2, "version")
		// pgcap.FaultMarker of the faulthook build: a message of type '!'.
		dashListenIn(t, f.cluster[1], netip.AddrPortFrom(dashAt(f.slice(1), dashcfg.ClusterHost), 5432).String(), func(c net.Conn) {
			c.Write([]byte{'!', 0, 0, 0, 4})
			io.Copy(io.Discard, c)
		})
		second, err := f.pg(t, 1, 2)
		if err != nil {
			t.Fatalf("the second project's connection: %v", err)
		}
		defer second.Close(context.Background())
		before, since := f.restarts(t), time.Now()
		c, err := dashDialIn(f.peers[0], f.port(1), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.Write(dashStartupPacket())
		if got, closed := dashReadUntil(c, 10*time.Second); !closed || len(got) != 0 {
			t.Errorf("the connection whose server sent the marker: %q (closed %v), want it ended", got, closed)
		}
		c.Close()
		if v, err := dashExec(second, "select 1"); v != "fake-version" {
			t.Errorf("the second project's connection opened before the fault: %q %v, want its statement complete", v, err)
		}
		if after := f.restarts(t); after != before {
			t.Errorf("the container restarted: %s, was %s", after, before)
		}
		if r := strings.Join(dashLogReasons(t, f.name, since, 1), "|"); !strings.Contains(r, "fault: ") {
			t.Errorf("the log names no fault for slice 1: %q", r)
		}
	})

	t.Run("allowance", func(t *testing.T) {
		p.serve(t, map[int]int{1: cl.ConnsPerPeer, 2: 2})
		p.fake(t, 2, "stall")
		var held []net.Conn
		defer func() {
			for _, c := range held {
				c.Close()
			}
		}()
		for range 2 {
			c, err := dashDialIn(p.peers[0], p.port(2), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			c.Write(dashStartupPacket())
			held = append(held, c)
		}
		// The two at the allowance are relayed (the stalled backend answers
		// nothing); the third reads the refusal after its startup packet.
		for _, c := range held {
			if got, closed := dashReadUntil(c, 500*time.Millisecond); closed || len(got) != 0 {
				t.Fatalf("a connection within the allowance: %q, closed %v", got, closed)
			}
		}
		if got, closed := raw(t, 2, 5*time.Second); !closed || !dashIsRefusal(got) {
			t.Errorf("over the allowance: %q (closed %v), want FATAL 53300 and a close", got, closed)
		}
		// The pool of refusals in flight: silent sockets hold its places for
		// the preamble; one past the pool is closed unanswered at once.
		var silent []net.Conn
		for k := range cl.RefusalsMax {
			c, err := dashDialIn(p.peers[k%2], p.port(1), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			silent = append(silent, c)
		}
		defer func() {
			for _, c := range silent {
				c.Close()
			}
		}()
		c, err := dashDialIn(p.peers[0], p.port(1), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		got, closed := dashReadUntil(c, time.Duration(dashNodeTable(t).PreambleMS)*time.Millisecond/2)
		c.Close()
		if !closed || len(got) != 0 || time.Since(start) > time.Second {
			t.Errorf("a socket past the pool: %q, closed %v after %v, want closed unanswered at once", got, closed, time.Since(start))
		}
		// Control: one of the pool's sockets is held open until its preamble.
		if got, closed := dashReadUntil(silent[0], 200*time.Millisecond); closed || len(got) != 0 {
			t.Errorf("control: a socket inside the pool: %q, closed %v, want it held", got, closed)
		}
	})

	t.Run("cancel", func(t *testing.T) {
		p.serve(t, map[int]int{1: 1})
		l := p.fake(t, 1, "stall")
		hold, err := dashDialIn(p.peers[0], p.port(1), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer hold.Close()
		hold.Write(dashStartupPacket())
		if got, closed := dashReadUntil(hold, 500*time.Millisecond); closed || len(got) != 0 {
			t.Fatalf("the connection at the allowance: %q, closed %v", got, closed)
		}
		if got, _ := raw(t, 1, 3*time.Second); !dashIsRefusal(got) {
			t.Fatalf("the project is not at its allowance: a further startup got %q", got)
		}
		// A cancel at the allowance is admitted: exactly its sixteen bytes
		// reach the slice, and nothing sent after them.
		want := dashCancelPacket(4242, 0x5eed)
		c, err := dashDialIn(p.peers[0], p.port(1), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.Write(append(want, "trailing bytes"...))
		dashReadUntil(c, 3*time.Second)
		c.Close()
		// The fake logs what each read returns: wait until the cancel's
		// connection holds sixteen bytes, then read the log once more.
		cancelled := func() []byte {
			for _, b := range l.conns(t) {
				if bytes.HasPrefix(b, want[:8]) {
					return b
				}
			}
			return nil
		}
		dashUntil(t, "the cancel at the slice", 5*time.Second, func() bool { return len(cancelled()) >= len(want) })
		if !bytes.Equal(cancelled(), want) {
			t.Errorf("the cancel reached the slice with other bytes than its sixteen: %v", l.conns(t))
		}
		// Over the cancel allowance: cancels holding their places (their first
		// eight bytes sent, the rest not), and one more is closed before its
		// bytes reach the slice.
		var part []net.Conn
		for range cl.CancelsPerProject {
			pc, err := dashDialIn(p.peers[0], p.port(1), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			pc.Write(dashCancelPacket(1, 1)[:8])
			part = append(part, pc)
		}
		defer func() {
			for _, pc := range part {
				pc.Close()
			}
		}()
		over := dashCancelPacket(7777, 0xbeef)
		oc, err := dashDialIn(p.peers[1], p.port(1), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		oc.Write(over)
		if got, closed := dashReadUntil(oc, time.Second); !closed || len(got) != 0 {
			t.Errorf("a cancel over the allowance: %q, closed %v, want closed unanswered", got, closed)
		}
		oc.Close()
		time.Sleep(time.Second) // ponytail: the window in which a relayed cancel would have reached the fake's log
		for _, b := range l.conns(t) {
			if bytes.Equal(b, over) {
				t.Error("the cancel over the allowance reached the slice")
			}
			// Read again after the wait: bytes that followed the admitted
			// cancel's sixteen would be in the log by now.
			if bytes.HasPrefix(b, want) && len(b) != len(want) {
				t.Errorf("bytes sent after the cancel reached the slice: %d bytes", len(b))
			}
		}
	})

	t.Run("iterations", func(t *testing.T) {
		p.serve(t, map[int]int{1: 5})
		for _, mode := range []string{"scram-low", "sasl-iter"} {
			t.Run(mode, func(t *testing.T) {
				p.fake(t, 1, mode)
				c, err := dashDialIn(p.peers[0], p.port(1), 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				c.Write(dashStartupPacket())
				c.SetReadDeadline(time.Now().Add(5 * time.Second))
				hdr := make([]byte, 9)
				if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 'R' || binary.BigEndian.Uint32(hdr[5:]) != 10 {
					t.Fatalf("the SASL request: %q %v", hdr, err)
				}
				io.ReadFull(c, make([]byte, int(binary.BigEndian.Uint32(hdr[1:5]))-8))
				first := "n,,n=,r=reachnonce0123456789"
				body := append([]byte("SCRAM-SHA-256\x00"), binary.BigEndian.AppendUint32(nil, uint32(len(first)))...)
				body = append(body, first...)
				c.Write(append(binary.BigEndian.AppendUint32([]byte{'p'}, uint32(4+len(body))), body...))
				if got, closed := dashReadUntil(c, 5*time.Second); !closed || len(got) != 0 {
					t.Errorf("%s: after the client-first message the client got %q (closed %v), want a close before the challenge", mode, got, closed)
				}
			})
		}
	})

	t.Run("rate", func(t *testing.T) {
		// An allowance far above what one client at a time holds, so that only
		// the rate can refuse; each attempt reads the first message — the
		// SASL request of an admitted one, the refusal otherwise — and closes,
		// which the proxy does not log. The class served for this sub-test has a
		// low rate, burst 10 and 5 a second, so that the attempts outrun it on
		// any runner; the slices leave the table first, so that their buckets
		// start full at the low burst. Rates are not the table's shape: a
		// reload applies them.
		p.class.ConnsBurst, p.class.ConnsPerSecond = 10, 5
		defer func() { p.class.ConnsBurst, p.class.ConnsPerSecond = cl.ConnsBurst, cl.ConnsPerSecond }()
		p.serve(t, map[int]int{})
		p.serve(t, map[int]int{1: cl.ConnsPerPeer, 2: cl.ConnsPerPeer})
		p.fake(t, 1, "sasl")
		p.fake(t, 2, "sasl")
		attempt := func(i int) byte {
			c, err := dashDialIn(p.peers[0], p.port(i), 5*time.Second)
			if err != nil {
				t.Fatalf("dial slice %d: %v", i, err)
			}
			defer c.Close()
			c.Write(dashStartupPacket())
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			b := make([]byte, 1)
			if _, err := io.ReadFull(c, b); err != nil {
				return 0
			}
			return b[0]
		}
		since := time.Now()
		// Three bursts' worth: at 100 ms an attempt the bucket refills 15 in
		// the time, and 25 < 30.
		refused, n := 0, 3*p.class.ConnsBurst
		for range n {
			if attempt(1) == 'E' {
				refused++
			}
		}
		// B, at the same moment: admitted.
		b := attempt(2)
		if refused == 0 || refused == n {
			t.Errorf("%d reconnects of one project as fast as they go: %d refused, want the burst admitted and some refused", n, refused)
		}
		if b != 'R' {
			t.Errorf("the second project at the same moment: first byte %q, want its SASL request", b)
		}
		if r := strings.Join(dashLogReasons(t, p.name, since, 1), "|"); !strings.Contains(r, "the project's connection rate") {
			t.Errorf("the refusals of slice 1 do not name the rate: %q", r)
		}
		if r := strings.Join(dashLogReasons(t, p.name, since, 2), "|"); strings.Contains(r, "too many connections") {
			t.Errorf("slice 2 was refused: %q", r)
		}
	})

	t.Run("stream", func(t *testing.T) {
		p.serve(t, map[int]int{1: 5})
		p.fake(t, 1, "copy-both")
		c, err := p.pg(t, 0, 1)
		if err != nil {
			t.Fatal(err)
		}
		hj, _ := c.Hijack()
		defer hj.Conn.Close()
		hj.Conn.Write([]byte("Q\x00\x00\x00\x0dselect 1\x00"))
		got, closed := dashReadUntil(hj.Conn, 10*time.Second)
		if !closed || strings.Contains(dashTypes(dashMessages(got)), "W") {
			t.Errorf("a both-ways copy on the class without a stream window: types %q, closed %v, want the connection closed at its header", dashTypes(dashMessages(got)), closed)
		}
	})

	t.Run("count-caps", func(t *testing.T) {
		p.serve(t, map[int]int{1: 5})
		p.fake(t, 1, "param-flood")
		c, err := p.pg(t, 0, 1)
		if err != nil {
			t.Fatal(err)
		}
		hj, _ := c.Hijack()
		defer hj.Conn.Close()
		hj.Conn.Write([]byte("Q\x00\x00\x00\x0dselect 1\x00"))
		got, closed := dashReadUntil(hj.Conn, 10*time.Second)
		if n := strings.Count(dashTypes(dashMessages(got)), "S"); !closed || n > cl.ParamStatusMax {
			t.Errorf("parameter-status messages past the connection's cap: %d relayed, closed %v, want a close at %d", n, closed, cl.ParamStatusMax)
		}
	})

	// Rows 8 and 6 of the bounds table, which the honest chain never lets
	// fire first: authentication complete, and the connection's wall clock,
	// both from the accept.
	t.Run("time-bounds", func(t *testing.T) {
		p.serve(t, map[int]int{1: 5, 2: 5})
		p.fake(t, 1, "stall")
		p.fake(t, 2, "stall-auth")
		auth, wall := time.Duration(cl.AuthMS)*time.Millisecond, time.Duration(cl.WallMS)*time.Millisecond
		start := time.Now()
		got, closed := raw(t, 1, auth+10*time.Second)
		if el := time.Since(start); !closed || len(got) != 0 || el < auth-time.Second || el > auth+5*time.Second {
			t.Errorf("row 8, a server that never authenticates: %q, closed %v after %v, want closed near %v", got, closed, el, auth)
		}
		start = time.Now()
		c, err := p.pg(t, 0, 2)
		if err != nil {
			t.Fatal(err)
		}
		hj, _ := c.Hijack()
		defer hj.Conn.Close()
		hj.Conn.Write([]byte("Q\x00\x00\x00\x0dselect 1\x00"))
		_, closed = dashReadUntil(hj.Conn, wall+10*time.Second)
		if el := time.Since(start); !closed || el < wall-time.Second || el > wall+5*time.Second {
			t.Errorf("row 6, a server that never answers a statement: closed %v after %v, want closed near %v from the accept", closed, el, wall)
		}
	})

	t.Run("reload", func(t *testing.T) {
		p.serve(t, map[int]int{1: 5, 2: 5})
		p.fake(t, 1, "version")
		p.fake(t, 2, "version")
		p.fake(t, 3, "version")
		stay, err := p.pg(t, 0, 1)
		if err != nil {
			t.Fatal(err)
		}
		defer stay.Close(context.Background())
		gone, err := p.pg(t, 0, 2)
		if err != nil {
			t.Fatal(err)
		}
		defer gone.Close(context.Background())
		// A lower allowance for slice 1, slice 3 added, slice 2 removed.
		p.serve(t, map[int]int{1: 1, 3: 5})
		dashUntil(t, "slice 2's port closed", 10*time.Second, func() bool { return dashTCP(t, p.peers[0], p.port(2)) == "refused" })
		if v, err := dashExec(stay, "select 1"); v != "fake-version" {
			t.Errorf("an established connection of a slice that stays: %q %v, want it served", v, err)
		}
		if _, err := dashExec(gone, "select 1"); err == nil {
			t.Error("an open connection of the slice that left still answers")
		}
		if got, _ := raw(t, 1, 3*time.Second); !dashIsRefusal(got) {
			t.Errorf("a new connection of slice 1 over its lowered allowance: %q, want the refusal", got)
		}
		if c, err := p.pg(t, 1, 3); err != nil {
			t.Errorf("the slice that entered: %v", err)
		} else {
			c.Close(context.Background())
		}
		// A table that does not parse (white space) keeps the last good one.
		b, _ := p.table(map[int]int{3: 5}).Marshal()
		var pretty bytes.Buffer
		json.Indent(&pretty, b, "", " ")
		since := time.Now()
		p.writeRaw(t, pretty.Bytes())
		dashUntil(t, "the proxy telling it kept the table", 10*time.Second, func() bool {
			return strings.Contains(dashProxyLog(t, p.name, since), "kept the table in use")
		})
		if v, err := dashExec(stay, "select 1"); v != "fake-version" {
			t.Errorf("after a table that does not parse slice 1's connection: %q %v", v, err)
		}
	})
}

// dashTCP is sp-probe's TCP verdict word for addr from pid's namespace.
func dashTCP(t testing.TB, pid int, addr string) string {
	t.Helper()
	out, _ := dashIn(pid, probeBin, "tcp", addr, "--timeout", "2s")
	f := strings.Fields(out)
	if len(f) == 0 || f[0] == "error" {
		t.Fatalf("probe tcp %s from %d: %q", addr, pid, out)
	}
	return f[0]
}
