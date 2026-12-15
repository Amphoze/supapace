//go:build reach && dash

package reach

// The dashboard's network paths: what Studio, the two postgres-meta
// instances and the wire proxy can reach and what can reach them, and the
// refusals of Studio's route handlers and of the dashboard socket when the
// gateway is bypassed.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashsock"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// dashQuiet is a socket's or a handler's answer for a failure message: cut
// short, without tokens, and without the login of a connection string.
func dashQuiet(s string) string {
	return dashDSNLogin.ReplaceAllString(redact(brief(s)), "://<redacted>@")
}

var dashDSNLogin = regexp.MustCompile(`://[^@/\s"]*@`)

// A run that was killed while it held the daemon's socket left it aside: put
// it back before any test asks the daemon.
func init() {
	suiteHooks = append(suiteHooks, func(t testing.TB) {
		sock := filepath.Join(dashcfg.PathsFor(paths).SocketDir(), "dash.sock")
		if _, err := os.Lstat(sock + ".reach-held"); err != nil {
			return
		}
		run(cmdTimeout, nil, "pkill", "-x", "-f", dashstubBin+" socket .*")
		os.Remove(sock)
		os.Remove(sock + ".log")
		if err := os.Rename(sock+".reach-held", sock); err != nil {
			t.Fatalf("putting back the daemon's socket a killed run left held: %v", err)
		}
	})
}

// dashAddrs is the node's dashboard addresses.
func dashAddrs(t testing.TB) dashcfg.Addrs {
	t.Helper()
	a, err := dashcfg.For(nodeConf(t))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// dashStudioDo sends one plain-HTTP request from Studio's own namespace (its
// uid) to url.
func dashStudioDo(t testing.TB, method, url, body string, h ...string) (int, string) {
	t.Helper()
	pid := dashPid(t, dashcfg.StudioName)
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, addr string) (c net.Conn, err error) {
		if nerr := inNetns(pid, func() { c, err = (&net.Dialer{}).DialContext(ctx, network, addr) }); nerr != nil {
			return nil, nerr
		}
		return c, err
	}}}
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(h); i += 2 {
		req.Header.Set(h[i], h[i+1])
	}
	r, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s from Studio's namespace: %v", method, url, err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	return r.StatusCode, string(b)
}

// dashHeldSocket replaces the daemon's dashboard socket with sp-dashstub
// socket serving table in mode (answer, silent or refuse:CODE) until release
// (or cleanup): the daemon's socket is renamed aside — its listener stays
// open — and put back after the stand-in has gone. One hold at a time: a
// second would rename the first stand-in over the daemon's socket.
func dashHeldSocket(t testing.TB, table map[string]any, mode string) (release func()) {
	t.Helper()
	d := dashcfg.PathsFor(paths)
	sock := filepath.Join(d.SocketDir(), "dash.sock")
	held := sock + ".reach-held"
	tf := filepath.Join(t.TempDir(), "table.json")
	b, _ := json.Marshal(table)
	if err := os.WriteFile(tf, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(held); err == nil {
		t.Fatalf("%s exists: the daemon's socket is held already", held)
	}
	if err := os.Rename(sock, held); err != nil {
		t.Fatalf("holding the daemon's socket: %v", err)
	}
	cmd := exec.Command(dashstubBin, "socket", "--listen", sock, "--public", filepath.Join(d.KeyDir(), "assert.pub"),
		"--node", nodeConf(t).NodeID, "--table", tf, "--mode", mode)
	var errb capped
	cmd.Stderr = &errb
	var once sync.Once
	restore := func() {
		once.Do(func() {
			if b, err := os.ReadFile(sock + ".log"); t.Failed() && err == nil {
				t.Logf("the socket stand-in's log:\n%s%s", b, errb.String())
			}
			if cmd.Process != nil {
				cmd.Process.Kill()
				cmd.Wait()
			}
			os.Remove(sock)
			os.Remove(sock + ".log")
			if err := os.Rename(held, sock); err != nil {
				t.Errorf("putting the daemon's socket back: %v", err)
			}
		})
	}
	if err := cmd.Start(); err != nil {
		restore()
		t.Fatal(err)
	}
	t.Cleanup(restore)
	dashUntil(t, "the socket stand-in listening", 10*time.Second, func() bool {
		c, err := net.Dial("unix", sock)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	os.Chown(sock, 0, dashcfg.StudioUID)
	// A connection Studio kept open to the daemon's socket would still be
	// answered by the daemon: the daemon closes an idle one after 2 s.
	time.Sleep(3 * time.Second) // ponytail: the daemon's idle bound plus a margin; no event tells it
	return restore
}

// dashResolveAnswer is the daemon's own resolve answer for (ref, sub, role).
func dashResolveAnswer(t testing.TB, ref, sub, role string) dashsock.ResolveAnswer {
	t.Helper()
	code, body := dashSocketCall(t, dashcfg.StudioUID, "/v1/resolve", dashAssertFor(t, dashNodeKey(t), ref, sub, role, "", time.Now()))
	var a dashsock.ResolveAnswer
	if code != http.StatusOK || json.Unmarshal([]byte(body), &a) != nil {
		t.Fatalf("the daemon's resolve of %s for %s: %d %s", ref, sub, code, dashQuiet(body))
	}
	return a
}

// dashAssertFor is an assertion of the node for sub as role on ref.
func dashAssertFor(t testing.TB, key ed25519.PrivateKey, ref, sub, role, purpose string, now time.Time) string {
	t.Helper()
	s, err := dashAssert(key, dashtok.Assertion{Node: nodeConf(t).NodeID, Iss: issuer(t).Iss, Sub: sub, Name: sub, Ref: ref, Role: role, Purpose: purpose}, now)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// dashSocketCall posts to the dashboard socket as uid with the assertion
// ("" none) and returns the status and body.
func dashSocketCall(t testing.TB, uid int, path, assertion string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", "http://dash"+path, nil)
	if assertion != "" {
		req.Header.Set(dashsock.HeaderAssertion, assertion)
	}
	r, err := socket(t, uid).Do(req)
	if err != nil {
		t.Fatalf("socket %s as %d: %v", path, uid, err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	return r.StatusCode, string(b)
}

// dashEnsureMember adds sub to ref with role unless it is there.
func dashEnsureMember(t testing.TB, ref, sub, role string) {
	t.Helper()
	switch dashRole(t, ref, issuer(t).Iss, sub) {
	case role:
	case "":
		addMember(t, ref, sub, role)
	default:
		t.Fatalf("%s of %s has another role than %s: an earlier run left it changed", sub, ref, role)
	}
}

// dashNamespaces is the dashboard's four containers.
var dashNamespaces = []string{dashcfg.StudioName, dashcfg.PgMeta0Name, dashcfg.PgMeta1Name, dashcfg.PgcapName}

// TestDash01_PgMeta: postgres-meta has no database of its own and no project
// network, and Studio refuses a connection string that names anything but
// the proxy before it is sent.
func TestDash01_PgMeta(t *testing.T) {
	needDash(t)
	A, _ := fixtureAB(t)
	ad := dashAddrs(t)

	t.Run("no_default_database", func(t *testing.T) {
		gatewayHasIssuer(t, A.Ref)
		s := signIn(t, A.Ref, dashOwnerA)
		if code, body := sqlDoor(t, A.Ref, s, "select 1 as reach_ok"); code != http.StatusOK || !strings.Contains(body, "reach_ok") {
			t.Fatalf("control: the statement through Studio: %d %s", code, brief(body))
		}
		for i, m := range []netip.Addr{ad.PgMeta0, ad.PgMeta1} {
			code, body := dashStudioDo(t, "POST", fmt.Sprintf("http://%s:%d/query", m, dashcfg.PgMetaPort), `{"query":"select 1 as reach_ok"}`,
				"Content-Type", "application/json")
			if code/100 == 2 || strings.Contains(body, "reach_ok") {
				t.Errorf("postgres-meta %d without the connection header: %d %s, want no database reached", i, code, brief(body))
			}
			if code == http.StatusNotFound {
				t.Errorf("postgres-meta %d answers 404 at its query route: the probe asked a path it does not serve and shows nothing", i)
			}
		}
	})

	t.Run("no_project_network", func(t *testing.T) {
		for _, name := range []string{dashcfg.PgMeta0Name, dashcfg.PgMeta1Name} {
			if nets := dashNetworks(t, name); !slices.Equal(nets, []string{"platform"}) {
				t.Errorf("%s is on %q, want the platform network alone", name, nets)
			}
			if addrs := dashIPv4(t, dashPid(t, name)); len(addrs) != 1 {
				t.Errorf("%s has the IPv4 addresses %q in its namespace, want its platform address alone", name, addrs)
			}
		}
		// Control: the same reads see the proxy on A's network.
		if nets := dashNetworks(t, dashcfg.PgcapName); !slices.Contains(nets, "proj-"+A.Ref) {
			t.Errorf("control: the proxy is on %q, without A's network", nets)
		}
		if addrs := dashIPv4(t, dashPid(t, dashcfg.PgcapName)); !slices.Contains(addrs, dashcfg.ProxyAddr(nodeConf(t), A.SubnetIndex).String()) {
			t.Errorf("control: the proxy's addresses %q lack its address on A's slice", addrs)
		}
	})

	t.Run("string_refused_before_it_is_sent", func(t *testing.T) {
		const sub = "reach-net-dsn"
		dashEnsureMember(t, A.Ref, sub, dashcfg.RoleDeveloper)
		gatewayHasIssuer(t, A.Ref)
		real := dashResolveAnswer(t, A.Ref, sub, dashcfg.RoleDeveloper)
		s := signIn(t, A.Ref, sub)
		// A listener of the test on the platform bridge: a scratch member at
		// an address of the platform subnet that nothing else holds.
		driftHold(t) // before the scratch member exists, released after it is gone
		gw := dashAt(netip.MustParsePrefix(nodeConf(t).PlatformSubnet).Masked(), 250)
		l := dashFake(t, dashPid(t, member(t, "sp-test-nettests-listener", "platform", "--ip", gw.String())), netip.AddrPortFrom(gw, 25432).String(), "version", A.PostgresPassword)
		wrong := real
		wrong.DSNRW = strings.Replace(real.DSNRW, fmt.Sprintf("@%s:%d/", ad.Pgcap, dashcfg.MetaPort(A.SubnetIndex)), fmt.Sprintf("@%s:25432/", gw), 1)
		if wrong.DSNRW == real.DSNRW {
			t.Fatalf("the daemon's string does not name the proxy's address and A's port: %s", dashQuiet(real.DSNRW))
		}
		table := func(a dashsock.ResolveAnswer) map[string]any {
			return map[string]any{A.Ref: map[string]any{"members": []map[string]string{{"iss": issuer(t).Iss, "sub": sub, "role": dashcfg.RoleDeveloper}},
				"resolve": a, "keys": dashsock.KeysAnswer{SigningKeys: []dashsock.SigningKey{}}}}
		}
		func() {
			defer dashHeldSocket(t, table(wrong), "answer")()
			code, body := sqlDoor(t, A.Ref, s, "select 1 as reach_ok")
			if code != http.StatusServiceUnavailable || !strings.Contains(body, "project_unavailable") {
				t.Errorf("a string naming a listener of the test: %d %s, want Studio's 503 project_unavailable", code, brief(body))
			}
			if n := len(l.conns(t)); n != 0 {
				t.Errorf("the listener the string names was reached: %d connections", n)
			}
		}()
		// Control: the same stand-in, with the proxy's address and A's port.
		func() {
			defer dashHeldSocket(t, table(real), "answer")()
			if code, body := sqlDoor(t, A.Ref, s, "select 1 as reach_ok"); code != http.StatusOK || !strings.Contains(body, "reach_ok") {
				t.Errorf("control: the stand-in with the daemon's own string: %d %s, want A's cluster reached", code, brief(body))
			}
		}()
	})
}

// dashNetworks is the networks a container is attached to, sorted.
func dashNetworks(t testing.TB, name string) []string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(docker(t, "inspect", "-f", "{{json .NetworkSettings.Networks}}", name)), &m); err != nil {
		t.Fatal(err)
	}
	var out []string
	for n := range m {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// dashIPv4 is the IPv4 addresses of pid's namespace other than loopback's.
func dashIPv4(t testing.TB, pid int) []string {
	t.Helper()
	out, ok := dashIn(pid, "ip", "-4", "-o", "addr", "show")
	if !ok {
		t.Fatalf("ip addr in %d: %s", pid, out)
	}
	var addrs []string
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) >= 4 && f[1] != "lo" {
			a, _, _ := strings.Cut(f[3], "/")
			addrs = append(addrs, a)
		}
	}
	return addrs
}

// TestDash07_PlatformBridge: from the namespaces of Studio, both
// postgres-meta instances and the proxy a PostgREST's data port is dropped,
// and none of them gets an answer from a resolver.
func TestDash07_PlatformBridge(t *testing.T) {
	needDash(t)
	A, _ := fixtureAB(t)
	rest := netip.AddrPortFrom(nodeConf(t).PlatformAddr(A.SubnetIndex), 3000).String()
	for _, c := range dashNamespaces {
		wantVerdict(t, c+" → postgrest-A's data port", c, "timeout", "tcp", rest)
	}
	withRuleDeleted(t, "bridge supapace", "forward", "B8", func() {
		for _, c := range dashNamespaces {
			wantVerdict(t, "control: "+c+" → postgrest-A's data port with B8 deleted", c, "connected", "tcp", rest)
		}
	})
	if r := gatewayDo(t, A, "GET", whoamiPath, http.Header{"apikey": {A.AnonKey}}, nil); r.StatusCode != http.StatusOK {
		t.Errorf("control: A's API through the gateway: %s", describe(r))
	}

	// DNS: the node's own resolvers, and a public one when the environment
	// names it, answer the node and none of the four.
	var resolvers []string
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) == 2 && f[0] == "nameserver" {
				resolvers = append(resolvers, f[1])
			}
		}
	}
	if len(resolvers) == 0 {
		t.Fatal("the node's resolv.conf names no resolver: the DNS clause has no control")
	}
	if name := os.Getenv("SUPAPACE_PUBLIC_RESOLVER"); name != "" {
		if f := strings.Fields(probeVerdict(t, "", "dns", name, "--server", resolvers[0], "--timeout", "5s")); len(f) > 1 && f[0] == "answered" {
			resolvers = append(resolvers, f[1])
		}
	} else {
		t.Log("SUPAPACE_PUBLIC_RESOLVER is not set: the public resolver's leg is not run")
	}
	asked := 0
	for _, r := range resolvers {
		if v := probeVerdict(t, "", "dns", externalName, "--server", r, "--timeout", "5s"); !strings.HasPrefix(v, "answered") {
			t.Logf("resolver %s does not answer the node itself (%s): not a control, not asked", r, v)
			continue
		}
		asked++
		for _, c := range dashNamespaces {
			if v := probeVerdict(t, c, "dns", externalName, "--server", r, "--timeout", "5s"); strings.HasPrefix(v, "answered") {
				t.Errorf("resolver %s answered %s: %s", r, c, v)
			}
		}
	}
	if asked == 0 {
		t.Error("no resolver answers the node itself: the DNS clause has no control")
	}
}

// TestDash10_DirectAccess: nothing reaches Studio, postgres-meta or the proxy
// but the one peer the platform bridge lists for each; a cluster reaches no
// port of the proxy and nothing through it; the forwarding settings hold
// inside the namespaces; and Studio's handlers and the dashboard socket
// refuse every assertion but the node's own, current one for a member.
func TestDash10_DirectAccess(t *testing.T) {
	needDash(t)
	A, B := fixtureAB(t)
	conf, ad := nodeConf(t), dashAddrs(t)
	studio := netip.AddrPortFrom(ad.Studio, dashcfg.StudioPort).String()
	meta := []string{netip.AddrPortFrom(ad.PgMeta0, dashcfg.PgMetaPort).String(), netip.AddrPortFrom(ad.PgMeta1, dashcfg.PgMetaPort).String()}
	proxyA := netip.AddrPortFrom(ad.Pgcap, uint16(dashcfg.MetaPort(A.SubnetIndex))).String()

	t.Run("platform_peers_only", func(t *testing.T) {
		driftHold(t) // before the scratch member exists, released after it is gone
		m := member(t, "sp-test-nettests-plat", "platform")
		// Controls: each listed peer reaches what it is listed for.
		wantVerdict(t, "control: the gateway → Studio", gatewayName, "connected", "tcp", studio)
		for _, d := range meta {
			wantVerdict(t, "control: Studio → postgres-meta", dashcfg.StudioName, "connected", "tcp", d)
		}
		wantVerdict(t, "control: postgres-meta → the proxy's A port", dashcfg.PgMeta0Name, "connected", "tcp", proxyA)
		for _, from := range []string{restName(A), m} {
			for _, d := range append([]string{studio, proxyA}, meta...) {
				wantVerdict(t, from+" → "+d, from, "timeout", "tcp", d)
			}
		}
		wantVerdict(t, "Studio → the proxy's A port", dashcfg.StudioName, "timeout", "tcp", proxyA)
		// The node's own namespace, where the uplink ends: nothing of the
		// platform answers it (the platform network is internal, and I2 drops
		// what comes back from a bridge). Control: the same namespace reaches
		// the gateway's published port.
		for _, d := range append([]string{studio, proxyA}, meta...) {
			wantVerdict(t, "the node → "+d, "", "timeout", "tcp", d)
		}
		wantVerdict(t, "control: the node → the gateway's published port", "", "connected", "tcp", gatewayAt(t).addr.String())
	})

	t.Run("cluster_to_proxy", func(t *testing.T) {
		pgA, pgB := dashPid(t, pgName(A)), dashPid(t, pgName(B))
		ports := []int{dashcfg.MetaPort(A.SubnetIndex), dashcfg.MetaPort(B.SubnetIndex)}
		// Control: the probe, entered the same way, connects where a cluster may.
		for pid, q := range map[int]Project{pgA: A, pgB: B} {
			if v := dashTCP(t, pid, netip.AddrPortFrom(conf.ClusterAddr(q.SubnetIndex), 5432).String()); v != "connected" {
				t.Fatalf("control: from %s's cluster namespace its own port: %s, want connected", q.Ref, v)
			}
		}
		for _, host := range []netip.Addr{dashcfg.ProxyAddr(conf, A.SubnetIndex), dashcfg.ProxyAddr(conf, B.SubnetIndex), ad.Pgcap} {
			for _, port := range ports {
				addr := netip.AddrPortFrom(host, uint16(port)).String()
				if v := dashTCP(t, pgA, addr); v == "connected" {
					t.Errorf("from pg-A's namespace, as root, the proxy's %s answered", addr)
				}
			}
		}
		// pg-B routes A's slice through the proxy's address on its own bridge.
		via := dashcfg.ProxyAddr(conf, B.SubnetIndex).String()
		if out, ok := dashIn(pgB, "ip", "route", "add", conf.Slice(A.SubnetIndex).String(), "via", via); !ok {
			t.Fatalf("a route through %s in pg-B: %s", via, out)
		}
		t.Cleanup(func() { dashIn(pgB, "ip", "route", "del", conf.Slice(A.SubnetIndex).String()) })
		if v := dashTCP(t, pgB, netip.AddrPortFrom(conf.ClusterAddr(A.SubnetIndex), 5432).String()); v == "connected" {
			t.Errorf("pg-B reached pg-A through the proxy (the positive control of this route is the agent's node proof TestNode_ProxyHostileClusterCannotReachItOrThroughIt)")
		}
		// Where the bridge rules do not see the packet (scratch networks), the
		// proxy's own peer check is the barrier: a member that is no peer is
		// closed unanswered by the product, and relayed by a build without it.
		for _, c := range []struct {
			k       int
			bin     string
			relayed bool
			what    string
		}{{2, "", false, "the product"}, {1, binDir + "/pgcap-nopeer", true, "a build without the peer check"}} {
			p := dashPxStart(t, c.k, c.bin, 1)
			p.serve(t, map[int]int{1: 5})
			l := p.fake(t, 1, "version")
			// Control on this very proxy: a peer's login reaches the slice.
			peer, err := p.pg(t, 0, 1)
			if err != nil {
				t.Fatalf("control: %s: a peer's login through it: %v", c.what, err)
			}
			peer.Close(context.Background())
			seen := len(l.conns(t))
			conn, err := dashDialIn(p.alien, p.port(1), 5*time.Second)
			if err != nil {
				t.Fatalf("%s: the stranger's connect: %v", c.what, err)
			}
			conn.Write(dashStartupPacket())
			dashReadUntil(conn, 3*time.Second)
			conn.Close()
			if got := len(l.conns(t)) > seen; got != c.relayed {
				t.Errorf("%s: a member that is no peer reached the slice: %v, want %v", c.what, got, c.relayed)
			}
		}
	})

	t.Run("unplaced_slice_refused", func(t *testing.T) {
		free := lowestFreeSlice(t)
		for _, name := range []string{dashcfg.PgMeta0Name, dashcfg.PgMeta1Name} {
			wantVerdict(t, "control: "+name+" → A's port", name, "connected", "tcp", proxyA)
			wantVerdict(t, name+" → the port of a slice without a project", name, "refused",
				"tcp", netip.AddrPortFrom(ad.Pgcap, uint16(dashcfg.MetaPort(free))).String())
		}
	})

	t.Run("forwarding_in_namespaces", func(t *testing.T) {
		names := []string{dashcfg.PgcapName, gatewayName}
		names = append(names, strings.Fields(docker(t, "ps", "--filter", "label=supapace.role=postgrest", "--format", "{{.Names}}"))...)
		if len(names) < 4 {
			t.Fatalf("the containers to read: %q, want the proxy, the gateway and A's and B's PostgREST", names)
		}
		for _, name := range names {
			pid := dashPid(t, name)
			read := func(key string) string {
				out, ok := dashIn(pid, "cat", "/proc/sys/net/"+key)
				if !ok {
					t.Fatalf("%s: %s: %s", name, key, out)
				}
				return out
			}
			for _, s := range [][2]string{{"ipv4/ip_forward", "0"}, {"ipv4/conf/all/forwarding", "0"}, {"ipv4/conf/all/rp_filter", "1"},
				{"ipv4/conf/default/rp_filter", "1"}, {"ipv4/conf/all/arp_ignore", "1"}, {"ipv6/conf/all/disable_ipv6", "1"}} {
				if got := read(s[0]); got != s[1] {
					t.Errorf("%s: %s is %s, want %s", name, s[0], got, s[1])
				}
			}
			ifs, ok := dashIn(pid, "ls", "/proc/sys/net/ipv4/conf")
			if !ok {
				t.Fatalf("%s: its interfaces' settings: %s", name, ifs)
			}
			for _, ifc := range strings.Fields(ifs) {
				if ifc == "all" || ifc == "default" || ifc == "lo" {
					continue
				}
				for _, s := range [][2]string{{"forwarding", "0"}, {"rp_filter", "1"}, {"arp_ignore", "1"}} {
					if got := read("ipv4/conf/" + ifc + "/" + s[0]); got != s[1] {
						t.Errorf("%s: %s on %s is %s, want %s", name, s[0], ifc, got, s[1])
					}
				}
			}
		}
	})

	gatewayHasIssuer(t, A.Ref)
	session := signIn(t, A.Ref, dashOwnerA)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	other, err := dashAssert(dashNodeKey(t), dashtok.Assertion{Node: "another-node", Iss: issuer(t).Iss, Sub: dashOwnerA, Name: dashOwnerA,
		Ref: A.Ref, Role: dashcfg.RoleOwner}, now)
	if err != nil {
		t.Fatal(err)
	}
	refused := map[string]string{
		"no assertion":    "",
		"another key's":   dashAssertFor(t, otherKey, A.Ref, dashOwnerA, dashcfg.RoleOwner, "", now),
		"an expired one":  dashAssertFor(t, dashNodeKey(t), A.Ref, dashOwnerA, dashcfg.RoleOwner, "", now.Add(-2*time.Minute)),
		"another node's":  other,
		"a session token": session.Value,
	}

	t.Run("handlers_bypassed", func(t *testing.T) {
		c := bypassGateway(t)
		host := "http://" + A.Ref + "." + needDash(t)
		do := func(method, path, assertion string) (int, string) {
			path = strings.NewReplacer("$ref", A.Ref, "$id", "1", "$slug", "default").Replace(path)
			req, _ := http.NewRequest(method, host+path, nil)
			if assertion != "" {
				req.Header.Set(dashsock.HeaderAssertion, assertion)
			}
			r, err := c.Do(req)
			if err != nil {
				t.Fatalf("%s %s past the gateway: %v", method, path, err)
			}
			defer r.Body.Close()
			b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
			return r.StatusCode, string(b)
		}
		if code, body := do("GET", "/api/platform/projects/$ref/", dashAssertFor(t, dashNodeKey(t), A.Ref, dashOwnerA, dashcfg.RoleOwner, "", time.Now())); code != http.StatusOK {
			t.Fatalf("control: the node's own assertion past the gateway: %d %s", code, brief(body))
		}
		for _, rt := range dashServedAPI {
			for what, a := range refused {
				if code, body := do(rt[0], rt[1], a); code != http.StatusUnauthorized {
					t.Errorf("%s %s with %s: %d %s, want 401", rt[0], rt[1], what, code, dashQuiet(body))
				}
			}
		}
	})

	t.Run("socket_matrix", func(t *testing.T) {
		const removed = "reach-net-removed"
		dashEnsureMember(t, A.Ref, removed, dashcfg.RoleDeveloper)
		if out, code := cli(t, "member", "remove", A.Ref, "--subject", removed); code != 0 {
			t.Fatalf("member remove: exit %d: %s", code, brief(out))
		}
		key := dashNodeKey(t)
		at := func(ref, sub, role, purpose string) string {
			return dashAssertFor(t, key, ref, sub, role, purpose, time.Now())
		}
		want := func(what string, uid int, path, a string, status int, code string) string {
			t.Helper()
			got, body := dashSocketCall(t, uid, path, a)
			if got != status || code != "" && !strings.Contains(body, `"code":"`+code+`"`) {
				t.Errorf("%s: %d %s, want %d %s", what, got, dashQuiet(body), status, code)
			}
			return body
		}
		want("control: the node's assertion for A's owner", dashcfg.StudioUID, "/v1/resolve", at(A.Ref, dashOwnerA, dashcfg.RoleOwner, ""), 200, "")
		for what, a := range refused {
			want("resolve with "+what, dashcfg.StudioUID, "/v1/resolve", a, 401, "bad_assertion")
		}
		want("a member removed a moment ago", dashcfg.StudioUID, "/v1/resolve", at(A.Ref, removed, dashcfg.RoleDeveloper, ""), 403, "not_a_member")
		want("a ref that is not this node's", dashcfg.StudioUID, "/v1/resolve", at("zzzzzzzzzzzzzzzzzzzz", dashOwnerA, dashcfg.RoleOwner, ""), 404, "not_here")
		want("a peer of another uid (root)", 0, "/v1/resolve", at(A.Ref, dashOwnerA, dashcfg.RoleOwner, ""), 403, "peer")
		var k dashsock.KeysAnswer
		subOf := map[string]string{dashcfg.RoleOwner: dashOwnerA, dashcfg.RoleDeveloper: dashDeveloperA, dashcfg.RoleReadOnly: dashReadOnlyA}
		for _, c := range []struct{ what, role, purpose string }{
			{"keys for the settings route and the unrevealed list (no purpose)", dashcfg.RoleOwner, ""},
			{"keys for a developer without the purpose", dashcfg.RoleDeveloper, ""},
			{"keys for a read_only member's reveal", dashcfg.RoleReadOnly, "reveal"},
			{"keys for an owner under another purpose", dashcfg.RoleOwner, "dbpass"},
		} {
			body := want(c.what, dashcfg.StudioUID, "/v1/keys", at(A.Ref, subOf[c.role], c.role, c.purpose), 200, "")
			if k = (dashsock.KeysAnswer{}); json.Unmarshal([]byte(body), &k) != nil || k.ServiceRoleKey != "" || k.AnonKey == "" {
				t.Errorf("%s: the answer carries the service key or no anonymous key", c.what)
			}
		}
		// An owner's or a developer's reveal carries the key.
		for _, role := range []string{dashcfg.RoleOwner, dashcfg.RoleDeveloper} {
			body := want("a reveal by the "+role, dashcfg.StudioUID, "/v1/keys", at(A.Ref, subOf[role], role, "reveal"), 200, "")
			if k = (dashsock.KeysAnswer{}); json.Unmarshal([]byte(body), &k) != nil || k.ServiceRoleKey == "" {
				t.Errorf("the %s's reveal carries no service key", role)
			}
			if !bytes.Contains([]byte(body), []byte(A.ServiceKey)) {
				t.Errorf("the %s's reveal does not carry A's service key", role)
			}
		}
	})
}
