//go:build reach

// Bare-node tests of the pooler's rules, the outbound network's and the limit
// table's. Those of the main tables load the main file alone; those named
// TestLimit_ start from fullNode and need the limit table's module on the host.
package nft

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

const (
	poolerIngress = "10.212.8.3" // poolcfg's ingress address of the default node
	poolerIP      = "10.212.0.8"
	platDBIP      = "10.212.0.7"
	pgcapIP       = "10.212.0.6"
	egressSubnet  = "10.212.10.0/24"
	egressHost    = "10.212.10.1"
	egress1IP     = "10.212.10.5"
	egress2IP     = "10.212.10.6"
	egress3IP     = "10.212.10.7"
	publicIP      = "203.0.113.9" // the tests' public address: a documentation-range address of the neighbour
	srcA          = "10.215.252.2"
	srcB          = "10.215.252.3"
	srcC          = "10.215.252.4"
	srcD          = "10.215.252.5"
)

// limitHelper is the helper modes of this file: dialfrom tcp ADDR SRC |
// holdn tcp ADDR SRC N | sendports udp HOST FIRST COUNT | sendfrom udp ADDR
// SRC | icmpflow TYPE CODE ADDR.
func limitHelper(a []string) (int, bool) {
	switch {
	case len(a) == 4 && a[0] == "dialfrom" && a[1] == "tcp":
		// One connect from the local address SRC; a verdict like dial's.
		d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(a[3])}}
		c, err := d.Dial("tcp4", a[2])
		if err == nil {
			c.Close()
			fmt.Println("connected")
			return 0, true
		}
		var ne net.Error
		switch {
		case strings.Contains(err.Error(), "refused"):
			fmt.Println("refused")
			return 1, true
		case asTimeout(err, &ne):
			fmt.Println("timeout")
			return 2, true
		}
		fmt.Println("error", err)
		return 3, true
	case len(a) == 5 && a[0] == "holdn" && a[1] == "tcp":
		// N connections from SRC, opened one after another and each kept in
		// use (a line out and back twice a second, so one that is cut shows)
		// until standard input ends. "open K of N" once all are tried, "alive
		// K" at the end: those that never failed.
		n, _ := strconv.Atoi(a[4])
		d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(a[3])}}
		var conns []net.Conn
		for i := 0; i < n; i++ {
			if c, err := d.Dial("tcp4", a[2]); err == nil {
				conns = append(conns, c)
			}
		}
		fmt.Println("open", len(conns), "of", n)
		stop := make(chan struct{})
		var alive atomic.Int64
		var wg sync.WaitGroup
		for _, c := range conns {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				r := bufio.NewReader(c)
				for i := 0; ; i++ {
					c.SetDeadline(time.Now().Add(5 * time.Second))
					msg := fmt.Sprintf("line %d\n", i)
					if _, err := c.Write([]byte(msg)); err != nil {
						return
					}
					if got, err := r.ReadString('\n'); err != nil || got != msg {
						return
					}
					select {
					case <-stop:
						alive.Add(1)
						return
					case <-time.After(500 * time.Millisecond):
					}
				}
			}()
		}
		io.Copy(io.Discard, os.Stdin)
		close(stop)
		wg.Wait()
		fmt.Println("alive", alive.Load())
		return 0, true
	case len(a) == 4 && a[0] == "dnsserve" && a[1] == "udp":
		return dnsServe(a[2], a[3]), true
	case len(a) == 5 && a[0] == "synports" && a[1] == "tcp":
		// One SYN to each of COUNT ports of HOST, from FIRST on, each socket
		// closed at once: the SYN leaves inside connect, and closing a socket
		// in SYN_SENT sends nothing. To a host that does not answer, COUNT
		// half-open flows, each tracked as SYN_SENT.
		ip := net.ParseIP(a[2]).To4()
		first, _ := strconv.Atoi(a[3])
		n, _ := strconv.Atoi(a[4])
		if ip == nil {
			fmt.Println("error usage", a)
			return 3, true
		}
		sent := 0
		for i := 0; i < n; i++ {
			fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
			if err != nil {
				fmt.Println("error", err)
				return 3, true
			}
			sa := &syscall.SockaddrInet4{Port: first + i}
			copy(sa.Addr[:], ip)
			if err := syscall.Connect(fd, sa); err == syscall.EINPROGRESS {
				sent++
			}
			syscall.Close(fd)
		}
		fmt.Println("sent", sent)
		return 0, true
	case len(a) == 5 && a[0] == "sendports" && a[1] == "udp":
		// One datagram to each of COUNT ports of HOST, from FIRST on: COUNT flows.
		first, _ := strconv.Atoi(a[3])
		n, _ := strconv.Atoi(a[4])
		c, err := net.ListenPacket("udp4", ":0")
		if err != nil {
			fmt.Println("error", err)
			return 3, true
		}
		sent := 0
		for i := 0; i < n; i++ {
			if _, err := c.WriteTo([]byte("fill"), &net.UDPAddr{IP: net.ParseIP(a[2]), Port: first + i}); err == nil {
				sent++
			}
			time.Sleep(time.Millisecond)
		}
		fmt.Println("sent", sent)
		return 0, true
	case len(a) == 4 && a[0] == "sendfrom" && a[1] == "udp":
		// Three datagrams to ADDR from the local address SRC.
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(a[3])})
		if err != nil {
			fmt.Println("error", err)
			return 3, true
		}
		ua, err := net.ResolveUDPAddr("udp4", a[2])
		if err != nil {
			fmt.Println("error", err)
			return 3, true
		}
		for i := 0; i < 3; i++ {
			if _, err := c.WriteTo([]byte("spnft from "+a[3]), ua); err != nil {
				fmt.Println("error", err)
				return 3, true
			}
			time.Sleep(time.Millisecond)
		}
		fmt.Println("sent")
		return 0, true
	case len(a) == 4 && a[0] == "icmpflow":
		// A TCP connection to ADDR, then one ICMP message of TYPE and CODE to
		// ADDR's host that quotes a packet of that connection as the host sent
		// it: to a router on the way it is an error related to the flow. Needs
		// a raw socket (root in this namespace).
		typ, _ := strconv.Atoi(a[1])
		code, _ := strconv.Atoi(a[2])
		c, err := net.DialTimeout("tcp4", a[3], 2*time.Second)
		if err != nil {
			fmt.Println("error", err)
			return 3, true
		}
		defer c.Close()
		local, remote := c.LocalAddr().(*net.TCPAddr), c.RemoteAddr().(*net.TCPAddr)
		// The quoted packet: remote -> local, its IPv4 header and the first 8 bytes of TCP.
		q := make([]byte, 28)
		q[0], q[6], q[8], q[9] = 0x45, 0x40, 63, 6
		binary.BigEndian.PutUint16(q[2:], 40)
		copy(q[12:16], remote.IP.To4())
		copy(q[16:20], local.IP.To4())
		binary.BigEndian.PutUint16(q[10:], inetSum(q[:20]))
		binary.BigEndian.PutUint16(q[20:], uint16(remote.Port))
		binary.BigEndian.PutUint16(q[22:], uint16(local.Port))
		msg := append([]byte{byte(typ), byte(code), 0, 0, 0, 0, 0, 0}, q...)
		if typ == 5 { // a redirect names a gateway: this host
			copy(msg[4:8], local.IP.To4())
		}
		binary.BigEndian.PutUint16(msg[2:], inetSum(msg))
		raw, err := net.DialIP("ip4:icmp", &net.IPAddr{IP: local.IP}, &net.IPAddr{IP: remote.IP})
		if err != nil {
			fmt.Println("error", err)
			return 3, true
		}
		defer raw.Close()
		if _, err := raw.Write(msg); err != nil {
			fmt.Println("error", err)
			return 3, true
		}
		time.Sleep(300 * time.Millisecond) // the message is on its way before the connection ends
		fmt.Println("sent")
		return 0, true
	}
	return 0, false
}

// inetSum is the Internet checksum of b.
func inetSum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// ───────── scratch objects ─────────

// openNetwork is a scratch network on the named bridge on which Docker itself
// keeps nothing out — its drop of unpublished ports is switched off — so that
// only our tables stand between a neighbour and a member.
func openNetwork(t *testing.T, name, bridge, subnet string, opts ...string) {
	t.Helper()
	network(t, name, append([]string{"--subnet", subnet, "-o", "com.docker.network.bridge.name=" + bridge,
		"-o", "com.docker.network.bridge.gateway_mode_ipv4=nat-unprotected"}, opts...)...)
}

// nbAddr gives the neighbour one more address, routed through it by the node.
func nbAddr(t *testing.T, nb int, addr string) {
	t.Helper()
	must(t, inNS(nb, "ip", "addr", "add", addr+"/32", "dev", "spnftp")...)
	t.Cleanup(func() { try(t, "ip", "route", "del", addr+"/32") })
	must(t, "ip", "route", "add", addr+"/32", "via", "10.215.250.2")
}

// replaceRule puts text in the place of the rule r until the test's next load.
func replaceRule(t *testing.T, r ruleRef, text string) {
	t.Helper()
	must(t, "nft", "replace", "rule", r.family, r.table(), r.chain, "handle", strconv.Itoa(handleOf(t, r)), text)
}

// dialFrom is one TCP connect from pid's namespace with the source address src.
func dialFrom(t *testing.T, pid int, addr, src string) string {
	t.Helper()
	return verdictOf(t, addr, append([]string{"env", helperEnv + "=1"}, asTenant(pid, self(t), "dialfrom", "tcp", addr, src)...))
}

// holder is a running holdn helper.
type holder struct {
	t   *testing.T
	in  io.WriteCloser
	out *bufio.Reader
	cmd *exec.Cmd
}

// hold opens n connections from src in pid's namespace to addr and keeps them
// in use; all n must open.
func hold(t *testing.T, pid int, addr, src string, n int) *holder {
	t.Helper()
	argv := append([]string{"env", helperEnv + "=1"}, asTenant(pid, self(t), "holdn", "tcp", addr, src, strconv.Itoa(n))...)
	cmd := exec.Command(argv[0], argv[1:]...)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	h := &holder{t, in, bufio.NewReader(out), cmd}
	if got, want := h.line(time.Duration(n+10)*3*time.Second), fmt.Sprintf("open %d of %d", n, n); got != want {
		t.Fatalf("holding %d connections from %s to %s: %q, want %q", n, src, addr, got, want)
	}
	return h
}

func (h *holder) line(wait time.Duration) string {
	h.t.Helper()
	got := make(chan string, 1)
	go func() {
		s, _ := h.out.ReadString('\n')
		got <- strings.TrimSpace(s)
	}()
	select {
	case s := <-got:
		return s
	case <-time.After(wait):
		h.t.Fatalf("the holder said nothing within %s", wait)
		return ""
	}
}

// end closes the held connections and returns how many were alive to the end.
func (h *holder) end() int {
	h.t.Helper()
	h.in.Close()
	n, err := strconv.Atoi(strings.TrimPrefix(h.line(30*time.Second), "alive "))
	if err != nil {
		h.t.Fatalf("the holder's last line: %v", err)
	}
	return n
}

// elements is the number of elements of a set of the limit table.
func elements(t *testing.T, set string) int {
	t.Helper()
	out := must(t, "nft", "list", "set", "inet", "supapace_limit", set)
	_, elems, ok := strings.Cut(out, "elements = {")
	if !ok {
		return 0
	}
	return strings.Count(elems, "ct count")
}

// lowerSetSize rewrites the limit file with another size for one set and
// loads it: the file differs from the one loaded, so the table is replaced.
func lowerSetSize(t *testing.T, p nodecfg.Paths, set string, size int) {
	t.Helper()
	b, err := os.ReadFile(p.NftLimitFile())
	if err != nil {
		t.Fatal(err)
	}
	var have int
	prefix := "set " + set + " { type ipv4_addr; flags dynamic; size "
	_, rest, ok := strings.Cut(string(b), prefix)
	if _, err := fmt.Sscanf(rest, "%d;", &have); !ok || err != nil {
		t.Fatalf("no size of %s in the limit file", set)
	}
	edited := strings.Replace(string(b), fmt.Sprintf("%s%d;", prefix, have), fmt.Sprintf("%s%d;", prefix, size), 1)
	if err := os.WriteFile(p.NftLimitFile(), []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	load(t, p)
	if out := must(t, "nft", "-t", "list", "set", "inet", "supapace_limit", set); !strings.Contains(out, fmt.Sprintf("size %d\n", size)) {
		t.Fatalf("the loaded set %s has not size %d:\n%s", set, size, out)
	}
}

// ───────── the ingress bridge: two members, two ports each ─────────

// ingressOpen is the ingress bridge without Docker's own protection, the
// gateway and the pooler on it at their addresses, a third member, and a
// neighbour that routes the ingress subnet through the node.
func ingressOpen(t *testing.T) (gw, pooler, third, nb int) {
	t.Helper()
	openNetwork(t, "spnft-ingress", nodecfg.IngressBridge, "10.212.8.0/24")
	gw = member(t, "spnft-gw", "spnft-ingress", ingressGW)
	pooler = member(t, "spnft-pooler", "spnft-ingress", poolerIngress)
	third = member(t, "spnft-ingress-3", "spnft-ingress", "10.212.8.4")
	nb = neighbour(t)
	must(t, inNS(nb, "ip", "route", "add", "10.212.8.0/24", "via", "10.215.250.1")...)
	return gw, pooler, third, nb
}

func TestIngress_OnlyNamedPortsRouted(t *testing.T) {
	p := node(t)
	gw, pooler, third, nb := ingressOpen(t)
	if a := poolcfg.Static(nodecfg.Default("sp.test")).PoolerIngress.String(); a != poolerIngress {
		t.Fatalf("the default node's pooler ingress address is %s", a)
	}
	admin := fmt.Sprintf("%s:%d", poolerIngress, poolcfg.AdminPort)
	named := []struct {
		pid  int
		addr string
	}{{gw, ingressGW + ":8080"}, {gw, ingressGW + ":8443"},
		{pooler, fmt.Sprintf("%s:%d", poolerIngress, poolcfg.SessionPort)}, {pooler, fmt.Sprintf("%s:%d", poolerIngress, poolcfg.TxnPort)}}
	others := []struct {
		pid  int
		addr string
	}{{pooler, admin}, {pooler, poolerIngress + ":4369"}, {pooler, poolerIngress + ":20000"}, {gw, ingressGW + ":9000"},
		{third, "10.212.8.4:5432"}, {third, "10.212.8.4:8443"}}
	for _, l := range append(named, others...) {
		listen(t, l.pid, l.addr)
		// The node itself reaches every listener: its packets are not routed.
		texpect(t, "node -> "+l.addr, probe(t, hostNS, l.addr), "connected")
	}
	for _, l := range named {
		texpect(t, "neighbour -> "+l.addr+" (named)", probe(t, nb, l.addr), "connected")
	}
	for _, l := range others {
		texpect(t, "neighbour -> "+l.addr+" (not named)", probe(t, nb, l.addr), "timeout")
	}
	// Deleting the drop into the ingress bridge shows nothing: the drop into
	// any bridge stands behind it.
	withDeleted(t, p, ruleRefs("F11"), func() {
		texpect(t, "neighbour -> the pooler's admin port with F11 deleted (F4 drops)", probe(t, nb, admin), "timeout")
	})
	// Control: an accept for the probed port in the drop's place. The port
	// answers, so on this network nothing but our rules kept it closed.
	func() {
		defer load(t, p)
		replaceRule(t, ruleRef{"inet", "forward", "F11"},
			fmt.Sprintf(`oifname "spi0" ip daddr %s tcp dport %d accept comment "F11"`, poolerIngress, poolcfg.AdminPort))
		texpect(t, "control: neighbour -> the pooler's admin port with an accept in F11's place", probe(t, nb, admin), "connected")
		texpect(t, "neighbour -> another port of the pooler meanwhile (F4)", probe(t, nb, poolerIngress+":4369"), "timeout")
	}()
	texpect(t, "neighbour -> the pooler's admin port, restored", probe(t, nb, admin), "timeout")
	// Each accept is what lets its two ports in.
	for label, addrs := range map[string][]string{"F3": {named[0].addr, named[1].addr}, "F10": {named[2].addr, named[3].addr}} {
		withDeleted(t, p, ruleRefs(label), func() {
			for _, l := range named {
				want := "connected"
				if l.addr == addrs[0] || l.addr == addrs[1] {
					want = "timeout"
				}
				texpect(t, "neighbour -> "+l.addr+" with "+label+" deleted", probe(t, nb, l.addr), want)
			}
		})
	}
}

// ───────── the platform bridge: the pooler's two flows ─────────

func TestPlatformBridge_PoolerPairsOnly(t *testing.T) {
	p := node(t)
	isolatedPlatform(t)
	a, err := poolcfg.For(nodecfg.Default("sp.test"))
	if err != nil || a.Pooler.String() != poolerIP || a.PlatformDB.String() != platDBIP {
		t.Fatalf("the default node's pooler addresses: %v %v", a, err)
	}
	type m struct{ name, ip string }
	ms := []m{{"pooler", poolerIP}, {"platdb", platDBIP}, {"pgcap", pgcapIP}, {"gw", gatewayIP}, {"other", secondIP}}
	pid := map[string]int{}
	for _, x := range ms {
		pid[x.name] = member(t, "spnft-pp-"+x.name, "spnft-plat", x.ip)
	}
	ip := func(name string) string {
		for _, x := range ms {
			if x.name == name {
				return x.ip
			}
		}
		t.Fatalf("no member %s", name)
		return ""
	}
	type target struct{ owner, addr string }
	var targets []target
	for _, x := range []struct {
		owner string
		ports []int
	}{
		// The pooler's own ports: nobody opens one over this bridge.
		{"pooler", []int{poolcfg.AdminPort, poolcfg.SessionPort, poolcfg.TxnPort, 4369}},
		{"platdb", []int{5432, 5433}},
		// The first and the last pool port, the port after it, and a meta port.
		{"pgcap", []int{a.PoolPortLo, a.PoolPortHi, a.PoolPortHi + 1, 20000}},
		{"other", []int{5432, a.PoolPortLo}},
	} {
		for _, port := range x.ports {
			addr := fmt.Sprintf("%s:%d", ip(x.owner), port)
			listen(t, pid[x.owner], addr)
			targets = append(targets, target{x.owner, addr})
		}
	}
	flows := map[string]string{
		"pooler>" + fmt.Sprintf("%s:5432", platDBIP):            "B15",
		"pooler>" + fmt.Sprintf("%s:%d", pgcapIP, a.PoolPortLo): "B16",
		"pooler>" + fmt.Sprintf("%s:%d", pgcapIP, a.PoolPortHi): "B16",
	}
	sweep := func(when string, want func(rule string) string) {
		for _, from := range ms {
			for _, to := range targets {
				if to.owner == from.name {
					continue
				}
				expect(t, fmt.Sprintf("%s -> %s %s", from.name, to.addr, when), pid[from.name], to.addr, want(flows[from.name+">"+to.addr]))
			}
		}
	}
	// The member at the pooler's address opens its two flows and nothing else;
	// no other member opens them, and none opens anything at the pooler's address.
	sweep("(loaded)", func(rule string) string {
		if rule != "" {
			return "connected"
		}
		return "timeout"
	})
	// Control: without the drop of every other new connection, every pair connects.
	withDeleted(t, p, []ruleRef{B8}, func() {
		sweep("with B8 deleted", func(string) string { return "connected" })
	})
	for _, del := range []string{"B15", "B16"} {
		withDeleted(t, p, ruleRefs(del), func() {
			for k, rule := range flows {
				_, to, _ := strings.Cut(k, ">")
				want := "connected"
				if rule == del {
					want = "timeout"
				}
				expect(t, fmt.Sprintf("pooler -> %s with %s deleted", to, del), pid["pooler"], to, want)
			}
		})
	}
}

// ───────── the outbound bridge ─────────

// egress is the outbound network on its bridge, open on Docker's side, with
// the neighbour holding the tests' public address.
func egress(t *testing.T, opts ...string) (nb int) {
	t.Helper()
	if nodecfg.EgressBridge != "spe0" || nodecfg.Default("sp.test").Egress() != egressSubnet {
		t.Fatalf("the outbound network is %s on %s", nodecfg.Default("sp.test").Egress(), nodecfg.EgressBridge)
	}
	openNetwork(t, "spnft-egress", nodecfg.EgressBridge, egressSubnet, opts...)
	nb = neighbour(t)
	nbAddr(t, nb, publicIP)
	return nb
}

func TestEgress_PublicOnly(t *testing.T) {
	p := node(t)
	nb := egress(t)
	m := member(t, "spnft-eg1", "spnft-egress", egress1IP)
	public := publicIP + ":7002"
	listen(t, nb, public)
	texpect(t, "node -> the public address (allowed peer)", probe(t, hostNS, public), "connected")
	texpect(t, "member -> the public address", probe(t, m, public), "connected")

	// TCP only: a datagram and an echo request to the same public address are
	// dropped, while the TCP connect above, on the same path, arrives. Control:
	// with F8's protocol match taken out, both arrive.
	f8 := ruleRef{"inet", "forward", "F8"}
	udp := receiver(t, nb, publicIP+":7003")
	pinged := func() bool {
		_, _, code, err := exe(nil, inNS(m, "ping", "-c", "1", "-W", "1", publicIP)...)
		return err == nil && code == 0
	}
	tsend(t, m, publicIP+":7003", "-", 3)
	if udp(2 * time.Second) {
		t.Error("member -> the public address over UDP: a datagram arrived")
	}
	if pinged() {
		t.Error("member -> the public address over ICMP: an echo request was answered")
	}
	func() {
		defer load(t, p)
		replaceRule(t, f8, fmt.Sprintf(`iifname "spe0" ip saddr %s ct state new ip daddr != { %s } accept comment "F8"`, egressSubnet, strings.Join(specialPurpose4, ", ")))
		tsend(t, m, publicIP+":7003", "-", 3)
		if !udp(2 * time.Second) {
			t.Error("control: with F8's protocol match taken out, nothing arrived over UDP")
		}
		if !pinged() {
			t.Error("control: with F8's protocol match taken out, the echo request was not answered")
		}
	}()
	texpect(t, "member -> the public address over TCP, restored", probe(t, m, public), "connected")

	// Not public: each address is on the neighbour, as the public one is, and is
	// refused by the set alone — with its block taken out of the set it connects.
	rows := []struct{ what, addr, block string }{
		{"a private address (192.168)", "192.168.0.1", "192.168.0.0/16"},
		{"a private address (172.16)", "172.16.0.1", "172.16.0.0/12"},
		{"a shared-address-space address", "100.64.0.1", "100.64.0.0/10"},
		{"a link-local address", "169.254.169.254", "169.254.0.0/16"},
		{"a private address (10), the neighbour's own", "10.215.250.2", "10.0.0.0/8"},
	}
	for _, r := range rows {
		if r.addr != "10.215.250.2" {
			nbAddr(t, nb, r.addr)
		}
		target := r.addr + ":7002"
		listen(t, nb, target)
		texpect(t, "node -> "+r.what+" (allowed peer)", probe(t, hostNS, target), "connected")
		texpect(t, "member -> "+r.what, probe(t, m, target), "timeout")
		var set []string
		for _, b := range specialPurpose4 {
			if b != r.block {
				set = append(set, b)
			}
		}
		if len(set) != len(specialPurpose4)-1 {
			t.Fatalf("%s is no block of the set", r.block)
		}
		func() {
			defer load(t, p)
			replaceRule(t, f8, fmt.Sprintf(`iifname "spe0" ip saddr %s ct state new meta l4proto tcp ip daddr != { %s } accept comment "F8"`, egressSubnet, strings.Join(set, ", ")))
			texpect(t, "control: member -> "+r.what+" with "+r.block+" out of the set", probe(t, m, target), "connected")
		}()
		texpect(t, "member -> "+r.what+", restored", probe(t, m, target), "timeout")
	}

	// The host's own addresses, also one in a public range: what a member sends
	// to the host is not routed, and no member opens anything on the host.
	nodeAddr(t, "10.215.251.1/32")
	must(t, "ip", "addr", "add", "203.0.113.77/32", "dev", "spnftd")
	hostAddrs := []string{egressHost + ":7100", "10.215.251.1:7100", "203.0.113.77:7100"}
	for _, a := range hostAddrs {
		listen(t, hostNS, a)
		texpect(t, "node -> its own "+a, probe(t, hostNS, a), "connected")
		texpect(t, "member -> the host's "+a, probe(t, m, a), "timeout")
	}
	withDeleted(t, p, ruleRefs("I2"), func() {
		for _, a := range hostAddrs {
			texpect(t, "control: member -> the host's "+a+" with I2 deleted", probe(t, m, a), "connected")
		}
	})

	// IPv6: the cause, not a timeout. The member has no IPv6 address, so a
	// connect fails at once; and in the loaded table nothing before the drop
	// of everything routed out of a bridge accepts an IPv6 packet of this bridge.
	if out := must(t, inNS(m, "ip", "-6", "-o", "addr", "show", "scope", "global")...); strings.TrimSpace(out) != "" {
		t.Errorf("the member has an IPv6 address:\n%s", out)
	}
	o, _, code, err := exe(nil, append([]string{"env", helperEnv + "=1"}, asTenant(m, self(t), "dial", "tcp", "[2001:db8::1]:7002", "-")...)...)
	if err != nil || code != 1 || strings.TrimSpace(o) != "unreachable" {
		t.Errorf("member -> an IPv6 address: %q exit %d %v, want unreachable at once", strings.TrimSpace(o), code, err)
	}
	chain := must(t, "nft", "list", "chain", "inet", "supapace", "forward")
	before, _, ok := strings.Cut(chain, `meta iifkind "bridge" drop comment "F2"`)
	if !ok {
		t.Fatalf("F2 is not in the loaded table:\n%s", chain)
	}
	egressRules := 0
	for _, l := range strings.Split(before, "\n") {
		if !strings.Contains(l, `iifname "spe0"`) {
			continue
		}
		egressRules++
		// F18 admits only UDP to port 53 of the outbound resolver.
		lookups := strings.Contains(l, "ip daddr "+outboundDNSIP+" udp dport 53 accept")
		if !strings.Contains(l, "ct state established,related accept") && !strings.Contains(l, "meta l4proto tcp ip daddr != {") && !lookups {
			t.Errorf("a rule before F2 accepts more than replies, new TCP flows and lookups from the outbound bridge: %s", strings.TrimSpace(l))
		}
	}
	if egressRules != 3 {
		t.Errorf("%d rules name the outbound bridge before F2, want F12, F8 and F18:\n%s", egressRules, before)
	}
}

func TestEgress_MembersNeverReachEachOther(t *testing.T) {
	p := node(t)
	egress(t, "-o", "com.docker.network.bridge.enable_icc=true")
	m1 := member(t, "spnft-eg1", "spnft-egress", egress1IP)
	m2 := member(t, "spnft-eg2", "spnft-egress", egress2IP)
	target := egress2IP + ":5432"
	listen(t, m2, target)
	texpect(t, "member -> another member", arpDropped(t, m1, target), "blocked")
	// Deleting the drop shows nothing: the chain's last rule drops the same frame.
	withDeleted(t, p, ruleRefs("B17"), func() {
		texpect(t, "member -> another member with B17 deleted (B9 drops)", arpDropped(t, m1, target), "blocked")
	})
	// Control: an accept before it.
	func() {
		defer load(t, p)
		must(t, "nft", "insert", "rule", "bridge", "supapace", "forward", "handle", strconv.Itoa(handleOf(t, ruleRef{"bridge", "forward", "B17"})),
			`meta ibrname "spe0" accept`)
		must(t, inNS(m1, "ip", "neigh", "flush", "all")...)
		texpect(t, "control: member -> another member with an accept before B17", probe(t, m1, target), "connected")
	}()
	must(t, inNS(m1, "ip", "neigh", "flush", "all")...)
	must(t, inNS(m2, "ip", "neigh", "flush", "all")...)
	texpect(t, "member -> another member, restored", arpDropped(t, m1, target), "blocked")
}

func TestEgress_NothingNewRoutedIn(t *testing.T) {
	p := node(t)
	nb := egress(t)
	m := member(t, "spnft-eg1", "spnft-egress", egress1IP)
	must(t, inNS(nb, "ip", "route", "add", egressSubnet, "via", "10.215.250.1")...)
	target, public := egress1IP+":5432", publicIP+":7002"
	listen(t, m, target)
	listen(t, nb, public)
	texpect(t, "neighbour -> a member, routed", probe(t, nb, target), "timeout")
	// Control: without the drop of everything routed into a bridge the same
	// connect is answered — Docker keeps nothing out of this network.
	withDeleted(t, p, []ruleRef{F4}, func() {
		texpect(t, "control: neighbour -> a member with F4 deleted", probe(t, nb, target), "connected")
	})
	texpect(t, "neighbour -> a member, restored", probe(t, nb, target), "timeout")
	// What is routed in is the replies of the member's own flows, by one rule.
	texpect(t, "member -> the public address", probe(t, m, public), "connected")
	withDeleted(t, p, ruleRefs("F9"), func() {
		texpect(t, "member -> the public address with F9 deleted (no reply comes in)", probe(t, m, public), "timeout")
	})
	if f9 := must(t, "nft", "list", "chain", "inet", "supapace", "forward"); !strings.Contains(f9, `oifname "spe0" ct state established,related accept comment "F9"`) {
		t.Errorf("F9 in the loaded table accepts more than replies:\n%s", f9)
	}
}

// ───────── the limit table ─────────

// limitLab is the open ingress bridge with the pooler listening on its two
// ports, and a neighbour holding four more source addresses.
func limitLab(t *testing.T) (session, txn string, nb int) {
	t.Helper()
	must(t, "env", helperEnv+"=1", self(t), "ctflush")
	_, pooler, _, nb := ingressOpen(t)
	session, txn = fmt.Sprintf("%s:%d", poolerIngress, poolcfg.SessionPort), fmt.Sprintf("%s:%d", poolerIngress, poolcfg.TxnPort)
	listen(t, pooler, session)
	listen(t, pooler, txn)
	for _, s := range []string{srcA, srcB, srcC, srcD} {
		nbAddr(t, nb, s)
	}
	return session, txn, nb
}

func TestLimit_SourceAtItsLimitRefusedOtherConnects(t *testing.T) {
	p := fullNode(t)
	session, txn, nb := limitLab(t)
	// The limit is over both ports together.
	h1 := hold(t, nb, session, srcA, poolcfg.SourceConnMax/2)
	h2 := hold(t, nb, txn, srcA, poolcfg.SourceConnMax-poolcfg.SourceConnMax/2)
	texpect(t, "one more from the source at its limit, session port", dialFrom(t, nb, session, srcA), "refused")
	texpect(t, "one more from the source at its limit, transaction port", dialFrom(t, nb, txn, srcA), "refused")
	texpect(t, "another source meanwhile", dialFrom(t, nb, session, srcB), "connected")
	if n := elements(t, "pool_src4"); n < 1 {
		t.Errorf("%d sources in the set, want the one that holds connections", n)
	}
	// Control, last (the reload after it starts the counts again): without
	// the count's rule the same connect is answered.
	withDeleted(t, p, ruleRefs("L1"), func() {
		texpect(t, "control: one more from the source with L1 deleted", dialFrom(t, nb, session, srcA), "connected")
	})
	if a, b := h1.end(), h2.end(); a+b != poolcfg.SourceConnMax {
		t.Errorf("%d of the %d held connections were alive to the end", a+b, poolcfg.SourceConnMax)
	}
}

func TestLimit_ReloadKeepsCountsAndPassesNothing(t *testing.T) {
	p := fullNode(t)
	session, _, nb := limitLab(t)
	// 200 connections in use: one source at its limit and three more.
	hs := []*holder{hold(t, nb, session, srcA, poolcfg.SourceConnMax), hold(t, nb, session, srcB, 64), hold(t, nb, session, srcC, 64), hold(t, nb, session, srcD, 8)}
	texpect(t, "one more from the source at its limit", dialFrom(t, nb, session, srcA), "refused")
	// Across 20 reloads the source keeps trying: every attempt is refused.
	attempt := append([]string{"env", helperEnv + "=1"}, asTenant(nb, self(t), "dialfrom", "tcp", session, srcA)...)
	stop, done := make(chan struct{}), make(chan [2]int, 1)
	go func() {
		var refused, other int
		for {
			select {
			case <-stop:
				done <- [2]int{refused, other}
				return
			default:
			}
			o, _, _, _ := exe(nil, attempt...)
			if strings.TrimSpace(o) == "refused" {
				refused++
			} else {
				other++
				t.Logf("an attempt during the reloads: %q", strings.TrimSpace(o))
			}
		}
	}()
	for i := 0; i < 20; i++ {
		load(t, p)
		if n := elements(t, "pool_src4"); n != 4 {
			t.Errorf("reload %d: %d sources in the set, want 4", i, n)
		}
	}
	close(stop)
	if n := <-done; n[0] < 20 || n[1] != 0 {
		t.Errorf("attempts of the source at its limit during 20 reloads: %d refused, %d not; want every one refused, at least 20", n[0], n[1])
	}
	texpect(t, "one more from the source at its limit, after the reloads", dialFrom(t, nb, session, srcA), "refused")
	// Control: a load that does replace the limit table starts the counts
	// again, and the same connect is answered. No reload cut a connection.
	must(t, "nft", "delete", "table", "inet", "supapace_limit")
	load(t, p)
	texpect(t, "control: one more from the source once the limit table was replaced", dialFrom(t, nb, session, srcA), "connected")
	alive := 0
	for _, h := range hs {
		alive += h.end()
	}
	if alive != 200 {
		t.Errorf("%d of 200 held connections were alive to the end", alive)
	}
}

func TestLimit_CheckStableWhileTheSetChanges(t *testing.T) {
	p := fullNode(t)
	session, _, nb := limitLab(t)
	withElements := func() string { return must(t, "nft", "-s", "list", "table", "inet", "supapace_limit") }
	terse := func() string { return must(t, "nft", "-s", "-t", "list", "table", "inet", "supapace_limit") }
	shown := false
	check := func(when string) {
		t.Helper()
		if err := Check(t.Context(), p); err != nil {
			t.Errorf("Check %s: %v", when, err)
			if !shown { // once: what the check compared
				shown = true
				t.Logf("the limit table, listed without elements:\n%s", terse())
			}
		}
	}
	empty, emptyTerse := withElements(), terse()
	check("with empty sets")
	h1 := hold(t, nb, session, srcA, 5)
	check("with one source")
	h2 := hold(t, nb, session, srcB, 3)
	check("with two sources")
	// Control: a listing with the elements is another one now.
	if n := elements(t, "pool_src4"); n != 2 || withElements() == empty {
		t.Fatalf("control: the set did not change (%d elements)", n)
	}
	// What this nft prints of the set's content in a listing without elements
	// (the number of elements, on a kernel that reports it): for the record.
	if now := terse(); now != emptyTerse {
		t.Logf("the listing without elements differs from the empty set's; the check leaves the number of elements out:\n%s", now)
	}
	// Sources come and go while it is checked.
	bin := self(t)
	stop, done := make(chan struct{}), make(chan int, 1)
	go func() {
		n := 0
		for {
			select {
			case <-stop:
				done <- n
				return
			default:
			}
			for _, s := range []string{srcC, srcD} {
				exe(nil, append([]string{"env", helperEnv + "=1"}, asTenant(nb, bin, "dialfrom", "tcp", session, s)...)...)
				n++
			}
		}
	}()
	for i := 0; i < 50; i++ {
		check(fmt.Sprintf("%d, while sources come and go", i))
	}
	close(stop)
	if n := <-done; n == 0 {
		t.Error("no source came or went during the checks")
	}
	if a, b := h1.end(), h2.end(); a != 5 || b != 3 {
		t.Errorf("held connections alive to the end: %d and %d, want 5 and 3", a, b)
	}
	check("after the sources left")
}

func TestLimit_FullSetRefusesAFurtherSource(t *testing.T) {
	p := fullNode(t)
	session, _, nb := limitLab(t)
	lowerSetSize(t, p, "pool_src4", 3)
	hs := []*holder{hold(t, nb, session, srcA, 1), hold(t, nb, session, srcB, 1), hold(t, nb, session, srcC, 1)}
	if n := elements(t, "pool_src4"); n != 3 {
		t.Fatalf("%d sources in a set of size 3", n)
	}
	// The drop, not the count's reset: the further source is not in the set.
	texpect(t, "a further source with the set full", dialFrom(t, nb, session, srcD), "timeout")
	texpect(t, "a source in the full set", dialFrom(t, nb, session, srcA), "connected")
	if out := must(t, "nft", "list", "set", "inet", "supapace_limit", "pool_src4"); strings.Contains(out, srcD) {
		t.Errorf("the further source is in the full set:\n%s", out)
	}
	// Control, last: without the companion rule the further source connects,
	// uncounted.
	withDeleted(t, p, ruleRefs("L2"), func() {
		texpect(t, "control: a further source with L2 deleted", dialFrom(t, nb, session, srcD), "connected")
		if out := must(t, "nft", "list", "set", "inet", "supapace_limit", "pool_src4"); strings.Contains(out, srcD) {
			t.Errorf("control: the further source is counted:\n%s", out)
		}
	})
	for _, h := range hs {
		if h.end() != 1 {
			t.Error("a held connection was not alive to the end")
		}
	}
}

// silentIP is a public address the neighbour drops in silence (a blackhole
// route): a SYN sent there is never answered, so its flow stays tracked as
// SYN_SENT and counted.
const silentIP = "203.0.113.10"

func TestLimit_EgressFlowsCountedPerMember(t *testing.T) {
	p := fullNode(t)
	must(t, "env", helperEnv+"=1", self(t), "ctflush")
	nb := egress(t)
	must(t, inNS(nb, "ip", "route", "add", "blackhole", silentIP+"/32")...)
	t.Cleanup(func() { try(t, "ip", "route", "del", silentIP+"/32") })
	must(t, "ip", "route", "add", silentIP+"/32", "via", "10.215.250.2")
	m1 := member(t, "spnft-eg1", "spnft-egress", egress1IP)
	m2 := member(t, "spnft-eg2", "spnft-egress", egress2IP)
	public := publicIP + ":7300"
	listen(t, nb, public)
	texpect(t, "member -> the public address over TCP", probe(t, m1, public), "connected")
	// How long an unanswered SYN's flow stays tracked: everything below must
	// happen within it, or the fill would drain before the further flow.
	life, err := strconv.Atoi(strings.TrimSpace(must(t, "cat", "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_syn_sent")))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	// As many flows as a member may have tracked, and a few more: a SYN to
	// each of as many ports of an address that never answers. A refused SYN
	// would not do — the reset closes its flow, and a closed flow is not counted.
	fill := poolcfg.EgressFlowMax + 64
	argv := append([]string{"env", helperEnv + "=1"}, asTenant(m1, self(t), "synports", "tcp", silentIP, "20000", strconv.Itoa(fill))...)
	if o, e, code, err := exe(nil, argv...); err != nil || code != 0 || strings.TrimSpace(o) != fmt.Sprintf("sent %d", fill) {
		t.Fatalf("opening %d flows: %q %q exit %d %v", fill, o, e, code, err)
	}
	texpect(t, "a member at its count of flows -> the public address", probe(t, m1, public), "timeout")
	texpect(t, "another member meanwhile", probe(t, m2, public), "connected")
	// Control, last: without the count's rule the member's further flow passes.
	withDeleted(t, p, ruleRefs("L3"), func() {
		texpect(t, "control: with L3 deleted, the member at its count", probe(t, m1, public), "connected")
	})
	took := time.Since(start)
	t.Logf("an unanswered SYN's flow is tracked for %d s; fill, probes and control took %v", life, took.Round(time.Millisecond))
	if took >= time.Duration(life)*time.Second {
		t.Errorf("the test took %v, longer than an unanswered flow is tracked (%d s): the count may have drained", took, life)
	}
}

func TestLimit_EgressSetFullRefusesAFurtherMember(t *testing.T) {
	p := fullNode(t)
	must(t, "env", helperEnv+"=1", self(t), "ctflush")
	nb := egress(t)
	m1 := member(t, "spnft-eg1", "spnft-egress", egress1IP)
	m2 := member(t, "spnft-eg2", "spnft-egress", egress2IP)
	m3 := member(t, "spnft-eg3", "spnft-egress", egress3IP)
	public := publicIP + ":7002"
	listen(t, nb, public)
	lowerSetSize(t, p, "egress_src4", 2)
	hs := []*holder{hold(t, m1, public, egress1IP, 1), hold(t, m2, public, egress2IP, 1)}
	if n := elements(t, "egress_src4"); n != 2 {
		t.Fatalf("%d members in a set of size 2", n)
	}
	texpect(t, "a further member with the set full", probe(t, m3, public), "timeout")
	texpect(t, "a member in the full set", probe(t, m1, public), "connected")
	// Control, last: without the companion rule the further member's flow passes.
	withDeleted(t, p, ruleRefs("L4"), func() {
		texpect(t, "control: a further member with L4 deleted", probe(t, m3, public), "connected")
	})
	for _, h := range hs {
		if h.end() != 1 {
			t.Error("a held connection was not alive to the end")
		}
	}
}

// ───────── ICMP errors of a flow routed into the ingress bridge ─────────

const (
	farLink = "10.215.253.0/30" // between the neighbour (.1) and the namespace behind it (.2)
	farIP   = "10.215.253.2"
)

// farClient is a namespace behind the neighbour, on a link whose neighbour end
// takes packets of at most 1300 bytes while the client's end does not say so:
// what a member sends the client at full size, the neighbour answers with an
// ICMP error ("fragmentation needed") addressed to that member.
func farClient(t *testing.T, nb int) int {
	t.Helper()
	cmd := exec.Command("unshare", "--net", "sleep", "86400")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	pid := cmd.Process.Pid
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		self, _ := os.Readlink("/proc/self/ns/net")
		if ns, _ := os.Readlink("/proc/" + strconv.Itoa(pid) + "/ns/net"); ns != "" && ns != self {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the far namespace did not appear")
		}
	}
	t.Cleanup(func() { try(t, "ip", "link", "del", "spnftm") })
	must(t, "ip", "link", "add", "spnftm", "type", "veth", "peer", "name", "spnftq")
	must(t, "ip", "link", "set", "spnftm", "netns", strconv.Itoa(nb))
	must(t, "ip", "link", "set", "spnftq", "netns", strconv.Itoa(pid))
	must(t, inNS(nb, "ip", "addr", "add", "10.215.253.1/30", "dev", "spnftm")...)
	must(t, inNS(nb, "ip", "link", "set", "spnftm", "mtu", "1300", "up")...)
	must(t, inNS(nb, "sh", "-c", "echo 1 >/proc/sys/net/ipv4/ip_forward")...)
	must(t, inNS(pid, "ip", "addr", "add", farIP+"/30", "dev", "spnftq")...)
	must(t, inNS(pid, "ip", "link", "set", "spnftq", "up")...)
	must(t, inNS(pid, "ip", "link", "set", "lo", "up")...)
	must(t, inNS(pid, "ip", "route", "add", "default", "via", "10.215.253.1")...)
	t.Cleanup(func() { try(t, "ip", "route", "del", farLink) })
	must(t, "ip", "route", "add", farLink, "via", "10.215.250.2")
	return pid
}

// A client behind a path with a smaller packet size: the gateway learns that
// size from the ICMP error a router on the path sends it, and only then does
// its answer arrive. That error is routed into the ingress bridge by one rule;
// an ICMP packet that belongs to no flow is not.
func TestIngress_RelatedICMPReachesTheGateway(t *testing.T) {
	p := node(t)
	gw, _, _, nb := ingressOpen(t)
	far := farClient(t, nb)
	addr := ingressGW + ":8443"
	serveHelper(t, gw, "tlsserve", addr)
	want := fmt.Sprintf("got %d %x", transferSize, sha256.Sum256(body()))
	// The neighbour itself, on a full-size path: the server and the transfer work.
	if got, code := tlsGetFrom(t, nb, addr); code != 0 || got != want {
		t.Fatalf("neighbour -> gateway, a transfer of %d bytes: %q exit %d", transferSize, got, code)
	}
	learnt := func() bool {
		return strings.Contains(must(t, inNS(gw, "ip", "route", "get", farIP)...), "mtu 1300")
	}
	if learnt() {
		t.Fatal("the gateway knows the far path's size before anything was sent")
	}
	// Control first, while the gateway knows nothing of the path: without the
	// rule the error is dropped, the gateway never learns the size, and the
	// transfer does not arrive.
	withDeleted(t, p, ruleRefs("F13"), func() {
		if got, code := tlsGetFrom(t, far, addr); code == 0 {
			t.Errorf("control: with F13 deleted the transfer over the smaller path arrived: %q", got)
		}
		if learnt() {
			t.Error("control: with F13 deleted the gateway learnt the path's size")
		}
	})
	if got, code := tlsGetFrom(t, far, addr); code != 0 || got != want {
		t.Errorf("far client -> gateway over the smaller path: %q exit %d, want the whole transfer", got, code)
	}
	if !learnt() {
		t.Errorf("the gateway did not learn the path's size: %s", must(t, inNS(gw, "ip", "route", "get", farIP)...))
	}
	// An ICMP packet of no flow — an echo request — is still not routed in.
	ping := func() int {
		_, _, code, err := exe(nil, inNS(nb, "ping", "-c", "1", "-W", "1", ingressGW)...)
		if err != nil {
			t.Fatalf("ping: %v", err)
		}
		return code
	}
	if ping() == 0 {
		t.Error("an echo request from the neighbour was answered by the gateway")
	}
	withDeleted(t, p, ruleRefs("F11", "F4"), func() {
		if ping() != 0 {
			t.Error("control: with F11 and F4 deleted the echo request was not answered")
		}
	})
	if ping() == 0 {
		t.Error("an echo request was answered once the rules were back")
	}

	// Of the errors connection tracking calls related, three types are routed
	// in; a redirect is not. Each is sent by the neighbour for a connection it
	// holds to the gateway, quoting a packet of it; what the gateway's own
	// counters received is read.
	echo := ingressGW + ":8080"
	listen(t, gw, echo)
	received := func() (unreachable, redirects int) {
		t.Helper()
		var names, values []string
		for _, l := range strings.Split(must(t, inNS(gw, "cat", "/proc/net/snmp")...), "\n") {
			if f := strings.Fields(l); len(f) > 1 && f[0] == "Icmp:" {
				names, values = values, f
			}
		}
		for i, n := range names {
			v, _ := strconv.Atoi(values[i])
			switch n {
			case "InDestUnreachs":
				unreachable = v
			case "InRedirects":
				redirects = v
			}
		}
		if len(names) == 0 {
			t.Fatal("no ICMP counters in the gateway's namespace")
		}
		return unreachable, redirects
	}
	send := func(typ, code int) {
		t.Helper()
		argv := append([]string{"env", helperEnv + "=1"}, inNS(nb, self(t), "icmpflow", strconv.Itoa(typ), strconv.Itoa(code), echo)...)
		if o, e, c, err := exe(nil, argv...); err != nil || c != 0 || strings.TrimSpace(o) != "sent" {
			t.Fatalf("sending ICMP type %d: %q %q exit %d %v", typ, o, e, c, err)
		}
	}
	u0, r0 := received()
	send(3, 1) // destination unreachable, related to the connection: routed in
	send(5, 1) // a redirect, as related: not routed in
	if u, r := received(); u != u0+1 || r != r0 {
		t.Errorf("the gateway received %d destination-unreachable and %d redirect messages, want 1 and 0", u-u0, r-r0)
	}
	// Control: with every related ICMP message accepted in the rule's place the same redirect arrives.
	func() {
		defer load(t, p)
		replaceRule(t, ruleRef{"inet", "forward", "F13"}, `oifname "spi0" meta l4proto icmp ct state related accept comment "F13"`)
		send(5, 1)
		if _, r := received(); r != r0+1 {
			t.Errorf("control: with every related ICMP message accepted the gateway received %d redirects, want 1", r-r0)
		}
	}()
}
