//go:build reach

package nft

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// dnsAnswer is what the resolver stand-in answers for every A question.
const dnsAnswer = "192.0.2.80"

// dnsServe answers DNS questions over UDP at addr: every A question with
// answer, every other with no record. One line "listening" first, then one
// line "asked NAME" per question.
func dnsServe(addr, answer string) int {
	c, err := net.ListenPacket("udp4", addr)
	if err != nil {
		fmt.Println("error", err)
		return 3
	}
	fmt.Println("listening", c.LocalAddr())
	ip := net.ParseIP(answer).To4()
	buf := make([]byte, 512)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return 3
		}
		q := buf[:n]
		if n < 17 || binary.BigEndian.Uint16(q[4:]) != 1 {
			continue
		}
		// The question: labels up to the root, then type and class.
		i := 12
		var name []string
		for i < n && q[i] != 0 && i+1+int(q[i]) <= n {
			name = append(name, string(q[i+1:i+1+int(q[i])]))
			i += 1 + int(q[i])
		}
		if i+5 > n {
			continue
		}
		end := i + 5
		fmt.Println("asked", strings.Join(name, "."))
		resp := append([]byte{}, q[:end]...)
		resp[2], resp[3] = 0x81, 0x80              // a response, recursion available, no error
		binary.BigEndian.PutUint16(resp[8:], 0)    // no authority records
		binary.BigEndian.PutUint16(resp[10:], 0)   // no additional records
		if binary.BigEndian.Uint16(q[i+1:]) == 1 { // type A
			binary.BigEndian.PutUint16(resp[6:], 1)
			resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
			resp = append(resp, ip...)
		} else {
			binary.BigEndian.PutUint16(resp[6:], 0)
		}
		c.WriteTo(resp, from)
	}
}

// TestEgress_OutboundLookupsOnly: a member of the outbound network created
// with the outbound resolver as its container resolver asks the engine's
// resolver, which forwards the question from the member's own namespace over
// UDP to port 53 of that resolver: F18 admits it, and the name resolves.
// Controls and limits: with F18 deleted the same lookup does not resolve; a
// datagram to port 53 of another public address, and one to another port of
// the resolver, are dropped while the same send to the resolver's port 53
// arrives.
func TestEgress_OutboundLookupsOnly(t *testing.T) {
	p := node(t)
	nb := egress(t)
	nbAddr(t, nb, outboundDNSIP)
	srv := exec.Command("env", append([]string{helperEnv + "=1"}, inNS(nb, self(t), "dnsserve", "udp", outboundDNSIP+":53", dnsAnswer)...)...)
	out, err := srv.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
	lines := make(chan string, 64)
	go func() {
		s := bufio.NewScanner(out)
		for s.Scan() {
			lines <- s.Text()
		}
		close(lines)
	}()
	select {
	case l := <-lines:
		if !strings.HasPrefix(l, "listening") {
			t.Fatalf("the resolver stand-in: %q", l)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the resolver stand-in did not start")
	}
	const name = "spnft-egdns"
	t.Cleanup(func() { try(t, "docker", "rm", "-f", name) })
	must(t, "docker", "run", "-d", "--name", name, "--label", testLabel, "--network", "spnft-egress", "--ip", egress1IP,
		"--dns", outboundDNSIP, "--cap-drop", "ALL", "--entrypoint", "sleep", image(t), "86400")
	m, err := strconv.Atoi(strings.TrimSpace(must(t, "docker", "inspect", "-f", "{{.State.Pid}}", name)))
	if err != nil {
		t.Fatal(err)
	}
	resolve := func() string {
		o, _, _, _ := exe(nil, inNS(m, "nslookup", "-type=a", "example.com", "127.0.0.11")...)
		return o
	}
	if o := resolve(); !strings.Contains(o, dnsAnswer) {
		t.Fatalf("the member's lookup through the engine's resolver did not answer:\n%s", o)
	}
	withDeleted(t, p, ruleRefs("F18"), func() {
		if o := resolve(); strings.Contains(o, dnsAnswer) {
			t.Errorf("with F18 deleted the lookup still answered: the engine does not send from the member's namespace\n%s", o)
		}
	})
	// The row admits port 53 of the outbound resolvers only.
	nbAddr(t, nb, silentIP)
	other := receiver(t, nb, silentIP+":53")
	wrongPort := receiver(t, nb, outboundDNSIP+":54")
	tsend(t, m, silentIP+":53", "-", 3)
	if other(2 * time.Second) {
		t.Error("member -> port 53 of a public address that is no outbound resolver: a datagram arrived")
	}
	tsend(t, m, outboundDNSIP+":54", "-", 3)
	if wrongPort(2 * time.Second) {
		t.Error("member -> another port of the outbound resolver: a datagram arrived")
	}
	withDeleted(t, p, ruleRefs("F2"), func() {
		tsend(t, m, silentIP+":53", "-", 3)
		if !other(2 * time.Second) {
			t.Error("control: with F2 deleted the datagram to the other address did not arrive")
		}
	})
}
