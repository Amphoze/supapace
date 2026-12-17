package outside

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// On loopback: the node is 127.0.0.1, the client's two addresses 127.0.0.2
// and 127.0.0.3; a stranger is 127.0.0.4.
var (
	node    = netip.MustParseAddr("127.0.0.1")
	src1    = netip.MustParseAddr("127.0.0.2")
	src2    = netip.MustParseAddr("127.0.0.3")
	other   = netip.MustParseAddr("127.0.0.4")
	labTok  = strings.Repeat("ab", 32)
	nothing = Request{}
)

// target is a listener at the node's address that counts what it accepts.
type target struct {
	ln       net.Listener
	accepted atomic.Int32
	peers    chan string
}

func newTarget(t *testing.T, serve func(net.Conn)) *target {
	t.Helper()
	ln, err := net.Listen("tcp4", node.String()+":0")
	if err != nil {
		t.Fatal(err)
	}
	x := &target{ln: ln, peers: make(chan string, 512)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			x.accepted.Add(1)
			x.peers <- c.RemoteAddr().String()
			if serve != nil {
				go serve(c)
			}
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return x
}

func (x *target) port() int { return x.ln.Addr().(*net.TCPAddr).Port }

// helper starts a Server on src1 at a free port; it returns the URL.
func helper(t *testing.T) (*Server, string) {
	t.Helper()
	s := &Server{Node: node, Sources: [2]netip.Addr{src1, src2}, Token: []byte(labTok)}
	ln, err := net.Listen("tcp4", src1.String()+":0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); s.reset() })
	return s, "http://" + ln.Addr().String() + "/"
}

// post sends body from the source address with the token (when not empty);
// answered is false when the connection was closed unanswered.
func post(t *testing.T, url string, from netip.Addr, token string, body []byte) (a Answer, answered bool) {
	t.Helper()
	tr := &http.Transport{DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: from.AsSlice()}}).DialContext}
	defer tr.CloseIdleConnections()
	r, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if token != "" {
		r.Header.Set(TokenHeader, token)
	}
	resp, err := (&http.Client{Transport: tr, Timeout: 40 * time.Second}).Do(r)
	if err != nil {
		return Answer{}, false
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(&a)
	return a, true
}

func req(q Request) []byte { b, _ := json.Marshal(q); return b }

func TestOutside_AnswersOnlyTheNodesAddressWithTheToken(t *testing.T) {
	_, url := helper(t)
	x := newTarget(t, nil)
	q := req(Request{Probe: "connect", Target: node.String(), Port: x.port(), Source: 1})
	for _, c := range []struct {
		name  string
		from  netip.Addr
		token string
	}{{"another source", other, labTok}, {"no token", node, ""}, {"a wrong token", node, strings.Repeat("cd", 32)}} {
		if _, answered := post(t, url, c.from, c.token, q); answered {
			t.Errorf("%s: answered", c.name)
		}
	}
	if n := x.accepted.Load(); n != 0 {
		t.Errorf("%d connections dialled for refused requests", n)
	}
	// Control: the node with the token is answered and the probe runs.
	a, answered := post(t, url, node, labTok, q)
	if !answered || a.Outcome != Open || x.accepted.Load() != 1 {
		t.Errorf("control: %+v answered %v, accepted %d", a, answered, x.accepted.Load())
	}
}

func TestOutside_OnlyTheClosedSetOfProbes(t *testing.T) {
	_, url := helper(t)
	x := newTarget(t, nil)
	good := Request{Probe: "connect", Target: node.String(), Port: x.port(), Source: 1}
	cases := map[string][]byte{
		"an unknown probe":  req(Request{Probe: "exec", Target: node.String(), Port: x.port(), Source: 1}),
		"an unknown member": []byte(`{"probe":"connect","target":"127.0.0.1","port":` + strconv.Itoa(x.port()) + `,"source":1,"command":"id"}`),
		"another target":    req(Request{Probe: "connect", Target: other.String(), Port: x.port(), Source: 1}),
		"a third source":    req(Request{Probe: "connect", Target: node.String(), Port: x.port(), Source: 3}),
		"a hold of 257":     req(Request{Probe: "hold", Target: node.String(), Port: x.port(), Source: 1, Count: 257, Seconds: 1}),
		"a hold of 121 s":   req(Request{Probe: "hold", Target: node.String(), Port: x.port(), Source: 1, Count: 1, Seconds: 121}),
		"a body over 64 KiB": req(Request{Probe: "connect", Target: node.String(), Port: x.port(), Source: 1,
			CA: strings.Repeat("x", 64<<10)}),
		"two requests": append(req(good), req(good)...),
	}
	for name, body := range cases {
		a, answered := post(t, url, node, labTok, body)
		if !answered || a.Error == "" || a.Outcome != "" {
			t.Errorf("%s: %+v (answered %v), want a refusal", name, a, answered)
		}
	}
	if n := x.accepted.Load(); n != 0 {
		t.Errorf("%d connections dialled for refused probes", n)
	}
	if a, _ := post(t, url, node, labTok, req(good)); a.Outcome != Open || x.accepted.Load() != 1 {
		t.Errorf("control: %+v", a)
	}
	_ = nothing
}

func TestOutside_HoldIsBoundedAndEndedByReset(t *testing.T) {
	_, url := helper(t)
	open := atomic.Int32{}
	x := newTarget(t, func(c net.Conn) {
		open.Add(1)
		io.Copy(io.Discard, c)
		open.Add(-1)
	})
	a, _ := post(t, url, node, labTok, req(Request{Probe: "hold", Target: node.String(), Port: x.port(), Source: 2, Count: 5, Seconds: 2}))
	if a.Count != 5 || a.Outcome != Open {
		t.Fatalf("hold: %+v", a)
	}
	for i := 0; i < 5; i++ {
		if p := <-x.peers; !strings.HasPrefix(p, src2.String()+":") {
			t.Errorf("held from %s, want the second source", p)
		}
	}
	waitFor(t, "the hold's end at its bound", func() bool { return open.Load() == 0 })
	post(t, url, node, labTok, req(Request{Probe: "hold", Target: node.String(), Port: x.port(), Source: 1, Count: 3, Seconds: 120}))
	waitFor(t, "three held", func() bool { return open.Load() == 3 })
	post(t, url, node, labTok, req(Request{Probe: "reset"}))
	waitFor(t, "the reset's close", func() bool { return open.Load() == 0 })
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !cond(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within 20 s: %s", what)
		}
	}
}

func TestOutside_AnswersCarryNothingTheOtherEndChose(t *testing.T) {
	_, url := helper(t)
	// A server that answers the TLS request with escape sequences and a megabyte.
	x := newTarget(t, func(c net.Conn) {
		defer c.Close()
		c.Write([]byte("\x1b[2J\x1b]0;owned\x07" + strings.Repeat("A", 1<<20)))
	})
	a, answered := post(t, url, node, labTok, req(Request{Probe: "tls", Target: node.String(), Port: x.port(), Source: 1, ServerName: "db.test"}))
	b, _ := json.Marshal(a)
	if !answered || a.Outcome != TLS || len(a.Names) != 0 || bytes.Contains(b, []byte("owned")) || len(b) > 512 {
		t.Errorf("answer %s", b)
	}
	// A certificate with a hostile name list: names cleaned and cut to 256 bytes.
	ca, cert := pki(t, []string{"db.test", "\x1b[31mred", strings.Repeat("n", 400)})
	tl := newTarget(t, func(c net.Conn) {
		defer c.Close()
		b := make([]byte, 8)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		c.Write([]byte("S"))
		s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		s.Handshake()
		io.Copy(io.Discard, s)
	})
	a, _ = post(t, url, node, labTok, req(Request{Probe: "tls", Target: node.String(), Port: tl.port(), Source: 1, ServerName: "db.test", CA: ca}))
	total := 0
	for _, n := range a.Names {
		total += len(n)
		if strings.ContainsAny(n, "\x1b\x07 ") {
			t.Errorf("an uncleaned name %q", n)
		}
	}
	if a.Outcome != Open || total > namesMax || len(a.Names) < 2 || a.Names[0] != "db.test" {
		t.Errorf("names %q (%d bytes), outcome %s", a.Names, total, a.Outcome)
	}
	// Control: another server name is refused by the verification.
	a, _ = post(t, url, node, labTok, req(Request{Probe: "tls", Target: node.String(), Port: tl.port(), Source: 1, ServerName: "other.test", CA: ca}))
	if a.Outcome != TLS {
		t.Errorf("another name: %+v, want tls", a)
	}
}

// A login's refusal carries the far end's code only in the form of one.
func TestOutside_LoginOutcomeCarriesOnlyACodeOfTheForm(t *testing.T) {
	for code, want := range map[string]string{"53300": "sqlstate 53300", "XX000": "sqlstate XX000", "28P01": Auth,
		"\x1b[2J1": Reset, "53 00": Reset, "xx000": Reset, "533000": Reset} {
		if got := loginOutcome(&pgconn.PgError{Code: code}); got != want {
			t.Errorf("code %q: outcome %q, want %q", code, got, want)
		}
	}
}

func pki(t *testing.T, names []string) (string, tls.Certificate) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, DNSNames: names,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func TestOutside_ArrivalsRecordTheSourceSeen(t *testing.T) {
	s, url := helper(t)
	ln, err := net.Listen("tcp4", src1.String()+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.Arrivals(ln)
	for _, from := range []netip.Addr{other, node} {
		c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: from.AsSlice()}}).Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		line, _ := io.ReadAll(c)
		c.Close()
		if string(line) != "outside\n" {
			t.Errorf("the line %q", line)
		}
	}
	a, _ := post(t, url, node, labTok, req(Request{Probe: "arrivals"}))
	if len(a.Arrivals) != 2 || a.Arrivals[0].Source != other.String() || a.Arrivals[1].Source != node.String() {
		t.Errorf("arrivals %+v", a.Arrivals)
	}
	post(t, url, node, labTok, req(Request{Probe: "reset"}))
	if a, _ := post(t, url, node, labTok, req(Request{Probe: "arrivals"})); len(a.Arrivals) != 0 {
		t.Errorf("after the reset: %+v", a.Arrivals)
	}
}

// TestOutside_IsInNoImage: no Dockerfile, no cache script and no load list of
// the node names the helper.
func TestOutside_IsInNoImage(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	var files []string
	filepath.Walk(filepath.Join(root, "deploy"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	files = append(files, filepath.Join(root, "scripts", "cache-images.sh"), filepath.Join(root, "test", "harness", "node", "node-init.sh"),
		filepath.Join(root, "test", "harness", "node", "Dockerfile"))
	checked := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		// The node's own boot reads the lab's address file (/var/lib/sp/outside);
		// what must not appear is the helper: its binary or its package.
		if bytes.Contains(b, []byte("sp-outside")) || bytes.Contains(b, []byte("harness/outside")) {
			t.Errorf("%s names the outside helper", f)
		}
	}
	if checked < 4 {
		t.Errorf("%d files read: the paths moved", checked)
	}
}

// The client asks the helper.
func TestOutside_AskRoundTrip(t *testing.T) {
	s := &Server{Node: node, Sources: [2]netip.Addr{src1, src2}, Token: []byte(labTok)}
	ln, err := net.Listen("tcp4", src1.String()+":"+strconv.Itoa(Port))
	if err != nil {
		t.Skip("the helper's port is taken on this machine:", err)
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	defer srv.Close()
	x := newTarget(t, nil)
	a, err := Ask(context.Background(), src1, labTok, Request{Probe: "connect", Target: node.String(), Port: x.port(), Source: 1})
	if err != nil || a.Outcome != Open {
		t.Errorf("%+v %v", a, err)
	}
	if _, err := Ask(context.Background(), src1, labTok, Request{Probe: "exec"}); err == nil {
		t.Error("a refused probe is no error")
	}
}
