package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/routes"
)

const rtUp = "http://10.212.0.9:4000"

// rtFile is file with Realtime on for both projects; A also lists the role
// "none" among its user roles, so only the Realtime rule can refuse it.
func rtFile(gen int64, stateA string, sockets, bytesPerS int) routes.File {
	f := file(gen, stateA)
	f.Realtime = rtUp
	for _, ref := range []string{refA, refB} {
		p := f.Projects[ref]
		p.Realtime = &routes.RealtimeRoute{Sockets: sockets, BytesPerS: bytesPerS}
		p.UserRoles = append(p.UserRoles, "none", "supabase_realtime_admin", "supapace_realtime")
		f.Projects[ref] = p
	}
	return f
}

// wsUpstream stands in for Realtime: it records each request, answers a
// plain POST with 200, and on an upgrade either answers as mode says or
// switches with a correct 101 (plus a Server header and a parent-domain
// cookie the gateway must not relay) and echoes every data frame.
type wsUpstream struct {
	srv  *httptest.Server
	mode func(w http.ResponseWriter, r *http.Request) bool // true: it answered instead
	// flood: after switching, write frames without reading until the write fails.
	flood bool
	// maskEcho: echo frames masked, as no server may.
	maskEcho bool

	mu     sync.Mutex
	got    []seen
	open   int
	frames int // frames received on sockets
}

func newWSUpstream(t *testing.T) *wsUpstream {
	u := &wsUpstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(u.serve))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *wsUpstream) serve(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.got = append(u.got, seen{r.Method, r.URL.Path, r.URL.RawPath, r.URL.RawQuery, r.Host, r.Header.Clone(), b})
	mode, flood, maskEcho := u.mode, u.flood, u.maskEcho
	u.mu.Unlock()
	if r.Header.Get("Upgrade") == "" {
		io.WriteString(w, `{"ok":true}`)
		return
	}
	if mode != nil && mode(w, r) {
		return
	}
	c, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	u.mu.Lock()
	u.open++
	u.mu.Unlock()
	defer func() { u.mu.Lock(); u.open--; u.mu.Unlock() }()
	io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nServer: upstream/1\r\n"+
		"Set-Cookie: s=1; Domain=sp.test\r\nSec-WebSocket-Accept: "+acceptKey(r.Header.Get("Sec-WebSocket-Key"))+"\r\n\r\n")
	if flood {
		big := make([]byte, 60<<10)
		for writeFrame(c, 0x82, big, false) == nil {
		}
		return
	}
	for {
		op, p, masked, err := readFrame(brw.Reader)
		if err != nil || !masked {
			return
		}
		u.mu.Lock()
		u.frames++
		u.mu.Unlock()
		if writeFrame(c, op, p, maskEcho) != nil || op&0x0f == 8 {
			return
		}
	}
}

func (u *wsUpstream) requests() []seen {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]seen(nil), u.got...)
}

func (u *wsUpstream) sockets() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.open
}

// rtEnv serves f through a gateway on a loopback listener whose service
// connections land on a new wsUpstream; it returns the gateway's address.
func rtEnv(t *testing.T, f routes.File) (*env, *wsUpstream, string) {
	t.Helper()
	e := newEnv(t, &f)
	u := newWSUpstream(t)
	e.gw.svcTransport.DialContext = upstreamDial(u)
	return e, u, e.serve(t, false, nil)
}

// writeFrame writes a frame whose first byte is b0.
func writeFrame(w io.Writer, b0 byte, p []byte, mask bool) error {
	h := []byte{b0, 0}
	switch n := len(p); {
	case n < 126:
		h[1] = byte(n)
	case n < 1<<16:
		h[1] = 126
		h = binary.BigEndian.AppendUint16(h, uint16(n))
	default:
		h[1] = 127
		h = binary.BigEndian.AppendUint64(h, uint64(n))
	}
	body := p
	if mask {
		h[1] |= 0x80
		key := []byte{1, 2, 3, 4}
		h = append(h, key...)
		body = make([]byte, len(p))
		for i := range p {
			body[i] = p[i] ^ key[i%4]
		}
	}
	_, err := w.Write(append(h, body...))
	return err
}

// readFrame reads a frame and returns its first byte, payload and mask bit.
func readFrame(r *bufio.Reader) (b0 byte, p []byte, masked bool, err error) {
	var h [2]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	b0, masked = h[0], h[1]&0x80 != 0
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		_, err = io.ReadFull(r, b[:])
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		_, err = io.ReadFull(r, b[:])
		n = binary.BigEndian.Uint64(b[:])
	}
	var key [4]byte
	if err == nil && masked {
		_, err = io.ReadFull(r, key[:])
	}
	if err != nil {
		return
	}
	p = make([]byte, n)
	if _, err = io.ReadFull(r, p); err == nil && masked {
		for i := range p {
			p[i] ^= key[i%4]
		}
	}
	return
}

type wsClient struct {
	c  net.Conn
	br *bufio.Reader
}

// dialWS sends a WebSocket upgrade for target on hostA to the gateway at
// addr, with the extra header lines kv, from local address from ("" for
// any), and returns the response and, on a 101, the client.
func dialWS(t *testing.T, addr, from, target string, kv ...string) (*http.Response, *wsClient) {
	t.Helper()
	return dialWSHost(t, addr, from, hostA, target, kv...)
}

// dialWSHost is dialWS for another host.
func dialWSHost(t *testing.T, addr, from, host, target string, kv ...string) (*http.Response, *wsClient) {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second}
	if from != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(from)}
	}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	key := make([]byte, 16)
	rand.Read(key)
	var b strings.Builder
	b.WriteString("GET " + target + " HTTP/1.1\r\nHost: " + host + "\r\n")
	h := []string{"Upgrade", "websocket", "Connection", "Upgrade", "Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(key), "Sec-WebSocket-Version", "13"}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "" { // drop a default line
			for j := 0; j < len(h); j += 2 {
				if h[j] == kv[i] {
					h = append(h[:j], h[j+2:]...)
					break
				}
			}
			continue
		}
		h = append(h, kv[i], kv[i+1])
	}
	for i := 0; i < len(h); i += 2 {
		b.WriteString(h[i] + ": " + h[i+1] + "\r\n")
	}
	b.WriteString("\r\n")
	c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.WriteString(c, b.String()); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Time{})
	if resp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(resp.Body)
		resp.Body = io.NopCloser(bytes.NewReader(b))
		c.Close()
		return resp, nil
	}
	return resp, &wsClient{c, br}
}

// echo sends a text message and returns the echoed one.
func (w *wsClient) echo(t *testing.T, msg string) string {
	t.Helper()
	w.c.SetDeadline(time.Now().Add(20 * time.Second))
	defer w.c.SetDeadline(time.Time{})
	if err := writeFrame(w.c, 0x81, []byte(msg), true); err != nil {
		t.Fatal(err)
	}
	_, p, _, err := readFrame(w.br)
	if err != nil {
		t.Fatalf("echo: %v", err)
	}
	return string(p)
}

// closed waits up to 20 s for the gateway to end the socket and returns the
// close code it sent first (0: none).
func (w *wsClient) closed(t *testing.T) int {
	t.Helper()
	w.c.SetDeadline(time.Now().Add(20 * time.Second))
	code := 0
	for {
		op, p, _, err := readFrame(w.br)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatal("the socket is still open after 20 s")
			}
			return code
		}
		if op&0x0f == 8 && len(p) >= 2 && code == 0 {
			code = int(binary.BigEndian.Uint16(p))
		}
	}
}

func wsQuery(key string) string {
	return "/realtime/v1/websocket?apikey=" + url.QueryEscape(key) + "&vsn=1.0.0"
}

func wantStatus(t *testing.T, name string, resp *http.Response, status int, code string) {
	t.Helper()
	if resp.StatusCode != status {
		t.Errorf("%s: status %d, want %d", name, resp.StatusCode, status)
		return
	}
	if code == "" {
		return
	}
	var b struct{ Code string }
	if err := json.NewDecoder(resp.Body).Decode(&b); err != nil || b.Code != code {
		t.Errorf("%s: code %q, want %q", name, b.Code, code)
	}
	if resp.Header.Get("Content-Security-Policy") != "sandbox" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("%s: refusal without the sandbox headers", name)
	}
}

func TestRelay_KeyRuleOnUpgrade(t *testing.T) {
	a, b, _ := keys()
	_, u, addr := rtEnv(t, rtFile(1, "active", 50, 1<<20))
	anon := a.anon.token(t, "anon")
	before := 0
	refused := func(name string, status int, code, target string, kv ...string) {
		t.Helper()
		resp, _ := dialWS(t, addr, "", target, kv...)
		wantStatus(t, name, resp, status, code)
		if n := len(u.requests()); n != before {
			t.Errorf("%s: reached the upstream", name)
			before = n
		}
	}
	served := func(name, target string, kv ...string) {
		t.Helper()
		resp, w := dialWS(t, addr, "", target, kv...)
		if w == nil {
			t.Fatalf("control: %s: status %d", name, resp.StatusCode)
		}
		if got := w.echo(t, "hi"); got != "hi" {
			t.Fatalf("control: %s: echo %q", name, got)
		}
		before = len(u.requests())
	}
	served("anon key in the query", wsQuery(anon))
	served("anon key in the header", "/realtime/v1/websocket?vsn=1.0.0", "apikey", anon)
	served("service_role key", wsQuery(a.svc.token(t, "service_role")))
	served("user bearer", wsQuery(anon), "Authorization", "Bearer "+a.iss.token(t, "authenticated"))

	refused("no key", 401, "no_apikey", "/realtime/v1/websocket?vsn=1.0.0")
	refused("other project's key", 401, "invalid_apikey", wsQuery(b.anon.token(t, "anon")))
	refused("header and query disagree", 401, "invalid_apikey", wsQuery(anon), "apikey", a.svc.token(t, "service_role"))
	refused("two query keys", 401, "invalid_apikey", wsQuery(anon)+"&apikey="+anon)
	for _, role := range []string{"none", "supabase_realtime_admin", "supapace_realtime"} {
		tok := a.iss.token(t, role)
		refused("bearer role "+role, 401, "invalid_token", wsQuery(anon), "Authorization", "Bearer "+tok)
		refused("apikey role "+role, 401, "invalid_apikey", wsQuery(tok))
	}
	refused("a second spelling of the key", 400, "bad_request", wsQuery(anon)+"&apikey%5B%5D="+anon)
	refused("a key-prefixed parameter", 400, "bad_request", wsQuery(anon)+"&APIKEY2=x")
	refused("upgrade on a REST path", 400, "upgrade_not_supported", "/rest/v1/?apikey="+url.QueryEscape(anon))
	refused("upgrade below the socket path", 400, "upgrade_not_supported", "/realtime/v1/websocket/x?apikey="+url.QueryEscape(anon))
	refused("upgrade on the broadcast path", 400, "upgrade_not_supported", "/realtime/v1/api/broadcast?apikey="+url.QueryEscape(anon))
	refused("encoded socket path", 400, "upgrade_not_supported", "/realtime/v1/w%65bsocket?apikey="+url.QueryEscape(anon))
	refused("version 8", 400, "bad_request", wsQuery(anon), "Sec-WebSocket-Version", "", "Sec-WebSocket-Version", "8")
	refused("no key header", 400, "bad_request", wsQuery(anon), "Sec-WebSocket-Key", "")
	refused("short key", 400, "bad_request", wsQuery(anon), "Sec-WebSocket-Key", "", "Sec-WebSocket-Key", "c2hvcnQ=")
	refused("upgrade to another protocol", 400, "bad_request", wsQuery(anon), "Upgrade", "", "Upgrade", "h2c")
	refused("no Connection upgrade", 400, "bad_request", wsQuery(anon), "Connection", "", "Connection", "keep-alive")

	// A plain GET of the socket path is not relayed.
	e := newEnv(t, func() *routes.File { f := rtFile(1, "active", 50, 1<<20); return &f }())
	e.expect(t, "socket path without an upgrade", withKey(req("GET", hostA, "/realtime/v1/websocket", nil), anon), 400, "bad_request")
	r := withKey(req("GET", hostA, "/realtime/v1/websocket", strings.NewReader("abc")), anon)
	for _, kv := range [][2]string{{"Upgrade", "websocket"}, {"Connection", "Upgrade"}, {"Sec-WebSocket-Version", "13"}, {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="}} {
		r.Header.Set(kv[0], kv[1])
	}
	e.expect(t, "an upgrade with a body", r, 400, "bad_request")
	// The upstream saw only the controls, each as the gateway's own request.
	for _, s := range u.requests() {
		if s.Host != hostA || s.Path != "/socket/websocket" {
			t.Errorf("upstream request %s %s on %s", s.Method, s.Path, s.Host)
		}
	}
}

func TestRelay_XApiKeyStripped(t *testing.T) {
	a, b, _ := keys()
	_, u, addr := rtEnv(t, rtFile(1, "active", 50, 1<<20))
	anon, user := a.anon.token(t, "anon"), a.iss.token(t, "authenticated")
	resp, w := dialWS(t, addr, "", wsQuery(anon)+"&log_level=info", "x-api-key", b.anon.token(t, "anon"),
		"X-Forwarded-Host", refB+".sp.test", "Forwarded", "host="+refB+".sp.test", "Origin", "https://app.test",
		"Cookie", "c=1", "Sec-WebSocket-Extensions", "permessage-deflate", "Sec-WebSocket-Protocol", "p1", "Authorization", "Bearer "+user)
	if w == nil {
		t.Fatalf("status %d", resp.StatusCode)
	}
	w.echo(t, "x")
	got := u.requests()[0]
	if got.Host != hostA {
		t.Errorf("Host upstream %q", got.Host)
	}
	if got.RawQuery != "vsn=1.0.0&log_level=info&apikey="+url.QueryEscape(user) {
		t.Errorf("query upstream %q", got.RawQuery)
	}
	want := []string{"Connection", "Sec-Websocket-Key", "Sec-Websocket-Version", "Upgrade"}
	var names []string
	for k := range got.Header {
		names = append(names, k)
	}
	if strings.Join(sortStrings(names), ",") != strings.Join(want, ",") {
		t.Errorf("headers upstream %q, want only %q", sortStrings(names), want)
	}
	// What the client gets of the switch: the gateway's own 101.
	for _, h := range []string{"Server", "Set-Cookie", "Sec-Websocket-Extensions", "Sec-Websocket-Protocol"} {
		if v := resp.Header.Values(h); len(v) != 0 {
			t.Errorf("101 carries %s %q", h, v)
		}
	}
	if resp.Header.Get("Content-Security-Policy") != "sandbox" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("101 without the sandbox headers: %v", resp.Header)
	}
}

func sortStrings(s []string) []string {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
	return s
}

func TestRelay_OriginRule(t *testing.T) {
	u := newWSUpstream(t)
	g := New(NewTable(""))
	g.svcTransport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", u.srv.Listener.Addr().String())
	}
	const origin = "https://studio.sp.test"
	e := &env{gw: g}
	addr := e.serve(t, false, func(s *http.Server) {
		s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			g.relay(w, r, rtUp+"/socket/websocket", socketLimits{ref: refA, host: hostA, sockets: 9, bytesPerS: 1 << 20, origin: origin,
				keep: func(*project) bool { return true }})
		})
	})
	for _, o := range [][]string{nil, {"Origin", "https://evil.test"}, {"Origin", origin + "."}, {"Origin", origin, "Origin", origin}} {
		resp, _ := dialWS(t, addr, "", "/", o...)
		wantStatus(t, "origin "+strings.Join(o, " "), resp, 403, "origin_not_allowed")
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("refused origins reached the upstream %d times", n)
	}
	if resp, w := dialWS(t, addr, "", "/", "Origin", origin); w == nil || w.echo(t, "o") != "o" {
		t.Fatalf("control: the dashboard origin: %d", resp.StatusCode)
	}
}

func TestRelay_CapsPerProjectSourceNode(t *testing.T) {
	a, b, _ := keys()
	f := rtFile(1, "active", 2, 1<<20)
	f.Projects[refB].Realtime.Sockets = 50
	e, _, addr := rtEnv(t, f)
	anonA, anonB := a.anon.token(t, "anon"), b.anon.token(t, "anon")
	open := func(name, from, key string) *wsClient {
		t.Helper()
		resp, w := dialWS(t, addr, from, wsQuery(key))
		if w == nil {
			t.Fatalf("control: %s: status %d", name, resp.StatusCode)
		}
		w.echo(t, "x")
		return w
	}
	w1 := open("first of A", "", anonA)
	open("second of A", "", anonA)
	resp, _ := dialWS(t, addr, "", wsQuery(anonA))
	wantStatus(t, "third of A", resp, 429, "too_many_sockets")
	// A socket that ends gives its place back.
	w1.c.Close()
	waitFor(t, "the closed socket's place", func() bool { e.gw.mu.Lock(); defer e.gw.mu.Unlock(); return e.gw.socks.byRef[refA] == 1 })
	open("A again after one closed", "", anonA)

	// Per source: four; A holds two from 127.0.0.1, B gets two more there.
	e.gw.mu.Lock()
	e.gw.socks.node, e.gw.socks.perSource = 100, 4
	e.gw.mu.Unlock()
	resp, _ = dialWSHost(t, addr, "127.0.0.1", hostB, wsQuery(anonB))
	resp2, _ := dialWSHost(t, addr, "127.0.0.1", hostB, wsQuery(anonB))
	if resp.StatusCode != 101 || resp2.StatusCode != 101 {
		t.Fatalf("control: B's sockets from the first source: %d %d", resp.StatusCode, resp2.StatusCode)
	}
	resp, _ = dialWSHost(t, addr, "127.0.0.1", hostB, wsQuery(anonB))
	wantStatus(t, "fifth from one source", resp, 429, "too_many_sockets")
	if resp, _ = dialWSHost(t, addr, "127.0.0.2", hostB, wsQuery(anonB)); resp.StatusCode != 101 {
		t.Fatalf("control: another source: %d", resp.StatusCode)
	}
	// Node: five open; a cap of five refuses the next from any source.
	e.gw.mu.Lock()
	e.gw.socks.node = 5
	e.gw.mu.Unlock()
	resp, _ = dialWSHost(t, addr, "127.0.0.3", hostB, wsQuery(anonB))
	wantStatus(t, "over the node's cap", resp, 503, "unavailable")
	e.gw.mu.Lock()
	e.gw.socks.node = 6
	e.gw.mu.Unlock()
	if resp, _ = dialWSHost(t, addr, "127.0.0.3", hostB, wsQuery(anonB)); resp.StatusCode != 101 {
		t.Fatalf("control: under the node's cap: %d", resp.StatusCode)
	}
}

// waitFor polls cond for up to 20 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within 20 s", what)
		}
	}
}

// TestRelay_ByteRate: a second's worth passes at once, the rest at the
// route's rate, in each direction. Only lower bounds are asserted.
func TestRelay_ByteRate(t *testing.T) {
	a, _, _ := keys()
	const rate = 16 << 10
	_, _, addr := rtEnv(t, rtFile(1, "active", 9, rate))
	_, w := dialWS(t, addr, "", wsQuery(a.anon.token(t, "anon")))
	if w == nil {
		t.Fatal("control: no socket")
	}
	msg := strings.Repeat("r", 3*rate) // up and back: 6 rates' worth, 2 s of it free
	start := time.Now()
	if got := w.echo(t, msg); got != msg {
		t.Fatal("control: the message did not come back whole")
	}
	if d := time.Since(start); d < 3*time.Second {
		t.Errorf("%d bytes each way at %d B/s took %v, want at least 3 s", len(msg), rate, d)
	}
}

func TestRelay_DrainAndMemberLossCloseSockets(t *testing.T) {
	a, _, _ := keys()
	f := rtFile(1, "active", 9, 1<<20)
	e, _, addr := rtEnv(t, f)
	anon := a.anon.token(t, "anon")
	open := func() *wsClient {
		t.Helper()
		resp, w := dialWS(t, addr, "", wsQuery(anon))
		if w == nil {
			t.Fatalf("status %d", resp.StatusCode)
		}
		w.echo(t, "x")
		return w
	}
	reload := func(f routes.File) {
		t.Helper()
		writeFile(t, e.path, f)
		if err := e.gw.table.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	w := open()
	// Control: a new generation that keeps the member keeps the socket.
	f.Generation = 2
	reload(f)
	if w.echo(t, "still") != "still" {
		t.Fatal("control: the socket did not survive a reload that kept its member")
	}
	f = rtFile(3, "draining", 9, 1<<20)
	reload(f)
	if code := w.closed(t); code != closeRestart {
		t.Errorf("draining: close code %d, want %d", code, closeRestart)
	}
	f = rtFile(4, "active", 9, 1<<20)
	reload(f)
	w = open()
	p := f.Projects[refA]
	p.Realtime = nil
	f.Projects[refA], f.Generation = p, 5
	reload(f)
	if code := w.closed(t); code != closeRestart {
		t.Errorf("member removed: close code %d, want %d", code, closeRestart)
	}
	f = rtFile(6, "active", 9, 1<<20)
	reload(f)
	w = open()
	delete(f.Projects, refA)
	f.Generation = 7
	reload(f)
	if code := w.closed(t); code != closeRestart {
		t.Errorf("project removed: close code %d, want %d", code, closeRestart)
	}
}

func TestRelay_IdleClosed(t *testing.T) {
	a, _, _ := keys()
	old := relayIdle
	relayIdle = 600 * time.Millisecond
	t.Cleanup(func() { stopServers(t); relayIdle = old })
	_, _, addr := rtEnv(t, rtFile(1, "active", 9, 1<<20))
	_, w := dialWS(t, addr, "", wsQuery(a.anon.token(t, "anon")))
	if w == nil {
		t.Fatal("no socket")
	}
	// Control: traffic more often than the idle bound keeps it open.
	for i := 0; i < 5; i++ {
		if w.echo(t, "beat") != "beat" {
			t.Fatal("control: an active socket was closed")
		}
		time.Sleep(relayIdle / 4)
	}
	start := time.Now()
	if code := w.closed(t); code != 1000 {
		t.Errorf("idle: close code %d, want 1000", code)
	}
	if d := time.Since(start); d < relayIdle/2 {
		t.Errorf("closed after %v of quiet, before the idle bound", d)
	}
}

func TestRelay_UpstreamWithout101Is502(t *testing.T) {
	a, _, _ := keys()
	old := relayHandshake
	relayHandshake = 500 * time.Millisecond
	t.Cleanup(func() { stopServers(t); relayHandshake = old })
	_, u, addr := rtEnv(t, rtFile(1, "active", 50, 1<<20))
	anon := a.anon.token(t, "anon")
	hijack101 := func(extra string) func(w http.ResponseWriter, r *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			c, _, _ := http.NewResponseController(w).Hijack()
			io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+extra+"\r\n")
			c.Close()
			return true
		}
	}
	accept := func(r *http.Request) string {
		return "Sec-WebSocket-Accept: " + acceptKey(r.Header.Get("Sec-WebSocket-Key")) + "\r\n"
	}
	for name, mode := range map[string]func(w http.ResponseWriter, r *http.Request) bool{
		"200":            func(w http.ResponseWriter, r *http.Request) bool { w.Write([]byte("no")); return true },
		"403":            func(w http.ResponseWriter, r *http.Request) bool { w.WriteHeader(403); return true },
		"101 bad accept": hijack101("Sec-WebSocket-Accept: x\r\n"),
		"200 with the switch's headers": func(w http.ResponseWriter, r *http.Request) bool {
			c, _, _ := http.NewResponseController(w).Hijack()
			io.WriteString(c, "HTTP/1.1 200 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+accept(r)+"\r\n")
			c.Close()
			return true
		},
		"101 without Upgrade": func(w http.ResponseWriter, r *http.Request) bool {
			c, _, _ := http.NewResponseController(w).Hijack()
			io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"+accept(r)+"\r\n")
			c.Close()
			return true
		},
		"101 without Connection": func(w http.ResponseWriter, r *http.Request) bool {
			c, _, _ := http.NewResponseController(w).Hijack()
			io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"+accept(r)+"\r\n")
			c.Close()
			return true
		},
		"101 extension": func(w http.ResponseWriter, r *http.Request) bool {
			return hijack101(accept(r)+"Sec-WebSocket-Extensions: permessage-deflate\r\n")(w, r)
		},
		"101 protocol": func(w http.ResponseWriter, r *http.Request) bool {
			return hijack101(accept(r)+"Sec-WebSocket-Protocol: p\r\n")(w, r)
		},
		"huge header": func(w http.ResponseWriter, r *http.Request) bool {
			return hijack101(accept(r)+"X-Big: "+strings.Repeat("b", maxUpstreamHeader)+"\r\n")(w, r)
		},
	} {
		u.mu.Lock()
		u.mode = mode
		u.mu.Unlock()
		resp, _ := dialWS(t, addr, "", wsQuery(anon))
		wantStatus(t, name, resp, 502, "upstream_unavailable")
	}
	// An upstream that never answers is given up after the handshake bound.
	u.mu.Lock()
	hold := 3 * relayHandshake
	u.mode = func(w http.ResponseWriter, r *http.Request) bool {
		c, _, _ := http.NewResponseController(w).Hijack()
		time.Sleep(hold)
		c.Close()
		return true
	}
	u.mu.Unlock()
	resp, _ := dialWS(t, addr, "", wsQuery(anon))
	wantStatus(t, "silent upstream", resp, 504, "upstream_timeout")
	u.mu.Lock()
	u.mode = nil
	u.mu.Unlock()
	if resp, w := dialWS(t, addr, "", wsQuery(anon)); w == nil || w.echo(t, "ok") != "ok" {
		t.Fatalf("control: a proper 101: %d", resp.StatusCode)
	}
}

// TestRelay_FrameRules: a frame the relay refuses ends the socket and
// never reaches the upstream; its well-formed twin does.
func TestRelay_FrameRules(t *testing.T) {
	a, _, _ := keys()
	_, u, addr := rtEnv(t, rtFile(1, "active", 50, 1<<30))
	anon := a.anon.token(t, "anon")
	frame := func(b0 byte, p []byte, mask bool) []byte {
		var buf bytes.Buffer
		writeFrame(&buf, b0, p, mask)
		out := buf.Bytes()
		out[0] = b0
		return out
	}
	big := make([]byte, relayMaxMessage)
	half := make([]byte, relayMaxMessage/2+1)
	for _, c := range []struct {
		name      string
		bad, twin [][]byte
	}{
		{"message over the cap", [][]byte{frame(0x82, append(big, 0), true)}, [][]byte{frame(0x82, big, true)}},
		{"fragments over the cap", [][]byte{frame(0x02, half, true), frame(0x80, half, true)},
			[][]byte{frame(0x02, half, true), frame(0x80, half[:len(half)-2], true)}},
		{"unmasked client frame", [][]byte{frame(0x81, []byte("m"), false)}, [][]byte{frame(0x81, []byte("m"), true)}},
		{"extension bit", [][]byte{frame(0xc1, []byte("m"), true)}, [][]byte{frame(0x81, []byte("m"), true)}},
		{"unknown opcode", [][]byte{frame(0x83, []byte("m"), true)}, [][]byte{frame(0x81, []byte("m"), true)}},
		{"unknown control opcode", [][]byte{frame(0x8b, nil, true)}, [][]byte{frame(0x8a, nil, true)}},
		{"long ping", [][]byte{frame(0x89, make([]byte, 126), true)}, [][]byte{frame(0x89, make([]byte, 125), true)}},
		{"fragmented ping", [][]byte{frame(0x09, []byte("p"), true)}, [][]byte{frame(0x89, []byte("p"), true)}},
		{"continuation outside a message", [][]byte{frame(0x80, []byte("c"), true)}, [][]byte{frame(0x01, []byte("c"), true), frame(0x80, []byte("c"), true)}},
		{"new message inside one", [][]byte{frame(0x01, []byte("a"), true), frame(0x81, []byte("b"), true)},
			[][]byte{frame(0x01, []byte("a"), true), frame(0x80, []byte("b"), true)}},
	} {
		for i, frames := range [][][]byte{c.twin, c.bad} {
			_, w := dialWS(t, addr, "", wsQuery(anon))
			if w == nil {
				t.Fatal("no socket")
			}
			w.c.SetDeadline(time.Now().Add(30 * time.Second))
			u.mu.Lock()
			before := u.frames
			u.mu.Unlock()
			for _, f := range frames {
				w.c.Write(f)
			}
			// The twin's frames all come back; the refused frame ends the
			// socket and never reaches the upstream.
			n := 0
			var err error
			for ; n < len(frames); n++ {
				if _, _, _, err = readFrame(w.br); err != nil {
					break
				}
			}
			if i == 0 && n != len(frames) {
				t.Errorf("control: %s: %d of %d frames came back: %v", c.name, n, len(frames), err)
			}
			if i == 1 {
				var ne net.Error
				if err == nil || errors.As(err, &ne) && ne.Timeout() {
					t.Errorf("%s: the socket is still open (%v)", c.name, err)
				}
				waitFor(t, "the upstream socket's end", func() bool { return u.sockets() == 0 })
				u.mu.Lock()
				got := u.frames - before
				u.mu.Unlock()
				if got >= len(frames) {
					t.Errorf("%s: the upstream received the refused frame", c.name)
				}
			}
			w.c.Close()
		}
	}
}

func TestRelay_NoGoroutineLeft(t *testing.T) {
	a, _, _ := keys()
	oldW, oldH := relayWrite, relayHandshake
	relayWrite, relayHandshake = 500*time.Millisecond, 500*time.Millisecond
	t.Cleanup(func() { stopServers(t); relayWrite, relayHandshake = oldW, oldH })
	e, u, addr := rtEnv(t, rtFile(1, "active", 50, 1<<20))
	base := runtime.NumGoroutine() // the test, its servers' accept loops
	anon := a.anon.token(t, "anon")
	open := func() *wsClient {
		t.Helper()
		_, w := dialWS(t, addr, "", wsQuery(anon))
		if w == nil {
			t.Fatal("no socket")
		}
		return w
	}
	// The client closes; the client goes away mid-frame; a refused frame.
	w := open()
	writeFrame(w.c, 0x88, []byte{3, 232}, true)
	w.closed(t)
	w = open()
	w.c.Write([]byte{0x82, 0xfe, 0x10, 0x00, 1, 2, 3, 4, 9})
	w.c.Close()
	w = open()
	w.c.Write([]byte{0x81, 0x01, 'x'})
	w.closed(t)
	// A client that never reads while the upstream floods it.
	u.mu.Lock()
	u.flood = true
	u.mu.Unlock()
	slow := open()
	waitFor(t, "the flood's end", func() bool { return u.sockets() == 0 })
	slow.c.Close()
	u.mu.Lock()
	u.flood = false
	// An upstream that never answers the upgrade.
	hold := 3 * relayHandshake
	u.mode = func(w http.ResponseWriter, r *http.Request) bool {
		c, _, _ := http.NewResponseController(w).Hijack()
		time.Sleep(hold)
		c.Close()
		return true
	}
	u.mu.Unlock()
	dialWS(t, addr, "", wsQuery(anon))
	u.mu.Lock()
	u.mode = nil
	u.mu.Unlock()
	// A route change closes the rest.
	open()
	open().echo(t, "e")
	writeFile(t, e.path, rtFile(2, "draining", 50, 1<<20))
	e.gw.table.Reload()
	waitFor(t, "every socket released", func() bool { e.gw.mu.Lock(); defer e.gw.mu.Unlock(); return e.gw.socks.total == 0 })
	u.srv.CloseClientConnections()
	e.gw.svcTransport.CloseIdleConnections()
	for deadline := time.Now().Add(20 * time.Second); runtime.NumGoroutine() > base; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			t.Fatalf("%d goroutines, %d before:\n%s", runtime.NumGoroutine(), base, buf[:runtime.Stack(buf, true)])
		}
	}
}

func TestBroadcastHTTP_KeyRule(t *testing.T) {
	a, b, _ := keys()
	f := rtFile(1, "active", 9, 1<<20)
	e, u, _ := rtEnv(t, f)
	anon, user := a.anon.token(t, "anon"), a.iss.token(t, "authenticated")
	body := `{"messages":[{"topic":"t","event":"e","payload":{}}]}`
	post := func(target string, kv ...string) *http.Request {
		r := req("POST", hostA, target, strings.NewReader(body))
		for i := 0; i < len(kv); i += 2 {
			r.Header.Add(kv[i], kv[i+1])
		}
		return r
	}
	n := 0
	refused := func(name string, r *http.Request, status int, code string) {
		t.Helper()
		w := e.do(r)
		if w.Code != status || !strings.Contains(w.Body.String(), `"`+code+`"`) {
			t.Errorf("%s: %d %s, want %d %s", name, w.Code, w.Body, status, code)
		}
		if len(u.requests()) != n {
			t.Errorf("%s: reached the upstream", name)
			n = len(u.requests())
		}
	}
	w := e.do(post("/realtime/v1/api/broadcast", "apikey", anon, "Authorization", "Bearer "+user, "x-api-key", b.anon.token(t, "anon"),
		"X-Forwarded-Host", refB+".sp.test"))
	if w.Code != 200 || len(u.requests()) != 1 {
		t.Fatalf("control: %d %s", w.Code, w.Body)
	}
	if e.gw.svcTransport.MaxConnsPerHost != 0 {
		t.Error("the service transport caps connections per host: one project could hold the others' broadcasts")
	}
	n = 1
	got := u.requests()[0]
	if got.Path != "/api/broadcast" || got.Host != hostA || string(got.Body) != body || got.Header.Get("Authorization") != "Bearer "+user {
		t.Errorf("upstream got %s %s on %s, Authorization %q", got.Method, got.Path, got.Host, got.Header.Get("Authorization"))
	}
	for _, h := range []string{"X-Api-Key", "Apikey", "X-Forwarded-Host"} {
		if v, ok := got.Header[h]; ok {
			t.Errorf("%s reached Realtime: %q", h, v)
		}
	}
	refused("no key", post("/realtime/v1/api/broadcast"), 401, "no_apikey")
	refused("other project's key", post("/realtime/v1/api/broadcast", "apikey", b.anon.token(t, "anon")), 401, "invalid_apikey")
	for _, role := range []string{"none", "supabase_realtime_admin", "supapace_realtime"} {
		refused("role "+role, post("/realtime/v1/api/broadcast", "apikey", anon, "Authorization", "Bearer "+a.iss.token(t, role)), 401, "invalid_token")
	}
	refused("single-message broadcast", post("/realtime/v1/api/broadcast/t/events/e", "apikey", anon), 404, "not_found")
	refused("GET", withKey(req("GET", hostA, "/realtime/v1/api/broadcast", nil), anon), 404, "not_found")
	refused("tenants API", post("/realtime/v1/api/tenants", "apikey", a.svc.token(t, "service_role")), 404, "not_found")
	refused("encoded path", post("/realtime/v1/api/%62roadcast", "apikey", anon), 404, "not_found")
	p := f.Projects[refA]
	p.Realtime = nil
	f.Projects[refA], f.Generation = p, 2
	writeFile(t, e.path, f)
	if err := e.gw.table.Reload(); err != nil {
		t.Fatal(err)
	}
	refused("member absent", post("/realtime/v1/api/broadcast", "apikey", anon), 404, "not_found")
}

// FuzzUpgrade feeds arbitrary bytes to the frame relay in both directions
// and arbitrary header values to the upgrade check: the relay forwards a
// prefix of its input, byte for byte, and stops at the first frame it
// refuses; the check accepts only a well-formed key.
func FuzzUpgrade(f *testing.F) {
	var b bytes.Buffer
	writeFrame(&b, 0x81, []byte("hello"), true)
	writeFrame(&b, 0x89, nil, true)
	f.Add(b.Bytes(), "dGhlIHNhbXBsZSBub25jZQ==", "13", "websocket", "Upgrade")
	f.Add([]byte{0x82, 0x7f, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 7}, "x", "8", "h2c", "close")
	f.Add([]byte{0x88, 0x80, 0, 0, 0, 0}, "dGhlIHNhbXBs\nZSBub25jZQ==", "13", "websocket", "Upgrade") // a line end the decoder skips
	f.Fuzz(func(t *testing.T, in []byte, key, version, upgrade, connection string) {
		for _, masked := range []bool{true, false} {
			var out bytes.Buffer
			s := &socket{done: make(chan struct{})}
			s.pump(bufio.NewReader(bytes.NewReader(in)), sink{&out}, masked, 1<<30)
			if !bytes.HasPrefix(in, out.Bytes()) {
				t.Fatalf("relayed %x, not a prefix of %x", out.Bytes(), in)
			}
		}
		r := httptest.NewRequest("GET", "/", nil)
		r.Header = http.Header{"Sec-Websocket-Key": {key}, "Sec-Websocket-Version": {version}, "Upgrade": {upgrade}, "Connection": {connection}}
		if k, code := upgradeKey(r, ""); code == "" {
			if d, err := base64.StdEncoding.DecodeString(k); err != nil || len(d) != 16 || len(k) != 24 || version != "13" {
				t.Fatalf("accepted key %q version %q", k, version)
			}
		}
	})
}

// sink is a net.Conn that only collects what is written to it.
type sink struct{ w io.Writer }

func (s sink) Write(p []byte) (int, error)    { return s.w.Write(p) }
func (sink) Read([]byte) (int, error)         { return 0, io.EOF }
func (sink) Close() error                     { return nil }
func (sink) LocalAddr() net.Addr              { return nil }
func (sink) RemoteAddr() net.Addr             { return nil }
func (sink) SetDeadline(time.Time) error      { return nil }
func (sink) SetReadDeadline(time.Time) error  { return nil }
func (sink) SetWriteDeadline(time.Time) error { return nil }
