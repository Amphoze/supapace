package gateway

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

// doorEnv serves the fixture dashboard table and rtFile through one gateway
// on a loopback listener (TLS when withTLS) whose Realtime connections land on
// a wsUpstream.
func doorEnv(t *testing.T, withTLS bool) (*dashEnv, *wsUpstream, string) {
	t.Helper()
	f := rtFile(1, "active", 50, 1<<20)
	e := newDashEnv(t, &f, true)
	u := newWSUpstream(t)
	e.gw.svcTransport.DialContext = upstreamDial(u)
	return e, u, e.serve(t, withTLS, nil)
}

// doorLines are the header lines of a page's socket on dhost as sub of ref:
// its session cookie, its origin and the browser's fetch metadata; kv
// replaces or (value "") drops a line.
func (e *dashEnv) doorLines(t *testing.T, dhost, ref, sub string, kv ...string) []string {
	t.Helper()
	h := []string{"Origin", "https://" + dhost, "Sec-Fetch-Dest", "websocket", "Sec-Fetch-Mode", "websocket",
		"Sec-Fetch-Site", "same-origin"}
	if sub != "" {
		h = append(h, "Cookie", "__Host-sp-session="+e.session(t, ref, issuer, sub, time.Now().Unix()-10, 3600))
	}
	for i := 0; i < len(kv); i += 2 {
		replaced := false
		for j := 0; j < len(h); j += 2 {
			if h[j] == kv[i] {
				h[j+1], replaced = kv[i+1], true
			}
		}
		if !replaced {
			h = append(h, kv[i], kv[i+1])
		}
	}
	var out []string
	for i := 0; i < len(h); i += 2 {
		if h[i+1] != "" {
			out = append(out, h[i], h[i+1])
		}
	}
	return out
}

// upstreamSaw returns the requests the upstream received since n.
func upstreamSaw(u *wsUpstream, n int) []seen { return u.requests()[n:] }

// The door is served only past the session rules, and keys on the Host
// alone: a project's session, member and same-origin fetch are required for
// its own host's door, whatever the connection carried before; the door
// forwards nothing of the browser's but what the relay forwards, and adds no
// credential.
func TestDoor_ClosedListAfterTheSessionRules(t *testing.T) {
	a, b, _ := keys()
	keyA, keyB := a.anon.token(t, "anon"), b.anon.token(t, "anon")
	e, u, addr := doorEnv(t, false)
	ws := wsQuery(keyA)

	// Control: an owner's page of A, with A's key, reaches A's Realtime.
	n := len(u.requests())
	resp, c := dialWSHost(t, addr, "", dhostA, ws, e.doorLines(t, dhostA, refA, subOwnerA)...)
	if c == nil || c.echo(t, "a") != "a" {
		t.Fatalf("control: %d", resp.StatusCode)
	}
	got := upstreamSaw(u, n)
	if len(got) != 1 || got[0].Host != hostA || got[0].Path != "/socket/websocket" ||
		got[0].RawQuery != "vsn=1.0.0&apikey="+url.QueryEscape(keyA) {
		t.Fatalf("upstream saw %+v", got)
	}
	// Only the relay's own header lines go up: none of the browser's.
	for k := range got[0].Header {
		switch k {
		case "Upgrade", "Connection", "Sec-Websocket-Key", "Sec-Websocket-Version", "User-Agent":
		default:
			t.Errorf("a header of the browser reached Realtime: %s", k)
		}
	}

	refused := []struct {
		name, host string
		lines      []string
		status     int
		code       string
	}{
		{"no session", dhostA, e.doorLines(t, dhostA, refA, ""), 401, "login_required"},
		{"B's session on A's host", dhostA, e.doorLines(t, dhostA, refB, subOwnerB), 401, "login_required"},
		{"not a member", dhostA, e.doorLines(t, dhostA, refA, "stranger"), 403, "not_a_member"},
		{"cross-site", dhostA, e.doorLines(t, dhostA, refA, subOwnerA, "Sec-Fetch-Site", "cross-site"), 403, "cross_origin"},
		{"service worker", dhostA, e.doorLines(t, dhostA, refA, subOwnerA, "Service-Worker", "script"), 404, "not_found"},
		// the door adds no credential: a page's socket without a key is refused by the key rule
		{"no key", dhostA, e.doorLines(t, dhostA, refA, subOwnerA), 401, "no_apikey"},
		// a session of A does not open A's key's way into B
		{"B's key on A's door", dhostA, e.doorLines(t, dhostA, refA, subOwnerA), 401, "invalid_apikey"},
	}
	for _, tc := range refused {
		target := ws
		switch tc.name {
		case "no key":
			target = "/realtime/v1/websocket?vsn=1.0.0"
		case "B's key on A's door":
			target = wsQuery(keyB)
		}
		n := len(u.requests())
		resp, _ := dialWSHost(t, addr, "", tc.host, target, tc.lines...)
		if resp.StatusCode != tc.status {
			t.Errorf("%s: %d, want %d", tc.name, resp.StatusCode, tc.status)
		} else if b, _ := io.ReadAll(resp.Body); !strings.Contains(string(b), `"code":"`+tc.code+`"`) {
			t.Errorf("%s: %s, want %s", tc.name, b, tc.code)
		}
		if len(upstreamSaw(u, n)) != 0 {
			t.Errorf("%s reached Realtime", tc.name)
		}
	}

	// The same GET without an upgrade is no entry: it goes to Studio.
	e.resetSeams()
	r := e.as(t, rawReq("GET", dhostA, "/realtime/v1/websocket"), refA, subOwnerA)
	if w := e.do(r); w.Code != 200 {
		t.Errorf("a plain GET of the socket's path: %d", w.Code)
	}
	if f, _ := e.seams(); f != 1 {
		t.Errorf("a plain GET of the socket's path was not Studio's (forwarded %d)", f)
	}
}

// One connection carries several studio hosts: the door of B on a
// connection made for A's host needs B's session, and serves B's project.
func TestDoor_AnotherHostOnTheSameConnection(t *testing.T) {
	_, b, _ := keys()
	keyB := b.anon.token(t, "anon")
	e, u, addr := doorEnv(t, true)
	c, err := tls.Dial("tcp", addr, &tls.Config{ServerName: dhostA, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br := bufio.NewReader(c)
	send := func(lines []string) *http.Response {
		t.Helper()
		k := make([]byte, 16)
		rand.Read(k)
		var s strings.Builder
		s.WriteString("GET " + wsQuery(keyB) + " HTTP/1.1\r\nHost: " + dhostB + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Key: " + base64.StdEncoding.EncodeToString(k) + "\r\nSec-WebSocket-Version: 13\r\n")
		for i := 0; i < len(lines); i += 2 {
			s.WriteString(lines[i] + ": " + lines[i+1] + "\r\n")
		}
		s.WriteString("\r\n")
		c.SetDeadline(time.Now().Add(20 * time.Second))
		if _, err := io.WriteString(c, s.String()); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	n := len(u.requests())
	// A's session on B's host: refused, and the connection stays usable
	resp := send(e.doorLines(t, dhostB, refA, subOwnerA))
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 401 || len(upstreamSaw(u, n)) != 0 {
		t.Fatalf("A's session at B's door: %d", resp.StatusCode)
	}
	resp = send(e.doorLines(t, dhostB, refB, subOwnerB))
	if resp.StatusCode != 101 {
		t.Fatalf("control, B's session at B's door: %d", resp.StatusCode)
	}
	if got := upstreamSaw(u, n); len(got) != 1 || got[0].Host != hostB {
		t.Fatalf("B's door reached %+v", got)
	}
}

// The door's only entry is the Realtime socket, spelled exactly; every other
// upgrade on a dashboard host is refused by rule 10, and a door entry is
// served only to a WebSocket's fetch.
func TestDoor_UpgradeOnlyOnTheRealtimePath(t *testing.T) {
	a, _, _ := keys()
	q := "?apikey=" + url.QueryEscape(a.anon.token(t, "anon"))
	e, u, addr := doorEnv(t, false)
	for _, tc := range []struct {
		target string
		kv     []string
		status int
		code   string
	}{
		{"/realtime/v1/api/broadcast" + q, nil, 400, "upgrade_not_supported"},
		{"/Realtime/v1/websocket" + q, nil, 400, "upgrade_not_supported"},
		{"/realtime/v1/websocket/" + q, nil, 400, "bad_request"},
		{"/realtime/v1/websocket%2F" + q, nil, 400, "bad_request"},
		{"/realtime/v1/socket/websocket" + q, nil, 400, "upgrade_not_supported"},
		{"/storage/v1/upload/resumable" + q, nil, 400, "upgrade_not_supported"},
		{"/functions/v1/hello" + q, nil, 400, "upgrade_not_supported"},
		{"/project/" + refA + q, nil, 400, "upgrade_not_supported"},
		// fetch metadata, where sent, says a WebSocket of the same origin
		{"/realtime/v1/websocket" + q, []string{"Sec-Fetch-Mode", "cors"}, 403, "not_allowed"},
		{"/realtime/v1/websocket" + q, []string{"Sec-Fetch-Site", "none"}, 403, "not_allowed"},
		{"/realtime/v1/websocket" + q, []string{"Sec-Fetch-Dest", "document"}, 403, "not_allowed"},
	} {
		n := len(u.requests())
		e.resetSeams()
		resp, _ := dialWSHost(t, addr, "", dhostA, tc.target, e.doorLines(t, dhostA, refA, subOwnerA, tc.kv...)...)
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != tc.status || !strings.Contains(string(b), `"code":"`+tc.code+`"`) {
			t.Errorf("%s %v: %d %s, want %d %s", tc.target, tc.kv, resp.StatusCode, b, tc.status, tc.code)
		}
		if f, au := e.seams(); len(upstreamSaw(u, n)) != 0 || f+au != 0 {
			t.Errorf("%s %v reached Realtime or Studio", tc.target, tc.kv)
		}
	}
	// each Sec-Fetch line at most once
	for _, h := range [][2]string{{"Sec-Fetch-Dest", "websocket"}, {"Sec-Fetch-Mode", "websocket"}, {"Sec-Fetch-Site", "same-origin"}} {
		resp, _ := dialWSHost(t, addr, "", dhostA, "/realtime/v1/websocket"+q,
			append(e.doorLines(t, dhostA, refA, subOwnerA), h[0], h[1])...)
		if resp.StatusCode != 403 {
			t.Errorf("two %s lines: %d", h[0], resp.StatusCode)
		}
	}
	// Controls on the same path: what engines send — Chromium no Sec-Fetch line at all,
	// Firefox Dest empty, Mode websocket, Site same-origin — and Dest websocket.
	for _, kv := range [][]string{
		{"Sec-Fetch-Dest", "", "Sec-Fetch-Mode", "", "Sec-Fetch-Site", ""},
		{"Sec-Fetch-Dest", "empty"},
		nil,
	} {
		if resp, c := dialWSHost(t, addr, "", dhostA, "/realtime/v1/websocket"+q, e.doorLines(t, dhostA, refA, subOwnerA, kv...)...); c == nil {
			t.Fatalf("control %v: %d", kv, resp.StatusCode)
		}
	}
}

// The door's upgrade needs an Origin equal to this project's dashboard
// origin, read as the studio zone reads a name: case, one trailing dot and a
// port written 443 make no difference; anything else is refused.
func TestDoor_UpgradeFromAnotherOriginRefused(t *testing.T) {
	a, _, _ := keys()
	ws := wsQuery(a.anon.token(t, "anon"))
	e, u, addr := doorEnv(t, false)
	for _, o := range []string{"", "https://evil.test", "https://" + dhostB, "http://" + dhostA, "https://" + dhostA + ":8443",
		"https://" + dhostA + "/", "https://" + dhostA + "/x", "null", "https://x@" + dhostA, "https://" + studioDom,
		"https://" + signInH, "wss://" + dhostA, "https://" + dhostA + "..", "https://" + refA + ".sp.test"} {
		n := len(u.requests())
		resp, _ := dialWSHost(t, addr, "", dhostA, ws, e.doorLines(t, dhostA, refA, subOwnerA, "Origin", o)...)
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 403 || !strings.Contains(string(b), `"code":"origin_not_allowed"`) {
			t.Errorf("origin %q: %d %s", o, resp.StatusCode, b)
		}
		if len(upstreamSaw(u, n)) != 0 {
			t.Errorf("origin %q reached Realtime", o)
		}
	}
	resp, _ := dialWSHost(t, addr, "", dhostA, ws, append(e.doorLines(t, dhostA, refA, subOwnerA), "Origin", "https://"+dhostA)...)
	if resp.StatusCode != 403 {
		t.Errorf("two Origin lines: %d", resp.StatusCode)
	}
	// Controls: the dashboard origin, as a browser may write it.
	for _, o := range []string{"https://" + dhostA, "https://" + strings.ToUpper(dhostA), "HTTPS://" + dhostA,
		"https://" + dhostA + ".", "https://" + dhostA + ":443"} {
		if resp, c := dialWSHost(t, addr, "", dhostA, ws, e.doorLines(t, dhostA, refA, subOwnerA, "Origin", o)...); c == nil {
			t.Errorf("control, origin %q: %d", o, resp.StatusCode)
		}
	}
	// On a request with a port, the origin carries the same port.
	if !e.d.sameOrigin("https://"+dhostA+":8443", refA, dhostA+":8443") || e.d.sameOrigin("https://"+dhostA, refA, dhostA+":8443") {
		t.Error("the origin's port is not compared with the request's")
	}
}

// platformReq is a request made to the platform address from src.
func platformReq(method, host, target, src string, local netip.Addr) *http.Request {
	r := req(method, host, target, strings.NewReader("in"))
	r.RemoteAddr = src + ":40000"
	return r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey,
		&net.TCPAddr{IP: net.IP(local.AsSlice()), Port: 8443}))
}

// The platform address serves Studio's address alone, project hosts alone,
// and of their paths a function's alone, without an upgrade; past that entry
// the public pipeline applies (the key rule included).
func TestPlatformAddress_ProjectClassesOnly(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	f := fnFile(1, 64)
	e, fn := fnEnvOn(t, newDashEnv(t, &f, true).env)
	plat, studio := netip.MustParseAddr("10.212.0.2"), netip.MustParseAddr("10.212.0.5")
	e.gw.SetPlatform(plat, studio)
	do := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		e.gw.ServeHTTP(w, r)
		return w
	}
	before := len(fn.requests())
	// Control: Studio, a project host, a function.
	if w := do(platformReq("POST", hostA, "/functions/v1/open", "10.212.0.5", plat)); w.Code != 200 {
		t.Fatalf("control: %d %s", w.Code, w.Body)
	}
	if n := len(fn.requests()) - before; n != 1 {
		t.Fatalf("control reached the runtime %d times", n)
	}
	for _, tc := range []struct {
		name   string
		r      *http.Request
		status int
		code   string
	}{
		{"another source", platformReq("POST", hostA, "/functions/v1/open", "10.212.0.6", plat), 403, "forbidden"},
		{"a public source", platformReq("POST", hostA, "/functions/v1/open", peerIP, plat), 403, "forbidden"},
		{"a dashboard host", platformReq("GET", dhostA, "/", "10.212.0.5", plat), 404, "not_found"},
		{"the sign-in host", platformReq("GET", signInH, "/", "10.212.0.5", plat), 404, "not_found"},
		{"the studio domain", platformReq("GET", studioDom, "/", "10.212.0.5", plat), 404, "not_found"},
		{"no host of the node", platformReq("POST", "x.example.test", "/functions/v1/open", "10.212.0.5", plat), 404, "not_found"},
		{"REST", withKey(platformReq("GET", hostA, "/rest/v1/t", "10.212.0.5", plat), anon), 404, "not_found"},
		{"Realtime", withKey(platformReq("POST", hostA, "/realtime/v1/api/broadcast", "10.212.0.5", plat), anon), 404, "not_found"},
		{"health", platformReq("GET", hostA, "/-/health", "10.212.0.5", plat), 404, "not_found"},
		{"an upgrade", withUpgrade(platformReq("GET", hostA, "/functions/v1/open", "10.212.0.5", plat)), 400, "upgrade_not_supported"},
		{"the key rule", platformReq("POST", hostA, "/functions/v1/locked", "10.212.0.5", plat), 401, "no_apikey"},
	} {
		before := len(fn.requests())
		w := do(tc.r)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), `"code":"`+tc.code+`"`) {
			t.Errorf("%s: %d %s, want %d %s", tc.name, w.Code, w.Body, tc.status, tc.code)
		}
		if len(fn.requests()) != before {
			t.Errorf("%s reached the runtime", tc.name)
		}
	}
	// With no Studio address, nothing is served there.
	e.gw.SetPlatform(plat, netip.Addr{})
	if w := do(platformReq("POST", hostA, "/functions/v1/open", "10.212.0.5", plat)); w.Code != 403 {
		t.Errorf("no Studio address: %d", w.Code)
	}
	e.gw.SetPlatform(plat, studio)
	// Controls: the same requests on another local address are the public listener's.
	pub := netip.MustParseAddr("10.212.8.2")
	if w := do(withKey(platformReq("GET", hostA, "/rest/v1/t", "10.212.0.5", pub), anon)); w.Code != 200 {
		t.Errorf("control, REST on the public listener: %d", w.Code)
	}
	if w := do(platformReq("POST", hostA, "/functions/v1/open", peerIP, pub)); w.Code != 200 {
		t.Errorf("control, a public source on the public listener: %d", w.Code)
	}
}

func withUpgrade(r *http.Request) *http.Request {
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Connection", "Upgrade")
	return r
}
