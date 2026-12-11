package gateway

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
)

// safeLog is the standard logger's output for a test: the relay's
// goroutines write it while the test reads it.
type safeLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *safeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// doors returns the door lines written so far.
func (l *safeLog) doors(t *testing.T) []map[string]any {
	t.Helper()
	l.mu.Lock()
	s := l.b.String()
	l.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(s, "\n") {
		i := strings.Index(line, "{")
		if i < 0 || !strings.Contains(line, `"door":`) {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line[i:]), &m); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func doorLog(t *testing.T) *safeLog {
	l := &safeLog{}
	log.SetOutput(l)
	t.Cleanup(func() { log.SetOutput(io.Discard) })
	return l
}

// fastDoor judges open door sockets again every 50 ms by a clock the test sets.
func fastDoor(t *testing.T) *clock {
	c := &clock{}
	c.ns.Store(time.Now().UnixNano())
	oldEvery, oldNow := doorRecheck, doorNow
	doorRecheck, doorNow = 50*time.Millisecond, func() time.Time { return time.Unix(0, c.ns.Load()) }
	t.Cleanup(func() { stopServers(t); doorRecheck, doorNow = oldEvery, oldNow })
	return c
}

// retable writes f as the dashboard table and loads it.
func (e *dashEnv) retable(t *testing.T, f dashfile.File) {
	t.Helper()
	writeDashFile(t, e.path(), f)
	if err := e.d.table.Reload(); err != nil {
		t.Fatal(err)
	}
}

// An open door socket is judged again by the session rules: a log-out (the
// principal's revocation), a lowered role and a removal each close it with
// a close frame, and the session's expiry ends it; another member's socket
// stays open. Its open and its close are logged, with no key.
func TestDoor_SocketFollowsItsSession(t *testing.T) {
	a, _, _ := keys()
	key := a.anon.token(t, "anon")
	logs := doorLog(t)
	clk := fastDoor(t)
	e, _, addr := doorEnv(t, false)
	open := func(sub string, kv ...string) *wsClient {
		t.Helper()
		resp, c := dialWSHost(t, addr, "", dhostA, wsQuery(key), e.doorLines(t, dhostA, refA, sub, kv...)...)
		if c == nil {
			t.Fatalf("%s: %d", sub, resp.StatusCode)
		}
		if c.echo(t, "hi") != "hi" {
			t.Fatalf("%s: no echo", sub)
		}
		return c
	}
	// the control: a developer's socket, open through every change below
	dev := open(subDevA)
	stillOpen := func(what string) {
		t.Helper()
		if dev.echo(t, what) != what {
			t.Fatalf("the other member's socket ended at %s", what)
		}
	}
	for _, tc := range []struct {
		name   string
		change func(f *dashfile.File)
	}{
		{"log-out", func(f *dashfile.File) {
			f.Revoked = []dashfile.Revocation{{Iss: issuer, Sub: subOwnerA, NotBefore: time.Now().Unix() + 1}}
		}},
		{"role lowered", func(f *dashfile.File) {
			p := f.Projects[refA]
			for i, m := range p.Members {
				if m.Sub == subOwnerA {
					p.Members[i].Role = "read_only"
				}
			}
			f.Projects[refA] = p
		}},
		{"removal", func(f *dashfile.File) {
			p := f.Projects[refA]
			p.Members = slicesDelete(p.Members, subOwnerA)
			f.Projects[refA] = p
		}},
	} {
		e.retable(t, dfile(1))
		c := open(subOwnerA)
		f := dfile(2)
		tc.change(&f)
		e.retable(t, f)
		if code := c.closed(t); code != 1008 {
			t.Errorf("%s: closed with %d, want 1008", tc.name, code)
		}
		stillOpen(tc.name)
	}
	e.retable(t, dfile(3))

	// the session's expiry, as a time: a session that ends in 2 s
	short := "__Host-sp-session=" + e.session(t, refA, issuer, subOwnerA, time.Now().Unix()-10, 12)
	c := open("", "Cookie", short)
	start := time.Now()
	if code := c.closed(t); code != 1008 || time.Since(start) > 5*time.Second {
		t.Errorf("at the session's expiry: closed with %d after %v", code, time.Since(start))
	}
	stillOpen("the expiry")

	// the session's lifetime, by the clock the rules read: every session past it, the control's too
	c = open(subOwnerA)
	clk.add(9 * time.Hour)
	for _, s := range []*wsClient{c, dev} {
		if code := s.closed(t); code != 1008 {
			t.Errorf("past the session's lifetime: closed with %d, want 1008", code)
		}
	}
	clk.add(-9 * time.Hour)
	// a socket its client ends
	c = open(subOwnerA)
	c.c.Close()
	// a log-out of the principal's browser, recorded by the gateway
	c = open(subROA)
	noteEnded(e.d, principal{issuer, subROA}, testBid, time.Now().Unix()+1)
	if code := c.closed(t); code != 1008 {
		t.Errorf("after a log-out: closed with %d, want 1008", code)
	}

	// The lines: one open and one close for each socket, the close with its reason; no key.
	waitFor(t, "the control's close line", func() bool {
		n := 0
		for _, l := range logs.doors(t) {
			if l["event"] == "close" {
				n++
			}
		}
		return n == 8
	})
	var opens, closes []map[string]any
	for _, l := range logs.doors(t) {
		switch l["event"] {
		case "open":
			opens = append(opens, l)
		case "close":
			closes = append(closes, l)
		}
		if l["ref"] != refA || l["door"] != "realtime" || l["iss"] != issuer {
			t.Errorf("line %v", l)
		}
	}
	if len(opens) != 8 || len(closes) != 8 {
		t.Fatalf("%d open and %d close lines, want 8 and 8", len(opens), len(closes))
	}
	reasons := map[string]int{}
	for _, l := range closes {
		reasons[l["reason"].(string)]++
	}
	if reasons["session_ended"] != 7 || reasons["client"] != 1 {
		t.Errorf("close reasons %v, want 7 session_ended and 1 client", reasons)
	}
	logs.mu.Lock()
	all := logs.b.String()
	logs.mu.Unlock()
	if strings.Contains(all, key) || strings.Contains(all, "apikey") || strings.Contains(all, "sp-session") {
		t.Error("a line holds the key, the query or the cookie")
	}
}

// slicesDelete is members without sub.
func slicesDelete(ms []dashfile.Member, sub string) []dashfile.Member {
	var out []dashfile.Member
	for _, m := range ms {
		if m.Sub != sub {
			out = append(out, m)
		}
	}
	return out
}

// A project the route table lacks has no door, though its dashboard host
// is served: 404, and nothing reaches Realtime.
func TestDoor_ProjectNotInTheRouteTable(t *testing.T) {
	a, _, _ := keys()
	f := rtFile(1, "active", 50, 1<<20)
	delete(f.Projects, refA)
	e := newDashEnv(t, &f, true)
	u := newWSUpstream(t)
	e.gw.svcTransport.DialContext = upstreamDial(u)
	addr := e.serve(t, false, nil)
	resp, c := dialWSHost(t, addr, "", dhostA, wsQuery(a.anon.token(t, "anon")), e.doorLines(t, dhostA, refA, subOwnerA)...)
	if c != nil || resp.StatusCode != http.StatusNotFound || len(u.requests()) != 0 {
		t.Fatalf("a project not in the route table: %d", resp.StatusCode)
	}
	// control: the dashboard host itself is served
	if w := e.do(e.as(t, rawReq("GET", dhostA, "/project/"+refA), refA, subOwnerA)); w.Code != 200 {
		t.Fatalf("control: %d", w.Code)
	}
}

// The token purpose is set for a member's POST of the project's temporary
// key route spelled exactly, and for nothing else.
func TestDashRules_TokenPurpose(t *testing.T) {
	e := newDashEnv(t, active(), true)
	route := "/api/platform/projects/" + refA + "/api-keys/temporary"
	if dr := e.passes(t, "the token route", e.as(t, rawReq("POST", dhostA, route+"?authorization_exp=3600"), refA, subOwnerA)); dr.Purpose != "token" {
		t.Errorf("the token route: purpose %q", dr.Purpose)
	}
	// the functions' tester: its server asks the token, the page never sees it; counted apart
	if dr := e.passes(t, "the tester", e.as(t, rawReq("POST", dhostA, "/api/edge-functions/test?x=1"), refA, subOwnerA)); dr.Purpose != "test" {
		t.Errorf("the tester: purpose %q", dr.Purpose)
	}
	// the router's other spellings of the tester's path are refused here, so they get no token
	for _, p := range []string{"/api/edge-functions/test/", "/api/edge-functions/test%20"} {
		e.dexpect(t, "the tester as "+p, e.as(t, rawReq("POST", dhostA, p), refA, subOwnerA), 400, "bad_request")
	}
	e.dexpect(t, "the tester, read_only", e.as(t, rawReq("POST", dhostA, "/api/edge-functions/test"), refA, subROA), 403, "read_only")
	for _, r := range []*http.Request{
		rawReq("GET", dhostA, "/api/edge-functions/test"),
		rawReq("POST", dhostA, "/api/edge-functions/Test"),
		rawReq("POST", dhostA, "/api/edge-functions/test/x"),
		rawReq("POST", dhostA, "/api/edge-functions"),
		rawReq("GET", dhostA, route),
		rawReq("POST", dhostA, route+"/x"),
		rawReq("POST", dhostA, "/api/platform/projects/"+refA+"/api-keys"),
		rawReq("POST", dhostA, "/api/platform/projects/"+refA+"/api-keys/Temporary"),
		rawReq("POST", dhostA, "/api/v1/projects/"+refA+"/api-keys/temporary"),
		rawReq("GET", dhostA, "/api/v1/projects/"+refA+"/api-keys?reveal=true"),
	} {
		if dr := e.passes(t, r.Method+" "+r.RequestURI, e.as(t, r, refA, subOwnerA)); dr.Purpose == "token" || dr.Purpose == "test" {
			t.Errorf("%s %s: purpose %s", r.Method, r.RequestURI, dr.Purpose)
		}
	}
}

// A log-out ends the sessions of one browser of the principal: a session of
// that browser issued before it opens no door, instead of a socket the next
// check ends; a session issued after it does, and so do another browser's
// and another principal's.
func TestDoor_SessionFromBeforeALogOutOpensNoDoor(t *testing.T) {
	a, _, _ := keys()
	ws := wsQuery(a.anon.token(t, "anon"))
	e, u, addr := doorEnv(t, false)
	now := time.Now().Unix()
	noteEnded(e.d, principal{issuer, subOwnerA}, testBid, now-19) // a log-out at now-20
	lines := func(sub string, iat int64) []string {
		return e.doorLines(t, dhostA, refA, "", "Cookie", "__Host-sp-session="+e.session(t, refA, issuer, sub, iat, 3600))
	}
	for name, iat := range map[string]int64{"before the log-out": now - 30, "in the log-out's second": now - 20} {
		n := len(u.requests())
		resp, c := dialWSHost(t, addr, "", dhostA, ws, lines(subOwnerA, iat)...)
		b, _ := io.ReadAll(resp.Body)
		if c != nil || resp.StatusCode != 401 || !strings.Contains(string(b), `"code":"login_required"`) {
			t.Errorf("a session issued %s: %d %s, want 401 login_required", name, resp.StatusCode, b)
		}
		if len(u.requests()) != n {
			t.Errorf("a session issued %s reached Realtime", name)
		}
	}
	// Controls: the same principal's session issued after the log-out, and
	// another principal's from before it.
	if resp, c := dialWSHost(t, addr, "", dhostA, ws, lines(subOwnerA, now-10)...); c == nil {
		t.Errorf("control, a session issued after the log-out: %d", resp.StatusCode)
	}
	if resp, c := dialWSHost(t, addr, "", dhostA, ws, lines(subDevA, now-30)...); c == nil {
		t.Errorf("control, another principal: %d", resp.StatusCode)
	}
	other := e.doorLines(t, dhostA, refA, "", "Cookie", "__Host-sp-session="+e.sessionIn(t, refA, issuer, subOwnerA, otherBid, now-30, 3600))
	if resp, c := dialWSHost(t, addr, "", dhostA, ws, other...); c == nil {
		t.Errorf("control, the principal's other browser: %d", resp.StatusCode)
	}
	// A page under the ended session is refused too; another browser's is served.
	for bid, want := range map[string]int{testBid: 302, otherBid: 200} {
		r := rawReq("GET", dhostA, "/project/"+refA)
		r.Header.Set("Cookie", "__Host-sp-session="+e.sessionIn(t, refA, issuer, subOwnerA, bid, now-30, 3600))
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("Sec-Fetch-Dest", "document")
		e.resetSeams()
		if w := e.do(r); w.Code != want {
			t.Errorf("a page under a session of browser %s from before the log-out: %d, want %d", bid, w.Code, want)
		}
	}
}
