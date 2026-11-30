package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// TestRelay_UpgradeShapes: an upgrade the relay cannot take is refused
// before any socket is counted or dialled; the well-formed twin is relayed.
func TestRelay_UpgradeShapes(t *testing.T) {
	a, _, _ := keys()
	f := rtFile(1, "active", 9, 1<<20)
	e := newEnv(t, &f)
	e.gw.svcTransport.DialContext = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") }
	anon := a.anon.token(t, "anon")
	up := func(mod func(r *http.Request)) *http.Request {
		r := withKey(req("GET", hostA, "/realtime/v1/websocket", nil), anon)
		for _, kv := range [][2]string{{"Upgrade", "websocket"}, {"Connection", "keep-alive, Upgrade"}, {"Sec-WebSocket-Version", "13"},
			{"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="}} {
			r.Header.Set(kv[0], kv[1])
		}
		mod(r)
		return r
	}
	e.expect(t, "HTTP/2", up(func(r *http.Request) { r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0 }), 400, "upgrade_not_supported")
	e.expect(t, "chunked body", up(func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }), 400, "bad_request")
	e.expect(t, "two keys", up(func(r *http.Request) { r.Header.Add("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==") }), 400, "bad_request")
	e.expect(t, "two Upgrade headers", up(func(r *http.Request) { r.Header.Add("Upgrade", "websocket") }), 400, "bad_request")
	// Control: the twin passes every check and reaches the hijack, which the
	// recorder cannot do; nothing was counted or dialled for the refusals.
	e.expect(t, "control", up(func(*http.Request) {}), 502, "upstream_unavailable")
	if e.gw.socks.total != 0 {
		t.Errorf("%d sockets counted after the requests ended", e.gw.socks.total)
	}
}

// TestRelay_ServerDeadlinesEndAtTheSwitch: a socket outlives the server's
// read and write timeouts, which are for requests, and the bound of the
// write of its 101, which is for that write.
func TestRelay_ServerDeadlinesEndAtTheSwitch(t *testing.T) {
	a, _, _ := keys()
	old := relayWrite
	relayWrite = 300 * time.Millisecond // a write's bound, not the socket's
	t.Cleanup(func() { stopServers(t); relayWrite = old })
	f := rtFile(1, "active", 9, 1<<20)
	e := newEnv(t, &f)
	u := newWSUpstream(t)
	e.gw.svcTransport.DialContext = upstreamDial(u)
	addr := e.serve(t, false, func(s *http.Server) { s.ReadTimeout, s.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond })
	_, w := dialWS(t, addr, "", wsQuery(a.anon.token(t, "anon")))
	if w == nil {
		t.Fatal("no socket")
	}
	time.Sleep(900 * time.Millisecond)
	if w.echo(t, "late") != "late" {
		t.Fatal("the socket ended with the server's request timeouts")
	}
}

// TestRelay_StopAndSleepCloseSockets: a project stopped or asleep loses its
// sockets as a draining one does.
func TestRelay_StopAndSleepCloseSockets(t *testing.T) {
	a, _, _ := keys()
	for _, state := range []string{"stopped", "asleep"} {
		f := rtFile(1, "active", 9, 1<<20)
		e, _, addr := rtEnv(t, f)
		_, w := dialWS(t, addr, "", wsQuery(a.anon.token(t, "anon")))
		if w == nil || w.echo(t, "x") != "x" {
			t.Fatal("control: no socket")
		}
		writeFile(t, e.path, rtFile(2, state, 9, 1<<20))
		if err := e.gw.table.Reload(); err != nil {
			t.Fatal(err)
		}
		if code := w.closed(t); code != closeRestart {
			t.Errorf("%s: close code %d, want %d", state, code, closeRestart)
		}
	}
}

// TestRelay_MaskedUpstreamFrameRefused: frames from the upstream must not
// be masked; the client never gets one.
func TestRelay_MaskedUpstreamFrameRefused(t *testing.T) {
	a, _, _ := keys()
	_, u, addr := rtEnv(t, rtFile(1, "active", 9, 1<<20))
	anon := a.anon.token(t, "anon")
	_, w := dialWS(t, addr, "", wsQuery(anon))
	if w == nil || w.echo(t, "x") != "x" {
		t.Fatal("control: an unmasked echo")
	}
	u.mu.Lock()
	u.maskEcho = true
	u.mu.Unlock()
	_, w = dialWS(t, addr, "", wsQuery(anon))
	if w == nil {
		t.Fatal("no socket")
	}
	writeFrame(w.c, 0x81, []byte("m"), true)
	if code := w.closed(t); code != 0 {
		t.Errorf("close code %d after a masked upstream frame", code)
	}
}

// TestRelay_CloseWhilePaced: a socket whose two directions both wait under
// the byte rate still ends at once when its project's route changes.
func TestRelay_CloseWhilePaced(t *testing.T) {
	a, _, _ := keys()
	e, u, addr := rtEnv(t, rtFile(1, "active", 9, 100))
	u.mu.Lock()
	u.flood = true // the upstream's direction waits for its turn
	u.mu.Unlock()
	_, w := dialWS(t, addr, "", wsQuery(a.anon.token(t, "anon")))
	if w == nil {
		t.Fatal("no socket")
	}
	writeFrame(w.c, 0x82, make([]byte, 64<<10), true) // and the client's
	time.Sleep(200 * time.Millisecond)
	writeFile(t, e.path, rtFile(2, "draining", 9, 100))
	if err := e.gw.table.Reload(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the paced socket released", func() bool { e.gw.mu.Lock(); defer e.gw.mu.Unlock(); return e.gw.socks.total == 0 })
}

// TestIdle_AnOpenSocketIsInFlight: a project with a socket open is not
// reported idle; once the socket ends it is.
func TestIdle_AnOpenSocketIsInFlight(t *testing.T) {
	s := &standIn{}
	f := sleepy(1, 60, nil, refA)
	e := wakeEnv(t, f, s)
	c := newClock(e)
	e.gw.reportIdle(context.Background())
	src := source(netip.MustParseAddr(peerIP))
	if status, code := e.gw.acquireSocket(refA, src, 9); code != "" {
		t.Fatal(status, code)
	}
	c.add(61 * time.Second)
	e.gw.reportIdle(context.Background())
	e.gw.releaseSocket(refA, src)
	e.gw.reportIdle(context.Background())
	s.mu.Lock()
	got := fmt.Sprint(s.idles)
	s.mu.Unlock()
	if got != "[["+refA+"]]" {
		t.Fatalf("reported %s, want A once, after its socket ended", got)
	}
}

func upstreamDial(u *wsUpstream) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		if addr != strings.TrimPrefix(rtUp, "http://") {
			return nil, fmt.Errorf("dialled %s", addr)
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", u.srv.Listener.Addr().String())
	}
}

// TestRelay_QueryWithAFragmentMarkRefused: a '#' in the client's query
// would cut the key the gateway appends off the upstream's target; the
// escaped twin is relayed with the key in place.
func TestRelay_QueryWithAFragmentMarkRefused(t *testing.T) {
	a, _, _ := keys()
	e, u, addr := rtEnv(t, rtFile(1, "active", 9, 1<<20))
	anon := a.anon.token(t, "anon")
	resp, _ := dialWS(t, addr, "", wsQuery(anon)+"&x=1#y")
	wantStatus(t, "a # in the query", resp, 400, "bad_request")
	if n := len(u.requests()); n != 0 {
		t.Errorf("the refused upgrade reached the upstream %d times", n)
	}
	if e.gw.pace(refA) != nil {
		t.Error("the refused upgrade took a socket")
	}
	resp, w := dialWS(t, addr, "", wsQuery(anon)+"&x=1%23y")
	if w == nil || w.echo(t, "x") != "x" {
		t.Fatalf("control: the escaped mark: %d", resp.StatusCode)
	}
	if got, want := u.requests()[0].RawQuery, "vsn=1.0.0&x=1%23y&apikey="+url.QueryEscape(anon); got != want {
		t.Errorf("query upstream %q, want %q", got, want)
	}
}

// TestRelay_ByteRateSharedByAProjectsSockets: the route's rate bounds a
// project's sockets together, each way, not each socket; another project
// has a budget of its own. Only a lower bound is asserted.
func TestRelay_ByteRateSharedByAProjectsSockets(t *testing.T) {
	a, b, _ := keys()
	const rate = 16 << 10
	e, _, addr := rtEnv(t, rtFile(1, "active", 9, rate))
	anon := a.anon.token(t, "anon")
	msg := []byte(strings.Repeat("r", rate))
	done := make(chan error, 4)
	start := time.Now()
	for i := 0; i < 4; i++ {
		_, w := dialWS(t, addr, "", wsQuery(anon))
		if w == nil {
			t.Fatal("control: no socket")
		}
		go func() {
			w.c.SetDeadline(time.Now().Add(30 * time.Second))
			err := writeFrame(w.c, 0x82, msg, true)
			if err == nil {
				var p []byte
				if _, p, _, err = readFrame(w.br); err == nil && len(p) != len(msg) {
					err = fmt.Errorf("%d bytes came back", len(p))
				}
			}
			done <- err
		}()
	}
	for i := 0; i < 4; i++ {
		if err := <-done; err != nil {
			t.Fatalf("control: a message did not come back whole: %v", err)
		}
	}
	// Four rates' worth each way, one second of each free.
	if d := time.Since(start); d < 3*time.Second {
		t.Errorf("4 sockets, %d bytes each way on each, at %d B/s for the project took %v, want at least 3 s", rate, rate, d)
	}
	if resp, w := dialWSHost(t, addr, "", hostB, wsQuery(b.anon.token(t, "anon"))); w == nil || w.echo(t, "b") != "b" {
		t.Fatalf("control: the other project's socket: %d", resp.StatusCode)
	}
	if pa, pb := e.gw.pace(refA), e.gw.pace(refB); pa == nil || pb == nil || pa == pb {
		t.Errorf("the two projects' budgets: %p and %p, want two", pa, pb)
	}
}

// TestSockets_BudgetOutlivesTheSockets: a project that closes its sockets
// finds the same budget when it opens one again, so a spent second is not
// renewed by reconnecting; a budget no socket uses is dropped once whole.
func TestSockets_BudgetOutlivesTheSockets(t *testing.T) {
	g := New(NewTable(""))
	src := source(netip.MustParseAddr(peerIP))
	open := func(ref string) *[2]pacer {
		t.Helper()
		if status, code := g.acquireSocket(ref, src, 9); code != "" {
			t.Fatal(status, code)
		}
		return g.pace(ref)
	}
	gone := make(chan struct{})
	close(gone)
	pa := open(refA)
	pa[0].wait(3, 1, gone) // three seconds' worth at 1 B/s: spent for the next two
	g.releaseSocket(refA, src)
	open(refB) // a new entry sweeps
	if open(refA) != pa {
		t.Fatal("reconnecting renewed a spent budget")
	}
	g.releaseSocket(refA, src)
	pa[0].mu.Lock()
	pa[0].next = time.Time{} // as after the two seconds
	pa[0].mu.Unlock()
	open("cccccccccccccccccccc")
	if g.pace(refA) != nil {
		t.Error("a whole budget without a socket was kept")
	}
	if g.pace(refB) == nil {
		t.Error("control: the budget of a project with a socket was dropped")
	}
}

// TestRelay_SocketCapsLeaveConnections: every socket holds a connection of
// the listeners, so the socket caps stay under the connection caps.
func TestRelay_SocketCapsLeaveConnections(t *testing.T) {
	if maxSockets >= MaxConns || maxSocketsPerSource >= MaxConnsPerSource {
		t.Errorf("socket caps %d and %d per source, connection caps %d and %d: sockets could hold every connection",
			maxSockets, maxSocketsPerSource, MaxConns, MaxConnsPerSource)
	}
}

// TestIdle_CountsFromTheSocketsEnd: a project whose socket was open longer
// than the idle period is not idle the moment it ends, only a whole period
// after it.
func TestIdle_CountsFromTheSocketsEnd(t *testing.T) {
	a, _, _ := keys()
	s := &standIn{}
	f := sleepy(1, 60, nil, refA)
	f.Realtime = rtUp
	p := f.Projects[refA]
	p.Realtime = &routes.RealtimeRoute{Sockets: 9, BytesPerS: 1 << 20}
	f.Projects[refA] = p
	e := wakeEnv(t, f, s)
	c := newClock(e)
	e.gw.svcTransport.DialContext = upstreamDial(newWSUpstream(t))
	addr := e.serve(t, false, nil)
	e.gw.reportIdle(context.Background())
	_, w := dialWS(t, addr, "", wsQuery(a.anon.token(t, "anon")))
	if w == nil || w.echo(t, "x") != "x" {
		t.Fatal("control: no socket")
	}
	c.add(61 * time.Second)
	e.gw.reportIdle(context.Background()) // open: not idle
	w.c.Close()
	waitFor(t, "the socket's end noted", func() bool {
		e.gw.wake.mu.Lock()
		defer e.gw.wake.mu.Unlock()
		return e.gw.wake.last[refA].Equal(c.now())
	})
	e.gw.reportIdle(context.Background()) // just ended: not idle
	idles := func() string {
		s.mu.Lock()
		defer s.mu.Unlock()
		return fmt.Sprint(s.idles)
	}
	if got := idles(); got != "[]" {
		t.Fatalf("reported %s right after the socket ended", got)
	}
	c.add(61 * time.Second)
	e.gw.reportIdle(context.Background())
	if got := idles(); got != "[["+refA+"]]" {
		t.Fatalf("control: reported %s a period after the socket ended, want A", got)
	}
}

// TestRelay_UpgradeWakesOnlyPastTheChecks: an upgrade for an asleep project
// asks for its wake only with the project's key and the Realtime member.
func TestRelay_UpgradeWakesOnlyPastTheChecks(t *testing.T) {
	s := &standIn{wake: func(context.Context, string) error { return wakesock.ErrBusy }}
	f := sleepy(1, 0, []string{refA, refB})
	f.Realtime = rtUp
	p := f.Projects[refA]
	p.Realtime = &routes.RealtimeRoute{Sockets: 9, BytesPerS: 1 << 20}
	f.Projects[refA] = p
	e := wakeEnv(t, f, s)
	a, _, stranger := keys()
	anon := a.anon.token(t, "anon")
	up := func(host, key string) *http.Request {
		r := req("GET", host, "/realtime/v1/websocket", nil)
		for _, kv := range [][2]string{{"Upgrade", "websocket"}, {"Connection", "Upgrade"}, {"Sec-WebSocket-Version", "13"},
			{"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="}} {
			r.Header.Set(kv[0], kv[1])
		}
		if key != "" {
			r.Header.Set("apikey", key)
		}
		return r
	}
	e.expect(t, "no key", up(hostA, ""), 401, "no_apikey")
	e.expect(t, "a stranger's key", up(hostA, stranger.token(t, "anon")), 401, "invalid_apikey")
	e.expect(t, "Realtime off", up(hostB, anon), 404, "not_found")
	if n := s.count(""); n != 0 {
		t.Fatalf("refused upgrades sent %d wakes", n)
	}
	restarting(t, "control: with the key and the member", e.do(up(hostA, anon)))
	if n := s.count(refA); n != 1 {
		t.Fatalf("a keyed upgrade sent %d wakes, want 1", n)
	}
}
