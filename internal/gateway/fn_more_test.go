package gateway

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/routes"
)

// A function's socket does not depend on the project's REST service: it
// opens and stays open while that sleeps (a function request never wakes
// it). Control: once the functions member itself is asleep, the socket gets
// the route-change close.
func TestFn_SocketWhileTheProjectsRestSleeps(t *testing.T) {
	keys()
	sleeping := func(gen int64, fnState string) routes.File {
		f := fnFile(gen, 4)
		p := f.Projects[refA]
		p.State = "asleep"
		p.Functions.State = fnState
		f.Projects[refA] = p
		return f
	}
	e, _, addr, _ := fnWSEnv(t, sleeping(3, "active"))
	resp, ws := dialWS(t, addr, "", "/functions/v1/open")
	if resp.StatusCode != 101 || ws == nil {
		t.Fatalf("upgrade while REST sleeps: %d", resp.StatusCode)
	}
	if got := ws.echo(t, "one"); got != "one" {
		t.Fatalf("echo %q", got)
	}
	time.Sleep(200 * time.Millisecond) // the relay's first look at the table is long past
	if got := ws.echo(t, "two"); got != "two" {
		t.Fatalf("the socket ended while the project's REST service sleeps: echo %q", got)
	}
	writeFile(t, e.path, sleeping(4, "asleep"))
	if err := e.gw.table.Reload(); err != nil {
		t.Fatal(err)
	}
	if code := ws.closed(t); code != closeRestart {
		t.Errorf("control: the member asleep closed the socket with %d", code)
	}
}

// A preflight is answered before the authenticator: it spends nothing of
// the project's request rate, whatever it names, and so cannot be used
// without a key to have the project's keyed requests refused. Control: a
// keyed request after the preflights is served, and requests do spend the
// rate.
func TestFn_PreflightSpendsNoRate(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	f := fnFile(1, 64)
	p := f.Projects[refA]
	p.Rate = &routes.Rate{RPS: 1, Burst: 2}
	f.Projects[refA] = p
	e, u := fnEnv(t, f)
	for _, path := range []string{"/functions/v1/locked", "/functions/v1/nope", "/functions/v1/locked/sub"} {
		for range 5 {
			r := req("OPTIONS", hostA, path, nil)
			r.Header.Set("Origin", "https://app.example")
			r.Header.Set("Access-Control-Request-Method", "POST")
			if w := e.do(r); w.Code != 204 {
				t.Fatalf("preflight of %s: %d %s", path, w.Code, w.Body)
			}
		}
	}
	if len(u.requests()) != 0 {
		t.Fatalf("a preflight reached the runtime")
	}
	for i := range 2 {
		if w := e.do(withKey(req("POST", hostA, "/functions/v1/locked", nil), anon)); w.Code != 200 {
			t.Fatalf("keyed request %d after fifteen preflights: %d %s", i, w.Code, w.Body)
		}
	}
	if w := e.do(withKey(req("POST", hostA, "/functions/v1/locked", nil), anon)); w.Code != 429 {
		t.Errorf("control: the third keyed request within the burst of two: %d", w.Code)
	}
}

// What the runtime is told of the client is the gateway's own: the peer's
// address, the host and the scheme, whatever the client sent under those
// names.
func TestFn_ForwardedHeadersAreTheGateways(t *testing.T) {
	keys()
	e, u := fnEnv(t, fnFile(1, 64))
	r := req("GET", hostA, "/functions/v1/open", nil)
	r.RemoteAddr = "198.51.100.7:4321"
	r.Header.Set("X-Forwarded-For", "10.212.0.1")
	r.Header.Set("X-Forwarded-Host", "other.example")
	r.Header.Set("X-Forwarded-Proto", "http")
	r.Header.Set("Forwarded", "for=10.212.0.1")
	r.Header.Set("X-Real-Ip", "10.212.0.1")
	r.Header.Set("X-Forwarded-Port", "8443")
	if w := e.do(r); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	h := u.requests()[0].Header
	for name, want := range map[string]string{"X-Forwarded-For": "198.51.100.7", "X-Forwarded-Host": hostA,
		"X-Forwarded-Proto": "https", "Forwarded": "", "X-Real-Ip": "", "X-Forwarded-Port": ""} {
		if got := h.Values(name); want == "" && len(got) != 0 || want != "" && (len(got) != 1 || got[0] != want) {
			t.Errorf("%s reached the runtime as %q, want %q", name, got, want)
		}
	}
}

// A runtime is not reported idle while its last request is younger than the
// period, while a socket of the project is open, or while it is asleep
// already. Control: B, with none of these, is reported each time, and A once
// each has passed.
func TestFn_IdleNeedsAQuietPeriodNoSocketAndAnActiveMember(t *testing.T) {
	keys()
	s := &fnStandIn{}
	e, _ := fnWakeEnv(t, fnStateFile(1, "active"), s)
	c := newClock(e)
	ctx := context.Background()
	report := func() []string {
		s.mu.Lock()
		s.fnIdles = nil
		s.mu.Unlock()
		e.gw.reportIdle(ctx)
		s.mu.Lock()
		defer s.mu.Unlock()
		var out []string
		for _, r := range s.fnIdles {
			out = append(out, r...)
		}
		return out
	}
	onlyB := func(what string) {
		t.Helper()
		if got := report(); len(got) != 1 || got[0] != refB {
			t.Fatalf("%s: reported %v, want B alone", what, got)
		}
	}
	report() // first seen: quiet from now
	c.add(fnIdleStop - time.Second)
	if w := e.do(req("GET", hostA, "/functions/v1/open", nil)); w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	c.add(2 * time.Second) // the period since the first report, two seconds since A's request
	onlyB("a request two seconds ago")

	c.add(2 * fnIdleStop)
	src := netip.MustParsePrefix("198.51.100.7/32")
	if _, code := e.gw.acquireSocket(refA, src, 4); code != "" {
		t.Fatal(code)
	}
	onlyB("a socket open")
	e.gw.releaseSocket(refA, src)
	if got := report(); len(got) != 2 {
		t.Fatalf("control: reported %v, want A and B", got)
	}

	writeFile(t, e.path, fnStateFile(2, "asleep"))
	if err := e.gw.table.Reload(); err != nil {
		t.Fatal(err)
	}
	c.add(2 * fnIdleStop)
	onlyB("asleep already")
}

// A socket of a function that is no longer deployed is closed with the
// route's change; control: it echoed until then.
func TestFn_SocketEndsWhenItsFunctionIsGone(t *testing.T) {
	keys()
	e, _, addr, _ := fnWSEnv(t, fnFile(3, 4))
	resp, ws := dialWS(t, addr, "", "/functions/v1/open")
	if resp.StatusCode != 101 || ws == nil {
		t.Fatalf("upgrade: %d", resp.StatusCode)
	}
	if got := ws.echo(t, "one"); got != "one" {
		t.Fatalf("control: echo %q", got)
	}
	f := fnFile(4, 4)
	delete(f.Projects[refA].Functions.Fns, "open")
	writeFile(t, e.path, f)
	if err := e.gw.table.Reload(); err != nil {
		t.Fatal(err)
	}
	if code := ws.closed(t); code != closeRestart {
		t.Errorf("closed with %d", code)
	}
}
