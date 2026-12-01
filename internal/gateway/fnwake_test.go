package gateway

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/routes"
)

// fnStandIn is standIn with the functions' calls: each runtime wake is
// recorded as "fn:<ref>" and answered by fnWake, nil by default.
type fnStandIn struct {
	standIn
	fnWake  func(ctx context.Context, ref string) error
	fnIdles [][]string
}

func (s *fnStandIn) WakeFn(ctx context.Context, ref string) error {
	s.mu.Lock()
	s.wakes = append(s.wakes, "fn:"+ref)
	f := s.fnWake
	s.mu.Unlock()
	if f == nil {
		return nil
	}
	return f(ctx, ref)
}

func (s *fnStandIn) IdleFn(_ context.Context, refs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fnIdles = append(s.fnIdles, refs)
}

// fnStateFile is fnFile with A's runtime asleep (or active).
func fnStateFile(gen int64, state string) routes.File {
	f := fnFile(gen, 64)
	p := f.Projects[refA]
	p.Functions.State = state
	f.Projects[refA] = p
	return f
}

// fnWakeEnv is a gateway on f whose wake socket answers with s and whose
// runtimes are one fnRuntime; a wake of A's runtime makes the route active.
func fnWakeEnv(t *testing.T, f routes.File, s *fnStandIn) (*env, *fnRuntime) {
	t.Helper()
	e := wakeEnv(t, f, s)
	_, u := fnEnvOn(t, e)
	s.mu.Lock()
	if s.fnWake == nil {
		s.fnWake = func(ctx context.Context, ref string) error {
			writeFile(t, e.path, fnStateFile(f.Generation+1, "active"))
			return e.gw.table.Reload()
		}
	}
	s.mu.Unlock()
	return e, u
}

// One wake for every first request that meets an asleep runtime: they all
// wait on it and are all served once the runtime is active.
func TestFn_WakeSingleFlight(t *testing.T) {
	a, _, _ := keys()
	anon := a.anon.token(t, "anon")
	release := make(chan struct{})
	s := &fnStandIn{}
	e, u := fnWakeEnv(t, fnStateFile(1, "asleep"), s)
	inner := s.fnWake
	s.fnWake = func(ctx context.Context, ref string) error {
		<-release
		return inner(ctx, ref)
	}
	const n = 12
	codes := make(chan int, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- e.do(withKey(req("POST", hostA, "/functions/v1/locked", nil), anon)).Code
		}()
	}
	waitFor(t, "every request held on the one wake", func() bool {
		e.gw.wake.mu.Lock()
		defer e.gw.wake.mu.Unlock()
		return e.gw.wake.holding["fn:"+refA] == n
	})
	close(release)
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != http.StatusOK {
			t.Errorf("a held request answered %d", c)
		}
	}
	if got := s.count("fn:" + refA); got != 1 || len(u.requests()) != n || s.count(refA) != 0 {
		t.Errorf("%d runtime wakes, %d REST wakes, %d served; want 1, 0, %d", got, s.count(refA), len(u.requests()), n)
	}
}

// A request that does not pass the key, or names no function of the route,
// or is not of a function path's form, starts nothing; control: the keyed
// request to a listed function asks for the one wake.
func TestFn_KeylessRequestStartsNothing(t *testing.T) {
	a, b, _ := keys()
	anon := a.anon.token(t, "anon")
	s := &fnStandIn{}
	e, u := fnWakeEnv(t, fnStateFile(1, "asleep"), s)
	for name, r := range map[string]*http.Request{
		"no key":              req("POST", hostA, "/functions/v1/locked", nil),
		"another project key": withKey(req("POST", hostA, "/functions/v1/locked", nil), b.anon.token(t, "anon")),
		"unknown function":    withKey(req("POST", hostA, "/functions/v1/nope", nil), anon),
		"escaped NUL":         withKey(req("POST", hostA, "/functions/v1/locked/%00", nil), anon),
		"doubly escaped":      withKey(req("POST", hostA, "/functions/v1/locked/%252e", nil), anon),
		"preflight":           preflightReq(hostA, "/functions/v1/locked"),
	} {
		if w := e.do(r); w.Code == http.StatusOK {
			t.Errorf("%s: served", name)
		}
	}
	if got := s.count(""); got != 0 || len(u.requests()) != 0 {
		t.Fatalf("%d wakes asked, %d requests reached a runtime", got, len(u.requests()))
	}
	if w := e.do(withKey(req("POST", hostA, "/functions/v1/locked", nil), anon)); w.Code != 200 || s.count("fn:"+refA) != 1 {
		t.Errorf("control: %d, %d wakes", w.Code, s.count("fn:"+refA))
	}
}

func preflightReq(host, path string) *http.Request {
	r := req("OPTIONS", host, path, nil)
	r.Header.Set("Access-Control-Request-Method", "POST")
	return r
}

// A runtime is reported idle only after fnIdleStop without a request in
// flight or a socket; a request, held across the report, keeps it.
func TestFn_IdleReportedAfterTheWallTimeAndFiveMinutes(t *testing.T) {
	keys()
	s := &fnStandIn{}
	e, u := fnWakeEnv(t, fnStateFile(1, "active"), s)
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
	report() // first seen: quiet from now
	c.add(fnIdleStop - time.Second)
	if got := report(); len(got) != 0 {
		t.Fatalf("reported before the period: %v", got)
	}
	// A request held across the end of the period.
	held, release := make(chan struct{}), make(chan struct{})
	u.respond = func(w http.ResponseWriter, r *http.Request) { close(held); <-release }
	done := make(chan struct{})
	go func() { defer close(done); e.do(req("GET", hostA, "/functions/v1/open", nil)) }()
	<-held
	c.add(2 * fnIdleStop)
	if got := report(); len(got) != 1 || got[0] != refB {
		t.Errorf("reported %v, want B alone: A has a request in flight, B none", got)
	}
	close(release)
	<-done
	c.add(fnIdleStop)
	if got := report(); len(got) != 2 || got[0] != refA {
		t.Errorf("control: reported %v, want A and B", got)
	}
}

// The route file's fn_idle_stop_s (a development node's) replaces the
// built-in period; out of bounds it is refused with the whole file.
func TestFn_IdlePeriodFromTheRouteFile(t *testing.T) {
	keys()
	s := &fnStandIn{}
	f := fnStateFile(1, "active")
	f.FnIdleStopS = 20
	e, _ := fnWakeEnv(t, f, s)
	c := newClock(e)
	ctx := context.Background()
	e.gw.reportIdle(ctx)
	c.add(21 * time.Second)
	e.gw.reportIdle(ctx)
	s.mu.Lock()
	n := len(s.fnIdles)
	s.mu.Unlock()
	if n != 1 {
		t.Errorf("%d reports after the file's period, want 1", n)
	}
	f.FnIdleStopS = 86401
	if _, err := f.Marshal(); err == nil {
		t.Error("an idle period over a day encoded")
	}
}
