//go:build reach

package agent

// A subscription to database changes whose role Realtime's login may not
// take fails for its own subscriber alone (make node-proof PKG=internal/agent
// RUN=TestNode_RealtimeRoleAlone, a node started with SVC=1).

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// userFor is a token of the project's issuer with role and sub, valid for an hour.
func (x *rtNodeFix) userFor(t *testing.T, role, sub string) string {
	tok, err := jwtx.Sign(x.issuer, x.ikid, map[string]any{"role": role, "sub": sub, "iat": time.Now().Unix(), "exp": time.Now().Unix() + 3600})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// tryOpen is open without the test's failure: for a goroutine.
func (x *rtNodeFix) tryOpen() (*rtSock, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := rtDialHook(x.a, ctx)
	if err != nil {
		return nil, err
	}
	key := make([]byte, 16)
	rand.Read(key)
	fmt.Fprintf(c, "GET /socket/websocket?apikey=%s&vsn=1.0.0 HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", x.s.Realtime.AnonToken, x.host(), base64.StdEncoding.EncodeToString(key))
	s := &rtSock{c: c}
	s.br = bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	line, err := s.br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 101") {
		c.Close()
		return nil, fmt.Errorf("upgrade: %q %v", line, err)
	}
	for {
		h, err := s.br.ReadString('\n')
		if err != nil {
			c.Close()
			return nil, err
		}
		if h == "\r\n" {
			return s, nil
		}
	}
}

const pcItems = `,"postgres_changes":[{"event":"INSERT","schema":"public","table":"items"}]`

// subscribe opens a socket that subscribes to the inserts of public.items
// with a token of role; it returns the socket and what it read until
// Realtime said whether the subscription is in place (at most 45 s).
func (x *rtNodeFix) subscribe(t *testing.T, role string) (*rtSock, string) {
	t.Helper()
	s := x.open(t)
	s.send(t, join("items", "1", false, x.userFor(t, role, rtUUID()), pcItems))
	return s, s.until(45*time.Second, "Subscribed to PostgreSQL", `"status":"error"`)
}

// until reads until one of marks arrives or d passes; what it read.
func (s *rtSock) until(d time.Duration, marks ...string) string {
	var b strings.Builder
	for end := time.Now().Add(d); time.Now().Before(end); {
		b.WriteString(s.read(time.Second))
		for _, m := range marks {
			if strings.Contains(b.String(), m) {
				return b.String()
			}
		}
	}
	return b.String()
}

func heartbeat(s *rtSock) {
	wsText(s.c, `{"topic":"phoenix","event":"heartbeat","payload":{},"ref":"h"}`)
}

// pcFixture: public.items, its rows but those of v secret-* readable by anon
// and authenticated, published;
// public.filler, not published.
func (x *rtNodeFix) pcFixture(t *testing.T) {
	x.sql(t, "create table public.items(id bigserial primary key, v text)",
		"alter table public.items enable row level security",
		"create policy items_read on public.items for select to anon, authenticated using (v not like 'secret%')",
		"grant select on public.items to anon, authenticated, service_role",
		"alter publication supabase_realtime add table public.items",
		"create table public.filler(v text)")
}

// rtWatchMinutes is how long the bad subscriber retries (SUPAPACE_RT_WATCH
// minutes, default 3).
func rtWatchMinutes() time.Duration {
	if n, err := strconv.Atoi(os.Getenv("SUPAPACE_RT_WATCH")); err == nil && n > 0 {
		return time.Duration(n) * time.Minute
	}
	return 3 * time.Minute
}

// TestNode_RealtimeRoleAlone: two projects, each with an anon subscriber to
// database changes that receives every insert. A client of the first project
// holding a service_role token (no opt-in) subscribes and, refused, retries
// for the watch; throughout, both anon subscribers receive every insert,
// Realtime is not restarted, the login's sessions stay within the proxy's
// allowance and the project's slot does not hold the WAL. Then each other
// role the login may not take (postgres, a role the project made, one that
// does not exist, names that differ by case or quote, none, the platform's
// own roles) fails alone too; an authenticated subscriber is served; with
// the opt-in service_role is served. A token refresh to service_role or
// postgres on an anon channel is refused alone and leaves it anon's rows;
// the opt-in taken back while a service_role subscriber holds and inserts
// stream removes its subscription without any poll refused.
func TestNode_RealtimeRoleAlone(t *testing.T) {
	x := rtNodeSetup(t)
	y := rtAddProject(t, x, "nodetest0realtime002", 4, 700334)
	ctx := context.Background()
	for _, p := range []*rtNodeFix{x, y} {
		if err := p.a.EnableRealtime(ctx, p.s); err != nil {
			t.Fatal(err)
		}
		p.pcFixture(t)
	}
	good, out := x.subscribe(t, "anon")
	if !strings.Contains(out, "Subscribed to PostgreSQL") {
		t.Fatalf("control: anon's subscription: %s", brief(out))
	}
	goodY, out := y.subscribe(t, "anon")
	if !strings.Contains(out, "Subscribed to PostgreSQL") {
		t.Fatalf("control: the second project's anon subscription: %s", brief(out))
	}
	// Every insert into the first project, and all its anon subscriber read.
	var marks []string
	var heard strings.Builder
	n := 0
	delivered := func(p *rtNodeFix, s *rtSock, d time.Duration) bool {
		heartbeat(s) // Phoenix closes a socket silent for 60 s
		n++
		m := fmt.Sprintf("m%d-%s", n, clRandom(t, 4))
		p.sql(t, "insert into public.items(v) values ('"+m+"')")
		got := s.until(d, m)
		if s == good {
			marks = append(marks, m)
			heard.WriteString(got)
		}
		return strings.Contains(got, m)
	}
	if !delivered(x, good, 15*time.Second) || !delivered(y, goodY, 15*time.Second) {
		t.Fatal("control: an insert before any other subscriber did not arrive")
	}

	// The bad client: a service_role token; refused, it closes its socket and
	// tries again a second later; served, it stays.
	var attempts, served, refused atomic.Int64
	var answer atomic.Value
	stop := make(chan struct{})
	var wg sync.WaitGroup
	badTok := x.userFor(t, "service_role", rtUUID())
	wg.Add(1)
	go func() {
		defer wg.Done()
		var held *rtSock
		defer func() {
			if held != nil {
				held.c.Close()
			}
		}()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if held != nil {
				heartbeat(held)
				held.read(2 * time.Second)
				continue
			}
			s, err := x.tryOpen()
			if err != nil {
				time.Sleep(time.Second)
				continue
			}
			attempts.Add(1)
			wsText(s.c, join("items", "1", false, badTok, pcItems))
			o := s.until(15*time.Second, "Subscribed to PostgreSQL", `"status":"error"`)
			switch {
			case strings.Contains(o, "Subscribed to PostgreSQL"):
				served.Add(1)
				held = s
				continue
			case strings.Contains(o, `"status":"error"`):
				refused.Add(1)
				for _, l := range strings.Split(o, "\n") {
					if strings.Contains(l, `"status":"error"`) {
						answer.Store(l)
					}
				}
			}
			s.c.Close()
			time.Sleep(time.Second)
		}
	}()
	stopBad := sync.OnceFunc(func() { close(stop); wg.Wait() })
	t.Cleanup(stopBad)

	started := nodeDocker(t, "inspect", "-f", "{{.State.StartedAt}} {{.RestartCount}}", svccfg.RealtimeName)
	since := time.Now().UTC().Format(time.RFC3339)
	lag := func() int64 {
		return x.int(t, "select coalesce(max(pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)), 0)::bigint "+
			"from pg_replication_slots where slot_name like 'supabase_realtime%'")
	}
	pids := map[string]bool{}
	var missX, missY, samples int
	var maxSessions, maxLag int64
	for end := time.Now().Add(rtWatchMinutes()); time.Now().Before(end); {
		next := time.Now().Add(30 * time.Second)
		heartbeat(good)
		heartbeat(goodY)
		x.sql(t, "insert into public.filler(v) select repeat('x', 1000) from generate_series(1, 4000)")
		gx, gy := delivered(x, good, 15*time.Second), delivered(y, goodY, 15*time.Second)
		samples++
		if !gx {
			missX++
		}
		if !gy {
			missY++
		}
		sess := x.int(t, "select count(*) from pg_stat_activity where usename = 'supapace_realtime'")
		for _, p := range strings.Split(x.text(t, "select string_agg(pid::text, ',') from pg_stat_activity where usename = 'supapace_realtime'"), ",") {
			pids[p] = true
		}
		l := lag()
		maxSessions, maxLag = max(maxSessions, sess), max(maxLag, l)
		t.Logf("sample %d: anon of the first project received %t, of the second %t; login's sessions %d (pids seen %d); slot lag %d KiB; bad client: %d attempts, %d served, %d refused",
			samples, gx, gy, sess, len(pids), l>>10, attempts.Load(), served.Load(), refused.Load())
		time.Sleep(time.Until(next))
	}
	stopBad()
	log := nodeDocker(t, "logs", "--since", since, svccfg.RealtimeName)
	denied := strings.Count(log, `permission denied to set role`)
	now := nodeDocker(t, "inspect", "-f", "{{.State.StartedAt}} {{.RestartCount}}", svccfg.RealtimeName)
	t.Logf("watch: %d samples; missed: first project %d, second %d; max sessions %d, max slot lag %d KiB; Realtime %q then %q; %d log lines 'permission denied to set role'",
		samples, missX, missY, maxSessions, maxLag>>10, started, now, denied)
	if a, ok := answer.Load().(string); ok {
		t.Logf("the refused subscriber's answer: %s", brief(a))
	}
	// Recovery once the bad client is gone (with the fault: delivery returns
	// only after its subscription is removed).
	back := time.Now()
	for !delivered(x, good, 5*time.Second) && time.Since(back) < 3*time.Minute {
		heartbeat(good)
	}
	t.Logf("first delivery after the bad client left: %v", time.Since(back).Round(time.Second))

	if missX > 0 || missY > 0 {
		t.Errorf("while a service_role subscriber retried: %d of %d samples missed by the first project's subscriber, %d by the second's", missX, samples, missY)
	}
	if served.Load() > 0 || refused.Load() == 0 {
		t.Errorf("the service_role subscriber without the opt-in: served %d times, refused %d times", served.Load(), refused.Load())
	}
	if now != started {
		t.Errorf("Realtime restarted: %q then %q", started, now)
	}
	if maxSessions > svccfg.RealtimeConns {
		t.Errorf("Realtime's login had %d sessions, allowance %d", maxSessions, svccfg.RealtimeConns)
	}
	if denied > 0 {
		t.Errorf("Realtime logged %d polls refused a role", denied)
	}
	if l := lag(); l > 64<<20 {
		t.Errorf("the slot holds %d bytes after the watch", l)
	}

	// Every other role the login may not take, alone; a control between each.
	x.sql(t, "create role app_role nologin", `create role "Weird""q" nologin`, `create role "Mixed" nologin`,
		`grant "Mixed" to supabase_realtime_admin`)
	for _, r := range []string{"postgres", "app_role", "nosuchrole", "-", "none", "", `Weird"q`, `"Weird""q"`, "Mixed", `"Mixed"`,
		"SERVICE_ROLE", `"service_role"`, "supabase_admin", "authenticator", "supabase_realtime_admin", svccfg.RealtimeLogin} {
		s, o := x.subscribe(t, r)
		if strings.Contains(o, "Subscribed to PostgreSQL") || !strings.Contains(o, `"status":"error"`) {
			t.Errorf("role %q: %s", r, brief(o))
		}
		for _, l := range strings.Split(o, "\n") {
			if strings.Contains(l, `"status":"error"`) {
				t.Logf("role %q: %s", r, brief(l))
			}
		}
		if !delivered(x, good, 15*time.Second) {
			t.Errorf("after a subscriber of role %q, anon's subscriber missed an insert", r)
		}
		s.c.Close()
	}
	if _, o := x.subscribe(t, "authenticated"); !strings.Contains(o, "Subscribed to PostgreSQL") {
		t.Errorf("control: authenticated's subscription: %s", brief(o))
	}
	c := clSession(t, x.a, x.s)
	if d, err := bootstrap.AssertSvc(ctx, c, bootstrap.SvcExpect{Realtime: true}); err != nil || len(d) != 0 {
		t.Errorf("drift: %+v %v", d, err)
	}
	c.Close(ctx)
	lost := func(when string) {
		all := heard.String() + good.read(3*time.Second)
		for _, m := range marks {
			if !strings.Contains(all, m) {
				t.Errorf("%s: insert %s never reached anon's subscriber", when, m)
			}
		}
		marks = marks[:0]
	}
	lost("the watch and the roles")

	// A socket served as anon that sends a token of a role the login may
	// not take (no opt-in): its subscription is not changed to that role, it
	// sees no row its first role does not, and every other subscriber keeps
	// receiving every insert for the length of the watch.
	subRoles := func() string {
		return x.text(t, "select coalesce(string_agg(r || ':' || n, ',' order by r), '') from "+
			"(select claims_role::text r, count(*) n from realtime.subscription group by 1) s")
	}
	for _, r := range []string{"service_role", "postgres"} {
		rs, o := x.subscribe(t, "anon")
		if !strings.Contains(o, "Subscribed to PostgreSQL") {
			t.Fatalf("control: the refreshing socket's anon subscription: %s", brief(o))
		}
		before := subRoles()
		since := time.Now().UTC().Format(time.RFC3339)
		rs.send(t, `{"topic":"realtime:items","event":"access_token","payload":{"access_token":"`+x.userFor(t, r, rtUUID())+`"},"ref":"9"}`)
		ans := rs.until(20*time.Second, `"status":"error"`, "Subscribed to PostgreSQL")
		t.Logf("refresh to %s: the socket read %s; subscriptions by role before %s, after %s", r, brief(ans), before, subRoles())
		var missed, open, secret, samples int
		for end := time.Now().Add(rtRefreshMinutes()); time.Now().Before(end); {
			next := time.Now().Add(20 * time.Second)
			heartbeat(rs)
			s := "secret-" + clRandom(t, 4)
			x.sql(t, "insert into public.items(v) values ('"+s+"')")
			samples++
			if !delivered(x, good, 15*time.Second) {
				missed++
			}
			seen := rs.until(5*time.Second, marks[len(marks)-1])
			if strings.Contains(seen, marks[len(marks)-1]) {
				open++
			}
			if strings.Contains(seen, s) {
				secret++
			}
			time.Sleep(time.Until(next))
		}
		denied := strings.Count(nodeDocker(t, "logs", "--since", since, svccfg.RealtimeName), `permission denied to set role`)
		t.Logf("after the refresh to %s, %d samples: anon's subscriber missed %d; the refreshed socket received %d of the rows anon may read and %d of the rows it may not; %d polls refused a role; subscriptions by role %s",
			r, samples, missed, open, secret, denied, subRoles())
		if missed > 0 || secret > 0 || denied > 0 {
			t.Errorf("refresh to %s: missed %d, rows beyond anon's %d, polls refused %d", r, missed, secret, denied)
		}
		rs.c.Close()
	}
	lost("the refreshes")

	// resubscribe: anon's subscriber again, after Realtime dropped the
	// sockets; how long from from until it receives an insert, and how many
	// of stream (inserts made since from) it never received.
	resubscribe := func(from time.Time, stream []string) (time.Duration, int) {
		var o string
		for good, o = x.subscribe(t, "anon"); !strings.Contains(o, "Subscribed to PostgreSQL"); good, o = x.subscribe(t, "anon") {
			if time.Since(from) > 3*time.Minute {
				t.Fatalf("anon could not subscribe again: %s", brief(o))
			}
			good.c.Close()
			time.Sleep(time.Second)
		}
		heard.Reset()
		marks = marks[:0]
		for !delivered(x, good, 5*time.Second) && time.Since(from) < 3*time.Minute {
		}
		gap := time.Since(from)
		got := heard.String()
		var gone int
		for _, m := range stream {
			if !strings.Contains(got, m) {
				gone++
			}
		}
		marks = marks[:0]
		return gap, gone
	}
	serviceRows := func() int64 {
		return x.int(t, "select count(*) from realtime.subscription where claims_role = 'service_role'::regrole")
	}

	// A cluster as an enable before the guard left it, with a service_role
	// subscription in place: the service round of a daemon's start makes the
	// guard, changes no row and has Realtime drop the project's sockets once;
	// re-subscribed, anon receives and service_role is refused. A round with
	// the guard in place drops no socket.
	x.sql(t, "alter table realtime.subscription drop constraint supapace_rt_role",
		"drop function realtime.supapace_role_ok(regrole, boolean)")
	bad, o := x.subscribe(t, "service_role")
	if !strings.Contains(o, "Subscribed to PostgreSQL") {
		t.Fatalf("control: without the guard, service_role's subscription: %s", brief(o))
	}
	if delivered(x, good, 15*time.Second) {
		t.Error("control: without the guard, anon received while service_role is subscribed")
	}
	goodY.c.Close() // silent since the watch: Phoenix has closed it
	if goodY, o = y.subscribe(t, "anon"); !strings.Contains(o, "Subscribed to PostgreSQL") {
		t.Fatalf("the second project's anon subscription: %s", brief(o))
	}
	t.Cleanup(swap(&rtGuarded, map[string]bool{}))
	from := time.Now()
	if err := x.a.EnsureServices(ctx, listed([]Spec{x.s, y.s})); err != nil {
		t.Fatalf("the service round: %v", err)
	}
	c = clSession(t, x.a, x.s)
	if d, err := bootstrap.AssertSvc(ctx, c, bootstrap.SvcExpect{Realtime: true}); err != nil || len(d) != 0 {
		t.Errorf("drift after the round: %+v %v", d, err)
	}
	c.Close(ctx)
	if !good.dropped(30*time.Second) || !bad.dropped(30*time.Second) {
		t.Error("the round that made the guard did not drop the project's sockets")
	}
	if goodY.dropped(2*time.Second) || !delivered(y, goodY, 15*time.Second) {
		t.Error("the round dropped the second project's socket, or it missed an insert")
	}
	gap, _ := resubscribe(from, nil)
	t.Logf("upgrade: after the round, anon subscribed again and received in %v; service_role rows %d", gap.Round(time.Second), serviceRows())
	if _, o := x.subscribe(t, "service_role"); strings.Contains(o, "Subscribed to PostgreSQL") || !strings.Contains(o, `"status":"error"`) {
		t.Errorf("after the round made the guard, a new service_role subscription: %s", brief(o))
	}
	if serviceRows() != 0 || !delivered(x, good, 15*time.Second) {
		t.Errorf("after the round: service_role rows %d, or anon missed an insert", serviceRows())
	}
	t.Cleanup(swap(&rtGuarded, map[string]bool{}))
	if err := x.a.EnsureServices(ctx, listed([]Spec{x.s, y.s})); err != nil {
		t.Fatalf("the second service round: %v", err)
	}
	if good.dropped(5 * time.Second) {
		t.Error("a round with the guard in place dropped the project's sockets")
	}
	if !delivered(x, good, 15*time.Second) {
		t.Error("after a round with the guard in place, anon missed an insert")
	}
	lost("the upgrade")

	// The opt-in: service_role is served, and anon keeps receiving.
	x.s.Realtime.ServiceRole = true
	if err := x.a.EnableRealtime(ctx, x.s); err != nil {
		t.Fatal(err)
	}
	if good.dropped(3 * time.Second) {
		t.Error("granting the opt-in dropped the project's sockets")
	}
	sr, o := x.subscribe(t, "service_role")
	if !strings.Contains(o, "Subscribed to PostgreSQL") {
		t.Errorf("with the opt-in, service_role's subscription: %s", brief(o))
	}
	if !delivered(x, good, 15*time.Second) || !strings.Contains(sr.until(15*time.Second, marks[len(marks)-1]), marks[len(marks)-1]) {
		t.Error("with the opt-in, service_role or anon missed an insert")
	}
	if _, o := x.subscribe(t, "postgres"); strings.Contains(o, "Subscribed to PostgreSQL") {
		t.Errorf("with the opt-in, postgres is served: %s", brief(o))
	}
	if !delivered(x, good, 15*time.Second) {
		t.Error("with the opt-in, after postgres's attempt, anon missed an insert")
	}
	lost("with the opt-in")

	// The opt-in taken back while service_role and anon are subscribed and
	// inserts keep coming: the revoke, the guard, then Realtime drops the
	// project's sockets once; no poll is refused; re-subscribed, anon
	// receives and service_role is refused. Inserts in the reconnect's gap are
	// not delivered: counted.
	since = time.Now().UTC().Format(time.RFC3339)
	x.s.Realtime.ServiceRole = false
	from = time.Now()
	done := make(chan error, 1)
	go func() { done <- x.a.EnableRealtime(ctx, x.s) }()
	var stream []string
	for running := true; running; {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			running = false
		case <-time.After(100 * time.Millisecond):
		}
		m := fmt.Sprintf("s%d-%s", len(stream), clRandom(t, 4))
		x.sql(t, "insert into public.items(v) values ('"+m+"')")
		stream = append(stream, m)
	}
	enableTook := time.Since(from)
	if !good.dropped(30*time.Second) || !sr.dropped(30*time.Second) {
		t.Error("taking the opt-in back did not drop the project's sockets")
	}
	before := heard.String() + good.read(time.Second)
	var early []string
	for _, m := range stream {
		if !strings.Contains(before, m) {
			early = append(early, m)
		}
	}
	gap, gone := resubscribe(from, early)
	denied = strings.Count(nodeDocker(t, "logs", "--since", since, svccfg.RealtimeName), `permission denied to set role`)
	_, o = x.subscribe(t, "service_role")
	t.Logf("opt-in taken back: the enable took %v; %d inserts during it, %d reached anon before its socket was dropped, %d never; anon received again %v after the enable began; %d polls refused a role; service_role rows %d; service_role subscribing again: %s",
		enableTook.Round(time.Millisecond), len(stream), len(stream)-len(early), gone, gap.Round(time.Second), denied, serviceRows(), brief(o))
	if denied > 0 || serviceRows() != 0 || strings.Contains(o, "Subscribed to PostgreSQL") || !strings.Contains(o, `"status":"error"`) {
		t.Errorf("opt-in taken back: polls refused %d, service_role rows %d, service_role subscribing again: %s", denied, serviceRows(), brief(o))
	}
	if !delivered(x, good, 15*time.Second) {
		t.Error("after the opt-in was taken back, anon missed an insert")
	}
	lost("after the opt-in was taken back")
}

// dropped reports whether the server closed s within d (a close frame, or
// the connection's end); other frames are read and dropped.
func (s *rtSock) dropped(d time.Duration) bool {
	for end := time.Now().Add(d); time.Now().Before(end); {
		s.c.SetReadDeadline(time.Now().Add(time.Second))
		b, err := s.br.ReadByte()
		if err == nil {
			if b&0x0f == 8 {
				return true
			}
			s.br.UnreadByte()
			s.read(time.Second)
			continue
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			continue
		}
		return true
	}
	return false
}

// rtRefreshMinutes is how long a refreshed socket is watched
// (SUPAPACE_RT_REFRESH minutes, default 1).
func rtRefreshMinutes() time.Duration {
	if n, err := strconv.Atoi(os.Getenv("SUPAPACE_RT_REFRESH")); err == nil && n > 0 {
		return time.Duration(n) * time.Minute
	}
	return time.Minute
}
