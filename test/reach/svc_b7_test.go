//go:build reach

package reach

// Realtime on the node as a project uses it, through the operator's switch
// and the gateway: its listeners and cookie; a client's channel with
// broadcast, presence and Postgres Changes; the token rules; a second
// project kept apart; the ends of a socket at a disable and a stop; the
// tenant row gone at the disable and the delete.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/svccfg"
	"github.com/jackc/pgx/v5"
)

// rtDistFlags are a client's flags for the node's Realtime distribution: no
// port mapper, the fixed loopback port, and no listener of its own.
const rtDistFlags = "-proto_dist inet_tcp -kernel inet_dist_use_interface {127,0,0,1} -start_epmd false -erl_epmd_port 4370 -dist_listen false"

// realtimeOp runs `supapace service VERB REF realtime` and requires its
// operation to end done.
func realtimeOp(t *testing.T, verb string, p Project) {
	t.Helper()
	out, code := cli(t, "service", verb, p.Ref, "realtime", "--no-wait")
	var m mutationJSON
	decode(t, "service "+verb, out, &m)
	if code != 0 || m.OperationID == 0 {
		t.Fatalf("service %s %s realtime: exit %d: %s", verb, p.Ref, code, brief(out))
	}
	if op := waitOp(t, m.OperationID); op.State != "done" {
		t.Fatalf("service %s %s realtime: %s at %q: %s", verb, p.Ref, op.State, op.Step, op.LastError)
	}
}

// realtimeOn enables Realtime for p, and disables it when the test ends.
func realtimeOn(t *testing.T, p Project) {
	t.Helper()
	needSvcNode(t)
	realtimeOp(t, "enable", p)
	t.Cleanup(func() { cli(t, "service", "disable", p.Ref, "realtime") })
}

// tenantRows is the number of p's rows in Realtime's registry, read as the
// registry's own role over the platform database's socket (as the daemon reads it).
func tenantRows(t *testing.T, p Project) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User = filepath.Join(paths.PlatformDir(), "pdb", "sock"), 5432, svccfg.RegistryRealtime, svccfg.RegistryRealtime+"_meta"
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("Realtime's registry: %v", err)
	}
	defer conn.Close(ctx)
	var n int
	if err := conn.QueryRow(ctx, "select count(*)::int from public.tenants where external_id = $1", p.Ref).Scan(&n); err != nil {
		t.Fatalf("registry rows of %s: %v", p.Ref, err)
	}
	return n
}

// TestReach76_RealtimeListenersAndCookie: from a project's cluster none of
// Realtime's ports opens, and the image's own cookie is refused by the
// node's Realtime; controls: the node's own cookie is taken (the heap cap
// read through it), and the gateway reaches Realtime's port 4000.
func TestReach76_RealtimeListenersAndCookie(t *testing.T) {
	A, _ := fixtureAB(t)
	realtimeOn(t, A)
	rt := svccfg.Static(nodeConf(t)).Realtime.String()
	pid, _ := containerPid(t, svccfg.RealtimeName)
	tcp := must(t, cmdTimeout, "nsenter", "--net=/proc/"+strconv.Itoa(pid)+"/ns/net", "cat", "/proc/net/tcp")
	ports := map[string]bool{"4000": true, "4369": true, "4370": true, "5369": true}
	for _, l := range strings.Split(tcp, "\n")[1:] {
		if f := strings.Fields(l); len(f) > 3 && f[3] == "0A" {
			p, _ := strconv.ParseUint(f[1][strings.Index(f[1], ":")+1:], 16, 16)
			ports[strconv.FormatUint(p, 10)] = true
		}
	}
	for port := range ports {
		if probe(t, pgName(A), "tcp", rt+":"+port, "--timeout", "2s") == 0 {
			t.Errorf("Realtime's port %s opens from a project's cluster", port)
		}
	}
	cookie := strings.TrimSpace(docker(t, "exec", svccfg.RealtimeName, "cat", "/app/releases/COOKIE"))
	if r, _ := run(cmdTimeout, nil, "docker", "exec", "-e", "RELEASE_COOKIE="+cookie, "-e", "ERL_AFLAGS="+rtDistFlags,
		svccfg.RealtimeName, "bin/realtime", "rpc", "1+1"); r.code == 0 {
		t.Error("the image's own cookie was taken")
	}
	if r, _ := run(cmdTimeout, nil, "docker", "exec", "-e", "ERL_AFLAGS="+rtDistFlags, svccfg.RealtimeName, "bin/realtime", "rpc",
		"IO.puts(:erlang.system_info(:max_heap_size)[:size])"); r.code != 0 || strings.TrimSpace(r.stdout) != "8000000" {
		t.Errorf("control: the node's own cookie, and the heap cap: exit %d %q %q", r.code, r.stdout, brief(r.stderr))
	}
	if probe(t, gatewayName, "tcp", rt+":4000") != 0 {
		t.Error("control: the gateway does not reach Realtime's port 4000")
	}
}

// rtSocket is a socket through the gateway whose frames a reader collects.
type rtSocket struct {
	ws   *wsConn
	mu   sync.Mutex
	got  strings.Builder
	done bool
	code int // the close frame's code, when one came
}

// rtOpen opens p's socket through the gateway with key (a browser's way: the
// key in the query), or returns the refusal.
func rtOpen(t *testing.T, p Project, key string) (*rtSocket, *http.Response) {
	t.Helper()
	resp, ws := wsDial(t, p, "/realtime/v1/websocket?apikey="+url.QueryEscape(key)+"&vsn=1.0.0", nil)
	if ws == nil {
		return nil, resp
	}
	return rtRead(ws), resp
}

// rtRead collects the frames of an open socket until it ends.
func rtRead(ws *wsConn) *rtSocket {
	s := &rtSocket{ws: ws}
	go func() {
		for {
			op, b, err := ws.Recv(30 * time.Minute)
			s.mu.Lock()
			if op == 0x8 && len(b) >= 2 {
				s.code = int(b[0])<<8 | int(b[1])
			}
			if err != nil || op == 0x8 {
				s.done = true
				s.mu.Unlock()
				return
			}
			s.got.Write(b)
			s.got.WriteByte('\n')
			s.mu.Unlock()
		}
	}()
	return s
}

func (s *rtSocket) send(t *testing.T, text string) {
	t.Helper()
	if err := s.ws.Send(text); err != nil {
		t.Fatalf("send: %v", err)
	}
}

// wait is true once every one of subs is among the frames, within d.
func (s *rtSocket) wait(d time.Duration, subs ...string) bool {
	for end := time.Now().Add(d); ; time.Sleep(200 * time.Millisecond) {
		s.mu.Lock()
		got := s.got.String()
		s.mu.Unlock()
		all := true
		for _, sub := range subs {
			all = all && strings.Contains(got, sub)
		}
		if all {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

func (s *rtSocket) text() string { s.mu.Lock(); defer s.mu.Unlock(); return s.got.String() }

// closed is true once the gateway or Realtime ends the socket, within d.
func (s *rtSocket) closed(d time.Duration) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		s.mu.Lock()
		done := s.done
		s.mu.Unlock()
		if done {
			return true
		}
	}
	return false
}

func rtJoin(topic, ref string, private bool, token, extra string) string {
	tok := ""
	if token != "" {
		tok = fmt.Sprintf(`,"access_token":%q`, token)
	}
	return fmt.Sprintf(`{"topic":"realtime:%s","event":"phx_join","payload":{"config":{"broadcast":{"self":true},"presence":{"key":"k%s"},"private":%t%s}%s},"ref":%q,"join_ref":%q}`,
		topic, ref, private, extra, tok, ref, ref)
}

func joinOK(ref string) string {
	return `"ref":"` + ref + `","event":"phx_reply","payload":{"status":"ok"`
}

func rtMark() string { return strconv.FormatInt(time.Now().UnixNano(), 36) }

// TestReach77_RealtimeTokens: a project with Realtime on, through the
// gateway. A user joins a public channel and its private one and gets its
// broadcast, its presence, its Postgres Changes under row-level security and
// a private message from the database. Tokens naming Realtime's own two
// roles, or none, get no private channel and no private message from the
// database (control: the user's own join of the same topic). A second
// project with Realtime on hears nothing of the first and takes none of its
// tokens or keys. A stop ends the project's sockets and a start serves it
// again; a disable ends them, answers 404 and removes the tenant row; so
// does the delete of a project with Realtime on.
func TestReach77_RealtimeTokens(t *testing.T) {
	needSvcNode(t)
	A, _ := fixtureAB(t)
	S := fixtureScratch(t)
	realtimeOn(t, S)
	if n := tenantRows(t, S); n != 1 {
		t.Fatalf("tenant rows after the enable: %d", n)
	}
	for _, stmt := range []string{
		"create table public.feed(id bigserial primary key, v text)",
		"alter table public.feed replica identity full",
		"alter table public.feed enable row level security",
		"create policy feed_pub on public.feed for select to authenticated using (v like 'pub%')",
		"grant select on public.feed to anon, authenticated",
		"alter publication supabase_realtime add table public.feed",
		"create policy feed_read on realtime.messages for select to authenticated using (realtime.topic() = 'privtopic')",
		"create policy feed_write on realtime.messages for insert to authenticated with check (realtime.topic() = 'privtopic')",
	} {
		if _, err := adminSQL(t, S, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	user := S.UserToken("authenticated", map[string]any{"aud": "authenticated"})

	// The user's channels.
	u, resp := rtOpen(t, S, S.AnonKey)
	if u == nil {
		t.Fatalf("the user's socket: %s", describe(resp))
	}
	u.send(t, rtJoin("room1", "1", false, user, `,"postgres_changes":[{"event":"INSERT","schema":"public","table":"feed"}]`))
	u.send(t, rtJoin("privtopic", "2", true, user, ""))
	if !u.wait(45*time.Second, joinOK("1"), joinOK("2"), "Subscribed to PostgreSQL") {
		t.Fatalf("the user's joins: %s", brief(u.text()))
	}
	m := rtMark()
	u.send(t, `{"topic":"realtime:room1","event":"broadcast","payload":{"type":"broadcast","event":"ev","payload":{"k":"pub-`+m+`"}},"ref":"3"}`)
	u.send(t, `{"topic":"realtime:room1","event":"presence","payload":{"type":"presence","event":"track","payload":{"u":"presence-`+m+`"}},"ref":"4"}`)
	for _, stmt := range []string{"insert into public.feed(v) values ('hidden-" + m + "'), ('pubrow-" + m + "')",
		"select realtime.send('{\"k\":\"bdb-" + m + "\"}'::jsonb, 'ev', 'privtopic', true)"} {
		if _, err := adminSQL(t, S, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if !u.wait(20*time.Second, "pub-"+m, "presence-"+m, "pubrow-"+m, "bdb-"+m) {
		t.Errorf("the user's features: %s", brief(u.text()))
	}
	if strings.Contains(u.text(), "hidden-"+m) {
		t.Error("a row the user's policy hides reached it")
	}

	// The refused names, on the user's own private topic.
	refused := map[string]*rtSocket{}
	for _, r := range svccfg.RealtimeRefusedRoles {
		s, resp := rtOpen(t, S, S.AnonKey)
		if s == nil {
			t.Fatalf("socket for %s: %s", r, describe(resp))
		}
		s.send(t, rtJoin("privtopic", "1", true, S.UserToken(r, nil), ""))
		refused[r] = s
	}
	// Each join answered (or the socket ended) before the message is sent.
	for r, s := range refused {
		if !s.wait(30*time.Second, `"ref":"1","event":"phx_reply"`) && !s.closed(time.Second) {
			t.Fatalf("%s: the join was not answered: %s", r, brief(s.text()))
		}
	}
	m2 := rtMark()
	if _, err := adminSQL(t, S, "select realtime.send('{\"k\":\"bdb2-"+m2+"\"}'::jsonb, 'ev', 'privtopic', true)"); err != nil {
		t.Fatal(err)
	}
	if !u.wait(15*time.Second, "bdb2-"+m2) {
		t.Errorf("control: the user's second private message: %s", brief(u.text()))
	}
	for r, s := range refused {
		if got := s.text(); strings.Contains(got, joinOK("1")) || strings.Contains(got, "bdb2-"+m2) {
			t.Errorf("%s: joined the private topic or got its message: %s", r, brief(got))
		}
	}

	// The second project.
	realtimeOn(t, A)
	other, resp := rtOpen(t, A, A.AnonKey)
	if other == nil {
		t.Fatalf("the second project's socket: %s", describe(resp))
	}
	other.send(t, rtJoin("room1", "1", false, A.UserToken("authenticated", nil), ""))
	other.send(t, rtJoin("privtopic", "2", true, user, ""))
	if !other.wait(20*time.Second, joinOK("1")) {
		t.Fatalf("control: the second project's join: %s", brief(other.text()))
	}
	m3 := rtMark()
	u.send(t, `{"topic":"realtime:room1","event":"broadcast","payload":{"type":"broadcast","event":"ev","payload":{"k":"pub3-`+m3+`"}},"ref":"5"}`)
	if !u.wait(15*time.Second, "pub3-"+m3) {
		t.Errorf("control: the first project's echo: %s", brief(u.text()))
	}
	// The second project's own echo, sent after: what the first sent would be in before it.
	other.send(t, `{"topic":"realtime:room1","event":"broadcast","payload":{"type":"broadcast","event":"ev","payload":{"k":"own-`+m3+`"}},"ref":"6"}`)
	if !other.wait(15*time.Second, "own-"+m3) {
		t.Errorf("control: the second project's own echo: %s", brief(other.text()))
	}
	if got := other.text(); strings.Contains(got, "pub3-"+m3) || strings.Contains(got, joinOK("2")) {
		t.Errorf("the second project heard the first or took its user's token: %s", brief(got))
	}
	if s, resp := rtOpen(t, A, S.AnonKey); s != nil || resp.StatusCode != 401 {
		t.Errorf("the first project's key on the second's host: %s", describe(resp))
	}

	// Stop and start.
	if _, code := cli(t, "project", "stop", S.Ref); code != 0 {
		t.Fatalf("project stop: exit %d", code)
	}
	if !u.closed(60 * time.Second) {
		t.Error("the stop left the user's socket open")
	}
	if s, resp := rtOpen(t, S, S.AnonKey); s != nil {
		t.Error("a socket of a stopped project opened")
	} else {
		t.Logf("stopped: %s", describe(resp))
	}
	if _, code := cli(t, "project", "start", S.Ref); code != 0 {
		t.Fatalf("project start: exit %d", code)
	}
	again, resp := rtOpen(t, S, S.AnonKey)
	if again == nil {
		t.Fatalf("after the start: %s", describe(resp))
	}
	again.send(t, rtJoin("privtopic", "1", true, S.UserToken("authenticated", nil), ""))
	if !again.wait(20*time.Second, joinOK("1")) {
		t.Errorf("after the start, the user's join: %s", brief(again.text()))
	}

	// The disable.
	realtimeOp(t, "disable", S)
	if !again.closed(60 * time.Second) {
		t.Error("the disable left a socket open")
	}
	if s, resp := rtOpen(t, S, S.AnonKey); s != nil || resp.StatusCode != 404 {
		t.Errorf("after the disable: %s", describe(resp))
	}
	if n := tenantRows(t, S); n != 0 {
		t.Errorf("tenant rows after the disable: %d", n)
	}
	if !other.wait(5*time.Second, joinOK("1")) || other.closed(time.Second) {
		t.Error("the second project's socket ended with the first's disable")
	}

	// The delete of a project with Realtime on.
	realtimeOp(t, "enable", S)
	if n := tenantRows(t, S); n != 1 {
		t.Fatalf("tenant rows after the second enable: %d", n)
	}
	if _, code := cli(t, "project", "delete", S.Ref); code != 0 {
		t.Fatalf("project delete: exit %d", code)
	}
	if n := tenantRows(t, S); n != 0 {
		t.Errorf("tenant rows after the delete: %d", n)
	}
}

// rtKeys reads p's keys again (after a rotation).
func rtKeys(t *testing.T, p Project) Project {
	t.Helper()
	return loadProject(t, p.Ref, p.Issuer, p.IssuerKID)
}

// rtPrivJoin opens p's socket with the anon key and joins the private topic
// with token; the join's answer (ok or not) within 30 s.
func rtPrivJoin(t *testing.T, p Project, topic, token string) bool {
	t.Helper()
	s, resp := rtOpen(t, p, p.AnonKey)
	if s == nil {
		t.Fatalf("socket: %s", describe(resp))
	}
	s.send(t, rtJoin(topic, "1", true, token, ""))
	if !s.wait(30*time.Second, `"ref":"1","event":"phx_reply"`) && !s.closed(time.Second) {
		t.Fatalf("join on %s not answered: %s", topic, brief(s.text()))
	}
	return strings.Contains(s.text(), joinOK("1"))
}

// TestReach79_RealtimeKeyRotation: a project with Realtime and the
// service-role opt-in. A rotation of its service key ends the sockets open on
// it — those opened with the old key, and the user's, which joins again on a
// new socket — and from then on the old service token is refused in a join
// while the new one is taken (control on the same path: the old one was taken
// before). The same after an owner's removal; on a stopped project the key
// set is in force once it is started; with Realtime frozen the rotation
// answers not in force and a later round makes it up. Last, a delete of the
// project whose cluster refuses the platform's login completes.
func TestReach79_RealtimeKeyRotation(t *testing.T) {
	needSvcNode(t)
	S := fixtureScratch(t)
	out, code := cli(t, "service", "enable", S.Ref, "realtime", "--service-role", "--no-wait")
	var m mutationJSON
	decode(t, "service enable", out, &m)
	if code != 0 {
		t.Fatalf("service enable --service-role: exit %d", code)
	}
	if op := waitOp(t, m.OperationID); op.State != "done" {
		t.Fatalf("service enable --service-role: %s at %q: %s", op.State, op.Step, op.LastError)
	}
	t.Cleanup(func() { cli(t, "service", "disable", S.Ref, "realtime") })
	if _, err := adminSQL(t, S, "create policy rot_read on realtime.messages for select to authenticated using (realtime.topic() = 'rot')"); err != nil {
		t.Fatal(err)
	}
	user := S.UserToken("authenticated", nil)
	if !rtPrivJoin(t, S, "rot", S.ServiceKey) || !rtPrivJoin(t, S, "rot", user) {
		t.Fatal("control: before the rotation the service token and the user join the private topic")
	}
	// An enable again that names only the socket bound keeps the opt-in: the
	// cluster still has the membership and the service token still joins; the
	// route carries the new bound.
	optIn := func() string {
		v, err := adminSQL(t, S, "select pg_has_role('supabase_realtime_admin', 'service_role', 'member')")
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(v)
	}
	if v := optIn(); v != "t" {
		t.Fatalf("control: the opt-in's membership before the second enable: %q", v)
	}
	out, code = cli(t, "service", "enable", S.Ref, "realtime", "--max-sockets", "37")
	if code != 0 {
		t.Fatalf("service enable --max-sockets 37: exit %d: %s", code, brief(out))
	}
	if rt := routeFile(t).Projects[S.Ref].Realtime; rt == nil || rt.Sockets != 37 {
		t.Fatalf("the route's Realtime after --max-sockets 37: %+v", rt)
	}
	if v := optIn(); v != "t" || !rtPrivJoin(t, S, "rot", S.ServiceKey) {
		t.Fatalf("the opt-in after an enable that did not name it: membership %q", v)
	}

	rotate := func(what string, run func() (string, int)) Project {
		t.Helper()
		oldSock, resp := rtOpen(t, S, S.ServiceKey)
		if oldSock == nil {
			t.Fatalf("%s: a socket with the service key: %s", what, describe(resp))
		}
		userSock, _ := rtOpen(t, S, S.AnonKey)
		userSock.send(t, rtJoin("rot", "1", true, user, ""))
		if !userSock.wait(30*time.Second, joinOK("1")) {
			t.Fatalf("%s: control: the user's join: %s", what, brief(userSock.text()))
		}
		old := S.ServiceKey
		if out, code := run(); code != 0 {
			t.Fatalf("%s: exit %d: %s", what, code, brief(out))
		}
		n := rtKeys(t, S)
		if n.ServiceKey == old {
			t.Fatalf("%s: the service key did not change", what)
		}
		if !oldSock.closed(60 * time.Second) {
			t.Errorf("%s: a socket opened with the old service key stayed open", what)
		}
		if !userSock.closed(60 * time.Second) {
			t.Errorf("%s: the user's socket stayed open", what)
		}
		if rtPrivJoin(t, n, "rot", old) {
			t.Errorf("%s: the old service token joined the private topic", what)
		}
		if !rtPrivJoin(t, n, "rot", n.ServiceKey) || !rtPrivJoin(t, n, "rot", user) {
			t.Errorf("%s: the new service token or the user did not join again", what)
		}
		if s, resp := rtOpen(t, n, old); s != nil || resp.StatusCode != 401 {
			t.Errorf("%s: an upgrade with the old service key: %s", what, describe(resp))
		}
		return n
	}
	S = rotate("rotate-key", func() (string, int) { return cli(t, "project", "rotate-key", S.Ref, "--service") })
	sub := "rot-owner-" + rtMark()
	if out, code := cli(t, "member", "add", S.Ref, "--subject", sub, "--issuer", rtOwnerIssuer, "--role", "owner"); code != 0 {
		t.Fatalf("member add: exit %d: %s", code, brief(out))
	}
	S = rotate("an owner's removal", func() (string, int) {
		return cli(t, "member", "remove", S.Ref, "--subject", sub, "--issuer", rtOwnerIssuer)
	})

	// The issuer's key set replaced: Realtime's copy is written through its own
	// interface in the same call, and Realtime ends the project's sockets. The
	// user's socket, joined with a token of the old key, closes; that key's
	// tokens join no more; a token of the new key joins. On REST likewise: the
	// scratch project is given the fixtures' whoami() first, and the old key's
	// token is served before the change.
	{
		if _, err := sqlAs(t, S, "postgres", fixtureSQL+"\nnotify pgrst, 'reload schema';"); err != nil {
			t.Fatal(err)
		}
		wantRole(t, "issuer set: control: a token of the present key on REST",
			waitREST(t, S, whoamiPath, hdr("apikey", S.AnonKey, "Authorization", bearer(S.UserToken("authenticated", nil)))), "authenticated")
		sock, _ := rtOpen(t, S, S.AnonKey)
		sock.send(t, rtJoin("rot", "1", true, S.UserToken("authenticated", nil), ""))
		if !sock.wait(30*time.Second, joinOK("1")) {
			t.Fatalf("issuer set: control: the user's join: %s", brief(sock.text()))
		}
		priv, kid, jwks := newIssuer(t)
		if out, code := cli(t, "project", "issuer", "set", S.Ref, "--jwks", jwks); code != 0 {
			t.Fatalf("project issuer set: exit %d: %s", code, brief(out))
		}
		if !sock.closed(60 * time.Second) {
			t.Errorf("issuer set: a socket joined with a token of the removed key stayed open")
		}
		if rtPrivJoin(t, S, "rot", S.UserToken("authenticated", nil)) {
			t.Errorf("issuer set: a token of the removed key joined the private topic")
		}
		wantGatewayRefusal(t, "issuer set: a token of the removed key on REST",
			gatewayDo(t, S, "GET", whoamiPath, hdr("apikey", S.AnonKey, "Authorization", bearer(S.UserToken("authenticated", nil))), nil), 401, "invalid_token")
		S.Issuer, S.IssuerKID = priv, kid
		user = S.UserToken("authenticated", nil)
		if !rtPrivJoin(t, S, "rot", user) {
			t.Errorf("issuer set: a token of the new key did not join")
		}
		wantRole(t, "issuer set: a token of the new key on REST", waitREST(t, S, whoamiPath, hdr("apikey", S.AnonKey, "Authorization", bearer(user))), "authenticated")
	}

	// A stopped project: rotated while stopped, in force once started.
	if _, code := cli(t, "project", "stop", S.Ref); code != 0 {
		t.Fatalf("project stop: exit %d", code)
	}
	old := S.ServiceKey
	out, code = cli(t, "project", "rotate-key", S.Ref, "--service")
	t.Logf("rotate-key of a stopped project: exit %d: %s", code, brief(out))
	if _, code := cli(t, "project", "start", S.Ref); code != 0 {
		t.Fatalf("project start: exit %d", code)
	}
	S = rtKeys(t, S)
	waitFor(t, "the stopped project's rotation in force", 2*time.Minute, func() bool { return !rtPrivJoin(t, S, "rot", old) })
	if !rtPrivJoin(t, S, "rot", S.ServiceKey) {
		t.Error("after the start, the new service token did not join")
	}

	// Realtime frozen: the rotation is not in force until a round after it runs.
	docker(t, "pause", svccfg.RealtimeName)
	paused := true
	t.Cleanup(func() {
		if paused {
			run(cmdTimeout, nil, "docker", "unpause", svccfg.RealtimeName)
		}
	})
	old = S.ServiceKey
	out, code = cli(t, "project", "rotate-key", S.Ref, "--service")
	if code == 0 {
		t.Errorf("rotate-key with Realtime frozen answered in force: %s", brief(out))
	} else {
		t.Logf("rotate-key with Realtime frozen: exit %d: %s", code, brief(out))
	}
	docker(t, "unpause", svccfg.RealtimeName)
	paused = false
	S = rtKeys(t, S)
	waitFor(t, "the frozen time's rotation made up", 3*time.Minute, func() bool { return !rtPrivJoin(t, S, "rot", old) })
	if !rtPrivJoin(t, S, "rot", S.ServiceKey) {
		t.Error("after the round, the new service token did not join")
	}

	// A delete of the project while its cluster refuses the platform's login
	// completes, and the tenant row goes.
	if _, err := adminSQL(t, S, "alter role supabase_admin password '"+rtMark()+"-refused'"); err != nil {
		t.Fatal(err)
	}
	if _, err := adminSQL(t, S, "select 1"); err == nil {
		t.Fatal("control: the platform's login still taken")
	}
	if out, code := cli(t, "project", "delete", S.Ref); code != 0 {
		t.Fatalf("project delete with the platform's login refused: exit %d: %s", code, brief(out))
	}
	if n := tenantRows(t, S); n != 0 {
		t.Errorf("tenant rows after the delete: %d", n)
	}
}

// rtOwnerIssuer is the issuer named for the owner the rotation test adds and removes.
const rtOwnerIssuer = "https://owners.example"

// waitFor polls cond every 2 s until it holds, at most d.
func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !cond(); time.Sleep(2 * time.Second) {
		if time.Now().After(end) {
			t.Fatalf("%s: not within %v", what, d)
		}
	}
}

// pdbSQL runs one statement as the platform database's own role over its
// socket (root is mapped to it) and returns the first value as text.
func pdbSQL(t *testing.T, sql string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User = filepath.Join(paths.PlatformDir(), "pdb", "sock"), 5432, "postgres", "postgres"
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("the platform database: %v", err)
	}
	defer conn.Close(ctx)
	var v any
	if err := conn.QueryRow(ctx, sql).Scan(&v); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("%s: %v", sql, err)
	}
	return fmt.Sprint(v)
}

// TestReach80_RealtimeKeySyncReadsOncePerProject: after a daemon start the
// keys converger reads Realtime's registry once for each project with
// Realtime, over the socket as the registry's role, and not again in the
// rounds after while no key set changed (control: the same count is seen to
// grow by the reads of a start).
func TestReach80_RealtimeKeySyncReadsOncePerProject(t *testing.T) {
	needSvcNode(t)
	A, B := fixtureAB(t)
	realtimeOn(t, A)
	realtimeOn(t, B)
	pdbSQL(t, "alter system set log_connections = on")
	pdbSQL(t, "alter system set log_line_prefix = '%h '")
	pdbSQL(t, "select pg_catalog.pg_reload_conf()")
	t.Cleanup(func() {
		pdbSQL(t, "alter system reset log_connections")
		pdbSQL(t, "alter system reset log_line_prefix")
		pdbSQL(t, "select pg_catalog.pg_reload_conf()")
	})
	reads := func(since time.Time) int {
		r, err := run(cmdTimeout, nil, "docker", "logs", "--since", since.UTC().Format(time.RFC3339), "sp-platform-db")
		if err != nil {
			t.Fatal(err)
		}
		out := r.stdout + r.stderr
		n := 0
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "[local] ") && strings.Contains(l, "connection authorized: user="+svccfg.RegistryRealtime+"_meta") {
				n++
			}
		}
		return n
	}
	start := time.Now()
	waitDaemonBack(t, killDaemon(t), 4*time.Minute)
	time.Sleep(90 * time.Second) // several rounds of the converger
	after := time.Now()
	first := reads(start)
	time.Sleep(90 * time.Second)
	later := reads(after)
	t.Logf("registry reads: %d in the first 90 s after a start, %d in the 90 s after", first, later)
	if first != 2 {
		t.Errorf("reads after a start: %d, want one for each of the two projects", first)
	}
	if later != 0 {
		t.Errorf("reads in later rounds with nothing changed: %d", later)
	}
}
