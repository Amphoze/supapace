//go:build reach

package agent

// The shared Realtime on a bare node, as root (make node-proof PKG=internal/agent
// RUN=TestNode_Realtime, a node started with SVC=1): the agent makes the
// project's cluster, the wire proxy and sp-realtime, and enables the project.
// The service round makes the platform database with Realtime's registry;
// every probe runs from inside sp-realtime's own network namespace —
// Realtime addressed directly, without the gateway.

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nft"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/svccfg"
	"github.com/jackc/pgx/v5"
)

type rtNodeFix struct {
	a        *Agent
	s        Spec
	platform *rsa.PrivateKey // signs the anon key
	pkid     string
	issuer   *rsa.PrivateKey // the project's issuer: signs user tokens
	ikid     string
}

// rtNodeSetup prepares a dashboard node with one project's cluster in phase
// B, the wire proxy, the platform database with Realtime's registry and
// sp-realtime answering.
func rtNodeSetup(t *testing.T) *rtNodeFix {
	t.Helper()
	a := nodeAgent(t)
	a.cfg.StudioDomain = dashNodeDomain
	ctx := context.Background()
	exe := os.Getenv("CL_SUPAPACED")
	if exe == "" {
		exe = "/opt/supapace/bin/supapaced"
	}
	t.Cleanup(swap(&daemonExe, func() (string, error) { return exe, nil }))
	var k secrets.KEK
	rand.Read(k[:])
	t.Cleanup(swap(&loadKEK, func(string) (secrets.KEK, error) { return k, nil }))
	ref, slice, uid := "nodetest0realtime001", 3, 700333
	x := &rtNodeFix{a: a}
	var err error
	if x.platform, x.pkid, err = jwtx.GenerateKey(); err != nil {
		t.Fatal(err)
	}
	if x.issuer, x.ikid, err = jwtx.GenerateKey(); err != nil {
		t.Fatal(err)
	}
	dek := []byte(clRandom(t, 32))
	s := Spec{Ref: ref, Epoch: 1, Generation: 1, UID: uid, GID: uid, SubnetIndex: slice, DiskQuotaMB: 2048, MemMB: 512, Pids: 512, FirstBoot: true,
		Secrets: bootstrap.Secrets{SupabaseAdminPassword: clRandom(t, 32), PostgresPassword: clRandom(t, 32),
			AuthenticatorPassword: clRandom(t, 32), PgsodiumRootKey: clRandom(t, 32), ScramSalts: map[string][]byte{}},
		Keys: []jwtx.Key{{KID: x.pkid, Class: "anon", Pub: &x.platform.PublicKey}, {KID: x.ikid, Class: "issuer", Pub: &x.issuer.PublicKey}}}
	for _, r := range []string{"supabase_admin", "postgres", "authenticator"} {
		if s.Secrets.ScramSalts[r], err = pgsock.ScramSalt(dek, ref, r); err != nil {
			t.Fatal(err)
		}
	}
	anon, err := jwtx.Sign(x.platform, x.pkid, map[string]any{"role": "anon", "iat": time.Now().Unix(), "exp": time.Now().Unix() + 3600})
	if err != nil {
		t.Fatal(err)
	}
	s.Realtime = &RealtimeSpec{MaxSockets: 200, LoginPassword: clRandom(t, 24), AnonToken: anon}
	x.s = s

	cleanup := func() {
		ctx := context.Background()
		for _, n := range []string{svccfg.RealtimeName, dashcfg.PgcapName, poolcfg.PlatformDBName, pdbInitTask} {
			nodeDockerQuiet("rm", "-f", "-v", n)
		}
		if out, err := exec.Command("docker", "ps", "-aq", "--filter", "label=supapace.test=1").Output(); err == nil {
			for _, id := range strings.Fields(string(out)) {
				nodeDockerQuiet("rm", "-f", id)
			}
		}
		a.StopCluster(ctx, ref)
		for _, k := range []string{"wipe", "prevalidate", "purge"} {
			nodeDockerQuiet("rm", "-f", "task-"+ref+"-"+k)
		}
		a.RemoveNetwork(ctx, ref)
		os.RemoveAll(a.p.ProjectDir(ref))
		setQuota(a.p, uid, 0)
		a.RemoveRender(ctx, ref)
		nodeDockerQuiet("network", "rm", platformNet, ingressNet)
		exec.Command("nft", "delete", "table", "inet", "supapace").Run()
		exec.Command("nft", "delete", "table", "bridge", "supapace").Run()
		os.Remove(a.p.NftFile())
		os.Remove(a.p.NftSum())
		os.RemoveAll(a.svcEnvDir())
		os.RemoveAll(a.pdbDir())
		os.RemoveAll(a.p.PoolerSecrets())
		os.RemoveAll(dashcfg.PathsFor(a.p).DashDir())
	}
	cleanup()
	t.Cleanup(cleanup)
	// A bare node has had no init, which makes /etc/supapace.
	if err := os.MkdirAll(filepath.Dir(a.p.PoolerSecrets()), 0o755); err != nil {
		t.Fatal(err)
	}
	rules, err := nft.Render(a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The main tables alone, from a scratch root: these tests need none of the
	// limit table's modules.
	np := nodecfg.Paths{Root: t.TempDir()}
	if err := os.MkdirAll(filepath.Dir(np.NftFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(np.NftFile(), rules, 0o600); err != nil {
		t.Fatal(err)
	}
	noLimits := a.cfg
	noLimits.NoFlowLimits = true
	if b, err := json.Marshal(noLimits); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(np.NodeJSON(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := nft.Load(ctx, np); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(swap(&nftCheck, func(ctx context.Context, _ nodecfg.Paths) error { return nft.Check(ctx, np) }))
	for _, step := range []func(context.Context) error{a.EnsurePlatformNetworks, a.EnsureImageFiles} {
		if err := step(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.EnsureDir(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := a.EnsureNetwork(ctx, s); err != nil {
		t.Fatal(err)
	}
	clTwoPhases(t, a, s)
	x.s.FirstBoot = false

	// The wire proxy for the project; the service round makes the platform
	// database with Realtime's registry and sp-realtime.
	if err := a.EnsureProxy(ctx, listed([]Spec{x.s})); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "60", svccfg.RealtimeName).CombinedOutput()
			t.Logf("sp-realtime's log:\n%s", out)
		}
	})
	if err := a.EnsureServices(ctx, listed([]Spec{x.s})); err != nil {
		t.Logf("first service round: %v", err) // sp-realtime is still starting
	}
	rtWait(t, "sp-realtime's health", 3*time.Minute, func() error {
		cl, err := a.rtClient()
		if err == nil {
			err = cl.Health(ctx)
		}
		return err
	})
	if err := a.EnsureServices(ctx, listed([]Spec{x.s})); err != nil {
		t.Fatalf("service round: %v", err)
	}
	return x
}

func rtWait(t *testing.T, what string, d time.Duration, f func() error) {
	t.Helper()
	end := time.Now().Add(d)
	for {
		err := f()
		if err == nil {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s: not within %v: %v", what, d, err)
		}
		time.Sleep(time.Second)
	}
}

// user is a token of the project's issuer with role and sub.
func (x *rtNodeFix) user(t *testing.T, role, sub string) string {
	tok, err := jwtx.Sign(x.issuer, x.ikid, map[string]any{"role": role, "sub": sub, "iat": time.Now().Unix(), "exp": time.Now().Unix() + 600})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (x *rtNodeFix) host() string { return x.s.Ref + "." + x.a.cfg.Domain }

// sql runs statements as supabase_admin on the project's cluster.
func (x *rtNodeFix) sql(t *testing.T, stmts ...string) {
	t.Helper()
	c := clSession(t, x.a, x.s)
	for _, s := range stmts {
		clExec(t, c, s)
	}
	c.Close(context.Background())
}

func (x *rtNodeFix) int(t *testing.T, q string) int64 {
	t.Helper()
	c := clSession(t, x.a, x.s)
	defer c.Close(context.Background())
	return clInt(t, c, q)
}

// ───────── a socket to Realtime, from inside its namespace ─────────

type rtSock struct {
	c  net.Conn
	br *bufio.Reader
}

func (x *rtNodeFix) open(t *testing.T) *rtSock {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := rtDialHook(x.a, ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	key := make([]byte, 16)
	rand.Read(key)
	fmt.Fprintf(c, "GET /socket/websocket?apikey=%s&vsn=1.0.0 HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", x.s.Realtime.AnonToken, x.host(), base64.StdEncoding.EncodeToString(key))
	s := &rtSock{c: c, br: bufio.NewReader(c)}
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	line, err := s.br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 101") {
		t.Fatalf("upgrade: %q %v", line, err)
	}
	for {
		h, err := s.br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if h == "\r\n" {
			return s
		}
	}
}

func (s *rtSock) send(t *testing.T, text string) {
	t.Helper()
	if err := wsText(s.c, text); err != nil {
		t.Fatal(err)
	}
}

// read returns every text frame that arrives within d, one a line; a close
// frame ends it with "CLOSE".
func (s *rtSock) read(d time.Duration) string {
	var b strings.Builder
	s.c.SetReadDeadline(time.Now().Add(d))
	for {
		var h [2]byte
		if _, err := io.ReadFull(s.br, h[:]); err != nil {
			return b.String()
		}
		n := uint64(h[1] & 0x7f)
		switch n {
		case 126:
			var l [2]byte
			io.ReadFull(s.br, l[:])
			n = uint64(binary.BigEndian.Uint16(l[:]))
		case 127:
			var l [8]byte
			io.ReadFull(s.br, l[:])
			n = binary.BigEndian.Uint64(l[:])
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(s.br, p); err != nil {
			return b.String()
		}
		switch h[0] & 0x0f {
		case 0x1:
			b.Write(p)
			b.WriteByte('\n')
		case 0x8:
			b.WriteString("CLOSE\n")
			return b.String()
		}
	}
}

func join(topic, ref string, private bool, token, extra string) string {
	tok := ""
	if token != "" {
		tok = fmt.Sprintf(`,"access_token":%q`, token)
	}
	return fmt.Sprintf(`{"topic":"realtime:%s","event":"phx_join","payload":{"config":{"broadcast":{"self":true},"presence":{"key":""},"private":%t%s}%s},"ref":%q,"join_ref":%q}`,
		topic, private, extra, tok, ref, ref)
}

func refresh(topic, token string) string {
	return fmt.Sprintf(`{"topic":"realtime:%s","event":"access_token","payload":{"access_token":%q},"ref":"9"}`, topic, token)
}

func joinedOK(out, ref string) bool {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, `"phx_reply"`) && strings.Contains(l, `"ref":"`+ref+`"`) {
			return strings.Contains(l, `"status":"ok"`)
		}
	}
	return false
}

// httpBroadcast sends one private message to topic through Realtime's HTTP
// route with token as the bearer; the status.
func (x *rtNodeFix) httpBroadcast(t *testing.T, token, topic, mark string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := rtDialHook(x.a, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	body := fmt.Sprintf(`{"messages":[{"topic":%q,"event":"ev","payload":{"k":%q},"private":true}]}`, topic, mark)
	fmt.Fprintf(c, "POST /api/broadcast HTTP/1.1\r\nHost: %s\r\napikey: %s\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\n"+
		"Content-Length: %d\r\nConnection: close\r\n\r\n%s", x.host(), x.s.Realtime.AnonToken, token, len(body), body)
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	line, _ := bufio.NewReader(c).ReadString('\n')
	f := strings.Fields(line)
	if len(f) < 2 {
		t.Fatalf("HTTP broadcast: %q", line)
	}
	code, _ := strconv.Atoi(f[1])
	return code
}

// ───────── the tests ─────────

// rtFixtures: priv1 readable and writable by authenticated, priv2 with no
// policy, public.secrets under row-level security (authenticated sees
// v like 'pub%'), published.
func (x *rtNodeFix) fixtures(t *testing.T) {
	x.sql(t,
		"create policy priv_read on realtime.messages for select to authenticated using (realtime.topic() = 'priv1')",
		"create policy priv_write on realtime.messages for insert to authenticated with check (realtime.topic() = 'priv1')",
		"create table public.secrets(id bigserial primary key, v text)",
		"alter table public.secrets replica identity full",
		"alter table public.secrets enable row level security",
		"create policy pub on public.secrets for select to authenticated using (v like 'pub%')",
		"grant select on public.secrets to anon, authenticated, service_role",
		"alter publication supabase_realtime add table public.secrets")
}

// TestNode_RealtimeTokens: Realtime addressed directly. Tokens naming
// Realtime's own two roles, or none, get no private channel by a join or by
// a refresh, no private message from the database, and cannot write a
// private message by socket or HTTP; service_role and postgres get no row of
// a table under row-level security and no private channel. Controls on the
// same paths: an authenticated user gets every one of its features; with the
// opt-in, service_role gets the private channel and the rows, the refused
// names stay refused, and the drift check matches the setting.
func TestNode_RealtimeTokens(t *testing.T) {
	x := rtNodeSetup(t)
	ctx := context.Background()
	if err := x.a.EnableRealtime(ctx, x.s); err != nil {
		t.Fatal(err)
	}
	if n := x.int(t, "select count(*) from pg_inherits where inhparent = 'realtime.messages'::regclass"); n == 0 {
		t.Fatal("no partition after the enable's first socket")
	}
	// The cluster's own drift check, told of Realtime, finds nothing of what
	// the enable makes.
	if drift, err := x.a.CheckCluster(ctx, x.s); err != nil || len(drift) != 0 {
		t.Errorf("cluster check after the enable: %v %+v", err, drift)
	}
	x.fixtures(t)
	names := []string{"supabase_realtime_admin", svccfg.RealtimeLogin, "none", "service_role", "postgres"}
	alice := x.user(t, "authenticated", "alice")

	probe := func(optIn bool) {
		t.Helper()
		// Join a private topic no policy admits, then a message from the database.
		socks := map[string]*rtSock{}
		for _, r := range append(names, "authenticated") {
			s := x.open(t)
			s.send(t, join("priv2", "1", true, x.user(t, r, "bob"), ""))
			s.send(t, join("priv1", "2", true, x.user(t, r, "bob"), ""))
			socks[r] = s
		}
		out := map[string]string{}
		for r, s := range socks {
			out[r] = s.read(3 * time.Second)
		}
		m := clRandom(t, 4)
		x.sql(t, "select realtime.send('{\"k\":\"bdb2-"+m+"\"}'::jsonb, 'ev', 'priv2', true)",
			"select realtime.send('{\"k\":\"bdb1-"+m+"\"}'::jsonb, 'ev', 'priv1', true)")
		for r, s := range socks {
			out[r] += s.read(3 * time.Second)
		}
		for _, r := range names {
			open := optIn && r == "service_role"
			if joinedOK(out[r], "1") != open || strings.Contains(out[r], "bdb2-"+m) != open {
				t.Errorf("opt-in %t: %s on priv2: joined %t, received %t", optIn, r, joinedOK(out[r], "1"), strings.Contains(out[r], "bdb2-"+m))
			}
		}
		if a := out["authenticated"]; joinedOK(a, "1") || !joinedOK(a, "2") || !strings.Contains(a, "bdb1-"+m) || strings.Contains(a, "bdb2-"+m) {
			t.Errorf("control: authenticated: priv2 joined %t, priv1 joined %t, its message %t:\n%s", joinedOK(a, "1"), joinedOK(a, "2"),
				strings.Contains(a, "bdb1-"+m), brief(a))
		}
	}
	probe(false)

	// A refresh: each socket joins priv1 as alice, then sends a refused
	// name's token; a message from the database and one by HTTP follow, and
	// a write by the socket itself.
	refreshed := map[string]*rtSock{}
	for _, r := range append(names[:3], "authenticated") {
		s := x.open(t)
		s.send(t, join("priv1", "1", true, alice, ""))
		if o := s.read(3 * time.Second); !joinedOK(o, "1") {
			t.Fatalf("control: alice's join of priv1: %s", brief(o))
		}
		refreshed[r] = s
	}
	listener := x.open(t)
	listener.send(t, join("priv1", "1", true, alice, ""))
	if o := listener.read(3 * time.Second); !joinedOK(o, "1") {
		t.Fatalf("control: the listener's join: %s", brief(o))
	}
	time.Sleep(11 * time.Second) // Realtime takes a refreshed token at most every 10 s
	for r, s := range refreshed {
		s.send(t, refresh("priv1", x.user(t, r, "carol")))
	}
	after := map[string]string{}
	for r, s := range refreshed {
		after[r] = s.read(3 * time.Second)
	}
	m := clRandom(t, 4)
	x.sql(t, "select realtime.send('{\"k\":\"late-"+m+"\"}'::jsonb, 'ev', 'priv1', true)")
	for r, s := range refreshed {
		s.send(t, `{"topic":"realtime:priv1","event":"broadcast","payload":{"type":"broadcast","event":"ev","payload":{"k":"sock-`+r+`-`+m+`"}},"ref":"5"}`)
	}
	for r := range refreshed {
		code := x.httpBroadcast(t, x.user(t, r, "carol"), "priv1", "http-"+r+"-"+m)
		t.Logf("HTTP broadcast as %s: %d", r, code)
	}
	for r, s := range refreshed {
		after[r] += s.read(4 * time.Second)
	}
	heard := listener.read(4 * time.Second)
	for r := range refreshed {
		ok := r == "authenticated"
		if strings.Contains(after[r], "late-"+m) != ok {
			t.Errorf("after a refresh as %s: the database's message received %t", r, !ok)
		}
		if strings.Contains(heard, "sock-"+r+"-"+m) != ok {
			t.Errorf("a socket write as %s reached the listener: %t", r, !ok)
		}
		if strings.Contains(heard, "http-"+r+"-"+m) != ok {
			t.Errorf("an HTTP write as %s reached the listener: %t", r, !ok)
		}
	}

	// Postgres Changes of a table under row-level security. postgres, and
	// service_role without the opt-in, are each probed in a pass of their own:
	// Realtime serves a project's subscriptions together.
	changes := func(subscriber string, roles ...string) map[string]string {
		socks := map[string]*rtSock{}
		defer func() {
			for _, s := range socks {
				s.c.Close()
			}
		}()
		for _, r := range roles {
			s := x.open(t)
			s.send(t, join("room1", "1", false, x.user(t, r, rtUUID()), `,"postgres_changes":[{"event":"INSERT","schema":"public","table":"secrets"}]`))
			socks[r] = s
		}
		// Inserted once the subscriber's subscription is in place: Realtime says so.
		subscribed := ""
		for end := time.Now().Add(45 * time.Second); subscriber != "" && !strings.Contains(subscribed, "Subscribed to PostgreSQL") && time.Now().Before(end); {
			subscribed += socks[subscriber].read(2 * time.Second)
		}
		if subscriber != "" && !strings.Contains(subscribed, "Subscribed to PostgreSQL") {
			t.Fatalf("%s's subscription to Postgres Changes: %s", subscriber, brief(subscribed))
		}
		for r, s := range socks {
			if r != subscriber {
				s.read(2 * time.Second)
			}
		}
		m := clRandom(t, 4)
		x.sql(t, "insert into public.secrets(v) values ('hidden-"+m+"'), ('pub-"+m+"')")
		out := map[string]string{"mark": m}
		for r, s := range socks {
			out[r] = s.read(8 * time.Second)
		}
		return out
	}
	pc := changes("authenticated", "authenticated")
	if sr := changes("", "service_role"); strings.Contains(sr["service_role"], "hidden-"+sr["mark"]) {
		t.Errorf("a row under row-level security reached service_role without the opt-in")
	}
	if pg := changes("", "postgres"); strings.Contains(pg["postgres"], "hidden-"+pg["mark"]) {
		t.Errorf("a row under row-level security reached postgres")
	}
	if a := pc["authenticated"]; !strings.Contains(a, "pub-"+pc["mark"]) || strings.Contains(a, "hidden-"+pc["mark"]) {
		t.Errorf("control: authenticated's changes: %s", brief(a))
	}
	c := clSession(t, x.a, x.s)
	if d, err := bootstrap.AssertSvc(ctx, c, bootstrap.SvcExpect{Realtime: true}); err != nil || len(d) != 0 {
		t.Errorf("drift: %+v %v", d, err)
	}
	c.Close(ctx)

	// The opt-in.
	x.s.Realtime.ServiceRole = true
	if err := x.a.EnableRealtime(ctx, x.s); err != nil {
		t.Fatal(err)
	}
	probe(true)
	pc = changes("service_role", "service_role", "authenticated")
	if !strings.Contains(pc["service_role"], "hidden-"+pc["mark"]) {
		t.Errorf("with the opt-in service_role does not get the row: %s", brief(pc["service_role"]))
	}
	if pg := changes("", "postgres"); strings.Contains(pg["postgres"], "hidden-"+pg["mark"]) {
		t.Error("postgres got the row with the opt-in")
	}
	c = clSession(t, x.a, x.s)
	if d, err := bootstrap.AssertSvc(ctx, c, bootstrap.SvcExpect{Realtime: true, RealtimeServiceRole: true}); err != nil || len(d) != 0 {
		t.Errorf("drift with the opt-in: %+v %v", d, err)
	}
	if d, _ := bootstrap.AssertSvc(ctx, c, bootstrap.SvcExpect{Realtime: true}); len(d) != 1 {
		t.Errorf("drift against a setting without the opt-in: %+v", d)
	}
	c.Close(ctx)
}

// TestNode_RealtimeListenersAndCookie: inside sp-realtime only its HTTP
// listener is on its platform address, every Erlang listener on loopback;
// from a project network none of Realtime's ports opens; the image's own
// cookie is refused by the node's Realtime (control: its own cookie is
// taken); the platform address answers 4000.
func TestNode_RealtimeListenersAndCookie(t *testing.T) {
	x := rtNodeSetup(t)
	sa := svccfg.Static(x.a.cfg)
	pid := pxPid(t, svccfg.RealtimeName)
	tcp, ok := pxIn(pid, "cat", "/proc/net/tcp")
	if !ok {
		t.Fatal("reading the listeners")
	}
	var listeners []string
	for _, l := range strings.Split(tcp, "\n")[1:] {
		f := strings.Fields(l)
		if len(f) > 3 && f[3] == "0A" {
			listeners = append(listeners, hexAddr(f[1]))
		}
	}
	want := sa.Realtime.String() + ":4000"
	for _, l := range listeners {
		if ap, err := netip.ParseAddrPort(l); l != want && (err != nil || !ap.Addr().IsLoopback()) {
			t.Errorf("a listener on %s", l)
		}
	}
	if !strings.Contains(strings.Join(listeners, " "), want) || len(listeners) < 3 {
		t.Errorf("listeners %q: want %s and the Erlang ones on loopback", listeners, want)
	}
	t.Logf("listeners: %q", listeners)
	maddr := x.a.cfg.Slice(x.s.SubnetIndex).Addr()
	for range 40 {
		maddr = maddr.Next()
	}
	member := pxMember(t, "sp-test-rtnode-member", networkName(x.s.Ref), maddr.String())
	for _, l := range listeners {
		_, port, _ := strings.Cut(l, ":")
		if got := pxTCP(t, member, sa.Realtime.String()+":"+port); got == "connected" {
			t.Errorf("port %s of Realtime opens from a project network", port)
		}
	}
	imageCookie := nodeDocker(t, "exec", svccfg.RealtimeName, "cat", "/app/releases/COOKIE")
	if out, err := exec.Command("docker", "exec", "-e", "RELEASE_COOKIE="+imageCookie, "-e", "ERL_AFLAGS="+rtDistFlags+" -dist_listen false", svccfg.RealtimeName, "bin/realtime", "rpc", "1+1").CombinedOutput(); err == nil {
		t.Errorf("the image's cookie was taken: %s", out)
	}
	if out, err := exec.Command("docker", "exec", "-e", "ERL_AFLAGS="+rtDistFlags+" -dist_listen false", svccfg.RealtimeName, "bin/realtime", "rpc", "IO.puts(:erlang.system_info(:max_heap_size)[:size])").CombinedOutput(); err != nil ||
		strings.TrimSpace(string(out)) != "8000000" {
		t.Errorf("control: the node's own cookie, and the heap cap in force: %v %s", err, out)
	}
	cl, _ := x.a.rtClient()
	if err := cl.Health(context.Background()); err != nil {
		t.Errorf("control: the platform address answers 4000: %v", err)
	}
}

func hexAddr(s string) string {
	h, p, _ := strings.Cut(s, ":")
	var b [4]byte
	for i := range 4 {
		v, _ := strconv.ParseUint(h[2*i:2*i+2], 16, 8)
		b[3-i] = byte(v)
	}
	port, _ := strconv.ParseUint(p, 16, 16)
	return netip.AddrFrom4(b).String() + ":" + strconv.FormatUint(port, 10)
}

// TestNode_RealtimeNoLazyMigration: with one migration row removed, a health
// call and a socket leave the count as it is — Realtime's login, no
// superuser, migrates nothing; control: the removal itself is seen.
func TestNode_RealtimeNoLazyMigration(t *testing.T) {
	x := rtNodeSetup(t)
	ctx := context.Background()
	if err := x.a.EnableRealtime(ctx, x.s); err != nil {
		t.Fatal(err)
	}
	if x.int(t, "select count(*) from pg_roles where rolname = 'supapace_realtime' and not rolsuper") != 1 {
		t.Fatal("Realtime's login is a superuser")
	}
	x.sql(t, "delete from realtime.schema_migrations where version = (select max(version) from realtime.schema_migrations)")
	if n := x.int(t, "select count(*) from realtime.schema_migrations"); n != svccfg.RealtimeMigrations-1 {
		t.Fatalf("control: %d rows after the removal", n)
	}
	ctxh, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	c, err := rtDialHook(x.a, ctxh)
	if err == nil {
		fmt.Fprintf(c, "GET /api/tenants/%s/health HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", x.s.Ref,
			mustAdminToken(t, x.a))
		line, _ := bufio.NewReader(c).ReadString('\n')
		t.Logf("tenant health: %q", strings.TrimSpace(line))
		c.Close()
	}
	s := x.open(t)
	s.send(t, join("room9", "1", false, "", ""))
	t.Logf("join after the removal: %s", brief(s.read(5*time.Second)))
	if n := x.int(t, "select count(*) from realtime.schema_migrations"); n != svccfg.RealtimeMigrations-1 {
		t.Fatalf("%d rows: something migrated", n)
	}
}

func mustAdminToken(t *testing.T, a *Agent) string {
	secret, err := a.svcSecret("realtime.api_jwt")
	if err != nil {
		t.Fatal(err)
	}
	return hsToken([]byte(secret), time.Now().Unix()+60)
}

// TestNode_RealtimeFrozenIsRestartedAndWALReleased: a frozen sp-realtime
// holds a connected project's replication slots while the project writes
// WAL; the round restarts it after three missed health checks, its slots
// go and the WAL they held is released; the sessions of Realtime's login
// stay within their budget throughout. Then the disable leaves no tenant row
// and a login that cannot log in.
func TestNode_RealtimeFrozenIsRestartedAndWALReleased(t *testing.T) {
	x := rtNodeSetup(t)
	ctx := context.Background()
	if err := x.a.EnableRealtime(ctx, x.s); err != nil {
		t.Fatal(err)
	}
	x.sql(t, "create table public.t(id bigserial primary key, v text)", "alter publication supabase_realtime add table public.t",
		"create table public.filler(v text)")
	s := x.open(t)
	s.send(t, join("room1", "1", false, x.user(t, "authenticated", rtUUID()), `,"postgres_changes":[{"event":"*","schema":"public","table":"t"}]`))
	s.read(5 * time.Second)
	rtWait(t, "Realtime's replication slots", time.Minute, func() error {
		if x.int(t, "select count(*) from pg_replication_slots where slot_name like 'supabase_realtime%'") == 0 {
			return errors.New("none")
		}
		return nil
	})
	budget := func(when string) {
		if n := x.int(t, "select count(*) from pg_stat_activity where usename = 'supapace_realtime'"); n > svccfg.RealtimeConns {
			t.Errorf("%s: %d sessions of Realtime's login, budget %d", when, n, svccfg.RealtimeConns)
		} else {
			t.Logf("%s: %d sessions of Realtime's login", when, n)
		}
	}
	budget("connected")
	rtHealth.id, rtHealth.misses = "", 0
	if err := x.a.roundRealtime(ctx, nil); err != nil {
		t.Fatalf("a healthy round: %v", err)
	}
	nodeDocker(t, "pause", svccfg.RealtimeName)
	x.sql(t, "insert into public.filler(v) select repeat('x', 1000) from generate_series(1, 200000)", "checkpoint")
	held := x.int(t, "select coalesce(max(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)), 0)::bigint from pg_replication_slots where slot_name like 'supabase_realtime%'")
	if held < 100<<20 {
		t.Fatalf("control: the frozen Realtime's slots hold %d bytes", held)
	}
	for i := 1; i <= rtMissesMax; i++ {
		err := x.a.roundRealtime(ctx, nil)
		t.Logf("round %d while frozen: %v", i, err)
	}
	if got := nodeDocker(t, "inspect", "-f", "{{.State.Status}}", svccfg.RealtimeName); got != "running" {
		t.Fatalf("after three missed rounds sp-realtime is %s", got)
	}
	rtWait(t, "the slots' WAL released", 2*time.Minute, func() error {
		h := x.int(t, "select coalesce(max(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)), 0)::bigint from pg_replication_slots where slot_name like 'supabase_realtime%'")
		if h > 64<<20 {
			return fmt.Errorf("%d bytes held; %s", h, x.text(t, "select string_agg(slot_name || ' temporary=' || temporary || ' active=' || active || ' pid=' || coalesce(active_pid::text, '-'), '; ') from pg_replication_slots")+" | "+
				x.text(t, "select string_agg(pid || ' ' || backend_type || ' ' || coalesce(client_addr::text, '') || ' ' || backend_start::text || ' ' || coalesce(state, ''), '; ') from pg_stat_activity where usename = 'supapace_realtime'"))
		}
		return nil
	})
	rtWait(t, "sp-realtime's health after the restart", 3*time.Minute, func() error {
		cl, _ := x.a.rtClient()
		return cl.Health(ctx)
	})
	s2 := x.open(t)
	s2.send(t, join("room1", "1", false, x.user(t, "authenticated", rtUUID()), `,"postgres_changes":[{"event":"*","schema":"public","table":"t"}]`))
	s2.read(5 * time.Second)
	budget("after the restart")

	if err := x.a.DisableRealtime(ctx, x.s); err != nil {
		t.Fatal(err)
	}
	cl, _ := x.a.rtClient()
	if _, ok, err := cl.Get(ctx, x.s.Ref); ok || err != nil {
		t.Fatalf("the tenant row after the disable: %v %v", ok, err)
	}
	if x.int(t, "select count(*) from pg_roles where rolname = 'supapace_realtime' and rolcanlogin") != 0 {
		t.Fatal("Realtime's login can still log in")
	}
	c := clSession(t, x.a, x.s)
	if d, err := bootstrap.AssertSvc(ctx, c, bootstrap.SvcExpect{}); err != nil || len(d) != 0 {
		t.Errorf("leftovers after the disable: %+v %v", d, err)
	}
	c.Close(ctx)
}

// hsToken is an HS256 token over secret whose only claim is exp.
func hsToken(secret []byte, exp int64) string {
	enc := base64.RawURLEncoding
	s := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString(fmt.Appendf(nil, `{"exp":%d}`, exp))
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(s))
	return s + "." + enc.EncodeToString(m.Sum(nil))
}

// brief is s cut at 600 bytes.
func brief(s string) string {
	if len(s) > 600 {
		return s[:600] + "…"
	}
	return s
}

// text is one text value of q (empty for null) on the project's cluster.
func (x *rtNodeFix) text(t *testing.T, q string) string {
	t.Helper()
	c := clSession(t, x.a, x.s)
	defer c.Close(context.Background())
	var s *string
	if err := c.QueryRow(context.Background(), q).Scan(&s); err != nil {
		return err.Error()
	}
	if s == nil {
		return ""
	}
	return *s
}

// rtUUID is a random version 4 UUID (a user's sub).
func rtUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// TestNode_RealtimeJanitorPrunesUnderTheClosure: with the janitor on (its
// first pass brought forward), a partition of realtime.messages older than
// 72 hours is dropped by Realtime's own login under the forced row-level
// security, and today's partitions stay; Realtime logs no error of it.
func TestNode_RealtimeJanitorPrunesUnderTheClosure(t *testing.T) {
	rtJanitorSoon(t)
	x := rtNodeSetup(t)
	ctx := context.Background()
	if err := x.a.EnableRealtime(ctx, x.s); err != nil {
		t.Fatal(err)
	}
	s := x.open(t) // keeps the project connected: the janitor visits connected projects
	s.send(t, join("room1", "1", false, "", ""))
	x.sql(t, "create table realtime.messages_2020_01_01 partition of realtime.messages for values from ('2020-01-01') to ('2020-01-02')",
		"alter table realtime.messages_2020_01_01 owner to supabase_realtime_admin",
		"insert into realtime.messages (topic, extension, inserted_at) values ('old', 'broadcast', '2020-01-01 12:00')")
	today := x.int(t, "select count(*) from pg_inherits where inhparent = 'realtime.messages'::regclass") - 1
	rtWait(t, "the old partition dropped", 3*time.Minute, func() error {
		if x.int(t, "select count(*) from pg_class where relname = 'messages_2020_01_01'") != 0 {
			s.send(t, `{"topic":"phoenix","event":"heartbeat","payload":{},"ref":"h"}`)
			return errors.New("still there")
		}
		return nil
	})
	if n := x.int(t, "select count(*) from pg_inherits where inhparent = 'realtime.messages'::regclass"); n < today || n == 0 {
		t.Errorf("partitions after the janitor: %d, before it %d besides the old one", n, today)
	}
	log := nodeDocker(t, "logs", "--since", "10m", svccfg.RealtimeName)
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "anitor") {
			t.Logf("%s", l)
			if strings.Contains(l, "[error]") {
				t.Errorf("the janitor logged an error: %s", l)
			}
		}
	}
}

// pdbAs runs statements over the platform database's socket in Realtime's
// registry as user (peer: root is mapped to postgres and to the registry's
// role), and returns the text of the last one's first value.
func pdbAs(t *testing.T, a *Agent, user string, stmts ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User = filepath.Join(a.pdbDir(), "sock"), 5432, svccfg.RegistryRealtime, user
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("registry as %s: %v", user, err)
	}
	defer conn.Close(ctx)
	var out string
	for _, s := range stmts {
		var v any
		if err := conn.QueryRow(ctx, s).Scan(&v); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("%s: %v", s, err)
		}
		out = fmt.Sprint(v)
	}
	return out
}

// TestNode_RealtimeRegistryReadAsItsOwnRole: the agent's read of the key set
// (the enable's) runs as the registry's own role. The registry's role puts a
// function of its own in the read's way that records who called it: the
// agent's read is recorded under the registry's role. Control: the same
// statement over the same socket as the platform database's own role is
// recorded under that name.
func TestNode_RealtimeRegistryReadAsItsOwnRole(t *testing.T) {
	x := rtNodeSetup(t)
	ctx := context.Background()
	if err := x.a.EnableRealtime(ctx, x.s); err != nil {
		t.Fatal(err)
	}
	role := svccfg.RegistryRealtime + "_meta"
	pdbAs(t, x.a, role,
		"alter table public.tenants rename to tenants_real",
		"create table public.read_by (who text)",
		"create function public.k(j jsonb) returns jsonb language plpgsql as $b$ begin "+
			"insert into public.read_by values (current_user); return j; end $b$",
		"create view public.tenants as select t.external_id, public.k(t.jwt_jwks) as jwt_jwks from public.tenants_real t")
	t.Cleanup(func() {
		pdbAs(t, x.a, role, "drop view public.tenants", "drop function public.k(jsonb)", "drop table public.read_by",
			"alter table public.tenants_real rename to tenants")
	})
	readers := func() string {
		return pdbAs(t, x.a, role, "select coalesce(string_agg(distinct who, ',' order by who), '') from public.read_by")
	}
	keys, found, err := x.a.registryKeys(ctx, x.s.Ref)
	if err != nil || !found || len(keys) == 0 {
		t.Fatalf("the read as the registry's role: %v %v %d", err, found, len(keys))
	}
	if got := readers(); got != role {
		t.Fatalf("the agent's read ran as %q, want %s", got, role)
	}
	// Control: the same statement as the platform database's own role.
	pdbAs(t, x.a, "postgres", strings.Replace(sqlRegistryKeys, "$1", "'"+x.s.Ref+"'", 1))
	if got := readers(); got != "postgres,"+role {
		t.Fatalf("control: the readers recorded are %q", got)
	}
}

// rtJanitorSoon brings the janitor's first pass forward (20 s after the
// start, then every 15 s) for the containers this test makes.
func rtJanitorSoon(t *testing.T) {
	for i := range sharedSvcs {
		if sharedSvcs[i].role == realtimeRole {
			saved := sharedSvcs[i].container
			t.Cleanup(func() { sharedSvcs[i].container = saved })
			sharedSvcs[i].container = func(a *Agent, ctx context.Context) (svcContainer, error) {
				c, err := saved(a, ctx)
				if err == nil {
					c.Env["JANITOR_RUN_AFTER_IN_MS"], c.Env["JANITOR_SCHEDULE_TIMER_IN_MS"], c.Env["JANITOR_SCHEDULE_RANDOMIZE"] = "20000", "15000", "false"
				}
				return c, err
			}
		}
	}
}

// rtAddProject adds a second project to x's node — its cluster in phase B,
// the proxy's allowance and the service round for both — with x's keys.
func rtAddProject(t *testing.T, x *rtNodeFix, ref string, slice, uid int) *rtNodeFix {
	t.Helper()
	a, ctx := x.a, context.Background()
	s := x.s
	s.Ref, s.UID, s.GID, s.SubnetIndex, s.FirstBoot = ref, uid, uid, slice, true
	rt := *x.s.Realtime
	rt.LoginPassword = clRandom(t, 24)
	s.Realtime = &rt
	s.Secrets.ScramSalts = map[string][]byte{}
	dek := []byte(clRandom(t, 32))
	for _, r := range []string{"supabase_admin", "postgres", "authenticator"} {
		var err error
		if s.Secrets.ScramSalts[r], err = pgsock.ScramSalt(dek, ref, r); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		ctx := context.Background()
		a.StopCluster(ctx, ref)
		a.RemoveNetwork(ctx, ref)
		os.RemoveAll(a.p.ProjectDir(ref))
		setQuota(a.p, uid, 0)
		a.RemoveRender(ctx, ref)
	})
	if err := a.EnsureDir(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := a.EnsureNetwork(ctx, s); err != nil {
		t.Fatal(err)
	}
	clTwoPhases(t, a, s)
	s.FirstBoot = false
	both := listed([]Spec{x.s, s})
	if err := a.EnsureProxy(ctx, both); err != nil {
		t.Fatal(err)
	}
	if err := a.EnsureServices(ctx, both); err != nil {
		t.Fatal(err)
	}
	y := *x
	y.s = s
	return &y
}

// TestNode_RealtimeJanitorOneProjectsFailureIsItsOwn: two projects connect;
// the second's cluster is then stopped. The janitor's pass still drops the
// first project's partition older than 72 hours (one project a task).
func TestNode_RealtimeJanitorOneProjectsFailureIsItsOwn(t *testing.T) {
	rtJanitorSoon(t)
	x := rtNodeSetup(t)
	y := rtAddProject(t, x, "nodetest0realtime002", 4, 700334)
	ctx := context.Background()
	for _, p := range []*rtNodeFix{x, y} {
		if err := p.a.EnableRealtime(ctx, p.s); err != nil {
			t.Fatal(err)
		}
		s := p.open(t)
		s.send(t, join("room1", "1", false, "", ""))
		if !strings.Contains(s.read(10*time.Second), `"status":"ok"`) {
			t.Fatalf("%s: the join", p.s.Ref)
		}
	}
	x.sql(t, "create table realtime.messages_2020_01_01 partition of realtime.messages for values from ('2020-01-01') to ('2020-01-02')",
		"alter table realtime.messages_2020_01_01 owner to supabase_realtime_admin")
	if err := x.a.StopCluster(ctx, y.s.Ref); err != nil {
		t.Fatal(err)
	}
	rtWait(t, "the first project's old partition dropped", 3*time.Minute, func() error {
		if x.int(t, "select count(*) from pg_class where relname = 'messages_2020_01_01'") != 0 {
			return errors.New("still there")
		}
		return nil
	})
	log := nodeDocker(t, "logs", "--since", "10m", svccfg.RealtimeName)
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "anitor") && strings.Contains(l, y.s.Ref) {
			t.Logf("%s", l)
		}
	}
}
