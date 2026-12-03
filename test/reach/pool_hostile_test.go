//go:build reach

package reach

// The wire proxy's pooler class under one project's load, and the pooler's
// admin namespace.

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

// scramVerifier is a SCRAM-SHA-256 verifier of password at iter iterations.
func scramVerifier(t testing.TB, password string, iter int) string {
	t.Helper()
	salt := make([]byte, 16)
	rand.Read(salt)
	salted, err := pbkdf2.Key(sha256.New, password, salt, iter, 32)
	if err != nil {
		t.Fatal(err)
	}
	mac := func(k []byte, s string) []byte { h := hmac.New(sha256.New, k); h.Write([]byte(s)); return h.Sum(nil) }
	stored := sha256.Sum256(mac(salted, "Client Key"))
	enc := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iter, enc(salt), enc(stored[:]), enc(mac(salted, "Server Key")))
}

// inPooler runs fn inside sp-pooler's network namespace.
func inPooler(t testing.TB, fn func()) {
	t.Helper()
	pid, _ := containerPid(t, poolcfg.PoolerName)
	if err := inNetns(pid, fn); err != nil {
		t.Fatal(err)
	}
}

// speaksPostgres reports whether addr answers a Postgres TLS request as a
// server does ('S' or 'N').
func speaksPostgres(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
		return false
	}
	b := make([]byte, 1)
	_, err = io.ReadFull(c, b)
	return err == nil && (b[0] == 'S' || b[0] == 'N')
}

func TestReach57_ProxyPoolerClass(t *testing.T) {
	needPooler(t)
	A, B := fixtureAB(t)
	conf := nodeConf(t)
	pgcapAddr := dashcfg.Static(conf).Pgcap
	// held opens a pooled session; a pool a sub-test before filled may take a
	// while to give its server connections back, so it is asked for a minute.
	held := func(p Project, port int) *poolSession {
		t.Helper()
		var c *pgx.Conn
		var err error
		waitUntil(time.Minute, func() bool {
			if c, err = poolDial(t, poolConfig(t, p.Ref, "postgres", p.PostgresPassword, port)); err == nil {
				if _, err = query1(c, "select 1::text"); err != nil {
					c.Close(context.Background())
				}
			}
			return err == nil
		})
		if err != nil {
			t.Fatalf("a pooled session of %s: %v", p.Ref, err)
		}
		return &poolSession{c}
	}

	t.Run("only_clusters_through_the_proxy", func(t *testing.T) {
		var viaProxy, direct, unplaced bool
		inPooler(t, func() {
			viaProxy = speaksPostgres(netip.AddrPortFrom(pgcapAddr, uint16(poolcfg.PoolPort(A.SubnetIndex))).String())
			direct = speaksPostgres(netip.AddrPortFrom(conf.ClusterAddr(A.SubnetIndex), 5432).String())
			unplaced = speaksPostgres(netip.AddrPortFrom(pgcapAddr, uint16(poolcfg.PoolPort(conf.Slices()-1))).String())
		})
		if !viaProxy {
			t.Fatal("control: from the pooler's namespace A's slice port on the proxy does not answer as a server")
		}
		if direct {
			t.Error("the pooler reaches A's cluster directly")
		}
		if unplaced {
			t.Error("the proxy answers for a slice no project holds")
		}
	})

	t.Run("large_message_and_slow_reader", func(t *testing.T) {
		s := held(A, poolcfg.TxnPort)
		limit := int64(464) << 20
		if _, err := query1(s.c, "select length(repeat('x', 64*1024*1024))::text"); err != nil {
			t.Errorf("a 64 MiB value computed in A: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		rows, err := s.c.Query(ctx, "select repeat('x', 1048576) from generate_series(1, 512)")
		if err != nil {
			t.Fatal(err)
		}
		var peak int64
		for range 10 {
			peak = max(peak, memOf(t, dashcfg.PgcapName))
			time.Sleep(time.Second)
		}
		rows.Close()
		if peak >= limit {
			t.Errorf("the proxy used %d bytes beside a client that does not read", peak)
		}
		if err := pooledOK(t, B, poolcfg.TxnPort); err != nil {
			t.Errorf("B beside A's slow reader: %v", err)
		}
	})

	t.Run("iteration_cap", func(t *testing.T) {
		const pw = "reach-iterations-1"
		// Names of this run: the pooler keeps what it learnt of a role of an
		// earlier run by its name.
		n := time.Now().Unix() % 1000000
		low, high := fmt.Sprintf("reach_iter_low_%d", n), fmt.Sprintf("reach_iter_high_%d", n)
		for role, iter := range map[string]int{low: 4096, high: 100000} {
			if _, err := sqlAs(t, A, "supabase_admin", "drop role if exists "+role+"; create role "+role+" login password '"+scramVerifier(t, pw, iter)+"'"); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { sqlAs(t, A, "supabase_admin", "drop role if exists "+low+", "+high) })
		refusedAfterControl(t, "a login whose verifier is above the proxy's iteration cap",
			func() error { return login(t, poolConfig(t, A.Ref, low, pw, poolcfg.TxnPort)) },
			func() error { return login(t, poolConfig(t, A.Ref, high, pw, poolcfg.TxnPort)) })
	})

	t.Run("cancel_reaches_a_full_allowance", func(t *testing.T) {
		// A pool an earlier sub-test filled gives its connections back in its time.
		var full []*pgx.Conn
		var refusal error
		waitUntil(time.Minute, func() bool {
			closeAll(full)
			full, refusal = openPools(t, A.Ref, "postgres", A.PostgresPassword, 200)
			return len(full) > 0
		})
		defer func() {
			closeAll(full)
			// The pools keep their server connections after their clients
			// leave; a restart ends them (its drain terminates the tenant).
			restartTo(t, A.Ref, "120")
		}()
		if refusal == nil || len(full) == 0 {
			t.Fatalf("A's allowance not filled: %d stand", len(full))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		start := time.Now()
		_, err := full[0].Exec(ctx, "select pg_sleep(60)")
		if err == nil || time.Since(start) > 20*time.Second {
			t.Errorf("a cancel with the allowance full: %v after %s", err, time.Since(start))
		}
		// The client gives up either way: what shows that the cancel arrived
		// is the statement's end in A's cluster, long before its 60 s.
		running := "select count(*) from pg_stat_activity where pid <> pg_backend_pid() and state = 'active' and query like '%pg_sleep(60)%'"
		if !waitUntil(20*time.Second, func() bool {
			n, err := sqlAs(t, A, "supabase_admin", running)
			return err == nil && n == "0"
		}) {
			t.Error("the cancelled statement still runs in A's cluster 20 s later: the cancel did not arrive")
		}
	})

	t.Run("bulk_transfer_beside", func(t *testing.T) {
		s := held(A, poolcfg.SessionPort)
		done := make(chan struct{})
		go func() {
			defer close(done)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			rows, err := s.c.Query(ctx, "select repeat('x', 65536) from generate_series(1, 200000)")
			if err == nil {
				for rows.Next() {
				}
				rows.Close()
			}
		}()
		time.Sleep(2 * time.Second)
		for range 5 {
			start := time.Now()
			if err := pooledOK(t, B, poolcfg.TxnPort); err != nil || time.Since(start) > 5*time.Second {
				t.Errorf("B under A's bulk transfer: %v after %s", err, time.Since(start))
			}
		}
		<-done
	})

	t.Run("allowance_follows_without_a_dropped_connection", func(t *testing.T) {
		b := held(B, poolcfg.SessionPort)
		restartTo(t, A.Ref, "200")
		restartTo(t, A.Ref, "120")
		if _, err := query1(b.c, "select 1::text"); err != nil {
			t.Errorf("B's open session across A's restarts: %v", err)
		}
		a := held(A, poolcfg.SessionPort)
		release := proxyFigure(t, A.SubnetIndex, 10)
		if _, err := query1(a.c, "select 1::text"); err != nil {
			t.Errorf("A's open session while its figure is lowered by hand: %v", err)
		}
		release()
		if _, err := query1(a.c, "select 1::text"); err != nil {
			t.Errorf("A's open session after the figure is written back: %v", err)
		}
	})

	t.Run("slice_cut_at_delete", func(t *testing.T) {
		b := held(B, poolcfg.SessionPort)
		S := fixtureScratch(t)
		s := held(S, poolcfg.SessionPort)
		out, code := cliWithin(t, 10*time.Minute, "project", "delete", S.Ref)
		if code != 0 {
			t.Fatalf("the delete with a pooled session open: exit %d: %s", code, brief(out))
		}
		if _, err := query1(s.c, "select 1::text"); err == nil {
			t.Error("the deleted project's pooled session still answers")
		}
		if _, err := query1(b.c, "select 1::text"); err != nil {
			t.Errorf("B's session across the delete: %v", err)
		}
	})

	t.Run("silent_sockets", func(t *testing.T) {
		// More sockets than the class's pool of unanswered ones holds, opened
		// and judged well inside the preamble deadline (which would end each
		// of them later anyway): those past the pool are closed at once.
		const each = 60
		var socks []net.Conn
		var kept, closed int
		var took time.Duration
		inPooler(t, func() {
			start := time.Now()
			for range each {
				for _, p := range []Project{A, B} {
					c, err := net.DialTimeout("tcp", netip.AddrPortFrom(pgcapAddr, uint16(poolcfg.PoolPort(p.SubnetIndex))).String(), 5*time.Second)
					if err != nil {
						closed++
						continue
					}
					socks = append(socks, c)
				}
			}
			time.Sleep(200 * time.Millisecond)
			for _, c := range socks {
				c.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
				if _, err := c.Read(make([]byte, 1)); err != nil && !os.IsTimeout(err) {
					closed++
				} else {
					kept++
				}
				c.SetReadDeadline(time.Time{})
			}
			took = time.Since(start)
		})
		closedUnanswered := closed > 0
		t.Logf("%d silent sockets kept, %d closed unanswered, judged in %s", kept, closed, took)
		if took > 1500*time.Millisecond {
			t.Fatalf("opening and judging %d sockets took %s: too near the preamble deadline to tell the pool's refusal from it", 2*each, took)
		}
		if kept > poolcfg.PoolClass.RefusalsMax {
			t.Errorf("%d silent sockets are kept, above the class's pool of %d", kept, poolcfg.PoolClass.RefusalsMax)
		}
		if !closedUnanswered {
			t.Errorf("%d silent connections stand and the next is still kept", len(socks))
		}
		start := time.Now()
		err := pooledOK(t, B, poolcfg.TxnPort)
		t.Logf("B's pooled login beside %d silent sockets: %v after %s", len(socks), err, time.Since(start))
		if time.Since(start) > 15*time.Second {
			t.Errorf("B's login waited %s beside the silent sockets", time.Since(start))
		}
		for _, c := range socks {
			c.Close()
		}
		if err := pooledOK(t, B, poolcfg.TxnPort); err != nil {
			t.Errorf("control: B's pooled login once the silent sockets are closed: %v", err)
		}
	})
}

// poolSession is a pooled session a sub-test holds open.
type poolSession struct{ c *pgx.Conn }

// adminToken is an HS256 token over secret, as the agent's calls carry; alg
// none is the unsigned form.
func adminToken(secret []byte, alg string) string {
	enc := base64.RawURLEncoding
	s := enc.EncodeToString([]byte(`{"alg":"`+alg+`","typ":"JWT"}`)) + "." +
		enc.EncodeToString(fmt.Appendf(nil, `{"exp":%d}`, time.Now().Unix()+60))
	if alg == "none" {
		return s + "."
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(s))
	return s + "." + enc.EncodeToString(m.Sum(nil))
}

// adminStatus asks the admin listener inside the pooler's namespace for ref's
// tenant with the Authorization header given ("" for none).
func adminStatus(t testing.TB, ref, auth string) (code int, err error) {
	t.Helper()
	inPooler(t, func() {
		var c net.Conn
		c, err = net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(poolcfg.AdminPort), 5*time.Second)
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		req, _ := http.NewRequest("GET", "http://127.0.0.1/api/tenants/"+ref, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if err = req.Write(c); err != nil {
			return
		}
		var resp *http.Response
		if resp, err = http.ReadResponse(bufio.NewReader(c), req); err == nil {
			code = resp.StatusCode
			resp.Body.Close()
		}
	})
	return code, err
}

func TestReach58_AdminNamespace(t *testing.T) {
	needPooler(t)
	A, B := fixtureAB(t)

	t.Run("calls_stay_in_the_namespace", func(t *testing.T) {
		// A listener on the pooler's network at the admin port, standing for a
		// second pooler beside it: under a restart's admin calls and 32
		// concurrent pooled logins nothing arrives there.
		m := member(t, "sp-test-pool-admin", "platform")
		pid, _ := containerPid(t, m)
		var l net.Listener
		var lerr error
		if err := inNetns(pid, func() { l, lerr = net.Listen("tcp4", "0.0.0.0:"+strconv.Itoa(poolcfg.AdminPort)) }); err != nil || lerr != nil {
			t.Fatalf("listener: %v %v", err, lerr)
		}
		defer l.Close()
		var arrivals atomic.Int32
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				arrivals.Add(1)
				c.Close()
			}
		}()
		var wg sync.WaitGroup
		for range 32 {
			wg.Add(1)
			go func() { defer wg.Done(); pooledOK(t, B, poolcfg.TxnPort) }()
		}
		restartTo(t, A.Ref, "120")
		wg.Wait()
		if n := arrivals.Load(); n != 0 {
			t.Errorf("%d connections arrived at a listener on the pooler's network", n)
		}
	})

	t.Run("token_required", func(t *testing.T) {
		secret, err := os.ReadFile(filepath.Join(paths.PoolerSecrets(), "api.secret"))
		if err != nil {
			t.Fatal(err)
		}
		if code, err := adminStatus(t, A.Ref, "Bearer "+adminToken(secret, "HS256")); err != nil || code != 200 {
			t.Fatalf("control: the platform's own call on the same path: %d %v", code, err)
		}
		for what, auth := range map[string]string{"no token": "", "alg none": "Bearer " + adminToken(nil, "none")} {
			if code, err := adminStatus(t, A.Ref, auth); err != nil || code != 403 {
				t.Errorf("%s: %d %v, want 403", what, code, err)
			}
		}
	})

	t.Run("no_secret_in_logs", func(t *testing.T) {
		needles := map[string]string{
			"A's manager password": string(platformSecret(t, A, poolcfg.SecretManagerPassword)),
			"B's manager password": string(platformSecret(t, B, poolcfg.SecretManagerPassword)),
		}
		ents, err := os.ReadDir(paths.PoolerSecrets())
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if b, err := os.ReadFile(filepath.Join(paths.PoolerSecrets(), e.Name())); err == nil && len(strings.TrimSpace(string(b))) >= 8 {
				needles["the node's "+e.Name()] = strings.TrimSpace(string(b))
			}
		}
		logs := map[string]string{}
		if b, err := os.ReadFile(daemonLog); err == nil {
			logs["the daemon's log"] = string(b)
		}
		for _, name := range strings.Fields(docker(t, "ps", "-a", "--format", "{{.Names}}")) {
			r, _ := run(cmdTimeout, nil, "docker", "logs", name)
			logs[name] = r.stdout + r.stderr
		}
		if len(logs) < 3 {
			t.Fatalf("only %d logs read", len(logs))
		}
		for where, text := range logs {
			for what, s := range needles {
				if strings.Contains(text, s) {
					t.Errorf("%s holds %s", where, what)
				}
			}
		}
	})
}

// hostileHelper is A's lookup helper replaced, as the cluster's own
// superuser can, with body (SQL returning (username text, password text)).
func hostileHelper(t testing.TB, p Project, body string) {
	t.Helper()
	if _, err := sqlAs(t, p, "supabase_admin", "create or replace function supapace_pooler.get_auth(p_usename text) "+
		"returns table (username text, password text) language plpgsql security definer set search_path = '' as $hostile$ begin "+
		body+" end $hostile$"); err != nil {
		t.Fatal(err)
	}
}

// poolerStarted is sp-pooler's start time and restart count.
func poolerStarted(t testing.TB) string {
	t.Helper()
	return strings.TrimSpace(docker(t, "inspect", "-f", "{{.State.StartedAt}} {{.RestartCount}}", poolcfg.PoolerName))
}

// TestReach55_HostileCluster: a scratch project's cluster, whose superuser
// replaces the pooler's lookup helper with each hostile variant and sets the
// manager's verifier to a very high iteration count. Each variant first
// shows that it arrived — by what that project's own client is answered —
// and only then that it gained nothing: B's new pooled logins keep working
// within a bound, the pooler's container is not restarted, pooler-memory is
// not raised, and a login is accepted nowhere but in the hostile cluster; a
// log line naming B written through the hostile error text is in no answer
// of project logs for B.
func TestReach55_HostileCluster(t *testing.T) {
	needPooler(t)
	_, B := fixtureAB(t)
	S := fixtureScratch(t)
	started := poolerStarted(t)
	const pw = "reach-hostile-password-1"
	if _, err := sqlAs(t, S, "supabase_admin", "create role reach_h login password '"+pw+"'"); err != nil {
		t.Fatal(err)
	}
	if err := pooledLogin(t, S.Ref, "reach_h", pw, poolcfg.TxnPort); err != nil {
		t.Fatalf("control: the hostile cluster's own login before any attack: %v", err)
	}
	ver := func() string {
		v, err := sqlAs(t, S, "supabase_admin", "select rolpassword from pg_authid where rolname = 'reach_h'")
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(v)
	}()
	// bOK: B's new pooled logins during an attack, each within the bound.
	bOK := func(t *testing.T, during func()) {
		t.Helper()
		done := make(chan struct{})
		errs := make(chan error, 1)
		tried := 0 // B's logins begun while the attack ran
		go func() {
			defer close(errs)
			for {
				select {
				case <-done:
					return
				default:
				}
				tried++
				at := time.Now()
				if _, err := pool(t, B.Ref, "postgres", B.PostgresPassword, poolcfg.TxnPort, "select 1"); err != nil || time.Since(at) > 10*time.Second {
					errs <- fmt.Errorf("B's login after %v: %v", time.Since(at).Round(time.Millisecond), err)
					return
				}
			}
		}()
		// Also when during fails: B's prober ends here, never later.
		defer func() {
			close(done)
			if err := <-errs; err != nil {
				t.Error(err)
			}
			if tried == 0 {
				t.Error("no login of B was begun while the attack ran: its bound was not shown")
			}
			if now := poolerStarted(t); now != started {
				t.Errorf("the pooler's container was restarted: %s, then %s", started, now)
			}
		}()
		during()
	}
	// lookupsBack waits until a fresh login of the project is looked up with
	// the helper as made: earlier variants open the project's lookup breaker,
	// which would hide the next variant.
	lookupsBack := func(t *testing.T, name string) {
		t.Helper()
		user := "reach_ok_" + name
		if _, err := sqlAs(t, S, "supabase_admin", "create role "+user+" login password '"+pw+"'"); err != nil {
			t.Fatal(err)
		}
		hostileHelper(t, S, "return query select a.rolname::text, a.rolpassword::text from pg_catalog.pg_authid a where a.rolname = p_usename;")
		var last error
		if !waitUntil(6*time.Minute, func() bool { last = pooledLogin(t, S.Ref, user, pw, poolcfg.TxnPort); return last == nil }) {
			t.Fatalf("the project's lookups did not come back: %v", last)
		}
	}
	// First, while the project's lookup breaker is closed: the manager's
	// verifier at a very high iteration count, which the pooler derives at
	// each fresh lookup.
	t.Run("manager_iterations", func(t *testing.T) {
		mpw := string(platformSecret(t, S, poolcfg.SecretManagerPassword))
		if _, err := sqlAs(t, S, "supabase_admin", "create role reach_c0 login password '"+pw+"'; create role reach_n0 login password '"+pw+"'"); err != nil {
			t.Fatal(err)
		}
		// Control on the same path: a fresh login is looked up at once.
		start := time.Now()
		if err := pooledLogin(t, S.Ref, "reach_c0", pw, poolcfg.TxnPort); err != nil || time.Since(start) > 5*time.Second {
			t.Fatalf("control: a fresh login before the attack after %v: %v", time.Since(start).Round(time.Millisecond), err)
		}
		// The manager's own verifier back whatever happens, as the next restart
		// would set it: left at the cost, it would break every later lookup.
		t.Cleanup(func() { sqlAs(t, S, "supabase_admin", "alter role supapace_pooler password '"+mpw+"'") })
		if _, err := sqlAs(t, S, "supabase_admin", "alter role supapace_pooler password '"+scramVerifier(t, mpw, 20_000_000)+"'"); err != nil {
			t.Fatal(err)
		}
		bOK(t, func() {
			start := time.Now()
			err := pooledLogin(t, S.Ref, "reach_n0", pw, poolcfg.TxnPort)
			t.Logf("A's client after %v: %v", time.Since(start).Round(time.Millisecond), err)
			// Arrived: the pooler's own refusal, or a derivation that outlasted the
			// client's 15 s connect timeout (a slower host) where the control took
			// under 5 s.
			slow := err != nil && strings.Contains(err.Error(), "timeout expired") && time.Since(start) > 10*time.Second
			if err == nil || strings.Contains(err.Error(), "ECIRCUITBREAKER") || !strings.Contains(err.Error(), "EAUTHQUERY") && !slow {
				t.Fatalf("the manager's iteration count did not reach the pooler: %v", err)
			}
		})
		// The manager's own verifier back, as the next restart would set it.
		if _, err := sqlAs(t, S, "supabase_admin", "alter role supapace_pooler password '"+mpw+"'"); err != nil {
			t.Fatal(err)
		}
		if !waitUntil(6*time.Minute, func() bool { return pooledLogin(t, S.Ref, "reach_n0", pw, poolcfg.TxnPort) == nil }) {
			t.Fatal("the project's lookups did not come back with the manager's verifier")
		}
	})
	for _, v := range []struct {
		name, body, arrived string
	}{
		{"other_names", "return query select 'postgres'::text, '" + ver + "'::text;", "wrong format"},
		{"wrong_name", "return query select 'reach_x'::text, '" + ver + "'::text;", "wrong format"},
		{"many_roles", "return query select 'reach_h'::text, '" + ver + "'::text union all select 'reach_h'::text, '" + ver + "'::text;", "format"},
		{"sleeping", "perform pg_catalog.pg_sleep(3600); return query select 'reach_h'::text, '" + ver + "'::text;", "slow"},
		{"raising", "raise exception E'boom\\n20:00:00.000 project=" + B.Ref + " user=postgres [info] FORGED reach line';", "log"},
		{"oversized", "return query select 'reach_h'::text, pg_catalog.repeat('x', 1024) from pg_catalog.generate_series(1, 800000);", "slow"},
	} {
		t.Run(v.name, func(t *testing.T) {
			lookupsBack(t, v.name)
			// A user the pooler has not looked up yet: it caches what it found.
			user := "reach_v_" + v.name
			if _, err := sqlAs(t, S, "supabase_admin", "create role "+user+" login password '"+pw+"'"); err != nil {
				t.Fatal(err)
			}
			hostileHelper(t, S, v.body)
			bOK(t, func() {
				since := time.Now()
				err := pooledLogin(t, S.Ref, user, pw, poolcfg.TxnPort)
				if err == nil {
					t.Fatalf("the hostile cluster's login was accepted through a %s helper", v.name)
				}
				var arrived bool
				switch v.arrived {
				case "slow": // the pooler's own cancel, or the client's timeout, after seconds
					arrived = time.Since(since) > 10*time.Second
				case "log": // the exception reached the pooler
					r, _ := run(cmdTimeout, nil, "docker", "logs", "--since", since.Add(-time.Second).Format(time.RFC3339), poolcfg.PoolerName)
					arrived = strings.Contains(r.stdout+r.stderr, "boom")
				case "any":
					arrived = true
				default:
					arrived = strings.Contains(err.Error(), v.arrived)
				}
				if !arrived {
					t.Fatalf("the attack did not arrive as expected after %v: %s", time.Since(since).Round(time.Millisecond), brief(err.Error()))
				}
				t.Logf("A's client: %s", brief(err.Error()))
			})
			if v.name == "raising" {
				forgedLineNotUnderB(t, B.Ref)
			}
			// Nowhere else: the hostile cluster's verifier logs in to B as nothing.
			if err := pooledLogin(t, B.Ref, user, pw, poolcfg.TxnPort); err == nil {
				t.Fatal("the hostile login is accepted by B")
			}
		})
	}
	// pooler-memory is not raised: a statement that fails when it is.
	cpExec(t, `do $$ begin if exists (select 1 from alert where code = 'pooler-memory' and open) then
		raise exception 'pooler-memory is raised'; end if; end $$`)
}

// forgedLineNotUnderB: the line naming B that the raising helper wrote
// through the pooler is in the node's pooler log (the control: it arrived and
// can be read) and in no answer of B's project logs.
func forgedLineNotUnderB(t *testing.T, ref string) {
	t.Helper()
	var last string
	if !waitUntil(time.Minute, func() bool {
		out, code := cli(t, "node", "logs", "--container", "pooler", "--tail", "1000")
		last = fmt.Sprintf("exit %d", code)
		return code == 0 && strings.Contains(out, "FORGED reach line")
	}) {
		t.Fatalf("control: the forged line is not in the pooler's log: %s", last)
	}
	for _, c := range []string{"", "cluster", "rest"} {
		args := []string{"project", "logs", ref, "--tail", "1000"}
		if c != "" {
			args = append(args, "--container", c)
		}
		out, code := cli(t, args...)
		if code != 0 || strings.Contains(out, "FORGED") {
			t.Errorf("project logs of B (container %q): exit %d, forged line %v", c, code, strings.Contains(out, "FORGED"))
		}
	}
}
