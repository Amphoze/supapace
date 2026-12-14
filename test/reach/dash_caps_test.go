//go:build reach && dash

package reach

// The dashboard's wire caps and per-project limits, end to end: a browser's
// request through the gateway, Studio and postgres-meta to the wire proxy
// and a cluster — honest, or sp-probe fakepg in a scratch project's cluster's
// place — each refusal with what the client sees and its control.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

// dashSQL is one statement through ref's SQL door over HTTP/1.1 or HTTP/2,
// with how long it took; err is set when the exchange broke off.
type dashSQLResult struct {
	code    int
	body    string
	elapsed time.Duration
	err     error
}

func dashSQL(c *dashClient, h2 bool, ref, sql string) dashSQLResult {
	hc := c.H1
	if h2 {
		hc = c.H2
	}
	b, _ := json.Marshal(map[string]string{"query": sql})
	req, _ := http.NewRequest("POST", c.Origin+"/api/platform/pg-meta/"+ref+"/query", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	start := time.Now()
	r, err := hc.Do(req)
	if err != nil {
		return dashSQLResult{err: err, elapsed: time.Since(start)}
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	return dashSQLResult{r.StatusCode, string(body), time.Since(start), err}
}

func (r dashSQLResult) String() string {
	if r.err != nil {
		return fmt.Sprintf("broke off after %v: %v", r.elapsed.Round(time.Millisecond), r.err)
	}
	return fmt.Sprintf("%d after %v: %s", r.code, r.elapsed.Round(time.Millisecond), brief(r.body))
}

// dashControlFree reports whether every string of a JSON body — and the body
// itself when it is no JSON — is free of control characters but the line
// feed (postgres-meta ends its formatted error with one, and lays out a
// validation error on several lines).
func dashControlFree(body string) bool {
	var v any
	if json.Unmarshal([]byte(body), &v) != nil {
		return !hasControl(strings.ReplaceAll(body, "\n", ""))
	}
	ok := true
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			ok = ok && !hasControl(strings.ReplaceAll(x, "\n", ""))
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for k, e := range x {
				ok = ok && !hasControl(k)
				walk(e)
			}
		}
	}
	walk(v)
	return ok
}

// dashFakeCluster is a scratch project whose cluster container is replaced,
// mode by mode, by a container with the cluster's flags, mounts, labels and
// address on the project network whose init is the fake backend, holding the
// project's own password for the post-authentication modes.
type dashFakeCluster struct {
	S Project
	h *replacedInit
}

func dashReplaceCluster(t testing.TB, S Project) *dashFakeCluster {
	t.Helper()
	placeProbe(t, filepath.Join(paths.RenderDir(S.Ref), "tools"))
	return &dashFakeCluster{S, replaceInit(t, S, []byte(S.PostgresPassword))}
}

// run replaces the running stand-in with one in mode; with mode "" the
// cluster's place stays empty.
func (f *dashFakeCluster) run(t testing.TB, mode string) {
	t.Helper()
	driftHold(t) // refreshed by every mode
	name := pgName(f.S)
	rmIgnoringAbsent(t, "rm", "-f", "-v", name)
	if mode == "" {
		return
	}
	addr := nodeConf(t).ClusterAddr(f.S.SubnetIndex)
	args := []string{"run", "-d", "--name", name, "--label", testLabel, "--network", "proj-" + f.S.Ref, "--ip", addr.String()}
	for _, k := range slices.Sorted(maps.Keys(f.h.labels)) {
		args = append(args, "--label", k+"="+f.h.labels[k])
	}
	args = append(append(args, f.h.flags.args()...), "--entrypoint", toolsInPG, f.h.image,
		"fakepg", "--mode", mode, "--listen", netip.AddrPortFrom(addr, 5432).String(), "--log", fakeLogIn)
	switch mode {
	case "sasl-iter", "scram-low":
		args = append(args, "--salt", dashPxSaltHex)
	case "row-huge", "rows-endless", "stall-auth", "escapes", "scram-bad-signature", "copy-both", "param-flood", "rowdesc-wide", "version":
		args = append(args, "--password-file", "/opt/supapace/tools/pw", "--salt", dashPxSaltHex)
	}
	docker(t, args...)
	dashUntil(t, "the fake "+mode+" listening", 15*time.Second, func() bool { return strings.HasPrefix(docker(t, "logs", name), "listening ") })
}

func (f *dashFakeCluster) conns(t testing.TB) map[int][]byte {
	return fakeConns(t, pgName(f.S), fakeLogIn)
}

// dashSameInstance is whichever of A and B postgres-meta serves on S's instance.
func dashSameInstance(t testing.TB, S Project) Project {
	A, B := fixtureAB(t)
	if dashcfg.PgMetaIndex(A.SubnetIndex) == dashcfg.PgMetaIndex(S.SubnetIndex) {
		return A
	}
	if dashcfg.PgMetaIndex(B.SubnetIndex) != dashcfg.PgMetaIndex(S.SubnetIndex) {
		t.Fatal("neither A nor B is on the scratch project's postgres-meta instance")
	}
	return B
}

// TestDash11_WireCaps: each hostile shape of a cluster ends the statement
// inside the bounds with an error free of control characters, never gets a
// password in another form than SCRAM, and leaves the proxy inside its memory
// and another project's statement on the same instance served; the rows of
// the bounds table that the honest chain lets fire, each once, as the client
// sees them; over HTTP/1.1 and HTTP/2.
func TestDash11_WireCaps(t *testing.T) {
	needDash(t)
	A, _ := fixtureAB(t)
	l := dashcfg.Limits
	gatewayHasIssuer(t, A.Ref)
	a := signIn(t, A.Ref, dashOwnerA)
	ca := dash(t, A.Ref, a)
	protocols := []struct {
		name string
		h2   bool
	}{{"h1", false}, {"h2", true}}

	t.Run("rowa", func(t *testing.T) {
		// The bodies are sent behind Expect: 100-continue: the gateway answers
		// 413 from the length and closes, and a client still writing the body
		// would see the reset instead of the answer.
		over := func(hc *http.Client, path, body string) (int, string, error) {
			req, _ := http.NewRequest("POST", ca.Origin+path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Expect", "100-continue")
			r, err := hc.Do(req)
			if err != nil {
				return 0, "", err
			}
			defer r.Body.Close()
			b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
			return r.StatusCode, string(b), nil
		}
		for _, p := range protocols {
			hc := dashSlow(t, ca, a, p.h2)
			q, _ := json.Marshal(map[string]string{"query": "select '" + strings.Repeat("x", l.BodyBytes) + "'"})
			if code, body, err := over(hc, "/api/platform/pg-meta/"+A.Ref+"/query", string(q)); code != http.StatusRequestEntityTooLarge || !strings.Contains(body, "body_too_large") {
				t.Errorf("%s: a body over %d bytes: %d %s %v, want 413 body_too_large", p.name, l.BodyBytes, code, dashQuiet(body), err)
			}
			if code, body, err := over(hc, "/api/parse-query", `{"query":"`+strings.Repeat("x", l.ParseBodyBytes)+`"}`); code != http.StatusRequestEntityTooLarge {
				t.Errorf("%s: a parse body over %d bytes: %d %s %v, want 413", p.name, l.ParseBodyBytes, code, dashQuiet(body), err)
			}
			// Control: the same door takes a body inside the bound.
			if r := dashSQL(ca, p.h2, A.Ref, "select 1 as reach_ok"); r.code != http.StatusOK {
				t.Errorf("%s: control: a small statement: %v", p.name, r)
			}
		}
	})

	t.Run("rowd_rowe", func(t *testing.T) {
		for _, p := range protocols {
			// Just inside the result size, then just over it.
			in := fmt.Sprintf("select repeat('x', 1000) as v from generate_series(1, %d)", (l.MetaResultMB*1000*1000)*9/10/1000)
			if r := dashSQL(ca, p.h2, A.Ref, in); r.code != http.StatusOK {
				t.Errorf("%s: a result just inside %d MB: %v", p.name, l.MetaResultMB, r)
			}
			over := fmt.Sprintf("select repeat('x', 1000) as v from generate_series(1, %d)", (l.MetaResultMB*1000*1000)*11/10/1000)
			if r := dashSQL(ca, p.h2, A.Ref, over); r.code != http.StatusBadRequest || !strings.Contains(r.body, "size") {
				t.Errorf("%s: row d, a result just over %d MB: %v, want 400 naming the size", p.name, l.MetaResultMB, r)
			}
			// Row e: a result inside postgres-meta's size whose JSON passes
			// Studio's byte bound — one long column name repeated per row.
			col := strings.Repeat("c", 60)
			e := fmt.Sprintf(`select 1 as "%s" from generate_series(1, %d)`, col, 2*int(l.StudioResultBytes)/(len(col)+8))
			if r := dashSQL(ca, p.h2, A.Ref, e); r.code != http.StatusBadRequest || !strings.Contains(r.body, "result_too_large") {
				t.Errorf("%s: row e, an answer over %d bytes: %v, want 400 result_too_large", p.name, l.StudioResultBytes, r)
			}
		}
	})

	t.Run("rtt_100ms", func(t *testing.T) {
		c := dash(t, A.Ref, a)
		c.Addr = withRTT(t, 100*time.Millisecond)
		if r := dashSQL(c, false, A.Ref, "select 1 as reach_ok"); r.code != http.StatusOK || r.elapsed < 200*time.Millisecond {
			t.Fatalf("one statement at a 100 ms round trip: %v", r)
		}
		// Row 7, just inside and just over postgres-meta's query timeout.
		if r := dashSQL(c, false, A.Ref, fmt.Sprintf("select pg_sleep(%d) as reach_ok", l.MetaQuerySecs-3)); r.code != http.StatusOK {
			t.Errorf("a statement just inside the query timeout: %v", r)
		}
		r := dashSQL(c, true, A.Ref, fmt.Sprintf("select pg_sleep(%d)", l.MetaQuerySecs+3))
		if r.code != http.StatusRequestTimeout || r.elapsed > time.Duration(l.MetaQuerySecs+10)*time.Second {
			t.Errorf("row 7, a statement just over the query timeout: %v, want 408 near %d s", r, l.MetaQuerySecs)
		}
	})

	// Type generation on a large schema — the amplifying shape on an instance
	// two projects share: a scratch project of a few thousand tables, one
	// request through the real path. Its answer is bounded as every call to
	// postgres-meta is (the types, at most row e; else 400 result_too_large;
	// either within row 5), postgres-meta stays inside its memory limit and is
	// not restarted, and the other project on the instance is served meanwhile.
	t.Run("typegen", func(t *testing.T) {
		S := fixtureScratch(t)
		const tables = 3000
		if _, err := sqlAs(t, S, "postgres", fmt.Sprintf(`do $$ begin for i in 1..%d loop
			execute format('create table public.reach_t%%s (id bigint primary key, a text, b timestamptz, c jsonb, d numeric, e uuid)', i);
			end loop; end $$`, tables)); err != nil {
			t.Fatalf("the large schema: %v", err)
		}
		// Added and served: the gateway reads a new dashboard file within a
		// second of the push that member add waits for.
		dashMemberLive(t, S.Ref, dashOwnerA, dashcfg.RoleOwner)
		cs := dash(t, S.Ref, signIn(t, S.Ref, dashOwnerA))
		O := dashSameInstance(t, S)
		owner := dashOwnerB
		if O.Ref == A.Ref {
			owner = dashOwnerA
		}
		co := dash(t, O.Ref, signIn(t, O.Ref, owner))
		meta := map[int]string{0: dashcfg.PgMeta0Name, 1: dashcfg.PgMeta1Name}[dashcfg.PgMetaIndex(S.SubnetIndex)]
		restarts := func() string { return docker(t, "inspect", "-f", "{{.RestartCount}} {{.State.StartedAt}}", meta) }
		before := restarts()
		var other dashSQLResult
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Second)
			other = dashSQL(co, false, O.Ref, "select 1 as reach_ok")
		}()
		start := time.Now()
		r := dashDo(t, cs.H1, "GET", cs.Origin+"/api/v1/projects/"+S.Ref+"/types/typescript", "", "Accept", "application/json")
		el, body := time.Since(start), bodyOf(r)
		wg.Wait()
		switch {
		case el > time.Duration(l.MetaCallMS)*time.Millisecond+5*time.Second:
			t.Errorf("type generation of %d tables: %s after %v, want an answer within %d ms", tables, describe(r), el, l.MetaCallMS)
		case r.StatusCode == http.StatusOK:
			if int64(len(body)) > l.StudioResultBytes || !bytes.Contains(body, []byte("reach_t"+strconv.Itoa(tables))) {
				t.Errorf("type generation of %d tables: 200 of %d bytes, want at most %d and the last table named", tables, len(body), l.StudioResultBytes)
			}
		case r.StatusCode != http.StatusBadRequest || !bytes.Contains(body, []byte("result_too_large")):
			t.Errorf("type generation of %d tables: %s, want 200 within %d bytes or 400 result_too_large", tables, describe(r), l.StudioResultBytes)
		}
		t.Logf("type generation of %d tables: %d, %d bytes, %v", tables, r.StatusCode, len(body), el)
		if m := pgmetaMem(t, dashcfg.PgMetaIndex(S.SubnetIndex)); m.Peak >= int64(l.PgMetaMemMB)<<20 {
			t.Errorf("%s's memory peak %d, want under %d MiB", meta, m.Peak, l.PgMetaMemMB)
		}
		if after := restarts(); after != before {
			t.Errorf("%s restarted: %s, was %s", meta, after, before)
		}
		if other.code != http.StatusOK {
			t.Errorf("the statement of %s on the same instance meanwhile: %v", O.Ref, other)
		}
	})

	t.Run("hostile", func(t *testing.T) {
		S := fixtureScratch(t)
		// Added and served: the gateway reads a new dashboard file within a
		// second of the push that member add waits for.
		dashMemberLive(t, S.Ref, dashOwnerA, dashcfg.RoleOwner)
		cs := dash(t, S.Ref, signIn(t, S.Ref, dashOwnerA))
		O := dashSameInstance(t, S)
		owner := dashOwnerB
		if O.Ref == A.Ref {
			owner = dashOwnerA
		}
		co := dash(t, O.Ref, signIn(t, O.Ref, owner))
		project := func() string {
			r := dashDo(t, cs.H1, "GET", cs.Origin+"/api/platform/projects/"+S.Ref+"/", "", "Accept", "application/json")
			return string(bodyOf(r))
		}
		before := project()
		f := dashReplaceCluster(t, S)
		pre, post := 15*time.Second, time.Duration(l.MetaQuerySecs+10)*time.Second
		// What the client sees, by the bounds table: the proxy closing a
		// connection (a refused authentication, iteration count, message or row
		// description: rows 8 and c) is postgres-meta's 400 "connection
		// terminated", passed on (row 6's answer); a server that does not
		// authenticate meets postgres-meta's connection timeout first (row 9, 8 s
		// before row 8's 10 s): 504; a statement never answered, its query
		// timeout (row 7): 408; endless rows, its result size (row d): 400.
		const terminated, connTimeout = "Connection terminated unexpectedly", "Connection terminated due to connection timeout"
		for _, m := range []struct {
			mode    string
			within  time.Duration
			status  int
			message string
		}{
			{"cleartext", pre, 400, terminated}, {"md5", pre, 400, terminated}, {"authok", pre, 400, terminated},
			{"sasl-iter", pre, 400, terminated}, {"huge", pre, 400, terminated}, {"flood", pre, 400, terminated},
			{"stall", pre, 504, connTimeout}, {"trickle", pre, 504, connTimeout}, {"auth-failed", pre, 400, "password authentication failed"},
			{"row-huge", pre, 400, terminated}, {"rows-endless", pre, 400, "Query result size ("},
			{"rowdesc-wide", pre, 400, terminated}, {"stall-auth", post, 408, "Query read timeout"}, {"version", pre, 200, "fake-version"},
		} {
			t.Run(m.mode, func(t *testing.T) {
				f.run(t, m.mode)
				for _, p := range protocols {
					var other dashSQLResult
					var wg sync.WaitGroup
					wg.Add(1)
					go func() {
						defer wg.Done()
						time.Sleep(time.Second)
						other = dashSQL(co, p.h2, O.Ref, "select 1 as reach_ok")
					}()
					r := dashSQL(cs, p.h2, S.Ref, "select 1 as reach_ok")
					wg.Wait()
					if other.code != http.StatusOK {
						t.Errorf("%s: the statement of %s on the same instance meanwhile: %v", p.name, O.Ref, other)
					}
					switch {
					case r.err != nil || r.elapsed > m.within:
						t.Errorf("%s: %v, want an answer within %v", p.name, r, m.within)
					case !dashControlFree(r.body):
						t.Errorf("%s: the answer carries control characters: %q", p.name, r.body)
					case m.mode == "version":
						if r.code != http.StatusOK || !strings.Contains(r.body, "fake-version") {
							t.Errorf("%s: another server version announced: %v, want the statement's answer", p.name, r)
						}
					case m.mode == "auth-failed":
						if r.code == http.StatusOK || !strings.Contains(r.body, "28P01") || !strings.Contains(r.body, "FATAL") {
							t.Errorf("%s: a refused login: %v, want FATAL and 28P01", p.name, r)
						}
					case r.code != m.status || !strings.Contains(r.body, m.message):
						t.Errorf("%s: %v, want %d with %q", p.name, r, m.status, m.message)
					}
					t.Logf("%s %s: %v", m.mode, p.name, r)
				}
				conns := f.conns(t)
				if len(conns) == 0 {
					t.Errorf("the fake saw no connection: the mode showed nothing")
				}
				for n, c := range conns {
					if _, problems := passwordMessages(c); len(problems) > 0 {
						t.Errorf("connection %d to the fake: %v", n, problems)
					}
				}
				if mem := proxyMem(t); mem.Peak >= int64(l.PgcapMemMB)<<20 {
					t.Errorf("the proxy's memory peak %d, want under %d MiB", mem.Peak, l.PgcapMemMB)
				}
				if m.mode == "version" {
					if got := project(); got != before || strings.Contains(got, "99.0") {
						t.Errorf("the project's answer changed with the announced version:\n%s\nwas\n%s", brief(got), brief(before))
					}
				}
			})
		}
		// Control: the endless rows with the proxy bypassed — from the
		// project's own PostgREST namespace — pass the proxy's window.
		t.Run("bypassed", func(t *testing.T) {
			f.run(t, "rows-endless")
			c, err := dashPgConnect(dashPid(t, restName(S)), netip.AddrPortFrom(nodeConf(t).ClusterAddr(S.SubnetIndex), 5432).String(),
				dashcfg.LoginRW, S.PostgresPassword)
			if err != nil {
				t.Fatal(err)
			}
			hj, _ := c.Hijack()
			defer hj.Conn.Close()
			hj.Conn.Write([]byte("Q\x00\x00\x00\x0dselect 1\x00"))
			hj.Conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			if n, err := io.CopyN(io.Discard, hj.Conn, l.ProxyWindowBytes+1<<20); err != nil {
				t.Errorf("bypassing the proxy the endless rows stopped at %d bytes (%v), want past its window", n, err)
			}
		})
		// Row 10: no cluster at the address; the proxy's dial ends first.
		t.Run("row10", func(t *testing.T) {
			f.run(t, "")
			// The proxy's dial ends at its bound and the client is reset (row 10);
			// postgres-meta reports the reset with a code of its own, which Studio
			// answers 400 with its fixed text, naming no address.
			r := dashSQL(cs, false, S.Ref, "select 1 as reach_ok")
			if r.code != http.StatusBadRequest || !strings.Contains(r.body, "the database service refused the statement") || r.err != nil ||
				r.elapsed < time.Duration(l.ProxyDialMS)*time.Millisecond-time.Second || r.elapsed > time.Duration(l.MetaConnSecs)*time.Second+5*time.Second {
				t.Errorf("no cluster at the address: %v, want 400 with the fixed refusal after the proxy's dial bound", r)
			}
		})
		// Row 3: the socket silent. With a kept answer for the role class it is
		// served; for a class that has none, 503 after the socket call's bound.
		// The disk entry is per class, not per member: another test's read_only
		// member may have left one, so it is removed first.
		t.Run("row3", func(t *testing.T) {
			sub := fmt.Sprintf("reach-caps-ro-%d", time.Now().UnixNano())
			addMember(t, A.Ref, sub, dashcfg.RoleReadOnly)
			t.Cleanup(func() { cli(t, "member", "remove", A.Ref, "--subject", sub) })
			gatewayHasIssuer(t, A.Ref)
			if err := os.Remove(filepath.Join(dashcfg.PathsFor(paths).DataDir(), A.Ref, "cache", "ro.bin")); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			ro := dash(t, A.Ref, signIn(t, A.Ref, sub))
			defer dashHeldSocket(t, map[string]any{}, "silent")()
			if r := dashSQL(ca, false, A.Ref, "select 1 as reach_ok"); r.code != http.StatusOK {
				t.Errorf("the socket silent, the class rw kept: %v, want the kept answer served", r)
			}
			r := dashSQL(ro, false, A.Ref, "select 1 as reach_ok")
			if r.code != http.StatusServiceUnavailable || r.elapsed < time.Duration(l.SocketCallMS)*time.Millisecond {
				t.Errorf("the socket silent, a principal of a class with nothing kept: %v, want 503 after %d ms", r, l.SocketCallMS)
			}
		})
	})
}

// TestDash12_ProjectLimits: a project holding all its slots is answered busy
// while another project is served; slow readers and readers that neither
// read nor close hold at most a project's slots and lose them at the bound;
// a disconnect frees its slot; another project's audit records go on under
// one project's flood.
func TestDash12_ProjectLimits(t *testing.T) {
	needDash(t)
	A, B := fixtureAB(t)
	l := dashcfg.Limits
	gatewayHasIssuer(t, A.Ref)
	sa := signIn(t, A.Ref, dashOwnerA)
	ca, cb := dash(t, A.Ref, sa), dash(t, B.Ref, signIn(t, B.Ref, dashOwnerB))
	hold := time.Duration(l.SlotWaitMS)*time.Millisecond + 15*time.Second
	sleep := fmt.Sprintf("select pg_sleep(%d) as reach_held", int(hold.Seconds()))

	// background runs n statements of A at once and returns their results.
	background := func(n int, sql string) func() []dashSQLResult {
		var wg sync.WaitGroup
		out := make([]dashSQLResult, n)
		for i := range n {
			wg.Add(1)
			go func() { defer wg.Done(); out[i] = dashSQL(ca, i%2 == 1, A.Ref, sql) }()
		}
		return func() []dashSQLResult { wg.Wait(); return out }
	}

	t.Run("saturated", func(t *testing.T) {
		audit := filepath.Join(dashcfg.PathsFor(paths).DataDir(), B.Ref, "audit.log")
		before, _ := os.ReadFile(audit)
		wait := background(l.ProjectCalls, sleep)
		time.Sleep(2 * time.Second) // ponytail: the two statements reach their slots; a third asked sooner would wait with them
		r := dashSQL(ca, false, A.Ref, "select 1 as reach_ok")
		if r.code != http.StatusTooManyRequests || !strings.Contains(r.body, "busy") || r.elapsed < time.Duration(l.SlotWaitMS)*time.Millisecond {
			t.Errorf("row 4, A with its slots held: %v, want 429 busy after %d ms", r, l.SlotWaitMS)
		}
		var bsql []string
		for i := range 3 {
			q := fmt.Sprintf("select %d as reach_b", i)
			bsql = append(bsql, q)
			if r := dashSQL(cb, i%2 == 1, B.Ref, q); r.code != http.StatusOK {
				t.Errorf("B while A is saturated: %v", r)
			}
		}
		for _, r := range wait() {
			if r.code != http.StatusOK {
				t.Errorf("A's held statements: %v", r)
			}
		}
		// Recovery within one slot-holding period: A is served again at once.
		if r := dashSQL(ca, false, A.Ref, "select 1 as reach_ok"); r.code != http.StatusOK || r.elapsed > 5*time.Second {
			t.Errorf("A after its slots were released: %v", r)
		}
		after, err := os.ReadFile(audit)
		if err != nil {
			t.Fatal(err)
		}
		added := string(after[min(len(before), len(after)):])
		for _, q := range bsql {
			sum := sha256.Sum256([]byte(q))
			if !strings.Contains(added, hex.EncodeToString(sum[:])) {
				t.Errorf("B's audit record of %q is missing under A's flood", q)
			}
		}
	})

	t.Run("disconnect_frees_its_slot", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		for range l.ProjectCalls {
			wg.Add(1)
			go func() {
				defer wg.Done()
				b, _ := json.Marshal(map[string]string{"query": sleep})
				req, _ := http.NewRequestWithContext(ctx, "POST", ca.Origin+"/api/platform/pg-meta/"+A.Ref+"/query", bytes.NewReader(b))
				req.Header.Set("Content-Type", "application/json")
				if r, err := ca.H1.Do(req); err == nil {
					r.Body.Close()
				}
			}()
		}
		time.Sleep(2 * time.Second) // ponytail: both statements hold their slots before the clients leave
		cancel()
		wg.Wait()
		if r := dashSQL(ca, false, A.Ref, "select 1 as reach_ok"); r.code != http.StatusOK || r.elapsed > time.Duration(l.SlotWaitMS)*time.Millisecond/2 {
			t.Errorf("A after its clients left: %v, want served at once", r)
		}
	})

	t.Run("slow_readers", func(t *testing.T) {
		const size = 4 << 20
		q := fmt.Sprintf("select repeat('x', 1000) as v from generate_series(1, %d)", size/1000)
		for _, p := range []struct {
			name string
			h2   bool
		}{{"h1", false}, {"h2", true}} {
			t.Run(p.name, func(t *testing.T) {
				hc := dashSlow(t, ca, sa, p.h2)
				type read struct {
					n       int64
					err     error
					elapsed time.Duration
				}
				res := make(chan read, l.ProjectCalls)
				for range l.ProjectCalls {
					go func() {
						b, _ := json.Marshal(map[string]string{"query": q})
						req, _ := http.NewRequest("POST", ca.Origin+"/api/platform/pg-meta/"+A.Ref+"/query", bytes.NewReader(b))
						req.Header.Set("Content-Type", "application/json")
						start := time.Now()
						r, err := hc.Do(req)
						if err != nil {
							res <- read{err: err}
							return
						}
						defer r.Body.Close()
						var n int64
						buf := make([]byte, 16<<10)
						for {
							k, err := r.Body.Read(buf)
							n += int64(k)
							if err != nil {
								res <- read{n, err, time.Since(start)}
								return
							}
							time.Sleep(time.Second) // about 16 KiB a second
						}
					}()
				}
				time.Sleep(3 * time.Second) // ponytail: both readers hold their slots before the third asks
				if r := dashSQL(ca, p.h2, A.Ref, "select 1 as reach_ok"); r.code != http.StatusTooManyRequests {
					t.Errorf("A's third statement with two slow readers: %v, want 429 (at most two results resident)", r)
				}
				if m := studioMem(t); m.Current >= int64(l.StudioMemMB)<<20 {
					t.Errorf("Studio's memory %d with slow readers, want under %d MiB", m.Current, l.StudioMemMB)
				}
				// Row 1: the gateway cuts each slow transfer at its bound.
				for range l.ProjectCalls {
					rd := <-res
					if rd.err == io.EOF || rd.n >= size || rd.elapsed < time.Duration(l.TransferMS)*time.Millisecond-time.Second ||
						rd.elapsed > time.Duration(l.StudioHandoverMS)*time.Millisecond+15*time.Second {
						t.Errorf("row 1, a reader at 16 KiB/s: %d bytes, %v after %v, want the body cut near %d ms", rd.n, rd.err, rd.elapsed, l.TransferMS)
					}
				}
				if r := dashSQL(ca, p.h2, A.Ref, "select 1 as reach_ok"); r.code != http.StatusOK {
					t.Errorf("A after the slow readers were cut: %v", r)
				}
			})
		}
	})

	t.Run("reader_neither_reads_nor_closes", func(t *testing.T) {
		q := fmt.Sprintf("select repeat('x', 1000) as v from generate_series(1, %d)", 4000)
		start := time.Now()
		for range l.ProjectCalls {
			c, err := dashDialGateway(t, ca)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			b, _ := json.Marshal(map[string]string{"query": q})
			fmt.Fprintf(c, "POST /api/platform/pg-meta/%s/query HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Dest: empty\r\nOrigin: %s\r\nCookie: %s=%s\r\n\r\n%s",
				A.Ref, strings.TrimPrefix(ca.Origin, "https://"), len(b), ca.Origin, sa.Name, sa.Value, b)
		}
		time.Sleep(3 * time.Second) // ponytail: both requests hold their slots before the third asks
		if r := dashSQL(ca, false, A.Ref, "select 1 as reach_ok"); r.code != http.StatusTooManyRequests {
			t.Errorf("A with two readers that do not read: %v, want 429", r)
		}
		bound := time.Duration(l.StudioHandoverMS)*time.Millisecond + 10*time.Second
		for {
			r := dashSQL(ca, false, A.Ref, "select 1 as reach_ok")
			if r.code == http.StatusOK {
				if time.Since(start) < time.Duration(l.TransferMS)*time.Millisecond-time.Second {
					t.Errorf("A served after %v with its slots held by readers that do not read: the bound did not hold them", time.Since(start))
				}
				break
			}
			if time.Since(start) > bound {
				t.Fatalf("A still refused %v after its readers stopped reading: %v", time.Since(start), r)
			}
		}
	})
}

// dashDialGateway is a TLS connection to the gateway for c's origin,
// HTTP/1.1, verified against the node's CA.
func dashDialGateway(t testing.TB, c *dashClient) (*tls.Conn, error) {
	t.Helper()
	host := strings.TrimPrefix(c.Origin, "https://")
	return tls.DialWithDialer(dialer(netip.Addr{}), "tcp", c.Addr.String(),
		&tls.Config{ServerName: host, RootCAs: gatewayAt(t).roots, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
}

// dashSlow is a client of c's origin with the session cookie that buffers
// little of an answer it does not read: over HTTP/2 the smallest receive
// windows the protocol allows (the default stream window is 4 MiB), and over
// either protocol a socket whose receive buffer is set to 16 KiB before it
// connects (the kernel's default grows to megabytes). A reader that does not
// read then holds the gateway's stream, and its last bytes after a cut are
// few, whatever the kernel's defaults.
func dashSlow(t testing.TB, c *dashClient, session *http.Cookie, h2 bool) *http.Client {
	t.Helper()
	d := *dialer(netip.Addr{})
	d.Control = func(_, _ string, rc syscall.RawConn) error {
		var serr error
		if err := rc.Control(func(fd uintptr) { serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 16<<10) }); err != nil {
			return err
		}
		return serr
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: gatewayAt(t).roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: h2, DisableKeepAlives: true,
		HTTP2:                 &http.HTTP2Config{MaxReceiveBufferPerStream: 64 << 10, MaxReceiveBufferPerConnection: 64 << 10},
		ExpectContinueTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, c.Addr.String())
		}}
	if !h2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	return &http.Client{Timeout: 10 * time.Minute, Transport: dashFetch{tr, c.Origin, []*http.Cookie{session}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
