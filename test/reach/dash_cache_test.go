//go:build reach && dash

package reach

// The dashboard with its control plane stopped, and Studio's caches and
// stores: what is answered from a kept entry, and what never is.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashsock"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// cacheFile is Studio's disk entry of ref for a role class (rw or ro).
func cacheFile(ref, class string) string {
	return filepath.Join(dashcfg.PathsFor(paths).DataDir(), ref, "cache", class+".bin")
}

// restartStudio restarts Studio's container (its memory entries go) and
// waits until it answers the sign-in host again.
func restartStudio(t testing.TB, ref string, session *http.Cookie) {
	t.Helper()
	docker(t, "restart", "-t", "10", dashcfg.StudioName)
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(time.Second) {
		c := dash(t, ref, session)
		r := dashDo(t, c.H1, "GET", c.Origin+"/project/"+ref, "", "Accept", "text/html", "Connection", "close")
		if r.StatusCode < 500 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("Studio does not answer within 2 minutes of its restart: %s", describe(r))
		}
	}
}

// pgStatements counts the cluster's statements whose text holds mark.
func pgStatements(t testing.TB, p Project, mark string) string {
	t.Helper()
	out, err := sqlAs(t, p, "postgres", "select count(*) from pg_stat_statements where query like '%"+mark+"%' and query not like '%pg_stat_statements%'")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out)
}

// TestDash17_ControlPlaneStopped: with the daemon held, a signed-in member's
// statement is served from the kept entry, a new sign-in works, the key
// reveal answers 503, a project never resolved and one whose entry is older
// than 7 days answer 503, and the cache files hold no connection string in
// clear. A refusal by the socket is not followed by a fallback.
//
// Under the code flow the daemon redeems each code, so a new sign-in is told
// to try again while the daemon is held: the two sessions the held part
// needs are made before the hold, and the refusal is the case in their place.
func TestDash17_ControlPlaneStopped(t *testing.T) {
	needDash(t)
	A, _ := fixtureAB(t)
	S := fixtureScratch(t)
	addMember(t, S.Ref, dashOwnerA, dashcfg.RoleOwner) // never resolved: no request of S before the hold
	gatewayHasIssuer(t, A.Ref)
	gatewayHasIssuer(t, S.Ref)
	owner := signIn(t, A.Ref, dashOwnerA)
	if code, body := door(t, A.Ref, owner, "select 1 as reach_ok"); code != http.StatusOK {
		t.Fatalf("control: a statement with the daemon running: %d %s", code, brief(body))
	}
	entry := cacheFile(A.Ref, "rw")
	fi, err := os.Stat(entry)
	if err != nil {
		t.Fatalf("A's disk entry after a statement: %v", err)
	}
	// The memory entry cold (Studio restarted): the socket is asked and the
	// disk entry written again.
	restartStudio(t, A.Ref, owner)
	door(t, A.Ref, owner, "select 1 as reach_ok")
	if fi2, err := os.Stat(entry); err != nil || !fi2.ModTime().After(fi.ModTime()) {
		t.Fatalf("control: with the daemon running the entry is not refreshed (%v)", err)
	}

	var fresh, onS *http.Cookie
	if dashFlowCode() {
		fresh, onS = signIn(t, A.Ref, dashOwnerA), signIn(t, S.Ref, dashOwnerA)
	}
	release := holdDaemon(t)
	if code, body := door(t, A.Ref, owner, "select 1 as reach_ok"); code != http.StatusOK {
		t.Fatalf("a statement from the kept entry: %d %s", code, brief(body))
	}
	if dashFlowCode() {
		a := dashBegin(t, A.Ref)
		field, value := a.answer(t, dashOwnerA, "")
		if r := a.callback(t, field, value); r.StatusCode != http.StatusOK {
			t.Fatalf("the callback with the daemon stopped: %s", describe(r))
		}
		r := a.session(t, field, value, a.Login)
		if !dashUnavailable(r) || slices.ContainsFunc(r.Cookies(), func(k *http.Cookie) bool { return k.Name == "__Host-sp-session" && k.Value != "" }) {
			t.Fatalf("a new sign-in by the code flow with the daemon stopped: %s, want the redirect to the 503 page and no session", describe(r))
		}
		c := dash(t, A.Ref)
		if p := dashDo(t, c.H1, "GET", c.Origin+r.Header.Get("Location"), ""); p.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("the unavailable page with the daemon stopped: %s", describe(p))
		}
	} else {
		fresh, onS = signIn(t, A.Ref, dashOwnerA), signIn(t, S.Ref, dashOwnerA)
	}
	c := dash(t, A.Ref, fresh)
	if r := dashDo(t, c.H1, "GET", c.Origin+"/api/v1/projects/"+A.Ref+"/api-keys?reveal=true", "", "Connection", "close"); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("the key reveal with the daemon stopped: %s", describe(r))
	}
	if code, body := door(t, S.Ref, onS, "select 1 as reach_ok"); code != http.StatusServiceUnavailable {
		t.Fatalf("a project never resolved: %d %s", code, brief(body))
	}
	// No connection string in clear in any cache file.
	filepath.Walk(dashcfg.PathsFor(paths).DataDir(), func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() && strings.Contains(p, "/cache/") {
			b, _ := os.ReadFile(p)
			if strings.Contains(string(b), "postgresql://") || strings.Contains(string(b), A.PostgresPassword) {
				t.Errorf("%s holds a connection string in clear", p)
			}
		}
		return nil
	})
	// An entry older than 7 days: not used (memory cold after Studio's restart).
	restartStudio(t, A.Ref, fresh)
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(entry, old, old); err != nil {
		t.Fatal(err)
	}
	if code, body := door(t, A.Ref, fresh, "select 1 as reach_ok"); code != http.StatusServiceUnavailable {
		t.Fatalf("an entry older than 7 days: %d %s", code, brief(body))
	}
	now := time.Now()
	os.Chtimes(entry, now, now)
	if code, body := door(t, A.Ref, fresh, "select 1 as reach_ok"); code != http.StatusOK {
		t.Fatalf("control: the same entry, fresh: %d %s", code, brief(body))
	}

	// No fallback after a refusal: the socket refuses (not_a_member), the
	// role class's disk entry is fresh, the memory entry cold; the request
	// signed with the node's own key reaches Studio past the gateway.
	stubSocket := func(mode string) (log string, stop func()) {
		dir := t.TempDir()
		pub := filepath.Join(dashcfg.PathsFor(paths).KeyDir(), "assert.pub")
		table := filepath.Join(dir, "table.json")
		os.WriteFile(table, []byte("{}"), 0o600)
		sock := filepath.Join(dashcfg.PathsFor(paths).SocketDir(), "dash.sock")
		cmd := exec.Command(dashstubBin, "socket", "--listen", sock, "--public", pub, "--node", nodeConf(t).NodeID, "--table", table, "--mode", mode)
		cmd.Stderr = os.Stderr
		os.Remove(sock + ".log")
		os.Remove(sock) // the held daemon's, which answers nothing
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		stop = func() { cmd.Process.Kill(); cmd.Wait(); os.Remove(sock + ".log") } // the daemon removes the stale socket at its start
		t.Cleanup(stop)
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			if fi, err := os.Lstat(sock); err == nil && fi.Mode().Type() == os.ModeSocket {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the socket stand-in does not listen within 20 s")
			}
		}
		return sock + ".log", stop
	}
	restartStudio(t, A.Ref, fresh)
	logFile, stopStub := stubSocket("refuse:not_a_member")
	mark := "reach_nofallback_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	code, body := bypassStatement(t, A, dashOwnerA, dashcfg.RoleOwner, "select '"+mark+"' as v")
	if code != http.StatusForbidden || !strings.Contains(body, "not_a_member") {
		t.Fatalf("a refusal by the socket: %d %s, want the refusal", code, brief(body))
	}
	if b, _ := os.ReadFile(logFile); !strings.Contains(string(b), `"status":403`) {
		t.Fatalf("the socket was not called and refused: %s", brief(string(b)))
	}
	if n := pgStatements(t, A, mark); n != "0" {
		t.Fatalf("after a refusal the statement reached the cluster (%s)", n)
	}
	stmt := "select '" + mark + "' as v"
	sum := sha256.Sum256([]byte(stmt))
	audit := filepath.Join(dashcfg.PathsFor(paths).DataDir(), A.Ref, "audit.log")
	sent := func() bool {
		b, _ := os.ReadFile(audit)
		return strings.Contains(string(b), hex.EncodeToString(sum[:]))
	}
	if sent() {
		t.Fatal("after a refusal a statement was sent to postgres-meta")
	}
	// Control: the socket silent, the same request is served from the disk entry.
	stopStub()
	restartStudio(t, A.Ref, fresh)
	_, stopSilent := stubSocket("silent")
	if code, body := bypassStatement(t, A, dashOwnerA, dashcfg.RoleOwner, "select '"+mark+"' as v"); code != http.StatusOK {
		t.Fatalf("control: the socket silent: %d %s", code, brief(body))
	}
	if !sent() {
		t.Fatal("control: the statement served from the disk entry left no record")
	}
	stopSilent()
	release()
	waitServed(t, A)
}

// bypassStatement sends a statement through A's SQL door straight to Studio
// with an assertion signed by the node's own key for (sub, role).
func bypassStatement(t testing.TB, p Project, sub, role, sql string) (int, string) {
	t.Helper()
	host := p.Ref + "." + needDash(t)
	a, err := dashAssert(dashNodeKey(t), dashtok.Assertion{Node: nodeConf(t).NodeID, Iss: issuer(t).Iss, Sub: sub, Name: sub,
		Ref: p.Ref, Role: role}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"query": sql})
	req, _ := http.NewRequest("POST", "http://"+host+"/api/platform/pg-meta/"+p.Ref+"/query", strings.NewReader(string(body)))
	req.Host = host
	for k, v := range map[string]string{"Content-Type": "application/json", "X-Forwarded-Host": host, "X-Forwarded-Proto": "https",
		"X-Forwarded-For": "127.0.0.1", dashsock.HeaderAssertion: a, "Sec-Fetch-Site": "same-origin", "Origin": "https://" + host} {
		req.Header.Set(k, v)
	}
	resp, err := bypassGateway(t).Do(req)
	if err != nil {
		t.Fatalf("past the gateway: %v", err)
	}
	if err := buffer(resp); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(bodyOf(resp))
}

// TestDash18_CachesAndStores: interleaved requests for A and B each return
// their own project; A's disk entry renamed to B's is rejected; a member's
// warm memory entry does not answer another member of the same role class;
// a snippet id holding .. or a separator is refused; a purged project's
// slice is held from the next project.
func TestDash18_CachesAndStores(t *testing.T) {
	needDash(t)
	A, B := fixtureAB(t)
	for _, p := range []Project{A, B} {
		marker := "reach_dash_" + map[string]string{A.Ref: "a", B.Ref: "b"}[p.Ref]
		if _, err := sqlAs(t, p, "postgres", "create table if not exists public."+marker+" (id int)"); err != nil {
			t.Fatal(err)
		}
	}
	gatewayHasIssuer(t, A.Ref)
	a, b := signIn(t, A.Ref, dashOwnerA), signIn(t, B.Ref, dashOwnerB)
	dev := signIn(t, A.Ref, dashDeveloperA)
	const tables = "select table_name from information_schema.tables where table_name like 'reach_dash_%'"
	for i := range 10 {
		ca, ba := door(t, A.Ref, a, tables)
		cb, bb := door(t, B.Ref, b, tables)
		if ca != 200 || cb != 200 || !strings.Contains(ba, "reach_dash_a") || strings.Contains(ba, "reach_dash_b") ||
			!strings.Contains(bb, "reach_dash_b") || strings.Contains(bb, "reach_dash_a") {
			t.Fatalf("round %d: A %d %s; B %d %s", i, ca, brief(ba), cb, brief(bb))
		}
		// Another member of A's role class answered as its own, from A.
		if cd, bd := door(t, A.Ref, dev, tables); cd != 200 || !strings.Contains(bd, "reach_dash_a") {
			t.Fatalf("round %d: A's developer %d %s", i, cd, brief(bd))
		}
	}
	// A warm memory entry of one member does not answer another member of
	// the same role class: the socket is asked for the second (its removal
	// is honoured at once while the first's entry is warm).
	sub := "reach-cache-18"
	other := memberOn(t, A.Ref, sub, dashcfg.RoleDeveloper)
	t.Cleanup(func() { cli(t, "member", "remove", A.Ref, "--subject", sub) })
	door(t, A.Ref, dev, tables) // the developer's entry warm
	if _, out, code := memberCLI(t, "member", "remove", A.Ref, "--subject", sub); code != 0 {
		t.Fatalf("member remove: exit %d: %s", code, brief(out))
	}
	refusedWithin(t, A.Ref, other, pushBound)
	// The removal re-keys A's shared login, which drops A's cache entries:
	// the developer's entry is written again for the swap below.
	if cd, bd := door(t, A.Ref, dev, tables); cd != 200 || !strings.Contains(bd, "reach_dash_a") {
		t.Fatalf("A's developer after the removal: %d %s", cd, brief(bd))
	}

	// A's disk entry in B's place: rejected (memory cold, daemon held);
	// B's own entry served (control).
	release := holdDaemon(t)
	restartStudio(t, B.Ref, b)
	bEntry, aEntry := cacheFile(B.Ref, "rw"), cacheFile(A.Ref, "rw")
	keep, err := os.ReadFile(bEntry)
	if err != nil {
		t.Fatalf("B's disk entry: %v", err)
	}
	foreign, err := os.ReadFile(aEntry)
	if err != nil {
		t.Fatalf("A's disk entry: %v", err)
	}
	if err := os.WriteFile(bEntry, foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, body := door(t, B.Ref, b, tables); code == http.StatusOK {
		t.Fatalf("A's entry in B's place was used: %s", brief(body))
	}
	if err := os.WriteFile(bEntry, keep, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, body := door(t, B.Ref, b, tables); code != http.StatusOK || !strings.Contains(body, "reach_dash_b") {
		t.Fatalf("control: B's own entry: %d %s", code, brief(body))
	}
	release()

	// A snippet id with .. or a separator is refused; a well-formed one is not
	// (control).
	c := dash(t, A.Ref, a)
	for _, id := range []string{"..", "a..b", "a%2Fb", "..%2F..%2Fetc"} {
		r := dashDo(t, c.H1, "GET", c.Origin+"/api/platform/projects/"+A.Ref+"/content/item/"+id, "", "Connection", "close")
		if r.StatusCode == http.StatusOK {
			t.Errorf("snippet id %q: %s", id, describe(r))
		}
	}
	if r := dashDo(t, c.H1, "GET", c.Origin+"/api/platform/projects/"+A.Ref+"/content/count", "", "Connection", "close"); r.StatusCode != http.StatusOK {
		t.Fatalf("control: the snippet store: %s", describe(r))
	}
}
