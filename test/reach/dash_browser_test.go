//go:build reach && dash

package reach

// The dashboard's sign-in, log-out and cross-site requests in Chromium,
// Firefox and WebKit against the node's real gateway, and what of them the
// suite's own client shows better than a browser can. The browser harness
// (browsers) runs in the node's network namespace; the studio domain's hosts
// map to the gateway, the test issuer's host to the node's loopback. Each
// scenario runs in a fresh engine, so every one starts cold.
//
// The page a sign-in returns to is a public file of Studio (dashPage): the
// gateway judges it as any page, and it carries no script of its own that
// could navigate the tab further. The harness cannot strip a cookie from an
// answer: a case that needs a cookie gone holds the attempt at the issuer
// (the cookie hold=1) and removes the cookie from the engine's jar there.
//
// On a node whose studio domain is on the Public Suffix List (the second
// configuration of the CI job, which runs only the tests named ..._Browser)
// the project hosts are different sites, and the assertions that differ say so.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashtok"
	"github.com/Amphoze/supapace/internal/jwtx"
)

const (
	dashListedDomain = "dyndns.org" // the CI job's listed studio domain
	dashPage         = "/supabase-logo.svg"
	dashNobody       = "dash-browser-nobody" // a member of no project
	dashBrowserName  = "__Host-sp-browser"
	dashSessionName  = "__Host-sp-session"
	dashLoginPrefix  = "__Host-sp-login-"
)

var dashEngines = []string{"chromium", "firefox", "webkit"}

// The persons who log out are each run's own, and removed afterwards: a
// person logging out from a ninth browser within a log-out's life has every
// browser's sessions ended, and a run on the same node within that life
// would count the earlier run's browsers.
var (
	dashRun   = strconv.FormatInt(time.Now().Unix(), 36)
	dashThree = "dash-browser-three-" + dashRun // a member of A, B and a scratch project
	dashDown  = "dash-browser-down-" + dashRun  // a member of B, logged out while the daemon is down
)

// Parts of the signed-out page's sentences (the gateway's dashpages.go): one
// a proof of each outcome selects, and the neutral one.
const (
	dashTextSignedOut   = "are ended on the server: a copy of their cookies is refused too"
	dashTextNotRecorded = "The node has not yet recorded this log-out"
	dashTextRefused     = "but the node did not record this log-out"
	dashTextEnded       = "The session of this sign-in page is ended in this browser"
)

// dashClaims is the outcome the signed-out page's text states: "" when none
// (the neutral page), dashTextSignedOut (recorded), dashTextNotRecorded (with
// the first: not recorded yet) or dashTextRefused (not recorded); any other
// mix of them is returned joined, and matches none.
func dashClaims(txt string) string {
	var got []string
	for _, s := range []string{dashTextSignedOut, dashTextNotRecorded, dashTextRefused} {
		if strings.Contains(txt, s) {
			got = append(got, s)
		}
	}
	switch {
	case len(got) == 0:
		return ""
	case len(got) == 1 && got[0] != dashTextNotRecorded:
		return got[0]
	case len(got) == 2 && got[0] == dashTextSignedOut && got[1] == dashTextNotRecorded:
		return dashTextNotRecorded
	}
	return strings.Join(got, " + ")
}

type dashStep = map[string]any

type dashReq struct {
	Tab                       int
	Method, URL, ResourceType string
	Site, Referer             string
	Cookies                   []string
}

// String is a request for a message, its address without the values of its
// query (dashShort).
func (q dashReq) String() string {
	return fmt.Sprintf("tab %d %s %s (%s)", q.Tab, q.Method, dashShort(q.URL), q.ResourceType)
}

// dashShort is an address for a message: a value of its query longer than 16
// bytes (a state, a nonce, a ticket) is replaced by its length.
func dashShort(raw string) string {
	head, query, ok := strings.Cut(raw, "?")
	if !ok {
		return raw
	}
	parts := strings.Split(query, "&")
	for i, p := range parts {
		if k, v, ok := strings.Cut(p, "="); ok && len(v) > 16 {
			parts[i] = fmt.Sprintf("%s=(%d bytes)", k, len(v))
		}
	}
	return head + "?" + strings.Join(parts, "&")
}

type dashJar struct {
	Name, Value, Domain, Path, SameSite string
	HTTPOnly                            bool `json:"httpOnly"`
	Secure                              bool
}

type dashResult struct {
	// Steps the harness did once more after the node's network changed.
	NetworkChanged int `json:"network_changed"`
	Error          string
	Steps          []map[string]any
	Secure         map[string]bool
	Tabs           []string
	Trail          []dashReq
}

// dashEnv is what every browser scenario of a test shares.
type dashEnv struct {
	S, signIn string
	A, B      string
	iss       *dashIssuer
	hosts     map[string]string
	listed    bool
	since     time.Time
}

func dashBrowserEnv(t *testing.T) *dashEnv {
	t.Helper()
	S := needDash(t)
	A, B := fixtureAB(t)
	e := &dashEnv{S: S, signIn: dashcfg.SignInLabel + "." + S, A: A.Ref, B: B.Ref, iss: issuer(t), listed: S == dashListedDomain,
		since: time.Now()}
	gw := nodeAddr(t).String()
	// The gateway caps a source's connections, and the browsers and the
	// suite's clients share the node's address: whatever this test opened is
	// closed when it ends, so the next test does not meet the cap.
	t.Cleanup(func() {
		var n int
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(time.Second) {
			if n = dashGatewayConns(t)[gw]; n == 0 || time.Now().After(deadline) {
				break
			}
		}
		if n != 0 {
			t.Errorf("the test leaves %d connections of the node's address open at the gateway", n)
		}
	})
	e.hosts = map[string]string{S: gw, e.signIn: gw, e.host(A.Ref): gw, e.host(B.Ref): gw, e.iss.Host: "127.0.0.1"}
	gatewayHasIssuer(t, A.Ref)
	t.Logf("studio domain %s: taken as a listed suffix: %v (the tests know %s as the listed one)", S, e.listed, dashListedDomain)
	return e
}

func (e *dashEnv) host(ref string) string        { return ref + "." + e.S }
func (e *dashEnv) page(ref, query string) string { return "https://" + e.host(ref) + dashPage + query }
func (e *dashEnv) picker() string                { return "https://" + e.signIn + "/" }

// away is a page of another site: the test issuer's host, a path it does not
// serve.
func (e *dashEnv) away() string {
	return fmt.Sprintf("https://%s:%d/away", e.iss.Host, e.iss.Addr.Port())
}

func (e *dashEnv) withRef(ref string) {
	e.hosts[e.host(ref)] = e.hosts[e.S]
}

// scene runs one scenario in engine and fails on a step that failed or a
// document that was not a secure context — with the trail and the gateway's
// sign-in line of the minute.
func (e *dashEnv) scene(t *testing.T, engine string, script bool, steps ...dashStep) dashResult {
	t.Helper()
	sc := dashScenario{Engine: engine, Hosts: e.hosts, Steps: steps}
	if !script {
		off := false
		sc.Script = &off
	}
	b, _ := json.Marshal(browsers(t, sc))
	var r dashResult
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if r.NetworkChanged > 0 {
		t.Logf("%s: %d step(s) done once more after a network change: a count of requests may hold them twice", engine, r.NetworkChanged)
	}
	if r.Error != "" {
		for _, q := range r.Trail {
			t.Logf("  %s", q)
		}
		for i, u := range r.Tabs {
			r.Tabs[i] = dashShort(u)
		}
		t.Fatalf("%s: %s; tabs at %q%s", engine, r.Error, r.Tabs, dashSignInLines(t, e.since))
	}
	for o, v := range r.Secure {
		if !v {
			t.Fatalf("%s: %s is not a secure context", engine, o)
		}
	}
	for i, s := range r.Steps {
		if v, ok := s["value"].(bool); ok && !v && i < len(steps) && steps[i]["expr"] == "window.isSecureContext" {
			t.Fatalf("%s: step %d: the document is not a secure context", engine, i)
		}
	}
	return r
}

// explain, deferred by a sign-in's subtest, adds the gateway's sign-in line
// of that minute to a failure.
func (e *dashEnv) explain(t *testing.T, since time.Time) {
	if t.Failed() {
		t.Log(dashSignInLines(t, since))
	}
}

// dashSignInLines waits up to a minute and five seconds for the gateway's
// sign-in count lines written after since (one a minute) and returns them.
func dashSignInLines(t testing.TB, since time.Time) string {
	for deadline := time.Now().Add(65 * time.Second); ; time.Sleep(5 * time.Second) {
		var lines []string
		for _, l := range dashGatewayLog(t, since) {
			if i := strings.Index(l, "gateway: dashboard sign-in"); i >= 0 {
				lines = append(lines, l[i:])
			}
		}
		if len(lines) > 0 || time.Now().After(deadline) {
			return "\nthe gateway's sign-in lines since the scenario began:\n  " + strings.Join(lines, "\n  ")
		}
	}
}

func dashGatewayLog(t testing.TB, since time.Time) []string {
	r, err := run(cmdTimeout, nil, "docker", "logs", "--since", since.UTC().Format(time.RFC3339Nano), gatewayName)
	if err != nil {
		t.Logf("gateway log: %v", err)
		return nil
	}
	return strings.Split(r.stdout+r.stderr, "\n")
}

// dashAccessLine is the gateway's access line of a forwarded request or of a
// refusal of rules 5 to 10.
type dashAccessLine struct {
	T                 time.Time `json:"t"`
	Ref, Method, Path string
	Status            int
	Sub               string
	MS                int64 `json:"ms"` // spent forwarding; 0 for the gateway's own refusal
}

func dashAccess(t testing.TB, since time.Time, ref string) []dashAccessLine {
	t.Helper()
	var out []dashAccessLine
	for _, l := range dashGatewayLog(t, since.Add(-time.Second)) {
		i := strings.IndexByte(l, '{')
		var a dashAccessLine
		if i < 0 || json.Unmarshal([]byte(l[i:]), &a) != nil || a.Ref != ref || a.Status == 0 {
			continue
		}
		out = append(out, a)
	}
	return out
}

// within is the lines of path between two of the page's clocks (ms).
func dashWithin(lines []dashAccessLine, method, path string, from, to any) []int {
	var st []int
	for _, a := range lines {
		if a.Method == method && a.Path == path && a.between(from, to) {
			st = append(st, a.Status)
		}
	}
	return st
}

// between: the line was written between two of the page's clocks (ms).
func (a dashAccessLine) between(from, to any) bool {
	f, _ := from.(float64)
	u, _ := to.(float64)
	ms := float64(a.T.UnixMilli())
	return ms >= f-1 && ms <= u+1
}

// ───────── steps ─────────

func dashJS(v string) string { b, _ := json.Marshal(v); return string(b) }

func dashGoto(u string) dashStep             { return dashStep{"op": "goto", "url": u} }
func dashGotoTab(tab int, u string) dashStep { return dashStep{"op": "goto", "tab": tab, "url": u} }
func dashWait(u string) dashStep             { return dashStep{"op": "wait", "url": u} }
func dashWaitTab(tab int, u string) dashStep { return dashStep{"op": "wait", "tab": tab, "url": u} }
func dashWaitHas(s string) dashStep          { return dashStep{"op": "wait", "contains": s} }
func dashSecure(tab int) dashStep {
	return dashStep{"op": "eval", "tab": tab, "expr": "window.isSecureContext"}
}
func dashText() dashStep {
	return dashStep{"op": "eval", "expr": "document.body ? document.body.innerText : ''"}
}
func dashClock() dashStep              { return dashStep{"op": "eval", "expr": "Date.now()"} }
func dashClear(prefix string) dashStep { return dashStep{"op": "clearCookies", "prefix": prefix} }
func dashCookies() dashStep            { return dashStep{"op": "cookies"} }
func dashRequests() dashStep           { return dashStep{"op": "requests"} }
func dashClick(tab int, sel string) dashStep {
	return dashStep{"op": "click", "tab": tab, "selector": sel}
}
func dashHold() dashStep {
	return dashStep{"op": "setCookie", "name": "hold", "cookie": "hold=1; Path=/; Secure"}
}

// dashNav navigates the page to u from its own script, after the step has
// returned: a link followed, as a person follows one.
func dashNav(u string) dashStep {
	return dashStep{"op": "eval", "expr": "setTimeout(() => location.assign(" + dashJS(u) + "), 0), true"}
}

// dashPost posts fields to u from the page, as a form another site holds.
func dashPost(u string, fields [][2]string) dashStep {
	b, _ := json.Marshal(fields)
	return dashStep{"op": "eval", "expr": `(() => { const f = document.createElement("form"); f.method = "post"; f.action = ` + dashJS(u) +
		`; for (const [k, v] of ` + string(b) + `) { const i = document.createElement("input"); i.type = "hidden"; i.name = k; i.value = v; f.append(i); }` +
		` document.body.append(f); setTimeout(() => f.submit(), 0); return true; })()`}
}

// dashScript is a scenario's steps with the index of what each returned.
type dashScript struct{ s []dashStep }

func (b *dashScript) add(st ...dashStep) int { b.s = append(b.s, st...); return len(b.s) - 1 }

func dashJarOf(t *testing.T, s map[string]any) []dashJar {
	t.Helper()
	b, _ := json.Marshal(s["cookies"])
	var cs []dashJar
	if err := json.Unmarshal(b, &cs); err != nil {
		t.Fatal(err)
	}
	return cs
}

func dashReqsOf(t *testing.T, s map[string]any) []dashReq {
	t.Helper()
	b, _ := json.Marshal(s["requests"])
	var rs []dashReq
	if err := json.Unmarshal(b, &rs); err != nil {
		t.Fatal(err)
	}
	return rs
}

func dashStr(s map[string]any) string { v, _ := s["value"].(string); return v }

// count is the documents requested of the dashboard's hosts (a navigation or
// a form post, each hop of a redirect one) and the authorisation requests.
func (e *dashEnv) count(rs []dashReq) (docs, auth int) {
	for _, q := range rs {
		u, err := url.Parse(q.URL)
		if err != nil {
			continue
		}
		switch h := u.Hostname(); {
		case (h == e.S || strings.HasSuffix(h, "."+e.S)) && q.ResourceType == "document":
			docs++
		case strings.HasPrefix(q.URL, e.iss.AuthorizeURL+"?"):
			auth++
		}
	}
	return docs, auth
}

// logins is the requests to a login endpoint, by tab.
func dashLogins(rs []dashReq) map[int]int {
	n := map[int]int{}
	for _, q := range rs {
		if u, _ := url.Parse(q.URL); u != nil && u.Path == "/-/auth/login" {
			n[q.Tab]++
		}
	}
	return n
}

// checkSession: the one session cookie of host is host-only, Secure,
// HttpOnly, SameSite=Strict, Path=/; it returns the session's subject.
func (e *dashEnv) checkSession(t *testing.T, jar []dashJar, host string) string {
	t.Helper()
	var sub string
	n := 0
	for _, c := range jar {
		if c.Name != dashSessionName || strings.TrimPrefix(c.Domain, ".") != host {
			continue
		}
		n++
		if c.Domain != host || !c.Secure || !c.HTTPOnly || c.SameSite != "Strict" || c.Path != "/" {
			t.Errorf("session cookie of %s: domain %q, path %q, Secure %v, HttpOnly %v, SameSite %q", host, c.Domain, c.Path, c.Secure, c.HTTPOnly, c.SameSite)
		}
		sub = dashSessionSub(t, c.Value)
	}
	if n != 1 {
		t.Errorf("%d session cookies for %s; the jar: %s", n, host, dashJarNames(jar))
	}
	return sub
}

// noLeftovers: no cookie for the studio domain itself and no login cookie.
func (e *dashEnv) noLeftovers(t *testing.T, jar []dashJar) {
	t.Helper()
	for _, c := range jar {
		h := strings.TrimPrefix(c.Domain, ".")
		if h == e.S {
			t.Errorf("a cookie on the studio domain itself: %s", c.Name)
		}
		if strings.HasPrefix(c.Name, dashLoginPrefix) && len(c.Name) == len(dashLoginPrefix)+11 {
			t.Errorf("a login cookie left on %s", h)
		}
	}
}

func dashNoSession(t *testing.T, jar []dashJar) {
	t.Helper()
	for _, c := range jar {
		if c.Name == dashSessionName {
			t.Errorf("a session cookie is still held on %s", c.Domain)
		}
	}
}

// dashSessionSub is the subject of a session token, verified with the node's
// key as the gateway verifies it.
func dashSessionSub(t testing.TB, tok string) string {
	t.Helper()
	k := dashNodeKey(t)
	s, err := dashtok.VerifySession(k.Public().(ed25519.PublicKey), tok, 8*3600, time.Now())
	if err != nil {
		t.Errorf("a session cookie that does not verify: %v", err)
		return ""
	}
	return s.Sub
}

// copyOf is a copy of every cookie the jar holds for host: what a person who
// copied them from the browser holds.
func (e *dashEnv) copyOf(jar []dashJar, host string) []*http.Cookie {
	var cs []*http.Cookie
	for _, c := range jar {
		if c.Domain == host {
			cs = append(cs, &http.Cookie{Name: c.Name, Value: c.Value})
		}
	}
	return cs
}

// replay sends cookies to host from the suite's own client, as another
// machine sends a copy of them: a request of a page, not a navigation — on a
// project host an API path, on the sign-in host the picker. It returns the
// status: 200 when the gateway accepts the session, 401 when it refuses it.
func (e *dashEnv) replay(t testing.TB, cs []*http.Cookie, host string) int {
	t.Helper()
	ref, path := strings.TrimSuffix(host, "."+e.S), "/api/get-utc-time"
	if host == e.signIn {
		ref, path = "_", "/"
	}
	c := dash(t, ref, cs...)
	return dashDo(t, c.H1, "GET", c.Origin+path, "").StatusCode
}

// refusedAll: a copy of what jar holds for each host is refused there.
func (e *dashEnv) refusedAll(t testing.TB, what string, jar []dashJar, hosts []string) {
	t.Helper()
	for _, h := range hosts {
		cs := e.copyOf(jar, h)
		if len(cs) == 0 {
			t.Errorf("%s: no cookie of %s was copied", what, h)
			continue
		}
		if st := e.replay(t, cs, h); st != http.StatusUnauthorized {
			t.Errorf("%s: the copy of %s's cookies: %d, want 401", what, h, st)
		}
	}
}

// dashBid is the one browser id of the session cookies jar holds for hosts;
// it fails when they carry different ones.
func dashBid(t testing.TB, jar []dashJar, hosts []string) string {
	t.Helper()
	pub := dashNodeKey(t).Public().(ed25519.PublicKey)
	bid := ""
	for _, c := range jar {
		if c.Name != dashSessionName || !slices.Contains(hosts, c.Domain) {
			continue
		}
		s, err := dashtok.OpenSession(pub, c.Value)
		if err != nil || bid != "" && s.Bid != bid {
			t.Fatalf("the session cookie of %s: browser id %q, %v; the others' %q", c.Domain, s.Bid, err, bid)
		}
		bid = s.Bid
	}
	return bid
}

// dashLogOuts is the browser log-outs in force, as supapace dashboard show
// counts them.
func dashLogOuts(t testing.TB) int {
	t.Helper()
	out, code := cli(t, "dashboard", "show")
	var d struct {
		LogOuts *int `json:"log_outs"`
	}
	if json.Unmarshal([]byte(out), &d) != nil || d.LogOuts == nil {
		t.Fatalf("dashboard show: exit %d, no log_outs: %s", code, brief(out))
	}
	return *d.LogOuts
}

// dashMemberLive adds sub to ref with role when absent and waits until the
// gateway serves sub there: it reads the dashboard file once a second.
func dashMemberLive(t testing.TB, ref, sub, role string) {
	t.Helper()
	if dashRole(t, ref, issuer(t).Iss, sub) == "" {
		addMember(t, ref, sub, role)
	}
	gatewayHasIssuer(t, ref) // a project the file did not list is in it from this push on
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Second) {
		c := dash(t, ref, signIn(t, ref, sub))
		r := dashDo(t, c.H1, "GET", c.Origin+"/api/get-utc-time", "")
		if r.StatusCode == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s is not served on %s within 30 s: %s", sub, ref, describe(r))
		}
	}
}

// dashMemberRun is dashMemberLive for a person of this run only: removed
// from ref when the test ends, with the project's service key and database
// password kept: an owner's removal would rotate the key of a fixture that
// later tests use.
func dashMemberRun(t testing.TB, ref, sub, role string) {
	t.Helper()
	dashMemberLive(t, ref, sub, role)
	t.Cleanup(func() {
		cli(t, "member", "remove", ref, "--subject", sub, "--keep-service-key", "--keep-db-password")
	})
}

// ───────── sign-in and log-out ─────────

func TestDash14_SignIn_Browser(t *testing.T) {
	e := dashBrowserEnv(t)
	t.Run("client", func(t *testing.T) { dashSignInByClient(t, e) })
	// Under the code flow every redemption of the suite, the client's and
	// each engine's, is paced in one bucket: the suite's one address (ten,
	// one a second). An engine's cases sign in once each and faster than
	// that in Chromium, and a log-out run signs in eight times: each engine
	// begins with the bucket full, or it inherits what the one before spent
	// and its later sign-ins are answered 503.
	for _, engine := range dashEngines {
		t.Run(engine, func(t *testing.T) { dashPaceFull(); dashSignInEngine(t, e, engine) })
	}
	// Log-out by a member of three projects: A, B and a scratch project.
	t.Run("log_out_three_projects", func(t *testing.T) {
		C := fixtureScratch(t)
		e.withRef(C.Ref)
		dashMemberRun(t, e.A, dashThree, dashcfg.RoleOwner)
		dashMemberRun(t, e.B, dashThree, dashcfg.RoleDeveloper)
		dashMemberRun(t, C.Ref, dashThree, dashcfg.RoleOwner)
		for _, engine := range dashEngines {
			t.Run(engine, func(t *testing.T) { dashPaceFull(); dashLogOutThree(t, e, engine, C.Ref) })
		}
	})
	// Log-out while the node's daemon is down.
	t.Run("log_out_daemon_down", func(t *testing.T) {
		// The browser signs in with the daemon down: under the code flow the
		// daemon redeems the code, so only the implicit flow can.
		dashImplicitOnly(t)
		dashMemberRun(t, e.B, dashDown, dashcfg.RoleDeveloper)
		for _, engine := range dashEngines {
			t.Run(engine, func(t *testing.T) { dashPaceFull(); dashLogOutDaemonDown(t, e, engine) })
		}
	})
}

// dashLogOutDaemonDown: with the daemon stopped, a member signs in on B and
// logs out. The signed-out page says the node has not recorded the log-out
// yet, and a copy of the session cookie taken before it is refused at once —
// by this gateway's memory; control: the browser's own request with it just
// before was served. Once the daemon is back the gateway sends the log-out
// again: supapace dashboard show counts one more browser log-out in force,
// and the copy is still refused.
func dashLogOutDaemonDown(t *testing.T, e *dashEnv, engine string) {
	defer e.explain(t, time.Now())
	e.iss.SetSubject(t, dashDown)
	t.Cleanup(func() { e.iss.SetSubject(t, dashOwnerA) })
	before := dashLogOuts(t)
	release := holdDaemon(t)
	page, host := e.page(e.B, "?tab=down"), e.host(e.B)
	var b dashScript
	b.add(dashGoto(page), dashWait(page), dashSecure(0))
	served := b.add(dashStep{"op": "eval", "fetch": map[string]any{"url": "/api/get-utc-time"}})
	jar := b.add(dashCookies())
	b.add(dashNav("/-/auth/logout"), dashWaitHas("https://"+e.signIn+"/-/auth/signed-out?o="))
	out := b.add(dashText())
	r := e.scene(t, engine, true, b.s...)
	if st, _ := r.Steps[served]["status"].(float64); st != http.StatusOK {
		t.Fatalf("control: the browser's own request on %s before the log-out: %v, want 200", host, r.Steps[served]["status"])
	}
	if txt := dashStr(r.Steps[out]); dashClaims(txt) != dashTextNotRecorded {
		t.Errorf("a log-out with the daemon down: %q, want that the sessions are ended and the log-out is not recorded yet", txt)
	}
	cs := e.copyOf(dashJarOf(t, r.Steps[jar]), host)
	if st := e.replay(t, cs, host); st != http.StatusUnauthorized {
		t.Errorf("the copy with the daemon still down: %d, want 401 at once", st)
	}
	release()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
		n := dashLogOuts(t)
		if n > before {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a minute after the daemon is back: %d browser log-outs in force, %d before the log-out; want more", n, before)
		}
	}
	if st := e.replay(t, cs, host); st != http.StatusUnauthorized {
		t.Errorf("the copy once the daemon recorded the log-out: %d, want 401", st)
	}
}

func dashSignInEngine(t *testing.T, e *dashEnv, engine string) {
	page := e.page(e.A, "?tab=a")
	// One sign-in by navigation, ending at end on host, with wantDocs
	// documents of the dashboard's hosts and one authorisation request.
	one := func(t *testing.T, script bool, wantDocs int, end, host string, first ...dashStep) dashResult {
		defer e.explain(t, time.Now())
		e.iss.SetSubject(t, dashOwnerA)
		var b dashScript
		b.add(first...)
		if script {
			b.add(dashWait(end))
		} else {
			b.add(dashWaitHas(e.iss.AuthorizeURL), dashClick(0, "button"), dashWaitHas("/-/auth/callback"), dashClick(0, "button"), dashWait(end))
		}
		b.add(dashSecure(0))
		jarAt := b.add(dashCookies())
		reqAt := b.add(dashRequests())
		r := e.scene(t, engine, script, b.s...)
		jar, rs := dashJarOf(t, r.Steps[jarAt]), dashReqsOf(t, r.Steps[reqAt])
		if sub := e.checkSession(t, jar, host); sub != dashOwnerA {
			t.Errorf("the session is %q's, want %q's", sub, dashOwnerA)
		}
		e.noLeftovers(t, jar)
		if d, a := e.count(rs); d != wantDocs || a != 1 {
			t.Errorf("%d requests to the dashboard's hosts and %d to the issuer, want %d and 1", d, a, wantDocs)
		}
		if n := dashLogins(rs)[0]; n != 1 {
			t.Errorf("%d login requests, want 1", n)
		}
		return r
	}
	t.Run("cold_start", func(t *testing.T) {
		one(t, true, 5, page, e.host(e.A), dashGoto(page))
	})
	t.Run("cross_site_link", func(t *testing.T) {
		one(t, true, 5, page, e.host(e.A), dashGoto(e.away()), dashSecure(0), dashNav(page))
	})
	t.Run("sign_in_host", func(t *testing.T) {
		one(t, true, 5, e.picker(), e.signIn, dashGoto(e.picker()))
	})
	t.Run("from_the_studio_domain", func(t *testing.T) {
		one(t, true, 6, e.picker(), e.signIn, dashGoto("https://"+e.S+"/"))
	})
	t.Run("script_disabled", func(t *testing.T) {
		one(t, false, 5, page, e.host(e.A), dashGoto(page))
	})

	// The three log-outs below are this engine's own owner of A's, not
	// dashOwnerA's: three browsers each, where the engines together would
	// be a ninth browser of one person (see dashThree).
	logOutSub := "dash-browser-out-" + engine + "-" + dashRun
	dashMemberRun(t, e.A, logOutSub, dashcfg.RoleOwner)
	t.Cleanup(func() { e.iss.SetSubject(t, dashOwnerA) })

	// The picker and log-out from it: on the listed name this is the case
	// WebKit once failed.
	t.Run("picker_and_log_out", func(t *testing.T) {
		defer e.explain(t, time.Now())
		e.iss.SetSubject(t, logOutSub)
		var b dashScript
		b.add(dashGoto(e.picker()), dashWait(e.picker()), dashSecure(0))
		text := b.add(dashText())
		b.add(dashClick(0, `a[href="/-/auth/logout"]`), dashWaitHas("https://"+e.signIn+"/-/auth/signed-out?o="))
		out := b.add(dashText())
		jar := b.add(dashCookies())
		r := e.scene(t, engine, true, b.s...)
		if !strings.Contains(dashStr(r.Steps[text]), e.A) || strings.Contains(dashStr(r.Steps[text]), e.B) {
			t.Errorf("the picker shows %q: want A and not B", dashStr(r.Steps[text]))
		}
		// The card's role, A's: the only project shown. innerText follows the
		// page's text-transform, so the case is the stylesheet's.
		if !strings.Contains(strings.ToLower(dashStr(r.Steps[text])), "owner") {
			t.Errorf("the picker does not show the role: %q", dashStr(r.Steps[text]))
		}
		if dashClaims(dashStr(r.Steps[out])) != dashTextSignedOut {
			t.Errorf("the signed-out page: %q, want that the sessions are ended on the server, recorded", dashStr(r.Steps[out]))
		}
		dashNoSession(t, dashJarOf(t, r.Steps[jar]))
		e.noLeftovers(t, dashJarOf(t, r.Steps[jar]))
	})

	// A project of which the principal is no member, opened in the browser:
	// after its sign-in, a page in plain words with the projects and Log out;
	// that Log out ends the session the browser holds there.
	t.Run("refused_page", func(t *testing.T) {
		defer e.explain(t, time.Now())
		e.iss.SetSubject(t, logOutSub)
		var b dashScript
		b.add(dashGoto(e.page(e.B, "")), dashStep{"op": "wait", "url": e.page(e.B, ""), "text": "You are not a member of this project"}, dashSecure(0))
		links := b.add(dashStep{"op": "eval", "expr": `[...document.links].map(a => a.textContent + " " + a.href).join("|")`})
		b.add(dashClick(0, `a[href$="/-/auth/logout"]`), dashWaitHas("https://"+e.signIn+"/-/auth/signed-out?o="))
		jar := b.add(dashCookies())
		r := e.scene(t, engine, true, b.s...)
		if got, want := dashStr(r.Steps[links]), "Your projects "+e.picker()+"|Log out https://"+e.host(e.B)+"/-/auth/logout"; got != want {
			t.Errorf("the refusal page's links: %q, want %q", got, want)
		}
		dashNoSession(t, dashJarOf(t, r.Steps[jar]))
	})

	// A typed visit back to a project host after another site: recorded.
	t.Run("typed_visit_back", func(t *testing.T) {
		e.iss.SetSubject(t, dashOwnerA)
		var b dashScript
		back := e.page(e.A, "?tab=back") // not the cached first answer
		b.add(dashGoto(page), dashWait(page), dashRequests(), dashGoto(e.away()), dashGoto(back), dashWait(back))
		reqs := b.add(dashRequests())
		r := e.scene(t, engine, true, b.s...)
		n := dashLogins(dashReqsOf(t, r.Steps[reqs]))[0]
		t.Logf("FACT %s: a typed visit back after another site made %d login requests", engine, n)
		if n > 1 {
			t.Errorf("a typed visit back made %d login requests, want at most 1", n)
		}
	})

	// Concurrent attempts, each held at the issuer before any is released.
	pageOf := func(i int) string { return e.page(e.A, "?tab="+strconv.Itoa(i)) }
	tabs := func(t *testing.T, n int) {
		defer e.explain(t, time.Now())
		e.iss.SetSubject(t, dashOwnerA)
		var b dashScript
		b.add(dashGoto(e.away()), dashHold())
		for range n - 1 {
			b.add(dashStep{"op": "newTab"})
		}
		for i := range n {
			b.add(dashGotoTab(i, pageOf(i)), dashStep{"op": "wait", "tab": i, "contains": e.iss.AuthorizeURL})
		}
		if dashFlowCode() && n > 2 {
			// The tabs redeem their codes at one moment, from one address: its
			// bucket of ten is full again after ten seconds.
			b.add(dashStep{"op": "pause", "ms": 10000})
		}
		b.add(dashClear("hold"))
		for i := range n {
			b.add(dashClick(i, "button"))
		}
		for i := range n {
			b.add(dashWaitTab(i, pageOf(i)), dashSecure(i))
		}
		jar := b.add(dashCookies())
		reqs := b.add(dashRequests())
		r := e.scene(t, engine, true, b.s...)
		e.checkSession(t, dashJarOf(t, r.Steps[jar]), e.host(e.A))
		e.noLeftovers(t, dashJarOf(t, r.Steps[jar]))
		for i, c := range dashLogins(dashReqsOf(t, r.Steps[reqs])) {
			if c != 1 {
				t.Errorf("tab %d: %d login requests, want 1", i, c)
			}
		}
	}
	t.Run("two_tabs", func(t *testing.T) { tabs(t, 2) })
	t.Run("ten_tabs", func(t *testing.T) { tabs(t, 10) })
	// Seventeen held attempts: the seventeenth login clears the sixteen
	// cookies before it; each of the sixteen then ends on its page after one
	// retry. A cookie whose name is one character longer than a login
	// cookie's is neither counted nor cleared.
	t.Run("seventeen_attempts", func(t *testing.T) {
		defer e.explain(t, time.Now())
		e.iss.SetSubject(t, dashOwnerA)
		const other = dashLoginPrefix + "AAAAAAAAAAAA"
		var b dashScript
		b.add(dashGoto("https://"+e.host(e.A)+"/-/auth/session"), dashSecure(0),
			dashStep{"op": "setCookie", "name": other, "cookie": other + "=1; Path=/; Secure"},
			dashGoto(e.away()), dashHold())
		for i := range 17 {
			if i > 0 {
				b.add(dashStep{"op": "newTab"})
			}
			b.add(dashGotoTab(i, pageOf(i)), dashStep{"op": "wait", "tab": i, "contains": e.iss.AuthorizeURL})
		}
		held := b.add(dashCookies())
		b.add(dashClear("hold"))
		for i := range 17 {
			if dashFlowCode() {
				// Seventeen redemptions from one address: no faster than its pace.
				b.add(dashStep{"op": "pause", "ms": 1100})
			}
			b.add(dashClick(i, "button"), dashWaitTab(i, pageOf(i)))
		}
		jar := b.add(dashCookies())
		reqs := b.add(dashRequests())
		r := e.scene(t, engine, true, b.s...)
		if r.Steps[2]["kept"] != true {
			t.Fatalf("the engine did not keep %s", other)
		}
		n := 0
		for _, c := range dashJarOf(t, r.Steps[held]) {
			if strings.HasPrefix(c.Name, dashLoginPrefix) && c.Name != other {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%d login cookies after the seventeenth login, want 1", n)
		}
		final := dashJarOf(t, r.Steps[jar])
		e.checkSession(t, final, e.host(e.A))
		if !slices.ContainsFunc(final, func(c dashJar) bool { return c.Name == other }) {
			t.Errorf("%s was cleared", other)
		}
		c := dashLogins(dashReqsOf(t, r.Steps[reqs]))
		for i := range 16 {
			if c[i] != 2 {
				t.Errorf("tab %d: %d login requests, want 2 (one retry)", i, c[i])
			}
		}
		if c[16] != 1 {
			t.Errorf("tab 16: %d login requests, want 1", c[16])
		}
	})

	// A browser that keeps no login cookie: one retry, then the page that
	// names the cookie, 7 and 2 requests, and nothing after it.
	retryMark := ".1." + base64.RawURLEncoding.EncodeToString([]byte(dashPage+"?tab=a"))
	t.Run("cookie_refused", func(t *testing.T) {
		defer e.explain(t, time.Now())
		e.iss.SetSubject(t, dashOwnerA)
		var b dashScript
		b.add(dashGoto(e.away()), dashHold(), dashGoto(page), dashWaitHas(e.iss.AuthorizeURL),
			dashClear(dashLoginPrefix), dashClick(0, "button"), dashWaitHas(retryMark),
			dashClear(dashLoginPrefix), dashClick(0, "button"),
			dashStep{"op": "wait", "contains": "https://" + e.host(e.A) + "/-/auth/session?at=", "text": "did not keep"})
		text := b.add(dashText())
		before := b.add(dashRequests())
		b.add(dashClear("hold"), dashStep{"op": "pause", "ms": 5000})
		after := b.add(dashRequests())
		r := e.scene(t, engine, true, b.s...)
		if !strings.Contains(dashStr(r.Steps[text]), "did not keep the sign-in cookie") {
			t.Errorf("the final page: %q", dashStr(r.Steps[text]))
		}
		rs := dashReqsOf(t, r.Steps[before])
		if d, a := e.count(rs); d != 7 || a != 2 {
			t.Errorf("%d and %d requests, want 7 and 2", d, a)
		}
		for _, q := range dashReqsOf(t, r.Steps[after]) {
			t.Errorf("a request after the final page: %s", q)
		}
	})
	// The cookie expires while the attempt waits at the issuer: one retry,
	// then the page; 8 and 2 requests.
	t.Run("cookie_expired_at_the_issuer", func(t *testing.T) {
		defer e.explain(t, time.Now())
		e.iss.SetSubject(t, dashOwnerA)
		var b dashScript
		b.add(dashGoto(e.away()), dashHold(), dashGoto(page), dashWaitHas(e.iss.AuthorizeURL),
			dashClear(dashLoginPrefix), dashClear("hold"), dashClick(0, "button"), dashWait(page), dashSecure(0))
		jar := b.add(dashCookies())
		reqs := b.add(dashRequests())
		r := e.scene(t, engine, true, b.s...)
		e.checkSession(t, dashJarOf(t, r.Steps[jar]), e.host(e.A))
		if d, a := e.count(dashReqsOf(t, r.Steps[reqs])); d != 8 || a != 2 {
			t.Errorf("%d and %d requests, want 8 and 2", d, a)
		}
	})

	// The session cookie not presented: after a valid sign-in it is removed
	// from the jar and the page reloaded. Within the minute the engine sends
	// the session page's address as Referer again and the answer is the
	// refusal page; after 61 s (once: Chromium, the unlisted name) the reload
	// goes to sign-in and ends on the page.
	t.Run("session_not_presented", func(t *testing.T) {
		defer e.explain(t, time.Now())
		e.iss.SetSubject(t, dashOwnerA)
		var b dashScript
		b.add(dashGoto(page), dashWait(page), dashClear(dashSessionName), dashStep{"op": "reload"},
			dashStep{"op": "wait", "url": page, "text": "did not send back"})
		reload := b.add(dashRequests())
		b.add(dashStep{"op": "pause", "ms": 3000})
		quiet := b.add(dashRequests())
		late := engine == "chromium" && !e.listed
		var kind int
		if !late {
			t.Log("the reload after the minute is not waited for here: once, in Chromium on a studio domain off the list")
		}
		if late {
			b.add(dashStep{"op": "pause", "ms": 61000}, dashStep{"op": "reload"}, dashWait(page))
			kind = b.add(dashStep{"op": "eval", "expr": "document.contentType"})
		}
		r := e.scene(t, engine, true, b.s...)
		rs := dashReqsOf(t, r.Steps[reload])
		i := len(rs) - 1
		for i >= 0 && (rs[i].Method != "GET" || rs[i].URL != page || rs[i].ResourceType != "document") {
			i--
		}
		if i < 0 {
			t.Errorf("no reload of the page in %v", rs)
		} else {
			t.Logf("FACT %s: the reload within the minute sent Referer %q", engine, rs[i].Referer)
		}
		for _, q := range dashReqsOf(t, r.Steps[quiet]) {
			if q.ResourceType == "document" {
				t.Errorf("a navigation after the refusal page: %s", q)
			}
		}
		if late && dashStr(r.Steps[kind]) != "image/svg+xml" {
			t.Errorf("after the minute the reload ended on %q, want the page", dashStr(r.Steps[kind]))
		}
	})

	// Return paths from another site. Shut out, each landing on /: the
	// gateway's own endpoints and API routes, plain or by dot segments, a path
	// with a raw space, a path ending in an encoded space. Kept: an encoded
	// space inside a segment, ending on that path as written.
	// Each attempt is held at the issuer, where the state's return path is
	// read: what the login took. The kept ones are then completed and end on
	// their path as written; the session end's own check of a hand-made state
	// is the client's (dashSignInByClient). After every link the session of A
	// is still in place.
	t.Run("return_paths", func(t *testing.T) {
		defer e.explain(t, time.Now())
		e.iss.SetSubject(t, dashOwnerA)
		host := "https://" + e.host(e.A)
		refused := []string{"/-/auth/logout", "/x/../-/auth/logout", "/./-/auth/logout", "/%2E/-/auth/logout",
			"/x/%2e%2e/api/v1/projects?reveal=true", "/API/v1/x", "/%61pi/x", "/api /x", "/api ", "/api%20", "/-%20", "//x", `/\x`}
		kept := []string{"/api%20/x", "/-%20/auth/login", dashPage + "?q=1#frag"}
		var b dashScript
		b.add(dashGoto(page), dashWait(page), dashGoto(e.away()), dashHold())
		held := func(v string) int {
			b.add(dashGoto(e.away()), dashNav(host+"/-/auth/login?return="+url.QueryEscape(v)), dashWaitHas(e.iss.AuthorizeURL))
			return b.add(dashStep{"op": "eval", "expr": `(() => { const p = document.forms[0].state.value.split(".")[4]; return atob(p.replace(/-/g, "+").replace(/_/g, "/")); })()`})
		}
		at, end := map[string]int{}, map[string]int{}
		for _, v := range refused {
			at[v] = held(v)
		}
		for _, v := range kept {
			at[v] = held(v)
			b.add(dashClick(0, "button"), dashWaitHas(host+strings.SplitN(v, "#", 2)[0]))
			end[v] = b.add(dashStep{"op": "eval", "expr": "location.pathname + location.search"})
		}
		jar := b.add(dashCookies())
		reqs := b.add(dashRequests())
		r := e.scene(t, engine, true, b.s...)
		for _, v := range refused {
			if got := dashStr(r.Steps[at[v]]); got != "/" {
				t.Errorf("return %q: the state holds %q, want /", v, got)
			}
		}
		for _, v := range kept {
			if got := dashStr(r.Steps[at[v]]); got != v {
				t.Errorf("return %q: the state holds %q", v, got)
			}
			if got, want := dashStr(r.Steps[end[v]]), strings.SplitN(v, "#", 2)[0]; got != want {
				t.Errorf("return %q ended on %q, want %q", v, got, want)
			}
		}
		e.checkSession(t, dashJarOf(t, r.Steps[jar]), e.host(e.A))
		// Documents only: a page that did load sends its own API calls.
		for _, q := range dashReqsOf(t, r.Steps[reqs]) {
			if dashForbiddenLanding(e.host(e.A), q.URL, q.ResourceType) {
				t.Errorf("a navigation reached %s", dashShort(q.URL))
			}
		}
	})

	// Login CSRF: another principal's valid token and state, posted from
	// another site to the session endpoint and to the callback, never yield
	// that principal's session: the binding fails, and the one retry signs
	// the browser in as its own principal on the state's path.
	t.Run("login_csrf", func(t *testing.T) {
		dashImplicitOnly(t)
		defer e.explain(t, time.Now())
		e.iss.SetSubject(t, dashOwnerA)
		var b dashScript
		at := map[string]int{}
		for _, to := range []string{"https://" + e.host(e.A) + "/-/auth/session?at=" + strconv.FormatInt(time.Now().Unix(), 10), "https://" + e.signIn + "/-/auth/callback"} {
			tok, state := dashForeignAttempt(t, e, dashOwnerB)
			b.add(dashGoto(e.away()), dashPost(to, [][2]string{{"id_token", tok}, {"state", state}, {"browser", dashBrowserID}}), dashWait(page))
			at[to] = b.add(dashCookies())
			b.add(dashClear(dashSessionName))
		}
		r := e.scene(t, engine, true, b.s...)
		for to, i := range at {
			if sub := e.checkSession(t, dashJarOf(t, r.Steps[i]), e.host(e.A)); sub != dashOwnerA {
				t.Errorf("posted to %s: the session is %q's, want %q's", to, sub, dashOwnerA)
			}
		}
	})

	// A token and state posted again after their sign-in never complete: the
	// binding fails and the browser ends signed in by a new attempt of its own.
	t.Run("token_posted_twice", func(t *testing.T) {
		dashImplicitOnly(t)
		defer e.explain(t, time.Now())
		e.iss.SetSubject(t, dashOwnerA)
		var b dashScript
		b.add(dashGoto(e.away()), dashHold(), dashGoto(page), dashWaitHas(e.iss.AuthorizeURL),
			dashStep{"op": "eval", "expr": `localStorage.setItem("f", JSON.stringify([document.forms[0].id_token.value, document.forms[0].state.value])), true`},
			dashClick(0, "button"), dashWait(page), dashGoto(e.away()), dashClear("hold"), dashRequests(),
			dashStep{"op": "eval", "expr": `(() => { const [t, s] = JSON.parse(localStorage.getItem("f")); const f = document.createElement("form"); f.method = "post"; f.action = ` +
				dashJS("https://"+e.signIn+"/-/auth/callback") + `; for (const [k, v] of [["id_token", t], ["state", s]]) { const i = document.createElement("input"); i.type = "hidden"; i.name = k; i.value = v; f.append(i); } document.body.append(f); setTimeout(() => f.submit(), 0); return true; })()`},
			dashWait(page))
		jar := b.add(dashCookies())
		reqs := b.add(dashRequests())
		r := e.scene(t, engine, true, b.s...)
		e.checkSession(t, dashJarOf(t, r.Steps[jar]), e.host(e.A))
		if n := dashLogins(dashReqsOf(t, r.Steps[reqs]))[0]; n != 1 {
			t.Errorf("the second post led to %d login requests, want 1 (a new attempt)", n)
		}
	})

	// The signed-out page states what the node made of a log-out only on the
	// proof the log-out's own chain carries: an outcome the gateway signed,
	// for this browser. Reached any other way — a log-out without a session,
	// a direct visit, a link with flags of its own or a proof made up — it says
	// only that this page's session is ended. A real log-out by a member ends
	// on the sentence that it is recorded. (Not recorded yet:
	// log_out_daemon_down; not recorded at all: log_out_not_a_member.)
	t.Run("signed_out_page", func(t *testing.T) {
		defer e.explain(t, time.Now())
		e.iss.SetSubject(t, logOutSub)
		so := "https://" + e.signIn + "/-/auth/signed-out"
		var b dashScript
		b.add(dashGoto("https://"+e.host(e.A)+"/-/auth/logout"), dashWait(so+"?ended=0"), dashSecure(0))
		const noSession = "(a log-out without a session)"
		texts := map[string]int{noSession: b.add(dashText())}
		jars := map[string]int{}
		for _, q := range []string{"", "?more=1", "?pending=1", "?ended=1", "?more=1&pending=1", "?o=x", "?o=a&o=b", "?x=1"} {
			b.add(dashGoto(so+q), dashWait(so+q))
			texts[q] = b.add(dashText())
			jars[q] = b.add(dashCookies())
		}
		// A session of the sign-in host and its Log out. After the visits
		// above the issuer is asked to authenticate again: its page waits for
		// its button.
		b.add(dashGoto(e.picker()), dashWaitHas(e.iss.AuthorizeURL), dashClick(0, "button"), dashWait(e.picker()),
			dashClick(0, `a[href="/-/auth/logout"]`), dashWaitHas(so+"?o="))
		recorded := b.add(dashText())
		recordedJar := b.add(dashCookies())
		r := e.scene(t, engine, true, b.s...)
		for q, i := range texts {
			txt := dashStr(r.Steps[i])
			if !strings.Contains(txt, dashTextEnded) || dashClaims(txt) != "" {
				t.Errorf("signed-out%s: %q, want only that this page's session is ended", q, txt)
			}
			if strings.Contains(txt, "x=1") || strings.Contains(txt, "more=") || strings.Contains(txt, "pending=") {
				t.Errorf("signed-out%s renders its query: %q", q, txt)
			}
		}
		for _, i := range jars {
			dashNoSession(t, dashJarOf(t, r.Steps[i]))
		}
		if txt := dashStr(r.Steps[recorded]); dashClaims(txt) != dashTextSignedOut || strings.Contains(txt, dashTextEnded) {
			t.Errorf("after a member's log-out: %q, want that the sessions are ended on the server, recorded", txt)
		}
		dashNoSession(t, dashJarOf(t, r.Steps[recordedJar]))
	})

	// A person who is a member of no project signs in on the sign-in host and
	// logs out: the node records nothing, and the page says so — that a copy
	// of the session cookie keeps working. It does: the copy of the picker's
	// session taken before the log-out still opens the picker.
	t.Run("log_out_not_a_member", func(t *testing.T) {
		dashPaceFull()
		defer e.explain(t, time.Now())
		e.iss.SetSubject(t, dashNobody)
		t.Cleanup(func() { e.iss.SetSubject(t, dashOwnerA) })
		var b dashScript
		b.add(dashGoto(e.picker()), dashStep{"op": "wait", "url": e.picker(), "text": "No project is shared with"}, dashSecure(0))
		jar := b.add(dashCookies())
		b.add(dashClick(0, `a[href="/-/auth/logout"]`), dashWaitHas("https://"+e.signIn+"/-/auth/signed-out?o="))
		out := b.add(dashText())
		r := e.scene(t, engine, true, b.s...)
		if txt := dashStr(r.Steps[out]); dashClaims(txt) != dashTextRefused {
			t.Errorf("a non-member's log-out: %q, want that the node did not record it", txt)
		}
		if st := e.replay(t, e.copyOf(dashJarOf(t, r.Steps[jar]), e.signIn), e.signIn); st != http.StatusOK {
			t.Errorf("a non-member's picker session copied before the log-out: %d, want 200 (the page says a copy keeps working)", st)
		}
	})
}

// dashForeignAttempt is a login on A made by the test's own client for sub,
// as an attacker makes one: its token and state, and no cookie for the
// browser.
func dashForeignAttempt(t *testing.T, e *dashEnv, sub string) (tok, state string) {
	t.Helper()
	_, loc := dashLogin(t, e.A, "/supabase-logo.svg?tab=a")
	tok, err := dashIDToken(e.iss.Priv, e.iss.KID, e.iss.Iss, sub, loc.Query().Get("nonce"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return tok, loc.Query().Get("state")
}

// dashLogin starts an attempt on ref's origin with return path ret: the
// attempt's cookie and the redirect to the issuer.
func dashLogin(t testing.TB, ref, ret string) (*http.Cookie, *url.URL) {
	t.Helper()
	c := dash(t, ref)
	r := dashDo(t, c.H1, "GET", c.Origin+"/-/auth/login?return="+url.QueryEscape(ret), "", "Accept", "text/html")
	loc, err := r.Location()
	if r.StatusCode != http.StatusFound || err != nil || !strings.HasPrefix(loc.String(), issuer(t).AuthorizeURL+"?") {
		t.Fatalf("login on %s: %s", ref, describe(r))
	}
	for _, k := range r.Cookies() {
		if strings.HasPrefix(k.Name, dashLoginPrefix) {
			return k, loc
		}
	}
	t.Fatalf("login on %s set no login cookie", ref)
	return nil, nil
}

// dashLogOutThree: a member of three projects signs in on the sign-in host and
// on each project, then logs out — from a page of a project origin, then
// from the picker; either chain leaves no session and no login cookie.
//
// Each log-out ends its sessions on the server: a copy of every cookie the
// browser held, taken before the log-out, is refused afterwards on every
// project host and on the picker. Control: right before the log-out the
// browser's own request with the same cookies was served there. Between the
// two log-outs the browser drops its id cookie, so the second round's
// sessions carry another browser id and the second log-out does not end the
// first round's: what refuses the first copy is the log-out begun on a
// project host, and the second copy the one begun on the sign-in host.
// The same person signed in from a second browser (the suite's own client,
// its own browser id) on the same hosts stays signed in through both; after
// supapace dashboard revoke it is refused too.
func dashLogOutThree(t *testing.T, e *dashEnv, engine, C string) {
	defer e.explain(t, time.Now())
	hosts := []string{e.signIn, e.host(e.A), e.host(e.B), e.host(C)}
	other := map[string]*http.Cookie{}
	for _, h := range hosts {
		ref := strings.TrimSuffix(h, "."+e.S)
		if h == e.signIn {
			ref = "_"
		}
		other[h] = signIn(t, ref, dashThree)
	}
	dashPaceFull() // the second browser's sign-ins came from this address too
	e.iss.SetSubject(t, dashThree)
	so := "https://" + e.signIn + "/-/auth/signed-out"
	var b dashScript
	second := e.page(e.B, "?tab=second")
	// Each round asks for the page with a query of its own: the public file
	// is cacheable, and a navigation the engine answers from its cache
	// reaches no gateway.
	// Each host's own request with the cookies the copy takes next: served
	// (the control of the copy's refusal after the log-out). On a project
	// host a request of its page to the API path the copy asks for; on the
	// sign-in host the picker itself, which its page's policy keeps from
	// fetching: its title is the picker's only on a session it accepted.
	served := map[string][]int{}
	all := func(round string) int {
		b.add(dashGoto(e.picker()), dashWait(e.picker()))
		served[e.signIn] = append(served[e.signIn], b.add(dashStep{"op": "eval", "expr": "document.title"}))
		for _, ref := range []string{e.A, e.B, C} {
			b.add(dashGoto(e.page(ref, "?round="+round)), dashWait(e.page(ref, "?round="+round)), dashSecure(0))
			served[e.host(ref)] = append(served[e.host(ref)], b.add(dashStep{"op": "eval", "fetch": map[string]any{"url": "/api/get-utc-time"}}))
		}
		return b.add(dashCookies())
	}
	in1 := all("1")
	// The attempt Back may start is held at the issuer, where its return path
	// is read: Back after log-out asks the gateway again — the log-out
	// cleared the host's cache — and is sent to sign in.
	// The hold is set from a second tab once A's page is shown, so that the
	// tab's history is A's page, then the log-out.
	b.add(dashGoto(e.page(e.A, "?round=out")), dashWait(e.page(e.A, "?round=out")),
		dashStep{"op": "newTab"}, dashGotoTab(1, e.away()), dashStep{"op": "setCookie", "tab": 1, "name": "hold", "cookie": "hold=1; Path=/; Secure"},
		// A second tab open on B during the log-out.
		dashStep{"op": "newTab"}, dashGotoTab(2, second), dashWaitTab(2, second),
		dashNav("/-/auth/logout"), dashWaitHas(so+"?o="))
	out1 := b.add(dashCookies())
	b.add(dashClear(dashBrowserName)) // the next sign-in gives this browser a new id
	b.add(dashStep{"op": "eval", "expr": "setTimeout(() => history.back(), 0), true"})
	// WebKit does not honour the cache clearing on Back: it shows the page it
	// kept (recorded; the end-user walk carries that engine).
	back := -1
	if engine == "webkit" {
		b.add(dashStep{"op": "pause", "ms": 3000})
		back = b.add(dashStep{"op": "eval", "expr": "location.href"})
	} else {
		b.add(dashWaitHas(e.iss.AuthorizeURL))
		back = b.add(dashStep{"op": "eval", "expr": `(() => { const p = document.forms[0].state.value.split(".")[4]; return atob(p.replace(/-/g, "+").replace(/_/g, "/")); })()`})
	}
	b.add(dashGoto(e.away()), dashClear("hold"))
	// The second tab's next request: B's session is gone, and its sign-in asks
	// the issuer for an authentication no older than the log-out — the
	// issuer's session is older, so its page waits for its button, and nothing
	// signs the tab back in meanwhile.
	b.add(dashStep{"op": "reload", "tab": 2}, dashStep{"op": "wait", "tab": 2, "contains": e.iss.AuthorizeURL}, dashStep{"op": "pause", "ms": 2000})
	asked := b.add(dashStep{"op": "eval", "tab": 2, "expr": "location.href"})
	secondJar := b.add(dashCookies())
	b.add(dashClick(2, "button"), dashWaitTab(2, second))
	// That one authentication serves every other host the log-out ended: the
	// sign-in host, A and C sign in again without the issuer's page waiting.
	in2 := all("2")
	b.add(dashGoto(e.picker()), dashWait(e.picker()), dashClick(0, `a[href="/-/auth/logout"]`), dashWaitHas(so+"?o="))
	out2 := b.add(dashCookies())
	reqs := b.add(dashRequests())
	r := e.scene(t, engine, true, b.s...)
	for _, i := range []int{in1, in2} {
		for _, h := range []string{e.signIn, e.host(e.A), e.host(e.B), e.host(C)} {
			e.checkSession(t, dashJarOf(t, r.Steps[i]), h)
		}
	}
	if u, err := url.Parse(dashStr(r.Steps[asked])); err != nil || u.Query().Has("prompt") || !dashMaxAge(u.Query().Get("max_age"), 1, 300) {
		t.Errorf("the second tab's sign-in after the log-out did not ask for an authentication since: %s", dashShort(dashStr(r.Steps[asked])))
	}
	for _, c := range dashJarOf(t, r.Steps[secondJar]) {
		if c.Name == dashSessionName && strings.TrimPrefix(c.Domain, ".") == e.host(e.B) {
			t.Errorf("the second tab was signed in again without the issuer's page")
		}
	}
	if engine == "webkit" {
		t.Logf("FACT webkit: Back after log-out ends at %s", dashShort(dashStr(r.Steps[back])))
	} else if got := dashStr(r.Steps[back]); got != dashPage+"?round=out" {
		t.Errorf("Back after log-out: the attempt returns to %q, want %q", got, dashPage+"?round=out")
	}
	for _, i := range []int{out1, out2} {
		dashNoSession(t, dashJarOf(t, r.Steps[i]))
		e.noLeftovers(t, dashJarOf(t, r.Steps[i]))
	}
	hops := 0
	for _, q := range dashReqsOf(t, r.Steps[reqs]) {
		if u, _ := url.Parse(q.URL); u != nil && u.Path == "/-/auth/logout" && u.Query().Has("t") {
			hops++
		}
	}
	if hops != 5 { // B and C from A; A, B and C from the picker
		t.Errorf("%d ticket hops, want 5", hops)
	}

	for h, is := range served {
		for _, i := range is {
			if st, _ := r.Steps[i]["status"].(float64); st != http.StatusOK && dashStr(r.Steps[i]) != "Projects" {
				t.Errorf("control: the browser's own request on %s before a log-out: %v, want 200 (the picker: its title)", h, r.Steps[i])
			}
		}
	}
	jar1, jar2 := dashJarOf(t, r.Steps[in1]), dashJarOf(t, r.Steps[in2])
	if b1, b2 := dashBid(t, jar1, hosts), dashBid(t, jar2, hosts); b1 == "" || b1 == b2 {
		t.Fatalf("the two rounds' browser ids: %q and %q, want two (the browser dropped its id cookie between them)", b1, b2)
	}
	e.refusedAll(t, "after the log-out begun on a project host", jar1, hosts)
	e.refusedAll(t, "after the log-out begun on the sign-in host", jar2, hosts)

	// The second browser: untouched by either log-out; refused after revoke.
	for _, h := range hosts {
		if st := e.replay(t, []*http.Cookie{other[h]}, h); st != http.StatusOK {
			t.Errorf("the same person's session in another browser, on %s after both log-outs: %d, want 200", h, st)
		}
	}
	if out, code := cli(t, "dashboard", "revoke", e.iss.Iss, dashThree); code != 0 {
		t.Fatalf("dashboard revoke: exit %d: %s", code, brief(out))
	}
	for _, h := range hosts {
		for deadline := time.Now().Add(pushBound); ; time.Sleep(100 * time.Millisecond) {
			st := e.replay(t, []*http.Cookie{other[h]}, h)
			if st == http.StatusUnauthorized {
				break
			}
			if time.Now().After(deadline) {
				t.Errorf("control: the other browser's session on %s after dashboard revoke: %d, want 401 within %v", h, st, pushBound)
				break
			}
		}
	}
	time.Sleep(1100 * time.Millisecond) // the next engine's sessions are of a later second than the revocation
}

// dashSignInByClient: what the test's own client shows better than an
// engine — the flow of a browser that keeps no session cookie, counted; the
// Referer rule's edges; the posts' refusals; the return path at the session
// end; the log-out ticket's refusals.
func dashSignInByClient(t *testing.T, e *dashEnv) {
	page := e.page(e.A, "?tab=a")
	A := dash(t, e.A)
	si := dash(t, "_")
	nav := []string{"Accept", "text/html"}
	cross := []string{"Sec-Fetch-Site", "cross-site", "Origin", "null"}
	noLocation := func(what string, r *http.Response, status int) {
		t.Helper()
		if r.StatusCode != status || r.Header.Get("Location") != "" || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/html") {
			t.Errorf("%s: %s, Location %q; want the %d page and no Location", what, describe(r), r.Header.Get("Location"), status)
		}
	}

	t.Run("session_cookie_not_kept_five_and_one", func(t *testing.T) {
		dashImplicitOnly(t)
		e.iss.SetSubject(t, dashOwnerA)
		docs, auth := 0, 0
		r := dashDo(t, A.H1, "GET", page, "", nav...)
		docs++
		loc, err := r.Location()
		if r.StatusCode != http.StatusFound || err != nil || loc.Path != "/-/auth/login" {
			t.Fatalf("the page without a session: %s", describe(r))
		}
		r = dashDo(t, A.H1, "GET", loc.String(), "", nav...)
		docs++
		var login *http.Cookie
		for _, k := range r.Cookies() {
			if strings.HasPrefix(k.Name, dashLoginPrefix) {
				login = k
			}
		}
		az, _ := r.Location()
		if login == nil || az == nil || !strings.HasPrefix(az.String(), e.iss.AuthorizeURL+"?") {
			t.Fatalf("the login: %s", describe(r))
		}
		// The issuer stand-in's own page, as a browser receives it.
		form := dashIssuerForm(t, e, az.String())
		auth++
		r = dashDo(t, si.H1, "POST", si.Origin+"/-/auth/callback", form.Encode(), cross...)
		docs++
		m := regexp.MustCompile(`action="(https://[^"]+)"`).FindStringSubmatch(string(bodyOf(r)))
		if r.StatusCode != http.StatusOK || m == nil {
			t.Fatalf("the callback: %s", describe(r))
		}
		session := strings.ReplaceAll(m[1], "&amp;", "&")
		relayed := url.Values{"id_token": form["id_token"], "state": form["state"], "browser": {dashBrowserID}}.Encode()
		r = dashDo(t, dash(t, e.A, login).H1, "POST", session, relayed, cross...)
		docs++
		if r.StatusCode != http.StatusOK || !slices.ContainsFunc(r.Cookies(), func(k *http.Cookie) bool { return k.Name == dashSessionName && k.Value != "" }) {
			t.Fatalf("the session post: %s", describe(r))
		}
		// The browser keeps no session cookie: the session page's navigation
		// arrives without it, with the session page's address as Referer.
		r = dashDo(t, A.H1, "GET", page, "", "Accept", "text/html", "Referer", session)
		docs++
		if r.StatusCode != http.StatusUnauthorized || !strings.Contains(string(bodyOf(r)), "did not send back the session cookie") || r.Header.Get("Location") != "" {
			t.Errorf("the navigation without the session cookie: %s", describe(r))
		}
		if docs != 5 || auth != 1 {
			t.Errorf("%d and %d requests, want 5 and 1", docs, auth)
		}
		// The Referer's at missing, malformed, with a sign or leading zero,
		// in the future or too old: the redirect to sign-in.
		now := time.Now().Unix()
		base := "https://" + e.host(e.A) + "/-/auth/session"
		for _, ref := range []string{base, base + "?at=", base + "?at=x", base + "?at=+" + strconv.FormatInt(now, 10),
			base + "?at=0" + strconv.FormatInt(now, 10), base + "?at=" + strconv.FormatInt(now+30, 10),
			base + "?at=" + strconv.FormatInt(now-120, 10), base + "?at=" + strconv.FormatInt(now, 10) + "&x=1",
			"https://" + e.host(e.B) + "/-/auth/session?at=" + strconv.FormatInt(now, 10)} {
			r := dashDo(t, A.H1, "GET", page, "", "Accept", "text/html", "Referer", ref)
			if loc, err := r.Location(); r.StatusCode != http.StatusFound || err != nil || loc.Path != "/-/auth/login" {
				t.Errorf("Referer %q: %s, want the redirect to sign-in", ref, describe(r))
			}
		}
	})

	t.Run("the_posts_refuse", func(t *testing.T) {
		dashImplicitOnly(t)
		for _, path := range []struct{ c *dashClient }{{si}, {A}} {
			end := "/-/auth/callback"
			if path.c == A {
				end = "/-/auth/session"
			}
			for _, m := range []string{"GET", "HEAD", "PUT"} {
				r := dashDo(t, path.c.H1, m, path.c.Origin+end+"#id_token=x", "", cross...)
				if m == "HEAD" {
					if r.StatusCode != http.StatusMethodNotAllowed || r.Header.Get("Location") != "" {
						t.Errorf("HEAD %s: %s", end, describe(r))
					}
					continue
				}
				noLocation(m+" "+end, r, http.StatusMethodNotAllowed)
			}
		}
		_, loc := dashLogin(t, e.A, "/x")
		tok, _ := dashIDToken(e.iss.Priv, e.iss.KID, e.iss.Iss, dashOwnerA, loc.Query().Get("nonce"), time.Now())
		state := loc.Query().Get("state")
		bState := strings.Replace(state, "v1."+e.A+".", "v1."+strings.Repeat("z", len(e.A))+".", 1)
		for name, form := range map[string]string{
			"error":           url.Values{"id_token": {tok}, "state": {state}, "error": {"access_denied"}}.Encode(),
			"no token":        url.Values{"state": {state}}.Encode(),
			"state twice":     url.Values{"id_token": {tok}, "state": {state, state}}.Encode(),
			"unknown target":  url.Values{"id_token": {tok}, "state": {bState}}.Encode(),
			"malformed state": url.Values{"id_token": {tok}, "state": {"v1.x"}}.Encode(),
		} {
			noLocation("the relay, "+name, dashDo(t, si.H1, "POST", si.Origin+"/-/auth/callback", form, cross...), http.StatusBadRequest)
		}
		// It relays a post with further fields, without them.
		r := dashDo(t, si.H1, "POST", si.Origin+"/-/auth/callback", url.Values{"id_token": {tok}, "state": {state}, "session_state": {"marker-field"}}.Encode(), cross...)
		if r.StatusCode != http.StatusOK || strings.Contains(string(bodyOf(r)), "marker-field") {
			t.Errorf("the relay with a further field: %s", describe(r))
		}
	})

	t.Run("the_session_endpoint_refuses", func(t *testing.T) {
		dashImplicitOnly(t)
		post := func(login *http.Cookie, tok, state string) *http.Response {
			return dashDo(t, dash(t, e.A, login).H1, "POST", A.Origin+"/-/auth/session",
				url.Values{"id_token": {tok}, "state": {state}, "browser": {dashBrowserID}}.Encode(), cross...)
		}
		claims := func(nonce string, edit func(map[string]any)) string {
			now := time.Now().Unix()
			c := map[string]any{"iss": e.iss.Iss, "aud": dashClientID, "sub": dashOwnerA, "nonce": nonce, "iat": now, "exp": now + 300}
			edit(c)
			tok, err := jwtx.Sign(e.iss.Priv, e.iss.KID, c)
			if err != nil {
				t.Fatal(err)
			}
			return tok
		}
		for name, edit := range map[string]func(map[string]any){
			"wrong audience": func(c map[string]any) { c["aud"] = "another" },
			"wrong issuer":   func(c map[string]any) { c["iss"] = "https://another.example" },
			"expired":        func(c map[string]any) { c["exp"] = time.Now().Unix() - 600; c["iat"] = time.Now().Unix() - 900 },
		} {
			login, loc := dashLogin(t, e.A, "/x")
			noLocation(name, post(login, claims(loc.Query().Get("nonce"), edit), loc.Query().Get("state")), http.StatusUnauthorized)
		}
		// An unknown key id.
		login, loc := dashLogin(t, e.A, "/x")
		other, kid, _, err := dashNewIssuer()
		if err != nil {
			t.Fatal(err)
		}
		tok, _ := dashIDToken(other, kid, e.iss.Iss, dashOwnerA, loc.Query().Get("nonce"), time.Now())
		noLocation("an unknown kid", post(login, tok, loc.Query().Get("state")), http.StatusUnauthorized)
		// A state whose target is another host.
		login, _ = dashLogin(t, e.A, "/x")
		_, bloc := dashLogin(t, e.B, "/x")
		tok, _ = dashIDToken(e.iss.Priv, e.iss.KID, e.iss.Iss, dashOwnerA, bloc.Query().Get("nonce"), time.Now())
		noLocation("B's state on A", post(login, tok, bloc.Query().Get("state")), http.StatusBadRequest)
		// A wrong nonce: the retry page with n 0, the final page with n 1.
		for _, n := range []string{"0", "1"} {
			login, loc := dashLogin(t, e.A, "/x")
			state := loc.Query().Get("state")
			if n == "1" {
				parts := strings.Split(state, ".")
				parts[3] = "1"
				state = strings.Join(parts, ".")
			}
			tok, _ := dashIDToken(e.iss.Priv, e.iss.KID, e.iss.Iss, dashOwnerA, "not-the-nonce", time.Now())
			r := post(login, tok, state)
			if n == "0" {
				if r.StatusCode != http.StatusOK || !strings.Contains(string(bodyOf(r)), "retry=1") || r.Header.Get("Location") != "" {
					t.Errorf("a wrong nonce, n 0: %s, want the retry page", describe(r))
				}
			} else {
				noLocation("a wrong nonce, n 1", r, http.StatusUnauthorized)
			}
		}
		// The return path is validated again at the session end: a state made
		// by hand with a path the login would not take ends on /.
		for _, bad := range []string{"//x", "/api/x", "/-/auth/logout", "/a b", "/api%20"} {
			login, loc := dashLogin(t, e.A, "/x")
			parts := strings.Split(loc.Query().Get("state"), ".")
			parts[4] = base64.RawURLEncoding.EncodeToString([]byte(bad))
			tok, _ := dashIDToken(e.iss.Priv, e.iss.KID, e.iss.Iss, dashOwnerA, loc.Query().Get("nonce"), time.Now())
			r := post(login, tok, strings.Join(parts, "."))
			if r.StatusCode != http.StatusOK || !strings.Contains(string(bodyOf(r)), `id="next" href="/"`) {
				t.Errorf("a state with the path %q: %s, want the session page to /", bad, describe(r))
			}
		}
	})

	// After a log-out (the marker its hops set, sent here by hand) the login
	// asks the issuer to authenticate again, and the session endpoint takes
	// only a token that says when that was: none, or one from before the
	// log-out, is refused; a fresh one signs in and clears the marker.
	t.Run("after_a_log_out", func(t *testing.T) {
		dashImplicitOnly(t)
		logout := time.Now().Unix() - 60
		mark := &http.Cookie{Name: "__Host-sp-reauth", Value: strconv.FormatInt(logout, 10)}
		for name, authTime := range map[string]int64{"no auth_time": 0, "before the log-out": logout - 120, "fresh": time.Now().Unix()} {
			c := dash(t, e.A, mark)
			r := dashDo(t, c.H1, "GET", c.Origin+"/-/auth/login?return=%2F", "", nav...)
			loc, err := r.Location()
			if err != nil || loc.Query().Has("prompt") || !dashMaxAge(loc.Query().Get("max_age"), 61, 71) {
				t.Fatalf("%s: the login after a log-out: %s", name, describe(r))
			}
			var login *http.Cookie
			for _, k := range r.Cookies() {
				if strings.HasPrefix(k.Name, dashLoginPrefix) {
					login = k
				}
			}
			now := time.Now().Unix()
			claims := map[string]any{"iss": e.iss.Iss, "aud": dashClientID, "sub": dashOwnerA, "nonce": loc.Query().Get("nonce"), "iat": now, "exp": now + 300}
			if authTime != 0 {
				claims["auth_time"] = authTime
			}
			tok, err := jwtx.Sign(e.iss.Priv, e.iss.KID, claims)
			if err != nil {
				t.Fatal(err)
			}
			r = dashDo(t, dash(t, e.A, login, mark).H1, "POST", A.Origin+"/-/auth/session",
				url.Values{"id_token": {tok}, "state": {loc.Query().Get("state")}, "browser": {dashBrowserID}}.Encode(), cross...)
			signedIn := slices.ContainsFunc(r.Cookies(), func(k *http.Cookie) bool { return k.Name == dashSessionName && k.Value != "" })
			cleared := slices.ContainsFunc(r.Cookies(), func(k *http.Cookie) bool { return k.Name == mark.Name && k.MaxAge < 0 })
			if fresh := name == "fresh"; signedIn != fresh || cleared != fresh || !fresh && r.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s: %s, signed in %v, marker cleared %v", name, describe(r), signedIn, cleared)
			}
		}
	})

	// The code flow by the test's own client, on a run that registers the
	// issuer with it: every hop of a sign-in — the node's daemon redeeming the
	// stand-in's code at its token endpoint over TLS — and the refusals that
	// only a whole node shows.
	t.Run("code_flow", func(t *testing.T) {
		if !dashFlowCode() {
			t.Skip("this run registers the issuer with the implicit flow")
		}
		signedIn := func(r *http.Response) bool {
			return slices.ContainsFunc(r.Cookies(), func(k *http.Cookie) bool { return k.Name == dashSessionName && k.Value != "" })
		}
		dashPaceFull() // nine redemptions follow, each judged by its own answer
		a := dashBegin(t, e.A)
		q := a.Loc.Query()
		if q.Get("response_type") != "code" || q.Get("response_mode") != "query" || q.Get("code_challenge_method") != "S256" ||
			len(q.Get("code_challenge")) != 43 || q.Get("nonce") == "" || !strings.HasPrefix(q.Get("state"), "c1."+e.A+".") {
			t.Fatalf("the login's request to the issuer: %v", q)
		}
		_, code := a.answer(t, dashOwnerA, "")
		relay := a.callback(t, "code", code)
		// The relay sets one cookie, the browser id's, and no other.
		if cs, body := relay.Cookies(), string(bodyOf(relay)); relay.StatusCode != http.StatusOK || len(cs) != 1 || cs[0].Name != dashBrowserName ||
			!strings.Contains(body, `name="code"`) || !strings.Contains(body, `name="browser"`) || strings.Contains(body, "id_token") {
			t.Fatalf("the callback: %s", describe(relay))
		}
		// Without the attempt's cookie the code is not redeemed: no session,
		// and the code is still good for the browser that holds the cookie.
		if r := a.session(t, "code", code); signedIn(r) {
			t.Fatalf("a code without its attempt's cookie signed in: %s", describe(r))
		}
		if r := a.session(t, "code", code, a.Login); !signedIn(r) {
			t.Fatalf("the code with its attempt's cookie: %s (the daemon redeems it at the stand-in's token endpoint)", describe(r))
		}
		// Presented again: refused, by the gateway, before anything is asked.
		if r := a.session(t, "code", code, a.Login); r.StatusCode != http.StatusUnauthorized || signedIn(r) {
			t.Errorf("the code a second time: %s, want 401 and no session", describe(r))
		}
		// Another attempt's code under this attempt's state and cookie: the
		// verifier is this attempt's, and the stand-in refuses it.
		other, mine := dashBegin(t, e.A), dashBegin(t, e.A)
		_, stolen := other.answer(t, dashOwnerB, "")
		if r := mine.session(t, "code", stolen, mine.Login); r.StatusCode != http.StatusUnauthorized || signedIn(r) {
			t.Errorf("another attempt's code: %s, want 401 and no session", describe(r))
		}
		if r := other.session(t, "code", stolen, other.Login); signedIn(r) {
			t.Errorf("a code that was presented elsewhere still signed in: %s", describe(r))
		}
		// An ID token where the code flow's endpoints stand is not read:
		// neither at the session endpoint nor posted to the callback.
		d := dashBegin(t, e.A)
		tok, err := dashIDToken(e.iss.Priv, e.iss.KID, e.iss.Iss, dashOwnerA, d.Loc.Query().Get("nonce"), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if r := d.session(t, "id_token", tok, d.Login); r.StatusCode != http.StatusBadRequest || signedIn(r) {
			t.Errorf("an ID token at the session endpoint: %s, want 400 and no session", describe(r))
		}
		if r := dashDo(t, si.H1, "POST", si.Origin+"/-/auth/callback", url.Values{"id_token": {tok}, "state": {d.Loc.Query().Get("state")}}.Encode(), cross...); r.StatusCode == http.StatusOK {
			t.Errorf("an ID token posted to the callback: %s, want a refusal", describe(r))
		}
		// The issuer's error, and a state of the implicit flow, at the callback.
		state := d.Loc.Query().Get("state")
		for name, query := range map[string]string{
			"the issuer's error":        url.Values{"error": {"access_denied"}, "state": {state}}.Encode(),
			"no code":                   url.Values{"state": {state}}.Encode(),
			"the implicit flow's state": url.Values{"code": {"x"}, "state": {"v1" + state[2:]}}.Encode(),
		} {
			noLocation("the callback, "+name, dashDo(t, si.H1, "GET", si.Origin+"/-/auth/callback?"+query, "", dashCrossNav...), http.StatusBadRequest)
		}
		// After a log-out the login asks for a new authentication, and the
		// token the daemon redeems must say when that was.
		logout := time.Now().Unix() - 60
		mark := &http.Cookie{Name: "__Host-sp-reauth", Value: strconv.FormatInt(logout, 10)}
		for name, authTime := range map[string]string{"no auth_time": "0", "before the log-out": strconv.FormatInt(logout-120, 10), "fresh": ""} {
			at := dashBegin(t, e.A, mark)
			if !dashMaxAge(at.Loc.Query().Get("max_age"), 61, 71) {
				t.Fatalf("%s: the login after a log-out: max_age %q", name, at.Loc.Query().Get("max_age"))
			}
			var extra []string
			if authTime != "" {
				extra = []string{"stub_auth_time", authTime}
			}
			_, code := at.answer(t, dashOwnerA, "", extra...)
			r := at.session(t, "code", code, at.Login, mark)
			cleared := slices.ContainsFunc(r.Cookies(), func(k *http.Cookie) bool { return k.Name == mark.Name && k.MaxAge < 0 })
			if fresh := name == "fresh"; signedIn(r) != fresh || cleared != fresh || !fresh && r.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s: %s, signed in %v, marker cleared %v", name, describe(r), signedIn(r), cleared)
			}
		}
	})

	t.Run("the_ticket_refuses", func(t *testing.T) {
		for name, u := range map[string]string{
			"a ticket that does not verify": A.Origin + "/-/auth/logout?t=not-a-ticket",
			"t twice":                       A.Origin + "/-/auth/logout?t=a&t=b",
			"t on the sign-in host":         si.Origin + "/-/auth/logout?t=a",
			"a query that does not parse":   A.Origin + "/-/auth/logout?t=%zz",
		} {
			noLocation(name, dashDo(t, A.H1, "GET", u, "", nav...), http.StatusBadRequest)
		}
	})
}

// dashIssuerForm fetches the issuer stand-in's authorisation page as a
// browser would and returns the fields its form posts.
func dashIssuerForm(t testing.TB, _ *dashEnv, authorize string) url.Values {
	t.Helper()
	return dashIssuerPage(t, authorize)
}

// ───────── cross-site requests ─────────

func TestDash15_CrossSite_Browser(t *testing.T) {
	e := dashBrowserEnv(t)
	dashMemberRun(t, e.A, dashThree, dashcfg.RoleOwner)
	dashMemberRun(t, e.B, dashThree, dashcfg.RoleDeveloper)
	apiGet := "/api/get-utc-time"
	apiPost := "/api/platform/pg-meta/" + e.A + "/query"
	aOrigin := "https://" + e.host(e.A)
	for _, engine := range dashEngines {
		t.Run(engine, func(t *testing.T) {
			defer e.explain(t, time.Now())
			e.iss.SetSubject(t, dashThree)
			since := time.Now()
			fetch := func(u string, init map[string]any) dashStep {
				return dashStep{"op": "eval", "fetch": map[string]any{"url": u, "init": init}}
			}
			post := map[string]any{"method": "POST", "headers": map[string]string{"Content-Type": "application/json"}, "body": `{"query":"select 1"}`}
			var b dashScript
			b.add(dashGoto(e.page(e.B, "")), dashWait(e.page(e.B, "")), dashSecure(0),
				dashGoto(e.page(e.A, "")), dashWait(e.page(e.A, "")), dashSecure(0))
			// Control: the same requests from A's own origin are served.
			c0 := b.add(dashClock())
			ctlGet := b.add(fetch(apiGet, map[string]any{}))
			ctlPost := b.add(fetch(apiPost, post))
			b.add(dashNav(aOrigin+apiGet), dashWait(aOrigin+apiGet), dashStep{"op": "pause", "ms": 300}) // and a navigation to the API GET
			c1 := b.add(dashClock())
			// From B's origin, a sibling: A's API refuses the GET and the POST.
			b.add(dashGoto(e.page(e.B, "")), dashWait(e.page(e.B, "")))
			s0 := b.add(dashClock())
			// The answers carry Cross-Origin-Resource-Policy: the engine does
			// not hand them to the page, which sees a network error; what the
			// gateway answered is its access line.
			sibling := func(u, method string) dashStep {
				return dashStep{"op": "eval", "expr": "fetch(" + dashJS(u) + `, {mode: "no-cors", credentials: "include", method: ` + dashJS(method) +
					`, body: ` + map[string]string{"GET": "undefined", "POST": `"select 1"`}[method] + `}).then(r => r.type + " " + r.status, e => "refused: " + e.name)`}
			}
			sg := b.add(sibling(aOrigin+apiGet, "GET"))
			sp := b.add(sibling(aOrigin+apiPost, "POST"))
			b.add(dashStep{"op": "pause", "ms": 300})
			s1 := b.add(dashClock())
			// A top-level navigation to an API GET is refused: off the list
			// it arrives with the cookie and is answered 403; on it, without
			// the cookie, it is sent to sign in, and the attempt — held at the
			// issuer — returns to /, never to the API route.
			b.add(dashRequests())
			if e.listed {
				b.add(dashGoto(e.away()), dashHold(), dashGoto(e.page(e.B, "")), dashWait(e.page(e.B, "")))
			}
			n0 := b.add(dashClock())
			b.add(dashNav(aOrigin + apiGet))
			navPath := -1
			if e.listed {
				b.add(dashWaitHas(e.iss.AuthorizeURL))
				navPath = b.add(dashStep{"op": "eval", "expr": `(() => { const p = document.forms[0].state.value.split(".")[4]; return atob(p.replace(/-/g, "+").replace(/_/g, "/")); })()`})
				b.add(dashGoto(e.away()), dashClear("hold"))
			} else {
				b.add(dashWait(aOrigin+apiGet), dashStep{"op": "pause", "ms": 300})
			}
			n1 := b.add(dashClock())
			navReqs := b.add(dashRequests())
			// A navigation to a page is served; so is one to a path whose
			// first segment ends in an encoded space, which is a page, not an
			// API path.
			b.add(dashGoto(e.page(e.B, "")), dashWait(e.page(e.B, "")), dashNav(e.page(e.A, "?from=b")), dashWait(e.page(e.A, "?from=b")))
			pageKind := b.add(dashStep{"op": "eval", "expr": "document.contentType"})
			b.add(dashGoto(e.page(e.B, "")), dashWait(e.page(e.B, "")))
			p0 := b.add(dashClock())
			b.add(dashNav(aOrigin+"/api%20/x"), dashWait(aOrigin+"/api%20/x"), dashStep{"op": "pause", "ms": 300})
			p1 := b.add(dashClock())
			r := e.scene(t, engine, true, b.s...)

			if st := r.Steps[ctlGet]["status"]; st != float64(200) {
				t.Errorf("control: A's own GET %s: %v", apiGet, st)
			}
			if st := r.Steps[ctlPost]["status"]; st != float64(200) {
				t.Errorf("control: A's own POST %s: %v", apiPost, st)
			}
			lines := dashAccess(t, since, e.A)
			if st := dashWithin(lines, "GET", apiGet, r.Steps[c0]["value"], r.Steps[c1]["value"]); !slices.Equal(st, []int{200, 200}) {
				t.Errorf("control: the access lines of A's own GET and navigation: %v", st)
			}
			t.Logf("FACT %s: a sibling's GET reads %q, its POST %q", engine, dashStr(r.Steps[sg]), dashStr(r.Steps[sp]))
			refusal := http.StatusForbidden // same-site: the cookie arrives, the same-origin rule refuses
			if e.listed {
				refusal = http.StatusUnauthorized // cross-site: no Strict cookie
			}
			for _, m := range [][2]string{{"GET", apiGet}, {"POST", apiPost}} {
				if st := dashWithin(lines, m[0], m[1], r.Steps[s0]["value"], r.Steps[s1]["value"]); !slices.Equal(st, []int{refusal}) {
					t.Errorf("a sibling's %s %s: access lines %v, want [%d]", m[0], m[1], st, refusal)
				}
			}
			// The refusal is the gateway's own: nothing of a sibling's was
			// forwarded, whatever upstream would have answered.
			for _, a := range lines {
				theirs := a.Method == "GET" && a.Path == apiGet || a.Method == "POST" && a.Path == apiPost
				if theirs && a.between(r.Steps[s0]["value"], r.Steps[s1]["value"]) && a.MS != 0 {
					t.Errorf("a sibling's %s %s was forwarded (%d ms): status %d", a.Method, a.Path, a.MS, a.Status)
				}
			}
			nav := dashWithin(lines, "GET", apiGet, r.Steps[n0]["value"], r.Steps[n1]["value"])
			if !e.listed && !slices.Equal(nav, []int{http.StatusForbidden}) {
				t.Errorf("a sibling's navigation to %s: access lines %v, want [403]", apiGet, nav)
			}
			if e.listed {
				rs := dashReqsOf(t, r.Steps[navReqs])
				i := slices.IndexFunc(rs, func(q dashReq) bool { return q.URL == aOrigin+apiGet })
				if !slices.Equal(nav, []int{http.StatusFound}) || i < 0 || i+1 >= len(rs) || !strings.HasPrefix(rs[i+1].URL, aOrigin+"/-/auth/login") {
					t.Errorf("the navigation to %s from another site: access lines %v, requests %v", apiGet, nav, rs)
				}
				if got := dashStr(r.Steps[navPath]); got != "/" {
					t.Errorf("the navigation to %s from another site returns to %q, want /", apiGet, got)
				}
			}
			if dashStr(r.Steps[pageKind]) != "image/svg+xml" {
				t.Errorf("a sibling's navigation to a page ended on %q, want the page", dashStr(r.Steps[pageKind]))
			}
			spaced := 0
			for _, a := range lines {
				if !a.between(r.Steps[p0]["value"], r.Steps[p1]["value"]) || !strings.HasSuffix(a.Path, "/x") {
					continue
				}
				spaced++
				if a.Status == http.StatusForbidden || a.Status == http.StatusUnauthorized {
					t.Errorf("the encoded-space path was judged as an API path: %+v", a)
				}
			}
			if spaced == 0 {
				t.Errorf("no access line of the encoded-space path: nothing was judged")
			}
		})
	}

	// With the gateway's rule bypassed: upstream's guard refuses a write a
	// browser sent from another origin and serves a read — what it does not
	// cover is recorded.
	t.Run("upstream_guard_bypassed", func(t *testing.T) {
		c := bypassGateway(t)
		var f struct{ Node string }
		b, err := os.ReadFile(dashcfg.PathsFor(paths).DashboardFile())
		if err != nil || json.Unmarshal(b, &f) != nil || f.Node == "" {
			t.Fatalf("the dashboard file's node: %v", err)
		}
		send := func(method, path, body string, h ...string) int {
			tok, err := dashAssert(dashNodeKey(t), dashtok.Assertion{Node: f.Node, Iss: e.iss.Iss, Sub: dashOwnerA, Ref: e.A, Role: dashcfg.RoleOwner}, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequest(method, "http://"+e.host(e.A)+path, strings.NewReader(body))
			req.Host = e.host(e.A)
			for k, v := range map[string]string{"X-Forwarded-Host": e.host(e.A), "X-Forwarded-Proto": "https", "X-Supapace-Assertion": tok, "Content-Type": "application/json"} {
				req.Header.Set(k, v)
			}
			for i := 0; i+1 < len(h); i += 2 {
				req.Header.Set(h[i], h[i+1])
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("%s %s to Studio: %v", method, path, err)
			}
			resp.Body.Close()
			return resp.StatusCode
		}
		q := `{"query":"select 1"}`
		sib := []string{"Sec-Fetch-Site", "same-site", "Origin", "https://" + e.host(e.B)}
		if st := send("POST", apiPost, q, "Sec-Fetch-Site", "same-origin", "Origin", aOrigin); st != http.StatusOK {
			t.Fatalf("control: a same-origin POST to Studio: %d", st)
		}
		if st := send("POST", apiPost, q, sib...); st < 400 {
			t.Errorf("upstream's guard served a sibling's POST: %d", st)
		}
		if st := send("POST", apiPost, q, "Origin", "https://"+e.host(e.B)); st < 400 {
			t.Errorf("upstream's guard served a POST with a foreign Origin and no Sec-Fetch-Site: %d", st)
		}
		get := send("GET", apiGet, "", sib...)
		bare := send("POST", apiPost, q)
		t.Logf("FACT upstream's guard alone: a sibling's GET %d; a POST with neither header %d — not covered", get, bare)
		if get != http.StatusOK {
			t.Errorf("a sibling's GET with the gateway bypassed: %d, recorded as served by the design", get)
		}
	})
}

// ───────── cross-site requests: what needs no engine ─────────

func TestDash15_CrossSite(t *testing.T) {
	S := needDash(t)
	A, _ := fixtureAB(t)
	gatewayHasIssuer(t, A.Ref)
	set := map[string]string{"X-Content-Type-Options": "nosniff", "Cross-Origin-Opener-Policy": "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin", "Referrer-Policy": "same-origin", "Strict-Transport-Security": "max-age=31536000"}
	exactlyOne := func(what string, r *http.Response) {
		t.Helper()
		for k, v := range set {
			if got := r.Header.Values(k); len(got) != 1 || got[0] != v {
				t.Errorf("%s: %s %q, want exactly %q", what, k, got, v)
			}
		}
		if got := r.Header.Values("Content-Security-Policy"); len(got) != 1 || strings.Contains(got[0], "sandbox") {
			t.Errorf("%s: Content-Security-Policy %q, want one, without sandbox", what, got)
		}
		for k := range r.Header {
			if strings.HasPrefix(k, "Access-Control-") {
				t.Errorf("%s: %s", what, k)
			}
		}
	}
	session := signIn(t, A.Ref, dashOwnerA)
	a := dash(t, A.Ref, session)

	// A dashboard host: an API answer, a page answer and a refusal.
	api := dashDo(t, a.H1, "GET", a.Origin+"/api/get-utc-time", "", "Accept-Encoding", "gzip, br")
	exactlyOne("an API answer", api)
	if api.StatusCode != http.StatusOK || api.Header.Get("Cache-Control") != "no-store" || api.Header.Get("Content-Encoding") != "" {
		t.Errorf("an API answer: %s, Cache-Control %q, Content-Encoding %q; want no-store, uncompressed", describe(api), api.Header.Get("Cache-Control"), api.Header.Get("Content-Encoding"))
	}
	file := dashDo(t, a.H1, "GET", a.Origin+dashPage, "", "Accept-Encoding", "gzip, br")
	exactlyOne("a public file", file)
	if file.StatusCode != http.StatusOK || file.Header.Get("Content-Encoding") == "" {
		t.Errorf("a public file: %s, Content-Encoding %q; want compressed", describe(file), file.Header.Get("Content-Encoding"))
	}
	missing := dashDo(t, a.H1, "GET", a.Origin+"/assets/reach-none.js", "")
	exactlyOne("a missing asset", missing)
	if missing.StatusCode == http.StatusOK || missing.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("a missing asset: %s, Cache-Control %q", describe(missing), missing.Header.Get("Cache-Control"))
	}
	// An HTML page of Studio is no-store, so that Back after log-out brings
	// none back from the cache; the public file (control) keeps Studio's caching.
	html := dashDo(t, a.H1, "GET", a.Origin+"/project/"+A.Ref, "", "Accept", "text/html")
	if got := html.Header.Values("Cache-Control"); !slices.Equal(got, []string{"no-store"}) {
		t.Errorf("an HTML page of Studio: status %d, Content-Type %q, Cache-Control %q; want no-store", html.StatusCode, html.Header.Get("Content-Type"), got)
	}
	if cc := file.Header.Get("Cache-Control"); cc == "no-store" {
		t.Errorf("the public file: Cache-Control %q, want Studio's own (none at this pin)", cc)
	}
	// Log-out asks the browser to drop its cache of the host.
	out := dashDo(t, dash(t, A.Ref, signIn(t, A.Ref, dashOwnerA)).H1, "GET", a.Origin+"/-/auth/logout", "", "Accept", "text/html")
	if got := out.Header.Values("Clear-Site-Data"); out.StatusCode != http.StatusFound || !slices.Equal(got, []string{`"cache"`}) {
		t.Errorf("log-out: %d, Clear-Site-Data %q", out.StatusCode, got)
	}
	exactlyOne("a refusal", dashDo(t, dash(t, A.Ref).H1, "GET", a.Origin+"/api/get-utc-time", ""))
	twice := dashDo(t, dash(t, A.Ref, session, session).H1, "GET", a.Origin+"/api/get-utc-time", "")
	if twice.StatusCode != http.StatusUnauthorized {
		t.Errorf("the session cookie twice: %s, want 401", describe(twice))
	}

	// The studio domain's redirect, and redirects of /-/auth/.
	redirect := dashDo(t, dash(t, A.Ref).H1, "GET", "https://"+S+"/", "")
	exactlyOne("the studio domain's redirect", redirect)
	if redirect.StatusCode != http.StatusFound || redirect.Header.Get("Location") != "https://sign-in."+S+"/" || len(redirect.Cookies()) != 0 {
		t.Errorf("the studio domain: %s, Location %q, cookies %d", describe(redirect), redirect.Header.Get("Location"), len(redirect.Cookies()))
	}
	login := dashDo(t, dash(t, A.Ref).H1, "GET", a.Origin+"/-/auth/login?return=%2F", "", "Accept", "text/html")
	exactlyOne("the login's redirect", login)

	// The gateway's pages: the relay's form-action is the one origin it posts
	// to, every other page's is 'none'; the sign-in host's answers carry
	// Origin-Agent-Cluster; a display name of markup renders as text.
	si := dash(t, "_")
	name := "<b>reach-name</b>"
	// One sign-in on the sign-in host in the run's flow, for a principal
	// whose display name is markup and whose token states no e-mail (the
	// page names a person by the e-mail first).
	dashWithoutEmail(t, dashOwnerA)
	relay, sess := dashDrive(t, "_", dashOwnerA, name)
	exactlyOne("the relay page", relay)
	if csp := relay.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action "+si.Origin) || relay.Header.Get("Origin-Agent-Cluster") != "?1" {
		t.Errorf("the relay page: policy %q, Origin-Agent-Cluster %q", csp, relay.Header.Get("Origin-Agent-Cluster"))
	}
	var picked *http.Cookie
	for _, k := range sess.Cookies() {
		if k.Name == dashSessionName {
			picked = k
		}
	}
	if picked == nil {
		t.Fatalf("the sign-in host's session post: %s", describe(sess))
	}
	picker := dashDo(t, dash(t, "_", picked).H1, "GET", si.Origin+"/", "", "Accept", "text/html")
	for what, r := range map[string]*http.Response{"the session page": sess, "the picker": picker} {
		exactlyOne(what, r)
		if csp := r.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'none'") || r.Header.Get("Origin-Agent-Cluster") != "?1" || r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: policy %q, Origin-Agent-Cluster %q, Cache-Control %q", what, csp, r.Header.Get("Origin-Agent-Cluster"), r.Header.Get("Cache-Control"))
		}
	}
	if body := string(bodyOf(picker)); strings.Contains(body, name) || !strings.Contains(body, "&lt;b&gt;reach-name&lt;/b&gt;") {
		t.Errorf("the picker does not show the display name as text")
	}

	// A project host still carries the sandbox header.
	proj := gatewayDo(t, A, "GET", "/rest/v1/", http.Header{"Apikey": {A.AnonKey}}, nil)
	if got := proj.Header.Values("Content-Security-Policy"); len(got) != 1 || got[0] != "sandbox" {
		t.Errorf("a project host's answer: Content-Security-Policy %q, want sandbox", got)
	}
}

func dashJarNames(jar []dashJar) string {
	var s []string
	for _, c := range jar {
		s = append(s, c.Name+"@"+c.Domain)
	}
	return strings.Join(s, " ")
}

// dashMaxAge: s is a max_age of lo to hi seconds.
func dashMaxAge(s string, lo, hi int64) bool {
	n, err := strconv.ParseInt(s, 10, 64)
	return err == nil && n >= lo && n <= hi
}
