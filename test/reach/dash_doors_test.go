//go:build reach && dash

package reach

// The dashboard's ways into a project's API: the temporary token, the
// browser door, the platform address, and the features a service that is
// off switches off. Everything is done on the scratch project, whose keys
// may be rotated.

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

// tempToken asks Studio's temporary key route of ref as session's member,
// with the lifetime and claims the Realtime inspector asks; it returns the
// status and, on 200, the key.
func tempToken(t testing.TB, ref string, session *http.Cookie) (int, string) {
	t.Helper()
	c := dash(t, ref, session)
	q := url.Values{"authorization_exp": {"3600"}, "claims": {`{"role":"service_role"}`}}.Encode()
	resp := dashDo(t, c.H1, "POST", c.Origin+"/api/platform/projects/"+ref+"/api-keys/temporary?"+q, "")
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, ""
	}
	var a struct {
		APIKey string `json:"api_key"`
	}
	if err := json.Unmarshal(bodyOf(resp), &a); err != nil || a.APIKey == "" {
		t.Fatalf("the temporary key of %s: %v", ref, err)
	}
	return resp.StatusCode, a.APIKey
}

// tokenClaims are a token's claims, unverified (the gateway verifies).
func tokenClaims(t testing.TB, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatal("the temporary key is not a token")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	var m map[string]any
	if err != nil || json.Unmarshal(b, &m) != nil {
		t.Fatal("the temporary key's claims do not read")
	}
	return m
}

// dashWS opens a WebSocket for target on ref's dashboard host with session's
// cookie and the headers a page's socket carries, kv replacing them.
func dashWS(t testing.TB, ref string, session *http.Cookie, target string, kv ...string) (*http.Response, *wsConn) {
	t.Helper()
	e := gatewayAt(t)
	host := ref + "." + needDash(t)
	conf := &tls.Config{ServerName: host, RootCAs: e.roots, MinVersion: tls.VersionTLS12}
	tr := &http.Transport{TLSClientConfig: conf, DisableKeepAlives: true, DialContext: dialer(netip.Addr{}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: httpTimeout}
	defer tr.CloseIdleConnections()
	key := make([]byte, 16)
	rand.Read(key)
	h := http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}, "Sec-Websocket-Version": {"13"},
		"Sec-Websocket-Key": {base64.StdEncoding.EncodeToString(key)}, "Origin": {"https://" + host},
		"Sec-Fetch-Dest": {"websocket"}, "Sec-Fetch-Mode": {"websocket"}, "Sec-Fetch-Site": {"same-origin"}}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			h.Del(kv[i]) // a header the engine does not send
			continue
		}
		h.Set(kv[i], kv[i+1])
	}
	req := newRequest(t, host, "GET", target, h, nil)
	req.URL.Host = e.addr.String()
	req.AddCookie(session)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("upgrade %s on %s: %s", pathOnly(target), host, errText(err))
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		buffer(resp)
		return resp, nil
	}
	rw, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatal("a 101 without a writable body")
	}
	t.Cleanup(func() { rw.Close() })
	return resp, &wsConn{rw: rw, br: bufio.NewReader(rw)}
}

// fromStudio sends one request to the gateway's platform address from
// Studio's network namespace, with TLS name host, and returns the status and
// the refusal's code; status 0 is no answer.
func fromStudio(t testing.TB, host, method, target string, h http.Header) (int, string) {
	t.Helper()
	pid, _ := containerPid(t, dashcfg.StudioName)
	return platformDo(t, pid, host, method, target, h)
}

// platformDo is fromStudio from pid's network namespace.
func platformDo(t testing.TB, pid int, host, method, target string, h http.Header) (int, string) {
	t.Helper()
	gw := netip.AddrPortFrom(netip.MustParseAddr(nodeConf(t).GatewayIP), 8443)
	var c net.Conn
	var derr error
	if err := inNetns(pid, func() { c, derr = net.DialTimeout("tcp", gw.String(), 5*time.Second) }); err != nil {
		t.Fatal(err)
	}
	if derr != nil {
		return 0, derr.Error()
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{ServerName: host, RootCAs: gatewayAt(t).roots, MinVersion: tls.VersionTLS12})
	tc.SetDeadline(time.Now().Add(20 * time.Second))
	req := newRequest(t, host, method, target, h, nil)
	req.Close = true
	if err := req.Write(tc); err != nil {
		return 0, err.Error()
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	var b struct{ Code string }
	json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&b)
	return resp.StatusCode, b.Code
}

// overrides is the overrides route's answer on ref's origin for session.
func overrides(t testing.TB, ref string, session *http.Cookie) (disabled, off []string) {
	t.Helper()
	c := dash(t, ref, session)
	resp := dashDo(t, c.H1, "GET", c.Origin+"/api/enabled-features-overrides", "")
	var a struct {
		Disabled []string `json:"disabled_features"`
		Off      []string `json:"services_off"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(bodyOf(resp), &a) != nil {
		t.Fatalf("the overrides of %s: %s", ref, describe(resp))
	}
	return a.Disabled, a.Off
}

// tokenLines counts the daemon log's lines of tokens issued for ref to sub
// since offset, and fails when one holds any of secrets.
func tokenLines(t testing.TB, offset int64, ref, sub string, secrets ...string) int {
	t.Helper()
	n := 0
	for _, line := range strings.Split(logSince(t, offset), "\n") {
		for _, s := range secrets {
			if s != "" && strings.Contains(line, s) {
				t.Fatal("the daemon's log holds a token")
			}
		}
		if strings.Contains(line, "dashboard token issued") && strings.Contains(line, ref) &&
			(strings.Contains(line, " sub="+sub+" ") || strings.Contains(line, `"sub":"`+sub+`"`)) {
			n++
		}
	}
	return n
}

// TestReach86_DashboardDoors: the temporary token (owner and developer, 300
// s, of the page's project only, audited, refused to read_only and to a
// member demoted or removed since signing in, worthless after a rotation),
// the platform address (Studio's address and the project classes only),
// the overrides of a service that is off, and the browser door to Realtime
// (needs a node started with SVC=1). Each refusal with its control.
func TestReach86_DashboardDoors(t *testing.T) {
	needDash(t)
	_, B := fixtureAB(t)
	S := scratchServed(t)
	owner := memberOn(t, S.Ref, "reach-owner-86", dashcfg.RoleOwner)
	dev := memberOn(t, S.Ref, "reach-developer-86", dashcfg.RoleDeveloper)
	dev2 := memberOn(t, S.Ref, "reach-developer-86b", dashcfg.RoleDeveloper)
	ro := memberOn(t, S.Ref, "reach-ro-86", dashcfg.RoleReadOnly)

	// Every service off: the overrides say so, and no token is issued (a plain 409).
	t.Run("overrides", func(t *testing.T) {
		for who, s := range map[string]*http.Cookie{"owner": owner, "read_only": ro} {
			disabled, off := overrides(t, S.Ref, s)
			if !slices.Equal(off, []string{"storage", "realtime", "functions", "auth"}) {
				t.Errorf("%s: services off %v", who, off)
			}
			for _, f := range []string{"project_storage:all", "realtime:all", "project_edge_function:all"} {
				if !slices.Contains(disabled, f) {
					t.Errorf("%s: %s not switched off: %v", who, f, disabled)
				}
			}
		}
	})
	if code, _ := tempToken(t, S.Ref, owner); code != http.StatusConflict {
		t.Fatalf("a token with no service on: %d, want 409", code)
	}
	needSvcNode(t)
	realtimeOn(t, S)
	// The overrides follow within Studio's memory of the project's answer.
	waitFor(t, "Realtime on in the overrides", 2*time.Minute, func() bool {
		_, off := overrides(t, S.Ref, owner)
		return !slices.Contains(off, "realtime")
	})

	t.Run("token", func(t *testing.T) {
		from := logSize(t)
		var toks []string
		for who, s := range map[string]*http.Cookie{"owner": owner, "developer": dev} {
			code, tok := tempToken(t, S.Ref, s)
			if code != http.StatusOK {
				t.Fatalf("%s: %d", who, code)
			}
			c := tokenClaims(t, tok)
			iat, _ := c["iat"].(float64)
			exp, _ := c["exp"].(float64)
			if c["role"] != "service_role" || c["ref"] != S.Ref || exp-iat != 300 || time.Until(time.Unix(int64(exp), 0)) > 300*time.Second {
				t.Fatalf("%s: claims role %v ref %v lifetime %v", who, c["role"], c["ref"], exp-iat)
			}
			if code := apiStatus(t, S.Ref, tok); code != http.StatusOK {
				t.Fatalf("%s's token at its project's API: %d", who, code)
			}
			if code := apiStatus(t, B.Ref, tok); code != http.StatusUnauthorized {
				t.Fatalf("%s's token at another project's API: %d", who, code)
			}
			toks = append(toks, tok)
		}
		if code, _ := tempToken(t, S.Ref, ro); code != http.StatusForbidden {
			t.Errorf("read_only: %d, want 403", code)
		}
		// another project's route on this origin
		c := dash(t, S.Ref, owner)
		if resp := dashDo(t, c.H1, "POST", c.Origin+"/api/platform/projects/"+B.Ref+"/api-keys/temporary", ""); resp.StatusCode != http.StatusNotFound {
			t.Errorf("another project's token on this origin: %d", resp.StatusCode)
		}
		// One line for each token issued, never the token.
		if n := tokenLines(t, from, S.Ref, "reach-owner-86", toks...); n != 1 {
			t.Errorf("%d issue lines for the owner, want 1", n)
		}
		if n := tokenLines(t, from, S.Ref, "reach-developer-86", toks...); n != 1 {
			t.Errorf("%d issue lines for the developer, want 1", n)
		}
		if n := tokenLines(t, from, S.Ref, "reach-ro-86", toks...); n != 0 {
			t.Errorf("%d issue lines for read_only, want 0", n)
		}

		// The role at the time of the call: a developer demoted since signing in
		// gets none at once, and once removed none either; the other developer does.
		if _, out, code := memberCLI(t, "member", "set-role", S.Ref, "--subject", "reach-developer-86", "--role", dashcfg.RoleReadOnly); code != 0 {
			t.Fatalf("set-role: exit %d: %s", code, brief(out))
		}
		if code, _ := tempToken(t, S.Ref, dev); code != http.StatusForbidden {
			t.Errorf("a demoted developer: %d, want 403", code)
		}
		if _, out, code := memberCLI(t, "member", "remove", S.Ref, "--subject", "reach-developer-86"); code != 0 {
			t.Fatalf("member remove: exit %d: %s", code, brief(out))
		}
		if code, _ := tempToken(t, S.Ref, dev); code != http.StatusForbidden && code != http.StatusUnauthorized {
			t.Errorf("a removed developer: %d, want 401 or 403", code)
		}
		if code, _ := tempToken(t, S.Ref, dev2); code != http.StatusOK {
			t.Errorf("control, the other developer: %d", code)
		}

		// A rotation of the service key makes every token issued before it worthless.
		_, before := tempToken(t, S.Ref, owner)
		keyAnswers(t, S, before, http.StatusOK, time.Second)
		if out, code := cli(t, "project", "rotate-key", S.Ref, "--service"); code != 0 || !strings.Contains(out, `"rest":"done"`) {
			t.Fatalf("rotation: exit %d: %s", code, brief(out))
		}
		keyAnswers(t, S, before, http.StatusUnauthorized, 2*time.Second)
		code, after := tempToken(t, S.Ref, owner)
		if code != http.StatusOK {
			t.Fatalf("a token after the rotation: %d", code)
		}
		keyAnswers(t, S, after, http.StatusOK, time.Second)
	})

	t.Run("platform address", func(t *testing.T) {
		host := S.Ref + "." + nodeConf(t).Domain
		// Studio, a project host, a function's path: the project's pipeline answers (the key rule).
		if code, c := fromStudio(t, host, "POST", "/functions/v1/hello", nil); code != http.StatusUnauthorized || c != "no_apikey" {
			t.Fatalf("control, a function's path from Studio: %d %s", code, c)
		}
		anon := http.Header{"Apikey": {S.AnonKey}}
		for _, tc := range []struct{ name, host, target string }{
			{"REST", host, "/rest/v1/"},
			{"Realtime", host, "/realtime/v1/api/broadcast"},
			{"health", host, "/-/health"},
			{"a dashboard host", S.Ref + "." + needDash(t), "/project/" + S.Ref},
			{"the sign-in host", dashcfg.SignInLabel + "." + needDash(t), "/"},
		} {
			if code, c := fromStudio(t, tc.host, "GET", tc.target, anon); code != http.StatusNotFound || c != "not_found" {
				t.Errorf("%s from Studio: %d %s, want 404", tc.name, code, c)
			}
		}
		// Control: REST is served on the public listener.
		if code := apiStatus(t, S.Ref, S.AnonKey); code != http.StatusOK {
			t.Errorf("control, REST on the public listener: %d", code)
		}
		// Another container of the platform network: nothing, or the refusal of its source.
		pid, _ := containerPid(t, dashcfg.PgMeta0Name)
		if code, c := platformDo(t, pid, host, "POST", "/functions/v1/hello", nil); code != 0 && code != http.StatusForbidden {
			t.Errorf("another source: %d %s", code, c)
		} else {
			t.Logf("another source: %d %s", code, brief(c))
		}
	})

	t.Run("door", func(t *testing.T) {
		disabled, _ := overrides(t, S.Ref, owner)
		if slices.Contains(disabled, "realtime:all") {
			t.Errorf("owner: Realtime switched off while on: %v", disabled)
		}
		if disabled, _ := overrides(t, S.Ref, ro); !slices.Contains(disabled, "realtime:all") {
			t.Errorf("read_only: Realtime not switched off: %v", disabled)
		}

		_, tok := tempToken(t, S.Ref, owner)
		ws := "/realtime/v1/websocket?apikey=" + url.QueryEscape(tok) + "&log_level=info&vsn=1.0.0"
		resp, c := dashWS(t, S.Ref, owner, ws)
		if c == nil {
			t.Fatalf("the page's socket: %s", describe(resp))
		}
		s := rtRead(c)
		m := rtMark()
		s.send(t, rtJoin("inspect", "1", false, "", ""))
		if !s.wait(30*time.Second, joinOK("1")) {
			t.Fatalf("the page's join: %s", brief(s.text()))
		}
		s.send(t, `{"topic":"realtime:inspect","event":"broadcast","payload":{"type":"broadcast","event":"ev","payload":{"k":"door-`+m+`"}},"ref":"2"}`)
		if !s.wait(20*time.Second, "door-"+m) {
			t.Errorf("the page's broadcast: %s", brief(s.text()))
		}
		for _, tc := range []struct {
			name string
			kv   []string
			code int
		}{
			{"another origin", []string{"Origin", "https://" + B.Ref + "." + needDash(t)}, http.StatusForbidden},
			{"not a socket's fetch", []string{"Sec-Fetch-Mode", "cors"}, http.StatusForbidden},
		} {
			if resp, c := dashWS(t, S.Ref, owner, ws, tc.kv...); c != nil || resp.StatusCode != tc.code {
				t.Errorf("%s: %s", tc.name, describe(resp))
			}
		}
		// What engines send opens it: no fetch metadata at all, or Dest empty.
		for _, kv := range [][]string{{"Sec-Fetch-Dest", "", "Sec-Fetch-Mode", "", "Sec-Fetch-Site", ""}, {"Sec-Fetch-Dest", "empty"}} {
			if resp, c := dashWS(t, S.Ref, owner, ws, kv...); c == nil {
				t.Errorf("control %v: %s", kv, describe(resp))
			}
		}

		// Nothing else under /realtime/ passes: a client's delivery over HTTP (its token in
		// the query) is refused by the gateway and never reaches the Studio server.
		dc := dash(t, S.Ref, owner)
		since := time.Now()
		for _, tc := range [][2]string{{"POST", "/realtime/v1/api/broadcast?apikey=" + url.QueryEscape(tok) + "&vsn=2.0.0"},
			{"GET", "/realtime/v1/websocket?apikey=" + url.QueryEscape(tok)}, {"GET", "/Realtime/v1/api/broadcast"}} {
			if resp := dashDo(t, dc.H1, tc[0], dc.Origin+tc[1], `{"messages":[]}`); resp.StatusCode != http.StatusNotFound ||
				!strings.Contains(string(bodyOf(resp)), "not_found") {
				t.Errorf("%s %s on the dashboard host: %s, want 404 not_found", tc[0], strings.Split(tc[1], "?")[0], describe(resp))
			}
		}
		for _, name := range []string{dashcfg.StudioName, gatewayName} {
			out, err := exec.Command("docker", "logs", "--since", since.UTC().Format(time.RFC3339), name).CombinedOutput()
			if err != nil {
				t.Errorf("the log of %s: %v: %s", name, err, brief(string(out)))
			} else if strings.Contains(string(out), tok) || strings.Contains(string(out), "realtime/v1/api") {
				t.Errorf("the log of %s names a refused Realtime address", name)
			}
		}

		// An open door socket follows its session: a role lowered and a removal each
		// close it within 20 s (1008); another member's socket stays.
		anonWS := "/realtime/v1/websocket?apikey=" + url.QueryEscape(S.AnonKey) + "&vsn=1.0.0"
		openAs := func(c *http.Cookie) *rtSocket {
			t.Helper()
			resp, ws := dashWS(t, S.Ref, c, anonWS)
			if ws == nil {
				t.Fatalf("a door socket: %s", describe(resp))
			}
			return rtRead(ws)
		}
		other := openAs(memberOn(t, S.Ref, "reach-door-86b", dashcfg.RoleDeveloper))
		alive := func(what string) {
			t.Helper()
			mk := rtMark()
			other.send(t, rtJoin("alive"+mk, mk, false, "", ""))
			if !other.wait(20*time.Second, joinOK(mk)) {
				t.Errorf("the other member's socket after %s: %s", what, brief(other.text()))
			}
		}
		for _, change := range []struct {
			name string
			args []string
		}{
			{"role lowered", []string{"member", "set-role", S.Ref, "--subject", "reach-door-86a", "--role", dashcfg.RoleReadOnly}},
			{"removal", []string{"member", "remove", S.Ref, "--subject", "reach-door-86a"}},
		} {
			sock := openAs(memberOn(t, S.Ref, "reach-door-86a", dashcfg.RoleDeveloper))
			if _, out, code := memberCLI(t, change.args...); code != 0 {
				t.Fatalf("%s: exit %d: %s", change.name, code, brief(out))
			}
			start := time.Now()
			if !sock.closed(20 * time.Second) {
				t.Errorf("%s: the socket is still open after 20 s", change.name)
			} else {
				sock.mu.Lock()
				code := sock.code
				sock.mu.Unlock()
				t.Logf("%s: closed after %v with %d", change.name, time.Since(start).Round(100*time.Millisecond), code)
				if code != 1008 {
					t.Errorf("%s: closed with %d, want 1008", change.name, code)
				}
			}
			alive(change.name)
			if change.name == "role lowered" {
				memberCLI(t, "member", "remove", S.Ref, "--subject", "reach-door-86a")
			}
		}
		// B's session on S's host, and B's key through S's door.
		if resp, c := dashWS(t, S.Ref, memberOn(t, B.Ref, "reach-owner-86b", dashcfg.RoleOwner), ws); c != nil || resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("another project's session: %s", describe(resp))
		}
		if resp, c := dashWS(t, S.Ref, owner, "/realtime/v1/websocket?apikey="+url.QueryEscape(B.AnonKey)+"&vsn=1.0.0"); c != nil || resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("another project's key: %s", describe(resp))
		}
	})
}
