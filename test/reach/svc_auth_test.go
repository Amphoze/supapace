//go:build reach

package reach

// A project's Auth end to end on a node started with SVC=1 (and the outside
// lab, whose client stands for a mail server and an identity provider under
// the names the node gives every Auth server): the CLI's switch and
// settings, mail through the node's mailer and a project's own, the tokens
// on REST, the admin rule, OAuth, isolation, rate limiting and the
// lifecycle.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"maps"
	"math/big"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	oh "github.com/Amphoze/supapace/test/harness/outside"
)

const (
	authSite    = "https://app.sp.test"
	authAllowed = "https://allowed.sp.test"
	authPW      = "Reach-auth-pw-1"
	labClientID = "lab-client"
)

// authShowJSON is service show's auth member.
type authShowJSON struct {
	Auth *struct {
		Config       map[string]string `json:"config"`
		SecretsSet   []string          `json:"secrets_set"`
		Mailer       string            `json:"mailer"`
		Signup       string            `json:"signup"`
		Confirmation string            `json:"confirmation"`
		Applied      bool              `json:"applied"`
	} `json:"auth"`
}

func authShow(t *testing.T, ref string) (authShowJSON, string) {
	t.Helper()
	out := cliOK(t, "service", "show", ref)
	var s authShowJSON
	decode(t, "service show", out, &s)
	return s, out
}

// authApplied waits until service show says the server runs with the
// settings in force (a node mailer's change is applied at a daemon round).
func authApplied(t *testing.T, ref string) authShowJSON {
	t.Helper()
	var s authShowJSON
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(3 * time.Second) {
		if s, _ = authShow(t, ref); s.Auth != nil && s.Auth.Applied {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("Auth of %s not applied within 3 minutes: %+v", ref, s.Auth)
		}
	}
}

// authEnable is service enable REF auth with the flags given, waited for.
func authEnable(t *testing.T, ref string, flags ...string) {
	t.Helper()
	cliOK(t, append([]string{"service", "enable", ref, "auth"}, flags...)...)
}

// secretFile writes v to a 0600 file for --secret / --password-file.
func secretFile(t *testing.T, v string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(f, []byte(v+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// authLabT is the lab as the test drives it.
type authLabT struct {
	client netip.Addr
	pool   *x509.CertPool
	nodePW string
	canary string // the project mailer's password: also the canary
	secret string // the identity provider's client secret
}

// startAuthLab issues the lab's names from the node CA and starts the mail
// catcher and the identity provider at the outside client.
func startAuthLab(t *testing.T) *authLabT {
	t.Helper()
	needOutside(t)
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(time.Second) {
		if fi, err := os.Stat(filepath.Join(filepath.Dir(paths.NodeJSON()), "auth-hosts")); err == nil && fi.Size() > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no auth-hosts beside the node file within 2 minutes")
		}
	}
	domain := nodeConf(t).Domain
	certPEM, keyPEM := nodeLeaf(t, "mail."+domain, "idp."+domain)
	l := &authLabT{nodePW: "node-" + randHex(12), canary: "canary-" + randHex(12), secret: "idp-" + randHex(12)}
	l.client, _, _ = outsideLab(t)
	l.pool = x509.NewCertPool()
	l.pool.AppendCertsFromPEM([]byte(nodeCA(t)))
	outside(t, oh.Request{Probe: "authlab", Cert: certPEM, Key: keyPEM, ClientID: labClientID, ClientSecret: l.secret,
		Accounts: map[string]string{"node-mailer": l.nodePW, "project-mailer": l.canary}})
	return l
}

// nodeLeaf issues a server certificate for names from the node CA (PEM).
func nodeLeaf(t *testing.T, names ...string) (certPEM, keyPEM string) {
	t.Helper()
	ca, err := tls.LoadX509KeyPair(filepath.Join(paths.CADir(), "ca.pem"), filepath.Join(paths.CADir(), "ca.key"))
	if err != nil {
		t.Fatalf("node CA: %v", err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: serial, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca.Leaf, &k.PublicKey, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
}

// mailTo waits for a mail to addr whose link is of type typ, after the first
// skip mails; it returns the mail and the link.
func (l *authLabT) mailTo(t *testing.T, ref, addr, typ string) (oh.Mail, *url.URL) {
	t.Helper()
	host := ref + "." + nodeConf(t).Domain
	re := regexp.MustCompile(`https://` + regexp.QuoteMeta(host) + `/auth/v1/verify\?[^"'\s<>]+`)
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(2 * time.Second) {
		a := outside(t, oh.Request{Probe: "mail"})
		for i := len(a.Mail) - 1; i >= 0; i-- {
			m := a.Mail[i]
			if len(m.To) == 0 || m.To[0] != addr {
				continue
			}
			for _, raw := range re.FindAllString(mailText(m.Data), -1) {
				u, err := url.Parse(html.UnescapeString(raw))
				if err == nil && u.Query().Get("type") == typ {
					return m, u
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s mail to %s within 90 s (%d mails in all)", typ, addr, len(a.Mail))
		}
	}
}

// mailText is a mail's text with quoted-printable undone (as far as it goes).
func mailText(data string) string {
	b, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(strings.ReplaceAll(data, "\n", "\r\n"))))
	return data + "\n" + string(b)
}

func anonH(p Project) http.Header {
	return hdr("apikey", p.AnonKey, "Content-Type", "application/json")
}

func userH(p Project, tok string) http.Header {
	h := anonH(p)
	h.Set("Authorization", bearer(tok))
	return h
}

func svcH(p Project, key string) http.Header {
	return hdr("apikey", key, "Authorization", bearer(key), "Content-Type", "application/json")
}

func jsonBody(v any) []byte { b, _ := json.Marshal(v); return b }

// authCall is a request to /auth/v1 on p's host: status and decoded JSON.
func authCall(t *testing.T, p Project, method, path string, h http.Header, body any) (int, map[string]any, *http.Response) {
	t.Helper()
	var b []byte
	if body != nil {
		b = jsonBody(body)
	}
	resp := gatewayDo(t, p, method, "/auth/v1"+path, h, b)
	var m map[string]any
	json.Unmarshal(bodyOf(resp), &m)
	return resp.StatusCode, m, resp
}

// authSignIn is a password sign-in: the access and refresh tokens.
func authSignIn(t *testing.T, p Project, email, pw string) (string, string) {
	t.Helper()
	st, m, resp := authCall(t, p, "POST", "/token?grant_type=password", anonH(p), map[string]string{"email": email, "password": pw})
	if st != 200 || m["access_token"] == nil {
		t.Fatalf("sign-in of %s on %s: %s", email, p.Ref, describe(resp))
	}
	return m["access_token"].(string), m["refresh_token"].(string)
}

// jwtParts is a token's header and claims, unverified.
func jwtParts(t *testing.T, tok string) (hd, cl map[string]any) {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %d parts", len(parts))
	}
	for i, dst := range []*map[string]any{&hd, &cl} {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil || json.Unmarshal(b, dst) != nil {
			t.Fatalf("JWT part %d does not decode", i)
		}
	}
	return hd, cl
}

// follow requests a mail link's or a redirect's path on p's host, as a
// browser would: no apikey.
func follow(t *testing.T, p Project, u *url.URL) *http.Response {
	t.Helper()
	if want := p.Ref + "." + nodeConf(t).Domain; u.Host != want {
		t.Fatalf("a link to %s, want %s", u.Host, want)
	}
	return gatewayDo(t, p, "GET", u.RequestURI(), http.Header{}, nil)
}

// fragmentOf is the redirect's location and its fragment's values.
func fragmentOf(t *testing.T, resp *http.Response) (*url.URL, url.Values) {
	t.Helper()
	if resp.StatusCode != 302 && resp.StatusCode != 303 {
		t.Fatalf("want a redirect: %s", describe(resp))
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	v, _ := url.ParseQuery(loc.Fragment)
	return loc, v
}

// labGet is a browser's request to the identity provider at the outside
// client, by the name the node gives it.
func (l *authLabT) labGet(t *testing.T, u *url.URL) *http.Response {
	t.Helper()
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: u.Hostname(), RootCAs: l.pool},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", netip.AddrPortFrom(l.client, 443).String())
		}}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(u.String())
	if err != nil {
		t.Fatalf("the identity provider: %v", err)
	}
	buffer(resp)
	return resp
}

// containerAddrs is every address of a container, by network.
func containerAddrs(t *testing.T, name string) map[string]string {
	t.Helper()
	out := docker(t, "inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}", name)
	m := map[string]string{}
	for _, f := range strings.Fields(out) {
		k, v, _ := strings.Cut(f, "=")
		m[k] = v
	}
	return m
}

// TestSvcAuth_EndToEnd: Auth of a scratch project S, the fixture B as a
// second project with Auth on. Its parts run in order on the state the
// earlier ones left.
func TestSvcAuth_EndToEnd(t *testing.T) {
	needSvcNode(t)
	lab := startAuthLab(t)
	_, B := fixtureAB(t)
	S := fixtureScratch(t)
	conf := nodeConf(t)
	host := S.Ref + "." + conf.Domain
	issuer := "https://" + host + "/auth/v1"
	nodeMailer := func(set bool) {
		t.Helper()
		if !set {
			cliOK(t, "node", "smtp", "clear")
			return
		}
		cliOK(t, "node", "smtp", "set", "--host", "mail."+conf.Domain, "--port", "587", "--user", "node-mailer",
			"--password-file", secretFile(t, lab.nodePW), "--from", "noreply@"+conf.Domain, "--sender-name", "Reach Node")
	}
	nodeMailer(false)
	t.Cleanup(func() { cli(t, "node", "smtp", "clear") })

	// Each part stands on the ones before it: the first that fails ends the test.
	step := func(name string, f func(*testing.T)) {
		if !t.Run(name, f) {
			t.FailNow()
		}
	}
	var (
		u1, u2                 = "one-" + randHex(4) + "@sp.test", "two-" + randHex(4) + "@sp.test"
		id1, id2               string
		tok1, ref1, tok2, old1 string
	)

	step("a_no_mailer", func(t *testing.T) {
		authEnable(t, S.Ref)
		s, _ := authShow(t, S.Ref)
		if s.Auth == nil || s.Auth.Mailer != "none" || s.Auth.Signup != "closed" || s.Auth.Confirmation != "off" {
			t.Fatalf("service show without a mailer: %+v", s.Auth)
		}
		if st, _, resp := authCall(t, S, "GET", "/health", anonH(S), nil); st != 200 {
			t.Fatalf("/auth/v1/health: %s", describe(resp))
		}
		if st, m, _ := authCall(t, S, "GET", "/settings", http.Header{}, nil); st != 401 || m["code"] != "no_apikey" {
			t.Fatalf("/auth/v1/settings without the apikey: %d %v", st, m)
		}
		st, m, _ := authCall(t, S, "GET", "/settings", anonH(S), nil)
		if st != 200 || m["disable_signup"] != true || m["mailer_autoconfirm"] != true {
			t.Fatalf("/auth/v1/settings: %d %v", st, m)
		}
		if st, _, _ := authCall(t, S, "POST", "/signup", anonH(S), map[string]string{"email": u1, "password": authPW}); st == 200 {
			t.Fatal("a sign-up while sign-up is closed was taken")
		}
	})

	step("b_node_mailer_and_signup", func(t *testing.T) {
		nodeMailer(true)
		authEnable(t, S.Ref, "--set", "SITE_URL="+authSite, "--set", "URI_ALLOW_LIST="+authAllowed+"/**")
		s := authApplied(t, S.Ref)
		if s.Auth.Mailer != "node default" || s.Auth.Signup != "open" || s.Auth.Confirmation != "required" {
			t.Fatalf("service show with the node's mailer: %+v", s.Auth)
		}
		st, m, resp := authCall(t, S, "POST", "/signup", anonH(S), map[string]string{"email": u1, "password": authPW})
		if st != 200 || m["access_token"] != nil {
			t.Fatalf("sign-up: %s", describe(resp))
		}
		if st, m, _ = authCall(t, S, "POST", "/token?grant_type=password", anonH(S), map[string]string{"email": u1, "password": authPW}); st != 400 {
			t.Fatalf("a sign-in before the confirmation: %d %v", st, m)
		}
		mail, link := lab.mailTo(t, S.Ref, u1, "signup")
		if mail.User != "node-mailer" || mail.TLS != "starttls" || link.Path != "/auth/v1/verify" {
			t.Fatalf("the confirmation mail: account %q, %s, link %s", mail.User, mail.TLS, link.Path)
		}
		loc, frag := fragmentOf(t, follow(t, S, link))
		if !strings.HasPrefix(loc.String(), authSite) || frag.Get("access_token") == "" || frag.Get("type") != "signup" {
			t.Fatalf("the confirmation link went to %s://%s%s with type %q", loc.Scheme, loc.Host, loc.Path, frag.Get("type"))
		}
		t.Logf("RECORD the confirmation mail through the node's mailer (587, STARTTLS); its link confirmed and went to %s", authSite)
	})

	step("c_tokens", func(t *testing.T) {
		tok1, ref1 = authSignIn(t, S, u1, authPW)
		hd, cl := jwtParts(t, tok1)
		if hd["alg"] != "RS256" || cl["role"] != "authenticated" || cl["iss"] != issuer || cl["aud"] != "authenticated" {
			t.Fatalf("the access token: header %v, role %v, iss %v, aud %v", hd, cl["role"], cl["iss"], cl["aud"])
		}
		id1, _ = cl["sub"].(string)
		st, m, _ := authCall(t, S, "GET", "/.well-known/jwks.json", http.Header{}, nil)
		keys, _ := m["keys"].([]any)
		found := false
		for _, k := range keys {
			km, _ := k.(map[string]any)
			found = found || km["kid"] == hd["kid"]
			if km["d"] != nil {
				t.Error("jwks.json carries a private member")
			}
		}
		if st != 200 || !found {
			t.Fatalf("jwks.json: %d, the token's kid %v listed %v", st, hd["kid"], found)
		}
		// A second user, made by the admin API.
		st, m, resp := authCall(t, S, "POST", "/admin/users", svcH(S, S.ServiceKey), map[string]any{"email": u2, "password": authPW, "email_confirm": true})
		if st != 200 && st != 201 {
			t.Fatalf("admin create: %s", describe(resp))
		}
		id2, _ = m["id"].(string)
		tok2, _ = authSignIn(t, S, u2, authPW)
		sql := fmt.Sprintf(`create table public.reach_auth_notes (owner uuid not null, body text not null);
alter table public.reach_auth_notes enable row level security;
create policy own on public.reach_auth_notes for select to authenticated using (owner = auth.uid());
grant select on public.reach_auth_notes to authenticated;
create function public.reach_auth_whoami() returns text language sql stable as $$ select auth.uid()::text $$;
grant execute on function public.reach_auth_whoami() to authenticated;
insert into public.reach_auth_notes values ('%s', 'one'), ('%s', 'two');
notify pgrst, 'reload schema';`, id1, id2)
		if _, err := sqlAs(t, S, "postgres", sql); err != nil {
			t.Fatal(err)
		}
		var body string
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Second) {
			resp = gatewayDo(t, S, "GET", "/rest/v1/reach_auth_notes?select=body", userH(S, tok1), nil)
			if body = string(bodyOf(resp)); resp.StatusCode == 200 || time.Now().After(deadline) {
				break
			}
		}
		if body != `[{"body":"one"}]` {
			t.Fatalf("user one's rows through REST: %s", describe(resp))
		}
		resp = gatewayDo(t, S, "GET", "/rest/v1/reach_auth_notes?select=body", userH(S, tok2), nil)
		if b := string(bodyOf(resp)); b != `[{"body":"two"}]` {
			t.Fatalf("user two's rows through REST: %s", describe(resp))
		}
		resp = gatewayDo(t, S, "POST", "/rest/v1/rpc/reach_auth_whoami", userH(S, tok1), []byte("{}"))
		if b := strings.Trim(string(bodyOf(resp)), `"`); b != id1 {
			t.Fatalf("auth.uid() of user one's token: %s", describe(resp))
		}
		t.Logf("RECORD user tokens: RS256, kid in jwks.json, role authenticated, iss %s; REST rows by auth.uid() each user's own", issuer)
	})

	step("c2_functions_user_token", func(t *testing.T) {
		serviceOp(t, S.Ref, "enable")
		t.Cleanup(func() { cli(t, "service", "disable", S.Ref, "functions") })
		cliOK(t, "functions", "deploy", S.Ref, "locked", "--bundle", fnBuildBundle(t))
		h := map[string]string{"apikey": S.AnonKey, "Authorization": bearer(tok1)}
		code, body := 0, ""
		for i := 0; i < 30; i++ { // the route's new generation and the runtime's first start
			if code, body = fnCall(t, S, "/functions/v1/locked?t=hdrs", h); code != 503 && code != 404 {
				break
			}
			time.Sleep(time.Second)
		}
		if code != 200 {
			t.Fatalf("a verify_jwt function with user one's token: %d %s", code, brief(body))
		}
		if code, _ = fnCall(t, S, "/functions/v1/locked?t=hdrs", map[string]string{"apikey": S.AnonKey, "Authorization": bearer(tok1[:len(tok1)-4] + "AAAA")}); code != 401 {
			t.Errorf("a verify_jwt function with a forged user token: %d, want 401", code)
		}
	})

	step("c3_realtime_user_token", func(t *testing.T) {
		realtimeOn(t, S)
		for _, stmt := range []string{
			"create table public.reach_auth_feed(id bigserial primary key, owner uuid not null, v text)",
			"alter table public.reach_auth_feed replica identity full",
			"alter table public.reach_auth_feed enable row level security",
			"create policy own on public.reach_auth_feed for select to authenticated using (owner = auth.uid())",
			"grant select on public.reach_auth_feed to anon, authenticated",
			"alter publication supabase_realtime add table public.reach_auth_feed",
		} {
			if _, err := adminSQL(t, S, stmt); err != nil {
				t.Fatalf("%s: %v", stmt, err)
			}
		}
		changes := `,"postgres_changes":[{"event":"INSERT","schema":"public","table":"reach_auth_feed"}]`
		join := func(what, token string) *rtSocket {
			t.Helper()
			s, resp := rtOpen(t, S, S.AnonKey)
			if s == nil {
				t.Fatalf("%s: the socket: %s", what, describe(resp))
			}
			s.send(t, rtJoin("notes", "1", false, token, changes))
			return s
		}
		u := join("user one", tok1)
		// control: the same user in a token the node's own issuer signs
		ctl := join("control", S.UserToken("authenticated", map[string]any{"aud": "authenticated", "sub": id1}))
		for what, s := range map[string]*rtSocket{"user one's join": u, "control: the issuer-signed join": ctl} {
			if !s.wait(45*time.Second, joinOK("1"), "Subscribed to PostgreSQL") {
				t.Fatalf("%s: %s", what, s.text())
			}
		}
		forged := join("a forged token", tok1[:len(tok1)-4]+"AAAA")
		other := join("B's user token", B.UserToken("authenticated", map[string]any{"aud": "authenticated", "sub": id1}))
		for what, s := range map[string]*rtSocket{"a forged token": forged, "B's user token": other} {
			if !s.wait(30*time.Second, `"ref":"1","event":"phx_reply"`) && !s.closed(time.Second) {
				t.Fatalf("%s: the join was not answered: %s", what, brief(s.text()))
			}
		}
		m := rtMark()
		if _, err := adminSQL(t, S, fmt.Sprintf("insert into public.reach_auth_feed(owner, v) values ('%s', 'mine-%s'), ('%s', 'theirs-%s')", id1, m, id2, m)); err != nil {
			t.Fatal(err)
		}
		if !ctl.wait(20*time.Second, "mine-"+m) {
			t.Errorf("control: user one's row did not reach the issuer-signed join: %s", ctl.text())
		}
		if !u.wait(5*time.Second, "mine-"+m) {
			t.Errorf("user one's own new row did not reach its Auth-token join: %s", u.text())
		}
		time.Sleep(3 * time.Second)
		if strings.Contains(u.text(), "theirs-"+m) {
			t.Error("user two's new row reached user one")
		}
		for what, s := range map[string]*rtSocket{"a forged token": forged, "B's user token": other} {
			if got := s.text(); strings.Contains(got, joinOK("1")) || strings.Contains(got, "-"+m) {
				t.Errorf("%s: joined or got a row: %s", what, brief(got))
			}
		}
		for _, s := range []*rtSocket{u, ctl, forged, other} {
			s.ws.rw.Close()
		}
		t.Log("RECORD Realtime postgres_changes with user one's Auth token: its own row only; a forged token and B's token refused")
	})

	step("d_refresh_and_signout", func(t *testing.T) {
		st, m, resp := authCall(t, S, "POST", "/token?grant_type=refresh_token", anonH(S), map[string]string{"refresh_token": ref1})
		if st != 200 || m["access_token"] == nil {
			t.Fatalf("refresh: %s", describe(resp))
		}
		old1, ref1 = tok1, m["refresh_token"].(string)
		tok1 = m["access_token"].(string)
		tokOut, refOut := authSignIn(t, S, u1, authPW)
		// scope=local: the default (global) would end every session of the user, ref1's too
		if st, _, resp := authCall(t, S, "POST", "/logout?scope=local", userH(S, tokOut), nil); st != 204 {
			t.Fatalf("sign-out: %s", describe(resp))
		}
		if st, _, _ := authCall(t, S, "POST", "/token?grant_type=refresh_token", anonH(S), map[string]string{"refresh_token": refOut}); st == 200 {
			t.Fatal("a signed-out session's refresh token still refreshes")
		}
	})

	step("e_recovery_and_magic_link", func(t *testing.T) {
		if st, _, resp := authCall(t, S, "POST", "/recover", anonH(S), map[string]string{"email": u2}); st != 200 {
			t.Fatalf("recover: %s", describe(resp))
		}
		_, link := lab.mailTo(t, S.Ref, u2, "recovery")
		if _, frag := fragmentOf(t, follow(t, S, link)); frag.Get("access_token") == "" || frag.Get("type") != "recovery" {
			t.Fatalf("the recovery link: type %q", frag.Get("type"))
		}
		if st, _, resp := authCall(t, S, "POST", "/otp", anonH(S), map[string]any{"email": u1, "create_user": false}); st != 200 {
			t.Fatalf("magic link: %s", describe(resp))
		}
		_, link = lab.mailTo(t, S.Ref, u1, "magiclink")
		if _, frag := fragmentOf(t, follow(t, S, link)); frag.Get("access_token") == "" || frag.Get("type") != "magiclink" {
			t.Fatalf("the magic link: type %q", frag.Get("type"))
		}
	})

	step("f_admin_api", func(t *testing.T) {
		// Features outside the platform's table are off: MFA enrolment, phone sign-up.
		if st, _, resp := authCall(t, S, "POST", "/factors", userH(S, tok1), map[string]string{"factor_type": "totp", "friendly_name": "reach"}); st < 400 {
			t.Errorf("MFA enrolment: %s, want a refusal", describe(resp))
		}
		if st, _, resp := authCall(t, S, "POST", "/signup", anonH(S), map[string]string{"phone": "+15550100", "password": authPW}); st < 400 {
			t.Errorf("a phone sign-up: %s, want a refusal", describe(resp))
		}
		if st, _, resp := authCall(t, S, "GET", "/admin/users", svcH(S, S.ServiceKey), nil); st != 200 {
			t.Fatalf("admin with the service_role key: %s", describe(resp))
		}
		for what, h := range map[string]http.Header{
			"the anon key": svcH(S, S.AnonKey), "a user token": userH(S, tok1),
			"another project's service_role key": svcH(S, B.ServiceKey),
		} {
			if st, _, resp := authCall(t, S, "GET", "/admin/users", h, nil); st != 401 {
				t.Errorf("admin with %s: %s, want 401", what, describe(resp))
			}
		}
		for _, p := range []string{"/ADMIN/users", "/%61dmin/users", "/x/admin", "/invite", "/INVITE/x", "/admin"} {
			if st, _, resp := authCall(t, S, "GET", p, anonH(S), nil); st != 401 {
				t.Errorf("%s with the anon key: %s, want 401", p, describe(resp))
			}
		}
		for _, p := range []string{"/admin/../admin/users", "/%2e%2e/auth/v1/admin/users", "//admin/users", "/admin%2fusers", "/admin%5cusers", "/admin/users/"} {
			if st, _, resp := authCall(t, S, "GET", p, anonH(S), nil); st == 200 {
				t.Errorf("%s with the anon key: %s", p, describe(resp))
			}
		}
	})

	step("g_project_mailer", func(t *testing.T) {
		pass := secretFile(t, lab.canary)
		authEnable(t, S.Ref, "--set", "SMTP_HOST=mail."+conf.Domain, "--set", "SMTP_PORT=465", "--set", "SMTP_USER=project-mailer",
			"--set", "SMTP_ADMIN_EMAIL=project@"+conf.Domain, "--secret", "SMTP_PASS="+pass)
		s, out := authShow(t, S.Ref)
		if s.Auth.Mailer != "project" || !strings.Contains(strings.Join(s.Auth.SecretsSet, ","), "SMTP_PASS") {
			t.Fatalf("service show with the project's mailer: %+v", s.Auth)
		}
		u3 := "three-" + randHex(4) + "@sp.test"
		authCall(t, S, "POST", "/signup", anonH(S), map[string]string{"email": u3, "password": authPW})
		if m, _ := lab.mailTo(t, S.Ref, u3, "signup"); m.User != "project-mailer" || m.TLS != "implicit" {
			t.Fatalf("mail through the project's mailer: account %q, %s", m.User, m.TLS)
		}
		// A new address without the password again; a setting outside the table.
		if out, code := cliBoth(t, "service", "enable", S.Ref, "auth", "--set", "SMTP_HOST=other."+conf.Domain); code == 0 || !strings.Contains(out, "SMTP_PASS") {
			t.Errorf("a new SMTP_HOST with the stored password: exit %d: %s", code, brief(out))
		}
		if out, code := cliBoth(t, "service", "enable", S.Ref, "auth", "--set", "HOOK_SEND_EMAIL_ENABLED=true"); code == 0 || !strings.Contains(out, "HOOK_SEND_EMAIL_ENABLED") {
			t.Errorf("a setting outside the table: exit %d: %s", code, brief(out))
		}
		// The canary nowhere.
		ops, _ := cli(t, "op", "list", S.Ref)
		logB, _ := os.ReadFile("/var/log/supapaced.log")
		inspect := docker(t, "inspect", "auth-"+S.Ref)
		for where, text := range map[string]string{"service show": out, "op list": ops, "the daemon log": string(logB), "docker inspect": inspect} {
			if strings.Contains(text, lab.canary) {
				t.Errorf("the SMTP password is in %s", where)
			}
		}
		authEnable(t, S.Ref, "--set", "SMTP_HOST=", "--clear-secret", "SMTP_PASS")
		if s, _ = authShow(t, S.Ref); s.Auth.Mailer != "node default" {
			t.Fatalf("after the project's mailer is cleared: %+v", s.Auth)
		}
		u4 := "four-" + randHex(4) + "@sp.test"
		authCall(t, S, "POST", "/signup", anonH(S), map[string]string{"email": u4, "password": authPW})
		if m, _ := lab.mailTo(t, S.Ref, u4, "signup"); m.User != "node-mailer" {
			t.Fatalf("mail after the project's mailer is cleared: account %q", m.User)
		}
	})

	step("h_oauth", func(t *testing.T) {
		authEnable(t, S.Ref, "--set", "EXTERNAL_KEYCLOAK_ENABLED=true", "--set", "EXTERNAL_KEYCLOAK_CLIENT_ID="+labClientID,
			"--set", "EXTERNAL_KEYCLOAK_URL=https://idp."+conf.Domain+"/realms/lab", "--secret", "EXTERNAL_KEYCLOAK_SECRET="+secretFile(t, lab.secret))
		signin := func(redirect string) (*url.URL, url.Values) {
			t.Helper()
			resp := gatewayDo(t, S, "GET", "/auth/v1/authorize?provider=keycloak&redirect_to="+url.QueryEscape(redirect), http.Header{}, nil)
			if resp.StatusCode != 302 && resp.StatusCode != 303 {
				t.Fatalf("authorize: %s", describe(resp))
			}
			idp, _ := url.Parse(resp.Header.Get("Location"))
			if idp.Host != "idp."+conf.Domain {
				t.Fatalf("authorize sent the browser to %s", idp.Host)
			}
			back := lab.labGet(t, idp)
			cb, _ := url.Parse(back.Header.Get("Location"))
			if back.StatusCode != 302 || cb.Path != "/auth/v1/callback" {
				t.Fatalf("the provider: %d to %s", back.StatusCode, cb.Path)
			}
			return fragmentOf(t, follow(t, S, cb))
		}
		loc, frag := signin(authAllowed + "/after")
		if loc.Host != "allowed.sp.test" || frag.Get("access_token") == "" {
			t.Fatalf("the callback went to %s with a token %v", loc.Host, frag.Get("access_token") != "")
		}
		_, cl := jwtParts(t, frag.Get("access_token"))
		if cl["role"] != "authenticated" || cl["email"] != oh.IdPUser["email"] {
			t.Fatalf("the provider's user's token: role %v, email %v", cl["role"], cl["email"])
		}
		if loc, _ = signin("https://example.com/x"); loc.Host == "example.com" {
			t.Fatal("a redirect_to outside URI_ALLOW_LIST was followed")
		}
		a := outside(t, oh.Request{Probe: "mail"})
		basic := 0
		for _, h := range a.IdP {
			if h.Basic {
				basic++
			}
		}
		if basic < 2 {
			t.Errorf("the provider saw %d token requests with the client's credentials, want 2", basic)
		}
		t.Logf("RECORD OAuth with provider type keycloak: authorize → the provider → callback → %s", loc.Host)
	})

	step("i_isolation", func(t *testing.T) {
		authEnable(t, B.Ref)
		t.Cleanup(func() { cli(t, "service", "disable", B.Ref, "auth") })
		if st, _, resp := authCall(t, B, "GET", "/user", userH(B, tok1), nil); st != 401 {
			t.Errorf("S's user token on B's Auth: %s, want 401", describe(resp))
		}
		if resp := gatewayDo(t, B, "GET", "/rest/v1/", userH(B, tok1), nil); resp.StatusCode != 401 {
			t.Errorf("S's user token on B's REST: %s, want 401", describe(resp))
		}
		srv := "auth-" + S.Ref
		at := func(a string, port int) string {
			return netip.AddrPortFrom(netip.MustParseAddr(a), uint16(port)).String()
		}
		for _, a := range containerAddrs(t, pgName(B)) {
			wantNoReach(t, "S's Auth server → B's cluster", srv, at(a, 5432))
		}
		// The platform database runs on a pooler node alone.
		if r, err := run(30*time.Second, nil, "docker", "container", "inspect", "sp-platform-db"); err == nil && r.code == 0 {
			for n, a := range containerAddrs(t, "sp-platform-db") {
				wantNoReach(t, "S's Auth server → the platform database ("+n+")", srv, at(a, 5432))
			}
		}
		host := bound(t, listen(t, "", "tcp", netip.AddrPortFrom(nodeAddr(t), 0).String())).String()
		wantVerdict(t, "control: the node → its own address", "", "connected", "tcp", host)
		wantNoReach(t, "S's Auth server → the node (the control plane's host)", srv, host)
		wantNoReach(t, "S's Auth server → a private address", srv, "192.168.0.1:443")
		wantNoReach(t, "S's Auth server → the outside client on 25", srv, netip.AddrPortFrom(lab.client, 25).String())
		wantVerdict(t, "control: S's Auth server → the outside client on 587", srv, "connected", "tcp", netip.AddrPortFrom(lab.client, 587).String())
	})

	step("j_lifecycle", func(t *testing.T) {
		oldKey := S.ServiceKey
		out := cliOK(t, "project", "rotate-key", S.Ref, "--service")
		if !strings.Contains(out, `"auth":"done"`) {
			t.Fatalf("rotate-key: %s", brief(out))
		}
		newKey := serviceKeyOf(t, S.Ref)
		if st, _, resp := authCall(t, S, "GET", "/admin/users", svcH(S, newKey), nil); st != 200 {
			t.Errorf("admin with the new service_role key: %s", describe(resp))
		}
		if st, _, _ := authCall(t, S, "GET", "/admin/users", svcH(S, oldKey), nil); st != 401 {
			t.Errorf("admin with the old service_role key: %d, want 401", st)
		}
		st, m, resp := authCall(t, S, "POST", "/token?grant_type=refresh_token", anonH(S), map[string]string{"refresh_token": ref1})
		if st != 200 {
			t.Fatalf("a session after the rotation: %s", describe(resp))
		}
		ref1 = m["refresh_token"].(string)
		for _, verb := range []string{"stop", "start"} {
			out, code := cli(t, "project", verb, S.Ref)
			if code != 0 {
				t.Fatalf("project %s: exit %d: %s", verb, code, brief(out))
			}
		}
		for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(2 * time.Second) {
			if st, _, _ := authCall(t, S, "GET", "/health", anonH(S), nil); st == 200 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("Auth not healthy within 2 minutes of the start")
			}
		}
		authSignIn(t, S, u1, authPW)
		cliOK(t, "service", "disable", S.Ref, "auth")
		if st, _, resp := authCall(t, S, "GET", "/health", anonH(S), nil); st != 404 {
			t.Errorf("/auth/v1/health with Auth off: %s, want 404", describe(resp))
		}
		if n, err := sqlAs(t, S, "postgres", "select count(*) from auth.users"); err != nil || n == "0" {
			t.Errorf("auth.users after the disable: %q %v", n, err)
		}
		authEnable(t, S.Ref)
		fresh, _ := authSignIn(t, S, u1, authPW)
		if hd, _ := jwtParts(t, fresh); hd["kid"] == jwtKid(t, tok1) {
			t.Error("the signing key is the same after disable and enable")
		}
		for _, old := range []string{tok1, old1} {
			if st, _, resp := authCall(t, S, "GET", "/user", userH(S, old), nil); st != 401 {
				t.Errorf("an access token of the earlier key: %s, want 401", describe(resp))
			}
		}
		t.Log("backup and restore with Auth on: not exercised here")
	})

	step("k_rate_limit_by_peer", func(t *testing.T) {
		src1, src2 := nodeAddr(t), addSourceAddr(t)
		limited := 0
		for i := range 40 {
			h := anonH(S)
			h.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i+1))
			resp, err := gatewayRoundTrip(t, S, "POST", "/auth/v1/token?grant_type=refresh_token", h, jsonBody(map[string]string{"refresh_token": "x"}), src1)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode == 429 {
				limited = i + 1
				break
			}
		}
		if limited == 0 {
			t.Fatal("40 requests with forged X-Forwarded-For from one peer: none limited")
		}
		h := anonH(S)
		h.Set("X-Forwarded-For", src2.String())
		if resp, _ := gatewayRoundTrip(t, S, "POST", "/auth/v1/token?grant_type=refresh_token", h, jsonBody(map[string]string{"refresh_token": "x"}), src1); resp == nil || resp.StatusCode != 429 {
			t.Error("naming another peer in X-Forwarded-For escaped the limit")
		}
		resp, err := gatewayRoundTrip(t, S, "POST", "/auth/v1/token?grant_type=refresh_token", anonH(S), jsonBody(map[string]string{"refresh_token": "x"}), src2)
		if err != nil || resp.StatusCode == 429 {
			t.Errorf("control: another peer: %v", err)
		}
		t.Logf("RECORD rate limit: request %d from one peer limited, forged addresses counted against it", limited)
	})
}

// cliBoth is a CLI run's stdout and stderr together, and its exit status.
func cliBoth(t *testing.T, args ...string) (string, int) {
	t.Helper()
	r, err := run(cliTimeout, nil, append([]string{cliBin}, args...)...)
	if err != nil {
		t.Fatalf("supapace %s: %v", strings.Join(args[:min(2, len(args))], " "), err)
	}
	return r.stdout + r.stderr, r.code
}

// authHealthy waits for p's Auth server to answer through the gateway.
func authHealthy(t *testing.T, p Project) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(2 * time.Second) {
		if st, _, _ := authCall(t, p, "GET", "/health", anonH(p), nil); st == 200 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("Auth of %s not healthy within 2 minutes", p.Ref)
		}
	}
}

// TestSvcAuth_Restore: a restore to a point before a second user was made,
// of a project with Auth on: the server serves again with the same signing
// key, settings and admin key; the first user signs in, the second is gone.
func TestSvcAuth_Restore(t *testing.T) {
	needSvcNode(t)
	needBackups(t)
	S := restoreScratch(t)
	canary := "canary-" + randHex(12)
	authEnable(t, S.Ref, "--set", "SITE_URL=https://restore.sp.test", "--set", "EXTERNAL_KEYCLOAK_ENABLED=true",
		"--set", "EXTERNAL_KEYCLOAK_CLIENT_ID="+labClientID, "--set", "EXTERNAL_KEYCLOAK_URL=https://idp."+nodeConf(t).Domain+"/realms/lab",
		"--secret", "EXTERNAL_KEYCLOAK_SECRET="+secretFile(t, canary))
	t.Cleanup(func() { cli(t, "service", "disable", S.Ref, "auth") })
	authHealthy(t, S)
	key := serviceKeyOf(t, S.Ref)
	create := func(email string) {
		t.Helper()
		if st, _, resp := authCall(t, S, "POST", "/admin/users", svcH(S, key), map[string]any{"email": email, "password": authPW, "email_confirm": true}); st != 200 && st != 201 {
			t.Fatalf("admin create %s: %s", email, describe(resp))
		}
	}
	u1, u2 := "kept-"+randHex(4)+"@sp.test", "later-"+randHex(4)+"@sp.test"
	create(u1)
	before, _ := authSignIn(t, S, u1, authPW)
	shown, _ := authShow(t, S.Ref)
	at := between()
	create(u2)
	authSignIn(t, S, u2, authPW)
	switchWAL(t, S)
	waitPush(t, S.Ref)
	restoreDone(t, S, "--to", utc(at))

	authHealthy(t, S)
	authSignIn(t, S, u1, authPW)
	if st, _, _ := authCall(t, S, "POST", "/token?grant_type=password", anonH(S), map[string]string{"email": u2, "password": authPW}); st == 200 {
		t.Error("the user made after the restore point signs in")
	}
	if st, _, resp := authCall(t, S, "GET", "/user", userH(S, before), nil); st != 200 {
		t.Errorf("a token issued before the restore: %s", describe(resp))
	}
	if after, _ := authShow(t, S.Ref); !maps.Equal(after.Auth.Config, shown.Auth.Config) || !slices.Equal(after.Auth.SecretsSet, shown.Auth.SecretsSet) {
		t.Errorf("the settings after the restore: %v %v, were %v %v", after.Auth.Config, after.Auth.SecretsSet, shown.Auth.Config, shown.Auth.SecretsSet)
	}
	if st, _, resp := authCall(t, S, "GET", "/admin/users", svcH(S, serviceKeyOf(t, S.Ref)), nil); st != 200 {
		t.Errorf("the admin API after the restore: %s", describe(resp))
	}
	ops, _ := cli(t, "op", "list", S.Ref)
	logB, _ := os.ReadFile("/var/log/supapaced.log")
	for where, text := range map[string]string{"the operation list": ops, "the daemon log": string(logB)} {
		for what, v := range map[string]string{"the provider secret": canary, "a user's password": authPW} {
			if strings.Contains(text, v) {
				t.Errorf("%s is in %s", what, where)
			}
		}
	}
	t.Log("RECORD restore with Auth on: same signing key (an earlier token verifies), settings and admin key kept; a restore into a project after its Auth was disabled is not exercised")
}

func jwtKid(t *testing.T, tok string) any { hd, _ := jwtParts(t, tok); return hd["kid"] }

// serviceKeyOf is the project's service_role key as the CLI prints it now.
func serviceKeyOf(t *testing.T, ref string) string {
	t.Helper()
	out := cliOK(t, "project", "keys", ref)
	var k keysJSON
	decode(t, "project keys", out, &k)
	return k.ServiceRoleKey
}
