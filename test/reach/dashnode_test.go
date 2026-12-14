//go:build reach && dash

package reach

// The dashboard's helpers that need a node, and the suite hook that prepares
// it. dash.test is the suite built with the tags reach and dash: make
// reach-dash runs it on a node started with make node-up DASH=1. After the
// fixtures A and B are built, dashSetup registers the test issuer — the
// stand-in sp-dashstub issuer on the node's loopback, as issuer.<base domain>
// with a certificate of the node's development CA — and adds the fixture
// members.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashtok"
	"github.com/Amphoze/supapace/internal/jwtx"
)

func init() { suiteHooks = append(suiteHooks, dashSetup) }

// The fixture members, subjects of the test issuer: on A an owner, a
// developer and a read_only member; on B an owner.
const (
	dashOwnerA, dashDeveloperA, dashReadOnlyA, dashOwnerB = "a-owner", "a-developer", "a-read-only", "b-owner"
	dashBrowsersImage                                     = "supapace-browsers:local"
)

var dashstubBin = binDir + "/sp-dashstub"

// dashIssuer is the test issuer: its iss, its stand-in's authorisation
// endpoint and address, and its signing key.
type dashIssuer struct {
	Iss, Host, AuthorizeURL string
	Addr                    netip.AddrPort
	Priv                    *rsa.PrivateKey
	KID                     string
	subjectFile             string
}

var dashIss *dashIssuer

// dashNoEmail holds the subjects whose ID tokens carry no email claim
// (dashWithoutEmail).
var dashNoEmail = map[string]bool{}

// dashEmail is the email claim the test issuer gives sub, as an issuer that
// states its users' addresses does: sub with its hyphens as dots, at
// reach.test (so a page that shows a subject is told from one that shows the
// e-mail); "" for a subject of dashNoEmail.
func dashEmail(sub string) string {
	if dashNoEmail[sub] {
		return ""
	}
	return strings.ReplaceAll(sub, "-", ".") + "@reach.test"
}

// dashWithoutEmail makes sub's ID tokens carry no email claim until the test
// ends: those of the suite's client at once, the stand-in's from its next
// SetSubject.
func dashWithoutEmail(t testing.TB, sub string) {
	dashNoEmail[sub] = true
	t.Cleanup(func() { delete(dashNoEmail, sub) })
}

// SetSubject makes the stand-in's next ID tokens ones for sub, with its
// e-mail (dashEmail) and no name.
func (i *dashIssuer) SetSubject(t testing.TB, sub string) {
	t.Helper()
	if err := os.WriteFile(i.subjectFile, []byte(sub+"\n\n"+dashEmail(sub)), 0o600); err != nil {
		t.Fatal(err)
	}
	// The issuer's session for sub began an hour ago (the stand-in takes the
	// file's time): older than any log-out of a test, as a real one is.
	ago := time.Now().Add(-time.Hour)
	if err := os.Chtimes(i.subjectFile, ago, ago); err != nil {
		t.Fatal(err)
	}
}

// dashFlowCode reports whether this run registers the test issuer with the
// authorization-code flow (SUPAPACE_DASH_FLOW=code) instead of the implicit
// one (unset, or implicit). The whole run uses one flow: the stand-in serves
// both, the node's registration decides, and nothing flips it between tests.
func dashFlowCode() bool { return os.Getenv("SUPAPACE_DASH_FLOW") == "code" }

// dashImplicitOnly skips a case that hands the gateway an ID token of the
// test's own making, which only the implicit flow's endpoints take. Under
// the code flow the run's own cases (code_flow) stand in its place.
func dashImplicitOnly(t *testing.T) {
	t.Helper()
	if dashFlowCode() {
		t.Skip("a case of the implicit flow (it posts an ID token); this run registers the issuer with the code flow")
	}
}

// dashIssuerHosts makes the test issuer's name resolve to the node's loopback
// for the node's own processes: with the code flow the daemon calls the
// stand-in's token endpoint by that name, as it would a real issuer's, and
// the stand-in's certificate names nothing else (the node's CA signs no
// loopback address). One line of /etc/hosts, added once and left.
func dashIssuerHosts(t testing.TB, host string) {
	t.Helper()
	line := "127.0.0.1 " + host
	b, err := os.ReadFile("/etc/hosts")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(strings.Split(string(b), "\n"), line) {
		return
	}
	f, err := os.OpenFile("/etc/hosts", os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("\n" + line + "\n"); err != nil {
		t.Fatal(err)
	}
}

// needDash returns the node's studio domain; a node without one fails the
// test, never skips it.
func needDash(t testing.TB) string {
	t.Helper()
	s := nodeConf(t).StudioDomain
	if s == "" {
		t.Fatal("this node has no studio domain: the dashboard's tests run on a node started with make node-up DASH=1")
	}
	return s
}

// issuer is the test issuer dashSetup registered.
func issuer(t testing.TB) *dashIssuer {
	t.Helper()
	needDash(t)
	if dashIss == nil {
		t.Fatal("the test issuer is not set up: dashSetup did not run")
	}
	return dashIss
}

func dashSetup(t testing.TB) {
	t.Helper()
	needDash(t)
	A, B := fixtureAB(t)
	dir := filepath.Join(suiteDir, "dash")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	priv, kid, set, err := dashNewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	host := "issuer." + nodeConf(t).Domain
	i := &dashIssuer{Iss: "https://" + host, Host: host, Priv: priv, KID: kid, subjectFile: filepath.Join(dir, "subject")}
	for name, b := range map[string][]byte{"issuer.der": der, "jwks.json": set, "subject": []byte(dashOwnerA + "\n\n" + dashEmail(dashOwnerA))} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cert, key := dashLeaf(t, dir, host)
	addr, err := netip.ParseAddrPort(dashStub(t, "issuer", "--listen", "127.0.0.1:0", "--cert", cert, "--key", key,
		"--signing-key", filepath.Join(dir, "issuer.der"), "--issuer", i.Iss, "--client-id", dashClientID, "--subject-file", i.subjectFile))
	if err != nil {
		t.Fatal(err)
	}
	i.Addr, i.AuthorizeURL = addr, fmt.Sprintf("https://%s:%d/authorize", host, addr.Port())
	args := []string{"dashboard", "issuer", "set", "--issuer", i.Iss, "--client-id", dashClientID,
		"--authorize-url", i.AuthorizeURL, "--jwks", filepath.Join(dir, "jwks.json")}
	switch flow := os.Getenv("SUPAPACE_DASH_FLOW"); flow {
	case "", "implicit":
	case "code":
		// The daemon redeems each code at the stand-in over TLS, by the
		// issuer's name, trusting the node's development CA alone.
		dashIssuerHosts(t, host)
		args = append(args, "--flow", "code", "--token-url", fmt.Sprintf("https://%s:%d/token", host, addr.Port()),
			"--token-ca", filepath.Join(paths.CADir(), "ca.pem"))
	default:
		t.Fatalf("SUPAPACE_DASH_FLOW=%q: want implicit or code", flow)
	}
	if out, code := cli(t, args...); code != 0 {
		t.Fatalf("dashboard issuer set: exit %d: %s", code, brief(out))
	}
	dashIss = i
	for _, m := range []struct{ ref, sub, role string }{
		{A.Ref, dashOwnerA, dashcfg.RoleOwner}, {A.Ref, dashDeveloperA, dashcfg.RoleDeveloper},
		{A.Ref, dashReadOnlyA, dashcfg.RoleReadOnly}, {B.Ref, dashOwnerB, dashcfg.RoleOwner},
	} {
		// A and B are kept between runs, and their members with them.
		switch role := dashRole(t, m.ref, i.Iss, m.sub); role {
		case m.role:
		case "":
			addMember(t, m.ref, m.sub, m.role)
		default:
			t.Fatalf("%s of %s is %s, want %s: an earlier run left it changed", m.sub, m.ref, role, m.role)
		}
	}
}

// dashRole is the role of (iss, sub) on ref, "" when none.
func dashRole(t testing.TB, ref, iss, sub string) string {
	t.Helper()
	out, code := cli(t, "member", "list", ref)
	if code != 0 {
		t.Fatalf("member list %s: exit %d: %s", ref, code, brief(out))
	}
	var l struct {
		Members []struct{ Issuer, Subject, Role string }
	}
	decode(t, "member list", out, &l)
	for _, m := range l.Members {
		if m.Issuer == iss && m.Subject == sub {
			return m.Role
		}
	}
	return ""
}

// addMember adds sub of the test issuer to ref with role.
func addMember(t testing.TB, ref, sub, role string) {
	t.Helper()
	if out, code := cli(t, "member", "add", ref, "--subject", sub, "--role", role); code != 0 {
		t.Fatalf("member add %s %s %s: exit %d: %s", ref, sub, role, code, brief(out))
	}
}

// dashStub starts sp-dashstub with args on the node, stopped in cleanup, and
// returns the address it printed it listens on.
func dashStub(t testing.TB, args ...string) string {
	t.Helper()
	cmd := exec.Command(dashstubBin, args...)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	line := make(chan string, 1)
	go func() { l, _ := bufio.NewReader(out).ReadString('\n'); line <- l }()
	select {
	case l := <-line:
		if addr, ok := strings.CutPrefix(strings.TrimSpace(l), "listening "); ok {
			return addr
		}
		t.Fatalf("sp-dashstub %s did not start: %q", args[0], l)
	case <-time.After(20 * time.Second):
		t.Fatalf("sp-dashstub %s: not listening within 20 s", args[0])
	}
	return ""
}

// dashLeaf issues a server certificate for host from the node's development
// CA (whose names are the base and the studio domain) into dir.
func dashLeaf(t testing.TB, dir, host string) (certFile, keyFile string) {
	t.Helper()
	ca, err := tls.LoadX509KeyPair(filepath.Join(paths.CADir(), "ca.pem"), filepath.Join(paths.CADir(), "ca.key"))
	if err != nil {
		t.Fatalf("node CA: %v", err)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: serial, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		ca.Leaf, &k.PublicKey, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	certFile, keyFile = filepath.Join(dir, host+".pem"), filepath.Join(dir, host+".key")
	for f, b := range map[string]*pem.Block{certFile: {Type: "CERTIFICATE", Bytes: der}, keyFile: {Type: "PRIVATE KEY", Bytes: kb}} {
		if err := os.WriteFile(f, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certFile, keyFile
}

// dashClient is a client of one dashboard origin through the gateway.
type dashClient struct {
	Origin string         // https://<ref>.<studio domain>, or the sign-in host's for "_"
	Addr   netip.AddrPort // where its connections go: the gateway, or a relay of withRTT
	H1, H2 *http.Client   // HTTP/1.1 and HTTP/2; neither follows a redirect
}

// dash is a client of ref's origin ("_": the sign-in host) that sends what a
// browser sends (dashFetch) and the cookies given.
func dash(t testing.TB, ref string, cookies ...*http.Cookie) *dashClient {
	t.Helper()
	host := ref + "." + needDash(t)
	if ref == "_" {
		host = dashcfg.SignInLabel + "." + needDash(t)
	}
	e := gatewayAt(t)
	c := &dashClient{Origin: "https://" + host, Addr: e.addr}
	client := func(h2 bool) *http.Client {
		// One connection per request, closed after it: the gateway caps a
		// source's connections, and an idle one counts until its 120 s idle
		// timeout — connections kept here would refuse the next test's.
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: h2,
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 10 * time.Second,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer(netip.Addr{}).DialContext(ctx, network, c.Addr.String())
			}}
		if !h2 {
			tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		}
		return &http.Client{Timeout: httpTimeout, Transport: dashFetch{tr, c.Origin, cookies},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	c.H1, c.H2 = client(false), client(true)
	return c
}

// dashDo sends one request with header pairs h; the body is read into memory.
func dashDo(t testing.TB, c *http.Client, method, u, form string, h ...string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, u, strings.NewReader(form))
	if err != nil {
		t.Fatal(err)
	}
	if form != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i+1 < len(h); i += 2 {
		req.Header.Set(h[i], h[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %s", method, pathOnly(u), errText(err))
	}
	if err := buffer(resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

// dashCrossNav is the headers of a top-level navigation from another site:
// the issuer's redirect back to the callback, under the code flow.
var dashCrossNav = []string{"Accept", "text/html", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"}

// dashIssuerPage fetches the stand-in's authorisation page for authorize —
// the address a login redirected to, with extra parameters added — as a
// browser would, and returns the fields of its form: id_token and state, or
// code and state under the code flow.
func dashIssuerPage(t testing.TB, authorize string, extra ...string) url.Values {
	t.Helper()
	i := issuer(t)
	u, err := url.Parse(authorize)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	for n := 0; n+1 < len(extra); n += 2 {
		q.Set(extra[n], extra[n+1])
	}
	u.RawQuery = q.Encode()
	c := &http.Client{Timeout: httpTimeout, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: gatewayAt(t).roots}, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer(netip.Addr{}).DialContext(ctx, network, i.Addr.String())
		}}}
	resp, err := c.Get(u.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := buffer(resp); err != nil {
		t.Fatal(err)
	}
	v := url.Values{}
	for _, m := range regexp.MustCompile(`name="([a-z_]+)" value="([^"]*)"`).FindAllStringSubmatch(string(bodyOf(resp)), -1) {
		v.Add(m[1], m[2])
	}
	if resp.StatusCode != http.StatusOK || v.Get("id_token") == "" && v.Get("code") == "" || v.Get("state") == "" {
		t.Fatalf("the issuer's page: %s", describe(resp))
	}
	return v
}

// dashAttempt is a sign-in the test's own client began on ref's origin: the
// attempt's cookie and the login's redirect to the issuer.
type dashAttempt struct {
	Ref   string
	Login *http.Cookie
	Loc   *url.URL
}

func dashBegin(t testing.TB, ref string, cookies ...*http.Cookie) dashAttempt {
	t.Helper()
	i := issuer(t)
	c := dash(t, ref, cookies...)
	r := dashDo(t, c.H1, "GET", c.Origin+"/-/auth/login?return=%2F", "", "Accept", "text/html")
	loc, err := r.Location()
	if r.StatusCode != http.StatusFound || err != nil || !strings.HasPrefix(loc.String(), i.AuthorizeURL+"?") {
		t.Fatalf("login on %s: %s, want 302 to %s", ref, describe(r), i.AuthorizeURL)
	}
	for _, k := range r.Cookies() {
		if strings.HasPrefix(k.Name, "__Host-sp-login-") {
			return dashAttempt{ref, k, loc}
		}
	}
	t.Fatalf("login on %s set no login cookie", ref)
	return dashAttempt{}
}

// answer is what the issuer gives the browser for the attempt, for subject
// with the display name given and its e-mail (dashEmail): under the implicit flow an ID token the test
// signs for the attempt's nonce; under the code flow a code of the stand-in,
// which the node's daemon will redeem (extra parameters go to the stand-in).
func (a dashAttempt) answer(t testing.TB, subject, name string, extra ...string) (field, value string) {
	t.Helper()
	i := issuer(t)
	if dashFlowCode() {
		return "code", dashIssuerPage(t, a.Loc.String(), append([]string{"login_hint", subject, "stub_name", name, "stub_email", dashEmail(subject)}, extra...)...).Get("code")
	}
	now := time.Now().Unix()
	claims := map[string]any{"iss": i.Iss, "aud": dashClientID, "sub": subject, "nonce": a.Loc.Query().Get("nonce"), "iat": now, "exp": now + 300}
	if name != "" {
		claims["name"] = name
	}
	if e := dashEmail(subject); e != "" {
		claims["email"] = e
	}
	tok, err := jwtx.Sign(i.Priv, i.KID, claims)
	if err != nil {
		t.Fatal(err)
	}
	return "id_token", tok
}

// callback delivers the issuer's answer to the sign-in host as the flow
// does — a form post, or the redirect's GET under the code flow — and
// returns the relay page's answer.
func (a dashAttempt) callback(t testing.TB, field, value string) *http.Response {
	t.Helper()
	form := url.Values{field: {value}, "state": {a.Loc.Query().Get("state")}}.Encode()
	si := dash(t, "_")
	if field == "code" {
		return dashDo(t, si.H1, "GET", si.Origin+"/-/auth/callback?"+form, "", dashCrossNav...)
	}
	return dashDo(t, si.H1, "POST", si.Origin+"/-/auth/callback", form, "Sec-Fetch-Site", "cross-site", "Origin", "null")
}

// dashBrowserID is the browser id the suite's own client posts, as the relay
// page posts the one its sign-in host gave the browser.
const dashBrowserID = "reachBrowserIdAAAAAAAA"

// session is the relay's post to the attempt's own host, with the cookies
// given beside nothing else (the attempt's own, for a sign-in that is to
// succeed).
func (a dashAttempt) session(t testing.TB, field, value string, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	form := url.Values{field: {value}, "state": {a.Loc.Query().Get("state")}, "browser": {dashBrowserID}}.Encode()
	c := dash(t, a.Ref, cookies...)
	return dashDo(t, c.H1, "POST", c.Origin+"/-/auth/session?at="+strconv.FormatInt(time.Now().Unix(), 10), form, "Sec-Fetch-Site", "cross-site", "Origin", "null")
}

// dashDrive signs subject in on ref's origin ("_": the sign-in host) through
// the gateway's own endpoints, in the run's flow, and returns the relay
// page's answer and the session endpoint's.
//
// Under the code flow the gateway paces the redemptions of one address (one a
// second after a burst of ten) and, beyond it, redirects the post to its 503
// page (dashUnavailable). The suite signs in from one address far more often
// than a person does, so that answer is taken as the gateway says — try
// again — with a new attempt after a second, for at most half a minute.
func dashDrive(t testing.TB, ref, subject, name string) (relay, session *http.Response) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(1100 * time.Millisecond) {
		a := dashBegin(t, ref)
		field, value := a.answer(t, subject, name)
		if relay = a.callback(t, field, value); relay.StatusCode != http.StatusOK {
			t.Fatalf("callback: %s", describe(relay))
		}
		session = a.session(t, field, value, a.Login)
		if !dashUnavailable(session) || !dashFlowCode() || time.Now().After(deadline) {
			return relay, session
		}
	}
}

// dashUnavailable reports whether r is a session post's answer when its code
// could not be redeemed for now: 303 to the host's own unavailable page.
func dashUnavailable(r *http.Response) bool {
	return r.StatusCode == http.StatusSeeOther && strings.HasPrefix(r.Header.Get("Location"), "/-/auth/unavailable?return=")
}

// dashPaceFull waits, under the code flow, until this address's bucket of
// redemptions is full again (ten, one a second): a case that needs several
// redemptions in a row begins with it.
func dashPaceFull() {
	if dashFlowCode() {
		time.Sleep(10 * time.Second)
	}
}

// signIn signs subject in on ref's origin ("_": the sign-in host) through the
// gateway's own endpoints — the login, the callback on the sign-in host, the
// session post the relay page makes — and returns the session cookie. Under
// the implicit flow the ID token is one the test signed for the attempt's
// nonce; under the code flow it is the one the node's daemon redeems at the
// stand-in for the code the stand-in gave.
func signIn(t testing.TB, ref, subject string) *http.Cookie {
	t.Helper()
	_, r := dashDrive(t, ref, subject, "")
	for _, k := range r.Cookies() {
		if k.Name == "__Host-sp-session" && k.Value != "" {
			return k
		}
	}
	t.Fatalf("session post on %s for %s: %s, no session cookie", ref, subject, describe(r))
	return nil
}

// dashNodeKey is the node's own assertion key.
func dashNodeKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dashcfg.PathsFor(paths).KeyDir(), "assert.key"))
	if err != nil {
		t.Fatal(err)
	}
	k, err := dashtok.ParsePrivate(b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// bypassGateway is a client whose every connection goes to Studio from inside
// the gateway container's network namespace, whatever the URL's host, so that
// Studio sees the gateway's address; the test sets the assertion header
// itself (dashAssert, with dashNodeKey or any other key).
func bypassGateway(t testing.TB) *http.Client {
	t.Helper()
	a, err := dashcfg.For(nodeConf(t))
	if err != nil {
		t.Fatal(err)
	}
	to := netip.AddrPortFrom(a.Studio, dashcfg.StudioPort).String()
	pid, _ := containerPid(t, gatewayName)
	return &http.Client{Timeout: httpTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (c net.Conn, err error) {
			if nerr := inNetns(pid, func() { c, err = dialer(netip.Addr{}).DialContext(ctx, network, to) }); nerr != nil {
				return nil, nerr
			}
			return c, err
		}}}
}

// socket is a client of the dashboard socket (URL host ignored) whose
// connections are made as uid, with uid as its group too and no supplementary
// group: the socket's peer check reads them. The socket is reached as Studio's
// mount namespace holds it, through Studio's root: the host's path passes a
// directory only root may enter, so a connect as any other uid would be
// refused there, before the socket's own check.
func socket(t testing.TB, uid int) *http.Client {
	t.Helper()
	pid, _ := containerPid(t, dashcfg.StudioName)
	path := fmt.Sprintf("/proc/%d/root/run/dash/dash.sock", pid)
	return &http.Client{Timeout: httpTimeout, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		type dialed struct {
			c   net.Conn
			err error
		}
		ch := make(chan dialed, 1)
		go func() {
			// Credentials are per thread: this one is never unlocked, so it
			// ends with the goroutine and no other goroutine runs as uid.
			runtime.LockOSThread()
			const keep = ^uintptr(0)
			if _, _, e := syscall.RawSyscall(syscall.SYS_SETGROUPS, 0, 0, 0); e != 0 {
				ch <- dialed{nil, fmt.Errorf("setgroups: %w", e)}
				return
			}
			if _, _, e := syscall.RawSyscall(syscall.SYS_SETRESGID, keep, uintptr(uid), keep); e != 0 {
				ch <- dialed{nil, fmt.Errorf("setresgid %d: %w", uid, e)}
				return
			}
			if _, _, e := syscall.RawSyscall(syscall.SYS_SETRESUID, keep, uintptr(uid), keep); e != 0 {
				ch <- dialed{nil, fmt.Errorf("setresuid %d: %w", uid, e)}
				return
			}
			c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
			ch <- dialed{c, err}
		}()
		d := <-ch
		return d.c, d.err
	}}}
}

// withRTT starts the delay relay towards the gateway with round trip d and
// returns its address: set a dashClient's Addr to it.
func withRTT(t testing.TB, d time.Duration) netip.AddrPort {
	t.Helper()
	a, err := netip.ParseAddrPort(dashStub(t, "delay", "--listen", "127.0.0.1:0", "--to", gatewayAt(t).addr.String(), "--rtt", d.String()))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// dashMemory is a container's memory cgroup: current use and peak, in bytes.
type dashMemory struct{ Current, Peak int64 }

func studioMem(t testing.TB) dashMemory { return containerMem(t, dashcfg.StudioName) }
func proxyMem(t testing.TB) dashMemory  { return containerMem(t, dashcfg.PgcapName) }
func pgmetaMem(t testing.TB, i int) dashMemory {
	return containerMem(t, map[int]string{0: dashcfg.PgMeta0Name, 1: dashcfg.PgMeta1Name}[i])
}

func containerMem(t testing.TB, name string) dashMemory {
	t.Helper()
	pid, _ := containerPid(t, name)
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		t.Fatal(err)
	}
	var rel string
	for _, l := range strings.Split(string(b), "\n") {
		if r, ok := strings.CutPrefix(l, "0::"); ok {
			rel = r
		}
	}
	read := func(file string) int64 {
		v, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", rel, file))
		n, perr := strconv.ParseInt(strings.TrimSpace(string(v)), 10, 64)
		if rel == "" || err != nil || perr != nil {
			t.Fatalf("%s: %s of cgroup %q: %v %v", name, file, rel, err, perr)
		}
		return n
	}
	return dashMemory{read("memory.current"), read("memory.peak")}
}

// browsers runs sc in a fresh container of the browser harness on the node
// (its network namespace, every capability dropped, names only from the host
// map) trusting the node's development CA, and returns the harness's result.
func browsers(t testing.TB, sc dashScenario) map[string]any {
	t.Helper()
	dir, err := os.MkdirTemp("", "reach-browsers-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755)
	resolv := filepath.Join(dir, "resolv.conf")
	// A resolver nothing answers on: only the mapped names resolve.
	if err := os.WriteFile(resolv, []byte("nameserver 127.0.0.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sc.CA = "/ca/ca.pem"
	if sc.Timeout == 0 {
		sc.Timeout = 45000
	}
	name := fmt.Sprintf("sp-test-browser-%s-%d", sc.Engine, time.Now().UnixNano())
	// WebKit with seventeen tabs open (TestDash14's seventeen_attempts) peaks
	// near 3.6 GiB, as in test/browser: 4 GiB, in a node started with NODE_MEM=8.
	args := []string{"run", "--rm", "-i", "--name", name, "--label", testLabel, "--network", "host", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp:size=512m", "--memory", "4g",
		"-v", resolv + ":/etc/resolv.conf:ro", "-v", filepath.Join(paths.CADir(), "ca.pem") + ":" + sc.CA + ":ro"}
	for h, a := range sc.Hosts {
		args = append(args, "--add-host", h+":"+a)
	}
	in, _ := json.Marshal(sc)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", append(args, dashBrowsersImage)...)
	cmd.Stdin = strings.NewReader(string(in))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() != nil {
		exec.Command("docker", "rm", "-f", name).Run()
	}
	var r map[string]any
	if jerr := json.Unmarshal(out, &r); jerr != nil {
		t.Fatalf("browsers (%s): %v: %v; %s", sc.Engine, err, jerr, brief(stderr.String()))
	}
	if e, _ := r["error"].(string); e != "" {
		// the last top-level answers and the failed navigations: where the tab went, and why not further
		trail, _ := json.Marshal(map[string]any{"navigations": r["navigations"], "failed": r["navigation_failed"]})
		t.Logf("browsers (%s): %s; %s", sc.Engine, e, trail)
	}
	return r
}

// dashGatewayConns counts the gateway's established TCP connections by the
// peer's address, as its network namespace lists them: what the gateway's
// per-source cap counts.
func dashGatewayConns(t testing.TB) map[string]int {
	t.Helper()
	pid, _ := containerPid(t, gatewayName)
	n := map[string]int{}
	for _, f := range []string{"tcp", "tcp6"} {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/%s", pid, f))
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range strings.Split(string(b), "\n")[1:] {
			fs := strings.Fields(l)
			if len(fs) < 4 || fs[3] != "01" { // ESTABLISHED
				continue
			}
			host, _, _ := strings.Cut(fs[2], ":")
			raw, err := hex.DecodeString(host)
			if err != nil {
				continue
			}
			for i := 0; i+4 <= len(raw); i += 4 { // each 32-bit word is little-endian
				raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
			}
			if a, ok := netip.AddrFromSlice(raw); ok {
				n[a.Unmap().String()]++
			}
		}
	}
	return n
}
