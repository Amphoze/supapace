package agent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/svccfg"
	"github.com/jackc/pgx/v5"
)

var authTestKey = sync.OnceValues(func() (string, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), err
})

const authTestPassword = "pw/with@odd:chars#1"

// authServer stands in for the Auth server of one project: it answers
// while its container runs, serves what the file it last read says, and
// reads the file at each start and — unless deaf — whenever it changed.
type authServer struct {
	a      *Agent
	f      *fakeHost
	s      Spec
	loaded string // the file as last read
	id     string // the container it was read by
	deaf   bool   // a reload that fails without a word
	down   bool   // running, not answering
	events []string
}

func (g *authServer) get(_ *Agent, _ context.Context, s Spec, path string) (int, []byte, error) {
	g.f.mu.Lock()
	c := g.f.ctrs[svccfg.AuthName(s.Ref)]
	running, id := c != nil && c.Running, ""
	if c != nil {
		id = c.ID
	}
	g.f.mu.Unlock()
	if !running || g.down {
		return 0, nil, errors.New("connection refused")
	}
	file, _ := os.ReadFile(filepath.Join(g.a.authRenderDir(s.Ref), authEnvFile))
	if id != g.id || !g.deaf {
		g.loaded, g.id = string(file), id
	}
	g.events = append(g.events, "GET "+path)
	if path == "/health" {
		return http.StatusOK, []byte(`{"name":"GoTrue"}`), nil
	}
	on := func(k string) bool { return strings.Contains(g.loaded, "GOTRUE_"+k+"='true'") }
	ext := map[string]bool{"email": on("EXTERNAL_EMAIL_ENABLED"), "anonymous_users": on("EXTERNAL_ANONYMOUS_USERS_ENABLED"), "phone": false}
	for _, p := range authcfg.Providers {
		ext[strings.ToLower(p)] = on("EXTERNAL_" + p + "_ENABLED")
	}
	b, _ := json.Marshal(map[string]any{"external": ext, "disable_signup": on("DISABLE_SIGNUP"), "mailer_autoconfirm": on("MAILER_AUTOCONFIRM")})
	return http.StatusOK, b, nil
}

// authAgent is a healthy node for a project with Auth on, the Auth network
// as EnsureAuthNetwork makes it, the gateway on it, a stand-in server and
// sessions that record what they were opened for.
// authTestSecret stands for the shared secret the control plane hands over.
const authTestSecret = "0123456789abcdef0123456789abcdef-throw-away"

func authAgent(t *testing.T) (*Agent, *fakeHost, Spec, *authServer) {
	t.Helper()
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	tenants(a, f, s)
	writeSeccomp(t, a)
	key, err := authTestKey()
	if err != nil {
		t.Fatal(err)
	}
	s.Keys = prKeys(t)
	s.Auth = &AuthSpec{Config: map[string]string{}, Secrets: map[string]string{"SMTP_PASS": "smtp-secret-1", authSecretKey: authTestSecret},
		SigningKey: key, LoginPassword: authTestPassword}
	if err := a.EnsureAuthNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.ctrs["sp-gateway"].Nets["auth"] = svccfg.Static(a.cfg).GatewayAuth.String()
	g := &authServer{a: a, f: f, s: s}
	session := func(_ *Agent, _ context.Context, _ Spec, what string, fn func(*pgx.Conn) error) error {
		g.events = append(g.events, "session "+what)
		return fn(nil)
	}
	for _, undo := range []func(){
		swap(&authGet, g.get), swap(&authSession, session),
		swap(&bootstrapEnableAuth, func(_ context.Context, _ *pgx.Conn, v string) error {
			if !strings.HasPrefix(v, "SCRAM-SHA-256$") {
				t.Errorf("the login got %q, not a verifier", v)
			}
			g.events = append(g.events, "verifier")
			return nil
		}),
		swap(&bootstrapDisableAuth, func(context.Context, *pgx.Conn) error { g.events = append(g.events, "login off"); return nil }),
		swap(&bootstrapReapplyAuthFunctions, func(context.Context, *pgx.Conn) error { g.events = append(g.events, "functions"); return nil }),
		swap(&authPoll, time.Millisecond), swap(&authReloadWait, 50*time.Millisecond), swap(&authStartWait, 50*time.Millisecond),
	} {
		t.Cleanup(undo)
	}
	return a, f, s, g
}

// TestAuthFixed_TakesTheKeyArray: the pinned server parses GOTRUE_JWT_KEYS
// as a JSON array of keys (an object ends its start), so the platform's
// lines must take one.
func TestAuthFixed_TakesTheKeyArray(t *testing.T) {
	p := authcfg.Platform{BaseURL: "https://x.sp.test", DatabaseURL: "postgres://u:p@127.0.0.1:5432/postgres", JWTKeys: "[]", JWTSecret: strings.Repeat("s", 32)}
	if _, err := authcfg.Fixed(p); err != nil {
		t.Fatalf("authcfg.Fixed refuses the key array: %v", err)
	}
}

func authLines(t *testing.T, data []byte) map[string]string {
	t.Helper()
	m := map[string]string{}
	for _, l := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if _, dup := m[k]; !ok || dup || len(v) < 2 || v[0] != v[len(v)-1] || (v[0] != '\'' && v[0] != '"') {
			t.Fatalf("line %q", l)
		}
		m[k] = v[1 : len(v)-1]
	}
	return m
}

// TestAuthFile_LinesKeysAndSecrets: the file holds the settings and the
// platform's lines; the key set is an array of the server's private key
// (sign, verify) and the project's anon and service_role public keys
// (verify), never the external issuer's; the database address is the
// cluster's with the password escaped; the shared secret is long, stable,
// the key's own and no key material. It is written 0400 at the server's
// TestAuthKey_InTheProjectsKeySets: the public half of the server's key,
// carried among a project's keys as class auth under the key's own id,
// goes into the key set PostgREST, Realtime and the function runtime read
// and into the route entry (so they accept what the server signs), and is
// not given to the server a second time.
func TestAuthKey_InTheProjectsKeySets(t *testing.T) {
	a, _, s, _ := authAgent(t)
	block, _ := pem.Decode([]byte(s.Auth.SigningKey))
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub := &k.(*rsa.PrivateKey).PublicKey
	with := s
	with.Keys = append(slices.Clone(s.Keys), jwtx.Key{KID: jwtx.KID(pub), Class: jwtx.ClassAuth, Pub: pub})
	set, err := renderJWKS(with.Keys)
	if err != nil {
		t.Fatal(err)
	}
	back, err := jwtx.ParseJWKS(set, "issuer")
	if err != nil || len(back) != len(with.Keys) || !slices.ContainsFunc(back, func(k jwtx.Key) bool { return k.KID == jwtx.KID(pub) }) {
		t.Errorf("the services' key set lacks the Auth key: %v, %d keys", err, len(back))
	}
	if r := a.RouteFor(with, "active"); !slices.ContainsFunc(r.Keys, func(k routes.Key) bool { return k.KID == jwtx.KID(pub) && k.Class == "auth" }) {
		t.Error("the route entry lacks the Auth key")
	}
	one, _, err := a.authFile(s)
	two, _, err2 := a.authFile(with)
	if err != nil || err2 != nil || string(one) != string(two) {
		t.Errorf("the server's file differs with its own key among the project's: %v, %v", err, err2)
	}
}

// uid, and nothing of it is in the container's arguments.
func TestAuthFile_LinesKeysAndSecrets(t *testing.T) {
	a, f, s, _ := authAgent(t)
	data, mac, err := a.authFile(s)
	if err != nil {
		t.Fatal(err)
	}
	m := authLines(t, data)
	base := "https://" + s.Ref + ".sp.test/auth/v1"
	for k, want := range map[string]string{"API_EXTERNAL_URL": base, "GOTRUE_JWT_ISSUER": base, "GOTRUE_API_PORT": "9999",
		"GOTRUE_DISABLE_SIGNUP": "false", "GOTRUE_SMTP_PASS": "smtp-secret-1",
		"GOTRUE_DB_DATABASE_URL": "postgres://supabase_auth_admin:pw%2Fwith%40odd%3Achars%231@" + a.cfg.ClusterAddr(s.SubnetIndex).String() + ":5432/postgres?sslmode=disable"} {
		if m[k] != want {
			t.Errorf("%s is %q, want %q", k, m[k], want)
		}
	}
	var keys []map[string]any
	if err := json.Unmarshal([]byte(m["GOTRUE_JWT_KEYS"]), &keys); err != nil || len(keys) != 3 {
		t.Fatalf("the key set: %v, %d keys", err, len(keys))
	}
	if ops := fmt.Sprint(keys[0]["key_ops"]); ops != "[sign verify]" || keys[0]["d"] == nil || keys[0]["alg"] != "RS256" || keys[0]["kid"] == "" {
		t.Errorf("the first key is not the signing key: ops %s", ops)
	}
	for i, class := range []jwtx.Class{"anon", "service_role"} {
		k := keys[i+1]
		want := s.Keys[slices.IndexFunc(s.Keys, func(k jwtx.Key) bool { return k.Class == class })]
		if k["kid"] != want.KID || fmt.Sprint(k["key_ops"]) != "[verify]" || k["d"] != nil || k["p"] != nil {
			t.Errorf("key %d is not the public %s key, verify only", i+1, class)
		}
	}
	// The shared secret is the spec's, once, under the server's name alone;
	// the spec's map is left whole, and a spec without it is refused.
	if m["GOTRUE_JWT_SECRET"] != authTestSecret || strings.Count(string(data), authTestSecret) != 1 {
		t.Error("the shared secret is not the spec's, once")
	}
	if s.Auth.Secrets[authSecretKey] != authTestSecret || len(s.Auth.Secrets) != 2 {
		t.Error("the render changed the spec's secrets")
	}
	again, mac2, _ := a.authFile(s)
	if string(again) != string(data) || mac2 != mac {
		t.Error("two renders of one spec differ")
	}
	for name, secrets := range map[string]map[string]string{"none": nil, "short": {authSecretKey: "short"}} {
		bare := s
		bare.Auth = &AuthSpec{Config: map[string]string{}, Secrets: secrets, SigningKey: s.Auth.SigningKey, LoginPassword: s.Auth.LoginPassword}
		if _, _, err := a.authFile(bare); err == nil || strings.Contains(err.Error(), "short\"") {
			t.Errorf("shared secret %s: %v", name, err)
		}
	}
	// A change of a setting leaves the start-only digest; a change of the
	// password or of a key changes it.
	set := s
	set.Auth = &AuthSpec{Config: map[string]string{"DISABLE_SIGNUP": "true"}, Secrets: s.Auth.Secrets, SigningKey: s.Auth.SigningKey, LoginPassword: s.Auth.LoginPassword}
	if _, m2, _ := a.authFile(set); m2 != mac {
		t.Error("a setting changed the start-only digest")
	}
	pw := s
	pw.Auth = &AuthSpec{Config: map[string]string{}, Secrets: s.Auth.Secrets, SigningKey: s.Auth.SigningKey, LoginPassword: "another"}
	if _, m2, _ := a.authFile(pw); m2 == mac {
		t.Error("another database password left the start-only digest")
	}
	rot := s
	rot.Keys = slices.Clone(s.Keys)
	rot.Keys[1].KID = "rotated"
	if _, m2, err := a.authFile(rot); err != nil || m2 == mac {
		t.Errorf("another service_role key left the start-only digest (%v)", err)
	}

	if err := a.EnableAuth(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	w := f.writes[filepath.Join(a.authRenderDir(s.Ref), authEnvFile)]
	if w.Mode != 0o400 || w.UID != svccfg.AuthUID || w.GID != svccfg.AuthUID || string(w.Data) != string(data) {
		t.Errorf("the file was written %o at %d:%d", w.Mode, w.UID, w.GID)
	}
	ents, _ := os.ReadDir(a.authRenderDir(s.Ref))
	if len(ents) != 1 || ents[0].Name() != authEnvFile {
		t.Errorf("the directory holds %v", ents)
	}
	c := f.ctrs[svccfg.AuthName(s.Ref)]
	record := strings.Join(c.Argv, "\x00") + fmt.Sprint(c.Labels) + strings.Join(f.calls(), "\x00")
	for what, secret := range map[string]string{"the database password": authTestPassword, "its escaped form": "pw%2Fwith", "the shared secret": authTestSecret,
		"the mailer's password": "smtp-secret-1", "the private exponent": fmt.Sprint(keys[0]["d"]), "the key's PEM": "PRIVATE KEY"} {
		if strings.Contains(record, secret) {
			t.Errorf("%s is in a container argument, a label or a call", what)
		}
	}
}

func TestAuthKeySet_Refusals(t *testing.T) {
	a, _, s, _ := authAgent(t)
	ec := "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIBtLhBvy8tHA4nLdJ0u5f0gT0G6vZ4a9p1X4r0b1uYxF\n-----END PRIVATE KEY-----\n"
	for what, change := range map[string]func(*Spec){
		"no anon key":         func(s *Spec) { s.Keys = s.Keys[1:] },
		"no service_role key": func(s *Spec) { s.Keys = slices.Delete(slices.Clone(s.Keys), 1, 2) },
		"another Auth key": func(s *Spec) {
			s.Keys = append(slices.Clone(s.Keys), jwtx.Key{KID: "other", Class: jwtx.ClassAuth, Pub: s.Keys[0].Pub})
		},
		"a key named twice": func(s *Spec) {
			s.Keys = append(slices.Clone(s.Keys), jwtx.Key{KID: s.Keys[0].KID, Class: "service_role", Pub: s.Keys[0].Pub})
		},
		"a weak public key": func(s *Spec) { s.Keys = append(slices.Clone(s.Keys), fixedKeyOf("service_role")) },
		"not PEM":           func(s *Spec) { s.Auth.SigningKey = "secret" },
		"two blocks":        func(s *Spec) { s.Auth.SigningKey += s.Auth.SigningKey },
		"not RSA":           func(s *Spec) { s.Auth.SigningKey = ec },
		"a PKCS #1 key": func(s *Spec) {
			s.Auth.SigningKey = strings.ReplaceAll(s.Auth.SigningKey, "PRIVATE KEY", "RSA PRIVATE KEY")
		},
		"no key":            func(s *Spec) { s.Auth.SigningKey = "" },
		"no password":       func(s *Spec) { s.Auth.LoginPassword = "" },
		"a refused setting": func(s *Spec) { s.Auth.Config = map[string]string{"JWT_EXP": "1"} },
		"Auth off":          func(s *Spec) { s.Auth = nil },
	} {
		c := s
		if s.Auth != nil {
			au := *s.Auth
			c.Auth = &au
		}
		change(&c)
		err := a.EnableAuth(context.Background(), c)
		if err == nil {
			t.Errorf("%s: enabled", what)
		} else if strings.Contains(err.Error(), "BEGIN") || strings.Contains(err.Error(), authTestPassword) {
			t.Errorf("%s: the error carries a secret", what)
		}
	}
	if cs, _ := authsOf(context.Background(), s.Ref); len(cs) != 0 {
		t.Error("a refused spec made a container")
	}
	// The project's own Auth key beside the two is accepted.
	key, _ := pem.Decode([]byte(s.Auth.SigningKey))
	priv, _ := x509.ParsePKCS8PrivateKey(key.Bytes)
	pub := &priv.(*rsa.PrivateKey).PublicKey
	s.Keys = append(s.Keys, jwtx.Key{KID: jwtx.KID(pub), Class: jwtx.ClassAuth, Pub: pub})
	if _, _, err := a.authFile(s); err != nil {
		t.Errorf("control, the project's Auth key in the spec: %v", err)
	}
}

func fixedKeyOf(class jwtx.Class) jwtx.Key {
	k := fixedKey()
	k.KID, k.Class = "weak", class
	k.Pub = &rsa.PublicKey{N: k.Pub.N.Rsh(k.Pub.N, 1024), E: 65537}
	return k
}

// TestAuthArgs_Hardening: the create arguments as the server is meant to
// run, and nothing that weakens them.
func TestAuthArgs_Hardening(t *testing.T) {
	a, _, s, _ := authAgent(t)
	flags, tail, err := a.authArgs(s)
	if err != nil {
		t.Fatal(err)
	}
	img, err := nodecfg.AuthImage()
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(flags, " ")
	for _, want := range []string{"create --pull never --name auth-" + s.Ref + " ", "--user 65522:65522", "--cap-drop ALL",
		"--security-opt no-new-privileges", "--security-opt seccomp=" + a.seccompFile(), "--read-only",
		"--memory 128m --memory-swap 128m", "--pids-limit 64", "--network auth --ip " + svccfg.AuthAddr(a.cfg, s.SubnetIndex).String(),
		"--sysctl net.ipv4.ip_forward=0", "--sysctl net.ipv6.conf.all.disable_ipv6=1", "--dns-search .",
		"--label supapace.role=auth", "--label supapace.ref=" + s.Ref, "-v " + a.authRenderDir(s.Ref) + ":/etc/auth:ro"} {
		if !strings.Contains(argv+" ", want) {
			t.Errorf("argv lacks %q:\n%s", want, argv)
		}
	}
	for _, d := range a.cfg.FnDNS() {
		if !strings.Contains(argv, "--dns "+d) {
			t.Errorf("argv lacks the resolver %s", d)
		}
	}
	for _, bad := range []string{"--restart", "--cap-add", "--privileged", "--pid ", "--network host", " -e ", "--env", "-p ", "--publish", "--add-host", "--tmpfs", a.p.CADir()} {
		if strings.Contains(argv+" ", bad) {
			t.Errorf("argv carries %q", bad)
		}
	}
	if n := strings.Count(argv, " -v "); n != 1 {
		t.Errorf("%d mounts", n)
	}
	if !slices.Equal(tail, []string{"--", img, "auth", "-d", "/etc/auth"}) {
		t.Errorf("image and command %q", tail)
	}
}

// TestAuthHosts_DevelopmentNodeOnly: the names file gives --add-host
// options on a development node alone, for names of one label under the
// node's domain and IPv4 addresses; anything else in it refuses the
// arguments. The node CA is trusted beside the image's roots where the
// node has one, and a copy of the certificate alone is mounted.
func TestAuthHosts_DevelopmentNodeOnly(t *testing.T) {
	a, f, s, _ := authAgent(t)
	dir := filepath.Dir(a.p.NodeJSON())
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(authHostsFile, "idp.sp.test 198.51.100.9\n\nmail.sp.test   198.51.100.9\n")
	if flags, _, err := a.authArgs(s); err != nil || strings.Contains(strings.Join(flags, " "), "--add-host") {
		t.Fatalf("a node without the marker read the names: %v", err)
	}
	write("dev-mode", "")
	flags, _, err := a.authArgs(s)
	if err != nil || !strings.Contains(strings.Join(flags, " "), "--add-host idp.sp.test:198.51.100.9 --add-host mail.sp.test:198.51.100.9") {
		t.Fatalf("the development node's names: %v %q", err, flags)
	}
	for what, body := range map[string]string{"another domain": "idp.example.test 198.51.100.9\n", "two labels": "a.b.sp.test 198.51.100.9\n",
		"the domain itself": "sp.test 198.51.100.9\n", "an IPv6 address": "idp.sp.test 2001:db8::1\n", "no address": "idp.sp.test\n",
		"an option": "idp.sp.test 198.51.100.9 --privileged\n", "upper case": "IDP.sp.test 198.51.100.9\n",
		"too many": strings.Repeat("idp.sp.test 198.51.100.9\n", authHostsMax+1), "too large": strings.Repeat("\n", 5000)} {
		write(authHostsFile, body)
		if _, _, err := a.authArgs(s); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	os.Remove(filepath.Join(dir, authHostsFile))

	if err := os.MkdirAll(a.p.CADir(), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"ca.pem": testCACert, "ca.key": "CAKEY"} {
		if err := os.WriteFile(filepath.Join(a.p.CADir(), name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.EnableAuth(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(f.ctrs[svccfg.AuthName(s.Ref)].Argv, " ")
	if !strings.Contains(argv, "-e SSL_CERT_DIR=/etc/ssl/certs:/etc/auth/ca") || strings.Contains(argv, a.p.CADir()) {
		t.Errorf("the CA's trust: %s", argv)
	}
	if b, _ := os.ReadFile(filepath.Join(a.authRenderDir(s.Ref), "ca", "ca.pem")); string(b) != testCACert {
		t.Errorf("the certificate's copy: %q", b)
	}
	if ents, _ := os.ReadDir(filepath.Join(a.authRenderDir(s.Ref), "ca")); len(ents) != 1 {
		t.Errorf("the CA directory holds %d entries", len(ents))
	}
}

func authIndex(events []string, e string) int { return slices.Index(events, e) }

// TestEnableAuth_OrderOfAFirstEnable: the login's verifier, then the file,
// then the container — created on the Auth network, connected to the
// project's, gated, started —, then its health, the auth functions written
// again, and the served settings read back. A second enable of the same
// spec changes nothing.
func TestEnableAuth_OrderOfAFirstEnable(t *testing.T) {
	a, f, s, g := authAgent(t)
	ctx := context.Background()
	f.resetLog()
	if err := a.EnableAuth(ctx, s); err != nil {
		t.Fatal(err)
	}
	name := svccfg.AuthName(s.Ref)
	c := f.ctrs[name]
	if c == nil || !c.Running || c.Restart != "no" || c.Nets["auth"] != svccfg.AuthAddr(a.cfg, s.SubnetIndex).String() ||
		c.Nets["proj-"+s.Ref] != svccfg.AuthProjectAddr(a.cfg, s.SubnetIndex).String() || len(c.Nets) != 2 {
		t.Fatalf("the server: %+v", c)
	}
	log := f.calls()
	at := func(prefix string) int {
		return slices.IndexFunc(log, func(l string) bool { return strings.HasPrefix(l, prefix) })
	}
	order := []int{at("write " + filepath.Join(a.authRenderDir(s.Ref), authEnvFile)), at("docker create "), at("docker network connect --ip " + c.Nets["proj-"+s.Ref] + " -- proj-" + s.Ref + " " + name),
		at("nft check"), at("docker start -- " + name)}
	if !slices.IsSorted(order) || order[0] < 0 {
		t.Fatalf("calls out of order %v:\n%s", order, strings.Join(log, "\n"))
	}
	ev := []int{authIndex(g.events, "session auth login"), authIndex(g.events, "verifier"), authIndex(g.events, "GET /health"),
		authIndex(g.events, "session auth functions"), authIndex(g.events, "functions"), authIndex(g.events, "GET /settings")}
	if !slices.IsSorted(ev) || ev[0] != 0 {
		t.Fatalf("events out of order %v: %q", ev, g.events)
	}
	f.resetLog()
	g.events = nil
	if err := a.EnableAuth(ctx, s); err != nil {
		t.Fatal(err)
	}
	if m := f.mutations(); len(m) != 0 || slices.Contains(g.events, "functions") {
		t.Fatalf("a second enable changed something: %q %q", m, g.events)
	}
	if !slices.Contains(g.events, "verifier") {
		t.Error("a second enable did not set the verifier")
	}
}

// TestEnableAuth_AChangedSettingIsReadBack: a change GET /settings shows is
// taken by the running server itself, and the enable returns once the
// server serves it: no container is made. A server that keeps serving its
// earlier settings — a reload that failed without a word — is the enable's
// error; the next enable then makes the server again, and it serves the
// file. A change GET /settings cannot show makes the server again at once.
func TestEnableAuth_AChangedSettingIsReadBack(t *testing.T) {
	a, f, s, g := authAgent(t)
	ctx := context.Background()
	if err := a.EnableAuth(ctx, s); err != nil {
		t.Fatal(err)
	}
	with := func(cfg map[string]string, secrets map[string]string) Spec {
		c := s
		secrets = maps.Clone(secrets)
		if secrets == nil {
			secrets = map[string]string{}
		}
		secrets[authSecretKey] = authTestSecret
		c.Auth = &AuthSpec{Config: cfg, Secrets: secrets, SigningKey: s.Auth.SigningKey, LoginPassword: s.Auth.LoginPassword}
		return c
	}
	id := f.ctrs[svccfg.AuthName(s.Ref)].ID
	f.resetLog()
	closed := with(map[string]string{"DISABLE_SIGNUP": "true", "EXTERNAL_GITHUB_ENABLED": "true", "EXTERNAL_GITHUB_CLIENT_ID": "id"}, s.Auth.Secrets)
	if err := a.EnableAuth(ctx, closed); err != nil {
		t.Fatal(err)
	}
	if f.ctrs[svccfg.AuthName(s.Ref)].ID != id || len(f.argv("create")) != 0 {
		t.Fatal("a shown change made the server again")
	}
	if !strings.Contains(g.loaded, "GOTRUE_DISABLE_SIGNUP='true'") {
		t.Fatal("the server did not read the change")
	}

	g.deaf = true
	err := a.EnableAuth(ctx, with(map[string]string{"MAILER_AUTOCONFIRM": "true"}, s.Auth.Secrets))
	if err == nil || !strings.Contains(err.Error(), "did not take its changed settings") {
		t.Fatalf("a reload that failed without a word: %v", err)
	}
	if f.ctrs[svccfg.AuthName(s.Ref)].ID != id {
		t.Fatal("the failed reload made the server again by itself")
	}
	if err := a.EnableAuth(ctx, with(map[string]string{"MAILER_AUTOCONFIRM": "true"}, s.Auth.Secrets)); err != nil {
		t.Fatalf("the enable after it: %v", err)
	}
	if f.ctrs[svccfg.AuthName(s.Ref)].ID == id || !strings.Contains(g.loaded, "GOTRUE_MAILER_AUTOCONFIRM='true'") {
		t.Fatal("the enable after a failed reload did not make the server again")
	}
	g.deaf = false

	id = f.ctrs[svccfg.AuthName(s.Ref)].ID
	g.events = nil
	if err := a.EnableAuth(ctx, with(map[string]string{"MAILER_AUTOCONFIRM": "true"}, map[string]string{"SMTP_PASS": "smtp-secret-2"})); err != nil {
		t.Fatal(err)
	}
	if f.ctrs[svccfg.AuthName(s.Ref)].ID == id || !strings.Contains(g.loaded, "smtp-secret-2") || !slices.Contains(g.events, "functions") {
		t.Fatal("a change the settings document cannot show did not make the server again")
	}
}

// TestEnableAuth_OtherKeysOrPasswordMakeItAgain: a rotated service key and
// another database password each make the container again; the same spec
// again does not.
func TestEnableAuth_OtherKeysOrPasswordMakeItAgain(t *testing.T) {
	a, f, s, _ := authAgent(t)
	ctx := context.Background()
	if err := a.EnableAuth(ctx, s); err != nil {
		t.Fatal(err)
	}
	id := func() string { return f.ctrs[svccfg.AuthName(s.Ref)].ID }
	first := id()
	rot := s
	rot.Keys = slices.Clone(s.Keys)
	rot.Keys[1].KID = "rotated"
	if err := a.EnableAuth(ctx, rot); err != nil || id() == first {
		t.Fatalf("a rotated service key: %v, made again %v", err, id() != first)
	}
	second := id()
	pw := rot
	pw.Auth = &AuthSpec{Config: s.Auth.Config, Secrets: s.Auth.Secrets, SigningKey: s.Auth.SigningKey, LoginPassword: "another-password"}
	if err := a.EnableAuth(ctx, pw); err != nil || id() == second {
		t.Fatalf("another database password: %v, made again %v", err, id() != second)
	}
	third := id()
	if err := a.EnableAuth(ctx, pw); err != nil || id() != third {
		t.Fatalf("control, the same spec: %v, made again %v", err, id() != third)
	}
}

// TestEnableAuth_GateAndStartFailures: a refusal of the start gate removes
// the container unstarted; a server that ends at its start, one that never
// answers and one that serves other settings than its file's are errors.
func TestEnableAuth_GateAndStartFailures(t *testing.T) {
	a, f, s, g := authAgent(t)
	ctx := context.Background()
	name := svccfg.AuthName(s.Ref)
	const b = "bbbbbbbbbb0123456789"
	squat := f.ctr(fakeCtr{Name: "auth-" + b, Running: true, CapDrop: []string{"ALL"}, Sysctls: noForward(),
		Labels: map[string]string{"supapace.role": "auth", "supapace.ref": b},
		Nets:   map[string]string{"auth": svccfg.AuthAddr(a.cfg, s.SubnetIndex).String()}})
	err := a.EnableAuth(ctx, s)
	if !errors.Is(err, ErrContainment) || !strings.Contains(err.Error(), "the address of the Auth server of "+s.Ref) {
		t.Fatalf("another server at this project's address: %v", err)
	}
	if f.ctrs[name] != nil || len(f.argv("start")) != 0 {
		t.Fatal("the refused server was left or started")
	}
	squat.Nets["auth"] = svccfg.AuthAddr(a.cfg, s.SubnetIndex+1).String()
	for what, set := range map[string]func(on bool){
		"containment_failed": func(on bool) { a.SetContainmentFailed(on) },
		"unverified tables": func(on bool) {
			f.nftErr = nil
			if on {
				f.nftErr = errors.New("tables differ")
			}
		},
		"a foreign network named auth": func(on bool) { f.nets["auth"].Internal = on },
	} {
		set(true)
		if err := a.EnableAuth(ctx, s); !errors.Is(err, ErrContainment) || f.ctrs[name] != nil {
			t.Errorf("%s: %v, container left %v", what, err, f.ctrs[name] != nil)
		}
		set(false)
	}
	f.failVerb["start"] = errors.New("docker: no such image")
	if err := a.EnableAuth(ctx, s); err == nil {
		t.Error("a failed start succeeded")
	}
	delete(f.failVerb, "start")
	g.down = true
	if err := a.EnableAuth(ctx, s); err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Errorf("a server that never answers: %v", err)
	}
	g.down = false
	if err := a.EnableAuth(ctx, s); err != nil {
		t.Fatalf("control: %v", err)
	}
	// The functions' re-apply failing is the enable's error.
	t.Cleanup(swap(&bootstrapReapplyAuthFunctions, func(context.Context, *pgx.Conn) error { return errors.New("auth.uid has another body") }))
	f.ctrs[name].Running = false
	if err := a.EnableAuth(ctx, s); err == nil || !strings.Contains(err.Error(), "another body") {
		t.Errorf("a failed re-apply: %v", err)
	}
}

func authMember(name, role, ref string, nets map[string]string) ctrConf {
	var c ctrConf
	c.Name, c.Labels, c.Sysctls = "/"+name, map[string]string{"supapace.role": role, "supapace.ref": ref}, noForward()
	c.Networks = map[string]struct {
		IPAMConfig *struct{ IPv4Address string }
		IPAddress  string
	}{}
	for n, a := range nets {
		c.Networks[n] = struct {
			IPAMConfig *struct{ IPv4Address string }
			IPAddress  string
		}{IPAddress: a}
	}
	return c
}

// TestGate_AuthMembers: who may be on the Auth network, and the Auth
// server's place on its project's network.
func TestGate_AuthMembers(t *testing.T) {
	a, _, s, _ := authAgent(t)
	own := svccfg.AuthAddr(a.cfg, s.SubnetIndex).String()
	other := svccfg.AuthAddr(a.cfg, s.SubnetIndex+1).String()
	gw := svccfg.Static(a.cfg).GatewayAuth.String()
	const b = "bbbbbbbbbb0123456789"
	on := func(addr string) map[string]string { return map[string]string{"auth": addr} }
	unsafe := authMember("auth-"+b, "auth", b, on(other))
	unsafe.Sysctls = nil
	for _, tc := range []struct {
		what string
		c    ctrConf
		ok   bool
	}{
		{"own server at its address", authMember("auth-"+s.Ref, "auth", s.Ref, map[string]string{"auth": own, "proj-" + s.Ref: "x"}), true},
		{"own server at another project's address", authMember("auth-"+s.Ref, "auth", s.Ref, on(other)), false},
		{"another server at its address", authMember("auth-"+b, "auth", b, map[string]string{"auth": other, "proj-" + b: "x"}), true},
		{"another server at this project's address", authMember("auth-"+b, "auth", b, on(own)), false},
		{"a server named for another ref", authMember("auth-"+b, "auth", s.Ref, on(other)), false},
		{"a server without the role", authMember("auth-"+b, "fn", b, on(other)), false},
		{"a server of a malformed ref", authMember("auth-B", "auth", "B", on(other)), false},
		{"a server at the gateway's address", authMember("auth-"+b, "auth", b, on(gw)), false},
		{"a server past the range", authMember("auth-"+b, "auth", b, on(svccfg.AuthAddr(a.cfg, a.cfg.Slices()-1).Next().String())), false},
		{"a server also on platform", authMember("auth-"+b, "auth", b, map[string]string{"auth": other, "platform": "10.212.0.200"}), false},
		{"a server also on another project's network", authMember("auth-"+b, "auth", b, map[string]string{"auth": other, "proj-" + s.Ref: "x"}), false},
		{"a server that forwards", unsafe, false},
		{"the gateway at its address", authMember("sp-gateway", "gateway", "", on(gw)), true},
		{"the gateway elsewhere", authMember("sp-gateway", "gateway", "", on(other)), false},
		{"the pooler", authMember("sp-pooler", "pooler", "", on("10.212.24.3")), false},
		{"a cluster", authMember("pg-"+s.Ref, "cluster", s.Ref, on("10.212.24.5")), false},
		{"a runtime", authMember(fnTestName(b), "fn", b, on(other)), false},
		{"anything else", authMember("x", "", "", on("10.212.24.6")), false},
	} {
		if why := a.authViolation(tc.c, s); (why == "") != tc.ok {
			t.Errorf("%s: %q", tc.what, why)
		}
	}
	if why := a.authViolation(authMember("x", "", "", map[string]string{"platform": "10.212.0.9"}), s); why != "" {
		t.Errorf("a container off the network: %q", why)
	}
	// Without a project (the node check) no address is anyone's own.
	if why := a.authViolation(authMember("auth-"+b, "auth", b, on(own)), Spec{}); why != "" {
		t.Errorf("the node check's view: %q", why)
	}
	// The project's network: the server at its address there, and nowhere else on it.
	proj := svccfg.AuthProjectAddr(a.cfg, s.SubnetIndex).String()
	if why := a.memberViolation(authMember("auth-"+s.Ref, "auth", s.Ref, map[string]string{"proj-" + s.Ref: proj}), s.Ref, s.SubnetIndex); why != "" {
		t.Errorf("the server on its project's network: %q", why)
	}
	for what, c := range map[string]ctrConf{
		"at the cluster's address": authMember("auth-"+s.Ref, "auth", s.Ref, map[string]string{"proj-" + s.Ref: a.cfg.ClusterAddr(s.SubnetIndex).String()}),
		"another project's server": authMember("auth-"+b, "auth", b, map[string]string{"proj-" + s.Ref: proj}),
	} {
		if why := a.memberViolation(c, s.Ref, s.SubnetIndex); why == "" {
			t.Errorf("%s: admitted to the project's network", what)
		}
	}
}

// TestCheckContainment_AuthMembers: the start gate of a project's
// containers judges the Auth network's members and the project's own
// server, with Auth on or off; the node check's row does without a project.
func TestCheckContainment_AuthMembers(t *testing.T) {
	a, f, s, _ := authAgent(t)
	ctx := context.Background()
	if err := a.EnableAuth(ctx, s); err != nil {
		t.Fatal(err)
	}
	off := s
	off.Auth = nil
	for _, sp := range []Spec{s, off} {
		if err := a.CheckContainment(ctx, sp); err != nil {
			t.Fatalf("control: %v", err)
		}
	}
	if err := a.checkAuthMembers(ctx); err != nil {
		t.Fatalf("control, the node check: %v", err)
	}
	if err := a.checkNetworks([]dockerNet{{"auth", "bridge"}}, nil); err != nil {
		t.Errorf("the node check does not know the network: %v", err)
	}
	if r := rows(t, a)["auth-members"]; !r.OK {
		t.Errorf("the row auth-members: %+v", r)
	}
	name := svccfg.AuthName(s.Ref)
	for what, change := range map[string]func() func(){
		"a stranger on the network": func() func() {
			f.ctr(fakeCtr{Name: "sp-test-x", Running: true, CapDrop: []string{"ALL"}, Nets: map[string]string{"auth": "10.212.24.9"}})
			return func() { delete(f.ctrs, "sp-test-x") }
		},
		"a server with a capability": func() func() {
			f.ctrs[name].CapAdd = []string{"NET_RAW"}
			return func() { f.ctrs[name].CapAdd = nil }
		},
		"a server with a restart policy": func() func() {
			f.ctrs[name].Restart = "always"
			return func() { f.ctrs[name].Restart = "no" }
		},
	} {
		undo := change()
		for _, sp := range []Spec{s, off} {
			if err := a.CheckContainment(ctx, sp); !errors.Is(err, ErrContainment) {
				t.Errorf("%s (Auth on: %v): %v", what, sp.Auth != nil, err)
			}
		}
		if what != "a server with a restart policy" {
			if err := a.checkAuthMembers(ctx); err == nil {
				t.Errorf("%s: the node check passed", what)
			}
			if r := rows(t, a)["auth-members"]; r.OK {
				t.Errorf("%s: the row auth-members passed", what)
			}
		}
		undo()
	}
	f.nets["auth"].Internal = true
	if err := a.checkAuthMembers(ctx); err == nil {
		t.Error("another network named auth passed the node check")
	}
	delete(f.nets, "auth")
	if err := a.checkAuthMembers(ctx); err != nil {
		t.Errorf("no network: %v", err)
	}
}

func TestEnsureAuthNetwork_ForeignRefused(t *testing.T) {
	a, f, _ := newTestAgent(t)
	ctx := context.Background()
	if err := a.EnsureAuthNetwork(ctx); err != nil {
		t.Fatal(err)
	}
	want := "docker network create --driver bridge --subnet 10.212.24.0/21 --ipv6=false -o com.docker.network.bridge.name=spa0 -- auth"
	if m := f.mutations(); !slices.Equal(m, []string{want}) {
		t.Fatalf("calls %q", m)
	}
	if err := a.EnsureAuthNetwork(ctx); err != nil || len(f.mutations()) != 1 {
		t.Fatalf("a second ensure: %v", err)
	}
	for what, change := range map[string]func(n *fakeNet){
		"another bridge": func(n *fakeNet) { n.BridgeName = "br-x" }, "another subnet": func(n *fakeNet) { n.Subnet = "10.212.16.0/21" },
		"internal": func(n *fakeNet) { n.Internal = true }, "IPv6": func(n *fakeNet) { n.IPv6 = true },
		"another option": func(n *fakeNet) { n.Options["com.docker.network.bridge.enable_icc"] = "true" },
	} {
		f.net(fakeNet{Network: dockerx.Network{Name: "auth", Subnet: a.cfg.Auth(), BridgeName: "spa0", Options: map[string]string{"com.docker.network.bridge.name": "spa0"}}})
		change(f.nets["auth"])
		if err := a.EnsureAuthNetwork(ctx); !errors.Is(err, ErrContainment) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if len(f.argv("network", "rm")) != 0 || len(f.mutations()) != 1 {
		t.Error("a foreign network was removed or made again")
	}
}

// TestEnsureGateway_JoinsTheAuthNetworkAsItRuns: a gateway made before the
// node had the Auth network is attached to it at its address while it runs,
// below the ingress network for the default route; it is not made again.
func TestEnsureGateway_JoinsTheAuthNetworkAsItRuns(t *testing.T) {
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	writeTLS(t, a)
	ctx := context.Background()
	if err := a.EnsureGateway(ctx); err != nil {
		t.Fatal(err)
	}
	gw := f.ctrs["sp-gateway"]
	delete(gw.Nets, "auth")
	delete(f.nets, "auth")
	id := gw.ID
	f.resetLog()
	if err := a.EnsureGateway(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{"docker network create --driver bridge --subnet 10.212.24.0/21 --ipv6=false -o com.docker.network.bridge.name=spa0 -- auth",
		"docker network connect --ip 10.212.24.2 --gw-priority -1 -- auth sp-gateway"}
	if m := f.mutations(); !slices.Equal(m, want) || f.ctrs["sp-gateway"].ID != id || !gw.Running {
		t.Fatalf("calls %q", m)
	}
	f.resetLog()
	if err := a.EnsureGateway(ctx); err != nil || len(f.mutations()) != 0 {
		t.Fatalf("a third ensure: %v %q", err, f.mutations())
	}
	gw.Nets["auth"] = "10.212.24.9"
	if err := a.EnsureGateway(ctx); err != nil || f.ctrs["sp-gateway"].ID == id {
		t.Fatalf("a gateway at another address there was kept: %v", err)
	}
}

// TestDisableAuth_RemovesServerFilesAndPassword, and the node-wide stop
// kills a running server.
func TestDisableAuth_RemovesServerFilesAndPassword(t *testing.T) {
	a, f, s, g := authAgent(t)
	ctx := context.Background()
	if err := a.EnableAuth(ctx, s); err != nil {
		t.Fatal(err)
	}
	name := svccfg.AuthName(s.Ref)
	if err := a.StopAllTenants(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.ctrs[name]; c.Running || len(c.Nets) != 0 || !slices.ContainsFunc(f.argv("kill"), func(x []string) bool { return slices.Equal(x, []string{"kill", "--", name}) }) {
		t.Fatalf("the node-wide stop left the server: running %v, networks %v", c.Running, c.Nets)
	}
	// The project's network cannot be removed under a server: its removal takes the server first.
	if err := a.EnableAuth(ctx, s); err != nil {
		t.Fatal(err)
	}
	delete(f.ctrs, "pg-"+s.Ref)
	delete(f.ctrs, "postgrest-"+s.Ref)
	if err := a.RemoveNetwork(ctx, s.Ref); err != nil || f.ctrs[name] != nil || f.nets["proj-"+s.Ref] != nil {
		t.Fatalf("the project network's removal: %v, server left %v", err, f.ctrs[name] != nil)
	}
	healthy(a, f, s)
	tenants(a, f, s)
	if err := a.EnableAuth(ctx, s); err != nil {
		t.Fatal(err)
	}
	g.events = nil
	off := s
	off.Auth = nil
	for range 2 {
		if err := a.DisableAuth(ctx, off); err != nil {
			t.Fatal(err)
		}
	}
	if f.ctrs[name] != nil {
		t.Error("the server is left")
	}
	if _, err := os.Lstat(a.authRenderDir(s.Ref)); !os.IsNotExist(err) {
		t.Errorf("the rendered files are left: %v", err)
	}
	if n := len(g.events); n != 4 || g.events[0] != "session auth login" || g.events[1] != "login off" {
		t.Errorf("events %q", g.events)
	}
	if r := a.checkAuth(ctx, off); !r[0].OK || r[0].Name != "svc-auth" || r[0].Detail != "off" {
		t.Errorf("the row after the disable: %+v", r)
	}
	// A cluster that does not run, or is gone: server and files still go, no
	// session is tried, no error. A session that fails on a running cluster
	// is the error.
	for _, gone := range []bool{false, true} {
		if err := a.EnableAuth(ctx, s); err != nil {
			t.Fatal(err)
		}
		if f.ctrs["pg-"+s.Ref].Running = false; gone {
			delete(f.ctrs, "pg-"+s.Ref)
		}
		g.events = nil
		err := a.DisableAuth(ctx, off)
		_, lerr := os.Lstat(a.authRenderDir(s.Ref))
		if err != nil || f.ctrs[name] != nil || !os.IsNotExist(lerr) || len(g.events) != 0 {
			t.Errorf("cluster gone %v: %v, server left %v, files %v, events %q", gone, err, f.ctrs[name] != nil, lerr, g.events)
		}
		healthy(a, f, s)
		tenants(a, f, s)
	}
	swap(&bootstrapDisableAuth, func(context.Context, *pgx.Conn) error { return errors.New("refused") })
	if err := a.DisableAuth(ctx, off); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("a failed removal of the password on a running cluster: %v", err)
	}
}

// TestRoundAuth: the round removes servers nobody wants, makes an ended or
// absent one again with a back-off and one alert, and makes a running one
// again after it missed its health check authMissesMax rounds in a row.
func TestRoundAuth(t *testing.T) {
	a, f, s, g := authAgent(t)
	ctx := context.Background()
	name := svccfg.AuthName(s.Ref)
	now := time.Unix(1_000_000, 0)
	t.Cleanup(swap(&fnNow, func() time.Time { return now }))
	const b = "bbbbbbbbbb0123456789"
	f.ctr(fakeCtr{Name: "auth-" + b, Running: true, CapDrop: []string{"ALL"}, Labels: map[string]string{"supapace.role": "auth", "supapace.ref": b}})
	if err := a.RoundAuth(ctx, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	if f.ctrs["auth-"+b] != nil || f.ctrs[name] == nil || !f.ctrs[name].Running {
		t.Fatal("the round did not remove the unwanted server and make the wanted one")
	}
	id := f.ctrs[name].ID
	if err := a.RoundAuth(ctx, []Spec{s}); err != nil || f.ctrs[name].ID != id {
		t.Fatalf("a healthy server: %v", err)
	}
	// A server that answers but was made with another configuration is made again.
	f.ctrs[name].Labels["supapace.config"] = "of-an-older-build"
	if err := a.RoundAuth(ctx, []Spec{s}); err != nil || f.ctrs[name].ID == id {
		t.Fatalf("a server of another configuration was kept: %v", err)
	}
	id = f.ctrs[name].ID
	// Missed health checks.
	g.down = true
	for i := 1; i < authMissesMax; i++ {
		if err := a.RoundAuth(ctx, []Spec{s}); err == nil || f.ctrs[name].ID != id {
			t.Fatalf("miss %d: %v", i, err)
		}
	}
	g.down = false
	if err := a.RoundAuth(ctx, []Spec{s}); err != nil || f.ctrs[name].ID != id {
		t.Fatalf("an answer between misses: %v", err)
	}
	g.down = true
	for i := 1; i < authMissesMax; i++ {
		a.RoundAuth(ctx, []Spec{s})
	}
	if f.ctrs[name].ID != id {
		t.Fatal("made again before the last miss")
	}
	a.RoundAuth(ctx, []Spec{s}) // the last miss: made again (and still not answering)
	if f.ctrs[name] == nil || f.ctrs[name].ID == id {
		t.Fatal("not made again after the misses")
	}
	g.down = false
	// An ended server: started with a back-off, one alert at the third start in a row.
	var failing int
	for i := range 4 {
		f.ctrs[name].Running = false
		err := a.RoundAuth(ctx, []Spec{s})
		var af *AuthFailing
		if errors.As(err, &af) && af.Ref == s.Ref {
			failing++
		}
		if !f.ctrs[name].Running {
			t.Fatalf("start %d: not started: %v", i, err)
		}
		f.ctrs[name].Running = false
		if a.RoundAuth(ctx, []Spec{s}); f.ctrs[name].Running {
			t.Fatalf("start %d: started again inside the back-off", i)
		}
		now = now.Add(fnBackoffMax)
	}
	if failing != 1 {
		t.Fatalf("%d alerts, want 1", failing)
	}
	// A held project's server is neither removed nor started.
	hold := Spec{Ref: s.Ref}
	hold.Auth = &AuthSpec{Held: true}
	f.ctrs[name].Running = true
	id = f.ctrs[name].ID
	if err := a.RoundAuth(ctx, []Spec{hold}); err != nil || f.ctrs[name] == nil || f.ctrs[name].ID != id {
		t.Fatalf("a held project's running server: %v", err)
	}
	f.ctrs[name].Running = false
	now = now.Add(fnBackoffMax)
	if err := a.RoundAuth(ctx, []Spec{hold}); err != nil || f.ctrs[name] == nil || f.ctrs[name].Running {
		t.Fatalf("a held project's ended server: %v", err)
	}
	// A stopped project and a project without Auth have no server; nothing is started on a failed node.
	f.ctrs[name].Running = true
	stopped := s
	stopped.Stopped = true
	if err := a.RoundAuth(ctx, []Spec{stopped}); err != nil || f.ctrs[name] != nil {
		t.Fatalf("a stopped project's server: %v", err)
	}
	if r := a.checkAuth(ctx, stopped); !r[0].OK {
		t.Errorf("the row of a stopped project: %+v", r)
	}
	a.SetContainmentFailed(true)
	now = now.Add(fnBackoffMax)
	if err := a.RoundAuth(ctx, []Spec{s}); err != nil || f.ctrs[name] != nil {
		t.Fatalf("a failed node: %v, started %v", err, f.ctrs[name] != nil)
	}
}

func TestCheckAuth_Rows(t *testing.T) {
	a, f, s, g := authAgent(t)
	ctx := context.Background()
	name := svccfg.AuthName(s.Ref)
	row := func(sp Spec) string {
		r := a.checkAuth(ctx, sp)
		if len(r) != 1 || r[0].Name != "svc-auth" {
			t.Fatalf("rows %+v", r)
		}
		return fmt.Sprintf("%t %s", r[0].OK, r[0].Detail)
	}
	off := s
	off.Auth = nil
	if got := row(off); got != "true off" {
		t.Error(got)
	}
	if got := row(s); got != "false the Auth server is absent" {
		t.Error(got)
	}
	if err := a.EnableAuth(ctx, s); err != nil {
		t.Fatal(err)
	}
	if got := row(s); got != "true running" {
		t.Error(got)
	}
	if got := row(off); got != "false an Auth server exists and Auth is off" {
		t.Error(got)
	}
	g.down = true
	if got := row(s); !strings.HasPrefix(got, "false agent: health of the Auth server") {
		t.Error(got)
	}
	f.ctrs[name].Running = false
	if got := row(s); got != "false the Auth server is stopped" {
		t.Error(got)
	}
	if rows := a.CheckServices(ctx, s); len(rows) == 0 || rows[len(rows)-1].Name != "svc-auth" {
		t.Errorf("the project check's rows: %+v", rows)
	}
	if err := a.ServiceImage(ctx, "auth"); err == nil || !strings.Contains(err.Error(), "nothing is pulled") {
		t.Errorf("an image that is not loaded: %v", err)
	}
}

// TestAuthSecrets_ReKey: the re-key's secrets carry the Auth server's
// password and a salt for its login while the spec has Auth on, and are the
// spec's own without; the spec's map of salts is left as it was.
func TestAuthSecrets_ReKey(t *testing.T) {
	_, _, s, _ := authAgent(t)
	s.Secrets = bootstrap.Secrets{ScramSalts: map[string][]byte{"postgres": []byte("0123456789abcdef")}}
	sec, err := authSecrets(s)
	if err != nil || sec.AuthPassword != authTestPassword || len(sec.ScramSalts[svccfg.AuthLogin]) != 16 || len(s.Secrets.ScramSalts) != 1 {
		t.Fatalf("with Auth: %v, salts in the spec %d", err, len(s.Secrets.ScramSalts))
	}
	s.Auth = nil
	if sec, _ := authSecrets(s); sec.AuthPassword != "" || len(sec.ScramSalts) != 1 {
		t.Fatal("without Auth the secrets changed")
	}
}

// RemoveAuth, what a delete, a purge and a stop call: the server and its
// rendered files go and no session to the cluster is opened, although it
// runs and would refuse; again, and for a project that never had Auth, it
// is no error. Control: DisableAuth on the same cluster opens the session
// and returns its error (TestDisableAuth_RemovesServerFilesAndPassword).
func TestRemoveAuth_AsksNothingOfTheDatabase(t *testing.T) {
	a, f, s, g := authAgent(t)
	ctx := context.Background()
	if err := a.EnableAuth(ctx, s); err != nil {
		t.Fatal(err)
	}
	// The node's list of servers, which the daemon's round reads before it
	// takes any project's lock: this one, then none.
	if refs, err := a.AuthServers(ctx); err != nil || !slices.Equal(refs, []string{s.Ref}) {
		t.Fatalf("the servers on the node: %v, %v", refs, err)
	}
	swap(&bootstrapDisableAuth, func(context.Context, *pgx.Conn) error { return errors.New("refused") })
	g.events = nil
	for range 2 {
		if err := a.RemoveAuth(ctx, s.Ref); err != nil {
			t.Fatal(err)
		}
	}
	if refs, err := a.AuthServers(ctx); err != nil || len(refs) != 0 {
		t.Fatalf("the servers on the node after the removal: %v, %v", refs, err)
	}
	if _, err := os.Lstat(a.authRenderDir(s.Ref)); f.ctrs[svccfg.AuthName(s.Ref)] != nil || !os.IsNotExist(err) || len(g.events) != 0 {
		t.Errorf("server left %v, files %v, events %q", f.ctrs[svccfg.AuthName(s.Ref)] != nil, err, g.events)
	}
	if !f.ctrs["pg-"+s.Ref].Running {
		t.Fatal("the test's cluster does not run: the case proves nothing")
	}
	if err := a.RemoveAuth(ctx, strings.Repeat("n", len(s.Ref))); err != nil {
		t.Errorf("a project that never had Auth: %v", err)
	}
	if err := a.RemoveAuth(ctx, "../"+s.Ref); err == nil {
		t.Error("a reference that is none was taken")
	}
	if err := a.DisableAuth(ctx, s); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("control: the disable on the same cluster: %v", err)
	}
}
