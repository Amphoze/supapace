package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/nsdial"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/svccfg"
	"github.com/jackc/pgx/v5"
)

// A project's Auth server is one container, auth-<ref>, of the pinned image:
// on the Auth network at the address of its slice (the gateway's upstream,
// and its way out to mail servers and identity providers, which the node
// ruleset bounds) and on its project's network (its database). Everything
// it is configured with is one file in a directory mounted read-only:
//
//	<render>/<ref>/auth/gotrue.env    0400 at the server's uid
//	<render>/<ref>/auth/ca/ca.pem     the node CA, where the node has one
//
// The server reads the file at its start and again when it changes; keys,
// the database address and the listener are read at the start only.

const (
	authRole    = "auth"
	authEnvFile = "gotrue.env"
	authMount   = "/etc/auth"
	// authHostsFile, beside node.json, is read on a development node only.
	authHostsFile = "auth-hosts"
	// authSecretKey: the member of AuthSpec.Secrets that carries the
	// throw-away shared secret (GOTRUE_JWT_SECRET), no key of the settings.
	authSecretKey = "JWT_SECRET"
	authHostsMax  = 8
	// authMissesMax health checks missed in a row, one a round, restart a
	// running server.
	authMissesMax = 3
)

var (
	authStartWait  = 90 * time.Second // a first start applies the server's migrations before it serves
	authReloadWait = 30 * time.Second // the server reads a changed file some seconds after the write
	authPoll       = 500 * time.Millisecond

	bootstrapEnableAuth           = bootstrap.EnableAuth
	bootstrapDisableAuth          = bootstrap.DisableAuth
	bootstrapReapplyAuthFunctions = bootstrap.ReapplyAuthFunctions
	// authGet is one GET of path from inside the server's own network
	// namespace (a seam).
	authGet = (*Agent).authGetNS
	// authSession is a session as supabase_admin into the project's cluster
	// (a seam).
	authSession = (*Agent).superSession
	// authFixed is the platform's own lines of the file (a seam).
	authFixed = authcfg.Fixed
)

// ErrAuthFailing is the round's report of an Auth server started
// fnAlertAfter times in a row: one alert, not one a round.
var ErrAuthFailing = errors.New("agent: Auth server ends again after each start")

// AuthFailing is ErrAuthFailing for one project.
type AuthFailing struct{ Ref string }

func (e *AuthFailing) Error() string { return ErrAuthFailing.Error() + ": " + e.Ref }
func (e *AuthFailing) Unwrap() error { return ErrAuthFailing }

// authMisses counts each project's health checks missed in a row.
type authMisses struct {
	mu sync.Mutex
	n  map[string]int
}

func (m *authMisses) set(ref string, n int) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.n == nil {
		m.n = map[string]int{}
	}
	if n == 0 {
		delete(m.n, ref)
	} else {
		m.n[ref] = n
	}
	return n
}

func (m *authMisses) add(ref string) int {
	m.mu.Lock()
	n := m.n[ref] + 1
	m.mu.Unlock()
	return m.set(ref, n)
}

func (a *Agent) authRenderDir(ref string) string { return filepath.Join(a.p.RenderDir(ref), authRole) }

// authsOf lists the containers of role auth whose ref label is ref.
func authsOf(ctx context.Context, ref string) ([]dockerx.Container, error) {
	cs, err := dockerListContainers(ctx, labelRef+"="+ref)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(cs, func(c dockerx.Container) bool { return c.Labels[labelRole] != authRole }), nil
}

func (a *Agent) authSpec(s Spec) error {
	if err := s.valid(a.cfg); err != nil {
		return err
	}
	switch {
	case s.Auth == nil:
		return fmt.Errorf("agent: %s: Auth is not enabled in the spec", s.Ref)
	case s.Auth.SigningKey == "" || s.Auth.LoginPassword == "":
		return fmt.Errorf("agent: %s: the Auth server's key or its database password is missing from the spec", s.Ref)
	case !svccfg.AuthAddr(a.cfg, s.SubnetIndex).IsValid() || !svccfg.AuthProjectAddr(a.cfg, s.SubnetIndex).IsValid() ||
		!svccfg.Static(a.cfg).GatewayAuth.IsValid():
		return fmt.Errorf("agent: %s: no Auth address for slice %d", s.Ref, s.SubnetIndex)
	}
	return nil
}

// authKeySet is the server's key set, a JSON array of JWKs: its own RSA
// private key (sign, verify) from s.Auth.SigningKey, then every anon and
// service_role key of s as a public key (verify), so that the project's two
// API keys pass the server's own check. Each key must be one the token
// package accepts; a spec that names an Auth key other than the signing
// key's public half, or lacks one of the two classes, is an error. The
// second value is the private key's DER, for the caller's keyed digests.
func authKeySet(s Spec) (string, []byte, error) {
	blk, rest := pem.Decode([]byte(s.Auth.SigningKey))
	if blk == nil || blk.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return "", nil, fmt.Errorf("agent: %s: the Auth server's key is not one PKCS #8 private key", s.Ref)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	priv, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok || len(priv.Primes) != 2 || priv.Validate() != nil {
		return "", nil, fmt.Errorf("agent: %s: the Auth server's key is not an RSA private key", s.Ref)
	}
	priv.Precompute()
	type jwk struct {
		Kty    string   `json:"kty"`
		KID    string   `json:"kid"`
		Alg    string   `json:"alg"`
		KeyOps []string `json:"key_ops"`
		N      string   `json:"n"`
		E      string   `json:"e"`
		D      string   `json:"d,omitempty"`
		P      string   `json:"p,omitempty"`
		Q      string   `json:"q,omitempty"`
		DP     string   `json:"dp,omitempty"`
		DQ     string   `json:"dq,omitempty"`
		QI     string   `json:"qi,omitempty"`
	}
	public := func(k jwtx.Key, ops ...string) (jwk, error) {
		if k.Pub == nil || k.Pub.N == nil {
			return jwk{}, fmt.Errorf("agent: %s: key %q: %w", s.Ref, k.KID, jwtx.ErrKey)
		}
		n, e := jwkMembers(k)
		if _, err := jwtx.KeyFromJWK(k.KID, k.Class, n, e); err != nil {
			return jwk{}, fmt.Errorf("agent: %s: key %q: %w", s.Ref, k.KID, err)
		}
		return jwk{Kty: "RSA", KID: k.KID, Alg: "RS256", KeyOps: ops, N: n, E: e}, nil
	}
	b64 := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	own := jwtx.Key{KID: jwtx.KID(&priv.PublicKey), Class: jwtx.ClassAuth, Pub: &priv.PublicKey}
	sign, err := public(own, "sign", "verify")
	if err != nil {
		return "", nil, err
	}
	sign.D, sign.P, sign.Q = b64(priv.D.Bytes()), b64(priv.Primes[0].Bytes()), b64(priv.Primes[1].Bytes())
	sign.DP, sign.DQ, sign.QI = b64(priv.Precomputed.Dp.Bytes()), b64(priv.Precomputed.Dq.Bytes()), b64(priv.Precomputed.Qinv.Bytes())
	keys, seen := []jwk{sign}, map[string]bool{own.KID: true}
	for _, class := range []jwtx.Class{"anon", "service_role"} {
		n := 0
		for _, k := range s.Keys {
			if k.Class != class {
				continue
			}
			j, err := public(k, "verify")
			if err != nil {
				return "", nil, err
			}
			if seen[k.KID] {
				return "", nil, fmt.Errorf("agent: %s: key %q is named twice", s.Ref, k.KID)
			}
			seen[k.KID] = true
			keys = append(keys, j)
			n++
		}
		if n == 0 {
			return "", nil, fmt.Errorf("agent: %s: the spec has no %s key for the Auth server", s.Ref, class)
		}
	}
	for _, k := range s.Keys {
		if k.Class == jwtx.ClassAuth && k.KID != own.KID {
			return "", nil, fmt.Errorf("agent: %s: the Auth server's key is not the project's Auth key %q", s.Ref, k.KID)
		}
	}
	b, err := json.Marshal(keys)
	if err != nil {
		return "", nil, err
	}
	return string(b), blk.Bytes, nil
}

// authFile is the content of gotrue.env for s — the settings as the spec
// gives them (authcfg.Render) and the platform's own lines (authcfg.Fixed) —
// and a digest, keyed by the server's private key, of the lines the server
// reads at its start only: another digest means another container. The
// throw-away shared secret the server insists on is derived from the
// private key and the ref: stable, known to no one without that key, and
// never a key of any token the platform accepts.
func (a *Agent) authFile(s Spec) (data []byte, fixedMAC string, err error) {
	keys, der, err := authKeySet(s)
	if err != nil {
		return nil, "", err
	}
	mac := func(label string, parts ...string) string {
		m := hmac.New(sha256.New, der)
		m.Write([]byte(label))
		for _, p := range parts {
			m.Write([]byte{0})
			m.Write([]byte(p))
		}
		return hex.EncodeToString(m.Sum(nil))
	}
	db := url.URL{Scheme: "postgres", User: url.UserPassword(svccfg.AuthLogin, s.Auth.LoginPassword),
		Host: net.JoinHostPort(a.cfg.ClusterAddr(s.SubnetIndex).String(), "5432"), Path: "/postgres", RawQuery: "sslmode=disable"}
	// The shared secret the server insists on travels among the spec's
	// secrets under a name that is no setting: taken out of a copy, the
	// spec's map is left as it came.
	secrets := maps.Clone(s.Auth.Secrets)
	secret := secrets[authSecretKey]
	delete(secrets, authSecretKey)
	fixed, err := authFixed(authcfg.Platform{BaseURL: "https://" + s.Ref + "." + a.cfg.Domain, DatabaseURL: db.String(),
		JWTKeys: keys, JWTSecret: secret})
	if err != nil {
		return nil, "", fmt.Errorf("agent: %s: %w", s.Ref, err)
	}
	settings, err := authcfg.Render(s.Auth.Config, secrets)
	if err != nil {
		return nil, "", fmt.Errorf("agent: %s: %w", s.Ref, err)
	}
	return []byte(strings.Join(slices.Concat(fixed, settings), "\n") + "\n"), mac("supapace/auth-fixed", fixed...), nil
}

// renderAuth writes data as s's gotrue.env (0400 at the server's uid) and,
// where the node has a CA, a copy of its certificate beside it; changed
// reports whether the file's bytes are new. The file is complete when it is
// renamed into place, under a temporary name the server does not read.
func (a *Agent) renderAuth(s Spec, data []byte) (changed bool, err error) {
	if err := a.ensurePlatformDir(); err != nil {
		return false, err
	}
	r, dir := a.p.RenderDir(s.Ref), a.authRenderDir(s.Ref)
	for _, d := range []string{filepath.Dir(r), r, dir} {
		if err := ensureDir(d, 0o755, -1, -1); err != nil {
			return false, err
		}
	}
	ca, err := a.nodeCACert()
	if err != nil {
		return false, err
	}
	if ca != nil {
		caDir := filepath.Join(dir, "ca")
		if err := ensureDir(caDir, 0o755, -1, -1); err != nil {
			return false, err
		}
		if have, err := os.ReadFile(filepath.Join(caDir, fnCAFile)); err != nil || !bytes.Equal(have, ca) {
			if err := writeFile(a.p, caDir, fnCAFile, ca, 0o444, os.Geteuid(), os.Getegid()); err != nil {
				return false, err
			}
		}
	}
	if have, err := os.ReadFile(filepath.Join(dir, authEnvFile)); err == nil && bytes.Equal(have, data) {
		return false, nil
	}
	return true, writeFile(a.p, dir, authEnvFile, data, 0o400, svccfg.AuthUID, svccfg.AuthUID)
}

var authHostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// authHosts is, on a development node only (the dev-mode marker beside
// node.json, written at the node's first init and never afterwards), the
// --add-host options of the file auth-hosts beside it: lines "<name>
// <IPv4>", each name one label under the node's own domain, at most
// authHostsMax. A test's stand-in of a mail server or an identity provider
// gets a name the node CA can certify that way. It opens no path: where the
// address may be reached is the node ruleset's alone. On any other node the
// file is not read.
func (a *Agent) authHosts() ([]string, error) {
	dir := filepath.Dir(a.p.NodeJSON())
	if !isRegular(filepath.Join(dir, "dev-mode")) {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, authHostsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	bad := func(why string) ([]string, error) { return nil, fmt.Errorf("agent: %s: %s", authHostsFile, why) }
	if len(b) > 4096 {
		return bad("larger than 4096 bytes")
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 {
			return bad("a line is not a name and an address")
		}
		label, ok := strings.CutSuffix(f[0], "."+a.cfg.Domain)
		if ip, err := netip.ParseAddr(f[1]); !ok || !authHostRE.MatchString(label) || err != nil || !ip.Is4() {
			return bad("a line is not a name of one label under the node's domain and an IPv4 address")
		}
		out = append(out, "--add-host", f[0]+":"+f[1])
	}
	if len(out) > 2*authHostsMax {
		return bad("more than " + strconv.Itoa(authHostsMax) + " names")
	}
	return out, nil
}

// authArgs is auth-<ref>'s create options (without its configuration label)
// and, from "--" on, image and command: the server's uid, a read-only root,
// no capability, the server's limits, no restart policy, the Auth network
// at the slice's address (the project's network is connected after the
// create), nothing forwarded between the two, the node's public resolvers
// and no search domain, and one read-only mount, the directory of its file.
// Nothing secret is among them.
func (a *Agent) authArgs(s Spec) (flags, tail []string, err error) {
	img, err := nodecfg.AuthImage()
	if err != nil {
		return nil, nil, err
	}
	name := svccfg.AuthName(s.Ref)
	uid, mem := strconv.Itoa(svccfg.AuthUID), strconv.Itoa(svccfg.AuthMemMB)+"m"
	flags = []string{"create", "--pull", "never", "--name", name, "--hostname", name, "--user", uid + ":" + uid,
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--security-opt", "seccomp=" + a.seccompFile(),
		"--read-only", "--memory", mem, "--memory-swap", mem, "--pids-limit", strconv.Itoa(svccfg.AuthPids),
		"--ulimit", "core=0", "--no-healthcheck", "--ipc", "private",
		"--network", svccfg.AuthNetwork, "--ip", svccfg.AuthAddr(a.cfg, s.SubnetIndex).String(),
		"--sysctl", "net.ipv4.ping_group_range=1 0", "--dns-search", ".",
		"--label", labelRole + "=" + authRole, "--label", labelRef + "=" + s.Ref,
		"-v", a.authRenderDir(s.Ref) + ":" + authMount + ":ro"}
	flags = append(flags, dashcfg.NoForwardArgs()...)
	// The node's public resolvers, never the host's, as a function runtime's.
	for _, d := range a.cfg.FnDNS() {
		flags = append(flags, "--dns", d)
	}
	if _, err := os.Stat(a.nodeCA()); err == nil {
		// Beside the image's own roots, never in their place.
		flags = append(flags, "-e", "SSL_CERT_DIR=/etc/ssl/certs:"+authMount+"/ca")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	hosts, err := a.authHosts()
	if err != nil {
		return nil, nil, err
	}
	flags = append(flags, hosts...)
	return flags, []string{"--", img, "auth", "-d", authMount}, nil
}

// authLabel is the configuration label: the create arguments, the seccomp
// profile as on disk and the keyed digest of the lines read at a start only.
// The settings the server reads again without a restart are not in it.
func (a *Agent) authLabel(flags, tail []string, fixedMAC string) (string, error) {
	digests, err := fileDigests(a.seccompFile())
	if err != nil {
		return "", err
	}
	return configHash(flags, tail[1:], append(digests, "start-only hmac="+fixedMAC)...), nil
}

// authState is what the server's GET /settings shows of its configuration,
// in one comparable form.
func authState(signup, autoconfirm bool, external map[string]bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "disable_signup=%t mailer_autoconfirm=%t", signup, autoconfirm)
	for _, k := range authShown() {
		fmt.Fprintf(&b, " %s=%t", k, external[k])
	}
	return b.String()
}

// authShown are the members of the document's "external" object the
// platform's settings decide.
func authShown() []string {
	out := []string{"anonymous_users", "email"}
	for _, p := range authcfg.Providers {
		out = append(out, strings.ToLower(p))
	}
	return out
}

// authWant is the authState of the settings cfg (a missing key at its default).
func authWant(cfg map[string]string) string {
	def := authcfg.Defaults()
	on := func(k string) bool {
		v, ok := cfg[k]
		if !ok {
			v = def[k]
		}
		return v == "true"
	}
	ext := map[string]bool{"anonymous_users": on("EXTERNAL_ANONYMOUS_USERS_ENABLED"), "email": on("EXTERNAL_EMAIL_ENABLED")}
	for _, p := range authcfg.Providers {
		ext[strings.ToLower(p)] = on("EXTERNAL_" + p + "_ENABLED")
	}
	return authState(on("DISABLE_SIGNUP"), on("MAILER_AUTOCONFIRM"), ext)
}

// authGetNS is one GET of path, within 3 s, from inside the network
// namespace of s's running server to its own address: no rule of the node
// and no other container is on the way.
func (a *Agent) authGetNS(ctx context.Context, s Spec, path string) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	target := func(ctx context.Context) (nsdial.Target, error) {
		cs, err := authsOf(ctx, s.Ref)
		if err != nil {
			return nsdial.Target{}, err
		}
		for _, c := range cs {
			if c.Running && c.Pid > 1 {
				return nsdial.TargetOf(c.Pid)
			}
		}
		return nsdial.Target{}, fmt.Errorf("agent: the Auth server of %s is not running", s.Ref)
	}
	t, err := target(ctx)
	if err != nil {
		return 0, nil, err
	}
	conn, err := nsdial.DialTCP(ctx, t, target, netip.AddrPortFrom(svccfg.AuthAddr(a.cfg, s.SubnetIndex), uint16(svccfg.AuthPort)))
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
	}
	if _, err := io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: "+s.Ref+"\r\nConnection: close\r\n\r\n"); err != nil {
		return 0, nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 1<<16)), nil)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

// authHealthy is the server's health endpoint answering 200.
func (a *Agent) authHealthy(ctx context.Context, s Spec) error {
	code, _, err := authGet(a, ctx, s, "/health")
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("status %d", code)
	}
	if err != nil {
		return fmt.Errorf("agent: health of the Auth server of %s: %w", s.Ref, err)
	}
	return nil
}

// authLive is the authState the server of s serves now.
func (a *Agent) authLive(ctx context.Context, s Spec) (string, error) {
	code, body, err := authGet(a, ctx, s, "/settings")
	var doc struct {
		External          map[string]bool `json:"external"`
		DisableSignup     *bool           `json:"disable_signup"`
		MailerAutoconfirm *bool           `json:"mailer_autoconfirm"`
	}
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("status %d", code)
	}
	if err == nil {
		if err = json.Unmarshal(body, &doc); err == nil && (doc.External == nil || doc.DisableSignup == nil || doc.MailerAutoconfirm == nil) {
			err = errors.New("not the settings document")
		}
	}
	if err != nil {
		return "", fmt.Errorf("agent: settings of the Auth server of %s: %w", s.Ref, err)
	}
	return authState(*doc.DisableSignup, *doc.MailerAutoconfirm, doc.External), nil
}

// EnableAuth makes s's Auth server run with the configuration of s.Auth; it
// is also how a change of the settings, of the project's keys or of the
// database password reaches the node. Idempotent. In order: everything of
// the spec is checked and rendered in memory; the Auth network exists; the
// server's login gets its verifier (a session as supabase_admin; the
// cluster must run); the file is written when its bytes differ. Then
//
//   - a server that runs with this configuration and serves what the file
//     says, the file unchanged: nothing more;
//   - a server that runs with this configuration, the file changed in
//     something GET /settings shows: the server reads the file itself, and
//     the call waits until it serves the new state; a server that does not
//     within authReloadWait is the error, never a silent success;
//   - anything else (no server, one of another configuration — other keys,
//     another database password, other create arguments —, a change GET
//     /settings cannot show, a server that does not serve what its unchanged
//     file says): the container is made again, passed through the start
//     gate and started; the call waits for its health, writes the
//     platform's bodies of the four auth functions again (the server's
//     migrations replace them at the start that applies them) and requires
//     the served state to be the file's.
//
// ponytail: a change GET /settings cannot show (the mailer's account, a
// lifetime, the redirect list) costs a restart of some seconds; read the
// server's reload record instead if that matters.
func (a *Agent) EnableAuth(ctx context.Context, s Spec) error {
	data, flags, tail, label, err := a.authPlan(s)
	if err != nil {
		return err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	v, err := pgsock.ScramVerifier(s.Auth.LoginPassword, salt)
	if err != nil {
		return err
	}
	if err := a.EnsureAuthNetwork(ctx); err != nil {
		return err
	}
	if err := authSession(a, ctx, s, "auth login", func(c *pgx.Conn) error { return bootstrapEnableAuth(ctx, c, v) }); err != nil {
		return err
	}
	want := authWant(s.Auth.Config)
	current, err := a.authCurrent(ctx, s, label)
	if err != nil {
		return err
	}
	live, liveErr := "", error(nil)
	if current {
		live, liveErr = a.authLive(ctx, s)
	}
	changed, err := a.renderAuth(s, data)
	if err != nil {
		return err
	}
	switch {
	case current && liveErr == nil && live == want && !changed:
		return nil
	case current && liveErr == nil && live != want && changed:
		return a.authAwait(ctx, s, want)
	}
	if err := a.startAuth(ctx, s, flags, tail, label); err != nil {
		return err
	}
	return a.authUp(ctx, s, want)
}

// authPlan is everything an enable of s decides before it changes
// anything: the file, the create arguments and the configuration label.
func (a *Agent) authPlan(s Spec) (data []byte, flags, tail []string, label string, err error) {
	if err = a.authSpec(s); err != nil {
		return nil, nil, nil, "", err
	}
	data, fixedMAC, err := a.authFile(s)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if flags, tail, err = a.authArgs(s); err != nil {
		return nil, nil, nil, "", err
	}
	label, err = a.authLabel(flags, tail, fixedMAC)
	return data, flags, tail, label, err
}

// authCurrent reports whether s has exactly one Auth server, running, of
// the configuration label, at its two addresses.
func (a *Agent) authCurrent(ctx context.Context, s Spec, label string) (bool, error) {
	cs, err := authsOf(ctx, s.Ref)
	if err != nil {
		return false, err
	}
	return len(cs) == 1 && cs[0].Name == svccfg.AuthName(s.Ref) && cs[0].Running && cs[0].Labels[labelConfig] == label &&
		cs[0].IPs[svccfg.AuthNetwork] == svccfg.AuthAddr(a.cfg, s.SubnetIndex).String() &&
		cs[0].IPs[networkName(s.Ref)] == svccfg.AuthProjectAddr(a.cfg, s.SubnetIndex).String(), nil
}

// authAwait waits until s's server serves want, at most authReloadWait.
func (a *Agent) authAwait(ctx context.Context, s Spec, want string) error {
	deadline := time.Now().Add(authReloadWait)
	for {
		live, err := a.authLive(ctx, s)
		if err == nil && live == want {
			return nil
		}
		if !time.Now().Before(deadline) {
			if err == nil {
				err = errors.New("it serves its earlier settings")
			}
			return fmt.Errorf("agent: %s: the Auth server did not take its changed settings within %s: %w", s.Ref, authReloadWait, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(authPoll):
		}
	}
}

// startAuth removes every Auth server of s and makes one: created on the
// Auth network (never pulling), connected to the project's network, passed
// through the start gate (CheckContainment, whose member rules cover both
// networks) and started. A refusal removes it unstarted. It is created
// only over the file an enable rendered.
func (a *Agent) startAuth(ctx context.Context, s Spec, flags, tail []string, label string) error {
	cs, err := authsOf(ctx, s.Ref)
	if err != nil {
		return err
	}
	for _, c := range cs {
		if _, err := dockerRun(ctx, "rm", "-f", "--", c.Name); err != nil {
			return err
		}
	}
	if !isRegular(filepath.Join(a.authRenderDir(s.Ref), authEnvFile)) {
		return fmt.Errorf("agent: %s: the Auth server's file is not rendered", s.Ref)
	}
	name := svccfg.AuthName(s.Ref)
	if _, err := dockerRun(ctx, slices.Concat(flags, []string{"--label", labelConfig + "=" + label}, tail)...); err != nil {
		return err
	}
	if _, err := dockerRun(ctx, "network", "connect", "--ip", svccfg.AuthProjectAddr(a.cfg, s.SubnetIndex).String(), "--", networkName(s.Ref), name); err != nil {
		return a.removeRefused(ctx, name, err)
	}
	if err := a.CheckContainment(ctx, s); err != nil {
		return a.removeRefused(ctx, name, err)
	}
	if _, err := dockerRun(ctx, "start", "--", name); err != nil {
		if strings.Contains(err.Error(), "Address already in use") {
			return a.removeRefused(ctx, name, refuse(err, "start %s", name))
		}
		return err
	}
	a.authMiss.set(s.Ref, 0)
	return nil
}

// authUp follows a start of s's server: its health answers within
// authStartWait (a server that ended meanwhile is reported at once), the
// platform's auth functions are written again and read back, and the
// server serves want.
func (a *Agent) authUp(ctx context.Context, s Spec, want string) error {
	deadline := time.Now().Add(authStartWait)
	for {
		err := a.authHealthy(ctx, s)
		if err == nil {
			break
		}
		if cs, lerr := authsOf(ctx, s.Ref); lerr == nil && !slices.ContainsFunc(cs, func(c dockerx.Container) bool { return c.Running }) {
			return fmt.Errorf("agent: %s: the Auth server ended at its start", s.Ref)
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("agent: %s: the Auth server did not answer within %s: %w", s.Ref, authStartWait, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(authPoll):
		}
	}
	if err := authSession(a, ctx, s, "auth functions", func(c *pgx.Conn) error { return bootstrapReapplyAuthFunctions(ctx, c) }); err != nil {
		return err
	}
	live, err := a.authLive(ctx, s)
	if err != nil {
		return err
	}
	if live != want {
		return fmt.Errorf("agent: %s: the Auth server does not serve the settings of its file", s.Ref)
	}
	return nil
}

// StopAuth removes ref's Auth server (it holds no state), found by its
// labels; nil when there is none. The rendered file and the login stay.
func (a *Agent) StopAuth(ctx context.Context, ref string) error {
	if err := checkRef(ref); err != nil {
		return err
	}
	cs, err := authsOf(ctx, ref)
	if err != nil {
		return err
	}
	for _, c := range cs {
		if _, err := dockerRun(ctx, "rm", "-f", "--", c.Name); err != nil {
			if c, ierr := dockerInspectContainer(ctx, c.Name); ierr == nil && c == nil {
				continue
			}
			return err
		}
	}
	a.authMiss.set(ref, 0)
	a.authRestarts.running(ref)
	return nil
}

// RemoveAuth removes ref's Auth server and its rendered files, whether or
// not there are any, and asks nothing of the project's database: what a
// delete, a purge and a stop call, which must go on over a cluster that is
// broken, hostile or gone. The login keeps what the data holds; nothing
// serves a stopped or removed cluster. Idempotent.
func (a *Agent) RemoveAuth(ctx context.Context, ref string) error {
	if err := a.StopAuth(ctx, ref); err != nil {
		return err
	}
	return os.RemoveAll(a.authRenderDir(ref))
}

// DisableAuth ends s's Auth, whether or not it had any: its server and its
// rendered files are removed (RemoveAuth), always; then, while the
// project's cluster runs, its login loses its password and its sessions (a
// session as supabase_admin; a failure there is the error). For a disable
// of the service and after a restore, where the cluster is expected to
// answer; never for a delete, a purge or a stop. A cluster that does not
// run keeps what its data holds and nothing serves it: the caller disables
// again when the password must go (after a restore). Schema auth and its
// rows stay with the project. Idempotent.
func (a *Agent) DisableAuth(ctx context.Context, s Spec) error {
	if err := s.valid(a.cfg); err != nil {
		return err
	}
	if err := a.RemoveAuth(ctx, s.Ref); err != nil {
		return err
	}
	if pg, err := dockerInspectContainer(ctx, clusterName(s.Ref)); err != nil || pg == nil || !pg.Running {
		return err
	}
	return authSession(a, ctx, s, "auth login", func(c *pgx.Conn) error { return bootstrapDisableAuth(ctx, c) })
}

// AuthServers is the refs that have an Auth server's container on the node,
// running or not, each once, sorted: what the daemon's round reads, with no
// lock, to know which projects it has anything to check for.
func (a *Agent) AuthServers(ctx context.Context) ([]string, error) {
	cs, err := dockerListContainers(ctx, labelRole+"="+authRole)
	if err != nil {
		return nil, err
	}
	var refs []string
	for _, c := range cs {
		refs = append(refs, c.Labels[labelRef])
	}
	slices.Sort(refs)
	return slices.Compact(refs), nil
}

// RoundAuth is the service round's part for the Auth servers, for the
// daemon's round: specs are the live projects. Every project with Auth
// that is not stopped has its server running and answering: one that ended
// or is absent is made again (EnableAuth) with the runtimes' back-off, and
// reported once, as *AuthFailing, at the third start in a row; one that
// runs and misses its health check authMissesMax rounds in a row is made
// again, and so is one that answers but was created with another
// configuration than the spec's now. A held project's server (AuthSpec.Held)
// is left as it is, neither started nor removed. Every other container of
// the role is removed. Nothing is started on a node whose containment failed.
func (a *Agent) RoundAuth(ctx context.Context, specs []Spec) error {
	want, held := map[string]Spec{}, map[string]bool{}
	for _, s := range specs {
		switch {
		case s.Auth != nil && s.Auth.Held:
			held[s.Ref] = true
		case s.Auth != nil && !s.Stopped:
			want[s.Ref] = s
		}
	}
	cs, err := dockerListContainers(ctx, labelRole+"="+authRole)
	if err != nil {
		return err
	}
	var errs []error
	running := map[string]bool{}
	for _, c := range cs {
		ref := c.Labels[labelRef]
		if _, ok := want[ref]; ok {
			running[ref] = running[ref] || c.Running
			continue
		}
		if held[ref] {
			continue
		}
		if _, err := dockerRun(ctx, "rm", "-f", "--", c.Name); err != nil {
			errs = append(errs, err)
		}
	}
	if a.ContainmentFailed() {
		return errors.Join(errs...)
	}
	for _, ref := range slices.Sorted(maps.Keys(want)) {
		s := want[ref]
		if running[ref] {
			a.authRestarts.running(ref)
			if herr := a.authHealthy(ctx, s); herr == nil {
				a.authMiss.set(ref, 0)
				// One of another configuration (an older build's arguments,
				// another image) is made again; the current one is left alone.
				_, _, _, label, err := a.authPlan(s)
				cur := false
				if err == nil {
					cur, err = a.authCurrent(ctx, s, label)
				}
				if err != nil {
					errs = append(errs, fmt.Errorf("agent: Auth server of %s: %w", ref, err))
				}
				if err != nil || cur {
					continue
				}
			} else if n := a.authMiss.add(ref); n < authMissesMax {
				errs = append(errs, fmt.Errorf("%w (%d of %d)", herr, n, authMissesMax))
				continue
			} else {
				a.authMiss.set(ref, 0)
				slog.Warn("making the Auth server again: it stopped answering its health check", "ref", ref, "misses", authMissesMax)
				if err := a.StopAuth(ctx, ref); err != nil {
					errs = append(errs, err)
					continue
				}
			}
		} else {
			if !a.authRestarts.due(ref) {
				continue // ended again soon after its last start: the back-off
			}
			if a.authRestarts.started(ref) {
				errs = append(errs, &AuthFailing{Ref: ref})
			}
		}
		if err := a.EnableAuth(ctx, s); err != nil {
			errs = append(errs, fmt.Errorf("agent: Auth server of %s: %w", ref, err))
		}
	}
	return errors.Join(errs...)
}

// checkAuth is the row svc-auth of a project check: with Auth on, the
// project's one server runs and its health answers (none while the project
// is stopped); without, none exists.
func (a *Agent) checkAuth(ctx context.Context, s Spec) []nodecfg.CheckResult {
	row := func(ok bool, detail string) []nodecfg.CheckResult {
		return []nodecfg.CheckResult{{Name: "svc-" + authRole, OK: ok, Detail: detail}}
	}
	cs, err := authsOf(ctx, s.Ref)
	switch {
	case err != nil:
		return row(false, "not known: "+err.Error())
	case s.Auth == nil && len(cs) == 0:
		return row(true, "off")
	case s.Auth == nil:
		return row(false, "an Auth server exists and Auth is off")
	case s.Stopped && len(cs) == 0:
		return row(true, "stopped with the project")
	case len(cs) == 0:
		return row(false, "the Auth server is absent")
	case len(cs) > 1:
		return row(false, fmt.Sprintf("%d Auth servers", len(cs)))
	case !cs[0].Running:
		return row(false, "the Auth server is stopped")
	}
	if err := a.authHealthy(ctx, s); err != nil {
		return row(false, pgsock.Sanitize(err.Error(), 200))
	}
	return row(true, "running")
}

// EnsureAuthNetwork creates auth, the network of the Auth servers: a bridge
// spa0 on the node's Auth subnet (the built-in one on a node whose file
// names none) with IPv6 off and no other option. Its members are the
// gateway and one server per project with Auth, each at its fixed address
// (authViolation); what passes between them and what leaves the bridge is
// the node ruleset's. A network of that name with anything else is never
// adopted, re-created or removed: ErrContainment.
func (a *Agent) EnsureAuthNetwork(ctx context.Context) error {
	n, err := dockerInspectNetwork(ctx, svccfg.AuthNetwork)
	if err != nil {
		return err
	}
	if n == nil {
		_, err := dockerRun(ctx, "network", "create", "--driver", "bridge", "--subnet", a.cfg.Auth(), "--ipv6=false",
			"-o", optBridgeName+"="+svccfg.AuthBridge, "--", svccfg.AuthNetwork)
		if err == nil {
			return nil
		}
		// Another launch may have made it meanwhile: then it is checked like any.
		if n, _ = dockerInspectNetwork(ctx, svccfg.AuthNetwork); n == nil {
			return err
		}
	}
	if why := a.authNetMismatch(n); why != "" {
		return refuse(nil, "%s exists: %s", svccfg.AuthNetwork, why)
	}
	return refuseIPv6(ctx, svccfg.AuthNetwork)
}

// authNetMismatch says why n is not the node's Auth network, or "".
func (a *Agent) authNetMismatch(n *dockerx.Network) string {
	switch {
	case n.Internal:
		return "internal"
	case n.BridgeName != svccfg.AuthBridge:
		return fmt.Sprintf("bridge %q, want %q", n.BridgeName, svccfg.AuthBridge)
	case !samePrefix(n.Subnet, netPrefix(a.cfg.Auth())):
		return fmt.Sprintf("subnet %q, want %s", n.Subnet, a.cfg.Auth())
	case len(n.Options) != 1 || n.Options[optBridgeName] != svccfg.AuthBridge:
		return "other options"
	}
	return ""
}

// authViolation says why container c may not be on the Auth network as
// Docker records it, judged for s, or "": the gateway at the gateway's
// address there, and Auth servers — named auth-<ref> for their ref label,
// role auth, at an address of the servers' range, created with the settings
// of dashcfg.NoForwardArgs, and on no network but this one and their own
// project's. A server holds s's address if and only if it is s's own. With
// a zero s (Ref "") no address is any project's own: the node check's view.
// A member's capabilities do not enter into it.
func (a *Agent) authViolation(c ctrConf, s Spec) string {
	held, on := c.addr(svccfg.AuthNetwork)
	if !on {
		return ""
	}
	at, _ := netip.ParseAddr(held)
	bad := func(why string) string {
		return fmt.Sprintf("%s: %s is on it at %q: %s", svccfg.AuthNetwork, c.name(), held, why)
	}
	switch name := c.name(); {
	case name == gatewayName:
		if gw := svccfg.Static(a.cfg).GatewayAuth; c.Labels[labelRole] != "gateway" || !at.IsValid() || at != gw {
			return bad("the gateway may be only at " + gw.String())
		}
	case strings.HasPrefix(name, svccfg.AuthPrefix):
		ref := c.Labels[labelRef]
		own := svccfg.AuthAddr(a.cfg, s.SubnetIndex)
		lo, hi := svccfg.AuthAddr(a.cfg, 0), svccfg.AuthAddr(a.cfg, a.cfg.Slices()-1)
		switch {
		case !refRE.MatchString(ref) || name != svccfg.AuthName(ref) || c.Labels[labelRole] != authRole:
			return bad("not an Auth server by its name and labels")
		case !at.IsValid() || !lo.IsValid() || !hi.IsValid() || lo.Compare(at) > 0 || at.Compare(hi) > 0:
			return bad("outside the Auth servers' addresses")
		}
		for n := range c.Networks {
			if n != svccfg.AuthNetwork && n != networkName(ref) {
				return bad("an Auth server may be on this network and its project's alone, and it is on " + pgsock.Sanitize(n, 64))
			}
		}
		for _, kv := range dashcfg.NoForwardArgs() {
			if k, v, ok := strings.Cut(kv, "="); ok && c.Sysctls[k] != v {
				return bad("it was not created with " + kv)
			}
		}
		switch {
		case s.Ref == "":
		case ref == s.Ref && at != own:
			return bad("the project's Auth server may be only at " + own.String())
		case ref != s.Ref && at == own:
			return bad("the address of the Auth server of " + s.Ref)
		}
	default:
		return bad("it may hold only the gateway and Auth servers")
	}
	return ""
}

// checkAuthMembers is the node check's row auth-members (blocking): where
// the Auth network exists it is ours (as EnsureAuthNetwork makes it), and
// every member, and every container sharing a member's network namespace,
// passes authViolation without a project and holds no capability. No
// network: nothing to judge.
func (a *Agent) checkAuthMembers(ctx context.Context) error {
	return a.checkSvcMembers(ctx, svccfg.AuthNetwork, a.authNetMismatch, a.authViolation)
}

// authSecrets is s.Secrets for a re-key: while s has Auth on, with the Auth
// server's password, and with a salt for its login where the spec carries
// none, so that the re-key sets the login's verifier with the others'.
func authSecrets(s Spec) (bootstrap.Secrets, error) {
	sec := s.Secrets
	if s.Auth == nil || s.Auth.LoginPassword == "" {
		return sec, nil
	}
	if sec.AuthPassword == "" {
		sec.AuthPassword = s.Auth.LoginPassword
	}
	if len(sec.ScramSalts[svccfg.AuthLogin]) == 0 {
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return sec, err
		}
		sec.ScramSalts = maps.Clone(sec.ScramSalts)
		if sec.ScramSalts == nil {
			sec.ScramSalts = map[string][]byte{}
		}
		sec.ScramSalts[svccfg.AuthLogin] = salt
	}
	return sec, nil
}
