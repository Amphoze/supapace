package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/nsdial"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/pooler"
)

// The connection pooler, sp-pooler, on a node with a pooler label: on
// ingress at its published ports and on platform, where it reaches the
// platform database and the wire proxy. It has no restart policy and is
// started only on a contained node: its admin API, socket proxy and shard
// ports are closed by the node's rules alone.
const (
	poolerRole           = "pooler"             // its role label
	rowPooler            = "pooler"             // its node-check row
	rowProcessVisibility = "process-visibility" // the node-check row of the cookie's readers
	// poolerNoFile is the container's open-files limit and RLIMIT_NOFILE:
	// the image's entrypoint raises the limit to the variable, and exits at
	// its start when that is above the container's hard limit.
	poolerNoFile = 16384
	poolerCmd    = "/app/bin/migrate && exec /app/bin/server"
	// poolerStopGrace and poolerStopMax bound StopPooler's stop; a kill
	// follows a stop that fails.
	poolerStopGrace = 10
	poolerStopMax   = 20 * time.Second
)

var (
	// poolerUID is the container's user (a test makes it 0).
	poolerUID = poolcfg.PoolerUID
	// poolerHealthWait bounds the wait for the health answer after a start.
	poolerHealthWait = 30 * time.Second
	// poolerHealth asks the pooler's health endpoint once, through its
	// network namespace (tests replace it).
	poolerHealth = poolerHealthCall
)

// The secret files of PoolerSecrets(), made here once; meta.password is the
// platform database's (metaPassword), read and never made here.
var poolerSecretFiles = []string{"cookie", "vault.key", "api.secret", "metrics.secret", "keybase.secret"}

// poolerMandatory is the environment the pooler is never started without
// (each name with a value); poolerSecretEnv the names of it whose values are
// secret. JWT_CLAIM_VALIDATORS is never in it: a required role would refuse
// every admin call.
var (
	poolerMandatory = []string{"RELEASE_COOKIE", "ERL_EPMD_ADDRESS", "NODE_IP", "ERL_AFLAGS", "VAULT_ENC_KEY", "API_JWT_SECRET",
		"METRICS_JWT_SECRET", "SECRET_KEY_BASE", "DATABASE_URL", "REGION", "GLOBAL_DOWNSTREAM_CERT_PATH", "GLOBAL_DOWNSTREAM_KEY_PATH",
		"RLIMIT_NOFILE"}
	poolerSecretEnv = []string{"RELEASE_COOKIE", "VAULT_ENC_KEY", "API_JWT_SECRET", "METRICS_JWT_SECRET", "SECRET_KEY_BASE", "DATABASE_URL"}
)

func (a *Agent) poolerDir() string { return filepath.Join(a.p.PlatformDir(), "pooler") }

// heldPath marks a pooler the agent keeps from running (made by StopPooler,
// and before a create; removed after a start): a container found exited
// without it ended by itself.
func (a *Agent) heldPath() string { return filepath.Join(a.poolerDir(), "held") }

// poolerPlan is the builder's output: the create's options and command
// (image first), the platform attachment, and the environment file's lines.
type poolerPlan struct {
	opts, cmd, connect, env []string
	apiSecret               []byte
	cert, key               []byte // the zone's pair, as read
}

// EnsurePooler runs sp-pooler on a contained node with a pooler label.
// Without a label, or while the node is containment_failed, it does
// nothing; when poolcfg.For or the builder refuses it creates nothing and
// returns the refusal. ended: it found the container exited although
// StopPooler had not stopped it. After a start it waits for the health
// answer through the pooler's network namespace.
func (a *Agent) EnsurePooler(ctx context.Context) (ended bool, err error) {
	ad, ok, err := a.poolAddrs()
	if !ok {
		if err != nil {
			return false, fmt.Errorf("agent: pooler: %w", err)
		}
		return false, nil
	}
	if a.ContainmentFailed() {
		return false, nil
	}
	if err := a.ensurePoolerSecrets(); err != nil {
		return false, err
	}
	image, err := nodecfg.SupavisorImage()
	if err != nil {
		return false, err
	}
	p, err := a.poolerArgs(image)
	if err != nil {
		return false, err
	}
	tlsDir := filepath.Join(a.poolerDir(), "tls")
	if err := a.ensurePlatformDir(); err != nil {
		return false, err
	}
	for _, d := range []string{a.poolerDir(), tlsDir} {
		if err := ensureDir(d, 0o755, -1, -1); err != nil {
			return false, err
		}
	}
	// A changed pair is copied in place: the pooler serves it without a restart.
	if err := writeFile(a.p, tlsDir, "cert.pem", p.cert, 0o444, os.Geteuid(), os.Getegid()); err != nil {
		return false, err
	}
	if err := writeFile(a.p, tlsDir, "key.pem", p.key, 0o400, poolerUID, poolerUID); err != nil {
		return false, err
	}
	conf, err := a.poolerConf(ctx, p, image)
	if err != nil {
		return false, err
	}
	confs, err := a.existing(ctx, poolcfg.PoolerName)
	if err != nil {
		return false, err
	}
	held, err := present(a.heldPath())
	if err != nil {
		return false, err
	}
	create := true
	if len(confs) == 1 {
		c := confs[0]
		ended = !c.Running && !held
		ing, onIng := c.addr(ingressNet)
		plat, onPlat := c.addr(platformNet)
		// On ingress at its address; on platform at its address, or not yet
		// (a create whose attachment did not follow); on nothing else.
		count := 1
		if onPlat {
			count = 2
		}
		nets := onIng && ing == ad.PoolerIngress.String() && len(c.Networks) == count &&
			(onPlat && plat == ad.Pooler.String() || !onPlat && !c.Running)
		switch {
		case c.Labels[labelConfig] == conf && nets && c.Running:
			// A mark beside a running pooler (a stop and kill that both failed,
			// a daemon that ended after the start) would hide its next end.
			if held {
				if err := os.Remove(a.heldPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
					return ended, err
				}
			}
			return ended, nil
		case c.Labels[labelConfig] == conf && nets:
			create = false
			if onPlat {
				p.connect = nil
			}
		default:
			why := "its configuration changed"
			if c.Labels[labelConfig] == conf {
				why = "its networks changed"
			}
			logRecreate(poolcfg.PoolerName, why, c.Running)
			if _, err := dockerRun(ctx, "rm", "-f", "--", poolcfg.PoolerName); err != nil {
				return ended, err
			}
		}
	}
	// From here until the start the pooler is held: a failure leaves no
	// container that a later round takes for one that ended by itself.
	if err := writeFile(a.p, a.poolerDir(), "held", nil, 0o600, os.Geteuid(), os.Getegid()); err != nil {
		return ended, err
	}
	if create {
		if err := a.createPooler(ctx, p, conf); err != nil {
			return ended, err
		}
	}
	inUse := func(err error) error {
		if strings.Contains(strings.ToLower(err.Error()), "address already in use") {
			return fmt.Errorf("agent: %s: an address of it is in use (%s on %s, %s on %s); it is never attached without them: %w",
				poolcfg.PoolerName, ad.PoolerIngress, ingressNet, ad.Pooler, platformNet, err)
		}
		return err
	}
	if len(p.connect) > 0 {
		if _, err := dockerRun(ctx, p.connect...); err != nil {
			return ended, inUse(err)
		}
	}
	// The drift timer may have found the node not contained meanwhile: the
	// pooler stays created and held, for the next contained round.
	if a.ContainmentFailed() {
		return ended, nil
	}
	if _, err := dockerRun(ctx, "start", "--", poolcfg.PoolerName); err != nil {
		return ended, inUse(err)
	}
	if err := os.Remove(a.heldPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return ended, err
	}
	return ended, a.waitPooler(ctx, p.apiSecret)
}

// createPooler writes the environment file (root 0600), creates the
// container and removes the file, whatever the create returned.
func (a *Agent) createPooler(ctx context.Context, p poolerPlan, conf string) error {
	env := filepath.Join(a.poolerDir(), "pooler.env")
	if err := writeFile(a.p, a.poolerDir(), "pooler.env", []byte(strings.Join(p.env, "\n")+"\n"), 0o600, os.Geteuid(), os.Getegid()); err != nil {
		return err
	}
	_, err := dockerRun(ctx, slices.Concat(p.opts, []string{"--label", labelConfig + "=" + conf, "--"}, p.cmd)...)
	if rerr := os.Remove(env); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
		err = errors.Join(err, rerr)
	}
	return err
}

// waitPooler asks the health endpoint every cpPoll while the container
// runs, within poolerHealthWait.
func (a *Agent) waitPooler(ctx context.Context, secret []byte) error {
	ctx, cancel := context.WithTimeout(ctx, poolerHealthWait)
	defer cancel()
	for {
		c, err := dockerInspectContainer(ctx, poolcfg.PoolerName)
		switch {
		case err != nil:
			return err
		case c == nil || !c.Running:
			return fmt.Errorf("agent: %s stopped before it answered", poolcfg.PoolerName)
		}
		err = poolerHealth(ctx, secret)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("agent: %s did not answer within %v: %w", poolcfg.PoolerName, poolerHealthWait, err)
		case <-time.After(cpPoll):
		}
	}
}

// poolerHealthCall dials the admin port inside sp-pooler's network
// namespace (a fresh inspection, and the same as the recheck) and asks
// the health endpoint.
func poolerHealthCall(ctx context.Context, secret []byte) error {
	recheck := func(ctx context.Context) (nsdial.Target, error) {
		c, err := dockerInspectContainer(ctx, poolcfg.PoolerName)
		if err != nil {
			return nsdial.Target{}, err
		}
		if c == nil || !c.Running {
			return nsdial.Target{}, fmt.Errorf("agent: %s is not running", poolcfg.PoolerName)
		}
		return nsdial.TargetOf(c.Pid)
	}
	dial := func(ctx context.Context) (net.Conn, error) {
		t, err := recheck(ctx)
		if err != nil {
			return nil, err
		}
		return nsdial.DialTCP(ctx, t, recheck, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), poolcfg.AdminPort))
	}
	return pooler.New(dial, secret).Health(ctx)
}

// StopPooler stops sp-pooler (poolerStopGrace, within poolerStopMax), then
// kills it when the stop failed; nil when it is absent or not running. The
// pooler is held from then on: its next start is no "ended".
func (a *Agent) StopPooler(ctx context.Context) error {
	c, err := dockerInspectContainer(ctx, poolcfg.PoolerName)
	if err != nil || c == nil || !c.Running {
		return err
	}
	if err := a.ensurePlatformDir(); err != nil {
		return err
	}
	if err := ensureDir(a.poolerDir(), 0o755, -1, -1); err != nil {
		return err
	}
	if err := writeFile(a.p, a.poolerDir(), "held", nil, 0o600, os.Geteuid(), os.Getegid()); err != nil {
		return err
	}
	sctx, cancel := context.WithTimeout(ctx, poolerStopMax)
	defer cancel()
	_, err = dockerRun(sctx, "stop", "-t", strconv.Itoa(poolerStopGrace), "--", poolcfg.PoolerName)
	if err == nil {
		return nil
	}
	kctx, kcancel := context.WithTimeout(context.WithoutCancel(ctx), killMax)
	defer kcancel()
	if _, kerr := dockerRun(kctx, "kill", "--", poolcfg.PoolerName); kerr != nil {
		// It may have exited meanwhile: a pooler that is down is stopped.
		if c, ierr := dockerInspectContainer(kctx, poolcfg.PoolerName); ierr == nil && (c == nil || !c.Running) {
			return nil
		}
		return errors.Join(err, kerr)
	}
	return nil
}

// poolerArgs is the one builder of sp-pooler's arguments for image. It
// refuses — and so nothing is created — when poolcfg.For refuses the node,
// the user would be 0, a secret file is absent or not a regular root 0600
// file of printable characters, api.secret equals another secret,
// vault.key is not 16, 24 or 32 bytes, the cookie is over 63 bytes or does
// not begin with a letter or a digit, or the
// zone's pair is absent, does not match, is not valid now, names anything
// but *.<zone>, has the gateway certificate's key or, on a development
// node, does not verify against the node's CA.
func (a *Agent) poolerArgs(image string) (poolerPlan, error) {
	ad, err := poolcfg.For(a.cfg)
	if err != nil {
		return poolerPlan{}, fmt.Errorf("agent: pooler: %w", err)
	}
	if poolerUID == 0 {
		return poolerPlan{}, errors.New("agent: pooler: refused to run as uid 0")
	}
	sec := map[string]string{}
	for _, n := range append(slices.Clone(poolerSecretFiles), "meta.password") {
		v, err := readPoolerSecret(filepath.Join(a.p.PoolerSecrets(), n))
		if err != nil {
			return poolerPlan{}, err
		}
		sec[n] = v
	}
	for _, n := range []string{"cookie", "vault.key", "metrics.secret", "keybase.secret", "meta.password"} {
		if sec[n] == sec["api.secret"] {
			return poolerPlan{}, fmt.Errorf("agent: pooler: api.secret equals %s: each secret is its own", n)
		}
	}
	if !metaPasswordRE.MatchString(sec["meta.password"]) {
		return poolerPlan{}, fmt.Errorf("agent: pooler: %s is not 64 hexadecimal characters", filepath.Join(a.p.PoolerSecrets(), "meta.password"))
	}
	if l := len(sec["vault.key"]); l != 16 && l != 24 && l != 32 {
		return poolerPlan{}, fmt.Errorf("agent: pooler: vault.key is %d bytes, not 16, 24 or 32", l)
	}
	if len(sec["cookie"]) > 63 {
		return poolerPlan{}, fmt.Errorf("agent: pooler: cookie is %d bytes, over 63", len(sec["cookie"]))
	}
	if c := sec["cookie"][0]; !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
		// The release would take it for an option and start without a cookie.
		return poolerPlan{}, fmt.Errorf("agent: pooler: %s does not begin with a letter or a digit", filepath.Join(a.p.PoolerSecrets(), "cookie"))
	}
	cert, key, err := a.poolerPair()
	if err != nil {
		return poolerPlan{}, err
	}
	u := strconv.Itoa(poolerUID)
	nofile := strconv.Itoa(poolerNoFile)
	opts := []string{"create", "--name", poolcfg.PoolerName, "--user", u + ":" + u, "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--security-opt", "seccomp=" + a.seccompFile(), "--read-only", "--tmpfs", "/tmp",
		"--memory", strconv.Itoa(poolcfg.PoolerMemMB) + "m", "--memory-swap", strconv.Itoa(poolcfg.PoolerMemMB) + "m", "--cpus", "2",
		"--pids-limit", "1024", "--ulimit", "core=0", "--ulimit", "nofile=" + nofile + ":" + nofile, "--no-healthcheck", "--ipc", "private"}
	opts = append(opts, dashcfg.NoForwardArgs()...)
	ports := func(p int) string { return "0.0.0.0:" + strconv.Itoa(p) + ":" + strconv.Itoa(p) }
	opts = append(opts, "--network", ingressNet, "--ip", ad.PoolerIngress.String(),
		"-p", ports(poolcfg.SessionPort), "-p", ports(poolcfg.TxnPort),
		"-v", filepath.Join(a.poolerDir(), "tls")+":/etc/pooler/tls:ro", "--label", labelRole+"="+poolerRole,
		"--env-file", filepath.Join(a.poolerDir(), "pooler.env"))
	env := []string{
		"RELEASE_COOKIE=" + sec["cookie"],
		"ERL_EPMD_ADDRESS=127.0.0.1",
		"NODE_IP=127.0.0.1",
		"ERL_AFLAGS=-proto_dist inet_tcp -kernel inet_dist_use_interface {127,0,0,1} +hmax 2097152 +hmaxib true +hmaxk true +hmaxel true",
		"VAULT_ENC_KEY=" + sec["vault.key"],
		"API_JWT_SECRET=" + sec["api.secret"],
		"METRICS_JWT_SECRET=" + sec["metrics.secret"],
		"SECRET_KEY_BASE=" + sec["keybase.secret"],
		"DATABASE_URL=ecto://" + poolcfg.RegistryRole + ":" + sec["meta.password"] + "@" + ad.PlatformDB.String() + ":5432/" + poolcfg.RegistryDB,
		"REGION=local",
		"GLOBAL_DOWNSTREAM_CERT_PATH=/etc/pooler/tls/cert.pem",
		"GLOBAL_DOWNSTREAM_KEY_PATH=/etc/pooler/tls/key.pem",
		"RLIMIT_NOFILE=" + nofile,
	}
	if err := checkPoolerEnv(env); err != nil {
		return poolerPlan{}, err
	}
	return poolerPlan{
		opts: opts, cmd: []string{image, "sh", "-c", poolerCmd},
		connect: []string{"network", "connect", "--ip", ad.Pooler.String(), "--", platformNet, poolcfg.PoolerName},
		env:     env, apiSecret: []byte(sec["api.secret"]), cert: cert, key: key,
	}, nil
}

// checkPoolerEnv requires every mandatory name with a value and no claim
// validators. Its errors name variables, never values.
func checkPoolerEnv(env []string) error {
	have := map[string]bool{}
	for _, kv := range env {
		n, v, _ := strings.Cut(kv, "=")
		if n == "JWT_CLAIM_VALIDATORS" {
			return errors.New("agent: pooler: JWT_CLAIM_VALIDATORS is set")
		}
		have[n] = v != ""
	}
	for _, n := range poolerMandatory {
		if !have[n] {
			return fmt.Errorf("agent: pooler: %s is not set", n)
		}
	}
	return nil
}

// poolerConf is the configuration label: the options, the command, the
// profile's digest, the image id, the platform attachment and the
// environment's names with the values that are not secret. The pair is
// not in it: a new certificate is copied in place.
func (a *Agent) poolerConf(ctx context.Context, p poolerPlan, image string) (string, error) {
	extra, err := fileDigests(a.seccompFile())
	if err != nil {
		return "", err
	}
	id, err := imageID(ctx, image)
	if err != nil {
		return "", err
	}
	extra = append(extra, "image id="+id, strings.Join(p.connect, " "))
	for _, kv := range p.env {
		if n, _, _ := strings.Cut(kv, "="); slices.Contains(poolerSecretEnv, n) {
			kv = n
		}
		extra = append(extra, "env "+kv)
	}
	return configHash(p.opts, p.cmd, extra...), nil
}

// readPoolerSecret reads a secret file: regular (never through a link),
// root 0600, at most 256 bytes, every byte printable and none a space. The
// error names the path, never the content.
func readPoolerSecret(p string) (string, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return "", fmt.Errorf("agent: %s: %w", p, err)
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 || st == nil || int(st.Uid) != os.Geteuid() {
		return "", fmt.Errorf("agent: %s is not a regular file of mode 0600 owned by the daemon's user", p)
	}
	b, err := readRegularFile(p)
	if err != nil {
		return "", fmt.Errorf("agent: %s: unreadable", p)
	}
	if len(b) == 0 || len(b) > 256 || bytes.ContainsFunc(b, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", fmt.Errorf("agent: %s is not 1 to 256 printable characters", p)
	}
	return string(b), nil
}

// ensurePoolerSecrets makes each absent secret file once (the directory is
// the platform database's, made with meta.password): never replaced. The
// pooler is not ensured before the platform database has made meta.password.
func (a *Agent) ensurePoolerSecrets() error {
	dir := a.p.PoolerSecrets()
	if _, err := os.Lstat(filepath.Join(dir, "meta.password")); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("agent: pooler: %s is absent: the platform database is ensured first", filepath.Join(dir, "meta.password"))
	}
	for _, n := range poolerSecretFiles {
		p := filepath.Join(dir, n)
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			continue // what is there is the builder's to judge
		}
		var v []byte
		switch n {
		case "cookie":
			// Letters and digits: the release takes a cookie that begins with
			// a dash for an option and starts without one.
			v = randomAlnum(43)
		case "vault.key":
			v = randomAlnum(32)
		default:
			v = randomAlnum(64)
		}
		if err := placeSecret(dir, p, v); err != nil {
			return err
		}
	}
	return nil
}

// randomAlnum is n random characters of [A-Za-z0-9].
func randomAlnum(n int) []byte {
	const set = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, 0, n)
	b := make([]byte, 1)
	for len(out) < n {
		rand.Read(b)
		if b[0] < 248 { // 4 × 62: no bias
			out = append(out, set[b[0]%62])
		}
	}
	return out
}

// placeSecret writes v under a temporary name in dir (root 0600), syncs it
// and links it to p: never a partial file, never replaced.
func placeSecret(dir, p string, v []byte) error {
	f, err := os.CreateTemp(dir, "."+filepath.Base(p)+".*")
	if err != nil {
		return fmt.Errorf("agent: %s: %w", dir, err)
	}
	defer os.Remove(f.Name())
	_, err = f.Write(v)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		if err = linkSecret(f.Name(), p); errors.Is(err, fs.ErrExist) {
			err = nil
		}
	}
	if err == nil {
		err = syncPath(dir)
	}
	if err != nil {
		return fmt.Errorf("agent: %s: %w", p, err)
	}
	return nil
}

// poolerPair reads the zone's pair from PoolerTLS() and judges it (see
// poolerArgs).
func (a *Agent) poolerPair() (cert, key []byte, err error) {
	dir := a.p.PoolerTLS()
	cert, cerr := readRegularFile(filepath.Join(dir, "cert.pem"))
	key, kerr := readRegularFile(filepath.Join(dir, "key.pem"))
	switch {
	case errors.Is(cerr, fs.ErrNotExist) || errors.Is(kerr, fs.ErrNotExist):
		return nil, nil, errors.New("agent: pooler: the zone's certificate pair is absent: run supapaced init")
	case cerr != nil || kerr != nil:
		return nil, nil, fmt.Errorf("agent: pooler: the zone's certificate pair is unreadable: %w", errors.Join(cerr, kerr))
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, nil, errors.New("agent: pooler: the zone's certificate and key do not match or do not parse")
	}
	zone := poolcfg.Zone(a.cfg.Domain, a.cfg.PoolerLabel)
	l, now := pair.Leaf, time.Now()
	switch {
	case now.After(l.NotAfter):
		return nil, nil, fmt.Errorf("agent: pooler: the zone's certificate expired on %s", l.NotAfter.UTC().Format(time.RFC3339))
	case now.Before(l.NotBefore):
		return nil, nil, fmt.Errorf("agent: pooler: the zone's certificate is not valid before %s", l.NotBefore.UTC().Format(time.RFC3339))
	case !slices.Equal(l.DNSNames, []string{"*." + zone}) || len(l.IPAddresses)+len(l.EmailAddresses)+len(l.URIs) != 0:
		return nil, nil, fmt.Errorf("agent: pooler: the zone's certificate must name *.%s and nothing else: run supapaced init", zone)
	}
	gw, err := readRegularFile(filepath.Join(a.p.TLSDir(), "cert.pem"))
	if err != nil {
		return nil, nil, fmt.Errorf("agent: pooler: the gateway's certificate: %w", err)
	}
	gl, err := firstCert(gw)
	if err != nil {
		return nil, nil, fmt.Errorf("agent: pooler: the gateway's certificate: %w", err)
	}
	if bytes.Equal(gl.RawSubjectPublicKeyInfo, l.RawSubjectPublicKeyInfo) {
		return nil, nil, errors.New("agent: pooler: the zone's certificate has the gateway certificate's key")
	}
	if isRegular(filepath.Join(filepath.Dir(a.p.NodeJSON()), "dev-mode")) {
		ca, err := readRegularFile(filepath.Join(a.p.CADir(), "ca.pem"))
		if err != nil {
			return nil, nil, fmt.Errorf("agent: pooler: the node's CA: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(ca) {
			return nil, nil, errors.New("agent: pooler: the node's CA does not parse")
		}
		if _, err := l.Verify(x509.VerifyOptions{Roots: roots, DNSName: strings.Repeat("a", 20) + "." + zone,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			return nil, nil, fmt.Errorf("agent: pooler: the zone's certificate does not verify against the node's CA: run supapaced init --dev: %w", err)
		}
	}
	return cert, key, nil
}

// firstCert is the first certificate of a PEM file.
func firstCert(b []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("no certificate")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// poolerProcFormat reads a container's command and environment as Docker
// recorded them.
const poolerProcFormat = `{{json .Config.Cmd}} {{json .Config.Env}}`

// CheckPooler is the row pooler (not blocking): sp-pooler runs — or is
// stopped on a node that is not contained — with this daemon's
// configuration, no restart policy, at its address on each of its two
// networks and no other, serving the zone's names, with its command and
// every mandatory setting by name. Its detail carries no value of the
// container's environment. No row without a pooler label.
func (a *Agent) CheckPooler(ctx context.Context) []nodecfg.CheckResult {
	ad, ok, err := a.poolAddrs()
	if !ok && err == nil {
		return nil
	}
	var detail string
	if ok {
		detail, err = a.checkPooler(ctx, ad)
	}
	if !ok {
		err = fmt.Errorf("agent: pooler: %w", err) // as EnsurePooler says it
	}
	r := nodecfg.CheckResult{Name: rowPooler, OK: err == nil, Detail: detail}
	if err != nil {
		r.Detail = err.Error()
	}
	return []nodecfg.CheckResult{r}
}

func (a *Agent) checkPooler(ctx context.Context, ad poolcfg.Addrs) (string, error) {
	image, err := nodecfg.SupavisorImage()
	if err != nil {
		return "", err
	}
	p, err := a.poolerArgs(image)
	if err != nil {
		return "", err
	}
	confs, err := a.existing(ctx, poolcfg.PoolerName)
	switch {
	case err != nil:
		return "", err
	case len(confs) == 0:
		return "", fmt.Errorf("%s absent", poolcfg.PoolerName)
	}
	c := confs[0]
	if !c.Running {
		if a.ContainmentFailed() {
			return "stopped: the node is not contained", nil
		}
		return "", fmt.Errorf("%s not running", poolcfg.PoolerName)
	}
	conf, err := a.poolerConf(ctx, p, image)
	if err != nil {
		return "", err
	}
	if c.Labels[labelConfig] != conf {
		return "", fmt.Errorf("%s runs with another configuration than this daemon's", poolcfg.PoolerName)
	}
	if c.Restart != "" && c.Restart != "no" {
		return "", fmt.Errorf("%s has the restart policy %q", poolcfg.PoolerName, c.Restart)
	}
	for _, at := range [][2]string{{ingressNet, ad.PoolerIngress.String()}, {platformNet, ad.Pooler.String()}} {
		if got, _ := c.addr(at[0]); got != at[1] {
			return "", fmt.Errorf("%s at %q on %s, want %s", poolcfg.PoolerName, got, at[0], at[1])
		}
	}
	if len(c.Networks) != 2 {
		return "", fmt.Errorf("%s is on %d networks, want %s and %s alone", poolcfg.PoolerName, len(c.Networks), ingressNet, platformNet)
	}
	served, err := readRegularFile(filepath.Join(a.poolerDir(), "tls", "cert.pem"))
	if err != nil {
		return "", fmt.Errorf("%s: its certificate: %w", poolcfg.PoolerName, err)
	}
	sl, err := firstCert(served)
	if zone := poolcfg.Zone(a.cfg.Domain, a.cfg.PoolerLabel); err != nil || !slices.Equal(sl.DNSNames, []string{"*." + zone}) {
		return "", fmt.Errorf("%s does not serve a certificate of *.%s alone", poolcfg.PoolerName, zone)
	}
	out, err := dockerRun(ctx, "container", "inspect", "--format", poolerProcFormat, "--", c.ID)
	if err != nil {
		return "", err
	}
	var cmd, env []string
	dec := json.NewDecoder(strings.NewReader(out))
	if err := errors.Join(dec.Decode(&cmd), dec.Decode(&env)); err != nil {
		return "", fmt.Errorf("%s: its command and environment do not parse", poolcfg.PoolerName)
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", fmt.Errorf("%s: trailing data after its command and environment", poolcfg.PoolerName)
	}
	if !slices.Equal(cmd, p.cmd[1:]) {
		return "", fmt.Errorf("%s was not created with its command", poolcfg.PoolerName)
	}
	if err := checkPoolerEnv(env); err != nil {
		return "", fmt.Errorf("%s was created without its settings: %w", poolcfg.PoolerName, err)
	}
	return "", nil
}

// PoolerMemoryEvents reads max and oom_kill of the memory.events file of
// sp-pooler's cgroup, under either of the runtime's two locations. Without
// a pooler label: zeros.
func (a *Agent) PoolerMemoryEvents(ctx context.Context) (max, oomKill int64, err error) {
	if a.cfg.PoolerLabel == "" {
		return 0, 0, nil
	}
	c, err := dockerInspectContainer(ctx, poolcfg.PoolerName)
	switch {
	case err != nil:
		return 0, 0, err
	case c == nil || !c.Running:
		return 0, 0, fmt.Errorf("agent: %s is not running", poolcfg.PoolerName)
	case !fullID.MatchString(c.ID):
		return 0, 0, fmt.Errorf("agent: %s: not a container id", poolcfg.PoolerName)
	}
	var b []byte
	for _, d := range []string{"system.slice/docker-" + c.ID + ".scope", "docker/" + c.ID} {
		if b, err = readCgroupFile(a.host(filepath.Join("/sys/fs/cgroup", d, "memory.events"))); !errors.Is(err, fs.ErrNotExist) {
			break
		}
	}
	if err != nil {
		return 0, 0, fmt.Errorf("agent: %s: memory.events: %w", poolcfg.PoolerName, err)
	}
	got := map[string]int64{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), " ")
		if k == "max" || k == "oom_kill" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return 0, 0, fmt.Errorf("agent: %s: memory.events: %s is not a count", poolcfg.PoolerName, k)
			}
			got[k] = n
		}
	}
	if _, ok := got["max"]; !ok {
		return 0, 0, fmt.Errorf("agent: %s: memory.events has no max", poolcfg.PoolerName)
	}
	if _, ok := got["oom_kill"]; !ok {
		return 0, 0, fmt.Errorf("agent: %s: memory.events has no oom_kill", poolcfg.PoolerName)
	}
	return got["max"], got["oom_kill"], nil
}

// readCgroupFile reads at most 4 KiB of a cgroup file, never through a link
// (the kernel reports its size as 0 or a page, so the size is not read).
func readCgroupFile(p string) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 4096))
}

// checkProcessVisibility is the row process-visibility: the host's /proc
// hides other accounts' processes (a hidepid option that does), and no
// container on the host shares the host's process namespace. It names the
// mount option and containers, never a process or its arguments.
func (a *Agent) checkProcessVisibility(ctx context.Context) error {
	var errs []error
	if opts, err := a.procOptions(); err != nil {
		errs = append(errs, err)
	} else if !slices.ContainsFunc(opts, func(o string) bool {
		return slices.Contains([]string{"hidepid=1", "hidepid=2", "hidepid=noaccess", "hidepid=invisible"}, o)
	}) {
		errs = append(errs, errors.New("the host's /proc is mounted without a hidepid option that hides other accounts' processes (hidepid=2 or invisible): any account can read the pooler's arguments"))
	}
	out, err := dockerRun(ctx, "ps", "-a", "-q", "--no-trunc")
	if err == nil {
		var confs []ctrConf
		if confs, err = inspectConfigs(ctx, strings.Fields(out)); err == nil {
			for _, c := range confs {
				if c.PidMode == "host" {
					errs = append(errs, fmt.Errorf("container %s has the host's process namespace", c.name()))
				}
			}
		}
	}
	if err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// procOptions is the mount and superblock options of the last mount at
// /proc in the daemon's mount table.
func (a *Agent) procOptions() ([]string, error) {
	b, err := os.ReadFile(a.host("/proc/self/mountinfo"))
	if err != nil {
		return nil, err
	}
	var opts []string
	found := false
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		sep := slices.Index(f, "-")
		if len(f) < 6 || sep < 6 || len(f) < sep+4 || unescapeMount(f[4]) != "/proc" {
			continue
		}
		opts, found = slices.Concat(strings.Split(f[5], ","), strings.Split(f[sep+3], ",")), true
	}
	if !found {
		return nil, errors.New("the mount table has no /proc")
	}
	return opts, nil
}
