package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nsdial"
	"github.com/Amphoze/supapace/internal/pgconf"
	"github.com/Amphoze/supapace/internal/pgsock"
)

const (
	postgrestUID  = 65532 // the PostgREST image's user
	postgrestConf = "postgrest.conf"
	postgrestKeys = "jwks.json"

	labelRef        = "supapace.ref"
	labelGeneration = "supapace.generation"
	labelEpoch      = "supapace.epoch"
	labelImage      = "supapace.image"
)

// marshalJWKS is a seam: the tests substitute a serialiser that produces
// sets the parse-back must refuse.
var marshalJWKS = jwtx.MarshalJWKS

func (a *Agent) postgrestDir(ref string) string {
	return filepath.Join(a.p.RenderDir(ref), "postgrest")
}

// EnsurePostgREST renders postgrest.conf and jwks.json, then makes
// postgrest-<ref> run on proj-<ref> at base+3 and on platform at
// PlatformAddr(SubnetIndex) — an address computed from the subnet index,
// never learned from Docker. A running container with the desired labels
// (generation, epoch, image, configuration hash of postgrest.conf as on
// disk) at both addresses is adopted after CheckAdopted: a refusal stops
// it; a check that could not be completed (ErrCheckIncomplete) is returned
// and leaves it running. Any other postgrest-<ref> is removed, and a new
// one created, connected, passed through the start gate and started. It has
// no restart policy, and no secret is in its argv or environment.
// A stopped project (s.Stopped) has none: EnsurePostgREST is StopPostgREST.
func (a *Agent) EnsurePostgREST(ctx context.Context, s Spec) error {
	if err := s.valid(a.cfg); err != nil {
		return err
	}
	if s.Stopped {
		return a.StopPostgREST(ctx, s.Ref)
	}
	fileHash, err := a.renderPostgRESTCtx(ctx, s)
	if err != nil {
		return err
	}
	name := postgrestName(s.Ref)
	i := s.SubnetIndex
	flags, tail := a.postgrestArgs(s)
	label, err := a.configLabel(fileHash, slices.Concat(flags, tail))
	if err != nil {
		return err
	}

	confs, err := a.existing(ctx, name)
	if err != nil {
		return err
	}
	if len(confs) == 1 {
		if a.adoptable(confs[0], s, label) {
			if err := a.CheckAdopted(ctx, s); err != nil {
				if errors.Is(err, ErrCheckIncomplete) && !a.ContainmentFailed() {
					return err // not a finding: the running container is left as it is
				}
				return errors.Join(err, a.StopPostgREST(context.WithoutCancel(ctx), s.Ref))
			}
			return nil
		}
		if _, err := dockerRun(ctx, "rm", "-f", "--", name); err != nil {
			return err
		}
	}
	if _, err := dockerRun(ctx, slices.Concat(flags, []string{"--label", labelConfig + "=" + label}, tail)...); err != nil {
		return err
	}
	if _, err := dockerRun(ctx, "network", "connect", "--ip", a.cfg.PlatformAddr(i).String(), "--", platformNet, name); err != nil {
		return err
	}
	if err := a.CheckContainment(ctx, s); err != nil {
		return a.removeRefused(ctx, name, err)
	}
	n := a.startCount(s.Ref)
	if _, err := dockerRun(ctx, "start", "--", name); err != nil {
		// Docker frees a stopped member's address; someone else holding it is
		// a containment fault, never a transient one.
		if strings.Contains(err.Error(), "Address already in use") {
			return a.removeRefused(ctx, name, refuse(err, "start %s", name))
		}
		return err
	}
	a.started(s.Ref, n) // it read the key set as of the start, unless replaced since
	return nil
}

// postgrestArgs is postgrest-<ref>'s create options (without its
// configuration label) and, from "--" on, image and command.
func (a *Agent) postgrestArgs(s Spec) (flags, tail []string) {
	name := postgrestName(s.Ref)
	i := s.SubnetIndex
	flags = []string{"create", "--name", name, "--user", fmt.Sprintf("%d:%d", postgrestUID, postgrestUID),
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--security-opt", "seccomp=" + a.seccompFile(),
		"--read-only", "--memory", "256m", "--memory-swap", "256m", "--pids-limit", "64",
		"--ulimit", "core=0", "--ulimit", "nofile=65536:65536", "--no-healthcheck", "--ipc", "private",
		"--sysctl", "net.ipv4.ping_group_range=1 0",
		"-e", "GHCRTS=-N2",
		"--network", networkName(s.Ref), "--ip", a.cfg.PostgRESTAddr(i).String(),
		"-v", a.postgrestDir(s.Ref) + ":/etc/postgrest:ro",
		"--label", labelRole + "=postgrest", "--label", labelRef + "=" + s.Ref,
		"--label", labelGeneration + "=" + strconv.FormatInt(s.Generation, 10), "--label", labelEpoch + "=" + strconv.FormatInt(s.Epoch, 10),
		"--label", labelImage + "=" + a.cfg.Images.PostgREST}
	// On two networks: nothing is forwarded between them (IPv6 off, which it
	// always had, is one of these settings).
	flags = append(flags, dashcfg.NoForwardArgs()...)
	tail = []string{"--", a.cfg.Images.PostgREST, "/bin/postgrest", "/etc/postgrest/" + postgrestConf}
	return flags, tail
}

// removeRefused removes a container that was created and connected but
// refused at its start, so that nothing stays attached to the project's and
// the platform's networks. Best effort, on a fresh bounded context; a
// removal error is joined to refusal, which stays matchable.
func (a *Agent) removeRefused(ctx context.Context, name string, refusal error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	if _, err := dockerRun(ctx, "rm", "-f", "--", name); err != nil {
		return errors.Join(refusal, err)
	}
	return refusal
}

// configLabel is the supapace.config label, in the form the platform
// containers use (configHash): the create arguments (the label itself
// excluded; args holds the options, "--", then image and command) and the
// hash of postgrest.conf as written, then the digest of the seccomp profile
// as now on disk. A container created with other arguments, another
// configuration or another profile is therefore not adopted; an unreadable
// profile is an error. No secret enters it: the file contributes its hash,
// the arguments hold none.
func (a *Agent) configLabel(fileHash string, args []string) (string, error) {
	profile, err := fileDigests(a.seccompFile())
	if err != nil {
		return "", err
	}
	i := slices.Index(args, "--")
	return configHash(args[:i], args[i+1:], append([]string{postgrestConf + " sha256=" + fileHash}, profile...)...), nil
}

// adoptable: running, our labels at the desired values, attached to exactly
// its project network and platform, at both computed addresses.
func (a *Agent) adoptable(c ctrConf, s Spec, label string) bool {
	want := map[string]string{
		labelRole: "postgrest", labelRef: s.Ref,
		labelGeneration: strconv.FormatInt(s.Generation, 10), labelEpoch: strconv.FormatInt(s.Epoch, 10),
		labelImage: a.cfg.Images.PostgREST, labelConfig: label,
	}
	for k, v := range want {
		if c.Labels[k] != v {
			return false
		}
	}
	plat, onPlat := c.addr(platformNet)
	proj, onProj := c.addr(networkName(s.Ref))
	return c.Running && len(c.Networks) == 2 && onPlat && plat == a.cfg.PlatformAddr(s.SubnetIndex).String() &&
		onProj && proj == a.cfg.PostgRESTAddr(s.SubnetIndex).String()
}

// renderPostgREST writes jwks.json (root 0444) and postgrest.conf (0400,
// PostgREST's uid), each complete when renamed into place, and returns the
// configuration hash of postgrest.conf as read back from disk. Everything is
// checked before the first write: the key set is built only from keys the
// token package accepts and is parsed back before it is written. With a key
// source the keys are the source's, asked under the key-set lock, which is
// held through the writes; a key set whose bytes differ from the file's
// owes the reload signal (a start of the container clears it).
func (a *Agent) renderPostgREST(s Spec) (string, error) {
	return a.renderPostgRESTCtx(context.Background(), s)
}

func (a *Agent) renderPostgRESTCtx(ctx context.Context, s Spec) (string, error) {
	ks := a.keys()
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if src := a.keySource(); src != nil {
		keys, err := src(ctx, s.Ref)
		if err != nil {
			return "", fmt.Errorf("agent: keys of %s: %w", s.Ref, err)
		}
		s.Keys = keys
	}
	files, err := a.postgrestFiles(s)
	if err != nil {
		return "", err
	}
	if err := a.ensurePlatformDir(); err != nil {
		return "", err
	}
	dir := a.postgrestDir(s.Ref)
	for _, d := range []string{filepath.Dir(a.p.RenderDir(s.Ref)), a.p.RenderDir(s.Ref), dir} {
		if err := ensureDir(d, 0o755, -1, -1); err != nil {
			return "", err
		}
	}
	if err := a.writeKeySetLocked(ks, s.Ref, files[0].data, true); err != nil {
		return "", err
	}
	for _, f := range files[1:] {
		if err := writeFile(a.p, f.dir, f.name, f.data, f.mode, f.uid, f.gid); err != nil {
			return "", err
		}
	}
	return renderedHash(dir, postgrestConf)
}

// postgrestFiles renders jwks.json and postgrest.conf in memory, writing
// nothing; the key set first: the configuration names it.
func (a *Agent) postgrestFiles(s Spec) ([]renderedFile, error) {
	jwks, err := renderJWKS(s.Keys)
	if err != nil {
		return nil, err
	}
	// The default role is the gateway's rule too (the route carries it): a
	// role that is not one of the project's own is rendered nowhere.
	if r := s.DefaultRole; r != "" && (!slices.Contains(s.UserRoles, r) || jwtx.ForbiddenUserRole(r)) {
		return nil, fmt.Errorf("agent: %s: default role %.64q is not one of the project's user roles", s.Ref, r)
	}
	conf, err := pgconf.PostgREST(pgconf.PostgRESTConfig{ClusterAddr: a.cfg.ClusterAddr(s.SubnetIndex),
		AuthenticatorPassword: s.Secrets.AuthenticatorPassword, Schemas: strings.Join(s.API.Schemas, ", "),
		ExtraSearchPath: strings.Join(s.API.ExtraSearchPath, ", "), MaxRows: s.API.MaxRows, NoRoleRole: s.DefaultRole})
	if err != nil {
		return nil, err
	}
	// The OpenAPI root advertises the project's public URL (the ref and the
	// domain are validated names), not the listen address.
	conf = fmt.Appendf(conf, "openapi-server-proxy-uri = \"https://%s.%s/rest/v1\"\n", s.Ref, a.cfg.Domain)
	dir := a.postgrestDir(s.Ref)
	return []renderedFile{{dir, postgrestKeys, jwks, 0o444, os.Geteuid(), os.Getegid()},
		{dir, postgrestConf, conf, 0o400, postgrestUID, postgrestUID}}, nil
}

// renderJWKS serialises keys as a public key set after each has passed
// jwtx.KeyFromJWK, and parses the result back: the set must hold exactly
// those keys. PostgREST reads a file that is not a valid key set as a shared
// secret, so nothing else may ever be written.
func renderJWKS(keys []jwtx.Key) ([]byte, error) {
	for _, k := range keys {
		if k.Pub == nil || k.Pub.N == nil {
			return nil, fmt.Errorf("agent: key %q: %w", k.KID, jwtx.ErrKey)
		}
		n, e := jwkMembers(k)
		if _, err := jwtx.KeyFromJWK(k.KID, k.Class, n, e); err != nil {
			return nil, fmt.Errorf("agent: key %q: %w", k.KID, err)
		}
	}
	b, err := marshalJWKS(keys)
	if err != nil {
		return nil, err
	}
	back, err := jwtx.ParseJWKS(b, "issuer")
	if err != nil {
		return nil, fmt.Errorf("agent: rendered key set does not parse: %w", err)
	}
	if len(back) != len(keys) {
		return nil, fmt.Errorf("agent: rendered key set holds %d keys, want %d", len(back), len(keys))
	}
	for i, k := range back {
		if k.KID != keys[i].KID || k.Pub.N.Cmp(keys[i].Pub.N) != 0 || k.Pub.E != keys[i].Pub.E {
			return nil, fmt.Errorf("agent: rendered key set differs at key %d", i)
		}
	}
	// ParseJWKS skips entries it does not use (another kty, use or alg); the
	// bytes must hold nothing but the keys it returned.
	if canon, err := jwtx.MarshalJWKS(back); err != nil || !bytes.Equal(canon, b) {
		return nil, errors.New("agent: rendered key set holds entries other than its keys")
	}
	return b, nil
}

// renderedHash is the lower-case hex SHA-256 over each named file of dir as
// on disk: its base name, a NUL, its content, a NUL.
func renderedHash(dir string, names ...string) (string, error) {
	h := sha256.New()
	for _, n := range names {
		f, err := os.OpenFile(filepath.Join(dir, n), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "", err
		}
		b, err := readRegular(f)
		f.Close()
		if err != nil {
			return "", fmt.Errorf("agent: %s/%s: %w", dir, n, err)
		}
		h.Write([]byte(n + "\x00"))
		h.Write(b)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readRegular(f *os.File) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return nil, errors.New("not a regular file of at most 1 MiB")
	}
	b := make([]byte, fi.Size())
	_, err = f.ReadAt(b, 0)
	return b, err
}

// StopPostgREST stops postgrest-<ref> (10 s grace) and removes it; nil when
// absent.
func (a *Agent) StopPostgREST(ctx context.Context, ref string) error {
	if err := checkRef(ref); err != nil {
		return err
	}
	name := postgrestName(ref)
	c, err := dockerInspectContainer(ctx, name)
	if err != nil || c == nil {
		return err
	}
	if _, err := dockerRun(ctx, "stop", "-t", "10", "--", name); err != nil {
		return a.goneOr(ctx, name, err)
	}
	if _, err := dockerRun(ctx, "rm", "--", name); err != nil {
		return a.goneOr(ctx, name, err)
	}
	return nil
}

// goneOr is nil when name no longer exists (removed in between), else err.
func (a *Agent) goneOr(ctx context.Context, name string, err error) error {
	if c, ierr := dockerInspectContainer(ctx, name); ierr == nil && c == nil {
		return nil
	}
	return err
}

// wakePoll is the interval of the wake's probe and of the sleep's wait for
// the gateway (a seam: the tests shorten it).
var wakePoll = 200 * time.Millisecond

// SleepPostgREST puts s's project to sleep: its route asleep, the gateway
// serving that generation, then StopPostgREST — so the gateway never
// forwards to a container that is going away. A gateway that does not reach
// the generation within ctx leaves the container running (the route stays
// asleep; a request wakes it again through the ensure, which adopts it).
// It writes no key-set file and sends no signal of its own.
func (a *Agent) SleepPostgREST(ctx context.Context, s Spec) error {
	if err := s.valid(a.cfg); err != nil {
		return err
	}
	if s.Stopped {
		return fmt.Errorf("agent: %s is stopped: nothing to put to sleep", s.Ref)
	}
	r := a.RouteFor(s, "asleep")
	gen, err := a.SetRoute(ctx, s.Ref, &r)
	if err != nil {
		return err
	}
	for {
		got, err := a.GatewayGeneration(ctx)
		if err == nil && got >= gen {
			break
		}
		if ctx.Err() != nil {
			return fmt.Errorf("agent: gateway not at route generation %d: %w", gen, errors.Join(err, ctx.Err()))
		}
		if err := pause(ctx, wakePoll); err != nil {
			return err
		}
	}
	return a.StopPostgREST(ctx, s.Ref)
}

// WakePostgREST wakes s's sleeping project: EnsurePostgREST, the probe until
// it passes, then the route active. On an error, or when ctx ends first,
// the container is stopped again (StopPostgREST, on a fresh bounded
// context) and the route left as it was. It writes no key-set file and
// sends no signal of its own: the ensure renders the set, and a container
// it starts reads it.
func (a *Agent) WakePostgREST(ctx context.Context, s Spec) error {
	if s.Stopped {
		return fmt.Errorf("agent: %s is stopped: no wake", s.Ref)
	}
	err := a.EnsurePostgREST(ctx, s)
	for err == nil {
		pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		perr := restReady(pctx, s.Ref)
		cancel()
		if perr == nil {
			break
		}
		if err = pause(ctx, wakePoll); err != nil {
			err = fmt.Errorf("agent: %s not ready (%w): %w", s.Ref, perr, err)
		}
	}
	if err == nil {
		r := a.RouteFor(s, "active")
		if _, err = a.SetRoute(ctx, s.Ref, &r); err == nil {
			return nil
		}
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	return errors.Join(err, a.StopPostgREST(sctx, s.Ref))
}

// restReady is the wake's probe (a seam): one GET / from inside
// postgrest-<ref>'s own network namespace to its port on loopback, which no
// bridge carries; a 200 is nil. PostgREST answers 200 only once it serves
// from its database. The answer decides this project's wake alone.
var restReady = func(ctx context.Context, ref string) error {
	name := postgrestName(ref)
	target := func(ctx context.Context) (nsdial.Target, error) {
		c, err := dockerInspectContainer(ctx, name)
		if err != nil {
			return nsdial.Target{}, err
		}
		if c == nil || !c.Running || c.Pid <= 1 {
			return nsdial.Target{}, fmt.Errorf("agent: %s not running", name)
		}
		return nsdial.TargetOf(c.Pid)
	}
	t, err := target(ctx)
	if err != nil {
		return err
	}
	conn, err := nsdial.DialTCP(ctx, t, target, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 3000))
	if err != nil {
		return err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
	}
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 256)).ReadString('\n')
	if err != nil {
		return fmt.Errorf("agent: probe %s: %w", ref, err)
	}
	if !strings.HasPrefix(line, "HTTP/1.1 200 ") {
		return fmt.Errorf("agent: probe %s: %q", ref, pgsock.Sanitize(line, 128))
	}
	return nil
}

// pause waits d, or until ctx ends (its error).
func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
