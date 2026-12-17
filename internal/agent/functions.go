package agent

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/Amphoze/supapace/deploy/edge"
	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// A project's function runtime: one edge-runtime container (named
// runtimeName, found by its labels) at the
// project's uid on the functions network, serving the project's deployed
// bundles through the main service the daemon ships (deploy/edge). Host
// side, mounted read-only and always as directories (a file replaced by
// rename behind a file mount is not seen):
//
//	<platform>/edge/main/index.ts                 the main service, root 0444
//	<platform>/edge/ca/ca.pem                     the node CA, when the node has one
//	<render>/fn/{env.json,gw}                     environment and header secret, 0400 at the uid
//	<project>/functions/manifest.json             {slug: {version, verify_jwt}}, 0400 at the uid
//	<project>/functions/<slug>/<version>/bundle.eszip

const (
	fnRole     = "fn"
	fnTmpfs    = "/tmp:rw,noexec,nosuid,size=128m"
	fnCAFile   = "ca.pem"
	fnEnvFile  = "env.json"
	fnGwFile   = "gw"
	fnManifest = "manifest.json"
	// exit137 is a runtime killed by the kernel: on cgroup v2 Docker's
	// OOMKilled flag stays false, so the exit status is the signal.
	exit137 = 137
)

var (
	fnSlugRE    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	fnEnvNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,255}$`)
	// The two tokens the platform passes under their own names; every other
	// name of the platform's prefixes is refused.
	fnPlatformVars = []string{"SUPABASE_ANON_KEY", "SUPABASE_SERVICE_ROLE_KEY"}
)

// runtimeNameRE is the form of a runtime's container name.
var runtimeNameRE = regexp.MustCompile(`^fn-[0-9a-f]{16}$`)

// runtimeName is the container name of ref's runtime on this node: "fn-" and
// 16 hexadecimal digits of an HMAC under the function key. Every member of
// the functions network can ask Docker's resolver for names and addresses
// there: the names say nothing of a ref. The daemon finds a runtime by its
// labels, never by this name.
func (a *Agent) runtimeName(ref string) (string, error) {
	key, err := a.fnKey()
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("supapace/fn-name/" + ref))
	return svccfg.RuntimePrefix + hex.EncodeToString(m.Sum(nil)[:8]), nil
}

// runtimesOf lists the containers of role fn whose ref label is ref, by label.
func runtimesOf(ctx context.Context, ref string) ([]dockerx.Container, error) {
	cs, err := dockerListContainers(ctx, labelRef+"="+ref)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(cs, func(c dockerx.Container) bool { return c.Labels[labelRole] != fnRole }), nil
}

func (a *Agent) edgeDir() string               { return filepath.Join(a.p.PlatformDir(), "edge") }
func (a *Agent) fnRenderDir(ref string) string { return filepath.Join(a.p.RenderDir(ref), "fn") }
func (a *Agent) fnDir(ref string) string       { return filepath.Join(a.p.ProjectDir(ref), "functions") }
func (a *Agent) nodeCA() string                { return filepath.Join(a.p.CADir(), fnCAFile) }

// nodeCACert is the node CA's certificate file, nil on a node without one.
// Its copies are read by tenants' code and by the dashboard, so a file that
// holds anything but certificates (a key appended to it, whole or cut) is
// refused: nothing of it is copied.
func (a *Agent) nodeCACert() ([]byte, error) {
	b, err := os.ReadFile(a.nodeCA())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	n := 0
	for rest := b; ; n++ {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("agent: %s holds a block that is no certificate", a.nodeCA())
		}
	}
	if n == 0 || bytes.Contains(b, []byte("PRIVATE KEY")) {
		return nil, fmt.Errorf("agent: %s is not a file of certificates alone", a.nodeCA())
	}
	return b, nil
}

// edgeCA is the node CA's copy at <platform>/edge/ca/ca.pem, the one file of
// the directory the function runtimes and Studio mount read-only; ok is
// false on a node without a CA.
func (a *Agent) edgeCA() (f dashFile, ok bool, err error) {
	ca, err := a.nodeCACert()
	if err != nil || ca == nil {
		return dashFile{}, false, err
	}
	return dashFile{filepath.Join(a.edgeDir(), "ca"), fnCAFile, ca, 0o444, os.Geteuid(), os.Getegid()}, true, nil
}

// ensureEdgeCA writes that copy where it is absent or not in its form, into
// the directory as it stands (a container that mounts it sees the file):
// the functions render's and the dashboard's, neither waits for the other.
// Nothing on a node without a CA.
func (a *Agent) ensureEdgeCA() error {
	f, ok, err := a.edgeCA()
	if err != nil || !ok {
		return err
	}
	for _, d := range []string{a.edgeDir(), f.dir} {
		if err := ensureDir(d, 0o755, -1, -1); err != nil {
			return err
		}
	}
	if f.inPlace() == nil {
		return nil
	}
	return writeFile(a.p, f.dir, f.name, f.data, f.mode, f.uid, f.gid)
}

// EnableFunctions renders s's runtime files and starts its runtime: the
// runtime runs from the enable on and the service round keeps it.
func (a *Agent) EnableFunctions(ctx context.Context, s Spec) error {
	if err := a.fnSpec(s); err != nil {
		return err
	}
	if err := a.EnsureEdgeNetwork(ctx); err != nil {
		return err
	}
	if err := a.writeGatewayFnKey(); err != nil {
		return err
	}
	if err := a.renderFunctions(s); err != nil {
		return err
	}
	return a.StartRuntime(ctx, s)
}

// DisableFunctions removes s's runtime and its environment and header
// secret. The deployed bundles stay with the project.
func (a *Agent) DisableFunctions(ctx context.Context, s Spec) error {
	if err := checkRef(s.Ref); err != nil {
		return err
	}
	if err := a.StopRuntime(ctx, s.Ref); err != nil {
		return err
	}
	return os.RemoveAll(a.fnRenderDir(s.Ref))
}

func (a *Agent) fnSpec(s Spec) error {
	if err := s.valid(a.cfg); err != nil {
		return err
	}
	if s.Functions == nil {
		return fmt.Errorf("agent: %s: functions are not enabled in the spec", s.Ref)
	}
	if !svccfg.RuntimeAddr(a.cfg, s.SubnetIndex).IsValid() {
		return fmt.Errorf("agent: %s: no runtime address for slice %d", s.Ref, s.SubnetIndex)
	}
	return nil
}

// StartRuntime makes s's runtime run: a running runtime of the current
// configuration at its address is left alone; every other container of the
// role with s's ref is removed, and a new one created (never pulling),
// passed through the runtime's start gate and started. It has no restart
// policy.
func (a *Agent) StartRuntime(ctx context.Context, s Spec) error {
	if err := a.fnSpec(s); err != nil {
		return err
	}
	name, err := a.runtimeName(s.Ref)
	if err != nil {
		return err
	}
	flags, tail, err := a.runtimeArgs(s, name)
	if err != nil {
		return err
	}
	label, err := a.runtimeLabel(flags, tail)
	if err != nil {
		return err
	}
	cs, err := runtimesOf(ctx, s.Ref)
	if err != nil {
		return err
	}
	for _, c := range cs {
		if len(cs) == 1 && c.Name == name && c.Running && c.Labels[labelConfig] == label &&
			c.IPs[svccfg.EdgeNetwork] == svccfg.RuntimeAddr(a.cfg, s.SubnetIndex).String() {
			return nil
		}
		if _, err := dockerRun(ctx, "rm", "-f", "--", c.Name); err != nil {
			return err
		}
	}
	// Docker makes a missing mount source itself, as an empty directory of
	// root: a runtime is created only over the files an enable rendered.
	for _, d := range []string{a.fnDir(s.Ref), a.fnRenderDir(s.Ref)} {
		if fi, err := os.Lstat(d); err != nil || !fi.IsDir() {
			return fmt.Errorf("agent: %s: the runtime's files are not rendered: %s", s.Ref, d)
		}
	}
	if _, err := dockerRun(ctx, slices.Concat(flags, []string{"--label", labelConfig + "=" + label}, tail)...); err != nil {
		return err
	}
	if err := a.checkRuntime(ctx, s); err != nil {
		return a.removeRefused(ctx, name, err)
	}
	if _, err := dockerRun(ctx, "start", "--", name); err != nil {
		if strings.Contains(err.Error(), "Address already in use") {
			return a.removeRefused(ctx, name, refuse(err, "start %s", name))
		}
		return err
	}
	return nil
}

// StopRuntime removes ref's runtime (it holds no state), found by its labels;
// nil when there is none.
func (a *Agent) StopRuntime(ctx context.Context, ref string) error {
	if err := checkRef(ref); err != nil {
		return err
	}
	cs, err := runtimesOf(ctx, ref)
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
	return nil
}

// runtimeEnded reports whether ref's runtime exists and has stopped, and
// whether it ended out of memory (exit status 137).
func runtimeEnded(ctx context.Context, ref string) (ended, oom bool, err error) {
	cs, err := runtimesOf(ctx, ref)
	if err != nil || len(cs) == 0 {
		return false, false, err
	}
	id := cs[0].Name
	out, err := dockerRun(ctx, "container", "inspect", "--format", "{{.State.Running}} {{.State.ExitCode}}", "--", id)
	if err != nil {
		if c, ierr := dockerInspectContainer(ctx, id); ierr == nil && c == nil {
			return false, false, nil
		}
		return false, false, err
	}
	running, code, ok := strings.Cut(strings.TrimSpace(out), " ")
	n, cerr := strconv.Atoi(code)
	if !ok || cerr != nil || (running != "true" && running != "false") {
		return false, false, fmt.Errorf("agent: runtime of %s: unreadable state %q", ref, out)
	}
	return running == "false", running == "false" && n == exit137, nil
}

// roundFunctions is the service round's part for the function runtimes:
// every project of specs with functions that is neither stopped nor asleep
// has its runtime running (one that ended out of memory is logged and
// started again), and every other container of the role is removed, except
// the runtime of a project whose member is asleep. That one is the wake's and
// the idle stop's, which hold the project's lock while the round holds none:
// a wake has started its runtime before it records the member awake, and an
// idle stop records it asleep before the gateway has stopped sending.
// ponytail: a runtime left by an idle stop that failed stays until the
// project's next request and idle period; remove it here under the
// project's lock if that memory matters.
func (a *Agent) roundFunctions(ctx context.Context, specs []Spec) error {
	want, asleep := map[string]Spec{}, map[string]bool{}
	for _, s := range specs {
		switch {
		case s.Functions == nil || s.Stopped:
		case s.Functions.Asleep:
			asleep[s.Ref] = true
		default:
			want[s.Ref] = s
		}
	}
	cs, err := dockerListContainers(ctx, labelRole+"="+fnRole)
	if err != nil {
		return err
	}
	var errs []error
	for _, c := range cs {
		if ref := c.Labels[labelRef]; asleep[ref] {
			continue // its wake's and its idle stop's
		} else if _, ok := want[ref]; ok {
			continue // StartRuntime judges it
		}
		if _, err := dockerRun(ctx, "rm", "-f", "--", c.Name); err != nil {
			errs = append(errs, err)
		}
	}
	for _, ref := range slices.Sorted(maps.Keys(want)) {
		ended, oom, err := runtimeEnded(ctx, ref)
		switch {
		case err != nil:
			errs = append(errs, err)
			continue
		case !ended:
			a.fnRestarts.running(ref)
		case !a.fnRestarts.due(ref):
			continue // ended again soon after its last restart: the back-off
		default:
			if oom {
				slog.Warn("function runtime ended out of memory; starting it again", "ref", ref)
			}
			if a.fnRestarts.started(ref) {
				errs = append(errs, &RuntimeFailing{Ref: ref})
			}
		}
		if err := a.StartRuntime(ctx, want[ref]); err != nil {
			errs = append(errs, fmt.Errorf("agent: runtime of %s: %w", ref, err))
		}
	}
	return errors.Join(errs...)
}

// checkFunctions is the row svc-functions of a project check: the runtime
// runs while functions are enabled and the member is not asleep, and none
// exists while they are off.
func (a *Agent) checkFunctions(ctx context.Context, s Spec) []nodecfg.CheckResult {
	row := func(ok bool, detail string) []nodecfg.CheckResult {
		return []nodecfg.CheckResult{{Name: "svc-functions", OK: ok, Detail: detail}}
	}
	cs, err := runtimesOf(ctx, s.Ref)
	switch {
	case err != nil:
		return row(false, "not known: "+err.Error())
	case s.Functions == nil && len(cs) == 0:
		return row(true, "off")
	case s.Functions == nil:
		return row(false, "a runtime exists and functions are off")
	case s.Functions.Asleep:
		// Stopped for idleness. A container still there is a wake's or a stop's
		// under way, or one left stopped: the next wake replaces it.
		return row(true, "asleep")
	case len(cs) == 0:
		return row(false, "the runtime is absent")
	case len(cs) > 1:
		return row(false, fmt.Sprintf("%d runtimes", len(cs)))
	case !cs[0].Running:
		if _, oom, _ := runtimeEnded(ctx, s.Ref); oom {
			return row(false, "the runtime ended out of memory")
		}
		return row(false, "the runtime is stopped")
	}
	return row(true, "running")
}

// runtimeArgs is the runtime's create options, named name, (without its configuration
// label) and, from "--" on, image and command: the cluster's hardening at
// the project's uid, the runtime's limits, the functions network only, the
// project's API host resolved to the gateway's edge address, the node's
// public resolvers and no search domain, and three
// read-only directory mounts (four with the node CA). No event worker, no
// inspector, one listener at the runtime's address.
func (a *Agent) runtimeArgs(s Spec, name string) (flags, tail []string, err error) {
	img, err := nodecfg.EdgeRuntimeImage()
	if err != nil {
		return nil, nil, err
	}
	addr := svccfg.RuntimeAddr(a.cfg, s.SubnetIndex).String()
	memMB := svccfg.RuntimeMemMB
	if s.Functions.MemMB > 0 {
		memMB = s.Functions.MemMB
	}
	mem := strconv.Itoa(memMB) + "m"
	flags = []string{"create", "--pull", "never", "--name", name, "--hostname", name, "--user", fmt.Sprintf("%d:%d", s.UID, s.GID),
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--security-opt", "seccomp=" + a.seccompFile(),
		"--read-only", "--tmpfs", fnTmpfs,
		"--memory", mem, "--memory-swap", mem, "--cpus", "1", "--pids-limit", strconv.Itoa(svccfg.RuntimePids),
		"--ulimit", "core=0", "--ulimit", fmt.Sprintf("nofile=%d:%d", svccfg.RuntimeNofile, svccfg.RuntimeNofile),
		"--no-healthcheck", "--ipc", "private",
		"--network", svccfg.EdgeNetwork, "--ip", addr,
		"--sysctl", "net.ipv6.conf.all.disable_ipv6=1", "--sysctl", "net.ipv4.ping_group_range=1 0",
		"--add-host", s.Ref + "." + a.cfg.Domain + ":" + svccfg.Static(a.cfg).GatewayEdge.String(),
		"--dns-search", ".",
		"--label", labelRole + "=" + fnRole, "--label", labelRef + "=" + s.Ref,
		"-e", "DENO_DIR=/tmp/deno"}
	// The node's public resolvers, never the host's: Docker's own resolver
	// forwards what it does not answer itself to these alone.
	for _, d := range a.cfg.FnDNS() {
		flags = append(flags, "--dns", d)
	}
	if _, err := os.Stat(a.nodeCA()); err == nil {
		flags = append(flags, "-e", "DENO_TLS_CA_STORE=mozilla,system", "-e", "SSL_CERT_FILE=/srv/ca/"+fnCAFile,
			"-v", filepath.Join(a.edgeDir(), "ca")+":/srv/ca:ro")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	flags = append(flags, "-v", filepath.Join(a.edgeDir(), "main")+":/srv/main:ro",
		"-v", a.fnDir(s.Ref)+":/srv/functions:ro", "-v", a.fnRenderDir(s.Ref)+":/srv/fn:ro")
	tail = []string{"--", img, "start", "--main-service", "/srv/main", "-p", strconv.Itoa(svccfg.RuntimePort), "-i", addr}
	return flags, tail, nil
}

// runtimeLabel is the configuration label over the create arguments, the
// seccomp profile and the main service as on disk: a runtime created with
// other ones is created again. The files whose changes the main reads
// without a restart (environment, header secret, manifest) are not in it.
func (a *Agent) runtimeLabel(flags, tail []string) (string, error) {
	digests, err := fileDigests(a.seccompFile(), filepath.Join(a.edgeDir(), "main", "index.ts"))
	if err != nil {
		return "", err
	}
	return configHash(flags, tail[1:], digests...), nil
}

// renderFunctions writes s's runtime files: the main service and the node
// CA (root, world-readable), the environment and the header secret (0400 at
// the project's uid), the functions directory (0700 at the uid) and the
// manifest of s's functions (0400 at the uid). Everything is checked before
// the first write.
func (a *Agent) renderFunctions(s Spec) error {
	key, err := a.fnKey()
	if err != nil {
		return err
	}
	files, err := a.fnFiles(s, key)
	if err != nil {
		return err
	}
	man, err := fnManifestJSON(s.Functions.Fns)
	if err != nil {
		return err
	}
	if err := a.ensurePlatformDir(); err != nil {
		return err
	}
	edgeDir := a.edgeDir()
	for _, d := range []string{edgeDir, filepath.Join(edgeDir, "main")} {
		if err := ensureDir(d, 0o755, -1, -1); err != nil {
			return err
		}
	}
	main := filepath.Join(edgeDir, "main")
	if have, err := os.ReadFile(filepath.Join(main, "index.ts")); err != nil || !bytes.Equal(have, edge.Main) {
		if err := writeFile(a.p, main, "index.ts", edge.Main, 0o444, os.Geteuid(), os.Getegid()); err != nil {
			return err
		}
	}
	if err := a.ensureEdgeCA(); err != nil {
		return err
	}
	r := a.p.RenderDir(s.Ref)
	for _, d := range []string{filepath.Dir(r), r, a.fnRenderDir(s.Ref)} {
		if err := ensureDir(d, 0o755, -1, -1); err != nil {
			return err
		}
	}
	for _, f := range files {
		if err := writeFile(a.p, f.dir, f.name, f.data, f.mode, f.uid, f.gid); err != nil {
			return err
		}
	}
	return a.writeManifest(s, man)
}

// fnEnv is env.json: the environment's generation, the ref, the variables a
// function is given and the project's verification keys.
type fnEnv struct {
	Gen  int64             `json:"gen"`
	Ref  string            `json:"ref"`
	Vars map[string]string `json:"vars"`
	JWKS json.RawMessage   `json:"jwks,omitempty"`
}

// fnFiles renders env.json and gw in memory: the variables are the
// project's API URL, the two platform tokens and the project's own
// variables (a name of the platform's prefixes refused, at most EnvMaxBytes
// of names and values together); gw is the header secret of the current
// generation, derived from fnKey, and on a second line the one of PrevGen
// when it is set.
func (a *Agent) fnFiles(s Spec, fnKey []byte) ([]renderedFile, error) {
	fn := s.Functions
	if fn.EnvGen < 0 {
		return nil, fmt.Errorf("agent: %s: environment generation %d", s.Ref, fn.EnvGen)
	}
	vars := map[string]string{"SUPABASE_URL": "https://" + s.Ref + "." + a.cfg.Domain}
	size := 0
	for k, v := range fn.Env {
		up := strings.ToUpper(k)
		switch {
		case !fnEnvNameRE.MatchString(k):
			return nil, fmt.Errorf("agent: %s: environment name %q", s.Ref, k)
		case (strings.HasPrefix(up, "SUPABASE_") || strings.HasPrefix(up, "SP_")) && !slices.Contains(fnPlatformVars, k):
			return nil, fmt.Errorf("agent: %s: environment name %q is the platform's", s.Ref, k)
		case strings.IndexByte(v, 0) >= 0:
			return nil, fmt.Errorf("agent: %s: environment value of %q holds a NUL byte", s.Ref, k)
		}
		size += len(k) + len(v)
		vars[k] = v
	}
	if size > svccfg.EnvMaxBytes {
		return nil, fmt.Errorf("agent: %s: environment of %d bytes, at most %d", s.Ref, size, svccfg.EnvMaxBytes)
	}
	env := fnEnv{Gen: fn.EnvGen, Ref: s.Ref, Vars: vars}
	var keys []jwtx.Key
	for _, k := range s.Keys {
		if k.Class != jwtx.ClassDashboard {
			keys = append(keys, k)
		}
	}
	if len(keys) > 0 {
		jwks, err := renderJWKS(keys)
		if err != nil {
			return nil, err
		}
		env.JWKS = jwks
	}
	b, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	gw := svccfg.FnHeader(fnKey, s.Ref, fn.EnvGen)
	if p := fn.PrevGen; p != nil {
		if *p < 0 || *p >= fn.EnvGen {
			return nil, fmt.Errorf("agent: %s: previous generation %d of %d", s.Ref, *p, fn.EnvGen)
		}
		gw += "\n" + svccfg.FnHeader(fnKey, s.Ref, *p)
	}
	dir := a.fnRenderDir(s.Ref)
	return []renderedFile{{dir, fnEnvFile, b, 0o400, s.UID, s.GID},
		{dir, fnGwFile, []byte(gw), 0o400, s.UID, s.GID}}, nil
}

// fnManifestJSON is manifest.json of fns: each slug once, of the route's
// form, at a version from 1, at most FnMax of them.
func fnManifestJSON(fns []Fn) ([]byte, error) {
	if len(fns) > svccfg.FnMax {
		return nil, fmt.Errorf("agent: %d functions, at most %d", len(fns), svccfg.FnMax)
	}
	type entry struct {
		Version   int64 `json:"version"`
		VerifyJWT bool  `json:"verify_jwt"`
	}
	m := map[string]entry{}
	for _, f := range fns {
		if !fnSlugRE.MatchString(f.Slug) || f.Version < 1 {
			return nil, fmt.Errorf("agent: function %q version %d", f.Slug, f.Version)
		}
		if _, dup := m[f.Slug]; dup {
			return nil, fmt.Errorf("agent: function %q listed twice", f.Slug)
		}
		m[f.Slug] = entry{f.Version, f.VerifyJWT}
	}
	return json.Marshal(m)
}

// writeManifest makes <project>/functions a directory of the project's uid
// (0700) and replaces its manifest.json by rename (0400 at the uid). Nothing
// a tenant runs can write the project directory itself (its containers see
// only their mounts below it); links are refused, never followed.
func (a *Agent) writeManifest(s Spec, data []byte) error {
	dir := a.fnDir(s.Ref)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || st == nil || (st.Uid != 0 && int(st.Uid) != s.UID) {
		return fmt.Errorf("agent: %s is not a directory of the project", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if err := chown(dir, s.UID, s.GID); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+fnManifest+".tmp")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o400)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chown(s.UID, s.GID)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, fnManifest))
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}
