package agent

// The node side of the shared services: the round that keeps the platform
// database, the wire proxy's service allowances and each shared service
// container in step with the projects that use them, and the frame every
// shared container is made by.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Amphoze/supapace/internal/svccfg"
)

// svcContainer is one shared service container: its name, role label,
// image, uid, platform address and limits, its environment (whose values go
// into a root-only env file, never into a label) and the environment names
// without which it is not created, its mounts and its command.
type svcContainer struct {
	Name, Role, Image      string
	UID                    int
	Addr                   netip.Addr
	MemMB, Pids            int
	Env                    map[string]string
	Mandatory, Mounts, Cmd []string
}

// svcMu is the service round's one lock: two rounds never run at once. (The
// platform database has a lock of its own, pdbMu, for its other callers.)
var svcMu sync.Mutex

// roundFunctionsHook is the runtimes' round (a seam for the tests).
var roundFunctionsHook = (*Agent).roundFunctions

// sharedSvc is one shared service: its container's name and role label, the
// names without which it is never created and the names it must never be
// given (svccfg's lists, whatever its description says), whether a
// specification uses it, and its part of the agent (its container and its
// round).
type sharedSvc struct {
	name, role           string
	mandatory, forbidden []string
	uses                 func(Spec) bool
	container            func(*Agent, context.Context) (svcContainer, error)
	round                func(*Agent, context.Context, []Spec) error
}

var sharedSvcs = []sharedSvc{
	{svccfg.StorageName, "storage", svccfg.StorageEnv, svccfg.StorageEnvForbidden, func(s Spec) bool { return s.Storage != nil },
		(*Agent).storageContainer, (*Agent).roundStorage},
	{svccfg.RealtimeName, "realtime", svccfg.RealtimeEnv, svccfg.RealtimeEnvForbidden, func(s Spec) bool { return s.Realtime != nil },
		(*Agent).realtimeContainer, (*Agent).roundRealtime},
}

// EnsureServices makes the node side of the services match live, the
// specifications of the live projects (placed and not deleting or later):
// the platform database (EnsurePlatformDB) and each shared container while at least one of live
// uses its service — made or kept by its service's description, or removed
// with its env file when none does — then each used service's round, and the
// runtimes' round while a project has functions. An error of live is
// returned before anything is changed; every other part is tried and the
// errors are joined. It is also the daemon's round, which runs after the
// proxy's ensure on the same list: that ensure writes each project's service
// allowances (proxyAllowance), and this round does not call it again. On a node
// that is not contained it is refused whole (ErrContainment), whoever calls:
// no shared container is made or started there.
func (a *Agent) EnsureServices(ctx context.Context, live func(context.Context) ([]Spec, error)) error {
	if live == nil {
		return errors.New("agent: EnsureServices without a list of the live projects")
	}
	svcMu.Lock()
	defer svcMu.Unlock()
	if a.ContainmentFailed() {
		return refuse(nil, "node is containment_failed: the services' round does nothing")
	}
	specs, err := live(ctx)
	if err != nil {
		return err
	}
	for _, s := range specs {
		if err := s.valid(a.cfg); err != nil {
			return err
		}
	}
	used := slices.ContainsFunc(specs, func(s Spec) bool { return slices.ContainsFunc(sharedSvcs, func(v sharedSvc) bool { return v.uses(s) }) })
	errs := []error{a.ensurePlatformDB(ctx, used)}
	for _, v := range sharedSvcs {
		if !slices.ContainsFunc(specs, v.uses) {
			errs = append(errs, a.removeSvcContainer(ctx, v.name, v.role))
			continue
		}
		c, err := v.container(a, ctx)
		if err == nil {
			err = a.ensureSvcContainer(ctx, c)
		}
		if err == nil {
			err = v.round(a, ctx, specs)
		}
		errs = append(errs, err)
	}
	if slices.ContainsFunc(specs, func(s Spec) bool { return s.Functions != nil }) {
		errs = append(errs, roundFunctionsHook(a, ctx, specs))
	}
	return errors.Join(errs...)
}

// svcEnvDir is where the shared containers' env files are: root 0700.
func (a *Agent) svcEnvDir() string { return filepath.Join(a.p.PlatformDir(), "svc") }

func (a *Agent) svcEnvFile(name string) string { return filepath.Join(a.svcEnvDir(), name+".env") }

var svcEnvNameRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// svcEnvBytes is c's env file: one NAME=value line a name, in name order. It
// refuses a name that svccfg or c's own description holds mandatory for c
// and that is missing or empty, a name c must never be given, a name that is not upper-case letters, digits
// and underscores, and a value holding a byte below 0x20 or 0x7f (a line
// break would start another line of the file).
func svcEnvBytes(c svcContainer) ([]byte, error) {
	mandatory := slices.Clone(c.Mandatory)
	var forbidden []string
	for _, v := range sharedSvcs {
		if v.name == c.Name {
			mandatory, forbidden = append(mandatory, v.mandatory...), v.forbidden
		}
	}
	slices.Sort(mandatory)
	var errs []error
	for _, n := range slices.Compact(mandatory) {
		if c.Env[n] == "" {
			errs = append(errs, fmt.Errorf("the mandatory setting %s is missing", n))
		}
	}
	var b bytes.Buffer
	for _, n := range slices.Sorted(maps.Keys(c.Env)) {
		v := c.Env[n]
		switch {
		case !svcEnvNameRE.MatchString(n):
			errs = append(errs, fmt.Errorf("%q is not an environment name", n))
		case slices.Contains(forbidden, n):
			errs = append(errs, fmt.Errorf("%s must not be set", n))
		case strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }):
			errs = append(errs, fmt.Errorf("the value of %s holds a control character", n))
		}
		b.WriteString(n + "=" + v + "\n")
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("agent: %s is not created: %w", c.Name, errors.Join(errs...))
	}
	return b.Bytes(), nil
}

// svcConfig is c's create options, its command (image first) and its
// configuration label: the options, the command, the image id, the seccomp
// profile, the digest of every mounted regular file and the environment's
// names — never its values, which are read from the env file the options
// name.
func (a *Agent) svcConfig(ctx context.Context, c svcContainer) (opts, cmd []string, conf string, err error) {
	if c.Name == "" || c.Role == "" || c.Image == "" || !c.Addr.Is4() || c.UID <= 0 || c.MemMB <= 0 || c.Pids <= 0 {
		return nil, nil, "", fmt.Errorf("agent: shared container %q: name, role, image, address, uid and limits are all required", c.Name)
	}
	id, err := imageID(ctx, c.Image)
	if err != nil {
		return nil, nil, "", err
	}
	mem, uid := strconv.Itoa(c.MemMB)+"m", strconv.Itoa(c.UID)
	opts = slices.Concat([]string{"create", "--name", c.Name, "--user", uid + ":" + uid}, a.dashHardening(),
		[]string{"--memory", mem, "--memory-swap", mem, "--pids-limit", strconv.Itoa(c.Pids), "--tmpfs", "/tmp:size=64m",
			"--network", platformNet, "--ip", c.Addr.String(), "--env-file", a.svcEnvFile(c.Name), "--label", labelRole + "=" + c.Role})
	var files []string
	for _, m := range c.Mounts {
		opts = append(opts, "-v", m)
		src, _, _ := strings.Cut(m, ":")
		if fi, err := os.Stat(src); err == nil && fi.Mode().IsRegular() {
			files = append(files, src)
		}
	}
	cmd = slices.Concat([]string{c.Image}, c.Cmd)
	extra, err := fileDigests(append([]string{a.seccompFile()}, files...)...)
	if err != nil {
		return nil, nil, "", err
	}
	names := slices.Sorted(maps.Keys(c.Env))
	return opts, cmd, configHash(opts, cmd, append(extra, "image id="+id, "env names="+strings.Join(names, ","))...), nil
}

// ensureSvcContainer creates or keeps c: the env file written first (root
// 0600 in a root 0700 directory, by rename), then the container adopted when
// it carries this configuration label, sits on platform alone at its
// address and its env file was not changed — started when stopped — and
// made again otherwise. A missing mandatory setting, a forbidden one or a
// malformed one refuses it before anything is written.
func (a *Agent) ensureSvcContainer(ctx context.Context, c svcContainer) error {
	// It holds sessions into every project: it is never made or started on a
	// node that is not contained. One that runs when containment fails is
	// left running (StopAllTenants stops tenants only): with the clusters
	// stopped and the routes drained nothing a tenant controls reaches it.
	if a.ContainmentFailed() {
		return fmt.Errorf("agent: %s is not started: the node is not contained", c.Name)
	}
	env, err := svcEnvBytes(c)
	if err != nil {
		return err
	}
	opts, cmd, conf, err := a.svcConfig(ctx, c)
	if err != nil {
		return err
	}
	if err := a.ensurePlatformDir(); err != nil {
		return err
	}
	if err := ensureDir(a.svcEnvDir(), 0o700, -1, -1); err != nil {
		return err
	}
	if old, err := readRegularFile(a.svcEnvFile(c.Name)); err != nil || !bytes.Equal(old, env) {
		// A container read the values it was made with: one made from other
		// values, or from values no file records (a round interrupted after
		// its creation), goes first.
		if err := removeSvcCtr(ctx, c.Name, c.Role); err != nil {
			return err
		}
		if err := writeFile(a.p, a.svcEnvDir(), c.Name+".env", env, 0o600, os.Geteuid(), os.Getegid()); err != nil {
			return err
		}
	}
	return a.ensureDashContainer(ctx, c.Name, c.Addr.String(), opts, cmd, conf)
}

// removeSvcContainer removes the shared container name, only when it
// carries the role label role (by the id inspected), and then its env file.
// Nil when there is none. A container of that name without the label is not
// the platform's: it is left, and is an error.
func (a *Agent) removeSvcContainer(ctx context.Context, name, role string) error {
	if err := removeSvcCtr(ctx, name, role); err != nil {
		return err
	}
	if err := os.Remove(a.svcEnvFile(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// removeSvcCtr is removeSvcContainer without the env file.
func removeSvcCtr(ctx context.Context, name, role string) error {
	c, err := dockerInspectContainer(ctx, name)
	if err != nil {
		return err
	}
	if c != nil {
		if c.Labels[labelRole] != role {
			return fmt.Errorf("agent: a container named %s is not the platform's (no role label %s): left as it is", name, role)
		}
		slog.Info("removing " + name)
		_, err = dockerRun(ctx, "rm", "-f", "--", c.ID)
	}
	return err
}

// routeRewriter is the daemon's route writer for a writer of this package
// that runs outside an operation (the Storage round's read-only state): it
// writes a project's route entry from its specification under the
// project's lock, taken without waiting, and only while the project is
// active with no open operation (saga's RewriteRoute). Nil until the daemon
// sets it.
var routeRewriter atomic.Pointer[func(ctx context.Context, ref string) (written bool, err error)]

// SetRouteRewriter gives this package the daemon's route writer; one agent
// per process.
func (a *Agent) SetRouteRewriter(f func(ctx context.Context, ref string) (written bool, err error)) {
	routeRewriter.Store(&f)
}

// rewriteRoute writes ref's route entry through the daemon's route writer:
// written is false when the writer left it (the lock held elsewhere, an open
// operation, a project not active). An error when no writer was given.
func (a *Agent) rewriteRoute(ctx context.Context, ref string) (written bool, err error) {
	f := routeRewriter.Load()
	if f == nil || *f == nil {
		return false, errors.New("agent: no route writer was given to the agent")
	}
	return (*f)(ctx, ref)
}
