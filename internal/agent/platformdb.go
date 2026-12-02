package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
	"github.com/jackc/pgx/v5"
)

// The platform database, sp-platform-db: the pooler's registry server on a
// node with a pooler label. It is derived state — not backed up; the
// registry is rebuilt by registering the projects again.
const (
	pdbRole       = "platform-db" // its role label
	rowPlatformDB = "platform-db" // its node-check row
)

var (
	// pdbProvision is the session over the socket that makes the registry
	// role and database (tests replace it).
	pdbProvision = provisionPlatformDB
	// pdbAnswerWait bounds the wait for the server to answer after an
	// ensure (a first start initialises its directory); the interval is
	// cpPoll.
	pdbAnswerWait = 3 * time.Minute
	// pdbShortWait bounds the attempt on a container found running.
	pdbShortWait = 10 * time.Second
	// errPDBNotUp: no session could be opened over the socket.
	errPDBNotUp = errors.New("agent: the platform database does not answer")
)

// poolAddrs is the node's pooler addresses: ok when the node has a pooler
// label and poolcfg.For accepts its configuration (else err says why).
func (a *Agent) poolAddrs() (ad poolcfg.Addrs, ok bool, err error) {
	if a.cfg.PoolerLabel == "" {
		return poolcfg.Addrs{}, false, nil
	}
	ad, err = poolcfg.For(a.cfg)
	return ad, err == nil, err
}

func (a *Agent) pdbDir() string { return filepath.Join(a.p.PlatformDir(), "pdb") }

// pdbAddrs is the node's pooler addresses when sp-platform-db is wanted: on
// a node with a pooler label, and while a shared service is in use (svc).
// err: poolcfg.For refuses the configuration.
func (a *Agent) pdbAddrs(svc bool) (ad poolcfg.Addrs, ok bool, err error) {
	if a.cfg.PoolerLabel == "" && !svc {
		return poolcfg.Addrs{}, false, nil
	}
	ad, err = poolcfg.For(a.cfg)
	return ad, err == nil, err
}

// EnsurePlatformDB runs sp-platform-db on a node with a pooler label or
// whose service round has a shared service in use (svcInUse), and makes,
// over its socket, its registries: the pooler's (a SCRAM verifier of the
// node's meta.password, never the password) and Realtime's and Storage's
// (verifiers of the derived secrets registry.realtime and registry.storage),
// each a role and its database. Otherwise it does nothing; when poolcfg.For
// refuses the node's configuration it does nothing and returns the refusal.
// Idempotent.
func (a *Agent) EnsurePlatformDB(ctx context.Context) error {
	return a.ensurePlatformDB(ctx, a.svcInUse())
}

// ensurePlatformDB is EnsurePlatformDB with svc saying whether a shared
// service is in use: the service round knows it from its list.
// pdbMu: the platform database is ensured by one caller at a time,
// whichever caller (the service round, the pooler's).
var pdbMu sync.Mutex

func (a *Agent) ensurePlatformDB(ctx context.Context, svc bool) error {
	pdbMu.Lock()
	defer pdbMu.Unlock()
	ad, ok, err := a.pdbAddrs(svc)
	if !ok {
		if err != nil {
			return fmt.Errorf("agent: platform database: %w", err)
		}
		return nil
	}
	pw, err := a.metaPassword()
	if err != nil {
		return err
	}
	rewrote, err := a.ensurePDBDirs(ad)
	if err != nil {
		return err
	}
	opts, cmd, conf, err := a.pdbConfig(ad)
	if err != nil {
		return err
	}
	confs, err := a.existing(ctx, poolcfg.PlatformDBName)
	if err != nil {
		return err
	}
	data, stamp := filepath.Join(a.pdbDir(), "data"), filepath.Join(a.pdbDir(), "initialised")
	hasDB, err := present(stamp)
	if err == nil && hasDB {
		hasDB, err = present(filepath.Join(data, "PG_VERSION"))
	}
	if err != nil {
		return err
	}
	if !hasDB {
		// A new node, an initialisation that did not complete (initdb writes
		// PG_VERSION first; the stamp is written last), or the data are gone:
		// derived state, made again from empty. The stamp goes first.
		// Realtime makes its registry's tables only at its own start: one
		// running against the new database is restarted once it is made.
		if err := writeFile(a.p, a.pdbDir(), pdbRealtimeOwed, nil, 0o444, os.Geteuid(), os.Getegid()); err != nil {
			return err
		}
		if err := os.Remove(stamp); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		a.forgetAllRealtimeKeys() // Realtime's registry is made again empty: every row is read again
		if len(confs) == 1 {
			logRecreate(poolcfg.PlatformDBName, "its data directory holds no database", confs[0].Running)
			if err := removeControlPlaneDB(ctx, poolcfg.PlatformDBName, confs[0].Running); err != nil {
				return err
			}
			confs = nil
		}
		// A task left by an interrupted ensure must not write under the
		// emptying.
		if _, err := dockerRun(ctx, "rm", "-f", "-v", "--", pdbInitTask); err != nil {
			return err
		}
		if err := emptyDir(data); err != nil {
			return err
		}
		if err := a.initPDB(ctx); err != nil {
			return err
		}
		if err := writeFile(a.p, a.pdbDir(), filepath.Base(stamp), nil, 0o444, os.Geteuid(), os.Getegid()); err != nil {
			return err
		}
	}
	made, started := false, false
	if len(confs) == 1 {
		c := confs[0]
		addr, on := c.addr(platformNet)
		switch {
		case c.Labels[labelConfig] == conf && on && addr == ad.PlatformDB.String() && len(c.Networks) == 1 && !rewrote:
			if !c.Running {
				if _, err := dockerRun(ctx, "start", "--", poolcfg.PlatformDBName); err != nil {
					return err
				}
				started = true
			}
		default:
			why := "its configuration changed"
			switch {
			case rewrote:
				why = "its access files were changed on disk"
			case c.Labels[labelConfig] == conf:
				why = "its networks changed"
			}
			logRecreate(poolcfg.PlatformDBName, why, c.Running)
			if err := removeControlPlaneDB(ctx, poolcfg.PlatformDBName, c.Running); err != nil {
				return err
			}
			made = true
		}
	} else {
		made = true
	}
	if made {
		if _, err := dockerRun(ctx, slices.Concat(opts, []string{"--label", labelConfig + "=" + conf, "--"}, cmd)...); err != nil {
			return err
		}
	}
	regs := []pdbRegistry{{poolcfg.RegistryRole, poolcfg.RegistryDB, pw, poolerRegistryLimit}}
	for _, r := range svcRegistries(a.cfg) {
		secret, err := a.svcSecret(r.secret)
		if err != nil {
			return err
		}
		regs = append(regs, pdbRegistry{r.role, r.db, secret, svcRegistryLimit})
	}
	for i := range regs {
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return err
		}
		if regs[i].verifier, err = pgsock.ScramVerifier(regs[i].verifier, salt); err != nil {
			return err
		}
	}
	// A container this call made or started may still be starting; one found
	// running is asked briefly: a crash loop must not hold the caller's round.
	wait := pdbShortWait
	if made || started {
		wait = pdbAnswerWait
	}
	if err := a.provisionPDB(ctx, regs, wait); err != nil {
		return err
	}
	return a.restartRealtimeOwed(ctx)
}

// pdbRealtimeOwed marks, beside the platform database's data, a restart of
// sp-realtime owed since the database was made again from empty.
const pdbRealtimeOwed = "realtime-restart-owed"

// restartRealtimeOwed restarts a running sp-realtime once after the platform
// database was made again (it then makes its registry's tables) and makes the
// key sync read every row again, so the services round writes the missing
// ones; a Realtime that is not running makes them at its start.
func (a *Agent) restartRealtimeOwed(ctx context.Context) error {
	owed := filepath.Join(a.pdbDir(), pdbRealtimeOwed)
	if ok, err := present(owed); err != nil || !ok {
		return err
	}
	c, err := dockerInspectContainer(ctx, svccfg.RealtimeName)
	if err != nil {
		return err
	}
	if c != nil && c.Running && c.Labels[labelRole] == realtimeRole {
		slog.Warn("restarting " + svccfg.RealtimeName + ": the platform database was made again from empty")
		if err := restartRealtime(ctx, c.ID); err != nil {
			return err
		}
	}
	a.forgetAllRealtimeKeys()
	return os.Remove(owed)
}

// The registries' connection limits: the pooler's, and each service's.
const poolerRegistryLimit, svcRegistryLimit = 30, 10

// pdbRegistry is one registry: its role, its database, the role's SCRAM
// verifier (its secret until ensurePlatformDB derives the verifier) and its
// connection limit.
type pdbRegistry struct {
	role, db, verifier string
	limit              int
}

// svcRegistry is a shared service's registry: its role and database, the
// derived secret of its password, and the one address it is reached from.
type svcRegistry struct {
	role, db, secret string
	addr             netip.Addr
}

// svcRegistries are Realtime's and Storage's registries at their services'
// static addresses; one whose address the configuration cannot state is
// left out.
func svcRegistries(c nodecfg.Config) []svcRegistry {
	sa := svccfg.Static(c)
	var out []svcRegistry
	for _, r := range []svcRegistry{
		{svccfg.RegistryRealtime + "_meta", svccfg.RegistryRealtime, "registry." + svccfg.RegistryRealtime, sa.Realtime},
		{svccfg.RegistryStorage + "_meta", svccfg.RegistryStorage, "registry." + svccfg.RegistryStorage, sa.Storage},
	} {
		if r.addr.Is4() {
			out = append(out, r)
		}
	}
	return out
}

// svcInUse: the service round has a shared service's env file on disk,
// which it writes while a project uses the service.
func (a *Agent) svcInUse() bool {
	for _, v := range sharedSvcs {
		if ok, _ := present(a.svcEnvFile(v.name)); ok {
			return true
		}
	}
	return false
}

// provisionPDB runs pdbProvision until the server answers, while
// sp-platform-db runs, within wait.
func (a *Agent) provisionPDB(ctx context.Context, regs []pdbRegistry, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	sock := filepath.Join(a.pdbDir(), "sock")
	for {
		c, err := dockerInspectContainer(ctx, poolcfg.PlatformDBName)
		switch {
		case err != nil:
			return err
		case c == nil || !c.Running:
			return fmt.Errorf("agent: %s stopped before it answered", poolcfg.PlatformDBName)
		}
		err = pdbProvision(ctx, sock, regs)
		if !errors.Is(err, errPDBNotUp) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("agent: %s did not answer within %v: %w", poolcfg.PlatformDBName, wait, err)
		case <-time.After(cpPoll):
		}
	}
}

// metaPasswordRE is the form of meta.password as made here.
var metaPasswordRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// metaPassword returns the node's meta.password, making it once when absent:
// 32 random bytes in hex, root 0600 in the root 0700 pooler secrets
// directory, never replaced. A file that is not a regular root 0600 file of
// that form is refused.
func (a *Agent) metaPassword() (string, error) {
	dir := a.p.PoolerSecrets()
	if err := ensureDir(dir, 0o700, -1, -1); err != nil {
		return "", err
	}
	p := filepath.Join(dir, "meta.password")
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		if err := makeSecret(dir, p); err != nil {
			return "", err
		}
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return "", fmt.Errorf("agent: %s: %w", p, err)
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 || st == nil || int(st.Uid) != os.Geteuid() {
		return "", fmt.Errorf("agent: %s is not a regular file of mode 0600 owned by the daemon's user", p)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", fmt.Errorf("agent: %s: %w", p, err)
	}
	if !metaPasswordRE.Match(b) {
		return "", fmt.Errorf("agent: %s is not 64 hexadecimal characters", p)
	}
	return string(b), nil
}

// linkSecret puts the made secret in place (tests replace it).
var linkSecret = os.Link

// makeSecret writes 32 random bytes in hex under a temporary name in dir
// (".meta.password.*", root 0600), syncs it and links it to p
// (placeSecret): p is never a partial file and never replaced (another
// maker's link wins; this one's is then dropped). The temporary name is
// removed either way.
func makeSecret(dir, p string) error {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	return placeSecret(dir, p, []byte(hex.EncodeToString(b)))
}

// ensurePDBDirs makes PlatformDir()/pdb (root 0700) with data and sock
// (PlatformDBUID, 0700) and etc (root 0755) holding the two access files
// (root 0444): peer for root as postgres over the socket, and as the
// registry role to its database alone, and as Realtime's registry role to its
// database alone (the registry reads); SCRAM for the
// registry role from the pooler's address, and for each service registry's
// role from its service's address, each to its database alone. rewrote:
// an access file was on disk with other content (a server may have read it).
func (a *Agent) ensurePDBDirs(ad poolcfg.Addrs) (rewrote bool, err error) {
	if err := a.ensurePlatformDir(); err != nil {
		return false, err
	}
	pd := a.pdbDir()
	u := poolcfg.PlatformDBUID
	for _, d := range []struct {
		path     string
		mode     os.FileMode
		uid, gid int
	}{
		{pd, 0o700, -1, -1},
		{filepath.Join(pd, "data"), 0o700, u, u},
		{filepath.Join(pd, "sock"), 0o700, u, u},
		{filepath.Join(pd, "etc"), 0o755, -1, -1},
	} {
		if err := ensureDir(d.path, d.mode, d.uid, d.gid); err != nil {
			return false, err
		}
	}
	etc := filepath.Join(pd, "etc")
	hba := "local all postgres peer map=agent\n" +
		"local " + poolcfg.RegistryDB + " " + poolcfg.RegistryRole + " peer map=agent\n" +
		"host " + poolcfg.RegistryDB + " " + poolcfg.RegistryRole + " " + ad.Pooler.String() + "/32 scram-sha-256\n" +
		// The daemon reads Realtime's registry as the registry's own role, never
		// as the superuser. (Storage's registry read, once built, goes the same way.)
		"local " + svccfg.RegistryRealtime + " " + svccfg.RegistryRealtime + "_meta peer map=agent\n"
	for _, r := range svcRegistries(a.cfg) {
		hba += "host " + r.db + " " + r.role + " " + r.addr.String() + "/32 scram-sha-256\n"
	}
	for _, f := range []struct{ name, content string }{{"pg_hba.conf", hba}, {"pg_ident.conf", "agent root postgres\nagent root " + poolcfg.RegistryRole + "\nagent root " + svccfg.RegistryRealtime + "_meta\n"}} {
		if old, err := os.ReadFile(filepath.Join(etc, f.name)); err == nil && string(old) != f.content {
			rewrote = true
		}
		if err := writeFile(a.p, etc, f.name, []byte(f.content), 0o444, os.Geteuid(), os.Getegid()); err != nil {
			return false, err
		}
	}
	return rewrote, nil
}

// pdbConfig is sp-platform-db's run options, command and configuration
// label (over them, the profile and the two access files as now on disk).
// The data directory is initialised beforehand (initPDB): the image's
// entrypoint then only starts the server, and with no password in its
// environment it refuses to initialise an empty directory by itself.
func (a *Agent) pdbConfig(ad poolcfg.Addrs) (opts, cmd []string, conf string, err error) {
	pd := a.pdbDir()
	u := strconv.Itoa(poolcfg.PlatformDBUID)
	opts = []string{"run", "-d", "--name", poolcfg.PlatformDBName, "--network", platformNet, "--ip", ad.PlatformDB.String(),
		"--user", u + ":" + u, "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--security-opt", "seccomp=" + a.seccompFile(),
		"--read-only", "--tmpfs", "/tmp", "--memory", strconv.Itoa(poolcfg.PlatformDBMemMB) + "m", "--pids-limit", "128", "--ulimit", "core=0",
		"--restart", "unless-stopped", "--label", labelRole + "=" + pdbRole,
		"-v", filepath.Join(pd, "data") + ":/var/lib/postgresql/data", "-v", filepath.Join(pd, "sock") + ":/var/run/postgresql",
		"-v", filepath.Join(pd, "etc") + ":/etc/sp:ro"}
	cmd = []string{a.cfg.Images.ControlPlane, "postgres", "-c", "listen_addresses=" + ad.PlatformDB.String(),
		"-c", "max_connections=64", "-c", "password_encryption=scram-sha-256",
		"-c", "hba_file=/etc/sp/pg_hba.conf", "-c", "ident_file=/etc/sp/pg_ident.conf"}
	etc := filepath.Join(pd, "etc")
	extra, err := fileDigests(a.seccompFile(), filepath.Join(etc, "pg_hba.conf"), filepath.Join(etc, "pg_ident.conf"))
	if err != nil {
		return nil, nil, "", err
	}
	return opts, cmd, configHash(opts, cmd, extra...), nil
}

// CheckPlatformDB is the row platform-db (not blocking): sp-platform-db
// runs with this daemon's configuration at its platform address and is not
// caught by the restart rule (dashRestarting). No row on a node without a
// pooler label and without a shared service in use.
func (a *Agent) CheckPlatformDB(ctx context.Context) []nodecfg.CheckResult {
	ad, ok, err := a.pdbAddrs(a.svcInUse())
	if !ok && err == nil {
		return nil
	}
	if ok {
		err = dashRestarting(ctx, poolcfg.PlatformDBName) // a crash loop reads as one, with its last line
	}
	if ok && err == nil {
		err = a.checkPlatformContainer(ctx, poolcfg.PlatformDBName, map[string]string{platformNet: ad.PlatformDB.String()},
			func() (string, error) {
				_, _, conf, err := a.pdbConfig(ad)
				return conf, err
			})
	}
	r := nodecfg.CheckResult{Name: rowPlatformDB, OK: err == nil}
	if err != nil {
		r.Detail = err.Error()
	}
	return []nodecfg.CheckResult{r}
}

// provisionPlatformDB opens one session over the socket in sock as postgres
// (peer authentication: root maps to it) and, idempotently, for each of
// regs: the role with its attributes, connection limit and verifier; its
// database, owned by it; CONNECT revoked from PUBLIC on that database; and
// CONNECT revoked from PUBLIC on postgres.
// A failed connection wraps errPDBNotUp.
func provisionPlatformDB(ctx context.Context, sock string, regs []pdbRegistry) error {
	for _, r := range regs {
		if !verifierRE.MatchString(r.verifier) {
			return errors.New("agent: malformed verifier")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return err
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User, cfg.Password = sock, 5432, "postgres", "postgres", ""
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("%w: %w", errPDBNotUp, pgsock.Clean(err))
	}
	defer conn.Close(context.WithoutCancel(ctx))
	var stmts []string
	for _, r := range regs {
		role, db := pgx.Identifier{r.role}.Sanitize(), pgx.Identifier{r.db}.Sanitize()
		var hasRole, hasDB bool
		if err := conn.QueryRow(ctx, "select exists(select from pg_catalog.pg_roles where rolname = $1), "+
			"exists(select from pg_catalog.pg_database where datname = $2)", r.role, r.db).Scan(&hasRole, &hasDB); err != nil {
			return fmt.Errorf("agent: platform database: %w", pgsock.Clean(err))
		}
		if !hasRole {
			stmts = append(stmts, "create role "+role)
		}
		// The verifier matched verifierRE above: no quote can be in it.
		stmts = append(stmts, "alter role "+role+" login nosuperuser nocreatedb nocreaterole noreplication connection limit "+
			strconv.Itoa(r.limit)+" password '"+r.verifier+"'")
		if hasDB {
			stmts = append(stmts, "alter database "+db+" owner to "+role)
		} else {
			stmts = append(stmts, "create database "+db+" owner "+role)
		}
		stmts = append(stmts, "revoke connect on database "+db+" from public")
	}
	stmts = append(stmts, "revoke connect on database postgres from public")
	for i, s := range stmts {
		if _, err := conn.Exec(ctx, s); err != nil {
			return fmt.Errorf("agent: platform database: statement %d of %d: %w", i+1, len(stmts), pgsock.Clean(err))
		}
	}
	return nil
}

// verifierRE: a SCRAM-SHA-256 verifier with 4096 iterations and nothing else.
var verifierRE = regexp.MustCompile(`^SCRAM-SHA-256\$4096:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$`)

// The initialisation task: its kind, and the name runTaskImage gives it.
const (
	pdbInitKind = "initdb"
	pdbInitTask = "task-pdb-" + pdbInitKind
)

// pdbInitScript initialises the data directory with the image's initdb at
// the container's uid, which the image's account file does not hold: initdb
// looks its user up, so a one-line account file is given to it through the
// image's nss_wrapper, as the image's own entrypoint does. The superuser has
// no password; the access file initdb writes into the data directory rejects
// everything and is never read (the server is given the mounted one).
const pdbInitScript = `set -eu
printf 'postgres:x:%s:%s::/nonexistent:/bin/false\n' "$(id -u)" "$(id -g)" >/tmp/passwd
printf 'postgres:x:%s:\n' "$(id -g)" >/tmp/group
LD_PRELOAD=/usr/lib/libnss_wrapper.so NSS_WRAPPER_PASSWD=/tmp/passwd NSS_WRAPPER_GROUP=/tmp/group \
exec initdb -D /var/lib/postgresql/data -U postgres --data-checksums --auth=reject`

// initPDB runs pdbInitScript in a task container (no network, the data
// directory alone mounted) on the emptied data directory.
func (a *Agent) initPDB(ctx context.Context) error {
	s := Spec{Ref: "pdb", UID: poolcfg.PlatformDBUID, GID: poolcfg.PlatformDBUID}
	data := filepath.Join(a.pdbDir(), "data")
	code, out, err := a.runTaskImage(ctx, s, a.cfg.Images.ControlPlane, pdbInitKind,
		[]string{"--tmpfs", "/tmp", "-v", data + ":/var/lib/postgresql/data"}, "sh", "-c", pdbInitScript)
	if err != nil {
		return err
	}
	if code != 0 {
		return taskFailed("initdb", s, code, out)
	}
	if ok, err := present(filepath.Join(data, "PG_VERSION")); err != nil || !ok {
		return errors.Join(fmt.Errorf("agent: %s holds no database after initdb", data), err)
	}
	return nil
}
