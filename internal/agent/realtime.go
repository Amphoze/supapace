package agent

// The shared Realtime: its container, a project's enable and disable, the
// service round's part and the project check's row.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/deploy/realtime"
	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/nsdial"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/rtadmin"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// ErrRealtimeRefused is a project's Realtime enable that cannot succeed as
// the project stands (a retry gives the same answer): the node runs no wire
// proxy, the cluster's extension file does not reserve Realtime's login, the
// cluster is of another major version, its realtime schema is neither empty
// nor the pinned one, or the schema's dump fails on what the cluster holds.
// Nothing outside the project is touched.
var ErrRealtimeRefused = errors.New("agent: realtime refused")

// Seams of the Realtime calls (tests replace them).
var (
	bootstrapRealtimeMigrations  = bootstrap.RealtimeMigrations
	bootstrapEnableRealtime      = bootstrap.EnableRealtime
	bootstrapDisableRealtime     = bootstrap.DisableRealtime
	bootstrapRealtimePartitions  = bootstrap.RealtimePartitions
	bootstrapRealtimeSessions    = bootstrap.RealtimeSessions
	bootstrapEnsureRealtimeGuard = bootstrap.EnsureRealtimeGuard
	// rtDialHook connects to Realtime's listener from inside its container.
	rtDialHook = (*Agent).rtDial
	// rtRegistryKeys reads a tenant row's key set from the registry.
	rtRegistryKeys = (*Agent).registryKeys
	// realtimeDump reads the tenant schema's dump from the image.
	realtimeDump = imageRealtimeDump
	// loadRealtimeDump runs the dump as one query.
	loadRealtimeDump = runRealtimeDump
	// rtSessionHook runs a function in a session to a project's cluster.
	rtSessionHook = (*Agent).realtimeSession
	// rtReloadHook has Realtime drop a tenant's sockets and processes.
	rtReloadHook = (*Agent).rtReload
)

// rtDistFlags are sp-realtime's ERL_AFLAGS: the distribution over IPv4 on
// loopback, at port rtDistPort, without a port mapper.
const rtDistFlags = "-proto_dist inet_tcp -kernel inet_dist_use_interface {127,0,0,1} -start_epmd false -erl_epmd_port " + rtDistPort

const rtDistPort = "4370"

const (
	realtimeRole     = "realtime"
	realtimePids     = 512
	realtimeOverlay  = "realtime-runtime.exs"
	realtimeWarmWait = 60 * time.Second
	// rtMissesMax is how many rounds in a row a Realtime that answered once
	// may miss its health check before it is restarted.
	rtMissesMax = 3
)

// realtimeContainer is sp-realtime: the pinned image at Realtime's uid, on
// platform at its address, with the overlay that binds its HTTP listener to
// that address alone, every Erlang listener on loopback, a cookie of this
// node, its registry in the platform database (values authenticated,
// DB_ENC_KEY never set) and a 64 MiB heap cap a process. It writes the
// overlay (root 0444) when it differs.
func (a *Agent) realtimeContainer(ctx context.Context) (svcContainer, error) {
	sa, err := svccfg.For(a.cfg)
	if err != nil {
		return svcContainer{}, err
	}
	pdb := poolcfg.Static(a.cfg).PlatformDB
	if !pdb.IsValid() {
		return svcContainer{}, errors.New("agent: the platform database has no address on this node")
	}
	img, err := nodecfg.RealtimeImage()
	if err != nil {
		return svcContainer{}, err
	}
	env := map[string]string{
		"ERL_EPMD_ADDRESS": "127.0.0.1",
		// No port mapper: with ERL_EPMD_ADDRESS it also binds ::1, which the
		// shared containers' hardening (IPv6 off) refuses, and it exits. The
		// distribution listens on a fixed loopback port instead.
		"ERL_AFLAGS":          rtDistFlags,
		"ERL_ZFLAGS":          svccfg.RealtimeZFlags,
		"GEN_RPC_SOCKET_IP":   "127.0.0.1",
		"BIND_IP":             sa.Realtime.String(),
		"PORT":                strconv.Itoa(svccfg.RealtimePort),
		"DB_HOST":             pdb.String(),
		"DB_PORT":             "5432",
		"DB_USER":             svccfg.RegistryRealtime + "_meta",
		"DB_NAME":             svccfg.RegistryRealtime,
		"DB_IP_VERSION":       "ipv4",
		"REALTIME_IP_VERSION": "ipv4",
		"DB_ENC_WRITE_GCM":    "true",
		"SLOT_NAME_SUFFIX":    slotSuffix(a.cfg.NodeID),
		"SEED_SELF_HOST":      "false",
		// A single node: no discovery of other nodes (unset, upstream's default
		// strategy holds two more registry sessions and listens for node names).
		"CLUSTER_STRATEGIES": "NONE",
		// Partitions of realtime.messages older than 72 hours are dropped. One
		// project a task: a project whose database does not answer, or answers
		// something else, ends its own pass and no other project's. A pass
		// starts one task for each project that was connected since the last:
		// at most as many as the wire proxy's Realtime class has ports.
		"RUN_JANITOR":          "true",
		"JANITOR_CHUNK_SIZE":   "1",
		"JANITOR_MAX_CHILDREN": strconv.Itoa(svccfg.StoragePortBase - svccfg.RealtimePortBase),
		"APP_NAME":             "realtime",
		"REGION":               "local",
	}
	for n, secret := range map[string]string{"RELEASE_COOKIE": "realtime.cookie", "DB_PASSWORD": "registry.realtime",
		"DB_ENC_KEY_GCM": "realtime.db_enc_gcm", "API_JWT_SECRET": "realtime.api_jwt", "METRICS_JWT_SECRET": "realtime.metrics_jwt",
		"SECRET_KEY_BASE": "realtime.secret_key_base"} {
		if env[n], err = a.svcSecret(secret); err != nil {
			return svcContainer{}, err
		}
	}
	overlay, err := a.writeRealtimeOverlay()
	if err != nil {
		return svcContainer{}, err
	}
	return svcContainer{Name: svccfg.RealtimeName, Role: realtimeRole, Image: img, UID: svccfg.RealtimeUID, Addr: sa.Realtime,
		MemMB: svccfg.RealtimeMemMB, Pids: realtimePids, Env: env, Mandatory: svccfg.RealtimeEnv,
		Mounts: []string{overlay + ":" + realtime.RuntimeExsPath + ":ro"}}, nil
}

// slotSuffix names this node's replication slots: the first 12 hexadecimal
// characters of SHA-256(node id).
func slotSuffix(nodeID string) string {
	s := sha256.Sum256([]byte(nodeID))
	return hex.EncodeToString(s[:])[:12]
}

// writeRealtimeOverlay writes the overlay into the shared containers'
// directory unless it is there as embedded, and returns its path.
func (a *Agent) writeRealtimeOverlay() (string, error) {
	p := filepath.Join(a.svcEnvDir(), realtimeOverlay)
	if b, err := readRegularFile(p); err == nil && bytes.Equal(b, realtime.RuntimeExs) {
		return p, nil
	}
	if err := a.ensurePlatformDir(); err != nil {
		return "", err
	}
	if err := ensureDir(a.svcEnvDir(), 0o700, -1, -1); err != nil {
		return "", err
	}
	return p, writeFile(a.p, a.svcEnvDir(), realtimeOverlay, realtime.RuntimeExs, 0o444, os.Geteuid(), os.Getegid())
}

// rtDial connects to Realtime's listener from inside sp-realtime's own
// network namespace.
func (a *Agent) rtDial(ctx context.Context) (net.Conn, error) {
	sa, err := svccfg.For(a.cfg)
	if err != nil {
		return nil, err
	}
	target := func(ctx context.Context) (nsdial.Target, error) {
		c, err := dockerInspectContainer(ctx, svccfg.RealtimeName)
		if err != nil {
			return nsdial.Target{}, err
		}
		if c == nil || !c.Running || c.Pid <= 1 || c.Labels[labelRole] != realtimeRole {
			return nsdial.Target{}, fmt.Errorf("agent: %s is not running", svccfg.RealtimeName)
		}
		return nsdial.TargetOf(c.Pid)
	}
	t, err := target(ctx)
	if err != nil {
		return nil, err
	}
	return nsdial.DialTCP(ctx, t, target, netip.AddrPortFrom(sa.Realtime, svccfg.RealtimePort))
}

// rtClient is the management API's client, its token signed with the node's
// derived secret.
func (a *Agent) rtClient() (*rtadmin.Client, error) {
	secret, err := a.svcSecret("realtime.api_jwt")
	if err != nil {
		return nil, err
	}
	return rtadmin.New(func(ctx context.Context) (net.Conn, error) { return rtDialHook(a, ctx) }, []byte(secret)), nil
}

// EnableRealtime prepares s's cluster for the shared Realtime and registers
// it, in this order: the cluster's extension file is checked to reserve
// Realtime's login; the tenant schema is loaded from the image's dump when
// the cluster has none (read back as the pinned count); the cluster's side
// (bootstrap.EnableRealtime); the tenant row — created when absent, its key
// set and limits pushed only when they differ; Realtime's reload of the
// tenant when the cluster's side reports subscriptions the guard would
// refuse (rtDrop); then, on a cluster without a partition of
// realtime.messages, one public socket, until Realtime has made one. Every
// step is idempotent. ErrRealtimeRefused: see there.
func (a *Agent) EnableRealtime(ctx context.Context, s Spec) error {
	rs := s.Realtime
	if err := checkRef(s.Ref); err != nil {
		return err
	}
	if rs == nil || rs.LoginPassword == "" || rs.AnonToken == "" || rs.MaxSockets < 1 {
		return fmt.Errorf("agent: %s: enable without Realtime's settings, login password and anon key", s.Ref)
	}
	t, err := a.realtimeTenant(s)
	if err != nil {
		return err
	}
	if err := a.realtimeReserved(s.Ref); err != nil {
		return err
	}
	if err := a.realtimeCluster(ctx, s); err != nil {
		return err
	}
	if rs.TakeBack { // durable through the operation: a retried step reloads again
		rtDrop.mark(s.Ref)
	}
	cl, err := a.rtClient()
	if err != nil {
		return err
	}
	a.forgetRealtimeKeys(s.Ref) // the row is written from the specification's keys: the next sync compares it with the store's
	if err := a.registerRealtime(ctx, cl, t); err != nil {
		return fmt.Errorf("agent: %s: %w", s.Ref, err)
	}
	// After the cluster's side (the revoke, the guard): subscriptions it left
	// holding a role the guard refuses go with the project's sockets.
	if err := a.dropRealtimeSockets(ctx, s.Ref); err != nil {
		return fmt.Errorf("agent: %s: Realtime did not drop the project's sockets: %w", s.Ref, err)
	}
	return a.warmRealtime(ctx, s)
}

// realtimeReserved requires the cluster's rendered extension file to list
// Realtime's login among the reserved roles: a cluster started before the
// reservation holds it only once its file is rendered again.
func (a *Agent) realtimeReserved(ref string) error {
	b, err := os.ReadFile(filepath.Join(a.p.RenderDir(ref), "supautils.conf"))
	if err != nil {
		return fmt.Errorf("agent: %s: the cluster's extension file: %w", ref, err)
	}
	for l := range strings.Lines(string(b)) {
		v, ok := strings.CutPrefix(strings.TrimRight(l, "\n"), "supautils.reserved_roles = '")
		if v, cut := strings.CutSuffix(v, "'"); ok && cut && slices.Contains(strings.Split(v, ", "), svccfg.RealtimeLogin) {
			return nil
		}
	}
	return fmt.Errorf("%w: the cluster's extension file does not reserve %s: render the cluster again first", ErrRealtimeRefused, svccfg.RealtimeLogin)
}

// realtimeCluster loads the tenant schema when the cluster has none, then
// makes the cluster's side, each in a session of its own.
func (a *Agent) realtimeCluster(ctx context.Context, s Spec) error {
	count, major, err := rtSessionHook(a, ctx, s, func(c *pgx.Conn) (int, int, error) { return bootstrapRealtimeMigrations(ctx, c) })
	if err != nil {
		return err
	}
	if major != 17 {
		return fmt.Errorf("%w: the cluster is at major %d; the pinned schema is for 17", ErrRealtimeRefused, major)
	}
	if count == 0 {
		img, err := nodecfg.RealtimeImage()
		if err != nil {
			return err
		}
		dump, err := realtimeDump(ctx, img)
		if err != nil {
			return err
		}
		if _, _, err := rtSessionHook(a, ctx, s, func(c *pgx.Conn) (int, int, error) { return 0, 0, loadRealtimeDump(ctx, c, dump) }); err != nil {
			if errors.Is(err, errDumpFailed) {
				return fmt.Errorf("%w: %w", ErrRealtimeRefused, err)
			}
			return err
		}
		if count, _, err = rtSessionHook(a, ctx, s, func(c *pgx.Conn) (int, int, error) { return bootstrapRealtimeMigrations(ctx, c) }); err != nil {
			return err
		}
	}
	if count != svccfg.RealtimeMigrations {
		return fmt.Errorf("%w: realtime.schema_migrations holds %d rows; the pinned schema has %d", ErrRealtimeRefused, count, svccfg.RealtimeMigrations)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	v, err := pgsock.ScramVerifier(s.Realtime.LoginPassword, salt)
	if err != nil {
		return err
	}
	// The mark is kept whatever the session answers after it: a later failure
	// of the same session leaves the revoke or the guard in place, and the
	// next enable finds nothing to report.
	_, _, err = rtSessionHook(a, ctx, s, func(c *pgx.Conn) (int, int, error) {
		drop, err := bootstrapEnableRealtime(ctx, c, v, s.Realtime.ServiceRole)
		if drop {
			rtDrop.mark(s.Ref)
		}
		return 0, 0, err
	})
	return err
}

// realtimeSession runs f in one SCRAM session as the platform's superuser to
// s's cluster in phase B. errRtNoSession: the session could not be opened.
func (a *Agent) realtimeSession(ctx context.Context, s Spec, f func(*pgx.Conn) (int, int, error)) (int, int, error) {
	tg, err := a.phaseBTarget(s)
	if err != nil {
		return 0, 0, err
	}
	conn, err := pgDial(ctx, tg)
	if err != nil {
		return 0, 0, fmt.Errorf("agent: %s: %w: %w", s.Ref, errRtNoSession, err)
	}
	defer closeSession(conn)
	x, y, err := f(conn)
	if err != nil {
		return 0, 0, fmt.Errorf("agent: %s: %w", s.Ref, pgsock.Clean(err))
	}
	return x, y, nil
}

// errRtNoSession: a running cluster did not take the platform's session.
var errRtNoSession = errors.New("the cluster did not take the platform's session")

// imageRealtimeDump reads the tenant schema's dump from the pinned image in
// the node's store (nothing is pulled): a container without network,
// capabilities or a writable root. Refused when its hash is not the one
// recorded for the pin.
func imageRealtimeDump(ctx context.Context, image string) ([]byte, error) {
	uid := strconv.Itoa(svccfg.RealtimeUID)
	out, err := dockerRun(ctx, "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt",
		"no-new-privileges", "--user", uid+":"+uid, "--pull", "never", "--entrypoint", "cat", "--", image, realtime.TenantDumpPath)
	if err != nil {
		return nil, fmt.Errorf("agent: reading the tenant schema from %s: %w", image, err)
	}
	if s := sha256.Sum256([]byte(out)); hex.EncodeToString(s[:]) != realtime.TenantDumpSHA256 {
		return nil, fmt.Errorf("agent: the tenant schema of %s is not the one recorded for the pin", image)
	}
	return []byte(out), nil
}

// errDumpFailed: the cluster refused the dump (its statements roll back
// together).
var errDumpFailed = errors.New("the tenant schema's dump failed on this cluster")

// runRealtimeDump runs the dump as one simple query: its statements commit
// or roll back together.
func runRealtimeDump(ctx context.Context, c *pgx.Conn, dump []byte) error {
	_, err := c.PgConn().Exec(ctx, string(dump)).ReadAll()
	if se := (*pgsock.ServerError)(nil); errors.As(pgsock.Clean(err), &se) {
		return fmt.Errorf("%w: %w", errDumpFailed, pgsock.Clean(err))
	}
	return err
}

// registerRealtime writes t's tenant row. Absent, it is created under the
// call's 60 s bound; any failure but a 401 (Realtime's migration check, which
// the login may not run, answers it although the row is written) deletes
// whatever was written; then the row is read back, and its absence is the
// failure. Present, the row is written again only when its key set (read
// from the registry) or its limits differ.
func (a *Agent) registerRealtime(ctx context.Context, cl *rtadmin.Client, t rtadmin.Tenant) error {
	reg, ok, err := cl.Get(ctx, t.Ref)
	if err != nil {
		return err
	}
	if !ok {
		if err := cl.Put(ctx, t); err != nil && rtadmin.Status(err) != 401 {
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			return errors.Join(fmt.Errorf("the tenant row was not written: %w", err), cl.Delete(dctx, t.Ref))
		}
		if _, ok, err = cl.Get(ctx, t.Ref); err != nil {
			return err
		}
		if !ok {
			return errors.New("the tenant row is absent after its creation")
		}
		return nil
	}
	keys, found, err := rtRegistryKeys(a, ctx, t.Ref)
	if err != nil {
		return err
	}
	if found && sameJSON(keys, t.JWKS) && reg.MaxSockets == t.MaxSockets && reg.MaxChannels == rtadmin.MaxChannels {
		return nil
	}
	return cl.Put(ctx, t)
}

// syncRealtimeKeys brings the key set of ref's tenant row in the shared
// Realtime to the key source's, so that a key the store no longer holds (a
// rotated one) stops being accepted on a socket: the row's set is read from
// the registry and, when it differs, the source's set alone is written and
// read back (Realtime then ends the project's sockets and sessions). It does
// nothing on a node whose projects do not use Realtime, for a project without
// a row, or while sp-realtime is not running (the next call makes it up); the
// registry is asked only when the source's set changed since it was last
// found there.
func (a *Agent) syncRealtimeKeys(ctx context.Context, ref string) error {
	src := a.keySource()
	if src == nil || checkRef(ref) != nil {
		return nil // SyncKeySet has refused both
	}
	if wanted, err := present(a.svcEnvFile(svccfg.RealtimeName)); err != nil || !wanted {
		return err
	}
	ks := a.keys()
	ks.rtMu.Lock()
	defer ks.rtMu.Unlock()
	keys, err := src(ctx, ref)
	if err != nil {
		return fmt.Errorf("agent: keys of %s: %w", ref, err)
	}
	jwks, err := renderJWKS(keys)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(jwks)
	if ks.rtSeen[ref] == sum {
		return nil
	}
	c, err := dockerInspectContainer(ctx, svccfg.RealtimeName)
	if err != nil || c == nil || !c.Running || c.Labels[labelRole] != realtimeRole {
		return err
	}
	reg, found, err := rtRegistryKeys(a, ctx, ref)
	if err != nil {
		return err
	}
	if found {
		delete(ks.rtMissing, ref)
	} else {
		ks.rtMissing[ref] = true // no row: RealtimeMissing names it until a write
	}
	if found && !sameJSON(reg, jwks) {
		cl, err := a.rtClient()
		if err != nil {
			return err
		}
		if err := cl.PutKeys(ctx, ref, jwks); err != nil {
			return fmt.Errorf("agent: %s: Realtime's key set: %w", ref, err)
		}
		if reg, found, err = rtRegistryKeys(a, ctx, ref); err != nil || !found || !sameJSON(reg, jwks) {
			return fmt.Errorf("agent: %s: Realtime's key set is not the stored one after its write (%v)", ref, err)
		}
		slog.Info("the project's key set was written to "+svccfg.RealtimeName, "ref", ref)
	}
	ks.rtSeen[ref] = sum
	return nil
}

// forgetRealtimeKeys makes the next syncRealtimeKeys of ref ask the registry.
func (a *Agent) forgetRealtimeKeys(ref string) {
	ks := a.keys()
	ks.rtMu.Lock()
	delete(ks.rtSeen, ref)
	delete(ks.rtMissing, ref)
	ks.rtMu.Unlock()
}

// sameJSON reports whether a and b are one JSON value.
func sameJSON(a, b []byte) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

// sqlRegistryKeys reads a tenant row's key set in Realtime's registry, at
// most 64 KiB of it: a longer one compares unequal and is written again.
const sqlRegistryKeys = "select pg_catalog.left(jwt_jwks::text, 65536) from public.tenants where external_id = $1 limit 1"

// registryKeys reads ref's key set from Realtime's registry over the platform
// database's socket, as the registry's own role: the registry's tables are
// that role's, and nothing of them is read with more rights than it has.
func (a *Agent) registryKeys(ctx context.Context, ref string) (json.RawMessage, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return nil, false, err
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User, cfg.Password = filepath.Join(a.pdbDir(), "sock"), 5432, svccfg.RegistryRealtime, svccfg.RegistryRealtime+"_meta", ""
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, false, fmt.Errorf("agent: Realtime's registry: %w", pgsock.Clean(err))
	}
	defer conn.Close(context.WithoutCancel(ctx))
	var keys *string
	switch err := conn.QueryRow(ctx, sqlRegistryKeys, ref).Scan(&keys); {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("agent: Realtime's registry: %w", pgsock.Clean(err))
	}
	if keys == nil {
		return nil, true, nil
	}
	return json.RawMessage(*keys), true, nil
}

// warmRealtime makes Realtime open s's database before the enable returns:
// a fresh tenant's first private join otherwise fails while Realtime makes
// the partitions of realtime.messages, and a project whose sessions the wire
// proxy does not carry yet (its allowance is written by the daemon's round)
// would be served nothing. Ready is a partition and a session of Realtime's
// login on the cluster. When the cluster is not ready it opens one public
// socket with the project's anon key, joins again every 5 s, and waits at
// most 60 s.
func (a *Agent) warmRealtime(ctx context.Context, s Spec) error {
	ready := func(ctx context.Context) (bool, error) {
		parts, sess, err := rtSessionHook(a, ctx, s, func(c *pgx.Conn) (int, int, error) {
			n, err := bootstrapRealtimePartitions(ctx, c)
			if err != nil {
				return 0, 0, err
			}
			m, err := bootstrapRealtimeSessions(ctx, c)
			return n, m, err
		})
		return parts > 0 && sess > 0, err
	}
	if ok, err := ready(ctx); err != nil || ok {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, realtimeWarmWait)
	defer cancel()
	conn, err := rtDialHook(a, ctx)
	if err != nil {
		return fmt.Errorf("agent: %s: Realtime's first socket: %w", s.Ref, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := rtJoin(conn, s.Ref+"."+a.cfg.Domain, s.Realtime.AnonToken); err != nil {
		return fmt.Errorf("agent: %s: Realtime's first socket: %w", s.Ref, err)
	}
	for i, last := 2, time.Now(); ; {
		ok, err := ready(ctx)
		if err == nil && ok {
			return nil
		}
		if perr := pause(ctx, 500*time.Millisecond); perr != nil {
			return fmt.Errorf("agent: %s: Realtime did not connect to the project's database within %v (%v)", s.Ref, realtimeWarmWait, err)
		}
		if time.Since(last) >= 5*time.Second {
			if err := wsText(conn, rtWarmJoin(i)); err != nil {
				return fmt.Errorf("agent: %s: Realtime's first socket: %w", s.Ref, err)
			}
			i, last = i+1, time.Now()
		}
	}
}

// rtJoin opens a WebSocket on conn for host with the anon key and joins one
// public channel. The answer is read up to its status line and headers (at
// most 8 KiB) and must be 101; nothing of it is kept.
func rtJoin(conn net.Conn, host, anon string) error {
	key := make([]byte, 16)
	rand.Read(key)
	q := url.Values{"apikey": {anon}, "vsn": {"1.0.0"}}.Encode()
	req := "GET /socket/websocket?" + q + " HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + base64.StdEncoding.EncodeToString(key) + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return err
	}
	br := bufio.NewReader(io.LimitReader(conn, 8<<10))
	line, err := br.ReadString('\n')
	if err != nil {
		return errors.New("no answer to the upgrade")
	}
	if !strings.HasPrefix(line, "HTTP/1.1 101 ") {
		return fmt.Errorf("upgrade answered %q", pgsock.Sanitize(strings.TrimSpace(line), 64))
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			return errors.New("the upgrade's answer was cut")
		}
		if h == "\r\n" {
			break
		}
	}
	return wsText(conn, rtWarmJoin(1))
}

// rtWarmJoin is the warm-up socket's join of one public channel, its ref n.
func rtWarmJoin(n int) string {
	return `{"topic":"realtime:supapace-warmup","event":"phx_join","payload":{"config":{}},"ref":"` + strconv.Itoa(n) + `"}`
}

// wsText writes one masked text frame of fewer than 65,536 bytes, its length
// in the shortest form.
func wsText(w io.Writer, text string) error {
	p := []byte(text)
	h := []byte{0x81, 0x80 | byte(len(p))}
	if len(p) >= 126 {
		h = binary.BigEndian.AppendUint16([]byte{0x81, 0x80 | 126}, uint16(len(p)))
	}
	mask := make([]byte, 4)
	rand.Read(mask)
	for i := range p {
		p[i] ^= mask[i%4]
	}
	_, err := w.Write(slices.Concat(h, mask, p))
	return err
}

// DisableRealtime ends s's use of the shared Realtime: its tenant row is
// deleted (its sockets and sessions with it) and read back absent while
// sp-realtime runs (the read-back alone decides); then, on s's cluster in
// phase B, Realtime's login may no
// longer log in, its sessions are ended and the opt-in's grant is revoked
// (bootstrap.DisableRealtime). A part whose container or cluster is not
// running, or whose cluster does not take the platform's session, is left,
// logged: a tenant row nothing serves, a login of a cluster that is not up. Idempotent; nil for a project that never had Realtime.
func (a *Agent) DisableRealtime(ctx context.Context, s Spec) error {
	if err := checkRef(s.Ref); err != nil {
		return err
	}
	if err := a.RemoveRealtimeTenant(ctx, s.Ref); err != nil {
		return err
	}
	st, have, err := a.readState(s.Ref)
	if err != nil {
		return err
	}
	if !have || st.Phase != PhaseB {
		slog.Info("the cluster is not in phase B: Realtime's login is left as it is", "ref", s.Ref)
		return nil
	}
	// A cluster that is not running (a deleted or stopped project) is left: a
	// delete or a purge must not wait on a database that will not answer.
	if pg, err := dockerInspectContainer(ctx, clusterName(s.Ref)); err != nil {
		return err
	} else if pg == nil || !pg.Running {
		slog.Info("the cluster is not running: Realtime's login is left as it is", "ref", s.Ref)
		return nil
	}
	_, _, err = rtSessionHook(a, ctx, s, func(c *pgx.Conn) (int, int, error) { return 0, 0, bootstrapDisableRealtime(ctx, c) })
	// A running cluster that does not take the platform's session is left as
	// one that is not running: its tenant row is gone, and a delete must not
	// wait on a database that will not answer.
	if errors.Is(err, errRtNoSession) {
		slog.Warn("the cluster does not take the platform's session: Realtime's login is left as it is", "ref", s.Ref, "err", err)
		return nil
	}
	return err
}

// rtHealth is the round's memory of sp-realtime: the container that last
// answered its health check, and how many rounds in a row it has missed it
// since. Guarded by svcMu (the round runs under it).
var rtHealth struct {
	id     string
	misses int
}

// roundRealtime is the service round's part of Realtime: the guard of each
// project with Realtime on (guardRealtime), then the container's health
// (realtimeHealth).
func (a *Agent) roundRealtime(ctx context.Context, specs []Spec) error {
	return errors.Join(a.guardRealtime(ctx, specs), a.realtimeHealth(ctx))
}

// rtGuarded is the projects whose cluster has had the guard of
// realtime.subscription made or found as made since this process started;
// rtGuardAfter is when a project whose cluster did not take it is asked
// again. Guarded by svcMu (the round runs under it).
var (
	rtGuarded    = map[string]bool{}
	rtGuardAfter = map[string]time.Time{}
	rtGuardRetry = 10 * time.Minute
)

// guardRealtime makes the guard of realtime.subscription
// (bootstrap.EnsureRealtimeGuard) once a process on the cluster of each
// project with Realtime on, in a session of its own: a cluster enabled before
// the guard existed gets it at the first service round after the start of a
// build that has it. An enable makes it too. A cluster not in phase B or not
// running is asked again at the next round. What a project's cluster answers
// is never the round's error, which the steps of other projects wait for:
// a cluster that takes no session, or on which the guard cannot be made, is a
// warning, and it is asked again rtGuardRetry later (each try may take a
// session's whole budget).
func (a *Agent) guardRealtime(ctx context.Context, specs []Spec) error {
	var errs []error
	for _, s := range specs {
		if s.Realtime == nil || rtGuarded[s.Ref] || time.Now().Before(rtGuardAfter[s.Ref]) {
			continue
		}
		if st, have, err := a.readState(s.Ref); err != nil || !have || st.Phase != PhaseB {
			errs = append(errs, err)
			continue
		}
		if pg, err := dockerInspectContainer(ctx, clusterName(s.Ref)); err != nil || pg == nil || !pg.Running {
			errs = append(errs, err)
			continue
		}
		_, _, err := rtSessionHook(a, ctx, s, func(c *pgx.Conn) (int, int, error) {
			made, err := bootstrapEnsureRealtimeGuard(ctx, c)
			if made {
				rtDrop.mark(s.Ref) // kept when the read-back after it fails
			}
			return 0, 0, err
		})
		if err != nil {
			rtGuardAfter[s.Ref] = time.Now().Add(rtGuardRetry)
			slog.Warn("the Realtime guard could not be made on the project's cluster: it is asked again later", "ref", s.Ref, "err", err)
			continue
		}
		delete(rtGuardAfter, s.Ref)
		rtGuarded[s.Ref] = true
	}
	for _, s := range specs {
		if s.Realtime != nil {
			if err := a.dropRealtimeSockets(ctx, s.Ref); err != nil {
				slog.Warn("Realtime did not drop the project's sockets: it is asked again at the next round", "ref", s.Ref, "err", err)
			}
		}
	}
	return errors.Join(errs...)
}

// rtDrop is the projects whose Realtime sockets are to be dropped: their
// subscriptions may hold a role the guard refuses (the guard was made on a
// project enabled before it, or the opt-in was taken back), which would fail
// Realtime's poll of the project's changes for every subscriber. The
// platform's session does not remove such rows (it reads no row of the
// realtime schema's tables): Realtime does, as its login, when it starts the
// project's database-changes processes again after a reload. Kept until a
// reload succeeds; in memory only.
var rtDrop = &dropSet{refs: map[string]bool{}}

type dropSet struct {
	mu   sync.Mutex
	refs map[string]bool
}

func (d *dropSet) mark(ref string) { d.set(ref, true) }

func (d *dropSet) set(ref string, on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if on {
		d.refs[ref] = true
	} else {
		delete(d.refs, ref)
	}
}

func (d *dropSet) marked(ref string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.refs[ref]
}

// dropRealtimeSockets reloads ref's tenant when it is marked in rtDrop,
// and unmarks it once Realtime has answered.
func (a *Agent) dropRealtimeSockets(ctx context.Context, ref string) error {
	if !rtDrop.marked(ref) {
		return nil
	}
	if err := rtReloadHook(a, ctx, ref); err != nil {
		return err
	}
	rtDrop.set(ref, false)
	slog.Info("Realtime dropped the project's sockets: its subscriptions are made again", "ref", ref)
	return nil
}

// rtReload is Realtime's reload of ref's tenant (rtadmin.Client.Reload).
func (a *Agent) rtReload(ctx context.Context, ref string) error {
	cl, err := a.rtClient()
	if err != nil {
		return err
	}
	return cl.Reload(ctx, ref)
}

// realtimeHealth asks sp-realtime's health endpoint from inside its
// namespace, once a round. A container that has answered once and then misses
// rtMissesMax rounds in a row (frozen or hung: it may hold every tenant's
// replication slot) is restarted; one that never answered since it started
// is left to its start and the node check's row. A container that is not
// running, or any on a node whose containment failed, is never started here.
func (a *Agent) realtimeHealth(ctx context.Context) error {
	c, err := dockerInspectContainer(ctx, svccfg.RealtimeName)
	if err != nil || c == nil {
		return err
	}
	// A stopped container is the frame's to start, and never on a node whose
	// containment failed: the round only restarts one that runs (a paused one
	// runs).
	if !c.Running || a.ContainmentFailed() {
		rtHealth.id, rtHealth.misses = "", 0
		return nil
	}
	cl, err := a.rtClient()
	if err != nil {
		return err
	}
	herr := cl.Health(ctx)
	if herr == nil {
		rtHealth.id, rtHealth.misses = c.ID, 0
		return nil
	}
	if rtHealth.id != c.ID {
		return fmt.Errorf("agent: %s has not answered its health check since it started: %w", svccfg.RealtimeName, herr)
	}
	if rtHealth.misses++; rtHealth.misses < rtMissesMax {
		return fmt.Errorf("agent: %s missed its health check (%d of %d): %w", svccfg.RealtimeName, rtHealth.misses, rtMissesMax, herr)
	}
	rtHealth.id, rtHealth.misses = "", 0
	slog.Warn("restarting "+svccfg.RealtimeName+": it stopped answering its health check", "misses", rtMissesMax)
	if err := restartRealtime(ctx, c.ID); err != nil {
		return err
	}
	return fmt.Errorf("agent: %s was restarted: it missed its health check %d rounds in a row: %w", svccfg.RealtimeName, rtMissesMax, herr)
}

// checkRealtime is the row svc-realtime of a project check: with Realtime
// enabled, the project's tenant row is registered with a running
// sp-realtime; without, no row of the project is left there. No row for a
// project without Realtime on a node where sp-realtime does not run.
func (a *Agent) checkRealtime(ctx context.Context, s Spec) []nodecfg.CheckResult {
	r := nodecfg.CheckResult{Name: "svc-" + realtimeRole, OK: true}
	c, err := dockerInspectContainer(ctx, svccfg.RealtimeName)
	running := err == nil && c != nil && c.Running && c.Labels[labelRole] == realtimeRole
	switch {
	case err != nil:
		r.OK, r.Detail = false, err.Error()
	case !running && s.Realtime == nil:
		return nil
	case !running:
		r.OK, r.Detail = false, svccfg.RealtimeName+" is not running"
	default:
		var cl *rtadmin.Client
		var ok bool
		if cl, err = a.rtClient(); err == nil {
			_, ok, err = cl.Get(ctx, s.Ref)
		}
		switch {
		case err != nil:
			r.OK, r.Detail = false, err.Error()
		case s.Realtime != nil && !ok:
			r.OK, r.Detail = false, "the project is not registered with "+svccfg.RealtimeName
		case s.Realtime == nil && ok:
			r.OK, r.Detail = false, "a tenant row of the project is left in "+svccfg.RealtimeName
		case s.Realtime == nil:
			return nil
		}
	}
	return []nodecfg.CheckResult{r}
}

// RealtimeMissing is the refs of refs whose tenant row the key sync last
// found absent from Realtime's registry (syncRealtimeKeys: read at a daemon's
// start, after a write and after the platform database was made again), for
// the round that registers them again. It reads nothing itself: the registry
// is read only by the key sync.
func (a *Agent) RealtimeMissing(_ context.Context, refs []string) ([]string, error) {
	ks := a.keys()
	ks.rtMu.Lock()
	defer ks.rtMu.Unlock()
	return slices.DeleteFunc(slices.Clone(refs), func(r string) bool { return !ks.rtMissing[r] }), nil
}

// RegisterRealtime writes s's tenant row again (registerRealtime: created
// when absent and read back, written only when it differs) — the
// registration of an enable without its cluster's side, for a registry that
// lost the row. s must have Realtime on.
func (a *Agent) RegisterRealtime(ctx context.Context, s Spec) error {
	rs := s.Realtime
	if err := checkRef(s.Ref); err != nil {
		return err
	}
	if rs == nil || rs.LoginPassword == "" || rs.MaxSockets < 1 {
		return fmt.Errorf("agent: %s: a registration without Realtime's settings and login password", s.Ref)
	}
	t, err := a.realtimeTenant(s)
	if err != nil {
		return err
	}
	cl, err := a.rtClient()
	if err != nil {
		return err
	}
	a.forgetRealtimeKeys(s.Ref)
	if err := a.registerRealtime(ctx, cl, t); err != nil {
		return fmt.Errorf("agent: %s: %w", s.Ref, err)
	}
	return nil
}

// realtimeTenant is s's tenant row: its key set, its socket cap, the wire
// proxy's address and s's port of the proxy's Realtime class, its login's
// password. No wire proxy on the node is ErrRealtimeRefused.
func (a *Agent) realtimeTenant(s Spec) (rtadmin.Tenant, error) {
	ad, ok, err := a.dashAddrs()
	if !ok {
		return rtadmin.Tenant{}, fmt.Errorf("%w: this node runs no wire proxy (%v)", ErrRealtimeRefused, err)
	}
	sa, err := svccfg.For(a.cfg)
	if err != nil {
		return rtadmin.Tenant{}, err
	}
	jwks, err := renderJWKS(s.Keys)
	if err != nil {
		return rtadmin.Tenant{}, err
	}
	return rtadmin.Tenant{Ref: s.Ref, JWKS: jwks, MaxSockets: s.Realtime.MaxSockets, DBHost: ad.Pgcap,
		DBPort: sa.RtPortLo + s.SubnetIndex, DBPassword: s.Realtime.LoginPassword}, nil
}

// forgetAllRealtimeKeys makes the next syncRealtimeKeys of every project ask
// the registry: after the platform database was made again from empty.
func (a *Agent) forgetAllRealtimeKeys() {
	ks := a.keys()
	ks.rtMu.Lock()
	clear(ks.rtSeen)
	clear(ks.rtMissing)
	ks.rtMu.Unlock()
}

// RemoveRealtimeTenant deletes ref's tenant row from Realtime while
// sp-realtime runs (judged by the row read back) and asks nothing of the
// project's cluster: the delete's part of a disable. A Realtime that is not
// running has no row deleted.
func (a *Agent) RemoveRealtimeTenant(ctx context.Context, ref string) error {
	if err := checkRef(ref); err != nil {
		return err
	}
	c, err := dockerInspectContainer(ctx, svccfg.RealtimeName)
	if err != nil {
		return err
	}
	if c == nil || !c.Running || c.Labels[labelRole] != realtimeRole {
		slog.Info(svccfg.RealtimeName+" is not running: no tenant row is deleted", "ref", ref)
		return nil
	}
	cl, err := a.rtClient()
	if err != nil {
		return err
	}
	// The deletion is judged by the row read back: Realtime answers an error
	// for a row it has deleted when the project's database does not answer.
	derr := cl.Delete(ctx, ref)
	if _, ok, err := cl.Get(ctx, ref); err != nil || ok {
		return fmt.Errorf("agent: %s: the tenant row is still there after its deletion (%v)", ref, errors.Join(derr, err))
	}
	return nil
}

// restartRealtime restarts sp-realtime (container id), unpaused first: a
// frozen container cannot be restarted.
func restartRealtime(ctx context.Context, id string) error {
	dockerRun(ctx, "unpause", "--", id) // an error here is that it was not paused
	if _, err := dockerRun(ctx, "restart", "--time", "10", "--", id); err != nil {
		return fmt.Errorf("agent: restarting %s: %w", svccfg.RealtimeName, err)
	}
	return nil
}
