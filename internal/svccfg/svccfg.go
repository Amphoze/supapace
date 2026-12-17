// Package svccfg holds the node constants of the services (Storage,
// Realtime, Edge Functions, Auth), their platform addresses and port ranges, and
// the node-level service secrets, derived from the node key, never stored.
// It computes; it reads no clock, socket or file.
package svccfg

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strconv"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/secrets"
)

const (
	RealtimeName, StorageName                                = "sp-realtime", "sp-storage" // role labels "realtime", "storage"
	RuntimePrefix                                            = "fn-"                       // fn-<ref>, role label "fn"
	RealtimeUID, StorageUID                                  = 65523, 65524                // also gids; no project uid may be one
	RealtimePort, StoragePort, StorageAdminPort, RuntimePort = 4000, 5000, 5001, 9000
	RealtimePortBase, StoragePortBase                        = 28192, 32288 // the proxy's classes: base + subnet index
	RealtimeMemMB, StorageMemMB                              = 2048, 1024
	RuntimeMemMB, RuntimePids, RuntimeNofile                 = 512, 256, 4096 // one CPU
	RealtimeLogin, StorageLogin                              = "supapace_realtime", "supabase_storage_admin"
	RealtimeConns, StorageConns                              = 15, 10 // the proxy's allowance per project
	RealtimeMigrations                                       = 97     // a tenant's migration count at the pinned image
	StorageFreezeAt                                          = "revoke-extra-lifecycle-postgres-grants"
	StorageMaxConns, ResumableMax                            = 10, 4                 // a resumable upload holds a pooled session
	RegistryRealtime, RegistryStorage                        = "realtime", "storage" // database; role = name + "_meta", limit 10 each
	EdgeNetwork, EdgeBridge                                  = "edge", "spx0"
	BundleMaxBytes, FnMax, EnvMaxBytes                       = 20 << 20, 64, 64 << 10 // per function file; functions and env per project
)

// Auth: one server per project, auth-<ref> (role label "auth"), on the Auth
// network at AuthAddr and on the project's network at host AuthHost (the
// project network's fixed hosts are dashcfg's ClusterHost to ReservedHost),
// from where it reaches the cluster directly as AuthLogin with at most
// AuthConns connections. Its signing key and its login's password are the
// project's sealed secrets AuthKeySecret and AuthLoginSecret.
const (
	AuthPrefix                     = "auth-"
	AuthUID                        = 65522 // also its gid; no project uid may be it
	AuthPort                       = 9999
	AuthMemMB, AuthPids            = 128, 64
	AuthHost                       = 6
	AuthLogin                      = "supabase_auth_admin"
	AuthConns                      = 5 // the server's pool and the login's connection limit
	AuthNetwork, AuthBridge        = "auth", "spa0"
	AuthKeySecret, AuthLoginSecret = "jwt.auth.private", "pg.supabase_auth_admin.password"
)

// AuthName is the container name of ref's Auth server.
func AuthName(ref string) string { return AuthPrefix + ref }

// Addrs are the services' platform addresses, the fixed members of the
// functions network and the proxy's two port ranges on a node.
type Addrs struct {
	Realtime, Storage, GatewayEdge, PoolerEdge netip.Addr // PoolerEdge: fixed, below the runtimes' range
	GatewayAuth                                netip.Addr // the gateway on the Auth network
	RtPortLo, RtPortHi, StPortLo, StPortHi     int
}

// Offsets of the fixed members: the platform subnet's base + 9 and + 10 (the
// first two free after the pooler's), the functions network's base + 2 and
// + 3 (base + 1 is the bridge's own address), and its runtimes from base + 16;
// on the Auth network likewise the gateway at base + 2 and the servers from
// base + 16.
const (
	realtimeOff, storageOff                   = 9, 10
	gatewayEdgeOff, poolerEdgeOff, runtimeOff = 2, 3, 16
	gatewayAuthOff, authOff                   = 2, 16
)

// classPorts is the room of one class of the proxy: the distance between
// two port bases.
const classPorts = StoragePortBase - RealtimePortBase

// serviceUIDs are the uids no project uid range may contain.
var serviceUIDs = []int{RealtimeUID, StorageUID, AuthUID}

// For returns the node's service addresses and port ranges, or the joined
// refusals of a configuration that cannot host them: a network that is not
// IPv4, an address outside its subnet, a gateway address that is one of
// them, an allocation range containing a platform address, a runtime range
// that does not fit the functions network, more slices than one class of
// the proxy has ports, an Auth range that does not fit the Auth network, or
// a project uid range containing one of the service uids. It assumes nodecfg's
// validation passed.
func For(c nodecfg.Config) (Addrs, error) {
	a, errs := compute(c)
	if c.UIDCount > 0 {
		lo, hi := int64(c.UIDBase), int64(c.UIDBase)+int64(c.UIDCount)-1
		for _, u := range serviceUIDs {
			if lo <= int64(u) && int64(u) <= hi {
				errs = append(errs, fmt.Errorf("uid_base/uid_count: the project uid range %d-%d contains the service uid %d", lo, hi, u))
			}
		}
	}
	if len(errs) > 0 {
		return Addrs{}, errors.Join(errs...)
	}
	return a, nil
}

// Static never fails: For's addresses and ranges with the zero value for
// every member For refuses (ports 0-0), so a renderer that must not fail
// (the ruleset) omits what it cannot state. Where For accepts, it equals For.
func Static(c nodecfg.Config) Addrs {
	a, _ := compute(c)
	return a
}

func compute(c nodecfg.Config) (Addrs, []error) {
	var a Addrs
	var errs []error
	plat, perr := v4(c.PlatformSubnet)
	edge, eerr := v4(c.Edge())
	auth, aerr := v4(c.Auth())
	if perr != nil {
		errs = append(errs, fmt.Errorf("platform_subnet: %q is not an IPv4 network", c.PlatformSubnet))
	}
	if eerr != nil {
		errs = append(errs, fmt.Errorf("edge_subnet: %q is not an IPv4 network", c.Edge()))
	}
	if aerr != nil {
		errs = append(errs, fmt.Errorf("auth_subnet: %q is not an IPv4 network", c.Auth()))
	}
	gw, _ := netip.ParseAddr(c.GatewayIP)
	rng, rerr := netip.ParsePrefix(c.PlatformIPRange)
	for _, m := range []struct {
		dst    *netip.Addr
		ok     bool
		within netip.Prefix
		off    uint32
		field  string
	}{{&a.Realtime, perr == nil, plat, realtimeOff, "platform_subnet"}, {&a.Storage, perr == nil, plat, storageOff, "platform_subnet"},
		{&a.GatewayEdge, eerr == nil, edge, gatewayEdgeOff, "edge_subnet"}, {&a.PoolerEdge, eerr == nil, edge, poolerEdgeOff, "edge_subnet"},
		{&a.GatewayAuth, aerr == nil, auth, gatewayAuthOff, "auth_subnet"}} {
		if !m.ok {
			continue
		}
		addr, refused := addOffset(m.within.Addr(), m.off), false
		refuse := func(err error) { errs, refused = append(errs, err), true }
		if !m.within.Contains(addr) {
			refuse(fmt.Errorf("%s: %s cannot hold the service address %s", m.field, m.within, addr))
		}
		if m.field == "platform_subnet" && addr == gw {
			refuse(fmt.Errorf("gateway_ip: %s is a service address", gw))
		}
		if m.field == "platform_subnet" && rerr == nil && rng.Contains(addr) {
			refuse(fmt.Errorf("platform_ip_range: %s contains the service address %s", rng, addr))
		}
		if !refused {
			*m.dst = addr
		}
	}
	n := c.Slices()
	if eerr == nil && n > 0 && !RuntimeAddr(c, n-1).IsValid() {
		errs = append(errs, fmt.Errorf("edge_subnet: %s cannot hold the runtimes of %d slices", edge, n))
	}
	if aerr == nil && n > 0 && !AuthAddr(c, n-1).IsValid() {
		errs = append(errs, fmt.Errorf("auth_subnet: %s cannot hold the Auth servers of %d slices", auth, n))
	}
	var err error
	if a.RtPortLo, a.RtPortHi, err = portRange(RealtimePortBase, n, "realtime"); err != nil {
		errs = append(errs, err)
	}
	if a.StPortLo, a.StPortHi, err = portRange(StoragePortBase, n, "storage"); err != nil {
		errs = append(errs, err)
	}
	return a, errs
}

// RuntimeAddr is project slice subnetIndex's runtime address on the
// functions network: its base + 16 + index. The zero Addr when the index is
// out of range or the address is not a host of the network.
func RuntimeAddr(c nodecfg.Config, subnetIndex int) netip.Addr {
	return memberAddr(c, c.Edge(), runtimeOff, subnetIndex)
}

// AuthAddr is project slice subnetIndex's Auth server address on the Auth
// network: its base + 16 + index. The zero Addr when the index is out of
// range or the address is not a host of the network.
func AuthAddr(c nodecfg.Config, subnetIndex int) netip.Addr {
	return memberAddr(c, c.Auth(), authOff, subnetIndex)
}

// AuthProjectAddr is the Auth server's address on project network
// subnetIndex: its base + AuthHost. The zero Addr when the index is out of
// range.
func AuthProjectAddr(c nodecfg.Config, subnetIndex int) netip.Addr {
	s := c.Slice(subnetIndex)
	if !s.IsValid() || s.Bits() > 29 {
		return netip.Addr{}
	}
	return addOffset(s.Addr(), AuthHost)
}

// AuthUpstream is the gateway's upstream of ref's Auth server in slice
// subnetIndex, "http://<ipv4>:9999"; "" when AuthAddr has none.
func AuthUpstream(c nodecfg.Config, subnetIndex int) string {
	a := AuthAddr(c, subnetIndex)
	if !a.IsValid() {
		return ""
	}
	return "http://" + a.String() + ":" + strconv.Itoa(AuthPort)
}

// memberAddr is network's base + off + index for a slice index in range,
// when that is a host of the network (not its broadcast address).
func memberAddr(c nodecfg.Config, network string, off uint32, subnetIndex int) netip.Addr {
	p, err := v4(network)
	if err != nil || subnetIndex < 0 || subnetIndex >= c.Slices() {
		return netip.Addr{}
	}
	a := addOffset(p.Addr(), off+uint32(subnetIndex))
	last := addOffset(p.Addr(), uint32(uint64(1)<<(32-p.Bits())-1))
	if !p.Contains(a) || a == last {
		return netip.Addr{}
	}
	return a
}

func portRange(base, n int, class string) (lo, hi int, err error) {
	if n < 1 {
		return 0, 0, fmt.Errorf("project_block/slice_prefix: no project slice")
	}
	// The proxy's classes stand classPorts apart: more slices would give two
	// classes one port.
	if n > classPorts {
		return 0, 0, fmt.Errorf("project_block/slice_prefix: %d slices, more than the %d ports of the proxy's class %s", n, classPorts, class)
	}
	return base, base + n - 1, nil
}

func v4(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, errors.New("not IPv4")
	}
	return p.Masked(), nil
}

func addOffset(a netip.Addr, off uint32) netip.Addr {
	b := a.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) + off
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Secret is the node-level service secret name: n bytes of
// HKDF-SHA256(node key, info "supapace/svc/1/<name>/<node id>"). A replaced
// node with the escrowed key derives the same bytes. n is at most 8,160.
func Secret(k secrets.KEK, nodeID, name string, n int) []byte {
	b, err := hkdf.Key(sha256.New, k[:], nil, "supapace/svc/1/"+name+"/"+nodeID, n)
	if err != nil {
		panic("svccfg: " + err.Error()) // only for n outside 1 to 255 × 32
	}
	return b
}

// Rendered is the length in characters of each derived secret that enters
// an environment or a command line; Render gives the text.
var Rendered = map[string]int{
	"realtime.cookie":          43,
	"realtime.api_jwt":         64,
	"realtime.metrics_jwt":     64,
	"realtime.secret_key_base": 64,
	"realtime.db_enc_gcm":      32,
	"storage.admin_key":        40,
	"storage.auth_enc":         32,
	"registry.realtime":        32,
	"registry.storage":         32,
}

// FnKeyName is the derived key of the function header secret; it is used as
// bytes (FnHeader), never rendered.
const FnKeyName = "fn.key"

var lowerBase32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// Render is the derived secret name in lower-case base32 without padding, at
// its length in Rendered: it begins with a letter or a digit, never with a
// dash an option parser would read. A name not in Rendered panics.
func Render(k secrets.KEK, nodeID, name string) string {
	n, ok := Rendered[name]
	if !ok {
		panic("svccfg: " + strconv.Quote(name) + " is not a rendered secret")
	}
	return lowerBase32.EncodeToString(Secret(k, nodeID, name, (n*5+7)/8))[:n]
}

// FnHeader is the function header secret of generation envGen of ref:
// base64url without padding of HMAC-SHA256(fnKey, "<ref>/<envGen>").
func FnHeader(fnKey []byte, ref string, envGen int64) string {
	m := hmac.New(sha256.New, fnKey)
	m.Write([]byte(ref + "/" + strconv.FormatInt(envGen, 10)))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// RealtimeZFlags is sp-realtime's ERL_ZFLAGS: a 64 MiB heap cap a process,
// killed past it. It must be ERL_ZFLAGS: the image's own arguments come
// after ERL_AFLAGS and set the cap again.
const RealtimeZFlags = "+hmax 8000000"

// The environment of each shared container: the names without which it is
// not created, and the names it must never be given.
var (
	StorageEnv = []string{"SERVER_HOST", "SERVER_PORT", "SERVER_ADMIN_PORT", "MULTI_TENANT", "DATABASE_MULTITENANT_URL",
		"SERVER_ADMIN_API_KEYS", "AUTH_ENCRYPTION_KEY", "REQUEST_X_FORWARDED_HOST_REGEXP", "STORAGE_BACKEND",
		"STORAGE_FILE_BACKEND_PATH", "GLOBAL_S3_BUCKET", "DB_INSTALL_ROLES", "DB_MIGRATIONS_FREEZE_AT",
		"REQUEST_ALLOW_X_FORWARDED_PATH", "NODE_ENV"}
	StorageEnvForbidden = []string{"DATABASE_POOL_URL", "DATABASE_MULTITENANT_POOL_URL", "STORAGE_PUBLIC_URL",
		"IMAGE_TRANSFORMATION_ENABLED"}
	// ERL_AFLAGS carries the distribution flags only; the heap cap is ERL_ZFLAGS.
	RealtimeEnv = []string{"RELEASE_COOKIE", "ERL_EPMD_ADDRESS", "ERL_AFLAGS", "ERL_ZFLAGS", "GEN_RPC_SOCKET_IP", "BIND_IP",
		"DB_HOST", "DB_PORT", "DB_USER", "DB_PASSWORD", "DB_NAME", "DB_ENC_KEY_GCM", "DB_ENC_WRITE_GCM",
		"API_JWT_SECRET", "METRICS_JWT_SECRET", "SECRET_KEY_BASE", "SLOT_NAME_SUFFIX", "SEED_SELF_HOST", "CLUSTER_STRATEGIES"}
	// DB_ENC_KEY would let a registry value without the authenticated
	// cipher's prefix be read under the unauthenticated one.
	RealtimeEnvForbidden = []string{"DB_ENC_KEY", "DASHBOARD_USER", "DASHBOARD_PASSWORD"}
)

// RealtimeRefusedRoles are the token roles that are refused toward
// Realtime wherever a token's role is judged: Realtime's own two roles and
// the role name "none".
var RealtimeRefusedRoles = []string{"supabase_realtime_admin", RealtimeLogin, "none"}
