// Package nodecfg holds a node's configuration (node.json), its fixed defaults,
// the project-slice arithmetic and every on-disk path. It is shared by the daemon,
// the agent, the CLI and the test suite.
package nodecfg

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type Config struct {
	NodeID           string `json:"node_id"`
	Domain           string `json:"domain"`
	ProjectBlock     string `json:"project_block"`
	SlicePrefix      int    `json:"slice_prefix"`
	PlatformSubnet   string `json:"platform_subnet"`
	PlatformIPRange  string `json:"platform_ip_range"`
	GatewayIP        string `json:"gateway_ip"`
	IngressSubnet    string `json:"ingress_subnet"`
	GatewayIngressIP string `json:"gateway_ingress_ip"`
	DockerPool       string `json:"docker_pool"`
	DockerPoolSize   int    `json:"docker_pool_size"`
	UIDBase          int    `json:"uid_base"`
	UIDCount         int    `json:"uid_count"`
	MemAllocMB       int    `json:"mem_alloc_mb"`
	PidsAlloc        int    `json:"pids_alloc"`
	Retention        string `json:"retention"`
	RetentionFull    int    `json:"retention_full,omitempty"` // 0: from retention (KeepFulls)
	// DevScheduleDay: on a development node, the backup schedule's day (a
	// duration, at least 1m): a test sees its weeks in minutes. Ignored elsewhere.
	DevScheduleDay string `json:"dev_schedule_day,omitempty"`
	// RepoQuotaFactor: a layout-2 project's repository quota is this many
	// times its disk quota, 1 to 8; 0 (absent): DefaultRepoQuotaFactor.
	RepoQuotaFactor int      `json:"repo_quota_factor,omitempty"`
	Uplinks         []string `json:"uplinks"`
	Images          Images   `json:"images"`
	BackupSubnet    string   `json:"backup_subnet"`              // an older node.json without it loads with the default
	CPDiskQuotaMB   int      `json:"cp_disk_quota_mb,omitempty"` // 0: not set, resolved at use by CPQuotas
	CPRepoQuotaMB   int      `json:"cp_repo_quota_mb,omitempty"` // likewise
	StudioDomain    string   `json:"studio_domain,omitempty"`    // the dashboard's domain; empty: no dashboard
	PoolerLabel     string   `json:"pooler_label,omitempty"`     // the pooler zone <label>.<domain>; empty: no pooler
	PublicAddrs     []string `json:"public_addrs,omitempty"`     // every IPv4 address under which the outside sees this node
	NoFlowLimits    bool     `json:"no_flow_limits,omitempty"`   // true: the node has no flow-limit table (init --flow-limits off); absent: it has
	EgressSubnet    string   `json:"egress_subnet,omitempty"`    // empty: defaultEgressSubnet
	ProxyMaxConns   int      `json:"proxy_max_conns,omitempty"`  // 0: the default of the pooler's connection arithmetic
	RestIdleStopS   int      `json:"rest_idle_stop_s,omitempty"` // 0: the REST service is never stopped for idleness
	OffsiteWindowS  int      `json:"offsite_window_s,omitempty"` // development nodes only; 0: the built-in window
	RekeySettleS    int      `json:"rekey_settle_s,omitempty"`   // development nodes only; 0: the built-in wait
	FnIdleStopS     int      `json:"fn_idle_stop_s,omitempty"`   // development nodes only (the dev-mode marker); 0: the built-in idle period of a function runtime
	EdgeSubnet      string   `json:"edge_subnet,omitempty"`      // the functions network; empty: defaultEdgeSubnet
	AuthSubnet      string   `json:"auth_subnet,omitempty"`      // the Auth servers' network; empty: defaultAuthSubnet
	StorageQuotaMB  int      `json:"storage_quota_mb,omitempty"` // every project's objects together; 0: defaultStorageQuotaMB
	FunctionsDNS    []string `json:"functions_dns,omitempty"`    // the function runtimes' resolvers; empty: DefaultFunctionsDNS
	OutboundDNS     []string `json:"outbound_dns,omitempty"`     // the resolvers of clusters with the outbound option; empty: such a cluster resolves no names
	// DashboardMCP: the deployment's switch of the project MCP endpoint (needs
	// studio_domain); each project has its own switch too. Absent: off.
	DashboardMCP bool `json:"dashboard_mcp,omitempty"`
}

type Images struct {
	Postgres     string `json:"postgres"` // name@sha256:…
	PostgREST    string `json:"postgrest"`
	ControlPlane string `json:"control_plane"`
	Gateway      string `json:"gateway"` // always GatewayImage
	Worker       string `json:"worker"`  // always WorkerImage
}

// GatewayImage is the locally built gateway image (make images).
const GatewayImage = "supapace-gateway:local"

const PlatformBridge, IngressBridge = "spl0", "spi0"

const (
	ReplicatorUID       = 65530 // also its gid
	ControlPlaneUID     = 70    // also its gid
	BackupBridge        = "spb0"
	BackupNetwork       = "backup"
	WorkerImage         = "supapace-worker:local" // the locally built backup worker image
	ControlPlaneSubject = "cp"                    // the control plane's name among backup subjects
)

// defaultBackupSubnet is the backup network, also of a node.json that predates it.
const defaultBackupSubnet = "10.212.9.0/24"

// NoFlowLimitsWarning says what is not in force on a node set up without the
// flow-limit table (no_flow_limits): the node check's row and the daemon's
// line at every start carry it.
const NoFlowLimitsWarning = "flow limits are off (no_flow_limits in the node file): the per-source flow counts and the connection limits of the limit table are not in force. " +
	"Nothing bounds the connections one source address holds to the pooler's ports (64 with the limits) or the flows one cluster with outbound network or one function runtime holds (4096 with them): " +
	"one source can occupy the pooler before any login, and one cluster or runtime can fill the host's connection-tracking table, which every project's traffic needs"

// CheckResult is one row of a node check; shared by the agent and the admin API.
type CheckResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// platformAddrOffset: PostgREST of slice i sits at platform subnet base + 16 + i.
const platformAddrOffset = 16

// Default returns the fixed node configuration for domain. The admission
// ceilings and the uplinks are computed from the running system.
func Default(domain string) Config { return defaultAt(domain, "") }

// defaultAt reads /proc and the cgroup tree below root ("" in production).
func defaultAt(domain, root string) Config {
	im, _ := LockedImages() // the embedded lock is tested; Validate refuses an empty set
	return Config{
		NodeID:           "local",
		Domain:           domain,
		ProjectBlock:     "10.213.0.0/16",
		SlicePrefix:      26,
		PlatformSubnet:   "10.212.0.0/21",
		PlatformIPRange:  "10.212.6.0/23",
		GatewayIP:        "10.212.0.2",
		IngressSubnet:    "10.212.8.0/24",
		GatewayIngressIP: "10.212.8.2",
		DockerPool:       "10.214.0.0/16",
		DockerPoolSize:   26,
		UIDBase:          700000,
		UIDCount:         65536,
		MemAllocMB:       memAllocMB(root),
		PidsAlloc:        pidsAlloc(root),
		Retention:        "168h",
		Uplinks:          uplinks(root),
		Images:           im,
		BackupSubnet:     defaultBackupSubnet,
	}
}

// Defaults is Default without a domain and without validation: what a node
// that has no node.json yet (the recovery of the control plane) runs with.
func Defaults() Config { return Default("") }

// CPQuotas resolves the control plane's disk and repository quotas in MiB: a
// value set in node.json as it is; else 32,768, or 2,048 on a development node
// (the dev-mode marker, a regular file beside node.json, exists).
func CPQuotas(c Config, p Paths) (diskMB, repoMB int) {
	def := 32768
	if fi, err := os.Lstat(filepath.Join(filepath.Dir(p.NodeJSON()), "dev-mode")); err == nil && fi.Mode().IsRegular() {
		def = 2048
	}
	diskMB, repoMB = c.CPDiskQuotaMB, c.CPRepoQuotaMB
	if diskMB <= 0 {
		diskMB = def
	}
	if repoMB <= 0 {
		repoMB = def
	}
	return diskMB, repoMB
}

// memAllocMB is 75 % of min(MemTotal, the smallest numeric memory.max of the
// process's cgroup and every ancestor up to the cgroup-namespace root), in MiB.
func memAllocMB(root string) int {
	limit := int64(-1)
	if b, err := os.ReadFile(filepath.Join(root, "/proc/meminfo")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
				if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil {
					limit = kb * 1024
				}
			}
		}
	}
	cgRoot := filepath.Join(root, "/sys/fs/cgroup")
	if b, err := os.ReadFile(filepath.Join(root, "/proc/self/cgroup")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			rel, ok := strings.CutPrefix(line, "0::")
			if !ok {
				continue
			}
			for dir := filepath.Join(cgRoot, rel); ; dir = filepath.Dir(dir) {
				if v, err := os.ReadFile(filepath.Join(dir, "memory.max")); err == nil {
					if n, err := strconv.ParseInt(strings.TrimSpace(string(v)), 10, 64); err == nil && (limit < 0 || n < limit) {
						limit = n
					}
				}
				if dir == cgRoot || !strings.HasPrefix(dir, cgRoot) {
					break
				}
			}
		}
	}
	if limit < 0 {
		return 0
	}
	return int(limit / (1 << 20) * 3 / 4)
}

// pidsAlloc is 75 % of kernel.pid_max.
func pidsAlloc(root string) int {
	b, err := os.ReadFile(filepath.Join(root, "/proc/sys/kernel/pid_max"))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n * 3 / 4
}

// uplinks lists, in order and without repeats, the interfaces carrying an IPv4 or
// IPv6 default route.
func uplinks(root string) []string {
	var out []string
	add := func(name string) {
		for _, n := range out {
			if n == name {
				return
			}
		}
		out = append(out, name)
	}
	scan := func(rel string, pick func(f []string) string) {
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			return
		}
		s := bufio.NewScanner(bytes.NewReader(b))
		for s.Scan() {
			if name := pick(strings.Fields(s.Text())); name != "" && name != "lo" {
				add(name)
			}
		}
	}
	scan("/proc/net/route", func(f []string) string { // Iface Destination Gateway Flags … Mask
		if len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" {
			return f[0]
		}
		return ""
	})
	scan("/proc/net/ipv6_route", func(f []string) string { // dest destlen src srclen nexthop metric refcnt use flags iface
		if len(f) >= 10 && f[1] == "00" && strings.Trim(f[0], "0") == "" {
			return f[9]
		}
		return ""
	})
	return out
}

// Load reads node.json strictly (unknown fields are an error) and validates it.
func Load(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	// Fields added after the first release take their defaults when absent.
	c := Config{BackupSubnet: defaultBackupSubnet, Images: Images{Worker: WorkerImage}}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Config{}, fmt.Errorf("%s: trailing data", path)
	}
	if err := c.Validate(); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Validate checks that the configuration is internally consistent: every subnet
// parses, the four networks are disjoint, the reserved addresses lie where the
// layout needs them, the uid range fits and covers every slice, the domain is
// lowercase DNS labels, the studio domain (when set) is a name disjoint from
// it on label boundaries, node_id is what the dashboard's tokens can sign,
// the images are pinned, the pooler label leaves its hosts valid names, the
// declared public addresses are outside the node's networks, and the
// operations' figures are in range.
func (c Config) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	prefix := func(name, s string) netip.Prefix {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			bad("%s: %q is not an IPv4 network", name, s)
			return netip.Prefix{}
		}
		return p
	}
	addr := func(name, s string, in netip.Prefix) {
		a, err := netip.ParseAddr(s)
		if err != nil || !in.Contains(a) {
			bad("%s: %q is not an address inside %s", name, s, in)
		}
	}
	if !nodeIDSignable(c.NodeID) {
		bad("node_id: %q is not 1 to 255 bytes of UTF-8 without a control character, U+2028 or U+2029", c.NodeID)
	}
	if !ValidDomain(c.Domain) {
		bad("domain: %q is not a domain name", c.Domain)
	}
	if s := c.StudioDomain; s != "" {
		switch {
		case len(s) > 253-21: // a 20-letter label under it must still be a name
			bad("studio_domain: %q is longer than 232 bytes; its hosts would not be names", s)
		case !ValidDomain(s) || endsInNumber(s):
			bad("studio_domain: %q is not a domain name", s)
		case s == c.Domain:
			bad("studio_domain: %q is the base domain", s)
		case strings.HasSuffix(s, "."+c.Domain):
			bad("studio_domain: %q lies under the base domain %q", s, c.Domain)
		case strings.HasSuffix(c.Domain, "."+s):
			bad("studio_domain: the base domain %q lies under %q", c.Domain, s)
		}
	}
	if c.DashboardMCP && c.StudioDomain == "" {
		bad("dashboard_mcp: needs studio_domain")
	}
	block := prefix("project_block", c.ProjectBlock)
	if block.IsValid() && (c.SlicePrefix < block.Bits() || c.SlicePrefix > 30) {
		bad("slice_prefix: %d does not fit project_block %s", c.SlicePrefix, block)
	}
	platform := prefix("platform_subnet", c.PlatformSubnet)
	ipRange := prefix("platform_ip_range", c.PlatformIPRange)
	if platform.IsValid() {
		addr("gateway_ip", c.GatewayIP, platform)
		if ipRange.IsValid() && (!platform.Contains(ipRange.Addr()) || ipRange.Bits() < platform.Bits()) {
			bad("platform_ip_range: %s is not inside %s", ipRange, platform)
		}
		// Docker allocates from the range, so no fixed address may lie in it.
		if gw, err := netip.ParseAddr(c.GatewayIP); err == nil && ipRange.IsValid() && ipRange.Contains(gw) {
			bad("gateway_ip: %s lies in platform_ip_range %s", gw, ipRange)
		}
		if n := c.Slices(); n > 0 && block.IsValid() {
			first, last := c.PlatformAddr(0), c.PlatformAddr(n-1)
			gw, _ := netip.ParseAddr(c.GatewayIP)
			switch {
			case !first.IsValid() || !last.IsValid():
				bad("platform_subnet: %s cannot hold %d fixed PostgREST addresses", platform, n)
			case ipRange.IsValid() && (ipRange.Contains(first) || ipRange.Contains(last) ||
				(first.Less(ipRange.Addr()) && ipRange.Addr().Less(last))):
				bad("platform_ip_range: %s overlaps the fixed PostgREST addresses %s–%s", ipRange, first, last)
			case gw.IsValid() && !gw.Less(first) && !last.Less(gw):
				bad("gateway_ip: %s is one of the fixed PostgREST addresses", gw)
			}
		}
	}
	ingress := prefix("ingress_subnet", c.IngressSubnet)
	if ingress.IsValid() {
		addr("gateway_ingress_ip", c.GatewayIngressIP, ingress)
	}
	pool := prefix("docker_pool", c.DockerPool)
	if pool.IsValid() && (c.DockerPoolSize < pool.Bits() || c.DockerPoolSize > 30) {
		bad("docker_pool_size: %d does not fit docker_pool %s", c.DockerPoolSize, pool)
	}
	backup := prefix("backup_subnet", c.BackupSubnet)
	egress := prefix("egress_subnet", c.Egress())
	if egress.IsValid() {
		// The bridge's gateway, the node check's probe and the 28 projects of a
		// default node; its members reach public addresses through it.
		if egress.Bits() > minEgressBits {
			bad("egress_subnet: %s is smaller than a /%d", egress, minEgressBits)
		}
		last := addOffset(egress.Addr(), uint32(uint64(1)<<(32-egress.Bits())-1))
		if !egress.Addr().IsPrivate() || !last.IsPrivate() {
			bad("egress_subnet: %s is not private-use address space", egress)
		}
	}
	edge := prefix("edge_subnet", c.Edge())
	if edge.IsValid() {
		// Whether it holds a runtime for each slice is svccfg.For's refusal.
		last := addOffset(edge.Addr(), uint32(uint64(1)<<(32-edge.Bits())-1))
		if !edge.Addr().IsPrivate() || !last.IsPrivate() {
			bad("edge_subnet: %s is not private-use address space", edge)
		}
	}
	auth := prefix("auth_subnet", c.Auth())
	if auth.IsValid() {
		// Whether it holds a server for each slice is svccfg.For's refusal.
		last := addOffset(auth.Addr(), uint32(uint64(1)<<(32-auth.Bits())-1))
		if !auth.Addr().IsPrivate() || !last.IsPrivate() {
			bad("auth_subnet: %s is not private-use address space", auth)
		}
	}
	// The eight networks are separate bridges and address pools; none may share an address.
	nets := []struct {
		name string
		p    netip.Prefix
	}{{"project_block", block}, {"platform_subnet", platform}, {"ingress_subnet", ingress}, {"docker_pool", pool}, {"backup_subnet", backup},
		{"egress_subnet", egress}, {"edge_subnet", edge}, {"auth_subnet", auth}}
	var valid []netip.Prefix
	for i, a := range nets {
		if a.p.IsValid() {
			valid = append(valid, a.p)
		}
		for _, b := range nets[i+1:] {
			if a.p.IsValid() && b.p.IsValid() && a.p.Overlaps(b.p) {
				bad("%s: %s overlaps %s %s", a.name, a.p, b.name, b.p)
			}
		}
	}
	c.validatePooler(valid, bad)
	validateResolvers("functions_dns", c.FunctionsDNS, valid, bad)
	validateResolvers("outbound_dns", c.OutboundDNS, valid, bad)
	// The last uid, base + count − 1, must not pass maxUID; tested without the sum, which can overflow.
	if c.UIDBase <= 0 || c.UIDBase > maxUID || c.UIDCount <= 0 || c.UIDCount > maxUID-c.UIDBase+1 {
		bad("uid_base/uid_count: %d/%d out of range", c.UIDBase, c.UIDCount)
	} else if n := c.Slices(); c.UIDCount < n {
		bad("uid_count: %d is fewer than the %d project slices", c.UIDCount, n)
	}
	if c.MemAllocMB <= 0 || c.PidsAlloc <= 0 {
		bad("mem_alloc_mb/pids_alloc: %d/%d must be positive", c.MemAllocMB, c.PidsAlloc)
	}
	if d, err := time.ParseDuration(c.Retention); err != nil || d <= 0 {
		bad("retention: %q is not a positive duration", c.Retention)
	}
	if d, err := time.ParseDuration(c.DevScheduleDay); c.DevScheduleDay != "" && (err != nil || d < time.Minute || d > 24*time.Hour) {
		bad("dev_schedule_day: %q, want a duration from 1m to 24h", c.DevScheduleDay)
	}
	if c.RepoQuotaFactor < 0 || c.RepoQuotaFactor > MaxRepoQuotaFactor {
		bad("repo_quota_factor: %d, want 1 to %d, or 0 (the default, %d)", c.RepoQuotaFactor, MaxRepoQuotaFactor, DefaultRepoQuotaFactor)
	}
	if c.RetentionFull < 0 || c.RetentionFull > MaxKeepFulls {
		bad("retention_full: %d, want 1 to %d, or 0 (from retention)", c.RetentionFull, MaxKeepFulls)
	}
	for _, u := range c.Uplinks {
		if u == "" {
			bad("uplinks: empty interface name")
		}
	}
	pinned := map[string]string{"postgres": c.Images.Postgres, "postgrest": c.Images.PostgREST, "control_plane": c.Images.ControlPlane}
	for _, name := range slices.Sorted(maps.Keys(pinned)) {
		ref := pinned[name]
		if i := strings.Index(ref, "@"); i <= 0 || !digestRE.MatchString(ref[i+1:]) {
			bad("images.%s: %q is not pinned by digest", name, ref)
		}
	}
	if c.Images.Gateway != GatewayImage {
		bad("images.gateway: %q, want %q", c.Images.Gateway, GatewayImage)
	}
	if c.CPDiskQuotaMB < 0 || c.CPRepoQuotaMB < 0 {
		bad("cp_disk_quota_mb/cp_repo_quota_mb: %d/%d must not be negative", c.CPDiskQuotaMB, c.CPRepoQuotaMB)
	}
	if c.Images.Worker != WorkerImage {
		bad("images.worker: %q, want %q", c.Images.Worker, WorkerImage)
	}
	return errors.Join(errs...)
}

// Slices is the number of project slices in the project block.
func (c Config) Slices() int {
	block, err := netip.ParsePrefix(c.ProjectBlock)
	if err != nil || !block.Addr().Is4() || c.SlicePrefix < block.Bits() || c.SlicePrefix > 32 {
		return 0
	}
	return 1 << (c.SlicePrefix - block.Bits())
}

// Slice is project network i: block base + i·2^(32−slice_prefix). The zero Prefix
// when i is out of range.
func (c Config) Slice(i int) netip.Prefix {
	if i < 0 || i >= c.Slices() {
		return netip.Prefix{}
	}
	block := netip.MustParsePrefix(c.ProjectBlock)
	return netip.PrefixFrom(addOffset(block.Masked().Addr(), uint32(i)<<(32-c.SlicePrefix)), c.SlicePrefix)
}

// ClusterAddr is slice base + 2.
func (c Config) ClusterAddr(i int) netip.Addr { return c.sliceAddr(i, 2) }

// PostgRESTAddr is slice base + 3.
func (c Config) PostgRESTAddr(i int) netip.Addr { return c.sliceAddr(i, 3) }

func (c Config) sliceAddr(i int, off uint32) netip.Addr {
	s := c.Slice(i)
	if !s.IsValid() {
		return netip.Addr{}
	}
	return addOffset(s.Addr(), off)
}

// PlatformAddr is PostgREST's fixed address on the platform network: platform
// subnet base + 16 + i. The zero Addr when i is out of range or the address would
// fall outside the subnet.
func (c Config) PlatformAddr(i int) netip.Addr {
	if i < 0 || i >= c.Slices() {
		return netip.Addr{}
	}
	p, err := netip.ParsePrefix(c.PlatformSubnet)
	if err != nil || !p.Addr().Is4() {
		return netip.Addr{}
	}
	a := addOffset(p.Masked().Addr(), uint32(platformAddrOffset+i))
	if !p.Contains(a) {
		return netip.Addr{}
	}
	return a
}

// BridgeName is the Linux bridge of project slice i.
func BridgeName(i int) string { return "spp" + strconv.Itoa(i) }

func addOffset(a netip.Addr, off uint32) netip.Addr {
	b := a.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v += off
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// maxUID is the largest uid handed out: 2^31 − 1 stays positive in every uid_t consumer.
const maxUID = 1<<31 - 1

// domainRE: two or more lowercase DNS labels of 1 to 63 characters.
var domainRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

// ValidDomain reports whether s is a base domain: lowercase DNS labels, at
// most 253 bytes. Shared with the route file.
func ValidDomain(s string) bool { return len(s) <= 253 && domainRE.MatchString(s) }

// nodeIDSignable: what the dashboard's tokens accept as their node — 1 to 255
// bytes of UTF-8 with no control character (Unicode Cc) and neither U+2028
// nor U+2029.
func nodeIDSignable(s string) bool {
	if len(s) == 0 || len(s) > 255 || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == 0x2028 || r == 0x2029 })
}

// endsInNumber reports whether a browser's URL parser would read the name as
// an IPv4 address: its last label is decimal digits or 0x and hex digits.
func endsInNumber(s string) bool {
	last := s[strings.LastIndexByte(s, '.')+1:]
	digits := "0123456789"
	if h, ok := strings.CutPrefix(last, "0x"); ok {
		last, digits = h, "0123456789abcdef"
	}
	return strings.Trim(last, digits) == ""
}

// The outbound network of the clusters that are given one.
const EgressBridge, EgressNetwork = "spe0", "tenant-egress"

const defaultEgressSubnet = "10.212.10.0/24"

// minEgressBits is the smallest egress subnet a node file may name.
const minEgressBits = 27

// Egress is the outbound network's subnet: egress_subnet, or the default.
func (c Config) Egress() string {
	if c.EgressSubnet == "" {
		return defaultEgressSubnet
	}
	return c.EgressSubnet
}

// defaultEdgeSubnet is the functions network beside the egress subnet: a /21
// holds the 1,024 runtimes of a default node above its 16 fixed addresses.
const defaultEdgeSubnet = "10.212.16.0/21"

// defaultAuthSubnet is the Auth servers' network, the /21 above the functions
// network's default: 1,024 servers above its 16 fixed addresses. A node file
// that predates it loads with it; one whose own networks overlap it is
// refused by Validate, naming auth_subnet, until the file names another.
const defaultAuthSubnet = "10.212.24.0/21"

// Auth is the Auth servers' network's subnet: auth_subnet, or the default.
func (c Config) Auth() string {
	if c.AuthSubnet == "" {
		return defaultAuthSubnet
	}
	return c.AuthSubnet
}

// defaultStorageQuotaMB bounds the objects of every project of a node together.
const defaultStorageQuotaMB = 20480

// Edge is the functions network's subnet: edge_subnet, or the default.
func (c Config) Edge() string {
	if c.EdgeSubnet == "" {
		return defaultEdgeSubnet
	}
	return c.EdgeSubnet
}

// StorageQuota is storage_quota_mb, or the default, in MiB.
func (c Config) StorageQuota() int {
	if c.StorageQuotaMB == 0 {
		return defaultStorageQuotaMB
	}
	return c.StorageQuotaMB
}

// labelRE is one lowercase DNS label; refShapeRE is a project ref's shape.
var (
	labelRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	refShapeRE = regexp.MustCompile(`^[a-z0-9]{20}$`)
)

// thisNetwork (0.0.0.0/8) and reserved (240.0.0.0/4) hold no address the outside
// can see a node under; IsGlobalUnicast admits both.
var thisNetwork, reserved = netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("240.0.0.0/4")

// maxPublicAddrs bounds public_addrs; refLen is the length of a project ref.
const maxPublicAddrs, refLen = 32, 20

// validatePooler checks the members of the pooler and of the operations
// that use them, given the node's networks (the invalid ones left out).
func (c Config) validatePooler(nets []netip.Prefix, bad func(string, ...any)) {
	if l := c.PoolerLabel; l != "" {
		switch {
		case !labelRE.MatchString(l):
			bad("pooler_label: %q is not one DNS label of [a-z0-9-]", l)
		case refShapeRE.MatchString(l):
			bad("pooler_label: %q has the shape of a project ref", l)
		case refLen+1+len(l)+1+len(c.Domain) > 253:
			bad("pooler_label: %q: a pooler host <ref>.%s.%s would pass 253 characters", l, l, c.Domain)
		}
	}
	seen := map[netip.Addr]bool{}
	if len(c.PublicAddrs) > maxPublicAddrs {
		bad("public_addrs: %d addresses, at most %d", len(c.PublicAddrs), maxPublicAddrs)
	}
	for _, s := range c.PublicAddrs {
		a, err := netip.ParseAddr(s)
		switch {
		case err != nil || !a.Is4() || !a.IsGlobalUnicast() || thisNetwork.Contains(a) || reserved.Contains(a):
			bad("public_addrs: %q is not a canonical IPv4 unicast address", s)
		case seen[a]:
			bad("public_addrs: %s is named twice", a)
		case slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(a) }):
			bad("public_addrs: %s lies inside a network of the node", a)
		}
		seen[a] = true
	}
	if c.RestIdleStopS < 0 || c.RestIdleStopS > 86400 {
		bad("rest_idle_stop_s: %d is not 0 to 86400", c.RestIdleStopS)
	}
	if c.FnIdleStopS < 0 || c.FnIdleStopS > 86400 {
		bad("fn_idle_stop_s: %d is not 0 to 86400", c.FnIdleStopS)
	}
	for _, f := range []struct {
		name string
		v    int
	}{{"proxy_max_conns", c.ProxyMaxConns}, {"offsite_window_s", c.OffsiteWindowS}, {"rekey_settle_s", c.RekeySettleS}, {"storage_quota_mb", c.StorageQuotaMB}} {
		if f.v < 0 {
			bad("%s: %d must not be negative", f.name, f.v)
		} else if f.name == "proxy_max_conns" && f.v != 0 && c.PoolerLabel != "" && (f.v < proxyConnsMin || f.v > proxyConnsMax) {
			bad("proxy_max_conns: %d is not %d to %d on a node with a pooler label", f.v, proxyConnsMin, proxyConnsMax)
		}
	}
}

// The wire proxy's ceiling a node with a pooler label may set: from the
// fixed terms (128) and one default project's share (72), to the largest
// whose table fits the proxy's memory rule — 80 % of its 464 MiB limit at
// 160 KiB a pooler connection beside the dashboard class's terms. Above it
// the store would place a project whose table the proxy refuses.
const proxyConnsMin, proxyConnsMax = 200, 2190

// NotPublic4 are the IPv4 blocks that hold no public address: this network,
// the private and the shared address space, loopback, link-local, multicast
// and everything above it. The node ruleset adds the node's own networks.
var NotPublic4 = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"}

// DefaultFunctionsDNS are the function runtimes' resolvers of a node file
// without functions_dns: two public resolvers (docs/node-install.md names them).
var DefaultFunctionsDNS = []string{"1.1.1.1", "9.9.9.9"}

// maxFunctionsDNS bounds functions_dns (Docker's resolver takes three).
const maxFunctionsDNS = 3

// FnDNS is functions_dns, or the default.
func (c Config) FnDNS() []string {
	if len(c.FunctionsDNS) == 0 {
		return DefaultFunctionsDNS
	}
	return c.FunctionsDNS
}

// validateResolvers: a resolver list (key in the node file) is absent or one
// to three distinct IPv4 addresses, each outside NotPublic4 and the node's
// networks nets — a runtime or an outbound cluster opens connections to
// public addresses only, and its resolvers are where its names go.
func validateResolvers(key string, list []string, nets []netip.Prefix, bad func(string, ...any)) {
	if list == nil {
		return
	}
	if n := len(list); n < 1 || n > maxFunctionsDNS {
		bad("%s: %d addresses, 1 to %d", key, n, maxFunctionsDNS)
	}
	seen := map[netip.Addr]bool{}
	for _, s := range list {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			bad("%s: %q is not an IPv4 address", key, s)
			continue
		}
		if seen[a] {
			bad("%s: %s twice", key, s)
		}
		seen[a] = true
		for _, p := range NotPublic4 {
			if netip.MustParsePrefix(p).Contains(a) {
				bad("%s: %s is not a public address (%s)", key, s, p)
			}
		}
		for _, p := range nets {
			if p.Contains(a) {
				bad("%s: %s lies in the node's network %s", key, s, p)
			}
		}
	}
}

// MaxKeepFulls bounds the full sets a project's repository keeps.
const MaxKeepFulls = 99

// KeepFulls is how many full sets a repository keeps, with the differentials
// against them: retention_full when set, else retention ÷ fullEvery rounded
// up, plus one — the newest full may be younger than the window, so the one
// before it is kept too. A retention that does not parse (validation refuses
// it) keeps the default, 2.
func KeepFulls(c Config, fullEvery time.Duration) int {
	if c.RetentionFull > 0 {
		return c.RetentionFull
	}
	d, err := time.ParseDuration(c.Retention)
	if err != nil || d <= 0 || fullEvery <= 0 {
		return 2
	}
	return min(int((d+fullEvery-1)/fullEvery)+1, MaxKeepFulls)
}

// DefaultRepoQuotaFactor and MaxRepoQuotaFactor bound repo_quota_factor.
const DefaultRepoQuotaFactor, MaxRepoQuotaFactor = 2, 8

// RepoFactor is repo_quota_factor, resolved: DefaultRepoQuotaFactor when
// absent.
func RepoFactor(c Config) int {
	if c.RepoQuotaFactor <= 0 {
		return DefaultRepoQuotaFactor
	}
	return c.RepoQuotaFactor
}

// RepoQuotaMB is the repository quota of a layout-2 project whose disk quota
// is diskMB: repo_quota_factor times it. A project's stored quota follows at
// its next create or restart.
func RepoQuotaMB(c Config, diskMB int) int { return RepoFactor(c) * diskMB }

// DevNode reports whether the node is a development node: the dev-mode
// marker, a regular file beside node.json, exists.
func DevNode(p Paths) bool {
	fi, err := os.Lstat(filepath.Join(filepath.Dir(p.NodeJSON()), "dev-mode"))
	return err == nil && fi.Mode().IsRegular()
}
