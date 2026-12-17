package svccfg

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/secrets"
)

func kek(b byte) secrets.KEK {
	var k secrets.KEK
	for i := range k {
		k[i] = b + byte(i)
	}
	return k
}

// A derived secret is stable for one key, node and name, and differs when
// any of the three differs; a longer derivation extends a shorter one.
func TestSecret_DerivedStableDistinctPerNameAndNode(t *testing.T) {
	k := kek(1)
	a := Secret(k, "node-a", "realtime.api_jwt", 32)
	if !bytes.Equal(a, Secret(k, "node-a", "realtime.api_jwt", 32)) {
		t.Fatal("not stable")
	}
	for what, other := range map[string][]byte{
		"another name": Secret(k, "node-a", "realtime.metrics_jwt", 32),
		"another node": Secret(k, "node-b", "realtime.api_jwt", 32),
		"another key":  Secret(kek(2), "node-a", "realtime.api_jwt", 32),
		// The separator keeps a name and a node id from trading characters.
		"a shifted separator": Secret(k, "ode-a", "realtime.api_jwtn", 32),
	} {
		if bytes.Equal(a, other) {
			t.Errorf("%s gives the same bytes", what)
		}
	}
	if long := Secret(k, "node-a", "realtime.api_jwt", 64); !bytes.Equal(long[:32], a) {
		t.Error("a longer derivation is not an extension")
	}
	seen := map[string]string{}
	for name := range Rendered {
		r := Render(k, "node-a", name)
		if prev, ok := seen[r]; ok {
			t.Errorf("%s and %s render the same", name, prev)
		}
		seen[r] = name
	}
}

// Every rendering is lower-case base32 at its length, so it begins with a
// letter or a digit: a value with a leading dash would be read as an option.
func TestSecret_RenderingsBeginWithALetterOrDigit(t *testing.T) {
	for i := range 64 {
		k := kek(byte(i * 7))
		for name, n := range Rendered {
			r := Render(k, "node", name)
			if len(r) != n {
				t.Errorf("%s: %d characters, want %d", name, len(r), n)
			}
			if strings.Trim(r, "abcdefghijklmnopqrstuvwxyz234567") != "" || !(r[0] >= 'a' && r[0] <= 'z' || r[0] >= '2' && r[0] <= '7') {
				t.Errorf("%s: %q is not lower-case base32 beginning with a letter or digit", name, r)
			}
		}
	}
	if Rendered["realtime.cookie"] != 43 {
		t.Error("the release cookie is not 43 characters")
	}
	if _, ok := Rendered[FnKeyName]; ok {
		t.Error("the function key is rendered")
	}
	defer func() {
		if recover() == nil {
			t.Error("an unknown name rendered")
		}
	}()
	Render(kek(0), "node", "no.such")
}

func TestFnHeader_PerRefAndGeneration(t *testing.T) {
	key := Secret(kek(3), "node", FnKeyName, 32)
	h := FnHeader(key, "abcdefghij0123456789", 1)
	if len(h) != 43 || strings.ContainsAny(h, "+/=") {
		t.Fatalf("%q is not unpadded base64url of 32 bytes", h)
	}
	for what, other := range map[string]string{
		"another generation": FnHeader(key, "abcdefghij0123456789", 2),
		"another ref":        FnHeader(key, "bbcdefghij0123456789", 1),
		"another key":        FnHeader(Secret(kek(4), "node", FnKeyName, 32), "abcdefghij0123456789", 1),
	} {
		if other == h {
			t.Errorf("%s gives the same header", what)
		}
	}
	if FnHeader(key, "abcdefghij0123456789", 1) != h {
		t.Error("not stable")
	}
}

func TestFor_DefaultNode(t *testing.T) {
	c := nodecfg.Default("sp.test")
	a, err := For(c)
	if err != nil {
		t.Fatal(err)
	}
	want := Addrs{Realtime: netip.MustParseAddr("10.212.0.9"), Storage: netip.MustParseAddr("10.212.0.10"),
		GatewayEdge: netip.MustParseAddr("10.212.16.2"), PoolerEdge: netip.MustParseAddr("10.212.16.3"),
		GatewayAuth: netip.MustParseAddr("10.212.24.2"),
		RtPortLo:    28192, RtPortHi: 28192 + 1023, StPortLo: 32288, StPortHi: 32288 + 1023}
	if a != want || Static(c) != a {
		t.Errorf("For = %+v, Static = %+v, want %+v", a, Static(c), want)
	}
	if got := RuntimeAddr(c, 0); got != netip.MustParseAddr("10.212.16.16") {
		t.Errorf("RuntimeAddr(0) = %s", got)
	}
	if got := RuntimeAddr(c, 1023); got != netip.MustParseAddr("10.212.20.15") {
		t.Errorf("RuntimeAddr(1023) = %s", got)
	}
	for _, i := range []int{-1, 1024} {
		if RuntimeAddr(c, i).IsValid() {
			t.Errorf("RuntimeAddr(%d) valid", i)
		}
	}
	// The fixed addresses are none of the platform's others.
	for _, other := range []string{c.GatewayIP, "10.212.0.3", "10.212.0.4", "10.212.0.5", "10.212.0.6", "10.212.0.7", "10.212.0.8"} {
		if a.Realtime.String() == other || a.Storage.String() == other {
			t.Errorf("a service address is %s", other)
		}
	}
	// The two port ranges stay clear of each other and of the pooler's.
	if a.RtPortHi >= a.StPortLo || a.RtPortLo <= 24096+1023 {
		t.Errorf("port ranges overlap: %+v", a)
	}
}

func TestFor_Refusals(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*nodecfg.Config)
		want string
	}{
		"gateway at a service address":    {func(c *nodecfg.Config) { c.GatewayIP = "10.212.0.9" }, "gateway_ip"},
		"range over a service address":    {func(c *nodecfg.Config) { c.PlatformIPRange = "10.212.0.8/29" }, "platform_ip_range"},
		"uid range holds a service uid":   {func(c *nodecfg.Config) { c.UIDBase, c.UIDCount = 65000, 1024 }, "uid 65523"},
		"edge too small for the runtimes": {func(c *nodecfg.Config) { c.EdgeSubnet = "10.212.16.0/24" }, "cannot hold the runtimes"},
		"auth too small for the servers":  {func(c *nodecfg.Config) { c.AuthSubnet = "10.212.24.0/24" }, "cannot hold the Auth servers"},
		"last server at the broadcast":    {func(c *nodecfg.Config) { c.SlicePrefix, c.AuthSubnet = 20, "10.212.24.0/27" }, "cannot hold the Auth servers"},
		"uid range holds the auth uid":    {func(c *nodecfg.Config) { c.UIDBase, c.UIDCount = 65522, 1 }, "uid 65522"},
		"auth subnet not IPv4":            {func(c *nodecfg.Config) { c.AuthSubnet = "2001:db8::/64" }, "auth_subnet"},
		"last runtime at the broadcast":   {func(c *nodecfg.Config) { c.SlicePrefix, c.EdgeSubnet = 20, "10.212.16.0/27" }, "cannot hold the runtimes"},
		"too many slices for the ports":   {func(c *nodecfg.Config) { c.ProjectBlock, c.SlicePrefix = "10.212.0.0/14", 30 }, "ports of the proxy's class realtime"},
		"one slice past a class's ports":  {func(c *nodecfg.Config) { c.SlicePrefix = 29 }, "8192 slices, more than the 4096 ports of the proxy's class storage"},
	} {
		c := nodecfg.Default("sp.test")
		tc.edit(&c)
		if _, err := For(c); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
		// Static never fails and names no refused address.
		s := Static(c)
		if name == "gateway at a service address" && s.Realtime.IsValid() {
			t.Errorf("%s: Static names %s", name, s.Realtime)
		}
	}
}

// The containers' environment lists: the encryption key without the
// authenticated cipher is never given, the heap cap is ERL_ZFLAGS, and no
// name is both required and refused.
func TestEnvLists(t *testing.T) {
	for name, l := range map[string][2][]string{"storage": {StorageEnv, StorageEnvForbidden}, "realtime": {RealtimeEnv, RealtimeEnvForbidden}} {
		seen := map[string]bool{}
		for _, n := range l[0] {
			if seen[n] {
				t.Errorf("%s: %s twice", name, n)
			}
			seen[n] = true
		}
		for _, n := range l[1] {
			if seen[n] {
				t.Errorf("%s: %s both required and refused", name, n)
			}
		}
	}
	for _, n := range []string{"ERL_ZFLAGS", "DB_ENC_KEY_GCM", "DB_ENC_WRITE_GCM", "RELEASE_COOKIE"} {
		if !slices.Contains(RealtimeEnv, n) {
			t.Errorf("realtime: %s not required", n)
		}
	}
	if !slices.Contains(RealtimeEnvForbidden, "DB_ENC_KEY") || RealtimeZFlags != "+hmax 8000000" {
		t.Error("realtime: DB_ENC_KEY not refused, or the heap cap moved")
	}
	if _, ok := Rendered["realtime.db_enc"]; ok {
		t.Error("a secret is derived for DB_ENC_KEY")
	}
	if len(RealtimeRefusedRoles) != 3 || !slices.Contains(RealtimeRefusedRoles, "none") || !slices.Contains(RealtimeRefusedRoles, RealtimeLogin) {
		t.Errorf("refused roles %q", RealtimeRefusedRoles)
	}
}
