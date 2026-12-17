package nodecfg

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Auth servers' network: the default is the free /21 above the functions
// network and is disjoint from every default network; a subnet that overlaps
// another network or is not private is refused by name.
func TestValidate_AuthSubnet(t *testing.T) {
	c := Default("sp.test")
	if err := c.Validate(); err != nil || c.Auth() != "10.212.24.0/21" {
		t.Fatalf("control: %v, %s", err, c.Auth())
	}
	for _, tc := range []struct{ auth, want string }{
		{"10.212.16.0/21", "overlaps"}, // the functions network
		{"10.212.0.0/21", "overlaps"},  // the platform subnet
		{"10.212.8.0/24", "overlaps"},  // the ingress subnet
		{"10.212.9.0/24", "overlaps"},  // the backup subnet
		{"10.212.10.0/24", "overlaps"}, // the egress subnet
		{"10.213.0.0/21", "overlaps"},  // the project block
		{"10.214.0.0/21", "overlaps"},  // the Docker pool
		{"10.212.24.1/21", "not an IPv4 network"},
		{"2001:db8::/64", "not an IPv4 network"},
		{"198.51.100.0/24", "not private"},
	} {
		c := Default("sp.test")
		c.AuthSubnet = tc.auth
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "auth_subnet") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("auth_subnet %s: %v; want refused, %q", tc.auth, err, tc.want)
		}
	}
	c.AuthSubnet = "10.212.32.0/21"
	if err := c.Validate(); err != nil {
		t.Errorf("control: another free /21: %v", err)
	}
	// A node whose own functions network took the default's place: refused,
	// naming auth_subnet, until the file names another.
	c = Default("sp.test")
	c.EdgeSubnet = "10.212.24.0/21"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "auth_subnet") {
		t.Errorf("an edge subnet on the default: %v", err)
	}
	c.AuthSubnet = "10.212.32.0/21"
	if err := c.Validate(); err != nil {
		t.Errorf("the same node naming another auth subnet: %v", err)
	}
}

// A node file written before the key existed loads unchanged, takes the
// default, and is written back without the key: no re-init, and the file of
// a node that never sets it stays as it was.
func TestLoad_NodeFileWithoutAuthSubnet(t *testing.T) {
	c := Default("sp.test")
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "auth_subnet") {
		t.Fatalf("the default node file names auth_subnet: %s", b)
	}
	p := filepath.Join(t.TempDir(), "node.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil || got.AuthSubnet != "" || got.Auth() != "10.212.24.0/21" {
		t.Fatalf("%v: %q %q", err, got.AuthSubnet, got.Auth())
	}
	// Control: the key, once set, is read.
	c.AuthSubnet = "10.212.32.0/21"
	b, _ = json.Marshal(c)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(p); err != nil || got.Auth() != "10.212.32.0/21" {
		t.Fatalf("%v: %q", err, got.Auth())
	}
}
