package nodecfg

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fleet_recheck: exact bounds (1s and 24h in, a nanosecond outside out),
// signs, units and the JSON key a node.json carries.
func TestFleetRecheck_Edges(t *testing.T) {
	for v, ok := range map[string]bool{
		"": true, "1s": true, "1000ms": true, "24h": true, "86400s": true, "1h0m0s": true,
		"999ms": false, "999999999ns": false, "24h0m0.000000001s": false, "0": false, "0s": false,
		"-1s": false, "-24h": false, "1": false, " 1h": false, "1h ": false, "1d": false,
	} {
		c := Default("sp.test")
		c.MemAllocMB, c.PidsAlloc = 1, 1
		c.FleetRecheck = v
		err := c.Validate()
		if (err == nil) != ok {
			t.Errorf("fleet_recheck %q: err %v, want ok %v", v, err, ok)
		}
		if err != nil && !strings.Contains(err.Error(), "fleet_recheck") {
			t.Errorf("fleet_recheck %q: error does not name the field: %v", v, err)
		}
	}
}

func TestFleetRecheck_JSONKey(t *testing.T) {
	c := Default("sp.test")
	c.MemAllocMB, c.PidsAlloc = 1, 1
	c.FleetRecheck = "90s"
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"fleet_recheck":"90s"`) {
		t.Fatalf("node.json lacks fleet_recheck: %s", b)
	}
	c.FleetRecheck = ""
	if b, _ := json.Marshal(c); strings.Contains(string(b), "fleet_recheck") {
		t.Fatal("an unset fleet_recheck is written")
	}
	// A node.json carrying it loads; a bad one is refused at load.
	dir := t.TempDir()
	for v, ok := range map[string]bool{"90s": true, "25h": false} {
		c.FleetRecheck = v
		b, _ := json.Marshal(c)
		p := filepath.Join(dir, "node.json")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := Load(p)
		if (err == nil) != ok || ok && got.FleetRecheck != v {
			t.Errorf("load %q: %+v, %v", v, got.FleetRecheck, err)
		}
	}
}
