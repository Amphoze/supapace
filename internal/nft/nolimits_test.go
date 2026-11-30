package nft

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// nodeFile writes c as p's node file, where Load and Check read the setting.
func nodeFile(t *testing.T, p nodecfg.Paths, c nodecfg.Config) {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.NodeJSON(), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A node set up without the flow-limit table: nothing of that table is
// written, handed to nft, listed or expected, a table that an earlier setting
// left is removed, the kernel modules of that table are not asked for, and
// the main tables — the file, what nft is given, the recorded digests — are
// the same to the byte as with the limits on.
func TestNoFlowLimits_MainTablesTheSameAndNothingOfTheLimitTable(t *testing.T) {
	ctx := t.Context()
	p, dir := limitNode(t) // limits on: both files written, nothing loaded
	on := defaultConfig(t)
	off := on
	off.NoFlowLimits = true
	calls := func() string { return readOr(t, filepath.Join(dir, "calls")) }
	limitWork := func() int { // every nft call that names the limit table or carries its text
		return strings.Count(calls(), "limit")
	}

	nodeFile(t, p, on)
	if err := Load(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, p); err != nil {
		t.Fatalf("control: Check with the limits on: %v", err)
	}
	onFile, onGiven, onSum := readOr(t, p.NftFile()), readOr(t, filepath.Join(dir, "main")), readOr(t, p.NftSum())
	if limitLoads(t, dir) != 1 || strings.Count(onSum, "\n") != 4 {
		t.Fatalf("control: with the limits on %d loads of the limit table and the sum file\n%s", limitLoads(t, dir), onSum)
	}

	// The node file now says off, the table of before still stands: not the
	// node's state, and the next load removes it.
	nodeFile(t, p, off)
	if err := Check(ctx, p); !errors.Is(err, ErrDrift) || !strings.Contains(err.Error(), "supapace_limit") {
		t.Errorf("Check with the setting off and the limit table still there: %v, want ErrDrift naming the table", err)
	}
	if changed, err := EnsureRules(ctx, p, off, true); err != nil || !changed {
		t.Fatalf("EnsureRules with the setting off: %v, changed %v; want the limit file removed and the tables loaded", err, changed)
	}
	if _, err := os.Stat(p.NftLimitFile()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the limit file is still there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "limit")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the limit table is still loaded: %v", err)
	}
	// The load: the main file, the table of before deleted by its name, the two main tables listed.
	if !strings.Contains(calls(), "-f -\nlist tables\ndelete table inet supapace_limit\nlist tables\n-s list table inet supapace\n-s list table bridge supapace\n") {
		t.Errorf("nft calls of the load with the setting off:\n%s", calls())
	}
	before := limitWork()

	// The same main tables, to the byte: the file, what nft was given, the digests.
	if got := readOr(t, p.NftFile()); got != onFile {
		t.Error("the main file differs with the setting off")
	}
	if got := readOr(t, filepath.Join(dir, "main")); got != onGiven {
		t.Error("what nft is given for the main tables differs with the setting off")
	}
	offSum := readOr(t, p.NftSum())
	if lines := strings.SplitAfter(onSum, "\n"); offSum != lines[0]+lines[1] || !strings.HasPrefix(lines[0], "file ") || !strings.HasPrefix(lines[1], "tables ") {
		t.Errorf("the sum file with the setting off:\n%s\nwant the first two lines of\n%s", offSum, onSum)
	}
	if a, b := RenderLimit(on), RenderLimit(off); !bytes.Equal(a, b) {
		t.Error("the setting changes the limit table's text")
	}
	if a, err := Render(on); err != nil || string(a) != render(t, off) {
		t.Errorf("the setting changes the main tables' text: %v", err)
	}

	// Every later step leaves the limit table alone: nothing names it.
	if err := Check(ctx, p); err != nil {
		t.Errorf("Check with the setting off: %v", err)
	}
	if err := Load(ctx, p); err != nil {
		t.Errorf("Load with the setting off: %v", err)
	}
	if changed, err := EnsureRules(ctx, p, off, true); err != nil || changed {
		t.Errorf("a second EnsureRules: %v, changed %v", err, changed)
	}
	if err := InstallSet(ctx, p, off, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:443")}); err != nil {
		t.Errorf("InstallSet with the setting off: %v", err)
	}
	if err := Check(ctx, p); err != nil {
		t.Errorf("Check after InstallSet: %v", err)
	}
	if err := InstallSet(ctx, p, off, nil); err != nil {
		t.Fatal(err)
	}
	// On a kernel without the limit table's modules too.
	old := hostRoot
	hostRoot = moduleFixture(t, []string{"nf_conntrack_bridge"}, "6.8.0-test", nil)
	t.Cleanup(func() { hostRoot = old })
	for _, m := range limitModules() {
		if err := os.Remove(filepath.Join(p.Root, "sys/module", m)); err != nil {
			t.Fatal(err)
		}
	}
	if err := Load(ctx, p); err != nil {
		t.Errorf("Load with the setting off on a kernel without the limit modules: %v", err)
	}
	if err := Check(ctx, p); err != nil {
		t.Errorf("Check on that kernel: %v", err)
	}
	if n := limitWork(); n != before {
		t.Errorf("with the setting off nft was called %d more times about the limit table:\n%s", n-before, calls())
	}
	if _, err := os.Stat(p.NftLimitFile()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a limit file was written with the setting off: %v", err)
	}

	// With the setting on, that kernel is refused as before — fail closed — and
	// the line names both ways out.
	nodeFile(t, p, on)
	if _, err := EnsureRules(ctx, p, on, false); err != nil {
		t.Fatal(err)
	}
	err := Load(ctx, p)
	if !errors.Is(err, ErrAbsent) || strings.Contains(err.Error(), "\n") ||
		!strings.HasSuffix(err.Error(), "kernel module not loaded: nft_connlimit, nft_reject_inet (modprobe -a nft_connlimit nft_reject_inet; or set the node up without the flow-limit table: supapaced init --flow-limits off)") {
		t.Errorf("Load with the setting on, without the modules: %v", err)
	}
	if err := Check(ctx, p); !errors.Is(err, ErrAbsent) {
		t.Errorf("Check with the setting on and no limit table: %v, want ErrAbsent", err)
	}
	if n := limitWork(); n != before {
		t.Errorf("the refused load called nft about the limit table:\n%s", calls())
	}
	// Control: back on with the modules there, the table is loaded again.
	withLimitModule(t, p)
	if _, err := EnsureRules(ctx, p, on, true); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, p); err != nil || limitLoads(t, dir) != 2 {
		t.Errorf("control: back on: Check %v, %d loads of the limit table, want 2", err, limitLoads(t, dir))
	}
	if got := readOr(t, p.NftSum()); got != onSum {
		t.Errorf("control: back on the sum file is\n%s\nwant\n%s", got, onSum)
	}
}

// A node file that cannot be read does not switch the limits off.
func TestNoFlowLimits_OnlyTheNodeFileSwitchesThemOff(t *testing.T) {
	p, _ := limitNode(t)
	if !limitsOn(p) {
		t.Error("without a node file the limits are off")
	}
	if err := os.WriteFile(p.NodeJSON(), []byte(`{"no_flow_limits": true`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !limitsOn(p) {
		t.Error("a node file that does not parse switches the limits off")
	}
	off := defaultConfig(t)
	off.NoFlowLimits = true
	nodeFile(t, p, off)
	if limitsOn(p) {
		t.Error("the node file's setting is not read")
	}
	if got := ModulesOf(off); len(got) != 1 || got[0] != "nf_conntrack_bridge" {
		t.Errorf("ModulesOf with the setting off: %v", got)
	}
	if got := ModulesOf(defaultConfig(t)); len(got) != 3 {
		t.Errorf("ModulesOf with the setting on: %v", got)
	}
}
