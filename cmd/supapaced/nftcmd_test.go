package main

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/nft"
	"github.com/Amphoze/supapace/internal/nodecfg"
)

// fakeNft puts an nft on PATH that keeps its tables in files of its own
// directory: `-f -` installs both main tables, or the limit table when it is
// given that table's file, `list tables` lists the installed ones, `-s list
// table F N` (`-s -t` for the limit table) prints the table's listing. It
// returns that directory, so a test can drop a table or change a listing;
// "loads" there has one line for each load of the main file.
func fakeNft(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
d=${0%/*}
case "$*" in
"-f -") cat >"$d/in"
	if grep -q '^table inet supapace_limit {' "$d/in"; then printf 'table inet supapace_limit {\n}\n' >"$d/inet supapace_limit"; exit 0; fi
	mv "$d/in" "$d/loaded"; echo load >>"$d/loads"
	printf 'table inet supapace {\n\tchain input {\n\t}\n}\n' >"$d/inet supapace"
	printf 'table bridge supapace {\n\tchain forward {\n\t\tdrop comment "B9"\n\t}\n}\n' >"$d/bridge supapace" ;;
"list tables") for t in "inet supapace" "bridge supapace" "inet supapace_limit"; do [ ! -e "$d/$t" ] || echo "table $t"; done ;;
"-s list table "*|"-s -t list table inet supapace_limit") t=${*#-s list table }; t=${t#-s -t list table }
	[ -e "$d/$t" ] || { echo "Error: No such file or directory" >&2; exit 1; }
	cat "$d/$t" ;;
*) echo "Error: unexpected arguments" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

func TestNftCmd_LoadThenCheck(t *testing.T) {
	if _, err := os.Stat("/proc/sys/net/bridge"); err == nil {
		t.Skip("br_netfilter is loaded on this machine: Load would write its switches")
	}
	n := newNode(t)
	n.mustInit(devArgs...)
	dir := fakeNft(t)

	if code, out, errs := n.run("", "nft", "check"); code != exitAbsent || !oneLine(errs) || !strings.Contains(errs, "absent") || out != "" {
		t.Fatalf("check before load: exit %d, stderr %q; want %d and one line", code, errs, exitAbsent)
	}
	if code, out, errs := n.run("", "nft", "load"); code != 0 || !strings.Contains(out, "loaded") {
		t.Fatalf("load: exit %d, stdout %q, stderr %q", code, out, errs)
	}
	if loaded, _ := os.ReadFile(filepath.Join(dir, "loaded")); string(loaded) != string(n.read("etc/supapace/nftables.nft")) {
		t.Fatal("load did not feed the rendered ruleset file to nft")
	}
	n.wantMode("etc/supapace/nft.sha256", 0o600)
	if code, out, errs := n.run("", "nft", "check"); code != 0 || !strings.Contains(out, "verified") {
		t.Fatalf("check after load: exit %d, stdout %q, stderr %q", code, out, errs)
	}

	check := func(name string, want int, word string) {
		t.Helper()
		code, out, errs := n.run("", "nft", "check")
		if code != want || !oneLine(errs) || !strings.Contains(errs, word) || out != "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want exit %d and one line naming %q", name, code, out, errs, want, word)
		}
	}
	reload := func() {
		t.Helper()
		if code, _, errs := n.run("", "nft", "load"); code != 0 {
			t.Fatalf("reload: exit %d, stderr %q", code, errs)
		}
	}

	// One rule deleted: the listing no longer matches the recorded sum.
	if err := os.WriteFile(filepath.Join(dir, "bridge supapace"), []byte("table bridge supapace {\n\tchain forward {\n\t}\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	check("rule deleted", exitDrift, "drift")
	reload()

	// The ruleset file edited after the load.
	if err := os.WriteFile(n.p.NftFile(), []byte("table inet supapace {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("file edited", exitDrift, "drift")
	n.mustInit(devArgs...)
	reload()

	// A table deleted.
	if err := os.Remove(filepath.Join(dir, "inet supapace")); err != nil {
		t.Fatal(err)
	}
	check("table deleted", exitAbsent, "absent")
	reload()

	// nft fails, or is not on PATH at all.
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\necho 'netlink: Error: cache initialization failed'>&2\necho second line >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	check("nft fails", exitUnverified, "not verified")
	t.Setenv("PATH", t.TempDir())
	check("nft not on PATH", exitUnverified, "not verified")
	if code, _, errs := n.run("", "nft", "load"); code != exitUnverified || !oneLine(errs) {
		t.Errorf("load without nft: exit %d, stderr %q; want %d", code, errs, exitUnverified)
	}
}

func TestNftCmd_LoadWithoutFile(t *testing.T) {
	n := newNode(t)
	fakeNft(t)
	code, _, errs := n.run("", "nft", "load")
	if code != 1 || !oneLine(errs) || !strings.Contains(errs, "nftables.nft") {
		t.Fatalf("load without a ruleset file: exit %d, stderr %q", code, errs)
	}
}

func oneLine(s string) bool { return strings.Count(s, "\n") == 1 && strings.HasSuffix(s, "\n") }

// A node directory as a binary from before the limit table left it — the main
// rules file alone: the daemon's start writes the limit table's file, loads
// both and checks them. A table that differs afterwards is loaded once more
// and checked again. With a module of the limit table missing the start
// stops with one line, and nothing of the limit table is loaded.
func TestServe_AnOlderNodeGetsTheLimitFile(t *testing.T) {
	if _, err := os.Stat("/proc/sys/net/bridge"); err == nil {
		t.Skip("br_netfilter is loaded on this machine: Load would write its switches")
	}
	older := func(t *testing.T) (*node, *daemon, string) {
		n := newNode(t)
		n.mustInit(devArgs...)
		if err := os.Remove(n.p.NftLimitFile()); err != nil {
			t.Fatal(err)
		}
		cfg, err := nodecfg.Load(n.p.NodeJSON())
		if err != nil {
			t.Fatal(err)
		}
		dir := fakeNft(t)
		d := newDaemon(n.p, nil)
		d.nftEnsure = func(ctx context.Context, held func() bool) (bool, error) { // as serve wires it
			return nft.EnsureRulesUnless(ctx, n.p, cfg, held)
		}
		d.bridgeNF = func() error { return nil }
		return n, d, dir
	}
	n, d, dir := older(t)
	main := n.read("etc/supapace/nftables.nft")
	if err := d.ensureRules(t.Context()); err != nil {
		t.Fatal(err)
	}
	cfg, _ := nodecfg.Load(n.p.NodeJSON())
	if got := n.read("etc/supapace/nftables-limit.nft"); string(got) != string(nft.RenderLimit(cfg)) {
		t.Errorf("the limit file:\n%s", got)
	}
	n.wantMode("etc/supapace/nftables-limit.nft", 0o600)
	if string(n.read("etc/supapace/nftables.nft")) != string(main) {
		t.Error("the main file was rewritten")
	}
	for _, table := range []string{"inet supapace", "bridge supapace", "inet supapace_limit"} {
		if _, err := os.Stat(filepath.Join(dir, table)); err != nil {
			t.Errorf("table %s is not loaded: %v", table, err)
		}
	}
	if err := nft.Check(t.Context(), n.p); err != nil {
		t.Errorf("Check after the start: %v", err)
	}
	loads := func() int {
		b, _ := os.ReadFile(filepath.Join(dir, "loads"))
		return strings.Count(string(b), "\n")
	}
	if loads() != 1 {
		t.Errorf("%d loads of the main file at the start, want one", loads())
	}
	// A second start writes and loads nothing.
	before := snapshot(t, filepath.Join(n.root, "etc/supapace"))
	if err := d.ensureRules(t.Context()); err != nil {
		t.Fatal(err)
	}
	after := snapshot(t, filepath.Join(n.root, "etc/supapace"))
	delete(before, "nft.lock")
	delete(after, "nft.lock")
	if loads() != 1 || !maps.Equal(before, after) {
		t.Errorf("a second start loaded (%d loads in all) or wrote", loads())
	}
	// The check decides: a table that is no longer what was loaded is loaded
	// again, once, and the start's answer is the check after that load.
	if err := os.WriteFile(filepath.Join(dir, "bridge supapace"), []byte("table bridge supapace {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := nft.Check(t.Context(), n.p); !errors.Is(err, nft.ErrDrift) {
		t.Fatalf("control: Check with a changed table: %v, want ErrDrift", err)
	}
	if err := d.ensureRules(t.Context()); err != nil || loads() != 2 {
		t.Errorf("a start with a changed table: %v, %d loads in all; want it loaded once more and checked", err, loads())
	}
	if err := nft.Check(t.Context(), n.p); err != nil {
		t.Errorf("Check after that start: %v", err)
	}

	// One module of the limit table missing. (Where the machine running this
	// test has the modules, the loader finds them there, whatever the node's
	// root holds: the refusal itself is the nft package's own test.)
	for _, m := range nft.Modules()[1:] {
		t.Run("without "+m, func(t *testing.T) {
			if nft.ModulePresent("/", m) {
				t.Skipf("this machine has %s: a scratch root cannot show its absence here", m)
			}
			n, d, dir := older(t)
			if err := os.Remove(n.path(filepath.Join("sys/module", m))); err != nil {
				t.Fatal(err)
			}
			err := d.ensureRules(t.Context())
			if !errors.Is(err, nft.ErrAbsent) || !strings.HasSuffix(err.Error(), "kernel module not loaded: "+m+" (modprobe -a "+m+"; or set the node up without the flow-limit table: supapaced init --flow-limits off)") || strings.Contains(err.Error(), "\n") {
				t.Fatalf("the start without %s: %v, want one line naming it", m, err)
			}
			if _, err := os.Stat(filepath.Join(dir, "inet supapace_limit")); err == nil {
				t.Error("the limit table was loaded")
			}
			if _, err := os.Stat(filepath.Join(dir, "inet supapace")); err != nil {
				t.Errorf("the main tables are not loaded: %v", err)
			}
			if err := nft.Check(t.Context(), n.p); !errors.Is(err, nft.ErrAbsent) {
				t.Errorf("Check: %v, want ErrAbsent", err)
			}
		})
	}
}
