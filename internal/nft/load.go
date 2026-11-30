package nft

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// The errors of Check and Load. ErrAbsent, ErrDrift and ErrBridgeNF say the
// installed state is wrong; ErrUnverified says it could not be examined. Any
// non-nil error means the node's containment is not verified.
var (
	// ErrAbsent: one of our tables is not installed.
	ErrAbsent = errors.New("nft: supapace table absent")
	// ErrDrift: the installed tables or the ruleset file differ from what Load installed.
	ErrDrift = errors.New("nft: supapace tables drifted")
	// ErrBridgeNF: a bridge-nf-call switch is on, so bridged frames would enter the routed chains.
	ErrBridgeNF = errors.New("nft: bridge-nf-call switch on")
	// ErrUnverified: nft could not be run or failed, so the tables could not be examined.
	ErrUnverified = errors.New("nft: tables not verified")
)

// hostRoot is the root of the host whose kernel nft talks to.
var hostRoot = "/"

// limitTable is the table of the limit file: the one a load of the main file
// never replaces.
const limitTable = "inet supapace_limit"

// ourTables are the only tables the two files touch, in listing order.
var ourTables = []string{"inet supapace", "bridge supapace", limitTable}

// Load installs the ruleset file in one nft transaction: the rules of our two
// main tables' chains and the set's elements are replaced inside the chains
// and the set it finds, no chain is deleted, and nothing else is touched — a
// packet meets all the old rules of a chain or all the new ones. Then the
// limit table from its file, only when that table is absent or its file
// differs from the one last loaded. It records the SHA-256 of both files and
// of the installed tables' listing in the sum file, and then switches
// bridge-nf off.
// A switch that cannot be written is reported after the tables are in place.
// It holds the exclusive lock; not obtained before ctx ends, it returns the
// context's error.
func Load(ctx context.Context, p nodecfg.Paths) error {
	// A node without the file (never initialised) has no lock directory either:
	// the error names the file.
	if _, err := os.Stat(p.NftFile()); err != nil {
		return fmt.Errorf("nft: load: %w", err)
	}
	unlock, err := lock(ctx, p, syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer unlock()
	return loadLocked(ctx, p, limitsOn(p))
}

// limitsOn reports whether p's node has the flow-limit table: every node has,
// unless its node file says no_flow_limits. A node file that is absent or
// cannot be read switches nothing off.
func limitsOn(p nodecfg.Paths) bool {
	c, err := nodecfg.Load(p.NodeJSON())
	return err != nil || !c.NoFlowLimits
}

// loadLocked loads the main file and then, with limits, the limit table as
// loadLimit does; without, it removes a limit table that an earlier setting
// left, and nothing of that table is read, handed to nft or recorded.
func loadLocked(ctx context.Context, p nodecfg.Paths, limits bool) error {
	file, err := os.ReadFile(p.NftFile())
	if err != nil {
		return fmt.Errorf("nft: load: %w", err)
	}
	if err := loadMain(ctx, file); err != nil {
		return fmt.Errorf("nft: load: %w", err)
	}
	limit, err := stepLimit(ctx, p, limits)
	if err != nil {
		return fmt.Errorf("nft: load: %w", err)
	}
	main, lim, err := listTables(ctx, limits)
	if err != nil {
		return fmt.Errorf("nft: load: %w", err)
	}
	if err := writeFile(p.NftSum(), sums(file, main, limit, lim)); err != nil {
		return err
	}
	return EnsureBridgeNF()
}

// loadMain is the first step of every load: the main file, which replaces the
// rules and the set's elements of the two main tables in one transaction and
// deletes no chain — a packet meets either all the old rules of a chain or
// all the new ones (the file's head says why a chain is never deleted). The
// bytes hashed are the bytes loaded: the file goes in on stdin.
func loadMain(ctx context.Context, file []byte) error {
	_, err := nft(ctx, file, "-f", "-")
	return err
}

// stepLimit is the second step of a load: with limits loadLimit; without,
// the limit table is deleted if it is there (its name is all nft is given)
// and there is no file.
func stepLimit(ctx context.Context, p nodecfg.Paths, limits bool) ([]byte, error) {
	if limits {
		return loadLimit(ctx, p)
	}
	tables, err := nft(ctx, nil, "list", "tables")
	if err != nil {
		return nil, err
	}
	if hasTable(tables, limitTable) {
		if _, err := nft(ctx, nil, "delete", "table", "inet", "supapace_limit"); err != nil {
			return nil, err
		}
		slog.Info("nft: limit table removed: the node is set up without flow limits")
	}
	return nil, nil
}

// loadLimit is the second step: the limit table, replaced in one transaction
// from its file only when it is absent, or the file or the table's listing
// is not what the sum file records — replacing it starts its counts again.
// (The listing is compared so that a load never records a limit table
// changed by hand as the one it loaded.) It returns the file's bytes. A
// kernel that cannot take the table leaves it absent.
//
// The table is never handed to a kernel that has not the modules its rules
// need (the count, the reset): where the host allows it, that would make the kernel load one
// by itself, in the middle of loading the node's tables and on a host whose
// operator has not asked for it. The table is then absent, and the node not
// contained, until the modules are there. Each is looked for under the
// node's root and, for a caller whose root is a scratch one while nft is the
// host's, under the host's own.
func loadLimit(ctx context.Context, p nodecfg.Paths) ([]byte, error) {
	var missing []string
	for _, m := range limitModules() {
		if !ModulePresent(p.Root, m) && !ModulePresent(hostRoot, m) {
			missing = append(missing, m)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%w: table %s is not loaded: kernel module not loaded: %s (modprobe -a %s; or set the node up without the flow-limit table: supapaced init --flow-limits off)",
			ErrAbsent, limitTable, strings.Join(missing, ", "), strings.Join(missing, " "))
	}
	file, err := os.ReadFile(p.NftLimitFile())
	if err != nil {
		return nil, err
	}
	tables, err := nft(ctx, nil, "list", "tables")
	if err != nil {
		return nil, err
	}
	sum, _ := os.ReadFile(p.NftSum())
	if hasTable(tables, limitTable) && bytes.Contains(sum, fmt.Appendf(nil, "\nlimit %x\n", sha256.Sum256(file))) {
		listing, err := listLimit(ctx)
		if err != nil {
			return nil, err
		}
		if bytes.Contains(sum, fmt.Appendf(nil, "\nlimit-table %x\n", sha256.Sum256(listing))) {
			return file, nil
		}
	}
	if _, err := nft(ctx, file, "-f", "-"); err != nil {
		return nil, err
	}
	slog.Info("nft: limit table loaded; its counts start again")
	return file, nil
}

// hasTable reports whether the output of `nft list tables` names table.
func hasTable(listing []byte, table string) bool {
	for _, l := range strings.Split(string(listing), "\n") {
		if strings.TrimSpace(strings.TrimPrefix(l, "table ")) == table {
			return true
		}
	}
	return false
}

// Check returns ErrAbsent when a table is missing, ErrDrift when the file or
// the installed tables differ from what Load recorded, and ErrBridgeNF when a
// bridge-nf switch is on.
// It holds the shared lock, so it never sees a writer half done; not obtained
// before ctx ends, it returns ErrUnverified.
func Check(ctx context.Context, p nodecfg.Paths) error {
	unlock, err := lock(ctx, p, syscall.LOCK_SH)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnverified, err)
	}
	defer unlock()
	return checkLocked(ctx, p, limitsOn(p))
}

func checkLocked(ctx context.Context, p nodecfg.Paths, limits bool) error {
	main, lim, err := listTables(ctx, limits)
	if err != nil {
		return err
	}
	file, err := os.ReadFile(p.NftFile())
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDrift, err)
	}
	var limit []byte
	if limits {
		if limit, err = os.ReadFile(p.NftLimitFile()); err != nil {
			return fmt.Errorf("%w: %v", ErrDrift, err)
		}
	}
	sum, err := os.ReadFile(p.NftSum())
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDrift, err)
	}
	if !bytes.Equal(sum, sums(file, main, limit, lim)) {
		return fmt.Errorf("%w: file or tables differ from the last load", ErrDrift)
	}
	return checkBridgeNF()
}

// sums is the content of the sum file: the SHA-256 of the ruleset file and of
// the stateless listing of the two main tables, then of the limit file and
// of the limit table's listing. A node without flow limits (limit nil) has the first two lines
// alone, the same as any node's.
func sums(file, tables, limit, limitTable []byte) []byte {
	s := fmt.Appendf(nil, "file %x\ntables %x\n", sha256.Sum256(file), sha256.Sum256(tables))
	if limit == nil {
		return s
	}
	return fmt.Appendf(s, "limit %x\nlimit-table %x\n", sha256.Sum256(limit), sha256.Sum256(limitTable))
}

// listLimit is the limit table's listing in the form that is recorded and
// compared: without state, without its sets' elements and without their
// number — all of which change with every connection.
func listLimit(ctx context.Context) ([]byte, error) {
	out, err := nft(ctx, nil, "-s", "-t", "list", "table", "inet", "supapace_limit")
	if err != nil {
		return nil, err
	}
	return withoutElementCount(out), nil
}

// elementCountRE is what nft appends to a set's size line on a kernel that
// reports the number of the set's elements ("size 65536\t# count 3"), also in
// a listing without the elements.
var elementCountRE = regexp.MustCompile(`(?m)[ \t]+# count [0-9]+$`)

// withoutElementCount is listing without the number of each set's elements.
func withoutElementCount(listing []byte) []byte { return elementCountRE.ReplaceAll(listing, nil) }

// listTables returns `nft -s list table` of the two main tables, concatenated,
// and the limit table's listing, or ErrAbsent when one of the three is not
// installed. On a node without flow limits the limit table is not listed
// (limit is nil), and one that is installed is ErrDrift.
func listTables(ctx context.Context, limits bool) (main, limit []byte, err error) {
	tables, err := nft(ctx, nil, "list", "tables")
	if err != nil {
		return nil, nil, err
	}
	for _, t := range ourTables {
		if t == limitTable && !limits {
			if hasTable(tables, t) {
				return nil, nil, fmt.Errorf("%w: table %s is loaded on a node set up without flow limits", ErrDrift, t)
			}
			continue
		}
		if !hasTable(tables, t) {
			return nil, nil, fmt.Errorf("%w: table %s", ErrAbsent, t)
		}
		if t == limitTable {
			if limit, err = listLimit(ctx); err != nil {
				return nil, nil, err
			}
			continue
		}
		f := strings.Fields(t)
		out, err := nft(ctx, nil, "-s", "list", "table", f[0], f[1])
		if err != nil {
			return nil, nil, err
		}
		main = append(main, out...)
	}
	return main, limit, nil
}

// nft runs the nft binary with args (no shell) and stdin, returning stdout.
// Any failure, including a deadline, is ErrUnverified.
func nft(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.WaitDelay = time.Second
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: nft %s: %w: %s", ErrUnverified, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// writeFile replaces path atomically with data, mode 0600.
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("nft: %w", err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
		return fmt.Errorf("nft: writing %s: %w", path, err)
	}
	return nil
}

// ModulesFile is the host's list of the kernel modules a node needs, which
// the host's own boot loads before the tables' unit.
const ModulesFile = "/etc/modules-load.d/supapace.conf"

// Modules are the kernel modules the tables need: connection tracking on
// bridges, and for the limit table the count of connections and the reset
// that refuses one over the count. Nothing of the platform loads one; they
// are checked for.
func Modules() []string { return []string{"nf_conntrack_bridge", "nft_connlimit", "nft_reject_inet"} }

// ModulesOf are the kernel modules c's node needs: those of Modules, without
// the limit table's on a node set up without flow limits.
func ModulesOf(c nodecfg.Config) []string {
	if c.NoFlowLimits {
		return Modules()[:1]
	}
	return Modules()
}

// limitModules are those of Modules the limit table needs.
func limitModules() []string { return Modules()[1:] }

var moduleNameRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ModulePresent reports whether the running kernel has the module name:
// loaded (its entry under /sys/module) or built in. A hyphen in name is read
// as an underscore, as the kernel names a loaded module. Paths are read
// under root ("" or "/" on a node).
func ModulePresent(root, name string) bool {
	if !moduleNameRE.MatchString(name) {
		return false
	}
	if _, err := os.Stat(filepath.Join(root, "/sys/module", ModuleName(name))); err == nil {
		return true
	}
	return ModuleBuiltIn(root, name)
}

// ModuleName is name as the kernel names the module: a hyphen is an
// underscore. A host's module list may spell either.
func ModuleName(name string) string { return strings.ReplaceAll(name, "-", "_") }

// ModuleBuiltIn reports whether the running kernel's list of built-in modules
// names the module: a line of /lib/modules/<release>/modules.builtin whose
// file name is <name>.ko, a hyphen read as an underscore. A built-in module
// has a directory under /sys/module only when it has a parameter or a
// version. An absent or unreadable list, or release, is "not built in".
func ModuleBuiltIn(root, name string) bool {
	if !moduleNameRE.MatchString(name) {
		return false
	}
	rel, err := os.ReadFile(filepath.Join(root, "/proc/sys/kernel/osrelease"))
	release := strings.TrimSpace(string(rel))
	if err != nil || release == "" || release == "." || release == ".." || strings.ContainsAny(release, "/\x00") {
		return false
	}
	f, err := os.Open(filepath.Join(root, "/lib/modules", release, "modules.builtin"))
	if err != nil {
		return false
	}
	defer f.Close()
	// The list of a distribution kernel is a few kilobytes; a megabyte bounds the read.
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return false
	}
	want := ModuleName(name) + ".ko"
	for _, l := range strings.Split(string(b), "\n") {
		if ModuleName(filepath.Base(strings.TrimSpace(l))) == want {
			return true
		}
	}
	return false
}
