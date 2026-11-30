package nft

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// A newer nft prints, beside a set's size, how many elements it holds — as a
// comment, also in the listing taken without elements:
//
//	size 65536	# count 3
//
// That number changes with every source that comes or goes. It is no part of
// the table's content: Check must not report drift for it, and a load must
// not replace the limit table (and start its counts again) because of it.
func TestCheck_LimitListingIgnoresTheElementCount(t *testing.T) {
	ctx := t.Context()
	p := nodecfg.Paths{Root: t.TempDir()}
	if err := os.MkdirAll(filepath.Dir(p.NftFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// A stand-in nft: the limit table's listing is as nft prints it, with the
	// count comment once the file "count" is there.
	script := `#!/bin/sh
d=${0%/*}
case "$*" in
"-f -") cat >"$d/in"
	if grep -q '^table inet supapace_limit {' "$d/in"; then echo limit >>"$d/loads"; touch "$d/limit"; else touch "$d/main"; fi ;;
"list tables")
	[ ! -e "$d/main" ] || printf 'table inet supapace\ntable bridge supapace\n'
	[ ! -e "$d/limit" ] || echo 'table inet supapace_limit' ;;
"-s list table inet supapace"|"-s list table bridge supapace") echo "$4 $5" ;;
"-s -t list table inet supapace_limit")
	c=''; [ ! -e "$d/count" ] || c="	# count $(cat "$d/count")"
	printf 'table inet supapace_limit {\n\tset pool_src4 {\n\t\ttype ipv4_addr\n\t\tsize 65536%s\n\t\tflags dynamic\n\t}\n}\n' "$c" ;;
*) echo "Error: unexpected arguments" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	fakeProcSys(t, nil)
	withLimitModule(t, p)
	if _, err := EnsureRules(ctx, p, defaultConfig(t), true); err != nil {
		t.Fatalf("EnsureRules with load: %v", err)
	}
	limitLoads := func() int { return strings.Count(readOr(t, filepath.Join(dir, "loads")), "limit\n") }
	if err := Check(ctx, p); err != nil || limitLoads() != 1 {
		t.Fatalf("control: Check with empty sets: %v, %d loads of the limit table", err, limitLoads())
	}
	for _, n := range []string{"1", "3", "65536"} {
		if err := os.WriteFile(filepath.Join(dir, "count"), []byte(n+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Check(ctx, p); err != nil {
			t.Errorf("Check with %s elements in a set: %v", n, err)
		}
		if err := Load(ctx, p); err != nil {
			t.Fatalf("Load with %s elements in a set: %v", n, err)
		}
		if limitLoads() != 1 {
			t.Errorf("a load with %s elements in a set replaced the limit table (%d loads of it): its counts started again", n, limitLoads())
		}
	}
}
