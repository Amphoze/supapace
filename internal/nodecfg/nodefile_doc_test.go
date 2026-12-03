package nodecfg

import (
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// docs/node-install.md's table of the node file names every key of Config,
// and only those: a key added to the struct without a row, or a row left
// after its key went, fails here.
func TestNodeFileDoc_TableNamesEveryKey(t *testing.T) {
	b, err := os.ReadFile("../../docs/node-install.md")
	if err != nil {
		t.Fatal(err)
	}
	_, sec, ok := strings.Cut(string(b), "\n## The node file (`node.json`)\n")
	if !ok {
		t.Fatal("docs/node-install.md has no section \"The node file (`node.json`)\"")
	}
	sec, _, _ = strings.Cut(sec, "\n## ")
	var doc []string
	for _, m := range regexp.MustCompile("(?m)^\\| `([a-z0-9_]+)` \\|").FindAllStringSubmatch(sec, -1) {
		doc = append(doc, m[1])
	}
	var keys []string
	ty := reflect.TypeFor[Config]()
	for i := range ty.NumField() {
		name, _, _ := strings.Cut(ty.Field(i).Tag.Get("json"), ",")
		keys = append(keys, name)
	}
	for _, k := range keys {
		if !slices.Contains(doc, k) {
			t.Errorf("node.json key %q has no row in the table", k)
		}
	}
	for _, k := range doc {
		if !slices.Contains(keys, k) {
			t.Errorf("the table names %q, which is not a node.json key", k)
		}
	}
	if len(doc) != len(slices.Compact(slices.Sorted(slices.Values(doc)))) {
		t.Errorf("the table names a key twice: %v", doc)
	}
}
