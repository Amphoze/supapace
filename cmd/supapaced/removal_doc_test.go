package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/nft"
)

// docs/node-install.md's removal names every file the install script writes,
// every binary it installs and every unit init installs: a file added to the
// install without its removal fails here.
func TestRemovalDoc_NamesEveryInstalledFile(t *testing.T) {
	doc, err := os.ReadFile("../../docs/node-install.md")
	if err != nil {
		t.Fatal(err)
	}
	_, sec, ok := strings.Cut(string(doc), "\n## Removing a node\n")
	if !ok {
		t.Fatal(`docs/node-install.md has no section "Removing a node"`)
	}
	sec, _, _ = strings.Cut(sec, "\n## ")
	script, err := os.ReadFile("../../scripts/install-node.sh")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, m := range regexp.MustCompile(`(?m)^\s*write "\$ROOT(/[^"]+)"`).FindAllStringSubmatch(string(script), -1) {
		want = append(want, m[1])
	}
	for _, m := range regexp.MustCompile(`(?m)^\s*install_bin ([a-z-]+)$`).FindAllStringSubmatch(string(script), -1) {
		want = append(want, "/usr/local/bin/"+m[1])
	}
	// A host service the install masks is unmasked by the removal.
	for _, m := range regexp.MustCompile(`(?m)^\s*systemctl mask ([a-z.-]+)$`).FindAllStringSubmatch(string(script), -1) {
		want = append(want, "systemctl unmask "+m[1])
	}
	if len(want) < 6 {
		t.Fatalf("read %d installed files from the script: %v", len(want), want)
	}
	for name := range nft.Units() {
		want = append(want, strings.TrimPrefix(unitPath(name), paths.Root))
	}
	want = append(want, "/etc/supapace", "/etc/docker/daemon.json", "/var/lib/supapace", "supapace.role")
	for _, w := range want {
		if !strings.Contains(sec, "`"+w+"`") {
			t.Errorf("the removal does not name `%s`", w)
		}
	}
}
