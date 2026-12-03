package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/nft"
	"github.com/Amphoze/supapace/internal/nodecfg"
)

// The host settings `node check` requires are the ones the install script
// writes: on a host that starts with every one of them wrong, what the
// script's files set (sysctl, the modprobe line, the module list the boot
// loads) makes each host-setting row pass. A host-global row added to the
// node check without a case here fails the test, as does a script that stops
// writing a setting a row needs. process-visibility (the pooler's /proc mount
// option) is the operator's: docs/node-install.md says so.
func TestInstallScript_SetsTheHostSettingsNodeCheckRequires(t *testing.T) {
	script, err := os.ReadFile("../../scripts/install-node.sh")
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("nodecheck.go")
	if err != nil {
		t.Fatal(err)
	}
	match := func(re string) string {
		t.Helper()
		m := regexp.MustCompile(re).FindStringSubmatch(string(script))
		if m == nil {
			t.Fatalf("install script: no match for %s", re)
		}
		return m[1]
	}
	sysctl := match(`(?s)write "\$ROOT/etc/sysctl\.d/90-supapace\.conf" 0644 "([^"]*)\$ptrace_line"`) + match(`(?s)ptrace_line='(\n[^']*)'`)
	modprobe := match(`write "\$ROOT/etc/modprobe\.d/supapace\.conf" 0644 "([^"]*)"`)
	modules := strings.Fields(match(`(?m)^modules='([^']*)'$`))

	root := t.TempDir()
	put := func(rel, text string) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A host with every setting wrong.
	put("proc/sys/fs/file-max", "8192\n")
	put("proc/sys/kernel/yama/ptrace_scope", "0\n")
	put("proc/sys/kernel/core_pattern", "|/usr/lib/core-helper %p\n")
	put("proc/sys/fs/protected_hardlinks", "0\n")
	// What sysctl -p of the script's file, its modprobe file and the boot's
	// load of its module list leave.
	for _, l := range strings.Split(sysctl, "\n") {
		k, v, ok := strings.Cut(l, " = ")
		if !ok {
			t.Fatalf("sysctl line %q", l)
		}
		put(filepath.Join("proc/sys", strings.ReplaceAll(k, ".", "/")), v+"\n")
	}
	put("etc/modprobe.d/supapace.conf", modprobe+"\n")
	put(strings.TrimPrefix(nft.ModulesFile, "/"), strings.Join(modules, "\n")+"\n")
	for _, m := range modules {
		if err := os.MkdirAll(filepath.Join(root, "sys/module", m), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	a := New(nodecfg.Config{}, nodecfg.Paths{Root: root})
	rows := map[string]func() error{
		"ptrace_scope":        a.checkPtrace,
		"core_pattern":        a.checkCorePattern,
		"br_netfilter":        a.checkBrNetfilter,
		"file-max":            a.checkFileMax,
		"protected-hardlinks": a.checkProtectedHardlinks,
		"kernel-modules":      a.checkKernelModules,
	}
	for name, check := range rows {
		if err := check(); err != nil {
			t.Errorf("row %s after the install's settings: %v", name, err)
		}
	}

	// Every host-setting row of the node check has a case above.
	var named []string
	for _, m := range regexp.MustCompile(`hostGlobal\(("[^"]+"|row[A-Za-z]+),`).FindAllStringSubmatch(string(src), -1) {
		named = append(named, strings.Trim(m[1], `"`))
	}
	if !slices.Contains(named, "file-max") || !strings.Contains(string(src), `add("ptrace_scope", a.checkPtrace())`) {
		t.Fatalf("the node check's host rows are not where this test reads them: %v", named)
	}
	for _, n := range named {
		if _, ok := rows[n]; !ok && n != "rowProcessVisibility" {
			t.Errorf("host-global row %s of the node check has no case here: the install must set it, or the docs must say the operator does", n)
		}
	}
}
