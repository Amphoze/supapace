package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A crash reporter that sets kernel.core_pattern at boot (apport) is
// stopped, disabled and masked by the install, which says so; once masked
// and stopped, a rerun leaves it alone; a host without it is not touched
// (TestInstallNode_ScratchRoot pins its calls).
func TestInstallNode_MasksApport(t *testing.T) {
	script := installScript(t)
	root, calls, env := installEnv(t, goodMount)
	unit := filepath.Join(root, "lib/systemd/system/apport.service")
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unit, []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out := runInstall(t, script, env)
	got, _ := os.ReadFile(calls)
	want := "systemctl disable --now apport.service\nsystemctl mask apport.service\nsysctl -q -p "
	if code != 0 || !strings.Contains(string(got), want) {
		t.Fatalf("exit %d, calls:\n%s\nwant them to hold %q\n%s", code, got, want, out)
	}
	if !strings.Contains(out, "apport") || !strings.Contains(out, "core_pattern") {
		t.Errorf("the install does not say it masked apport and why: %s", out)
	}

	// Masked and stopped: nothing to do, nothing said.
	var fake string
	for _, e := range env {
		if p, ok := strings.CutPrefix(e, "PATH="); ok {
			fake, _, _ = strings.Cut(p, ":")
		}
	}
	stand := "#!/bin/sh\necho \"${0##*/} $*\" >>" + calls + "\n" +
		"case $1 in is-enabled) echo masked; exit 1 ;; is-active) exit 3 ;; esac\n"
	if err := os.WriteFile(filepath.Join(fake, "systemctl"), []byte(stand), 0o755); err != nil {
		t.Fatal(err)
	}
	os.Remove(calls)
	code, out = runInstall(t, script, env)
	got, _ = os.ReadFile(calls)
	if code != 0 || strings.Contains(string(got), "disable") || strings.Contains(string(got), "mask apport") || strings.Contains(out, "apport") {
		t.Errorf("rerun on a masked apport: exit %d, calls:\n%s\n%s", code, got, out)
	}
}
