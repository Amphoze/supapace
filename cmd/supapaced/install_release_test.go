package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// releaseInstall lays out an unpacked release around a copy of the install
// script: stand-ins for the release's binaries and image-cache script that
// record their calls (supapaced exits verifyExit for `images verify`), an
// image archive, and SHA256SUMS over it all. It returns the release, the
// scratch root, the calls file and the environment (installEnv's, plus the
// tools the release mode runs).
func releaseInstall(t *testing.T, verifyExit int) (rel, root, calls string, env []string) {
	t.Helper()
	script := installScript(t)
	root, calls, env = installEnv(t, goodMount)
	rel = t.TempDir()
	rec := "#!/bin/sh\necho \"${0##*/} $*\" >>" + calls + "\n"
	src, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"scripts/install-node.sh":     string(src),
		"scripts/cache-images.sh":     "echo \"cache-images.sh $* SP_DASH=$SP_DASH SP_POOLER=$SP_POOLER SP_SVC=$SP_SVC\" >>" + calls + "\n",
		"bin/supapaced":               rec + fmt.Sprintf("[ \"$1\" != images ] || [ \"$2\" != verify ] || exit %d\n", verifyExit),
		"bin/supapace-arch":           rec,
		"images/supapace-gateway.tar": "archive",
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	var sums strings.Builder
	for _, n := range names {
		p := filepath.Join(rel, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(files[n]), 0o755); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(files[n]))
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(sum[:]), n)
	}
	if err := os.WriteFile(filepath.Join(rel, "SHA256SUMS"), []byte(sums.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	tools := t.TempDir()
	for _, name := range []string{"bash", "grep", "sha256sum"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("the release mode needs %s: %v", name, err)
		}
		if err := os.Symlink(p, filepath.Join(tools, name)); err != nil {
			t.Fatal(err)
		}
	}
	for i, e := range env {
		if p, ok := strings.CutPrefix(e, "PATH="); ok {
			env[i] = "PATH=" + p + ":" + tools
		}
	}
	return rel, root, calls, env
}

func TestInstallNode_FromRelease(t *testing.T) {
	rel, root, calls, env := releaseInstall(t, 0)
	code, out := runInstall(t, filepath.Join(rel, "scripts/install-node.sh"), env, "--domain", "sp.test", "--dev", "--studio-domain", "studio.test")
	if code != 0 {
		t.Fatalf("install: exit %d\n%s", code, out)
	}
	// The tree first, the images after the host's checks and before the first
	// change of the host; the binaries are the release's.
	want := "supapaced images verify " + rel + "\n" +
		"supapaced images load " + rel + "\n" +
		"cache-images.sh --pull-only SP_DASH=1 SP_POOLER= SP_SVC=\n" +
		"sysctl -q -p " + root + "/etc/sysctl.d/90-supapace.conf\n" +
		"supapaced init --domain sp.test --dev --studio-domain studio.test\n" +
		"systemctl daemon-reload\n" +
		"systemctl enable supapace-nft.service supapaced.service\n" +
		"systemctl restart docker.service\n" +
		"supapaced nft check\n"
	if got, _ := os.ReadFile(calls); string(got) != want {
		t.Errorf("calls:\n%s\nwant:\n%s", got, want)
	}
	if b, err := os.ReadFile(filepath.Join(root, "usr/local/bin/supapaced")); err != nil || !strings.Contains(string(b), "verify ] || exit 0") {
		t.Errorf("installed supapaced is not the release's: %v", err)
	}

	// A rerun on a node whose file names a pooler label pulls the pooler's image too.
	if err := os.MkdirAll(filepath.Join(root, "etc/supapace"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/supapace/node.json"), []byte(`{"domain": "sp.test", "pooler_label": "db"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(calls); err != nil {
		t.Fatal(err)
	}
	if code, out := runInstall(t, filepath.Join(rel, "scripts/install-node.sh"), env); code != 0 {
		t.Fatalf("rerun: exit %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(calls); !strings.Contains(string(got), "cache-images.sh --pull-only SP_DASH= SP_POOLER=1 SP_SVC=\n") {
		t.Errorf("rerun calls:\n%s", got)
	}

	// SP_SVC=1 pulls the services' images too; any other value pulls none of them.
	for val, want := range map[string]string{"1": "SP_SVC=1\n", "yes": "SP_SVC=\n"} {
		if err := os.Remove(calls); err != nil {
			t.Fatal(err)
		}
		if code, out := runInstall(t, filepath.Join(rel, "scripts/install-node.sh"), append(env, "SP_SVC="+val)); code != 0 {
			t.Fatalf("SP_SVC=%s: exit %d\n%s", val, code, out)
		}
		if got, _ := os.ReadFile(calls); !strings.Contains(string(got), "cache-images.sh --pull-only SP_DASH= SP_POOLER=1 "+want) {
			t.Errorf("SP_SVC=%s calls:\n%s", val, got)
		}
	}
}

// A refused tree, or a daemon binary that does not match its own line, stops
// the install before anything on the host is changed.
func TestInstallNode_ReleaseRefused(t *testing.T) {
	check := func(t *testing.T, root, calls, wantCalls string, code int, out, refusal string) {
		t.Helper()
		if code != 1 || !strings.Contains(out, refusal) {
			t.Fatalf("exit %d, output %q; want the refusal %q", code, out, refusal)
		}
		absent(t, filepath.Join(root, "usr/local/bin/supapaced"))
		absent(t, filepath.Join(root, "etc/modprobe.d"))
		if got, _ := os.ReadFile(calls); string(got) != wantCalls {
			t.Errorf("calls %q, want %q", got, wantCalls)
		}
	}
	t.Run("tree refused", func(t *testing.T) {
		rel, root, calls, env := releaseInstall(t, 1)
		code, out := runInstall(t, filepath.Join(rel, "scripts/install-node.sh"), env)
		check(t, root, calls, "supapaced images verify "+rel+"\n", code, out, "is refused")
	})
	t.Run("daemon altered", func(t *testing.T) {
		rel, root, calls, env := releaseInstall(t, 0)
		f, err := os.OpenFile(filepath.Join(rel, "bin/supapaced"), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString("exit 0\n"); err != nil {
			t.Fatal(err)
		}
		f.Close()
		code, out := runInstall(t, filepath.Join(rel, "scripts/install-node.sh"), env)
		check(t, root, calls, "", code, out, "bin/supapaced does not match")
	})
}
