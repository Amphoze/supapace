package release

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// distInputs makes what make build and make images leave (stand-in contents)
// and returns the binaries' and the image cache's directories.
func distInputs(t *testing.T, dash bool) (bin, cache string) {
	t.Helper()
	bin, cache = t.TempDir(), t.TempDir()
	write := func(p, s string, mode os.FileMode) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"supapaced", "supapace", "supapace-arch", "gateway"} {
		write(filepath.Join(bin, n), n, 0o700)
	}
	write(filepath.Join(cache, "supapace-gateway.tar"), "gateway", 0o600)
	write(filepath.Join(cache, "supapace-worker.tar"), "worker", 0o600)
	write(filepath.Join(cache, "postgres-b3bfedb10741.tar"), "pulled", 0o600)
	if dash {
		write(filepath.Join(cache, "dash/supapace-pgcap.tar"), "pgcap", 0o600)
		write(filepath.Join(cache, "dash/supapace-studio.tar"), "studio", 0o600)
	}
	write(filepath.Join(cache, "supapace-images.version"), stamp(t, dash), 0o644)
	return bin, cache
}

// dist runs scripts/dist.sh from the repository root into a new directory and
// returns the exit status, the output and the release's path.
func dist(t *testing.T, bin, cache string, env ...string) (int, string, string) {
	t.Helper()
	for _, tool := range []string{"bash", "git", "tar", "sha256sum", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("dist needs %s: %v", tool, err)
		}
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "scripts/dist.sh")); err != nil {
		t.Skipf("not run in the repository: %v", err)
	}
	out := t.TempDir()
	cmd := exec.Command(filepath.Join(root, "scripts/dist.sh"))
	cmd.Dir = root
	cmd.Env = append(os.Environ(), append([]string{"IMAGE_CACHE=" + cache, "BIN=" + bin, "DIST=" + out, "ALLOW_DIRTY=1",
		"SP_DASH=", "SP_POOLER="}, env...)...)
	b, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	m, _ := filepath.Glob(filepath.Join(out, "supapace-*-linux-*.tar"))
	if len(m) == 1 {
		return code, string(b), m[0]
	}
	return code, string(b), ""
}

// Two runs over the same inputs give the same bytes, whatever the inputs'
// times; every member is 0/0 with no owner names and the last commit's time,
// in name order; the release unpacked passes Check.
func TestDist_DeterministicAndChecked(t *testing.T) {
	bin, cache := distInputs(t, true)
	code, out, first := dist(t, bin, cache, "SP_DASH=1")
	if code != 0 || first == "" {
		t.Fatalf("dist: exit %d\n%s", code, out)
	}
	later := time.Now().Add(time.Hour)
	for _, p := range []string{filepath.Join(bin, "supapaced"), filepath.Join(cache, "supapace-worker.tar")} {
		if err := os.Chtimes(p, later, later); err != nil {
			t.Fatal(err)
		}
	}
	code, out, second := dist(t, bin, cache, "SP_DASH=1")
	if code != 0 || second == "" {
		t.Fatalf("second dist: exit %d\n%s", code, out)
	}
	a, _ := os.ReadFile(first)
	b, _ := os.ReadFile(second)
	if !bytes.Equal(a, b) {
		t.Fatal("two runs over the same inputs differ")
	}

	ct, err := exec.Command("git", "-C", "../..", "log", "-1", "--format=%ct").Output()
	if err != nil {
		t.Fatal(err)
	}
	commit, _ := strconv.ParseInt(strings.TrimSpace(string(ct)), 10, 64)
	dir := t.TempDir()
	var names []string
	tr := tar.NewReader(bytes.NewReader(a))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		if h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" || h.ModTime.Unix() != commit {
			t.Errorf("%s: owner %d/%d %q/%q, time %v; want 0/0, no names, the commit's time", h.Name, h.Uid, h.Gid, h.Uname, h.Gname, h.ModTime)
		}
		p := filepath.Join(dir, h.Name)
		switch h.Typeflag {
		case tar.TypeDir:
			if h.Mode != 0o755 {
				t.Errorf("%s: mode %o", h.Name, h.Mode)
			}
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
		case tar.TypeReg:
			want := int64(0o644)
			if strings.HasPrefix(h.Name, "bin/") || strings.HasPrefix(h.Name, "scripts/") {
				want = 0o755
			}
			if h.Mode != want {
				t.Errorf("%s: mode %o, want %o", h.Name, h.Mode, want)
			}
			body, _ := io.ReadAll(tr)
			if err := os.WriteFile(p, body, 0o644); err != nil {
				t.Fatal(err)
			}
		default:
			t.Errorf("%s: type %c", h.Name, h.Typeflag)
		}
	}
	want := []string{"LICENSE", "SHA256SUMS", "bin/", "bin/supapace", "bin/supapace-arch", "bin/supapaced",
		"docs/", "docs/node-install.md", "docs/operations.md",
		"images/", "images/supapace-gateway.tar", "images/supapace-pgcap.tar", "images/supapace-studio.tar", "images/supapace-worker.tar",
		"internal/", "internal/gateway/", "internal/gateway/fonts/", "internal/gateway/fonts/OFL-inter.txt",
		"internal/gateway/fonts/OFL-manrope.txt", "internal/gateway/fonts/OFL-source-code-pro.txt",
		"internal/nodecfg/", "internal/nodecfg/images.lock",
		"scripts/", "scripts/cache-images.sh", "scripts/install-node.sh"}
	if !slices.Equal(names, want) {
		t.Errorf("members:\n%q\nwant:\n%q", names, want)
	}
	if _, err := Check(dir); err != nil {
		t.Errorf("the unpacked release: %v", err)
	}
}

func TestDist_RefusesWhatIsMissing(t *testing.T) {
	bin, cache := distInputs(t, false)
	// Control: a release without the dashboard needs neither of its archives.
	if code, out, rel := dist(t, bin, cache); code != 0 || rel == "" {
		t.Fatalf("dist: exit %d\n%s", code, out)
	}
	code, out, rel := dist(t, bin, cache, "SP_DASH=1")
	if code != 1 || rel != "" || strings.Count(strings.TrimSpace(out), "\n") != 0 ||
		!strings.Contains(out, "dash/supapace-pgcap.tar") || !strings.Contains(out, "dash/supapace-studio.tar") || !strings.Contains(out, "make studio") {
		t.Fatalf("dist SP_DASH=1 without the dashboard's archives: exit %d, %q", code, out)
	}
	if err := os.Remove(filepath.Join(bin, "supapace-arch")); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := dist(t, bin, cache); code != 1 || !strings.Contains(out, "supapace-arch (run make build images)") {
		t.Fatalf("dist without supapace-arch: exit %d, %q", code, out)
	}
}

// A dirty tree is refused unless ALLOW_DIRTY=1; the test can only check the
// refusal where the tree is dirty, and the release's version otherwise.
func TestDist_DirtyTree(t *testing.T) {
	desc, err := exec.Command("git", "-C", "../..", "describe", "--tags", "--always", "--dirty").Output()
	if err != nil {
		t.Skipf("git describe: %v", err)
	}
	bin, cache := distInputs(t, false)
	code, out, rel := dist(t, bin, cache, "ALLOW_DIRTY=")
	if v := strings.TrimSpace(string(desc)); strings.HasSuffix(v, "-dirty") {
		if code != 1 || !strings.Contains(out, "uncommitted changes") {
			t.Fatalf("dirty tree: exit %d, %q", code, out)
		}
	} else if code != 0 || !strings.Contains(filepath.Base(rel), "supapace-"+v+"-linux-") {
		t.Fatalf("clean tree %s: exit %d, %q, %s", v, code, out, rel)
	}
}

// stamp is what make images writes into the cache: the version, and " pgcap"
// when it built the wire proxy too.
func stamp(t *testing.T, pgcap bool) string {
	t.Helper()
	v, err := exec.Command("git", "-C", "../..", "describe", "--tags", "--always", "--dirty").Output()
	if err != nil {
		t.Skipf("git describe: %v", err)
	}
	s := strings.TrimSpace(string(v))
	if pgcap {
		s += " pgcap"
	}
	return s + "\n"
}

// Archives of another version, or a wire proxy's archive a non-pgcap run left,
// are refused; a dashboard release is named for it.
func TestDist_ArchivesOfThisVersion(t *testing.T) {
	bin, cache := distInputs(t, true)
	if code, out, rel := dist(t, bin, cache, "SP_DASH=1"); code != 0 || !strings.HasSuffix(rel, "-dash.tar") {
		t.Fatalf("dist SP_DASH=1: exit %d, %q, %s", code, out, rel)
	}
	if code, out, rel := dist(t, bin, cache); code != 0 || strings.HasSuffix(rel, "-dash.tar") || rel == "" {
		t.Fatalf("dist: exit %d, %q, %s", code, out, rel)
	}
	p := filepath.Join(cache, "supapace-images.version")
	for _, s := range []string{stamp(t, false), "0000000\n", ""} {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, out, _ := dist(t, bin, cache, "SP_DASH=1"); code != 1 || !strings.Contains(out, "not of") {
			t.Fatalf("stamp %q: exit %d, %q", s, code, out)
		}
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := dist(t, bin, cache); code != 1 || !strings.Contains(out, "not of") {
		t.Fatalf("no stamp: exit %d, %q", code, out)
	}
}
