package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeDocker puts a docker on PATH that records each call in the returned
// file. `load` answers as an image store does: the gateway's and the
// worker's archives under the daemon's names, the wire proxy's by id only.
func fakeDocker(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$*" >>"${0%/*}/calls"
case "$1 $*" in
load*supapace-gateway.tar) echo "Loaded image: supapace-gateway:local" ;;
load*supapace-worker.tar) echo "Loaded image: supapace-worker:local" ;;
load*supapace-pgcap.tar) echo "Loaded image ID: sha256:1111111111111111111111111111111111111111111111111111111111111111" ;;
tag*) ;;
image*) echo '"sha256:2222222222222222222222222222222222222222222222222222222222222222"' ;;
*) echo "unexpected: $*" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return calls
}

// releaseTree writes the files with a SHA256SUMS over them.
func releaseTree(t *testing.T, files ...string) string {
	t.Helper()
	dir := t.TempDir()
	slices.Sort(files)
	var sums strings.Builder
	for _, n := range files {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(n))
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(sum[:]), n)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestImagesLoad_NamesEachImage(t *testing.T) {
	calls := fakeDocker(t)
	n := newNode(t)
	dir := releaseTree(t, "bin/supapaced", "images/supapace-gateway.tar", "images/supapace-worker.tar", "images/supapace-pgcap.tar")
	code, out, errs := n.run("", "images", "load", dir)
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	img := func(f string) string { return filepath.Join(dir, "images", f) }
	want := "load --quiet --input " + img("supapace-gateway.tar") + "\n" +
		"image inspect --format {{json .Id}} -- supapace-gateway:local\n" +
		"load --quiet --input " + img("supapace-worker.tar") + "\n" +
		"image inspect --format {{json .Id}} -- supapace-worker:local\n" +
		"load --quiet --input " + img("supapace-pgcap.tar") + "\n" +
		"tag sha256:1111111111111111111111111111111111111111111111111111111111111111 supapace-pgcap:local\n" +
		"image inspect --format {{json .Id}} -- supapace-pgcap:local\n"
	if got, _ := os.ReadFile(calls); string(got) != want {
		t.Errorf("docker calls:\n%s\nwant:\n%s", got, want)
	}
	if !strings.Contains(out, "loaded images/supapace-gateway.tar as supapace-gateway:local (sha256:2222") {
		t.Errorf("output %q", out)
	}

	// verify changes nothing and calls no docker.
	if err := os.Remove(calls); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := n.run("", "images", "verify", dir); code != 0 || !strings.Contains(out, "4 files") {
		t.Fatalf("verify: exit %d\n%s%s", code, out, errs)
	}
	if _, err := os.Stat(calls); err == nil {
		t.Error("verify called docker")
	}
}

// Every refusal comes before the first docker call.
func TestImagesLoad_RefusedBeforeDocker(t *testing.T) {
	base := []string{"bin/supapaced", "images/supapace-gateway.tar", "images/supapace-worker.tar"}
	for name, c := range map[string]struct {
		files []string
		spoil func(dir string) error
		want  string
	}{
		"altered archive": {base, func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "images/supapace-worker.tar"), []byte("other"), 0o644)
		}, `"images/supapace-worker.tar" does not match`},
		"unknown archive": {append(slices.Clone(base), "images/other.tar"), nil, "images/other.tar is not an image archive"},
		"no gateway":      {[]string{"bin/supapaced", "images/supapace-worker.tar"}, nil, "lacks images/supapace-gateway.tar"},
		"no worker":       {[]string{"bin/supapaced", "images/supapace-gateway.tar"}, nil, "lacks images/supapace-worker.tar"},
	} {
		t.Run(name, func(t *testing.T) {
			calls := fakeDocker(t)
			n := newNode(t)
			dir := releaseTree(t, c.files...)
			if c.spoil != nil {
				if err := c.spoil(dir); err != nil {
					t.Fatal(err)
				}
			}
			code, _, errs := n.run("", "images", "load", dir)
			if code != 1 || !strings.Contains(errs, c.want) {
				t.Fatalf("exit %d, stderr %q; want 1 and %q", code, errs, c.want)
			}
			if b, err := os.ReadFile(calls); err == nil {
				t.Errorf("docker was called:\n%s", b)
			}
		})
	}
}

func TestImagesLoad_OneImagePerArchive(t *testing.T) {
	calls := fakeDocker(t)
	n := newNode(t)
	dir := releaseTree(t, "images/supapace-gateway.tar", "images/supapace-worker.tar")
	// A docker that answers two images for any archive.
	script := "#!/bin/sh\necho \"$*\" >>\"${0%/*}/calls\"\necho 'Loaded image: a:1'; echo 'Loaded image: b:1'\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(calls), "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, errs := n.run("", "images", "load", dir)
	if code != 1 || !strings.Contains(errs, "2 images loaded, want 1") {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
}

func TestImagesCmd_Usage(t *testing.T) {
	n := newNode(t)
	for _, args := range [][]string{{"images"}, {"images", "load"}, {"images", "pull", "x"}, {"images", "load", "a", "b"}} {
		if code, _, errs := n.run("", args...); code != 2 || !strings.Contains(errs, "usage") {
			t.Errorf("%v: exit %d, %q", args, code, errs)
		}
	}
}

// An archive that loads under a name the daemon does not run it by is
// refused, never tagged on.
func TestImagesLoad_ForeignName(t *testing.T) {
	calls := fakeDocker(t)
	n := newNode(t)
	dir := releaseTree(t, "images/supapace-gateway.tar", "images/supapace-worker.tar")
	script := "#!/bin/sh\necho \"$*\" >>\"${0%/*}/calls\"\necho 'Loaded image: supabase/postgres:15'\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(calls), "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, errs := n.run("", "images", "load", dir)
	if code != 1 || !strings.Contains(errs, `named its image "supabase/postgres:15", not supapace-gateway:local`) {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	if b, _ := os.ReadFile(calls); strings.Contains(string(b), "tag") {
		t.Errorf("tagged after a foreign name:\n%s", b)
	}
}
