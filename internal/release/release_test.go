package release

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// tree writes files (name → content) under a new directory with a
// SHA256SUMS over them in name order, and returns the directory.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	var sums strings.Builder
	for _, n := range names {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(files[n]), 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(files[n]))
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(sum[:]), n)
	}
	writeSums(t, dir, sums.String())
	return dir
}

func writeSums(t *testing.T, dir, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, SumsFile), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func sample() map[string]string {
	return map[string]string{
		"bin/supapaced":               "daemon",
		"images/supapace-gateway.tar": "gateway",
		"scripts/install-node.sh":     "#!/bin/sh\n",
	}
}

// refused runs Check and requires an error that names every part of want.
func refused(t *testing.T, dir string, want ...string) {
	t.Helper()
	_, err := Check(dir)
	if err == nil {
		t.Fatalf("Check passed; want a refusal naming %q", want)
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Fatalf("Check: %v; want it to name %q", err, w)
		}
	}
}

func TestCheck_Complete(t *testing.T) {
	names, err := Check(tree(t, sample()))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bin/supapaced", "images/supapace-gateway.tar", "scripts/install-node.sh"}
	if !slices.Equal(names, want) {
		t.Fatalf("names %q, want %q", names, want)
	}
}

func TestCheck_Missing(t *testing.T) {
	dir := tree(t, sample())
	if err := os.Remove(filepath.Join(dir, "bin/supapaced")); err != nil {
		t.Fatal(err)
	}
	refused(t, dir, "missing", "bin/supapaced")
}

func TestCheck_Extra(t *testing.T) {
	for extra, named := range map[string]string{"stray": `"stray"`, "bin/stray": `"bin/stray"`, "images/x/y.tar": `"images/x"`} {
		t.Run(extra, func(t *testing.T) {
			dir := tree(t, sample())
			p := filepath.Join(dir, extra)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			refused(t, dir, "not listed", named)
		})
	}
	// An empty directory that holds no listed file is extra too.
	dir := tree(t, sample())
	if err := os.Mkdir(filepath.Join(dir, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	refused(t, dir, "not listed", "empty")
}

// A directory holding many entries is refused at the first one not listed,
// without reading the rest.
func TestCheck_ManyExtraEntries(t *testing.T) {
	dir := tree(t, sample())
	for i := range 2000 {
		if err := os.WriteFile(filepath.Join(dir, "bin", fmt.Sprintf("x%04d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	refused(t, dir, "not listed", "bin/x")
}

func TestCheck_Altered(t *testing.T) {
	dir := tree(t, sample())
	if err := os.WriteFile(filepath.Join(dir, "images/supapace-gateway.tar"), []byte("gatewaY"), 0o644); err != nil {
		t.Fatal(err)
	}
	refused(t, dir, "does not match", "images/supapace-gateway.tar")
}

func TestCheck_Link(t *testing.T) {
	// A listed name that is a link, even to a file with the listed content.
	dir := tree(t, sample())
	p := filepath.Join(dir, "bin/supapaced")
	if err := os.Rename(p, filepath.Join(t.TempDir(), "real")); err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(t.TempDir(), "daemon-copy")
	if err := os.WriteFile(copyPath, []byte("daemon"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(copyPath, p); err != nil {
		t.Fatal(err)
	}
	refused(t, dir, "bin/supapaced", "not a regular file")

	// A linked directory.
	dir = tree(t, sample())
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "docs")); err != nil {
		t.Fatal(err)
	}
	refused(t, dir, "docs", "not a regular file")
}

// A FIFO stands for every special file (a device needs privileges to make):
// it is refused by its type, never opened (an open would block).
func TestCheck_Device(t *testing.T) {
	dir := tree(t, sample())
	p := filepath.Join(dir, "bin/supapaced")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	refused(t, dir, "bin/supapaced", "not a regular file")
}

func TestCheck_SumsFile(t *testing.T) {
	const h = "0000000000000000000000000000000000000000000000000000000000000000"
	for name, c := range map[string]struct{ text, want string }{
		"absolute":            {h + "  /etc/passwd\n", "absolute path \"/etc/passwd\""},
		"parent":              {h + "  ../outside\n", "parent segment \"../outside\""},
		"parent inside":       {h + "  bin/../../outside\n", "parent segment \"bin/../../outside\""},
		"dot segment":         {h + "  ./bin/supapaced\n", "\"./bin/supapaced\", not a plain relative name"},
		"empty segment":       {h + "  bin//supapaced\n", "\"bin//supapaced\", not a plain relative name"},
		"hidden":              {h + "  .profile\n", "\".profile\", not a plain relative name"},
		"space":               {h + "  bin/a b\n", "\"bin/a b\", not a plain relative name"},
		"over-long name":      {h + "  " + strings.Repeat("a", maxName+1) + "\n", "longer than"},
		"upper-case digest":   {strings.ToUpper(h[:1]) + "A" + h[2:] + "  bin/x\n", "line 1"},
		"one space":           {h + " bin/x\n", "line 1"},
		"binary marker":       {h + " *bin/x\n", "line 1"},
		"short digest":        {h[1:] + "  bin/x\n", "line 1"},
		"carriage return":     {h + "  bin/x\r\n", `"bin/x\r", not a plain relative name`},
		"empty line":          {"\n", "line 1"},
		"no final newline":    {h + "  bin/x", "newline"},
		"empty":               {"", "no entries"},
		"duplicate":           {h + "  bin/x\n" + h + "  bin/x\n", "twice"},
		"lists itself":        {h + "  SHA256SUMS\n", `lists "SHA256SUMS"`},
		"too many entries":    {manyLines(maxFiles + 1), "more than"},
		"larger than allowed": {strings.Repeat(h+"  "+strings.Repeat("a", maxName)+"\n", maxSumsBytes/(len(h)+maxName+3)+1), "larger than"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeSums(t, dir, c.text)
			refused(t, dir, c.want)
		})
	}
}

func manyLines(n int) string {
	var b strings.Builder
	for i := range n {
		sum := sha256.Sum256(nil)
		fmt.Fprintf(&b, "%s  f/%04d\n", hex.EncodeToString(sum[:]), i)
	}
	return b.String()
}

// Controls on the same paths: a name of exactly maxName bytes, and exactly
// maxFiles entries, pass.
func TestCheck_Bounds(t *testing.T) {
	long := strings.Repeat("a", maxName-4) + "/b.c"
	if _, err := Check(tree(t, map[string]string{long: "x"})); err != nil {
		t.Fatalf("a %d-byte name: %v", len(long), err)
	}
	files := map[string]string{}
	for i := range maxFiles {
		files[fmt.Sprintf("f/%04d", i)] = ""
	}
	names, err := Check(tree(t, files))
	if err != nil || len(names) != maxFiles {
		t.Fatalf("%d entries: %d names, %v", maxFiles, len(names), err)
	}
}

func TestCheck_SumsNotRegular(t *testing.T) {
	dir := tree(t, sample())
	sums := filepath.Join(dir, SumsFile)
	moved := filepath.Join(t.TempDir(), "sums")
	if err := os.Rename(sums, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, sums); err != nil {
		t.Fatal(err)
	}
	refused(t, dir, SumsFile, "not a regular file")

	refused(t, t.TempDir(), SumsFile)
}

// A FIFO put in place of a listed file after the walk is refused once open,
// without blocking: the walk's type is not trusted.
func TestCheckDigest_NotRegularOnceOpen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	sum := sha256.Sum256(nil)
	err := checkDigest(p, "f", hex.EncodeToString(sum[:]))
	if err == nil || !strings.Contains(err.Error(), `"f" is not a regular file`) {
		t.Fatalf("got %v", err)
	}
}

// A link put in place of a listed file after the walk is not followed, even
// to a file with the listed content.
func TestCheckDigest_LinkNotFollowed(t *testing.T) {
	dir := t.TempDir()
	target, p := filepath.Join(dir, "target"), filepath.Join(dir, "f")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("x"))
	if err := checkDigest(p, "f", hex.EncodeToString(sum[:])); err == nil {
		t.Fatal("a link was followed")
	}
}
