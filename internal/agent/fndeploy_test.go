package agent

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// testBundle is an eszip head declaring SHA-256 module checksums.
func testBundle(body string) []byte {
	opts := []byte{0, 1, 1, 32}
	sum := sha256.Sum256(opts)
	b := append([]byte(svccfg.BundleMagic), 0, 0, 0, 4)
	return append(append(append(b, opts...), sum[:]...), body...)
}

func versions(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// Each version is a new directory, renamed into place whole; the version
// before stays (a request may still read it), older ones go; a version's
// file is 0400 in 0700 directories.
func TestWriteBundle_NewDirectoryPerVersionOlderPruned(t *testing.T) {
	a, _, s := fnAgent(t)
	s.UID, s.GID = os.Getuid(), os.Getgid()
	slugDir := filepath.Join(a.fnDir(s.Ref), "hello")
	for v := int64(1); v <= 3; v++ {
		if err := a.WriteBundle(s, "hello", v, testBundle(string(rune('a'+v)))); err != nil {
			t.Fatal(v, err)
		}
	}
	if got := versions(t, slugDir); !slices.Equal(got, []string{"2", "3"}) {
		t.Errorf("versions on disk %v, want [2 3]", got)
	}
	b, err := os.ReadFile(filepath.Join(slugDir, "3", "bundle.eszip"))
	if err != nil || string(b) != string(testBundle("d")) {
		t.Errorf("version 3 holds %q, %v", b, err)
	}
	for path, mode := range map[string]os.FileMode{slugDir: 0o700 | os.ModeDir, filepath.Join(slugDir, "3"): 0o700 | os.ModeDir,
		filepath.Join(slugDir, "3", "bundle.eszip"): 0o400} {
		if fi, err := os.Lstat(path); err != nil || fi.Mode() != mode {
			t.Errorf("%s: %v %v, want %v", path, fi.Mode(), err, mode)
		}
	}
	// A leftover of an interrupted deploy at the version given is replaced.
	if err := os.MkdirAll(filepath.Join(slugDir, "4"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(slugDir, "4", "stale"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.WriteBundle(s, "hello", 4, testBundle("e")); err != nil {
		t.Fatal(err)
	}
	if got := versions(t, filepath.Join(slugDir, "4")); !slices.Equal(got, []string{"bundle.eszip"}) {
		t.Errorf("version 4 holds %v", got)
	}
}

// A bundle the platform does not accept, a bad name or version, and a link
// on the way write nothing; control: the same call with a good bundle at a
// real directory.
func TestWriteBundle_Refusals(t *testing.T) {
	a, _, s := fnAgent(t)
	s.UID, s.GID = os.Getuid(), os.Getgid()
	noSum := append([]byte(svccfg.BundleMagic), 0, 0, 0, 4, 0, 0, 1, 0)
	for name, c := range map[string]struct {
		slug string
		v    int64
		b    []byte
	}{
		"no checksum": {"hello", 1, noSum},
		"over cap":    {"hello", 1, make([]byte, svccfg.BundleCap(svccfg.RuntimeMemMB)+1)},
		"bad name":    {"../x", 1, testBundle("x")},
		"version 0":   {"hello", 0, testBundle("x")},
	} {
		if err := a.WriteBundle(s, c.slug, c.v, c.b); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	s.Functions.MemMB = 128 // the cap follows the runtime's memory
	if err := a.WriteBundle(s, "hello", 1, testBundle(string(make([]byte, 2<<20)))); !errors.Is(err, svccfg.ErrBundle) {
		t.Errorf("over the cap of a 128 MiB runtime: %v", err)
	}
	s.Functions.MemMB = 0
	if _, err := os.Stat(filepath.Join(a.fnDir(s.Ref), "hello")); err == nil {
		t.Error("a refused bundle made its directory")
	}
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(a.fnDir(s.Ref), "hello")); err != nil {
		t.Fatal(err)
	}
	if err := a.WriteBundle(s, "hello", 1, testBundle("x")); err == nil {
		t.Error("written through a link")
	}
	if got := versions(t, elsewhere); len(got) != 0 {
		t.Errorf("behind the link: %v", got)
	}
	if err := os.Remove(filepath.Join(a.fnDir(s.Ref), "hello")); err != nil {
		t.Fatal(err)
	}
	if err := a.WriteBundle(s, "hello", 1, testBundle("x")); err != nil {
		t.Fatalf("control: %v", err)
	}
	if err := a.RemoveBundles(s, "hello"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(a.fnDir(s.Ref), "hello")); err == nil {
		t.Error("RemoveBundles left the function")
	}
	if err := a.RemoveBundles(s, ".."); err == nil {
		t.Error("RemoveBundles took a dot segment")
	}
}

// The rendered keys are current after a render, not after the service token
// or a verification key changes, nor without the file; the generation and
// the project's own variables do not count.
func TestFunctionKeysCurrent(t *testing.T) {
	a, _, s := fnAgent(t)
	s.UID, s.GID = os.Getuid(), os.Getgid()
	var key secrets.KEK
	t.Cleanup(swap(&loadKEK, func(string) (secrets.KEK, error) { return key, nil }))
	s.Keys = prKeys(t)
	s.Functions.Env = map[string]string{"SUPABASE_ANON_KEY": "anon", "SUPABASE_SERVICE_ROLE_KEY": "old", "MY_VAR": "1"}
	if cur, err := a.FunctionKeysCurrent(s); cur || err != nil {
		t.Fatalf("no file: %v %v", cur, err)
	}
	if err := a.renderFunctions(s); err != nil {
		t.Fatal(err)
	}
	if cur, err := a.FunctionKeysCurrent(s); !cur || err != nil {
		t.Fatalf("after the render: %v %v", cur, err)
	}
	s2 := s
	f := *s.Functions
	f.EnvGen, f.Env = 9, map[string]string{"SUPABASE_ANON_KEY": "anon", "SUPABASE_SERVICE_ROLE_KEY": "old", "MY_VAR": "2"}
	s2.Functions = &f
	if cur, _ := a.FunctionKeysCurrent(s2); !cur {
		t.Error("the generation or a variable counted")
	}
	f.Env = map[string]string{"SUPABASE_ANON_KEY": "anon", "SUPABASE_SERVICE_ROLE_KEY": "new"}
	if cur, _ := a.FunctionKeysCurrent(s2); cur {
		t.Error("a new service token is current")
	}
	f.Env = s.Functions.Env
	s2.Keys = s.Keys[:len(s.Keys)-1]
	if cur, _ := a.FunctionKeysCurrent(s2); cur {
		t.Error("a changed key set is current")
	}
}
