package agent

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestRenderedDigests_AnIncludeEntryNotRenderedDiffers: the include directory
// holds the rendered files and nothing else (a render removes every other
// entry), so an entry no render names — a file added by hand, which the
// server reads at its next reload — is a difference on the disk's side,
// whatever it is; it is never opened.
func TestRenderedDigests_AnIncludeEntryNotRenderedDiffers(t *testing.T) {
	a, _, s := rdEnsured(t)
	confD := filepath.Join(a.p.RenderDir(s.Ref), "conf.d")
	invWrite(t, filepath.Join(confD, "zzzz-by-hand.conf"), []byte("fsync = off\n"))
	if err := os.Symlink("/etc/passwd", filepath.Join(confD, "link.conf")); err != nil {
		t.Fatal(err)
	}
	want, have := rdDigests(t, a, s)
	if d := rdDiffer(want, have); !slices.Equal(d, []string{"conf.d/link.conf", "conf.d/zzzz-by-hand.conf"}) {
		t.Errorf("differ: %q, want the two entries no render names", d)
	}
	for _, k := range []string{"conf.d/link.conf", "conf.d/zzzz-by-hand.conf"} {
		if _, ok := want[k]; ok {
			t.Errorf("%s is on the render's side", k)
		}
	}
	// The next render removes both, and nothing differs again.
	if err := a.renderCluster(s); err != nil {
		t.Fatal(err)
	}
	if want, have := rdDigests(t, a, s); len(rdDiffer(want, have)) != 0 {
		t.Errorf("after a render: %q", rdDiffer(want, have))
	}
}

// TestRenderedDigests_IncludeEntriesOfEveryKindAreNamed: whatever an entry of
// the include directory is — a FIFO, a directory, a link to nothing, a link
// to a rendered file, a name of 255 bytes, a name with control bytes, a name
// that is a rendered file's elsewhere, a write's leftover — it is in have
// under conf.d/<name> with the value "not rendered", which is no digest and
// not empty; it is not opened, followed, removed or mistaken for the file of
// that name beside the directory.
func TestRenderedDigests_IncludeEntriesOfEveryKindAreNamed(t *testing.T) {
	a, _, s := rdEnsured(t)
	r := a.p.RenderDir(s.Ref)
	confD := filepath.Join(r, "conf.d")
	long := strings.Repeat("n", 251) + ".tmp"
	ctl := "a\x1b[31m\nb\tc.conf"
	put := map[string]func(p string) error{
		"fifo.conf":                 func(p string) error { return syscall.Mkfifo(p, 0o644) },
		"dir.conf":                  func(p string) error { return os.MkdirAll(filepath.Join(p, "deep"), 0o755) },
		"dangling.conf":             func(p string) error { return os.Symlink(filepath.Join(r, "nothing"), p) },
		"twin.conf":                 func(p string) error { return os.Symlink(filepath.Join(confD, "zz-supapace.conf"), p) },
		long:                        func(p string) error { return os.WriteFile(p, nil, 0o444) },
		ctl:                         func(p string) error { return os.WriteFile(p, nil, 0o444) },
		"passwd":                    func(p string) error { return os.WriteFile(p, []byte("x"), 0o444) },
		"pgsodium_root.key":         func(p string) error { return os.WriteFile(p, []byte("x"), 0o444) },
		"postgrest":                 func(p string) error { return os.Mkdir(p, 0o755) },
		".zz-supapace.conf.tmp-0af": func(p string) error { return os.WriteFile(p, []byte("half"), 0o600) },
	}
	var wantKeys []string
	for name, f := range put {
		if err := f(filepath.Join(confD, name)); err != nil {
			t.Fatal(err)
		}
		wantKeys = append(wantKeys, "conf.d/"+name)
	}
	slices.Sort(wantKeys)
	log := logWrites(t)
	type result struct {
		want, have map[string]string
		err        error
	}
	done := make(chan result, 1)
	go func() {
		want, have, err := a.RenderedDigests(context.Background(), s)
		done <- result{want, have, err}
	}()
	var res result
	select {
	case res = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the call blocked on an entry")
	}
	if res.err != nil {
		t.Fatal(res.err)
	}
	if d := rdDiffer(res.want, res.have); !slices.Equal(d, wantKeys) {
		t.Errorf("differ:\n%q\nwant:\n%q", d, wantKeys)
	}
	for _, k := range wantKeys {
		if v := res.have[k]; v != "not rendered" {
			t.Errorf("have[%q] = %q, want \"not rendered\"", k, v)
		}
		if v, ok := res.want[k]; ok {
			t.Errorf("want[%q] = %q: an entry no render names is on the render's side", k, v)
		}
	}
	// The files of those names beside the directory are judged as before.
	for _, k := range []string{"passwd", "pgsodium_root.key", "postgrest/postgrest.conf", "conf.d/zz-supapace.conf"} {
		if res.want[k] == "" || res.have[k] != res.want[k] {
			t.Errorf("%s: want %q, have %q", k, res.want[k], res.have[k])
		}
	}
	if w := log(); len(w) != 0 {
		t.Errorf("the call wrote %d files", len(w))
	}
	for name := range put {
		if _, err := os.Lstat(filepath.Join(confD, name)); err != nil {
			t.Errorf("the call removed an entry: %v", err)
		}
	}
}

// TestRenderedDigests_AnIncludeDirectoryThatIsNoneOrCannotBeListed: a file in
// the include directory's place, and a directory whose entries cannot be
// listed, are the call's error — never "nothing but the rendered files".
func TestRenderedDigests_AnIncludeDirectoryThatIsNoneOrCannotBeListed(t *testing.T) {
	t.Run("a file in its place", func(t *testing.T) {
		a, _, s := rdEnsured(t)
		confD := filepath.Join(a.p.RenderDir(s.Ref), "conf.d")
		if err := os.RemoveAll(confD); err != nil {
			t.Fatal(err)
		}
		invWrite(t, confD, nil)
		if _, _, err := a.RenderedDigests(context.Background(), s); err == nil {
			t.Error("no error")
		}
	})
	t.Run("entries cannot be listed", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root lists every directory")
		}
		a, _, s := rdEnsured(t)
		confD := filepath.Join(a.p.RenderDir(s.Ref), "conf.d")
		// Search without read: each rendered file opens, the listing does not.
		if err := os.Chmod(confD, 0o311); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(confD, 0o755) })
		if want, have, err := a.RenderedDigests(context.Background(), s); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("%v (differing %q); want the listing's error", err, rdDiffer(want, have))
		}
	})
}
