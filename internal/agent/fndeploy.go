package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/Amphoze/supapace/internal/svccfg"
)

// The files of a deploy: a function's bundle, version by version, under
// <project>/functions/<slug>/<version>/bundle.eszip (0400 at the project's
// uid in 0700 directories). The runtime keys its worker pool by the version,
// so a version's directory is never rewritten: a new bundle is a new version.

// WriteBundle installs b as the given version of s's function slug: b is
// checked again (svccfg.CheckBundle at the cap of s's runtime), written into
// a fresh directory and that directory renamed to the version's. The caller
// gives a version no stored version and no manifest names: a directory of
// that version already there is an interrupted deploy's and is replaced.
// Versions older than the one before are removed: only the manifest's
// current version and the one it named before can still be read by a
// request.
func (a *Agent) WriteBundle(s Spec, slug string, version int64, b []byte) error {
	if err := a.fnSpec(s); err != nil {
		return err
	}
	if !fnSlugRE.MatchString(slug) || version < 1 {
		return fmt.Errorf("agent: function %q version %d", slug, version)
	}
	memMB := svccfg.RuntimeMemMB
	if s.Functions.MemMB > 0 {
		memMB = s.Functions.MemMB
	}
	if err := svccfg.CheckBundle(b, svccfg.BundleCap(memMB)); err != nil {
		return err
	}
	slugDir := filepath.Join(a.fnDir(s.Ref), slug)
	for _, d := range []string{a.fnDir(s.Ref), slugDir} {
		if err := projectSubdir(d, s); err != nil {
			return err
		}
	}
	v := strconv.FormatInt(version, 10)
	final, tmp := filepath.Join(slugDir, v), filepath.Join(slugDir, "."+v+".tmp")
	for _, d := range []string{final, tmp} {
		if err := os.RemoveAll(d); err != nil {
			return err
		}
	}
	if err := projectSubdir(tmp, s); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(tmp, "bundle.eszip"), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o400)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chown(s.UID, s.GID)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, final)
	}
	if err != nil {
		os.RemoveAll(tmp)
		return err
	}
	ents, err := os.ReadDir(slugDir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if n, err := strconv.ParseInt(e.Name(), 10, 64); err == nil && n < version-1 {
			if err := os.RemoveAll(filepath.Join(slugDir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// RemoveBundles removes every version of s's function slug from disk.
func (a *Agent) RemoveBundles(s Spec, slug string) error {
	if err := checkRef(s.Ref); err != nil {
		return err
	}
	if !fnSlugRE.MatchString(slug) {
		return fmt.Errorf("agent: function %q", slug)
	}
	return os.RemoveAll(filepath.Join(a.fnDir(s.Ref), slug))
}

// RenderFunctionFiles writes s's manifest, environment and header secret
// again (renderFunctions); the runtime reads them at its next request and
// restarts nothing.
func (a *Agent) RenderFunctionFiles(s Spec) error {
	if err := a.fnSpec(s); err != nil {
		return err
	}
	return a.renderFunctions(s)
}

// projectSubdir makes dir a 0700 directory of s's uid: an existing entry
// must be a directory (never a link) of that uid or of root.
func projectSubdir(dir string, s Spec) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || st == nil || (st.Uid != 0 && int(st.Uid) != s.UID) {
		return fmt.Errorf("agent: %s is not a directory of the project", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	return chown(dir, s.UID, s.GID)
}

// FunctionKeysCurrent reports whether s's rendered environment carries the
// tokens and verification keys s has: false after a key rotation until the
// files are rendered again (at a new generation), and when the file cannot
// be read. Only those two parts are compared, never the generation or the
// project's own variables.
func (a *Agent) FunctionKeysCurrent(s Spec) (bool, error) {
	if err := a.fnSpec(s); err != nil {
		return false, err
	}
	key, err := a.fnKey()
	if err != nil {
		return false, err
	}
	files, err := a.fnFiles(s, key)
	if err != nil {
		return false, err
	}
	var want, have fnEnv
	if err := json.Unmarshal(files[0].data, &want); err != nil {
		return false, err
	}
	b, err := os.ReadFile(filepath.Join(a.fnRenderDir(s.Ref), fnEnvFile))
	if err != nil || json.Unmarshal(b, &have) != nil {
		return false, nil
	}
	for _, k := range fnPlatformVars {
		if have.Vars[k] != want.Vars[k] {
			return false, nil
		}
	}
	return bytes.Equal(have.JWKS, want.JWKS), nil
}
