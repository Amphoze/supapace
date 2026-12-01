// Package release checks an unpacked release tree (make dist) against the
// SHA256SUMS file at its top. Until that check has passed, everything in the
// tree is untrusted input: the list is read with a bound, every name in it is
// checked before it is used as a path, and the tree is walked without
// following a link and without opening anything that is not a regular file.
package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

const (
	// SumsFile is the list at the top of a release: one line per other file,
	// "<sha256 hex>  <name>", as sha256sum writes it.
	SumsFile     = "SHA256SUMS"
	maxSumsBytes = 64 << 10 // the largest list read
	maxFiles     = 256      // the most entries a list may hold
	maxName      = 128      // the longest name, in bytes
)

var (
	lineRE = regexp.MustCompile(`^([0-9a-f]{64})  (.+)$`)
	// A name is relative, has no empty segment and no segment that starts with
	// anything but a letter or digit (so no "." or ".."), and holds no byte
	// outside this set.
	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*(/[A-Za-z0-9][A-Za-z0-9._+-]*)*$`)
)

// Check verifies the release tree at dir: SHA256SUMS lists every regular
// file of the tree but itself, each exactly once and with its digest, and the
// tree holds nothing else — no other file, no directory that holds no listed
// file, no link, device, FIFO or socket. The structure is checked in full
// before any listed file is read. It returns the listed names, in the list's
// order. The first fault found is the error, naming the file.
func Check(dir string) ([]string, error) {
	sums, names, err := readSums(dir)
	if err != nil {
		return nil, err
	}
	dirs := map[string]bool{}
	for _, n := range names {
		for d := path.Dir(n); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	seen := map[string]bool{}
	if err := walk(dir, "", sums, dirs, seen); err != nil {
		return nil, err
	}
	for _, n := range names {
		if !seen[n] {
			return nil, fmt.Errorf("release: %q is listed in %s but missing", n, SumsFile)
		}
	}
	for _, n := range names {
		if err := checkDigest(filepath.Join(dir, filepath.FromSlash(n)), n, sums[n]); err != nil {
			return nil, err
		}
	}
	return names, nil
}

// readSums reads and parses dir/SHA256SUMS: a regular file of at most
// maxSumsBytes, at most maxFiles lines, each ending in a newline.
func readSums(dir string) (map[string]string, []string, error) {
	p := filepath.Join(dir, SumsFile)
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, nil, fmt.Errorf("release: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("release: %s is not a regular file", SumsFile)
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("release: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSumsBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("release: %w", err)
	}
	if len(b) > maxSumsBytes {
		return nil, nil, fmt.Errorf("release: %s is larger than %d bytes", SumsFile, maxSumsBytes)
	}
	if len(b) == 0 {
		return nil, nil, fmt.Errorf("release: %s has no entries", SumsFile)
	}
	if b[len(b)-1] != '\n' {
		return nil, nil, fmt.Errorf("release: %s does not end in a newline", SumsFile)
	}
	lines := bytes.Split(b[:len(b)-1], []byte("\n"))
	if len(lines) > maxFiles {
		return nil, nil, fmt.Errorf("release: %s has more than %d entries", SumsFile, maxFiles)
	}
	sums := map[string]string{}
	names := make([]string, 0, len(lines))
	for i, l := range lines {
		m := lineRE.FindSubmatch(l)
		if m == nil {
			return nil, nil, fmt.Errorf("release: %s line %d is not \"<sha256>  <name>\"", SumsFile, i+1)
		}
		n := string(m[2])
		if err := checkName(n); err != nil {
			return nil, nil, err
		}
		if _, dup := sums[n]; dup {
			return nil, nil, fmt.Errorf("release: %s lists %q twice", SumsFile, n)
		}
		sums[n] = string(m[1])
		names = append(names, n)
	}
	return sums, names, nil
}

func checkName(n string) error {
	switch {
	case len(n) > maxName:
		return fmt.Errorf("release: %s names a file longer than %d bytes", SumsFile, maxName)
	case strings.HasPrefix(n, "/"):
		return fmt.Errorf("release: %s names an absolute path %q", SumsFile, n)
	case n == ".." || strings.HasPrefix(n, "../") || strings.Contains(n, "/../") || strings.HasSuffix(n, "/.."):
		return fmt.Errorf("release: %s names a path with a parent segment %q", SumsFile, n)
	case !nameRE.MatchString(n):
		return fmt.Errorf("release: %s names %q, not a plain relative name", SumsFile, n)
	case n == SumsFile:
		return fmt.Errorf("release: %s lists %q", SumsFile, n)
	}
	return nil
}

// walk visits the directory dir/rel, a few entries at a time, and refuses
// the first entry that is neither a listed file nor a directory on the way
// to one: a directory of any size is read only up to its first stray entry.
func walk(dir, rel string, sums map[string]string, dirs, seen map[string]bool) error {
	f, err := os.Open(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		return fmt.Errorf("release: %w", err)
	}
	defer f.Close()
	for {
		ents, err := f.ReadDir(64)
		for _, e := range ents {
			n := path.Join(rel, e.Name())
			switch t := e.Type(); {
			case t.IsDir() && dirs[n]:
				if err := walk(dir, n, sums, dirs, seen); err != nil {
					return err
				}
			case t.IsRegular() && (sums[n] != "" || n == SumsFile):
				seen[n] = true
			case t.IsDir() || t.IsRegular():
				return fmt.Errorf("release: %q is not listed in %s", n, SumsFile)
			default:
				return fmt.Errorf("release: %q is not a regular file or directory (%v)", n, t)
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("release: %w", err)
		}
	}
}

// checkDigest hashes the file at p, opened without following a link and
// required to be a regular file once open.
func checkDigest(p, name, want string) error {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("release: %w", err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("release: %q is not a regular file", name)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("release: %q: %w", name, err)
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return fmt.Errorf("release: %q does not match its digest in %s", name, SumsFile)
	}
	return nil
}
