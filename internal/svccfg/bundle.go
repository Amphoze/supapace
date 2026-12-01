package svccfg

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// A function bundle is an eszip archive as the pinned runtime's `bundle
// --checksum sha256` writes it: the 8-byte magic, then its options header —
// a big-endian 32-bit length, that many bytes of (option, value) pairs, and
// the SHA-256 of those bytes. Option 0 is the module checksum (1: SHA-256),
// option 1 the checksum's size (32). The runtime verifies each module's
// checksum only when the header declares one; a bundle without one would run
// a changed byte, so it is refused. Nothing after the header is read: the
// bundle is the tenant's own code.
const (
	BundleMagic      = "ESZIP2.3"
	bundleMaxOptions = 64
	optChecksum      = 0
	optChecksumSize  = 1
	checksumSHA256   = 1
)

// ErrBundle is a bundle the platform does not accept.
var ErrBundle = errors.New("bundle refused")

// BundleCap is the largest bundle accepted for a runtime of memMB MiB: the
// runtime's main reads a whole bundle for every request it serves, 32 at a
// time, so 32 of them take at most half the container's memory — and never
// more than BundleMaxBytes.
func BundleCap(memMB int) int {
	return min(BundleMaxBytes, memMB<<20/64)
}

// CheckBundle refuses b unless it is an eszip of the runtime's version whose
// options header declares SHA-256 module checksums, at most capBytes long.
func CheckBundle(b []byte, capBytes int) error {
	const head = len(BundleMagic) + 4
	switch {
	case len(b) > capBytes:
		return fmt.Errorf("%w: %d bytes, at most %d", ErrBundle, len(b), capBytes)
	case len(b) < head || !bytes.Equal(b[:len(BundleMagic)], []byte(BundleMagic)):
		return fmt.Errorf("%w: not an eszip bundle (it must begin with %s)", ErrBundle, BundleMagic)
	}
	n := binary.BigEndian.Uint32(b[len(BundleMagic):head])
	if n == 0 || n > bundleMaxOptions || n%2 != 0 || uint64(len(b)) < uint64(head)+uint64(n) {
		return fmt.Errorf("%w: unreadable options header", ErrBundle)
	}
	opts := b[head : head+int(n)]
	seen := map[byte]byte{}
	for i := 0; i < len(opts); i += 2 {
		if _, dup := seen[opts[i]]; dup {
			return fmt.Errorf("%w: option %d given twice", ErrBundle, opts[i])
		}
		seen[opts[i]] = opts[i+1]
	}
	if seen[optChecksum] != checksumSHA256 {
		return fmt.Errorf("%w: the bundle carries no SHA-256 module checksums (bundle it with --checksum sha256)", ErrBundle)
	}
	if size, ok := seen[optChecksumSize]; ok && size != sha256.Size {
		return fmt.Errorf("%w: module checksums of %d bytes", ErrBundle, size)
	}
	end := head + int(n)
	if sum := sha256.Sum256(opts); len(b) < end+sha256.Size || !bytes.Equal(sum[:], b[end:end+sha256.Size]) {
		return fmt.Errorf("%w: unreadable options header", ErrBundle)
	}
	return nil
}
