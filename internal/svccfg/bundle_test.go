package svccfg

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

// bundle is an eszip head with the given options and their digest, then a
// body: what the runtime's bundle command writes, up to the modules.
func bundle(opts ...byte) []byte {
	sum := sha256.Sum256(opts)
	b := append([]byte(BundleMagic), 0, 0, 0, byte(len(opts)))
	b = append(append(b, opts...), sum[:]...)
	return append(b, "modules"...)
}

func TestBundle_RefusedOverCapWithoutMagicOrWithoutChecksums(t *testing.T) {
	good := bundle(0, 1, 1, 32)
	if err := CheckBundle(good, len(good)); err != nil {
		t.Fatalf("control: a bundle with SHA-256 module checksums: %v", err)
	}
	if err := CheckBundle(bundle(1, 32, 0, 1), 1<<20); err != nil {
		t.Fatalf("control: options in another order: %v", err)
	}
	many := []byte{0, 1, 1, 32}
	for id := byte(2); len(many) <= bundleMaxOptions; id++ {
		many = append(many, id, 0)
	}
	wrongDigest := bundle(0, 1, 1, 32)
	wrongDigest[len(BundleMagic)+4+4] ^= 1
	noDigest := bundle(0, 1, 1, 32)[:len(BundleMagic)+4+4+31]
	for name, c := range map[string]struct {
		b    []byte
		want string
	}{
		"over the cap":        {good, "at most"},
		"no magic":            {append([]byte("ESZIP2.2"), good[8:]...), "not an eszip"},
		"empty":               {nil, "not an eszip"},
		"magic alone":         {[]byte(BundleMagic), "not an eszip"},
		"no checksum":         {bundle(0, 0, 1, 0), "no SHA-256 module checksums"},
		"xxhash checksum":     {bundle(0, 2, 1, 8), "no SHA-256"},
		"sha256 of 8 bytes":   {bundle(0, 1, 1, 8), "checksums of 8 bytes"},
		"checksum option off": {bundle(1, 32), "no SHA-256"},
		"repeated option":     {bundle(0, 1, 0, 0), "given twice"},
		"odd options":         {append(append([]byte(BundleMagic), 0, 0, 0, 3), 0, 1, 1), "options header"},
		"options past end":    {append([]byte(BundleMagic), 0, 0, 0, 8, 0, 1), "options header"},
		"huge options":        {append([]byte(BundleMagic), 0xff, 0, 0, 0), "options header"},
		"wrong digest":        {wrongDigest, "options header"},
		"cut digest":          {noDigest, "options header"},
		"too many options":    {bundle(many...), "options header"},
	} {
		capBytes := 1 << 20
		if name == "over the cap" {
			capBytes = len(good) - 1
		}
		err := CheckBundle(c.b, capBytes)
		if !errors.Is(err, ErrBundle) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// 32 bundles at the cap take at most half the runtime's memory.
func TestBundleCap_HalfTheRuntimeFor32(t *testing.T) {
	for _, c := range []struct{ mem, want int }{{512, 8 << 20}, {128, 2 << 20}, {4096, BundleMaxBytes}} {
		if got := BundleCap(c.mem); got != c.want || 32*got > c.mem<<20/2 {
			t.Errorf("BundleCap(%d) = %d, want %d", c.mem, got, c.want)
		}
	}
}
