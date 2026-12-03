package fleet

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// lowOrderKeys: X25519 u-coordinates of small order (and their non-canonical
// twins), each with the high bit clear and set.
func lowOrderKeys(t testing.TB) [][32]byte {
	var out [][32]byte
	for _, s := range []string{
		strings.Repeat("00", 32),
		"01" + strings.Repeat("00", 31),
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ec" + strings.Repeat("ff", 30) + "7f", // p-1
		"ed" + strings.Repeat("ff", 30) + "7f", // p
		"ee" + strings.Repeat("ff", 30) + "7f", // p+1
	} {
		var k [32]byte
		if _, err := hex.Decode(k[:], []byte(s)); err != nil {
			t.Fatal(err)
		}
		out = append(out, k)
		k[31] |= 0x80
		out = append(out, k)
	}
	return out
}

// byteMutants: every single-byte change by four masks, and every truncation.
func byteMutants(good []byte, fn func(desc string, b []byte)) {
	for i := range good {
		for _, m := range []byte{0x01, 0x20, 0x80, 0xff} {
			b := bytes.Clone(good)
			b[i] ^= m
			fn("flip", b)
		}
	}
	for n := 0; n < len(good); n++ {
		fn("truncate", bytes.Clone(good[:n]))
	}
}

func TestBundle_EveryFlipAndTruncationRefused(t *testing.T) {
	k := bundleTestKey(t)
	good := bundleSeal(t, bundleTestHeader(), []byte("the carried rows"), k)
	if _, _, err := OpenBundle(good, bundleSrcPub(), k); err != nil {
		t.Fatalf("control: %v", err)
	}
	n := 0
	byteMutants(good, func(desc string, b []byte) {
		n++
		if _, _, err := OpenBundle(b, bundleSrcPub(), k); err == nil {
			t.Errorf("%s: a changed bundle opened (%d bytes)", desc, len(b))
		}
		HeaderOf(b) // must not panic
	})
	// Appended bytes too.
	for _, tail := range [][]byte{{0}, []byte("\n"), make([]byte, 64)} {
		if _, _, err := OpenBundle(append(bytes.Clone(good), tail...), bundleSrcPub(), k); err == nil {
			t.Errorf("appended %d bytes: opened", len(tail))
		}
	}
	if n == 0 {
		t.Fatal("no mutants")
	}
}

func TestOffer_EveryFlipAndTruncationRefused(t *testing.T) {
	k := bundleTestKey(t)
	pub := bundleOtherKey.Public().(ed25519.PublicKey)
	good := mustOffer(t, bundleOtherKey, bundleTestOffer(k))
	if _, err := VerifyOffer(good, pub); err != nil {
		t.Fatalf("control: %v", err)
	}
	byteMutants(good, func(desc string, b []byte) {
		if _, err := VerifyOffer(b, pub); !errors.Is(err, ErrOffer) {
			t.Errorf("%s: %v", desc, err)
		}
	})
	for _, tail := range []string{"\n", "x", "\r\n"} {
		if _, err := VerifyOffer(append(bytes.Clone(good), tail...), pub); err == nil {
			t.Errorf("appended %q: verified", tail)
		}
	}
	// CRLF in place of LF, re-signed: refused.
	crlf := bytes.ReplaceAll(good[:bytes.LastIndex(good, []byte("sig "))], []byte("\n"), []byte("\r\n"))
	crlf = append(crlf, "sig "+hex.EncodeToString(ed25519.Sign(bundleOtherKey, crlf))+"\n"...)
	if _, err := VerifyOffer(crlf, pub); err == nil {
		t.Error("CRLF offer verified")
	}
}

// rawSignedOffer signs raw offer lines as SignOffer would, without its checks.
func rawSignedOffer(t testing.TB, o Offer) []byte {
	ls := offerLines(o)
	for i := range ls {
		ls[i].ok = true
	}
	b, err := sealLines(offerMagic, ls)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, "sig "+hex.EncodeToString(ed25519.Sign(bundleOtherKey, b))+"\n"...)
}

func TestLowOrderKeys_BothSides(t *testing.T) {
	k := bundleTestKey(t)
	pub := bundleOtherKey.Public().(ed25519.PublicKey)
	h := bundleTestHeader()
	// Control: the signed raw path accepts a good key.
	if _, err := VerifyOffer(rawSignedOffer(t, bundleTestOffer(k)), pub); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, lo := range lowOrderKeys(t) {
		o := bundleTestOffer(k)
		o.Key = lo
		if _, err := SignOffer(bundleOtherKey, o); !errors.Is(err, ErrOffer) {
			t.Errorf("SignOffer %x: %v", lo, err)
		}
		if _, err := VerifyOffer(rawSignedOffer(t, o), pub); !errors.Is(err, ErrOffer) {
			t.Errorf("VerifyOffer %x: %v", lo, err)
		}
		if _, err := SealBundle(bundleSrcKey, h, []byte("x"), lo); err == nil {
			t.Errorf("SealBundle to %x: sealed", lo)
		}
		// A signed bundle carrying a low-order ephemeral key.
		hb, err := encodeBundleHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		b := append(bytes.Clone(hb), lo[:]...)
		b = append(b, make([]byte, 32)...)
		b = append(b, ed25519.Sign(bundleSrcKey, b)...)
		if _, _, err := OpenBundle(b, bundleSrcPub(), k); err == nil {
			t.Errorf("OpenBundle with ephemeral %x: opened", lo)
		}
	}
	// An import key on another curve.
	p256, _ := ecdh.P256().GenerateKey(rand.Reader)
	good := bundleSeal(t, h, []byte("x"), k)
	if _, _, err := OpenBundle(good, bundleSrcPub(), p256); !errors.Is(err, ErrBundleKey) {
		t.Errorf("P-256 key: %v", err)
	}
	// Bad Ed25519 key lengths do not panic.
	if _, _, err := OpenBundle(good, bundleSrcPub()[:31], k); err == nil {
		t.Error("short src key")
	}
	if _, err := VerifyOffer(mustOffer(t, bundleOtherKey, bundleTestOffer(k)), nil); err == nil {
		t.Error("nil node key")
	}
	if _, err := SealBundle(bundleSrcKey[:63], h, nil, bundlePub(k)); err == nil {
		t.Error("short private key sealed")
	}
	if _, err := SignOffer(nil, bundleTestOffer(k)); err == nil {
		t.Error("nil private key signed")
	}
}

// What the bundle binds across moves: another move's import key or source is
// refused here; another move's header under the same key and source opens, and
// its fields are the caller's to compare (reported as an obligation).
func TestBundle_CrossMove(t *testing.T) {
	kA, kB := bundleTestKey(t), bundleTestKey(t)
	hA := bundleTestHeader()
	bA := bundleSeal(t, hA, []byte("A"), kA)
	if _, _, err := OpenBundle(bA, bundleSrcPub(), kB); !errors.Is(err, ErrBundleKey) {
		t.Errorf("A's bundle with B's key: %v", err)
	}
	if _, _, err := OpenBundle(bA, bundleOtherKey.Public().(ed25519.PublicKey), kA); !errors.Is(err, ErrBundleSignature) {
		t.Errorf("A's bundle against B's source: %v", err)
	}
	// Splice: A's header over B's ephemeral and ciphertext (both sealed to kA), re-signed.
	hB := hA
	hB.Epoch++
	bB := bundleSeal(t, hB, []byte("B"), kA)
	hbA, _ := encodeBundleHeader(hA)
	hbB, _ := encodeBundleHeader(hB)
	splice := append(bytes.Clone(hbA), bB[len(hbB):len(bB)-ed25519.SignatureSize]...)
	splice = bundleResign(append(splice, make([]byte, ed25519.SignatureSize)...))
	if _, _, err := OpenBundle(splice, bundleSrcPub(), kA); !errors.Is(err, ErrBundleKey) {
		t.Errorf("A's header over B's ciphertext: %v", err)
	}
	// Each header field, changed and re-signed by the true source: the AEAD refuses.
	for name, mut := range map[string]func(*BundleHeader){
		"fleet":  func(h *BundleHeader) { h.Fleet = "other" },
		"ref":    func(h *BundleHeader) { h.Ref = strings.Repeat("z", 20) },
		"epoch":  func(h *BundleHeader) { h.Epoch++ },
		"source": func(h *BundleHeader) { h.Source = "c" },
		"target": func(h *BundleHeader) { h.Target = "c" },
		"record": func(h *BundleHeader) { h.Record[0] ^= 1 },
		"rows":   func(h *BundleHeader) { h.RecordRows++ },
		"lsn":    func(h *BundleHeader) { h.LSN = "0/1" },
	} {
		h2 := hA
		mut(&h2)
		hb2, err := encodeBundleHeader(h2)
		if err != nil {
			t.Fatal(name, err)
		}
		b := append(bytes.Clone(hb2), bA[len(hbA):len(bA)-ed25519.SignatureSize]...)
		b = bundleResign(append(b, make([]byte, ed25519.SignatureSize)...))
		if _, _, err := OpenBundle(b, bundleSrcPub(), kA); !errors.Is(err, ErrBundleKey) {
			t.Errorf("%s changed, re-signed: %v", name, err)
		}
	}
	// Obligation of the caller: a whole other move's bundle, honestly sealed to
	// the same import key, opens; only a header compare refuses it.
	h, _, err := OpenBundle(bB, bundleSrcPub(), kA)
	if err != nil || h.Epoch != hA.Epoch+1 {
		t.Errorf("B's bundle opens with its own header: %+v, %v", h, err)
	}
}

func TestOffer_CrossMoveIsCallers(t *testing.T) {
	k := bundleTestKey(t)
	pub := bundleOtherKey.Public().(ed25519.PublicKey)
	oA := bundleTestOffer(k)
	oB := oA
	oB.Ref, oB.Epoch = strings.Repeat("y", 20), 9
	bB := mustOffer(t, bundleOtherKey, oB)
	// VerifyOffer reads B's fields faithfully; the caller must compare them with A's.
	got, err := VerifyOffer(bB, pub)
	if err != nil || got != oB || got == oA {
		t.Errorf("B's offer: %+v, %v", got, err)
	}
	// Another target's offer is refused by the key.
	if _, err := VerifyOffer(mustOffer(t, bundleSrcKey, oA), pub); !errors.Is(err, ErrOffer) {
		t.Errorf("another node's offer: %v", err)
	}
}

func TestBundle_SizeBounds(t *testing.T) {
	k := bundleTestKey(t)
	h := bundleTestHeader()
	hb, _ := encodeBundleHeader(h)
	room := MaxBundle - len(hb) - ephSize - 16 - ed25519.SignatureSize
	for _, c := range []struct {
		n  int
		ok bool
	}{{room - 1, true}, {room, true}, {room + 1, false}} {
		b, err := SealBundle(bundleSrcKey, h, make([]byte, c.n), bundlePub(k))
		if c.ok != (err == nil) {
			t.Errorf("seal body %d: %v", c.n-room, err)
			continue
		}
		if !c.ok {
			if !errors.Is(err, ErrBundleTooLarge) {
				t.Errorf("seal over: %v", err)
			}
			continue
		}
		if _, gb, err := OpenBundle(b, bundleSrcPub(), k); err != nil || len(gb) != c.n {
			t.Errorf("open body %d: %v", c.n-room, err)
		}
		if c.n == room {
			// One byte over, re-signed by the true source: refused as too large.
			over := bundleResign(append(bytes.Clone(b), 0))
			if _, _, err := OpenBundle(over, bundleSrcPub(), k); !errors.Is(err, ErrBundleTooLarge) {
				t.Errorf("open over: %v", err)
			}
			if _, err := HeaderOf(over); !errors.Is(err, ErrBundleTooLarge) {
				t.Errorf("HeaderOf over: %v", err)
			}
		}
	}
	// Each named field at the longest its rule admits seals and opens; one
	// byte more is refused.
	h2 := h
	h2.Stanza = "s" + strings.Repeat("x", 62)
	h2.Set = "20261203-120000F_20261204-010203D"
	h2.Issuer = strings.Repeat("x y", 85)
	b, err := SealBundle(bundleSrcKey, h2, []byte("x"), bundlePub(k))
	if err != nil {
		t.Fatalf("longest fields: %v", err)
	}
	if got, _, err := OpenBundle(b, bundleSrcPub(), k); err != nil || got != h2 {
		t.Errorf("longest fields open: %v", err)
	}
	for name, mut := range map[string]func(*BundleHeader){
		"stanza one byte over":   func(h *BundleHeader) { h.Stanza += "x" },
		"set one byte over":      func(h *BundleHeader) { h.Set += "x" },
		"issuer one byte over":   func(h *BundleHeader) { h.Issuer += "x" },
		"segment one byte over":  func(h *BundleHeader) { h.Segment += "0" }, // a segment has one length
		"segment one byte short": func(h *BundleHeader) { h.Segment = h.Segment[1:] },
	} {
		h3 := h2
		mut(&h3)
		if _, err := SealBundle(bundleSrcKey, h3, nil, bundlePub(k)); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
	// RecordRows at, one under, one over the bound.
	for n, ok := range map[int]bool{MaxRecordRows - 1: true, MaxRecordRows: true, MaxRecordRows + 1: false, -1: false, 0: true} {
		h3 := h
		h3.RecordRows = n
		if _, err := SealBundle(bundleSrcKey, h3, nil, bundlePub(k)); ok != (err == nil) {
			t.Errorf("record rows %d: %v", n, err)
		}
	}
	// A header naming rows over the bound, signed raw: refused on read.
	h4 := h
	h4.RecordRows = MaxRecordRows + 1
	ls := bundleHeaderLines(h4)
	for i := range ls {
		ls[i].ok = true
	}
	raw, _ := sealLines(bundleMagic, ls)
	raw = append(raw, '\n')
	if _, err := HeaderOf(append(raw, make([]byte, 200)...)); !errors.Is(err, ErrBundleMalformed) {
		t.Errorf("raw rows over bound: %v", err)
	}
	// Formats: 0 malformed, 1 read, 2 newer, a huge one newer, a non-number malformed.
	good := bundleSeal(t, h, nil, k)
	for f, want := range map[string]error{"0": ErrBundleMalformed, "1": nil, "2": ErrBundleFormat,
		"1073741824": ErrBundleFormat, "1073741825": ErrBundleMalformed, "01": ErrBundleMalformed, "-1": ErrBundleMalformed} {
		b := bytes.Replace(good, []byte("\nformat 1\n"), []byte("\nformat "+f+"\n"), 1)
		if _, err := HeaderOf(b); !errors.Is(err, want) && !(want == nil && err == nil) {
			t.Errorf("format %s: %v, want %v", f, err, want)
		}
	}
}

func TestBundle_Concurrent(t *testing.T) {
	k := bundleTestKey(t)
	pub := bundleOtherKey.Public().(ed25519.PublicKey)
	good := bundleSeal(t, bundleTestHeader(), []byte("x"), k)
	offer := mustOffer(t, bundleOtherKey, bundleTestOffer(k))
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				if _, _, err := OpenBundle(good, bundleSrcPub(), k); err != nil {
					t.Error(err)
				}
				if _, err := VerifyOffer(offer, pub); err != nil {
					t.Error(err)
				}
				if _, err := SealBundle(bundleSrcKey, bundleTestHeader(), []byte("y"), bundlePub(k)); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
}

// The seal's construction is fixed: an independent derivation (salt = SHA-256 of
// the header's bytes; info = the label, ref, epoch, source, target, NUL-joined
// as built, then a NUL and the ephemeral and import public keys as written;
// AES-256-GCM, zero nonce, the header as additional data) opens it.
func TestBundle_SpecConstruction(t *testing.T) {
	k := bundleTestKey(t)
	h := bundleTestHeader()
	body := []byte("the carried rows")
	b := bundleSeal(t, h, body, k)
	hb, _ := encodeBundleHeader(h)
	if !bytes.HasPrefix(b, hb) {
		t.Fatal("the bundle does not start with its header")
	}
	eph, err := ecdh.X25519().NewPublicKey(b[len(hb) : len(hb)+32])
	if err != nil {
		t.Fatal(err)
	}
	secret, err := k.ECDH(eph)
	if err != nil {
		t.Fatal(err)
	}
	salt := sha256.Sum256(hb)
	info := strings.Join([]string{"supapace-fleet-bundle 1", h.Ref, strconv.FormatUint(h.Epoch, 10), h.Source, h.Target}, "\x00") +
		"\x00" + string(b[len(hb):len(hb)+32]) + string(k.PublicKey().Bytes())
	key, err := hkdf.Key(sha256.New, secret, salt[:], info, 32)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(c)
	got, err := g.Open(nil, make([]byte, 12), b[len(hb)+32:len(b)-ed25519.SignatureSize], hb)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("independent open: %q, %v", got, err)
	}
	if !ed25519.Verify(bundleSrcPub(), b[:len(b)-ed25519.SignatureSize], b[len(b)-ed25519.SignatureSize:]) {
		t.Fatal("the signature is not over every byte before it")
	}
}

// A bundle the source signed but too short to hold a key and a tag is refused,
// never a panic.
func TestBundle_SignedShort(t *testing.T) {
	k := bundleTestKey(t)
	hb, _ := encodeBundleHeader(bundleTestHeader())
	for n := 0; n < ephSize+16; n++ {
		b := append(bytes.Clone(hb), make([]byte, n)...)
		b = append(b, ed25519.Sign(bundleSrcKey, b)...)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%d bytes after the header: panic %v", n, r)
				}
			}()
			if _, _, err := OpenBundle(b, bundleSrcPub(), k); err == nil {
				t.Errorf("%d bytes after the header: opened", n)
			}
		}()
	}
}
