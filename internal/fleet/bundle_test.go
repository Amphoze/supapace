package fleet

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

var (
	bundleSrcKey   = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	bundleOtherKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
)

func bundleTestHeader() BundleHeader {
	return BundleHeader{Format: BundleFormat, Schema: 11, Fleet: fleetName, Ref: ref, Epoch: 3,
		Source: "a", Target: "b", Stanza: "p-" + ref, Timeline: 2, LSN: "0/3000060", Prev: "0/2FFFFE8",
		Segment: "000000020000000000000003", Set: "20261203-120000F", Image: "sha256:" + strings.Repeat("ab", 32),
		Arch: "amd64", Issuer: "", Record: Hash{1, 2, 3}, RecordRows: 42}
}

func bundleTestKey(t testing.TB) *ecdh.PrivateKey {
	k, err := NewImportKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func bundlePub(k *ecdh.PrivateKey) (p [32]byte) {
	copy(p[:], k.PublicKey().Bytes())
	return p
}

func bundleSeal(t testing.TB, h BundleHeader, body []byte, k *ecdh.PrivateKey) []byte {
	t.Helper()
	b, err := SealBundle(bundleSrcKey, h, body, bundlePub(k))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func bundleSrcPub() ed25519.PublicKey { return bundleSrcKey.Public().(ed25519.PublicKey) }

func TestBundle_RoundTrip(t *testing.T) {
	k := bundleTestKey(t)
	for _, h := range []BundleHeader{bundleTestHeader(), func() BundleHeader {
		h := bundleTestHeader()
		h.Issuer, h.RecordRows = "https://studio.example.test", MaxRecordRows
		return h
	}()} {
		body := []byte(`{"project":{"ref":"` + ref + `"},"dek":"secret"}`)
		b := bundleSeal(t, h, body, k)
		if bytes.Contains(b, []byte("secret")) {
			t.Fatal("the body is in clear")
		}
		got, err := HeaderOf(b)
		if err != nil || got != h {
			t.Fatalf("HeaderOf = %+v, %v", got, err)
		}
		gh, gb, err := OpenBundle(b, bundleSrcPub(), k)
		if err != nil || gh != h || !bytes.Equal(gb, body) {
			t.Fatalf("OpenBundle = %+v, %q, %v", gh, gb, err)
		}
	}
	// Two seals of one body differ: a fresh ephemeral key each.
	h := bundleTestHeader()
	if bytes.Equal(bundleSeal(t, h, []byte("x"), k), bundleSeal(t, h, []byte("x"), k)) {
		t.Fatal("two seals are equal")
	}
	// An empty body seals and opens.
	if _, gb, err := OpenBundle(bundleSeal(t, h, nil, k), bundleSrcPub(), k); err != nil || len(gb) != 0 {
		t.Fatalf("empty body: %q, %v", gb, err)
	}
}

// bundleResign replaces the signature over a changed bundle with the source's own.
func bundleResign(b []byte) []byte {
	s := b[:len(b)-ed25519.SignatureSize]
	return append(bytes.Clone(s), ed25519.Sign(bundleSrcKey, s)...)
}

func TestBundle_Refusals(t *testing.T) {
	k := bundleTestKey(t)
	h := bundleTestHeader()
	body := []byte("the carried rows")
	good := bundleSeal(t, h, body, k)
	open := func(b []byte, src ed25519.PublicKey, key *ecdh.PrivateKey) error {
		_, _, err := OpenBundle(b, src, key)
		return err
	}
	// Control: the untouched bundle opens.
	if err := open(good, bundleSrcPub(), k); err != nil {
		t.Fatalf("control: %v", err)
	}
	flip := func(i int) []byte { b := bytes.Clone(good); b[i] ^= 1; return b }
	hlen := bytes.Index(good, []byte("\n\n")) + 2
	inHeader := bytes.Index(good, []byte("\nrecord ")) + 8
	bigBody := make([]byte, MaxBundle-hlen-ephSize-16-ed25519.SignatureSize)
	atBound := bundleSeal(t, h, bigBody, k)
	if len(atBound) != MaxBundle {
		t.Fatalf("at the bound: %d bytes", len(atBound))
	}
	newer := bundleResign(bytes.Replace(good, []byte("\nformat 1\n"), []byte("\nformat 2\n"), 1))

	cases := []struct {
		name string
		err  error
		got  error
	}{
		{"sealed to another key", ErrBundleKey, open(good, bundleSrcPub(), bundleTestKey(t))},
		{"signed by another node", ErrBundleSignature, open(bundleSealWith(t, bundleOtherKey, h, body, k), bundleSrcPub(), k)},
		{"checked against another node", ErrBundleSignature, open(good, bundleOtherKey.Public().(ed25519.PublicKey), k)},
		{"a header byte changed", ErrBundleSignature, open(flip(inHeader), bundleSrcPub(), k)},
		{"a header byte changed, re-signed", ErrBundleKey, open(bundleResign(flip(inHeader)), bundleSrcPub(), k)},
		{"the header's form broken", ErrBundleMalformed, open(flip(hlen-1), bundleSrcPub(), k)},
		{"an ephemeral key byte changed", ErrBundleSignature, open(flip(hlen), bundleSrcPub(), k)},
		{"a ciphertext byte changed", ErrBundleSignature, open(flip(hlen+ephSize+1), bundleSrcPub(), k)},
		{"a ciphertext byte changed, re-signed", ErrBundleKey, open(bundleResign(flip(hlen+ephSize+1)), bundleSrcPub(), k)},
		{"truncated", ErrBundleSignature, open(good[:len(good)-1], bundleSrcPub(), k)},
		{"over the bound", ErrBundleTooLarge, open(append(bytes.Clone(atBound), 0), bundleSrcPub(), k)},
		{"format above this one", ErrBundleFormat, open(newer, bundleSrcPub(), k)},
		{"no import key", ErrBundleKey, open(good, bundleSrcPub(), nil)},
	}
	for _, c := range cases {
		if !errors.Is(c.got, c.err) {
			t.Errorf("%s: %v, want %v", c.name, c.got, c.err)
		}
	}
	// Controls on the same paths: at the bound opens; the header of a newer
	// format is refused by HeaderOf as well, this one's is read.
	if err := open(atBound, bundleSrcPub(), k); err != nil {
		t.Errorf("at the bound: %v", err)
	}
	if _, err := HeaderOf(newer); !errors.Is(err, ErrBundleFormat) {
		t.Errorf("HeaderOf newer: %v", err)
	}
	if _, err := SealBundle(bundleSrcKey, h, append(bigBody, 0), bundlePub(k)); !errors.Is(err, ErrBundleTooLarge) {
		t.Errorf("seal over the bound: %v", err)
	}
	// A header the encoder refuses is not sealed: each field's rule.
	for name, mut := range map[string]func(*BundleHeader){
		"format 2":        func(h *BundleHeader) { h.Format = 2 },
		"format 0":        func(h *BundleHeader) { h.Format = 0 },
		"epoch 0":         func(h *BundleHeader) { h.Epoch = 0 },
		"bad ref":         func(h *BundleHeader) { h.Ref = "UPPER" },
		"target = source": func(h *BundleHeader) { h.Target = h.Source },
		"bad lsn":         func(h *BundleHeader) { h.LSN = "x" },
		"newline in set":  func(h *BundleHeader) { h.Set = "a\nb" },
		"space in stanza": func(h *BundleHeader) { h.Stanza = "a b" },
		"rows over bound": func(h *BundleHeader) { h.RecordRows = MaxRecordRows + 1 },
		"timeline 0":      func(h *BundleHeader) { h.Timeline = 0 },
		"bad image":       func(h *BundleHeader) { h.Image = "latest" },
	} {
		bad := bundleTestHeader()
		mut(&bad)
		if _, err := SealBundle(bundleSrcKey, bad, body, bundlePub(k)); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
	// A low-order import key is refused, not sealed to.
	if _, err := SealBundle(bundleSrcKey, h, body, [32]byte{}); err == nil {
		t.Error("sealed to the zero key")
	}
}

func bundleSealWith(t *testing.T, src ed25519.PrivateKey, h BundleHeader, body []byte, k *ecdh.PrivateKey) []byte {
	b, err := SealBundle(src, h, body, bundlePub(k))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func bundleTestOffer(k *ecdh.PrivateKey) Offer {
	return Offer{Fleet: fleetName, Ref: ref, Epoch: 4, Node: "b", NodeEnrol: Hash{9}, Key: bundlePub(k)}
}

func TestOffer_RoundTrip(t *testing.T) {
	k := bundleTestKey(t)
	o := bundleTestOffer(k)
	b, err := SignOffer(bundleOtherKey, o)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyOffer(b, bundleOtherKey.Public().(ed25519.PublicKey))
	if err != nil || got != o {
		t.Fatalf("VerifyOffer = %+v, %v", got, err)
	}
	// The offer's key opens what is sealed to it.
	sealed := bundleSeal(t, bundleTestHeader(), []byte("x"), k)
	if _, _, err := OpenBundle(sealed, bundleSrcPub(), k); err != nil {
		t.Fatal(err)
	}
}

func TestOffer_Refusals(t *testing.T) {
	k := bundleTestKey(t)
	pub := bundleOtherKey.Public().(ed25519.PublicKey)
	good, err := SignOffer(bundleOtherKey, bundleTestOffer(k))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyOffer(good, pub); err != nil {
		t.Fatalf("control: %v", err)
	}
	resignOffer := func(b []byte) []byte {
		i := bytes.LastIndex(b, []byte("sig "))
		return append(bytes.Clone(b[:i]), "sig "+hex.EncodeToString(ed25519.Sign(bundleOtherKey, b[:i]))+"\n"...)
	}
	for name, b := range map[string][]byte{
		"signed by another node":  mustOffer(t, bundleSrcKey, bundleTestOffer(k)),
		"a byte changed":          bytes.Replace(good, []byte("epoch 4"), []byte("epoch 5"), 1),
		"epoch 0, re-signed":      resignOffer(bytes.Replace(good, []byte("epoch 4"), []byte("epoch 0"), 1)),
		"leading zero, re-signed": resignOffer(bytes.Replace(good, []byte("epoch 4"), []byte("epoch 04"), 1)),
		"upper hex, re-signed":    resignOffer(bytes.Replace(good, []byte("node-enrol 09"), []byte("node-enrol 0A"), 1)),
		"a field missing":         resignOffer(bytes.Replace(good, []byte("node b\n"), nil, 1)),
		"a low-order key, re-signed": resignOffer(bytes.Replace(good, []byte("key "+hex.EncodeToString(k.PublicKey().Bytes())),
			[]byte("key "+strings.Repeat("0", 64)), 1)),
		"a line added":     append(bytes.Clone(good), "x y\n"...),
		"no signature":     good[:bytes.LastIndex(good, []byte("sig "))],
		"truncated":        good[:len(good)-1],
		"a bundle's magic": bytes.Replace(good, []byte(offerMagic), []byte(bundleMagic), 1),
		"too large":        append(bytes.Clone(good), make([]byte, maxOffer)...),
	} {
		if _, err := VerifyOffer(b, pub); !errors.Is(err, ErrOffer) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A low-order key is neither signed nor read.
	o := bundleTestOffer(k)
	o.Key = [32]byte{}
	if _, err := SignOffer(bundleOtherKey, o); !errors.Is(err, ErrOffer) {
		t.Errorf("zero key signed: %v", err)
	}
	if _, err := SignOffer(bundleOtherKey, Offer{Fleet: fleetName, Ref: ref, Epoch: 0, Node: "b", Key: bundlePub(k)}); !errors.Is(err, ErrOffer) {
		t.Errorf("epoch 0 signed: %v", err)
	}
}

func mustOffer(t *testing.T, k ed25519.PrivateKey, o Offer) []byte {
	b, err := SignOffer(k, o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func FuzzOpenBundle(f *testing.F) {
	k, _ := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{3}, 32))
	good, err := SealBundle(bundleSrcKey, bundleTestHeader(), []byte("body"), bundlePub(k))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add(good[:len(good)/2])
	f.Add([]byte(bundleMagic + "\nformat 2\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, body, err := OpenBundle(b, bundleSrcPub(), k)
		// Every bundle the source signed here holds this header and body: one
		// that opens holds them too (the ephemeral key differs by process).
		if err == nil && (string(body) != "body" || h != bundleTestHeader()) {
			t.Fatalf("opened a bundle the source did not seal: %q", b)
		}
		if hh, err := HeaderOf(b); err == nil {
			if again, err := encodeBundleHeader(hh); err != nil || !bytes.HasPrefix(b, again) {
				t.Fatalf("a header read is not the one written: %v", err)
			}
		}
	})
}

func FuzzVerifyOffer(f *testing.F) {
	k, _ := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{3}, 32))
	good, err := SignOffer(bundleOtherKey, bundleTestOffer(k))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add(good[:len(good)-3])
	f.Fuzz(func(t *testing.T, b []byte) {
		if o, err := VerifyOffer(b, bundleOtherKey.Public().(ed25519.PublicKey)); err == nil &&
			(!bytes.Equal(b, good) || o != bundleTestOffer(k)) {
			t.Fatalf("verified an offer the node did not sign: %q", b)
		}
	})
}

// A header's value is held to the rule of its kind, on both sides: the
// source's key seals no header whose stanza, segment, set or architecture
// could be read as anything else, and a reader refuses one signed all the
// same. The control is the test header, and an issuer as a node may hold it.
func TestBundle_HeaderRules(t *testing.T) {
	k := bundleTestKey(t)
	good := bundleSeal(t, bundleTestHeader(), []byte("x"), k)
	if _, _, err := OpenBundle(good, bundleSrcPub(), k); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, c := range map[string]struct {
		mut      func(*BundleHeader)
		from, to string // the same change made in a sealed bundle's bytes
	}{
		"stanza, a path":         {func(h *BundleHeader) { h.Stanza = "../" + ref }, "\nstanza p-", "\nstanza ../"},
		"stanza, an option":      {func(h *BundleHeader) { h.Stanza = "--repo1-path=/x" }, "\nstanza p-", "\nstanza --"},
		"segment, not a segment": {func(h *BundleHeader) { h.Segment = "../../../../../../../etc" }, "\nsegment 0000", "\nsegment ../."},
		"set, not a label":       {func(h *BundleHeader) { h.Set = "20261203-120000F;x" }, "\nset 2026", "\nset ../."},
		"arch, unknown":          {func(h *BundleHeader) { h.Arch = "amd64/../x" }, "\narch amd64", "\narch riscv"},
		"issuer, a control byte": {func(h *BundleHeader) { h.Issuer = "a\tb" }, "\nissuer ", "\nissuer \t"},
		"schema over the bound":  {func(h *BundleHeader) { h.Schema = bundleMaxCount + 1 }, "\nschema 11", "\nschema 1073741825"},
		"timeline over the bound": {func(h *BundleHeader) { h.Timeline = bundleMaxCount + 1 }, "\ntimeline 2",
			"\ntimeline 1073741825"},
	} {
		h := bundleTestHeader()
		c.mut(&h)
		if _, err := SealBundle(bundleSrcKey, h, []byte("x"), bundlePub(k)); err == nil {
			t.Errorf("%s: sealed", name)
		}
		forged := bundleResign(bytes.Replace(good, []byte(c.from), []byte(c.to), 1))
		if bytes.Equal(forged, good) {
			t.Fatalf("%s: the bytes were not changed", name)
		}
		if _, _, err := OpenBundle(forged, bundleSrcPub(), k); !errors.Is(err, ErrBundleMalformed) {
			t.Errorf("%s: opened or refused otherwise: %v", name, err)
		}
		if _, err := HeaderOf(forged); !errors.Is(err, ErrBundleMalformed) {
			t.Errorf("%s: HeaderOf: %v", name, err)
		}
	}
	// A dashboard issuer is up to 255 bytes of printable ASCII, a space
	// included: such a node's project seals and opens.
	h := bundleTestHeader()
	h.Issuer = "Studio of example " + strings.Repeat("x", 237)
	if got, _, err := OpenBundle(bundleSeal(t, h, []byte("x"), k), bundleSrcPub(), k); err != nil || got != h {
		t.Errorf("an issuer with a space: %+v, %v", got, err)
	}
	h.Issuer += "x"
	if _, err := SealBundle(bundleSrcKey, h, []byte("x"), bundlePub(k)); err == nil {
		t.Error("an issuer of 256 bytes: sealed")
	}
	// What the writer takes at its bounds the reader takes too.
	h = bundleTestHeader()
	h.Schema, h.Timeline = bundleMaxCount, bundleMaxCount
	if got, _, err := OpenBundle(bundleSeal(t, h, []byte("x"), k), bundleSrcPub(), k); err != nil || got != h {
		t.Errorf("at the bounds: %+v, %v", got, err)
	}
}

// The sealing key is bound to the two X25519 keys as written: another
// encoding of the same point, in the bundle or in the key sealed to, gives
// the same shared secret and still does not open — even signed by the source.
func TestBundle_BoundToItsKeys(t *testing.T) {
	k := bundleTestKey(t)
	h := bundleTestHeader()
	good := bundleSeal(t, h, []byte("x"), k)
	if _, _, err := OpenBundle(good, bundleSrcPub(), k); err != nil {
		t.Fatalf("control: %v", err)
	}
	hlen := bytes.Index(good, []byte("\n\n")) + 2
	eph := bytes.Clone(good)
	eph[hlen+ephSize-1] ^= 0x80 // the top bit of a u-coordinate is not read
	if _, _, err := OpenBundle(bundleResign(eph), bundleSrcPub(), k); !errors.Is(err, ErrBundleKey) {
		t.Errorf("another encoding of the ephemeral key: %v", err)
	}
	to := bundlePub(k)
	to[31] ^= 0x80
	b, err := SealBundle(bundleSrcKey, h, []byte("x"), to)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenBundle(b, bundleSrcPub(), k); !errors.Is(err, ErrBundleKey) {
		t.Errorf("sealed to another encoding of the import key: %v", err)
	}
}

// The start of the last record to replay is a header field like the final
// LSN: sealed under the source's signature, and a header without it, or with
// one not of an LSN's form, is malformed. The control: the test header's
// opens and reads back.
func TestBundle_Prev(t *testing.T) {
	k := bundleTestKey(t)
	h := bundleTestHeader()
	good := bundleSeal(t, h, []byte("x"), k)
	if got, _, err := OpenBundle(good, bundleSrcPub(), k); err != nil || got.Prev != h.Prev {
		t.Fatalf("control: %q, %v", got.Prev, err)
	}
	for _, bad := range []string{"", "0/2fffffe8", "2FFFFE8", "0/123456789", "0/1 "} {
		hb := h
		hb.Prev = bad
		if _, err := SealBundle(bundleSrcKey, hb, nil, bundlePub(k)); err == nil {
			t.Errorf("prev %q: sealed", bad)
		}
	}
	for name, to := range map[string]string{
		"no prev line":   "",
		"prev malformed": "prev 0/x\n",
		"prev empty":     "prev \n",
	} {
		forged := bundleResign(bytes.Replace(good, []byte("prev "+h.Prev+"\n"), []byte(to), 1))
		if _, _, err := OpenBundle(forged, bundleSrcPub(), k); !errors.Is(err, ErrBundleMalformed) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := HeaderOf(forged); !errors.Is(err, ErrBundleMalformed) {
			t.Errorf("%s, HeaderOf: %v", name, err)
		}
	}
	// Changed without the source's key: the signature refuses it; re-signed
	// by the source, the key derivation (salted with the header) does.
	changed := bytes.Replace(good, []byte("prev "+h.Prev), []byte("prev 0/2FFFFE0"), 1)
	if _, _, err := OpenBundle(changed, bundleSrcPub(), k); !errors.Is(err, ErrBundleSignature) {
		t.Errorf("prev changed: %v", err)
	}
	if _, _, err := OpenBundle(bundleResign(changed), bundleSrcPub(), k); !errors.Is(err, ErrBundleKey) {
		t.Errorf("prev changed, re-signed: %v", err)
	}
}
