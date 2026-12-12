package fleet

// A move's two sealed messages: the offer, by which a target hands the source
// the X25519 key it will open the bundle with, and the bundle, the project's
// record sealed to that key and signed by the source.
//
// Offer: "supapace-fleet-offer 1", then one "name value" line a field in a
// fixed order, then "sig <hex>" by the target node's Ed25519 key over every
// byte before it.
//
// Bundle: the clear header ("supapace-fleet-bundle", "format N", one line a
// field in a fixed order, an empty line), then the ephemeral X25519 public
// key (32 bytes), the AES-256-GCM ciphertext of the body with the header as
// additional data, and an Ed25519 signature (64 bytes) by the source over
// every byte before it. The AES key is HKDF-SHA256 of the X25519 secret,
// salted with the SHA-256 of the header's bytes, with the info
// "supapace-fleet-bundle 1", ref, epoch, source, target, and the two X25519
// public keys as written (the ephemeral one, the import key): a bundle opens
// only as sealed, to the key it was sealed to. The key is fresh for each
// bundle, so the nonce is zero.
//
// Both decoders are strict: every field in its order, each value admitted by
// its rule, and the bytes exactly the ones the encoder writes for what they
// read as.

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
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	ErrBundleTooLarge  = errors.New("fleet: the bundle is larger than its bound")
	ErrBundleFormat    = errors.New("fleet: the bundle's format is newer than this node reads")
	ErrBundleMalformed = errors.New("fleet: the bundle is malformed")
	ErrBundleSignature = errors.New("fleet: the bundle is not signed by the source's key")
	ErrBundleKey       = errors.New("fleet: the bundle does not open with this import key")
	ErrOffer           = errors.New("fleet: the offer is not admitted")
)

const (
	offerMagic  = "supapace-fleet-offer 1"
	bundleMagic = "supapace-fleet-bundle"
	bundleInfo  = "supapace-fleet-bundle 1"
	maxOffer    = 4 << 10
	maxHeader   = 16 << 10
	ephSize     = 32
)

// A header's values are a node's word to another node: each is held to the
// rule its kind has where it is made, so that none can be read as a path, an
// option or another name where it is used.
var (
	bundleStanzaRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	bundleSegmentRE = regexp.MustCompile(`^[0-9A-F]{24}$`)
	bundleSetRE     = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}F(_[0-9]{8}-[0-9]{6}D)?$`)
	bundleArchRE    = regexp.MustCompile(`^(amd64|arm64)$`)
	bundleIssuerRE  = regexp.MustCompile(`^[\x20-\x7e]{0,255}$`) // none, or a dashboard issuer: printable ASCII
	bundleCountRE   = regexp.MustCompile(`^(0|[1-9][0-9]{0,9})$`)
)

// bundleMaxCount bounds a header's schema and timeline, for the writer as for
// the reader.
const bundleMaxCount = 1 << 30

// NewImportKey makes one import's X25519 key.
func NewImportKey() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

// importKeyOK: k is an X25519 public key no secret is derived from as zero
// (a low-order point gives zero with every key, so one trial tells).
func importKeyOK(k [32]byte) bool {
	pub, err := ecdh.X25519().NewPublicKey(k[:])
	if err != nil {
		return false
	}
	trial, _ := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{1}, 32))
	_, err = trial.ECDH(pub)
	return err == nil
}

// sealLine is one "name value" line; ok admits the value.
type sealLine struct {
	name, value string
	ok          bool
}

func sealLines(magic string, ls []sealLine) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(magic + "\n")
	for _, l := range ls {
		if !l.ok {
			return nil, fmt.Errorf("%s: not admitted", l.name)
		}
		b.WriteString(l.name + " " + l.value + "\n")
	}
	return b.Bytes(), nil
}

// sealRead reads magic and then exactly the named lines, in order, from the
// front of b; it answers the values and the bytes it read.
func sealRead(b []byte, magic string, names []string) ([]string, int, bool) {
	rest, ok := bytes.CutPrefix(b, []byte(magic+"\n"))
	if !ok {
		return nil, 0, false
	}
	vals := make([]string, len(names))
	for i, n := range names {
		j := bytes.IndexByte(rest, '\n')
		if j < 0 {
			return nil, 0, false
		}
		v, ok := strings.CutPrefix(string(rest[:j]), n+" ")
		if !ok {
			return nil, 0, false
		}
		vals[i], rest = v, rest[j+1:]
	}
	return vals, len(b) - len(rest), true
}

func sealHex(v string, dst []byte) bool {
	if len(v) != 2*len(dst) || strings.Trim(v, "0123456789abcdef") != "" {
		return false
	}
	_, err := hex.Decode(dst, []byte(v))
	return err == nil
}

func sealCount(v string, max int) (int, bool) {
	if !bundleCountRE.MatchString(v) {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	return n, err == nil && n <= max
}

func sealEpoch(v string) (uint64, bool) {
	if !epochRE.MatchString(v) {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 64)
	return n, err == nil
}

var offerNames = []string{"fleet", "ref", "epoch", "node", "node-enrol", "key"}

func offerLines(o Offer) []sealLine {
	e := strconv.FormatUint(o.Epoch, 10)
	return []sealLine{
		{"fleet", o.Fleet, nameRE.MatchString(o.Fleet)},
		{"ref", o.Ref, refRE.MatchString(o.Ref)},
		{"epoch", e, epochRE.MatchString(e)},
		{"node", o.Node, nameRE.MatchString(o.Node)},
		{"node-enrol", o.NodeEnrol.String(), true},
		{"key", hex.EncodeToString(o.Key[:]), true},
	}
}

// SignOffer writes the offer signed with the target node's key.
func SignOffer(node ed25519.PrivateKey, o Offer) ([]byte, error) {
	if len(node) != ed25519.PrivateKeySize {
		return nil, errors.New("fleet: not an Ed25519 private key")
	}
	if !importKeyOK(o.Key) {
		return nil, fmt.Errorf("%w: key: not a usable X25519 public key", ErrOffer)
	}
	b, err := sealLines(offerMagic, offerLines(o))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOffer, err)
	}
	return append(b, "sig "+hex.EncodeToString(ed25519.Sign(node, b))+"\n"...), nil
}

// VerifyOffer reads an offer and checks it is signed by node. Whether node's
// key is the one of a valid enrolment, and whether the offer's fields are the
// ones expected, is the caller's.
func VerifyOffer(b []byte, node ed25519.PublicKey) (Offer, error) {
	if len(b) > maxOffer || len(node) != ed25519.PublicKeySize {
		return Offer{}, ErrOffer
	}
	v, n, ok := sealRead(b, offerMagic, offerNames)
	if !ok {
		return Offer{}, ErrOffer
	}
	var o Offer
	o.Fleet, o.Ref, o.Node = v[0], v[1], v[3]
	o.Epoch, ok = sealEpoch(v[2])
	if !ok || !sealHex(v[4], o.NodeEnrol[:]) || !sealHex(v[5], o.Key[:]) {
		return Offer{}, ErrOffer
	}
	signed := b[:n]
	if want, err := sealLines(offerMagic, offerLines(o)); err != nil || !bytes.Equal(want, signed) {
		return Offer{}, ErrOffer
	}
	var sig [ed25519.SignatureSize]byte
	s, ok := bytes.CutPrefix(b[n:], []byte("sig "))
	if !ok || len(s) != 2*len(sig)+1 || s[len(s)-1] != '\n' || !sealHex(string(s[:len(s)-1]), sig[:]) {
		return Offer{}, ErrOffer
	}
	if !ed25519.Verify(node, signed, sig[:]) {
		return Offer{}, fmt.Errorf("%w: not signed by the node's key", ErrOffer)
	}
	if !importKeyOK(o.Key) {
		return Offer{}, ErrOffer
	}
	return o, nil
}

var bundleHeaderNames = []string{"format", "schema", "fleet", "ref", "epoch", "source", "target", "stanza", "timeline",
	"lsn", "prev", "segment", "set", "image", "arch", "issuer", "record", "record-rows"}

func bundleHeaderLines(h BundleHeader) []sealLine {
	itoa := strconv.Itoa
	e := strconv.FormatUint(h.Epoch, 10)
	return []sealLine{
		{"format", itoa(h.Format), h.Format == BundleFormat},
		{"schema", itoa(h.Schema), h.Schema >= 1 && h.Schema <= bundleMaxCount},
		{"fleet", h.Fleet, nameRE.MatchString(h.Fleet)},
		{"ref", h.Ref, refRE.MatchString(h.Ref)},
		{"epoch", e, epochRE.MatchString(e)},
		{"source", h.Source, nameRE.MatchString(h.Source)},
		{"target", h.Target, nameRE.MatchString(h.Target) && h.Target != h.Source},
		{"stanza", h.Stanza, bundleStanzaRE.MatchString(h.Stanza)},
		{"timeline", itoa(h.Timeline), h.Timeline >= 1 && h.Timeline <= bundleMaxCount},
		{"lsn", h.LSN, lsnRE.MatchString(h.LSN)},
		{"prev", h.Prev, lsnRE.MatchString(h.Prev)},
		{"segment", h.Segment, bundleSegmentRE.MatchString(h.Segment)},
		{"set", h.Set, bundleSetRE.MatchString(h.Set)},
		{"image", h.Image, imageRE.MatchString(h.Image)},
		{"arch", h.Arch, bundleArchRE.MatchString(h.Arch)},
		{"issuer", h.Issuer, bundleIssuerRE.MatchString(h.Issuer)},
		{"record", h.Record.String(), true},
		{"record-rows", itoa(h.RecordRows), h.RecordRows >= 0 && h.RecordRows <= MaxRecordRows},
	}
}

func encodeBundleHeader(h BundleHeader) ([]byte, error) {
	b, err := sealLines(bundleMagic, bundleHeaderLines(h))
	if err != nil {
		return nil, fmt.Errorf("fleet: bundle header: %w", err)
	}
	return append(b, '\n'), nil
}

// readBundleHeader reads the clear header at the front of b and answers it and its
// bytes.
func readBundleHeader(b []byte) (BundleHeader, []byte, error) {
	if len(b) > MaxBundle {
		return BundleHeader{}, nil, ErrBundleTooLarge
	}
	var h BundleHeader
	// The format first: a newer one may be laid out otherwise.
	if v, _, ok := sealRead(b, bundleMagic, bundleHeaderNames[:1]); !ok {
		return h, nil, ErrBundleMalformed
	} else if n, ok := sealCount(v[0], 1<<30); !ok || n < 1 {
		return h, nil, ErrBundleMalformed
	} else if n > BundleFormat {
		return h, nil, ErrBundleFormat
	}
	v, n, ok := sealRead(b[:min(len(b), maxHeader)], bundleMagic, bundleHeaderNames)
	if !ok || n >= len(b) || b[n] != '\n' {
		return h, nil, ErrBundleMalformed
	}
	hb := b[:n+1]
	var oks [6]bool
	h.Format, oks[0] = sealCount(v[0], BundleFormat)
	h.Schema, oks[1] = sealCount(v[1], bundleMaxCount)
	h.Epoch, oks[2] = sealEpoch(v[4])
	h.Timeline, oks[3] = sealCount(v[8], bundleMaxCount)
	h.RecordRows, oks[4] = sealCount(v[17], MaxRecordRows)
	oks[5] = sealHex(v[16], h.Record[:])
	h.Fleet, h.Ref, h.Source, h.Target, h.Stanza = v[2], v[3], v[5], v[6], v[7]
	h.LSN, h.Prev, h.Segment, h.Set, h.Image, h.Arch, h.Issuer = v[9], v[10], v[11], v[12], v[13], v[14], v[15]
	for _, ok := range oks {
		if !ok {
			return BundleHeader{}, nil, ErrBundleMalformed
		}
	}
	if want, err := encodeBundleHeader(h); err != nil || !bytes.Equal(want, hb) {
		return BundleHeader{}, nil, ErrBundleMalformed
	}
	return h, hb, nil
}

// HeaderOf answers a bundle's clear header, unverified: what it names may be
// used to find the source's key, never acted on.
func HeaderOf(bundle []byte) (BundleHeader, error) {
	h, _, err := readBundleHeader(bundle)
	return h, err
}

// bundleAEAD: eph and to are the ephemeral and the import public key, 32
// bytes each, as the bundle and the offer carry them.
func bundleAEAD(secret, header []byte, h BundleHeader, eph, to []byte) (cipher.AEAD, error) {
	salt := sha256.Sum256(header)
	info := strings.Join([]string{bundleInfo, h.Ref, strconv.FormatUint(h.Epoch, 10), h.Source, h.Target}, "\x00") +
		"\x00" + string(eph) + string(to)
	k, err := hkdf.Key(sha256.New, secret, salt[:], info, 32)
	clear(secret)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	c, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(c)
}

// SealBundle seals body to the import key to and signs the bundle with the
// source's key.
func SealBundle(src ed25519.PrivateKey, h BundleHeader, body []byte, to [32]byte) ([]byte, error) {
	if len(src) != ed25519.PrivateKeySize {
		return nil, errors.New("fleet: not an Ed25519 private key")
	}
	hb, err := encodeBundleHeader(h)
	if err != nil {
		return nil, err
	}
	if len(hb)+ephSize+len(body)+16+ed25519.SignatureSize > MaxBundle {
		return nil, ErrBundleTooLarge
	}
	peer, err := ecdh.X25519().NewPublicKey(to[:])
	if err != nil {
		return nil, fmt.Errorf("fleet: import key: %w", err)
	}
	eph, err := NewImportKey()
	if err != nil {
		return nil, err
	}
	secret, err := eph.ECDH(peer)
	if err != nil {
		return nil, fmt.Errorf("fleet: import key: %w", err)
	}
	aead, err := bundleAEAD(secret, hb, h, eph.PublicKey().Bytes(), to[:])
	if err != nil {
		return nil, err
	}
	out := append(bytes.Clone(hb), eph.PublicKey().Bytes()...)
	out = aead.Seal(out, make([]byte, aead.NonceSize()), body, hb)
	return append(out, ed25519.Sign(src, out)...), nil
}

// OpenBundle checks the bundle is signed by src and opens it with the import
// key. Whether src is the key of the header's source under a valid enrolment,
// and whether the header names this node and its offer, is the caller's.
func OpenBundle(bundle []byte, src ed25519.PublicKey, key *ecdh.PrivateKey) (BundleHeader, []byte, error) {
	h, hb, err := readBundleHeader(bundle)
	if err != nil {
		return BundleHeader{}, nil, err
	}
	if len(bundle) < len(hb)+ephSize+16+ed25519.SignatureSize {
		return BundleHeader{}, nil, ErrBundleMalformed
	}
	if len(src) != ed25519.PublicKeySize {
		return BundleHeader{}, nil, ErrBundleSignature
	}
	signed, sig := bundle[:len(bundle)-ed25519.SignatureSize], bundle[len(bundle)-ed25519.SignatureSize:]
	if !ed25519.Verify(src, signed, sig) {
		return BundleHeader{}, nil, ErrBundleSignature
	}
	if key == nil || key.Curve() != ecdh.X25519() {
		return BundleHeader{}, nil, ErrBundleKey
	}
	eph, err := ecdh.X25519().NewPublicKey(signed[len(hb) : len(hb)+ephSize])
	if err != nil {
		return BundleHeader{}, nil, ErrBundleMalformed
	}
	secret, err := key.ECDH(eph)
	if err != nil {
		return BundleHeader{}, nil, ErrBundleKey
	}
	aead, err := bundleAEAD(secret, hb, h, signed[len(hb):len(hb)+ephSize], key.PublicKey().Bytes())
	if err != nil {
		return BundleHeader{}, nil, err
	}
	body, err := aead.Open(nil, make([]byte, aead.NonceSize()), signed[len(hb)+ephSize:], hb)
	if err != nil {
		return BundleHeader{}, nil, ErrBundleKey
	}
	return h, body, nil
}
