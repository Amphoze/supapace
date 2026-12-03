// Package fleet holds what relates several nodes: the signed objects of the
// fleet's ledger, the one rule that says whether an object is valid, the
// client that reads and creates them in an object store, and the probe a
// store must pass before it holds a ledger.
//
// Every object is signed: an enrolment and a loss declaration by the fleet's
// offline root key (Ed25519), a claim, release or tombstone by the node that
// owns the project. The signature covers the object's type, the fleet's
// name, the exact key the object sits at and, for a project's object, the
// project and the epoch: an object for one purpose or place is never valid as
// another. No rule uses a clock.
//
// Every byte read from a store is untrusted: an object is at most MaxObject
// bytes, decoded strictly (one encoding per object, fields in a fixed order,
// no field twice, nothing unknown) and refused with a reason of its own.
package fleet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// MaxObject bounds an object, a node's enrolment included.
const MaxObject = 16 << 10

// magic is an object's first line: the format and its version.
const magic = "supapace-fleet-object 1"

// Type is what an object is; with the fleet, the ref and the epoch it fixes
// the one key the object may sit at.
type Type string

const (
	TypeEnrol   Type = "enrol"   // nodes/<node>.enrol, by the root
	TypeLost    Type = "lost"    // lost/<node>.lost, by the root
	TypeClaim   Type = "claim"   // owners/<ref>/<epoch>.claim, by the claimant
	TypeRelease Type = "release" // owners/<ref>/<epoch>.release, by the owner at epoch
	TypeTomb    Type = "tomb"    // owners/<ref>/<epoch>.tomb, by the owner at epoch
)

// Kinds of a claim.
const (
	KindCreate = "create" // epoch 1 only
	KindMove   = "move"   // the previous owner's release names the claimant
	KindAdopt  = "adopt"  // the previous owner was declared lost
	KindReturn = "return" // the previous owner takes back a project whose release names a node declared lost
)

// Hash is the SHA-256 of an object's bytes, signature included.
type Hash [32]byte

func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// Object is one decoded object. Which fields are set depends on Type.
type Object struct {
	Type  Type
	Fleet string
	Key   string // the exact ledger key; always the one Type, Node, Ref and Epoch derive

	// enrol and lost: the node's name.
	Node string
	// enrol: the node's public key, its projects location, its domains,
	// public addresses, image digest and architecture.
	PublicKey                ed25519.PublicKey
	Endpoint, Bucket, Prefix string // Prefix may be empty
	Domain, Studio           string // Studio may be empty
	Addrs                    []netip.Addr
	Image, Arch              string
	// lost: the hash of the lost node's enrolment.
	Enrol Hash

	// claim, release and tomb.
	Ref         string
	Epoch       uint64
	Kind        string // claim only
	Signer      string
	SignerEnrol Hash // the hash of the signer's enrolment
	Auth        Hash // the hash of the object that authorises this one; zero for a create claim
	// release: the node that may claim the next epoch, the hash of the
	// project's record and its final WAL position.
	Target string
	Record Hash
	LSN    string

	Sig []byte
}

// Keys of the ledger.
func EnrolKey(node string) string { return "nodes/" + node + ".enrol" }
func LostKey(node string) string  { return "lost/" + node + ".lost" }
func ProjectKey(t Type, ref string, epoch uint64) string {
	return "owners/" + ref + "/" + strconv.FormatUint(epoch, 10) + "." + string(t)
}

// keyOf is the one key o may sit at.
func keyOf(o *Object) string {
	switch o.Type {
	case TypeEnrol:
		return EnrolKey(o.Node)
	case TypeLost:
		return LostKey(o.Node)
	}
	return ProjectKey(o.Type, o.Ref, o.Epoch)
}

// field is one line of an object: its name, how it is written and how it is
// read back (nil error: the value is admitted).
type field struct {
	name     string
	optional bool // may be empty
	get      func(*Object) string
	set      func(*Object, string) error
}

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	refRE    = regexp.MustCompile(`^[a-z0-9]{20}$`)
	hexRE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	epochRE  = regexp.MustCompile(`^[1-9][0-9]{0,15}$`)
	domainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	bucketRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	imageRE  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	lsnRE    = regexp.MustCompile(`^[0-9A-F]{1,8}/[0-9A-F]{1,8}$`)
)

func match(re *regexp.Regexp, what string, dst *string) func(*Object, string) error {
	return func(o *Object, v string) error {
		if !re.MatchString(v) {
			return fmt.Errorf("%s: not admitted", what)
		}
		*dst = v
		return nil
	}
}

// str is a field of a string member chosen by sel.
func str(name string, re *regexp.Regexp, sel func(*Object) *string) field {
	return field{name: name, get: func(o *Object) string { return *sel(o) },
		set: func(o *Object, v string) error { return match(re, name, sel(o))(o, v) }}
}

func hashField(name string, sel func(*Object) *Hash) field {
	return field{name: name, get: func(o *Object) string { return sel(o).String() },
		set: func(o *Object, v string) error {
			if !hexRE.MatchString(v) {
				return fmt.Errorf("%s: not 64 lowercase hex digits", name)
			}
			hex.Decode(sel(o)[:], []byte(v))
			return nil
		}}
}

var (
	fType  = field{name: "type", get: func(o *Object) string { return string(o.Type) }, set: func(*Object, string) error { return nil }}
	fFleet = str("fleet", nameRE, func(o *Object) *string { return &o.Fleet })
	fKey   = field{name: "key", get: func(o *Object) string { return o.Key }, set: func(o *Object, v string) error { o.Key = v; return nil }}
	fNode  = str("node", nameRE, func(o *Object) *string { return &o.Node })
	fRef   = str("ref", refRE, func(o *Object) *string { return &o.Ref })
	fEpoch = field{name: "epoch", get: func(o *Object) string { return strconv.FormatUint(o.Epoch, 10) },
		set: func(o *Object, v string) error {
			if !epochRE.MatchString(v) {
				return errors.New("epoch: not a number from 1")
			}
			o.Epoch, _ = strconv.ParseUint(v, 10, 64)
			return nil
		}}
	fSigner      = str("signer", nameRE, func(o *Object) *string { return &o.Signer })
	fSignerEnrol = hashField("signer-enrol", func(o *Object) *Hash { return &o.SignerEnrol })
	fAuth        = hashField("auth", func(o *Object) *Hash { return &o.Auth })
)

// fields lists each type's lines in their one order, after the magic line and
// before the signature.
var fields = map[Type][]field{
	TypeEnrol: {fType, fFleet, fKey, fNode,
		{name: "public-key", get: func(o *Object) string { return hex.EncodeToString(o.PublicKey) },
			set: func(o *Object, v string) error {
				if !hexRE.MatchString(v) {
					return errors.New("public-key: not 64 lowercase hex digits")
				}
				o.PublicKey, _ = hex.DecodeString(v)
				return nil
			}},
		{name: "endpoint", get: func(o *Object) string { return o.Endpoint }, set: func(o *Object, v string) error {
			u, err := url.Parse(v)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" ||
				u.Fragment != "" || u.Opaque != "" || u.String() != v {
				return errors.New("endpoint: not https://name[:port]")
			}
			o.Endpoint = v
			return nil
		}},
		str("bucket", bucketRE, func(o *Object) *string { return &o.Bucket }),
		{name: "prefix", optional: true, get: func(o *Object) string { return o.Prefix }, set: func(o *Object, v string) error {
			if len(v) > 256 || strings.HasPrefix(v, "/") || strings.HasSuffix(v, "/") || strings.Contains(v, "//") {
				return errors.New("prefix: not admitted")
			}
			o.Prefix = v
			return nil
		}},
		str("domain", domainRE, func(o *Object) *string { return &o.Domain }),
		{name: "studio", optional: true, get: func(o *Object) string { return o.Studio }, set: func(o *Object, v string) error {
			if v != "" && !domainRE.MatchString(v) {
				return errors.New("studio: not a domain")
			}
			o.Studio = v
			return nil
		}},
		{name: "addrs", get: func(o *Object) string {
			s := make([]string, len(o.Addrs))
			for i, a := range o.Addrs {
				s[i] = a.String()
			}
			return strings.Join(s, ",")
		}, set: func(o *Object, v string) error {
			parts := strings.Split(v, ",")
			if len(parts) > 16 {
				return errors.New("addrs: more than 16")
			}
			o.Addrs = nil
			for _, p := range parts {
				a, err := netip.ParseAddr(p)
				if err != nil || a.Zone() != "" || a.String() != p {
					return errors.New("addrs: not a list of addresses")
				}
				o.Addrs = append(o.Addrs, a)
			}
			return nil
		}},
		str("image", imageRE, func(o *Object) *string { return &o.Image }),
		str("arch", regexp.MustCompile(`^(amd64|arm64)$`), func(o *Object) *string { return &o.Arch }),
	},
	TypeLost: {fType, fFleet, fKey, fNode, hashField("enrol", func(o *Object) *Hash { return &o.Enrol })},
	TypeClaim: {fType, fFleet, fKey, fRef, fEpoch,
		str("kind", regexp.MustCompile(`^(create|move|adopt|return)$`), func(o *Object) *string { return &o.Kind }),
		fSigner, fSignerEnrol, fAuth},
	TypeRelease: {fType, fFleet, fKey, fRef, fEpoch, fSigner, fSignerEnrol, fAuth,
		str("target", nameRE, func(o *Object) *string { return &o.Target }),
		hashField("record", func(o *Object) *Hash { return &o.Record }),
		str("lsn", lsnRE, func(o *Object) *string { return &o.LSN })},
	TypeTomb: {fType, fFleet, fKey, fRef, fEpoch, fSigner, fSignerEnrol, fAuth},
}

// body writes every line but the signature's; the signature covers exactly
// these bytes.
func body(o *Object) ([]byte, error) {
	fs, ok := fields[o.Type]
	if !ok {
		return nil, fmt.Errorf("fleet: unknown type %q", o.Type)
	}
	var b bytes.Buffer
	b.WriteString(magic + "\n")
	for _, f := range fs {
		b.WriteString(f.name + " " + f.get(o) + "\n")
	}
	// What was written must read back as written: the encoding is the
	// decoder's, value rules included.
	got, r := decodeBody(b.Bytes())
	if r != "" {
		return nil, fmt.Errorf("fleet: the %s cannot be encoded: %s", o.Type, r)
	}
	if got.Key != keyOf(got) {
		return nil, fmt.Errorf("fleet: the %s's key is not %s", o.Type, keyOf(got))
	}
	return b.Bytes(), nil
}

// Sign sets o.Key to the key the object sits at and returns its bytes, signed
// with key: the root's for an enrolment or a loss declaration, the signer's
// own for a project's object.
func Sign(key ed25519.PrivateKey, o Object) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("fleet: not an Ed25519 private key")
	}
	if _, ok := fields[o.Type]; !ok {
		return nil, fmt.Errorf("fleet: unknown type %q", o.Type)
	}
	o.Key = keyOf(&o)
	b, err := body(&o)
	if err != nil {
		return nil, err
	}
	return append(b, "sig "+hex.EncodeToString(ed25519.Sign(key, b))+"\n"...), nil
}

// HashOf is the hash a later object names this one by.
func HashOf(b []byte) Hash { return sha256.Sum256(b) }

// decode reads an object strictly; a refusal is one reason. It checks the
// form only: whose signature it is and what it may mean are Check's.
func decode(b []byte) (*Object, []byte, Reason) {
	if len(b) > MaxObject {
		return nil, nil, ReasonTooLarge
	}
	i := bytes.LastIndex(b, []byte("\nsig "))
	if i < 0 {
		o, r := decodeBody(b)
		if r == "" && o != nil {
			return nil, nil, ReasonTruncated // every field and no signature
		}
		return nil, nil, r
	}
	signed, sigLine := b[:i+1], b[i+1:]
	o, r := decodeBody(signed)
	if r != "" {
		return nil, nil, r
	}
	sig, ok := strings.CutPrefix(string(sigLine), "sig ")
	switch {
	case !ok:
		return nil, nil, ReasonMalformed
	case !strings.HasSuffix(sig, "\n"):
		return nil, nil, ReasonTruncated
	}
	sig = strings.TrimSuffix(sig, "\n")
	if len(sig) < 2*ed25519.SignatureSize && strings.Trim(sig, "0123456789abcdef") == "" {
		return nil, nil, ReasonTruncated
	}
	if len(sig) != 2*ed25519.SignatureSize || strings.Trim(sig, "0123456789abcdef") != "" {
		return nil, nil, ReasonMalformed
	}
	o.Sig, _ = hex.DecodeString(sig)
	return o, signed, ""
}

// decodeBody reads the magic line and the type's fields, in their order.
func decodeBody(b []byte) (*Object, Reason) {
	s := string(b)
	if !strings.HasPrefix(s, magic+"\n") {
		if strings.HasPrefix(magic+"\n", s) {
			return nil, ReasonTruncated
		}
		return nil, ReasonMalformed
	}
	s = s[len(magic)+1:]
	var o Object
	seen := map[string]bool{}
	var fs []field
	for n := 0; ; n++ {
		line, rest, ok := strings.Cut(s, "\n")
		if !ok {
			return nil, ReasonTruncated
		}
		s = rest
		name, value, ok := strings.Cut(line, " ")
		if !ok || name == "" || !printable(value) {
			return nil, ReasonMalformed
		}
		if seen[name] {
			return nil, ReasonDuplicateField
		}
		seen[name] = true
		if n == 0 {
			if name != "type" {
				return nil, ReasonMalformed
			}
			if fs = fields[Type(value)]; fs == nil {
				return nil, ReasonUnknownType
			}
			o.Type = Type(value)
			continue
		}
		if n >= len(fs) || fs[n].name != name {
			return nil, ReasonMalformed
		}
		if value == "" && !fs[n].optional || value != "" && fs[n].set(&o, value) != nil {
			return nil, ReasonBadValue
		}
		if n == len(fs)-1 {
			if s != "" {
				// Lines after the last field: a field written twice, else anything else.
				if n2, _, _ := strings.Cut(s, " "); seen[n2] {
					return nil, ReasonDuplicateField
				}
				return nil, ReasonMalformed
			}
			if o.Key != keyOf(&o) {
				return nil, ReasonBadValue // the key line contradicts the object's own fields
			}
			return &o, ""
		}
	}
}

// printable: ASCII from '!' to '~', at most 512 bytes; empty is checked by the field.
func printable(v string) bool {
	if len(v) > 512 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '!' || v[i] > '~' {
			return false
		}
	}
	return true
}
