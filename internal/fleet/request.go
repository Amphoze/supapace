package fleet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
)

// Request is what a node asks to be enrolled as: printed by `supapaced
// fleet init` and the identity route, signed by the root as an enrolment.
type Request struct {
	Fleet     string   `json:"fleet"`
	Node      string   `json:"node"`
	PublicKey string   `json:"public_key"` // hex
	Endpoint  string   `json:"endpoint"`   // the node's projects location
	Bucket    string   `json:"bucket"`
	Prefix    string   `json:"prefix"`
	Domain    string   `json:"domain"`
	Studio    string   `json:"studio"`
	Addrs     []string `json:"addrs"` // the node's public addresses
	Image     string   `json:"image"` // the digest of the node's database image
	Arch      string   `json:"arch"`
}

// Enrolment is the request as the object the root signs. Every field is
// checked as the object's encoding checks it (by Sign).
func (r Request) Enrolment() (Object, error) {
	k, err := hex.DecodeString(r.PublicKey)
	if err != nil || len(k) != ed25519.PublicKeySize {
		return Object{}, errors.New("fleet: the request's public key is not 64 hex digits")
	}
	o := Object{Type: TypeEnrol, Fleet: r.Fleet, Node: r.Node, PublicKey: k, Endpoint: r.Endpoint, Bucket: r.Bucket,
		Prefix: r.Prefix, Domain: r.Domain, Studio: r.Studio, Image: r.Image, Arch: r.Arch}
	for _, a := range r.Addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return Object{}, errors.New("fleet: the request's addresses are not addresses")
		}
		o.Addrs = append(o.Addrs, ip)
	}
	o.Key = keyOf(&o)
	if _, err := body(&o); err != nil {
		return Object{}, err
	}
	return o, nil
}

// Differs names the first field in which the enrolment o is not this
// request, "" when it is the request in each. What the root signed is
// published only as what the node itself asks for: a request changed on its
// way to the root, or a node whose location changed since, differs. With
// placeOnly the comparison stops at what stays for an enrolment's life (the
// fleet, the node, its key and its projects location); the domains, the
// addresses, the image and the architecture describe the node on the day it
// was enrolled.
func (r Request) Differs(o *Object, placeOnly bool) string {
	e, err := r.Enrolment()
	if err != nil || o == nil || o.Type != TypeEnrol {
		return "request"
	}
	for _, f := range []struct {
		name  string
		same  bool
		place bool
	}{
		{"fleet", e.Fleet == o.Fleet, true}, {"node", e.Node == o.Node, true},
		{"public key", bytes.Equal(e.PublicKey, o.PublicKey), true},
		{"endpoint", e.Endpoint == o.Endpoint, true}, {"bucket", e.Bucket == o.Bucket, true}, {"prefix", e.Prefix == o.Prefix, true},
		{"domain", e.Domain == o.Domain, false}, {"studio domain", e.Studio == o.Studio, false},
		{"addresses", slices.Equal(e.Addrs, o.Addrs), false}, {"image", e.Image == o.Image, false}, {"architecture", e.Arch == o.Arch, false},
	} {
		if !f.same && (f.place || !placeOnly) {
			return f.name
		}
	}
	return ""
}

// Decode reads an object's fields, whoever signed it; Check alone says
// whether it is valid. A refusal is the reason.
func Decode(b []byte) (*Object, error) {
	o, _, r := decode(b)
	if r != "" {
		return nil, errors.New("fleet: not an object: " + string(r))
	}
	return o, nil
}

// ValidName reports whether s is a fleet's or a node's name.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// Encode is a decoded object's bytes as they were signed: its fields and its
// signature, in the one encoding Sign writes. A caller that holds the hash
// of the bytes it read compares it with HashOf of these.
func (o *Object) Encode() ([]byte, error) {
	b, err := body(o)
	if err != nil {
		return nil, err
	}
	return append(b, "sig "+hex.EncodeToString(o.Sig)+"\n"...), nil
}
