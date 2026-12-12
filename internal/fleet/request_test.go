package fleet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
)

// An enrolment is a request's only when every field the root signed is the
// request's; a node's enrolment stays its own while its place does. Control:
// the enrolment made of the request differs in nothing.
func TestRequest_Differs(t *testing.T) {
	w := newWorld(t)
	o := enrolOf("a", pub(w.nodes["a"]))
	o.Prefix, o.Studio = "node-a", "studio.example.test"
	signed, err := Decode(w.sign(w.root, o))
	if err != nil {
		t.Fatal(err)
	}
	req := func() Request {
		return Request{Fleet: fleetName, Node: "a", PublicKey: hex.EncodeToString(o.PublicKey), Endpoint: o.Endpoint, Bucket: o.Bucket,
			Prefix: o.Prefix, Domain: o.Domain, Studio: o.Studio, Addrs: []string{"192.0.2.10"}, Image: o.Image, Arch: o.Arch}
	}
	if d := req().Differs(signed, false); d != "" {
		t.Fatalf("control: differs in %q", d)
	}
	for _, c := range []struct {
		field string
		place bool // a field of the node's place: differs with placeOnly too
		set   func(*Request)
	}{
		{"fleet", true, func(r *Request) { r.Fleet = "f2" }}, {"node", true, func(r *Request) { r.Node = "b" }},
		{"public key", true, func(r *Request) { r.PublicKey = hex.EncodeToString(pub(w.nodes["b"])) }},
		{"endpoint", true, func(r *Request) { r.Endpoint = "https://other.example.test" }},
		{"bucket", true, func(r *Request) { r.Bucket = "sp-other" }}, {"prefix", true, func(r *Request) { r.Prefix = "" }},
		{"domain", false, func(r *Request) { r.Domain = "other.example.test" }}, {"studio domain", false, func(r *Request) { r.Studio = "" }},
		{"addresses", false, func(r *Request) { r.Addrs = []string{"192.0.2.10", "192.0.2.11"} }},
		{"image", false, func(r *Request) { r.Image = "sha256:" + hex.EncodeToString(make([]byte, 32)) }},
		{"architecture", false, func(r *Request) { r.Arch = "arm64" }},
	} {
		r := req()
		c.set(&r)
		if d := r.Differs(signed, false); d != c.field {
			t.Errorf("%s changed: differs in %q", c.field, d)
		}
		want := ""
		if c.place {
			want = c.field
		}
		if d := r.Differs(signed, true); d != want {
			t.Errorf("%s changed, place only: differs in %q, want %q", c.field, d, want)
		}
	}
	// A request that is no enrolment, and an object that is none, differ.
	bad := req()
	bad.PublicKey = "xy"
	lost, _ := Decode(w.lost("a"))
	if bad.Differs(signed, false) == "" || req().Differs(lost, false) == "" || req().Differs(nil, false) == "" {
		t.Error("a malformed request, another object or none: no difference named")
	}
}

// A decoded object encodes to the bytes it was decoded from, signature
// included; a changed field encodes to other bytes.
func TestEncode(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(nil)
	r := Request{Fleet: "f1", Node: "node-a", PublicKey: hex.EncodeToString(root.Public().(ed25519.PublicKey)),
		Endpoint: "https://s3.example.test:9443", Bucket: "sp-projects", Prefix: "node-a", Domain: "sp.test", Studio: "studio.sp.test",
		Addrs: []string{"192.0.2.10", "192.0.2.11"}, Image: "sha256:" + strings.Repeat("ab", 32), Arch: "amd64"}
	o, err := r.Enrolment()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Sign(root, o)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := d.Encode()
	if err != nil || !bytes.Equal(got, b) {
		t.Fatalf("%v\n%s\n%s", err, got, b)
	}
	d.Bucket = "sp-other"
	if got, _ := d.Encode(); bytes.Equal(got, b) || HashOf(got) == HashOf(b) {
		t.Error("a changed field encodes to the same bytes")
	}
}
