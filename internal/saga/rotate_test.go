package saga

import (
	"context"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
)

// open unseals one of the rotation's secrets with ref's data key.
func (e *env) open(ref string, s store.SealedSecret) []byte {
	e.t.Helper()
	n, w, err := e.st.GetDEK(context.Background(), ref)
	must(e.t, err)
	dek, err := secrets.UnwrapDEK(e.kek, ref, n, w)
	must(e.t, err)
	plain, err := secrets.Open(dek, ref, s.Name, s.Nonce, s.Ciphertext)
	must(e.t, err)
	return plain
}

func TestNewRotation_Material(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r := e.runner()
	ctx := context.Background()
	before, err := r.RouteKeys(ctx, ref)
	must(t, err)
	var oldKID string
	for _, k := range before {
		if k.Class == "service_role" {
			oldKID = k.KID
		}
	}
	rot, err := r.NewRotation(ctx, ref)
	must(t, err)
	if rot.Ref != ref || rot.DropKID != oldKID || rot.NewKey.KID == oldKID || rot.NewKey.Class != "service_role" || rot.NewKey.Ref != ref {
		t.Fatalf("rotation %s drop %s new %s/%s (stored %s)", rot.Ref, rot.DropKID, rot.NewKey.KID, rot.NewKey.Class, oldKID)
	}
	newKey, err := keyFromRow(rot.NewKey)
	must(t, err)
	got := map[string]store.SealedSecret{}
	for _, s := range rot.Secrets {
		got[s.Name] = s
	}
	if len(got) != 3 || len(rot.Secrets) != 3 {
		t.Fatalf("secrets %v", rot.Secrets)
	}
	// The private key is the new key's; the token verifies under it alone.
	priv, err := x509.ParsePKCS8PrivateKey(e.open(ref, got["jwt.service_role.private"]))
	must(t, err)
	if k, err := privateKey(mustDER(t, priv)); err != nil || k.N.Cmp(newKey.Pub.N) != 0 {
		t.Fatalf("private key is not the new key's: %v", err)
	}
	tok := string(e.open(ref, got["token.service_role"]))
	k, c, err := jwtx.Verify(tok, []jwtx.Key{newKey}, time.Now())
	if err != nil || k.KID != newKey.KID || c.Role != "service_role" || c.Raw["ref"] != ref || c.Exp < time.Now().AddDate(9, 0, 0).Unix() {
		t.Fatalf("token: %v %+v", err, c)
	}
	if _, _, err := jwtx.Verify(tok, before, time.Now()); err == nil {
		t.Fatal("the new token verifies under the old keys")
	}
	if secret := e.open(ref, got["jwt.secret"]); len(secret) != 32 || string(secret) == e.secret(ref, "jwt.secret") {
		t.Fatal("jwt.secret is not 32 new bytes")
	}
	// Everything sealed: no plain secret in the rotation.
	for _, s := range rot.Secrets {
		if string(s.Ciphertext) == tok || len(s.Nonce) == 0 {
			t.Fatalf("%s is not sealed", s.Name)
		}
	}
	// The store takes it; the key source then answers the new key.
	must(t, e.st.RotateServiceKey(ctx, rot))
	after, err := r.RouteKeys(ctx, ref)
	must(t, err)
	if len(after) != len(before) {
		t.Fatalf("%d keys after, %d before", len(after), len(before))
	}
	for _, k := range after {
		if k.Class == "service_role" && k.KID != newKey.KID {
			t.Fatalf("source answers %s", k.KID)
		}
	}
	if e.secret(ref, "token.service_role") != tok {
		t.Fatal("stored token is not the rotation's")
	}
	// A second rotation made from the first's material drops the new key.
	rot2, err := r.NewRotation(ctx, ref)
	must(t, err)
	if rot2.DropKID != newKey.KID {
		t.Fatalf("second rotation drops %s", rot2.DropKID)
	}
	if _, err := r.NewRotation(ctx, "nosuchproject000000"); err == nil {
		t.Fatal("a rotation of no project")
	}
}

func mustDER(t *testing.T, k any) []byte {
	t.Helper()
	b, err := x509.MarshalPKCS8PrivateKey(k)
	must(t, err)
	return b
}

func TestFailpoint_IsTheAsBuiltOne(t *testing.T) {
	e := newEnv(t) // a development node, exit ends the goroutine
	r := e.runner()
	stopped := func(name string) bool {
		done := make(chan bool)
		go func() {
			returned := false
			defer func() { done <- returned }()
			r.Failpoint(name)
			returned = true
		}()
		return !<-done
	}
	must(t, os.WriteFile(e.p.Failpoint(), []byte("rotate:after-swap\n"), 0o600))
	if stopped("rotate:other") {
		t.Fatal("stopped at another name")
	}
	if !stopped("rotate:after-swap") {
		t.Fatal("not stopped at the named point")
	}
	if stopped("rotate:after-swap") {
		t.Fatal("not one shot")
	}
	// A node without the development marker: inert.
	p := nodecfg.Paths{Root: t.TempDir()}
	must(t, os.MkdirAll(filepath.Dir(p.Failpoint()), 0o700))
	must(t, os.WriteFile(p.Failpoint(), []byte("rotate:after-swap"), 0o600))
	prod := New(e.st, e.ag, e.kek, e.cfg, p)
	done := make(chan bool)
	go func() {
		returned := false
		defer func() { done <- returned }()
		prod.Failpoint("rotate:after-swap")
		returned = true
	}()
	if !<-done {
		t.Fatal("stopped on a node without the development marker")
	}
}
