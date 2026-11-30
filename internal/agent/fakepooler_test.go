package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

// The fake runtime's answer to the pooler row's read of a container's
// command and environment: the command after the image in the argv that made
// it, and the environment file that argv named, as it was written.
func init() {
	fakeVerbs[poolerProcFormat] = func(f *fakeHost, args []string, _ []byte) (string, error) {
		c, ok := f.resolve(positional(args)[0])
		if !ok {
			return "", errors.New("docker: no such container")
		}
		var cmd, env []string
		if pos := positional(c.Argv); len(pos) > 1 {
			cmd = pos[1:]
		}
		if w, ok := f.writes[flagValue(c.Argv, "--env-file")]; ok {
			env = strings.Split(strings.TrimSuffix(string(w.Data), "\n"), "\n")
		}
		a, _ := json.Marshal(cmd)
		b, _ := json.Marshal(env)
		return string(a) + " " + string(b) + "\n", nil
	}
}

// poolFix is a fake node with a pooler label, ready for EnsurePooler: the
// platform's networks and the gateway (healthy), the profile, the pooler's
// image in the store, meta.password as the platform database's ensure
// leaves it, the gateway's certificate and the zone's pair, and a health
// call that answers.
type poolFix struct {
	a      *Agent
	f      *fakeHost
	s      Spec
	ad     poolcfg.Addrs
	image  string
	health atomic.Int32 // calls of the health seam
	// healthErr, when set, is the health call's answer.
	healthErr atomic.Pointer[error]
	gwKey     *ecdsa.PrivateKey
}

const testMeta = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func newPoolFix(t *testing.T) *poolFix {
	t.Helper()
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	return poolerOn(t, a, f, s)
}

// poolerOn gives a's node the label db and what EnsurePooler needs (meta.password
// only when the platform database's ensure has not made it).
func poolerOn(t *testing.T, a *Agent, f *fakeHost, s Spec) *poolFix {
	t.Helper()
	a.cfg.PoolerLabel = "db"
	ad, err := poolcfg.For(a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeSeccomp(t, a)
	img, err := nodecfg.SupavisorImage()
	if err != nil {
		t.Fatal(err)
	}
	f.images[img] = "sha256:" + strings.Repeat("2", 64)
	x := &poolFix{a: a, f: f, s: s, ad: ad, image: img}
	if err := os.MkdirAll(a.p.PoolerSecrets(), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(a.p.PoolerSecrets(), "meta.password")); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(filepath.Join(a.p.PoolerSecrets(), "meta.password"), []byte(testMeta), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The gateway's own pair and the zone's.
	gwCert, gwKey, k := testPair(t, []string{"*.sp.test"}, time.Now().Add(time.Hour), nil, nil, nil)
	x.gwKey = k
	writePair(t, a.p.TLSDir(), gwCert, gwKey)
	x.pair(t, []string{"*.db.sp.test"}, nil, nil)
	t.Cleanup(swap(&poolerHealth, func(ctx context.Context, secret []byte) error {
		x.health.Add(1)
		if len(secret) == 0 {
			return errors.New("fake: no API secret")
		}
		if p := x.healthErr.Load(); p != nil {
			return *p
		}
		return nil
	}))
	t.Cleanup(swap(&cpPoll, time.Millisecond))
	return x
}

// pair writes the zone's pair at /etc/supapace/tls-pooler with the DNS
// names given, signed by parent (self-signed when nil).
func (x *poolFix) pair(t *testing.T, names []string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) {
	t.Helper()
	c, k, _ := testPair(t, names, time.Now().Add(time.Hour), parent, parentKey, nil)
	writePair(t, x.a.p.PoolerTLS(), c, k)
}

// testPair issues a P-256 server certificate for names valid until
// notAfter, signed by parent (self-signed when nil), with key when given.
func testPair(t *testing.T, names []string, notAfter time.Time, parent *x509.Certificate, parentKey, key *ecdsa.PrivateKey) (certPEM, keyPEM []byte, k *ecdsa.PrivateKey) {
	t.Helper()
	k = key
	if k == nil {
		var err error
		if k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "test"},
		DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	signer, signerKey := tmpl, k
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &k.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), k
}

// testCA issues a CA certificate and writes it as the node's CA.
func testCA(t *testing.T, a *Agent) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	if err := os.MkdirAll(a.p.CADir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.p.CADir(), "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return ca, k
}

func writePair(t *testing.T, dir string, certPEM, keyPEM []byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for n, b := range map[string][]byte{"cert.pem": certPEM, "key.pem": keyPEM} {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// devNode writes the development-node marker.
func devNode(t *testing.T, a *Agent) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(filepath.Dir(a.p.NodeJSON()), "dev-mode"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

// ensure runs EnsurePooler and fails the test on an error.
func (x *poolFix) ensure(t *testing.T) bool {
	t.Helper()
	ended, err := x.a.EnsurePooler(context.Background())
	if err != nil {
		t.Fatalf("EnsurePooler: %v", err)
	}
	return ended
}

// secret writes the secret file name with content (root 0600).
func (x *poolFix) secret(t *testing.T, name, content string) {
	t.Helper()
	p := filepath.Join(x.a.p.PoolerSecrets(), name)
	os.Remove(p)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// secrets writes every secret file with a recognisable content of its form
// (marker is in each, upper case), so a test can look for it.
func (x *poolFix) secrets(t *testing.T, marker string) map[string]string {
	t.Helper()
	m := map[string]string{
		"cookie":         pad(marker+"Cookie", 43),
		"vault.key":      pad(marker+"Vault", 32),
		"api.secret":     pad(marker+"Api", 64),
		"metrics.secret": pad(marker+"Metrics", 64),
		"keybase.secret": pad(marker+"Keybase", 64),
	}
	for n, v := range m {
		x.secret(t, n, v)
	}
	return m
}

func pad(s string, n int) string { return (s + strings.Repeat("x", n))[:n] }

// ctr is the fake's sp-pooler, or nil.
func (x *poolFix) ctr() *fakeCtr {
	x.f.mu.Lock()
	defer x.f.mu.Unlock()
	return x.f.ctrs[poolcfg.PoolerName]
}

// poolerRow is the row pooler of CheckPooler (the test fails without exactly one).
func (x *poolFix) row(t *testing.T) nodecfg.CheckResult {
	t.Helper()
	rows := x.a.CheckPooler(context.Background())
	if len(rows) != 1 || rows[0].Name != "pooler" {
		t.Fatalf("CheckPooler rows %+v", rows)
	}
	return rows[0]
}
