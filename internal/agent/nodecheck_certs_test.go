package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
)

// TestCertificatesRow: every certificate the node serves (the operator's,
// the studio's, the pooler's) is read; the row passes only while each is
// valid for more than 30 days, and names the file, its names and the days
// left otherwise. It never blocks.
func TestCertificatesRow(t *testing.T) {
	day := 24 * time.Hour
	newNode := func(t *testing.T) (*Agent, map[string]string) {
		a := New(nodecfg.Config{Domain: "example.test", StudioDomain: "studio.example.test", PoolerLabel: "db"},
			nodecfg.Paths{Root: t.TempDir()})
		dirs := map[string]string{
			"operator": a.p.TLSDir(),
			"studio":   dashcfg.PathsFor(a.p).StudioTLS(),
			"pooler":   a.p.PoolerTLS(),
		}
		for which, dir := range dirs {
			c, k, _ := testPair(t, []string{"*." + which + ".example.test"}, time.Now().Add(400*day), nil, nil, nil)
			writePair(t, dir, c, k)
		}
		return a, dirs
	}
	a, _ := newNode(t)
	if r := a.certificatesRow(); !r.OK || r.Name != "certificates" || !strings.Contains(r.Detail, "3 certificates") {
		t.Fatalf("far from expiry: %+v", r)
	}
	if Blocking(nodecfg.CheckResult{Name: "certificates"}) {
		t.Error("a failing certificates row blocks")
	}

	for name, c := range map[string]struct {
		write func(t *testing.T, dir string)
		want  []string
	}{
		"29 days": {func(t *testing.T, dir string) {
			c, k, _ := testPair(t, []string{"*.near.example.test"}, time.Now().Add(29*day+time.Hour), nil, nil, nil)
			writePair(t, dir, c, k)
		}, []string{"*.near.example.test", "expires in 29 days", "Renewing certificates"}},
		"expired": {func(t *testing.T, dir string) {
			c, k, _ := testPair(t, []string{"*.old.example.test"}, time.Now().Add(-time.Minute), nil, nil, nil)
			writePair(t, dir, c, k)
		}, []string{"*.old.example.test", "expired", "Renewing certificates"}},
		"not yet valid": {func(t *testing.T, dir string) {
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"*.new.example.test"},
				NotBefore: time.Now().Add(day), NotAfter: time.Now().Add(400 * day)}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
		}, []string{"*.new.example.test", "not valid before"}},
		"garbage": {func(t *testing.T, dir string) {
			os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("not a certificate\n"), 0o644)
		}, []string{"no certificate"}},
		"missing": {func(t *testing.T, dir string) {
			os.Remove(filepath.Join(dir, "cert.pem"))
		}, []string{"no such file"}},
	} {
		for _, which := range []string{"operator", "studio", "pooler"} {
			a, dirs := newNode(t)
			c.write(t, dirs[which])
			r := a.certificatesRow()
			path := filepath.Join(dirs[which], "cert.pem")
			if r.OK || strings.Count(r.Detail, path) != 1 {
				t.Errorf("%s, %s: %+v", name, which, r)
				continue
			}
			for _, w := range c.want {
				if !strings.Contains(r.Detail, w) {
					t.Errorf("%s, %s: detail lacks %q: %s", name, which, w, r.Detail)
				}
			}
		}
	}

	// More than 30 days left, if by hours only, passes.
	a, dirs := newNode(t)
	c, k, _ := testPair(t, []string{"*.edge.example.test"}, time.Now().Add(30*day+12*time.Hour), nil, nil, nil)
	writePair(t, dirs["operator"], c, k)
	if r := a.certificatesRow(); !r.OK {
		t.Errorf("30 days and 12 hours left: %+v", r)
	}

	// Only the files the node serves: no studio or pooler pair without them.
	a = New(nodecfg.Config{Domain: "example.test"}, nodecfg.Paths{Root: t.TempDir()})
	c, k, _ = testPair(t, []string{"*.example.test"}, time.Now().Add(400*day), nil, nil, nil)
	writePair(t, a.p.TLSDir(), c, k)
	if r := a.certificatesRow(); !r.OK || !strings.Contains(r.Detail, "1 certificate") {
		t.Errorf("operator pair only: %+v", r)
	}
	// A development node says its certificates are its own CA's, and how they are renewed.
	os.MkdirAll(filepath.Dir(a.p.NodeJSON()), 0o700)
	os.WriteFile(filepath.Join(filepath.Dir(a.p.NodeJSON()), "dev-mode"), nil, 0o600)
	if r := a.certificatesRow(); !r.OK || !strings.Contains(r.Detail, "development node") {
		t.Errorf("dev node: %+v", r)
	}
	c, k, _ = testPair(t, []string{"*.example.test"}, time.Now().Add(day), nil, nil, nil)
	writePair(t, a.p.TLSDir(), c, k)
	if r := a.certificatesRow(); r.OK || !strings.Contains(r.Detail, "supapaced init --dev") {
		t.Errorf("dev node, near expiry: %+v", r)
	}
	if !slices.Contains(notBlocking, rowCertificates) {
		t.Error("certificates is not among the rows that do not block")
	}
}

func TestGatewayRow_SaysWhy(t *testing.T) {
	a, f := goodNode(t)
	bind := errors.New("docker start: exit status 1: Error response from daemon: failed to bind host port for 0.0.0.0:443:10.212.0.2:443/tcp: address already in use\nsecond line")
	f.ctrs["sp-gateway"].Running = false
	detail := func() string { return rows(t, a)["gateway"].Detail }

	if d := detail(); d != "sp-gateway not running" {
		t.Fatalf("no error stored: %q", d)
	}
	a.gwErr.Store(&gatewayErr{bind})
	d := detail()
	for _, w := range []string{"sp-gateway not running: ", "address already in use", "ss -ltnp 'sport = :443'", "retries every minute"} {
		if !strings.Contains(d, w) {
			t.Errorf("bind error: %q lacks %q", d, w)
		}
	}
	if strings.Contains(d, "\n") {
		t.Errorf("bind error: detail spans lines: %q", d)
	}
	a.gwErr.Store(&gatewayErr{errors.New("docker start: exit status 1: no such device " + strings.Repeat("x", 1000))})
	if d := detail(); !strings.Contains(d, "no such device") || strings.Contains(d, "ss -ltnp") || len(d) > 400 {
		t.Errorf("other error: %q", d)
	}
	a.gwErr.Store(&gatewayErr{})
	if d := detail(); d != "sp-gateway not running" {
		t.Errorf("after success: %q", d)
	}
	// Docker's real wordings: the port is the host's even past the 300-byte
	// cap (a 64-hex endpoint id) and before "bind" (the userland proxy).
	id := strings.Repeat("3f2a6c1e", 8)
	for want, msg := range map[string]string{
		"443":  "docker start: exit status 1: Error response from daemon: failed to set up container networking: driver failed programming external connectivity on endpoint sp-gateway (" + id + "): failed to bind host port for 0.0.0.0:443:10.212.16.2:8443/tcp: address already in use\nError: failed to start containers: sp-gateway",
		"80":   "docker start: exit status 1: Error response from daemon: driver failed programming external connectivity on endpoint sp-gateway (" + id + "): Error starting userland proxy: listen tcp4 0.0.0.0:80: bind: address already in use",
		"8443": "docker start: exit status 1: Error response from daemon: Bind for [::]:8443 failed: port is already allocated",
	} {
		a.gwErr.Store(&gatewayErr{errors.New(msg)})
		if d := detail(); !strings.Contains(d, "ss -ltnp 'sport = :"+want+"'") || len(d) > 600 {
			t.Errorf("port %s: %q", want, d)
		}
	}
	a.gwErr.Store(&gatewayErr{errors.New("a\nb")})
	if d := detail(); !strings.HasSuffix(d, ": a b") {
		t.Errorf("lines not joined by a space: %q", d)
	}
	a.gwErr.Store(&gatewayErr{errors.New("docker create: exit status 1: No such image: x")})
	delete(f.ctrs, "sp-gateway")
	if d := detail(); !strings.Contains(d, "absent: docker create") {
		t.Errorf("absent: %q", d)
	}
	a.gwErr.Store(&gatewayErr{})
	if d := detail(); d != "sp-gateway absent" {
		t.Errorf("absent after success: %q", d)
	}
}

func TestEnsureGateway_RecordsAndClearsError(t *testing.T) {
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	writeTLS(t, a)
	f.failVerb["start"] = errors.New("docker start: exit status 1: boom")
	f.ctrs["sp-gateway"].Running = false
	if err := a.EnsureGateway(context.Background()); err == nil {
		t.Fatal("ensure passed with a failing start")
	}
	if g := a.gwErr.Load(); g == nil || g.err == nil {
		t.Fatal("failed ensure not recorded")
	}
	delete(f.failVerb, "start")
	if err := a.EnsureGateway(context.Background()); err != nil {
		t.Fatal(err)
	}
	if g := a.gwErr.Load(); g == nil || g.err != nil {
		t.Fatal("successful ensure did not clear it")
	}
}
