package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/poolcfg"
)

// meta.password has one form, 64 lower-case hexadecimal characters: the
// builder refuses any other, as the platform database's reader of it does,
// and creates nothing.
func TestPoolerArgs_MetaPasswordOfAnotherFormIsRefused(t *testing.T) {
	for _, other := range []string{"pw:elsewhere.test/5432#x", strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("a", 65)} {
		x := newPoolFix(t)
		x.secrets(t, "M")
		if _, err := x.a.poolerArgs(testPoolerImage); err != nil {
			t.Fatalf("control: %v", err)
		}
		x.secret(t, "meta.password", other)
		if _, err := x.a.poolerArgs(testPoolerImage); err == nil || !strings.Contains(err.Error(), "meta.password") || strings.Contains(err.Error(), other) {
			t.Errorf("meta.password of %d characters of another form: %v", len(other), err)
		}
		if _, err := x.a.EnsurePooler(context.Background()); err == nil {
			t.Errorf("EnsurePooler with meta.password of another form: no error")
		}
		if m := x.f.mutations(); len(m) != 0 {
			t.Errorf("Docker changed: %q", m)
		}
	}
}

// A node that stops being contained while EnsurePooler is at work: the
// container may have been created, and it is not started.
func TestEnsurePooler_NotStartedWhenContainmentFailsMeanwhile(t *testing.T) {
	x := newPoolFix(t)
	x.f.before = func(args []string) {
		if len(args) > 0 && args[0] == "create" {
			x.a.SetContainmentFailed(true)
		}
	}
	if _, err := x.a.EnsurePooler(context.Background()); err != nil {
		t.Logf("EnsurePooler: %v", err)
	}
	x.f.before = nil
	if n := len(x.f.argv("start")); n != 0 {
		t.Fatalf("%d starts on a node that is not contained", n)
	}
	if c := x.ctr(); c != nil && c.Running {
		t.Fatal("the pooler runs on a node that is not contained")
	}
	// Control: contained again, the next round starts it, and it did not end.
	x.a.SetContainmentFailed(false)
	if x.ensure(t) {
		t.Fatal("ended for a pooler that was never started")
	}
	if c := x.ctr(); c == nil || !c.Running {
		t.Fatal("control: not started once contained")
	}
}

// A mark left beside a running pooler (a stop and a kill that both failed,
// or a daemon that ended between the start and the mark's removal) hides no
// later end: the pooler that then exits by itself is reported.
func TestEnsurePooler_AMarkLeftBesideARunningPoolerHidesNoEnd(t *testing.T) {
	x := newPoolFix(t)
	x.ensure(t)
	// Control: the mark of a stop is honoured.
	if err := x.a.StopPooler(context.Background()); err != nil {
		t.Fatal(err)
	}
	if x.ensure(t) {
		t.Fatal("control: ended after StopPooler")
	}
	// A stop and a kill that fail leave the pooler running, marked.
	x.f.failVerb["stop"] = os.ErrDeadlineExceeded
	x.f.failVerb["kill"] = os.ErrDeadlineExceeded
	if err := x.a.StopPooler(context.Background()); err == nil {
		t.Fatal("control: a failed stop and kill: nil")
	}
	delete(x.f.failVerb, "stop")
	delete(x.f.failVerb, "kill")
	if !x.ctr().Running {
		t.Fatal("control: the pooler does not run")
	}
	if x.ensure(t) {
		t.Fatal("ended for a running pooler")
	}
	x.ctr().Running = false // it exits by itself, later
	if !x.ensure(t) {
		t.Fatal("a pooler that exited by itself is not reported: the mark of an earlier, failed stop was kept")
	}
}

// Whatever stands at a secret's name is refused without being read through,
// and without waiting on it.
func TestPoolerArgs_HostileSecretFiles(t *testing.T) {
	for what, put := range map[string]func(p string) error{
		"a FIFO":         func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"a directory":    func(p string) error { return os.Mkdir(p, 0o700) },
		"257 characters": func(p string) error { return os.WriteFile(p, []byte(strings.Repeat("a", 257)), 0o600) },
		"empty":          func(p string) error { return os.WriteFile(p, nil, 0o600) },
		"a space":        func(p string) error { return os.WriteFile(p, []byte(pad("a b", 32)), 0o600) },
		"a tab":          func(p string) error { return os.WriteFile(p, []byte(pad("a\tb", 32)), 0o600) },
		"a NUL":          func(p string) error { return os.WriteFile(p, []byte(pad("a\x00b", 32)), 0o600) },
		"a DEL":          func(p string) error { return os.WriteFile(p, []byte(pad("a\x7fb", 32)), 0o600) },
		"not ASCII":      func(p string) error { return os.WriteFile(p, []byte(pad("aéb", 32)), 0o600) },
		"a line end":     func(p string) error { return os.WriteFile(p, []byte(pad("a", 31)+"\n"), 0o600) },
	} {
		for _, name := range append(slices.Clone(poolerSecretFiles), "meta.password") {
			t.Run(what+" at "+name, func(t *testing.T) {
				x := newPoolFix(t)
				x.secrets(t, "M")
				if _, err := x.a.poolerArgs(testPoolerImage); err != nil {
					t.Fatalf("control: %v", err)
				}
				p := filepath.Join(x.a.p.PoolerSecrets(), name)
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := put(p); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() { _, err := x.a.EnsurePooler(context.Background()); done <- err }()
				select {
				case err := <-done:
					if err == nil || !strings.Contains(err.Error(), name) {
						t.Fatalf("got %v, want a refusal naming %s", err, name)
					}
				case <-time.After(30 * time.Second):
					t.Fatal("EnsurePooler waits on what stands at a secret's name")
				}
				if m := x.f.mutations(); len(m) != 0 {
					t.Fatalf("Docker changed: %q", m)
				}
			})
		}
	}
}

// The zone's pair: a certificate not yet valid, one that also names an
// address, and a file that is no regular file are refused, nothing created.
func TestPoolerArgs_HostilePair(t *testing.T) {
	for what, arrange := range map[string]func(t *testing.T, x *poolFix){
		"a link at cert.pem": func(t *testing.T, x *poolFix) {
			p := filepath.Join(x.a.p.PoolerTLS(), "cert.pem")
			os.Rename(p, p+".real")
			if err := os.Symlink(p+".real", p); err != nil {
				t.Fatal(err)
			}
		},
		"a FIFO at key.pem": func(t *testing.T, x *poolFix) {
			p := filepath.Join(x.a.p.PoolerTLS(), "key.pem")
			os.Remove(p)
			if err := syscall.Mkfifo(p, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a certificate over the size bound": func(t *testing.T, x *poolFix) {
			p := filepath.Join(x.a.p.PoolerTLS(), "cert.pem")
			b, _ := os.ReadFile(p)
			if err := os.WriteFile(p, append(b, []byte(strings.Repeat("\n", 1<<20))...), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"no gateway certificate": func(t *testing.T, x *poolFix) { os.Remove(filepath.Join(x.a.p.TLSDir(), "cert.pem")) },
		"a development node without its CA": func(t *testing.T, x *poolFix) {
			devNode(t, x.a)
		},
	} {
		t.Run(what, func(t *testing.T) {
			x := newPoolFix(t)
			if _, err := x.a.poolerArgs(testPoolerImage); err == nil {
				// the secrets are made by the ensure; the builder alone refuses without them
				t.Fatal("control: the builder accepts a node without secrets")
			}
			x.secrets(t, "M")
			if _, err := x.a.poolerArgs(testPoolerImage); err != nil {
				t.Fatalf("control: %v", err)
			}
			arrange(t, x)
			done := make(chan error, 1)
			go func() { _, err := x.a.EnsurePooler(context.Background()); done <- err }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("no refusal")
				}
				if r := x.row(t); r.OK || r.Detail != err.Error() || Blocking(r) {
					t.Fatalf("row %+v after %v", r, err)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("EnsurePooler waits on the pair")
			}
			if m := x.f.mutations(); len(m) != 0 {
				t.Fatalf("Docker changed: %q", m)
			}
		})
	}
}

// The mount table: the last mount at /proc decides, by its mount options
// or its superblock options; a table without /proc fails the row.
func TestNodeCheck_ProcessVisibilityReadsTheLastProcMount(t *testing.T) {
	a, _ := goodNode(t)
	a.cfg.PoolerLabel = "db"
	mi := filepath.Join(a.p.Root, "proc/self/mountinfo")
	mkdirs(t, filepath.Dir(mi))
	line := func(id, mopts, sopts string) string {
		return id + " 1 0:22 / /proc " + mopts + " shared:13 - proc proc " + sopts + "\n"
	}
	for what, c := range map[string]struct {
		table string
		ok    bool
	}{
		"hidden first, open last":      {line("23", "rw", "rw,hidepid=2") + line("99", "rw", "rw"), false},
		"open first, hidden last":      {line("23", "rw", "rw") + line("99", "rw", "rw,hidepid=invisible"), true},
		"in the mount's own options":   {line("23", "rw,hidepid=invisible", "rw"), true},
		"no optional field":            {"23 1 0:22 / /proc rw - proc proc rw,hidepid=2\n", true},
		"two optional fields":          {"23 1 0:22 / /proc rw shared:1 master:2 - proc proc rw,hidepid=2\n", true},
		"only below another directory": {"23 1 0:22 / /srv/proc rw shared:1 - proc proc rw,hidepid=2\n24 1 0:5 / /dev rw - devtmpfs udev rw\n", false},
		"a prefix of the option":       {line("23", "rw", "rw,hidepid=20"), false},
		"no line at all":               {"", false},
	} {
		if err := os.WriteFile(mi, []byte(c.table), 0o644); err != nil {
			t.Fatal(err)
		}
		r, ok := rows(t, a)["process-visibility"]
		if !ok {
			t.Fatalf("%s: no row", what)
		}
		if r.OK != c.ok || Blocking(r) {
			t.Errorf("%s: row %+v, want OK %v and never blocking", what, r, c.ok)
		}
	}
}

// memory.events is read from the container's own cgroup, never through a
// link, and only for an id of the runtime's form.
func TestPoolerMemoryEvents_HostileFileAndID(t *testing.T) {
	x := newPoolFix(t)
	x.ensure(t)
	ctx := context.Background()
	dir := filepath.Join(x.a.p.Root, "sys/fs/cgroup/system.slice", "docker-"+x.ctr().ID+".scope")
	mkdirs(t, dir)
	real := filepath.Join(t.TempDir(), "events")
	if err := os.WriteFile(real, []byte("max 5\noom_kill 6\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "memory.events"), []byte("max 1\noom_kill 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if max, oom, err := x.a.PoolerMemoryEvents(ctx); err != nil || max != 1 || oom != 2 {
		t.Fatalf("control: %d %d %v", max, oom, err)
	}
	os.Remove(filepath.Join(dir, "memory.events"))
	if err := os.Symlink(real, filepath.Join(dir, "memory.events")); err != nil {
		t.Fatal(err)
	}
	if max, oom, err := x.a.PoolerMemoryEvents(ctx); err == nil {
		t.Fatalf("a link at memory.events is read: %d %d", max, oom)
	}
	// A file far over a page of counts: only its start is read, and it fails
	// or answers at once.
	os.Remove(filepath.Join(dir, "memory.events"))
	if err := os.WriteFile(filepath.Join(dir, "memory.events"), []byte(strings.Repeat("low 0\n", 1<<16)+"max 1\noom_kill 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.a.PoolerMemoryEvents(ctx); err == nil {
		t.Fatal("counts beyond the read bound were read")
	}
}

// Every kind of the job launcher's table has its row in the builders' table.
func TestBuilders_EveryJobKindHasARow(t *testing.T) {
	out := builderOutputs(t)
	for kind := range jobKinds {
		if len(out["job "+kind]) == 0 {
			t.Errorf("the job kind %s has no row in the builders' table", kind)
		}
	}
}

// The gate's rule for the pooler's addresses holds on a node without a
// pooler label too, and names nothing where the node's configuration gives
// the pooler no address (the gateway configured at it).
func TestGate_PoolerAddressRuleWithoutALabel(t *testing.T) {
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	tenants(a, f, s)
	ctx := context.Background()
	if a.cfg.PoolerLabel != "" {
		t.Fatal("control: the test node has a pooler label")
	}
	if err := a.CheckContainment(ctx, s); err != nil {
		t.Fatalf("control: %v", err)
	}
	f.ctr(fakeCtr{Name: "squatter", Running: true, CapDrop: []string{"ALL"}, Nets: map[string]string{ingressNet: poolcfg.Static(a.cfg).PoolerIngress.String()}})
	wantContainment(t, a.CheckContainment(ctx, s), "squatter")
	delete(f.ctrs, "squatter")
	// The gateway at the ingress subnet's third address: no pooler address
	// there, and no refusal of the gateway.
	a.cfg.GatewayIngressIP = "10.212.8.3"
	if got := poolcfg.Static(a.cfg).PoolerIngress; got.IsValid() {
		t.Fatalf("control: the pooler's ingress address is %s", got)
	}
	f.ctrs[gatewayName].Nets[ingressNet] = "10.212.8.3"
	if err := a.CheckContainment(ctx, s); err != nil {
		t.Fatalf("a gateway configured at the ingress subnet's third address is refused: %v", err)
	}
}

// pairOf writes the zone's pair with a certificate changed by change.
func pairOf(t *testing.T, x *poolFix, change func(c *x509.Certificate)) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "test"},
		DNSNames: []string{"*.db.sp.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	change(tmpl)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	writePair(t, x.a.p.PoolerTLS(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
}

// A certificate that is not valid yet, or that names an address or
// a URI beside the zone's wildcard, is refused; control: the same
// certificate unchanged is accepted.
func TestPoolerArgs_PairNotYetValidOrOfOtherNameKinds(t *testing.T) {
	u, err := url.Parse("https://db.sp.test/")
	if err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func(c *x509.Certificate){
		"not valid yet": func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(time.Hour)
			c.NotAfter = time.Now().Add(2 * time.Hour)
		},
		"an address": func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(10, 212, 8, 3)} },
		"a URI":      func(c *x509.Certificate) { c.URIs = []*url.URL{u} },
	} {
		t.Run(what, func(t *testing.T) {
			x := newPoolFix(t)
			x.secrets(t, "M")
			pairOf(t, x, func(*x509.Certificate) {})
			if _, err := x.a.poolerArgs(testPoolerImage); err != nil {
				t.Fatalf("control: %v", err)
			}
			pairOf(t, x, change)
			if _, err := x.a.poolerArgs(testPoolerImage); err == nil {
				t.Fatal("accepted")
			}
			if _, err := x.a.EnsurePooler(context.Background()); err == nil {
				t.Fatal("EnsurePooler: no error")
			}
			if m := x.f.mutations(); len(m) != 0 {
				t.Fatalf("Docker changed: %q", m)
			}
		})
	}
}

// api.secret with the content of meta.password is refused as with any
// other secret's.
func TestPoolerArgs_ApiSecretIsNotTheRegistryPassword(t *testing.T) {
	x := newPoolFix(t)
	x.secrets(t, "M")
	if _, err := x.a.poolerArgs(testPoolerImage); err != nil {
		t.Fatalf("control: %v", err)
	}
	x.secret(t, "api.secret", testMeta)
	_, err := x.a.EnsurePooler(context.Background())
	if err == nil || !strings.Contains(err.Error(), "api.secret") || strings.Contains(err.Error(), testMeta) {
		t.Fatalf("api.secret equal to meta.password: %v", err)
	}
	if m := x.f.mutations(); len(m) != 0 {
		t.Fatalf("Docker changed: %q", m)
	}
}

// A pooler found on other networks or addresses than its two is made
// again, whether it runs or not; control: one as it should be is left.
func TestEnsurePooler_ANetworkChangeRecreates(t *testing.T) {
	for what, change := range map[string]func(c *fakeCtr){
		"another address on ingress":  func(c *fakeCtr) { c.Nets[ingressNet] = "10.212.8.9" },
		"another address on platform": func(c *fakeCtr) { c.Nets[platformNet] = "10.212.0.9" },
		"a third network":             func(c *fakeCtr) { c.Nets["proj-"+testRef] = "10.213.3.140" },
		"running, off platform":       func(c *fakeCtr) { delete(c.Nets, platformNet) },
		"off ingress":                 func(c *fakeCtr) { delete(c.Nets, ingressNet) },
	} {
		for _, running := range []bool{true, false} {
			if what == "running, off platform" && !running {
				continue // a created pooler not yet attached is attached and started, not made again
			}
			t.Run(fmt.Sprintf("%s running=%v", what, running), func(t *testing.T) {
				x := newPoolFix(t)
				x.ensure(t)
				id := x.ctr().ID
				x.f.resetLog()
				x.ensure(t)
				if m := x.f.mutations(); len(m) != 0 || x.ctr().ID != id {
					t.Fatalf("control: a pooler as it should be was touched: %q", m)
				}
				if !running {
					if err := x.a.StopPooler(context.Background()); err != nil {
						t.Fatal(err)
					}
				}
				change(x.ctr())
				x.ensure(t)
				c := x.ctr()
				if c == nil || c.ID == id || !c.Running {
					t.Fatalf("not made again: %+v", c)
				}
				if c.Nets[ingressNet] != "10.212.8.3" || c.Nets[platformNet] != "10.212.0.8" || len(c.Nets) != 2 {
					t.Fatalf("networks after the ensure: %v", c.Nets)
				}
				if r := x.row(t); !r.OK {
					t.Fatalf("row %+v", r)
				}
			})
		}
	}
}

// The configuration label changes with the profile, with a setting that is
// no secret and with the attachment; it does not change with a secret's
// value.
func TestPoolerLabel_FollowsWhatIsNoSecret(t *testing.T) {
	x := newPoolFix(t)
	x.secrets(t, "M")
	ctx := context.Background()
	p, err := x.a.poolerArgs(x.image)
	if err != nil {
		t.Fatal(err)
	}
	base, err := x.a.poolerConf(ctx, p, x.image)
	if err != nil {
		t.Fatal(err)
	}
	conf := func(change func(p *poolerPlan)) string {
		t.Helper()
		q := p
		q.opts, q.cmd, q.env, q.connect = slices.Clone(p.opts), slices.Clone(p.cmd), slices.Clone(p.env), slices.Clone(p.connect)
		change(&q)
		c, err := x.a.poolerConf(ctx, q, x.image)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if conf(func(*poolerPlan) {}) != base {
		t.Fatal("control: the label of the same plan differs")
	}
	env := func(name, value string) func(p *poolerPlan) {
		return func(p *poolerPlan) {
			for i, kv := range p.env {
				if strings.HasPrefix(kv, name+"=") {
					p.env[i] = name + "=" + value
					return
				}
			}
			t.Fatalf("no %s in the environment", name)
		}
	}
	for _, n := range poolerSecretEnv {
		if conf(env(n, "another-value-of-the-secret")) != base {
			t.Errorf("the label changes with the value of %s", n)
		}
	}
	for _, n := range poolerMandatory {
		if slices.Contains(poolerSecretEnv, n) {
			continue
		}
		if conf(env(n, "another")) == base {
			t.Errorf("the label does not change with the value of %s", n)
		}
	}
	if conf(func(p *poolerPlan) { p.env = append(p.env, "FURTHER=1") }) == base {
		t.Error("the label does not change with a further variable")
	}
	if conf(func(p *poolerPlan) { p.connect[3] = "10.212.0.9" }) == base {
		t.Error("the label does not change with the attachment's address")
	}
	if err := os.WriteFile(x.a.seccompFile(), []byte(`{"defaultAction":"SCMP_ACT_ALLOW"}`), 0o444); err != nil {
		if err = os.Remove(x.a.seccompFile()); err == nil {
			err = os.WriteFile(x.a.seccompFile(), []byte(`{"defaultAction":"SCMP_ACT_ALLOW"}`), 0o444)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if conf(func(*poolerPlan) {}) == base {
		t.Error("the label does not change with the profile")
	}
}

// A pooler that exits while its start is waited for ends the wait at once,
// with an error that says so; the next round says it ended.
func TestEnsurePooler_AStartThatExitsEndsTheWait(t *testing.T) {
	x := newPoolFix(t)
	t.Cleanup(swap(&poolerHealth, func(context.Context, []byte) error {
		if c := x.ctr(); c != nil {
			x.f.mu.Lock()
			c.Running = false // the migrate step failed: the container is gone
			x.f.mu.Unlock()
		}
		return errors.New("fake: connection refused")
	}))
	start := time.Now()
	_, err := x.a.EnsurePooler(context.Background())
	if err == nil || !strings.Contains(err.Error(), "stopped before it answered") {
		t.Fatalf("got %v, want the stop said", err)
	}
	if took := time.Since(start); took > poolerHealthWait/2 {
		t.Fatalf("the wait went on for %v after the pooler had exited", took)
	}
	t.Cleanup(swap(&poolerHealth, func(context.Context, []byte) error { return nil }))
	ended, err := x.a.EnsurePooler(context.Background())
	if err != nil || !ended {
		t.Fatalf("the next round: ended %v, %v", ended, err)
	}
}

// A stopped pooler has no counts to read, whatever its cgroup file holds;
// and an id that is not of the runtime's form is put in no path.
func TestPoolerMemoryEvents_StoppedAndIDForm(t *testing.T) {
	x := newPoolFix(t)
	x.ensure(t)
	ctx := context.Background()
	scope := func(id string) string {
		return filepath.Join(x.a.p.Root, "sys/fs/cgroup/system.slice", "docker-"+id+".scope")
	}
	good := []byte("max 1\noom_kill 2\n")
	mkdirs(t, scope(x.ctr().ID))
	if err := os.WriteFile(filepath.Join(scope(x.ctr().ID), "memory.events"), good, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.a.PoolerMemoryEvents(ctx); err != nil {
		t.Fatalf("control: %v", err)
	}
	x.ctr().Running = false
	if _, _, err := x.a.PoolerMemoryEvents(ctx); err == nil {
		t.Fatal("a stopped pooler's file is read")
	}
	x.ctr().Running = true
	// An id that would name another directory once joined into the path.
	other := "a/../other"
	mkdirs(t, filepath.Clean(scope(other)))
	if err := os.WriteFile(filepath.Join(filepath.Clean(scope(other)), "memory.events"), good, 0o644); err != nil {
		t.Fatal(err)
	}
	x.f.mu.Lock()
	x.f.ctrs[poolcfg.PoolerName].ID = other
	x.f.mu.Unlock()
	if max, oom, err := x.a.PoolerMemoryEvents(ctx); err == nil {
		t.Fatalf("an id of another form was put in a path: read %d %d", max, oom)
	}
}
