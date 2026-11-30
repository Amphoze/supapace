package agent

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

// The image reference the byte-exact test hands the builder: the same text
// on every architecture.
const testPoolerImage = "registry.test/pooler@sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// poolerRecorded is the builder's output for testPoolerImage on the default
// node with the label db: the create's argument list (root as <root>), the
// platform attachment and the environment file's names, each with its value
// where it is not a secret.
const poolerRecorded = `create --name sp-pooler --user 65526:65526 --cap-drop ALL --security-opt no-new-privileges ` +
	`--security-opt seccomp=<root>/var/lib/supapace/platform/seccomp.json --read-only --tmpfs /tmp ` +
	`--memory 1024m --memory-swap 1024m --cpus 2 --pids-limit 1024 --ulimit core=0 --ulimit nofile=16384:16384 ` +
	`--no-healthcheck --ipc private ` +
	`--sysctl net.ipv4.ip_forward=0 --sysctl net.ipv4.conf.all.rp_filter=1 --sysctl net.ipv4.conf.default.rp_filter=1 ` +
	`--sysctl net.ipv4.conf.all.arp_ignore=1 --sysctl net.ipv4.conf.default.arp_ignore=1 --sysctl net.ipv6.conf.all.disable_ipv6=1 ` +
	`--network ingress --ip 10.212.8.3 -p 0.0.0.0:5432:5432 -p 0.0.0.0:6543:6543 ` +
	`-v <root>/var/lib/supapace/platform/pooler/tls:/etc/pooler/tls:ro --label supapace.role=pooler ` +
	`--env-file <root>/var/lib/supapace/platform/pooler/pooler.env` +
	"\ncommand: " + testPoolerImage + " | sh | -c | /app/bin/migrate && exec /app/bin/server" +
	"\nconnect: network connect --ip 10.212.0.8 -- platform sp-pooler" +
	"\nenv: RELEASE_COOKIE" +
	"\nenv: ERL_EPMD_ADDRESS=127.0.0.1" +
	"\nenv: NODE_IP=127.0.0.1" +
	"\nenv: ERL_AFLAGS=-proto_dist inet_tcp -kernel inet_dist_use_interface {127,0,0,1} +hmax 2097152 +hmaxib true +hmaxk true +hmaxel true" +
	"\nenv: VAULT_ENC_KEY" +
	"\nenv: API_JWT_SECRET" +
	"\nenv: METRICS_JWT_SECRET" +
	"\nenv: SECRET_KEY_BASE" +
	"\nenv: DATABASE_URL" +
	"\nenv: REGION=local" +
	"\nenv: GLOBAL_DOWNSTREAM_CERT_PATH=/etc/pooler/tls/cert.pem" +
	"\nenv: GLOBAL_DOWNSTREAM_KEY_PATH=/etc/pooler/tls/key.pem" +
	"\nenv: RLIMIT_NOFILE=16384"

// record renders a plan as poolerRecorded does.
func record(a *Agent, p poolerPlan) string {
	root := a.p.Root
	var b strings.Builder
	b.WriteString(strings.ReplaceAll(strings.Join(p.opts, " "), root, "<root>"))
	b.WriteString("\ncommand: " + strings.Join(p.cmd, " | "))
	b.WriteString("\nconnect: " + strings.Join(p.connect, " "))
	for _, kv := range p.env {
		n, v, _ := strings.Cut(kv, "=")
		if slices.Contains(poolerSecretEnv, n) {
			v = ""
		} else {
			v = "=" + v
		}
		b.WriteString("\nenv: " + n + v)
	}
	return b.String()
}

func TestPoolerArgs_ExactArgvCommandAndEnvironment(t *testing.T) {
	x := newPoolFix(t)
	sec := x.secrets(t, "M")
	p, err := x.a.poolerArgs(testPoolerImage)
	if err != nil {
		t.Fatal(err)
	}
	if got := record(x.a, p); got != poolerRecorded {
		t.Fatalf("builder output\n got %s\nwant %s", got, poolerRecorded)
	}
	// The secrets' values are the files', and the registry's URL names the
	// platform database at its address.
	env := map[string]string{}
	for _, kv := range p.env {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	for k, f := range map[string]string{"RELEASE_COOKIE": "cookie", "VAULT_ENC_KEY": "vault.key", "API_JWT_SECRET": "api.secret",
		"METRICS_JWT_SECRET": "metrics.secret", "SECRET_KEY_BASE": "keybase.secret"} {
		if env[k] != sec[f] {
			t.Errorf("%s is not the content of %s", k, f)
		}
	}
	if want := "ecto://supavisor_meta:" + testMeta + "@10.212.0.7:5432/supavisor"; env["DATABASE_URL"] != want {
		t.Errorf("DATABASE_URL is not the registry's URL")
	}
	// The figure of the variable is the flag's.
	if !slices.Contains(p.opts, fmt.Sprintf("nofile=%d:%d", poolerNoFile, poolerNoFile)) || env["RLIMIT_NOFILE"] != fmt.Sprint(poolerNoFile) {
		t.Errorf("RLIMIT_NOFILE and the nofile limit are not one figure")
	}
	// Mutants of the recorded text: each fails the comparison.
	for what, mutate := range map[string]func(p *poolerPlan){
		"no RLIMIT_NOFILE": func(p *poolerPlan) {
			p.env = slices.DeleteFunc(p.env, func(s string) bool { return strings.HasPrefix(s, "RLIMIT_NOFILE=") })
		},
		"the image's own command": func(p *poolerPlan) { p.cmd = p.cmd[:1] },
		"ingress without --ip": func(p *poolerPlan) {
			i := slices.Index(p.opts, "--ip")
			p.opts = slices.Delete(slices.Clone(p.opts), i, i+2)
		},
		"platform without --ip": func(p *poolerPlan) { p.connect = []string{"network", "connect", "--", platformNet, poolcfg.PoolerName} },
	} {
		m := p
		m.opts, m.cmd, m.env = slices.Clone(p.opts), slices.Clone(p.cmd), slices.Clone(p.env)
		mutate(&m)
		if record(x.a, m) == poolerRecorded {
			t.Errorf("mutant %q matches the recorded text", what)
		}
	}
}

func TestPoolerArgs_RefusesEachMissingMandatorySetting(t *testing.T) {
	x := newPoolFix(t)
	x.secrets(t, "M")
	p, err := x.a.poolerArgs(testPoolerImage)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPoolerEnv(p.env); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, n := range poolerMandatory {
		t.Run("variable "+n, func(t *testing.T) {
			env := slices.DeleteFunc(slices.Clone(p.env), func(s string) bool { return strings.HasPrefix(s, n+"=") })
			if err := checkPoolerEnv(env); err == nil || !strings.Contains(err.Error(), n) {
				t.Fatalf("without %s: %v", n, err)
			}
			empty := slices.Clone(p.env)
			for i, kv := range empty {
				if strings.HasPrefix(kv, n+"=") {
					empty[i] = n + "="
				}
			}
			if err := checkPoolerEnv(empty); err == nil {
				t.Fatalf("%s empty: accepted", n)
			}
		})
	}
	for _, f := range append(slices.Clone(poolerSecretFiles), "meta.password") {
		path := filepath.Join(x.a.p.PoolerSecrets(), f)
		orig, _ := os.ReadFile(path)
		restore := func() { os.Remove(path); os.WriteFile(path, orig, 0o600) }
		t.Run("file "+f, func(t *testing.T) {
			defer restore()
			os.Remove(path)
			if _, err := x.a.poolerArgs(testPoolerImage); err == nil || !strings.Contains(err.Error(), f) {
				t.Fatalf("without %s: %v", f, err)
			}
		})
		for _, mode := range []os.FileMode{0o644, 0o640, 0o400, 0o700} {
			t.Run(fmt.Sprintf("mode %s %o", f, mode), func(t *testing.T) {
				defer restore()
				os.Chmod(path, mode)
				if _, err := x.a.poolerArgs(testPoolerImage); err == nil || !strings.Contains(err.Error(), f) {
					t.Fatalf("%s at %o: %v", f, mode, err)
				}
			})
		}
		t.Run("link "+f, func(t *testing.T) {
			defer restore()
			os.Rename(path, path+".real")
			defer os.Remove(path + ".real")
			os.Symlink(path+".real", path)
			if _, err := x.a.poolerArgs(testPoolerImage); err == nil {
				t.Fatalf("%s as a link: accepted", f)
			}
		})
	}
	// A value that would end its line in the environment file.
	x.secret(t, "keybase.secret", pad("M", 63)+"\n")
	if _, err := x.a.poolerArgs(testPoolerImage); err == nil || strings.Contains(err.Error(), "MMMM") {
		t.Fatalf("a secret with a newline: %v", err)
	}
}

func TestPoolerArgs_RefusesRootTheGatewaysKeyAWrongNameAWrongKeyLength(t *testing.T) {
	for what, c := range map[string]struct {
		arrange func(t *testing.T, x *poolFix)
		want    string
	}{
		"root": {func(t *testing.T, x *poolFix) { t.Cleanup(swap(&poolerUID, 0)) }, "uid 0"},
		"the gateway's key": {func(t *testing.T, x *poolFix) {
			c, k, _ := testPair(t, []string{"*.db.sp.test"}, time.Now().Add(time.Hour), nil, nil, x.gwKey)
			writePair(t, x.a.p.PoolerTLS(), c, k)
		}, "gateway"},
		"another zone":    {func(t *testing.T, x *poolFix) { x.pair(t, []string{"*.other.sp.test"}, nil, nil) }, "*.db.sp.test"},
		"a further name":  {func(t *testing.T, x *poolFix) { x.pair(t, []string{"*.db.sp.test", "db.sp.test"}, nil, nil) }, "*.db.sp.test"},
		"vault.key of 20": {func(t *testing.T, x *poolFix) { x.secret(t, "vault.key", pad("v", 20)) }, "vault.key"},
		"cookie over 63":  {func(t *testing.T, x *poolFix) { x.secret(t, "cookie", pad("c", 64)) }, "cookie"},
		"pair that differ": {func(t *testing.T, x *poolFix) {
			c, _, _ := testPair(t, []string{"*.db.sp.test"}, time.Now().Add(time.Hour), nil, nil, nil)
			os.WriteFile(filepath.Join(x.a.p.PoolerTLS(), "cert.pem"), c, 0o600)
		}, "match"},
		"expired": {func(t *testing.T, x *poolFix) {
			c, k, _ := testPair(t, []string{"*.db.sp.test"}, time.Now().Add(-time.Minute), nil, nil, nil)
			writePair(t, x.a.p.PoolerTLS(), c, k)
		}, "expired"},
		"configuration": {func(t *testing.T, x *poolFix) { x.a.cfg.GatewayIngressIP = "10.212.8.3" }, "gateway_ingress_ip"},
	} {
		t.Run(what, func(t *testing.T) {
			x := newPoolFix(t)
			x.secrets(t, "M")
			if _, err := x.a.poolerArgs(testPoolerImage); err != nil {
				t.Fatalf("control: %v", err)
			}
			c.arrange(t, x)
			_, err := x.a.poolerArgs(testPoolerImage)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error naming %q", err, c.want)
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

func TestPoolerArgs_ApiSecretIsItsOwnAndNoClaimValidators(t *testing.T) {
	for _, other := range []string{"metrics.secret", "keybase.secret", "cookie", "vault.key"} {
		t.Run(other, func(t *testing.T) {
			x := newPoolFix(t)
			sec := x.secrets(t, "M")
			x.secret(t, "api.secret", sec[other])
			_, err := x.a.EnsurePooler(context.Background())
			if err == nil || !strings.Contains(err.Error(), "api.secret") || strings.Contains(err.Error(), sec[other]) {
				t.Fatalf("api.secret equal to %s: %v", other, err)
			}
			if m := x.f.mutations(); len(m) != 0 {
				t.Fatalf("Docker changed: %q", m)
			}
		})
	}
	x := newPoolFix(t)
	x.secrets(t, "M")
	p, err := x.a.poolerArgs(testPoolerImage)
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range p.env {
		if strings.HasPrefix(kv, "JWT_CLAIM_VALIDATORS") {
			t.Fatalf("environment holds %q", kv)
		}
	}
	if err := checkPoolerEnv(append(slices.Clone(p.env), "JWT_CLAIM_VALIDATORS={}")); err == nil {
		t.Fatal("an environment with claim validators passes the check")
	}
}

func TestPoolerArgs_NoSecretInArgvOrLabel(t *testing.T) {
	x := newPoolFix(t)
	sec := x.secrets(t, "Q")
	x.ensure(t)
	c := x.ctr()
	if c == nil || !c.Running {
		t.Fatal("control: no pooler running")
	}
	var all []string
	for _, args := range x.f.argv() {
		all = append(all, strings.Join(args, " "))
	}
	for k, v := range c.Labels {
		all = append(all, k+"="+v)
	}
	for _, v := range append(slices.Collect(maps.Values(sec)), testMeta) {
		for _, s := range all {
			if strings.Contains(s, v) {
				t.Fatalf("a secret in %q", s)
			}
		}
	}
	// The environment file held them, root 0600, and is gone.
	env := filepath.Join(x.a.p.PlatformDir(), "pooler", "pooler.env")
	w, ok := x.f.writes[env]
	if !ok || w.Mode != 0o600 || !strings.Contains(string(w.Data), sec["api.secret"]) {
		t.Fatalf("environment file %+v %v", w.Mode, ok)
	}
	if _, err := os.Lstat(env); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("environment file left: %v", err)
	}
}

func TestPoolerArgs_NoRestartPolicy(t *testing.T) {
	x := newPoolFix(t)
	x.ensure(t)
	creates := x.f.argv("create")
	if len(creates) != 1 {
		t.Fatalf("creates %q", creates)
	}
	if slices.Contains(creates[0], "--restart") {
		t.Fatalf("a restart policy: %q", creates[0])
	}
	if r := x.ctr().Restart; r != "no" {
		t.Fatalf("restart %q", r)
	}
	// A pooler with a policy fails its row.
	x.ctr().Restart = "unless-stopped"
	if r := x.row(t); r.OK || !strings.Contains(r.Detail, "restart") {
		t.Fatalf("row %+v", r)
	}
}

func TestEnsurePooler_AbsentOrForeignPairIsAFailingRowNotALoop(t *testing.T) {
	for what, c := range map[string]struct {
		arrange func(t *testing.T, x *poolFix)
		want    string
	}{
		"no pair": {func(t *testing.T, x *poolFix) { os.RemoveAll(x.a.p.PoolerTLS()) },
			"the zone's certificate pair is absent: run supapaced init"},
		"another zone's pair": {func(t *testing.T, x *poolFix) { x.pair(t, []string{"*.other.sp.test"}, nil, nil) },
			"*.db.sp.test"},
		"another CA's pair on a development node": {func(t *testing.T, x *poolFix) {
			devNode(t, x.a)
			testCA(t, x.a)
			other, otherKey := testCA(t, newPoolFix(t).a)
			x.pair(t, []string{"*.db.sp.test"}, other, otherKey)
		}, "node's CA"},
	} {
		t.Run(what, func(t *testing.T) {
			x := newPoolFix(t)
			c.arrange(t, x)
			for round := 1; round <= 2; round++ {
				_, err := x.a.EnsurePooler(context.Background())
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("round %d: %v, want %q", round, err, c.want)
				}
				if r := x.row(t); r.OK || r.Detail != err.Error() || Blocking(r) {
					t.Fatalf("round %d: row %+v, blocking %v", round, r, Blocking(r))
				}
				if m := x.f.mutations(); len(m) != 0 {
					t.Fatalf("round %d: Docker changed: %q", round, m)
				}
			}
		})
	}
	// Control: the zone's pair of the node's CA on a development node.
	x := newPoolFix(t)
	devNode(t, x.a)
	ca, caKey := testCA(t, x.a)
	x.pair(t, []string{"*.db.sp.test"}, ca, caKey)
	x.ensure(t)
	if c := x.ctr(); c == nil || !c.Running {
		t.Fatal("control: no pooler")
	}
	if r := x.row(t); !r.OK {
		t.Fatalf("control row %+v", r)
	}
}

func TestEnsurePooler_AddressInUseIsARefusal(t *testing.T) {
	inUse := errors.New("docker: Error response from daemon: failed to set up container networking: Address already in use")
	for _, at := range []string{"network connect", "start"} {
		t.Run(at, func(t *testing.T) {
			x := newPoolFix(t)
			x.f.failVerb[at] = inUse
			_, err := x.a.EnsurePooler(context.Background())
			if err == nil || !strings.Contains(err.Error(), "10.212.8.3") || !strings.Contains(err.Error(), "10.212.0.8") {
				t.Fatalf("got %v, want an error naming both addresses", err)
			}
			if n := len(x.f.argv(strings.Fields(at)...)); n != 1 {
				t.Fatalf("%d %s calls, want 1", n, at)
			}
			for _, args := range x.f.argv("network", "connect") {
				if flagValue(args, "--ip") == "" {
					t.Fatalf("an attachment without --ip: %q", args)
				}
			}
			for _, args := range x.f.argv("create") {
				if flagValue(args, "--ip") == "" {
					t.Fatalf("a create without --ip: %q", args)
				}
			}
			if x.health.Load() != 0 {
				t.Fatal("health asked after a refused start")
			}
		})
	}
	// The fake's own check: another container on ingress at the pooler's
	// address makes the start fail as the runtime does.
	x := newPoolFix(t)
	x.f.ctr(fakeCtr{Name: "squatter", Running: true, CapDrop: []string{"ALL"}, Nets: map[string]string{ingressNet: "10.212.8.3"}})
	if _, err := x.a.EnsurePooler(context.Background()); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("a squatter on the address: %v", err)
	}
	if n := len(x.f.argv("start")); n != 1 {
		t.Fatalf("%d starts", n)
	}
}

func TestCheckPooler_ComparesItsAddressOnEachNetwork(t *testing.T) {
	x := newPoolFix(t)
	x.ensure(t)
	if r := x.row(t); !r.OK {
		t.Fatalf("control: %+v", r)
	}
	for _, n := range []string{ingressNet, platformNet} {
		c := x.ctr()
		saved := c.Nets[n]
		c.Nets[n] = "10.212.0.99"
		r := x.row(t)
		if r.OK || !strings.Contains(r.Detail, "on "+n) {
			t.Errorf("%s at another address: %+v", n, r)
		}
		delete(c.Nets, n)
		if r := x.row(t); r.OK || !strings.Contains(r.Detail, n) {
			t.Errorf("%s detached: %+v", n, r)
		}
		c.Nets[n] = saved
	}
	x.ctr().Nets["proj-"+testRef] = "10.213.3.140"
	if r := x.row(t); r.OK {
		t.Errorf("a third network: %+v", r)
	}
}

func TestPoolerLabel_CertificateChangeCopiesAndDoesNotRecreate(t *testing.T) {
	x := newPoolFix(t)
	x.ensure(t)
	before := *x.ctr()
	x.pair(t, []string{"*.db.sp.test"}, nil, nil)
	want, _ := os.ReadFile(filepath.Join(x.a.p.PoolerTLS(), "cert.pem"))
	x.f.resetLog()
	x.ensure(t)
	if m := x.f.mutations(); len(m) != 0 {
		t.Fatalf("Docker changed for a new certificate: %q", m)
	}
	got, _ := os.ReadFile(filepath.Join(x.a.p.PlatformDir(), "pooler", "tls", "cert.pem"))
	if string(got) != string(want) {
		t.Fatal("the new certificate is not copied")
	}
	w := x.f.writes[filepath.Join(x.a.p.PlatformDir(), "pooler", "tls", "key.pem")]
	if w.Mode != 0o400 || w.UID != poolcfg.PoolerUID {
		t.Fatalf("key written %o %d", w.Mode, w.UID)
	}
	if c := x.ctr(); c.ID != before.ID || c.Labels[labelConfig] != before.Labels[labelConfig] {
		t.Fatal("the container changed")
	}
	if r := x.row(t); !r.OK {
		t.Fatalf("row after the copy: %+v", r)
	}
	// Control: another image id under the reference re-creates it.
	x.f.images[x.image] = "sha256:" + strings.Repeat("3", 64)
	x.ensure(t)
	if c := x.ctr(); c.ID == before.ID {
		t.Fatal("control: another image did not re-create the pooler")
	}
}

func TestPooler_WithoutLabelNothingIsCreated(t *testing.T) {
	x := newPoolFix(t)
	x.a.cfg.PoolerLabel = ""
	x.f.resetLog()
	ctx := context.Background()
	if ended, err := x.a.EnsurePooler(ctx); ended || err != nil {
		t.Fatalf("EnsurePooler: %v %v", ended, err)
	}
	if rows := x.a.CheckPooler(ctx); rows != nil {
		t.Fatalf("rows %+v", rows)
	}
	if max, oom, err := x.a.PoolerMemoryEvents(ctx); max != 0 || oom != 0 || err != nil {
		t.Fatalf("memory events %d %d %v", max, oom, err)
	}
	if c := x.f.calls(); len(c) != 0 {
		t.Fatalf("calls %q", c)
	}
	for _, p := range []string{filepath.Join(x.a.p.PlatformDir(), "pooler"), filepath.Join(x.a.p.PoolerSecrets(), "cookie")} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: %v", p, err)
		}
	}
	// A configuration poolcfg.For refuses: nothing either, and the refusal.
	x.a.cfg.PoolerLabel = "db"
	x.a.cfg.GatewayIP = "10.212.0.8"
	_, err := x.a.EnsurePooler(ctx)
	if err == nil || !strings.Contains(err.Error(), "gateway_ip") {
		t.Fatalf("refused configuration: %v", err)
	}
	if r := x.row(t); r.OK || r.Detail != err.Error() {
		t.Fatalf("row %+v", r)
	}
	if m := x.f.mutations(); len(m) != 0 {
		t.Fatalf("Docker changed: %q", m)
	}
}

func TestEnsurePooler_NotStartedWhileNotContained(t *testing.T) {
	x := newPoolFix(t)
	x.a.SetContainmentFailed(true)
	if ended, err := x.a.EnsurePooler(context.Background()); ended || err != nil {
		t.Fatalf("%v %v", ended, err)
	}
	if m := x.f.mutations(); len(m) != 0 {
		t.Fatalf("Docker changed while not contained: %q", m)
	}
	x.a.SetContainmentFailed(false)
	x.ensure(t)
	if c := x.ctr(); c == nil || !c.Running {
		t.Fatal("not started once contained")
	}
	// A stopped pooler is not started again while the flag is set; its row
	// says it is stopped because the node is not contained, and passes.
	if err := x.a.StopPooler(context.Background()); err != nil {
		t.Fatal(err)
	}
	x.a.SetContainmentFailed(true)
	x.f.resetLog()
	x.ensure(t)
	if m := x.f.mutations(); len(m) != 0 || x.ctr().Running {
		t.Fatalf("started while not contained: %q", m)
	}
	if r := x.row(t); !r.OK || !strings.Contains(r.Detail, "not contained") {
		t.Fatalf("row %+v", r)
	}
	x.a.SetContainmentFailed(false)
	if r := x.row(t); r.OK {
		t.Fatalf("a stopped pooler on a contained node passes: %+v", r)
	}
}

func TestStopPooler_StopsThenKillsAndIsNilWhenAbsent(t *testing.T) {
	x := newPoolFix(t)
	ctx := context.Background()
	if err := x.a.StopPooler(ctx); err != nil {
		t.Fatalf("absent: %v", err)
	}
	if m := x.f.mutations(); len(m) != 0 {
		t.Fatalf("absent: %q", m)
	}
	x.ensure(t)
	x.f.resetLog()
	if err := x.a.StopPooler(ctx); err != nil {
		t.Fatal(err)
	}
	stops := x.f.argv("stop")
	if len(stops) != 1 || flagValue(stops[0], "-t") == "" || len(x.f.argv("kill")) != 0 || x.ctr().Running {
		t.Fatalf("stop %q, kills %q", stops, x.f.argv("kill"))
	}
	x.f.resetLog()
	if err := x.a.StopPooler(ctx); err != nil || len(x.f.mutations()) != 0 {
		t.Fatalf("not running: %v %q", err, x.f.mutations())
	}
	// A stop that fails: the kill follows.
	x.ensure(t)
	x.f.failVerb["stop"] = errors.New("docker: timeout")
	x.f.resetLog()
	if err := x.a.StopPooler(ctx); err != nil {
		t.Fatal(err)
	}
	if len(x.f.argv("kill")) != 1 || x.ctr().Running {
		t.Fatalf("no kill after a failed stop: %q", x.f.calls())
	}
	// Both fail: an error.
	x.ensure(t)
	x.f.failVerb["kill"] = errors.New("docker: no")
	if err := x.a.StopPooler(ctx); err == nil {
		t.Fatal("a failed stop and kill: nil")
	}
}

func TestEnsurePooler_SaysWhenItFoundTheContainerExited(t *testing.T) {
	x := newPoolFix(t)
	ctx := context.Background()
	if x.ensure(t) {
		t.Fatal("ended at the first creation")
	}
	if x.ensure(t) {
		t.Fatal("ended for a running pooler")
	}
	// Stopped by StopPooler: not ended.
	if err := x.a.StopPooler(ctx); err != nil {
		t.Fatal(err)
	}
	if x.ensure(t) {
		t.Fatal("ended after StopPooler")
	}
	// Exited by itself: ended, and started again.
	x.ctr().Running = false
	if !x.ensure(t) {
		t.Fatal("not ended for a container that exited by itself")
	}
	if !x.ctr().Running {
		t.Fatal("not started again")
	}
	if x.ensure(t) {
		t.Fatal("ended again once running")
	}
	// Exited by itself with another configuration: ended, and made again.
	x.ctr().Running = false
	x.ctr().Labels[labelConfig] = "other"
	if !x.ensure(t) {
		t.Fatal("not ended for an exited container of another configuration")
	}
	// A start that does not answer: an error, and the next round says ended
	// once it has exited.
	e := errors.New("fake: no answer")
	x.healthErr.Store(&e)
	t.Cleanup(swap(&poolerHealthWait, 20*time.Millisecond))
	x.ctr().Running = false
	ended, err := x.a.EnsurePooler(ctx)
	if !ended || err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("health that fails: %v %v", ended, err)
	}
}

func TestCheckPooler_DetailCarriesNamesNeverValues(t *testing.T) {
	x := newPoolFix(t)
	sec := x.secrets(t, "Z")
	x.ensure(t)
	vals := append(slices.Collect(maps.Values(sec)), testMeta)
	look := func(what string) {
		t.Helper()
		for _, r := range x.a.NodeCheck(context.Background()) {
			for _, v := range vals {
				if strings.Contains(r.Detail, v) || strings.Contains(r.Detail, "Z") && strings.Contains(r.Detail, "xxxx") {
					t.Fatalf("%s: row %s carries a secret: %q", what, r.Name, r.Detail)
				}
			}
		}
	}
	look("running")
	if r := x.row(t); !r.OK {
		t.Fatalf("control: %+v", r)
	}
	// The container's environment lost a setting: the row names it.
	c := x.ctr()
	envPath := flagValue(c.Argv, "--env-file")
	w := x.f.writes[envPath]
	saved := w
	w.Data = []byte(strings.Replace(string(w.Data), "API_JWT_SECRET=", "API_JWT_SECRET_X=", 1))
	x.f.writes[envPath] = w
	if r := x.row(t); r.OK || !strings.Contains(r.Detail, "API_JWT_SECRET") {
		t.Fatalf("row %+v", r)
	}
	look("a setting lost")
	x.f.writes[envPath] = saved
	// Another command.
	c.Argv = append(slices.Clone(c.Argv[:len(c.Argv)-3]), "/app/bin/server")
	if r := x.row(t); r.OK || !strings.Contains(r.Detail, "command") {
		t.Fatalf("row %+v", r)
	}
	look("another command")
	c.Running = false
	look("stopped")
	x.secret(t, "api.secret", sec["metrics.secret"])
	look("refused")
}

func TestPlatformMembers_PoolerOnlyWithALabel(t *testing.T) {
	x := newPoolFix(t)
	x.ensure(t)
	ctx := context.Background()
	if err := x.a.checkPlatformMembers(ctx); err != nil {
		t.Fatalf("control: %v", err)
	}
	x.ctr().Nets[platformNet] = "10.212.0.9"
	if err := x.a.checkPlatformMembers(ctx); err == nil || !strings.Contains(err.Error(), "sp-pooler") {
		t.Fatalf("another address: %v", err)
	}
	x.ctr().Nets[platformNet] = "10.212.0.8"
	x.ctr().Labels[labelRole] = "gateway"
	if err := x.a.checkPlatformMembers(ctx); err == nil || !strings.Contains(err.Error(), "sp-pooler") {
		t.Fatalf("another role label: %v", err)
	}
	x.ctr().Labels[labelRole] = "pooler"
	x.a.cfg.PoolerLabel = ""
	if err := x.a.checkPlatformMembers(ctx); err == nil || !strings.Contains(err.Error(), "foreign member sp-pooler") {
		t.Fatalf("without a label: %v", err)
	}
}

func TestPoolerMemoryEvents_ReadsTheCgroupFile(t *testing.T) {
	// A kernel file reports a size of 0: what it holds is read all the same.
	if b, err := readCgroupFile("/proc/self/status"); err != nil || !strings.Contains(string(b), "Pid:") {
		t.Fatalf("a file of size 0: %q %v", b, err)
	}
	for _, form := range []string{"system.slice/docker-%s.scope", "docker/%s"} {
		t.Run(form, func(t *testing.T) {
			x := newPoolFix(t)
			x.ensure(t)
			ctx := context.Background()
			if _, _, err := x.a.PoolerMemoryEvents(ctx); err == nil {
				t.Fatal("no cgroup file: no error")
			}
			dir := filepath.Join(x.a.p.Root, "sys/fs/cgroup", fmt.Sprintf(form, x.ctr().ID))
			mkdirs(t, dir)
			os.WriteFile(filepath.Join(dir, "memory.events"), []byte("low 0\nhigh 0\nmax 17\noom 3\noom_kill 2\noom_group_kill 0\n"), 0o644)
			max, oom, err := x.a.PoolerMemoryEvents(ctx)
			if err != nil || max != 17 || oom != 2 {
				t.Fatalf("got %d %d %v", max, oom, err)
			}
			for _, bad := range []string{"low 0\noom_kill 1\n", "low 0\nmax 1\n", "max x\noom_kill 1\n", "max 1\noom_kill -1\n"} {
				os.WriteFile(filepath.Join(dir, "memory.events"), []byte(bad), 0o644)
				if _, _, err := x.a.PoolerMemoryEvents(ctx); err == nil {
					t.Fatalf("%q: no error", bad)
				}
			}
			x.ctr().Running = false
			if _, _, err := x.a.PoolerMemoryEvents(ctx); err == nil {
				t.Fatal("a stopped pooler: no error")
			}
		})
	}
}

func TestGate_ForeignHolderOfAPoolerAddressRefuses(t *testing.T) {
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	tenants(a, f, s)
	ctx := context.Background()
	if err := a.CheckContainment(ctx, s); err != nil {
		t.Fatalf("control: %v", err)
	}
	for nw, ip := range map[string]string{platformNet: "10.212.0.8", ingressNet: "10.212.8.3"} {
		for _, name := range []string{"squatter", "sp-gateway2"} {
			f.ctr(fakeCtr{Name: name, Running: true, CapDrop: []string{"ALL"}, Labels: map[string]string{labelRole: "pooler"},
				Nets: map[string]string{nw: ip}})
			err := a.CheckContainment(ctx, s)
			wantContainment(t, err, name)
			if !strings.Contains(err.Error(), name+" holds "+ip+" on "+nw+", the address of sp-pooler") {
				t.Fatalf("%s: %v", name, err)
			}
			delete(f.ctrs, name)
		}
		// Control: the pooler itself at its address (a stopped pooler is
		// read too when it is a member; a running one is).
		f.ctr(fakeCtr{Name: "sp-pooler", Running: true, CapDrop: []string{"ALL"}, Labels: map[string]string{labelRole: "pooler"},
			Nets: map[string]string{nw: ip}})
		if err := a.CheckContainment(ctx, s); err != nil {
			t.Fatalf("control, sp-pooler at its address on %s: %v", nw, err)
		}
		delete(f.ctrs, "sp-pooler")
	}
}

func TestGate_RefusesAProcessNamespaceThatIsNotTheContainersOwn(t *testing.T) {
	for _, mode := range []string{"host", "container:"} {
		for _, who := range []string{"pg-", "postgrest-", "member"} {
			t.Run(mode+" "+who, func(t *testing.T) {
				a, f, s := newTestAgent(t)
				healthy(a, f, s)
				pg, pr := tenants(a, f, s)
				m := f.ctr(fakeCtr{Name: "sp-member", Running: true, CapDrop: []string{"ALL"}, Nets: map[string]string{platformNet: "10.212.6.40"}})
				ctx := context.Background()
				if err := a.CheckContainment(ctx, s); err != nil {
					t.Fatalf("control, mode empty: %v", err)
				}
				target := map[string]*fakeCtr{"pg-": pg, "postgrest-": pr, "member": m}[who]
				target.PidMode = mode
				if mode == "container:" {
					target.PidMode = "container:" + f.ctrs["sp-gateway"].ID
				}
				err := a.CheckContainment(ctx, s)
				wantContainment(t, err, target.Name)
				if !strings.Contains(err.Error(), target.Name) || !strings.Contains(err.Error(), "process namespace") {
					t.Fatalf("%v", err)
				}
				// The member row says the same of a member of the platform network
				// it would otherwise accept.
				if who == "member" {
					delete(f.ctrs, m.Name)
					if err := a.checkPlatformMembers(ctx); err != nil {
						t.Fatalf("control, platform-members: %v", err)
					}
					f.ctrs[gatewayName].PidMode = target.PidMode
					if err := a.checkPlatformMembers(ctx); err == nil || !strings.Contains(err.Error(), "sp-gateway: has the process namespace mode") {
						t.Fatalf("platform-members: %v", err)
					}
				}
			})
		}
	}
	// project-addresses: a cluster with the host's process namespace.
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	pg, _ := tenants(a, f, s)
	nets, err := dockerNetworks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.checkProjectAddresses(context.Background(), nets); err != nil {
		t.Fatalf("control: %v", err)
	}
	pg.PidMode = "host"
	if err := a.checkProjectAddresses(context.Background(), nets); err == nil || !strings.Contains(err.Error(), pg.Name) {
		t.Fatalf("project-addresses: %v", err)
	}
}

func TestNodeCheck_ProcessVisibilityRow(t *testing.T) {
	a, f := goodNode(t)
	a.cfg.PoolerLabel = "db"
	mi := filepath.Join(a.p.Root, "proc/self/mountinfo")
	mkdirs(t, filepath.Dir(mi))
	write := func(procOpts string) {
		os.WriteFile(mi, []byte("22 1 0:21 / /sys rw,nosuid shared:7 - sysfs sysfs rw\n"+
			"23 1 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc "+procOpts+"\n"+
			"24 1 0:5 / /dev rw shared:2 - devtmpfs udev rw,hidepid=2\n"), 0o644)
	}
	row := func() nodecfg.CheckResult {
		t.Helper()
		r, ok := rows(t, a)["process-visibility"]
		if !ok {
			t.Fatal("no row")
		}
		return r
	}
	write("rw")
	if r := row(); r.OK || !strings.Contains(r.Detail, "hidepid") || Blocking(r) {
		t.Fatalf("without hidepid: %+v blocking %v", r, Blocking(r))
	}
	for _, o := range []string{"rw,hidepid=2", "rw,hidepid=invisible", "rw,gid=4,hidepid=1", "rw,hidepid=noaccess"} {
		write(o)
		if r := row(); !r.OK {
			t.Fatalf("%s: %+v", o, r)
		}
	}
	for _, o := range []string{"rw,hidepid=0", "rw,hidepid=off", "rw,subset=pid"} {
		write(o)
		if r := row(); r.OK {
			t.Fatalf("%s passes", o)
		}
	}
	write("rw,hidepid=2")
	f.ctr(fakeCtr{Name: "monitor", Running: true, PidMode: "host", Argv: []string{"run", "--pid", "host", "--", "img", "--token", "s3cret"}})
	r := row()
	if r.OK || !strings.Contains(r.Detail, "monitor") || strings.Contains(r.Detail, "s3cret") || strings.Contains(r.Detail, "--token") {
		t.Fatalf("a container with the host's process namespace: %+v", r)
	}
	f.ctrs["monitor"].PidMode = ""
	if r := row(); !r.OK {
		t.Fatalf("control: %+v", r)
	}
	f.ctrs["monitor"].PidMode = "host"
	devNode(t, a)
	if r := row(); !r.OK || !strings.HasPrefix(r.Detail, "informational") {
		t.Fatalf("development node: %+v", r)
	}
	a.cfg.PoolerLabel = ""
	if _, ok := rows(t, a)["process-visibility"]; ok {
		t.Fatal("a row without a pooler label")
	}
}

func TestNodeCheck_ForwardingReadsThePooler(t *testing.T) {
	x := newPoolFix(t)
	x.ensure(t)
	ctx := context.Background()
	if err := x.a.checkForwarding(ctx); err != nil {
		t.Fatalf("control: %v", err)
	}
	delete(x.ctr().Sysctls, "net.ipv4.conf.default.rp_filter")
	if err := x.a.checkForwarding(ctx); err == nil || !strings.Contains(err.Error(), "sp-pooler was not created with net.ipv4.conf.default.rp_filter=1") {
		t.Fatalf("a pooler without a setting: %v", err)
	}
	// Whatever its label or state, as the proxy.
	x.ctr().Labels[labelConfig] = "other"
	x.ctr().Running = false
	if err := x.a.checkForwarding(ctx); err == nil {
		t.Fatal("a stopped pooler of another configuration without a setting passes")
	}
}

func TestEnsurePooler_MakesTheSecretsOnceAndNeverMetaPassword(t *testing.T) {
	x := newPoolFix(t)
	dir := x.a.p.PoolerSecrets()
	// Without meta.password (the platform database's): nothing is made.
	os.Remove(filepath.Join(dir, "meta.password"))
	if _, err := x.a.EnsurePooler(context.Background()); err == nil || !strings.Contains(err.Error(), "the platform database is ensured first") {
		t.Fatalf("without meta.password: %v", err)
	}
	for _, n := range append(slices.Clone(poolerSecretFiles), "meta.password") {
		if _, err := os.Lstat(filepath.Join(dir, n)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s made without meta.password: %v", n, err)
		}
	}
	x.secret(t, "meta.password", testMeta)
	x.ensure(t)
	forms := map[string]string{"cookie": `^[A-Za-z0-9]{43}$`, "vault.key": `^[A-Za-z0-9]{32}$`,
		"api.secret": `^[A-Za-z0-9]{64}$`, "metrics.secret": `^[A-Za-z0-9]{64}$`, "keybase.secret": `^[A-Za-z0-9]{64}$`}
	made := map[string]string{}
	for n, form := range forms {
		p := filepath.Join(dir, n)
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", n, fi, err)
		}
		b, _ := os.ReadFile(p)
		if !regexp.MustCompile(form).Match(b) {
			t.Fatalf("%s is not of the form %s", n, form)
		}
		made[n] = string(b)
	}
	if len(slices.Compact(slices.Sorted(maps.Values(made)))) != len(made) {
		t.Fatal("two secrets are equal")
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 6 {
		t.Fatalf("the directory holds %d entries", len(ents))
	}
	// Never replaced: one that is there, even of another form, stays.
	x.secret(t, "keybase.secret", pad("own", 64))
	if b, _ := os.ReadFile(filepath.Join(dir, "meta.password")); string(b) != testMeta {
		t.Fatal("meta.password changed")
	}
	x.ensure(t)
	for n, v := range made {
		b, _ := os.ReadFile(filepath.Join(dir, n))
		if n == "keybase.secret" {
			v = pad("own", 64)
		}
		if string(b) != v {
			t.Fatalf("%s replaced", n)
		}
	}
}

func TestEnsurePooler_AnInterruptedStartIsNotEnded(t *testing.T) {
	x := newPoolFix(t)
	x.f.failVerb["start"] = errors.New("docker: the start failed")
	if _, err := x.a.EnsurePooler(context.Background()); err == nil {
		t.Fatal("a failed start: nil")
	}
	if c := x.ctr(); c == nil || c.Running {
		t.Fatal("control: no created pooler left")
	}
	delete(x.f.failVerb, "start")
	if x.ensure(t) {
		t.Fatal("a pooler created and never started is taken for one that ended")
	}
	if !x.ctr().Running {
		t.Fatal("not started")
	}
}

func TestCheckPooler_ServedCertificateNames(t *testing.T) {
	x := newPoolFix(t)
	x.ensure(t)
	if r := x.row(t); !r.OK {
		t.Fatalf("control: %+v", r)
	}
	c, _, _ := testPair(t, []string{"*.other.sp.test"}, time.Now().Add(time.Hour), nil, nil, nil)
	served := filepath.Join(x.a.poolerDir(), "tls", "cert.pem")
	os.Remove(served)
	if err := os.WriteFile(served, c, 0o444); err != nil {
		t.Fatal(err)
	}
	if r := x.row(t); r.OK || !strings.Contains(r.Detail, "*.db.sp.test") {
		t.Fatalf("another served certificate: %+v", r)
	}
}

func TestStopPooler_APoolerThatExitedDuringTheStopIsStopped(t *testing.T) {
	x := newPoolFix(t)
	x.ensure(t)
	// The stop fails on its bound while the container exits; the kill then
	// finds it not running.
	x.f.onRun = func(args []string, _ []byte) (string, error, bool) {
		if args[0] == "stop" {
			x.ctr().Running = false
			return "", errors.New("docker: timeout"), true
		}
		if args[0] == "kill" {
			return "", errors.New("docker: container is not running"), true
		}
		return "", nil, false
	}
	if err := x.a.StopPooler(context.Background()); err != nil {
		t.Fatalf("a pooler that exited meanwhile: %v", err)
	}
	// Control: a pooler still running after both failed is an error.
	x.f.onRun = nil
	x.ensure(t)
	x.f.failVerb["stop"] = errors.New("docker: timeout")
	x.f.failVerb["kill"] = errors.New("docker: no")
	if err := x.a.StopPooler(context.Background()); err == nil {
		t.Fatal("a running pooler after a failed stop and kill: nil")
	}
}

func TestPooler_NeverOnTheOutboundNetwork(t *testing.T) {
	x := newPoolFix(t)
	x.ensure(t)
	tenants(x.a, x.f, x.s)
	ctx := context.Background()
	x.f.net(fakeNet{Network: dockerx.Network{Name: nodecfg.EgressNetwork, Subnet: x.a.cfg.Egress(), BridgeName: nodecfg.EgressBridge,
		Options: map[string]string{optBridgeName: nodecfg.EgressBridge}}})
	if err := x.a.checkForwarding(ctx); err != nil {
		t.Fatalf("control: %v", err)
	}
	if err := x.a.CheckContainment(ctx, x.s); err != nil {
		t.Fatalf("control: %v", err)
	}
	// The builder never attaches it there; one attached by hand is refused
	// everywhere it is read.
	for _, args := range append(x.f.argv("create"), x.f.argv("network", "connect")...) {
		if slices.Contains(args, nodecfg.EgressNetwork) {
			t.Fatalf("a create or attachment names the outbound network: %q", args)
		}
	}
	x.ctr().Nets[nodecfg.EgressNetwork] = "10.212.10.9"
	if err := x.a.checkForwarding(ctx); err == nil || !strings.Contains(err.Error(), "sp-pooler") {
		t.Fatalf("forwarding: %v", err)
	}
	err := x.a.CheckContainment(ctx, x.s)
	wantContainment(t, err, "the pooler on the outbound network")
	if !strings.Contains(err.Error(), "sp-pooler") {
		t.Fatalf("gate: %v", err)
	}
	if r := x.row(t); r.OK {
		t.Fatalf("row: %+v", r)
	}
}

func TestPoolerSecrets_TheCookieIsLettersAndDigits(t *testing.T) {
	x := newPoolFix(t)
	p := filepath.Join(x.a.p.PoolerSecrets(), "cookie")
	form := regexp.MustCompile(`^[A-Za-z0-9]{43}$`)
	// A cookie of base64url characters would begin with a dash once in 64
	// draws and hold a dash or an underscore in nearly every one: 300 draws
	// show either.
	for i := 0; i < 300; i++ {
		os.Remove(p)
		if err := x.a.ensurePoolerSecrets(); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !form.Match(b) {
			t.Fatalf("draw %d: the cookie is not 43 letters and digits", i)
		}
	}
}

func TestPoolerArgs_RefusesACookieThatBeginsWithADash(t *testing.T) {
	x := newPoolFix(t)
	x.secrets(t, "M")
	for _, bad := range []string{"-" + pad("Mcookie", 42), "_" + pad("Mcookie", 42)} {
		x.secret(t, "cookie", bad)
		_, err := x.a.poolerArgs(testPoolerImage)
		if err == nil || !strings.Contains(err.Error(), "cookie") || strings.Contains(err.Error(), "Mcookie") {
			t.Fatalf("a cookie that begins with %q: %v", bad[:1], err)
		}
	}
	// Control: the same characters with the dash and the underscore later,
	// behind an upper-case letter, a lower-case letter and a digit.
	for _, first := range []string{"M", "a", "0"} {
		x.secret(t, "cookie", first+"-_"+pad("cookie", 40))
		if _, err := x.a.poolerArgs(testPoolerImage); err != nil {
			t.Fatalf("a dash and an underscore later in a cookie that begins with %q: %v", first, err)
		}
	}
}
