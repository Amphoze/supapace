package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/pgconf"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

// argsPidViolation says why a container argument list would share a process
// namespace that is not the container's own, or "".
func argsPidViolation(args []string) string {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--pid" || strings.HasPrefix(a, "--pid=") {
			return "holds " + a
		}
	}
	return ""
}

// builderOutputs runs every argument builder of the package and returns
// each output by name: the cluster (both phases) and its recovery start,
// the task containers, the REST container, the control plane's database
// and its recovery start, the gateway, the job launcher for each kind,
// Studio, both postgres-meta, the wire proxy, the platform database and the
// pooler. A new builder or job kind adds its row here.
func builderOutputs(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	ctx := context.Background()

	// The cluster, its recovery start, the task containers, the REST
	// container, the control plane and the gateway: one node.
	a, f, s := newTestAgent(t)
	healthy(a, f, s)
	delete(f.ctrs, gatewayName)
	clImageFiles(t, a)
	writeTLS(t, a)
	r := a.p.RenderDir(s.Ref)
	mkdirs(t, filepath.Join(r, "conf.d"))
	for _, n := range []string{"conf.d/zz-supapace.conf", "supautils.conf", "pg_hba.conf", "pg_ident.conf", "passwd", "group"} {
		os.WriteFile(filepath.Join(r, n), []byte("x"), 0o644)
	}
	for _, layout := range []int{0, 2} {
		s := s
		s.Layout = layout
		for _, phaseB := range []bool{false, true} {
			args, err := a.clusterRunArgs(s, phaseB)
			if err != nil {
				t.Fatal(err)
			}
			out["cluster layout "+string(rune('0'+layout))+map[bool]string{false: " phase A", true: " phase B"}[phaseB]] = args
		}
	}
	so := s
	so.Layout, so.Outbound = 2, true
	outbound, err := a.clusterRunArgs(so, true)
	if err != nil {
		t.Fatal(err)
	}
	out["cluster outbound phase B"] = outbound
	pins, err := pgconf.RecoveryPins(pgconf.RecoveryTarget{Timeline: "latest"})
	if err != nil {
		t.Fatal(err)
	}
	s2 := s
	s2.Layout = 2
	if out["cluster recovery start"], err = a.recoveryRunArgs(s2, pins); err != nil {
		t.Fatal(err)
	}
	f.failVerb["run"] = errors.New("fake: recorded")
	a.runTaskImage(ctx, s, a.cfg.Images.Postgres, "wipe", []string{"--tmpfs", "/tmp"}, "sh", "-c", "true")
	if runs := f.argv("run"); len(runs) == 1 {
		out["task container"] = runs[0]
	} else {
		t.Fatalf("task container: %d runs", len(runs))
	}
	delete(f.failVerb, "run")
	flags, tail := a.postgrestArgs(s)
	out["REST container"] = slices.Concat(flags, tail)
	cpSeams(t, a, f)
	if err := a.ensureCPRoot(); err != nil {
		t.Fatal(err)
	}
	if err := a.ensureCPArchBinary(); err != nil {
		t.Fatal(err)
	}
	opts, cmd, _, err := a.cpConfig()
	if err != nil {
		t.Fatal(err)
	}
	out["control-plane database"] = slices.Concat(opts, cmd)
	opts, cmd = a.cpArgs(cpRecoveryName, "cp-recovery", false)
	out["control-plane recovery start"] = slices.Concat(opts, cmd)
	if err := a.EnsureGateway(ctx); err != nil {
		t.Fatal(err)
	}
	if opts, cmd, _, err = a.gatewayConfig(ctx); err != nil {
		t.Fatal(err)
	}
	out["gateway"] = slices.Concat(opts, cmd)

	// The job launcher, each kind.
	for _, kind := range []string{"push", "stanza-create", "backup", "check", "restore", "serve", "seed", "replicate", "fetch", "probe", "expire", "verify", "drop-spool", "ledger"} {
		e := newJobEnv(t)
		j := e.spec(t, kind, testRef, 9)
		if kind == "probe" {
			j = probeSpec(t, e)
		}
		if kind == "ledger" {
			j = e.spec(t, kind, "ledger", 9)
		}
		if _, err := e.a.RunJob(ctx, j); err != nil {
			t.Fatal(err)
		}
		runs := e.runs()
		if len(runs) != 1 {
			t.Fatalf("job %s: %d runs", kind, len(runs))
		}
		out["job "+kind] = runs[0]
	}

	// The dashboard's containers and the wire proxy.
	x := newProxyFix(t, "studio.test")
	if err := x.a.EnsureDashboard(ctx); err != nil {
		t.Fatal(err)
	}
	x.ensure(t)
	for _, n := range []string{dashcfg.StudioName, dashcfg.PgMeta0Name, dashcfg.PgMeta1Name, dashcfg.PgcapName} {
		out[n] = x.create(t, n)
	}

	// The platform database and the pooler.
	p := newPoolFix(t)
	p.secrets(t, "M")
	ad, err := poolcfg.For(p.a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.a.ensurePlatformDir(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.a.ensurePDBDirs(ad); err != nil {
		t.Fatal(err)
	}
	if opts, cmd, _, err = p.a.pdbConfig(ad); err != nil {
		t.Fatal(err)
	}
	out["platform database"] = slices.Concat(opts, cmd)
	pp, err := p.a.poolerArgs(p.image)
	if err != nil {
		t.Fatal(err)
	}
	out["pooler"] = slices.Concat(pp.opts, pp.cmd)
	out["pooler attachment"] = pp.connect
	return out
}

func TestBuilders_NoneGivesAProcessNamespace(t *testing.T) {
	out := builderOutputs(t)
	if len(out) < 27 {
		t.Fatalf("%d builder outputs", len(out))
	}
	for name, args := range out {
		if len(args) == 0 {
			t.Errorf("%s: no output", name)
		}
		if why := argsPidViolation(args); why != "" {
			t.Errorf("%s: %s", name, why)
		}
		// A mutant row that adds the host's process namespace fails.
		for _, m := range [][]string{{"--pid", "host"}, {"--pid=host"}, {"--pid", "container:sp-gateway"}} {
			if argsPidViolation(slices.Concat(m, args)) == "" {
				t.Errorf("%s: the mutant %q passes", name, m)
			}
		}
	}
}
