//go:build reach

package agent

// The platform database's service registries on a real Docker and the
// control-plane image, on a bare node, as root (make node-proof
// PKG=internal/agent RUN='TestNode_Registries').

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// On a node without a pooler label, with a service in use: from Realtime's
// address Storage's database refuses Realtime's role and Storage's own
// credential; each role stops at its limit while the other still connects.
// Controls: each role reaches its database from its own address.
func TestNode_Registries(t *testing.T) {
	a := nodeAgent(t)
	t.Cleanup(swap(&loadKEK, func(string) (secrets.KEK, error) { return secrets.KEK{9, 9, 9}, nil }))
	ctx := context.Background()
	sa := svccfg.Static(a.cfg)
	pdb := poolcfg.Static(a.cfg).PlatformDB
	const rtClient, stClient = "sp-test-plumbing-rtclient", "sp-test-plumbing-stclient"
	t.Cleanup(func() {
		nodeDockerQuiet("rm", "-f", rtClient, stClient, poolcfg.PlatformDBName)
		nodeDockerQuiet("network", "rm", platformNet, ingressNet)
		os.RemoveAll(a.pdbDir())
		os.RemoveAll(a.p.PoolerSecrets())
	})
	if err := os.MkdirAll(filepath.Dir(a.p.PoolerSecrets()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := a.EnsurePlatformNetworks(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.ensurePlatformDir(); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(a.p, a.p.PlatformDir(), "seccomp.json", seccompProfile, 0o444, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := a.ensurePlatformDB(ctx, false); err != nil {
		t.Fatal(err)
	}
	if out := nodeDocker(t, "ps", "-aq", "--filter", "name=^"+poolcfg.PlatformDBName+"$"); out != "" {
		t.Fatal("control: the platform database was made with no service in use and no label")
	}
	if err := a.ensurePlatformDB(ctx, true); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		ip   netip.Addr
	}{{rtClient, sa.Realtime}, {stClient, sa.Storage}} {
		nodeDocker(t, "run", "-d", "--name", c.name, "--label", "supapace.test=1", "--network", platformNet, "--ip", c.ip.String(),
			"--cap-drop", "ALL", "--user", "70:70", "--entrypoint", "sleep", a.cfg.Images.ControlPlane, "900")
	}
	fromRT, fromST := nsDialer(t, rtClient), nsDialer(t, stClient)
	to := netip.AddrPortFrom(pdb, 5432)
	rtPW, err := a.svcSecret("registry.realtime")
	if err != nil {
		t.Fatal(err)
	}
	stPW, err := a.svcSecret("registry.storage")
	if err != nil {
		t.Fatal(err)
	}
	// (a): Storage's database from Realtime's address.
	if _, err := pdbLogin(fromRT, to, "realtime_meta", "storage", rtPW); sqlState(err) != "28000" {
		t.Errorf("Realtime's role to Storage's database: %v (%s), want refused by the access file", err, sqlState(err))
	}
	if _, err := pdbLogin(fromRT, to, "storage_meta", "storage", stPW); sqlState(err) != "28000" {
		t.Errorf("Storage's credential from Realtime's address: %v (%s), want refused by the access file", err, sqlState(err))
	}
	if _, err := pdbLogin(fromST, to, "realtime_meta", "realtime", rtPW); sqlState(err) != "28000" {
		t.Errorf("Realtime's credential from Storage's address: %v (%s), want refused", err, sqlState(err))
	}
	// Limits: Realtime's role at its 10, then the 11th refused; Storage's role connects meanwhile.
	var held []*pgx.Conn
	t.Cleanup(func() {
		for _, c := range held {
			c.Close(context.Background())
		}
	})
	for i := range 10 {
		c, err := pdbLogin(fromRT, to, "realtime_meta", "realtime", rtPW)
		if err != nil {
			t.Fatalf("control: Realtime's connection %d from its address: %v", i+1, err)
		}
		held = append(held, c)
	}
	if _, err := pdbLogin(fromRT, to, "realtime_meta", "realtime", rtPW); sqlState(err) != "53300" {
		t.Errorf("Realtime's 11th connection: %v (%s), want too many connections for role", err, sqlState(err))
	}
	for i := range 10 {
		c, err := pdbLogin(fromST, to, "storage_meta", "storage", stPW)
		if err != nil {
			t.Fatalf("control: Storage's connection %d from its address, Realtime's role full: %v", i+1, err)
		}
		held = append(held, c)
	}
	if _, err := pdbLogin(fromST, to, "storage_meta", "storage", stPW); sqlState(err) != "53300" {
		t.Errorf("Storage's 11th connection: %v (%s), want too many connections for role", err, sqlState(err))
	}
	// CONNECT through PUBLIC is revoked on both.
	root := pdbRoot(t, a)
	var cross bool
	if err := root.QueryRow(ctx, "select has_database_privilege('realtime_meta', 'storage', 'connect') or "+
		"has_database_privilege('storage_meta', 'realtime', 'connect')").Scan(&cross); err != nil || cross {
		t.Errorf("CONNECT across the registries: %v %v", cross, err)
	}
}
