//go:build !reach

package reach

// Self-tests of the pooler's helpers: no node is needed.

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

func TestPoolhelp_NeedPoolerSkipsOrFails(t *testing.T) {
	label := ""
	old := poolerLabel
	poolerLabel = func(testing.TB) string { return label }
	t.Cleanup(func() { poolerLabel = old })
	t.Setenv(poolerEnv, "")
	if skipped, failed, msg := ran(needPooler); !skipped || failed || !strings.Contains(msg, "no pooler label") {
		t.Errorf("no label: skipped %v failed %v %q", skipped, failed, msg)
	}
	t.Setenv(poolerEnv, "1")
	if skipped, failed, msg := ran(needPooler); skipped || !failed || !strings.Contains(msg, poolerEnv+"=1") {
		t.Errorf("no label with %s=1: skipped %v failed %v %q", poolerEnv, skipped, failed, msg)
	}
	label = "db"
	if skipped, failed, _ := ran(needPooler); skipped || failed {
		t.Error("a node with a label: skipped or failed")
	}
}

func TestPoolhelp_NeedOutsideSkipsOrFails(t *testing.T) {
	dir := t.TempDir()
	oldF, oldT := outsideFile, outsideTokenFile
	outsideFile, outsideTokenFile = filepath.Join(dir, "outside"), filepath.Join(dir, "outside.token")
	t.Cleanup(func() { outsideFile, outsideTokenFile = oldF, oldT })
	t.Setenv(outsideEnv, "")
	if skipped, failed, _ := ran(needOutside); !skipped || failed {
		t.Errorf("no lab: skipped %v failed %v", skipped, failed)
	}
	os.WriteFile(outsideFile, []byte("198.51.100.25\n"), 0o644)
	if skipped, _, msg := ran(needOutside); !skipped || !strings.Contains(msg, "outside.token") {
		t.Errorf("no token: skipped %v %q", skipped, msg)
	}
	t.Setenv(outsideEnv, "1")
	if skipped, failed, _ := ran(needOutside); skipped || !failed {
		t.Errorf("no token with %s=1: skipped %v failed %v", outsideEnv, skipped, failed)
	}
	os.WriteFile(outsideTokenFile, []byte(strings.Repeat("ab", 32)), 0o600)
	if skipped, failed, _ := ran(needOutside); skipped || failed {
		t.Error("a node with the lab: skipped or failed")
	}
	// The node's lab address is the one below the client's.
	var client, node string
	ran(func(tb testing.TB) {
		c, n, tok := outsideLab(tb)
		client, node = c.String(), n.String()
		if tok != strings.Repeat("ab", 32) {
			tb.Errorf("token %q", tok)
		}
	})
	if client != "198.51.100.25" || node != "198.51.100.24" {
		t.Errorf("client %s node %s", client, node)
	}
}

func TestPoolhelp_PoolVerifiesTheServerName(t *testing.T) {
	c := nodecfg.Default("sp.test")
	c.PoolerLabel = "db"
	c.Images.ControlPlane = "postgres@sha256:" + strings.Repeat("a", 64)
	argv := poolArgv(c, nodecfg.Paths{Root: "/"}, "abcdefghijklmnopqrst", "postgres", 6543, "select 1")
	conn := argv[slices.Index(argv, c.Images.ControlPlane)+1]
	for _, s := range []string{"host=abcdefghijklmnopqrst.db.sp.test ", "hostaddr=10.212.8.3 ", "port=6543 ",
		"user=postgres.abcdefghijklmnopqrst ", "sslmode=verify-full ", "sslrootcert=/ca.pem "} {
		if !strings.Contains(conn+" ", s) {
			t.Errorf("the connection string %q holds no %q", conn, s)
		}
	}
	if !slices.Contains(argv, "/etc/supapace/ca/ca.pem:/ca.pem:ro") || slices.ContainsFunc(argv, func(a string) bool { return strings.Contains(a, "PGPASSWORD=") }) {
		t.Errorf("argv %q: the node's CA bound, the password never on it", argv)
	}
}

func TestPoolhelp_ControlMustPassOnTheSamePath(t *testing.T) {
	refused := errors.New("refused")
	attempted := false
	_, failed, msg := ran(func(tb testing.TB) {
		refusedAfterControl(tb, "probe", func() error { return errors.New("no route") },
			func() error { attempted = true; return refused })
	})
	if !failed || attempted || !strings.Contains(msg, "control did not reach") {
		t.Errorf("a control that failed: failed %v, attempted %v, %q", failed, attempted, msg)
	}
	_, failed, _ = ran(func(tb testing.TB) {
		refusedAfterControl(tb, "probe", func() error { return nil }, func() error { return nil })
	})
	if !failed {
		t.Error("an attempt that was not refused passes")
	}
	_, failed, _ = ran(func(tb testing.TB) {
		if err := refusedAfterControl(tb, "probe", func() error { return nil }, func() error { return refused }); err != refused {
			tb.Errorf("the refusal %v", err)
		}
	})
	if failed {
		t.Error("control and refusal: failed")
	}
}
