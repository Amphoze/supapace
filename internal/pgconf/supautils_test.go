package pgconf

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/testdocker"
)

// The pooler's manager role is reserved on every cluster, beside the backup
// role, with or without the outbound option: no project role can make a role
// of that name before the platform does. The renderer takes nothing of the
// node, so a node's pooler label cannot change it.
func TestSupautils_ReservesTheManagersName(t *testing.T) {
	img := image(t, "supautils.conf")
	for _, outbound := range []bool{false, true} {
		got, err := Supautils(img, outbound)
		if err != nil {
			t.Fatal(err)
		}
		l := listOf(t, got, "supautils.reserved_roles")
		if !slices.Contains(l, "supapace_pooler") || !slices.Contains(l, "supapace_backup") {
			t.Errorf("outbound=%v: %q", outbound, l)
		}
	}

	// On the pinned image, as postgres.
	if err := exec.Command("docker", "version").Run(); err != nil {
		t.Skip("docker not reachable")
	}
	im, err := nodecfg.LockedImages()
	if err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("docker", "image", "inspect", im.Postgres).Run(); err != nil {
		t.Skipf("image %s not present", im.Postgres)
	}
	rendered, err := Supautils(img, false)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "supautils.conf")
	if err := os.WriteFile(conf, rendered, 0o644); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	rand.Read(b)
	name := "sp-test-supautils-" + hex.EncodeToString(b)
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", "-v", name).Run() })
	args := slices.Concat([]string{"run", "-d", "--name", name}, testdocker.Labels(t),
		[]string{"--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "SETUID", "--cap-add", "SETGID",
			"--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER", "--security-opt", "no-new-privileges",
			"-e", "POSTGRES_PASSWORD=" + hex.EncodeToString(b),
			"-v", conf + ":/etc/postgresql-custom/supautils.conf:ro"},
		testdocker.Bounded(im.Postgres, "docker-entrypoint.sh", "postgres", "-D", "/etc/postgresql"))
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	psql := func(sql string) (string, error) {
		out, err := exec.Command("docker", "exec", name, "psql", "-X", "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres",
			"-v", "ON_ERROR_STOP=1", "-tAc", sql).CombinedOutput()
		return string(out), err
	}
	deadline := time.Now().Add(180 * time.Second)
	for {
		logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
		if strings.Contains(string(logs), "PostgreSQL init process complete") {
			if out, err := psql("select current_user, rolsuper from pg_roles where rolname = current_user"); err == nil {
				if strings.TrimSpace(out) != "postgres|f" {
					t.Fatalf("the session is not postgres without superuser: %q", out)
				}
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the cluster did not answer:\n%s", logs)
		}
		time.Sleep(500 * time.Millisecond)
	}
	// Control: a role of another name is created.
	if out, err := psql("create role supapace_pooler_control"); err != nil {
		t.Fatalf("control: %v: %s", err, out)
	}
	if out, err := psql("create role supapace_pooler"); err == nil || !strings.Contains(out, "reserved") {
		t.Fatalf("create role supapace_pooler as postgres: %v: %s", err, out)
	}
	if out, _ := psql("select count(*) from pg_roles where rolname = 'supapace_pooler'"); strings.TrimSpace(out) != "0" {
		t.Fatalf("the role exists: %q", out)
	}
}

// Realtime's login is reserved on every cluster, beside the pooler's manager
// role, with or without the outbound option, whether or not the project ever
// enables Realtime: no project role can take its name first.
func TestSupautils_ReservesRealtimeLogin(t *testing.T) {
	img := image(t, "supautils.conf")
	if l := listOf(t, img, "supautils.reserved_roles"); slices.Contains(l, "supapace_realtime") {
		t.Fatal("control: the image's own list already holds the name")
	}
	for _, outbound := range []bool{false, true} {
		got, err := Supautils(img, outbound)
		if err != nil {
			t.Fatal(err)
		}
		l := listOf(t, got, "supautils.reserved_roles")
		if !slices.Contains(l, "supapace_realtime") || !slices.Contains(l, "supapace_pooler") {
			t.Errorf("outbound=%v: %q", outbound, l)
		}
	}
}
