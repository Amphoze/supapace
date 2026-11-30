//go:build reach

package agent

// The IO limits of a cluster's cgroup and a local build named by digest,
// against real Docker and the kernel of a bare node, as root.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/testdocker"
)

// ioDD writes n MiB with direct IO in container name and returns how long it
// took.
func ioDD(t *testing.T, name string, n int) time.Duration {
	t.Helper()
	start := time.Now()
	out, err := exec.Command("docker", "exec", name, "dd", "if=/dev/zero", "of=/w/f", "bs=1M",
		"count="+strconv.Itoa(n), "oflag=direct").CombinedOutput()
	if err != nil {
		t.Fatalf("dd in %s: %v: %s", name, err, out)
	}
	return time.Since(start)
}

// TestIOLimit_HoldsAfterStart: io.max written by root into a running
// container's cgroup after its start bounds a direct write to the projects
// filesystem at ten times the limit to the limit; a second container is not
// limited; the value survives a docker update of another setting.
func TestIOLimit_HoldsAfterStart(t *testing.T) {
	a := nodeAgent(t)
	ctx := context.Background()
	im, err := nodecfg.LockedImages()
	if err != nil {
		t.Fatal(err)
	}
	limited, free := "io"+clRandom(t, 9), "io"+clRandom(t, 9)
	for _, ref := range []string{limited, free} {
		dir := filepath.Join(a.p.ProjectsDir(), "sp-test-iolimit-"+ref)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		name := clusterName(ref)
		t.Cleanup(func() { nodeDockerQuiet("rm", "-f", "-v", name) })
		nodeDocker(t, slices.Concat([]string{"run", "-d", "--name", name}, testdocker.Labels(t),
			[]string{"--network", "none", "-v", dir + ":/w"}, testdocker.Bounded(im.Postgres, "sleep", "infinity"))...)
	}
	const mib = 1 << 20
	s := Spec{Ref: limited, OpsSpec: OpsSpec{IO: IOLimits{ReadBPS: mib, WriteBPS: mib, ReadIOPS: 100, WriteIOPS: 100}}}
	if err := a.ApplyIOLimits(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := a.CheckIOLimits(ctx, Spec{Ref: free, OpsSpec: OpsSpec{IO: s.IO}}); err == nil {
		t.Fatal("the second container reads back the first one's limits")
	}
	slow := ioDD(t, clusterName(limited), 10)
	quick := ioDD(t, clusterName(free), 10)
	t.Logf("10 MiB direct: limited %v, unlimited %v", slow, quick)
	if slow < 8*time.Second {
		t.Errorf("10 MiB at a limit of 1 MiB/s took %v", slow)
	}
	if quick*2 > slow {
		t.Errorf("the unlimited container took %v, the limited one %v", quick, slow)
	}
	// Another setting changed by Docker leaves the limit in place.
	nodeDocker(t, "update", "--pids-limit", "77", "--", clusterName(limited))
	if err := a.CheckIOLimits(ctx, s); err != nil {
		t.Fatalf("after docker update: %v", err)
	}
	if again := ioDD(t, clusterName(limited), 5); again < 4*time.Second {
		t.Errorf("after docker update 5 MiB took %v", again)
	}
}

// TestImageRef_LocalBuildByDigest: an image built in the node's Docker is
// named by name@<its id> there, and ImageVersion reads its version label on
// a development node only.
func TestImageRef_LocalBuildByDigest(t *testing.T) {
	a := nodeAgent(t)
	ctx := context.Background()
	im, err := nodecfg.LockedImages()
	if err != nil {
		t.Fatal(err)
	}
	tag := "sp-test-imagebump:local"
	t.Cleanup(func() { nodeDockerQuiet("image", "rm", "-f", tag) })
	build := exec.Command("docker", "build", "-q", "--label", "supapace.test=1", "--label", labelPGVersion+"=18.1", "-t", tag, "-")
	build.Stdin = strings.NewReader("FROM " + im.ControlPlane + "\n")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("docker build: %v: %s", err, out)
	}
	id := nodeDocker(t, "image", "inspect", "--format", "{{.Id}}", tag)
	ref := "sp-test-imagebump@" + id
	if !imageRefRE.MatchString(ref) {
		t.Fatalf("%q is not a reference by digest", ref)
	}
	nodeDocker(t, "image", "inspect", "--format", "{{.Id}}", ref)
	name := "sp-test-imagebump-" + clRandom(t, 4)
	t.Cleanup(func() { nodeDockerQuiet("rm", "-f", name) })
	nodeDocker(t, slices.Concat([]string{"create", "--name", name}, testdocker.Labels(t), []string{"--network", "none", ref, "true"})...)

	// Not a development node: refused, whatever its label.
	root := t.TempDir()
	dev := New(a.cfg, nodecfg.Paths{Root: root})
	if err := os.MkdirAll(filepath.Join(root, "etc", "supapace"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := dev.ImageVersion(ctx, ref); err == nil {
		t.Fatal("a local build admitted on a node without the development marker")
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "supapace", "dev-mode"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if v, err := dev.ImageVersion(ctx, ref); err != nil || v != "18.1" {
		t.Fatalf("on a development node: %q, %v", v, err)
	}
}
