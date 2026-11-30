//go:build reach

package agent

// The node's inventory against real Docker and the node's directories, and
// the rendered digests of a real cluster, as root on a node.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// invCompare prints the node's inventory and holds it against docker ps,
// docker network ls and the entries of the three parents as listed by ls.
func invCompare(t *testing.T, a *Agent) Inventory {
	t.Helper()
	inv, err := a.Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("containers: %+v", inv.Containers)
	t.Logf("networks: %q", inv.Networks)
	t.Logf("project dirs: %q; repository dirs: %q; render dirs: %q", inv.ProjectDirs, inv.RepoDirs, inv.RenderDirs)
	t.Logf("route refs: %q; proxy slices: %v", inv.RouteRefs, inv.ProxySlices)

	var names []string
	for _, c := range inv.Containers {
		names = append(names, c.Name)
		ps := nodeDocker(t, "ps", "-a", "--filter", "name=^"+c.Name+"$", "--format",
			`{{.Label "supapace.ref"}} {{.Label "supapace.role"}} {{.State}}`)
		f := strings.Fields(ps)
		if len(f) != 3 || f[0] != c.Ref || f[1] != c.Role || (f[2] == "running") != c.Running {
			t.Errorf("%s: docker ps says %q, the inventory %+v", c.Name, ps, c)
		}
	}
	slices.Sort(names)
	ps := strings.Fields(nodeDocker(t, "ps", "-a", "--filter", "label=supapace.ref", "--format", "{{.Names}}"))
	slices.Sort(ps)
	if !slices.Equal(names, ps) {
		t.Errorf("containers: inventory %q, docker ps %q", names, ps)
	}
	var nets []string
	for _, n := range strings.Fields(nodeDocker(t, "network", "ls", "--format", "{{.Name}}")) {
		if strings.HasPrefix(n, "proj-") {
			nets = append(nets, n)
		}
	}
	got := slices.Sorted(slices.Values(inv.Networks))
	slices.Sort(nets)
	if !slices.Equal(got, nets) {
		t.Errorf("networks: inventory %q, docker network ls %q", got, nets)
	}
	for _, d := range []struct {
		dir  string
		have []string
	}{{a.p.ProjectsDir(), inv.ProjectDirs}, {a.p.RepoRoot(), inv.RepoDirs}, {filepath.Join(a.p.PlatformDir(), "projects"), inv.RenderDirs}} {
		var ls []string
		if _, err := os.Stat(d.dir); err == nil {
			ls = strings.Fields(nodeShell(t, "ls -A "+d.dir))
		}
		if !slices.Equal(d.have, ls) {
			t.Errorf("%s: inventory %q, ls %q", d.dir, d.have, ls)
		}
	}
	return inv
}

func nodeShell(t *testing.T, cmd string) string {
	t.Helper()
	out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", cmd, err, out)
	}
	return string(out)
}

// TestNode_InventoryMatchesDockerAndTheDirectories reads the node as it is
// (it changes nothing: it runs on a node whose daemon owns the projects) and
// compares the inventory with docker ps, docker network ls and ls.
func TestNode_InventoryMatchesDockerAndTheDirectories(t *testing.T) {
	invCompare(t, nodeAgent(t))
}

// TestNode_RenderedDigestsFindAnEditedFile: the agent's own cluster, made in
// two phases, and its REST files rendered: the inventory lists its container,
// network and directories; the digests agree; a file edited on disk is the
// one that differs, and nothing is written back.
func TestNode_RenderedDigestsFindAnEditedFile(t *testing.T) {
	a, s := clNode(t, "nodetestinventory001", 12, 700931)
	clTwoPhases(t, a, s)
	s.FirstBoot = false
	s.Keys, s.UserRoles = prKeys(t), []string{"authenticated"}
	if _, err := a.renderPostgREST(s); err != nil {
		t.Fatal(err)
	}
	inv := invCompare(t, a)
	if !slices.Contains(inv.Networks, networkName(s.Ref)) || !slices.Contains(inv.ProjectDirs, s.Ref) || !slices.Contains(inv.RenderDirs, s.Ref) ||
		!slices.Contains(inv.Containers, InvContainer{clusterName(s.Ref), s.Ref, "cluster", true}) {
		t.Errorf("the project is not in the inventory: %+v", inv)
	}
	want, have, err := a.RenderedDigests(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("rendered files: %q", sortedKeys(want))
	if d := rdDiffer(want, have); len(d) != 0 || len(want) == 0 {
		t.Fatalf("after the ensure: %d files, differing %q", len(want), d)
	}
	path := filepath.Join(a.p.RenderDir(s.Ref), "conf.d", "zz-supapace.conf")
	edited := append(clRead(t, path), "# edited by hand\n"...)
	if err := os.WriteFile(path, edited, 0o444); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	want, have, err = a.RenderedDigests(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if d := rdDiffer(want, have); !slices.Equal(d, []string{"conf.d/zz-supapace.conf"}) {
		t.Errorf("after the edit: differing %q, want the edited file alone", d)
	}
	t.Logf("edited file found: want %s, have %s", want["conf.d/zz-supapace.conf"], have["conf.d/zz-supapace.conf"])
	if after, _ := os.Stat(path); string(clRead(t, path)) != string(edited) || !after.ModTime().Equal(fi.ModTime()) {
		t.Error("the edited file was rewritten")
	}
}
