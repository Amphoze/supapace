package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The node's inventory: what is on the node, as Docker and the root-owned
// directories and files hold it, for a caller that compares it with the
// store. Every name is data: nothing here acts on one.
type Inventory struct {
	Containers                        []InvContainer     // every container carrying the label supapace.ref
	Networks                          []string           // names beginning proj-
	ProjectDirs, RepoDirs, RenderDirs []string           // entry names of the three root-owned parents
	RouteRefs                         []string           // the refs of the route file as written
	ProxySlices                       map[int]ProxySlice // subnet index → each class's allowance, from the proxy's table as written
}

type InvContainer struct {
	Name, Ref, Role string
	Running         bool
}

// ProxySlice is one slice's allowances; 0: the slice has no entry of the class.
type ProxySlice struct{ Meta, Pooler, Realtime, Storage int }

// proxyPoolerClass is the proxy's class of the pooler's connections.
const proxyPoolerClass = "pooler"

// inventoryReadDir is a seam: the tests count the directories read.
var inventoryReadDir = os.ReadDir

// Inventory lists the containers by the ref label, the networks by name, the
// entries of the projects, repository and render parents (one read of each
// directory, never a walk), the route file's refs and the proxy table's
// slices. An absent directory or file gives an empty member; a file that
// does not parse is an error. It changes nothing.
func (a *Agent) Inventory(ctx context.Context) (Inventory, error) {
	var inv Inventory
	cs, err := dockerListContainers(ctx, labelRef)
	if err != nil {
		return Inventory{}, err
	}
	for _, c := range cs {
		inv.Containers = append(inv.Containers, InvContainer{c.Name, c.Labels[labelRef], c.Labels[labelRole], c.Running})
	}
	nets, err := dockerNetworks(ctx)
	if err != nil {
		return Inventory{}, err
	}
	for _, n := range nets {
		if strings.HasPrefix(n.name, "proj-") {
			inv.Networks = append(inv.Networks, n.name)
		}
	}
	for _, d := range []struct {
		dir string
		to  *[]string
	}{{a.p.ProjectsDir(), &inv.ProjectDirs}, {a.p.RepoRoot(), &inv.RepoDirs}, {filepath.Join(a.p.PlatformDir(), "projects"), &inv.RenderDirs}} {
		ents, err := inventoryReadDir(d.dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return Inventory{}, fmt.Errorf("agent: inventory: %w", err)
		}
		for _, e := range ents {
			*d.to = append(*d.to, e.Name())
		}
	}
	rf, err := a.readRoutes()
	if err != nil {
		return Inventory{}, err
	}
	for ref := range rf.Projects {
		inv.RouteRefs = append(inv.RouteRefs, ref)
	}
	slices.Sort(inv.RouteRefs)
	t, have, err := a.readProxyTable()
	if err != nil {
		return Inventory{}, err
	}
	if have {
		inv.ProxySlices = map[int]ProxySlice{}
		for k, m := range t.Slices {
			i, _ := strconv.Atoi(k) // ParseTable admits decimal indexes only
			inv.ProxySlices[i] = ProxySlice{Meta: m[proxyClass], Pooler: m[proxyPoolerClass],
				Realtime: m[proxyRealtimeClass], Storage: m[proxyStorageClass]}
		}
	}
	return inv, nil
}

// RenderedDigests is the lower-case hex SHA-256 of each file EnsureCluster
// and EnsurePostgREST would render for s (want; a stopped project has no
// REST file) and of the same file on disk (have; a missing file has no
// entry; a link or anything not a regular file is an error). Keys are the
// paths below the project's render directory. An entry of the include
// directory that no render names is in have as "not rendered" (named, never
// opened): have can hold a key want lacks, so compare both ways. The REST
// key set is left out: its content follows the store, not the
// specification. Nothing is written.
func (a *Agent) RenderedDigests(ctx context.Context, s Spec) (want, have map[string]string, err error) {
	if err := a.clusterSpec(s); err != nil {
		return nil, nil, err
	}
	files, err := a.clusterFiles(s)
	if err != nil {
		return nil, nil, err
	}
	if !s.Stopped {
		rest, err := a.postgrestFiles(s)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, slices.DeleteFunc(rest, func(f renderedFile) bool { return f.name == postgrestKeys })...)
	}
	r := a.p.RenderDir(s.Ref)
	want, have = map[string]string{}, map[string]string{}
	for _, f := range files {
		path := filepath.Join(f.dir, f.name)
		key, _ := filepath.Rel(r, path)
		want[key] = digest(f.data)
		b, err := readRegularFile(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, nil, fmt.Errorf("agent: %w", err)
		default:
			have[key] = digest(b)
		}
	}
	// The include directory holds the rendered files and nothing else: an entry
	// no render names is a difference. It is named, never opened.
	ents, err := os.ReadDir(filepath.Join(r, "conf.d"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("agent: %w", err)
	}
	for _, e := range ents {
		if key := filepath.Join("conf.d", e.Name()); want[key] == "" {
			have[key] = "not rendered"
		}
	}
	return want, have, nil
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
