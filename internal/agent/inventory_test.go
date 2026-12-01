package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgcap"
	"github.com/Amphoze/supapace/internal/routes"
)

var updateWriteLog = flag.Bool("update-writelog", false, "rewrite testdata/render_writes.golden from the renderers as they are")

// loggedWrite is one call of the writeFile seam.
type loggedWrite struct {
	path     string
	data     []byte
	mode     os.FileMode
	uid, gid int
}

// logWrites records every writeFile call, in order, and then makes it.
func logWrites(t *testing.T) func() []loggedWrite {
	t.Helper()
	var log []loggedWrite
	next := writeFile
	t.Cleanup(swap(&writeFile, func(p nodecfg.Paths, dir, name string, data []byte, mode os.FileMode, uid, gid int) error {
		log = append(log, loggedWrite{filepath.Join(dir, name), slices.Clone(data), mode, uid, gid})
		return next(p, dir, name, data, mode, uid, gid)
	}))
	return func() []loggedWrite { return slices.Clone(log) }
}

// writeLines is the write log as text: the path below the node's root, mode,
// owner (the test's own ids as "self") and the content's digest. The key set
// is generated per test process: its digest is printed as "keyset" and its
// bytes checked apart.
func writeLines(root string, log []loggedWrite) []string {
	var out []string
	for _, w := range log {
		owner := fmt.Sprintf("%d:%d", w.uid, w.gid)
		if w.uid == os.Geteuid() && w.gid == os.Getegid() {
			owner = "self"
		}
		sum := sha256.Sum256(w.data)
		digest := hex.EncodeToString(sum[:])
		if filepath.Base(w.path) == postgrestKeys {
			digest = "keyset"
		}
		rel, _ := filepath.Rel(root, w.path)
		out = append(out, fmt.Sprintf("write %s %o %s %s", rel, w.mode, owner, digest))
	}
	return out
}

// mapOrdered names the writes the renderers as first built made in a map's
// order: the include directory's files, and the five files beside it. A run
// of consecutive lines of one such group is sorted; every other line keeps
// its place.
func mapOrdered(lines []string) []string {
	group := func(l string) string {
		path := strings.Fields(l)[1]
		switch {
		case filepath.Base(filepath.Dir(path)) == "conf.d":
			return "conf.d"
		case slices.Contains([]string{"passwd", "group", "supautils.conf", "pg_hba.conf", "pg_ident.conf"}, filepath.Base(path)):
			return "beside"
		}
		return ""
	}
	out := slices.Clone(lines)
	for i := 0; i < len(out); {
		j := i + 1
		for g := group(out[i]); g != "" && j < len(out) && group(out[j]) == g; j++ {
		}
		slices.Sort(out[i:j])
		i = j
	}
	return out
}

// renderCase renders one specification with the renderer of its kind on a
// fresh node and returns the agent, the spec and the write log.
type renderCase struct {
	name    string
	cluster bool
	setup   func(t *testing.T) (*Agent, Spec)
}

var renderCases = []renderCase{
	{"cluster layout 1, zero OpsSpec", true, func(t *testing.T) (*Agent, Spec) {
		a, _, s, _ := clSetup(t)
		return a, s
	}},
	{"cluster layout 1, OpsSpec", true, func(t *testing.T) (*Agent, Spec) {
		a, _, s, _ := clSetup(t)
		s.Outbound, s.IO, s.API = true, IOLimits{1, 2, 3, 4}, APISpec{Schemas: []string{"public"}, MaxRows: 9}
		s.Aud, s.Rate = []string{"aud"}, &Rate{RPS: 5, Burst: 10}
		return a, s
	}},
	{"cluster layout 1, rendered again: the root key stays", true, func(t *testing.T) (*Agent, Spec) {
		a, _, s, _ := clSetup(t)
		if err := a.renderCluster(s); err != nil {
			t.Fatal(err)
		}
		s.Secrets.PgsodiumRootKey = strings.Repeat("cd", 32)
		return a, s
	}},
	{"cluster layout 2, zero OpsSpec", true, func(t *testing.T) (*Agent, Spec) {
		a, _, s, _, _ := l2Setup(t)
		return a, s
	}},
	{"rest, zero OpsSpec", false, func(t *testing.T) (*Agent, Spec) {
		a, _, s := prAgent(t, 14)
		s.Secrets.AuthenticatorPassword = "authenticator-password-of-the-test"
		return a, s
	}},
	{"rest, OpsSpec", false, func(t *testing.T) (*Agent, Spec) {
		a, _, s := prAgent(t, 14)
		s.Secrets.AuthenticatorPassword = "authenticator-password-of-the-test"
		s.API = APISpec{Schemas: []string{"public", "api"}, ExtraSearchPath: []string{"extensions"}, MaxRows: 500}
		s.Outbound, s.Aud = true, []string{"aud"}
		return a, s
	}},
}

// renderWrites runs c's renderer and returns the agent, spec and write log.
func renderWrites(t *testing.T, c renderCase) (*Agent, Spec, []loggedWrite) {
	t.Helper()
	a, s := c.setup(t)
	log := logWrites(t)
	var err error
	if c.cluster {
		err = a.renderCluster(s)
	} else {
		_, err = a.renderPostgREST(s)
	}
	if err != nil {
		t.Fatal(err)
	}
	return a, s, log()
}

const writeLogGolden = "testdata/render_writes.golden"

// TestRender_SplitWritesTheSameBytesInTheSameOrder: the write log of each
// renderer — every path, mode, owner and content, in order — is the one the
// renderers wrote before they were split into a render and a write
// (recorded in testdata/render_writes.golden; the writes made in a map's
// order compared as a set within their run).
func TestRender_SplitWritesTheSameBytesInTheSameOrder(t *testing.T) {
	var got []string
	for _, c := range renderCases {
		t.Run(c.name, func(t *testing.T) {
			a, s, log := renderWrites(t, c)
			got = append(got, "== "+c.name)
			got = append(got, mapOrdered(writeLines(a.p.Root, log))...)
			for _, w := range log {
				if filepath.Base(w.path) != postgrestKeys {
					continue
				}
				if want, err := renderJWKS(s.Keys); err != nil || string(want) != string(w.data) {
					t.Errorf("the key set written is not the spec's (%v)", err)
				}
			}
		})
	}
	text := strings.Join(got, "\n") + "\n"
	if *updateWriteLog {
		if err := os.WriteFile(writeLogGolden, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(writeLogGolden)
	if err != nil {
		t.Fatal(err)
	}
	if text != string(want) {
		t.Errorf("write log differs from %s:\n got:\n%s\nwant:\n%s", writeLogGolden, text, want)
	}
}

// TestRender_TheWriteIsTheRender: what each renderer writes is exactly the
// file set its render half returns, in that order — path, bytes, mode and
// owner — so the digests are taken from the very bytes an ensure writes.
func TestRender_TheWriteIsTheRender(t *testing.T) {
	for _, c := range renderCases {
		t.Run(c.name, func(t *testing.T) {
			a, s := c.setup(t)
			var files []renderedFile
			var err error
			if c.cluster {
				files, err = a.clusterFiles(s)
			} else {
				files, err = a.postgrestFiles(s)
			}
			if err != nil {
				t.Fatal(err)
			}
			log := logWrites(t)
			if c.cluster {
				err = a.renderCluster(s)
			} else {
				_, err = a.renderPostgREST(s)
			}
			if err != nil {
				t.Fatal(err)
			}
			var want []loggedWrite
			for _, f := range files {
				want = append(want, loggedWrite{filepath.Join(f.dir, f.name), f.data, f.mode, f.uid, f.gid})
			}
			got := log()
			// The archive binary is copied, not rendered; the root key is
			// written only when absent.
			got = slices.DeleteFunc(got, func(w loggedWrite) bool { return filepath.Base(w.path) == archBinary })
			if strings.Contains(c.name, "again") {
				want = want[:len(want)-1]
			}
			if !slices.EqualFunc(got, want, func(x, y loggedWrite) bool {
				return x.path == y.path && string(x.data) == string(y.data) && x.mode == y.mode && x.uid == y.uid && x.gid == y.gid
			}) {
				t.Errorf("written:\n%s\nrendered:\n%s", strings.Join(writeLines(a.p.Root, got), "\n"), strings.Join(writeLines(a.p.Root, want), "\n"))
			}
		})
	}
}

// ───────── Inventory ─────────

// logReadDir records each directory the inventory reads.
func logReadDir(t *testing.T) func() []string {
	t.Helper()
	var dirs []string
	t.Cleanup(swap(&inventoryReadDir, func(d string) ([]os.DirEntry, error) {
		dirs = append(dirs, d)
		return os.ReadDir(d)
	}))
	return func() []string { return slices.Clone(dirs) }
}

func (a *Agent) renderParent() string { return filepath.Dir(a.p.RenderDir(testRef)) }

// invWriteRoutes writes a route file with an entry for each ref.
func invWriteRoutes(t *testing.T, a *Agent, refs ...string) {
	t.Helper()
	file := routes.File{Generation: 1, Domain: a.cfg.Domain, Projects: map[string]routes.Project{}}
	for i, ref := range refs {
		file.Projects[ref] = a.RouteFor(Spec{Ref: ref, SubnetIndex: i, Keys: prKeys(t), UserRoles: []string{"authenticated"}}, "active")
	}
	b, err := file.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	invWrite(t, a.routePath(), b)
}

func invWrite(t *testing.T, path string, b []byte) {
	t.Helper()
	mkdirs(t, filepath.Dir(path))
	if err := os.WriteFile(path, b, 0o444); err != nil {
		t.Fatal(err)
	}
}

// invTable is the agent's proxy table with a further class "pooler" and the
// slices given.
func invTable(t *testing.T, a *Agent, slices map[string]map[string]int) []byte {
	t.Helper()
	// Both classes, as a node with a studio domain and a pooler label renders them.
	saved := a.cfg
	a.cfg.StudioDomain, a.cfg.PoolerLabel = "studio.test", "db"
	ad, err := dashcfg.For(a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	tb, err := a.renderProxyTable(ad)
	a.cfg = saved
	if err != nil {
		t.Fatal(err)
	}
	tb.Slices, tb.MaxConns = slices, 1024
	b, err := tb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pgcap.ParseTable(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInventory_ListsByLabelPatternAndOneReadDir(t *testing.T) {
	a, f, s := newTestAgent(t)
	other := "zyxwvutsrq9876543210"
	f.ctr(fakeCtr{Name: "pg-" + s.Ref, Running: true, Labels: map[string]string{labelRef: s.Ref, labelRole: "cluster"}})
	f.ctr(fakeCtr{Name: "postgrest-" + other, Labels: map[string]string{labelRef: other, labelRole: "postgrest"}})
	f.ctr(fakeCtr{Name: "sp-gateway", Running: true, Labels: map[string]string{labelRole: "gateway"}})
	for _, n := range []string{"proj-" + s.Ref, "proj-" + other, "platform", "xproj-" + s.Ref} {
		f.net(fakeNet{Network: dockerx.Network{Name: n}})
	}
	deep := filepath.Join(a.p.ProjectDir(s.Ref), "a", "b", "c")
	mkdirs(t, deep, a.p.RepoDir(other), a.p.RenderDir(s.Ref), a.p.RenderDir(other))
	invWrite(t, filepath.Join(deep, "file"), nil)
	invWriteRoutes(t, a, other, s.Ref)
	invWrite(t, a.proxyTablePath(), invTable(t, a, map[string]map[string]int{"14": {"meta": 5}}))
	dirs := logReadDir(t)
	f.resetLog()

	inv, err := a.Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := Inventory{
		Containers:  []InvContainer{{"pg-" + s.Ref, s.Ref, "cluster", true}, {"postgrest-" + other, other, "postgrest", false}},
		Networks:    []string{"proj-" + s.Ref, "proj-" + other},
		ProjectDirs: []string{s.Ref}, RepoDirs: []string{other}, RenderDirs: []string{s.Ref, other},
		RouteRefs:   []string{s.Ref, other},
		ProxySlices: map[int]ProxySlice{14: {Meta: 5}},
	}
	slices.Sort(want.RenderDirs)
	slices.Sort(want.RouteRefs)
	if !reflect.DeepEqual(inv, want) {
		t.Errorf("inventory:\n%+v\nwant:\n%+v", inv, want)
	}
	if got := f.calls(); !slices.Equal(got, []string{"list " + labelRef, "docker network ls --format {{.Name}} {{.Driver}}"}) {
		t.Errorf("Docker calls: %q, want the label listing and the network listing only", got)
	}
	if got := dirs(); !slices.Equal(got, []string{a.p.ProjectsDir(), a.p.RepoRoot(), a.renderParent()}) {
		t.Errorf("directories read: %q, want the three parents once each", got)
	}
}

func TestInventory_HostileNamesAreData(t *testing.T) {
	a, f, s := newTestAgent(t)
	other := "zyxwvutsrq9876543210" // another project's ref, on no route and in no store
	long := strings.Repeat("x", 4096)
	ctl := "a\x1b[31m\nb\x00c"
	f.ctr(fakeCtr{Name: "pg-" + other, Labels: map[string]string{labelRef: other, labelRole: "cluster"}})
	f.ctr(fakeCtr{Name: long, Labels: map[string]string{labelRef: ctl, labelRole: long}})
	f.ctr(fakeCtr{Name: ctl, Running: true, Labels: map[string]string{labelRef: long}})
	for _, n := range []string{"proj-" + long, "proj-" + other, "proj-../../" + s.Ref} {
		f.net(fakeNet{Network: dockerx.Network{Name: n}})
	}
	dctl := "d\x1b[0m\x7f\tx"
	mkdirs(t, a.p.ProjectDir(other), a.p.ProjectDir(dctl), a.p.RepoDir(strings.Repeat("y", 255)), filepath.Join(a.renderParent(), other))
	f.resetLog()
	log := logWrites(t)

	inv, err := a.Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wantCtrs := []InvContainer{{ctl, long, "", true}, {"pg-" + other, other, "cluster", false}, {long, ctl, long, false}}
	slices.SortFunc(wantCtrs, func(x, y InvContainer) int { return strings.Compare(x.Name, y.Name) })
	if !reflect.DeepEqual(inv.Containers, wantCtrs) {
		t.Errorf("containers: %#v, want %#v", inv.Containers, wantCtrs)
	}
	wantNets := []string{"proj-" + long, "proj-" + other, "proj-../../" + s.Ref}
	slices.Sort(wantNets)
	if !slices.Equal(inv.Networks, wantNets) {
		t.Errorf("networks: %q, want %q", inv.Networks, wantNets)
	}
	wantDirs := []string{other, dctl}
	slices.Sort(wantDirs)
	if !slices.Equal(inv.ProjectDirs, wantDirs) || !slices.Equal(inv.RepoDirs, []string{strings.Repeat("y", 255)}) ||
		!slices.Equal(inv.RenderDirs, []string{other}) {
		t.Errorf("directories: %q %q %q", inv.ProjectDirs, inv.RepoDirs, inv.RenderDirs)
	}
	if m := f.mutations(); len(m) != 0 {
		t.Errorf("the inventory changed Docker: %q", m)
	}
	if w := log(); len(w) != 0 {
		t.Errorf("the inventory wrote %d files", len(w))
	}
	if got := f.calls(); len(got) != 2 {
		t.Errorf("Docker calls: %q, want the two listings only (no name was acted on)", got)
	}
	for _, d := range []string{a.p.ProjectDir(other), a.p.ProjectDir(dctl), filepath.Join(a.renderParent(), other)} {
		if _, err := os.Stat(d); err != nil {
			t.Errorf("%q: %v", d, err)
		}
	}
}

func TestInventory_AbsentFilesAreEmptyAndBrokenFilesAnError(t *testing.T) {
	a, _, _ := newTestAgent(t)
	inv, err := a.Inventory(context.Background())
	if err != nil {
		t.Fatalf("nothing on the node: %v", err)
	}
	if !reflect.DeepEqual(inv, Inventory{}) {
		t.Errorf("nothing on the node: %+v, want every member empty", inv)
	}
	// Control: the two files as written are read.
	invWriteRoutes(t, a, testRef)
	invWrite(t, a.proxyTablePath(), invTable(t, a, map[string]map[string]int{"3": {"meta": 5}}))
	if inv, err := a.Inventory(context.Background()); err != nil || len(inv.RouteRefs) != 1 || len(inv.ProxySlices) != 1 {
		t.Fatalf("both files written: %+v, %v", inv, err)
	}
	for _, c := range []struct {
		name string
		path func() string
		data string
	}{
		{"route file", a.routePath, `{"generation":1}x`},
		{"route file", a.routePath, `{"generation":0,"domain":"sp.test","projects":{}}`},
		{"proxy table", a.proxyTablePath, `{}`},
		{"proxy table", a.proxyTablePath, string(invTable(t, a, map[string]map[string]int{"3": {"meta": 5}})) + " "},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, err := os.ReadFile(c.path())
			if err != nil {
				t.Fatal(err)
			}
			os.Remove(c.path())
			invWrite(t, c.path(), []byte(c.data))
			t.Cleanup(func() { os.Remove(c.path()); invWrite(t, c.path(), b) })
			if inv, err := a.Inventory(context.Background()); err == nil {
				t.Errorf("a %s that does not parse gave %+v and no error", c.name, inv)
			}
		})
	}
	// A parent that is not a directory is an error, never an empty member.
	os.RemoveAll(a.p.RepoRoot())
	invWrite(t, a.p.RepoRoot(), nil)
	if _, err := a.Inventory(context.Background()); err == nil {
		t.Error("a repository parent that is a file gave no error")
	}
}

func TestInventory_ProxySlicesEveryClass(t *testing.T) {
	a, _, _ := newTestAgent(t)
	invWrite(t, a.proxyTablePath(), invTable(t, a, map[string]map[string]int{
		"3": {"meta": 5, proxyPoolerClass: 70}, "7": {"meta": 5, proxyRealtimeClass: 15}, "9": {proxyPoolerClass: 120, proxyStorageClass: 10}, "11": {}}))
	inv, err := a.Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]ProxySlice{3: {Meta: 5, Pooler: 70}, 7: {Meta: 5, Realtime: 15}, 9: {Pooler: 120, Storage: 10}, 11: {}}
	if !reflect.DeepEqual(inv.ProxySlices, want) {
		t.Errorf("slices: %v, want %v", inv.ProxySlices, want)
	}
}

// ───────── RenderedDigests ─────────

// rdEnsured is a project whose cluster and REST container were ensured: a
// first boot, the first networked start, and PostgREST.
func rdEnsured(t *testing.T) (*Agent, *fakeHost, Spec) {
	t.Helper()
	a, f, s, _ := clSetup(t)
	s.Keys, s.UserRoles = prKeys(t), []string{"authenticated"}
	ctx := context.Background()
	if err := a.EnsureCluster(ctx, s); err != nil {
		t.Fatalf("first boot: %v", err)
	}
	s.FirstBoot = false
	if err := a.EnsureCluster(ctx, s); err != nil {
		t.Fatalf("networked start: %v", err)
	}
	if err := a.EnsurePostgREST(ctx, s); err != nil {
		t.Fatalf("PostgREST: %v", err)
	}
	return a, f, s
}

func rdDigests(t *testing.T, a *Agent, s Spec) (want, have map[string]string) {
	t.Helper()
	want, have, err := a.RenderedDigests(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	return want, have
}

// rdDiffer is the sorted keys whose digests differ, either side missing.
func rdDiffer(want, have map[string]string) []string {
	var out []string
	for k, v := range want {
		if have[k] != v {
			out = append(out, k)
		}
	}
	for k := range have {
		if _, ok := want[k]; !ok {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func TestRenderedDigests_EqualAfterAnEnsure(t *testing.T) {
	a, _, s := rdEnsured(t)
	want, have := rdDigests(t, a, s)
	keys := sortedKeys(want)
	wantKeys := []string{"conf.d/auto_explain.conf", "conf.d/custom_overrides.conf", "conf.d/generated_optimizations.conf",
		"conf.d/pg_cron.conf", "conf.d/pg_net.conf", "conf.d/zz-supapace.conf", "group", "passwd", "pg_hba.conf", "pg_ident.conf",
		"pgsodium_root.key", "postgrest/postgrest.conf", "supautils.conf"}
	if !slices.Equal(keys, wantKeys) {
		t.Errorf("rendered files: %q, want %q", keys, wantKeys)
	}
	if d := rdDiffer(want, have); len(d) != 0 {
		t.Errorf("after an ensure these differ: %q", d)
	}
	r := a.p.RenderDir(s.Ref)
	sum := sha256.Sum256(clRead(t, filepath.Join(r, "supautils.conf")))
	if want["supautils.conf"] != hex.EncodeToString(sum[:]) {
		t.Errorf("digest of supautils.conf %s, want the SHA-256 of the file", want["supautils.conf"])
	}
	// A stopped project has no REST container, so no REST file is rendered.
	s.Stopped = true
	if want, _ := rdDigests(t, a, s); want["postgrest/postgrest.conf"] != "" || len(want) != len(wantKeys)-1 {
		t.Errorf("stopped: %q", sortedKeys(want))
	}
	// A ref that is not one never names a path, though every file would render.
	s.Stopped = false
	bad := s
	bad.Ref = "../projects/" + s.Ref
	if _, _, err := a.RenderedDigests(context.Background(), bad); err == nil {
		t.Error("a specification with an invalid ref was rendered")
	}
}

// TestRenderedDigests_AdoptedClusterKeepsItsStartedFiles: a running cluster
// is adopted without a render, so a cluster started before the reserved
// names gained supapace_realtime keeps its older supautils.conf until its next
// start — and that one file, alone, differs.
func TestRenderedDigests_AdoptedClusterKeepsItsStartedFiles(t *testing.T) {
	a, f, s := rdEnsured(t)
	path := filepath.Join(a.p.RenderDir(s.Ref), "supautils.conf")
	cur := string(clRead(t, path))
	old := strings.Replace(cur, ", supapace_realtime'", "'", 1)
	if old == cur {
		t.Fatal("no supapace_realtime in the rendered reserved names")
	}
	os.Remove(path)
	invWrite(t, path, []byte(old))
	// The running container as created from that file: its label covers it.
	args, err := a.clusterRunArgs(s, true)
	if err != nil {
		t.Fatal(err)
	}
	f.ctrs["pg-"+s.Ref].Labels[labelConfig] = labelValue(args, labelConfig)
	f.resetLog()
	if err := a.EnsureCluster(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if m := f.mutations(); len(m) != 0 {
		t.Fatalf("not adopted: %q", m)
	}
	want, have := rdDigests(t, a, s)
	if d := rdDiffer(want, have); !slices.Equal(d, []string{"supautils.conf"}) {
		t.Errorf("differ: %q, want supautils.conf alone", d)
	}
	if string(clRead(t, path)) != old {
		t.Error("the adopted cluster's file was rewritten")
	}
}

func TestRenderedDigests_AnEditedFileDiffersAndNothingIsWritten(t *testing.T) {
	a, f, s := rdEnsured(t)
	r := a.p.RenderDir(s.Ref)
	edited := filepath.Join(r, "conf.d", "zz-supapace.conf")
	body := append(clRead(t, edited), "work_mem = '1GB'\n"...)
	os.Remove(edited)
	invWrite(t, edited, body)
	os.Remove(filepath.Join(r, "pg_ident.conf"))
	f.resetLog()
	log := logWrites(t)

	want, have := rdDigests(t, a, s)
	if d := rdDiffer(want, have); !slices.Equal(d, []string{"conf.d/zz-supapace.conf", "pg_ident.conf"}) {
		t.Errorf("differ: %q, want the edited and the missing file", d)
	}
	if _, ok := have["pg_ident.conf"]; ok || want["pg_ident.conf"] == "" {
		t.Error("a missing file must have no entry on the disk's side and one on the render's")
	}
	if w := log(); len(w) != 0 {
		t.Errorf("RenderedDigests wrote %d files", len(w))
	}
	if c := f.calls(); len(c) != 0 {
		t.Errorf("RenderedDigests called Docker: %q", c)
	}
	if string(clRead(t, edited)) != string(body) {
		t.Error("the edited file was rewritten")
	}
	if _, err := os.Lstat(filepath.Join(r, "pg_ident.conf")); err == nil {
		t.Error("the missing file was written")
	}
	// A link in a file's place is never followed, even to the right bytes.
	right := filepath.Join(t.TempDir(), "passwd")
	invWrite(t, right, clRead(t, filepath.Join(r, "passwd")))
	os.Remove(filepath.Join(r, "passwd"))
	if err := os.Symlink(right, filepath.Join(r, "passwd")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.RenderedDigests(context.Background(), s); err == nil {
		t.Error("a link in the place of a rendered file was read")
	}
}

func TestRenderedDigests_LeavesOutTheKeySet(t *testing.T) {
	a, _, s := rdEnsured(t)
	want, have := rdDigests(t, a, s)
	for _, m := range []map[string]string{want, have} {
		if _, ok := m["postgrest/"+postgrestKeys]; ok {
			t.Errorf("the key set is in %q", sortedKeys(m))
		}
		if m["postgrest/"+postgrestConf] == "" {
			t.Errorf("control: postgrest.conf is not in %q", sortedKeys(m))
		}
	}
	// A key set on disk that the store has since rotated is no drift here.
	keys := filepath.Join(a.postgrestDir(s.Ref), postgrestKeys)
	os.Remove(keys)
	invWrite(t, keys, []byte(`{"keys":[]}`))
	if want, have := rdDigests(t, a, s); len(rdDiffer(want, have)) != 0 {
		t.Errorf("a changed key set made a difference: %q", rdDiffer(want, have))
	}
}

// ───────── further cases ─────────

// TestInventory_EntriesAreNeverOpened: an entry of a parent is listed by its
// name whatever it is — a directory the caller may not open, a FIFO, a link
// to nothing, a plain file — and none is opened, read or followed.
func TestInventory_EntriesAreNeverOpened(t *testing.T) {
	a, _, s := newTestAgent(t)
	closed := a.p.ProjectDir(s.Ref)
	mkdirs(t, filepath.Join(closed, "data"))
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(closed, 0o755) })
	if err := syscall.Mkfifo(a.p.ProjectDir("fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(a.p.Root, "nothing"), a.p.ProjectDir("link")); err != nil {
		t.Fatal(err)
	}
	invWrite(t, a.p.ProjectDir("file"), nil)
	done := make(chan struct{})
	var inv Inventory
	var err error
	go func() {
		inv, err = a.Inventory(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the inventory blocked on an entry")
	}
	if want := []string{s.Ref, "fifo", "file", "link"}; err != nil || !slices.Equal(inv.ProjectDirs, want) {
		t.Errorf("project dirs %q (%v), want %q", inv.ProjectDirs, err, want)
	}
}

// TestInventory_JobContainersAreListed: the listing is by the ref label, so a
// job's container is in it under its subject — the control plane's, a
// probe's or a project's — with the role "job". The caller tells them apart.
func TestInventory_JobContainersAreListed(t *testing.T) {
	a, f, s := newTestAgent(t)
	f.ctr(fakeCtr{Name: "job-1", Running: true, Labels: map[string]string{labelRef: nodecfg.ControlPlaneSubject, labelRole: "job"}})
	f.ctr(fakeCtr{Name: "job-2", Labels: map[string]string{labelRef: s.Ref, labelRole: "job"}})
	inv, err := a.Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []InvContainer{{"job-1", nodecfg.ControlPlaneSubject, "job", true}, {"job-2", s.Ref, "job", false}}
	if !reflect.DeepEqual(inv.Containers, want) {
		t.Errorf("containers: %+v, want %+v", inv.Containers, want)
	}
}

// TestRenderedDigests_NothingRenderedYet: for a project of which the node
// holds no rendered file every file is on the render's side and none on the
// disk's, and the call makes no directory.
func TestRenderedDigests_NothingRenderedYet(t *testing.T) {
	a, _, s, _ := clSetup(t)
	s.Keys, s.UserRoles = prKeys(t), []string{"authenticated"}
	log := logWrites(t)
	want, have := rdDigests(t, a, s)
	if len(want) != 13 || len(have) != 0 {
		t.Errorf("render's side %q, disk's side %q; want 13 files and none", sortedKeys(want), sortedKeys(have))
	}
	if _, err := os.Lstat(a.renderParent()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the call made %s (%v)", a.renderParent(), err)
	}
	if w := log(); len(w) != 0 {
		t.Errorf("the call wrote %d files", len(w))
	}
}

// TestRenderedDigests_NotARegularFileIsAnError: a FIFO, a directory, a link
// to nothing or a file above 1 MiB in a rendered file's place is an error,
// at once — never a missing file, never a wait, never a read without bound.
func TestRenderedDigests_NotARegularFileIsAnError(t *testing.T) {
	a, _, s := rdEnsured(t)
	r := a.p.RenderDir(s.Ref)
	for _, c := range []struct {
		name, file string
		put        func(path string) error
	}{
		{"a FIFO", "pg_hba.conf", func(p string) error { return syscall.Mkfifo(p, 0o644) }},
		{"a directory", "conf.d/zz-supapace.conf", func(p string) error { return os.Mkdir(p, 0o755) }},
		{"a link to nothing", "pgsodium_root.key", func(p string) error { return os.Symlink(filepath.Join(r, "nothing"), p) }},
		{"a file above 1 MiB", "supautils.conf", func(p string) error { return os.WriteFile(p, make([]byte, 1<<20+1), 0o444) }},
		{"the REST configuration a FIFO", "postgrest/postgrest.conf", func(p string) error { return syscall.Mkfifo(p, 0o644) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(r, c.file)
			orig := clRead(t, path)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := c.put(path); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(path); invWrite(t, path, orig) })
			done := make(chan error, 1)
			go func() {
				_, _, err := a.RenderedDigests(context.Background(), s)
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Error("no error")
				}
			case <-time.After(30 * time.Second):
				t.Fatal("the call blocked")
			}
		})
	}
	// Control: with every file back in its place nothing differs.
	if want, have := rdDigests(t, a, s); len(rdDiffer(want, have)) != 0 {
		t.Errorf("after the files were put back: %q", rdDiffer(want, have))
	}
}

// TestRender_ARefusedRenderMakesNothing: a specification the render half
// refuses is refused before the first directory is made and the first file
// written, by the renderer and by the digests alike.
func TestRender_ARefusedRenderMakesNothing(t *testing.T) {
	a, _, s, _ := clSetup(t)
	s.GUC = map[string]string{"not_a_setting": "1"}
	log := logWrites(t)
	if err := a.renderCluster(s); err == nil {
		t.Fatal("a setting that is not allowed was rendered")
	}
	if _, _, err := a.RenderedDigests(context.Background(), s); err == nil {
		t.Error("a setting that is not allowed gave digests")
	}
	if _, err := os.Lstat(a.renderParent()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the refused render made %s (%v)", a.renderParent(), err)
	}
	if w := log(); len(w) != 0 {
		t.Errorf("the refused render wrote %d files", len(w))
	}
}

// TestInventory_RouteRefsInOrder: the route file's refs come back sorted,
// whatever order the file's table is walked in.
func TestInventory_RouteRefsInOrder(t *testing.T) {
	a, _, _ := newTestAgent(t)
	var refs []string
	for i := range 16 {
		refs = append(refs, fmt.Sprintf("%c%019d", 'p'-i, i))
	}
	invWriteRoutes(t, a, refs...)
	inv, err := a.Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.RouteRefs) != len(refs) || !slices.IsSorted(inv.RouteRefs) {
		t.Errorf("route refs: %q, want the %d refs sorted", inv.RouteRefs, len(refs))
	}
}

// TestInventory_ADockerErrorIsAnError: a listing Docker did not answer is an
// error, never an empty member — a caller that reads "no container of this
// ref" from the inventory must not read it from a failed call.
func TestInventory_ADockerErrorIsAnError(t *testing.T) {
	boom := errors.New("docker: daemon gone")
	for _, c := range []struct {
		name string
		fail func(f *fakeHost)
	}{
		{"the container listing", func(f *fakeHost) { f.failInspect["list "+labelRef] = boom }},
		{"the network listing", func(f *fakeHost) { f.failVerb["network ls"] = boom }},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, f, s := newTestAgent(t)
			f.ctr(fakeCtr{Name: "pg-" + s.Ref, Running: true, Labels: map[string]string{labelRef: s.Ref, labelRole: "cluster"}})
			f.net(fakeNet{Network: dockerx.Network{Name: "proj-" + s.Ref}})
			if inv, err := a.Inventory(context.Background()); err != nil || len(inv.Containers) != 1 || len(inv.Networks) != 1 {
				t.Fatalf("control: %+v, %v", inv, err)
			}
			c.fail(f)
			if inv, err := a.Inventory(context.Background()); !errors.Is(err, boom) {
				t.Errorf("%+v, %v; want Docker's error", inv, err)
			}
		})
	}
}

// TestRender_AnImageIncludeEntryThatIsNoFileIsRefused: a link or a directory
// among the image's include files is refused by the render half — it is not
// followed, and nothing is written — by the renderer and by the digests.
func TestRender_AnImageIncludeEntryThatIsNoFileIsRefused(t *testing.T) {
	for _, c := range []struct {
		name string
		put  func(path string) error
	}{
		{"a link", func(p string) error { return os.Symlink(filepath.Join(filepath.Dir(p), "pg_net.conf"), p) }},
		{"a directory", func(p string) error { return os.Mkdir(p, 0o755) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, _, s, _ := clSetup(t)
			if err := c.put(filepath.Join(a.p.ImageDir(a.cfg.Images.Postgres), "conf.d", "entry.conf")); err != nil {
				t.Fatal(err)
			}
			log := logWrites(t)
			if err := a.renderCluster(s); err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("renderCluster: %v, want the entry refused", err)
			}
			if _, _, err := a.RenderedDigests(context.Background(), s); err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("RenderedDigests: %v, want the entry refused", err)
			}
			if w := log(); len(w) != 0 {
				t.Errorf("%d files were written", len(w))
			}
		})
	}
}
