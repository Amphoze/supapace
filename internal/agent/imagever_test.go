package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/nodecfg"
)

// specImage is a project's own cluster image in the tests: pinned by digest,
// named by no lock row.
const specImage = "sp.test/postgres@sha256:7777777777777777777777777777777777777777777777777777777777777777"

// imageFilesAt writes the image fixture where EnsureImageFilesFor puts the
// files of image, with extra appended to its postgresql.conf.
func imageFilesAt(t *testing.T, a *Agent, image, extra string) {
	t.Helper()
	dir := a.p.ImageDir(image)
	mkdirs(t, filepath.Dir(a.p.PlatformDir()), a.p.PlatformDir(), filepath.Dir(dir), dir, filepath.Join(dir, "conf.d"))
	src := "../pgconf/testdata/image"
	for _, n := range []string{"passwd", "group", "supautils.conf", "postgresql.conf"} {
		clCopy(t, filepath.Join(src, n), filepath.Join(dir, n))
	}
	ents, err := os.ReadDir(filepath.Join(src, "conf.d"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		clCopy(t, filepath.Join(src, "conf.d", e.Name()), filepath.Join(dir, "conf.d", e.Name()))
	}
	f, err := os.OpenFile(filepath.Join(dir, "postgresql.conf"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(extra)
	f.Close()
}

// imageLabels answers `docker image inspect --format {{json .Config.Labels}}`
// for the images of labels (an absent one is not present).
func imageLabels(f *fakeHost, labels map[string]string) {
	f.onRun = func(args []string, _ []byte) (string, error, bool) {
		if len(args) < 2 || args[0] != "image" || args[1] != "inspect" || flagValue(args, "--format") != "{{json .Config.Labels}}" {
			return "", nil, false
		}
		l, ok := labels[clLast(args)]
		if !ok {
			return "", errors.New("docker: no such image"), true
		}
		return l + "\n", nil, true
	}
}

func TestImageVersion_LockRowOrDevLabelElseRefused(t *testing.T) {
	a, f, _ := newTestAgent(t)
	locked, err := nodecfg.PostgresImages()
	if err != nil {
		t.Fatal(err)
	}
	var lockRef, lockVersion string
	for r, v := range locked {
		lockRef, lockVersion = r, v
	}
	imageLabels(f, map[string]string{
		lockRef:   `{"supapace.pg_version":"99.9"}`, // the lock's version wins over any label
		specImage: `{"supapace.pg_version":"18.1"}`,
		"sp.test/other@sha256:" + strings.Repeat("8", 64): `{"supapace.pg_version":"18.1; drop"}`,
		"sp.test/none@sha256:" + strings.Repeat("9", 64):  `null`,
	})
	ctx := context.Background()
	dev := filepath.Join(filepath.Dir(a.p.NodeJSON()), "dev-mode")

	// Not a development node: the lock's row, and nothing else, whatever its label.
	if v, err := a.ImageVersion(ctx, lockRef); err != nil || v != lockVersion {
		t.Fatalf("the lock's image: %q, %v; want %q", v, err, lockVersion)
	}
	if _, err := a.ImageVersion(ctx, specImage); err == nil || !strings.Contains(err.Error(), "not named by the node's image lock") {
		t.Fatalf("a labelled local build on a node without the marker: %v", err)
	}
	// A development node: the label of a local build.
	if err := os.WriteFile(dev, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if v, err := a.ImageVersion(ctx, specImage); err != nil || v != "18.1" {
		t.Fatalf("a labelled local build on a development node: %q, %v", v, err)
	}
	if v, err := a.ImageVersion(ctx, lockRef); err != nil || v != lockVersion {
		t.Fatalf("the lock's image on a development node: %q, %v", v, err)
	}
	for img, want := range map[string]string{
		"sp.test/other@sha256:" + strings.Repeat("8", 64): "is no version",
		"sp.test/none@sha256:" + strings.Repeat("9", 64):  "is no version",
		"sp.test/gone@sha256:" + strings.Repeat("6", 64):  "not present in the node's Docker",
		"sp.test/postgres:18.1":                           "not pinned by digest",
		"../../x@sha256:" + strings.Repeat("6", 64):       "not pinned by digest",
	} {
		if _, err := a.ImageVersion(ctx, img); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", img, err, want)
		}
	}
	// A directory named like the marker is no marker.
	os.Remove(dev)
	if err := os.Mkdir(dev, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ImageVersion(ctx, specImage); err == nil {
		t.Fatal("a directory counted as the development marker")
	}
}

// Everything that depends on the image follows the project's: the create's
// image and label, the files it is rendered from (and so the configuration
// label), the task containers and the recovery start.
func TestCluster_ImageOfTheSpecEverywhere(t *testing.T) {
	a, f, s, pg := clSetup(t)
	pg.taskOut["prevalidate"] = "120\n"
	imageFilesAt(t, a, specImage, "")
	// The node image's own files are not those of the project's image: a
	// read of them would be seen.
	os.WriteFile(filepath.Join(a.p.ImageDir(a.cfg.Images.Postgres), "supautils.conf"), []byte("unreadable\n"), 0o644)
	os.WriteFile(filepath.Join(a.p.ImageDir(a.cfg.Images.Postgres), "conf.d", "aa-node-image-only.conf"), []byte("# x\n"), 0o644)
	s.Image = specImage
	clState(t, a, s, State{Epoch: s.Epoch, Generation: s.Generation, Phase: PhaseADone})
	if err := a.EnsureCluster(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	run := clOneRun(t, f, "pg-"+s.Ref)
	if i := slices.Index(run, "--"); i < 0 || run[i+1] != specImage {
		t.Errorf("the create's image: %q", run)
	}
	if l := clLabel(run, labelImage); l != labelImage+"="+specImage {
		t.Errorf("image label %q", l)
	}
	if strings.Contains(strings.Join(run, " "), a.cfg.Images.Postgres) {
		t.Errorf("the node's image is in the create: %q", run)
	}
	if _, err := os.Stat(filepath.Join(a.p.RenderDir(s.Ref), "conf.d", "aa-node-image-only.conf")); err == nil {
		t.Error("the include directory was rendered from the node's image")
	}
	// The configuration label hashes the project's image's postgresql.conf.
	want := clLabel(run, labelConfig)
	os.WriteFile(filepath.Join(a.p.ImageDir(specImage), "postgresql.conf"),
		append(clFixture(t, "postgresql.conf"), "# changed\n"...), 0o644)
	args, err := a.clusterRunArgs(s, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := clLabel(args, labelConfig); got == want {
		t.Error("the configuration label does not cover the project's image's postgresql.conf")
	}
	// The task containers.
	f.resetLog()
	if err := a.Prevalidate(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	task := f.argv("run")
	if len(task) != 1 || task[0][slices.Index(task[0], "--")+1] != specImage {
		t.Errorf("the task container's image: %q", task)
	}
	// The recovery start.
	s.Layout = 2
	rec, err := a.recoveryRunArgs(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec[slices.Index(rec, "--")+1] != specImage {
		t.Errorf("the recovery start's image: %q", rec)
	}
	// Control: without an image of its own the project runs the node's.
	s.Image, s.Layout = "", 0
	os.WriteFile(filepath.Join(a.p.ImageDir(a.cfg.Images.Postgres), "supautils.conf"), clFixture(t, "supautils.conf"), 0o644)
	args, err = a.clusterRunArgs(s, true)
	if err != nil {
		t.Fatal(err)
	}
	if args[slices.Index(args, "--")+1] != a.cfg.Images.Postgres {
		t.Errorf("control: %q", args)
	}
	// An image that is not pinned by digest is refused before anything.
	s.Image = "sp.test/postgres:18.1"
	if err := a.EnsureCluster(context.Background(), s); err == nil || !strings.Contains(err.Error(), "not pinned by digest") {
		t.Errorf("an unpinned image: %v", err)
	}
}

// The baseline and the command line come from the specification's image
// version and image files, not from the node's.
func TestCluster_BaselineAndCommandLineOfTheSpecsImage(t *testing.T) {
	a, f, s, pg := clSetup(t)
	pg.taskOut["prevalidate"] = "120\n"
	imageFilesAt(t, a, specImage, "session_preload_libraries = 'second_image_lib'\n")
	second, err := clusterBaseline()
	if err != nil {
		t.Fatal(err)
	}
	second.Files.IncludeDir = "/etc/postgresql-custom/second.d"
	second.Files.SupautilsConf = "/etc/postgresql-custom/second-supautils.conf"
	t.Cleanup(swap(&baselineFor, func(v string) (bootstrap.Baseline, error) {
		if v == "99.1" {
			return second, nil
		}
		return bootstrap.Baseline{}, errors.New("no baseline for " + v)
	}))
	s.Image, s.ImageVersion = specImage, "99.1"
	clState(t, a, s, State{Epoch: s.Epoch, Generation: s.Generation, Phase: PhaseADone})
	if err := a.EnsureCluster(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	r := a.p.RenderDir(s.Ref)
	run := clOneRun(t, f, "pg-"+s.Ref)
	clWantPairs(t, "the spec's baseline", run, "-v", r+"/conf.d:/etc/postgresql-custom/second.d:ro",
		"-v", r+"/supautils.conf:/etc/postgresql-custom/second-supautils.conf:ro")
	if !slices.Contains(run, "session_preload_libraries=second_image_lib") {
		t.Errorf("the command line is not the spec's image's: %q", run)
	}
	f.resetLog()
	if err := a.Prevalidate(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	task := f.argv("run")[0]
	clWantPairs(t, "the task's baseline", task, "-v", r+"/supautils.conf:/etc/postgresql-custom/second-supautils.conf:ro")
	if !slices.Contains(task, "session_preload_libraries=second_image_lib") {
		t.Errorf("the task's command line is not the spec's image's: %q", task)
	}
	// A version without a baseline is an error, never the node's baseline.
	s.ImageVersion = "99.2"
	if _, err := a.clusterRunArgs(s, true); err == nil || !strings.Contains(err.Error(), "no baseline") {
		t.Errorf("a version without a baseline: %v", err)
	}
	// Control: empty fields render the as-built ones.
	s.Image, s.ImageVersion = "", ""
	args, err := a.clusterRunArgs(s, true)
	if err != nil {
		t.Fatal(err)
	}
	bl, _ := clusterBaseline()
	clWantPairs(t, "as built", args, "-v", r+"/conf.d:"+bl.Files.IncludeDir+":ro")
	if slices.Contains(args, "session_preload_libraries=second_image_lib") {
		t.Error("control: the node's command line carries the spec image's setting")
	}
}

// A zero OpsSpec renders the cluster as the recorded goldens hold it.
func TestCluster_ZeroOpsSpecRendersAsBefore(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("testdata", "layout1.golden"))
	if err != nil {
		t.Fatal(err)
	}
	for _, layout := range []int{0, 1} {
		got := layout1Snapshot(t, layout)
		if got != string(want) {
			t.Errorf("layout %d with a zero OpsSpec differs from testdata/layout1.golden", layout)
		}
	}
}

func TestEnsureImageFilesFor_PinnedImageIntoItsDirectory(t *testing.T) {
	a, f, _ := newTestAgent(t)
	for _, bad := range []string{"", "sp.test/postgres:18.1", "x@sha256:abc"} {
		if err := a.EnsureImageFilesFor(context.Background(), bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if n := len(f.argv("create")); n != 0 {
		t.Fatalf("a refused image made %d containers", n)
	}
	// The extraction's container is made from the image named, for its own directory.
	f.failVerb["cp"] = errors.New("cp refused")
	err := a.EnsureImageFilesFor(context.Background(), specImage)
	c := f.argv("create")
	if err == nil || len(c) != 1 || clLast(c[0]) != specImage || flagValue(c[0], "--name") != "sp-extract-"+filepath.Base(a.p.ImageDir(specImage)) {
		t.Fatalf("%v: %q", err, c)
	}
	// Files in place: nothing is made.
	imageFilesAt(t, a, specImage, "")
	f.resetLog()
	if err := a.EnsureImageFilesFor(context.Background(), specImage); err != nil || len(f.argv("create")) != 0 {
		t.Fatalf("files in place: %v, %q", err, f.argv("create"))
	}
}
