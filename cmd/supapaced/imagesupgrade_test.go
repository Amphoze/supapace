package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/store"
)

// upgradeWorld is a node whose node file names first-init images, a plan
// that moves them to next, and the images Docker holds.
type upgradeWorld struct {
	n         *node
	cur, next nodecfg.Images
	present   map[string]bool
	planErr   error
}

func newUpgradeWorld(t *testing.T, moveCP bool) *upgradeWorld {
	t.Helper()
	w := &upgradeWorld{n: newNode(t), present: map[string]bool{}}
	c := nodecfg.Defaults()
	c.Domain = "sp.test"
	w.cur = c.Images
	w.next = c.Images
	w.next.Postgres = "supabase/postgres@sha256:" + strings.Repeat("1", 64)
	w.next.PostgREST = "postgrest/postgrest@sha256:" + strings.Repeat("2", 64)
	if moveCP {
		w.next.ControlPlane = "postgres@sha256:" + strings.Repeat("3", 64)
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	w.n.write("etc/supapace/node.json", string(b)+"\n", 0o600)
	for _, ref := range []string{w.next.Postgres, w.next.PostgREST, w.next.ControlPlane} {
		w.present[ref] = true
	}
	oldPlan, oldID := planImages, imageID
	t.Cleanup(func() { planImages, imageID = oldPlan, oldID })
	planImages = func(cur nodecfg.Images) (nodecfg.Images, []nodecfg.ImageChange, error) {
		if w.planErr != nil {
			return nodecfg.Images{}, nil, w.planErr
		}
		var ch []nodecfg.ImageChange
		for _, k := range []struct{ key, from, to string }{{"postgres", cur.Postgres, w.next.Postgres},
			{"postgrest", cur.PostgREST, w.next.PostgREST}, {"control_plane", cur.ControlPlane, w.next.ControlPlane}} {
			if k.from != k.to {
				ch = append(ch, nodecfg.ImageChange{Key: k.key, From: k.from, To: k.to, FromVersion: "1.0", ToVersion: "1.1"})
			}
		}
		return w.next, ch, nil
	}
	imageID = func(_ context.Context, ref string) (string, error) {
		if !w.present[ref] {
			return "", errNoImage
		}
		return "sha256:" + strings.Repeat("ab", 32), nil
	}
	return w
}

func (w *upgradeWorld) file() []byte { return w.n.read("etc/supapace/node.json") }

func (w *upgradeWorld) images(t *testing.T) nodecfg.Images {
	t.Helper()
	c, err := nodecfg.Load(w.n.p.NodeJSON())
	if err != nil {
		t.Fatal(err)
	}
	return c.Images
}

// An upgrade across a lock change ends with the lock's digests in the node
// file; a dry run writes nothing; a rerun changes nothing.
func TestImagesUpgrade_MovesTheNodeFileToTheLock(t *testing.T) {
	w := newUpgradeWorld(t, true)
	before := w.file()
	code, out, errs := w.n.run("", "images", "upgrade", "--dry-run")
	if code != 0 || !strings.Contains(out, "postgres: 1.0 → 1.1") || !strings.Contains(out, "dry run") || !bytes.Equal(w.file(), before) {
		t.Fatalf("dry run: exit %d, stdout %q, stderr %q", code, out, errs)
	}
	code, out, errs = w.n.run("", "images", "upgrade")
	if code != 0 || w.images(t) != w.next {
		t.Fatalf("exit %d, images %+v, stdout %q, stderr %q", code, w.images(t), out, errs)
	}
	for _, s := range []string{"systemctl restart supapaced", "supapace node check", "supapaced escrow ack"} {
		if !strings.Contains(out, s) {
			t.Errorf("stdout lacks %q: %q", s, out)
		}
	}
	after := w.file()
	code, out, _ = w.n.run("", "images", "upgrade")
	if code != 0 || !strings.Contains(out, "already") || !bytes.Equal(w.file(), after) {
		t.Fatalf("rerun: exit %d, stdout %q", code, out)
	}
}

// The escrow reminder is given only when the control-plane image moves.
func TestImagesUpgrade_EscrowReminderOnlyForTheControlPlane(t *testing.T) {
	w := newUpgradeWorld(t, false)
	code, out, errs := w.n.run("", "images", "upgrade")
	if code != 0 || strings.Contains(out, "escrow") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
}

// An image that is not in the node's Docker refuses the whole upgrade.
func TestImagesUpgrade_RefusesAnImageNotPulled(t *testing.T) {
	w := newUpgradeWorld(t, true)
	before := w.file()
	delete(w.present, w.next.PostgREST)
	code, _, errs := w.n.run("", "images", "upgrade")
	if code != 1 || !strings.Contains(errs, "cache-images.sh --pull-only") || !bytes.Equal(w.file(), before) {
		t.Fatalf("exit %d, stderr %q, file changed %v", code, errs, !bytes.Equal(w.file(), before))
	}
	w.present[w.next.PostgREST] = true // control
	if code, _, errs := w.n.run("", "images", "upgrade"); code != 0 {
		t.Fatalf("control: exit %d, stderr %q", code, errs)
	}
}

// The lock's refusal (a major change, a downgrade) writes nothing.
func TestImagesUpgrade_RefusalOfThePlanWritesNothing(t *testing.T) {
	w := newUpgradeWorld(t, true)
	before := w.file()
	w.planErr = errors.New("postgres: a major version change, 17.6 to 18.1, is refused")
	code, _, errs := w.n.run("", "images", "upgrade")
	if code != 1 || !strings.Contains(errs, "major version change") || !bytes.Equal(w.file(), before) {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	if code, _, _ := w.n.run("", "images", "upgrade", "extra"); code != 2 {
		t.Fatalf("usage: exit %d", code)
	}
	if _, err := os.Stat(w.n.p.NodeJSON()); err != nil {
		t.Fatal(err)
	}
}

// After an upgrade across a lock change, the node check's row images names
// every running container on an older image than the node file's — not one
// that runs a project's own image — and says when the daemon has not taken
// the node file yet; nothing older is kept silently.
func TestNodeCheck_ImagesRowNamesWhatRunsAnOlderImage(t *testing.T) {
	w := newWorld(t)
	old := nodecfg.Defaults()
	old.Domain = "sp.test"
	upgraded := old
	upgraded.Images.Postgres = "supabase/postgres@sha256:" + strings.Repeat("1", 64)
	upgraded.Images.ControlPlane = "postgres@sha256:" + strings.Repeat("3", 64)
	own := "supabase/postgres@sha256:" + strings.Repeat("9", 64)
	write := func(c nodecfg.Config) {
		b, _ := json.MarshalIndent(c, "", "  ")
		if err := os.WriteFile(w.d.p.NodeJSON(), append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a, b := refN(1), refN(2)
	w.st.mu.Lock()
	w.st.projects[b] = store.Project{Ref: b, State: "active", Config: store.ProjectConfig{Image: own}}
	w.st.mu.Unlock()
	var cs []dockerx.Container
	w.d.containers = func(context.Context, string) ([]dockerx.Container, error) { return cs, nil }
	running := func(c nodecfg.Config) []dockerx.Container {
		return []dockerx.Container{
			{Name: "pg-" + a, Running: true, Image: c.Images.Postgres, Labels: map[string]string{"supapace.role": "cluster", "supapace.ref": a}},
			{Name: "pg-" + b, Running: true, Image: own, Labels: map[string]string{"supapace.role": "cluster", "supapace.ref": b}},
			{Name: "postgrest-" + a, Running: true, Image: c.Images.PostgREST, Labels: map[string]string{"supapace.role": "postgrest", "supapace.ref": a}},
			{Name: "sp-cp-db", Running: true, Image: c.Images.ControlPlane, Labels: map[string]string{"supapace.role": "control-plane"}},
		}
	}
	row := func() nodecfg.CheckResult {
		t.Helper()
		rows := w.d.imageRows(context.Background())
		if len(rows) != 1 || rows[0].Name != "images" || !rows[0].OK {
			t.Fatalf("rows %+v", rows)
		}
		return rows[0]
	}

	// Control: the node file, the daemon and the containers agree.
	write(old)
	w.d.cfg, cs = old, running(old)
	if r := row(); !strings.Contains(r.Detail, "every running container runs the node file's image") {
		t.Fatalf("control: %q", r.Detail)
	}
	// The node file upgraded, the daemon not restarted.
	write(upgraded)
	r := row()
	for _, s := range []string{"systemctl restart supapaced", "pg-" + a, "sp-cp-db"} {
		if !strings.Contains(r.Detail, s) {
			t.Errorf("detail lacks %q: %q", s, r.Detail)
		}
	}
	if strings.Contains(r.Detail, "pg-"+b) || strings.Contains(r.Detail, "postgrest-"+a) {
		t.Errorf("detail names a container on its right image: %q", r.Detail)
	}
	// The daemon restarted; one cluster still on the old image.
	w.d.cfg = upgraded
	cs = running(upgraded)
	cs[0].Image = old.Images.Postgres
	if r := row(); !strings.Contains(r.Detail, "pg-"+a) || strings.Contains(r.Detail, "systemctl restart supapaced") ||
		!strings.Contains(r.Detail, "supapace project restart") {
		t.Fatalf("after the restart: %q", r.Detail)
	}
	cs = running(upgraded)
	if r := row(); !strings.Contains(r.Detail, "every running container runs the node file's image") {
		t.Fatalf("all moved: %q", r.Detail)
	}
}

// The node file's two writers do not overlap: while one holds the node
// configuration directory, images upgrade and init refuse and write nothing.
func TestImagesUpgrade_AndInitDoNotOverlap(t *testing.T) {
	w := newUpgradeWorld(t, true)
	before := w.file()
	unlock, err := lockNodeConfig()
	if err != nil {
		t.Fatal(err)
	}
	code, _, errs := w.n.run("", "images", "upgrade")
	if code != 1 || !strings.Contains(errs, "another supapaced init or images upgrade") || !bytes.Equal(w.file(), before) {
		t.Fatalf("images upgrade under the lock: exit %d, %q", code, errs)
	}
	code, _, errs = w.n.run("", "init", "--domain", "sp.test", "--dev", "--no-systemd", "--ack-escrow")
	if code != 1 || !strings.Contains(errs, "another supapaced init or images upgrade") || !bytes.Equal(w.file(), before) {
		t.Fatalf("init under the lock: exit %d, %q", code, errs)
	}
	unlock()
	if code, _, errs := w.n.run("", "images", "upgrade"); code != 0 { // control
		t.Fatalf("after the release: exit %d, %q", code, errs)
	}
}
