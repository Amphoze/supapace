package saga

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/dashsock"
	"github.com/Amphoze/supapace/internal/store"
)

// TestDashProjects_FactsPasswordsKeys: an active project's facts, its two
// passwords as sealed and its tokens and public keys as stored; no read-only
// password while the project has no such secret; ErrNotHere for a project the
// store does not know, one placed on another node, and one that is not live.
func TestDashProjects_FactsPasswordsKeys(t *testing.T) {
	e := newEnv(t)
	ref := e.active()
	r := e.runner()
	ctx := context.Background()
	d := r.DashProjects()
	p := e.project(ref)
	f, err := d.Facts(ctx, ref)
	if err != nil || f.Name != p.Name || f.State != "active" || f.Generation != p.Generation || f.SubnetIndex != *p.SubnetIndex {
		t.Fatalf("facts %+v, %v; project %+v", f, err, p)
	}
	rw, ro, err := d.Passwords(ctx, ref)
	if err != nil || rw != e.secret(ref, "pg.postgres.password") || ro != e.secret(ref, dashcfg.SecretROPassword) || ro == "" {
		t.Fatalf("passwords: %v (rw %v, ro set %v)", err, rw != "", ro != "")
	}
	anon, service, pub, err := d.Keys(ctx, ref)
	if err != nil || anon != e.secret(ref, "token.anon") || service != e.secret(ref, "token.service_role") || anon == service {
		t.Fatalf("tokens: %v", err)
	}
	rows, err := e.st.ListKeys(ctx, ref)
	must(t, err)
	if len(pub) != len(rows) || len(pub) < 2 {
		t.Fatalf("public keys: %d, stored %d", len(pub), len(rows))
	}
	for i, k := range pub {
		if k.KID != rows[i].KID || string(k.Class) != rows[i].Class || k.Pub == nil {
			t.Errorf("key %d: %s %s, stored %s %s", i, k.KID, k.Class, rows[i].KID, rows[i].Class)
		}
	}

	e.dropReadOnlySecret(ref)
	if rw2, ro, err := d.Passwords(ctx, ref); err != nil || ro != "" || rw2 != rw {
		t.Fatalf("without the read-only secret: ro set %v, %v", ro != "", err)
	}

	if _, err := d.Facts(ctx, "unknown0000000000000"); !errors.Is(err, dashsock.ErrNotHere) {
		t.Errorf("an unknown project: %v", err)
	}
	r.cfg.NodeID = "another-node" // the project is placed on this store's node, which is not the runner's
	if _, err := r.DashProjects().Facts(ctx, ref); !errors.Is(err, dashsock.ErrNotHere) {
		t.Errorf("a project of another node: %v", err)
	}
	r.cfg.NodeID = e.cfg.NodeID
	for _, st := range []string{"restarting", "restoring"} {
		sql(t, "update project set state = $2 where ref = $1", ref, st)
		if f, err := d.Facts(ctx, ref); err != nil || f.State != st {
			t.Errorf("%s: %+v, %v", st, f, err)
		}
	}
	for _, st := range []string{"deleting", "deleted", "provisioning"} {
		sql(t, "update project set state = $2 where ref = $1", ref, st)
		if _, err := d.Facts(ctx, ref); !errors.Is(err, dashsock.ErrNotHere) {
			t.Errorf("%s: %v, want ErrNotHere", st, err)
		}
	}
}

// dashRemover is the saga's fake agent with the dashboard data's removal.
type dashRemover struct {
	*fakeAgent
	mu      sync.Mutex
	removed []string
}

func (d *dashRemover) RemoveDashboardData(_ context.Context, ref string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.removed = append(d.removed, ref)
	return nil
}

func (d *dashRemover) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.removed)
}

// TestPurge_DashboardDataAfterTheProjectLeftTheFile: the purge removes the
// project's dashboard data through the agent; on a node with a studio domain
// only once the dashboard file no longer lists the project — while it does,
// the step waits, its attempt given back, and is taken again — and a file that cannot be read is no
// proof either. Without a studio domain the file is not read.
func TestPurge_DashboardDataAfterTheProjectLeftTheFile(t *testing.T) {
	c := testConfig()
	c.StudioDomain = "dash.test"
	e := newEnvWith(t, c)
	ag := &dashRemover{fakeAgent: e.ag}
	ref := e.active()
	r := e.runner()
	r.ag = ag
	path := dashcfg.PathsFor(e.p).DashboardFile()
	must(t, os.MkdirAll(filepath.Dir(path), 0o755))
	listing := func(refs ...string) []byte {
		f := dashfile.File{Generation: 1, Node: c.NodeID, StudioDomain: c.StudioDomain, Studio: "http://10.212.0.5:3000",
			Projects: map[string]dashfile.Project{}}
		for _, r := range refs {
			f.Projects[r] = dashfile.Project{Name: "demo", Members: []dashfile.Member{}}
		}
		b, err := f.Marshal()
		must(t, err)
		return b
	}
	ctx := context.Background()
	ops, err := e.st.ListOperations(ctx, ref)
	must(t, err)
	x := &job{r: r, op: ops[0]} // an operation of the project, for the wait's mark
	must(t, os.WriteFile(path, listing(ref, "other00000000000000a"), 0o444))
	var wait *later
	if err := x.purgeDashData(ctx); !errors.As(err, &wait) || ag.count() != 0 {
		t.Fatalf("listed: %v, removed %d; want the step taken again later", err, ag.count())
	}
	os.Remove(path)
	must(t, os.WriteFile(path, []byte("{not json"), 0o444))
	if err := x.purgeDashData(ctx); err == nil || ag.count() != 0 {
		t.Fatalf("a file that does not parse: %v, removed %d", err, ag.count())
	}
	os.Remove(path)
	must(t, os.WriteFile(path, listing("other00000000000000a"), 0o444))
	if err := x.purgeDashData(ctx); err != nil || ag.count() != 1 {
		t.Fatalf("not listed: %v, removed %d", err, ag.count())
	}
	os.Remove(path)
	if err := x.purgeDashData(ctx); err != nil || ag.count() != 2 {
		t.Fatalf("no file: %v, removed %d", err, ag.count())
	}
	// Without a studio domain a stale file is not read.
	r.cfg.StudioDomain = ""
	must(t, os.WriteFile(path, listing(ref), 0o444))
	if err := x.purgeDashData(ctx); err != nil || ag.count() != 3 {
		t.Fatalf("no studio domain: %v, removed %d", err, ag.count())
	}
	// The whole purge: while the file lists the project it waits — never
	// failed for it — and it ends once the file is written without it.
	r.cfg.StudioDomain = c.StudioDomain
	os.Remove(path)
	must(t, os.WriteFile(path, listing(ref), 0o444))
	stop := e.start(r)
	_, purge := e.deleted(r, ref)
	for deadline := time.Now().Add(30 * time.Second); len(e.logs.records("waiting without a job")) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the purge does not wait: %+v", e.op(purge))
		}
	}
	for range 20 {
		if op := e.op(purge); op.State == "failed" || op.State == "done" {
			t.Fatalf("the purge ended while the file lists the project: %+v", op)
		}
		time.Sleep(5 * time.Millisecond)
	}
	os.Remove(path)
	e.waitState(purge, "done")
	stop()
	if ag.count() != 4 {
		t.Fatalf("the purge did not remove the dashboard data: %d", ag.count())
	}
}

// TestDashProjects_FactsRealtimeServiceRole: the facts say Realtime's
// service_role opt-in only as the stored settings have it, and never while
// Realtime is off.
func TestDashProjects_FactsRealtimeServiceRole(t *testing.T) {
	e := newSvcEnv(t)
	ref := e.active()
	r := e.runner()
	defer e.start(r)()
	ctx := context.Background()
	d := r.DashProjects()
	for _, tc := range []struct {
		set      *store.RealtimeSettings
		on, role bool
	}{{&store.RealtimeSettings{}, true, false}, {&store.RealtimeSettings{ServiceRole: true}, true, true}, {nil, false, false}} {
		base, err := e.st.GetSettings(ctx, ref)
		must(t, err)
		target := base
		target.Services.Realtime = tc.set
		id, err := e.st.SubmitService(ctx, ref, "realtime", base, target)
		must(t, err)
		e.waitState(id, "done")
		f, err := d.Facts(ctx, ref)
		if err != nil || f.Services.Realtime != tc.on || f.Services.RealtimeServiceRole != tc.role {
			t.Fatalf("settings %+v: services %+v, %v", tc.set, f.Services, err)
		}
	}
}
