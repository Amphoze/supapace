package saga

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// The dashboard's view of a project's functions: each function once, at its
// newest version, and the names of the environment in order; no value, and
// nothing of another project.
func TestDashProjects_Functions(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, b := e.fnActive(), e.fnActive()
	r := e.runner()
	files := &fakeFiles{}
	const valueA, valueB = "value-of-a-never-answered", "value-of-b-never-answered"
	for _, d := range []struct {
		ref, slug string
		verify    bool
	}{{a, "hello", true}, {a, "hello", false}, {a, "again", true}, {b, "other", true}} {
		if _, err := r.DeployFunction(ctx, files, d.ref, d.slug, d.verify, testBundle(d.slug)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := r.SetFunctionEnv(ctx, files, a, map[string]string{"TOKEN": valueA, "API_URL": valueA}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.SetFunctionEnv(ctx, files, b, map[string]string{"B_ONLY": valueB}, nil); err != nil {
		t.Fatal(err)
	}
	fns, names, err := r.DashProjects().Functions(ctx, a)
	if err != nil || len(fns) != 2 || fns[0].Slug != "again" || fns[0].Version != 1 || !fns[0].VerifyJWT ||
		fns[1].Slug != "hello" || fns[1].Version != 2 || fns[1].VerifyJWT || strings.Join(names, ",") != "API_URL,TOKEN" {
		t.Fatalf("functions %+v, names %v, %v", fns, names, err)
	}
	for _, f := range fns {
		if !strings.HasSuffix(f.CreatedAt, "Z") {
			t.Errorf("%s: created at %q, want a UTC time", f.Slug, f.CreatedAt)
		}
	}
	out, err := json.Marshal([]any{fns, names})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{valueA, valueB, "other", "B_ONLY"} {
		if strings.Contains(string(out), s) {
			t.Errorf("the answer holds %q: %s", s, out)
		}
	}
	// none deployed, no environment yet
	c := e.fnActive()
	if fns, names, err := r.DashProjects().Functions(ctx, c); err != nil || len(fns) != 0 || len(names) != 0 {
		t.Errorf("an empty project: %v %v %v", fns, names, err)
	}
}
