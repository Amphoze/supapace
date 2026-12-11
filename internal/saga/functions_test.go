package saga

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// fakeFiles records the function files the writers ask for.
type fakeFiles struct {
	mu       sync.Mutex
	written  []string // slug/version of each bundle
	removed  []string
	rendered []agent.Spec
	log      []string // "remove <slug>" and "render <generation>", in order
	err      error    // WriteBundle's answer
}

func (f *fakeFiles) WriteBundle(s agent.Spec, slug string, version int64, b []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.written = append(f.written, slug+"/"+string(rune('0'+version)))
	return nil
}

func (f *fakeFiles) RemoveBundles(s agent.Spec, slug string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, slug)
	f.log = append(f.log, "remove "+slug)
	return nil
}

func (f *fakeFiles) RenderFunctionFiles(s agent.Spec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rendered = append(f.rendered, s)
	f.log = append(f.log, fmt.Sprint("render ", s.Functions.EnvGen))
	return nil
}

func (f *fakeFiles) last() agent.Spec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rendered[len(f.rendered)-1]
}

// testBundle is an eszip head declaring SHA-256 module checksums.
func testBundle(body string) []byte {
	opts := []byte{0, 1, 1, 32}
	sum := sha256.Sum256(opts)
	b := append([]byte(svccfg.BundleMagic), 0, 0, 0, 4)
	return append(append(append(b, opts...), sum[:]...), body...)
}

// fnActive is an active project whose stored settings have functions on.
func (e *env) fnActive() string {
	e.t.Helper()
	ref := e.active()
	sql(e.t, `update project set settings = jsonb_set(settings, '{services}', '{"functions": {}}') where ref = $1`, ref)
	return ref
}

// poolKey is the key the runtime's main pools a function's workers by.
func poolKey(ref string, s agent.Spec, slug string) string {
	for _, f := range s.Functions.Fns {
		if f.Slug == slug {
			return strings.Join([]string{ref, slug, string(rune('0' + f.Version)), string(rune('0' + s.Functions.EnvGen))}, ":")
		}
	}
	return ""
}

// A second deploy is a new version, so a new directory and a new pool key;
// neither starts, stops nor re-creates anything: the agent sees only the
// route written again.
func TestDeploy_NewVersionIsANewPoolKeyAndRestartsNothing(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.fnActive()
	r := e.runner()
	files := &fakeFiles{}

	f1, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("one"))
	if err != nil || f1.Version != 1 || !f1.VerifyJWT || f1.Bytes != int64(len(testBundle("one"))) || f1.CreatedAt.IsZero() {
		t.Fatalf("first deploy: %+v, %v", f1, err)
	}
	k1 := poolKey(ref, files.last(), "hello")
	f2, err := r.DeployFunction(ctx, files, ref, "hello", false, testBundle("two"))
	if err != nil || f2.Version != 2 || f2.VerifyJWT || f2.SHA256 == f1.SHA256 {
		t.Fatalf("second deploy: %+v, %v", f2, err)
	}
	k2 := poolKey(ref, files.last(), "hello")
	if k1 == "" || k2 == "" || k1 == k2 {
		t.Errorf("pool keys %q, %q", k1, k2)
	}
	if !slices.Equal(files.written, []string{"hello/1", "hello/2"}) {
		t.Errorf("bundles written %v", files.written)
	}
	if fns := files.last().Functions.Fns; len(fns) != 1 || fns[0].Version != 2 || fns[0].VerifyJWT {
		t.Errorf("manifest of %+v", fns)
	}
	if m := e.ag.methods(ref); !slices.Equal(m, []string{"ReplaceRoute", "ReplaceRoute"}) {
		t.Errorf("agent calls %v, want the route written once a deploy", m)
	}
	// The environment given to the files carries the platform's two tokens.
	env := files.last().Functions.Env
	if env["SUPABASE_ANON_KEY"] != e.secret(ref, "token.anon") || env["SUPABASE_SERVICE_ROLE_KEY"] != e.secret(ref, "token.service_role") {
		t.Error("the platform tokens are not in the function environment")
	}
}

// Every refusal of a deploy writes no file, records nothing and writes no
// route; control: the same project takes a good bundle afterwards.
func TestDeploy_Refusals(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	r := e.runner()
	files := &fakeFiles{}

	off := e.active()
	if _, err := r.DeployFunction(ctx, files, off, "hello", true, testBundle("x")); !errors.Is(err, ErrFunctionsOff) {
		t.Errorf("functions off: %v", err)
	}
	ref := e.fnActive()
	noSum := append([]byte(svccfg.BundleMagic), 0, 0, 0, 4, 0, 0, 1, 0)
	for name, c := range map[string]struct {
		slug string
		b    []byte
		want error
	}{
		"bad name":       {"1abc", testBundle("x"), ErrFnInput},
		"name with dot":  {"a.b", testBundle("x"), ErrFnInput},
		"no checksum":    {"hello", noSum, ErrFnInput},
		"no magic":       {"hello", []byte("not a bundle at all"), ErrFnInput},
		"over the cap":   {"hello", testBundle(strings.Repeat("x", svccfg.BundleCap(svccfg.RuntimeMemMB))), ErrFnInput},
		"empty":          {"hello", nil, ErrFnInput},
		"long name":      {"a" + strings.Repeat("b", 64), testBundle("x"), ErrFnInput},
		"slash in name":  {"a/b", testBundle("x"), ErrFnInput},
		"empty name":     {"", testBundle("x"), ErrFnInput},
		"space in name":  {"a b", testBundle("x"), ErrFnInput},
		"unicode letter": {"é", testBundle("x"), ErrFnInput},
	} {
		if _, err := r.DeployFunction(ctx, files, ref, c.slug, true, c.b); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// An open operation: busy.
	sql(t, `insert into operation (ref, kind, state, params, epoch, generation) values ($1, 'restart', 'pending', '{}', 1, 1)`, ref)
	if _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("x")); !errors.Is(err, ErrFnBusy) {
		t.Errorf("open operation: %v", err)
	}
	sql(t, `delete from operation where ref = $1 and state = 'pending'`, ref)
	// The newest service operation failed: its member must not be put back.
	sql(t, `insert into operation (ref, kind, state, params, epoch, generation) values ($1, 'service', 'failed', '{}', 1, 1)`, ref)
	if _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("x")); !errors.Is(err, store.ErrConflict) || errors.Is(err, ErrFnBusy) {
		t.Errorf("after a failed service operation: %v", err)
	}
	sql(t, `delete from operation where ref = $1 and kind = 'service'`, ref)
	// The lock held elsewhere: busy.
	unlock, err := e.st.LockRef(ctx, ref)
	must(t, err)
	if _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("x")); !errors.Is(err, ErrFnBusy) {
		t.Errorf("lock held: %v", err)
	}
	unlock()
	if len(files.written) != 0 || len(e.ag.methods(ref)) != 0 {
		t.Fatalf("a refused deploy wrote %v, agent %v", files.written, e.ag.methods(ref))
	}
	if fs, _ := e.st.ListFunctions(ctx, ref); len(fs) != 0 {
		t.Fatalf("a refused deploy recorded %v", fs)
	}
	// A bundle the files refuse is not recorded.
	files.err = errors.New("disk full")
	if _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("x")); err == nil {
		t.Error("a failed write deployed")
	}
	if fs, _ := e.st.ListFunctions(ctx, ref); len(fs) != 0 {
		t.Fatalf("a failed write recorded %v", fs)
	}
	files.err = nil
	if _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("x")); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// At FnMax functions a new name is refused and a known one is deployed.
func TestDeploy_FunctionCap(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.fnActive()
	r := e.runner()
	for i := range svccfg.FnMax {
		must(t, e.st.PutFunction(ctx, ref, &store.Function{Slug: "f" + strings.Repeat("x", i), Version: 1, VerifyJWT: true,
			SHA256: strings.Repeat("a", 64), Bytes: 1}))
	}
	files := &fakeFiles{}
	if _, err := r.DeployFunction(ctx, files, ref, "another", true, testBundle("x")); !errors.Is(err, store.ErrConflict) {
		t.Errorf("one past the cap: %v", err)
	}
	if len(files.written) != 0 {
		t.Errorf("a deploy past the cap wrote its bundle: %v", files.written)
	}
	if err := e.st.PutFunction(ctx, ref, &store.Function{Slug: "another", Version: 1, SHA256: strings.Repeat("a", 64), Bytes: 1}); !errors.Is(err, store.ErrConflict) {
		t.Errorf("the store took one past the cap: %v", err)
	}
	if f, err := r.DeployFunction(ctx, files, ref, "fx", true, testBundle("x")); err != nil || f.Version != 2 {
		t.Errorf("control, a known name at the cap: %+v %v", f, err)
	}
}

// A delete removes the function from the store, the manifest and the route,
// then its bundles, and bumps the generation: a later deploy of the name
// starts again at version 1 under another pool key.
func TestDeleteFunction_GenerationBumpedNoPoolKeyReused(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.fnActive()
	r := e.runner()
	files := &fakeFiles{}
	if _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("x")); err != nil {
		t.Fatal(err)
	}
	before := poolKey(ref, files.last(), "hello")
	if err := r.DeleteFunction(ctx, files, ref, "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown function: %v", err)
	}
	if err := r.DeleteFunction(ctx, files, ref, "hello"); err != nil {
		t.Fatal(err)
	}
	if len(files.last().Functions.Fns) != 0 || !slices.Equal(files.removed, []string{"hello"}) {
		t.Errorf("after the delete: manifest %v, removed %v", files.last().Functions.Fns, files.removed)
	}
	if _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("y")); err != nil {
		t.Fatal(err)
	}
	if after := poolKey(ref, files.last(), "hello"); after == before {
		t.Errorf("pool key %q reused after a delete", after)
	}
}

// An environment change stores the variables at the next generation and
// renders the files with it (so the header secret and every pool key
// change) and writes the route with it; nothing restarts.
func TestEnv_ChangeBumpsGenerationAndHeader(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.fnActive()
	r := e.runner()
	files := &fakeFiles{}
	if _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("x")); err != nil {
		t.Fatal(err)
	}
	k0 := poolKey(ref, files.last(), "hello")
	gen, names, err := r.SetFunctionEnv(ctx, files, ref, map[string]string{"API_URL": "https://x.example", "TOKEN": "v1"}, nil)
	if err != nil || gen != 1 || !slices.Equal(names, []string{"API_URL", "TOKEN"}) {
		t.Fatalf("set: %d %v %v", gen, names, err)
	}
	s := files.last()
	if s.Functions.EnvGen != 1 || s.Functions.Env["TOKEN"] != "v1" || poolKey(ref, s, "hello") == k0 {
		t.Errorf("rendered gen %d, TOKEN %q, pool key %q", s.Functions.EnvGen, s.Functions.Env["TOKEN"], poolKey(ref, s, "hello"))
	}
	gen, names, err = r.SetFunctionEnv(ctx, files, ref, map[string]string{"TOKEN": "v2"}, []string{"API_URL"})
	if err != nil || gen != 2 || !slices.Equal(names, []string{"TOKEN"}) || files.last().Functions.Env["TOKEN"] != "v2" {
		t.Fatalf("second change: %d %v %v", gen, names, err)
	}
	if g, n, err := r.FunctionEnvNames(ctx, ref); g != 2 || !slices.Equal(n, []string{"TOKEN"}) || err != nil {
		t.Errorf("names: %d %v %v", g, n, err)
	}
	if m := e.ag.methods(ref); len(m) != 3 || slices.ContainsFunc(m, func(s string) bool { return s != "ReplaceRoute" }) {
		t.Errorf("agent calls %v, want the route written once a change", m)
	}
}

// The user's environment refuses the platform's names and the runtime's,
// malformed names, a NUL byte and an environment over EnvMaxBytes, and no
// refusal carries a value; nothing is stored or rendered. Control: a plain
// name is set.
func TestEnv_Refusals(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.fnActive()
	r := e.runner()
	files := &fakeFiles{}
	const secret = "value-that-must-not-show"
	for name, c := range map[string]struct {
		set   map[string]string
		unset []string
	}{
		"anon key":          {set: map[string]string{"SUPABASE_ANON_KEY": secret}},
		"service key":       {set: map[string]string{"SUPABASE_SERVICE_ROLE_KEY": secret}},
		"url":               {set: map[string]string{"SUPABASE_URL": secret}},
		"lower case prefix": {set: map[string]string{"supabase_db_url": secret}},
		"platform prefix":   {set: map[string]string{"Sp_x": secret}},
		"runtime prefix":    {set: map[string]string{"SB_EXECUTION_ID": secret}},
		"digit first":       {set: map[string]string{"1X": secret}},
		"dash":              {set: map[string]string{"A-B": secret}},
		"empty name":        {set: map[string]string{"": secret}},
		"NUL":               {set: map[string]string{"A": "x\x00" + secret}},
		"too large":         {set: map[string]string{"A": strings.Repeat("x", svccfg.EnvMaxBytes)}},
		"set and unset":     {set: map[string]string{"A": secret}, unset: []string{"A"}},
		"unset platform":    {unset: []string{"SUPABASE_ANON_KEY"}},
	} {
		_, _, err := r.SetFunctionEnv(ctx, files, ref, c.set, c.unset)
		if !errors.Is(err, ErrFnInput) || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(files.rendered) != 0 {
		t.Fatalf("a refused change rendered %d times", len(files.rendered))
	}
	if g, n, _ := r.FunctionEnvNames(ctx, ref); g != 0 || len(n) != 0 {
		t.Fatalf("a refused change stored generation %d, %v", g, n)
	}
	if _, _, err := r.SetFunctionEnv(ctx, files, ref, map[string]string{"MY_VAR": "1"}, nil); err != nil {
		t.Fatalf("control: %v", err)
	}
	off := e.active()
	if _, _, err := r.SetFunctionEnv(ctx, files, off, map[string]string{"MY_VAR": "1"}, nil); !errors.Is(err, ErrFunctionsOff) {
		t.Errorf("functions off: %v", err)
	}
}

// An environment change, a delete and a deploy return only once the gateway
// serves the route they wrote, so a request after the call carries the header
// secret of the new generation. The change and the delete render the
// generation the gateway held before as the previous one: the runtime accepts
// it while the gateway loads the new route. A deploy changes no generation.
func TestFunctionWrites_WaitForTheGateway(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref := e.fnActive()
	r := e.runner()
	files := &fakeFiles{}
	waited := func(what string, f func() error) {
		t.Helper()
		before := len(e.ag.methods(""))
		e.ag.locked(func() { e.ag.gwLag = 3 })
		if err := f(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		var lag int
		e.ag.locked(func() { lag = e.ag.gwLag })
		got := e.ag.methods("")[before:]
		if lag != 0 || len(got) == 0 || got[len(got)-1] != "GatewayGeneration" {
			t.Errorf("%s returned before the gateway loaded its route: %d polls left, calls %v", what, lag, got)
		}
	}
	waited("deploy", func() error { _, err := r.DeployFunction(ctx, files, ref, "hello", true, testBundle("x")); return err })
	if p := files.last().Functions.PrevGen; p != nil {
		t.Errorf("a deploy rendered previous generation %d", *p)
	}
	waited("env set", func() error {
		_, _, err := r.SetFunctionEnv(ctx, files, ref, map[string]string{"A": "1"}, nil)
		return err
	})
	if s := files.last().Functions; s.EnvGen != 1 || s.PrevGen == nil || *s.PrevGen != 0 {
		t.Errorf("env set rendered generation %d, previous %v", s.EnvGen, s.PrevGen)
	}
	waited("delete", func() error { return r.DeleteFunction(ctx, files, ref, "hello") })
	for _, s := range files.rendered[len(files.rendered)-2:] { // generations 2 and 3; the gateway held 1
		if s.Functions.PrevGen == nil || *s.Functions.PrevGen != 1 {
			t.Errorf("delete rendered generation %d, previous %v", s.Functions.EnvGen, s.Functions.PrevGen)
		}
	}
	// A gateway that never loads it: the call says so instead of returning as if in force.
	e.ag.locked(func() { e.ag.gwLag = 1 << 30 })
	cctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if _, _, err := r.SetFunctionEnv(cctx, files, ref, map[string]string{"A": "2"}, nil); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Errorf("a gateway that never loads the route: %v", err)
	}
}
