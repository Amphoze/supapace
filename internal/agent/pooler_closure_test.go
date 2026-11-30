package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A call that stops before its start because the node is no longer contained
// says nothing ended: the pooler was never started.
func TestEnsurePooler_ALateContainmentFailureIsNotAnEnd(t *testing.T) {
	x := newPoolFix(t)
	x.f.before = func(args []string) {
		if len(args) > 0 && args[0] == "create" {
			x.a.SetContainmentFailed(true)
		}
	}
	ended, err := x.a.EnsurePooler(context.Background())
	x.f.before = nil
	if c := x.ctr(); c == nil || c.Running {
		t.Fatal("control: no created, stopped pooler")
	}
	if ended || err != nil {
		t.Fatalf("ended %v, %v, want false and nil", ended, err)
	}
}

// The refusal of a pair that names another zone says what to run.
func TestPoolerArgs_OtherNamesRefusalNamesTheCommand(t *testing.T) {
	x := newPoolFix(t)
	x.secrets(t, "M")
	if _, err := x.a.poolerArgs(testPoolerImage); err != nil {
		t.Fatalf("control: %v", err)
	}
	x.pair(t, []string{"*.other.sp.test"}, nil, nil)
	if _, err := x.a.poolerArgs(testPoolerImage); err == nil || !strings.Contains(err.Error(), "run supapaced init") {
		t.Fatalf("got %v, want the command named", err)
	}
}

// Every secret is written under a hidden temporary name that begins with a
// dot and its own name, and linked from there: a name left by a crash is
// never taken for a secret.
func TestSecrets_TemporaryNameIsHiddenAndTheSecretsOwn(t *testing.T) {
	x := newPoolFix(t)
	os.Remove(filepath.Join(x.a.p.PoolerSecrets(), "meta.password"))
	from := map[string]string{}
	t.Cleanup(swap(&linkSecret, func(old, new string) error {
		from[filepath.Base(new)] = filepath.Base(old)
		return os.Link(old, new)
	}))
	if _, err := x.a.metaPassword(); err != nil {
		t.Fatal(err)
	}
	x.ensure(t)
	for _, n := range append([]string{"meta.password"}, poolerSecretFiles...) {
		if tmp := from[n]; !strings.HasPrefix(tmp, "."+n+".") || len(tmp) <= len(n)+2 {
			t.Errorf("%s was linked from %q, want a name of the form .%s.<random>", n, tmp, n)
		}
	}
}
