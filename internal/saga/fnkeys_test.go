package saga

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/agent"
)

// keyFiles is fakeFiles whose rendered keys are current while current is.
type keyFiles struct {
	*fakeFiles
	current bool
}

func (f *keyFiles) FunctionKeysCurrent(agent.Spec) (bool, error) { return f.current, nil }

// After a rotation a project's function files are rendered at a new
// generation (no pooled worker keeps the old token), and only when they do
// not carry the stored keys; a busy project is owed, nothing rendered; a
// project without functions is skipped.
func TestRefreshFunctionKeys(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	r := e.runner()
	off := e.active()
	files := &keyFiles{fakeFiles: &fakeFiles{}}
	if out, err := r.RefreshFunctionKeys(ctx, files, off); out != FnKeysNotEnabled || err != nil {
		t.Errorf("functions off: %q %v", out, err)
	}
	ref := e.fnActive()
	files.current = true
	if out, err := r.RefreshFunctionKeys(ctx, files, ref); out != FnKeysUnchanged || err != nil || len(files.rendered) != 0 {
		t.Errorf("current: %q %v, %d renders", out, err, len(files.rendered))
	}
	files.current = false
	unlock, err := e.st.LockRef(ctx, ref)
	must(t, err)
	if out, err := r.RefreshFunctionKeys(ctx, files, ref); out != FnKeysOwed || err != nil || len(files.rendered) != 0 {
		t.Errorf("lock held: %q %v, %d renders", out, err, len(files.rendered))
	}
	unlock()
	if out, err := r.RefreshFunctionKeys(ctx, files, ref); out != FnKeysDone || err != nil {
		t.Fatalf("not current: %q %v", out, err)
	}
	s := files.last()
	if s.Functions.EnvGen != 1 || s.Functions.Env["SUPABASE_SERVICE_ROLE_KEY"] != e.secret(ref, "token.service_role") {
		t.Errorf("rendered gen %d", s.Functions.EnvGen)
	}
	if m := e.ag.methods(ref); len(m) != 1 || m[0] != "ReplaceRoute" {
		t.Errorf("agent calls %v, want the route written with the new generation", m)
	}
	// A rotation revokes: no previous generation's header secret is kept.
	if s.Functions.PrevGen != nil {
		t.Errorf("a key rotation rendered previous generation %d", *s.Functions.PrevGen)
	}
}

// A functions enable passes the shared services' not-built stubs, and only
// them: another error joined with one is returned.
func TestOnlyNotBuilt(t *testing.T) {
	other := errors.New("platform database down")
	for _, c := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{agent.ErrNotBuilt, true},
		{fmt.Errorf("storage: %w", agent.ErrNotBuilt), true},
		{errors.Join(nil, fmt.Errorf("storage: %w", agent.ErrNotBuilt), agent.ErrNotBuilt), true},
		{errors.Join(agent.ErrNotBuilt, other), false},
		{other, false},
		// A wrap around a join is looked into: its other part is not dropped.
		{fmt.Errorf("round: %w", errors.Join(agent.ErrNotBuilt, other)), false},
		{fmt.Errorf("round: %w", errors.Join(agent.ErrNotBuilt, agent.ErrNotBuilt)), true},
		{fmt.Errorf("%w and %w", agent.ErrNotBuilt, other), false},
	} {
		if got := onlyNotBuilt(c.err); got != c.want {
			t.Errorf("%v: %v, want %v", c.err, got, c.want)
		}
	}
}

// A functions step never ends as "not built" (that ends an operation for
// good and gives its admission back): the stubs alone are passed, and an
// error beside a stub is returned without the stub's mark, to be tried again.
func TestFnNodeErr_ARealErrorBesideAStubIsNotNotBuilt(t *testing.T) {
	other := errors.New("platform database down")
	if err := fnNodeErr(errors.Join(nil, agent.ErrNotBuilt)); err != nil {
		t.Errorf("the stub alone: %v", err)
	}
	if err := fnNodeErr(nil); err != nil {
		t.Errorf("no error: %v", err)
	}
	mixed := fnNodeErr(errors.Join(agent.ErrNotBuilt, other))
	if mixed == nil || errors.Is(mixed, agent.ErrNotBuilt) || !strings.Contains(mixed.Error(), other.Error()) {
		t.Errorf("a real error beside a stub: %v", mixed)
	}
	if err := fnNodeErr(other); err != other {
		t.Errorf("control: a real error alone: %v", err)
	}
}

// flipFiles answers "not current" once, then "current": the files were
// rendered by another writer between the first look and the lock.
type flipFiles struct {
	*fakeFiles
	looks int
}

func (f *flipFiles) FunctionKeysCurrent(agent.Spec) (bool, error) {
	f.looks++
	return f.looks > 1, nil
}

// The keys are looked at again under the project's lock: files another
// writer brought meanwhile are not rendered again and the generation stays.
func TestRefreshFunctionKeys_LooksAgainUnderTheLock(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	r := e.runner()
	ref := e.fnActive()
	files := &flipFiles{fakeFiles: &fakeFiles{}}
	if _, err := r.RefreshFunctionKeys(ctx, files, ref); err != nil {
		t.Fatal(err)
	}
	if gen, _, err := r.FunctionEnvNames(ctx, ref); err != nil || gen != 0 || len(files.rendered) != 0 || files.looks != 2 {
		t.Errorf("generation %d, %d renders, %d looks, %v", gen, len(files.rendered), files.looks, err)
	}
}

type noParts struct{}

func (noParts) Error() string   { return "nothing joined" }
func (noParts) Unwrap() []error { return nil }

// An error that joins nothing is not a stub's.
func TestOnlyNotBuilt_AJoinOfNothing(t *testing.T) {
	if onlyNotBuilt(noParts{}) {
		t.Error("an error with no part passed as not built")
	}
}
