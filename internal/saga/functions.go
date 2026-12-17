package saga

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// A project's functions outside an operation: deploy, delete and the
// environment. Each writes under the project's lock, taken without waiting,
// only while the project is active with no open operation (the conditions of
// RewriteRoute), then writes the project's route entry again from RouteFor
// and waits until the gateway has loaded it: when the call returns, requests
// run with what it wrote. A deploy or an environment change restarts
// nothing: the runtime reads the files at its next request.

// FnFiles is the agent's side of a project's function files.
type FnFiles interface {
	WriteBundle(s agent.Spec, slug string, version int64, b []byte) error
	RemoveBundles(s agent.Spec, slug string) error
	RenderFunctionFiles(s agent.Spec) error
}

// fnGatewayWait bounds the wait for the gateway to load a route entry the
// functions calls wrote; it reloads its route table every second.
const fnGatewayWait = 30 * time.Second

// fnEnvSecret is the sealed secret of a project's function environment:
// fnEnvDoc as JSON.
const fnEnvSecret = "fn.env"

type fnEnvDoc struct {
	Gen  int64             `json:"gen"`
	Vars map[string]string `json:"vars"`
}

var (
	// ErrFunctionsOff: the project's functions are not enabled.
	ErrFunctionsOff = fmt.Errorf("%w: functions are not enabled for this project", store.ErrConflict)
	// ErrFnBusy: the project's lock is held or an operation is open.
	ErrFnBusy = fmt.Errorf("%w: the project is busy (an operation is open or its lock is held); try again", store.ErrConflict)
	// ErrFnInput: a request the functions calls refuse as given.
	ErrFnInput = errors.New("refused")

	fnSlugRE    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	fnEnvNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,255}$`)
	// What the platform or the runtime sets in a function's environment:
	// a user's variable may not begin with it, in any case.
	fnReservedPrefixes = []string{"SUPABASE_", "SP_", "SB_"}
)

// FnEnvName refuses a name a user may not set in a function's environment.
func FnEnvName(name string) error {
	if !fnEnvNameRE.MatchString(name) {
		return fmt.Errorf("%w: environment name %q: letters, digits and _, not starting with a digit, at most 256", ErrFnInput, name)
	}
	up := strings.ToUpper(name)
	for _, p := range fnReservedPrefixes {
		if strings.HasPrefix(up, p) {
			return fmt.Errorf("%w: environment name %q: names beginning %s are the platform's", ErrFnInput, name, p)
		}
	}
	return nil
}

// FunctionsSpecFor is SpecFor: its functions member carries the deployed
// functions, the environment and its generation, and the two platform
// tokens (svcSpec). Functions nil: not enabled.
func (r *Runner) FunctionsSpecFor(ctx context.Context, ref string) (agent.Spec, error) {
	return r.SpecFor(ctx, ref)
}

// fillFunctions sets fs's deployed functions, environment and generation
// from the store.
func (r *Runner) fillFunctions(ctx context.Context, dek []byte, ref string, fs *agent.FunctionsSpec) error {
	fns, err := r.st.ListFunctions(ctx, ref)
	if err != nil {
		return err
	}
	fs.Fns = nil
	for _, f := range fns {
		fs.Fns = append(fs.Fns, agent.Fn{Slug: f.Slug, Version: f.Version, VerifyJWT: f.VerifyJWT, SHA256: f.SHA256})
	}
	doc, err := r.fnEnv(ctx, dek, ref)
	if err != nil {
		return err
	}
	fs.EnvGen, fs.Env = doc.Gen, doc.Vars
	for name, secret := range map[string]string{"SUPABASE_ANON_KEY": "token.anon", "SUPABASE_SERVICE_ROLE_KEY": "token.service_role"} {
		v, err := r.secret(ctx, dek, ref, secret)
		if errors.Is(err, store.ErrNotFound) {
			continue // a project aborted before its keys: nothing to pass
		}
		if err != nil {
			return err
		}
		fs.Env[name] = string(v)
	}
	return nil
}

// fnEnv is ref's stored function environment; generation 0 and no variable
// before the first change.
func (r *Runner) fnEnv(ctx context.Context, dek []byte, ref string) (fnEnvDoc, error) {
	doc := fnEnvDoc{Vars: map[string]string{}}
	b, err := r.secret(ctx, dek, ref, fnEnvSecret)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return doc, nil
	case err != nil:
		return doc, err
	}
	if err := json.Unmarshal(b, &doc); err != nil || doc.Gen < 0 {
		return doc, fmt.Errorf("saga: %s: the stored function environment does not parse", ref)
	}
	if doc.Vars == nil {
		doc.Vars = map[string]string{}
	}
	return doc, nil
}

// putFnEnv stores doc as ref's function environment.
func (r *Runner) putFnEnv(ctx context.Context, ref string, doc fnEnvDoc) error {
	dek, err := r.dek(ctx, ref, false)
	if err != nil {
		return err
	}
	defer clear(dek)
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	n, ct, err := secrets.Seal(dek, ref, fnEnvSecret, b)
	if err != nil {
		return err
	}
	return r.st.ReplaceSecret(ctx, ref, fnEnvSecret, n, ct)
}

// lockRetry is how often a step under WaitLock tries a project's lock again.
const lockRetry = 100 * time.Millisecond

type lockWait struct{}

// WaitLock marks ctx for the steps of a service-key rotation. Under it a
// step that takes a project's lock without waiting (the function files, the
// Auth server) tries a lock another session holds again every lockRetry
// until ctx ends, instead of answering owed at the first miss: the holders
// (the reconciler's pass, a round, a deploy) hold it briefly, and an owed
// step leaves the new key refused by that service until the next round. An
// open operation is not waited for. ctx's deadline is the bound.
func WaitLock(ctx context.Context) context.Context { return context.WithValue(ctx, lockWait{}, true) }

// WaitsForLock reports whether ctx is one of WaitLock.
func WaitsForLock(ctx context.Context) bool { return ctx.Value(lockWait{}) != nil }

// tryLock is the store's TryLockRefChecked; under WaitLock it is tried again
// while another session holds the lock, until ctx ends: ok is false then,
// with no error, as at a first miss.
func (r *Runner) tryLock(ctx context.Context, ref string) (unlock func(), held func(context.Context) error, ok bool, err error) {
	for {
		unlock, held, ok, err = r.st.TryLockRefChecked(ctx, ref)
		if ok || !WaitsForLock(ctx) {
			return unlock, held, ok, err
		}
		if ctx.Err() != nil {
			return nil, nil, false, nil
		}
		if err != nil {
			return nil, nil, false, err
		}
		select {
		case <-ctx.Done():
			return nil, nil, false, nil
		case <-time.After(lockRetry):
		}
	}
}

// writeFunctions runs f with ref's spec (FunctionsSpecFor) under ref's
// lock, taken without waiting (under WaitLock: tried again while it is
// held elsewhere), while the project is active, has no open
// operation and its newest service operation has not failed; then writes
// ref's route entry again from RouteFor, in the state the entry has (active,
// or asleep while its REST service sleeps), and waits (fnGatewayWait) until
// the gateway serves that entry. ErrFnBusy when the lock or an operation is
// in the way, ErrFunctionsOff when functions are off; f is not run then.
func (r *Runner) writeFunctions(ctx context.Context, ref string, f func(context.Context, agent.Spec) error) error {
	unlock, held, ok, err := r.tryLock(ctx, ref)
	if err != nil {
		return err
	}
	if !ok {
		return ErrFnBusy
	}
	defer unlock()
	p, err := r.st.GetProject(ctx, ref)
	if err != nil {
		return err
	}
	if p.State != "active" {
		return fmt.Errorf("%w: the project is %s", store.ErrConflict, p.State)
	}
	ops, err := r.st.ListOperations(ctx, ref) // newest first
	if err != nil {
		return err
	}
	newestService := true
	for _, o := range ops {
		if slices.Contains([]string{"pending", "running", "waiting_job", "aborting"}, o.State) {
			return ErrFnBusy
		}
		if o.Kind == "service" && newestService {
			if o.State == "failed" {
				return fmt.Errorf("%w: the project's last service operation failed; retry or undo it first", store.ErrConflict)
			}
			newestService = false
		}
	}
	state := "active"
	if rs, ok := r.ag.(interface{ RouteState(string) (string, error) }); ok {
		st, err := rs.RouteState(ref)
		if err != nil {
			return err
		}
		if st == "asleep" {
			state = st
		}
	}
	s, err := r.FunctionsSpecFor(ctx, ref)
	if err != nil {
		return err
	}
	if s.Functions == nil {
		return ErrFunctionsOff
	}
	if err := f(ctx, s); err != nil {
		return err
	}
	if s, err = r.FunctionsSpecFor(ctx, ref); err != nil {
		return err
	}
	if err := held(ctx); err != nil { // the lock's connection died: an operation may own the project now
		return err
	}
	gen, written, err := r.ag.ReplaceRoute(ctx, ref, r.ag.RouteFor(s, state))
	if err == nil && !written {
		return ErrFnBusy
	}
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, fnGatewayWait)
	defer cancel()
	if err := r.waitGateway(wctx, gen); err != nil {
		return fmt.Errorf("saga: %s: written, but the gateway has not loaded it: %w", ref, err)
	}
	return nil
}

// DeployFunction stores b as the next version of ref's function slug: the
// bundle is checked (svccfg.CheckBundle at the cap of the project's
// runtime), written into a new version directory, recorded, named by the
// manifest and routed. It restarts nothing.
func (r *Runner) DeployFunction(ctx context.Context, files FnFiles, ref, slug string, verifyJWT bool, b []byte) (store.Function, error) {
	var out store.Function
	if !fnSlugRE.MatchString(slug) {
		return out, fmt.Errorf("%w: function name %q: a letter, then letters, digits, _ or -, at most 64", ErrFnInput, slug)
	}
	err := r.writeFunctions(ctx, ref, func(ctx context.Context, s agent.Spec) error {
		if err := svccfg.CheckBundle(b, svccfg.BundleCap(s.Functions.MemMB)); err != nil {
			return fmt.Errorf("%w: %w", ErrFnInput, err)
		}
		if len(s.Functions.Fns) >= svccfg.FnMax && !slices.ContainsFunc(s.Functions.Fns, func(f agent.Fn) bool { return f.Slug == slug }) {
			return fmt.Errorf("%w: the project has %d functions, at most %d", store.ErrConflict, len(s.Functions.Fns), svccfg.FnMax)
		}
		v, err := r.st.NextFunctionVersion(ctx, ref, slug)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		out = store.Function{Slug: slug, Version: v, VerifyJWT: verifyJWT, SHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(b))}
		if err := files.WriteBundle(s, slug, v, b); err != nil {
			return err
		}
		if err := r.st.PutFunction(ctx, ref, &out); err != nil {
			return err // the directory is no stored version's: the next deploy replaces it
		}
		return r.renderFunctions(ctx, files, ref, nil)
	})
	return out, err
}

// DeleteFunction removes ref's function slug: from the store, the manifest
// and the route, then its bundles. The environment's generation goes up
// before (whatever happens after, a later deploy of the name is under another
// generation) and again after the bundles are removed, so no worker of a
// removed version serves a later deploy of the same name.
func (r *Runner) DeleteFunction(ctx context.Context, files FnFiles, ref, slug string) error {
	if !fnSlugRE.MatchString(slug) {
		return fmt.Errorf("%w: no such function", store.ErrNotFound)
	}
	return r.writeFunctions(ctx, ref, func(ctx context.Context, s agent.Spec) error {
		if !slices.ContainsFunc(s.Functions.Fns, func(f agent.Fn) bool { return f.Slug == slug }) {
			return fmt.Errorf("%w: no such function", store.ErrNotFound)
		}
		if err := r.bumpFnEnv(ctx, ref, func(map[string]string) {}); err != nil {
			return err
		}
		if err := r.st.DeleteFunction(ctx, ref, slug); err != nil {
			return err
		}
		// The gateway holds generation prev until the route is written at the end.
		prev := s.Functions.EnvGen
		if err := r.renderFunctions(ctx, files, ref, &prev); err != nil {
			return err
		}
		ns := s
		ns.Functions = &agent.FunctionsSpec{} // RemoveBundles reads the ref only
		if err := files.RemoveBundles(ns, slug); err != nil {
			return err
		}
		// Once more, now that the bundles are gone. The runtime reads the
		// manifest and the environment separately: a request during the render
		// above may pair the old manifest with the new generation and pool a
		// worker of the removed code under it. No worker of this last
		// generation can be made from a bundle that is no longer there.
		if err := r.bumpFnEnv(ctx, ref, func(map[string]string) {}); err != nil {
			return err
		}
		return r.renderFunctions(ctx, files, ref, &prev)
	})
}

// SetFunctionEnv sets and unsets variables of ref's function environment
// and bumps its generation; it returns the generation and the names now set.
// Values are never returned, logged or put into an error.
func (r *Runner) SetFunctionEnv(ctx context.Context, files FnFiles, ref string, set map[string]string, unset []string) (gen int64, names []string, err error) {
	for name, v := range set {
		if err := FnEnvName(name); err != nil {
			return 0, nil, err
		}
		if strings.IndexByte(v, 0) >= 0 {
			return 0, nil, fmt.Errorf("%w: environment value of %q holds a NUL byte", ErrFnInput, name)
		}
	}
	for _, name := range unset {
		if err := FnEnvName(name); err != nil {
			return 0, nil, err
		}
		if _, both := set[name]; both {
			return 0, nil, fmt.Errorf("%w: %q is both set and unset", ErrFnInput, name)
		}
	}
	err = r.writeFunctions(ctx, ref, func(ctx context.Context, s agent.Spec) error {
		err := r.bumpFnEnv(ctx, ref, func(vars map[string]string) {
			maps.Copy(vars, set)
			for _, n := range unset {
				delete(vars, n)
			}
			names = slices.Sorted(maps.Keys(vars))
		})
		if err != nil {
			return err
		}
		ns, err := r.FunctionsSpecFor(ctx, ref)
		if err != nil {
			return err
		}
		gen = ns.Functions.EnvGen
		prev := s.Functions.EnvGen // the generation the gateway holds until the route is written
		ns.Functions.PrevGen = &prev
		return files.RenderFunctionFiles(ns)
	})
	return gen, names, err
}

// bumpFnEnv applies change to ref's stored variables and stores them at the
// next generation; a result over EnvMaxBytes is refused and stores nothing.
func (r *Runner) bumpFnEnv(ctx context.Context, ref string, change func(map[string]string)) error {
	dek, err := r.dek(ctx, ref, false)
	if err != nil {
		return err
	}
	doc, err := r.fnEnv(ctx, dek, ref)
	clear(dek)
	if err != nil {
		return err
	}
	change(doc.Vars)
	size := 0
	for k, v := range doc.Vars {
		size += len(k) + len(v)
	}
	if size > svccfg.EnvMaxBytes {
		return fmt.Errorf("%w: environment of %d bytes, at most %d", ErrFnInput, size, svccfg.EnvMaxBytes)
	}
	doc.Gen++
	return r.putFnEnv(ctx, ref, doc)
}

// FunctionEnvNames is ref's environment generation and the names of its
// variables, never their values.
func (r *Runner) FunctionEnvNames(ctx context.Context, ref string) (int64, []string, error) {
	dek, err := r.dek(ctx, ref, false)
	if err != nil {
		return 0, nil, err
	}
	defer clear(dek)
	doc, err := r.fnEnv(ctx, dek, ref)
	return doc.Gen, slices.Sorted(maps.Keys(doc.Vars)), err
}

// renderFunctions writes ref's function files from the store as it is now,
// with prev as the previous generation (FunctionsSpec.PrevGen).
func (r *Runner) renderFunctions(ctx context.Context, files FnFiles, ref string, prev *int64) error {
	s, err := r.FunctionsSpecFor(ctx, ref)
	if err != nil {
		return err
	}
	if s.Functions != nil {
		s.Functions.PrevGen = prev
	}
	return files.RenderFunctionFiles(s)
}

// FnKeyFiles is FnFiles with the check of the rendered keys.
type FnKeyFiles interface {
	FnFiles
	FunctionKeysCurrent(agent.Spec) (bool, error)
}

// Outcomes of RefreshFunctionKeys.
const (
	FnKeysDone       = "done"
	FnKeysUnchanged  = "unchanged"
	FnKeysNotEnabled = "skipped: not enabled"
	FnKeysOwed       = "owed"
)

// RefreshFunctionKeys brings ref's function files to the project's stored
// keys after a service-key rotation: when the rendered tokens or
// verification keys differ from the store's, the environment's generation
// is raised (no pooled worker keeps the old token) and the files rendered,
// under the project's lock (writeFunctions); a sleeping runtime is not
// woken — its wake starts it on these files. Owed (with a nil error) when
// the project's lock or an open operation is in the way: the keys'
// converger tries again. The answer is derived from the files on disk, so a
// daemon stopped between the swap and this step is caught up the same way.
func (r *Runner) RefreshFunctionKeys(ctx context.Context, files FnKeyFiles, ref string) (string, error) {
	s, err := r.FunctionsSpecFor(ctx, ref)
	if err != nil {
		return "", err
	}
	if s.Functions == nil {
		return FnKeysNotEnabled, nil
	}
	if cur, err := files.FunctionKeysCurrent(s); err != nil || cur {
		return FnKeysUnchanged, err
	}
	err = r.writeFunctions(ctx, ref, func(ctx context.Context, s agent.Spec) error {
		if cur, err := files.FunctionKeysCurrent(s); err != nil || cur {
			return err // rendered meanwhile, under the lock now held
		}
		if err := r.bumpFnEnv(ctx, ref, func(map[string]string) {}); err != nil {
			return err
		}
		ns, err := r.FunctionsSpecFor(ctx, ref)
		if err != nil {
			return err
		}
		return files.RenderFunctionFiles(ns)
	})
	switch {
	case errors.Is(err, ErrFnBusy):
		return FnKeysOwed, nil
	case errors.Is(err, ErrFunctionsOff):
		return FnKeysNotEnabled, nil
	case err != nil:
		return FnKeysOwed, err
	}
	return FnKeysDone, nil
}
