package saga

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// The operation service enables or disables one service of an active
// project. Enable: V1 admission (the node can host services, the image is in
// the node's store, the node has room) → V2 the node side (EnsureServices) →
// V3 the cluster side and registration (Enable<X>) → V4 the route member,
// the gateway's generation awaited, the probe through the gateway → V5 the
// stored settings. Disable: W1 the route member removed, the gateway's
// generation awaited → W2 Disable<X> → W3 the node side → W4 the stored
// settings, the admission released. Auth (auth.go): V3 also makes its
// signing key and the key row and brings the key to the REST key set; an
// enable of an Auth that is on is how changed settings reach its server; W2
// removes the key row and every secret of it, so that W4's route carries the
// key no longer and a later enable makes a new one. The steps of the other direction are
// recorded and do nothing. Every step is idempotent; a failed enable stays
// failed with the service unrouted (V4 takes the member out again when its
// probe fails): `op retry` continues it, a disable undoes it. A disable runs
// every step whatever the stored settings show.
var serviceSteps = []step{
	{"V1", onEnable((*job).svcAdmit)},
	{"V2", onEnable((*job).svcNode)},
	{"V3", onEnable((*job).svcEnable)},
	{"V4", onEnable((*job).svcRoute)},
	{"V5", onEnable((*job).svcStore)},
	{"W1", onDisable((*job).svcRoute)},
	{"W2", onDisable((*job).svcDisable)},
	{"W3", onDisable((*job).svcNode)},
	{"W4", onDisable((*job).svcStore)},
}

func init() { tables["service"] = serviceSteps }

func onEnable(f func(*job, context.Context, store.ServiceParams) error) func(*job, context.Context) error {
	return svcStep(true, f)
}

func onDisable(f func(*job, context.Context, store.ServiceParams) error) func(*job, context.Context) error {
	return svcStep(false, f)
}

// svcStep runs f when the operation's direction is enable; an error of a
// service that is not built yet ends the operation at once (not_built).
func svcStep(enable bool, f func(*job, context.Context, store.ServiceParams) error) func(*job, context.Context) error {
	return func(x *job, ctx context.Context) error {
		var p store.ServiceParams
		if err := json.Unmarshal(x.op.Params, &p); err != nil {
			return final("internal", fmt.Errorf("service parameters: %v", err))
		}
		if !slices.Contains(store.Services, p.Service) {
			return final("internal", fmt.Errorf("service parameters: no service %.32q", p.Service))
		}
		if p.Enable != enable {
			return nil
		}
		// As the settings operation's first step: a stored document that is
		// neither the base nor the target was written by an operation accepted
		// after this one failed. A retry then changes nothing — its target would
		// undo that operation's service in the settings, the route and the
		// admission.
		cur, err := x.r.st.GetSettings(ctx, x.op.Ref)
		if err != nil {
			return err
		}
		if !sameSettings(cur, p.Base) && !sameSettings(cur, p.Target) {
			return final("conflict", errors.New("the project's settings changed after this operation was accepted; submit the change again"))
		}
		err = f(x, ctx, p)
		if errors.Is(err, agent.ErrNotBuilt) {
			if enable {
				// Nothing of an unbuilt service is on the node: its admission is
				// given back (no disable could: its steps are not built either).
				if rerr := x.r.st.StoreServices(ctx, x.op.ID, p.Base.Services); rerr != nil {
					x.r.log.Error("releasing the admission of a service that is not built", "op", x.op.ID, "ref", x.op.Ref, "err", x.r.text(rerr))
				}
			}
			return final("not_built", fmt.Errorf("%s is not built on this node: %w", p.Service, err))
		}
		if errors.Is(err, agent.ErrRealtimeRefused) {
			return final("conflict", err) // the same answer at every retry
		}
		return err
	}
}

// svcOpen says which services an enable may start: a service whose node side
// (its network's firewall rows and node-check rows) is not complete is refused
// at admission, before anything is made. Storage and Realtime are still held
// by their own stubs; the bundle that completes a node side opens its service.
var svcOpen = map[string]bool{"storage": true, "realtime": true, "functions": true, "auth": true}

// V1: the node can host services (svccfg.For; a node whose wire proxy is
// wanted), the image is present, and the admission of the service.
func (x *job) svcAdmit(ctx context.Context, p store.ServiceParams) error {
	if !svcOpen[p.Service] {
		return final("not_built", fmt.Errorf("%s cannot be enabled on this node yet: its node side is not complete", p.Service))
	}
	if p.Target.Stopped { // refused at submit; a backstop
		return final("conflict", fmt.Errorf("the project is stopped; start it first and enable %s then", p.Service))
	}
	if _, err := svccfg.For(x.r.cfg); err != nil {
		return final("conflict", fmt.Errorf("this node cannot host services: %w", err))
	}
	if !poolcfg.ProxyWanted(x.r.cfg.StudioDomain, x.r.cfg.PoolerLabel) {
		return final("conflict", errors.New("this node runs no wire proxy; services need one"))
	}
	if err := x.r.ag.ServiceImage(ctx, p.Service); err != nil {
		return final("conflict", err)
	}
	mem, pids := store.ServiceAdmission(p.Service, p.Target.Services)
	if err := x.r.st.AdmitService(ctx, x.op.Ref, p.Service, mem, pids); err != nil {
		if errors.Is(err, store.ErrNodeFull) {
			return final("node_full", err)
		}
		if errors.Is(err, store.ErrConflict) {
			return final("conflict", err)
		}
		return err
	}
	return nil
}

// V2, W3: the node side, with this project's services as the target has them.
// The functions' node side is their network, which their enable makes: they
// do not wait for the shared services' node side to be built.
func (x *job) svcNode(ctx context.Context, p store.ServiceParams) error {
	own, err := x.svcSpecWith(ctx, p.Target.Services)
	if err != nil {
		return err
	}
	err = x.r.ag.EnsureServices(ctx, func(ctx context.Context) ([]agent.Spec, error) { return x.r.liveSpecs(ctx, own) })
	if p.Service == "functions" || p.Service == "auth" { // one container per project: not the shared services' round
		return fnNodeErr(err)
	}
	return err
}

// fnNodeErr is what a functions step makes of the shared services' round:
// nil when all it met is a stub (onlyNotBuilt); any other error without the
// stub's mark, so the step fails as any step does and can be tried again —
// functions are built, and "not built" would end their operation for good
// and give their admission back.
func fnNodeErr(err error) error {
	switch {
	case err == nil || onlyNotBuilt(err):
		return nil
	case errors.Is(err, agent.ErrNotBuilt):
		return fmt.Errorf("the shared services' node side: %v", err) // %v: the text, not the mark
	}
	return err
}

// onlyNotBuilt reports whether err is not nil and every error in it, however
// joined or wrapped, is agent.ErrNotBuilt: the stub of a shared service
// another project's enable in flight has admitted. Any other error is never
// dropped with it.
func onlyNotBuilt(err error) bool {
	switch x := err.(type) {
	case nil:
		return false
	case interface{ Unwrap() []error }:
		parts := 0
		for _, e := range x.Unwrap() {
			if e == nil {
				continue
			}
			if parts++; !onlyNotBuilt(e) {
				return false
			}
		}
		return parts > 0
	case interface{ Unwrap() error }:
		return onlyNotBuilt(x.Unwrap())
	}
	return err == agent.ErrNotBuilt
}

// V3: the per-project secrets of the service, then the cluster side.
func (x *job) svcEnable(ctx context.Context, p store.ServiceParams) error {
	if err := x.svcSecrets(ctx, p.Service); err != nil {
		return err
	}
	s, err := x.svcSpecWith(ctx, p.Target.Services)
	if err != nil {
		return err
	}
	switch p.Service {
	case "storage":
		return x.r.ag.EnableStorage(ctx, s)
	case "realtime":
		// Decided from the operation's stored base, so a step retried after a
		// restart still has Realtime drop the sockets of service_role's
		// subscriptions; a repeated enable that keeps the opt-in drops nothing.
		was := p.Base.Services.Realtime
		if s.Realtime != nil {
			s.Realtime.TakeBack = was != nil && was.ServiceRole && !s.Realtime.ServiceRole
		}
		return x.r.ag.EnableRealtime(ctx, s)
	case "auth":
		// The stamp of the target's settings is recorded with the enable: the
		// stored settings follow at V5.
		if err := x.r.applyAuth(ctx, x.op.Ref, p.Target.Services.Auth, func() (agent.Spec, error) { return s, nil }); err != nil {
			return err
		}
		return x.syncKeys(ctx)
	}
	return x.r.ag.EnableFunctions(ctx, s)
}

// W2: the cluster side undone, the service's member present whatever the
// stored settings show (a failed enable may have left its part behind).
func (x *job) svcDisable(ctx context.Context, p store.ServiceParams) error {
	set := p.Base.Services
	switch p.Service {
	case "storage":
		set.Storage = cmp.Or(set.Storage, &store.StorageSettings{})
	case "realtime":
		set.Realtime = cmp.Or(set.Realtime, &store.RealtimeSettings{})
	case "functions":
		set.Functions = cmp.Or(set.Functions, &store.FunctionsSettings{})
	case "auth":
		set.Auth = cmp.Or(set.Auth, &store.AuthSettings{})
	}
	s, err := x.svcSpecWith(ctx, set)
	if err != nil {
		return err
	}
	switch p.Service {
	case "storage":
		return x.r.ag.DisableStorage(ctx, s)
	case "realtime":
		return x.r.ag.DisableRealtime(ctx, s)
	case "auth":
		aa, err := x.r.authAgent()
		if err != nil {
			return err
		}
		if err := aa.DisableAuth(ctx, s); err != nil {
			return err
		}
		// The key row and every secret of the server go: its tokens verify
		// nowhere once W4 has written the route, and a later enable makes a
		// new key.
		if err := x.r.st.DropAuth(ctx, x.op.Ref); err != nil {
			return err
		}
		return x.syncKeys(ctx)
	}
	return x.r.ag.DisableFunctions(ctx, s)
}

// V4, W1: the route as the target has it, the gateway's generation awaited;
// an enable then probes through the gateway. An enable that fails once its
// member is written — the gateway not at the generation, the token not read,
// the probe not passing within the window — takes the member out again.
func (x *job) svcRoute(ctx context.Context, p store.ServiceParams) (err error) {
	s, err := x.svcSpecWith(ctx, p.Target.Services)
	if err != nil {
		return err
	}
	state, err := x.r.routeState(x.op.Ref)
	if err != nil {
		return err
	}
	rt := x.r.ag.RouteFor(s, state)
	gen, err := x.r.ag.SetRoute(ctx, x.op.Ref, &rt)
	if err != nil {
		return err
	}
	if p.Enable {
		defer func() {
			if err != nil {
				x.svcUnroute(ctx, p)
			}
		}()
	}
	if err := x.r.waitGateway(ctx, gen); err != nil {
		return err
	}
	if !p.Enable || rt.State != "active" {
		return nil // a stopped project is not probed: its route serves nothing
	}
	dek, err := x.r.dek(ctx, x.op.Ref, false)
	if err != nil {
		return err
	}
	tok, err := x.r.secret(ctx, dek, x.op.Ref, "token.anon")
	clear(dek)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(x.r.probeWindow)
	for {
		err := x.r.ag.ProbeService(ctx, x.op.Ref, p.Service, string(tok))
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil || sleep(ctx, x.r.probeEvery) != nil {
			return err
		}
	}
}

// svcUnroute writes the route as the base has it, with its own short bound
// (the step's context may have expired).
func (x *job) svcUnroute(ctx context.Context, p store.ServiceParams) {
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	s, err := x.svcSpecWith(uctx, p.Base.Services)
	var state string
	if err == nil {
		state, err = x.r.routeState(x.op.Ref)
	}
	if err == nil {
		rt := x.r.ag.RouteFor(s, state)
		_, err = x.r.ag.SetRoute(uctx, x.op.Ref, &rt)
	}
	if err != nil {
		x.r.log.Error("removing a service's route member after a failed route step", "op", x.op.ID, "ref", x.op.Ref, "err", x.r.text(err))
	}
}

// V5, W4: the route as the target has it once more, then the target stored
// (a disable releases the admission with it). An operation that ran between
// a failure of this one and its retry — a restart — wrote the route from the
// stored settings: without this write a retried disable would end done with
// its member back in the route, and a retried enable without it. An enable
// that fails here takes its member out, as its route step does.
func (x *job) svcStore(ctx context.Context, p store.ServiceParams) (err error) {
	if p.Enable {
		defer func() {
			if err != nil {
				x.svcUnroute(ctx, p)
			}
		}()
	}
	s, err := x.svcSpecWith(ctx, p.Target.Services)
	if err != nil {
		return err
	}
	state, err := x.r.routeState(x.op.Ref)
	if err != nil {
		return err
	}
	rt := x.r.ag.RouteFor(s, state)
	gen, err := x.r.ag.SetRoute(ctx, x.op.Ref, &rt)
	if err != nil {
		return err
	}
	if err := x.r.waitGateway(ctx, gen); err != nil {
		return err
	}
	return x.r.st.StoreServices(ctx, x.op.ID, p.Target.Services)
}

// svcSecretNames are the per-project secrets each service is given at its
// first enable; a present row is kept.
var svcSecretNames = map[string][]string{
	"storage":  {"pg.supabase_storage_admin.password", "storage.jwt_secret"},
	"realtime": {"pg.supapace_realtime.password"},
	"auth":     {svccfg.AuthLoginSecret, store.AuthJWTSecret},
}

func (x *job) svcSecrets(ctx context.Context, service string) error {
	names := svcSecretNames[service]
	if len(names) == 0 {
		return nil
	}
	dek, err := x.r.dek(ctx, x.op.Ref, false)
	if err != nil {
		return err
	}
	defer clear(dek)
	for _, name := range names {
		if _, _, err := x.r.st.GetSecret(ctx, x.op.Ref, name); err == nil {
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		plain, err := password()
		if err != nil {
			return err
		}
		err = x.r.putSecret(ctx, dek, x.op.Ref, name, plain)
		clear(plain)
		if err != nil {
			return err
		}
	}
	if service == "auth" {
		return x.authKey(ctx, dek)
	}
	return nil
}

// svcSpecWith is the operation's project spec with its services as set has them.
func (x *job) svcSpecWith(ctx context.Context, set store.ServiceSettings) (agent.Spec, error) {
	s, err := x.current(ctx)
	if err != nil {
		return s, err
	}
	dek, err := x.r.dek(ctx, x.op.Ref, false)
	if err != nil {
		return s, err
	}
	defer clear(dek)
	s.SvcSpec, err = x.r.svcSpec(ctx, dek, x.op.Ref, set)
	return s, err
}

// LiveServices is the services' list of live projects for the daemon's
// round (EnsureServices): liveSpecs with no project of an operation's own.
func (r *Runner) LiveServices(ctx context.Context) ([]agent.Spec, error) {
	return r.liveSpecs(ctx, agent.Spec{})
}

// liveSpecs is the services' list of live projects — each placed project
// that is provisioning, active, restarting or restoring, with its placement
// the services its stored settings enable and whether they stop it (a round
// keeps no runtime of a stopped project), no secret read — with own
// (the operation's target, secrets included) in place of its project's: a
// step that rewrites the node side passes the services as they will be
// stored, not as they are. A shared service a project holds an admission
// for counts as used by it, with the default settings, also while its
// settings show it off: an enable admits first, makes the node side and
// stores last, so without this another project's step, or the round, would
// remove the shared container and the proxy allowance under an enable in
// flight, and under a failed one that waits for its retry.
func (r *Runner) liveSpecs(ctx context.Context, own agent.Spec) ([]agent.Spec, error) {
	ps, err := r.st.ListProjects(ctx)
	if err != nil {
		return nil, err
	}
	var out []agent.Spec
	for _, p := range ps {
		switch {
		case p.Ref == own.Ref:
			out = append(out, own)
			continue
		case p.UID == nil || p.SubnetIndex == nil:
			continue
		case p.State != "provisioning" && p.State != "active" && p.State != "restarting" && p.State != "restoring":
			continue
		}
		set, err := r.st.GetSettings(ctx, p.Ref)
		if err != nil {
			return nil, err
		}
		s := agent.Spec{Ref: p.Ref, UID: *p.UID, GID: *p.UID, SubnetIndex: *p.SubnetIndex}
		s.Stopped = set.Stopped
		if s.SvcSpec, err = r.svcSpec(ctx, nil, p.Ref, set.Services); err != nil {
			return nil, err
		}
		adm, err := r.st.AdmittedServices(ctx, p.Ref)
		if err != nil {
			return nil, err
		}
		if s.Storage == nil && slices.Contains(adm, "storage") {
			s.Storage = &agent.StorageSpec{QuotaMB: store.DefaultObjectQuotaMB, FileSizeLimitMB: store.DefaultFileSizeMB}
		}
		if s.Realtime == nil && slices.Contains(adm, "realtime") {
			s.Realtime = &agent.RealtimeSpec{MaxSockets: store.DefaultMaxSockets}
		}
		out = append(out, s)
	}
	return out, nil
}

// svcSpec is the services part of ref's spec as set has them: the defaults
// filled in, the facts its services recorded (store.ServiceState), and the
// per-project secrets present (a service's are given at its first enable);
// with dek nil no secret is read.
func (r *Runner) svcSpec(ctx context.Context, dek []byte, ref string, set store.ServiceSettings) (agent.SvcSpec, error) {
	var out agent.SvcSpec
	if set == (store.ServiceSettings{}) {
		return out, nil
	}
	st, err := r.st.GetServiceState(ctx, ref)
	if err != nil {
		return out, err
	}
	get := func(name string) (string, error) {
		if dek == nil {
			return "", nil
		}
		b, err := r.secret(ctx, dek, ref, name)
		if errors.Is(err, store.ErrNotFound) {
			return "", nil
		}
		return string(b), err
	}
	var errs []error
	sec := func(name string) string {
		v, err := get(name)
		errs = append(errs, err)
		return v
	}
	if s := set.Storage; s != nil {
		out.Storage = &agent.StorageSpec{QuotaMB: cmp.Or(s.QuotaMB, store.DefaultObjectQuotaMB),
			FileSizeLimitMB: cmp.Or(s.FileSizeLimitMB, store.DefaultFileSizeMB),
			LoginPassword:   sec("pg.supabase_storage_admin.password"), JWTSecret: sec("storage.jwt_secret"),
			AnonToken: sec("token.anon"), ServiceToken: sec("token.service_role"),
			Rows: []byte(sec("storage.rows")), ReadOnly: st.StorageReadOnly, SignKID: st.StorageSignKID}
		if len(out.Storage.Rows) == 0 {
			out.Storage.Rows = nil
		}
	}
	if s := set.Realtime; s != nil {
		out.Realtime = &agent.RealtimeSpec{ServiceRole: s.ServiceRole, MaxSockets: cmp.Or(s.MaxSockets, store.DefaultMaxSockets),
			LoginPassword: sec("pg.supapace_realtime.password"), AnonToken: sec("token.anon")}
	}
	if s := set.Functions; s != nil {
		out.Functions = &agent.FunctionsSpec{MemMB: cmp.Or(s.MemMB, svccfg.RuntimeMemMB), Asleep: st.FunctionsAsleep}
		if dek != nil { // the deployed functions, the environment and its generation, the two tokens
			errs = append(errs, r.fillFunctions(ctx, dek, ref, out.Functions))
		}
	}
	if a := set.Auth; a != nil {
		out.Auth, err = r.authSpec(ctx, dek, ref, a)
		errs = append(errs, err)
	}
	return out, errors.Join(errs...)
}

// RewriteRoute writes ref's route entry again from RouteFor, for a writer
// that is not an operation's step (the Storage round, a capture of Storage's
// rows, a deploy, an environment change, a runtime's wake and idle stop). Such
// a writer records its fact in the store first (store.SetStorageReadOnly,
// SetStorageSignKID, SetFunctionsAsleep), then calls this. It writes only
// under the project's lock, taken without waiting, while the project is
// active, has no open operation, its newest service operation (if any) is no
// failed disable — a failed disable must not have its member put back — and its
// entry is there, not draining and in the state the project's settings give
// it (a stopped project's stays stopped): anything else writes nothing and
// returns false, and the caller answers busy or skips the project. Nothing
// outside an operation writes a route any other way.
func (r *Runner) RewriteRoute(ctx context.Context, ref string) (written bool, err error) {
	unlock, held, ok, err := r.st.TryLockRefChecked(ctx, ref)
	if err != nil || !ok {
		return false, err
	}
	defer unlock()
	p, err := r.st.GetProject(ctx, ref)
	if err != nil || p.State != "active" {
		return false, err
	}
	ops, err := r.st.ListOperations(ctx, ref) // newest first
	if err != nil {
		return false, err
	}
	newestService := true
	for _, o := range ops {
		if slices.Contains([]string{"pending", "running", "waiting_job", "aborting"}, o.State) {
			return false, nil
		}
		if o.Kind == "service" && newestService {
			// A failed enable left its member out and its service off in the
			// settings: a write from them is what it left. Only a failed disable
			// has a member out that the settings would put back.
			var sp store.ServiceParams
			if o.State == "failed" && (json.Unmarshal(o.Params, &sp) != nil || !sp.Enable) {
				return false, nil
			}
			newestService = false
		}
	}
	s, err := r.SpecFor(ctx, ref)
	if err != nil {
		return false, err
	}
	if err := held(ctx); err != nil { // the lock's connection died: an operation may own the project now
		return false, err
	}
	state, err := r.routeState(ref)
	if err != nil {
		return false, err
	}
	_, written, err = r.ag.ReplaceRoute(ctx, ref, r.ag.RouteFor(s, state))
	return written, err
}

// storedSvcSpec is svcSpec for the services ref's stored settings have.
func (r *Runner) storedSvcSpec(ctx context.Context, dek []byte, ref string) (agent.SvcSpec, error) {
	set, err := r.st.GetSettings(ctx, ref)
	if err != nil {
		return agent.SvcSpec{}, err
	}
	return r.svcSpec(ctx, dek, ref, set.Services)
}

// routeState is the state a service step or a route writer writes ref's
// entry in: the entry's own state while it is asleep (its REST stopped for
// idleness; the wake makes it active again) or stopped (the operator's stop;
// a start makes it active again), else "active" (RouteFor makes that
// "stopped" for a project whose settings stop it).
func (r *Runner) routeState(ref string) (string, error) {
	st, err := r.ag.RouteState(ref)
	if err != nil {
		return "", err
	}
	if st == "asleep" || st == "stopped" {
		return st, nil
	}
	return "active", nil
}

// svcLeftovers (delete Ds, purge Ps): what a project's services left goes,
// whatever its settings show (a failed enable may have left a part): each
// service's cluster and node part undone with its member present — a
// service not built has nothing to undo, and each works with the cluster
// stopped or gone —, then the node side made without the project, then its
// admissions, recorded facts and services cleared from the store, so that
// nothing brings an admission back unchecked.
func (x *job) svcLeftovers(ctx context.Context) error {
	p, err := x.r.st.GetProject(ctx, x.op.Ref)
	if err != nil {
		return err
	}
	if p.UID != nil {
		set, err := x.r.st.GetSettings(ctx, x.op.Ref)
		if err != nil {
			return err
		}
		all := set.Services
		all.Storage = cmp.Or(all.Storage, &store.StorageSettings{})
		all.Realtime = cmp.Or(all.Realtime, &store.RealtimeSettings{})
		all.Functions = cmp.Or(all.Functions, &store.FunctionsSettings{})
		all.Auth = nil // its removal takes the reference alone: no secret of it is read
		s, err := x.svcSpecWith(ctx, all)
		if err != nil {
			return err
		}
		// Realtime: nothing is asked of the cluster (it is removed anyway); the
		// tenant row only of a project that once had Realtime — a Realtime that
		// does not answer then fails the step, retried.
		realtime := func(ctx context.Context, s agent.Spec) error {
			if had, err := x.hadRealtime(ctx); err != nil || !had {
				return err
			}
			return x.r.ag.RemoveRealtimeTenant(ctx, s.Ref)
		}
		// Auth: its server and files, and nothing asked of the cluster — it may
		// be broken, hostile or gone, and the delete goes on all the same; an
		// agent without Auth has none. Its key row and secrets go with the
		// project's keys (purge), its settings and stamp with ClearServices below.
		auth := func(ctx context.Context, s agent.Spec) error {
			aa, err := x.r.authAgent()
			if err != nil {
				return err
			}
			return aa.RemoveAuth(ctx, s.Ref)
		}
		for _, disable := range []func(context.Context, agent.Spec) error{x.r.ag.DisableStorage, realtime, x.r.ag.DisableFunctions, auth} {
			if err := disable(ctx, s); err != nil && !errors.Is(err, agent.ErrNotBuilt) {
				return err
			}
		}
		// A deleting or deleted project is not live: the node side is made without it.
		if err := x.r.ag.EnsureServices(ctx, x.r.LiveServices); err != nil && !errors.Is(err, agent.ErrNotBuilt) {
			return err
		}
	}
	if err := x.r.st.DropAuth(ctx, x.op.Ref); err != nil {
		return err
	}
	return x.r.st.ClearServices(ctx, x.op.Ref)
}
