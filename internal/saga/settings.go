package saga

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/store"
)

// The operation settings: the project's settings document (what touches no
// cluster) replaced whole, the project active throughout. Its parameters
// are {"base","target"}: the stored document the change was merged onto,
// and the new one.
//
// Each step compares what its part of the project becomes under the target
// with what it was under the base, and touches nothing that does not change:
// an unchanged document — a second stop, an empty change — re-creates no
// container, changes no route state and makes no pooler call, so it cuts no
// session. A retry compares the same two documents, so it redoes exactly
// the parts the first attempt had to do.
var settingsSteps = []step{
	{"G1", (*job).storeSettings},
	{"G2", (*job).settingsREST},
	{"G3", (*job).settingsTenant},
	{"G4", (*job).settingsRoute},
}

type settingsParams struct {
	Base   store.ProjectSettings `json:"base"`
	Target store.ProjectSettings `json:"target"`
}

// applySettings fills s's operability fields from the settings document. A
// zero document leaves them zero, which renders as before. The allow list
// is not carried: it is refused at the API while network restrictions are
// not offered.
func applySettings(s *agent.Spec, p store.ProjectSettings) {
	s.Stopped = p.Stopped
	s.API, s.PoolSize, s.MaxClients, s.Aud, s.Rate = agent.APISpec{}, 0, 0, slices.Clone(p.Aud), nil
	s.DefaultRole = p.DefaultRole
	if a := p.API; a != nil {
		s.API = agent.APISpec{Schemas: slices.Clone(a.Schemas), ExtraSearchPath: slices.Clone(a.ExtraSearchPath), MaxRows: a.MaxRows}
	}
	if q := p.Pooler; q != nil {
		s.PoolSize, s.MaxClients = q.PoolSize, q.MaxClients
	}
	if r := p.Rate; r != nil {
		s.Rate = &agent.Rate{RPS: r.RPS, Burst: r.Burst}
	}
}

// settingsDelta says which parts of the project the change touches: the
// REST container (its rendered configuration, or the stop), the pooler
// tenant, and the route's own members (rate, audiences; a change of the stop
// reaches the route through rest).
func settingsDelta(base, target store.ProjectSettings) (rest, tenant, route bool) {
	var b, t agent.Spec
	applySettings(&b, base)
	applySettings(&t, target)
	stop := b.Stopped != t.Stopped
	// The default role is both: the REST service's rendered configuration and
	// a member of the route. G2 drains the route before it re-renders, and G4
	// writes the new member with the route's return, so the gateway never
	// admits a token without a role while the service would run it as another.
	role := b.DefaultRole != t.DefaultRole
	rest = stop || role || !slices.Equal(b.API.Schemas, t.API.Schemas) ||
		!slices.Equal(b.API.ExtraSearchPath, t.API.ExtraSearchPath) || b.API.MaxRows != t.API.MaxRows
	tenant = stop || b.PoolSize != t.PoolSize || b.MaxClients != t.MaxClients
	route = role || !slices.Equal(b.Aud, t.Aud) || !reflect.DeepEqual(b.Rate, t.Rate)
	return rest, tenant, route
}

// settingsParams decodes the operation's parameters, not strictly: the
// queue adds members of its own (a retry's job floor).
func (x *job) settingsParams() (settingsParams, error) {
	var p settingsParams
	if err := json.Unmarshal(x.op.Params, &p); err != nil {
		return p, final("internal", fmt.Errorf("settings parameters: %w", err))
	}
	return p, nil
}

// delta is settingsDelta for this operation. When the project's settings
// operation before this one ended failed, parts of it may be half applied
// and the two documents no longer say what the project runs: every part is
// then applied (each call adopts what is already as it should be), so the
// same command again finishes what the failed one left.
func (x *job) delta(ctx context.Context, p settingsParams) (rest, tenant, route bool, err error) {
	ops, err := x.r.st.ListOperations(ctx, x.op.Ref) // newest first
	if err != nil {
		return false, false, false, err
	}
	for _, o := range ops {
		if o.Kind != "settings" || o.ID >= x.op.ID {
			continue
		}
		if o.State == "failed" {
			return true, true, true, nil
		}
		break
	}
	rest, tenant, route = settingsDelta(p.Base, p.Target)
	return rest, tenant, route, nil
}

// sameSettings compares two documents as they are stored.
func sameSettings(a, b store.ProjectSettings) bool {
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}

// G1: the column takes the target; from here SpecFor carries it. A stored
// document that is neither the base nor the target was written by an
// operation accepted after this one failed: a retry then changes nothing.
func (x *job) storeSettings(ctx context.Context) error {
	p, err := x.settingsParams()
	if err != nil {
		return err
	}
	cur, err := x.r.st.GetSettings(ctx, x.op.Ref)
	if err != nil {
		return err
	}
	if !sameSettings(cur, p.Base) && !sameSettings(cur, p.Target) {
		return final("conflict", errors.New("the project's settings changed after this operation was accepted; submit the change again"))
	}
	return x.r.st.StoreSettings(ctx, x.op.ID, p.Target)
}

// routeStates is the agent's reading of the route file, asserted at use.
type routeStates interface {
	RouteState(ref string) (string, error)
}

// asleep reports whether the project's route is asleep (its REST container
// stopped by the idle stop). An agent that cannot tell, or a route file
// that cannot be read, is not asleep: the steps then ensure the container.
func (x *job) asleep() bool {
	rs, ok := x.r.ag.(routeStates)
	if !ok {
		return false
	}
	st, err := rs.RouteState(x.op.Ref)
	return err == nil && st == "asleep"
}

// setRoute writes the project's route in state from s and waits until the
// gateway serves it.
func (x *job) setRoute(ctx context.Context, s agent.Spec, state string) error {
	rt := x.r.ag.RouteFor(s, state)
	gen, err := x.r.ag.SetRoute(ctx, x.op.Ref, &rt)
	if err != nil {
		return err
	}
	return x.r.waitGateway(ctx, gen)
}

// G2: when the REST configuration or the stop changed, the route draining
// and EnsurePostgREST, which renders the new configuration and replaces the
// container, or stops it for a stopped project. Nothing otherwise — and
// nothing for a sleeping project whose stop did not change: it stays
// asleep, and its wake renders the stored configuration (the wake ensures
// from SpecFor).
func (x *job) settingsREST(ctx context.Context) error {
	p, err := x.settingsParams()
	if err != nil {
		return err
	}
	if rest, _, _, err := x.delta(ctx, p); err != nil || !rest || p.Base.Stopped == p.Target.Stopped && x.asleep() {
		return err
	}
	s, err := x.current(ctx)
	if err != nil {
		return err
	}
	if err := x.setRoute(ctx, s, "draining"); err != nil {
		return err
	}
	return x.r.ag.EnsurePostgREST(ctx, s)
}

// G3: when the pooler's part or the stop changed, the tenant registered
// again (a changed row is an update, which cuts the project's pooled
// sessions) or, for a stopped project, removed. A node without a pooler
// label, or an agent without the capability, has nothing to do.
func (x *job) settingsTenant(ctx context.Context) error {
	p, err := x.settingsParams()
	if err != nil {
		return err
	}
	if _, tenant, _, err := x.delta(ctx, p); err != nil || !tenant {
		return err
	}
	// Without a pooler label the agent's call does nothing: neither it nor the
	// specification it would take is made.
	if x.r.cfg.PoolerLabel == "" {
		x.r.log.Info("settings: no pooler tenant on this node; step G3 does nothing", "op", x.op.ID, "ref", x.op.Ref)
		return nil
	}
	s, err := x.current(ctx)
	if err != nil {
		return err
	}
	// A project without a manager password (placed before the node had its
	// pooler, not restarted since) has no tenant until its next restart.
	if !hasTenant(s) {
		return nil
	}
	return x.r.ag.RegisterPoolerTenant(ctx, s)
}

// G4: when G2 drained the route or the route's own members changed, the
// route from the store: stopped for a stopped project; asleep, with its
// new members, for a sleeping one (no container is started); otherwise
// PostgREST ensured (an adoption when it runs as rendered) and the route
// active after the end-to-end probe.
func (x *job) settingsRoute(ctx context.Context) error {
	p, err := x.settingsParams()
	if err != nil {
		return err
	}
	rest, _, route, err := x.delta(ctx, p)
	if err != nil || !rest && !route {
		return err
	}
	s, err := x.current(ctx)
	if err != nil {
		return err
	}
	switch {
	case s.Stopped:
		if err := x.setRoute(ctx, s, "stopped"); err != nil {
			return err
		}
		if err := x.stopRuntime(ctx, s); err != nil {
			return err
		}
		return x.stopAuth(ctx, s)
	case x.asleep(): // G2 left it asleep
		if !route {
			return nil
		}
		return x.setRoute(ctx, s, "asleep")
	}
	// G2 ensured PostgREST when it ran; otherwise it is ensured here, an
	// adoption of the running container.
	if !rest {
		if err := x.r.ag.EnsurePostgREST(ctx, s); err != nil {
			return err
		}
	}
	if p.Base.Stopped && !p.Target.Stopped {
		if err := x.startRuntime(ctx, s); err != nil {
			return err
		}
		if err := x.startAuth(ctx, s); err != nil {
			return err
		}
	}
	return x.expose(ctx, s)
}

// submitSettings queues the operation for params {"base","target"}: refused
// with store.ErrConflict unless the project is active with no open
// operation and its stored document is still base.
func (r *Runner) submitSettings(ctx context.Context, ref string, params json.RawMessage) (int64, error) {
	var p settingsParams
	if err := strictJSON(params, &p); err != nil {
		return 0, fmt.Errorf("settings parameters: %w", err)
	}
	return r.st.SubmitSettings(ctx, ref, p.Base, p.Target)
}

// hasTenant: a stopped project's step is a removal, which needs no
// password; any other needs the project's manager password.
func hasTenant(s agent.Spec) bool { return s.Stopped || s.Secrets.PoolerPassword != "" }
