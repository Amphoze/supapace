package agent

import (
	"context"
	"fmt"
	"strconv"

	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// Figures of the members that the specification does not carry.
const (
	// rtBytesPerS: bytes a second over a project's sockets together, each
	// way: the largest message Realtime accepts (3,000 KiB, the tenant's
	// payload limit) in one second.
	rtBytesPerS = 3000 << 10
	fnInFlight  = 64 // a project's function requests in flight
)

// routeSvc fills r's service members from s: a nil member of s leaves the
// route's absent. Called by RouteFor, so every rewrite of an entry carries
// them.
func (a *Agent) routeSvc(s Spec, r *routes.Project) {
	if st := s.Storage; st != nil {
		state := "active"
		if st.ReadOnly {
			state = "read_only"
		}
		r.Storage = &routes.StorageRoute{State: state, SignKID: st.SignKID, BodyMB: st.FileSizeLimitMB, Resumable: svccfg.ResumableMax}
	}
	if rt := s.Realtime; rt != nil {
		r.Realtime = &routes.RealtimeRoute{Sockets: rt.MaxSockets, BytesPerS: rtBytesPerS}
	}
	if fs := s.Functions; fs != nil {
		fns := make(map[string]routes.Fn, len(fs.Fns))
		for _, f := range fs.Fns {
			fns[f.Slug] = routes.Fn{VerifyJWT: f.VerifyJWT}
		}
		state := "active"
		if fs.Asleep {
			state = "asleep"
		}
		r.Functions = &routes.FunctionsRoute{State: state, Addr: runtimeURL(a, s.SubnetIndex), EnvGen: fs.EnvGen,
			InFlight: fnInFlight, Fns: fns}
	}
	if s.Auth != nil {
		r.Auth = &routes.AuthRoute{Addr: svccfg.AuthUpstream(a.cfg, s.SubnetIndex)}
	}
}

func runtimeURL(a *Agent, subnetIndex int) string {
	return "http://" + svccfg.RuntimeAddr(a.cfg, subnetIndex).String() + ":" + strconv.Itoa(svccfg.RuntimePort)
}

// checkSvcRoute refuses a functions or an Auth member that points anywhere
// but the runtime's and the Auth server's address of the slice whose
// PostgREST the entry names (checkRoute has proven that address a platform
// one).
func (a *Agent) checkSvcRoute(ref string, r routes.Project) error {
	if r.Functions == nil && r.Auth == nil {
		return nil
	}
	for i := range a.cfg.Slices() {
		if r.Rest == "http://"+a.cfg.PlatformAddr(i).String()+":3000" {
			if r.Functions != nil && r.Functions.Addr != runtimeURL(a, i) {
				return fmt.Errorf("agent: route %s: functions %q is not the slice's runtime %s", ref, r.Functions.Addr, runtimeURL(a, i))
			}
			if r.Auth != nil && r.Auth.Addr != svccfg.AuthUpstream(a.cfg, i) {
				return fmt.Errorf("agent: route %s: auth %q is not the slice's Auth server %s", ref, r.Auth.Addr, svccfg.AuthUpstream(a.cfg, i))
			}
			return nil
		}
	}
	return fmt.Errorf("agent: route %s: no slice for %q", ref, r.Rest)
}

// svcUpstreams sets the node's Storage and Realtime upstreams of f while an
// entry has the member, and clears each otherwise.
func (a *Agent) svcUpstreams(f *routes.File) {
	f.Storage, f.Realtime = "", ""
	ad := svccfg.Static(a.cfg)
	for _, p := range f.Projects {
		if p.Storage != nil && ad.Storage.IsValid() {
			f.Storage = "http://" + ad.Storage.String() + ":" + strconv.Itoa(svccfg.StoragePort)
		}
		if p.Realtime != nil && ad.Realtime.IsValid() {
			f.Realtime = "http://" + ad.Realtime.String() + ":" + strconv.Itoa(svccfg.RealtimePort)
		}
	}
}

// ReplaceRoute is SetRoute for a writer that is not an operation's step: it
// writes r as ref's entry only while ref has an entry that is not draining
// and whose state is r's, so it never undoes a drain, a removal or a stop,
// and never changes a project's own state: only an operation does. ok is
// false, and nothing is written, otherwise. Every check of SetRoute applies, and
// with a key source the entry's keys are the source's, as SetRoute's are.
func (a *Agent) ReplaceRoute(ctx context.Context, ref string, r routes.Project) (gen int64, ok bool, err error) {
	if err := checkRef(ref); err != nil {
		return 0, false, err
	}
	if err := a.checkAudRate(ref, r); err != nil {
		return 0, false, err
	}
	if r.State == "active" {
		if err := a.checkUpstream(ctx, ref, r.Rest); err != nil {
			return 0, false, err
		}
	}
	routeMu.Lock()
	defer routeMu.Unlock()
	if r.State == "active" && a.ContainmentFailed() {
		return 0, false, refuse(nil, "route %s not activated: node is containment_failed", ref)
	}
	f, err := a.readRoutes()
	if err != nil {
		return 0, false, err
	}
	if cur, ok := f.Projects[ref]; !ok || cur.State == "draining" || cur.State != r.State {
		return 0, false, nil
	}
	if err := a.sourceKeys(ctx, ref, &r); err != nil {
		return 0, false, err
	}
	if err := a.checkRoute(f, ref, r); err != nil {
		return 0, false, err
	}
	f.Projects[ref] = r
	gen, err = a.writeRoutes(f)
	return gen, err == nil, err
}
