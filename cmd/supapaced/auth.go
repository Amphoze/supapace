package main

// The daemon's part of the projects' Auth servers outside an operation: the
// re-application of the settings in force (a service-key rotation's last
// step, and the round's for a change of the node's mailer or one a stopped
// daemon left), and the round's upkeep of the servers. Each capability is
// asserted at use: a worker or an agent without it runs no Auth.

import (
	"context"
	"errors"
	"log/slog"
	"slices"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/store"
)

// authRunner is the worker's part (*saga.Runner).
type authRunner interface {
	ReapplyAuth(ctx context.Context, ref string) (string, error)
	ReapplyAuthAll(ctx context.Context) (int, error)
}

// authRoundAgent is the agent's upkeep of the Auth servers (agent.RoundAuth):
// the server of each specification with Auth that is not stopped runs and
// answers, a held one is left as it is, every other server is removed.
type authRoundAgent interface {
	RoundAuth(ctx context.Context, specs []agent.Spec) error
	AuthServers(ctx context.Context) (refs []string, err error)
}

// authStep is a rotation's Auth step for ref: nil when the project has no
// Auth, or this daemon runs none.
func (d *daemon) authStep(ctx context.Context, ref string) func(context.Context, string) (string, error) {
	r, ok := d.rn.(authRunner)
	if !ok {
		return nil
	}
	if set, err := d.st.GetSettings(ctx, ref); err == nil && set.Services.Auth == nil {
		return nil
	}
	return r.ReapplyAuth // also when the settings could not be read: the step then says so
}

// roundAuth runs in the round after the gateway, never while containment
// has failed (the caller returns before). First every project's Auth server
// is brought to the settings in force when they are not the ones it runs
// with (saga's ReapplyAuth: under the project's lock, never beside an
// operation). Then the agent's round, once for each live project that has
// anything to check — Auth in its stored settings, or an Auth container on
// the node — in turn, under that project's lock taken without waiting, with
// the project's operations and specification read under it and every other
// project that is live at that call held (the live projects are read again
// before each call; a list that cannot be read makes no call): the server
// of a live project with Auth that is not
// stopped is kept, every other one — of a stopped, deleted or switched-off
// project — is removed. A project with neither is not locked and gets no
// round: the lock of a project without Auth is left to who needs it (a
// service-key rotation's steps take it without waiting long). A project whose
// lock is taken, that has an open operation, or
// whose specification cannot be read is held as it is, neither started nor
// removed: an operation's steps own it (an enable has started it before the
// settings say so, a disable has removed it while they still do), and
// nothing is removed on a partial view. Read under the lock, a
// specification cannot be one an operation that started meanwhile has made
// stale: the agent never renders a server's file from it, starts a server a
// disable removed, or removes one an enable started. A server started three
// times in a row raises one alert.
func (d *daemon) roundAuth(ctx context.Context) {
	r, ok := d.rn.(authRunner)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, d.budget)
	defer cancel()
	if n, err := r.ReapplyAuthAll(ctx); err != nil {
		slog.Warn("Auth round: settings not applied; tried again next round", "applied", n, "err", clean(err))
	} else if n > 0 {
		slog.Info("Auth round: settings in force applied", "projects", n)
	}
	ra, ok := d.ag.(authRoundAgent)
	if !ok {
		return
	}
	// liveRefs is read again before each call of the agent: the agent removes
	// the server of every project a call does not name, so a project that
	// became live while the round worked (created, and its Auth enabled, during
	// a round that starts many servers) must be named — held — in the calls
	// that follow.
	liveRefs := func() ([]string, error) {
		ps, err := d.st.ListProjects(ctx)
		if err != nil {
			return nil, err
		}
		var live []string
		for _, p := range ps {
			if p.UID != nil && p.SubnetIndex != nil && slices.Contains([]string{"provisioning", "active", "restarting", "restoring"}, p.State) {
				live = append(live, p.Ref)
			}
		}
		slices.Sort(live)
		return live, nil
	}
	live, err := liveRefs()
	if err != nil {
		slog.Warn("Auth round: listing projects; skipped", "err", clean(err))
		return
	}
	// Read with no lock, to choose whose lock to take: a project that gains
	// Auth or a server after this is the next round's, and an operation's
	// meanwhile — it gets no call of its own in this round, and is named,
	// held, in every call made once it is live, so its server is no stray.
	// A settings read that fails is taken as work: under the lock the
	// project is then held.
	servers, err := ra.AuthServers(ctx)
	if err != nil {
		slog.Warn("Auth round: listing the servers; skipped", "err", clean(err))
		return
	}
	var work []string
	for _, ref := range live {
		if set, err := d.st.GetSettings(ctx, ref); err != nil || set.Services.Auth != nil || slices.Contains(servers, ref) {
			work = append(work, ref)
		}
	}
	heldSpec := func(ref string) agent.Spec {
		held := agent.Spec{Ref: ref}
		held.Auth = &agent.AuthSpec{Held: true}
		return held
	}
	var errs []error
	round := func(own string) {
		now, err := liveRefs()
		if err != nil {
			errs = append(errs, err) // no call: nothing is removed on a list that was not read
			return
		}
		specs := make([]agent.Spec, 0, len(now)+1)
		for _, ref := range now {
			if ref != own {
				specs = append(specs, heldSpec(ref))
			}
		}
		if own != "" {
			unlock, ok := d.authSpecLocked(ctx, own, &specs)
			if !ok {
				specs = append(specs, heldSpec(own))
			}
			defer unlock()
		}
		err = ra.RoundAuth(ctx, specs)
		if j, ok := err.(interface{ Unwrap() []error }); ok {
			errs = append(errs, j.Unwrap()...)
		} else if err != nil {
			errs = append(errs, err)
		}
	}
	if len(work) == 0 && len(servers) > 0 {
		round("") // servers of projects no longer live alone: every live project held, no lock
	}
	for _, ref := range work {
		if ctx.Err() != nil {
			break
		}
		round(ref)
	}
	for _, e := range errs {
		var af *agent.AuthFailing
		if errors.As(e, &af) {
			if ar, ok := d.st.(alertRaiser); ok {
				if aerr := ar.RaiseAlert(ctx, af.Ref, "auth-server-failing", "warn", nil); aerr != nil {
					slog.Warn("Auth round: alert", "ref", af.Ref, "err", clean(aerr))
				}
			}
			slog.Warn("Auth server ends after each start", "ref", af.Ref)
			continue
		}
		slog.Warn("Auth round", "err", clean(e))
	}
}

// authSpecLocked takes ref's lock without waiting and, under it, appends
// ref's specification to specs when ref has Auth and no operation is open;
// ok is false when the lock is taken elsewhere, an operation is open or a
// read fails (the caller then holds ref). unlock is always safe to call.
func (d *daemon) authSpecLocked(ctx context.Context, ref string, specs *[]agent.Spec) (unlock func(), ok bool) {
	unlock, held, locked, err := d.st.TryLockRefChecked(ctx, ref)
	if err != nil || !locked {
		if err != nil {
			slog.Warn("Auth round: a project's lock; its server is left as it is", "ref", ref, "err", clean(err))
		}
		return func() {}, false
	}
	ops, err := d.st.ListOperations(ctx, ref)
	if err != nil || slices.ContainsFunc(ops, func(o store.Operation) bool {
		return slices.Contains([]string{"pending", "running", "waiting_job", "aborting"}, o.State)
	}) {
		return unlock, false
	}
	s, err := d.rn.SpecFor(ctx, ref)
	if err == nil {
		err = held(ctx) // the lock's connection died: an operation may own the project now
	}
	if err != nil {
		slog.Warn("Auth round: a project's specification; its server is left as it is", "ref", ref, "err", clean(err))
		return unlock, false
	}
	if s.Auth != nil {
		*specs = append(*specs, s)
	}
	return unlock, true
}
