package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/nft"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/secrets"
)

const (
	resolveEvery = 60 * time.Second // a round: load the declaration, resolve, install
	installMax   = 50 * time.Second // an install's bound: a lock held elsewhere costs one round, not the loop
	savedLogMin  = time.Minute      // an unreadable saved set is logged at most this often
)

// resolver keeps the egress set of the tables at the union of the addresses
// of the declared endpoint, of the fleet's ledger endpoint (fleet.json), and
// of the endpoints added for a while (with): an endpoint that leaves the list
// leaves the set at the next round. The answer comes from DNS: only what the
// resolution returned, every address checked, is ever installed. When the
// declared endpoint fails to resolve, nothing is installed and the last set
// stays; when another endpoint fails, it keeps the addresses it had and the
// declared endpoint's are refreshed all the same: backups never wait on the
// ledger's name. The set the tables hold is the addresses file, read at each
// use; a set that cannot be read is unknown, never empty. What is handed to
// the job runner is the declared endpoint's part of it: the saved addresses
// that endpoint resolved to at the last round whose set was installed.
type resolver struct {
	cfg   nodecfg.Config
	paths nodecfg.Paths
	kek   secrets.KEK

	// onChange is called from the loop with the saved set whenever it differs
	// from the one last handed out (after this loop's install or another
	// process's); a set never handed out differs from every set. Never with
	// a set that could not be read.
	onChange func([]netip.AddrPort)

	// seams; tests substitute their own
	load      func(nodecfg.Paths, secrets.KEK) (offsite.Declaration, offsite.State, error)
	resolve   func(context.Context, offsite.Declaration, nodecfg.Config) ([]netip.AddrPort, error)
	loadFleet func(nodecfg.Paths) (offsite.FleetMember, bool, error)
	resolveAt func(context.Context, string, nodecfg.Config) ([]netip.AddrPort, error)
	check     func(nodecfg.Config, []netip.AddrPort) error
	saved     func(nodecfg.Paths) ([]netip.AddrPort, error)
	install   func(context.Context, nodecfg.Paths, nodecfg.Config, []netip.AddrPort) error
	ticks     <-chan time.Time // nil: a ticker of resolveEvery
	// kick asks the loop for a round now: the loop closes the channel it is
	// sent once that round has ended.
	kick chan chan struct{}

	// mu guards parts and extra, which the loop and the handlers share.
	mu       sync.Mutex
	parts    map[string][]netip.AddrPort // endpoint → its addresses in the set last installed (or found equal); nil before
	declared string                      // the declared endpoint of that set; "" undeclared
	extra    map[string]int              // endpoints added for a while → holders

	// the loop's own state
	checked   bool // the saved set found at start passed the checks, or a set was installed since
	handedAny bool
	handed    []netip.AddrPort
	savedLog  time.Time
}

func newResolver(cfg nodecfg.Config, paths nodecfg.Paths, kek secrets.KEK) *resolver {
	return &resolver{cfg: cfg, paths: paths, kek: kek,
		onChange: func([]netip.AddrPort) {},
		load:     offsite.Load, resolve: offsite.Resolve, loadFleet: offsite.LoadFleetMember, resolveAt: offsite.ResolveEndpoint,
		check: offsite.CheckAddrs,
		saved: nft.SavedSet, install: nft.InstallSet, kick: make(chan chan struct{})}
}

// current returns the declaration, its state and the saved set — the set the
// tables hold, read at this call. A set that cannot be read (a refused file, a
// lock not obtained within nft's bound) is an error and no set: the caller
// keeps the set it has.
func (r *resolver) current() (offsite.Declaration, offsite.State, []netip.AddrPort, error) {
	d, st, err := r.load(r.paths, r.kek)
	if err != nil {
		return offsite.Declaration{}, "", nil, err
	}
	set, err := r.saved(r.paths)
	if err != nil {
		return offsite.Declaration{}, "", nil, err
	}
	return d, st, r.part(set), nil
}

// part is the declared endpoint's part of set: the addresses of set that
// endpoint resolved to in the set last installed. A node with no other
// endpoint (no fleet, nothing added) hands the whole set, as before a fleet;
// a node in a fleet before any set was installed hands nothing: what it holds
// may be another endpoint's.
func (r *resolver) part(set []netip.AddrPort) []netip.AddrPort {
	r.mu.Lock()
	parts, declared, others := r.parts, r.declared, len(r.extra) > 0
	r.mu.Unlock()
	for e := range parts {
		others = others || e != declared
	}
	if parts == nil && !others {
		_, in, err := r.loadFleet(r.paths)
		others = err != nil || in
	}
	out := []netip.AddrPort{}
	for _, a := range set {
		if !others || slices.Contains(parts[declared], a) {
			out = append(out, a)
		}
	}
	return out
}

// addrsOf is the addresses of the saved set that endpoint resolved to in the
// set last installed: what a job that talks to endpoint is handed. A set that cannot be read is an error.
func (r *resolver) addrsOf(endpoint string) ([]netip.AddrPort, error) {
	set, err := r.saved(r.paths)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []netip.AddrPort{}
	for _, a := range set {
		if slices.Contains(r.parts[endpoint], a) {
			out = append(out, a)
		}
	}
	return out, nil
}

// with adds endpoint to the set until release is called, and asks for a
// round each time; it returns once the round that added it has ended (ctx
// may end the wait). What is installed is checked as every set is: an
// endpoint that does not resolve, or resolves into the node's own blocks,
// keeps the set as it was, and the caller's job cannot reach it.
func (r *resolver) with(ctx context.Context, endpoint string) (release func()) {
	r.mu.Lock()
	if r.extra == nil {
		r.extra = map[string]int{}
	}
	r.extra[endpoint]++
	r.mu.Unlock()
	r.roundNow(ctx)
	return func() {
		r.mu.Lock()
		if r.extra[endpoint]--; r.extra[endpoint] <= 0 {
			delete(r.extra, endpoint)
		}
		r.mu.Unlock()
		r.roundNow(context.WithoutCancel(ctx))
	}
}

// roundNow asks the loop for a round and waits for it within installMax.
func (r *resolver) roundNow(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, installMax+5*time.Second)
	defer cancel()
	done := make(chan struct{})
	select {
	case r.kick <- done:
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// run runs a round at once, then every resolveEvery and whenever one is asked
// for (kick), until ctx ends.
func (r *resolver) run(ctx context.Context) {
	ticks := r.ticks
	if ticks == nil {
		t := time.NewTicker(resolveEvery)
		defer t.Stop()
		ticks = t.C
	}
	var asked chan struct{}
	for {
		r.round(ctx)
		if asked != nil {
			close(asked)
		}
		asked = nil
		select {
		case <-ctx.Done():
			return
		case <-ticks:
		case asked = <-r.kick:
		}
	}
}

// round installs the set the endpoint resolves to when it differs from the
// saved one (the empty set when undeclared), then hands the saved set out
// when it changed. A failed load of the declaration or a failed or refused
// resolve installs nothing: the last set stays.
func (r *resolver) round(ctx context.Context) {
	want, parts, declared, ok := r.want(ctx)
	saved, serr := r.saved(r.paths)
	force := serr != nil // the install is what repairs a refused file
	refused := false
	if serr == nil && !r.checked {
		// The set found at start may predate init or a bridge: an element
		// the checks refuse (an unreadable interface list included) drops it.
		if err := r.check(r.cfg, saved); err != nil {
			slog.Error("offsite: the saved address set is refused; installing the empty set", "err", clean(err))
			force, refused = true, true
			if !ok {
				want, parts, declared, ok = nil, nil, "", true
			}
		} else {
			r.checked = true
		}
	}
	if ok && !force && slices.Equal(want, saved) {
		r.commit(parts, declared)
	} else if ok {
		ictx, cancel := context.WithTimeout(ctx, installMax)
		err := r.install(ictx, r.paths, r.cfg, want)
		cancel()
		switch {
		case err == nil:
			r.checked = true
			r.commit(parts, declared)
		case errors.Is(err, nft.ErrUnverified):
			slog.Error("offsite: the address set could not be loaded; the previous one stays", "err", clean(err))
		case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
			slog.Warn("offsite: the ruleset lock was not obtained; trying again next round", "err", clean(err))
		default:
			slog.Error("offsite: installing the address set", "err", clean(err))
		}
		saved, serr = r.saved(r.paths)
	}
	if serr != nil {
		if time.Since(r.savedLog) >= savedLogMin {
			r.savedLog = time.Now()
			slog.Error("offsite: the saved address set cannot be read; nothing handed out", "err", clean(serr))
		}
		return
	}
	if refused && !r.checked {
		return // the refused set is still the saved one: never handed out
	}
	saved = r.part(saved)
	if !r.handedAny || !slices.Equal(saved, r.handed) {
		r.handedAny, r.handed = true, slices.Clone(saved)
		r.onChange(saved)
	}
}

// commit records whose addresses the set just installed (or found equal)
// holds: what part and addrsOf answer from until the next one.
func (r *resolver) commit(parts map[string][]netip.AddrPort, declared string) {
	r.mu.Lock()
	r.parts, r.declared = parts, declared
	r.mu.Unlock()
}

// want is the set asked for: the union of the declared endpoint's checked
// addresses (none when undeclared), the ledger's when the node is in a fleet,
// and those of the endpoints added for a while, with each endpoint's part.
// ok is false when nothing is to be installed: a file could not be read or
// the declared endpoint did not resolve. Another endpoint that does not
// resolve keeps the addresses it has in the set last installed (none if it
// has none).
func (r *resolver) want(ctx context.Context) (set []netip.AddrPort, parts map[string][]netip.AddrPort, declared string, ok bool) {
	d, st, err := r.load(r.paths, r.kek)
	if err != nil {
		slog.Error("offsite: loading the declaration; the address set stays", "err", clean(err))
		return nil, nil, "", false
	}
	parts = map[string][]netip.AddrPort{}
	if st != offsite.StateUndeclared {
		declared = d.Endpoint
		if parts[d.Endpoint], err = r.resolve(ctx, d, r.cfg); err != nil {
			slog.Warn("offsite: resolving the endpoint; the address set stays", "err", clean(err))
			return nil, nil, "", false
		}
	}
	var others []string
	m, in, err := r.loadFleet(r.paths)
	if err != nil {
		slog.Error("fleet: loading the fleet membership; the address set stays", "err", clean(err))
		return nil, nil, "", false
	}
	if in {
		others = append(others, m.Ledger.Endpoint)
	}
	r.mu.Lock()
	for e := range r.extra {
		others = append(others, e)
	}
	last := r.parts
	r.mu.Unlock()
	for _, e := range others {
		if _, done := parts[e]; done {
			continue
		}
		p, err := r.resolveAt(ctx, e, r.cfg)
		if err != nil {
			slog.Warn("fleet: resolving an endpoint; its last addresses stay", "endpoint", e, "err", clean(err))
			p = slices.Clone(last[e])
		}
		parts[e] = p
	}
	for _, p := range parts {
		for _, a := range p {
			if !slices.Contains(set, a) {
				set = append(set, a)
			}
		}
	}
	slices.SortFunc(set, netip.AddrPort.Compare)
	return set, parts, declared, true
}
