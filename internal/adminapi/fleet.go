package adminapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/pgsock"
)

// FleetOps is what the fleet routes need of the daemon. An Ops without it
// answers them 404.
type FleetOps interface {
	// FleetIdentity is the node's enrolment request and the state of its
	// enrolment in the ledger (valid, invalid, absent or unknown). ErrNotInFleet
	// when the node is in no fleet.
	FleetIdentity(ctx context.Context) (FleetIdentity, error)
	// FleetProbe runs the node's ledger checks: the ledger-read credential
	// reads the ledger and is refused a write there, and each of the node's
	// write credentials is refused a write at the ledger and at the location
	// of every peer given. A peer whose enrolment is not one the fleet's root
	// signed for another node is refused (ErrPeerRefused) before any check
	// runs: a node probes only where its root says another node is.
	FleetProbe(ctx context.Context, peers []FleetPeer) ([]jobio.ProbeRow, error)
}

// ErrNotInFleet: the node has no fleet membership.
var ErrNotInFleet = errors.New("this node is in no fleet: run supapaced fleet init")

// ErrPeerRefused: a peer given to the probe is not another node of this
// node's fleet as its root enrolled it.
var ErrPeerRefused = errors.New("a peer is not another node enrolled by this fleet's root")

// FleetPeer is another node to probe: its enrolment, the object's bytes as
// the root signed them, names the location (endpoint, bucket, prefix); the
// region, the addressing and the CA bundle, which an enrolment does not
// carry, come beside it.
type FleetPeer struct {
	Enrolment []byte `json:"enrolment"`
	Region    string `json:"region"`
	PathStyle bool   `json:"path_style"`
	CAPEM     string `json:"ca_pem"`
}

func (p FleetPeer) check() error {
	switch {
	case len(p.Enrolment) == 0 || len(p.Enrolment) > fleet.MaxObject:
		return badRequest("a peer's enrolment is 1 to %d bytes", fleet.MaxObject)
	case p.Region == "" || len(p.Region) > 64 || strings.ContainsAny(p.Region, " \n\t"):
		return badRequest("a peer's region is not admitted")
	case len(p.CAPEM) > 64<<10:
		return badRequest("a peer's CA bundle is over 64 KiB")
	}
	return nil
}

// FleetIdentity is the identity route's answer.
type FleetIdentity struct {
	Request fleet.Request `json:"request"`
	// Location is the node's projects location as a peer's write probe needs
	// it: the request's endpoint, bucket and prefix, with the region, the
	// addressing and the CA bundle. No secret.
	Location  FleetLocation `json:"location"`
	Enrolment string        `json:"enrolment"`        // valid, invalid, absent or unknown
	Reason    string        `json:"reason,omitempty"` // of invalid or unknown
}

// FleetLocation is a node's projects location, as its identity answers it.
type FleetLocation struct {
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region"`
	PathStyle bool   `json:"path_style"`
	CAPEM     string `json:"ca_pem"`
	Bucket    string `json:"bucket"`
	Prefix    string `json:"prefix"`
}

const maxPeers = 16

type fleetProbeBody struct {
	Peers []FleetPeer `json:"peers"`
}

type fleetProbeJSON struct {
	OK   bool             `json:"ok"`
	Rows []jobio.ProbeRow `json:"rows"`
}

func (a *api) routeFleet(m *http.ServeMux) {
	m.HandleFunc("GET /v1/fleet/identity", read(a.fleetIdentity))
	m.HandleFunc("POST /v1/fleet/probe", read(a.fleetProbe))
}

func (a *api) fleetOps() (FleetOps, error) {
	f, ok := a.ops.(FleetOps)
	if !ok {
		return nil, notFound("no such route")
	}
	return f, nil
}

// ErrNodeLost: this node stores its own valid loss declaration. It starts
// nothing: a restart, a restore or a create asked of it is refused.
var ErrNodeLost = fleet.ErrNodeLost

// notLost is the one check of every request that queues or starts work for a
// project: on a node that stores its own valid loss declaration it is refused
// as node_lost before anything is written; on one where that could not be
// read (fleet.ErrLostUnknown), as ledger_unreadable (503): try again.
func (a *api) notLost(h handler) handler {
	return func(r *http.Request) (any, error) {
		if l, ok := a.ops.(interface {
			NodeLost(context.Context) (bool, error)
		}); ok {
			if lost, err := l.NodeLost(r.Context()); err != nil {
				return nil, fmt.Errorf("%w: %w", fleet.ErrLostUnknown, err)
			} else if lost {
				return nil, ErrNodeLost
			}
		}
		return h(r)
	}
}

func notInFleet(err error) error {
	if errors.Is(err, ErrNotInFleet) {
		return &apiError{http.StatusConflict, "not_in_fleet", ErrNotInFleet.Error()}
	}
	return err
}

func (a *api) fleetIdentity(r *http.Request) (any, error) {
	f, err := a.fleetOps()
	if err != nil {
		return nil, err
	}
	id, err := f.FleetIdentity(r.Context())
	if err != nil {
		return nil, notInFleet(err)
	}
	id.Reason = pgsock.Sanitize(id.Reason, maxDetail)
	return id, nil
}

func (a *api) fleetProbe(r *http.Request) (any, error) {
	f, err := a.fleetOps()
	if err != nil {
		return nil, err
	}
	var b fleetProbeBody
	if err := decode(r, &b); err != nil {
		return nil, err
	}
	if len(b.Peers) > maxPeers {
		return nil, badRequest("at most %d peers", maxPeers)
	}
	for _, p := range b.Peers {
		if err := p.check(); err != nil {
			return nil, err
		}
	}
	rows, err := f.FleetProbe(r.Context(), b.Peers)
	if errors.Is(err, ErrPeerRefused) {
		return nil, &apiError{http.StatusBadRequest, "peer_refused", pgsock.Sanitize(err.Error(), maxDetail)}
	}
	if err != nil {
		return nil, notInFleet(err)
	}
	out := fleetProbeJSON{OK: len(rows) > 0, Rows: []jobio.ProbeRow{}}
	for _, row := range rows {
		row.Name, row.Detail = pgsock.Sanitize(row.Name, maxName), pgsock.Sanitize(row.Detail, maxDetail)
		out.Rows = append(out.Rows, row)
		out.OK = out.OK && row.OK
	}
	return out, nil
}
