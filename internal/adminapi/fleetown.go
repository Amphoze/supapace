package adminapi

import (
	"context"
	"net/http"
	"regexp"

	"github.com/Amphoze/supapace/internal/pgsock"
)

// FleetOwnOps is what the routes a coordinator uses to learn a node's own
// state need of the daemon. An Ops without it answers them 404.
type FleetOwnOps interface {
	// FleetSelf is what the node is and what it can still take. ErrNotInFleet
	// when the node is in no fleet.
	FleetSelf(ctx context.Context) (FleetSelf, error)
	// FleetPending is every token the node signed and the coordinator has not
	// yet published, in the order they must be published.
	FleetPending(ctx context.Context) ([]FleetPendingToken, error)
	// FleetPublished reads the keys now and answers each one's state. A token
	// of this node whose object a read finds valid is recorded as published;
	// no other answer records anything.
	FleetPublished(ctx context.Context, keys []string) ([]FleetKeyState, error)
}

// FleetSelf is the self route's answer.
type FleetSelf struct {
	Node      string            `json:"node"`
	Fleet     string            `json:"fleet"`
	Image     string            `json:"image"`
	Arch      string            `json:"arch"`
	Schema    int               `json:"schema"`
	Services  FleetServices     `json:"services"`
	Admission FleetAdmissionOut `json:"admission"`
}

// FleetServices are the services the node offers a project; Issuer is the
// dashboard's sign-in issuer, empty while none is set.
type FleetServices struct {
	Realtime  bool   `json:"realtime"`
	Functions bool   `json:"functions"`
	Pooler    bool   `json:"pooler"`
	MCP       bool   `json:"mcp"`
	Issuer    string `json:"issuer"`
}

// FleetAdmissionOut is the node's admission headroom.
type FleetAdmissionOut struct {
	MemAllocMB int64 `json:"mem_alloc_mb"`
	MemUsedMB  int64 `json:"mem_used_mb"`
	PidsAlloc  int64 `json:"pids_alloc"`
	PidsUsed   int64 `json:"pids_used"`
	ConnAlloc  int64 `json:"conn_alloc"`
	ConnUsed   int64 `json:"conn_used"`
	FreeSlices int64 `json:"free_slices"`
}

// FleetPendingToken is one signed object waiting to be published: Key is
// where it belongs in the ledger, Hash (hex SHA-256) and Body (base64 in
// JSON) are its bytes.
type FleetPendingToken struct {
	Ref   string `json:"ref"`
	Epoch int64  `json:"epoch"`
	Kind  string `json:"kind"`
	Key   string `json:"key"`
	Hash  string `json:"hash"`
	Body  []byte `json:"body"`
}

// FleetKeyState is the node's reading of one ledger key: valid, invalid,
// absent or unknown, and why when it is not valid.
type FleetKeyState struct {
	Key    string `json:"key"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// maxPublishedKeys bounds one published call.
const maxPublishedKeys = 64

// A ledger key's forms: a project's object at an epoch, a node's enrolment,
// a node's loss declaration.
var ledgerKeyRE = regexp.MustCompile(`^(owners/[a-z0-9]{20}/[1-9][0-9]{0,15}\.(claim|release|tomb)|nodes/[a-z0-9][a-z0-9-]{0,62}\.enrol|lost/[a-z0-9][a-z0-9-]{0,62}\.lost)$`)

func (a *api) routeFleetOwn(m *http.ServeMux) {
	m.HandleFunc("GET /v1/fleet/self", read(a.fleetSelf))
	m.HandleFunc("GET /v1/fleet/pending", read(a.fleetPending))
	m.HandleFunc("POST /v1/fleet/published", read(a.fleetPublished))
}

func (a *api) fleetOwnOps() (FleetOwnOps, error) {
	f, ok := a.ops.(FleetOwnOps)
	if !ok {
		return nil, notFound("no such route")
	}
	return f, nil
}

func (a *api) fleetSelf(r *http.Request) (any, error) {
	f, err := a.fleetOwnOps()
	if err != nil {
		return nil, err
	}
	s, err := f.FleetSelf(r.Context())
	if err != nil {
		return nil, notInFleet(err)
	}
	s.Node, s.Fleet = pgsock.Sanitize(s.Node, maxName), pgsock.Sanitize(s.Fleet, maxName)
	s.Image, s.Arch = pgsock.Sanitize(s.Image, maxName*2), pgsock.Sanitize(s.Arch, maxName)
	s.Services.Issuer = pgsock.Sanitize(s.Services.Issuer, maxIssuerURL)
	return s, nil
}

func (a *api) fleetPending(r *http.Request) (any, error) {
	f, err := a.fleetOwnOps()
	if err != nil {
		return nil, err
	}
	ts, err := f.FleetPending(r.Context())
	if err != nil {
		return nil, notInFleet(err)
	}
	if ts == nil {
		ts = []FleetPendingToken{}
	}
	return struct {
		Tokens []FleetPendingToken `json:"tokens"`
	}{ts}, nil
}

func (a *api) fleetPublished(r *http.Request) (any, error) {
	f, err := a.fleetOwnOps()
	if err != nil {
		return nil, err
	}
	var b struct {
		Keys []string `json:"keys"`
	}
	if err := decode(r, &b); err != nil {
		return nil, err
	}
	if len(b.Keys) > maxPublishedKeys {
		return nil, badRequest("at most %d keys", maxPublishedKeys)
	}
	for _, k := range b.Keys {
		if !ledgerKeyRE.MatchString(k) {
			return nil, badRequest("%.64q is not a ledger key", k)
		}
	}
	rows, err := f.FleetPublished(r.Context(), b.Keys)
	if err != nil {
		return nil, notInFleet(err)
	}
	out := struct {
		Read []FleetKeyState `json:"read"`
	}{[]FleetKeyState{}}
	for _, s := range rows {
		s.Key, s.State, s.Reason = pgsock.Sanitize(s.Key, maxDetail), pgsock.Sanitize(s.State, maxName), pgsock.Sanitize(s.Reason, maxDetail)
		out.Read = append(out.Read, s)
	}
	return out, nil
}
