package main

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/store"
)

// fleetOwnStore is the part of the store the routes a coordinator reads a
// node's own state through use; the daemon's store has it.
type fleetOwnStore interface {
	PendingFleetTokens(context.Context) ([]store.FleetToken, error)
	MarkFleetTokenPublished(ctx context.Context, ref string, epoch int64, kind string) error
	FleetAdmission(ctx context.Context, node string) (store.FleetAdmission, error)
	GetDashboardIssuer(context.Context) (store.DashboardIssuer, error)
}

func (o ops) ownStore() (fleetOwnStore, error) {
	s, ok := o.d.st.(fleetOwnStore)
	if !ok {
		return nil, errors.New("the daemon's store does not hold fleet state")
	}
	return s, nil
}

// FleetSelf is the self route: the node's fleet name and image, the services
// it offers and its admission headroom.
func (o ops) FleetSelf(ctx context.Context) (adminapi.FleetSelf, error) {
	m, in, err := offsite.LoadFleetMember(o.d.p)
	if err != nil {
		return adminapi.FleetSelf{}, err
	}
	if !in {
		return adminapi.FleetSelf{}, adminapi.ErrNotInFleet
	}
	st, err := o.ownStore()
	if err != nil {
		return adminapi.FleetSelf{}, err
	}
	im, err := nodecfg.LockedImages()
	if err != nil {
		return adminapi.FleetSelf{}, err
	}
	_, digest, _ := strings.Cut(im.Postgres, "@")
	adm, err := st.FleetAdmission(ctx, o.d.cfg.NodeID)
	if err != nil {
		return adminapi.FleetSelf{}, err
	}
	var issuer string
	switch d, err := st.GetDashboardIssuer(ctx); {
	case err == nil:
		issuer = d.Issuer
	case !errors.Is(err, store.ErrNotFound):
		return adminapi.FleetSelf{}, err
	}
	_, rtErr := nodecfg.RealtimeImage()
	_, fnErr := nodecfg.EdgeRuntimeImage()
	return adminapi.FleetSelf{Node: m.Node, Fleet: m.Fleet, Image: digest, Arch: runtime.GOARCH, Schema: store.SchemaVersion(),
		Services: adminapi.FleetServices{Realtime: rtErr == nil, Functions: fnErr == nil, Pooler: o.d.cfg.PoolerLabel != "",
			MCP: o.d.cfg.DashboardMCP, Issuer: issuer},
		Admission: adminapi.FleetAdmissionOut{MemAllocMB: adm.MemAllocMB, MemUsedMB: adm.MemUsedMB, PidsAlloc: adm.PidsAlloc,
			PidsUsed: adm.PidsUsed, ConnAlloc: adm.ConnAlloc, ConnUsed: adm.ConnUsed, FreeSlices: adm.FreeSlices}}, nil
}

// pendingKey is the ledger key a pending token belongs at; false for a kind
// that is never published.
func pendingKey(t store.FleetToken) (string, bool) {
	switch ty := fleet.Type(t.Kind); ty {
	case fleet.TypeClaim, fleet.TypeRelease, fleet.TypeTomb:
		return fleet.ProjectKey(ty, t.Ref, uint64(t.Epoch)), true
	}
	return "", false
}

// FleetPending is the node's unpublished claims, releases and tombstones, in
// the store's order.
func (o ops) FleetPending(ctx context.Context) ([]adminapi.FleetPendingToken, error) {
	if _, in, err := offsite.LoadFleetMember(o.d.p); err != nil {
		return nil, err
	} else if !in {
		return nil, adminapi.ErrNotInFleet
	}
	st, err := o.ownStore()
	if err != nil {
		return nil, err
	}
	ts, err := st.PendingFleetTokens(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]adminapi.FleetPendingToken, 0, len(ts))
	for _, t := range ts {
		if k, ok := pendingKey(t); ok {
			out = append(out, adminapi.FleetPendingToken{Ref: t.Ref, Epoch: t.Epoch, Kind: t.Kind, Key: k, Hash: fleet.HashOf(t.Body).String(), Body: t.Body})
		}
	}
	return out, nil
}

// FleetPublished reads the keys now. A pending token of this node is marked
// published only when the object the read judged valid at its key is that
// token's own bytes: an invalid or unread key, and a valid object another
// node put at the key, mark nothing.
func (o ops) FleetPublished(ctx context.Context, keys []string) ([]adminapi.FleetKeyState, error) {
	if o.d.fleet == nil || !o.d.fleet.Member() {
		return nil, adminapi.ErrNotInFleet
	}
	st, err := o.ownStore()
	if err != nil {
		return nil, err
	}
	pending, err := st.PendingFleetTokens(ctx)
	if err != nil {
		return nil, err
	}
	var verdicts map[string]fleet.Verdict
	if len(keys) > 0 {
		if verdicts, err = o.d.fleet.Judge(ctx, keys...); err != nil {
			return nil, err
		}
	}
	out := make([]adminapi.FleetKeyState, 0, len(keys))
	for _, k := range keys {
		v, ok := verdicts[k]
		if !ok || v.State < fleet.Unknown || v.State > fleet.Valid { // nothing, or no state this release knows: not read
			v = fleet.Verdict{State: fleet.Unknown, Reason: fleet.ReasonUnreadable}
		}
		out = append(out, adminapi.FleetKeyState{Key: k, State: v.State.String(), Reason: string(v.Reason)})
		if v.State != fleet.Valid {
			continue
		}
		for _, t := range pending {
			if tk, ok := pendingKey(t); ok && tk == k && fleet.HashOf(t.Body) == v.Hash {
				if err := st.MarkFleetTokenPublished(ctx, t.Ref, t.Epoch, t.Kind); err != nil {
					return nil, fmt.Errorf("recording %s as published: %w", k, err)
				}
			}
		}
	}
	// A first claim of a project the node served before it was in a fleet:
	// only the node's own read of it takes the project in.
	o.d.fleetClaimExisting(ctx)
	return out, nil
}
