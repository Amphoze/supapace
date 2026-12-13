package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// Dashboard admins: principals the operator names, who may change any live
// project's members from the dashboard. The operator manages them on the root
// socket; their changes arrive over the wake socket (MemberChanger) and run
// the admin API's own add and change, with their defaults.

type adminJSON struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
	AddedAt string `json:"added_at,omitempty"`
	// Generation is the dashboard file's, on a change.
	Generation *int64 `json:"dashboard_generation,omitempty"`
}

func (a *api) listAdmins(r *http.Request) (any, error) {
	if _, err := a.studio(); err != nil {
		return nil, err
	}
	as, err := a.st.ListAdmins(r.Context())
	if err != nil {
		return nil, err
	}
	out := struct {
		Admins []adminJSON `json:"admins"`
	}{[]adminJSON{}}
	for _, ad := range as {
		out.Admins = append(out.Admins, adminJSON{Issuer: pgsock.Sanitize(ad.Issuer, maxPrincipal),
			Subject: pgsock.Sanitize(ad.Subject, maxPrincipal), AddedAt: stamp(ad.AddedAt)})
	}
	return out, nil
}

// addAdmin widens access: refused while containment is unverified.
func (a *api) addAdmin(r *http.Request) (any, error) { return a.adminChange(r, true) }

func (a *api) removeAdmin(r *http.Request) (any, error) { return a.adminChange(r, false) }

func (a *api) adminChange(r *http.Request, add bool) (any, error) {
	p, err := a.writer()
	if err != nil {
		return nil, err
	}
	var req struct {
		Issuer  *string `json:"issuer"`
		Subject string  `json:"subject"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if add {
		if err := a.grant(); err != nil {
			return nil, err
		}
	}
	ctx := r.Context()
	iss, err := a.principal(ctx, req.Issuer, req.Subject)
	if err != nil {
		return nil, err
	}
	if add {
		err = a.st.AddAdmin(ctx, iss, req.Subject)
	} else if err = a.st.RemoveAdmin(ctx, iss, req.Subject); errors.Is(err, store.ErrNotFound) {
		err = notFound("the principal is not a dashboard admin; see 'supapace dashboard admin list'")
	}
	if err != nil {
		return nil, err
	}
	slog.Info("admin API: dashboard admin changed", "issuer", iss, "subject", req.Subject, "added", add, "by", byOperator)
	doc := adminJSON{Issuer: iss, Subject: req.Subject}
	var failed []string
	if gen, ok := push(ctx, p, &failed); ok {
		doc.Generation = &gen
	}
	if len(failed) > 0 {
		return nil, notInForce("committed; not yet in force: "+strings.Join(failed, "; "), doc)
	}
	return doc, nil
}

// MemberChanger makes a dashboard admin's member change with the admin API's
// own add and change (wakesock.MemberHandler).
type MemberChanger struct {
	a    *api
	node string
}

// NewMemberChanger returns the dashboard admins' member change on the admin
// API's parts (as New) for the projects of node.
func NewMemberChanger(st *store.Store, kek secrets.KEK, ops Ops, domain string, p nodecfg.Paths, node string) *MemberChanger {
	return &MemberChanger{newAPI(st, kek, ops, domain, p), node}
}

// ChangeMember checks, at every call and first, that the actor is a
// dashboard admin now, then that the project is live and on this node. A
// role for a non-member adds it (granted), another role for a member changes
// it (changed), the same role writes nothing (unchanged), no role removes a
// member (removed); each as the admin API does with its defaults. InForce is
// false when the admin API would have answered not_in_force.
//
// A change that commits but is not yet in force, and one that fails for a
// reason other than the defined refusals, leaves one warning line naming the
// actor, the ref, the target and the cause.
func (c *MemberChanger) ChangeMember(ctx context.Context, m wakesock.MemberChange) (wakesock.MemberResult, error) {
	r, owed, err := c.change(ctx, m)
	who := func(msg string, cause string) {
		slog.Warn(msg, "actor", principalQ(m.ActorIss, m.ActorSub), "ref", m.Ref, "target", principalQ(m.Iss, m.Sub),
			"role", m.Role, "cause", pgsock.Sanitize(cause, maxMessage))
	}
	switch {
	case err == nil && !r.InForce:
		who("dashboard member change: committed, not yet in force", owed)
	case err != nil && !refusal(err):
		who("dashboard member change failed", err.Error())
	}
	return r, err
}

// principalQ is an issuer and a subject as a log line carries them, each
// quoted, so that a space or a quote in either cannot be misread.
func principalQ(iss, sub string) string { return fmt.Sprintf("%q %q", iss, sub) }

// refusal: one of the member change's defined refusals.
func refusal(err error) bool {
	for _, e := range []error{wakesock.ErrNotAdmin, wakesock.ErrNoProject, wakesock.ErrNotMember, wakesock.ErrBusy, wakesock.ErrContainment} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// change is ChangeMember's work; owed is the not_in_force message of a
// change that committed and is not yet in force.
func (c *MemberChanger) change(ctx context.Context, m wakesock.MemberChange) (_ wakesock.MemberResult, owed string, _ error) {
	a := c.a
	is, err := a.st.IsAdmin(ctx, m.ActorIss, m.ActorSub)
	if err != nil {
		return wakesock.MemberResult{}, "", err
	}
	if !is {
		return wakesock.MemberResult{}, "", wakesock.ErrNotAdmin
	}
	pr, err := a.st.GetProject(ctx, m.Ref)
	if errors.Is(err, store.ErrNotFound) || err == nil && (pr.NodeID != c.node || !liveState[pr.State]) {
		return wakesock.MemberResult{}, "", wakesock.ErrNoProject
	}
	if err != nil {
		return wakesock.MemberResult{}, "", err
	}
	p, err := a.writer()
	if err != nil {
		return wakesock.MemberResult{}, "", err
	}
	var issuer *string // "" is the dashboard issuer
	if m.Iss != "" {
		issuer = &m.Iss
	}
	iss, err := a.principal(ctx, issuer, m.Sub)
	if err != nil {
		return wakesock.MemberResult{}, "", err
	}
	by := principalQ(m.ActorIss, m.ActorSub)
	from, err := a.st.MemberRole(ctx, m.Ref, iss, m.Sub)
	result := "changed"
	switch {
	case errors.Is(err, store.ErrNotFound) && m.Role == "":
		return wakesock.MemberResult{}, "", wakesock.ErrNotMember
	case errors.Is(err, store.ErrNotFound):
		if err = a.grant(); err == nil {
			_, err = a.add(ctx, p, m.Ref, iss, m.Sub, m.Role, by)
		}
		result = "granted"
	case err != nil:
		return wakesock.MemberResult{}, "", err
	case from == m.Role:
		return wakesock.MemberResult{Result: "unchanged", InForce: true}, "", nil
	default:
		if m.Role == "" {
			result = "removed"
		}
		_, err = a.change(ctx, p, m.Ref, iss, m.Sub, m.Role, "default", false, by)
	}
	var nif *notInForceError
	var ae *apiError
	switch {
	case err == nil:
		return wakesock.MemberResult{Result: result, InForce: true}, "", nil
	case errors.As(err, &nif): // committed; not yet in force
		var e errorJSON
		json.Unmarshal(nif.body, &e) // its message: what is still owed
		return wakesock.MemberResult{Result: result, InForce: false}, e.Message, nil
	case errors.As(err, &ae) && ae.Code == "containment_failed":
		return wakesock.MemberResult{}, "", wakesock.ErrContainment
	case errors.As(err, &ae) && ae.status == http.StatusNotFound: // the member went meanwhile
		return wakesock.MemberResult{}, "", wakesock.ErrNotMember
	case errors.Is(err, store.ErrNotFound):
		return wakesock.MemberResult{}, "", wakesock.ErrNoProject
	case errors.As(err, &ae) && ae.status == http.StatusConflict, errors.Is(err, store.ErrConflict):
		// Another change, or an operation, holds the project or the member.
		return wakesock.MemberResult{}, "", wakesock.ErrBusy
	}
	return wakesock.MemberResult{}, "", err
}

// liveState: the project states the dashboard file carries.
var liveState = map[string]bool{"active": true, "restarting": true, "restoring": true}
