package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/Amphoze/supapace/internal/dashfile"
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
	Email   string `json:"email,omitempty"` // the directory's label, when it has one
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
			Subject: pgsock.Sanitize(ad.Subject, maxPrincipal), AddedAt: stamp(ad.AddedAt), Email: pgsock.Sanitize(ad.Email, dashfile.MaxEmailBytes)})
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
		Email   string  `json:"email"` // add only: a person the directory knows
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if !add && req.Email != "" {
		return nil, badRequest("a dashboard admin is removed by subject: see 'supapace dashboard admin list'")
	}
	if add {
		if err := a.grant(); err != nil {
			return nil, err
		}
	}
	ctx := r.Context()
	var iss string
	if req.Email != "" {
		if req.Subject != "" {
			return nil, badRequest("give either subject or email, not both")
		}
		if iss, req.Subject, err = a.directory(ctx, req.Issuer, req.Email); err != nil {
			return nil, err
		}
	} else if iss, err = a.principal(ctx, req.Issuer, req.Subject); err != nil {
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
	doc := adminJSON{Issuer: iss, Subject: req.Subject, Email: req.Email}
	if req.Email != "" {
		doc.Email, _ = dashfile.Email(req.Email)
	}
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
// A change by e-mail names a person of the dashboard issuer: one the
// directory knows is changed as above; for one it does not, a role writes or
// replaces the project's invitation of the address (invited; refused while
// containment is unverified, busy when the project has the most invitations
// it may), and no role deletes it (cancelled; none is ErrNotMember). A person
// whose sign-in is recorded while the invitation is written is changed as one
// the directory knows.
//
// A change that commits but is not yet in force, and one that fails for a
// reason other than the defined refusals, leaves one warning line naming the
// actor, the ref, the target and the cause.
func (c *MemberChanger) ChangeMember(ctx context.Context, m wakesock.MemberChange) (wakesock.MemberResult, error) {
	r, owed, err := c.change(ctx, m)
	who := func(msg string, cause string) {
		target := principalQ(m.Iss, m.Sub)
		if m.Email != "" {
			target = fmt.Sprintf("%q e-mail %q", m.Iss, m.Email)
		}
		slog.Warn(msg, "actor", principalQ(m.ActorIss, m.ActorSub), "ref", m.Ref, "target", target,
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
	if err := c.live(ctx, m.Ref); err != nil {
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
	by := principalQ(m.ActorIss, m.ActorSub)
	var iss, sub string
	if m.Email != "" {
		if iss, err = a.dashIssuer(ctx, issuer); err != nil {
			return wakesock.MemberResult{}, "", err
		}
		if !emailForm(m.Email) {
			return wakesock.MemberResult{}, "", badRequest("an e-mail address in its kept form")
		}
		sub, err = a.st.PersonByEmail(ctx, iss, m.Email)
		switch {
		case m.Role == "" || errors.Is(err, store.ErrNotFound):
			var result string
			var failed []string
			if m.Role == "" {
				result, err = "cancelled", a.st.DeleteInvite(ctx, m.Ref, iss, m.Email, "")
				if errors.Is(err, store.ErrNotFound) {
					return wakesock.MemberResult{}, "", wakesock.ErrNotMember
				}
			} else if err = a.grant(); err == nil {
				result = "invited"
				sub, err = a.invite(ctx, store.Invite{Ref: m.Ref, Issuer: iss, Email: m.Email, Role: m.Role, ByIssuer: m.ActorIss, BySubject: m.ActorSub})
			}
			if err != nil {
				return wakesock.MemberResult{}, "", memberError(err)
			}
			slog.Info("admin API: invitation changed", "ref", m.Ref, "issuer", iss, "email", m.Email, "role", m.Role, "result", result, "by", by)
			if result != "invited" || sub == "" {
				push(ctx, p, &failed)
				return wakesock.MemberResult{Result: result, InForce: len(failed) == 0}, strings.Join(failed, "; "), nil
			}
			// The person signed in while the invitation was written: the role
			// is given now, below, which drops the invitation.
		case err != nil:
			return wakesock.MemberResult{}, "", err
		}
	} else if iss, err = a.principal(ctx, issuer, m.Sub); err != nil {
		return wakesock.MemberResult{}, "", err
	} else {
		sub = m.Sub
	}
	result, doc, err := a.ensure(ctx, p, m.Ref, iss, sub, m.Role, by, docTag{})
	var nif *notInForceError
	switch {
	case err == nil:
		d, _ := doc.(*memberDocJSON)
		r := wakesock.MemberResult{Result: result, InForce: true}
		if d != nil {
			r.KeyKept = d.StillValid != nil
			if d.DBStillValid != nil {
				r.DBStillValid = *d.DBStillValid
			}
		}
		return r, "", nil
	case errors.As(err, &nif): // committed; not yet in force
		var e struct {
			errorJSON
			StillValid   *string `json:"still_valid"`
			DBStillValid string  `json:"db_still_valid"`
		}
		json.Unmarshal(nif.body, &e) // its message: what is still owed
		return wakesock.MemberResult{Result: result, InForce: false, KeyKept: e.StillValid != nil, DBStillValid: e.DBStillValid}, e.Message, nil
	}
	return wakesock.MemberResult{}, "", memberError(err)
}

// memberError is a change's error as the wake socket answers it.
func memberError(err error) error {
	var ae *apiError
	switch {
	case errors.As(err, &ae) && ae.Code == "containment_failed":
		return wakesock.ErrContainment
	case errors.As(err, &ae) && ae.status == http.StatusNotFound: // the member went meanwhile
		return wakesock.ErrNotMember
	case errors.Is(err, store.ErrNotFound):
		return wakesock.ErrNoProject
	case errors.As(err, &ae) && ae.status == http.StatusConflict, errors.Is(err, store.ErrConflict):
		// Another change, or an operation, holds the project or the member;
		// or the project has the most invitations it may.
		return wakesock.ErrBusy
	}
	return err
}

// live: the project is live and on this node, else wakesock.ErrNoProject.
func (c *MemberChanger) live(ctx context.Context, ref string) error {
	pr, err := c.a.st.GetProject(ctx, ref)
	if errors.Is(err, store.ErrNotFound) || err == nil && (pr.NodeID != c.node || !liveState[pr.State]) {
		return wakesock.ErrNoProject
	}
	return err
}

// docTag is what a change asked by e-mail adds to the change's document.
// invite marks an invitation's application, which deletes the invitation
// itself (store.TakeInvite) and holds its row meanwhile.
type docTag struct {
	Result, Email string
	invite        bool
}

// ensure gives the principal role in ref ("" removes it) with the admin API's
// own add and change and their defaults: granted, changed, removed, or
// unchanged (nothing written); a removal of a non-member is
// wakesock.ErrNotMember. doc is the change's document; err is the add's or
// the change's, a notInForceError for one committed and not yet in force.
func (a *api) ensure(ctx context.Context, p dashboardPusher, ref, iss, sub, role, by string, tag docTag) (result string, doc any, err error) {
	from, err := a.st.MemberRole(ctx, ref, iss, sub)
	switch {
	case errors.Is(err, store.ErrNotFound) && role == "":
		return "", nil, wakesock.ErrNotMember
	case errors.Is(err, store.ErrNotFound):
		tag.Result = "granted"
		if err = a.grant(); err == nil {
			doc, err = a.add(ctx, p, ref, iss, sub, role, by, tag)
		}
		return "granted", doc, err
	case err != nil:
		return "", nil, err
	case from == role:
		if !tag.invite {
			a.dropInvite(ctx, ref, iss, sub)
		}
		return "unchanged", &memberDocJSON{Ref: ref, Issuer: iss, Subject: sub, Role: &role, PreviousRole: &from, ServiceKey: "unchanged",
			Result: "unchanged", Email: tag.Email}, nil
	}
	tag.Result = "changed"
	if role == "" {
		tag.Result = "removed"
	}
	doc, err = a.change(ctx, p, ref, iss, sub, role, "default", "default", by, tag)
	return tag.Result, doc, err
}

// ApplyInvite applies an invitation to the person who signed in from its
// issuer with its e-mail address as subject sub: the role is given with the
// admin API's own add and change and their defaults (containment included),
// then the invitation is deleted, as it is when the person already holds the
// role (unchanged) or its project is gone (result "gone"). The membership is
// committed before the invitation goes, so a stop between the two leaves
// both, never neither. The invitation is read again first: one cancelled or
// lapsed since inv was read is not applied (result "none"), and a replaced
// one is applied with its current role. An address the directory gives to
// another subject than sub is store.ErrHandedOver, nothing written; a hand-over
// that comes during the application waits for it. Any other outcome is the
// error, the invitation kept.
// The caller takes one change at a time.
func (c *MemberChanger) ApplyInvite(ctx context.Context, inv store.Invite, sub string) (result string, err error) {
	a := c.a
	pr, err := a.st.GetProject(ctx, inv.Ref)
	switch {
	case errors.Is(err, store.ErrNotFound) || err == nil && (pr.NodeID != c.node || goneState[pr.State]):
		result = "gone"
	case err != nil:
		return "", err
	case !liveState[pr.State]:
		return "", fmt.Errorf("project %s is %s", inv.Ref, pr.State)
	default:
		p, err := a.writer()
		if err != nil {
			return "", err
		}
		by := "operator's invitation"
		if inv.ByIssuer != "" {
			by = "invitation of " + principalQ(inv.ByIssuer, inv.BySubject)
		}
		// The invitation as it stands now, locked until it is deleted: inv
		// was read before the caller waited for its turn, and may since have
		// been cancelled, replaced with another role, or lapsed.
		err = a.st.TakeInvite(ctx, inv.Ref, inv.Issuer, inv.Email, sub, func(cur store.Invite) error {
			var nif *notInForceError
			var err error
			if result, _, err = a.ensure(ctx, p, cur.Ref, cur.Issuer, sub, cur.Role, by, docTag{invite: true}); err != nil && !errors.As(err, &nif) {
				return err
			}
			return nil
		})
		switch {
		case errors.Is(err, store.ErrNotFound):
			return "none", nil
		case err != nil:
			return "", err
		}
		// The change's own push ran while the invitation was still there.
		var failed []string
		push(ctx, p, &failed) // a failure is repaired by the round's push converger
		return result, nil
	}
	if err := a.st.DeleteInvite(ctx, inv.Ref, inv.Issuer, inv.Email, ""); err != nil && !errors.Is(err, store.ErrNotFound) {
		return result, err
	}
	return result, nil
}

// goneState: the project states from which no invitation is ever applied.
var goneState = map[string]bool{"deleting": true, "deleted": true, "purged": true, "aborted": true}

// dashIssuer is the issuer of a person named by e-mail: the dashboard issuer;
// an issuer given must be it.
func (a *api) dashIssuer(ctx context.Context, issuer *string) (string, error) {
	d, err := a.st.GetDashboardIssuer(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return "", conflict("no dashboard issuer is set, and an e-mail address names a person of the dashboard issuer; " +
			"set one with 'supapace dashboard issuer set'")
	}
	if err != nil {
		return "", err
	}
	if issuer != nil && *issuer != d.Issuer {
		return "", badRequest("an e-mail address names a person of the dashboard issuer; leave the issuer out or give that issuer")
	}
	return d.Issuer, nil
}

// emailForm: an address in its kept form.
func emailForm(s string) bool {
	f, ok := dashfile.Email(s)
	return ok && f == s
}

// liveState: the project states the dashboard file carries.
var liveState = map[string]bool{"active": true, "restarting": true, "restoring": true}
