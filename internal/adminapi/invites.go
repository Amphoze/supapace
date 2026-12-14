package adminapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/store"
)

// Members named by e-mail: a person of the dashboard issuer, found in the
// directory of dashboard sign-ins, or invited when it is not there yet. The
// daemon applies an invitation when the person signs in with the address.

type inviteJSON struct {
	Ref    string `json:"ref,omitempty"`
	Issuer string `json:"issuer"`
	Email  string `json:"email"`
	Role   string `json:"role,omitempty"`
	// By is the dashboard admin who wrote it ("issuer" "subject"), or operator.
	By        string `json:"by,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
	// Result is invited or cancelled, on a change.
	Result     string `json:"result,omitempty"`
	Generation *int64 `json:"dashboard_generation,omitempty"`
}

// requestEmail is a request's e-mail address in its kept form.
func requestEmail(s string) (string, error) {
	f, ok := dashfile.Email(s)
	if !ok {
		return "", badRequest("email must be an e-mail address: 3 to %d characters of printable ASCII with one @, not first or last", dashfile.MaxEmailBytes)
	}
	return f, nil
}

// directory is the dashboard issuer's principal that signed in last with the
// address; none is not_found.
func (a *api) directory(ctx context.Context, issuer *string, email string) (iss, sub string, err error) {
	if email, err = requestEmail(email); err != nil {
		return "", "", err
	}
	if iss, err = a.dashIssuer(ctx, issuer); err != nil {
		return "", "", err
	}
	sub, err = a.st.PersonByEmail(ctx, iss, email)
	if errors.Is(err, store.ErrNotFound) {
		return "", "", notFound("nobody has signed in to the dashboard with this e-mail address yet: the person signs in once, " +
			"then the command can name them; or name the principal with --subject")
	}
	return iss, sub, err
}

// addByEmail is member add by e-mail (exactly one of subject and email): a
// person the directory knows is given the role as the dashboard's change
// does (granted, changed or unchanged); otherwise the project's invitation of
// the address is written or replaced (invited), unless the person signed in
// meanwhile (invite). The caller checked the role.
func (a *api) addByEmail(ctx context.Context, p dashboardPusher, ref string, issuer *string, subject, email, role string) (any, error) {
	if subject != "" || email == "" {
		return nil, badRequest("give exactly one of subject and email")
	}
	email, err := requestEmail(email)
	if err != nil {
		return nil, err
	}
	iss, err := a.dashIssuer(ctx, issuer)
	if err != nil {
		return nil, err
	}
	pr, err := a.st.GetProject(ctx, ref)
	if err != nil {
		return nil, err
	}
	if !liveState[pr.State] {
		return nil, conflict("project %s is %s; a member is added to a project in state active, restarting or restoring", ref, pr.State)
	}
	sub, err := a.st.PersonByEmail(ctx, iss, email)
	switch {
	case err == nil:
		_, doc, err := a.ensure(ctx, p, ref, iss, sub, role, byOperator, docTag{Email: email})
		return doc, err
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	if err := a.grant(); err != nil {
		return nil, err
	}
	if sub, err = a.invite(ctx, store.Invite{Ref: ref, Issuer: iss, Email: email, Role: role}); err != nil {
		return nil, err
	}
	slog.Info("admin API: invitation changed", "ref", ref, "issuer", iss, "email", email, "role", role, "result", "invited", "by", byOperator)
	if sub != "" { // signed in meanwhile: the role is given now, which drops the invitation
		_, doc, err := a.ensure(ctx, p, ref, iss, sub, role, byOperator, docTag{Email: email})
		return doc, err
	}
	return a.inviteInForce(ctx, p, inviteJSON{Ref: ref, Issuer: iss, Email: email, Role: role, Result: "invited"})
}

// invite writes the invitation in and returns the subject the directory names
// for its address once it is written, "" while it names none. A sign-in
// recorded between the directory's miss and the write may have had its
// invitations read before this one was there, and nothing would apply it
// before the person's next sign-in: the caller gives such a person the role
// at once. A sign-in recorded after this read finds the invitation written.
func (a *api) invite(ctx context.Context, in store.Invite) (sub string, err error) {
	if _, err := a.st.PutInvite(ctx, in); err != nil {
		return "", err
	}
	if sub, err = a.st.PersonByEmail(ctx, in.Issuer, in.Email); err != nil {
		return "", nil // none, or not read: the invitation stands
	}
	return sub, nil
}

// dropInvite deletes the project's invitation of the person's address, the
// directory's, after a committed add or change of the person (by subject or by
// e-mail, an invitation's application included) and before its push: the
// change is the latest word, and an older invitation must not undo it at the
// person's next sign-in. A person the directory does not know has none.
func (a *api) dropInvite(ctx context.Context, ref, iss, sub string) {
	email, err := a.st.PersonEmail(ctx, iss, sub)
	if err == nil {
		err = a.st.DeleteInvite(ctx, ref, iss, email, "")
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		slog.Warn("admin API: an invitation the change replaces is kept", "ref", ref, "person", principalQ(iss, sub),
			"email", fmt.Sprintf("%q", email), "cause", pgsock.Sanitize(err.Error(), 512))
	}
}

// inviteInForce pushes the file after an invitation's change.
func (a *api) inviteInForce(ctx context.Context, p dashboardPusher, doc inviteJSON) (any, error) {
	var failed []string
	if gen, ok := push(ctx, p, &failed); ok {
		doc.Generation = &gen
	}
	if len(failed) > 0 {
		return nil, notInForce("committed; not yet in force: "+strings.Join(failed, "; "), doc)
	}
	return doc, nil
}

func (a *api) listInvites(r *http.Request) (any, error) {
	if _, err := a.studio(); err != nil {
		return nil, err
	}
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	ins, err := a.st.ListInvites(r.Context(), ref)
	if err != nil {
		return nil, err
	}
	out := struct {
		Ref     string       `json:"ref"`
		Invites []inviteJSON `json:"invites"`
	}{ref, []inviteJSON{}}
	for _, in := range ins {
		by := byOperator
		if in.ByIssuer != "" {
			by = principalQ(in.ByIssuer, in.BySubject)
		}
		out.Invites = append(out.Invites, inviteJSON{Issuer: pgsock.Sanitize(in.Issuer, maxPrincipal), Email: pgsock.Sanitize(in.Email, dashfile.MaxEmailBytes),
			Role: pgsock.Sanitize(in.Role, maxName), By: pgsock.Sanitize(by, 2*maxPrincipal+8), CreatedAt: stamp(in.CreatedAt), ExpiresAt: stamp(in.ExpiresAt)})
	}
	return out, nil
}

// removeInvite deletes the project's invitation of an address (cancelled);
// none is not_found.
func (a *api) removeInvite(r *http.Request) (any, error) {
	p, err := a.writer()
	if err != nil {
		return nil, err
	}
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	var req struct {
		Issuer *string `json:"issuer"`
		Email  string  `json:"email"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	email, err := requestEmail(req.Email)
	if err != nil {
		return nil, err
	}
	ctx := r.Context()
	iss, err := a.dashIssuer(ctx, req.Issuer)
	if err != nil {
		return nil, err
	}
	if err := a.st.DeleteInvite(ctx, ref, iss, email, ""); errors.Is(err, store.ErrNotFound) {
		if _, perr := a.st.GetProject(ctx, ref); perr != nil {
			return nil, perr
		}
		return nil, notFound("project " + ref + " has no invitation of this address; see 'supapace member invites " + ref + "'")
	} else if err != nil {
		return nil, err
	}
	slog.Info("admin API: invitation changed", "ref", ref, "issuer", iss, "email", email, "result", "cancelled", "by", byOperator)
	return a.inviteInForce(ctx, p, inviteJSON{Ref: ref, Issuer: iss, Email: email, Result: "cancelled"})
}
