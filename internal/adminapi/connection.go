package adminapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/pooler"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
)

// connectionJSON is a project's pooled connection string for one platform
// login, with its password. uri carries no password; ca_cert is the path of
// the node CA's certificate when that CA signed the pooler's (null when the
// certificate is the operator's own).
type connectionJSON struct {
	Host     string  `json:"host"`
	Port     int     `json:"port"`
	Database string  `json:"database"`
	User     string  `json:"user"`
	Password string  `json:"password"`
	URI      string  `json:"uri"`
	CACert   *string `json:"ca_cert"`
}

// The roles a string is issued for, and the login and secret of each.
var connLogins = map[string]struct{ login, secret string }{
	"owner":     {"postgres", "pg.postgres.password"},
	"developer": {"postgres", "pg.postgres.password"},
	"read_only": {dashcfg.LoginRO, dashcfg.SecretROPassword},
}

const (
	noPoolerHere     = "this node has no pooler: no connection string is issued"
	noPooledPath     = "this project has no pooled path yet: restart it once"
	readOnlyDashOnly = "the read-only connection string is issued on a node with a dashboard only"
)

// connection issues the pooled connection string of role in mode (session
// when absent). The refusals come in this order, each before anything is
// recorded: a daemon without the credentials capability; no pooler label;
// the project has no manager secret; read_only on a node without a studio
// domain; no secret for that login. The issuance is
// recorded, as asked by the operator, before the answer.
func (a *api) connection(r *http.Request) (any, error) {
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, badRequest("query: %v", err)
	}
	for k, v := range q {
		if k != "role" && k != "mode" || len(v) != 1 {
			return nil, badRequest("the query takes role and mode, each once")
		}
	}
	role, mode := q.Get("role"), q.Get("mode")
	in, ok := connLogins[role]
	if !ok {
		return nil, badRequest("role must be owner, developer or read_only")
	}
	port := map[string]int{"": poolcfg.SessionPort, "session": poolcfg.SessionPort, "transaction": poolcfg.TxnPort}[mode]
	if port == 0 {
		return nil, badRequest("mode must be session or transaction")
	}
	ctx := r.Context()
	if _, err := a.st.GetProject(ctx, ref); err != nil {
		return nil, err
	}
	if _, err := a.credentials(); err != nil {
		return nil, err
	}
	c, err := nodecfg.Load(a.paths.NodeJSON())
	if err != nil {
		return nil, err
	}
	if c.PoolerLabel == "" {
		return nil, conflict(noPoolerHere)
	}
	if _, _, err := a.st.GetSecret(ctx, ref, poolcfg.SecretManagerPassword); errors.Is(err, store.ErrNotFound) {
		return nil, conflict(noPooledPath)
	} else if err != nil {
		return nil, err
	}
	if role == "read_only" {
		if s, ok := a.ops.(studioDomainer); !ok || s.StudioDomain() == "" {
			return nil, conflict(readOnlyDashOnly)
		}
	}
	nonce, ct, err := a.st.GetSecret(ctx, ref, in.secret)
	if errors.Is(err, store.ErrNotFound) {
		return nil, conflict("this project has no password for %s yet: restart it once", in.login)
	} else if err != nil {
		return nil, err
	}
	dn, dw, err := a.st.GetDEK(ctx, ref)
	if err != nil {
		return nil, err
	}
	dek, err := secrets.UnwrapDEK(a.kek, ref, dn, dw)
	if err != nil {
		return nil, err
	}
	pw, err := secrets.Open(dek, ref, in.secret, nonce, ct)
	clear(dek)
	if err != nil {
		return nil, err
	}
	if err := a.st.RecordIssuance(ctx, ref, in.login, role, "operator"); err != nil {
		return nil, err
	}
	var ca *string
	caPath := filepath.Join(a.paths.CADir(), "ca.pem")
	if signedBy(filepath.Join(a.paths.PoolerTLS(), "cert.pem"), caPath) {
		ca = &caPath
	}
	return connectionJSON{Host: poolcfg.Host(a.domain, c.PoolerLabel, ref), Port: port, Database: "postgres",
		User: in.login + "." + ref, Password: string(pw), URI: poolcfg.ConnString(a.domain, c.PoolerLabel, ref, in.login, port),
		CACert: ca}, nil
}

// credentialOps is the daemon's capability for a project's database
// credentials: the pooler's ban list, cleared by PoolerUnban, whose
// refusals (pooler.ErrRefused, pooler.ErrTooLarge) come up unchanged. A
// daemon that offers it also runs the re-key operation; without it no
// connection string is issued, no password is reset and no ban is cleared,
// so that no password is given out where nothing can revoke it.
type credentialOps interface {
	PoolerUnban(ctx context.Context, ref string) error
}

const noCredentials = "database credentials are not available in this daemon; nothing was changed"

func (a *api) credentials() (credentialOps, error) {
	c, ok := a.ops.(credentialOps)
	if !ok {
		return nil, conflict(noCredentials)
	}
	return c, nil
}

// issues reports whether this node can have issued a database password:
// connection issues none without a pooler label. A node file that cannot
// be read counts as one that can.
func (a *api) issues() bool {
	c, err := nodecfg.Load(a.paths.NodeJSON())
	return err != nil || c.PoolerLabel != ""
}

func (a *api) credentialRoutes(m *http.ServeMux) {
	// An explicit reset is a mutation: refused while the node's containment is
	// not verified. The re-key a member's removal or demotion submits is not:
	// a revocation never waits for containment (members.go).
	m.HandleFunc("POST /v1/projects/{ref}/password", a.mutation(a.notLost(a.resetPassword)))
	m.HandleFunc("POST /v1/projects/{ref}/pooler-unban", serve(http.StatusNoContent, a.poolerUnban))
}

// rekeyLogins are the logins a password reset takes.
var rekeyLogins = map[string]bool{"postgres": true, dashcfg.LoginRO: true}

// resetPassword submits the re-key of one platform login: 202 with the
// operation, or queued behind the project's open operation. The new
// password is never in the answer; project connection issues it.
func (a *api) resetPassword(r *http.Request) (any, error) {
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	var req struct {
		Login string `json:"login"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if !rekeyLogins[req.Login] {
		return nil, badRequest("login must be postgres or %s", dashcfg.LoginRO)
	}
	if _, err := a.st.GetProject(r.Context(), ref); err != nil {
		return nil, err
	}
	if _, err := a.credentials(); err != nil {
		return nil, err
	}
	// Asked here, not in submitRekey: the re-key a member's removal or
	// demotion submits is a revocation, which does not wait for the adoption.
	if err := a.adopted(r.Context(), ref); err != nil {
		return nil, err
	}
	return a.submitRekey(r.Context(), ref, req.Login)
}

// adopted is, for a project claimed in a fleet, the daemon's refusal of a
// change while it has not adopted the project yet (Ops.Submit's for a
// restart, settings or delete). A project with no claim is taken as before;
// none where the daemon does not say.
func (a *api) adopted(ctx context.Context, ref string) error {
	o, ok := a.ops.(interface{ NotAdopted(string) error })
	if !ok {
		return nil
	}
	p, err := a.st.GetProject(ctx, ref)
	if err != nil || p.OwnerEpoch == 0 {
		return err
	}
	return o.NotAdopted(ref)
}

// rekeyJSON is a submitted re-key: its operation, or queued; or, at a member
// change, the password kept.
type rekeyJSON struct {
	Ref         string `json:"ref"`
	Login       string `json:"login"`
	OperationID int64  `json:"operation_id,omitempty"`
	Queued      bool   `json:"queued,omitempty"`
	// Kept: a member change asked to keep the password; nothing was submitted.
	Kept bool `json:"kept,omitempty"`
}

func (a *api) submitRekey(ctx context.Context, ref, login string) (rekeyJSON, error) {
	id, queued, err := a.st.SubmitRekey(ctx, ref, login)
	if err != nil {
		return rekeyJSON{}, err
	}
	slog.Info("admin API: database password change submitted", "ref", ref, "login", login, "operation", id, "queued", queued)
	return rekeyJSON{Ref: ref, Login: login, OperationID: id, Queued: queued}, nil
}

const (
	noTenant      = "the project has no pooler tenant"
	poolerRefused = "the pooler refused the call"
	bansTooLong   = "the ban list is larger than can be cleared in one call; a ban ends by itself 120 s after the failed logins stop"
)

// poolerUnban clears every network ban of the project's pooler tenant. A
// project that is not active, or is stopped, has no tenant: refused
// without a call. The pooler's refusal and a list over the read bound are
// conflicts, never a 5xx a client would retry.
func (a *api) poolerUnban(r *http.Request) (any, error) {
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	ctx := r.Context()
	p, err := a.st.GetProject(ctx, ref)
	if err != nil {
		return nil, err
	}
	c, err := a.credentials()
	if err != nil {
		return nil, err
	}
	set, err := a.st.GetSettings(ctx, ref)
	if err != nil {
		return nil, err
	}
	if cfg, err := nodecfg.Load(a.paths.NodeJSON()); err != nil {
		return nil, err
	} else if cfg.PoolerLabel == "" {
		return nil, conflict(noPoolerHere)
	}
	if p.State != "active" || set.Stopped {
		return nil, conflict(noTenant)
	}
	switch err := c.PoolerUnban(ctx, ref); {
	case errors.Is(err, pooler.ErrRefused):
		return nil, conflict(poolerRefused)
	case errors.Is(err, pooler.ErrTooLarge):
		return nil, conflict(bansTooLong)
	case err != nil:
		return nil, err
	}
	slog.Info("admin API: pooler bans cleared", "ref", ref)
	return nil, nil
}
