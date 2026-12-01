package adminapi

import (
	"errors"
	"net/http"
	"net/url"
	"path/filepath"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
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
// recorded: no pooler label; the project has no manager secret; read_only on
// a node without a studio domain; no secret for that login. The issuance is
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
