package adminapi

import (
	"errors"
	"net/http"

	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
)

// The node's default mailer: the SMTP account a project's Auth server sends
// through while the project's own settings name no SMTP host.
//
//	GET    /v1/node/smtp   {"smtp": null | {host, port, user, from, sender_name, password: "set", updated_at}}
//	PUT    /v1/node/smtp   {"host","port","user","password","from","sender_name"} → the same document
//	DELETE /v1/node/smtp   {"cleared": bool}
//
// The password is sealed here with the node key and stored sealed; no answer,
// log line or error carries it. A change reaches the projects that send
// through the node's mailer at the daemon's next round: until then a
// project's "applied" (GET …/services) is false.

const smtpNote = "projects with Auth and no SMTP host of their own are brought to this at the daemon's next round; " +
	"'supapace service show REF' reports auth.applied true once a project runs with it"

type nodeSMTPJSON struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	User       string `json:"user"`
	From       string `json:"from"`
	SenderName string `json:"sender_name"`
	Password   string `json:"password"` // always "set": never the password
	UpdatedAt  string `json:"updated_at"`
}

type nodeSMTPDoc struct {
	SMTP *nodeSMTPJSON `json:"smtp"` // null: the node has no default mailer
	Note string        `json:"note,omitempty"`
}

func (a *api) routeSMTP(m *http.ServeMux) {
	m.HandleFunc("GET /v1/node/smtp", read(a.showSMTP))
	m.HandleFunc("PUT /v1/node/smtp", read(a.setSMTP))
	m.HandleFunc("DELETE /v1/node/smtp", read(a.clearSMTP))
}

func (a *api) showSMTP(r *http.Request) (any, error) {
	m, err := a.st.GetNodeSMTP(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		return nodeSMTPDoc{}, nil
	}
	if err != nil {
		return nil, err
	}
	return nodeSMTPDoc{SMTP: &nodeSMTPJSON{Host: m.Host, Port: m.Port, User: m.User, From: m.From, SenderName: m.SenderName,
		Password: "set", UpdatedAt: stamp(m.UpdatedAt)}}, nil
}

func (a *api) setSMTP(r *http.Request) (any, error) {
	var req struct {
		Host       string `json:"host"`
		Port       int    `json:"port"`
		User       string `json:"user"`
		Password   string `json:"password"`
		From       string `json:"from"`
		SenderName string `json:"sender_name"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	m := store.NodeSMTP{Host: req.Host, Port: req.Port, User: req.User, From: req.From, SenderName: req.SenderName}
	if m.Host == "" || m.User == "" || m.From == "" || req.Password == "" {
		return nil, badRequest("host, port, user, password and from are required")
	}
	// Each value is held to the rule of the Auth setting it becomes: it is
	// written into every such project's server file.
	cfg := m.Config()
	cfg["SMTP_PASS"] = req.Password
	if err := authcfg.Validate(cfg); err != nil {
		var ke *authcfg.KeyError
		if errors.As(err, &ke) {
			return nil, badRequest("%s %s", map[string]string{"SMTP_HOST": "host", "SMTP_PORT": "port", "SMTP_USER": "user", "SMTP_PASS": "password",
				"SMTP_ADMIN_EMAIL": "from", "SMTP_SENDER_NAME": "sender_name"}[ke.Key], ke.Reason)
		}
		return nil, badRequest("the mailer's values are not valid")
	}
	sealed, err := secrets.SealNode(a.kek, store.NodeSMTPSealName, []byte(req.Password))
	if err != nil {
		return nil, err
	}
	m.Password = sealed
	if err := a.st.SetNodeSMTP(r.Context(), m); err != nil {
		return nil, err
	}
	doc, err := a.showSMTP(r)
	if err != nil {
		return nil, err
	}
	out := doc.(nodeSMTPDoc)
	out.Note = smtpNote
	return out, nil
}

func (a *api) clearSMTP(r *http.Request) (any, error) {
	if err := noBody(r); err != nil {
		return nil, err
	}
	cleared, err := a.st.ClearNodeSMTP(r.Context())
	if err != nil {
		return nil, err
	}
	return struct {
		Cleared bool   `json:"cleared"`
		Note    string `json:"note,omitempty"`
	}{cleared, smtpNote}, nil
}
