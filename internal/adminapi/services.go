package adminapi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// The services of a project: GET /v1/projects/{ref}/services reads them,
// PUT /v1/projects/{ref}/services/{name} enables or disables one through the
// operation service (202 with {"ref","operation_id"}).
//
// Auth takes {"enabled": true, "settings": {KEY: value}, "clear_secrets":
// [KEY]}: settings is one object of the Auth settings by key, each a string,
// true or false, or a whole number, secret settings among them (a secret
// sent empty, or left out, keeps its stored value); clear_secrets names
// secret settings whose stored value is removed. On an Auth that is on the
// settings named change and the others keep their values. A refused setting
// is 400 with the setting named and never a value. No answer carries a
// secret: the read names the secret settings that hold a value.

// StorageNotice is what an operator is told of every project with Storage on.
const StorageNotice = "objects of this project are on this node's disk and in no backup"

type servicesJSON struct {
	Ref       string                   `json:"ref"`
	Storage   *store.StorageSettings   `json:"storage"`   // null: off
	Realtime  *store.RealtimeSettings  `json:"realtime"`  // null: off
	Functions *store.FunctionsSettings `json:"functions"` // null: off
	Auth      *authJSON                `json:"auth"`      // null: off
	Notice    string                   `json:"notice,omitempty"`
}

// authJSON is a project's Auth as an operator reads it: every non-secret
// setting in force, the secret settings that hold a value, the mailer that
// sends its mail, what that makes of sign-up and of e-mail confirmation, and
// whether the server runs with exactly these settings (false from a change —
// also of the node's mailer or of a verification key — until it is applied).
type authJSON struct {
	Config       authcfg.Config `json:"config"`
	SecretsSet   []string       `json:"secrets_set"`
	Mailer       string         `json:"mailer"`       // "project", "node default" or "none"
	Signup       string         `json:"signup"`       // "open" or "closed"
	Confirmation string         `json:"confirmation"` // "required" or "off"
	Applied      bool           `json:"applied"`
}

func authOf(v saga.AuthView) *authJSON {
	out := &authJSON{Config: v.Config, SecretsSet: v.SecretsSet, Mailer: v.Mailer, Signup: "open", Confirmation: "required", Applied: v.Applied}
	if v.Mailer == "node" {
		out.Mailer = "node default"
	}
	if v.Config["DISABLE_SIGNUP"] == "true" {
		out.Signup = "closed"
	}
	if v.Config["MAILER_AUTOCONFIRM"] == "true" {
		out.Confirmation = "off"
	}
	return out
}

// servicesOf is set with the defaults written out (an operator reads the
// figures in force, never a 0).
func servicesOf(ref string, set store.ServiceSettings) servicesJSON {
	out := servicesJSON{Ref: ref}
	if s := set.Storage; s != nil {
		out.Storage = &store.StorageSettings{QuotaMB: cmp.Or(s.QuotaMB, store.DefaultObjectQuotaMB),
			FileSizeLimitMB: cmp.Or(s.FileSizeLimitMB, store.DefaultFileSizeMB)}
		out.Notice = StorageNotice
	}
	if s := set.Realtime; s != nil {
		out.Realtime = &store.RealtimeSettings{ServiceRole: s.ServiceRole, MaxSockets: cmp.Or(s.MaxSockets, store.DefaultMaxSockets)}
	}
	if s := set.Functions; s != nil {
		out.Functions = &store.FunctionsSettings{MemMB: cmp.Or(s.MemMB, svccfg.RuntimeMemMB)}
	}
	return out
}

func (a *api) services(r *http.Request) (any, error) {
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	if _, err := a.st.GetProject(r.Context(), ref); err != nil {
		return nil, err
	}
	set, err := a.st.GetSettings(r.Context(), ref)
	if err != nil {
		return nil, err
	}
	out := servicesOf(ref, set.Services)
	if set.Services.Auth != nil {
		v, err := saga.AuthViewOf(r.Context(), a.st, ref)
		if err != nil {
			return nil, err
		}
		out.Auth = authOf(v)
	}
	return out, nil
}

// named is a setting of a request body. given: the body names it; a null
// names it without a value, which is its default (false, 0), as a null is in
// the settings document. A member the body leaves out is not given.
type named[T any] struct {
	given bool
	v     T
}

func (n *named[T]) UnmarshalJSON(b []byte) error {
	n.given = true
	if string(b) == "null" {
		return nil
	}
	return json.Unmarshal(b, &n.v)
}

// into replaces *dst when the setting is given: one not given keeps the stored
// value of a service that is on (the default on a first enable).
func (n named[T]) into(dst *T) {
	if n.given {
		*dst = n.v
	}
}

// setService takes {"enabled": bool} and, with enabled true, the service's
// own settings (storage: quota_mb, file_size_limit_mb; realtime:
// service_role, max_sockets; functions: mem_mb; auth: settings,
// clear_secrets); a member of another service,
// or any setting with enabled false, is refused. On a service already on, a
// setting the request does not name keeps its stored value (false, 0 and null
// name it: the default); a first enable (or one after a disable) takes the
// defaults for those it does not name.
func (a *api) setService(r *http.Request) (any, error) {
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	if !slices.Contains(store.Services, name) {
		return nil, notFound("no such service; the services are storage, realtime, functions and auth")
	}
	var req struct {
		Enabled         *bool           `json:"enabled"`
		QuotaMB         named[int]      `json:"quota_mb"`
		FileSizeLimitMB named[int]      `json:"file_size_limit_mb"`
		ServiceRole     named[bool]     `json:"service_role"`
		MaxSockets      named[int]      `json:"max_sockets"`
		MemMB           named[int]      `json:"mem_mb"`
		Settings        json.RawMessage `json:"settings"`
		ClearSecrets    []string        `json:"clear_secrets"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Enabled == nil {
		return nil, badRequest("enabled is required")
	}
	own := map[string][]bool{
		"storage":   {req.QuotaMB.given, req.FileSizeLimitMB.given},
		"realtime":  {req.ServiceRole.given, req.MaxSockets.given},
		"functions": {req.MemMB.given},
		"auth":      {req.Settings != nil, req.ClearSecrets != nil},
	}
	for svc, set := range own {
		if slices.Contains(set, true) && (svc != name || !*req.Enabled) {
			if svc != name {
				return nil, badRequest("a setting of %s given for %s", svc, name)
			}
			return nil, badRequest("settings are given only with enabled true")
		}
	}
	if name == "auth" && *req.Enabled {
		return a.setAuth(r.Context(), ref, req.Settings, req.ClearSecrets)
	}
	base, err := a.st.GetSettings(r.Context(), ref)
	if err != nil {
		return nil, err
	}
	target := base
	switch name {
	case "storage":
		target.Services.Storage = nil
		if *req.Enabled {
			s := *cmp.Or(base.Services.Storage, &store.StorageSettings{})
			req.QuotaMB.into(&s.QuotaMB)
			req.FileSizeLimitMB.into(&s.FileSizeLimitMB)
			target.Services.Storage = &s
		}
	case "realtime":
		target.Services.Realtime = nil
		if *req.Enabled {
			s := *cmp.Or(base.Services.Realtime, &store.RealtimeSettings{})
			req.ServiceRole.into(&s.ServiceRole)
			req.MaxSockets.into(&s.MaxSockets)
			target.Services.Realtime = &s
		}
	case "functions":
		target.Services.Functions = nil
		if *req.Enabled {
			s := *cmp.Or(base.Services.Functions, &store.FunctionsSettings{})
			req.MemMB.into(&s.MemMB)
			target.Services.Functions = &s
		}
	case "auth":
		target.Services.Auth = nil // the disable; an enable is setAuth
	}
	id, err := a.st.SubmitService(r.Context(), ref, name, base, target)
	if err != nil {
		return nil, err
	}
	return mutationJSON{ref, id}, nil
}

// enabledServices lists the services ref has enabled, in their order.
func (a *api) enabledServices(r *http.Request, ref string) ([]string, error) {
	set, err := a.st.GetSettings(r.Context(), ref)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, svc := range store.Services {
		if svc == "storage" && set.Services.Storage != nil || svc == "realtime" && set.Services.Realtime != nil ||
			svc == "functions" && set.Services.Functions != nil || svc == "auth" && set.Services.Auth != nil {
			out = append(out, svc)
		}
	}
	return out, nil
}

// setAuth enables Auth with the settings given, or changes the settings of
// an Auth that is on (saga.SetAuth: validated, secrets sealed, the operation
// queued with them in one commit).
func (a *api) setAuth(ctx context.Context, ref string, settings json.RawMessage, clear []string) (any, error) {
	var set map[string]string
	if settings != nil {
		var err error
		if set, err = authcfg.DecodeChanges(settings); err != nil {
			return nil, badRequest("settings must be one JSON object of Auth settings, each a string, true or false, or a whole number, each named once")
		}
	}
	id, err := saga.SetAuth(ctx, a.st, a.kek, ref, saga.AuthWrite{Set: set, Clear: clear, Enable: true})
	var ke *authcfg.KeyError
	switch {
	case errors.As(err, &ke) && ke.Key != "":
		return nil, badRequest("auth: the setting %s %s; nothing was changed", ke.Key, ke.Reason)
	case errors.As(err, &ke):
		return nil, badRequest("auth: a setting was refused: %s; nothing was changed", ke.Reason)
	case errors.Is(err, store.ErrCommitUnknown):
		return nil, &apiError{http.StatusServiceUnavailable, "unknown_outcome",
			"the store did not confirm the write: it may have been made; see 'supapace op list " + ref + "' and 'supapace service show " + ref + "' before trying again"}
	case err != nil:
		return nil, err
	}
	return mutationJSON{ref, id}, nil
}
