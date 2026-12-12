package adminapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/store"
)

// The project's settings: what touches no cluster (the REST service's
// schemas and row limit, the pooler's sizes, the gateway's rate and
// audiences) and the administrative stop. A change is the operation
// settings, submitted through Ops.Submit with kind "settings" and
// settingsParams; the saga applies it. An empty audience list, like an
// absent one, means no audience check.

// settingsParams is what a settings change hands to Ops.Submit: the stored
// document it was merged onto and the whole target. The saga submits it with
// store.SubmitSettings(ref, Base, Target), which refuses when the stored
// document is no longer Base; its steps compare what each part would become
// with what it is, and touch nothing that would not change — an unchanged
// document makes no call that cuts the project's sessions.
type settingsParams struct {
	Base   store.ProjectSettings `json:"base"`
	Target store.ProjectSettings `json:"target"`
}

// defaultMaxConnections is the cluster's max_connections when the project
// sets none (pgconf's default).
const defaultMaxConnections = 120

func (a *api) settingsRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/projects/{ref}/settings", read(a.getSettings))
	m.HandleFunc("PATCH /v1/projects/{ref}/settings", a.mutation(a.notLost(a.patchSettings)))
	m.HandleFunc("POST /v1/projects/{ref}/stop", a.mutation(a.notLost(a.setStopped(true))))
	m.HandleFunc("POST /v1/projects/{ref}/start", a.mutation(a.notLost(a.setStopped(false))))
}

func (a *api) getSettings(r *http.Request) (any, error) {
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	return a.st.GetSettings(r.Context(), ref)
}

// patchSettings merges a partial document onto the stored one (members
// named replace, null removes, an object left empty is removed), holds the
// result to its bounds and submits it.
func (a *api) patchSettings(r *http.Request) (any, error) {
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	var patch map[string]json.RawMessage
	if err := decode(r, &patch); err != nil {
		return nil, err
	}
	if _, ok := patch["stopped"]; ok {
		return nil, badRequest("stopped is set by 'project stop' and 'project start'")
	}
	if _, ok := patch["services"]; ok {
		return nil, badRequest("services are switched by the service operation, not by settings")
	}
	base, err := a.st.GetSettings(r.Context(), ref)
	if err != nil {
		return nil, err
	}
	p, err := a.st.GetProject(r.Context(), ref)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(base)
	if err != nil {
		return nil, err
	}
	var bm map[string]json.RawMessage
	if err := json.Unmarshal(b, &bm); err != nil {
		return nil, err
	}
	merged, err := mergeObject(bm, patch)
	if err != nil {
		return nil, badRequest("settings: %v", err)
	}
	b, err = json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	var target store.ProjectSettings
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&target); err != nil {
		return nil, badRequest("settings: %v", err)
	}
	mc := defaultMaxConnections
	if v, ok := p.Config.GUC["max_connections"]; ok {
		if mc, err = strconv.Atoi(v); err != nil {
			return nil, fmt.Errorf("%w: the project's max_connections %.16q is not a connection count", store.ErrConflict, v)
		}
	}
	// ponytail: no node file and no node addresses — network restrictions are
	// not offered, and Validate refuses an allow list before it reads either.
	// The day they are, this hands in the node file and asks the daemon.
	if err := target.Validate(nodecfg.Config{}, nil, mc); err != nil {
		return nil, err
	}
	// The default role names one of the roles the project was created with:
	// nothing here can give a token a role the project does not list.
	if d := target.DefaultRole; d != "" && !slices.Contains(p.UserRoles, d) {
		return nil, badRequest("default_role %.64q is not one of the project's user roles (%s); it is the role of a token "+
			"of the project's issuer that carries no role claim", d, strings.Join(p.UserRoles, ", "))
	}
	// The default role is only safe beside an audience list: a provider that
	// signs every client's tokens with one key signs, for the gateway, tokens
	// of this project whenever the list does not say which client is its own.
	// Held on the merged document, so it refuses the role set without a list
	// and the list removed while the role is set alike.
	if target.DefaultRole != "" && len(target.Aud) == 0 {
		return nil, badRequest("default_role needs an audience list: set aud, in this call or before it, to the audience the issuer "+
			"writes for this project's own client; without it any token the issuer signs, for any of its clients, would be served "+
			"as %s. To remove the list, remove default_role with it", target.DefaultRole)
	}
	return a.submitSettings(r, ref, base, target)
}

// setStopped submits the stored document with stopped set or cleared. The
// rest of the document is as stored and is not held to its bounds again: a
// stop must not wait on a pool size that a lowered max_connections no
// longer fits.
func (a *api) setStopped(stop bool) handler {
	return func(r *http.Request) (any, error) {
		ref, err := pathRef(r)
		if err != nil {
			return nil, err
		}
		if err := noBody(r); err != nil {
			return nil, err
		}
		base, err := a.st.GetSettings(r.Context(), ref)
		if err != nil {
			return nil, err
		}
		target := base
		target.Stopped = stop
		return a.submitSettings(r, ref, base, target)
	}
}

func (a *api) submitSettings(r *http.Request, ref string, base, target store.ProjectSettings) (any, error) {
	params, err := json.Marshal(settingsParams{base, target})
	if err != nil {
		return nil, err
	}
	id, err := a.ops.Submit(r.Context(), "settings", ref, params)
	if err != nil {
		return nil, err
	}
	return mutationJSON{ref, id}, nil
}

// mergeObject applies patch to dst as a JSON merge patch (RFC 7386): null
// removes a member, an object merges into an object, anything else
// replaces. A member left as an empty object is removed. Member names must
// be lower-case ASCII: the decoder would match others case-insensitively,
// and folds a few letters outside ASCII onto ASCII ones.
func mergeObject(dst, patch map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	if dst == nil {
		dst = map[string]json.RawMessage{}
	}
	for k, v := range patch {
		if strings.ContainsFunc(k, func(r rune) bool { return r >= 0x80 || 'A' <= r && r <= 'Z' }) {
			return nil, fmt.Errorf("member %.64q is not in lower-case ASCII", k)
		}
		if string(bytes.TrimSpace(v)) == "null" {
			delete(dst, k)
			continue
		}
		var pm map[string]json.RawMessage
		if !bytes.HasPrefix(bytes.TrimSpace(v), []byte("{")) || json.Unmarshal(v, &pm) != nil {
			dst[k] = v
			continue
		}
		var dm map[string]json.RawMessage
		json.Unmarshal(dst[k], &dm) // not an object: replaced
		m, err := mergeObject(dm, pm)
		if err != nil {
			return nil, err
		}
		if len(m) == 0 {
			delete(dst, k)
			continue
		}
		if dst[k], err = json.Marshal(m); err != nil {
			return nil, err
		}
	}
	return dst, nil
}
