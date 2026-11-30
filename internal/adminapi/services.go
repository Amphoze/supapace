package adminapi

import (
	"cmp"
	"net/http"
	"slices"

	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// The services of a project: GET /v1/projects/{ref}/services reads them,
// PUT /v1/projects/{ref}/services/{name} enables or disables one through the
// operation service (202 with {"ref","operation_id"}).

// StorageNotice is what an operator is told of every project with Storage on.
const StorageNotice = "objects of this project are on this node's disk and in no backup"

type servicesJSON struct {
	Ref       string                   `json:"ref"`
	Storage   *store.StorageSettings   `json:"storage"`   // null: off
	Realtime  *store.RealtimeSettings  `json:"realtime"`  // null: off
	Functions *store.FunctionsSettings `json:"functions"` // null: off
	Notice    string                   `json:"notice,omitempty"`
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
	return servicesOf(ref, set.Services), nil
}

// setService takes {"enabled": bool} and, with enabled true, the service's
// own settings (storage: quota_mb, file_size_limit_mb; realtime:
// service_role, max_sockets; functions: mem_mb); a member of another service,
// or any setting with enabled false, is refused.
func (a *api) setService(r *http.Request) (any, error) {
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	if !slices.Contains(store.Services, name) {
		return nil, notFound("no such service; the services are storage, realtime and functions")
	}
	var req struct {
		Enabled         *bool `json:"enabled"`
		QuotaMB         *int  `json:"quota_mb"`
		FileSizeLimitMB *int  `json:"file_size_limit_mb"`
		ServiceRole     *bool `json:"service_role"`
		MaxSockets      *int  `json:"max_sockets"`
		MemMB           *int  `json:"mem_mb"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Enabled == nil {
		return nil, badRequest("enabled is required")
	}
	own := map[string][]bool{
		"storage":   {req.QuotaMB != nil, req.FileSizeLimitMB != nil},
		"realtime":  {req.ServiceRole != nil, req.MaxSockets != nil},
		"functions": {req.MemMB != nil},
	}
	for svc, set := range own {
		if slices.Contains(set, true) && (svc != name || !*req.Enabled) {
			if svc != name {
				return nil, badRequest("a setting of %s given for %s", svc, name)
			}
			return nil, badRequest("settings are given only with enabled true")
		}
	}
	val := func(p *int) int {
		if p == nil {
			return 0
		}
		return *p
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
			target.Services.Storage = &store.StorageSettings{QuotaMB: val(req.QuotaMB), FileSizeLimitMB: val(req.FileSizeLimitMB)}
		}
	case "realtime":
		target.Services.Realtime = nil
		if *req.Enabled {
			target.Services.Realtime = &store.RealtimeSettings{ServiceRole: req.ServiceRole != nil && *req.ServiceRole, MaxSockets: val(req.MaxSockets)}
		}
	case "functions":
		target.Services.Functions = nil
		if *req.Enabled {
			target.Services.Functions = &store.FunctionsSettings{MemMB: val(req.MemMB)}
		}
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
			svc == "functions" && set.Services.Functions != nil {
			out = append(out, svc)
		}
	}
	return out, nil
}
