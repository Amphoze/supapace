package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"

	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// A project's functions: a deploy takes a pre-built bundle (an eszip with
// SHA-256 module checksums, see svccfg.CheckBundle) as the request body,
// at most svccfg.BundleMaxBytes. Deploy, delete and environment changes
// answer 200 once the files and the route are written; they restart
// nothing. The environment's values are write-only: no answer carries one.
//
//	PUT    /v1/projects/{ref}/functions/{slug}?verify_jwt=true|false
//	GET    /v1/projects/{ref}/functions
//	GET    /v1/projects/{ref}/functions/{slug}
//	DELETE /v1/projects/{ref}/functions/{slug}
//	GET    /v1/projects/{ref}/functions-env
//	PUT    /v1/projects/{ref}/functions-env    {"set": {NAME: VALUE}, "unset": [NAME]}

// fnOps is the daemon's side of the functions calls.
type fnOps interface {
	DeployFunction(ctx context.Context, ref, slug string, verifyJWT bool, bundle []byte) (store.Function, error)
	DeleteFunction(ctx context.Context, ref, slug string) error
	SetFunctionEnv(ctx context.Context, ref string, set map[string]string, unset []string) (gen int64, names []string, err error)
	FunctionEnv(ctx context.Context, ref string) (gen int64, names []string, err error)
}

const maxEnvNames = 256

type functionJSON struct {
	Ref      string         `json:"ref"`
	Function store.Function `json:"function"`
}

type functionsJSON struct {
	Ref       string           `json:"ref"`
	Functions []store.Function `json:"functions"`
}

type fnEnvJSON struct {
	Ref        string   `json:"ref"`
	Generation int64    `json:"generation"`
	Names      []string `json:"names"`
}

func (a *api) routeFunctions(m *http.ServeMux) {
	m.HandleFunc("PUT /v1/projects/{ref}/functions/{slug}", a.fnMutation(svccfg.BundleMaxBytes, a.deployFunction))
	m.HandleFunc("GET /v1/projects/{ref}/functions", read(a.listFunctions))
	m.HandleFunc("GET /v1/projects/{ref}/functions/{slug}", read(a.showFunction))
	m.HandleFunc("DELETE /v1/projects/{ref}/functions/{slug}", a.fnMutation(maxBody, a.deleteFunction))
	m.HandleFunc("GET /v1/projects/{ref}/functions-env", read(a.functionEnv))
	m.HandleFunc("PUT /v1/projects/{ref}/functions-env", a.fnMutation(maxBody, a.setFunctionEnv))
}

// fnMutation serves a functions write: refused while containment is not
// verified or on a daemon without functions; the body capped at limit.
func (a *api) fnMutation(limit int64, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		serveLimited(http.StatusOK, limit, func(r *http.Request) (any, error) {
			if !a.ops.ContainmentOK() {
				return nil, &apiError{http.StatusServiceUnavailable, "containment_failed",
					"the node's containment is not verified; mutations are refused until it is (see 'supapace node check')"}
			}
			if _, ok := a.ops.(fnOps); !ok {
				return nil, &apiError{http.StatusServiceUnavailable, "not_built", "this daemon does not serve functions"}
			}
			v, err := h(r)
			return v, fnError(err)
		})(w, r)
	}
}

// fnError gives a functions call's refusals their codes.
func fnError(err error) error {
	switch {
	case errors.Is(err, saga.ErrFnInput):
		return badRequest("%s", err.Error())
	case errors.Is(err, store.ErrNotFound):
		return notFound("no such function")
	}
	return err
}

// fnProject checks the path's ref names a project.
func (a *api) fnProject(r *http.Request) (string, error) {
	ref, err := pathRef(r)
	if err != nil {
		return "", err
	}
	if _, err := a.st.GetProject(r.Context(), ref); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", notFound("no such project")
		}
		return "", err
	}
	return ref, nil
}

func (a *api) deployFunction(r *http.Request) (any, error) {
	ref, err := a.fnProject(r)
	if err != nil {
		return nil, err
	}
	verify := true
	switch q := r.URL.Query(); {
	case len(q) == 0:
	case len(q) == 1 && len(q["verify_jwt"]) == 1 && slices.Contains([]string{"true", "false"}, q.Get("verify_jwt")):
		verify = q.Get("verify_jwt") == "true"
	default:
		return nil, badRequest("the only parameter is verify_jwt=true or verify_jwt=false")
	}
	b, err := io.ReadAll(r.Body)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return nil, &apiError{http.StatusRequestEntityTooLarge, "too_large", "a bundle is at most 20 MiB (and at most 1/64 of the runtime's memory)"}
	case err != nil:
		return nil, badRequest("the bundle could not be read")
	}
	f, err := a.ops.(fnOps).DeployFunction(r.Context(), ref, r.PathValue("slug"), verify, b)
	if err != nil {
		return nil, err
	}
	return functionJSON{ref, f}, nil
}

func (a *api) listFunctions(r *http.Request) (any, error) {
	ref, err := a.fnProject(r)
	if err != nil {
		return nil, err
	}
	fs, err := a.st.ListFunctions(r.Context(), ref)
	if err != nil {
		return nil, err
	}
	return functionsJSON{ref, append([]store.Function{}, fs...)}, nil
}

func (a *api) showFunction(r *http.Request) (any, error) {
	ref, err := a.fnProject(r)
	if err != nil {
		return nil, err
	}
	fs, err := a.st.ListFunctions(r.Context(), ref)
	if err != nil {
		return nil, err
	}
	for _, f := range fs {
		if f.Slug == r.PathValue("slug") {
			return functionJSON{ref, f}, nil
		}
	}
	return nil, notFound("no such function")
}

func (a *api) deleteFunction(r *http.Request) (any, error) {
	ref, err := a.fnProject(r)
	if err != nil {
		return nil, err
	}
	slug := r.PathValue("slug")
	if err := a.ops.(fnOps).DeleteFunction(r.Context(), ref, slug); err != nil {
		return nil, err
	}
	return struct {
		Ref     string `json:"ref"`
		Slug    string `json:"slug"`
		Deleted bool   `json:"deleted"`
	}{ref, slug, true}, nil
}

func (a *api) functionEnv(r *http.Request) (any, error) {
	ref, err := a.fnProject(r)
	if err != nil {
		return nil, err
	}
	fo, ok := a.ops.(fnOps)
	if !ok {
		return nil, &apiError{http.StatusServiceUnavailable, "not_built", "this daemon does not serve functions"}
	}
	gen, names, err := fo.FunctionEnv(r.Context(), ref)
	if err != nil {
		return nil, err
	}
	return fnEnvJSON{ref, gen, append([]string{}, names...)}, nil
}

func (a *api) setFunctionEnv(r *http.Request) (any, error) {
	ref, err := a.fnProject(r)
	if err != nil {
		return nil, err
	}
	var req struct {
		Set   map[string]string `json:"set"`
		Unset []string          `json:"unset"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() {
		return nil, badRequest("want {\"set\": {NAME: VALUE}, \"unset\": [NAME]}")
	}
	if len(req.Set)+len(req.Unset) == 0 || len(req.Set)+len(req.Unset) > maxEnvNames {
		return nil, badRequest("set or unset 1 to %d names", maxEnvNames)
	}
	gen, names, err := a.ops.(fnOps).SetFunctionEnv(r.Context(), ref, req.Set, req.Unset)
	if err != nil {
		return nil, err
	}
	return fnEnvJSON{ref, gen, append([]string{}, names...)}, nil
}
