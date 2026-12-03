package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Amphoze/supapace/internal/store"
)

// The services read and the switch: a read shows every service off, then
// one enable is queued as the operation service with its settings; a
// setting of another service, a setting with enabled false, a missing
// enabled, an unknown service and a second switch while one is open are
// refused. The project shows its enabled services.
func TestAPI_Services(t *testing.T) {
	e := newEnv(t)
	m := e.create(t, demoRef)
	e.activate(t, demoRef, m.OperationID)
	path := "/v1/projects/" + demoRef + "/services"
	var got servicesJSON
	strict(t, e.wantOK(t, "GET", path, "", 200), &got)
	if got.Storage != nil || got.Realtime != nil || got.Functions != nil || got.Notice != "" {
		t.Fatalf("services %+v", got)
	}
	for body, code := range map[string]string{
		`{"enabled":true,"max_sockets":5}`: "bad_request",
		`{"enabled":false,"quota_mb":5}`:   "bad_request",
		`{"quota_mb":5}`:                   "bad_request",
		`{"enabled":true,"extra":1}`:       "bad_request",
		`{"enabled":true,"quota_mb":-1}`:   "conflict",
	} {
		e.wantCode(t, "PUT", path+"/storage", body, map[string]int{"bad_request": 400, "conflict": 409}[code], code)
	}
	e.wantCode(t, "PUT", path+"/vectors", `{"enabled":true}`, 404, "not_found")
	var mu mutation
	strict(t, e.wantOK(t, "PUT", path+"/storage", `{"enabled":true,"quota_mb":2048}`, http.StatusAccepted), &mu)
	op, err := e.st.GetOperation(context.Background(), mu.OperationID)
	must(t, err)
	var params struct {
		Service string `json:"service"`
		Enable  bool   `json:"enable"`
		Target  struct {
			Services struct {
				Storage struct {
					QuotaMB int `json:"quota_mb"`
				} `json:"storage"`
			} `json:"services"`
		} `json:"target"`
	}
	must(t, json.Unmarshal(op.Params, &params))
	if op.Kind != "service" || params.Service != "storage" || !params.Enable || params.Target.Services.Storage.QuotaMB != 2048 {
		t.Fatalf("operation %s %s", op.Kind, op.Params)
	}
	e.wantCode(t, "PUT", path+"/realtime", `{"enabled":true}`, 409, "conflict")

	// Stored by the operation: the read and the project show it.
	must(t, e.st.StartOperation(context.Background(), op.ID))
	must(t, e.st.StoreServices(context.Background(), op.ID, store.ServiceSettings{Storage: &store.StorageSettings{QuotaMB: 2048}}))
	strict(t, e.wantOK(t, "GET", path, "", 200), &got)
	if got.Storage == nil || got.Storage.QuotaMB != 2048 || got.Storage.FileSizeLimitMB != 50 || got.Notice != StorageNotice {
		t.Fatalf("services %+v", got)
	}
	var p struct {
		Services []string `json:"services"`
	}
	json.Unmarshal(e.wantOK(t, "GET", "/v1/projects/"+demoRef, "", 200), &p)
	if len(p.Services) != 1 || p.Services[0] != "storage" {
		t.Fatalf("project show services %v", p.Services)
	}
}

// A settings change cannot switch a service: the member is refused there,
// and the switch is the service operation's alone. Control: another member.
func TestAPI_SettingsPatchRefusesServices(t *testing.T) {
	e := newEnv(t)
	m := e.create(t, demoRef)
	e.activate(t, demoRef, m.OperationID)
	e.wantCode(t, "PATCH", "/v1/projects/"+demoRef+"/settings", `{"services":{"storage":{}}}`, 400, "bad_request")
	// The same members in another letter case are the same members.
	for _, body := range []string{`{"Services":{"storage":{}}}`, `{"Stopped":true}`, `{"STOPPED":true}`} {
		e.wantCode(t, "PATCH", "/v1/projects/"+demoRef+"/settings", body, 400, "bad_request")
	}
	set, err := e.st.GetSettings(context.Background(), demoRef)
	must(t, err)
	if set.Services != (store.ServiceSettings{}) {
		t.Fatalf("services %+v", set.Services)
	}
	// The control reaches the submission (this harness's operations refuse a
	// settings kind there): its member passed the checks the services member fails.
	if code, b := e.do(t, "PATCH", "/v1/projects/"+demoRef+"/settings", `{"aud":["x"]}`); code == 400 {
		t.Fatalf("control: %d %s", code, b)
	}
}

// An enable of a service that is on keeps every setting the request does not
// name; a named one changes, to false or to 0 (the default) too. A first
// enable, and one after a disable, take the defaults. Each step's target is
// stored as its operation would, so the next request reads it.
func TestAPI_ServiceEnableKeepsUnnamedSettings(t *testing.T) {
	steps := map[string][][2]string{ // request body, the service's member in the target ("null": off)
		"storage": {
			{`{"enabled":true}`, `{}`},
			{`{"enabled":true,"quota_mb":2048,"file_size_limit_mb":100}`, `{"quota_mb":2048,"file_size_limit_mb":100}`},
			{`{"enabled":true,"quota_mb":4096}`, `{"quota_mb":4096,"file_size_limit_mb":100}`},
			{`{"enabled":true}`, `{"quota_mb":4096,"file_size_limit_mb":100}`},
			{`{"enabled":true,"file_size_limit_mb":0}`, `{"quota_mb":4096}`},
			{`{"enabled":true,"quota_mb":null,"file_size_limit_mb":7}`, `{"file_size_limit_mb":7}`},
			{`{"enabled":false}`, `null`},
			{`{"enabled":true}`, `{}`},
		},
		"realtime": {
			{`{"enabled":true}`, `{}`},
			{`{"enabled":true,"service_role":true}`, `{"service_role":true}`},
			{`{"enabled":true,"max_sockets":50}`, `{"service_role":true,"max_sockets":50}`},
			{`{"enabled":true,"service_role":false}`, `{"max_sockets":50}`},
			{`{"enabled":true,"service_role":true,"max_sockets":0}`, `{"service_role":true}`},
			{`{"enabled":true,"max_sockets":60}`, `{"service_role":true,"max_sockets":60}`},
			{`{"enabled":true,"service_role":null}`, `{"max_sockets":60}`},
			{`{"enabled":false}`, `null`},
			{`{"enabled":true}`, `{}`},
		},
		"functions": {
			{`{"enabled":true}`, `{}`},
			{`{"enabled":true,"mem_mb":1024}`, `{"mem_mb":1024}`},
			{`{"enabled":true}`, `{"mem_mb":1024}`},
			{`{"enabled":true,"mem_mb":null}`, `{}`},
			{`{"enabled":true,"mem_mb":1024}`, `{"mem_mb":1024}`},
			{`{"enabled":true,"mem_mb":0}`, `{}`},
			{`{"enabled":false}`, `null`},
			{`{"enabled":true}`, `{}`},
		},
	}
	for svc, steps := range steps {
		t.Run(svc, func(t *testing.T) {
			e := newEnv(t)
			m := e.create(t, demoRef)
			e.activate(t, demoRef, m.OperationID)
			ctx := context.Background()
			for i, s := range steps {
				var mu mutation
				strict(t, e.wantOK(t, "PUT", "/v1/projects/"+demoRef+"/services/"+svc, s[0], http.StatusAccepted), &mu)
				op, err := e.st.GetOperation(ctx, mu.OperationID)
				must(t, err)
				var p store.ServiceParams
				must(t, json.Unmarshal(op.Params, &p))
				member, err := json.Marshal(map[string]any{"storage": p.Target.Services.Storage,
					"realtime": p.Target.Services.Realtime, "functions": p.Target.Services.Functions}[svc])
				must(t, err)
				if string(member) != s[1] {
					t.Fatalf("step %d %s: target %s, want %s", i, s[0], member, s[1])
				}
				must(t, e.st.StartOperation(ctx, op.ID))
				must(t, e.st.StoreServices(ctx, op.ID, p.Target.Services))
				must(t, e.st.FinishOperation(ctx, op.ID, "done", ""))
			}
		})
	}
}

// A null names a setting as false or 0 does: refused with enabled false and
// for another service; every bound is checked on the merged settings, so a
// value kept beside a named one out of its bounds changes nothing.
func TestAPI_ServiceEnableNullAndMergedBounds(t *testing.T) {
	e := newEnv(t)
	m := e.create(t, demoRef)
	e.activate(t, demoRef, m.OperationID)
	path := "/v1/projects/" + demoRef + "/services"
	e.wantCode(t, "PUT", path+"/realtime", `{"enabled":false,"service_role":null}`, 400, "bad_request")
	e.wantCode(t, "PUT", path+"/storage", `{"enabled":true,"max_sockets":null}`, 400, "bad_request")
	e.wantCode(t, "PUT", path+"/realtime", `{"enabled":true,"max_sockets":"5"}`, 400, "bad_request")
	ctx := context.Background()
	var mu mutation
	strict(t, e.wantOK(t, "PUT", path+"/storage", `{"enabled":true,"quota_mb":2048}`, http.StatusAccepted), &mu)
	op, err := e.st.GetOperation(ctx, mu.OperationID)
	must(t, err)
	var p store.ServiceParams
	must(t, json.Unmarshal(op.Params, &p))
	must(t, e.st.StartOperation(ctx, op.ID))
	must(t, e.st.StoreServices(ctx, op.ID, p.Target.Services))
	must(t, e.st.FinishOperation(ctx, op.ID, "done", ""))
	e.wantCode(t, "PUT", path+"/storage", `{"enabled":true,"file_size_limit_mb":5121}`, 409, "conflict")
	set, err := e.st.GetSettings(ctx, demoRef)
	must(t, err)
	if s := set.Services.Storage; s == nil || s.QuotaMB != 2048 || s.FileSizeLimitMB != 0 {
		t.Fatalf("storage after a refused enable: %+v", s)
	}
}
