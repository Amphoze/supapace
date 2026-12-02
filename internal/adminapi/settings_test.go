package adminapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/store"
)

// settingsSaga stands in for the saga's side of the operation settings: it
// submits through the store and, unless hold is set, applies the target
// (step G1) and ends the operation, so that the next request sees it.
type settingsSaga struct {
	*fakeOps
	hold bool
}

func (s *settingsSaga) Submit(ctx context.Context, kind, ref string, params json.RawMessage) (int64, error) {
	if kind != "settings" {
		return s.fakeOps.Submit(ctx, kind, ref, params)
	}
	s.record("submit settings " + ref)
	s.mu.Lock()
	s.params = params
	err, before := s.submitErr, s.beforeSubmit
	s.mu.Unlock()
	if before != nil {
		before()
	}
	if err != nil {
		return 0, err
	}
	var p settingsParams
	dec := json.NewDecoder(strings.NewReader(string(params)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return 0, err
	}
	id, err := s.st.SubmitSettings(ctx, ref, p.Base, p.Target)
	if err != nil || s.hold {
		return id, err
	}
	if err := s.st.StartOperation(ctx, id); err != nil {
		return 0, err
	}
	if err := s.st.StoreSettings(ctx, id, p.Target); err != nil {
		return 0, err
	}
	return id, s.st.FinishOperation(ctx, id, "done", "")
}

func newSettingsEnv(t *testing.T) (*env, *settingsSaga) {
	t.Helper()
	e := newEnv(t)
	s := &settingsSaga{fakeOps: e.ops}
	e.h = New(e.st, e.kek, s, "sp.test", e.p)
	return e, s
}

// stored is the project's settings document as the store holds it.
func (e *env) stored(t *testing.T, ref string) store.ProjectSettings {
	t.Helper()
	p, err := e.st.GetSettings(context.Background(), ref)
	must(t, err)
	return p
}

// lastSettings decodes what the handler last handed to Submit.
func (s *settingsSaga) lastSettings(t *testing.T) settingsParams {
	t.Helper()
	s.mu.Lock()
	b := s.params
	s.mu.Unlock()
	var p settingsParams
	strict(t, b, &p)
	return p
}

func doc(t *testing.T, s string) store.ProjectSettings {
	t.Helper()
	var p store.ProjectSettings
	strict(t, []byte(s), &p)
	return p
}

func (e *env) setGUC(t *testing.T, ref, name, value string) {
	t.Helper()
	q := fmt.Sprintf(`update project set config = jsonb_set(config, '{guc}', coalesce(config->'guc', '{}') || jsonb_build_object('%s', '%s')) where ref = '%s'`,
		name, value, ref)
	if out, err := exec.Command("docker", "exec", dbName, "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-U", "supapaced",
		"-d", "supapaced", "-c", q).CombinedOutput(); err != nil {
		t.Fatalf("set %s: %v: %s", name, err, out)
	}
}

// A partial document is merged onto the stored one: members it names
// replace, null removes, an object it empties is gone, the rest stays; the
// operation carries the stored document as its base and the merge as its
// target. GET answers the stored document.
func TestPatch_MergesOntoTheStoredDocument(t *testing.T) {
	e, s := newSettingsEnv(t)
	e.active(t, demoRef)
	path := "/v1/projects/" + demoRef + "/settings"
	if b := e.wantOK(t, "GET", path, "", 200); string(b) != "{}\n" {
		t.Fatalf("a new project's settings: %s", b)
	}
	first := `{"api":{"schemas":["public","api_v1"],"max_rows":500},"rate":{"rps":10,"burst":20},"aud":["app"]}`
	var m mutation
	strict(t, e.wantOK(t, "PATCH", path, first, 202), &m)
	if m.Ref != demoRef || m.OperationID <= 0 {
		t.Fatalf("answer %+v", m)
	}
	if p := s.lastSettings(t); !reflect.DeepEqual(p.Base, store.ProjectSettings{}) || !reflect.DeepEqual(p.Target, doc(t, first)) {
		t.Fatalf("params %+v", p)
	}
	if o := e.op(t, m.OperationID); o.Kind != "settings" {
		t.Fatalf("operation %+v", o)
	}
	if got := e.wantOK(t, "GET", path, "", 200); !reflect.DeepEqual(doc(t, string(got)), doc(t, first)) {
		t.Fatalf("GET %s", got)
	}

	strict(t, e.wantOK(t, "PATCH", path, `{"api":{"max_rows":1000},"rate":null,"pooler":{"pool_size":3}}`, 202), &m)
	want := doc(t, `{"api":{"schemas":["public","api_v1"],"max_rows":1000},"pooler":{"pool_size":3},"aud":["app"]}`)
	if p := s.lastSettings(t); !reflect.DeepEqual(p.Base, doc(t, first)) || !reflect.DeepEqual(p.Target, want) {
		t.Fatalf("params %+v, want target %+v", p, want)
	}
	// Emptied objects go; an empty list is no list (for aud: no check).
	strict(t, e.wantOK(t, "PATCH", path, `{"pooler":{"pool_size":null},"aud":[],"api":{"schemas":null,"max_rows":null}}`, 202), &m)
	if got := e.stored(t, demoRef); !reflect.DeepEqual(got, store.ProjectSettings{}) {
		t.Fatalf("stored %+v", got)
	}
	// An empty patch submits the stored document unchanged: base equals target.
	strict(t, e.wantOK(t, "PATCH", path, `{}`, 202), &m)
	if p := s.lastSettings(t); !reflect.DeepEqual(p.Base, p.Target) {
		t.Fatalf("empty patch: %+v", p)
	}

	// The document changed between the read and the submission: refused.
	s.mu.Lock()
	s.beforeSubmit = func() {
		ctx := context.Background()
		id, err := e.st.SubmitSettings(ctx, demoRef, store.ProjectSettings{}, doc(t, `{"aud":["other"]}`))
		must(t, err)
		must(t, e.st.StartOperation(ctx, id))
		must(t, e.st.StoreSettings(ctx, id, doc(t, `{"aud":["other"]}`)))
		must(t, e.st.FinishOperation(ctx, id, "done", ""))
	}
	s.mu.Unlock()
	if eb := e.wantCode(t, "PATCH", path, `{"aud":["mine"]}`, 409, "conflict"); !strings.Contains(eb.Message, "changed meanwhile") {
		t.Fatalf("stale base: %q", eb.Message)
	}
	s.mu.Lock()
	s.beforeSubmit = nil
	s.mu.Unlock()

	// Refusals before anything is submitted.
	calls := len(s.Calls())
	for _, body := range []string{
		`[]`, `{"foo":1}`, `{"api":{"foo":1}}`, `{"api":{"MAX_ROWS":5}}`, `{"Api":{}}`, `{"api":{"max_rows":"5"}}`,
		`{"api":{"max_rows":1.5}}`, `{"stopped":true}`, `{"aud":"x"}`, `{"rate":{"rps":1,"rps":2}}`, `{} {}`,
	} {
		e.wantCode(t, "PATCH", path, body, 400, "bad_request")
	}
	e.wantCode(t, "PATCH", "/v1/projects/zzzzzzzzzzzzzzzzzzzz/settings", `{}`, 404, "not_found")
	e.wantCode(t, "GET", "/v1/projects/zzzzzzzzzzzzzzzzzzzz/settings", "", 404, "not_found")
	e.wantCode(t, "GET", "/v1/projects/BAD/settings", "", 400, "bad_ref")
	if got := len(s.Calls()); got != calls {
		t.Fatalf("a refused request was submitted: %v", s.Calls()[calls:])
	}
	// A saga that cannot take the kind (a daemon without the operation) is
	// answered conflict with its reason.
	s.mu.Lock()
	s.submitErr = fmt.Errorf("%w: operation kind %q cannot be submitted", store.ErrConflict, "settings")
	s.mu.Unlock()
	if eb := e.wantCode(t, "PATCH", path, `{}`, 409, "conflict"); !strings.Contains(eb.Message, "cannot be submitted") {
		t.Fatalf("%q", eb.Message)
	}
}

// Every bound, through the API, each refusal beside its permitted
// neighbour: a refusal is conflict and submits nothing.
func TestValidate_Table(t *testing.T) {
	e, s := newSettingsEnv(t)
	e.active(t, demoRef)
	path := "/v1/projects/" + demoRef + "/settings"
	names := func(n int) string {
		l := make([]string, n)
		for i := range l {
			l[i] = fmt.Sprintf(`"s%d"`, i)
		}
		return "[" + strings.Join(l, ",") + "]"
	}
	long := func(n int) string { return `"` + strings.Repeat("a", n) + `"` }
	for _, c := range []struct{ ok, refused string }{
		{`{"api":{"schemas":` + names(16) + `}}`, `{"api":{"schemas":` + names(17) + `}}`},
		{`{"api":{"extra_search_path":` + names(16) + `}}`, `{"api":{"extra_search_path":` + names(17) + `}}`},
		{`{"api":{"schemas":["pgx_a"]}}`, `{"api":{"schemas":["pg_a"]}}`},
		{`{"api":{"schemas":["public"]}}`, `{"api":{"schemas":["Public"]}}`},
		{`{"api":{"schemas":["supapace_x"]}}`, `{"api":{"schemas":["supapace"]}}`},
		{`{"api":{"schemas":["information"]}}`, `{"api":{"schemas":["information_schema"]}}`},
		{`{"api":{"extra_search_path":["pooler"]}}`, `{"api":{"extra_search_path":["supapace_pooler"]}}`},
		{`{"api":{"schemas":[` + long(63) + `]}}`, `{"api":{"schemas":[` + long(64) + `]}}`},
		{`{"api":{"max_rows":1000000}}`, `{"api":{"max_rows":1000001}}`},
		{`{"api":{"max_rows":1}}`, `{"api":{"max_rows":-1}}`},
		{`{"pooler":{"pool_size":16}}`, `{"pooler":{"pool_size":17}}`},
		{`{"pooler":{"pool_size":1}}`, `{"pooler":{"pool_size":-1}}`},
		{`{"pooler":{"max_clients":1000}}`, `{"pooler":{"max_clients":1001}}`},
		{`{"pooler":{"max_clients":1}}`, `{"pooler":{"max_clients":-1}}`},
		{`{"rate":{"rps":100000,"burst":100000}}`, `{"rate":{"rps":100001,"burst":100001}}`},
		{`{"rate":{"rps":1,"burst":1}}`, `{"rate":{"rps":0,"burst":0}}`},
		{`{"rate":{"rps":10,"burst":10}}`, `{"rate":{"rps":10,"burst":9}}`},
		{`{"rate":{"rps":10,"burst":100}}`, `{"rate":{"rps":10,"burst":101}}`},
		{`{"rate":{"rps":10,"burst":100}}`, `{"rate":{"rps":10}}`},
		{`{"aud":` + names(8) + `}`, `{"aud":` + names(9) + `}`},
		{`{"aud":[` + long(255) + `]}`, `{"aud":[` + long(256) + `]}`},
		{`{"aud":["a"]}`, `{"aud":[""]}`},
		{`{"aud":["a~"]}`, `{"aud":["a\u007f"]}`},
		{`{"backup":{"hour":23}}`, `{"backup":{"hour":24}}`},
		{`{"backup":{"hour":0}}`, `{"backup":{"hour":-1}}`},
	} {
		calls := len(s.Calls())
		e.wantCode(t, "PATCH", path, c.refused, 409, "conflict")
		if len(s.Calls()) != calls {
			t.Fatalf("%s submitted", c.refused)
		}
		e.wantOK(t, "PATCH", path, c.ok, 202)
		if got := e.stored(t, demoRef); !reflect.DeepEqual(got, doc(t, c.ok)) {
			t.Fatalf("%s stored as %+v", c.ok, got)
		}
		// Back to empty for the next pair.
		e.wantOK(t, "PATCH", path, `{"api":null,"pooler":null,"rate":null,"aud":null}`, 202)
	}

	// The pool size, the default included, follows the project's
	// max_connections; one that cannot be read is conflict.
	e.setGUC(t, demoRef, "max_connections", "75")
	e.wantCode(t, "PATCH", path, `{"pooler":{"max_clients":10}}`, 409, "conflict")
	e.wantOK(t, "PATCH", path, `{"api":{"max_rows":5}}`, 202)
	e.setGUC(t, demoRef, "max_connections", "84")
	e.wantOK(t, "PATCH", path, `{"pooler":{"max_clients":10}}`, 202)
	e.setGUC(t, demoRef, "max_connections", "many")
	if eb := e.wantCode(t, "PATCH", path, `{}`, 409, "conflict"); !strings.Contains(eb.Message, "not a connection count") {
		t.Fatalf("%q", eb.Message)
	}
}

// The allow list is refused as not offered, without asking for the node's
// addresses — the API has no way to ask; a document without a list passes.
func TestAllowList_RefusedWhileRestrictionsAreNotOffered(t *testing.T) {
	if poolcfg.RestrictionsOffered {
		t.Fatal("network restrictions are offered")
	}
	e, s := newSettingsEnv(t)
	e.active(t, demoRef)
	path := "/v1/projects/" + demoRef + "/settings"
	calls := len(s.Calls())
	eb := e.wantCode(t, "PATCH", path, `{"pooler":{"allow_list":["198.51.100.7/32"]}}`, 409, "conflict")
	if !strings.Contains(eb.Message, "network restrictions are not offered") || strings.Contains(eb.Message, "could not be read") {
		t.Fatalf("%q", eb.Message)
	}
	if len(s.Calls()) != calls {
		t.Fatal("the refused list was submitted")
	}
	e.wantOK(t, "PATCH", path, `{"pooler":{"allow_list":[],"max_clients":50}}`, 202)
	if got := e.stored(t, demoRef); got.Pooler == nil || got.Pooler.MaxClients != 50 || got.Pooler.AllowList != nil {
		t.Fatalf("stored %+v", got)
	}
}

// stop and start submit the stored document with only stopped changed; they
// take no body and do not hold the rest of the document to its bounds again.
func TestStopStart_SubmitTheStoredDocumentWithStopped(t *testing.T) {
	e, s := newSettingsEnv(t)
	e.active(t, demoRef)
	ctx := context.Background()
	// A stored pool size that no longer fits (max_connections was lowered).
	big := doc(t, `{"pooler":{"pool_size":16},"aud":["app"]}`)
	id, err := e.st.SubmitSettings(ctx, demoRef, store.ProjectSettings{}, big)
	must(t, err)
	must(t, e.st.StartOperation(ctx, id))
	must(t, e.st.StoreSettings(ctx, id, big))
	must(t, e.st.FinishOperation(ctx, id, "done", ""))
	e.setGUC(t, demoRef, "max_connections", "75")
	e.wantCode(t, "PATCH", "/v1/projects/"+demoRef+"/settings", `{"aud":["b"]}`, 409, "conflict")

	var m mutation
	strict(t, e.wantOK(t, "POST", "/v1/projects/"+demoRef+"/stop", "", 202), &m)
	stopped := big
	stopped.Stopped = true
	if p := s.lastSettings(t); !reflect.DeepEqual(p.Base, big) || !reflect.DeepEqual(p.Target, stopped) || m.Ref != demoRef {
		t.Fatalf("stop: %+v %+v", p, m)
	}
	if o := e.op(t, m.OperationID); o.Kind != "settings" {
		t.Fatalf("stop: %+v", o)
	}
	// A second stop: the same document again (the saga changes nothing).
	e.wantOK(t, "POST", "/v1/projects/"+demoRef+"/stop", "", 202)
	if p := s.lastSettings(t); !reflect.DeepEqual(p.Base, p.Target) {
		t.Fatalf("second stop: %+v", p)
	}
	strict(t, e.wantOK(t, "POST", "/v1/projects/"+demoRef+"/start", "", 202), &m)
	if p := s.lastSettings(t); !reflect.DeepEqual(p.Base, stopped) || !reflect.DeepEqual(p.Target, big) {
		t.Fatalf("start: %+v", p)
	}
	e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/stop", `{}`, 400, "bad_request")
	e.wantCode(t, "POST", "/v1/projects/zzzzzzzzzzzzzzzzzzzz/start", "", 404, "not_found")

	// A project that is not active: the store's conflict, nothing queued.
	s.hold = true
	e.wantOK(t, "POST", "/v1/projects/"+demoRef+"/stop", "", 202) // leaves an open operation
	if eb := e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/start", "", 409, "conflict"); eb.Message == "" {
		t.Fatal("no reason")
	}
	// Containment not verified: refused as every mutation is.
	s.failed = true
	e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/start", "", http.StatusServiceUnavailable, "containment_failed")
	e.wantCode(t, "PATCH", "/v1/projects/"+demoRef+"/settings", `{}`, http.StatusServiceUnavailable, "containment_failed")
}

// The services member is never offered: a PATCH naming it is refused, and a
// change of the other members carries the stored services through as they
// are.
func TestPatch_CarriesTheServicesThrough(t *testing.T) {
	e, s := newSettingsEnv(t)
	e.active(t, demoRef)
	q := `update project set settings = '{"services":{"storage":{"quota_mb":2048}}}' where ref = '` + demoRef + `'`
	if out, err := exec.Command("docker", "exec", dbName, "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-U", "supapaced",
		"-d", "supapaced", "-c", q).CombinedOutput(); err != nil {
		t.Fatalf("seed services: %v: %s", err, out)
	}
	path := "/v1/projects/" + demoRef + "/settings"
	calls := len(s.Calls())
	e.wantCode(t, "PATCH", path, `{"services":{"storage":null}}`, 400, "bad_request")
	e.wantCode(t, "PATCH", path, `{"services":null}`, 400, "bad_request")
	if len(s.Calls()) != calls {
		t.Fatal("a services change was submitted")
	}
	e.wantOK(t, "PATCH", path, `{"aud":["app"]}`, 202)
	got := e.stored(t, demoRef)
	if got.Services.Storage == nil || got.Services.Storage.QuotaMB != 2048 || !reflect.DeepEqual(got.Aud, []string{"app"}) {
		t.Fatalf("stored %+v", got)
	}
	e.wantOK(t, "POST", "/v1/projects/"+demoRef+"/stop", "", 202)
	if got := e.stored(t, demoRef); !got.Stopped || got.Services.Storage == nil {
		t.Fatalf("after stop %+v", got)
	}
}

// Member names are lower-case ASCII: the decoder folds a few other letters
// onto ASCII ones (the long s onto s), so such a name would reach a member
// past the checks made on the names as written — "stopped" above all.
func TestPatch_MemberNamesAreLowerCaseASCII(t *testing.T) {
	e, s := newSettingsEnv(t)
	e.active(t, demoRef)
	path := "/v1/projects/" + demoRef + "/settings"
	calls := len(s.Calls())
	for _, body := range []string{
		`{"ſtopped":true}`,
		`{"ſervices":{"storage":null}}`,
		`{"api":{"ſchemas":["public"]}}`,
		`{"api":{"max_rowſ":5}}`,
	} {
		e.wantCode(t, "PATCH", path, body, 400, "bad_request")
	}
	if len(s.Calls()) != calls {
		t.Fatal("a document with a folded member name was submitted")
	}
	// The control: the same members under their own names.
	e.wantOK(t, "PATCH", path, `{"api":{"schemas":["public"],"max_rows":5}}`, 202)
	if got := e.stored(t, demoRef); got.Stopped || got.API == nil || got.API.MaxRows != 5 {
		t.Fatalf("stored %+v", got)
	}
}
