package adminapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// fnFake is fakeOps with the functions calls: it records them and answers
// err when set.
type fnFake struct {
	*fakeOps
	err   error
	got   []byte
	vars  map[string]string
	unset []string
}

func (f *fnFake) DeployFunction(_ context.Context, ref, slug string, verify bool, b []byte) (store.Function, error) {
	f.record(fmt.Sprintf("deploy %s %s %v", ref, slug, verify))
	f.got = b
	return store.Function{Slug: slug, Version: 1, VerifyJWT: verify, SHA256: strings.Repeat("0", 64), Bytes: int64(len(b))}, f.err
}

func (f *fnFake) DeleteFunction(_ context.Context, ref, slug string) error {
	f.record("delete " + ref + " " + slug)
	return f.err
}

func (f *fnFake) SetFunctionEnv(_ context.Context, ref string, set map[string]string, unset []string) (int64, []string, error) {
	f.vars, f.unset = set, unset
	return 4, []string{"A", "B"}, f.err
}

func (f *fnFake) FunctionEnv(context.Context, string) (int64, []string, error) {
	return 3, []string{"A"}, f.err
}

func TestAPI_Functions(t *testing.T) {
	e := newEnv(t)
	ref := "aaaaaaaaaaaaaaaaaaa1"
	op := e.create(t, ref)
	e.activate(t, ref, op.OperationID)
	path := "/v1/projects/" + ref + "/functions"

	// A daemon without the calls.
	e.wantCode(t, "PUT", path+"/hello", "x", http.StatusServiceUnavailable, "not_built")

	f := &fnFake{fakeOps: e.ops}
	e.h = New(e.st, e.kek, f, "sp.test", e.p)
	var got functionJSON
	strict(t, e.wantOK(t, "PUT", path+"/hello?verify_jwt=false", "bundle bytes", 200), &got)
	if got.Ref != ref || got.Function.Slug != "hello" || got.Function.VerifyJWT || string(f.got) != "bundle bytes" {
		t.Errorf("deploy answered %+v, got body %q", got, f.got)
	}
	e.wantOK(t, "PUT", path+"/hello", "b", 200)
	if c := f.Calls(); c[len(c)-1] != "deploy "+ref+" hello true" {
		t.Errorf("verify_jwt by default: %v", c)
	}
	for _, q := range []string{"?verify_jwt=yes", "?verify_jwt=true&verify_jwt=true", "?x=1", "?verify_jwt=true&x=1"} {
		e.wantCode(t, "PUT", path+"/hello"+q, "b", http.StatusBadRequest, "bad_request")
	}
	// The body cap: one byte over BundleMaxBytes is 413 and never reaches the daemon.
	n := len(f.Calls())
	r := httptest.NewRequest("PUT", path+"/hello", strings.NewReader(strings.Repeat("x", svccfg.BundleMaxBytes+1)))
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge || len(f.Calls()) != n {
		t.Errorf("over the cap: %d %s, calls %v", w.Code, w.Body, f.Calls()[n:])
	}
	// Refusals of the daemon keep their codes.
	f.err = fmt.Errorf("%w: no SHA-256 module checksums", saga.ErrFnInput)
	e.wantCode(t, "PUT", path+"/hello", "b", http.StatusBadRequest, "bad_request")
	f.err = saga.ErrFnBusy
	e.wantCode(t, "PUT", path+"/hello", "b", http.StatusConflict, "conflict")
	f.err = store.ErrNotFound
	if eb := e.wantCode(t, "DELETE", path+"/hello", "", http.StatusNotFound, "not_found"); !strings.Contains(eb.Message, "function") {
		t.Errorf("delete of an unknown function: %q", eb.Message)
	}
	f.err = nil
	e.wantCode(t, "PUT", "/v1/projects/bbbbbbbbbbbbbbbbbbb2/functions/hello", "b", http.StatusNotFound, "not_found")

	// The environment: names out, values never.
	b := e.wantOK(t, "PUT", "/v1/projects/"+ref+"/functions-env", `{"set":{"A":"secret-value"},"unset":["B"]}`, 200)
	if strings.Contains(string(b), "secret-value") || f.vars["A"] != "secret-value" || f.unset[0] != "B" {
		t.Errorf("env set answered %s; daemon got %v %v", b, f.vars, f.unset)
	}
	var env fnEnvJSON
	strict(t, e.wantOK(t, "GET", "/v1/projects/"+ref+"/functions-env", "", 200), &env)
	if env.Generation != 3 || len(env.Names) != 1 {
		t.Errorf("env list %+v", env)
	}
	for _, body := range []string{`{}`, `{"set":{}}`, `{"set":{"A":"1"},"other":1}`, `{"set":{"A":"1"}} {}`, `[]`} {
		e.wantCode(t, "PUT", "/v1/projects/"+ref+"/functions-env", body, http.StatusBadRequest, "bad_request")
	}
	many := make([]string, maxEnvNames+1) // one name over what a call may carry; control: that many pass the count
	for i := range many {
		many[i] = fmt.Sprintf(`"N%d"`, i)
	}
	e.wantCode(t, "PUT", "/v1/projects/"+ref+"/functions-env", `{"unset":[`+strings.Join(many, ",")+`]}`, http.StatusBadRequest, "bad_request")
	e.wantOK(t, "PUT", "/v1/projects/"+ref+"/functions-env", `{"unset":[`+strings.Join(many[1:], ",")+`]}`, 200)

	// Containment not verified: every write refused, reads served.
	e.ops.failed = true
	e.wantCode(t, "PUT", path+"/hello", "b", http.StatusServiceUnavailable, "containment_failed")
	e.wantCode(t, "PUT", "/v1/projects/"+ref+"/functions-env", `{"unset":["A"]}`, http.StatusServiceUnavailable, "containment_failed")
	e.wantCode(t, "DELETE", path+"/hello", "", http.StatusServiceUnavailable, "containment_failed")
	var list functionsJSON
	strict(t, e.wantOK(t, "GET", path, "", 200), &list)
	if list.Ref != ref || list.Functions == nil {
		t.Errorf("list %+v", list)
	}
}
