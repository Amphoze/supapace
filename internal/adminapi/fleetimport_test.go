package adminapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/store"
)

type importOps struct {
	fakeOps
	err error

	ref     string
	epoch   uint64
	src     offsite.ImportSecrets
	blob    []byte
	drop    bool
	calls   []string
	authory string
	need    store.ImportNeed
}

func (f *importOps) FleetImportOffer(_ context.Context, ref string, epoch uint64, src offsite.ImportSecrets) ([]byte, error) {
	f.ref, f.epoch, f.src = ref, epoch, src
	return []byte("offer bytes"), f.err
}
func (f *importOps) FleetImportBundle(_ context.Context, ref string, b []byte) error {
	f.ref, f.blob = ref, b
	return f.err
}
func (f *importOps) FleetImportRecord(_ context.Context, ref string, r io.Reader) error {
	b, err := io.ReadAll(r)
	f.ref, f.blob = ref, b
	if err != nil {
		return err
	}
	return f.err
}
func (f *importOps) FleetImportRows(_ context.Context, ref string, drop bool) (int64, error) {
	f.ref, f.drop = ref, drop
	return 7, f.err
}
func (f *importOps) FleetImportPromote(_ context.Context, ref, authority string) (int64, error) {
	f.ref, f.authory = ref, authority
	return 8, f.err
}
func (f *importOps) FleetImportGiveBack(_ context.Context, ref string) ([]FleetSigned, error) {
	f.ref = ref
	return []FleetSigned{{Key: "owners/x/2.claim", Hash: "aa", Body: []byte("claim")}, {Key: "owners/x/2.release", Hash: "bb", Body: []byte("release")}}, f.err
}
func (f *importOps) FleetImportAdmission(_ context.Context, ref string, n store.ImportNeed) error {
	f.ref, f.need = ref, n
	return f.err
}
func (f *importOps) FleetImportWipe(_ context.Context, ref string) (int64, error) {
	f.ref = ref
	return 9, f.err
}

// importCall serves one request on the import routes alone.
func importCall(t *testing.T, ops Ops, method, path string, body io.Reader) (int, map[string]any, string) {
	t.Helper()
	a := &api{ops: ops}
	m := http.NewServeMux()
	a.routeFleetImport(m)
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(method, path, body))
	var v map[string]any
	json.Unmarshal(w.Body.Bytes(), &v)
	return w.Code, v, w.Body.String()
}

const (
	importRef   = "abcdefghij0123456789"
	offerSecret = "transfer-secret-of-the-test"
	offerBody   = `{"epoch":2,"source":"node-a","location":{"endpoint":"https://s3.example.test:9443","region":"us-east-1","path_style":true,` +
		`"ca_pem":"","bucket":"sp-a","prefix":"node-a"},"transfer":{"access_key":"transfer-access-of-the-test","secret_key":"` + offerSecret + `"}}`
)

func TestFleetImportRoutes(t *testing.T) {
	base := "/v1/fleet/import/" + importRef
	f := &importOps{}
	code, v, _ := importCall(t, f, "POST", base+"/offer", strings.NewReader(offerBody))
	if code != 200 || v["offer"] != base64.StdEncoding.EncodeToString([]byte("offer bytes")) {
		t.Fatalf("offer: %d %v", code, v)
	}
	if f.ref != importRef || f.epoch != 2 || f.src.Source != "node-a" || f.src.Location.Bucket != "sp-a" || !f.src.Location.PathStyle ||
		f.src.Transfer.AccessKey != "transfer-access-of-the-test" || f.src.Transfer.SecretKey != offerSecret || f.src.Key != nil {
		t.Fatalf("offer passed on as %d %s %+v", f.epoch, f.src.Source, f.src.Location)
	}
	for _, bad := range []string{
		strings.Replace(offerBody, `"epoch":2`, `"epoch":1`, 1),
		strings.Replace(offerBody, `"node-a",`, `"Node A",`, 1),
		strings.Replace(offerBody, `"secret_key":"`+offerSecret+`"`, `"secret_key":""`, 1),
		strings.Replace(offerBody, "https://", "http://", 1),
		strings.Replace(offerBody, `"epoch":2`, `"epoch":2,"extra":1`, 1),
		`[]`, ``,
	} {
		if code, v, _ := importCall(t, f, "POST", base+"/offer", strings.NewReader(bad)); code != 400 {
			t.Errorf("%.50s: %d %v", bad, code, v)
		}
	}
	if code, v, _ := importCall(t, f, "POST", "/v1/fleet/import/NOTAREF/offer", strings.NewReader(offerBody)); code != 400 || v["code"] != "bad_ref" {
		t.Errorf("bad ref: %d %v", code, v)
	}

	// The blobs: the raw body, 204 with nothing in the answer.
	code, _, raw := importCall(t, f, "PUT", base+"/bundle", strings.NewReader("sealed bundle"))
	if code != 204 || raw != "" || string(f.blob) != "sealed bundle" {
		t.Fatalf("bundle: %d %q %q", code, raw, f.blob)
	}
	code, _, raw = importCall(t, f, "PUT", base+"/record", strings.NewReader("k1\nk2\n"))
	if code != 204 || raw != "" || string(f.blob) != "k1\nk2\n" {
		t.Fatalf("record: %d %q %q", code, raw, f.blob)
	}
	// One byte over the bundle's bound is refused; at the bound it is taken.
	if code, v, _ := importCall(t, f, "PUT", base+"/bundle", bytes.NewReader(make([]byte, fleet.MaxBundle+1))); code != 413 {
		t.Errorf("a bundle over its bound: %d %v", code, v)
	}
	if code, _, _ := importCall(t, f, "PUT", base+"/bundle", bytes.NewReader(make([]byte, fleet.MaxBundle))); code != 204 || len(f.blob) != fleet.MaxBundle {
		t.Errorf("a bundle at its bound: %d", code)
	}

	code, v, _ = importCall(t, f, "POST", base+"/rows", strings.NewReader(`{"drop_members":true,"redeploy_functions":true}`))
	if code != 202 || v["operation"] != float64(7) || len(v) != 1 || !f.drop {
		t.Fatalf("rows: %d %v", code, v)
	}
	code, v, _ = importCall(t, f, "POST", base+"/promote", strings.NewReader(`{"authority":"release"}`))
	if code != 202 || v["operation"] != float64(8) || f.authory != "release" {
		t.Fatalf("promote: %d %v", code, v)
	}
	if code, v, _ := importCall(t, f, "POST", base+"/promote", strings.NewReader(`{"authority":"declaration"}`)); code != 400 {
		t.Errorf("promotion on another authority: %d %v", code, v)
	}
	code, v, _ = importCall(t, f, "POST", base+"/give-back", strings.NewReader(`{}`))
	toks, _ := v["tokens"].([]any)
	if code != 200 || len(toks) != 2 || toks[1].(map[string]any)["body"] != base64.StdEncoding.EncodeToString([]byte("release")) ||
		toks[0].(map[string]any)["key"] != "owners/x/2.claim" {
		t.Fatalf("give-back: %d %v", code, v)
	}
	code, v, _ = importCall(t, f, "POST", base+"/wipe", strings.NewReader(`{}`))
	if code != 202 || v["operation"] != float64(9) {
		t.Fatalf("wipe: %d %v", code, v)
	}
	if code, v, _ := importCall(t, f, "POST", base+"/wipe", strings.NewReader(`{"force":true}`)); code != 400 {
		t.Errorf("wipe with a member: %d %v", code, v)
	}
}

// The refusals keep their codes: a node in no fleet, the daemon's own
// refusals, the store's; an Ops without the import side answers 404; a
// queued route is refused while containment is not verified, and its control
// passes.
func TestFleetImportRoutes_Refusals(t *testing.T) {
	base := "/v1/fleet/import/" + importRef
	routes := []struct{ method, path, body string }{
		{"POST", "/offer", offerBody}, {"PUT", "/bundle", "b"}, {"PUT", "/record", "r"}, {"POST", "/rows", `{}`},
		{"POST", "/promote", `{"authority":"release"}`}, {"POST", "/give-back", `{}`}, {"POST", "/wipe", `{}`},
		{"POST", "/admission", `{"mem_mb":768,"pids":200,"conns":10}`},
	}
	for _, c := range []struct {
		err          error
		status       int
		code, inBody string
	}{
		{ErrNotInFleet, 409, "not_in_fleet", "fleet"},
		{&ImportRefusal{"ledger_unreadable", "the ledger did not answer"}, 409, "ledger_unreadable", "did not answer"},
		{fmt.Errorf("%w: project is active", store.ErrConflict), 409, "conflict", "project is active"},
		{fmt.Errorf("%w; it signs nothing", ErrNodeLost), 409, "node_lost", "declared lost"},
		{fmt.Errorf("%w: store down", fleet.ErrLostUnknown), 503, "ledger_unreadable", "try again"},
		{store.ErrNotFound, 404, "not_found", ""},
		{errors.New("a failure that names " + offerSecret), 500, "internal", "internal error"},
	} {
		for _, rt := range routes {
			code, v, raw := importCall(t, &importOps{err: c.err}, rt.method, base+rt.path, strings.NewReader(rt.body))
			if code != c.status || v["code"] != c.code || !strings.Contains(raw, c.inBody) || strings.Contains(raw, offerSecret) {
				t.Errorf("%s %s with %v: %d %s", rt.method, rt.path, c.err, code, raw)
			}
		}
	}
	for _, rt := range routes {
		if code, _, _ := importCall(t, &fakeOps{}, rt.method, base+rt.path, strings.NewReader(rt.body)); code != 404 {
			t.Errorf("%s %s without the import side: %d", rt.method, rt.path, code)
		}
		code, v, _ := importCall(t, &importOps{fakeOps: fakeOps{failed: true}}, rt.method, base+rt.path, strings.NewReader(rt.body))
		queued := rt.path == "/rows" || rt.path == "/promote" || rt.path == "/wipe"
		if queued && (code != 503 || v["code"] != "containment_failed") || !queued && code/100 != 2 {
			t.Errorf("%s %s while containment is not verified: %d %v", rt.method, rt.path, code, v)
		}
	}
}

// The admission route passes the import's figures on and answers whether the
// node admits them; a full node is node_full with its shortfall; figures out
// of bounds are refused before the node is asked.
func TestFleetImportAdmissionRoute(t *testing.T) {
	path := "/v1/fleet/import/" + importRef + "/admission"
	f := &importOps{}
	code, v, _ := importCall(t, f, "POST", path, strings.NewReader(`{"mem_mb":768,"pids":200,"conns":10}`))
	if code != 200 || v["admitted"] != true || f.ref != importRef || f.need != (store.ImportNeed{MemMB: 768, Pids: 200, Conns: 10}) {
		t.Fatalf("admitted: %d %v %+v", code, v, f.need)
	}
	f = &importOps{err: fmt.Errorf("%w: admission ceiling reached: a project needs 768 MiB", store.ErrNodeFull)}
	if code, v, _ := importCall(t, f, "POST", path, strings.NewReader(`{"mem_mb":768,"pids":200,"conns":10}`)); code != 409 || v["code"] != "node_full" ||
		v["message"] != "admission ceiling reached: a project needs 768 MiB" {
		t.Errorf("full: %d %v", code, v)
	}
	for _, bad := range []string{`{"mem_mb":0,"pids":200}`, `{"mem_mb":768,"pids":0}`, `{"mem_mb":768,"pids":1,"conns":-1}`, `{"mem_mb":1,"pids":1,"x":1}`} {
		f := &importOps{}
		if code, _, _ := importCall(t, f, "POST", path, strings.NewReader(bad)); code != 400 || f.ref != "" {
			t.Errorf("%s: %d", bad, code)
		}
	}
}
