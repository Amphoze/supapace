package adminapi

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/store"
)

type sharedDocT struct {
	Kids           []string `json:"kids"`
	Shared         bool     `json:"shared_with_projects"`
	SharedProjects []string `json:"shared_projects"`
}

func sharedDoc(t *testing.T, b []byte) sharedDocT {
	t.Helper()
	var d sharedDocT
	must(t, json.Unmarshal(b, &d))
	return d
}

// A dashboard key set that holds a key of a project. A project's platform
// key — anon or service_role — is refused whatever the request asserts. A
// project's issuer key is refused unless the request says the set is shared
// with projects; accepted, the answer names the projects, the row records
// the acceptance and `issuer show` reports it. The acceptance is of that one
// registration: the next set, a rotation or any other change, needs it again
// while a project still holds the key, and no longer once none does.
func TestIssuer_KeySharedWithAProject(t *testing.T) {
	e := newEnv(t)
	e.withDash(t, "dprj")
	e.create(t, demoRef)
	ctx := context.Background()
	gen := func() jwtx.Key {
		priv, kid, err := jwtx.GenerateKey()
		must(t, err)
		return jwtx.Key{KID: kid, Class: "issuer", Pub: &priv.PublicKey}
	}
	anon, svc, shared, own, next := gen(), gen(), gen(), gen(), gen()
	put := func(kid string, k jwtx.Key, class jwtx.Class) {
		t.Helper()
		row, err := store.KeyRowOf(demoRef, jwtx.Key{KID: kid, Class: class, Pub: k.Pub})
		must(t, err)
		must(t, e.st.PutKey(ctx, row))
	}
	put("anon-kid", anon, "anon")
	put("svc-kid", svc, "service_role")
	put("provider-key", shared, "issuer")
	body := func(flag bool, keys ...string) string {
		b := `{"issuer":"` + dashIss + `","client_id":"studio","authorize_url":"https://issuer.example.test/authorize","jwks":{"keys":[` + strings.Join(keys, ",") + `]}`
		if flag {
			b += `,"shared_with_projects":true`
		}
		return b + "}"
	}
	const path = "/v1/dashboard/issuer"
	stored := func() store.DashboardIssuer {
		t.Helper()
		d, err := e.st.GetDashboardIssuer(ctx)
		must(t, err)
		return d
	}

	// Platform keys: never, with the flag or without, under any kid, alone or beside a good key.
	for name, entry := range map[string]string{
		"the anon key":                      rsaEntry(anon, "a", ""),
		"the service_role key":              rsaEntry(svc, "s", ""),
		"the service_role key under its id": rsaEntry(svc, "svc-kid", ""),
	} {
		for _, flag := range []bool{false, true} {
			for _, keys := range [][]string{{entry}, {rsaEntry(own, "own", ""), entry}, {rsaEntry(shared, "p", ""), entry}} {
				eb := e.wantCode(t, "PUT", path, body(flag, keys...), 400, "bad_request")
				if !strings.Contains(eb.Message, "platform key of project "+demoRef) || !strings.Contains(eb.Message, "never accepted") {
					t.Errorf("%s, flag %v: %q", name, flag, eb.Message)
				}
			}
		}
	}
	e.wantCode(t, "GET", path, "", 404, "not_found") // nothing was stored

	// A project's issuer key without the assertion: refused, and the refusal names the flag and the project.
	eb := e.wantCode(t, "PUT", path, body(false, rsaEntry(own, "own", ""), rsaEntry(shared, "p", "")), 400, "bad_request")
	for _, s := range []string{"--shared-with-projects", "shared_with_projects", demoRef, "sign anyone in"} {
		if !strings.Contains(eb.Message, s) {
			t.Errorf("the refusal does not say %q: %q", s, eb.Message)
		}
	}
	e.wantCode(t, "GET", path, "", 404, "not_found")
	// Controls: a set no project holds is accepted without the flag, and with it; nothing is recorded.
	for _, flag := range []bool{false, true} {
		d := sharedDoc(t, e.wantOK(t, "PUT", path, body(flag, rsaEntry(own, "own", "")), 200))
		if d.Shared || d.SharedProjects == nil || len(d.SharedProjects) != 0 || stored().SharedWithProjects {
			t.Fatalf("no project holds the key, flag %v: %+v, stored %v", flag, d, stored().SharedWithProjects)
		}
	}

	// With the assertion: accepted, the projects named, the acceptance recorded and shown.
	d := sharedDoc(t, e.wantOK(t, "PUT", path, body(true, rsaEntry(shared, "p", "")), 200))
	if !d.Shared || !slices.Equal(d.SharedProjects, []string{demoRef}) || !stored().SharedWithProjects {
		t.Fatalf("accepted: %+v, stored %v", d, stored().SharedWithProjects)
	}
	if shown := sharedDoc(t, e.wantOK(t, "GET", path, "", 200)); !shown.Shared || !slices.Equal(shown.Kids, []string{"p"}) {
		t.Fatalf("show: %+v", shown)
	}

	// A rotation — the shared key kept beside a new one — without the flag: refused, the stored row untouched.
	before := stored()
	eb = e.wantCode(t, "PUT", path, body(false, rsaEntry(shared, "p", ""), rsaEntry(next, "p2", "")), 400, "bad_request")
	if !strings.Contains(eb.Message, "--shared-with-projects") {
		t.Errorf("the rotation's refusal: %q", eb.Message)
	}
	if after := stored(); string(after.JWKS) != string(before.JWKS) || !after.SharedWithProjects || !after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatal("a refused registration changed the stored one")
	}
	// The same registration again without the flag is refused too: the acceptance is not inherited.
	e.wantCode(t, "PUT", path, body(false, rsaEntry(shared, "p", "")), 400, "bad_request")
	// With the flag the rotation passes.
	d = sharedDoc(t, e.wantOK(t, "PUT", path, body(true, rsaEntry(shared, "p", ""), rsaEntry(next, "p2", "")), 200))
	if !d.Shared || !slices.Equal(d.SharedProjects, []string{demoRef}) || !slices.Equal(d.Kids, []string{"p", "p2"}) {
		t.Fatalf("rotation with the flag: %+v", d)
	}

	// The project side is not gated: a project may take the dashboard's key
	// as its issuer key. The dashboard's next plain registration then says
	// what it needs, naming the project.
	row, err := store.KeyRowOf(demoRef, jwtx.Key{KID: "now-shared", Class: "issuer", Pub: next.Pub})
	must(t, err)
	must(t, e.st.ReplaceIssuerKeys(ctx, activeOf(t, e, demoRef), []store.KeyRow{row}))
	eb = e.wantCode(t, "PUT", path, body(false, rsaEntry(next, "p2", "")), 400, "bad_request")
	if !strings.Contains(eb.Message, "--shared-with-projects") || !strings.Contains(eb.Message, demoRef) {
		t.Errorf("after the project took the key: %q", eb.Message)
	}
	// Once no project holds a key of the set, a plain registration passes and records nothing.
	d = sharedDoc(t, e.wantOK(t, "PUT", path, body(false, rsaEntry(shared, "p", "")), 200))
	if d.Shared || len(d.SharedProjects) != 0 || stored().SharedWithProjects {
		t.Fatalf("no project holds the key any more: %+v", d)
	}
	if shown := sharedDoc(t, e.wantOK(t, "GET", path, "", 200)); shown.Shared {
		t.Fatalf("show after a plain registration: %+v", shown)
	}
}

// activeOf makes ref active (its create finished) and returns it.
func activeOf(t *testing.T, e *env, ref string) string {
	t.Helper()
	p, err := e.st.GetProject(context.Background(), ref)
	must(t, err)
	if p.State != "active" {
		ops, err := e.st.ListOperations(context.Background(), ref)
		must(t, err)
		e.activate(t, ref, ops[len(ops)-1].ID)
	}
	return ref
}
