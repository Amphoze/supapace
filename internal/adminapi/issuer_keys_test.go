package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/store"
)

// issuerCap is the daemon's capability: the store's own commit, then the
// outcome the test sets.
type issuerCap struct {
	st      *store.Store
	calls   *[]string
	outcome *RotationOutcome
}

func (c issuerCap) SetIssuerKeys(ctx context.Context, ref string, rows []store.KeyRow) (RotationOutcome, error) {
	*c.calls = append(*c.calls, "set-issuer-keys "+ref)
	if err := c.st.ReplaceIssuerKeys(ctx, ref, rows); err != nil {
		return RotationOutcome{}, err
	}
	return *c.outcome, nil
}

func issuerKids(t *testing.T, e *env, ref string) []string {
	t.Helper()
	rows, err := e.st.ListKeys(context.Background(), ref)
	must(t, err)
	var kids []string
	for _, r := range rows {
		if r.Class == "issuer" {
			kids = append(kids, r.KID)
		}
	}
	slices.Sort(kids)
	return kids
}

// PUT /v1/projects/{ref}/issuer-keys replaces the project's issuer key set
// with the checks of a create — 1 to 16 RSA signing keys, a kid each, no
// private member — and refuses a platform key of the project. What is stored
// is the parser's re-encoding, and the answer names the kids and what the
// daemon did at each holder of a copy.
func TestIssuerKeys_Replace(t *testing.T) {
	e := newEnv(t)
	e.active(t, demoRef)
	ctx := context.Background()
	var calls []string
	outcome := RotationOutcome{Gateway: "done", Rest: "done", Functions: "skipped: not enabled"}
	e.h = New(e.st, e.kek, struct {
		*fakeOps
		issuerCap
	}{e.ops, issuerCap{e.st, &calls, &outcome}}, "sp.test", e.p)
	path := "/v1/projects/" + demoRef + "/issuer-keys"
	gen := func() jwtx.Key {
		priv, kid, err := jwtx.GenerateKey()
		must(t, err)
		return jwtx.Key{KID: kid, Class: "issuer", Pub: &priv.PublicKey}
	}
	anon, svc, k0, k1 := gen(), gen(), gen(), gen()
	for kid, k := range map[string]struct {
		key   jwtx.Key
		class jwtx.Class
	}{"anon-kid": {anon, "anon"}, "svc-kid": {svc, "service_role"}, "old": {k0, "issuer"}} {
		row, err := store.KeyRowOf(demoRef, jwtx.Key{KID: kid, Class: k.class, Pub: k.key.Pub})
		must(t, err)
		must(t, e.st.PutKey(ctx, row))
	}
	before := issuerKids(t, e, demoRef)
	if !slices.Contains(before, "old") {
		t.Fatalf("fixture keys %v", before)
	}

	var doc struct {
		Ref        string   `json:"ref"`
		IssuerKeys string   `json:"issuer_keys"`
		Kids       []string `json:"kids"`
		Rotation   struct {
			Gateway, Rest, Functions string
		} `json:"rotation"`
	}
	set := `{"keys":[` + rsaEntry(k1, "new-1", `,"use":"sig","alg":"RS256"`) + `,` + rsaEntry(k0, "old-renamed", "") + `,{"kty":"EC","kid":"ec","crv":"P-256","x":"AA","y":"AA"}]}`
	var logged bytes.Buffer
	oldLog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(oldLog)
	strict(t, e.wantOK(t, "PUT", path, `{"jwks":`+set+`}`, 200), &doc)
	// The replacement leaves one line: the project and the key ids, no key.
	if l := logged.String(); strings.Count(l, "project issuer key set replaced") != 1 || !strings.Contains(l, demoRef) ||
		!strings.Contains(l, "new-1 old-renamed") || strings.Contains(l, b64n(k1)[:32]) {
		t.Errorf("the log after a replacement: %q", l)
	}
	if doc.Ref != demoRef || doc.IssuerKeys != "replaced" || !slices.Equal(doc.Kids, []string{"new-1", "old-renamed"}) ||
		doc.Rotation.Gateway != "done" || doc.Rotation.Rest != "done" || doc.Rotation.Functions != "skipped: not enabled" {
		t.Fatalf("%+v", doc)
	}
	if got := issuerKids(t, e, demoRef); !slices.Equal(got, []string{"new-1", "old-renamed"}) {
		t.Fatalf("stored issuer keys %v: the old set is not replaced whole", got)
	}
	rows, err := e.st.ListKeys(ctx, demoRef)
	must(t, err)
	for _, r := range rows {
		var j map[string]any
		must(t, json.Unmarshal(r.JWK, &j))
		if r.Class == "issuer" && (j["kty"] != "RSA" || j["d"] != nil) {
			t.Errorf("stored key %s: %s", r.KID, r.JWK)
		}
	}
	if n := len(rows); n != 4 {
		t.Fatalf("%d key rows, want the two platform keys and two issuer keys", n)
	}

	// Committed, a copy not yet replaced: 503 with the same document.
	outcome = RotationOutcome{Gateway: "done", Rest: "failed: no signal", Err: errors.New("key set: no signal")}
	code, b := e.do(t, "PUT", path, `{"jwks":{"keys":[`+rsaEntry(k1, "new-2", "")+`]}}`)
	if code != 503 || !strings.Contains(string(b), `"not_in_force"`) || !strings.Contains(string(b), `"new-2"`) || !strings.Contains(string(b), "failed: no signal") {
		t.Fatalf("not in force: %d %s", code, b)
	}
	if got := issuerKids(t, e, demoRef); !slices.Equal(got, []string{"new-2"}) {
		t.Fatalf("a committed set is not stored: %v", got)
	}
	outcome = RotationOutcome{Gateway: "done", Rest: "done"}

	// Refusals: nothing stored, and but for the platform-key cases the daemon is not asked.
	asked := len(calls)
	many := make([]string, 17)
	for i := range many {
		many[i] = rsaEntry(k1, "k"+string(rune('a'+i)), "")
	}
	small := `{"kty":"RSA","kid":"small","n":"` + strings.Repeat("A", 171) + `","e":"AQAB"}`
	for name, body := range map[string]string{
		"no body":            ``,
		"no jwks":            `{}`,
		"an empty set":       `{"jwks":{"keys":[]}}`,
		"only another type":  `{"jwks":{"keys":[{"kty":"EC","kid":"ec","crv":"P-256","x":"AA","y":"AA"}]}}`,
		"seventeen keys":     `{"jwks":{"keys":[` + strings.Join(many, ",") + `]}}`,
		"no kid":             `{"jwks":{"keys":[{"kty":"RSA","n":"` + b64n(k1) + `","e":"AQAB"}]}}`,
		"a kid twice":        `{"jwks":{"keys":[` + rsaEntry(k1, "a", "") + `,` + rsaEntry(k0, "a", "") + `]}}`,
		"a private member":   `{"jwks":{"keys":[` + rsaEntry(k1, "a", `,"d":"AQAB"`) + `]}}`,
		"a key of 1024 bits": `{"jwks":{"keys":[` + small + `]}}`,
		"an unknown member":  `{"jwks":{"keys":[` + rsaEntry(k1, "a", "") + `]},"ref":"x"}`,
		"not a key set":      `{"jwks":"x"}`,
	} {
		if code, b := e.do(t, "PUT", path, body); code != 400 {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}
	if len(calls) != asked {
		t.Errorf("a malformed set reached the daemon: %v", calls[asked:])
	}
	for name, body := range map[string]string{
		"the anon key's kid":                `{"jwks":{"keys":[` + rsaEntry(k1, "anon-kid", "") + `]}}`,
		"the service key's kid":             `{"jwks":{"keys":[` + rsaEntry(k1, "svc-kid", "") + `]}}`,
		"the anon key under a new kid":      `{"jwks":{"keys":[` + rsaEntry(anon, "renamed", "") + `]}}`,
		"the service key beside a good one": `{"jwks":{"keys":[` + rsaEntry(k0, "fine", "") + `,` + rsaEntry(svc, "renamed", "") + `]}}`,
	} {
		eb := e.wantCode(t, "PUT", path, body, 409, "conflict")
		if !strings.Contains(eb.Message, "platform") {
			t.Errorf("%s: %q", name, eb.Message)
		}
	}
	if got := issuerKids(t, e, demoRef); !slices.Equal(got, []string{"new-2"}) {
		t.Fatalf("a refused set changed the stored one: %v", got)
	}
	e.wantCode(t, "PUT", "/v1/projects/zzzzzzzzzzzzzzzzzzzz/issuer-keys", `{"jwks":{"keys":[`+rsaEntry(k1, "a", "")+`]}}`, 404, "not_found")

	// A daemon without the capability changes nothing.
	e.h = New(e.st, e.kek, e.ops, "sp.test", e.p)
	eb := e.wantCode(t, "PUT", path, `{"jwks":{"keys":[`+rsaEntry(k1, "x", "")+`]}}`, 409, "conflict")
	if !strings.Contains(eb.Message, "nothing was changed") || !slices.Equal(issuerKids(t, e, demoRef), []string{"new-2"}) {
		t.Fatalf("no capability: %q", eb.Message)
	}
}
