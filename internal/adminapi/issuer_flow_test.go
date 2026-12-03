package adminapi

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
)

// codeBody is a registration of the code flow with extra members.
func codeBody(t *testing.T, extra string) string {
	t.Helper()
	return `{"issuer":"` + dashIss + `","client_id":"studio","authorize_url":"https://issuer.example.test/authorize",` +
		`"jwks":{"keys":[` + rsaEntry(dashKey(t, 0), "d0", "") + `]}` + extra + `}`
}

// A registration of the code flow stores the token endpoint, the secret
// sealed with the node key and the authority; the answers say that a secret
// is set and never what it is. The implicit flow is the default, shows none
// of the three, and a registration replaced by an implicit one keeps none.
func TestIssuer_CodeFlow_StoredSealed_NeverShown(t *testing.T) {
	e := newEnv(t)
	e.withDash(t, "dprj")
	const secret = "s3cr3t~of-the-client"
	srv := httptest.NewTLSServer(nil)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	srv.Close()
	caJSON, _ := json.Marshal(ca)
	type docT struct {
		Flow         string `json:"flow"`
		TokenURL     string `json:"token_url"`
		ClientSecret string `json:"client_secret"`
		TokenCA      *bool  `json:"token_ca"`
	}
	check := func(name string, b []byte, want docT, ca bool) {
		t.Helper()
		var d docT
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatal(err)
		}
		if d.Flow != want.Flow || d.TokenURL != want.TokenURL || d.ClientSecret != want.ClientSecret || (d.TokenCA != nil) != (want.Flow == "code") ||
			d.TokenCA != nil && *d.TokenCA != ca || strings.Contains(string(b), secret) {
			t.Errorf("%s: %s", name, b)
		}
	}
	full := docT{Flow: "code", TokenURL: "https://issuer.example.test/token", ClientSecret: "set"}
	b := e.wantOK(t, "PUT", "/v1/dashboard/issuer", codeBody(t, `,"flow":"code","token_url":"https://issuer.example.test/token","client_secret":"`+secret+`","token_ca":`+string(caJSON)), 200)
	check("set", b, full, true)
	check("show", e.wantOK(t, "GET", "/v1/dashboard/issuer", "", 200), full, true)
	row, err := e.st.GetDashboardIssuer(context.Background())
	must(t, err)
	if row.Flow != store.FlowCode || row.TokenURL != full.TokenURL || row.TokenCA != ca || strings.Contains(string(row.ClientSecret), secret) {
		t.Fatalf("stored row %+v", row)
	}
	plain, err := secrets.OpenNode(e.kek, ClientSecretName, row.ClientSecret)
	if err != nil || string(plain) != secret {
		t.Fatalf("the stored secret does not open to the one given: %v", err)
	}
	if _, err := secrets.OpenNode(e.kek, "another.name", row.ClientSecret); err == nil {
		t.Error("the sealed secret opens under another name")
	}

	// A public client: no secret, the system's authorities.
	b = e.wantOK(t, "PUT", "/v1/dashboard/issuer", codeBody(t, `,"flow":"code","token_url":"https://issuer.example.test/token"`), 200)
	check("public client", b, docT{Flow: "code", TokenURL: full.TokenURL, ClientSecret: "none"}, false)
	if row, _ = e.st.GetDashboardIssuer(context.Background()); row.ClientSecret != nil || row.TokenCA != "" {
		t.Errorf("the earlier secret or authority was kept: %+v", row)
	}

	// The default, and "implicit" said: nothing of the code flow.
	for _, extra := range []string{``, `,"flow":"implicit"`} {
		b = e.wantOK(t, "PUT", "/v1/dashboard/issuer", codeBody(t, extra), 200)
		check("implicit"+extra, b, docT{Flow: "implicit"}, false)
		if strings.Contains(string(b), "token_url") || strings.Contains(string(b), "client_secret") || strings.Contains(string(b), "token_ca") {
			t.Errorf("an implicit registration shows a member of the code flow: %s", b)
		}
	}
	if row, _ = e.st.GetDashboardIssuer(context.Background()); row.Flow != store.FlowImplicit || row.TokenURL != "" {
		t.Errorf("stored row %+v", row)
	}
}

// Every registration of the code flow that could send the code somewhere
// unintended, or keep something the flow does not use, is refused whole.
func TestIssuer_CodeFlow_Refusals(t *testing.T) {
	e := newEnv(t)
	e.withDash(t, "dprj")
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}))
	keyJSON, _ := json.Marshal(key)
	// A certificate that parses, so that the text before it is all that is wrong.
	srv := httptest.NewTLSServer(nil)
	good := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	srv.Close()
	ledJSON, _ := json.Marshal("see below\n" + good)
	const tok = `,"token_url":"https://issuer.example.test/token"`
	for name, extra := range map[string]string{
		"code without a token endpoint":           `,"flow":"code"`,
		"a plain-http token endpoint":             `,"flow":"code","token_url":"http://issuer.example.test/token"`,
		"user information":                        `,"flow":"code","token_url":"https://u:p` + "@" + `issuer.example.test/token"`,
		"a fragment":                              `,"flow":"code","token_url":"https://issuer.example.test/token#x"`,
		"no host":                                 `,"flow":"code","token_url":"https:///token"`,
		"a space":                                 `,"flow":"code","token_url":"https://issuer.example.test/to ken"`,
		"another flow":                            `,"flow":"hybrid"` + tok,
		"implicit with a token endpoint":          `,"flow":"implicit"` + tok,
		"no flow with a token endpoint":           tok,
		"implicit with a secret":                  `,"client_secret":"s"`,
		"implicit with an authority":              `,"token_ca":"x"`,
		"a secret with a control byte":            `,"flow":"code"` + tok + `,"client_secret":"a\nb"`,
		"a secret over 255 bytes":                 `,"flow":"code"` + tok + `,"client_secret":"` + strings.Repeat("s", 256) + `"`,
		"text before the authority's first block": `,"flow":"code"` + tok + `,"token_ca":` + string(ledJSON),
		"an authority that is not PEM":            `,"flow":"code"` + tok + `,"token_ca":"not a certificate"`,
		"an authority that is a key":              `,"flow":"code"` + tok + `,"token_ca":` + string(keyJSON),
		"an authority of a bad certificate":       `,"flow":"code"` + tok + `,"token_ca":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"`,
	} {
		eb := e.wantCode(t, "PUT", "/v1/dashboard/issuer", codeBody(t, extra), 400, "bad_request")
		if strings.Contains(eb.Message, "a\nb") || strings.Contains(eb.Message, strings.Repeat("s", 16)) {
			t.Errorf("%s: the refusal quotes the secret: %q", name, eb.Message)
		}
	}
	e.wantCode(t, "GET", "/v1/dashboard/issuer", "", 404, "not_found") // none of them was stored
}
