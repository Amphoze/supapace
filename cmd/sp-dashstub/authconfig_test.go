package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashsock"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// authTable is stubTable with refA's Auth on (or off) and the given extra
// members of its entry.
func authTable(on bool, extra string) string {
	sv := `"generation": 4, "services": {"auth": false}`
	if on {
		sv = `"generation": 4, "services": {"auth": true}`
	}
	t := strings.Replace(stubTable(), `"generation": 4`, sv, 1)
	if extra != "" {
		t = strings.Replace(t, `"keys": {"anon_key"`, extra+`, "keys": {"anon_key"`, 1)
	}
	return t
}

// The stand-in's /v1/auth-config: the settings kept in memory and answered
// masked; each refusal Studio can be shown, in the daemon's words.
func TestSocketStub_AuthConfig(t *testing.T) {
	const canary = "stub-canary-secret-8Hq"
	h := startSocket(t, authTable(true, `"auth_config": {"SITE_URL": "https://app.example.test"}, "auth_secrets": ["EXTERNAL_GITHUB_SECRET"]`))
	tok := func(sub, role, purpose string) string {
		return h.assertion(dashtok.Assertion{Sub: sub, Ref: refA, Role: role, Purpose: purpose})
	}
	get := func(sub, role string) dashsock.AuthConfigAnswer {
		t.Helper()
		st, b := h.do("GET", "/v1/auth-config", tok(sub, role, ""), "")
		var a dashsock.AuthConfigAnswer
		if st != 200 || json.Unmarshal(b, &a) != nil {
			t.Fatalf("GET: %d %s", st, b)
		}
		if strings.Contains(string(b), canary) {
			t.Fatalf("GET holds a secret: %s", b)
		}
		return a
	}
	patch := func(body string) (int, []byte) {
		return h.do("PATCH", "/v1/auth-config", tok("u-dev", "developer", "authcfg"), body)
	}
	words := func(what string, st int, b []byte, status int, code, key string) {
		t.Helper()
		var m dashsock.AuthConfigRefusal
		if json.Unmarshal(b, &m) != nil || st != status || m.Code != code || m.Error != code || m.Key != key || len(m.Message) > 512 ||
			m.Message == "" || strings.ContainsFunc(m.Message, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
			t.Errorf("%s: %d %s, want %d %s %s", what, st, b, status, code, key)
		}
	}
	a := get("u-ro", "read_only")
	if a.Config["SITE_URL"] != "https://app.example.test" || a.Config["JWT_EXP"] != "3600" || a.Mailer != "none" ||
		a.Config["MAILER_AUTOCONFIRM"] != "true" || strings.Join(a.SecretsSet, ",") != "EXTERNAL_GITHUB_SECRET" {
		t.Fatalf("start: %+v", a)
	}
	for _, c := range []struct{ sub, role, purpose, code string }{
		{"u-owner", "owner", "", "not_allowed"}, {"u-dev", "developer", "token", "not_allowed"},
		{"u-ro", "read_only", "authcfg", "owner_or_developer"}, {"u-dev", "owner", "authcfg", "not_a_member"},
	} {
		st, b := h.do("PATCH", "/v1/auth-config", tok(c.sub, c.role, c.purpose), `{"JWT_EXP":60}`)
		wantCode(t, c.role+" "+c.purpose, st, b, 403, c.code)
	}
	st, b := h.do("PATCH", "/v1/auth-config", tok("u-owner", "owner", dashtok.MCPPurposePrefix+"0123456789abcdef"), `{}`)
	wantCode(t, "mcp", st, b, 404, "no_mcp")
	st, b = h.do("POST", "/v1/auth-config", tok("u-owner", "owner", "authcfg"), `{}`)
	wantCode(t, "post", st, b, 405, "method_not_allowed")

	st, b = patch(`{"SMTP_PORT":25}`)
	words("port", st, b, 400, "bad_config", "SMTP_PORT")
	st, b = patch(`{"EXTERNAL_GOOGLE_ENABLED":true,"EXTERNAL_GOOGLE_CLIENT_ID":"id"}`)
	words("google without a secret", st, b, 400, "bad_config", "EXTERNAL_GOOGLE_SECRET")
	st, b = patch(`{"SMTP_HOST":"smtp.example.test"}`)
	words("smtp without a sender", st, b, 400, "bad_config", "SMTP_ADMIN_EMAIL")
	st, b = patch(`{"EXTERNAL_KEYCLOAK_URL":"http://id.example.test"}`)
	words("http provider", st, b, 400, "bad_config", "EXTERNAL_KEYCLOAK_URL")
	for _, body := range []string{"", "{}", "null", `{"JWT_EXP":1.5}`, `{"a":1,"a":1}`} {
		st, b = patch(body)
		words("body "+body, st, b, 400, "bad_request", "")
	}
	big := `{"SMTP_SENDER_NAME":"` + strings.Repeat("x", dashsock.MaxAuthConfigBody) + `"}`
	st, b = patch(big)
	words("big", st, b, 413, "body_too_large", "")

	st, b = patch(`{"EXTERNAL_GOOGLE_ENABLED":true,"EXTERNAL_GOOGLE_CLIENT_ID":"id","EXTERNAL_GOOGLE_SECRET":"` + canary + `",` +
		`"SMTP_HOST":"smtp.example.test","SMTP_ADMIN_EMAIL":"admin@example.test","SMTP_PASS":"` + canary + `","JWT_EXP":600}`)
	if st != 202 || string(b) != `{"operation_id":1}` {
		t.Fatalf("change: %d %s", st, b)
	}
	a = get("u-owner", "owner")
	if a.Config["EXTERNAL_GOOGLE_ENABLED"] != "true" || a.Config["JWT_EXP"] != "600" || a.Mailer != "project" ||
		strings.Join(a.SecretsSet, ",") != "EXTERNAL_GITHUB_SECRET,EXTERNAL_GOOGLE_SECRET,SMTP_PASS" {
		t.Fatalf("after: %+v", a)
	}
	// A secret sent empty keeps it; the rules hold on what is kept.
	if st, b = patch(`{"EXTERNAL_GOOGLE_SECRET":"","JWT_EXP":900}`); st != 202 {
		t.Fatalf("keep: %d %s", st, b)
	}
	if a = get("u-dev", "developer"); a.Config["JWT_EXP"] != "900" || len(a.SecretsSet) != 3 {
		t.Fatalf("kept: %+v", a)
	}
	if bytes.Contains(must(os.ReadFile(h.sock+".log")), []byte(canary)) {
		t.Error("the log holds a secret")
	}

	off := startSocket(t, authTable(false, ""))
	st, b = off.do("GET", "/v1/auth-config", off.assertion(dashtok.Assertion{Sub: "u-ro", Ref: refA, Role: "read_only"}), "")
	words("off GET", st, b, 409, "not_enabled", "")
	st, b = off.do("PATCH", "/v1/auth-config", off.assertion(dashtok.Assertion{Sub: "u-owner", Ref: refA, Role: "owner", Purpose: "authcfg"}), `{"JWT_EXP":60}`)
	words("off PATCH", st, b, 409, "not_enabled", "")

	for _, refusal := range []string{"unavailable", "containment", "busy", "not_active", "unknown_outcome"} {
		r := startSocket(t, authTable(true, `"auth_refusal": "`+refusal+`"`))
		st, b := r.do("PATCH", "/v1/auth-config", r.assertion(dashtok.Assertion{Sub: "u-owner", Ref: refA, Role: "owner", Purpose: "authcfg"}), `{"JWT_EXP":60}`)
		words(refusal, st, b, dashsock.AuthConfigRefusals[refusal].Status, refusal, "")
		st, b = r.do("GET", "/v1/auth-config", r.assertion(dashtok.Assertion{Sub: "u-ro", Ref: refA, Role: "read_only"}), "")
		if refusal == "unavailable" {
			words(refusal+" GET", st, b, 503, refusal, "")
		} else if a := (dashsock.AuthConfigAnswer{}); st != 200 || json.Unmarshal(b, &a) != nil || a.Config["JWT_EXP"] != "3600" {
			t.Errorf("%s GET: %d %s (nothing kept)", refusal, st, b)
		}
	}
	for name, extra := range map[string]string{
		"auth_refusal": `"auth_refusal": "later"`, "auth_config": `"auth_config": {"SMTP_PASS": "x"}`,
		"SMTP_PORT": `"auth_config": {"SMTP_PORT": "25"}`, "auth_secrets": `"auth_secrets": ["SITE_URL"]`,
	} {
		var errb bytes.Buffer
		dir := t.TempDir()
		write(t, filepath.Join(dir, "table.json"), authTable(true, extra))
		_, pubFile, _ := dashtok.GenerateKey()
		write(t, filepath.Join(dir, "assert.pub"), string(pubFile))
		if _, _, err := newSocketStub([]string{"--listen", filepath.Join(dir, "s"), "--public", filepath.Join(dir, "assert.pub"),
			"--node", node1, "--table", filepath.Join(dir, "table.json")}, &errb); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// /v1/token for the Auth admin routes: an owner's or a developer's under
// the token purpose while a service that needs one (Auth alone here) is on.
func TestSocketStub_Token(t *testing.T) {
	h := startSocket(t, authTable(true, ""))
	tok := func(sub, role, purpose string) string {
		return h.assertion(dashtok.Assertion{Sub: sub, Ref: refA, Role: role, Purpose: purpose})
	}
	st, b := h.do("POST", "/v1/token", tok("u-dev", "developer", "token"), "")
	var a dashsock.TokenAnswer
	if st != 200 || json.Unmarshal(b, &a) != nil || a.Token != "service-token" || a.ExpiresAt == "" {
		t.Fatalf("%d %s", st, b)
	}
	st, b = h.do("POST", "/v1/token", tok("u-ro", "read_only", "token"), "")
	wantCode(t, "read_only", st, b, 403, "read_only")
	st, b = h.do("POST", "/v1/token", tok("u-owner", "owner", ""), "")
	wantCode(t, "no purpose", st, b, 403, "not_allowed")
	off := startSocket(t, authTable(false, ""))
	st, b = off.do("POST", "/v1/token", off.assertion(dashtok.Assertion{Sub: "u-owner", Ref: refA, Role: "owner", Purpose: "token"}), "")
	if st != 409 || string(b) != `{"code":"no_service","message":"No service of this project that needs a token is enabled."}` {
		t.Errorf("no service: %d %s", st, b)
	}
}
