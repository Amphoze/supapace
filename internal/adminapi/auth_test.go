package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os/exec"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/store"
)

const (
	authSMTPPass   = "project-smtp-pass-0123456789"
	authProvSecret = "provider-secret-0123456789"
	nodeSMTPPass   = "node-smtp-pass-0123456789"
)

// finishService ends the service operation id as its last step does: the
// target of its parameters stored, the operation done.
func (e *env) finishService(t *testing.T, id int64) {
	t.Helper()
	ctx := context.Background()
	op := e.op(t, id)
	var p struct {
		Target store.ProjectSettings `json:"target"`
	}
	must(t, json.Unmarshal(op.Params, &p))
	must(t, e.st.StartOperation(ctx, id))
	must(t, e.st.StoreServices(ctx, id, p.Target.Services))
	must(t, e.st.FinishOperation(ctx, id, "done", ""))
}

// everything is every row of the tables an Auth write and a mailer write
// touch, as text: no secret may be in it in the clear.
func (e *env) everything(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("docker", "exec", dbName, "psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-U", "supapaced", "-d", "supapaced", "-c", `select
		coalesce((select string_agg(o::text, ' ') from operation o), '') || ' ' ||
		coalesce((select string_agg(p::text, ' ') from project p), '') || ' ' ||
		coalesce((select string_agg(s::text || ' ' || encode(s.ciphertext, 'escape'), ' ') from secret s), '') || ' ' ||
		coalesce((select string_agg(n::text || ' ' || encode(n.password, 'escape'), ' ') from node_smtp n), '')`).CombinedOutput()
	if err != nil {
		t.Fatalf("sql: %v: %s", err, out)
	}
	return string(out)
}

// Auth through the admin API: an enable with settings queues the operation
// with its secrets sealed beside it; no answer, operation or stored row
// holds a secret in the clear; the read names the secret settings that hold
// a value, the mailer, and what sign-up and confirmation are; a refused
// setting is named and its value is not repeated.
func TestAPI_AuthSettings(t *testing.T) {
	e := newEnv(t)
	m := e.create(t, demoRef)
	e.activate(t, demoRef, m.OperationID)
	e.seedSecrets(t, demoRef, nil)
	path := "/v1/projects/" + demoRef + "/services"

	for body, key := range map[string]string{
		`{"enabled":true,"settings":{"SITE_URL":"ftp://app.example.test"}}`:                                "SITE_URL",
		`{"enabled":true,"settings":{"NO_SUCH_KEY":"1"}}`:                                                  "",
		`{"enabled":true,"settings":{"SMTP_PASS":"` + authSMTPPass + `\nX"}}`:                              "SMTP_PASS",
		`{"enabled":true,"settings":{"SMTP_HOST":"smtp.example.test","SMTP_PASS":"` + authSMTPPass + `"}}`: "SMTP_ADMIN_EMAIL", // a host without its sender
		`{"enabled":true,"settings":{"EXTERNAL_GITHUB_ENABLED":true}}`:                                     "EXTERNAL_GITHUB_CLIENT_ID",
		`{"enabled":true,"clear_secrets":["SITE_URL"]}`:                                                    "SITE_URL",
		`{"enabled":true,"settings":["SITE_URL"]}`:                                                         "",
		`{"enabled":false,"settings":{"SITE_URL":"https://app.example.test"}}`:                             "",
		`{"enabled":false,"clear_secrets":["SMTP_PASS"]}`:                                                  "",
	} {
		eb := e.wantCode(t, "PUT", path+"/auth", body, 400, "bad_request")
		if key != "" && !strings.Contains(eb.Message, key) {
			t.Errorf("%s: the refusal does not name %s: %q", body[:40], key, eb.Message)
		}
		if strings.Contains(eb.Message, authSMTPPass) {
			t.Errorf("the refusal repeats a secret: %q", eb.Message)
		}
	}
	if ops, err := e.st.ListOperations(context.Background(), demoRef); err != nil || len(ops) != 1 {
		t.Fatalf("a refused write queued an operation: %d %v", len(ops), err)
	}

	var mu mutation
	body := `{"enabled":true,"settings":{"SITE_URL":"https://app.example.test","SMTP_HOST":"smtp.example.test",
		"SMTP_ADMIN_EMAIL":"no-reply@example.test","SMTP_USER":"mailer","SMTP_PASS":"` + authSMTPPass + `",
		"EXTERNAL_GITHUB_ENABLED":true,"EXTERNAL_GITHUB_CLIENT_ID":"client","EXTERNAL_GITHUB_SECRET":"` + authProvSecret + `"}}`
	b := e.wantOK(t, "PUT", path+"/auth", body, http.StatusAccepted)
	strict(t, b, &mu)
	op := e.op(t, mu.OperationID)
	if op.Kind != "service" || !strings.Contains(string(op.Params), `"SMTP_PASS"`) {
		t.Fatalf("operation %s %s", op.Kind, op.Params)
	}
	e.wantCode(t, "PUT", path+"/auth", `{"enabled":true,"settings":{"DISABLE_SIGNUP":true}}`, 409, "conflict") // one open
	e.finishService(t, mu.OperationID)

	var got servicesJSON
	shown := e.wantOK(t, "GET", path, "", 200)
	strict(t, shown, &got)
	a := got.Auth
	if a == nil || a.Mailer != "project" || a.Signup != "open" || a.Confirmation != "required" || a.Applied ||
		strings.Join(a.SecretsSet, ",") != "EXTERNAL_GITHUB_SECRET,SMTP_PASS" || a.Config["SITE_URL"] != "https://app.example.test" ||
		a.Config["SMTP_PORT"] == "" {
		t.Fatalf("auth %+v", a)
	}
	if _, has := a.Config["SMTP_PASS"]; has {
		t.Error("the read has a member for a secret setting")
	}
	var p struct {
		Services []string `json:"services"`
	}
	json.Unmarshal(e.wantOK(t, "GET", "/v1/projects/"+demoRef, "", 200), &p)
	if len(p.Services) != 1 || p.Services[0] != "auth" {
		t.Errorf("project show services %v", p.Services)
	}

	// A change names one setting: the others, and the secrets, keep their
	// values; a secret sent empty is kept; a cleared one is gone.
	strict(t, e.wantOK(t, "PUT", path+"/auth", `{"enabled":true,"settings":{"DISABLE_SIGNUP":true,"SMTP_PASS":""},"clear_secrets":["EXTERNAL_GITHUB_SECRET"]}`, 400), new(errBody))
	strict(t, e.wantOK(t, "PUT", path+"/auth", `{"enabled":true,"settings":{"DISABLE_SIGNUP":true,"SMTP_PASS":"","EXTERNAL_GITHUB_ENABLED":false},"clear_secrets":["EXTERNAL_GITHUB_SECRET"]}`, http.StatusAccepted), &mu)
	e.finishService(t, mu.OperationID)
	shown2 := e.wantOK(t, "GET", path, "", 200)
	strict(t, shown2, &got)
	if a := got.Auth; a.Signup != "closed" || strings.Join(a.SecretsSet, ",") != "SMTP_PASS" || a.Config["SITE_URL"] != "https://app.example.test" {
		t.Fatalf("after the change: %+v", a)
	}

	ops := e.wantOK(t, "GET", "/v1/operations?ref="+demoRef, "", 200)
	for name, text := range map[string]string{"the enable's answer": string(b), "the read": string(shown) + string(shown2), "the operations": string(ops), "the store": e.everything(t)} {
		for _, s := range []string{authSMTPPass, authProvSecret} {
			if strings.Contains(text, s) {
				t.Errorf("%s holds a secret in the clear", name)
			}
		}
	}

	// The disable is the plain service operation.
	strict(t, e.wantOK(t, "PUT", path+"/auth", `{"enabled":false}`, http.StatusAccepted), &mu)
	if op := e.op(t, mu.OperationID); !bytes.Contains(op.Params, []byte(`"enable": false`)) {
		t.Errorf("disable: %s", op.Params)
	}
}

// The node's mailer: set, shown without its password, cleared; the password
// is stored sealed; a project's Auth without an SMTP host of its own reads
// "node default" while there is one and "none" — sign-up closed,
// confirmation off — while there is not.
func TestAPI_NodeSMTP(t *testing.T) {
	e := newEnv(t)
	m := e.create(t, demoRef)
	e.activate(t, demoRef, m.OperationID)
	e.seedSecrets(t, demoRef, nil)
	path := "/v1/projects/" + demoRef + "/services"
	var mu mutation
	strict(t, e.wantOK(t, "PUT", path+"/auth", `{"enabled":true}`, http.StatusAccepted), &mu)
	e.finishService(t, mu.OperationID)
	auth := func() *authJSON {
		t.Helper()
		var got servicesJSON
		strict(t, e.wantOK(t, "GET", path, "", 200), &got)
		return got.Auth
	}
	if a := auth(); a.Mailer != "none" || a.Signup != "closed" || a.Confirmation != "off" {
		t.Fatalf("no mailer: %+v", a)
	}

	var doc nodeSMTPDoc
	strict(t, e.wantOK(t, "GET", "/v1/node/smtp", "", 200), &doc)
	if doc.SMTP != nil {
		t.Fatalf("a mailer before one was set: %+v", doc.SMTP)
	}
	good := `{"host":"smtp.example.test","port":587,"user":"mailer","password":"` + nodeSMTPPass + `","from":"no-reply@example.test","sender_name":"Example"}`
	for body, word := range map[string]string{
		strings.Replace(good, "587", "25", 1):                                      "port",
		strings.Replace(good, `"smtp.example.test"`, `"smtp host"`, 1):             "host",
		strings.Replace(good, `"no-reply@example.test"`, `"not an address"`, 1):    "from",
		strings.Replace(good, nodeSMTPPass, nodeSMTPPass+`\nX`, 1):                 "password",
		strings.Replace(good, `"password":"`+nodeSMTPPass+`",`, "", 1):             "password",
		strings.Replace(good, `"user":"mailer",`, "", 1):                           "user",
		strings.Replace(good, `"sender_name":"Example"`, `"password_file":"x"`, 1): "",
	} {
		eb := e.wantCode(t, "PUT", "/v1/node/smtp", body, 400, "bad_request")
		if !strings.Contains(eb.Message, word) || strings.Contains(eb.Message, nodeSMTPPass) {
			t.Errorf("refusal %q: want it to say %q and never the password", eb.Message, word)
		}
	}
	set := e.wantOK(t, "PUT", "/v1/node/smtp", good, 200)
	strict(t, set, &doc)
	if s := doc.SMTP; s == nil || s.Host != "smtp.example.test" || s.Port != 587 || s.User != "mailer" || s.From != "no-reply@example.test" ||
		s.SenderName != "Example" || s.Password != "set" || s.UpdatedAt == "" || doc.Note == "" {
		t.Fatalf("set: %s", set)
	}
	shown := e.wantOK(t, "GET", "/v1/node/smtp", "", 200)
	if a := auth(); a.Mailer != "node default" || a.Signup != "open" || a.Confirmation != "required" || a.Applied {
		t.Fatalf("with the node's mailer: %+v", a)
	}
	// The project is not shown the node's account.
	if svc := string(e.wantOK(t, "GET", path, "", 200)); strings.Contains(svc, "smtp.example.test") || strings.Contains(svc, `:"mailer"`) {
		t.Errorf("the project's read shows the node's mail account: %s", svc)
	}
	for name, text := range map[string]string{"the set's answer": string(set), "the show": string(shown), "the store": e.everything(t)} {
		if strings.Contains(text, nodeSMTPPass) {
			t.Errorf("%s holds the password in the clear", name)
		}
	}
	var cleared struct {
		Cleared bool   `json:"cleared"`
		Note    string `json:"note"`
	}
	strict(t, e.wantOK(t, "DELETE", "/v1/node/smtp", "", 200), &cleared)
	if !cleared.Cleared {
		t.Error("the clear cleared nothing")
	}
	strict(t, e.wantOK(t, "DELETE", "/v1/node/smtp", "", 200), &cleared)
	if cleared.Cleared {
		t.Error("a second clear cleared something")
	}
	if a := auth(); a.Mailer != "none" || a.Signup != "closed" {
		t.Fatalf("after the clear: %+v", a)
	}
}
