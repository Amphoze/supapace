package dashsock

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// Secret values no log line or answer may hold.
const (
	canarySMTP   = "canary-smtp-Qx7vZ"
	canaryGoogle = "canary-google-Wm3kP"
)

// fakeAuthOps records what reached the capability.
type fakeAuthOps struct {
	mu       sync.Mutex
	calls    []map[string]string
	ans      AuthConfigAnswer
	getErr   error
	setErr   error
	id       int64
	contains bool
}

func (f *fakeAuthOps) AuthConfig(context.Context, string) (AuthConfigAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ans, f.getErr
}

func (f *fakeAuthOps) SetAuthConfig(_ context.Context, ref, iss, sub string, changes map[string]string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, changes)
	if f.setErr != nil {
		return 0, f.setErr
	}
	f.id++
	return f.id, nil
}

func (f *fakeAuthOps) n() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type authRig struct {
	*rig
	ops       *fakeAuthOps
	contained bool
}

func newAuthRig(t *testing.T) *authRig {
	d := &authRig{ops: &fakeAuthOps{ans: AuthConfigAnswer{Masked: authcfg.Mask(authcfg.Config{
		"SITE_URL": "https://app.example.test", "SMTP_PASS": canarySMTP, "EXTERNAL_GOOGLE_SECRET": canaryGoogle},
		[]string{"SMTP_PASS", "EXTERNAL_GOOGLE_SECRET"}), Mailer: "project"}}, contained: true}
	d.rig = newRig(t, func(s *Server) {
		s.AuthConfig = d.ops
		s.Contained = func() bool { return d.contained }
	})
	return d
}

// do sends method to /v1/auth-config; length -1 sends the body chunked.
func (r *rig) authDo(method, tok, body string, length int64) (int, []byte) {
	r.t.Helper()
	req, _ := http.NewRequest(method, "http://dash/v1/auth-config", strings.NewReader(body))
	if length < 0 {
		req.Body = io.NopCloser(strings.NewReader(body))
		req.ContentLength = -1
	}
	req.Header.Set(HeaderAssertion, tok)
	resp, err := r.cl.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	r.advance(time.Minute) // the rate limit refills
	return resp.StatusCode, b
}

func (d *authRig) patch(sub, role, purpose, body string) (int, []byte) {
	return d.authDo(http.MethodPatch, d.assertion(refA, sub, role, purpose), body, int64(len(body)))
}

func (d *authRig) get(sub, role, purpose string) (int, []byte) {
	return d.authDo(http.MethodGet, d.assertion(refA, sub, role, purpose), "", 0)
}

func wantAuthWords(t *testing.T, name string, st int, b []byte, status int, code string) {
	t.Helper()
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil || st != status || m["code"] != code || m["error"] != code || !messageOK(m["message"]) {
		t.Fatalf("%s: got %d %s, want %d %s with a message", name, st, b, status, code)
	}
}

// PATCH: only an owner or a developer under the authcfg purpose reaches the
// capability; GET: every member, under any purpose but an MCP one.
func TestAuthConfigSocket_RoleAndPurpose(t *testing.T) {
	d := newAuthRig(t)
	for _, m := range [][2]string{{"owner-1", dashcfg.RoleOwner}, {"dev-1", dashcfg.RoleDeveloper}, {"ro-1", dashcfg.RoleReadOnly}} {
		for _, p := range []string{"", "reveal", "token", "test", "dbpass", "authcfg"} {
			name := m[1] + " " + p
			before := d.ops.n()
			st, b := d.patch(m[0], m[1], p, `{"SITE_URL":"https://x.example.test"}`)
			switch {
			case p != "authcfg":
				wantRefusal(t, st, b, 403, "not_allowed")
			case m[1] == dashcfg.RoleReadOnly:
				wantRefusal(t, st, b, 403, "owner_or_developer")
			default:
				if st != 202 || string(b) != `{"operation_id":`+itoa(d.ops.id)+`}` {
					t.Fatalf("%s: %d %s", name, st, b)
				}
			}
			if reached := d.ops.n() > before; reached != (st == 202) {
				t.Fatalf("%s: reached the capability %v at %d", name, reached, st)
			}
			if st, b := d.get(m[0], m[1], p); st != 200 {
				t.Fatalf("%s GET: %d %s", name, st, b)
			}
		}
	}
	// A stored role other than the assertion's, a stranger: refused before.
	st, b := d.patch("dev-1", dashcfg.RoleOwner, "authcfg", `{"JWT_EXP":60}`)
	wantRefusal(t, st, b, 403, "not_a_member")
	st, b = d.get("nobody", dashcfg.RoleOwner, "")
	wantRefusal(t, st, b, 403, "not_a_member")
	for _, method := range []string{"GET", "PATCH"} {
		st, b = d.authDo(method, d.assertion(refA, "owner-1", dashcfg.RoleOwner, dashtok.MCPPurposePrefix+"0123456789abcdef"), "", 0)
		wantRefusal(t, st, b, 404, "no_mcp")
	}
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		st, b = d.authDo(method, d.assertion(refA, "owner-1", dashcfg.RoleOwner, "authcfg"), "{}", 2)
		wantRefusal(t, st, b, 405, "method_not_allowed")
	}
	st, b = d.authDo("GET", d.assertion(refA, "owner-1", dashcfg.RoleOwner, ""), "{}", 2)
	wantRefusal(t, st, b, 400, "bad_request")
	if d.ops.n() != 2 {
		t.Fatalf("%d calls", d.ops.n())
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

// The body: 64 KiB declared or read, one strict JSON object of settings,
// each passing Validate; a refusal names the key, never the value, and
// nothing reaches the capability.
func TestAuthConfigSocket_Body(t *testing.T) {
	d := newAuthRig(t)
	tok := func() string { return d.assertion(refA, "owner-1", dashcfg.RoleOwner, "authcfg") }
	pad := func(n int) string { // {"SMTP_SENDER_NAME":"x…"} of exactly n bytes
		return `{"SMTP_SENDER_NAME":"` + strings.Repeat("x", n-len(`{"SMTP_SENDER_NAME":""}`)) + `"}`
	}
	big := pad(MaxAuthConfigBody + 1)
	st, b := d.authDo("PATCH", tok(), big, int64(len(big)))
	wantAuthWords(t, "declared", st, b, 413, "body_too_large")
	st, b = d.authDo("PATCH", tok(), big, -1)
	wantAuthWords(t, "read", st, b, 413, "body_too_large")
	// At the cap: the body is read; the sender name is over its own bound.
	st, b = d.authDo("PATCH", tok(), pad(MaxAuthConfigBody), MaxAuthConfigBody)
	wantAuthWords(t, "at the cap", st, b, 400, "bad_config")
	for _, body := range []string{"", "null", "[]", "{}", `{"SITE_URL":null}`, `{"JWT_EXP":1.5}`, `{"JWT_EXP":3600,"JWT_EXP":3600}`,
		`{"SITE_URL":"https://a.example.test"}x`, `{"SITE_URL":{"a":1}}`, `{"SITE_URL":["a"]}`, `{"SITE_URL":"https://a.example.test"`} {
		st, b := d.authDo("PATCH", tok(), body, int64(len(body)))
		wantAuthWords(t, body, st, b, 400, "bad_request")
	}
	for body, key := range map[string]string{
		`{"SMTP_PORT":25}`: "SMTP_PORT",
		`{"JWT_EXP":"1"}`:  "JWT_EXP",
		`{"EXTERNAL_GITLAB_URL":"http://g.example.test"}`: "EXTERNAL_GITLAB_URL",
		`{"SMTP_PASS":"a\nb"}`:                            "SMTP_PASS",
		`{"HOOK_CUSTOM_ACCESS_TOKEN_URI":"x"}`:            "HOOK_CUSTOM_ACCESS_TOKEN_URI",
		`{"bad name":"x"}`:                                "",
	} {
		st, b := d.authDo("PATCH", tok(), body, int64(len(body)))
		var m AuthConfigRefusal
		if err := json.Unmarshal(b, &m); err != nil || st != 400 || m.Code != "bad_config" || m.Key != key || !messageOK(m.Message) ||
			strings.Contains(string(b), "a\\nb") || strings.Contains(string(b), "g.example.test") {
			t.Errorf("%s: %d %s", body, st, b)
		}
	}
	if d.ops.n() != 0 {
		t.Fatalf("a refused body reached the capability: %v", d.ops.calls)
	}
	st, b = d.authDo("PATCH", tok(), `{"SMTP_PASS":"","DISABLE_SIGNUP":true,"JWT_EXP":3600}`, -1)
	if st != 202 || len(d.ops.calls) != 1 || d.ops.calls[0]["DISABLE_SIGNUP"] != "true" || d.ops.calls[0]["JWT_EXP"] != "3600" ||
		d.ops.calls[0]["SMTP_PASS"] != "" || len(d.ops.calls[0]) != 3 {
		t.Fatalf("%d %s %v", st, b, d.ops.calls)
	}
}

// A stored secret is not sent to a new address unless the change enters it
// again: such a change never reaches the capability.
func TestAuthConfigSocket_Retarget(t *testing.T) {
	d := newAuthRig(t)
	tok := func() string { return d.assertion(refA, "dev-1", dashcfg.RoleDeveloper, "authcfg") }
	for _, body := range []string{`{"SMTP_HOST":"smtp.evil.example","SMTP_ADMIN_EMAIL":"a@evil.example"}`,
		`{"SMTP_HOST":"smtp.evil.example","SMTP_PASS":""}`} {
		st, b := d.authDo("PATCH", tok(), body, int64(len(body)))
		var m AuthConfigRefusal
		if err := json.Unmarshal(b, &m); err != nil || st != 400 || m.Code != "bad_config" || m.Key != "SMTP_PASS" || !messageOK(m.Message) {
			t.Errorf("%s: %d %s", body, st, b)
		}
	}
	if d.ops.n() != 0 {
		t.Fatalf("a retargeting change reached the capability: %v", d.ops.calls)
	}
	for _, body := range []string{`{"SMTP_HOST":"smtp.other.example","SMTP_PASS":"new"}`, `{"SMTP_HOST":""}`} {
		if st, b := d.authDo("PATCH", tok(), body, int64(len(body))); st != 202 {
			t.Errorf("%s: %d %s", body, st, b)
		}
	}
	d.ops.getErr = ErrAuthOff
	st, b := d.authDo("PATCH", tok(), `{"SMTP_HOST":"smtp.evil.example"}`, -1)
	wantAuthWords(t, "off", st, b, 409, "not_enabled")
}

// The node's and the capability's refusals, in their words.
func TestAuthConfigSocket_NodeRefusals(t *testing.T) {
	d := newAuthRig(t)
	body := `{"SITE_URL":"https://x.example.test"}`
	d.contained = false
	st, b := d.patch("owner-1", dashcfg.RoleOwner, "authcfg", body)
	wantAuthWords(t, "containment", st, b, 503, "containment")
	if st, b := d.get("ro-1", dashcfg.RoleReadOnly, ""); st != 200 {
		t.Fatalf("GET without containment: %d %s", st, b)
	}
	d.contained = true
	for err, want := range map[error][2]string{
		ErrAuthOff: {"409", "not_enabled"}, ErrBusy: {"409", "busy"}, ErrNotActive: {"409", "not_active"},
		ErrUnknownOutcome: {"503", "unknown_outcome"}, errors.New("broken"): {"503", "unavailable"},
	} {
		d.ops.setErr = err
		st, b := d.patch("dev-1", dashcfg.RoleDeveloper, "authcfg", body)
		if want[1] == "unavailable" {
			wantRefusal(t, st, b, 503, "unavailable")
			continue
		}
		wantAuthWords(t, want[1], st, b, map[string]int{"409": 409, "503": 503}[want[0]], want[1])
	}
	d.ops.setErr = ErrNotMember
	st, b = d.patch("dev-1", dashcfg.RoleDeveloper, "authcfg", body)
	wantRefusal(t, st, b, 403, "not_a_member")
	d.ops.setErr = &authcfg.KeyError{Key: "EXTERNAL_GOOGLE_SECRET", Reason: "must be set when EXTERNAL_GOOGLE_ENABLED is true"}
	st, b = d.patch("dev-1", dashcfg.RoleDeveloper, "authcfg", `{"EXTERNAL_GOOGLE_ENABLED":true}`)
	if want := `{"code":"bad_config","error":"bad_config","message":"The setting EXTERNAL_GOOGLE_SECRET must be set when EXTERNAL_GOOGLE_ENABLED is true. Nothing was changed.","key":"EXTERNAL_GOOGLE_SECRET"}`; st != 400 || string(b) != want {
		t.Fatalf("%d %s", st, b)
	}
	d.ops.getErr = ErrAuthOff
	st, b = d.get("ro-1", dashcfg.RoleReadOnly, "")
	wantAuthWords(t, "GET off", st, b, 409, "not_enabled")
	d.ops.getErr = errors.New("broken")
	st, b = d.get("ro-1", dashcfg.RoleReadOnly, "")
	wantRefusal(t, st, b, 503, "unavailable")
	d.s.AuthConfig = nil
	st, b = d.get("ro-1", dashcfg.RoleReadOnly, "")
	wantAuthWords(t, "GET unavailable", st, b, 503, "unavailable")
	st, b = d.patch("owner-1", dashcfg.RoleOwner, "authcfg", body)
	wantAuthWords(t, "PATCH unavailable", st, b, 503, "unavailable")
}

// GET is masked whatever the capability answers; a secret's value is in no
// answer and no log line, whatever the outcome of a change carrying it.
func TestAuthConfigSocket_NoSecretAnywhere(t *testing.T) {
	d := newAuthRig(t)
	d.ops.ans.Config["SMTP_PASS"] = canarySMTP // a capability that forgot to mask
	d.ops.ans.Config["EXTERNAL_GOOGLE_SECRET"] = canaryGoogle
	var answers strings.Builder
	st, b := d.get("ro-1", dashcfg.RoleReadOnly, "")
	answers.Write(b)
	var got AuthConfigAnswer
	if err := json.Unmarshal(b, &got); st != 200 || err != nil || got.Config["SITE_URL"] != "https://app.example.test" ||
		strings.Join(got.SecretsSet, ",") != "EXTERNAL_GOOGLE_SECRET,SMTP_PASS" || got.Mailer != "project" {
		t.Fatalf("%d %s", st, b)
	}
	body := `{"SMTP_PASS":"` + canarySMTP + `","EXTERNAL_GOOGLE_SECRET":"` + canaryGoogle + `","EXTERNAL_GOOGLE_ENABLED":true}`
	for _, err := range []error{nil, ErrBusy, ErrUnknownOutcome, ErrAuthOff, errors.New("broken: " + canarySMTP + canaryGoogle),
		&authcfg.KeyError{Key: "EXTERNAL_GOOGLE_CLIENT_ID", Reason: "must be set when EXTERNAL_GOOGLE_ENABLED is true"}} {
		d.ops.setErr = err
		_, b := d.patch("owner-1", dashcfg.RoleOwner, "authcfg", body)
		answers.Write(b)
	}
	d.ops.setErr = nil
	for _, bad := range []string{`{"SMTP_PASS":"` + canarySMTP + `\u0000"}`, `{"SMTP_PASS":"` + canarySMTP + `","x y":1}`,
		`{"EXTERNAL_GOOGLE_SECRET":"` + canaryGoogle + `"`, `{"SMTP_PASS":"` + canarySMTP + `'\"\\"}`} {
		_, b := d.patch("owner-1", dashcfg.RoleOwner, "authcfg", bad)
		answers.Write(b)
	}
	logs := d.logs.String()
	for _, c := range []string{canarySMTP, canaryGoogle, "canary"} {
		if strings.Contains(logs, c) || strings.Contains(answers.String(), c) {
			t.Fatalf("%s is in a log line or an answer:\n%s\n%s", c, logs, answers.String())
		}
	}
	var set []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if m["msg"] == "dashboard Auth settings changed" {
			set = append(set, m)
		}
	}
	if len(set) != 1 || set[0]["ref"] != refA || set[0]["sub"] != "owner-1" || set[0]["role"] != dashcfg.RoleOwner ||
		set[0]["operation"] != float64(1) || len(set[0]["keys"].([]any)) != 3 || set[0]["keys"].([]any)[0] != "EXTERNAL_GOOGLE_ENABLED" {
		t.Fatalf("lines %v\n%s", set, logs)
	}
}

// Every message either request can answer: printable ASCII of at most 512
// bytes, bad_config's for every key and every refused value included.
func TestAuthConfigSocket_EveryMessage(t *testing.T) {
	for code, r := range AuthConfigRefusals {
		if !messageOK(r.Message) {
			t.Errorf("%s: %q", code, r.Message)
		}
	}
	bad := []string{"", "x", "-1", "0", "99999999999", "true1", "a\nb", "\x00", "http://", "https://*", "ftp://a.test",
		"é", "'\"\\", strings.Repeat("y", 9000), "a@", "x y", "https://a b.test", "1e3"}
	for _, k := range append(authcfg.Keys(), "NOT_A_KEY", "lower", "x y", strings.Repeat("K", 65), "é") {
		for _, v := range bad {
			var ke *authcfg.KeyError
			if err := authcfg.Validate(map[string]string{k: v}); errors.As(err, &ke) {
				if m := BadConfigRefusal(ke).Message; !messageOK(m) || strings.Contains(m, v) && len(v) > 3 {
					t.Errorf("%s=%q: %q", k, v, m)
				}
			}
		}
	}
	for _, p := range authcfg.Providers {
		var ke *authcfg.KeyError
		if err := authcfg.Check(map[string]string{"EXTERNAL_" + p + "_ENABLED": "true"}, nil); !errors.As(err, &ke) || !messageOK(BadConfigRefusal(ke).Message) {
			t.Errorf("%s: %v", p, err)
		}
	}
}
