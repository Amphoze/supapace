package dashsock

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// A wide table of hostile bodies through the socket: each is refused in
// words (400 bad_request or bad_config, 413) with a printable-ASCII message of
// at most 512 bytes, none reaches the capability, and no canary of a secret
// is in any answer or log line.
func TestAuthConfigHostile_Bodies(t *testing.T) {
	d := newAuthRig(t)
	tok := func() string { return d.assertion(refA, "owner-1", dashcfg.RoleOwner, "authcfg") }
	canary := `"` + canarySMTP + `"`
	bodies := []string{
		"", " ", "\n", "\x00", "\xef\xbb\xbf{}", "\xef\xbb\xbf{\"JWT_EXP\":60}", "{", "}", "{}{}", "{} {}", "{}\x00", "{\"JWT_EXP\":60}\x00",
		"{\"JWT_EXP\":60}\n\n{\"JWT_EXP\":60}", "{\"JWT_EXP\":60},", "{\"JWT_EXP\":60}//x", "/*x*/{\"JWT_EXP\":60}",
		`{"JWT_EXP":60,"JWT_EXP":61}`, `{"JWT_EXP":60,"JWT_EXP":61}`, `{"JWT_EXP":60,"JWT_EXP":61}`, `{"JWT_EXP":60,"jwt_exp":61}`,
		`{"SMTP_PASS":` + canary + `,"SMTP_PASS":` + canary + `}`, `{"SMTP_PASS":` + canary + `,"SMTP_PASS":null}`,
		`{"JWT_EXP":60.0}`, `{"JWT_EXP":6e1}`, `{"JWT_EXP":+60}`, `{"JWT_EXP":060}`, `{"JWT_EXP":-0}`, `{"JWT_EXP":0x3c}`,
		`{"JWT_EXP":99999999999999999999999}`, `{"JWT_EXP":true}`, `{"JWT_EXP":null}`, `{"JWT_EXP":[60]}`, `{"JWT_EXP":{"a":60}}`,
		`{"DISABLE_SIGNUP":"True"}`, `{"DISABLE_SIGNUP":1}`, `{"DISABLE_SIGNUP":"true "}`, `{"DISABLE_SIGNUP":" true"}`, `{"DISABLE_SIGNUP":"TRUE"}`,
		`{"SITE_URL":"https://a.example.test\n"}`, `{"SITE_URL":"https://a.example.test\r"}`, `{"SITE_URL":"https://a.example.test\u0000"}`,
		`{"SITE_URL":"https://a.example.test "}`, `{"SITE_URL":"https://a.example.test","x":"y"}`, `{"SITE_URL":"https://a.example.test","":"y"}`,
		`{"SMTP_PASS":` + canary + `,"bad key":1}`, `{"bad\nkey":` + canary + `}`, `{"GOTRUE_SMTP_PASS":` + canary + `}`, `{"smtp_pass":` + canary + `}`,
		`{"SMTP_PASS ":` + canary + `}`, `{"SMTP_PASS=":` + canary + `}`, `{"SMTP_PASS":` + canary + `,"JWT_SECRET":"x"}`,
		`{"SMTP_USER":"a'\"b"}`, `{"SMTP_USER":"a\\"}`,
		`{"EXTERNAL_GOOGLE_ENABLED":"yes"}`, `{"URI_ALLOW_LIST":"https://a.example.test, https://b.example.test"}`, `{"URI_ALLOW_LIST":",,"}`,
		strings.Repeat("[", 70000), `{"A":` + strings.Repeat("[", 30000), `{"` + strings.Repeat("A", 60000) + `":1}`,
		`{"SMTP_PASS":"` + strings.Repeat("s", 5000) + `"}`, `{"SMTP_SENDER_NAME":"` + strings.Repeat("é", 300) + `"}`,
	}
	for _, body := range bodies {
		for _, length := range []int64{int64(len(body)), -1} {
			st, b := d.authDo("PATCH", tok(), body, length)
			var m map[string]any
			if err := json.Unmarshal(b, &m); err != nil {
				t.Errorf("%.60q: answer %q: %v", body, b, err)
				continue
			}
			msg, _ := m["message"].(string)
			if st == 202 {
				t.Errorf("%.60q: accepted", body) // every body of the table is refused
				continue
			}
			if st != 400 && st != 413 || !messageOK(msg) || m["code"] == nil {
				t.Errorf("%.60q: %d %s", body, st, b)
			}
			for _, c := range []string{canarySMTP, "bad\\nkey"} {
				if strings.Contains(string(b), c) {
					t.Errorf("%.60q: the answer carries %q: %s", body, c, b)
				}
			}
		}
	}
	// What did reach the capability is a valid change set.
	for _, c := range d.ops.calls {
		if err := authcfg.Validate(c); err != nil || len(c) == 0 {
			t.Errorf("capability got %v: %v", c, err)
		}
	}
	if strings.Contains(d.logs.String(), canarySMTP) {
		t.Errorf("a log line carries the secret: %s", d.logs.String())
	}
}

// A change that is accepted and one that carries the same secret in every
// shape: the log has the keys only.
func TestAuthConfigHostile_LogHasKeysOnly(t *testing.T) {
	d := newAuthRig(t)
	st, b := d.patch("dev-1", dashcfg.RoleDeveloper, "authcfg", `{"SMTP_PASS":"`+canarySMTP+`","SITE_URL":"https://canary-site.example.test","SMTP_USER":"canary-user"}`)
	if st != 202 {
		t.Fatalf("%d %s", st, b)
	}
	for _, c := range []string{canarySMTP, "canary-site", "canary-user"} {
		if strings.Contains(d.logs.String(), c) || strings.Contains(string(b), c) {
			t.Errorf("%q is in the log or the answer: %s", c, d.logs.String())
		}
	}
}

// A capability's KeyError (its own rules between keys) is answered through
// the same fixed words; a hostile reason cannot break the message bound for
// a key and reason of authcfg's own.
func TestAuthConfigHostile_KeyErrorWords(t *testing.T) {
	for _, k := range authcfg.Keys() {
		for _, cfg := range []map[string]string{{k: "x"}, {k: ""}, {k: "true"}, {k: "https://a.example.test"}} {
			var err error
			if err = authcfg.Validate(cfg); err == nil {
				err = authcfg.Check(cfg, nil)
			}
			if ke, ok := err.(*authcfg.KeyError); ok {
				r := BadConfigRefusal(ke)
				if !messageOK(r.Message) || r.Code != "bad_config" || r.Error != "bad_config" || strings.ContainsAny(r.Key, " \n=") {
					t.Errorf("%s: %+v", k, r)
				}
			}
		}
	}
}

// Only an owner or a developer under the authcfg purpose reaches the
// capability, on every body, declared or chunked; a body over the cap never
// does, whatever it holds; a capability that forgot to mask is masked here.
func TestAuthConfigHostile_GateAndCap(t *testing.T) {
	d := newAuthRig(t)
	ok := `{"SITE_URL":"https://x.example.test"}`
	over := ok + strings.Repeat(" ", MaxAuthConfigBody) // a valid change padded past the cap
	for _, role := range []string{dashcfg.RoleOwner, dashcfg.RoleDeveloper, dashcfg.RoleReadOnly} {
		for _, purpose := range []string{"", "authcfg", "token", "reveal", "dbpass", "test", dashtok.MCPPurposePrefix + "0123456789abcdef"} {
			want := (role == dashcfg.RoleOwner || role == dashcfg.RoleDeveloper) && purpose == "authcfg"
			for _, body := range []string{ok, over} {
				for _, length := range []int64{int64(len(body)), -1} {
					before := d.ops.n()
					d.authDo("PATCH", d.assertion(refA, map[string]string{dashcfg.RoleOwner: "owner-1", dashcfg.RoleDeveloper: "dev-1", dashcfg.RoleReadOnly: "ro-1"}[role], role, purpose), body, length)
					if reached := d.ops.n() > before; reached && (!want || body == over) {
						t.Errorf("role %q purpose %q len %d: the capability was reached", role, purpose, len(body))
					} else if !reached && want && body == ok {
						t.Errorf("role %q purpose %q: not reached", role, purpose)
					}
				}
			}
		}
	}
	d.ops.ans.Config["SMTP_PASS"], d.ops.ans.Config["EXTERNAL_GOOGLE_SECRET"] = canarySMTP, canaryGoogle
	for _, m := range [][2]string{{"owner-1", dashcfg.RoleOwner}, {"ro-1", dashcfg.RoleReadOnly}} {
		_, b := d.get(m[0], m[1], "")
		if strings.Contains(string(b), canarySMTP) || strings.Contains(string(b), canaryGoogle) {
			t.Errorf("GET carries a secret: %s", b)
		}
	}
}
