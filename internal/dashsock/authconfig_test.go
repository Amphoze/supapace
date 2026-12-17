package dashsock

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/authcfg"
)

// The Auth settings answers' shapes: the masked settings with the mailer,
// no secret value; the operation; and the refusal of a setting, naming the
// key and never the value.
func TestAuthConfig_Shapes(t *testing.T) {
	a := AuthConfigAnswer{Masked: authcfg.Mask(authcfg.Config{"SITE_URL": "https://app.example.test", "SMTP_PASS": "hunter2"}, []string{"SMTP_PASS"}), Mailer: "node"}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(b, &got); err != nil || len(got) != 3 || string(got["mailer"]) != `"node"` ||
		string(got["secrets_set"]) != `["SMTP_PASS"]` || strings.Contains(string(b), "hunter2") ||
		!strings.Contains(string(got["config"]), `"SITE_URL":"https://app.example.test"`) {
		t.Fatalf("%s", b)
	}
	if b, _ := json.Marshal(AuthConfigPatchAnswer{OperationID: 7}); string(b) != `{"operation_id":7}` {
		t.Errorf("%s", b)
	}
	err = authcfg.Validate(map[string]string{"SMTP_PORT": "25"})
	var ke *authcfg.KeyError
	if !errors.As(err, &ke) {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(BadConfigRefusal(ke)); string(b) != `{"code":"bad_config","error":"bad_config","message":"The setting SMTP_PORT must be 465 or 587. Nothing was changed.","key":"SMTP_PORT"}` {
		t.Errorf("%s", b)
	}
	err = authcfg.Validate(map[string]string{"X\nY": "v"})
	if !errors.As(err, &ke) {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(BadConfigRefusal(ke)); strings.Contains(string(b), `"key"`) || strings.Contains(string(b), `X\n`) {
		t.Errorf("%s", b)
	}
	for code, r := range AuthConfigRefusals {
		if r.Status < 400 || r.Message == "" || !strings.HasSuffix(r.Message, ".") {
			t.Errorf("%s: %+v", code, r)
		}
	}
	if MaxAuthConfigBody != 64<<10 || !strings.Contains(textBadAuthBody, "64 KiB") {
		t.Error("the body bound and its words differ")
	}
}
