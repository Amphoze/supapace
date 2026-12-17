package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// An Auth spec's secrets print through no verb of a Spec and no JSON
// encoding; its settings in force are encoded.
func TestAuthSpec_SecretsLeftOut(t *testing.T) {
	const secret = "auth-secret-7f1d"
	s := Spec{Ref: "abcdefghij0123456789", SvcSpec: SvcSpec{Auth: &AuthSpec{
		Config:  map[string]string{"SITE_URL": "https://app.example.test"},
		Secrets: map[string]string{"SMTP_PASS": secret}, SigningKey: secret, LoginPassword: secret}}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(verb, s); strings.Contains(out, secret) {
			t.Errorf("%s prints a secret: %s", verb, out)
		}
	}
	b, err := json.Marshal(s)
	if err != nil || strings.Contains(string(b), secret) || !strings.Contains(string(b), `"Auth":{"Config":{"SITE_URL":"https://app.example.test"}}`) {
		t.Errorf("json of Spec: %s, %v", b, err)
	}
}
