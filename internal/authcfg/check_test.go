package authcfg

import (
	"errors"
	"strings"
	"testing"
)

func checkRefused(t *testing.T, cfg map[string]string, set map[string]bool, key, reason string) {
	t.Helper()
	var ke *KeyError
	if err := Check(cfg, set); !errors.As(err, &ke) || ke.Key != key || !strings.Contains(ke.Reason, reason) {
		t.Errorf("%v %v: %v; want %s (%q)", cfg, set, err, key, reason)
	}
}

// The rules between keys: an enabled provider needs its client id and its
// secret set (KEYCLOAK also its URL); an SMTP host needs a port and a sender
// address; a provider URL is https only; the first refused key in key order
// is named.
func TestCheck(t *testing.T) {
	if err := Check(nil, nil); err != nil {
		t.Fatalf("empty: %v", err)
	}
	if err := Check(Effective(nil, false), nil); err != nil {
		t.Fatalf("defaults in force: %v", err)
	}
	google := map[string]string{"EXTERNAL_GOOGLE_ENABLED": "true", "EXTERNAL_GOOGLE_CLIENT_ID": "id"}
	sec := map[string]bool{"EXTERNAL_GOOGLE_SECRET": true}
	if err := Check(google, sec); err != nil {
		t.Errorf("google complete: %v", err)
	}
	checkRefused(t, google, nil, "EXTERNAL_GOOGLE_SECRET", "EXTERNAL_GOOGLE_ENABLED is true")
	checkRefused(t, google, map[string]bool{"EXTERNAL_GOOGLE_SECRET": false}, "EXTERNAL_GOOGLE_SECRET", "must be set")
	checkRefused(t, map[string]string{"EXTERNAL_GOOGLE_ENABLED": "true"}, sec, "EXTERNAL_GOOGLE_CLIENT_ID", "must be set")
	// A disabled provider needs nothing.
	if err := Check(map[string]string{"EXTERNAL_GOOGLE_ENABLED": "false"}, nil); err != nil {
		t.Errorf("disabled: %v", err)
	}
	kc := map[string]string{"EXTERNAL_KEYCLOAK_ENABLED": "true", "EXTERNAL_KEYCLOAK_CLIENT_ID": "id"}
	kcSec := map[string]bool{"EXTERNAL_KEYCLOAK_SECRET": true}
	checkRefused(t, kc, kcSec, "EXTERNAL_KEYCLOAK_URL", "must be set")
	kc["EXTERNAL_KEYCLOAK_URL"] = "https://id.example.test/realms/x"
	if err := Check(kc, kcSec); err != nil {
		t.Errorf("keycloak complete: %v", err)
	}
	kc["EXTERNAL_KEYCLOAK_URL"] = "http://id.example.test/realms/x"
	checkRefused(t, kc, kcSec, "EXTERNAL_KEYCLOAK_URL", "https://")
	refused(t, map[string]string{"EXTERNAL_GITLAB_URL": "http://gitlab.example.test"}, "EXTERNAL_GITLAB_URL", "https://")
	accepted(t, map[string]string{"EXTERNAL_GITLAB_URL": "https://gitlab.example.test", "SITE_URL": "http://localhost:3000"})

	smtp := map[string]string{"SMTP_HOST": "smtp.example.test", "SMTP_PORT": "465", "SMTP_ADMIN_EMAIL": "a@example.test"}
	if err := Check(smtp, nil); err != nil {
		t.Errorf("smtp complete: %v", err)
	}
	checkRefused(t, map[string]string{"SMTP_HOST": "smtp.example.test", "SMTP_PORT": "465"}, nil, "SMTP_ADMIN_EMAIL", "SMTP_HOST is set")
	checkRefused(t, map[string]string{"SMTP_HOST": "smtp.example.test", "SMTP_ADMIN_EMAIL": "a@example.test"}, nil, "SMTP_PORT", "SMTP_HOST is set")
	// Several missing: the first in key order; a bad value before any of them.
	checkRefused(t, map[string]string{"SMTP_HOST": "smtp.example.test", "EXTERNAL_ZOOM_ENABLED": "true"}, nil, "EXTERNAL_ZOOM_CLIENT_ID", "must be set")
	checkRefused(t, map[string]string{"SMTP_HOST": "smtp.example.test", "JWT_EXP": "1"}, nil, "JWT_EXP", "30 to 604800")
	// A secret value in cfg is never taken as set, nor echoed.
	err := Check(map[string]string{"EXTERNAL_GOOGLE_ENABLED": "true", "EXTERNAL_GOOGLE_CLIENT_ID": "id", "EXTERNAL_GOOGLE_SECRET": "canary-9q"}, nil)
	if err == nil || strings.Contains(err.Error(), "canary-9q") {
		t.Errorf("a secret in cfg: %v", err)
	}
}

// A stored secret does not follow a new address: changing SMTP_HOST or a
// provider's URL while its secret is stored needs the secret in the same
// change; the same address, an empty one, or no stored secret passes.
func TestRetarget(t *testing.T) {
	cur := Config{"SMTP_HOST": "smtp.example.test", "EXTERNAL_KEYCLOAK_URL": "https://id.example.test/realms/a"}
	set := map[string]bool{"SMTP_PASS": true, "EXTERNAL_KEYCLOAK_SECRET": true}
	var ke *KeyError
	for _, c := range []struct {
		changes map[string]string
		key     string
	}{
		{map[string]string{"SMTP_HOST": "smtp.evil.example"}, "SMTP_PASS"},
		{map[string]string{"SMTP_HOST": "smtp.evil.example", "SMTP_PASS": ""}, "SMTP_PASS"},
		{map[string]string{"EXTERNAL_KEYCLOAK_URL": "https://evil.example/realms/a"}, "EXTERNAL_KEYCLOAK_SECRET"},
		{map[string]string{"EXTERNAL_KEYCLOAK_URL": "https://evil.example", "SMTP_HOST": "x.example"}, "EXTERNAL_KEYCLOAK_SECRET"},
		{map[string]string{"SMTP_PORT": "465"}, "SMTP_PASS"},
		{map[string]string{"SMTP_USER": "other"}, "SMTP_PASS"},
	} {
		if err := Retarget(cur, c.changes, set); !errors.As(err, &ke) || ke.Key != c.key || !strings.Contains(ke.Reason, "entered again") {
			t.Errorf("%v: %v, want %s", c.changes, err, c.key)
		}
	}
	for _, changes := range []map[string]string{
		{"SMTP_HOST": "smtp.example.test"},
		{"SMTP_HOST": ""},
		{"SMTP_PORT": "587"}, // the default, not stored: no change
		{"SMTP_USER": ""},
		{"SMTP_PORT": "465", "SMTP_USER": "other", "SMTP_PASS": "new"},
		{"SMTP_HOST": "smtp.other.example", "SMTP_PASS": "new"},
		{"EXTERNAL_KEYCLOAK_URL": "https://other.example/realms/a", "EXTERNAL_KEYCLOAK_SECRET": "new"},
		{"EXTERNAL_GITLAB_URL": "https://gitlab.example.test"},
		{"SITE_URL": "https://app.example.test"},
	} {
		if err := Retarget(cur, changes, set); err != nil {
			t.Errorf("%v: %v", changes, err)
		}
	}
	if err := Retarget(cur, map[string]string{"SMTP_HOST": "smtp.evil.example"}, nil); err != nil {
		t.Errorf("no stored secret: %v", err)
	}
}
