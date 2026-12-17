package authcfg

import (
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/svccfg"
)

var platform = Platform{
	BaseURL:     "https://abcdefghij0123456789.sp.test",
	DatabaseURL: "postgres://supabase_auth_admin:p%27w@10.213.0.2:5432/postgres?sslmode=disable",
	JWTKeys:     `[{"kty":"RSA","kid":"k1","key_ops":["sign","verify"],"n":"nn","e":"AQAB","d":"dd"}]`,
	JWTSecret:   strings.Repeat("s", 32),
}

// The platform's lines: each read back unchanged by the server's parser,
// the claims, paths and callbacks under /auth/v1 of the project's origin,
// one callback per provider; no key of the table among them nor reachable
// through a table key (each table key is rendered with the GOTRUE_ prefix,
// so a table key named as a fixed variable without it would be one too).
func TestFixed(t *testing.T) {
	lines, err := Fixed(platform)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, l := range lines {
		k, v := serverParse(t, l)
		if _, dup := got[k]; dup {
			t.Errorf("%s twice", k)
		}
		got[k] = v
	}
	auth := "https://abcdefghij0123456789.sp.test/auth/v1"
	for k, v := range map[string]string{
		"GOTRUE_API_HOST": "0.0.0.0", "GOTRUE_API_PORT": "9999", "API_EXTERNAL_URL": auth, "GOTRUE_DB_DRIVER": "postgres",
		"GOTRUE_DB_DATABASE_URL": platform.DatabaseURL, "GOTRUE_DB_MAX_POOL_SIZE": "5", "GOTRUE_DB_MAX_IDLE_POOL_SIZE": "2",
		"GOTRUE_JWT_KEYS": platform.JWTKeys, "GOTRUE_JWT_SECRET": platform.JWTSecret, "GOTRUE_JWT_ISSUER": auth,
		"GOTRUE_JWT_AUD": "authenticated", "GOTRUE_JWT_DEFAULT_GROUP_NAME": "authenticated", "GOTRUE_JWT_ADMIN_ROLES": "service_role",
		"GOTRUE_RATE_LIMIT_HEADER": "X-Forwarded-For", "GOTRUE_MAILER_URLPATHS_INVITE": "/auth/v1/verify",
		"GOTRUE_MAILER_URLPATHS_CONFIRMATION": "/auth/v1/verify", "GOTRUE_MAILER_URLPATHS_RECOVERY": "/auth/v1/verify",
		"GOTRUE_MAILER_URLPATHS_EMAIL_CHANGE": "/auth/v1/verify", "GOTRUE_CUSTOM_OAUTH_ENABLED": "false",
	} {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	for _, p := range Providers {
		if got["GOTRUE_EXTERNAL_"+p+"_REDIRECT_URI"] != auth+"/callback" {
			t.Errorf("%s callback %q", p, got["GOTRUE_EXTERNAL_"+p+"_REDIRECT_URI"])
		}
	}
	// What the release has no setting for is written off, each once, under
	// a name that is no table key (the loops below) and no table provider's.
	for _, name := range pinnedOff {
		if got["GOTRUE_"+name] != "false" {
			t.Errorf("%s = %q, want false", name, got["GOTRUE_"+name])
		}
	}
	for _, name := range []string{"EXTERNAL_PHONE_ENABLED", "SAML_ENABLED", "OAUTH_SERVER_ENABLED", "PASSKEY_ENABLED",
		"MFA_TOTP_ENROLL_ENABLED", "MFA_WEB_AUTHN_ENROLL_ENABLED", "HOOK_CUSTOM_ACCESS_TOKEN_ENABLED", "HOOK_SEND_EMAIL_ENABLED",
		"EXTERNAL_WEB3_SOLANA_ENABLED", "EXTERNAL_APPLE_ENABLED", "SECURITY_SB_FORWARDED_FOR_ENABLED"} {
		if got["GOTRUE_"+name] != "false" {
			t.Errorf("%s is not pinned off", name)
		}
	}
	for _, p := range Providers {
		if _, pinned := got["GOTRUE_EXTERNAL_"+p+"_ENABLED"]; pinned {
			t.Errorf("the table's provider %s is pinned", p)
		}
	}
	if len(got) != 19+len(Providers)+len(pinnedOff) || len(pinnedOff) != 39 || Port != svccfg.AuthPort {
		t.Errorf("%d lines; port %d", len(got), Port)
	}
	table, err := Render(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range table {
		k, _, _ := strings.Cut(l, "=")
		if _, ok := got[k]; ok {
			t.Errorf("the table renders the fixed %s", k)
		}
	}
	for k := range got {
		if _, ok := Lookup(strings.TrimPrefix(k, "GOTRUE_")); ok {
			t.Errorf("the fixed %s is a table key", k)
		}
	}
	for name, edit := range map[string]func(*Platform){
		"http origin":       func(p *Platform) { p.BaseURL = "http://abcdefghij0123456789.sp.test" },
		"origin with path":  func(p *Platform) { p.BaseURL += "/x" },
		"origin with slash": func(p *Platform) { p.BaseURL += "/" },
		"origin user":       func(p *Platform) { p.BaseURL = "https://a@b.sp.test" },
		"db scheme":         func(p *Platform) { p.DatabaseURL = "mysql://x" },
		"db line break":     func(p *Platform) { p.DatabaseURL += "\nGOTRUE_JWT_SECRET=x" },
		"db unquotable":     func(p *Platform) { p.DatabaseURL += `'"` },
		"keys not json":     func(p *Platform) { p.JWTKeys = "[" },
		"keys an object":    func(p *Platform) { p.JWTKeys = `{"keys":[]}` },
		"keys line break":   func(p *Platform) { p.JWTKeys = "[\n]" },
		"secret short":      func(p *Platform) { p.JWTSecret = strings.Repeat("s", 31) },
		"secret control":    func(p *Platform) { p.JWTSecret = strings.Repeat("s", 32) + "\x00" },
	} {
		p := platform
		edit(&p)
		if lines, err := Fixed(p); err == nil || lines != nil || strings.Contains(err.Error(), "GOTRUE_JWT_SECRET=x") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
