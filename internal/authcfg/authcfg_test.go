package authcfg

import (
	"cmp"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The table holds the release's keys and no other: the general ones, and
// per provider its switch, client id and secret, and a URL for exactly the
// three that have one. Every non-secret default passes its own check.
func TestTable_KeysAndDefaults(t *testing.T) {
	want := []string{"SITE_URL", "URI_ALLOW_LIST", "DISABLE_SIGNUP", "EXTERNAL_EMAIL_ENABLED", "EXTERNAL_ANONYMOUS_USERS_ENABLED",
		"MAILER_AUTOCONFIRM", "JWT_EXP", "PASSWORD_MIN_LENGTH", "MAILER_OTP_EXP", "SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS",
		"SMTP_ADMIN_EMAIL", "SMTP_SENDER_NAME", "SMTP_MAX_FREQUENCY", "RATE_LIMIT_EMAIL_SENT"}
	if len(Providers) != 13 || !slices.IsSorted(Providers) {
		t.Fatalf("providers %v", Providers)
	}
	for _, p := range Providers {
		want = append(want, "EXTERNAL_"+p+"_ENABLED", "EXTERNAL_"+p+"_CLIENT_ID", "EXTERNAL_"+p+"_SECRET")
		if slices.Contains(ProvidersWithURL, p) {
			want = append(want, "EXTERNAL_"+p+"_URL")
		}
	}
	slices.Sort(want)
	if got := Keys(); !slices.Equal(got, want) {
		t.Fatalf("keys\n got %v\nwant %v", got, want)
	}
	if !slices.Equal(ProvidersWithURL, []string{"AZURE", "GITLAB", "KEYCLOAK"}) {
		t.Errorf("providers with a URL %v", ProvidersWithURL)
	}
	for _, k := range Keys() {
		s, _ := Lookup(k)
		if s.Kind == Secret {
			if _, ok := Defaults()[k]; ok || s.Default != "" {
				t.Errorf("%s: a secret has a default", k)
			}
			continue
		}
		if r := s.check(s.Default); r != "" {
			t.Errorf("%s: default %q refused: %s", k, s.Default, r)
		}
	}
	secrets := []string{"SMTP_PASS"}
	for _, p := range Providers {
		secrets = append(secrets, "EXTERNAL_"+p+"_SECRET")
	}
	for _, k := range Keys() {
		if IsSecret(k) != slices.Contains(secrets, k) {
			t.Errorf("IsSecret(%s) = %v", k, IsSecret(k))
		}
	}
	for _, k := range MailerKeys {
		if _, ok := Lookup(k); !ok || !strings.HasPrefix(k, "SMTP_") {
			t.Errorf("mailer key %s", k)
		}
	}
	d := Defaults()
	if d["SITE_URL"] != "http://localhost:3000" || d["DISABLE_SIGNUP"] != "false" || d["MAILER_AUTOCONFIRM"] != "false" ||
		d["EXTERNAL_EMAIL_ENABLED"] != "true" || d["SMTP_PORT"] != "587" || d["JWT_EXP"] != "3600" || SecretName("SMTP_PASS") != "auth.cfg.SMTP_PASS" {
		t.Errorf("defaults %v", d)
	}
	// The platform's fixed values are never settings.
	for _, k := range []string{"JWT_KEYS", "JWT_SECRET", "JWT_ISSUER", "JWT_AUD", "JWT_ADMIN_ROLES", "DB_DATABASE_URL", "API_EXTERNAL_URL",
		"RATE_LIMIT_HEADER", "HOOK_CUSTOM_ACCESS_TOKEN_ENABLED", "EXTERNAL_GOOGLE_REDIRECT_URI", "SMS_PROVIDER", "SAML_ENABLED",
		"EXTERNAL_APPLE_ENABLED", "MAILER_TEMPLATES_INVITE", "SECURITY_CAPTCHA_ENABLED", "EXTERNAL_GOOGLE_URL", "LOG_FILE"} {
		if _, ok := Lookup(k); ok {
			t.Errorf("%s is a setting", k)
		}
	}
}

func refused(t *testing.T, changes map[string]string, key, reason string) {
	t.Helper()
	err := Validate(changes)
	var ke *KeyError
	if !errors.As(err, &ke) || ke.Key != key || !strings.Contains(ke.Reason, reason) {
		t.Errorf("%q: %v; want key %q refused (%q)", changes, err, key, reason)
	}
}

func accepted(t *testing.T, changes map[string]string) {
	t.Helper()
	if err := Validate(changes); err != nil {
		t.Errorf("%q: %v", changes, err)
	}
}

func TestValidate_Kinds(t *testing.T) {
	accepted(t, map[string]string{})
	accepted(t, map[string]string{"DISABLE_SIGNUP": "true", "JWT_EXP": "30", "PASSWORD_MIN_LENGTH": "72", "SMTP_PORT": "465",
		"SMTP_HOST": "smtp.example.test", "SMTP_USER": "apikey", "SMTP_PASS": "p'#= $x", "SMTP_ADMIN_EMAIL": "no-reply@example.test",
		"SMTP_SENDER_NAME": "Café # 1 = best", "SMTP_MAX_FREQUENCY": "1", "SITE_URL": "https://app.example.test/home?x=1#f",
		"URI_ALLOW_LIST":          "https://app.example.test/**,http://localhost:3000/**,myapp.example://login-callback,http://127.0.0.1:3000/cb",
		"EXTERNAL_GOOGLE_ENABLED": "true", "EXTERNAL_GOOGLE_CLIENT_ID": "a.apps.example.test,b.apps.example.test",
		"EXTERNAL_KEYCLOAK_URL": "https://id.example.test/realms/x", "EXTERNAL_GITLAB_URL": ""})
	// An empty secret keeps the stored one; empty text, host, e-mail and list are allowed.
	accepted(t, map[string]string{"SMTP_PASS": "", "EXTERNAL_GITHUB_SECRET": "", "SMTP_HOST": "", "SMTP_ADMIN_EMAIL": "", "URI_ALLOW_LIST": "", "SMTP_USER": ""})
	for _, c := range []struct{ k, v, reason string }{
		{"DISABLE_SIGNUP", "TRUE", "true or false"},
		{"DISABLE_SIGNUP", "1", "true or false"},
		{"DISABLE_SIGNUP", "", "true or false"},
		{"JWT_EXP", "29", "30 to 604800"},
		{"JWT_EXP", "604801", "30 to 604800"},
		{"JWT_EXP", "+60", "decimal digits"},
		{"JWT_EXP", "060", "decimal digits"},
		{"JWT_EXP", "60.0", "decimal digits"},
		{"JWT_EXP", "1e3", "decimal digits"},
		{"JWT_EXP", " 60", "decimal digits"},
		{"JWT_EXP", "99999999999999999999", "decimal digits"},
		{"PASSWORD_MIN_LENGTH", "5", "6 to 72"},
		{"SMTP_PORT", "25", "465 or 587"},
		{"SMTP_PORT", "2525", "465 or 587"},
		{"SMTP_PORT", "", "decimal digits"},
		{"SMTP_MAX_FREQUENCY", "60s", "decimal digits"},
		{"SMTP_MAX_FREQUENCY", "0", "1 to 86400"},
		{"RATE_LIMIT_EMAIL_SENT", "10/1h", "decimal digits"},
		{"SMTP_HOST", "smtp.example.test:587", "host name"},
		{"SMTP_HOST", "-smtp.example.test", "host name"},
		{"SMTP_HOST", "smtp example.test", "host name"},
		{"SMTP_HOST", strings.Repeat("a", 254), "host name"},
		{"SMTP_ADMIN_EMAIL", "nobody", "e-mail"},
		{"SMTP_ADMIN_EMAIL", "a@b@c", "e-mail"},
		{"SMTP_ADMIN_EMAIL", "Name <a@example.test>", "e-mail"},
		{"SMTP_ADMIN_EMAIL", "a@example.test,b@example.test", "e-mail"},
		{"SMTP_USER", strings.Repeat("u", 256), "0 to 255 bytes"},
		{"SMTP_PASS", strings.Repeat("p", 1025), "0 to 1024 bytes"},
		{"EXTERNAL_GOOGLE_CLIENT_ID", strings.Repeat("c", 1025), "0 to 1024 bytes"},
		{"SITE_URL", "", "https://"},
		{"SITE_URL", "localhost:3000", "https://"},
		{"SITE_URL", "ftp://example.test", "https://"},
		{"SITE_URL", "javascript://example.test/%0aalert(1)", "https://"},
		{"SITE_URL", "https://", "a host"},
		{"SITE_URL", "https://user@example.test", "user part"},
		{"SITE_URL", "https://*.example.test", "wildcard"},
		{"SITE_URL", "https://example.test:0", "port"},
		{"SITE_URL", "https://example.test:99999", "port"},
		{"SITE_URL", "https://example.test/a b", "space"},
		{"SITE_URL", "https://" + strings.Repeat("a", 2048) + ".com", "at most 2048"},
		{"EXTERNAL_AZURE_URL", "https://exa mple.test", "host must be letters"},
		{"EXTERNAL_AZURE_URL", "http://login.example.test", "https://"},
	} {
		refused(t, map[string]string{c.k: c.v}, c.k, c.reason)
	}
}

// Redirect entries: a scheme is required, the host and port are written out
// (wildcards in the path only), and a bracket, a user part, a space and a
// backslash are refused.
func TestValidate_RedirectList(t *testing.T) {
	for _, e := range []string{"https://example.test", "https://example.test/**", "https://a.example.test/*/cb?x=*",
		"http://localhost:3000/**", "http://127.0.0.1:3000", "myapp://callback", "exp+app://expo-development-client/?url=x"} {
		if r := CheckRedirect(e); r != "" {
			t.Errorf("%q refused: %s", e, r)
		}
	}
	for e, reason := range map[string]string{
		"example.test/**":                  "scheme",
		"//example.test":                   "scheme",
		"*://example.test":                 "scheme",
		"HTTPS://example.test":             "scheme",
		"https://*":                        "only wildcards",
		"https://**":                       "only wildcards",
		"https://*.*":                      "only wildcards",
		"https://**/callback":              "only wildcards",
		"https://*:3000":                   "only wildcards",
		"https://example.*":                "last part",
		"https://example.test*":            "last part",
		"https://example.test**/x":         "last part",
		"https://example.c?m":              "last part",
		"https://":                         "a host",
		"https:///path":                    "a host",
		"https://evil.example@good.test/":  "user part",
		"https://good.test\\@evil.example": "backslash",
		"https://good.test /x":             "space",
		"https://good.test:abc":            "port",
		// A wildcard before the path can end the host early, under the
		// server's glob: these match https://0x01020304?.example.test/,
		// https://evil.example/.example.test and http://localhost:@0x01020304/.
		"https://*.example.test/**":     "wildcard",
		"https://*-app.example.test/**": "wildcard",
		"https://**.example.test":       "wildcard",
		"https://a?.example.test/**":    "wildcard",
		"http://localhost:*/**":         "port",
		"http://[::1]:*/cb":             "[ or ]",
		// The server does not start with an unbalanced bracket.
		"https://example.test/[":  "[ or ]",
		"https://a[.example.test": "[ or ]",
		"":                        "1 to 2048",
	} {
		if r := CheckRedirect(e); !strings.Contains(r, reason) {
			t.Errorf("%q: %q, want %q", e, r, reason)
		}
	}
	refused(t, map[string]string{"URI_ALLOW_LIST": "https://example.test,,https://b.example.test"}, "URI_ALLOW_LIST", "1 to 2048")
	refused(t, map[string]string{"URI_ALLOW_LIST": "https://example.test,https://*"}, "URI_ALLOW_LIST", "only wildcards")
	refused(t, map[string]string{"URI_ALLOW_LIST": strings.Repeat("https://a.example.test,", 400)}, "URI_ALLOW_LIST", "at most 8192")
}

// Hostile input: keys not in the table (other case, a prefix, an injected
// line) are refused by name or, when not a name, without echoing them;
// values with control characters, line breaks or an unspellable quoting are
// refused for every kind; '=' and '#' are plain characters.
func TestValidate_Hostile(t *testing.T) {
	for _, k := range []string{"site_url", "Site_Url", "SITE_URL_", "GOTRUE_SITE_URL", "JWT_SECRET", "HOOK_SEND_EMAIL_URI",
		"EXTERNAL_GOOGLE_REDIRECT_URI", "EXTERNAL_google_ENABLED", "EXTERNAL_APPLE_SECRET", "SMTP_PASS2"} {
		refused(t, map[string]string{k: "x"}, k, "not a setting")
	}
	for _, k := range []string{"", "SITE_URL\nGOTRUE_JWT_SECRET", "SITE URL", "SITE_URL=x", "SITE_URL\x00", "ŞITE_URL", strings.Repeat("K", 65)} {
		err := Validate(map[string]string{k: "x"})
		var ke *KeyError
		if !errors.As(err, &ke) || ke.Key != "" || strings.Contains(err.Error(), k) && k != "" {
			t.Errorf("key %q: %v", k, err)
		}
	}
	// Two spellings of one provider key: the exact one passes, the other is
	// refused, and the refusal names the first offending key in order.
	refused(t, map[string]string{"EXTERNAL_GOOGLE_ENABLED": "true", "External_Google_Enabled": "false"}, "External_Google_Enabled", "not a setting")
	refused(t, map[string]string{"SMTP_USER": "a\x00", "JWT_EXP": "x"}, "JWT_EXP", "decimal")
	for _, k := range []string{"SMTP_USER", "SMTP_PASS", "SMTP_SENDER_NAME", "EXTERNAL_GITHUB_CLIENT_ID", "EXTERNAL_GITHUB_SECRET", "SITE_URL",
		"URI_ALLOW_LIST", "SMTP_HOST", "SMTP_ADMIN_EMAIL", "DISABLE_SIGNUP", "JWT_EXP"} {
		for _, v := range []string{"a\nGOTRUE_JWT_SECRET=x", "a\rb", "a\x00b", "a\tb", "a\x7fb", "a\u0085b", "a b", "a b", "a\xffb"} {
			err := Validate(map[string]string{k: v})
			var ke *KeyError
			if !errors.As(err, &ke) || ke.Key != k || strings.Contains(err.Error(), v) {
				t.Errorf("%s=%q: %v", k, v, err)
			}
		}
		refused(t, map[string]string{k: `it's "x"`}, k, `both a '`)
		refused(t, map[string]string{k: `it's \x`}, k, `both a '`)
		refused(t, map[string]string{k: `x\`}, k, `end with a \`)
	}
	accepted(t, map[string]string{"SMTP_PASS": `a=b#c d'e`, "SMTP_USER": `back\slash "q" $HOME ${X} \$Y`, "SMTP_SENDER_NAME": `O'Brien $X`})
}

// The server's environment-file parser on quoted values (its fork of the
// dotenv parser): the value ends at the first quote of its kind not after a
// backslash; quote characters at either end are trimmed; in double quotes
// \n and \r become line breaks, a backslash before any other character but $
// is dropped, and a backslash before $ is dropped after that.
var (
	escapeRE   = regexp.MustCompile(`\\.`)
	unescapeRE = regexp.MustCompile(`\\([^$])`)
	expandRE   = regexp.MustCompile(`(\\)?(\$)(\()?\{?([A-Z0-9_]+)?\}?`)
)

func serverParse(t *testing.T, line string) (key, value string) {
	t.Helper()
	key, src, ok := strings.Cut(line, "=")
	if !ok || src == "" || (src[0] != '\'' && src[0] != '"') {
		t.Fatalf("line %q is not KEY=<quoted>", line)
	}
	q := src[0]
	for i := 1; i < len(src); i++ {
		if src[i] != q || src[i-1] == '\\' {
			continue
		}
		if i != len(src)-1 {
			t.Fatalf("line %q: the value ends before the line", line)
		}
		v := strings.Trim(src[:i], string(q))
		if q == '"' {
			v = escapeRE.ReplaceAllStringFunc(v, func(m string) string {
				switch m[1:] {
				case "n":
					return "\n"
				case "r":
					return "\r"
				}
				return m
			})
			v = unescapeRE.ReplaceAllString(v, "$1")
			v = expandRE.ReplaceAllStringFunc(v, func(s string) string {
				if sm := expandRE.FindStringSubmatch(s); sm[1] == `\` {
					return s[1:]
				}
				return s
			})
		}
		return key, v
	}
	t.Fatalf("line %q: unterminated", line)
	return "", ""
}

// Render: one line per key of the table, sorted, the defaults filled, the
// duration's unit added; secrets from their own map only; every accepted
// value reads back unchanged through the server's parser; a refused value
// is an error, never a line.
func TestRender(t *testing.T) {
	cfg := Config{"SITE_URL": "https://app.example.test", "SMTP_USER": `back\slash "q" $HOME ${X} \$Y`, "SMTP_SENDER_NAME": `O'Brien $X`,
		"SMTP_PASS": "must-not-render", "SMTP_HOST": "smtp.example.test", "SMTP_MAX_FREQUENCY": "120"}
	secrets := map[string]string{"SMTP_PASS": `a=b#c d'e $Z`, "EXTERNAL_GITHUB_SECRET": `gh "s" \t`, "SITE_URL": "https://evil.example", "JWT_SECRET": "x"}
	lines, err := Render(cfg, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != len(Keys()) {
		t.Fatalf("%d lines for %d keys", len(lines), len(Keys()))
	}
	got := map[string]string{}
	var order []string
	for _, l := range lines {
		if strings.ContainsAny(l, "\n\r\x00") {
			t.Fatalf("line %q breaks", l)
		}
		k, v := serverParse(t, l)
		got[k] = v
		order = append(order, k)
	}
	if !slices.IsSorted(order) {
		t.Errorf("not sorted: %v", order)
	}
	want := map[string]string{
		"GOTRUE_SITE_URL": "https://app.example.test", "GOTRUE_SMTP_USER": cfg["SMTP_USER"], "GOTRUE_SMTP_SENDER_NAME": cfg["SMTP_SENDER_NAME"],
		"GOTRUE_SMTP_PASS": secrets["SMTP_PASS"], "GOTRUE_EXTERNAL_GITHUB_SECRET": secrets["EXTERNAL_GITHUB_SECRET"],
		"GOTRUE_EXTERNAL_GOOGLE_SECRET": "", "GOTRUE_SMTP_MAX_FREQUENCY": "120s", "GOTRUE_SMTP_PORT": "587", "GOTRUE_JWT_EXP": "3600",
		"GOTRUE_DISABLE_SIGNUP": "false", "GOTRUE_URI_ALLOW_LIST": "",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if _, ok := got["GOTRUE_JWT_SECRET"]; ok {
		t.Error("a key outside the table was rendered")
	}
	// Every hostile value that Validate accepts reads back unchanged.
	for _, v := range []string{`'`, `''`, `"`, `a\b`, `\n`, `\$X`, `$X`, `#`, ` # c`, ` lead and trail `, `=`, `''x''`, `"x"`, `\'`, `x\'y`, "Ünïcødé ✓"} {
		if Validate(map[string]string{"SMTP_PASS": v}) != nil {
			continue
		}
		lines, err := Render(nil, map[string]string{"SMTP_PASS": v})
		if err != nil {
			t.Fatalf("%q: %v", v, err)
		}
		for _, l := range lines {
			if k, got := serverParse(t, l); k == "GOTRUE_SMTP_PASS" && got != v {
				t.Errorf("%q reads back as %q from %s", v, got, l)
			}
		}
	}
	for name, c := range map[string]struct {
		cfg     Config
		secrets map[string]string
	}{
		"bad value":   {Config{"JWT_EXP": "1"}, nil},
		"bad quoting": {Config{"SMTP_USER": `'\`}, nil},
		"line break":  {nil, map[string]string{"SMTP_PASS": "a\nGOTRUE_JWT_SECRET=x"}},
		"empty site":  {Config{"SITE_URL": ""}, nil},
	} {
		if lines, err := Render(c.cfg, c.secrets); err == nil || lines != nil {
			t.Errorf("%s: %v, %d lines", name, err, len(lines))
		} else if strings.Contains(err.Error(), "GOTRUE_JWT_SECRET") {
			t.Errorf("%s: the error carries the value: %v", name, err)
		}
	}
}

// Effective: the mailer rule. A project mailer leaves the stored values; the
// node's mailer caps the rate and keeps confirmation on; no mailer forces confirmation off (autoconfirm
// on) and closes sign-up unless the project set DISABLE_SIGNUP itself.
func TestEffective_MailerRule(t *testing.T) {
	own := Config{"SMTP_HOST": "smtp.example.test", "RATE_LIMIT_EMAIL_SENT": "500"}
	if e := Effective(own, false); Mailer(own, false) != "project" || e["MAILER_AUTOCONFIRM"] != "false" || e["DISABLE_SIGNUP"] != "false" ||
		e["RATE_LIMIT_EMAIL_SENT"] != "500" || e["SITE_URL"] != "http://localhost:3000" {
		t.Errorf("project mailer: %v", e)
	}
	if e := Effective(own, true); e["RATE_LIMIT_EMAIL_SENT"] != "500" {
		t.Errorf("project mailer beside a node mailer is capped: %v", e["RATE_LIMIT_EMAIL_SENT"])
	}
	for _, rate := range []string{"500", "31"} {
		c := Config{"RATE_LIMIT_EMAIL_SENT": rate}
		if e := Effective(c, true); Mailer(c, true) != "node" || e["RATE_LIMIT_EMAIL_SENT"] != "30" || e["MAILER_AUTOCONFIRM"] != "false" || e["DISABLE_SIGNUP"] != "false" {
			t.Errorf("node mailer, rate %s: %v", rate, e)
		}
	}
	if e := Effective(Config{"RATE_LIMIT_EMAIL_SENT": "5"}, true); e["RATE_LIMIT_EMAIL_SENT"] != "5" {
		t.Errorf("a lower rate is kept: %v", e["RATE_LIMIT_EMAIL_SENT"])
	}
	// The server counts mails against RATE_LIMIT_EMAIL_SENT only while it
	// asks for confirmation: through the node's mailer confirmation stays on,
	// so the node's account is never used without that bound. A project's
	// own mailer keeps what the project chose.
	auto := Config{"MAILER_AUTOCONFIRM": "true", "DISABLE_SIGNUP": "false"}
	if e := Effective(auto, true); e["MAILER_AUTOCONFIRM"] != "false" || e["RATE_LIMIT_EMAIL_SENT"] != "30" || e["DISABLE_SIGNUP"] != "false" {
		t.Errorf("node mailer with confirmation off: %v", e)
	}
	auto["SMTP_HOST"] = "smtp.example.test"
	if e := Effective(auto, true); e["MAILER_AUTOCONFIRM"] != "true" {
		t.Errorf("project mailer with confirmation off: %v", e)
	}
	if e := Effective(nil, false); Mailer(nil, false) != "none" || e["MAILER_AUTOCONFIRM"] != "true" || e["DISABLE_SIGNUP"] != "true" {
		t.Errorf("no mailer: %v", e)
	}
	// No mailer: sign-up is open only when the stored settings say both
	// that it is and that no confirmation is wanted. A sign-up left open
	// while there was a mailer (confirmation required, or not named) is
	// closed when the mailer is lost.
	for _, c := range []struct {
		cfg  Config
		open bool
	}{
		{Config{"DISABLE_SIGNUP": "false", "MAILER_AUTOCONFIRM": "true"}, true},
		{Config{"DISABLE_SIGNUP": "false", "MAILER_AUTOCONFIRM": "false"}, false},
		{Config{"DISABLE_SIGNUP": "false"}, false},
		{Config{"MAILER_AUTOCONFIRM": "true"}, false},
		{Config{"DISABLE_SIGNUP": "true", "MAILER_AUTOCONFIRM": "true"}, false},
	} {
		if e := Effective(c.cfg, false); e["MAILER_AUTOCONFIRM"] != "true" || (e["DISABLE_SIGNUP"] == "false") != c.open {
			t.Errorf("no mailer, %v: sign-up disabled %s, autoconfirm %s", c.cfg, e["DISABLE_SIGNUP"], e["MAILER_AUTOCONFIRM"])
		}
		// Control: with a mailer the stored values hold.
		if e := Effective(c.cfg, true); e["DISABLE_SIGNUP"] != cmp.Or(c.cfg["DISABLE_SIGNUP"], "false") {
			t.Errorf("node mailer, %v: sign-up disabled %s", c.cfg, e["DISABLE_SIGNUP"])
		}
	}
	if e := Effective(Config{"SMTP_PASS": "x", "NOT_A_KEY": "y"}, false); e["SMTP_PASS"] != "" || e["NOT_A_KEY"] != "" || len(e) != len(Defaults()) {
		t.Errorf("a secret or unknown key passed through: %v", e)
	}
}

// Mask never carries a secret's value: the secret keys of cfg are dropped,
// and only the table's secret keys are reported as set, once each, sorted.
func TestMask(t *testing.T) {
	m := Mask(Config{"SMTP_PASS": "hunter2-secret", "SITE_URL": "https://a.example.test", "EXTERNAL_GOOGLE_SECRET": "g-secret"},
		[]string{"SMTP_PASS", "EXTERNAL_ZOOM_SECRET", "SMTP_PASS", "SITE_URL", "JWT_SECRET"})
	if !slices.Equal(m.SecretsSet, []string{"EXTERNAL_ZOOM_SECRET", "SMTP_PASS"}) || m.Config["SITE_URL"] != "https://a.example.test" ||
		m.Config["JWT_EXP"] != "3600" {
		t.Errorf("%+v", m)
	}
	for k, v := range m.Config {
		if IsSecret(k) || strings.Contains(v, "secret") {
			t.Errorf("%s=%q in the masked config", k, v)
		}
	}
	if m := Mask(nil, nil); m.SecretsSet == nil || len(m.SecretsSet) != 0 {
		t.Errorf("no secret set: %#v (must encode as [])", m.SecretsSet)
	}
}

func TestDecodeChanges(t *testing.T) {
	got, err := DecodeChanges([]byte(` {"SITE_URL":"https://a.example.test","DISABLE_SIGNUP":true,"JWT_EXP":3600,"SMTP_PASS":"","X":false} `))
	if err != nil || len(got) != 5 || got["DISABLE_SIGNUP"] != "true" || got["JWT_EXP"] != "3600" || got["SMTP_PASS"] != "" || got["X"] != "false" {
		t.Fatalf("%v, %v", got, err)
	}
	for _, b := range []string{``, `null`, `[]`, `"x"`, `{"A":"1","A":"2"}`, `{"A":null}`, `{"A":1.5}`, `{"A":1e3}`, `{"A":[]}`, `{"A":{}}`,
		`{"A":"1"} {}`, `{"A":"1"}x`, `{"A":"1"`, `{"A":99999999999999999999}`, `{"A":"\u0000"`} {
		if v, err := DecodeChanges([]byte(b)); err == nil {
			t.Errorf("%s: accepted %v", b, v)
		}
	}
	// A case variant is a second member here; Validate refuses it by name.
	got, err = DecodeChanges([]byte(`{"SITE_URL":"https://a.example.test","site_url":"https://b.example.test"}`))
	if err != nil || len(got) != 2 {
		t.Fatalf("%v, %v", got, err)
	}
	refused(t, got, "site_url", "not a setting")
}
