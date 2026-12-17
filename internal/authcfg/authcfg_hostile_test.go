package authcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

// envParse reads a file the way the Auth server's environment-file parser
// does (the parts a rendered file reaches): KEY=value lines, a quoted value
// ends at the first quote of its kind not after a backslash, quote characters
// at its ends are trimmed, double-quoted values get the escape rules, and
// what follows the value must be nothing. It returns every pair in order, or
// an error for a line it would read as anything else.
func envParse(file string) ([][2]string, error) {
	var out [][2]string
	src := []byte(file)
	escape := regexp.MustCompile(`\\.`)
	unesc := regexp.MustCompile(`\\([^$])`)
	for len(src) > 0 {
		if src[0] == '\n' {
			src = src[1:]
			continue
		}
		eq := bytes.IndexByte(src, '=')
		nl := bytes.IndexByte(src, '\n')
		if eq < 0 || (nl >= 0 && nl < eq) {
			return nil, fmt.Errorf("no key before the line ends: %q", src[:min(len(src), 40)])
		}
		key := string(src[:eq])
		if key == "" || strings.TrimFunc(key, func(r rune) bool { return r == '_' || unicode.IsUpper(r) || unicode.IsDigit(r) }) != "" {
			return nil, fmt.Errorf("odd key %q", key)
		}
		src = src[eq+1:]
		if len(src) == 0 || (src[0] != '\'' && src[0] != '"') {
			return nil, fmt.Errorf("%s: value not quoted", key)
		}
		q := src[0]
		end := -1
		for i := 1; i < len(src); i++ {
			if src[i] == q && src[i-1] != '\\' {
				end = i
				break
			}
		}
		if end < 0 {
			return nil, fmt.Errorf("%s: unterminated", key)
		}
		v := string(bytes.Trim(src[0:end], string(q)))
		if q == '"' {
			v = escape.ReplaceAllStringFunc(v, func(m string) string {
				switch m[1:] {
				case "n":
					return "\n"
				case "r":
					return "\r"
				}
				return m
			})
			v = unesc.ReplaceAllString(v, "$1")
		}
		src = src[end+1:]
		if len(src) > 0 && src[0] != '\n' {
			return nil, fmt.Errorf("%s: text after the value: %q", key, src[:min(len(src), 20)])
		}
		out = append(out, [2]string{key, v})
	}
	return out, nil
}

// checkRender holds Render's output for an accepted configuration to the
// rule: one line per table key and no other, each read back as the value
// intended, secrets only from the secrets map.
func checkRender(t testing.TB, cfg Config, secrets map[string]string) {
	t.Helper()
	lines, err := Render(cfg, secrets)
	if err != nil {
		t.Fatalf("Render refused a configuration Validate accepted: %v", err)
	}
	pairs, err := envParse(strings.Join(lines, "\n"))
	if err != nil {
		t.Fatalf("the file does not parse as intended: %v\n%q", err, lines)
	}
	if len(pairs) != len(Keys()) || len(lines) != len(Keys()) {
		t.Fatalf("%d pairs, %d lines, %d keys", len(pairs), len(lines), len(Keys()))
	}
	seen := map[string]bool{}
	for _, p := range pairs {
		k := strings.TrimPrefix(p[0], "GOTRUE_")
		s, ok := Lookup(k)
		if !strings.HasPrefix(p[0], "GOTRUE_") || !ok || seen[k] {
			t.Fatalf("line for %q is not one table key once", p[0])
		}
		seen[k] = true
		want := s.Default
		if s.Kind == Secret {
			want = secrets[k]
		} else if v, ok := cfg[k]; ok {
			want = v
		}
		if s.Kind == Seconds {
			want += "s"
		}
		if p[1] != want {
			t.Fatalf("%s read back as %q, intended %q", k, p[1], want)
		}
	}
}

func FuzzValidateRender(f *testing.F) {
	for _, k := range []string{"SITE_URL", "SMTP_USER", "SMTP_PASS", "URI_ALLOW_LIST", "SMTP_SENDER_NAME", "EXTERNAL_GITHUB_CLIENT_ID",
		"EXTERNAL_GITHUB_SECRET", "SMTP_HOST", "SMTP_ADMIN_EMAIL", "JWT_EXP", "SMTP_MAX_FREQUENCY", "DISABLE_SIGNUP", "EXTERNAL_AZURE_URL", "site_url", "SITE_URL\n"} {
		for _, v := range []string{"", "x", `it's`, `a"b`, `a\`, `a\b`, "a\nb", `$X`, `\$X`, `'`, `''`, `"`, `a'b$(c)`, "https://a.example.test/x?y='z", "\u0085", "\u2028",
			"a b", " a ", "a#b", "a\\'b", "\\\\", "'\\'", "x'\\", "https://a.example.test,https://b.example.test/*", "60", "-1", "0x10", "a@example.test"} {
			f.Add(k, v)
		}
	}
	f.Fuzz(func(t *testing.T, key, val string) {
		cfg := map[string]string{key: val}
		err := Validate(cfg)
		var ke *KeyError
		if err != nil {
			if !errors.As(err, &ke) {
				t.Fatalf("Validate error is %T", err)
			}
			if len(val) >= 12 && !strings.Contains(key, val) && strings.Contains(err.Error(), val) {
				t.Fatalf("the refusal carries the value: %v", err)
			}
			if len(key) >= 12 && strings.ContainsAny(key, "\r\n= \x00") && strings.Contains(err.Error(), key) {
				t.Fatalf("the refusal carries a hostile key: %q", err)
			}
			if _, ok := Lookup(key); ok && !IsSecret(key) {
				if _, rerr := Render(Config(cfg), nil); rerr == nil {
					t.Fatalf("Render accepted %s=%q that Validate refused", key, val)
				}
			}
			return
		}
		s, ok := Lookup(key)
		if !ok {
			t.Fatalf("Validate accepted the key %q", key)
		}
		if s.Kind == Secret {
			checkRender(t, nil, map[string]string{key: val})
			m := Mask(Config(cfg), []string{key})
			b, _ := json.Marshal(m)
			if val != "" && len(val) >= 8 && bytes.Contains(b, []byte(val)) {
				t.Fatalf("Mask carries a secret value: %s", b)
			}
			return
		}
		checkRender(t, Config(cfg), nil)
	})
}

// A table of hand-picked awkward values that every kind of key sees.
func TestHostile_AwkwardValues(t *testing.T) {
	vals := []string{"", "x", `it's`, `a"b`, `a\`, `a\b`, `\`, `\\`, `'`, `''`, `"`, `""`, `'\'`, `\'`, `a\'b`, `a\"b`, `x'\`, `$X`, `\$X`, `${X}`, `$(x)`,
		`#c`, `a #c`, `a=b`, "a b", " a", "a ", "\u00a0a", "a\u00a0", "\u043a\u043b\u044e\u0447", "\u65e5\u672c", "a\u200bb", "\ufeffa", "\u202ea",
		"a\nb", "a\rb", "a\x00b", "a\u0085b", "a\u2028b", "a\x7fb", "\xff", "a\xc0\xafb", strings.Repeat("a", 5000)}
	for _, k := range Keys() {
		for _, v := range vals {
			cfg := map[string]string{k: v}
			if err := Validate(cfg); err != nil {
				continue
			}
			if IsSecret(k) {
				checkRender(t, nil, map[string]string{k: v})
			} else {
				checkRender(t, Config(cfg), nil)
			}
		}
	}
}

func TestHostile_KeysRefusedByName(t *testing.T) {
	for _, k := range []string{"", " ", "SITE_URL ", " SITE_URL", "SITE_URL\n", "SITE_URL=x", "SITE URL", "SITE_URL\x00", "site_url", "Site_Url",
		"SITE-URL", "GOTRUE_SITE_URL", "SITE_URL.", "S\u0130TE_URL", "SITE_URL\u200b", "\uff33\uff29\uff34\uff25_URL", "JWT_SECRET", "GOTRUE_JWT_SECRET", "DB_DATABASE_URL",
		"EXTERNAL_GOOGLE_ENABLED ", "external_google_enabled", "EXTERNAL_APPLE_ENABLED", "../SITE_URL", "SITE_URL#", "SITE_URL;", strings.Repeat("A", 65), strings.Repeat("A", 100000)} {
		err := Validate(map[string]string{k: "x"})
		var ke *KeyError
		if !errors.As(err, &ke) {
			t.Errorf("key %q accepted", k)
			continue
		}
		if len(ke.Error()) > 300 || strings.ContainsAny(ke.Error(), "\r\n\x00") || ke.Key != "" && ke.Key != k {
			t.Errorf("key %q: message %q", k, ke.Error())
		}
		if _, rerr := Render(Config{k: "x"}, map[string]string{k: "x"}); rerr != nil {
			t.Errorf("Render choked on an unknown key %q: %v", k, rerr)
		}
		checkRender(t, Config{k: "x"}, map[string]string{k: "x"})
	}
}

// Whole-config properties over a spread of accepted values: secrets from cfg
// never render, a secret in the secrets map renders exactly there, and
// Effective/Mask carry no secret.
func TestHostile_SecretsNeverLeak(t *testing.T) {
	canary := "CANARY-" + strings.Repeat("s3cr3t", 3)
	cfg := Config{}
	secrets := map[string]string{}
	for _, k := range Keys() {
		if IsSecret(k) {
			cfg[k] = canary + "-cfg-" + k
			secrets[k] = canary + "-sec-" + k
		}
	}
	lines, err := Render(cfg, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if j := strings.Join(lines, "\n"); strings.Contains(j, "-cfg-") {
		t.Error("a secret of cfg was rendered")
	}
	for _, c := range []bool{false, true} {
		b, _ := json.Marshal(Effective(cfg, c))
		if bytes.Contains(b, []byte(canary)) {
			t.Errorf("Effective carries a secret: %s", b)
		}
	}
	var names []string
	for k := range secrets {
		names = append(names, k, k, "NOPE_"+k)
	}
	m := Mask(cfg, names)
	b, _ := json.Marshal(m)
	if bytes.Contains(b, []byte(canary)) || strings.Contains(string(b), "NOPE_") {
		t.Errorf("Mask: %s", b)
	}
	if len(m.SecretsSet) != len(secrets) {
		t.Errorf("secrets set %v", m.SecretsSet)
	}
	// Errors of Check, Render and Validate never carry a secret value.
	bad := Config{"SMTP_HOST": "smtp.example.test"}
	for k, v := range secrets {
		bad[k] = v
	}
	if err := Check(bad, map[string]bool{"SMTP_PASS": true}); err != nil && strings.Contains(err.Error(), canary) {
		t.Errorf("Check: %v", err)
	}
	for k := range secrets {
		sec := map[string]string{k: canary + "\n"}
		if _, err := Render(nil, sec); err == nil || strings.Contains(err.Error(), canary) {
			t.Errorf("Render of a bad secret %s: %v", k, err)
		}
	}
}

// With no mailer at all, confirmation is off (autoconfirm on) and sign-up
// closed unless the stored configuration itself says both DISABLE_SIGNUP
// false and MAILER_AUTOCONFIRM true; no stored value can switch autoconfirm
// off; with a mailer nothing is forced.
func TestHostile_EffectiveNoMailer(t *testing.T) {
	for _, stored := range []Config{nil, {}, {"MAILER_AUTOCONFIRM": "false"}, {"MAILER_AUTOCONFIRM": "true"}, {"SMTP_HOST": ""},
		{"SMTP_HOST": "", "SMTP_USER": "u", "SMTP_PORT": "465"}, {"smtp_host": "smtp.example.test"}, {"SMTP_PASS": "x"}, {"SMTP_ADMIN_EMAIL": "a@example.test"},
		{"EXTERNAL_EMAIL_ENABLED": "false"}, {"DISABLE_SIGNUP": "false"}, {"DISABLE_SIGNUP": "true"}, {"DISABLE_SIGNUP": ""}, {"DISABLE_SIGNUP": "junk"},
		{"DISABLE_SIGNUP": "false", "MAILER_AUTOCONFIRM": "false"}, {"DISABLE_SIGNUP": "false", "MAILER_AUTOCONFIRM": "true"},
		{"DISABLE_SIGNUP": "junk", "MAILER_AUTOCONFIRM": "true"}, {"DISABLE_SIGNUP": "true", "MAILER_AUTOCONFIRM": "true"}} {
		e := Effective(stored, false)
		if e["MAILER_AUTOCONFIRM"] != "true" {
			t.Errorf("%v: autoconfirm %q", stored, e["MAILER_AUTOCONFIRM"])
		}
		want := "true"
		if stored["DISABLE_SIGNUP"] == "false" && stored["MAILER_AUTOCONFIRM"] == "true" {
			want = "false"
		}
		if e["DISABLE_SIGNUP"] != want {
			t.Errorf("%v: DISABLE_SIGNUP %q, want %q", stored, e["DISABLE_SIGNUP"], want)
		}
	}
	// A mailer of the project's: stored values stand.
	e := Effective(Config{"SMTP_HOST": "smtp.example.test", "MAILER_AUTOCONFIRM": "false", "DISABLE_SIGNUP": "false"}, false)
	if e["MAILER_AUTOCONFIRM"] != "false" || e["DISABLE_SIGNUP"] != "false" {
		t.Errorf("%v", e)
	}
	// Effective never mutates its input, and holds exactly the table's non-secret keys.
	in := Config{"SITE_URL": "https://a.example.test", "SMTP_PASS": "x", "ZZZ": "y"}
	Effective(in, false)
	if len(in) != 3 || in["SITE_URL"] != "https://a.example.test" {
		t.Errorf("input changed: %v", in)
	}
	for k := range Effective(in, true) {
		if s, ok := Lookup(k); !ok || s.Kind == Secret {
			t.Errorf("Effective carries %s", k)
		}
	}
}

// Fixed: whatever the platform inputs, an accepted result is one line per
// fixed key, each parsed back as intended, and no table key's GOTRUE_ line.
func FuzzFixed(f *testing.F) {
	for _, s := range []string{"", "x", "https://a.example.test", "postgres://u:p@h/d", "{}", `{"a":"b"}`, "a'b", `a\`, "a\nb", `a"b'c`, strings.Repeat("s", 32), "$X"} {
		f.Add(s, s, s, s)
		f.Add("https://abcdefghij0123456789.sp.test", "postgres://u:p@db.example.test:5432/d?sslmode=disable", `{"keys":[{"kid":"k"}]}`, strings.Repeat("s", 40))
		f.Add("https://abcdefghij0123456789.sp.test", "postgres://u:p'@db.example.test/d", `{"k":"it's"}`, strings.Repeat("s", 31)+"'")
	}
	f.Fuzz(func(t *testing.T, base, db, keys, secret string) {
		p := Platform{BaseURL: base, DatabaseURL: db, JWTKeys: keys, JWTSecret: secret}
		lines, err := Fixed(p)
		if err != nil {
			if lines != nil {
				t.Fatal("lines with an error")
			}
			if len(secret) >= 12 && strings.Contains(err.Error(), secret) {
				t.Fatalf("the error carries the secret: %v", err)
			}
			return
		}
		pairs, perr := envParse(strings.Join(lines, "\n"))
		if perr != nil || len(pairs) != len(lines) {
			t.Fatalf("does not parse: %v %q", perr, lines)
		}
		got := map[string]string{}
		for _, kv := range pairs {
			if _, dup := got[kv[0]]; dup {
				t.Fatalf("%s twice", kv[0])
			}
			got[kv[0]] = kv[1]
			if _, ok := Lookup(strings.TrimPrefix(kv[0], "GOTRUE_")); ok {
				t.Fatalf("fixed line for table key %s", kv[0])
			}
		}
		for k, v := range map[string]string{"GOTRUE_DB_DATABASE_URL": db, "GOTRUE_JWT_KEYS": keys, "GOTRUE_JWT_SECRET": secret, "API_EXTERNAL_URL": base + "/auth/v1"} {
			if got[k] != v {
				t.Fatalf("%s read back as %q, intended %q", k, got[k], v)
			}
		}
	})
}

// Check never panics and never accepts what Validate refuses.
func TestHostile_CheckConsistent(t *testing.T) {
	for _, cfg := range []map[string]string{nil, {"EXTERNAL_KEYCLOAK_ENABLED": "true"}, {"EXTERNAL_GITHUB_ENABLED": "true", "EXTERNAL_GITHUB_CLIENT_ID": "x"},
		{"EXTERNAL_GITHUB_ENABLED": "TRUE"}, {"SMTP_HOST": "smtp.example.test"}, {"SITE_URL": "x\n"}, {"SMTP_PASS": "x\n"}, {"nope": "x"}} {
		for _, sec := range []map[string]bool{nil, {"EXTERNAL_GITHUB_SECRET": true}, {"x": true}} {
			err := Check(cfg, sec)
			nonSecret := map[string]string{}
			for k, v := range cfg {
				if !IsSecret(k) {
					nonSecret[k] = v
				}
			}
			if verr := Validate(nonSecret); verr != nil && err == nil {
				t.Errorf("%v: Check accepted what Validate refuses", cfg)
			}
		}
	}
}

// DecodeChanges: the strict shapes, byte-level hostile inputs and duplicate
// names in every spelling (escapes decode to the same name).
func TestHostile_DecodeChanges(t *testing.T) {
	for _, b := range []string{`{"A":1,"A":2}`, `{"A":1,"\u0041":2}`, `{"A":"x","A":"x"}`, `{"A":true,"A":false}`, "\xef\xbb\xbf{}", `{"A":1}{"B":2}`,
		`{"A":1}` + "\x00", `{"A":01}`, `{"A":-}`, `{"A":1e2}`, `{"A":1.0}`, `{"A":9223372036854775808}`, `{"A":null}`, `{"A":[1]}`, `{"A":{}}`,
		`{"A":"\ud800"` + "}x", strings.Repeat("[", 100000), `{"` + strings.Repeat("A", 100000) + `":1,"` + strings.Repeat("A", 100000) + `":2}`} {
		if v, err := DecodeChanges([]byte(b)); err == nil {
			t.Errorf("%.40q accepted: %v", b, v)
		}
	}
	got, err := DecodeChanges([]byte(`{"A":-5,"B":"\ud800","C":false}`))
	if err != nil || got["A"] != "-5" || got["C"] != "false" || !strings.Contains(got["B"], "\ufffd") {
		t.Errorf("%v %v", got, err)
	}
}
