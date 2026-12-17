// Package authcfg is the allow-list of a project's Auth settings: every
// setting an owner, a developer or the operator may change, its kind, its
// bounds and its default. The same table validates the command line, the
// admin API and the dashboard socket, masks secrets on read and renders the
// lines of the Auth server's environment file. A key is the hosted
// platform's name of the setting, the server's variable without "GOTRUE_".
// Values the platform fixes (keys, database address, issuer, external URL,
// admin roles, the rate-limit header) are never in the table.
// It computes; it reads no clock, socket or file.
package authcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Amphoze/supapace/internal/mailaddr"
)

// Kind is how a setting's value is spelled and checked.
type Kind int

const (
	Bool    Kind = iota + 1 // "true" or "false"
	Int                     // a decimal integer within Min and Max (and OneOf, when set)
	Seconds                 // Int, rendered as a duration ("60s")
	String                  // text of at most MaxLen bytes, may be empty
	Host                    // a host name of letters, digits, '-' and '.'; may be empty
	URL                     // an http or https URL with a host, at most MaxLen bytes; may be empty unless MinLen is 1
	URLList                 // comma-separated redirect entries (CheckRedirect), at most MaxLen bytes; may be empty
	Email                   // an e-mail address; may be empty
	Secret                  // text of at most MaxLen bytes; never read back; empty keeps the stored value
)

// Spec is one row of the table.
type Spec struct {
	Kind     Kind
	Default  string
	Min, Max int   // Int and Seconds
	OneOf    []int // Int: the only values allowed, when set
	MinLen   int   // String, URL: 1 for a value that may not be empty
	MaxLen   int   // String, URL, URLList, Secret: bytes
	HTTPS    bool  // URL: https only
}

// Providers are the external sign-in providers of release one, by the
// upper-case name the keys carry: EXTERNAL_<P>_ENABLED, EXTERNAL_<P>_CLIENT_ID,
// EXTERNAL_<P>_SECRET and, for ProvidersWithURL, EXTERNAL_<P>_URL.
var Providers = []string{"AZURE", "BITBUCKET", "DISCORD", "FACEBOOK", "GITHUB", "GITLAB", "GOOGLE",
	"KEYCLOAK", "LINKEDIN_OIDC", "NOTION", "SLACK_OIDC", "TWITCH", "ZOOM"}

// ProvidersWithURL are the providers whose server address is a setting
// (a self-hosted instance or a tenant).
var ProvidersWithURL = []string{"AZURE", "GITLAB", "KEYCLOAK"}

// MailerKeys are the settings a node's default mailer supplies to a project
// that names no SMTP_HOST of its own; the caller puts the node's values in
// their place after Effective.
var MailerKeys = []string{"SMTP_ADMIN_EMAIL", "SMTP_HOST", "SMTP_PASS", "SMTP_PORT", "SMTP_SENDER_NAME", "SMTP_USER"}

// NodeMailerRate is the most mails an hour a project sends through the
// node's default mailer (RATE_LIMIT_EMAIL_SENT is capped at it).
const NodeMailerRate = 30

// Bounds of the text kinds.
const (
	maxText     = 255
	maxClientID = 1024
	maxURL      = 2048
	maxURLList  = 8192
	maxSecret   = 1024
	maxHost     = 253
)

var table = func() map[string]Spec {
	t := map[string]Spec{
		"SITE_URL":                         {Kind: URL, Default: "http://localhost:3000", MinLen: 1, MaxLen: maxURL},
		"URI_ALLOW_LIST":                   {Kind: URLList, MaxLen: maxURLList},
		"DISABLE_SIGNUP":                   {Kind: Bool, Default: "false"},
		"EXTERNAL_EMAIL_ENABLED":           {Kind: Bool, Default: "true"},
		"EXTERNAL_ANONYMOUS_USERS_ENABLED": {Kind: Bool, Default: "false"},
		"MAILER_AUTOCONFIRM":               {Kind: Bool, Default: "false"},
		"JWT_EXP":                          {Kind: Int, Default: "3600", Min: 30, Max: 604800},
		"PASSWORD_MIN_LENGTH":              {Kind: Int, Default: "6", Min: 6, Max: 72},
		"MAILER_OTP_EXP":                   {Kind: Int, Default: "3600", Min: 60, Max: 86400},
		"SMTP_HOST":                        {Kind: Host, MaxLen: maxHost},
		"SMTP_PORT":                        {Kind: Int, Default: "587", OneOf: []int{465, 587}},
		"SMTP_USER":                        {Kind: String, MaxLen: maxText},
		"SMTP_PASS":                        {Kind: Secret, MaxLen: maxSecret},
		"SMTP_ADMIN_EMAIL":                 {Kind: Email},
		"SMTP_SENDER_NAME":                 {Kind: String, MaxLen: maxText},
		"SMTP_MAX_FREQUENCY":               {Kind: Seconds, Default: "60", Min: 1, Max: 86400},
		"RATE_LIMIT_EMAIL_SENT":            {Kind: Int, Default: "30", Min: 1, Max: 100000},
	}
	for _, p := range Providers {
		t["EXTERNAL_"+p+"_ENABLED"] = Spec{Kind: Bool, Default: "false"}
		t["EXTERNAL_"+p+"_CLIENT_ID"] = Spec{Kind: String, MaxLen: maxClientID}
		t["EXTERNAL_"+p+"_SECRET"] = Spec{Kind: Secret, MaxLen: maxSecret}
	}
	for _, p := range ProvidersWithURL {
		t["EXTERNAL_"+p+"_URL"] = Spec{Kind: URL, MaxLen: maxURL, HTTPS: true} // egress is 443 only
	}
	return t
}()

// Keys are the table's keys, sorted.
func Keys() []string { return slices.Sorted(maps.Keys(table)) }

// Lookup is key's row; ok is false for a key that is not in the table,
// spelled in any other case included.
func Lookup(key string) (Spec, bool) {
	s, ok := table[key]
	return s, ok
}

// IsSecret reports whether key is a secret of the table.
func IsSecret(key string) bool { return table[key].Kind == Secret }

// SecretName is the name a project's secret setting key is sealed under in
// the store.
func SecretName(key string) string { return "auth.cfg." + key }

// Config maps keys to values. A stored Config holds no secret key.
type Config map[string]string

// Defaults is every non-secret key at its default.
func Defaults() Config {
	c := Config{}
	for k, s := range table {
		if s.Kind != Secret {
			c[k] = s.Default
		}
	}
	return c
}

// KeyError is a refused setting: Key is the key as given when it is 1 to 64
// letters, digits and '_', else empty; Reason says what is wrong, without
// the value.
type KeyError struct {
	Key, Reason string
}

func (e *KeyError) Error() string {
	if e.Key == "" {
		return "authcfg: " + e.Reason
	}
	return "authcfg: " + e.Key + ": " + e.Reason
}

var keyShape = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

// Validate checks every change against the table and returns the first
// refusal in key order, a *KeyError. A key not spelled exactly as in the
// table is refused. An empty secret is accepted: it keeps the stored one.
func Validate(changes map[string]string) error {
	for _, k := range slices.Sorted(maps.Keys(changes)) {
		s, ok := table[k]
		if !ok {
			if !keyShape.MatchString(k) {
				return &KeyError{Reason: "a key that is not a setting's name"}
			}
			return &KeyError{Key: k, Reason: "not a setting that can be changed"}
		}
		if reason := s.check(changes[k]); reason != "" {
			return &KeyError{Key: k, Reason: reason}
		}
	}
	return nil
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// check is the reason v is refused for s, or "".
func (s Spec) check(v string) string {
	if r := renderable(v); r != "" {
		return r
	}
	switch s.Kind {
	case Bool:
		if v != "true" && v != "false" {
			return "must be true or false"
		}
	case Int, Seconds:
		n, err := strconv.Atoi(v)
		if err != nil || strconv.Itoa(n) != v {
			return "must be a whole number written in decimal digits"
		}
		if s.OneOf != nil && !slices.Contains(s.OneOf, n) {
			return "must be " + strings.Trim(strings.ReplaceAll(fmt.Sprint(s.OneOf), " ", " or "), "[]")
		}
		if s.OneOf == nil && (n < s.Min || n > s.Max) {
			return fmt.Sprintf("must be from %d to %d", s.Min, s.Max)
		}
	case String, Secret:
		if len(v) < s.MinLen || len(v) > s.MaxLen {
			return fmt.Sprintf("must be %d to %d bytes long", s.MinLen, s.MaxLen)
		}
	case Host:
		if v != "" && (len(v) > maxHost || !hostRE.MatchString(v)) {
			return "must be a host name of letters, digits, '-' and '.'"
		}
	case URL:
		if v == "" && s.MinLen == 0 {
			return ""
		}
		if len(v) > s.MaxLen {
			return fmt.Sprintf("must be at most %d bytes long", s.MaxLen)
		}
		if s.HTTPS && !strings.HasPrefix(v, "https://") {
			return "must begin with https://"
		}
		if r := checkURL(v); r != "" {
			return r
		}
	case URLList:
		if len(v) > s.MaxLen {
			return fmt.Sprintf("must be at most %d bytes long", s.MaxLen)
		}
		if v == "" {
			return ""
		}
		for _, e := range strings.Split(v, ",") {
			if r := CheckRedirect(e); r != "" {
				return r
			}
		}
	case Email:
		if v == "" {
			return ""
		}
		if _, ok := mailaddr.Form(v); !ok || strings.ContainsAny(v, `"(),:;<>[\]`) {
			return "must be an e-mail address"
		}
	}
	return ""
}

// renderable is why v cannot be one quoted value of the environment file,
// or "": it must be UTF-8 without a control character, U+2028 or U+2029,
// and must fit one of the two quotings Render uses.
func renderable(v string) string {
	if !utf8.ValidString(v) {
		return "must be UTF-8 text"
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return "must not hold a control character or a line break"
		}
	}
	if _, ok := quote(v); !ok {
		return `must not hold both a ' and a " or \, nor end with a \`
	}
	return ""
}

// quote spells v as one value the Auth server's environment-file parser
// reads back unchanged: in single quotes (taken literally up to the first
// single quote not preceded by a backslash) when v has no single quote and
// does not end with a backslash; else in double quotes when v has neither a
// double quote nor a backslash (the parser's escapes and its "\$" rule then
// find nothing to change). Any other value has no spelling.
func quote(v string) (string, bool) {
	if !strings.Contains(v, "'") && !strings.HasSuffix(v, `\`) {
		return "'" + v + "'", true
	}
	if !strings.ContainsAny(v, `"\`) {
		return `"` + v + `"`, true
	}
	return "", false
}

// checkURL is why v is not an http or https URL with a host, or "".
func checkURL(v string) string {
	rest, ok := strings.CutPrefix(v, "https://")
	if !ok {
		rest, ok = strings.CutPrefix(v, "http://")
	}
	if !ok {
		return "must begin with https:// or http://"
	}
	host := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host = rest[:i]
	}
	if r := checkHost(host); r != "" {
		return r
	}
	if strings.ContainsAny(v, " ,\\") {
		return "must not hold a space, a comma or a backslash"
	}
	return ""
}

var schemeRE = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://`)

// CheckRedirect is why one redirect entry is refused, or "". An entry is a
// URL of at most 2048 bytes, with the server's glob characters in its path
// only: a scheme and "://" are required (an app's own scheme too), and the
// host and port are written out. The server's '*' and '?' also match '@',
// ':' and '?', and its '**' matches '.' and '/', so any wildcard before the
// path lets a URL end the host early: https://*.example.test/** matches
// https://0x01020304?.example.test/, whose host is an address. No '[' or
// ']' either: the server does not start with an unbalanced one. No user
// part, space, comma or backslash is allowed.
func CheckRedirect(e string) string {
	if e == "" || len(e) > maxURL {
		return fmt.Sprintf("each redirect entry must be 1 to %d bytes long", maxURL)
	}
	m := schemeRE.FindString(e)
	if m == "" {
		return "each redirect entry must begin with a scheme and :// (https://, http:// or an app's own)"
	}
	if strings.ContainsAny(e, " \\") {
		return "a redirect entry must not hold a space or a backslash"
	}
	if strings.ContainsAny(e, "[]") {
		return "a redirect entry must not hold [ or ]"
	}
	// '?' is a glob character here, so the host runs to the first '/'.
	host, _, _ := strings.Cut(e[len(m):], "/")
	return checkHost(host)
}

// checkHost checks the host part of a URL (with an optional port).
func checkHost(h string) string {
	if strings.Contains(h, "@") {
		return "a URL must not carry a user part (@)"
	}
	name := h
	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return "a URL's host is not valid"
		}
		if a, err := netip.ParseAddr(h[1:end]); err != nil || !a.Is6() {
			return "a URL's host is not valid"
		}
		return checkPort(h[end+1:])
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		if r := checkPort(h[i:]); r != "" {
			return r
		}
		name = h[:i]
	}
	if name == "" {
		return "a URL must have a host"
	}
	const meta = "*?[]{}!"
	if strings.Trim(name, meta+".") == "" {
		return "a URL's host must not be only wildcards"
	}
	last := name[strings.LastIndexByte(name, '.')+1:]
	if last == "" || strings.ContainsAny(last, meta) {
		return "the last part of a URL's host must be written out, without a wildcard"
	}
	if strings.ContainsAny(name, meta) {
		return "a URL's host must not hold a wildcard"
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return "a URL's host must be letters, digits, '-', '_' and '.'"
		}
	}
	return ""
}

// checkPort checks ":<port>" (or nothing).
func checkPort(p string) string {
	if p == "" {
		return ""
	}
	n, err := strconv.Atoi(p[1:])
	if p[0] == ':' && err == nil && strconv.Itoa(n) == p[1:] && n >= 1 && n <= 65535 {
		return ""
	}
	return "a URL's port must be a number from 1 to 65535"
}

// Mailer names the mailer that sends a project's mail: "project" when its
// configuration names an SMTP_HOST, "node" when it names none and the node
// has a default mailer, "none" otherwise.
func Mailer(cfg Config, hasNodeMailer bool) string {
	switch {
	case cfg["SMTP_HOST"] != "":
		return "project"
	case hasNodeMailer:
		return "node"
	}
	return "none"
}

// Effective is the configuration in force for a project whose stored
// configuration is cfg: every non-secret key, cfg's value or the default,
// then the mailer rule. With no mailer at all a confirmation mail cannot be
// sent: MAILER_AUTOCONFIRM is on, and sign-up is closed unless cfg itself
// holds both DISABLE_SIGNUP false and MAILER_AUTOCONFIRM true — the project
// said in so many words that sign-up without confirmation is wanted; a
// DISABLE_SIGNUP false alone, written while there was a mailer, does not
// open it when the mailer is lost. Through the node's default mailer
// RATE_LIMIT_EMAIL_SENT is at most NodeMailerRate and MAILER_AUTOCONFIRM is
// off: the server counts its mails against that limit only while it asks
// for confirmation, so with confirmation off a project's mail through the
// node's account would have no bound. The caller then puts the node's values
// of MailerKeys in place. Secret keys of cfg are ignored.
func Effective(cfg Config, hasNodeMailer bool) Config {
	out := Defaults()
	for k, v := range cfg {
		if s, ok := table[k]; ok && s.Kind != Secret {
			out[k] = v
		}
	}
	switch Mailer(cfg, hasNodeMailer) {
	case "node":
		if n, err := strconv.Atoi(out["RATE_LIMIT_EMAIL_SENT"]); err != nil || n > NodeMailerRate {
			out["RATE_LIMIT_EMAIL_SENT"] = strconv.Itoa(NodeMailerRate)
		}
		out["MAILER_AUTOCONFIRM"] = "false"
	case "none":
		// Open only when the project said both things itself: a stored
		// DISABLE_SIGNUP=false alone may date from when it had a mailer.
		open := cfg["DISABLE_SIGNUP"] == "false" && cfg["MAILER_AUTOCONFIRM"] == "true"
		out["MAILER_AUTOCONFIRM"] = "true"
		if !open {
			out["DISABLE_SIGNUP"] = "true"
		}
	}
	return out
}

// Masked is what a read of the settings answers: every non-secret key with
// its value, and the secret keys that hold a value, sorted. No secret value
// is ever in it.
type Masked struct {
	Config     Config   `json:"config"`
	SecretsSet []string `json:"secrets_set"`
}

// Mask is cfg's non-secret keys over the defaults, and those of secretsSet
// that are secret keys of the table. A secret key in cfg is dropped, whatever
// its value.
func Mask(cfg Config, secretsSet []string) Masked {
	m := Masked{Config: Defaults(), SecretsSet: []string{}}
	for k, v := range cfg {
		if s, ok := table[k]; ok && s.Kind != Secret {
			m.Config[k] = v
		}
	}
	for _, k := range secretsSet {
		if IsSecret(k) && !slices.Contains(m.SecretsSet, k) {
			m.SecretsSet = append(m.SecretsSet, k)
		}
	}
	slices.Sort(m.SecretsSet)
	return m
}

// Render is the lines GOTRUE_<KEY>=<quoted value> of every key of the table,
// sorted by key, each with a value the server parses: a non-secret key from
// cfg (Defaults fills a missing one, so every switch is true or false and
// every number is set; a provider that is off is EXTERNAL_<P>_ENABLED
// 'false' and its text keys empty), a secret key from secrets (empty when
// absent). The server's reload of the file overlays the values it reads, so
// a value is never left out: a removed one would stay in force. Secret keys of cfg and keys of secrets that are
// not secret keys are ignored. A value Validate refuses is an error naming
// its key, never a line.
func Render(cfg Config, secrets map[string]string) ([]string, error) {
	var lines []string
	for _, k := range Keys() {
		s := table[k]
		var v string
		if s.Kind == Secret {
			v = secrets[k]
		} else if cv, ok := cfg[k]; ok {
			v = cv
		} else {
			v = s.Default
		}
		if reason := s.check(v); reason != "" {
			return nil, &KeyError{Key: k, Reason: reason}
		}
		if s.Kind == Seconds {
			v += "s"
		}
		q, _ := quote(v) // check passed
		lines = append(lines, "GOTRUE_"+k+"="+q)
	}
	return lines, nil
}

// DecodeChanges reads a request body of exactly one JSON object whose
// members are settings: a string, true or false, or an integer, each made
// a string. A member named twice, any other value, or anything after the
// object is an error. The keys are not checked here (Validate does).
func DecodeChanges(b []byte) (map[string]string, error) {
	bad := errors.New("authcfg: the changes must be one JSON object of settings, each a string, a boolean or an integer, each named once")
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, bad
	}
	out := map[string]string{}
	for dec.More() {
		t, err := dec.Token()
		k, ok := t.(string)
		if err != nil || !ok {
			return nil, bad
		}
		if _, dup := out[k]; dup {
			return nil, bad
		}
		t, err = dec.Token()
		if err != nil {
			return nil, bad
		}
		switch v := t.(type) {
		case string:
			out[k] = v
		case bool:
			out[k] = strconv.FormatBool(v)
		case json.Number:
			n, err := strconv.ParseInt(v.String(), 10, 64)
			if err != nil {
				return nil, bad
			}
			out[k] = strconv.FormatInt(n, 10)
		default:
			return nil, bad
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, bad
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, bad
	}
	return out, nil
}

// Platform is what the platform fixes for a project's Auth server.
type Platform struct {
	BaseURL     string // the project's public origin, https://<ref>.<domain>, without a path
	DatabaseURL string // postgres:// or postgresql://, as supabase_auth_admin
	JWTKeys     string // the key set, a JSON array of JWKs: the signing key and the verify-only keys
	JWTSecret   string // a random throw-away of at least 32 bytes: required, never a token key
}

// Port is the Auth server's port inside its container (svccfg.AuthPort).
const Port = 9999

// pinnedOff are the server's switches (its variables without "GOTRUE_") of
// what this release has no setting for, each written 'false' among the
// platform's lines: a feature the table does not name is off whatever the
// server's default is or becomes, and a reload — which overlays what it
// reads — cannot leave one on. The time-based one-time factor is the only
// one the pinned server has on by default.
var pinnedOff = func() []string {
	names := []string{
		// sign-in by phone and by a wallet
		"EXTERNAL_PHONE_ENABLED", "EXTERNAL_WEB3_SOLANA_ENABLED", "EXTERNAL_WEB3_ETHEREUM_ENABLED",
		// single sign-on by SAML, the server as an OAuth server, passkeys, SCIM
		"SAML_ENABLED", "OAUTH_SERVER_ENABLED", "OAUTH_SERVER_ALLOW_DYNAMIC_REGISTRATION", "PASSKEY_ENABLED",
		"EXPERIMENTAL_SCIM_ENABLED",
		// second factors: enrolment and verification of every kind
		"MFA_TOTP_ENROLL_ENABLED", "MFA_TOTP_VERIFY_ENABLED", "MFA_PHONE_ENROLL_ENABLED", "MFA_PHONE_VERIFY_ENABLED",
		"MFA_WEB_AUTHN_ENROLL_ENABLED", "MFA_WEB_AUTHN_VERIFY_ENABLED",
		"MFA_RECOVERY_CODES_ENROLL_ENABLED", "MFA_RECOVERY_CODES_VERIFY_ENABLED",
		// a client-named address for the rate limits, linking of identities by
		// the user, captcha, sign-in with an unverified address
		"SECURITY_SB_FORWARDED_FOR_ENABLED", "SECURITY_MANUAL_LINKING_ENABLED", "SECURITY_CAPTCHA_ENABLED",
		"MAILER_ALLOW_UNVERIFIED_EMAIL_SIGN_INS",
	}
	// the providers the table does not name
	for _, p := range []string{"APPLE", "FIGMA", "FLY", "KAKAO", "LINKEDIN", "SLACK", "SNAPCHAT", "SPOTIFY", "TWITTER",
		"VERCEL_MARKETPLACE", "WORKOS", "X"} {
		names = append(names, "EXTERNAL_"+p+"_ENABLED")
	}
	for _, h := range []string{"MFA_VERIFICATION_ATTEMPT", "PASSWORD_VERIFICATION_ATTEMPT", "CUSTOM_ACCESS_TOKEN", "SEND_EMAIL",
		"SEND_SMS", "BEFORE_USER_CREATED", "AFTER_USER_CREATED"} {
		names = append(names, "HOOK_"+h+"_ENABLED")
	}
	return names
}()

// Fixed is the platform's lines, rendered after Render's: the server's
// listener, its database, its keys and token claims, the paths of its mail
// links and providers' callbacks (under /auth/v1, where the gateway serves
// it), the admin role, the header its rate limits read, and custom
// providers and every switch of pinnedOff off. No key of the
// table is among them. An input that is not one quoted value, a base URL
// that is not an https origin, a database URL of another scheme, a key set
// that is not a JSON array (the only form the server loads) or a short secret is an error naming the input,
// never a line.
func Fixed(p Platform) ([]string, error) {
	switch {
	case !strings.HasPrefix(p.BaseURL, "https://") || checkURL(p.BaseURL) != "" || strings.ContainsAny(p.BaseURL[len("https://"):], "/?#"):
		return nil, errors.New("authcfg: the base URL is not an https origin")
	case !strings.HasPrefix(p.DatabaseURL, "postgres://") && !strings.HasPrefix(p.DatabaseURL, "postgresql://"):
		return nil, errors.New("authcfg: the database URL is not a postgres:// URL")
	case !json.Valid([]byte(p.JWTKeys)) || !strings.HasPrefix(p.JWTKeys, "["):
		return nil, errors.New("authcfg: the key set is not a JSON array")
	case len(p.JWTSecret) < 32:
		return nil, errors.New("authcfg: the throw-away JWT secret is shorter than 32 bytes")
	}
	auth := p.BaseURL + "/auth/v1"
	kv := [][2]string{
		{"GOTRUE_API_HOST", "0.0.0.0"},
		{"GOTRUE_API_PORT", strconv.Itoa(Port)},
		{"API_EXTERNAL_URL", auth},
		{"GOTRUE_DB_DRIVER", "postgres"},
		{"GOTRUE_DB_DATABASE_URL", p.DatabaseURL},
		{"GOTRUE_DB_MAX_POOL_SIZE", "5"},
		{"GOTRUE_DB_MAX_IDLE_POOL_SIZE", "2"},
		{"GOTRUE_JWT_KEYS", p.JWTKeys},
		{"GOTRUE_JWT_SECRET", p.JWTSecret},
		{"GOTRUE_JWT_ISSUER", auth},
		{"GOTRUE_JWT_AUD", "authenticated"},
		{"GOTRUE_JWT_DEFAULT_GROUP_NAME", "authenticated"},
		{"GOTRUE_JWT_ADMIN_ROLES", "service_role"},
		{"GOTRUE_RATE_LIMIT_HEADER", "X-Forwarded-For"},
		// On by default: the admin API would add sign-in providers, with
		// endpoints of any address, outside the table.
		{"GOTRUE_CUSTOM_OAUTH_ENABLED", "false"},
	}
	for _, name := range pinnedOff {
		kv = append(kv, [2]string{"GOTRUE_" + name, "false"})
	}
	for _, m := range []string{"INVITE", "CONFIRMATION", "RECOVERY", "EMAIL_CHANGE"} {
		kv = append(kv, [2]string{"GOTRUE_MAILER_URLPATHS_" + m, "/auth/v1/verify"})
	}
	for _, pr := range Providers {
		kv = append(kv, [2]string{"GOTRUE_EXTERNAL_" + pr + "_REDIRECT_URI", auth + "/callback"})
	}
	lines := make([]string, 0, len(kv))
	for _, e := range kv {
		if renderable(e[1]) != "" {
			return nil, fmt.Errorf("authcfg: %s cannot be one quoted value", e[0])
		}
		q, _ := quote(e[1])
		lines = append(lines, e[0]+"="+q)
	}
	return lines, nil
}

// SecretFor is the secret the Auth server sends to the place setting key
// names: SMTP_PASS to SMTP_HOST, at SMTP_PORT, as SMTP_USER;
// EXTERNAL_<P>_SECRET to EXTERNAL_<P>_URL; "" for any other key.
func SecretFor(key string) string {
	switch key {
	case "SMTP_HOST", "SMTP_PORT", "SMTP_USER":
		return "SMTP_PASS"
	}
	for _, p := range ProvidersWithURL {
		if key == "EXTERNAL_"+p+"_URL" {
			return "EXTERNAL_" + p + "_SECRET"
		}
	}
	return ""
}

// Retarget refuses changes that point a stored secret at a new place
// without entering it again: a stored secret is never read back, so it must
// not follow an address a member chooses either (the mail server's host,
// port or user, a provider's URL), or a member who cannot read it would
// receive it there. current is the stored settings (a key absent has its
// default), secretsSet the secret keys that hold a value. A change to an
// empty address sends the secret nowhere and passes. It returns the first
// refusal in key order, a *KeyError naming the secret.
func Retarget(current Config, changes map[string]string, secretsSet map[string]bool) error {
	for _, k := range slices.Sorted(maps.Keys(changes)) {
		sec := SecretFor(k)
		was, stored := current[k]
		if !stored {
			was = table[k].Default
		}
		if sec != "" && changes[k] != "" && changes[k] != was && secretsSet[sec] && changes[sec] == "" {
			return &KeyError{Key: sec, Reason: "must be entered again when " + k + " changes"}
		}
	}
	return nil
}

// Check holds a whole configuration to the rules between keys, after each
// value passed Validate: cfg is every non-secret setting that will be in
// force (the stored ones with the changes applied; a key absent is empty),
// secretsSet the secret keys that will hold a value. An enabled provider
// needs its client id and its secret, and KEYCLOAK its URL; an SMTP_HOST
// needs SMTP_PORT and SMTP_ADMIN_EMAIL. It returns the first refusal in key
// order, a *KeyError naming the key that is missing (or a value Validate
// refuses).
func Check(cfg map[string]string, secretsSet map[string]bool) error {
	nonSecret := map[string]string{}
	for k, v := range cfg {
		if !IsSecret(k) {
			nonSecret[k] = v
		}
	}
	if err := Validate(nonSecret); err != nil {
		return err
	}
	var missing []*KeyError
	need := func(key, because string) {
		if IsSecret(key) && !secretsSet[key] || !IsSecret(key) && cfg[key] == "" {
			missing = append(missing, &KeyError{Key: key, Reason: "must be set when " + because})
		}
	}
	for _, p := range Providers {
		if cfg["EXTERNAL_"+p+"_ENABLED"] != "true" {
			continue
		}
		because := "EXTERNAL_" + p + "_ENABLED is true"
		need("EXTERNAL_"+p+"_CLIENT_ID", because)
		need("EXTERNAL_"+p+"_SECRET", because)
		if p == "KEYCLOAK" {
			need("EXTERNAL_KEYCLOAK_URL", because)
		}
	}
	if cfg["SMTP_HOST"] != "" {
		need("SMTP_PORT", "SMTP_HOST is set")
		need("SMTP_ADMIN_EMAIL", "SMTP_HOST is set")
	}
	if len(missing) == 0 {
		return nil
	}
	slices.SortFunc(missing, func(a, b *KeyError) int { return strings.Compare(a.Key, b.Key) })
	return missing[0]
}
