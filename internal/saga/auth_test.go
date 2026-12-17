package saga

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/dashsock"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// The fake's Auth calls: recorded with their specification, as the other
// services' are.
func (f *fakeAgent) EnableAuth(ctx context.Context, s agent.Spec) error {
	return f.svc(ctx, "EnableAuth", s)
}
func (f *fakeAgent) DisableAuth(ctx context.Context, s agent.Spec) error {
	return f.svc(ctx, "DisableAuth", s)
}
func (f *fakeAgent) RemoveAuth(ctx context.Context, ref string) error {
	return f.enter(ctx, call{Method: "RemoveAuth", Ref: ref}, nil)
}
func (f *fakeAgent) SyncKeySet(ctx context.Context, ref string) (agent.KeySetOutcome, error) {
	return agent.KeySetDone, f.enter(ctx, call{Method: "SyncKeySet", Ref: ref}, nil)
}

// noAuth is an agent without the Auth calls.
type noAuth struct{ Agent }

// authSpecs are the Auth members the fake was given by method, in order.
func (f *fakeAgent) authSpecs(method string) []agent.AuthSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []agent.AuthSpec
	for i, s := range f.specs {
		if f.specOf[i] == method && s.Auth != nil {
			out = append(out, *s.Auth)
		}
	}
	return out
}

func lastAuth(t *testing.T, f *fakeAgent) agent.AuthSpec {
	t.Helper()
	specs := f.authSpecs("EnableAuth")
	if len(specs) == 0 {
		t.Fatal("no EnableAuth call")
	}
	return specs[len(specs)-1]
}

// sqlStr is the text of a one-value query of the control-plane database.
func sqlStr(t *testing.T, q string, args ...any) string {
	t.Helper()
	cfg, err := pgx.ParseConfig("")
	must(t, err)
	cfg.Host, cfg.Port, cfg.Database, cfg.User = sockDir, 5432, "supapaced", "supapaced"
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	ctx := context.Background()
	c, err := pgx.ConnectConfig(ctx, cfg)
	must(t, err)
	defer c.Close(ctx)
	var s string
	must(t, c.QueryRow(ctx, q, args...).Scan(&s))
	return s
}

// Everything the control plane stores in clear or logs about the projects:
// every operation's parameters, result and error, every settings document
// and service fact, the node's mailer row but its sealed password, and the
// worker's log.
func (e *env) clearText(t *testing.T) string {
	t.Helper()
	return sqlStr(t, `select coalesce(string_agg(o.params::text || coalesce(o.result::text, '') || coalesce(o.last_error, ''), ' '), '')
			from operation o`) +
		sqlStr(t, "select coalesce(string_agg(p.settings::text || p.svc_admit::text || p.auth_applied, ' '), '') from project p") +
		sqlStr(t, "select coalesce(string_agg(host || username || from_addr || sender_name, ' '), '') from node_smtp") +
		e.logs.String()
}

const (
	smtpPass   = "smtp-hunter2-PASS"
	githubPass = "gh-secret-XYZ-0123"
	nodePass   = "node-mailer-pass-ABC"
)

func (e *env) setAuth(t *testing.T, r *Runner, ref string, w AuthWrite) store.Operation {
	t.Helper()
	id, err := r.SetAuth(context.Background(), ref, w)
	must(t, err)
	return e.wait(id, "ended", func(op store.Operation) bool { return op.State == "done" || op.State == "failed" })
}

func (e *env) nodeMailer(t *testing.T, host string) {
	t.Helper()
	sealed, err := secrets.SealNode(e.kek, store.NodeSMTPSealName, []byte(nodePass))
	must(t, err)
	must(t, e.st.SetNodeSMTP(context.Background(), store.NodeSMTP{Host: host, Port: 465, User: "node-user", Password: sealed,
		From: "no-reply@node.example.test", SenderName: "Node"}))
}

func authKids(t *testing.T, e *env, ref string) []string {
	t.Helper()
	rows, err := e.st.ListKeys(context.Background(), ref)
	must(t, err)
	var kids []string
	for _, row := range rows {
		if row.Class == "auth" {
			kids = append(kids, row.KID)
		}
	}
	return kids
}

var authEnableCalls = []string{"ServiceImage", "EnsureServices", "EnableAuth", "SyncKeySet", "SetRoute", "ProbeService", "SetRoute"}

func (e *env) authCalls() []string {
	var out []string
	for _, m := range e.ag.methods("") {
		if slices.Contains([]string{"ServiceImage", "EnsureServices", "EnableAuth", "DisableAuth", "SyncKeySet", "SetRoute", "ProbeService"}, m) {
			out = append(out, m)
		}
	}
	return out
}

// An enable of Auth runs the service steps; its V3 makes the signing key,
// whose public half is the project's key row of class auth with the key's
// thumbprint as id, the login's password and the server's own secret, each
// sealed, and hands the node the settings in force with the secrets given.
// The route then carries the Auth member and the new key. Nothing secret is
// in an operation, the settings or the log.
func TestAuth_EnableMakesTheKeyAndHandsTheNodeTheSettings(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	ref := e.active()
	r := e.runner()
	e.start(r)
	op := e.setAuth(t, r, ref, AuthWrite{Enable: true, Set: map[string]string{
		"SITE_URL": "https://app.example.test", "SMTP_HOST": "smtp.example.test", "SMTP_ADMIN_EMAIL": "no-reply@example.test",
		"SMTP_USER": "apikey", "SMTP_PASS": smtpPass,
		"EXTERNAL_GITHUB_ENABLED": "true", "EXTERNAL_GITHUB_CLIENT_ID": "client-1", "EXTERNAL_GITHUB_SECRET": githubPass}})
	if op.State != "done" {
		t.Fatalf("%+v", op)
	}
	if got := e.authCalls(); !slices.Equal(got, authEnableCalls) {
		t.Errorf("calls %v, want %v", got, authEnableCalls)
	}
	for _, c := range e.ag.callsOf(ref, "ProbeService") {
		if c.State != "auth" {
			t.Errorf("probe of %q", c.State)
		}
	}
	kids := authKids(t, e, ref)
	if len(kids) != 1 {
		t.Fatalf("auth key rows %v", kids)
	}
	a := lastAuth(t, e.ag)
	blk, _ := pem.Decode([]byte(a.SigningKey))
	if blk == nil || blk.Type != "PRIVATE KEY" {
		t.Fatal("the signing key is not a PKCS #8 PEM block")
	}
	priv, err := privateKey(blk.Bytes)
	must(t, err)
	if jwtx.KID(&priv.PublicKey) != kids[0] {
		t.Error("the key row's id is not the signing key's thumbprint")
	}
	if _, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err != nil {
		t.Error(err)
	}
	if a.LoginPassword == "" || a.LoginPassword != e.secret(ref, svccfg.AuthLoginSecret) || len(a.Secrets[AuthJWTSecretKey]) < 32 ||
		a.Secrets[AuthJWTSecretKey] != e.secret(ref, store.AuthJWTSecret) {
		t.Error("the login password or the server's own secret is not the sealed one")
	}
	if a.Secrets["SMTP_PASS"] != smtpPass || a.Secrets["EXTERNAL_GITHUB_SECRET"] != githubPass || len(a.Secrets) != 3 {
		t.Errorf("secrets handed to the node: %d", len(a.Secrets))
	}
	if len(a.Config) != len(authcfg.Defaults()) || a.Config["SITE_URL"] != "https://app.example.test" || a.Config["SMTP_HOST"] != "smtp.example.test" ||
		a.Config["DISABLE_SIGNUP"] != "false" || a.Config["MAILER_AUTOCONFIRM"] != "false" {
		t.Errorf("config handed to the node: %v", a.Config)
	}
	for k := range a.Config {
		if authcfg.IsSecret(k) {
			t.Errorf("secret key %s in the config", k)
		}
	}
	var rt struct {
		auth bool
		keys []string
	}
	e.ag.locked(func() {
		p := e.ag.route[ref]
		rt.auth = p.Auth != nil
		for _, k := range p.Keys {
			if k.Class == "auth" {
				rt.keys = append(rt.keys, k.KID)
			}
		}
	})
	if !rt.auth || !slices.Equal(rt.keys, kids) {
		t.Errorf("route: auth member %v, auth keys %v", rt.auth, rt.keys)
	}
	set := e.stored(ref)
	if set.Services.Auth == nil || !slices.Equal(set.Services.Auth.Secrets, []string{"EXTERNAL_GITHUB_SECRET", "SMTP_PASS"}) ||
		set.Services.Auth.Config["SMTP_USER"] != "apikey" {
		t.Fatalf("stored %+v", set.Services.Auth)
	}
	v, err := AuthViewOf(ctx, e.st, ref)
	if err != nil || !v.Applied || v.Mailer != "project" || !slices.Equal(v.SecretsSet, []string{"EXTERNAL_GITHUB_SECRET", "SMTP_PASS"}) {
		t.Errorf("view %+v, %v", v, err)
	}
	f, err := r.DashProjects().Facts(ctx, ref)
	if err != nil || !f.Services.Auth {
		t.Errorf("facts %+v, %v", f.Services, err)
	}
	// No secret anywhere in clear.
	text := e.clearText(t) + fmt.Sprintf("%+v %v", v, set)
	body := strings.Split(strings.TrimSpace(a.SigningKey), "\n")
	for name, secret := range map[string]string{"SMTP password": smtpPass, "provider secret": githubPass, "login password": a.LoginPassword,
		"server secret": a.Secrets[AuthJWTSecretKey], "signing key": body[len(body)/2]} {
		if strings.Contains(text, secret) {
			t.Errorf("the %s is stored or logged in clear", name)
		}
	}
	if n := sqlInt(t, "select count(*) from secret where ref = $1 and name in ($2, $3, $4, $5, $6)", ref, svccfg.AuthKeySecret, svccfg.AuthLoginSecret,
		store.AuthJWTSecret, authcfg.SecretName("SMTP_PASS"), authcfg.SecretName("EXTERNAL_GITHUB_SECRET")); n != 5 {
		t.Errorf("%d sealed secrets, want 5", n)
	}
}

// A settings write on an Auth that is on runs the node side again with the
// new settings in force and keeps the key; a secret it omits or sends empty
// keeps its stored value, one it clears is gone. It is refused whole while an
// operation of the project is open.
func TestAuth_SettingsChangeAppliesAgainAndKeepsSecrets(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	ref := e.active()
	r := e.runner()
	stop := e.start(r)
	e.setAuth(t, r, ref, AuthWrite{Enable: true, Set: map[string]string{"SMTP_HOST": "smtp.example.test",
		"SMTP_ADMIN_EMAIL": "no-reply@example.test", "SMTP_PASS": smtpPass}})
	kids := authKids(t, e, ref)
	login := lastAuth(t, e.ag).LoginPassword
	e.ag.reset()

	op := e.setAuth(t, r, ref, AuthWrite{Set: map[string]string{"JWT_EXP": "600", "SMTP_PASS": ""}})
	if op.State != "done" || op.Kind != "service" {
		t.Fatalf("%+v", op)
	}
	if got := e.authCalls(); !slices.Equal(got, authEnableCalls) {
		t.Errorf("calls %v", got)
	}
	a := lastAuth(t, e.ag)
	if a.Config["JWT_EXP"] != "600" || a.Config["SMTP_HOST"] != "smtp.example.test" || a.Secrets["SMTP_PASS"] != smtpPass || a.LoginPassword != login {
		t.Errorf("after the change: config %v", a.Config)
	}
	if got := authKids(t, e, ref); !slices.Equal(got, kids) {
		t.Errorf("the key changed: %v, was %v", got, kids)
	}
	// Replaced, then cleared.
	e.setAuth(t, r, ref, AuthWrite{Set: map[string]string{"SMTP_PASS": "another-PASS"}})
	if a := lastAuth(t, e.ag); a.Secrets["SMTP_PASS"] != "another-PASS" {
		t.Error("the replaced secret did not reach the node")
	}
	e.setAuth(t, r, ref, AuthWrite{Clear: []string{"SMTP_PASS"}})
	if a := lastAuth(t, e.ag); a.Secrets["SMTP_PASS"] != "" || len(e.stored(ref).Services.Auth.Secrets) != 0 {
		t.Error("the cleared secret is still there")
	}
	if n := sqlInt(t, "select count(*) from secret where ref = $1 and name = $2", ref, authcfg.SecretName("SMTP_PASS")); n != 0 {
		t.Error("the cleared secret's row is still stored")
	}
	// While an operation is open: refused, and the secret it carried is not stored.
	stop()
	_, err := r.SetAuth(ctx, ref, AuthWrite{Set: map[string]string{"JWT_EXP": "700"}})
	must(t, err)
	before := e.stored(ref)
	if _, err := r.SetAuth(ctx, ref, AuthWrite{Set: map[string]string{"JWT_EXP": "800", "SMTP_PASS": smtpPass}}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("with an operation open: %v", err)
	}
	if _, err := r.DashProjects().(dashsock.AuthConfigOps).SetAuthConfig(ctx, ref, "i", "s", map[string]string{"JWT_EXP": "800"}); !errors.Is(err, dashsock.ErrNotMember) {
		t.Errorf("a non-member with an operation open: %v", err)
	}
	if n := sqlInt(t, "select count(*) from secret where ref = $1 and name = $2", ref, authcfg.SecretName("SMTP_PASS")); n != 0 ||
		!reflect.DeepEqual(e.stored(ref), before) {
		t.Error("a refused write stored something")
	}
}

// What a write refuses names the setting and never a value: a name that is
// no setting, a value out of its bounds, a provider enabled without its
// secret (judged on what would be in force), a clear of what is no secret.
// Nothing is queued or stored.
func TestAuth_SetRefusalsNameTheKey(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	ref := e.active()
	r := e.runner()
	for name, tc := range map[string]struct {
		w   AuthWrite
		key string
	}{
		"unknown":           {AuthWrite{Set: map[string]string{"HOOK_CUSTOM_ACCESS_TOKEN_URI": "https://value.example.test"}}, "HOOK_CUSTOM_ACCESS_TOKEN_URI"},
		"platform key":      {AuthWrite{Set: map[string]string{"JWT_SECRET": "value-value-value-value-value-value"}}, "JWT_SECRET"},
		"bound":             {AuthWrite{Set: map[string]string{"SMTP_PORT": "25"}}, "SMTP_PORT"},
		"line break":        {AuthWrite{Set: map[string]string{"SITE_URL": "https://value.example.test\nGOTRUE_JWT_SECRET=x"}}, "SITE_URL"},
		"provider no id":    {AuthWrite{Set: map[string]string{"EXTERNAL_GITHUB_ENABLED": "true", "EXTERNAL_GITHUB_SECRET": "value-secret"}}, "EXTERNAL_GITHUB_CLIENT_ID"},
		"provider no key":   {AuthWrite{Set: map[string]string{"EXTERNAL_GITHUB_ENABLED": "true", "EXTERNAL_GITHUB_CLIENT_ID": "value-id"}}, "EXTERNAL_GITHUB_SECRET"},
		"keycloak no url":   {AuthWrite{Set: map[string]string{"EXTERNAL_KEYCLOAK_ENABLED": "true", "EXTERNAL_KEYCLOAK_CLIENT_ID": "value-id", "EXTERNAL_KEYCLOAK_SECRET": "value-secret"}}, "EXTERNAL_KEYCLOAK_URL"},
		"smtp no sender":    {AuthWrite{Set: map[string]string{"SMTP_HOST": "value.example.test"}}, "SMTP_ADMIN_EMAIL"},
		"clear non-secret":  {AuthWrite{Clear: []string{"SITE_URL"}}, "SITE_URL"},
		"clear and set":     {AuthWrite{Set: map[string]string{"SMTP_PASS": "value-secret"}, Clear: []string{"SMTP_PASS"}}, "SMTP_PASS"},
		"secret unquotable": {AuthWrite{Set: map[string]string{"SMTP_PASS": `value'"x`}}, "SMTP_PASS"},
	} {
		tc.w.Enable = true
		_, err := r.SetAuth(ctx, ref, tc.w)
		var ke *authcfg.KeyError
		if !errors.As(err, &ke) || ke.Key != tc.key || strings.Contains(err.Error(), "value") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := r.SetAuth(ctx, ref, AuthWrite{Set: map[string]string{"JWT_EXP": "600"}}); !errors.Is(err, ErrAuthOff) {
		t.Errorf("a change of an Auth that is off: %v", err)
	}
	if n := sqlInt(t, "select (select count(*) from operation where kind = 'service') + (select count(*) from secret where name like 'auth.%')"); n != 0 {
		t.Errorf("%d rows written by refused writes", n)
	}
}

// A disable takes the member out of the route, undoes the node side, removes
// the key row and every secret of Auth, and writes the route again without
// the key; an enable after it makes a new key.
func TestAuth_DisableRemovesTheKeyAndSecrets(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	ref := e.active()
	r := e.runner()
	e.start(r)
	e.setAuth(t, r, ref, AuthWrite{Enable: true, Set: map[string]string{"SMTP_HOST": "smtp.example.test",
		"SMTP_ADMIN_EMAIL": "no-reply@example.test", "SMTP_PASS": smtpPass}})
	first := authKids(t, e, ref)
	others := sqlInt(t, "select count(*) from secret where ref = $1 and not (name like 'auth.%' or name in ($2, $3))", ref, svccfg.AuthKeySecret, svccfg.AuthLoginSecret)
	e.ag.reset()
	base := e.stored(ref)
	target := base
	target.Services.Auth = nil
	id, err := e.st.SubmitService(ctx, ref, "auth", base, target)
	must(t, err)
	if op := e.waitState(id, "done"); op.State != "done" {
		t.Fatalf("%+v", op)
	}
	if got, want := e.authCalls(), []string{"SetRoute", "DisableAuth", "SyncKeySet", "EnsureServices", "SetRoute"}; !slices.Equal(got, want) {
		t.Errorf("calls %v, want %v", got, want)
	}
	if kids := authKids(t, e, ref); len(kids) != 0 {
		t.Errorf("key rows left: %v", kids)
	}
	if n := sqlInt(t, "select count(*) from secret where ref = $1 and (name like 'auth.%' or name in ($2, $3))", ref, svccfg.AuthKeySecret, svccfg.AuthLoginSecret); n != 0 {
		t.Errorf("%d Auth secrets left", n)
	}
	if n := sqlInt(t, "select count(*) from secret where ref = $1", ref); n != others {
		t.Errorf("the project's other secrets: %d, were %d", n, others)
	}
	e.ag.locked(func() {
		p := e.ag.route[ref]
		if p.Auth != nil || slices.ContainsFunc(p.Keys, func(k routes.Key) bool { return k.Class == "auth" }) {
			t.Error("the route still carries Auth or its key")
		}
	})
	if e.stored(ref).Services.Auth != nil || sqlInt(t, "select count(*) from project where ref = $1 and (svc_admit ? 'auth' or auth_applied <> '')", ref) != 0 {
		t.Error("settings, admission or stamp left")
	}
	e.setAuth(t, r, ref, AuthWrite{Enable: true})
	if second := authKids(t, e, ref); len(second) != 1 || second[0] == first[0] {
		t.Errorf("the key after a second enable: %v, first %v", second, first)
	}
	if a := lastAuth(t, e.ag); a.Secrets["SMTP_PASS"] != "" || a.Config["SMTP_HOST"] != "" {
		t.Error("the second enable took settings of the first")
	}
}

// The mailer rule, and whose password goes where: without any mailer
// confirmation is off and sign-up closed unless the project opened it; the
// node's mailer supplies its host, user, sender and password and caps the
// rate; a project's own SMTP host gets the project's password alone. A
// password stored for a project that names no host is never sent to the
// node's mailer, nor anywhere.
func TestAuth_MailerRuleAndPasswords(t *testing.T) {
	e := newSvcEnv(t)
	ref := e.active()
	r := e.runner()
	e.start(r)
	e.setAuth(t, r, ref, AuthWrite{Enable: true, Set: map[string]string{"RATE_LIMIT_EMAIL_SENT": "500"}})
	a := lastAuth(t, e.ag)
	if a.Config["MAILER_AUTOCONFIRM"] != "true" || a.Config["DISABLE_SIGNUP"] != "true" || a.Config["SMTP_HOST"] != "" || a.Secrets["SMTP_PASS"] != "" {
		t.Errorf("no mailer: %v", a.Config)
	}
	// Sign-up without a mailer opens only when the project asks for both:
	// sign-up, and no confirmation.
	e.setAuth(t, r, ref, AuthWrite{Set: map[string]string{"DISABLE_SIGNUP": "false"}})
	if a := lastAuth(t, e.ag); a.Config["DISABLE_SIGNUP"] != "true" || a.Config["MAILER_AUTOCONFIRM"] != "true" {
		t.Errorf("no mailer, sign-up asked for alone: %v", a.Config)
	}
	e.setAuth(t, r, ref, AuthWrite{Set: map[string]string{"MAILER_AUTOCONFIRM": "true"}})
	if a := lastAuth(t, e.ag); a.Config["DISABLE_SIGNUP"] != "false" || a.Config["MAILER_AUTOCONFIRM"] != "true" {
		t.Errorf("no mailer, sign-up without confirmation asked for: %v", a.Config)
	}
	e.nodeMailer(t, "smtp.node.example.test")
	e.setAuth(t, r, ref, AuthWrite{Set: map[string]string{"MAILER_AUTOCONFIRM": "false"}})
	a = lastAuth(t, e.ag)
	if a.Config["SMTP_HOST"] != "smtp.node.example.test" || a.Config["SMTP_PORT"] != "465" || a.Config["SMTP_USER"] != "node-user" ||
		a.Config["SMTP_ADMIN_EMAIL"] != "no-reply@node.example.test" || a.Secrets["SMTP_PASS"] != nodePass ||
		a.Config["RATE_LIMIT_EMAIL_SENT"] != "30" || a.Config["MAILER_AUTOCONFIRM"] != "false" {
		t.Errorf("node mailer: %v", a.Config)
	}
	// The project's own host: its password, never the node's.
	e.setAuth(t, r, ref, AuthWrite{Set: map[string]string{"SMTP_HOST": "smtp.project.example.test", "SMTP_ADMIN_EMAIL": "p@project.example.test",
		"SMTP_USER": "project-user", "SMTP_PASS": smtpPass}})
	a = lastAuth(t, e.ag)
	if a.Config["SMTP_HOST"] != "smtp.project.example.test" || a.Config["SMTP_USER"] != "project-user" || a.Secrets["SMTP_PASS"] != smtpPass ||
		a.Config["RATE_LIMIT_EMAIL_SENT"] != "500" {
		t.Errorf("project mailer: %v", a.Config)
	}
	e.setAuth(t, r, ref, AuthWrite{Clear: []string{"SMTP_PASS"}})
	if a := lastAuth(t, e.ag); a.Secrets["SMTP_PASS"] != "" || a.Config["SMTP_HOST"] != "smtp.project.example.test" {
		t.Error("a project host without a password of its own was given one")
	}
	// The host emptied, the project's password still stored: the node's
	// mailer sends, with the node's password.
	e.setAuth(t, r, ref, AuthWrite{Set: map[string]string{"SMTP_PASS": smtpPass}})
	e.setAuth(t, r, ref, AuthWrite{Set: map[string]string{"SMTP_HOST": ""}})
	a = lastAuth(t, e.ag)
	if a.Config["SMTP_HOST"] != "smtp.node.example.test" || a.Secrets["SMTP_PASS"] != nodePass || a.Config["SMTP_USER"] != "node-user" {
		t.Errorf("back on the node mailer: %v", a.Config)
	}
	if _, err := e.st.ClearNodeSMTP(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The mailer is lost while sign-up is open with confirmation: it closes.
	e.setAuth(t, r, ref, AuthWrite{})
	if a := lastAuth(t, e.ag); a.Secrets["SMTP_PASS"] != "" || a.Config["SMTP_HOST"] != "" || a.Config["MAILER_AUTOCONFIRM"] != "true" ||
		a.Config["DISABLE_SIGNUP"] != "true" || e.stored(ref).Services.Auth.Config["DISABLE_SIGNUP"] != "false" {
		t.Errorf("no mailer again: %v, password given %v", a.Config, a.Secrets["SMTP_PASS"] != "")
	}
	if text := e.clearText(t); strings.Contains(text, nodePass) || strings.Contains(text, smtpPass) {
		t.Error("a mailer password is stored or logged in clear")
	}
}

// Outside an operation the settings in force are applied again when they
// are no longer the ones the node was given — the node's mailer set or
// cleared, a service-key rotation — and the read says so until then. Not
// while an operation is open, the project is stopped or its last service
// operation failed; never on an agent without Auth.
func TestAuth_ReapplyWhenTheInputsChanged(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	ref := e.active()
	r := e.runner()
	stop := e.start(r)
	e.setAuth(t, r, ref, AuthWrite{Enable: true})
	e.ag.reset()
	applied := func() bool {
		v, err := AuthViewOf(ctx, e.st, ref)
		must(t, err)
		return v.Applied
	}
	if out, err := r.ReapplyAuth(ctx, ref); err != nil || out != AuthUnchanged || len(e.ag.methods("")) != 0 {
		t.Fatalf("nothing changed: %q, %v, calls %v", out, err, e.ag.methods(""))
	}
	e.nodeMailer(t, "smtp.node.example.test")
	if v, _ := AuthViewOf(ctx, e.st, ref); v.Applied || v.Mailer != "node" || v.Config["DISABLE_SIGNUP"] != "false" || v.Config["SMTP_HOST"] != "" {
		t.Fatalf("the read after the node's mailer was set: %+v", v)
	}
	if out, err := (&Runner{st: e.st, ag: noAuth{e.ag}}).ReapplyAuth(ctx, ref); err != nil || out != AuthNotEnabled {
		t.Errorf("an agent without Auth: %q, %v", out, err)
	}
	if n, err := r.ReapplyAuthAll(ctx); err != nil || n != 1 {
		t.Fatalf("the round: %d, %v", n, err)
	}
	if a := lastAuth(t, e.ag); a.Config["SMTP_HOST"] != "smtp.node.example.test" || a.Secrets["SMTP_PASS"] != nodePass || a.SigningKey == "" || !applied() {
		t.Errorf("applied: %v", a.Config)
	}
	if n, err := r.ReapplyAuthAll(ctx); err != nil || n != 0 {
		t.Errorf("a second round: %d, %v", n, err)
	}
	// The node mailer's password replaced: the same values, a new stamp.
	e.nodeMailer(t, "smtp.node.example.test")
	if applied() {
		t.Error("a replaced mailer password is not seen")
	}
	if out, err := r.ReapplyAuth(ctx, ref); err != nil || out != AuthReapplied {
		t.Fatalf("after the password was replaced: %q, %v", out, err)
	}
	// A service-key rotation: the server's verification keys changed.
	rot, err := r.NewRotation(ctx, ref)
	must(t, err)
	must(t, e.st.RotateServiceKey(ctx, rot))
	if applied() {
		t.Error("a rotated service key is not seen")
	}
	// An operation open: owed, nothing called.
	stop()
	e.ag.reset()
	id := e.restart(r, ref, e.project(ref).Config)
	if out, err := r.ReapplyAuth(ctx, ref); err != nil || out != AuthOwed || len(e.ag.methods("")) != 0 {
		t.Fatalf("with an operation open: %q, %v", out, err)
	}
	e.start(r)
	e.waitState(id, "done")
	e.ag.reset()
	if out, err := r.ReapplyAuth(ctx, ref); err != nil || out != AuthReapplied || !applied() {
		t.Fatalf("after it ended: %q, %v", out, err)
	}
	if got := e.ag.methods(""); !slices.Equal(got, []string{"EnableAuth"}) {
		t.Errorf("calls %v", got)
	}
	// A failed apply stays owed, and is returned.
	_, err = e.st.ClearNodeSMTP(ctx)
	must(t, err)
	e.ag.setErr(func(c call) error {
		if c.Method == "EnableAuth" {
			return errors.New("no answer")
		}
		return nil
	})
	if out, err := r.ReapplyAuth(ctx, ref); err == nil || out != AuthOwed || applied() {
		t.Errorf("a failed apply: %q, %v", out, err)
	}
	e.ag.setErr(nil)
	// Stopped: left to the start.
	e.stop(ref)
	e.ag.reset()
	if out, err := r.ReapplyAuth(ctx, ref); err != nil || out != AuthStopped || len(e.ag.methods("")) != 0 {
		t.Errorf("stopped: %q, %v", out, err)
	}
}

// A stop removes the server (its key, secrets and settings stay); the start
// enables it again before the route turns active.
func TestAuth_StopAndStart(t *testing.T) {
	e := newSvcEnv(t)
	ref := e.active()
	r := e.runner()
	e.start(r)
	e.setAuth(t, r, ref, AuthWrite{Enable: true})
	kids := authKids(t, e, ref)
	e.ag.reset()
	stopped := e.stored(ref)
	stopped.Stopped = true
	if op := e.settings(r, ref, stopped); op.State != "done" {
		t.Fatalf("%+v", op)
	}
	if got := e.ag.callsOf(ref, "RemoveAuth"); len(got) != 1 || len(e.ag.callsOf(ref, "EnableAuth"))+len(e.ag.callsOf(ref, "DisableAuth")) != 0 {
		t.Errorf("stop: %d RemoveAuth", len(got))
	}
	if got := authKids(t, e, ref); !slices.Equal(got, kids) || e.stored(ref).Services.Auth == nil {
		t.Error("a stop removed the key or the settings")
	}
	e.ag.reset()
	started := e.stored(ref)
	started.Stopped = false
	if op := e.settings(r, ref, started); op.State != "done" {
		t.Fatalf("%+v", op)
	}
	seq := e.ag.methods(ref)
	enable, last := slices.Index(seq, "EnableAuth"), -1
	for i, m := range seq {
		if m == "SetRoute" {
			last = i
		}
	}
	if enable < 0 || enable > last || lastAuth(t, e.ag).SigningKey == "" {
		t.Errorf("start: %v", seq)
	}
}

// A delete undoes Auth's node side and removes its key row and secrets with
// its settings; an agent without Auth has nothing to undo and the delete
// goes on.
func TestAuth_DeleteRemovesEverything(t *testing.T) {
	for _, with := range []bool{true, false} {
		t.Run(fmt.Sprintf("agent with Auth %v", with), func(t *testing.T) {
			e := newSvcEnv(t)
			ref := e.active()
			r := e.runner()
			stop := e.start(r)
			e.setAuth(t, r, ref, AuthWrite{Enable: true, Set: map[string]string{"SMTP_HOST": "smtp.example.test",
				"SMTP_ADMIN_EMAIL": "no-reply@example.test", "SMTP_PASS": smtpPass}})
			stop()
			e.ag.reset()
			r = e.runner() // the delete's worker: with or without the agent's Auth
			if !with {
				r.ag = noAuth{e.ag}
			}
			e.start(r)
			id, err := r.Submit(context.Background(), "delete", ref, nil)
			must(t, err)
			if op := e.waitState(id, "done"); op.State != "done" {
				t.Fatalf("%+v", op)
			}
			if n := len(e.ag.callsOf(ref, "RemoveAuth")); (n == 1) != with {
				t.Errorf("%d RemoveAuth", n)
			}
			if n := sqlInt(t, "select (select count(*) from secret where ref = $1 and (name like 'auth.%' or name in ($2, $3))) + (select count(*) from project_key where ref = $1 and class = 'auth')",
				ref, svccfg.AuthKeySecret, svccfg.AuthLoginSecret); n != 0 {
				t.Errorf("%d Auth rows left after the delete", n)
			}
		})
	}
}

// The dashboard's two calls: the read is masked — settings in force, the
// names of the secrets that hold a value, the mailer; never a value — and
// the write is an owner's or a developer's only.
func TestAuth_DashboardConfigOps(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	ref := e.active()
	r := e.runner()
	stop := e.start(r)
	d := r.DashProjects().(dashsock.AuthConfigOps)
	const iss = "https://issuer.test"
	for sub, role := range map[string]string{"o": "owner", "d": "developer", "ro": "read_only"} {
		must(t, e.st.AddMember(ctx, store.Member{Ref: ref, Issuer: iss, Subject: sub, Role: role}))
	}
	if _, err := d.AuthConfig(ctx, ref); !errors.Is(err, dashsock.ErrAuthOff) {
		t.Fatalf("read with Auth off: %v", err)
	}
	if _, err := d.SetAuthConfig(ctx, ref, iss, "o", map[string]string{"JWT_EXP": "600"}); !errors.Is(err, dashsock.ErrAuthOff) {
		t.Fatalf("write with Auth off: %v", err)
	}
	e.setAuth(t, r, ref, AuthWrite{Enable: true, Set: map[string]string{"SMTP_HOST": "smtp.example.test",
		"SMTP_ADMIN_EMAIL": "no-reply@example.test", "SMTP_PASS": smtpPass}})
	got, err := d.AuthConfig(ctx, ref)
	if err != nil || got.Mailer != "project" || !slices.Equal(got.SecretsSet, []string{"SMTP_PASS"}) || got.Config["SMTP_HOST"] != "smtp.example.test" ||
		len(got.Config) != len(authcfg.Defaults()) || strings.Contains(fmt.Sprintf("%+v", got), smtpPass) {
		t.Fatalf("read: %+v, %v", got, err)
	}
	for _, who := range [][2]string{{iss, "ro"}, {iss, "nobody"}, {"https://other.test", "o"}, {"", ""}, {iss, ""}} {
		if _, err := d.SetAuthConfig(ctx, ref, who[0], who[1], map[string]string{"JWT_EXP": "600"}); !errors.Is(err, dashsock.ErrNotMember) {
			t.Errorf("%q: %v", who, err)
		}
	}
	var ke *authcfg.KeyError
	if _, err := d.SetAuthConfig(ctx, ref, iss, "o", map[string]string{"EXTERNAL_GOOGLE_ENABLED": "true"}); !errors.As(err, &ke) || ke.Key != "EXTERNAL_GOOGLE_CLIENT_ID" {
		t.Errorf("a refused setting: %v", err)
	}
	if n := sqlInt(t, "select count(*) from operation where ref = $1 and kind = 'service'", ref); n != 1 {
		t.Fatalf("%d service operations after the refusals, want the enable's", n)
	}
	for _, sub := range []string{"o", "d"} {
		id, err := d.SetAuthConfig(ctx, ref, iss, sub, map[string]string{"JWT_EXP": "600", "SMTP_PASS": ""})
		must(t, err)
		if op := e.waitState(id, "done"); op.State != "done" {
			t.Fatalf("%s: %+v", sub, op)
		}
	}
	if a := lastAuth(t, e.ag); a.Config["JWT_EXP"] != "600" || a.Secrets["SMTP_PASS"] != smtpPass {
		t.Error("the member's change did not reach the node, or lost the stored secret")
	}
	stop()
	_, err = d.SetAuthConfig(ctx, ref, iss, "o", map[string]string{"JWT_EXP": "700", "EXTERNAL_GITHUB_SECRET": githubPass})
	must(t, err)
	if _, err := d.SetAuthConfig(ctx, ref, iss, "o", map[string]string{"JWT_EXP": "800"}); !errors.Is(err, dashsock.ErrBusy) {
		t.Errorf("with an operation open: %v", err)
	}
	// The dashboard reads the settings again as soon as its write is accepted:
	// that read answers the write, not the settings before it, which stay
	// stored until the operation's last step. The operator's read is of the
	// stored ones. Once the operation has failed, both are.
	got, err = d.AuthConfig(ctx, ref)
	if err != nil || got.Config["JWT_EXP"] != "700" || !slices.Equal(got.SecretsSet, []string{"EXTERNAL_GITHUB_SECRET", "SMTP_PASS"}) ||
		strings.Contains(fmt.Sprintf("%+v", got), githubPass) {
		t.Errorf("the read after an accepted write: %+v, %v", got, err)
	}
	if v, err := AuthViewOf(ctx, e.st, ref); err != nil || v.Config["JWT_EXP"] != "600" {
		t.Errorf("the stored settings while the write is open: %+v, %v", v.Config["JWT_EXP"], err)
	}
	sql(t, "update operation set state = 'failed' where ref = $1 and state = 'pending'", ref)
	if got, err := d.AuthConfig(ctx, ref); err != nil || got.Config["JWT_EXP"] != "600" || !slices.Equal(got.SecretsSet, []string{"SMTP_PASS"}) {
		t.Errorf("the read after the write's operation failed: %+v, %v", got, err)
	}
	sql(t, "update project set state = 'restarting' where ref = $1", ref)
	if _, err := d.SetAuthConfig(ctx, ref, iss, "o", map[string]string{"JWT_EXP": "800"}); !errors.Is(err, dashsock.ErrNotActive) {
		t.Errorf("on a project that is not active: %v", err)
	}
}

// An agent without the Auth calls: an enable ends as not built, at once,
// with its admission given back and nothing in the route.
func TestAuth_AgentWithoutAuthIsNotBuilt(t *testing.T) {
	e := newSvcEnv(t)
	ref := e.active()
	r := e.runner()
	r.ag = noAuth{e.ag}
	e.start(r)
	op := e.setAuth(t, r, ref, AuthWrite{Enable: true})
	if op.State != "failed" || !strings.HasPrefix(op.LastError, "not_built: ") {
		t.Fatalf("%+v", op)
	}
	if n := sqlInt(t, "select count(*) from project where ref = $1 and (svc_admit ? 'auth' or settings ? 'services')", ref); n != 0 {
		t.Error("admission or settings left")
	}
}

// A restore of a project with Auth on removes the server and enables it
// again, with the secrets it had, after the restored cluster runs and before
// the route is written; the applied stamp is the settings in force. Control:
// a project without Auth — TestRestore_ServicesEnabledAgainBeforeTheRoute —
// has neither call.
func TestAuth_RestoreEnablesAgainWithTheSameSecrets(t *testing.T) {
	x := newRx(t)
	x.r.cfg.StudioDomain = "studio.test"
	stop := x.e.start(x.r)
	if op := x.e.setAuth(t, x.r, x.ref, AuthWrite{Enable: true, Set: map[string]string{"SITE_URL": "https://app.example.test"}}); op.State != "done" {
		t.Fatalf("enable: %+v", op)
	}
	stop()
	was, kids := lastAuth(t, x.e.ag), authKids(t, x.e, x.ref)
	x.e.ag.reset()
	if op := x.run("latest", 0, ""); op.State != "done" {
		t.Fatalf("%+v", op)
	}
	seq := x.calls()
	verify, off, on, route := slices.Index(seq, "VerifyCluster"), slices.Index(seq, "DisableAuth"), slices.Index(seq, "EnableAuth"), slices.Index(seq, "EnsurePostgREST")
	if !(verify >= 0 && verify < off && off < on && on < route) {
		t.Fatalf("order %q", seq)
	}
	now := lastAuth(t, x.e.ag)
	if now.SigningKey == "" || now.SigningKey != was.SigningKey || now.LoginPassword != was.LoginPassword ||
		now.Secrets[AuthJWTSecretKey] != was.Secrets[AuthJWTSecretKey] || now.Config["SITE_URL"] != "https://app.example.test" ||
		!slices.Equal(authKids(t, x.e, x.ref), kids) {
		t.Error("the restore's enable was not given the secrets and settings the server had")
	}
	if v, err := AuthViewOf(context.Background(), x.e.st, x.ref); err != nil || !v.Applied {
		t.Errorf("applied %v %v", v.Applied, err)
	}
}

// A stored secret does not follow a new address: a change of SMTP_HOST or
// of a provider's URL that leaves the stored secret out is refused, naming
// the secret, for a member and for the operator alike, and nothing is
// queued. The same change with the secret, with the secret cleared, or to
// the address already stored, passes.
func TestAuth_AStoredSecretDoesNotFollowANewAddress(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	ref := e.active()
	r := e.runner()
	stop := e.start(r)
	e.setAuth(t, r, ref, AuthWrite{Enable: true, Set: map[string]string{"SMTP_HOST": "smtp.example.test", "SMTP_ADMIN_EMAIL": "no-reply@example.test",
		"SMTP_PASS": smtpPass, "EXTERNAL_KEYCLOAK_ENABLED": "true", "EXTERNAL_KEYCLOAK_CLIENT_ID": "id",
		"EXTERNAL_KEYCLOAK_URL": "https://id.example.test/realms/a", "EXTERNAL_KEYCLOAK_SECRET": githubPass}})
	stop()
	must(t, e.st.AddMember(ctx, store.Member{Ref: ref, Issuer: "https://id.example.test", Subject: "dev", Role: "developer"}))
	ops := sqlInt(t, "select count(*) from operation")
	for name, tc := range map[string]struct {
		set map[string]string
		key string
	}{
		"mail host":    {map[string]string{"SMTP_HOST": "smtp.other.example.test"}, "SMTP_PASS"},
		"provider URL": {map[string]string{"EXTERNAL_KEYCLOAK_URL": "https://other.example.test/realms/a"}, "EXTERNAL_KEYCLOAK_SECRET"},
	} {
		for _, w := range []AuthWrite{{Set: tc.set}, {Set: tc.set, Issuer: "https://id.example.test", Subject: "dev"}} {
			_, err := r.SetAuth(ctx, ref, w)
			var ke *authcfg.KeyError
			if !errors.As(err, &ke) || ke.Key != tc.key || !strings.Contains(ke.Reason, "entered again") {
				t.Errorf("%s (member %q): %v", name, w.Subject, err)
			}
		}
		// The dashboard's write returns the refusal unchanged.
		_, err := r.DashProjects().(dashsock.AuthConfigOps).SetAuthConfig(ctx, ref, "https://id.example.test", "dev", tc.set)
		var ke *authcfg.KeyError
		if !errors.As(err, &ke) || ke.Key != tc.key {
			t.Errorf("%s through the dashboard: %v", name, err)
		}
	}
	if n := sqlInt(t, "select count(*) from operation"); n != ops {
		t.Fatalf("a refused write queued an operation")
	}
	// Control: the stored address again changes nothing that is refused; a
	// new address with its secret, or with the secret cleared and the mailer
	// given up, is queued.
	e.start(r)
	for name, w := range map[string]AuthWrite{
		"same address":     {Set: map[string]string{"SMTP_HOST": "smtp.example.test", "JWT_EXP": "700"}},
		"with the secret":  {Set: map[string]string{"SMTP_HOST": "smtp.other.example.test", "SMTP_PASS": nodePass}},
		"secret cleared":   {Set: map[string]string{"SMTP_HOST": "smtp.third.example.test"}, Clear: []string{"SMTP_PASS"}},
		"address given up": {Set: map[string]string{"EXTERNAL_KEYCLOAK_URL": "", "EXTERNAL_KEYCLOAK_ENABLED": "false"}},
	} {
		if op := e.setAuth(t, r, ref, w); op.State != "done" {
			t.Errorf("%s: %+v", name, op)
		}
	}
}

// A restore of a project whose Auth is off disables Auth once more on the
// restored cluster, before the route: a database from the time Auth was on
// brings its login's password back. Control: with Auth on,
// TestAuth_RestoreEnablesAgainWithTheSameSecrets.
func TestAuth_RestoreWithAuthOffDisablesAgain(t *testing.T) {
	x := newRx(t)
	if op := x.run("latest", 0, ""); op.State != "done" {
		t.Fatalf("%+v", op)
	}
	seq := x.calls()
	verify, off, route := slices.Index(seq, "VerifyCluster"), slices.Index(seq, "DisableAuth"), slices.Index(seq, "EnsurePostgREST")
	if !(verify >= 0 && verify < off && off < route) || slices.Contains(seq, "EnableAuth") {
		t.Fatalf("order %q", seq)
	}
}

// Delete, purge and stop ask nothing of the project's database for Auth:
// with the agent's database call failing (a cluster that is hostile, half
// dead or not the recorded process) each goes on, for a project without
// Auth and for one with it, and the Auth call made is the removal of the
// server and its files. Control: a disable of the service on such a cluster
// fails, with the agent's error.
func TestAuth_RemovalAsksNothingOfTheDatabase(t *testing.T) {
	ctx := context.Background()
	for _, on := range []bool{false, true} {
		t.Run(fmt.Sprintf("delete and purge, Auth %v", on), func(t *testing.T) {
			e := newSvcEnv(t)
			ref := e.active()
			r := e.runner()
			e.start(r)
			if on {
				e.setAuth(t, r, ref, AuthWrite{Enable: true})
			}
			e.ag.reset()
			e.ag.setErr(failOn("DisableAuth"))
			del, purge := e.deleted(r, ref)
			if op := e.op(del); op.State != "done" || op.LastError != "" {
				t.Fatalf("delete %+v", op)
			}
			if op := e.waitState(purge, "done"); op.Kind != "purge" || op.LastError != "" {
				t.Fatalf("purge %+v", op)
			}
			if n, db := len(e.ag.callsOf(ref, "RemoveAuth")), len(e.ag.callsOf(ref, "DisableAuth")); n != 2 || db != 0 {
				t.Errorf("%d RemoveAuth (want one of the delete, one of the purge), %d DisableAuth", n, db)
			}
		})
		t.Run(fmt.Sprintf("stop, Auth %v", on), func(t *testing.T) {
			e := newSvcEnv(t)
			ref := e.active()
			r := e.runner()
			e.start(r)
			if on {
				e.setAuth(t, r, ref, AuthWrite{Enable: true})
			}
			e.ag.reset()
			e.ag.setErr(failOn("DisableAuth"))
			stopped := e.stored(ref)
			stopped.Stopped = true
			if op := e.settings(r, ref, stopped); op.State != "done" || op.LastError != "" {
				t.Fatalf("stop %+v", op)
			}
			// A project without Auth: no Auth call at all.
			if n, db := len(e.ag.callsOf(ref, "RemoveAuth")), len(e.ag.callsOf(ref, "DisableAuth")); (n == 1) != on || db != 0 {
				t.Errorf("%d RemoveAuth, %d DisableAuth", n, db)
			}
		})
	}
	e := newSvcEnv(t)
	ref := e.active()
	r := e.runner()
	e.start(r)
	e.setAuth(t, r, ref, AuthWrite{Enable: true})
	e.ag.setErr(failOn("DisableAuth"))
	base := e.stored(ref)
	target := base
	target.Services.Auth = nil
	id, err := e.st.SubmitService(ctx, ref, "auth", base, target)
	must(t, err)
	if op := e.waitState(id, "failed"); op.Step != "W1" || !strings.Contains(op.LastError, errBoom.Error()) {
		t.Fatalf("a disable whose database call fails: %+v", op)
	}
	if e.stored(ref).Services.Auth == nil || len(authKids(t, e, ref)) == 0 {
		t.Error("the failed disable removed the settings or the key")
	}
}
