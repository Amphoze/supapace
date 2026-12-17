//go:build reach && dash

package reach

// A project's Auth in the dashboard, on a node started DASH=1 SVC=1: the
// settings and user-admin routes by role, the pages in the engines, and a
// page of another origin using the project's Auth and REST as a client
// library does.

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

// dashAuthCall is a dashboard request of the project's Auth routes as a
// member: status, decoded answer and the raw text.
func dashAuthCall(t *testing.T, ref string, ck *http.Cookie, method, path string, body any) (int, map[string]any, string) {
	t.Helper()
	c := dash(t, ref, ck)
	var form string
	h := []string{}
	if body != nil {
		form = string(jsonBody(body))
		h = append(h, "Content-Type", "application/json")
	}
	r := dashDo(t, c.H1, method, c.Origin+"/api/platform/auth/"+ref+path, form, h...)
	b := string(bodyOf(r))
	var m map[string]any
	json.Unmarshal([]byte(b), &m)
	return r.StatusCode, m, b
}

// studioPlatformLines is the dashboard's own log lines about its
// connections to the platform address (the last 2000 lines looked at), for
// a failure's message.
func studioPlatformLines(t *testing.T) string {
	t.Helper()
	r, err := run(30*time.Second, nil, "docker", "logs", "--tail", "2000", dashcfg.StudioName)
	if err != nil {
		return "; the dashboard's log: " + err.Error()
	}
	var out []string
	for _, l := range strings.Split(r.stdout+r.stderr, "\n") {
		if strings.Contains(l, "supapace: the platform address") {
			out = append(out, l)
		}
	}
	return "; the dashboard's platform-address lines: " + strings.Join(out, " | ")
}

// dashAuthMembers adds an owner, a developer and a read-only member to ref
// and returns their sessions by role.
func dashAuthMembers(t *testing.T, ref string) map[string]*http.Cookie {
	t.Helper()
	sess := map[string]*http.Cookie{}
	for role, sub := range map[string]string{dashcfg.RoleOwner: "reach-auth-owner", dashcfg.RoleDeveloper: "reach-auth-dev", dashcfg.RoleReadOnly: "reach-auth-ro"} {
		dashMemberLive(t, ref, sub, role)
		t.Cleanup(func() { cli(t, "member", "remove", ref, "--subject", sub) })
		sess[role] = signIn(t, ref, sub)
	}
	return sess
}

// dashAuthSaved waits until the setting key is in force with want: a save
// through the dashboard starts the project's service operation and answers
// before it ends.
func dashAuthSaved(t *testing.T, ref, key, want string) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(2 * time.Second) {
		s, _ := authShow(t, ref)
		if s.Auth != nil && s.Auth.Config[key] == want && s.Auth.Applied {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s=%q not in force within 3 minutes: %+v", key, want, s.Auth)
		}
	}
}

// dashAuthHolds fails unless the settings answer m (a save's or a read's)
// holds every value of want and names secret in secrets_set; what is the
// answer: a save's own, an immediate read, a read once in force.
func dashAuthHolds(t *testing.T, what string, m map[string]any, want map[string]any, secret string) {
	t.Helper()
	for k, v := range want {
		if fmt.Sprint(m[k]) != fmt.Sprint(v) {
			t.Errorf("%s: %s=%v, want %v", what, k, m[k], v)
		}
	}
	if set, _ := m["secrets_set"].([]any); secret != "" && !slices.Contains(set, any(secret)) {
		t.Errorf("%s: secrets_set %v does not name %s", what, m["secrets_set"], secret)
	}
}

func TestDashAuth_SettingsAndUsers(t *testing.T) {
	needSvcNode(t)
	S := scratchServed(t)
	sess := dashAuthMembers(t, S.Ref)
	owner, dev, ro := sess[dashcfg.RoleOwner], sess[dashcfg.RoleDeveloper], sess[dashcfg.RoleReadOnly]
	domain := nodeConf(t).Domain
	canary, provSecret := "canary-"+randHex(12), "prov-"+randHex(12)

	st, _, raw := dashAuthCall(t, S.Ref, owner, "GET", "/config", nil)
	t.Logf("RECORD the settings with Auth off: %d %s", st, brief(raw))
	authEnable(t, S.Ref)
	t.Cleanup(func() { cli(t, "service", "disable", S.Ref, "auth") })
	authHealthy(t, S)

	t.Run("owner_url_and_provider", func(t *testing.T) {
		want := map[string]any{
			"SITE_URL": "https://owner.sp.test", "URI_ALLOW_LIST": "https://owner.sp.test/**",
			"EXTERNAL_KEYCLOAK_ENABLED": true, "EXTERNAL_KEYCLOAK_CLIENT_ID": labClientID,
			"EXTERNAL_KEYCLOAK_URL": "https://idp." + domain + "/realms/lab"}
		patch := maps.Clone(want)
		patch["EXTERNAL_KEYCLOAK_SECRET"] = provSecret
		st, m, raw := dashAuthCall(t, S.Ref, owner, "PATCH", "/config", patch)
		if st != 200 || strings.Contains(raw, provSecret) || m["EXTERNAL_KEYCLOAK_SECRET"] != nil {
			t.Fatalf("the owner's save: %d %s", st, brief(strings.ReplaceAll(raw, provSecret, "<secret>")))
		}
		// The save's answer and a read at once show the save, while its
		// operation still runs: a form refetched after Save keeps its values.
		dashAuthHolds(t, "the save's answer", m, want, "EXTERNAL_KEYCLOAK_SECRET")
		_, m, raw = dashAuthCall(t, S.Ref, owner, "GET", "/config", nil)
		dashAuthHolds(t, "a read right after the save", m, want, "EXTERNAL_KEYCLOAK_SECRET")
		if strings.Contains(raw, provSecret) {
			t.Errorf("a read right after the save holds the provider secret")
		}
		dashAuthSaved(t, S.Ref, "SITE_URL", "https://owner.sp.test")
		_, m, _ = dashAuthCall(t, S.Ref, owner, "GET", "/config", nil)
		dashAuthHolds(t, "a read once the save is in force", m, want, "EXTERNAL_KEYCLOAK_SECRET")
		for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(2 * time.Second) {
			_, set, _ := authCall(t, S, "GET", "/settings", anonH(S), nil)
			if ext, _ := set["external"].(map[string]any); ext != nil && ext["keycloak"] == true {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("/auth/v1/settings does not show keycloak within 90 s: %v", set["external"])
			}
		}
	})

	t.Run("owner_smtp", func(t *testing.T) {
		want := map[string]any{
			"SMTP_HOST": "mail." + domain, "SMTP_PORT": 587, "SMTP_USER": "project-mailer",
			"SMTP_ADMIN_EMAIL": "project@" + domain, "SMTP_SENDER_NAME": "Reach Project"}
		patch := maps.Clone(want)
		patch["SMTP_PASS"] = canary
		st, m, raw := dashAuthCall(t, S.Ref, owner, "PATCH", "/config", patch)
		if st != 200 || strings.Contains(raw, canary) || m["SMTP_PASS"] != nil {
			t.Fatalf("the SMTP save: %d %s", st, brief(strings.ReplaceAll(raw, canary, "<secret>")))
		}
		dashAuthHolds(t, "the SMTP save's answer", m, want, "SMTP_PASS")
		_, m, _ = dashAuthCall(t, S.Ref, owner, "GET", "/config", nil)
		dashAuthHolds(t, "a read right after the SMTP save", m, want, "SMTP_PASS")
		dashAuthSaved(t, S.Ref, "SMTP_HOST", "mail."+domain)
		_, m, _ = dashAuthCall(t, S.Ref, owner, "GET", "/config", nil)
		dashAuthHolds(t, "a read once the SMTP save is in force", m, want, "SMTP_PASS")
		for role, ck := range sess {
			if _, _, raw := dashAuthCall(t, S.Ref, ck, "GET", "/config", nil); strings.Contains(raw, canary) {
				t.Errorf("%s's read of the settings holds the SMTP password", role)
			}
		}
		if s, out := authShow(t, S.Ref); s.Auth.Mailer != "project" || strings.Contains(out, canary) {
			t.Errorf("service show after the SMTP save: mailer %q, password shown %v", s.Auth.Mailer, strings.Contains(out, canary))
		}
		st, m, raw = dashAuthCall(t, S.Ref, owner, "PATCH", "/config", map[string]any{"SMTP_HOST": "other." + domain})
		if st != 400 || !strings.Contains(raw, "SMTP_PASS") {
			t.Errorf("a moved SMTP_HOST without the password: %d %s", st, brief(raw))
		}
		t.Logf("RECORD moved SMTP_HOST without its secret: %d %v", st, m["code"])
	})

	t.Run("developer", func(t *testing.T) {
		want := map[string]any{"SITE_URL": "https://dev.sp.test"}
		st, m, raw := dashAuthCall(t, S.Ref, dev, "PATCH", "/config", want)
		if st != 200 {
			t.Fatalf("the developer's save: %d %s", st, brief(raw))
		}
		dashAuthHolds(t, "the developer's save's answer", m, want, "")
		_, m, _ = dashAuthCall(t, S.Ref, dev, "GET", "/config", nil)
		dashAuthHolds(t, "the developer's read right after the save", m, want, "")
		dashAuthSaved(t, S.Ref, "SITE_URL", "https://dev.sp.test")
	})

	t.Run("read_only", func(t *testing.T) {
		if st, _, raw := dashAuthCall(t, S.Ref, ro, "GET", "/config", nil); st != 200 {
			t.Errorf("read_only's read: %d %s", st, brief(raw))
		}
		if st, m, _ := dashAuthCall(t, S.Ref, ro, "PATCH", "/config", map[string]any{"SITE_URL": "https://ro.sp.test"}); st != 403 {
			t.Errorf("read_only's save: %d %v, want 403", st, m["code"])
		}
		if st, _, _ := dashAuthCall(t, S.Ref, ro, "POST", "/users", map[string]any{"email": "ro-" + randHex(4) + "@sp.test", "password": authPW}); st != 403 {
			t.Errorf("read_only's user create: %d, want 403", st)
		}
		if s, _ := authShow(t, S.Ref); s.Auth.Config["SITE_URL"] != "https://dev.sp.test" {
			t.Errorf("SITE_URL after read_only's try: %q", s.Auth.Config["SITE_URL"])
		}
	})

	t.Run("users", func(t *testing.T) {
		for _, who := range []string{dashcfg.RoleOwner, dashcfg.RoleDeveloper} {
			email := who + "-" + randHex(4) + "@sp.test"
			// The dashboard learns a service switch within its resolve cache's life.
			var st int
			var m map[string]any
			var raw string
			for deadline := time.Now().Add(time.Duration(dashcfg.Limits.ResolveMemorySecs+15) * time.Second); ; time.Sleep(3 * time.Second) {
				st, m, raw = dashAuthCall(t, S.Ref, sess[who], "POST", "/users", map[string]any{"email": email, "password": authPW, "email_confirm": true})
				if st != 409 || m["code"] != "no_service" || time.Now().After(deadline) {
					break
				}
			}
			id, _ := m["id"].(string)
			if st != 200 && st != 201 || id == "" || strings.Contains(raw, authPW) {
				t.Fatalf("%s's user create: %d %s%s", who, st, brief(raw), studioPlatformLines(t))
			}
			authSignIn(t, S, email, authPW)
			if st, _, raw = dashAuthCall(t, S.Ref, sess[who], "DELETE", "/users/"+id, nil); st != 200 && st != 204 {
				t.Fatalf("%s's user delete: %d %s%s", who, st, brief(raw), studioPlatformLines(t))
			}
			if st, _, _ := authCall(t, S, "POST", "/token?grant_type=password", anonH(S), map[string]string{"email": email, "password": authPW}); st == 200 {
				t.Errorf("a deleted user signs in")
			}
		}
	})
}

// dashShot writes a shot step's PNG to the run's shot directory.
func dashShot(t *testing.T, v []byte, name string) {
	t.Helper()
	var b64 string
	if json.Unmarshal(v, &b64) != nil || b64 == "" {
		t.Errorf("shot %s: no image", name)
		return
	}
	png, _ := base64.StdEncoding.DecodeString(b64)
	dir := os.Getenv("REACH_SHOTS")
	if dir == "" {
		dir = "/tmp/reach-shots"
	}
	os.MkdirAll(dir, 0o755)
	if err := os.WriteFile(filepath.Join(dir, name), png, 0o644); err != nil {
		t.Error(err)
	}
}

// dashTextWithin is a step's expression that waits up to 30 s for text on
// the page: [found, the page's text when not found].
func dashTextWithin(text string) map[string]any {
	return map[string]any{"op": "eval", "expr": `(async () => {
  for (let i = 0; i < 60; i++) {
    if (document.body && document.body.innerText.includes(` + jsString(text) + `)) return [true, ''];
    await new Promise((r) => setTimeout(r, 500));
  }
  return [false, document.body ? document.body.innerText.slice(0, 600) : ''];
})()`}
}

// dashFound reads a dashTextWithin step's value.
func dashFound(t *testing.T, v []byte, what string) bool {
	t.Helper()
	var r []any
	if json.Unmarshal(v, &r) != nil || len(r) != 2 {
		t.Errorf("%s: %s", what, v)
		return false
	}
	if r[0] != true {
		t.Errorf("%s: not on the page; it shows: %v", what, r[1])
		return false
	}
	return true
}

func TestDashAuth_Pages_Browser(t *testing.T) {
	needSvcNode(t)
	S := scratchServed(t)
	dashAuthMembers(t, S.Ref)
	base := "https://" + S.Ref + "." + needDash(t) + "/project/" + S.Ref + "/auth"
	usersLink := "[...document.querySelectorAll('a')].some((a) => a.pathname.endsWith('/auth/users'))"
	enabledSave := "[...document.querySelectorAll('button')].filter((b) => /^Save/.test(b.innerText.trim()) && !b.disabled).length"

	t.Run("off", func(t *testing.T) {
		v := dashWalkRun(t, "chromium", S.Ref, "reach-auth-owner", []map[string]any{
			{"op": "goto", "url": base + "/users"},
			{"op": "wait", "contains": "/auth/users"},
			dashTextWithin("supapace service enable " + S.Ref + " auth"),
			{"op": "eval", "expr": usersLink},
		})
		dashFound(t, v[2], "Auth off: the enable command")
		t.Logf("RECORD Auth off: a link to Users %s", v[3])
	})

	offAt := time.Now()
	authEnable(t, S.Ref, "--set", "EXTERNAL_KEYCLOAK_ENABLED=true", "--set", "EXTERNAL_KEYCLOAK_CLIENT_ID="+labClientID,
		"--set", "EXTERNAL_KEYCLOAK_URL=https://idp."+nodeConf(t).Domain+"/realms/lab", "--secret", "EXTERNAL_KEYCLOAK_SECRET="+secretFile(t, "s-"+randHex(8)))
	t.Cleanup(func() { cli(t, "service", "disable", S.Ref, "auth") })
	authHealthy(t, S)
	email := "listed-" + randHex(4) + "@sp.test"
	if st, _, resp := authCall(t, S, "POST", "/admin/users", svcH(S, serviceKeyOf(t, S.Ref)), map[string]any{"email": email, "password": authPW, "email_confirm": true}); st != 200 && st != 201 {
		t.Fatalf("admin create: %s", describe(resp))
	}

	// The dashboard learns the switch when its resolve cache of the owner ends.
	time.Sleep(time.Until(offAt.Add(time.Duration(dashcfg.Limits.ResolveMemorySecs+5) * time.Second)))
	for _, engine := range dashEngines {
		t.Run(engine+"/owner", func(t *testing.T) {
			steps := []map[string]any{
				{"op": "goto", "url": base + "/users"},
				{"op": "wait", "contains": "/auth/users"},
				dashTextWithin(email),
				{"op": "eval", "expr": usersLink},
				{"op": "goto", "url": base + "/providers"},
				{"op": "wait", "contains": "/auth/providers"},
				dashTextWithin("KeyCloak"),
			}
			if engine == "chromium" {
				steps = append(steps,
					map[string]any{"op": "shot", "scheme": "light"}, map[string]any{"op": "shot", "scheme": "dark"},
					map[string]any{"op": "goto", "url": base + "/users"}, map[string]any{"op": "wait", "contains": "/auth/users"},
					dashTextWithin(email),
					map[string]any{"op": "shot", "scheme": "light"}, map[string]any{"op": "shot", "scheme": "dark"})
			}
			v := dashWalkRun(t, engine, S.Ref, "reach-auth-owner", steps)
			dashFound(t, v[2], "Users lists the user")
			if string(v[3]) != "true" {
				t.Errorf("the owner's link to Users: %s", v[3])
			}
			dashFound(t, v[6], "Providers lists KeyCloak")
			if engine == "chromium" {
				dashShot(t, v[7], "auth-providers-light.png")
				dashShot(t, v[8], "auth-providers-dark.png")
				dashShot(t, v[12], "auth-users-light.png")
				dashShot(t, v[13], "auth-users-dark.png")
			}
		})
	}
	// A save keeps its value in the form through the refetch that follows it,
	// while the save's operation still runs.
	t.Run("chromium/owner_save", func(t *testing.T) {
		site, field := "https://saved-"+randHex(4)+".sp.test", `input[name="SITE_URL"]`
		value := "document.querySelector(" + jsString(field) + ").value"
		v := dashWalkRun(t, "chromium", S.Ref, "reach-auth-owner", []map[string]any{
			{"op": "goto", "url": base + "/url-configuration"},
			{"op": "wait", "contains": "/auth/url-configuration", "until": "document.querySelector(" + jsString(field) + ")"},
			{"op": "fill", "selector": field, "value": site},
			{"op": "click", "selector": `form:has(` + field + `) button[type="submit"]`},
			{"op": "pause", "ms": 1500},
			{"op": "eval", "expr": value},
			{"op": "pause", "ms": 3000},
			{"op": "eval", "expr": value},
		})
		if got := []string{string(v[5]), string(v[7])}; !slices.Equal(got, []string{jsString(site), jsString(site)}) {
			t.Errorf("Site URL in the form 1.5 s and 4.5 s after Save: %v, want %q", got, site)
		}
		dashAuthSaved(t, S.Ref, "SITE_URL", site)
	})
	t.Run("chromium/read_only", func(t *testing.T) {
		v := dashWalkRun(t, "chromium", S.Ref, "reach-auth-ro", []map[string]any{
			{"op": "goto", "url": base + "/url-configuration"},
			{"op": "wait", "contains": "/auth/url-configuration"},
			dashTextWithin("Site URL"),
			{"op": "pause", "ms": 2000},
			{"op": "eval", "expr": "[" + usersLink + ", " + enabledSave + "]"},
			{"op": "goto", "url": base + "/users"},
			{"op": "wait", "contains": "/project/"},
			{"op": "pause", "ms": 3000},
			{"op": "eval", "expr": "[location.pathname, document.body.innerText.includes(" + jsString(email) + "), document.body.innerText.slice(0, 300)]"},
		})
		dashFound(t, v[2], "read_only's URL Configuration")
		if string(v[4]) != "[false,0]" {
			t.Errorf("read_only on URL Configuration: [a link to Users, enabled Save buttons] = %s, want [false,0]", v[4])
		}
		var page []any
		json.Unmarshal(v[8], &page)
		if len(page) == 3 && page[1] == true {
			t.Errorf("read_only's Users page lists the users: %v", page[0])
		}
		t.Logf("RECORD read_only at /auth/users: %s", v[8])
	})
}

// TestDashAuth_OtherOrigin_Browser: a page of another origin (a page the
// test serves on the node's loopback, so the browsers' local-network rules
// do not stand between it and the gateway's private address) signs a user
// up, reads REST with the user's token and reads a refusal's JSON, as a
// client library does, in each engine.
func TestDashAuth_OtherOrigin_Browser(t *testing.T) {
	needSvcNode(t)
	S := scratchServed(t)
	domain := nodeConf(t).Domain
	authEnable(t, S.Ref, "--set", "DISABLE_SIGNUP=false", "--set", "MAILER_AUTOCONFIRM=true")
	t.Cleanup(func() { cli(t, "service", "disable", S.Ref, "auth") })
	authHealthy(t, S)
	if _, err := sqlAs(t, S, "postgres", `create table public.reach_auth_pub (body text);
alter table public.reach_auth_pub enable row level security;
create policy signed_in on public.reach_auth_pub for select to authenticated using (true);
grant select on public.reach_auth_pub to anon, authenticated;
insert into public.reach_auth_pub values ('for users');
notify pgrst, 'reload schema';`); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := nodeLeaf(t, "page."+domain)
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<!doctype html><title>app</title><p>app</p>")
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	page := "https://page." + domain + ":" + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	api := "https://" + S.Ref + "." + domain

	// The preflight a client library's sign-up makes.
	resp := gatewayDo(t, S, "OPTIONS", "/auth/v1/signup", hdr("Origin", page, "Access-Control-Request-Method", "POST",
		"Access-Control-Request-Headers", "apikey,authorization,content-type,x-client-info,x-supabase-api-version"), nil)
	if resp.StatusCode != 204 || resp.Header.Get("Access-Control-Allow-Origin") != "*" || !strings.Contains(resp.Header.Get("Access-Control-Allow-Methods"), "POST") {
		t.Errorf("the preflight: %s", describe(resp))
	}
	t.Logf("RECORD preflight allow-headers %q", resp.Header.Get("Access-Control-Allow-Headers"))

	expr := `(async () => {
  const api = ` + jsString(api) + `, anon = ` + jsString(S.AnonKey) + `;
  const h = (tok) => ({ apikey: anon, Authorization: 'Bearer ' + (tok || anon), 'Content-Type': 'application/json;charset=UTF-8',
    'X-Client-Info': 'supabase-js-web/2.0.0', 'X-Supabase-Api-Version': '2024-01-01' });
  const out = { origin: location.origin };
  try {
    let r = await fetch(api + '/auth/v1/signup', { method: 'POST', headers: h(), body: JSON.stringify({ email: 'web-' + Math.random().toString(16).slice(2, 10) + '@sp.test', password: ` + jsString(authPW) + `, data: {}, gotrue_meta_security: {} }) });
    const s = await r.json();
    out.signup = [r.status, !!s.access_token];
    r = await fetch(api + '/rest/v1/reach_auth_pub?select=body', { headers: { ...h(s.access_token), 'Accept-Profile': 'public' } });
    out.rest = [r.status, await r.text()];
    r = await fetch(api + '/rest/v1/reach_auth_pub?select=body', { headers: { ...h(), 'Accept-Profile': 'public' } });
    out.anon = [r.status, await r.text()];
    r = await fetch(api + '/auth/v1/admin/users', { headers: h(s.access_token) });
    const e = await r.json();
    out.refused = [r.status, e.code || e.error_code || e.error || '', typeof (e.message || e.msg) === 'string'];
  } catch (e) { out.error = String(e); }
  return out;
})()`
	for _, engine := range dashEngines {
		t.Run(engine, func(t *testing.T) {
			res := browsers(t, dashScenario{Engine: engine, Timeout: 60000, Hosts: map[string]string{
				"page." + domain: "127.0.0.1", S.Ref + "." + domain: gatewayAt(t).addr.Addr().String()},
				Steps: []map[string]any{{"op": "goto", "url": page + "/"}, {"op": "eval", "expr": expr}}})
			if e, _ := res["error"].(string); e != "" {
				t.Fatalf("the browser: %s", e)
			}
			steps, _ := res["steps"].([]any)
			last, _ := steps[len(steps)-1].(map[string]any)
			b, _ := json.Marshal(last["value"])
			var o struct {
				Origin, Error string
				Signup, Rest  []any
				Anon, Refused []any
			}
			json.Unmarshal(b, &o)
			t.Logf("RECORD %s from %s: %s", engine, o.Origin, b)
			switch {
			case o.Error != "":
				t.Errorf("a request failed in the page: %s", o.Error)
			case len(o.Signup) != 2 || o.Signup[0] != 200.0 || o.Signup[1] != true:
				t.Errorf("sign-up: %v", o.Signup)
			case len(o.Rest) != 2 || o.Rest[0] != 200.0 || o.Rest[1] != `[{"body":"for users"}]`:
				t.Errorf("REST with the user's token: %v", o.Rest)
			case len(o.Anon) != 2 || o.Anon[1] != "[]":
				t.Errorf("control: REST with the anon key alone: %v", o.Anon)
			case len(o.Refused) != 3 || o.Refused[0] != 401.0 || o.Refused[1] == "" || o.Refused[2] != true:
				t.Errorf("the refused request's JSON as the page reads it: %v", o.Refused)
			}
		})
	}
}
