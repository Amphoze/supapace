//go:build reach

package reach

import (
	"encoding/json"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// settingsDoc is the part of the settings document the suite reads back.
type settingsDoc struct {
	API *struct {
		Schemas []string `json:"schemas"`
		MaxRows int      `json:"max_rows"`
	} `json:"api"`
	Pooler *struct {
		PoolSize   int `json:"pool_size"`
		MaxClients int `json:"max_clients"`
	} `json:"pooler"`
	Rate *struct {
		RPS   int `json:"rps"`
		Burst int `json:"burst"`
	} `json:"rate"`
	Aud     []string `json:"aud"`
	Stopped bool     `json:"stopped"`
}

// setSettings runs `project settings REF --set …` to its operation's end.
func setSettings(t *testing.T, ref string, sets ...string) {
	t.Helper()
	args := []string{"project", "settings", ref}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	out, code := cli(t, args...)
	var op Op
	decode(t, "project settings", out, &op)
	if code != 0 || op.State != "done" {
		t.Fatalf("project settings %v: exit %d, operation %s at %q: %s", sets, code, op.State, op.Step, op.LastError)
	}
}

func readSettings(t *testing.T, ref string) settingsDoc {
	t.Helper()
	out, code := cli(t, "project", "settings", ref)
	var d settingsDoc
	decode(t, "project settings", out, &d)
	if code != 0 {
		t.Fatalf("project settings %s: exit %d", ref, code)
	}
	return d
}

// containerID is a container's id, "" when it does not exist.
func containerID(t *testing.T, name string) string {
	t.Helper()
	r, err := run(cmdTimeout, nil, "docker", "inspect", "-f", "{{.Id}}", "--type", "container", "--", name)
	if err != nil {
		t.Fatalf("docker inspect %s: %v", name, err)
	}
	if r.code != 0 {
		return ""
	}
	return strings.TrimSpace(r.stdout)
}

func isRunning(t *testing.T, name string) bool {
	t.Helper()
	r, err := run(cmdTimeout, nil, "docker", "inspect", "-f", "{{.State.Running}}", "--type", "container", "--", name)
	return err == nil && r.code == 0 && strings.TrimSpace(r.stdout) == "true"
}

// listLen is the number of rows a GET of path answers with, after a 200.
func listLen(t *testing.T, what string, resp *http.Response) int {
	t.Helper()
	var l []json.RawMessage
	if resp.StatusCode != 200 || json.Unmarshal(bodyOf(resp), &l) != nil {
		t.Fatalf("%s: want 200 with a list, got %s", what, describe(resp))
	}
	return len(l)
}

// TestReach50_SettingsAndRestrictions: each setting set through the CLI, read
// back and seen in effect at the gateway, each beside a control on the same
// path; the stop and the start; an unchanged setting restarts nothing; the
// allow list refused while network restrictions are not offered.
func TestReach50_SettingsAndRestrictions(t *testing.T) {
	S := fixtureScratch(t)
	rest, cluster := "postgrest-"+S.Ref, "pg-"+S.Ref
	mustSQL(t, S, "postgres", `create table public.reach_s50 (n int);
insert into public.reach_s50 select generate_series(1, 5);
grant select on public.reach_s50 to anon, authenticated;
create schema reach_api;
create table reach_api.items (n int);
insert into reach_api.items values (1);
grant usage on schema reach_api to anon, authenticated;
grant select on reach_api.items to anon, authenticated`)
	anon := hdr("apikey", S.AnonKey)
	get := func(path string, h http.Header) *http.Response { return gatewayDo(t, S, "GET", path, h, nil) }

	t.Run("schemas", func(t *testing.T) {
		profile := hdr("apikey", S.AnonKey, "Accept-Profile", "reach_api")
		if resp := get("/rest/v1/items", profile); resp.StatusCode == 200 {
			t.Fatalf("control: an unexposed schema was served: %s", describe(resp))
		}
		setSettings(t, S.Ref, "api.schemas=public,reach_api")
		if d := readSettings(t, S.Ref); d.API == nil || strings.Join(d.API.Schemas, ",") != "public,reach_api" {
			t.Fatalf("read back %+v", d.API)
		}
		if n := listLen(t, "the exposed schema", waitREST(t, S, "/rest/v1/items", profile)); n != 1 {
			t.Fatalf("items: %d rows", n)
		}
		setSettings(t, S.Ref, "api.schemas=")
		if resp := get("/rest/v1/items", profile); resp.StatusCode == 200 {
			t.Fatalf("the schema is still exposed after it was removed: %s", describe(resp))
		}
	})

	t.Run("row_limit", func(t *testing.T) {
		if n := listLen(t, "control", waitREST(t, S, "/rest/v1/reach_s50", anon)); n != 5 {
			t.Fatalf("control: %d rows", n)
		}
		setSettings(t, S.Ref, "api.max_rows=2")
		if d := readSettings(t, S.Ref); d.API == nil || d.API.MaxRows != 2 {
			t.Fatalf("read back %+v", d.API)
		}
		if n := listLen(t, "limited", waitREST(t, S, "/rest/v1/reach_s50", anon)); n != 2 {
			t.Fatalf("with max_rows 2: %d rows", n)
		}
		setSettings(t, S.Ref, "api.max_rows=")
		if n := listLen(t, "after", waitREST(t, S, "/rest/v1/reach_s50", anon)); n != 5 {
			t.Fatalf("after the limit was removed: %d rows", n)
		}
	})

	// burst sends n requests back to back and counts the gateway's 429s.
	burst := func(n int) (ok, refused int) {
		for range n {
			resp := get("/rest/v1/reach_s50", anon)
			switch resp.StatusCode {
			case 200:
				ok++
			case 429:
				wantGatewayRefusal(t, "over the rate", resp, 429, "too_many_requests")
				refused++
			default:
				t.Fatalf("unexpected %s", describe(resp))
			}
		}
		return ok, refused
	}
	t.Run("rate", func(t *testing.T) {
		if ok, refused := burst(12); refused != 0 {
			t.Fatalf("control: %d of 12 refused without a rate (%d served)", refused, ok)
		}
		before := containerID(t, rest)
		setSettings(t, S.Ref, "rate.rps=1", "rate.burst=3")
		if d := readSettings(t, S.Ref); d.Rate == nil || d.Rate.RPS != 1 || d.Rate.Burst != 3 {
			t.Fatalf("read back %+v", d.Rate)
		}
		start := time.Now()
		ok, refused := burst(12)
		// At most the burst and one token a second since the first request.
		if most := 3 + int(time.Since(start).Seconds()) + 1; refused == 0 || ok < 1 || ok > most {
			t.Fatalf("with 1 a second and a burst of 3: %d served (at most %d), %d refused", ok, most, refused)
		}
		if id := containerID(t, rest); id != before {
			t.Fatal("a rate change replaced the REST container")
		}
		setSettings(t, S.Ref, "rate.rps=", "rate.burst=")
		time.Sleep(4 * time.Second) // the bucket of the old rate refills
		if ok, refused := burst(12); refused != 0 {
			t.Fatalf("after the rate was removed: %d refused (%d served)", refused, ok)
		}
	})

	t.Run("audiences", func(t *testing.T) {
		tok := func(aud string) http.Header {
			extra := map[string]any{}
			if aud != "" {
				extra["aud"] = aud
			}
			return hdr("apikey", S.AnonKey, "Authorization", bearer(S.UserToken("authenticated", extra)))
		}
		listLen(t, "control: a token without aud", waitREST(t, S, "/rest/v1/reach_s50", tok("")))
		setSettings(t, S.Ref, "aud=reach-app")
		if d := readSettings(t, S.Ref); strings.Join(d.Aud, ",") != "reach-app" {
			t.Fatalf("read back %v", d.Aud)
		}
		wantGatewayRefusal(t, "a token without the audience", get("/rest/v1/reach_s50", tok("")), 401, "invalid_token")
		wantGatewayRefusal(t, "a token of another audience", get("/rest/v1/reach_s50", tok("other")), 401, "invalid_token")
		listLen(t, "a token with the audience", get("/rest/v1/reach_s50", tok("reach-app")))
		listLen(t, "the anon key, not an issuer token", get("/rest/v1/reach_s50", anon))
		setSettings(t, S.Ref, "aud=")
		listLen(t, "an empty audience list: no check", get("/rest/v1/reach_s50", tok("")))
	})

	// The role of a token that names none. Off, the gateway refuses it. The
	// setting alone is refused: it needs an audience list. On, the REST
	// service runs the token as the default role and writes that role into
	// its claims, while the anon key runs as anon and a claimed role as
	// itself. That is the pinned REST image's own rule for a token without a
	// role — it runs as db-anon-role — and this case fails if an image stops
	// following it.
	t.Run("default_role", func(t *testing.T) {
		mustSQL(t, S, "postgres", `create or replace function public.reach_s50_who() returns json language sql stable as
$$ select json_build_object('user', current_user, 'role', current_setting('request.jwt.claims', true)::json->>'role',
	'sub', current_setting('request.jwt.claims', true)::json->>'sub') $$;
grant execute on function public.reach_s50_who() to anon, authenticated`)
		const who = "/rest/v1/rpc/reach_s50_who"
		noRole := func(aud any) http.Header {
			now := time.Now().Unix()
			c := map[string]any{"iss": "https://issuer.example.test", "sub": "reach-s50-user", "iat": now, "exp": now + 300}
			if aud != nil {
				c["aud"] = aud
			}
			tok, err := jwtx.Sign(S.Issuer, S.IssuerKID, c)
			if err != nil {
				t.Fatal(err)
			}
			return hdr("apikey", S.AnonKey, "Authorization", bearer(tok))
		}
		wantGatewayRefusal(t, "off: a token without a role", get(who, noRole("reach-app")), 401, "invalid_token")
		if out, code := cli(t, "project", "settings", S.Ref, "--set", "default_role=authenticated"); code == 0 {
			t.Fatalf("default_role without an audience list was accepted: %s", brief(out))
		}
		if out, code := cli(t, "project", "settings", S.Ref, "--set", "aud=reach-app", "--set", "default_role=editor"); code == 0 {
			t.Fatalf("a default role the project does not list was accepted: %s", brief(out))
		}
		setSettings(t, S.Ref, "aud=reach-app", "default_role=authenticated")
		is := func(what string, h http.Header, user, role, sub string) {
			t.Helper()
			var got struct{ User, Role, Sub string }
			resp := waitREST(t, S, who, h)
			if json.Unmarshal(bodyOf(resp), &got) != nil || got.User != user || got.Role != role || sub != "" && got.Sub != sub {
				t.Fatalf("%s: runs as %q with the role claim %q and sub %q, want %q, %q, %q", what, got.User, got.Role, got.Sub, user, role, sub)
			}
		}
		is("a token without a role", noRole("reach-app"), "authenticated", "authenticated", "reach-s50-user")
		is("a token without a role, an audience list holding the project's", noRole([]string{"other", "reach-app"}), "authenticated", "authenticated", "reach-s50-user")
		is("the anon key", anon, "anon", "anon", "")
		is("a claimed role", hdr("apikey", S.AnonKey, "Authorization", bearer(S.UserToken("authenticated", map[string]any{"aud": "reach-app"}))), "authenticated", "authenticated", "")
		is("the service key", hdr("apikey", S.ServiceKey), "service_role", "service_role", "")
		wantGatewayRefusal(t, "a token without a role, of another audience", get(who, noRole("other")), 401, "invalid_token")
		wantGatewayRefusal(t, "a token without a role or an audience", get(who, noRole(nil)), 401, "invalid_token")
		if out, code := cli(t, "project", "settings", S.Ref, "--set", "aud="); code == 0 {
			t.Fatalf("the audience list was removed while default_role is set: %s", brief(out))
		}
		setSettings(t, S.Ref, "default_role=", "aud=")
		if d := readSettings(t, S.Ref); len(d.Aud) != 0 {
			t.Fatalf("read back %v", d.Aud)
		}
		wantGatewayRefusal(t, "off again: a token without a role", get(who, noRole("reach-app")), 401, "invalid_token")
		is("off again: the anon key", anon, "anon", "anon", "")
	})

	t.Run("unchanged", func(t *testing.T) {
		before := containerID(t, rest)
		setSettings(t, S.Ref, "api.max_rows=3")
		changed := containerID(t, rest)
		if changed == before {
			t.Fatal("control: an API change kept the REST container")
		}
		setSettings(t, S.Ref, "api.max_rows=3")    // the same value again: an unchanged document
		setSettings(t, S.Ref, "rate.rps=", "aud=") // members already absent: unchanged too
		if id := containerID(t, rest); id != changed {
			t.Fatal("an unchanged setting replaced the REST container")
		}
		listLen(t, "after an unchanged setting", get("/rest/v1/reach_s50", anon))
		setSettings(t, S.Ref, "api.max_rows=")
	})

	t.Run("stop_start", func(t *testing.T) {
		pooled := nodeConf(t).PoolerLabel != ""
		if pooled {
			if err := pooledOK(t, S, poolcfg.TxnPort); err != nil {
				t.Fatalf("control: a pooled login before the stop: %v", err)
			}
		}
		mustSQL(t, S, "postgres", `create extension if not exists pg_cron; create table public.reach_s50_tick (at timestamptz default now());
select cron.schedule('reach_s50', '1 seconds', $$insert into public.reach_s50_tick default values$$)`)
		t.Cleanup(func() {
			sqlAs(t, S, "postgres", "drop extension if exists pg_cron; drop table if exists public.reach_s50_tick")
		})
		clusterID := containerID(t, cluster)
		out, code := cli(t, "project", "stop", S.Ref)
		var op Op
		decode(t, "project stop", out, &op)
		if code != 0 || op.State != "done" {
			t.Fatalf("project stop: exit %d, %s: %s", code, op.State, op.LastError)
		}
		if d := readSettings(t, S.Ref); !d.Stopped {
			t.Fatal("read back: not stopped")
		}
		wantGatewayRefusal(t, "a stopped project", get("/rest/v1/reach_s50", anon), 503, "project_stopped")
		if pooled {
			// The stop removed the tenant: no pooled login, on either port.
			for _, port := range []int{poolcfg.SessionPort, poolcfg.TxnPort} {
				if pooledOK(t, S, port) == nil {
					t.Errorf("a pooled login on %d while the project is stopped", port)
				}
			}
		}
		if id := containerID(t, rest); id != "" {
			t.Fatalf("%s exists while the project is stopped", rest)
		}
		if !isRunning(t, cluster) || containerID(t, cluster) != clusterID {
			t.Fatal("the stop touched the cluster")
		}
		count := func() int {
			n, _ := strconv.Atoi(mustSQL(t, S, "postgres", "select count(*) from public.reach_s50_tick"))
			return n
		}
		first := count()
		time.Sleep(5 * time.Second)
		if second := count(); second <= first {
			t.Fatalf("the scheduled job did not run while stopped (%d, then %d)", first, second)
		}
		if c, _ := checkProject(t, S.Ref); !c.OK {
			t.Fatalf("project check of a stopped project: %+v", c)
		}
		// A second stop changes nothing: the route stays stopped.
		if _, code := cli(t, "project", "stop", S.Ref); code != 0 {
			t.Fatalf("second stop: exit %d", code)
		}
		wantGatewayRefusal(t, "after a second stop", get("/rest/v1/reach_s50", anon), 503, "project_stopped")
		out, code = cli(t, "project", "start", S.Ref)
		decode(t, "project start", out, &op)
		if code != 0 || op.State != "done" {
			t.Fatalf("project start: exit %d, %s: %s", code, op.State, op.LastError)
		}
		listLen(t, "after the start", waitREST(t, S, "/rest/v1/reach_s50", anon))
		if !isRunning(t, rest) {
			t.Fatalf("%s not running after the start", rest)
		}
		if c, _ := checkProject(t, S.Ref); !c.OK {
			t.Fatalf("project check after the start: %+v", c)
		}
		if pooled {
			// The start registered the tenant again.
			if err := pooledOK(t, S, poolcfg.TxnPort); err != nil {
				t.Errorf("a pooled login after the start: %v", err)
			}
		}
	})

	t.Run("pool_size", func(t *testing.T) {
		if nodeConf(t).PoolerLabel == "" {
			t.Skip("this node has no pooler: the pool size and the tenant are proven on a pooler node")
		}
		// An open pooled session: a change of the pooler's part updates the
		// tenant, which cuts the project's pooled sessions; a change that
		// leaves that part alone calls nothing and cuts nothing.
		c, err := poolDial(t, poolConfig(t, S.Ref, "postgres", S.PostgresPassword, poolcfg.SessionPort))
		if err == nil {
			_, err = query1(c, "select 1::text")
		}
		if err != nil {
			t.Fatalf("control: a pooled session: %v", err)
		}
		setSettings(t, S.Ref, "rate.rps=50", "rate.burst=100")
		if _, err := query1(c, "select 1::text"); err != nil {
			t.Errorf("a pooled session across a change that leaves the pooler alone: %v", err)
		}
		setSettings(t, S.Ref, "rate.rps=", "rate.burst=")
		setSettings(t, S.Ref, "pooler.pool_size=3", "pooler.max_clients=50")
		if _, err := query1(c, "select 1::text"); err == nil {
			t.Error("a pooled session survived a change of the pool size: the tenant was not updated")
		}
		if err := pooledOK(t, S, poolcfg.TxnPort); err != nil {
			t.Errorf("a pooled login at the new pool size: %v", err)
		}
		if d := readSettings(t, S.Ref); d.Pooler == nil || d.Pooler.PoolSize != 3 || d.Pooler.MaxClients != 50 {
			t.Fatalf("read back %+v", d.Pooler)
		}
		// The tenant row and the unchanged-row clause are asserted where the
		// pooler's registry can be read (the pooler suite's helpers).
		setSettings(t, S.Ref, "pooler.pool_size=", "pooler.max_clients=")
	})

	t.Run("restrictions", func(t *testing.T) {
		out, code := cli(t, "project", "settings", S.Ref, "--no-wait", "--set", "pooler.allow_list=198.51.100.7/32")
		var e struct{ Code, Message string }
		decode(t, "project settings", out, &e)
		if code != 1 || e.Code != "conflict" || !strings.Contains(e.Message, "network restrictions are not offered") {
			t.Fatalf("allow list: exit %d, %+v", code, e)
		}
		if d := readSettings(t, S.Ref); d.Pooler != nil {
			t.Fatalf("the refused list left %+v", d.Pooler)
		}
	})
}
