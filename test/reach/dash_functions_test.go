//go:build reach && dash

package reach

// The Edge Functions pages in three engines: a member sees the project's
// functions, a function's settings and the names of its environment, never a
// value; what deploys, shows a function's source or reads its logs shows the
// notice. The tester sends one request to one of the project's functions as
// service_role, with a token the page never sees; what it refuses, and what a
// read-only member is refused. A member's quick Sends from the sheet until the
// tester's own allowance refuses one, shown in the sheet; another member is
// still served. Then 66 tester calls at once, and what limits them. Then one
// person's four slow tests: the fifth is refused in the sheet while another
// member is served. No token is in a log or a page's answer; each call is on
// the record twice.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

const (
	dashFnGuard  = "Not available on this platform yet"
	dashFnSecret = "reach-value-never-shown"
)

// dashFnTester asks the tester route from the page for each case and returns, per case, the
// route's status, the function's status and the function's answer (its v, or the error message).
const dashFnTester = `(async () => {
  const t = async (b) => {
    const r = await fetch('/api/edge-functions/test', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) })
    const text = await r.text()
    let j = null
    try { j = JSON.parse(text) } catch {}
    let v = null
    try { v = JSON.parse(j.body).v } catch {}
    return { route: r.status, status: j && j.status, v: v, error: j && j.error && j.error.message, token: text.includes('eyJ'), cookie: text.toLowerCase().includes('set-cookie') }
  }
  return {
    hdrs: await t({ url: '/functions/v1/open?t=hdrs', method: 'GET', headers: { 'X-Reach': '1' } }),
    keyed: await t({ url: '/functions/v1/hello?t=mark', method: 'GET' }),
    otherHost: await t({ url: 'https://elsewhere.invalid:1/functions/v1/hello?t=mark', method: 'POST', body: '{}' }),
    auth: await t({ url: '/functions/v1/hello?t=mark', method: 'GET', headers: { Authorization: 'Bearer x' } }),
    apikey: await t({ url: '/functions/v1/hello?t=mark', method: 'GET', headers: { apikey: 'x' } }),
    unknown: await t({ url: '/functions/v1/nosuch', method: 'GET' }),
    rest: await t({ url: '/rest/v1/', method: 'GET' }),
    trace: await t({ url: '/functions/v1/hello', method: 'TRACE' }),
    big: await t({ url: '/functions/v1/open', method: 'POST', body: 'a'.repeat(65537) }),
  }
})()`

// dashFnSends clicks the sheet's Send Request, each after the last one's answer, until the sheet
// shows the tester's allowance refused, and returns the number of Sends, the time they took and
// what the sheet shows (the refusal titled as the dashboard's).
const dashFnSends = `(async () => {
  const send = () => [...document.querySelectorAll('button')].find((b) => b.innerText.trim() === 'Send Request')
  const pause = (ms) => new Promise((r) => setTimeout(r, ms))
  const t0 = performance.now()
  let n = 0
  while (n < 60 && !document.body.innerText.includes('Too many tests')) {
    send().click()
    n++
    for (let i = 0; i < 100 && !send().disabled; i++) await pause(5)
    while (send().disabled) await pause(5)
  }
  const text = document.body.innerText
  return { sends: n, ms: Math.round(performance.now() - t0), allowance: text.includes('Too many tests: 20 at once'),
    status: text.includes('Not sent') && !text.includes('Function responded') }
})()`

// dashFnSettingsPage reads a function's settings page: the cURL snippet as the page shows it, whether
// the navigation has Edge Functions and Realtime, and the page's text (for the delete command).
const dashFnSettingsPage = `({ curl: [...document.querySelectorAll('pre, code')].map((e) => e.innerText).find((t) => t.trim().startsWith('curl ')) || '',
  nav: [!!document.querySelector('a[href$="/functions"]'), !!document.querySelector('a[href$="/realtime/inspector"]')],
  del: document.body.innerText })`

// dashFnRunCopiedCurl sends the request a copy of the page's cURL snippet makes, with the project's
// anon key put where the snippet names it: its method, address, headers and body, through the
// gateway. The snippet's own headers are enough (200). The project's key opens a function from
// either of the snippet's two lines, so the control takes both away: the gateway then refuses.
func dashFnRunCopiedCurl(t *testing.T, S Project, curl string) {
	t.Helper()
	m := regexp.MustCompile(`^curl -L -X (\w+) '([^']+)'`).FindStringSubmatch(strings.TrimSpace(curl))
	if m == nil {
		t.Fatalf("no cURL snippet on the page: %q", curl)
	}
	u, err := url.Parse(m[2])
	if err != nil || u.Host != S.Ref+".sp.test" {
		t.Fatalf("the snippet's address %q: %v", m[2], err)
	}
	h := http.Header{}
	for _, hm := range regexp.MustCompile(`-H '([^:']+): ([^']*)'`).FindAllStringSubmatch(curl, -1) {
		h.Set(hm[1], strings.ReplaceAll(hm[2], "SUPABASE_ANON_KEY", S.AnonKey))
	}
	var body []byte
	if bm := regexp.MustCompile(`--data '([^']*)'`).FindStringSubmatch(curl); bm != nil {
		body = []byte(bm[1])
	}
	if h.Get("apikey") == "" {
		t.Errorf("the cURL snippet has no apikey line: %q", curl)
	}
	resp := gatewayDo(t, S, m[1], u.RequestURI(), h, body)
	if resp.StatusCode != 200 {
		t.Errorf("the copied cURL: %s, want 200", describe(resp))
	}
	h.Del("apikey")
	h.Del("Authorization")
	if resp := gatewayDo(t, S, m[1], u.RequestURI(), h, body); resp.StatusCode != 401 {
		t.Errorf("control: without its key lines: %d, want 401", resp.StatusCode)
	}
}

type dashFnCase struct {
	Route  int             `json:"route"`
	Status int             `json:"status"`
	V      json.RawMessage `json:"v"`
	Error  string          `json:"error"`
	Token  bool            `json:"token"`
	Cookie bool            `json:"cookie"`
}

// dashFnMemberRemove removes a member of S and waits until the function
// runtime takes the service_role key in force: a removal that rotates the
// key may leave the runtime's key file to the daemon's next round
// (rotation.functions "owed"), and a test sent meanwhile is refused 401.
func dashFnMemberRemove(t *testing.T, S Project, sub string) {
	t.Helper()
	cli(t, "member", "remove", S.Ref, "--subject", sub)
	key := serviceKey(t, S.Ref)
	h := map[string]string{"apikey": key, "Authorization": bearer(key)}
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(2 * time.Second) {
		code, body := fnCall(t, S, "/functions/v1/hello?t=hdrs", h)
		if code == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the service_role key in force is not taken by the functions within 2 minutes of removing %s: %d %s", sub, code, brief(body))
		}
	}
}

func TestDash26_FunctionsPages_Browser(t *testing.T) {
	needSvcNode(t)
	S := scratchServed(t)
	serviceOp(t, S.Ref, "enable")
	t.Cleanup(func() { cli(t, "service", "disable", S.Ref, "functions") })
	bundle := fnBuildBundle(t)
	cliOK(t, "functions", "deploy", S.Ref, "hello", "--bundle", bundle)
	cliOK(t, "functions", "deploy", S.Ref, "open", "--bundle", bundle, "--no-verify-jwt")
	cliOK(t, "functions", "env", "set", S.Ref, "MY_VAR="+dashFnSecret)
	studio := needDash(t)
	origin := "https://" + S.Ref + "." + studio
	hosts := map[string]bool{S.Ref + "." + studio: true}
	fns := origin + "/project/" + S.Ref + "/functions"
	since := time.Now()

	for _, engine := range dashEngines {
		t.Run(engine+"/developer", func(t *testing.T) {
			sub := "reach-fn-" + engine
			dashMemberLive(t, S.Ref, sub, dashcfg.RoleDeveloper)
			t.Cleanup(func() { dashFnMemberRemove(t, S, sub) })
			text := func(s string) string { return "document.body.innerText.includes(" + jsString(s) + ")" }
			v := dashDoorRun(t, engine, sub, hosts, []map[string]any{
				// 0-2 the list
				{"op": "goto", "url": fns},
				{"op": "wait", "url": fns, "text": "hello"},
				{"op": "eval", "expr": "[" + text("open") + ", " + text(dashFnGuard) + ", " + text("Deploy a new function") + "]"},
				// 3-5 the secrets' names, never a value
				{"op": "goto", "url": fns + "/secrets"},
				{"op": "wait", "url": fns + "/secrets", "text": "MY_VAR"},
				{"op": "eval", "expr": "[" + text(dashFnSecret) + ", " + text("SUPABASE_URL") + ", " + text("SUPABASE_DB_URL") + "]"},
				// 6-8 a function's settings: no Code tab, no Download, no Delete
				{"op": "goto", "url": fns + "/hello"},
				{"op": "wait", "contains": "/functions/hello/details", "text": "Verify JWT"},
				{"op": "eval", "expr": "[[...document.querySelectorAll('a')].some((a) => a.pathname.endsWith('/code')), " +
					"[...document.querySelectorAll('button')].some((b) => /^(Download|Delete edge function)$/.test(b.innerText.trim()))]"},
				// 9-12 the tester from its sheet, with the page's defaults
				{"op": "click", "selector": `button:has-text("Test")`},
				{"op": "wait", "url": fns + "/hello/details", "text": "Send Request"},
				{"op": "click", "selector": `button:has-text("Send Request")`},
				{"op": "wait", "url": fns + "/hello/details", "text": `"ok": true`},
				// 13 the tester's route, case by case
				{"op": "eval", "expr": dashFnTester},
				// 14-19 the pages that are not served show the notice
				{"op": "goto", "url": fns + "/hello/code"},
				{"op": "wait", "url": fns + "/hello/code", "text": dashFnGuard},
				{"op": "goto", "url": fns + "/new"},
				{"op": "wait", "url": fns + "/new", "text": dashFnGuard},
				{"op": "goto", "url": fns + "/hello/logs"},
				{"op": "wait", "url": fns + "/hello/logs", "text": dashFnGuard},
				// 20 what the origin keeps
				{"op": "eval", "expr": dashStorageDump},
				// 21-24 a function's settings: the cURL snippet as copied, the navigation, the delete command
				// (the page's sections render one after the other: wait for the last of them)
				{"op": "goto", "url": fns + "/hello"},
				{"op": "wait", "contains": "/functions/hello/details", "text": "supapace functions delete " + S.Ref + " hello"},
				{"op": "wait", "contains": "/functions/hello/details", "text": "curl -L -X"},
				{"op": "eval", "expr": dashFnSettingsPage},
				// 25-28 the pages that are not served name the command that does their work
				{"op": "goto", "url": fns + "/hello/code"},
				{"op": "wait", "url": fns + "/hello/code", "text": "supapace functions deploy " + S.Ref + " hello --bundle <file>"},
				{"op": "goto", "url": fns + "/hello/logs"},
				{"op": "wait", "url": fns + "/hello/logs", "text": "supapace project logs " + S.Ref + " --container functions"},
			})
			if got := string(v[2]); got != "[true,false,false]" {
				t.Errorf("the list: [open listed, guard notice, deploy offered] = %s, want [true,false,false]", got)
			}
			if got := string(v[5]); got != "[false,true,false]" {
				t.Errorf("the secrets page: [the value shown, SUPABASE_URL, SUPABASE_DB_URL] = %s, want [false,true,false]", got)
			}
			if got := string(v[8]); got != "[false,false]" {
				t.Errorf("a function's settings: [a Code link, Download or Delete] = %s, want [false,false]", got)
			}
			var c map[string]dashFnCase
			if err := json.Unmarshal(v[13], &c); err != nil {
				t.Fatalf("the tester's cases: %v: %s", err, v[13])
			}
			t.Logf("FACT %s: the tester's cases: %s", engine, v[13])
			for name, k := range c {
				if k.Token || k.Cookie {
					t.Errorf("%s: the route's answer holds a token (%v) or a Set-Cookie (%v)", name, k.Token, k.Cookie)
				}
			}
			var seen []string
			json.Unmarshal(c["hdrs"].V, &seen)
			if h := c["hdrs"]; h.Route != 200 || h.Status != 200 || !hasAll(seen, "authorization", "apikey", "x-reach") {
				t.Errorf("the headers a function gets: %+v, want 200/200 with authorization, apikey and x-reach", h)
			}
			for _, name := range []string{"keyed", "otherHost"} {
				if k := c[name]; k.Route != 200 || k.Status != 200 || string(k.V) != `"first"` {
					t.Errorf("%s: %+v, want 200/200 and the function's answer", name, k)
				}
			}
			for name, want := range map[string]int{"auth": 400, "apikey": 400, "unknown": 404, "rest": 400, "trace": 400, "big": 400} {
				if k := c[name]; k.Route != want || k.Error == "" {
					t.Errorf("%s: %+v, want %d with a message", name, k, want)
				}
			}
			var dump struct{ Local, Session []string }
			if json.Unmarshal(v[20], &dump) != nil || len(dump.Local)+len(dump.Session) > 0 {
				t.Errorf("a token-like value is kept in the browser's storage: %s", v[20])
			}
			var page struct {
				Curl string
				Nav  []bool
				Del  string `json:"del"`
			}
			if err := json.Unmarshal(v[24], &page); err != nil {
				t.Fatalf("the settings page: %v: %s", err, v[24])
			}
			// Edge Functions is on and Realtime off: the one in the navigation, the other not
			if fmt.Sprint(page.Nav) != "[true false]" {
				t.Errorf("the navigation: [Edge Functions, Realtime] = %v, want [true false]", page.Nav)
			}
			if want := "supapace functions delete " + S.Ref + " hello"; !strings.Contains(page.Del, want) {
				t.Errorf("the settings page does not name %q", want)
			}
			dashFnRunCopiedCurl(t, S, page.Curl)
		})

		t.Run(engine+"/read_only", func(t *testing.T) {
			sub := "reach-fn-ro-" + engine
			dashMemberLive(t, S.Ref, sub, dashcfg.RoleReadOnly)
			t.Cleanup(func() { dashFnMemberRemove(t, S, sub) })
			v := dashDoorRun(t, engine, sub, hosts, []map[string]any{
				{"op": "goto", "url": fns},
				{"op": "wait", "url": fns, "text": "hello"},
				{"op": "goto", "url": fns + "/hello"},
				{"op": "wait", "contains": "/functions/hello/details", "text": "Verify JWT"},
				{"op": "eval", "expr": "[[...document.querySelectorAll('button')].some((b) => b.innerText.trim() === 'Test'), document.body.innerText.includes('testing needs the developer or owner role'), !!document.querySelector('a[href$=\"/functions\"]'), !!document.querySelector('a[href$=\"/realtime/inspector\"]')]"},
				// the route refuses the role, whatever the page shows
				{"op": "eval", "expr": "fetch('/api/edge-functions/test', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({url: '/functions/v1/open?t=mark', method: 'GET'})}).then(async (r) => [r.status, (await r.json()).code])"},
			})
			// no Test, and why; Edge Functions in the navigation (Realtime is off)
			if string(v[4]) != "[false,true,true,false]" {
				t.Errorf("a read-only member's function page: [Test, why not, Edge Functions, Realtime] = %s, want [false,true,true,false]", v[4])
			}
			if string(v[5]) != `[403,"read_only"]` {
				t.Errorf("a read-only member's call of the tester: %s, want [403,\"read_only\"]", v[5])
			}
		})
	}

	// the command menu as an owner: of the functions, "Create…" offers only a new secret, which opens
	// the secrets page; a typed ?create=cli opens no dialog of upstream's command line
	t.Run("owner/command_menu", func(t *testing.T) {
		engine, sub := dashEngines[0], "reach-fn-menu"
		dashMemberLive(t, S.Ref, sub, dashcfg.RoleOwner)
		t.Cleanup(func() { dashFnMemberRemove(t, S, sub) })
		open := `document.dispatchEvent(new KeyboardEvent('keydown', {key: 'k', ctrlKey: true, bubbles: true}))`
		v := dashDoorRun(t, engine, sub, hosts, []map[string]any{
			{"op": "goto", "url": fns},
			{"op": "wait", "url": fns, "text": "hello"},
			{"op": "eval", "expr": open},
			{"op": "click", "selector": `[cmdk-item]:has-text("Create...")`},
			{"op": "wait", "url": fns, "text": "Create Edge Function Secret"},
			// 5
			{"op": "eval", "expr": "['Create Edge Function via Editor', 'Create Edge Function via CLI', 'Create Edge Function via AI'].map((t) => document.body.innerText.includes(t))"},
			{"op": "click", "selector": `[cmdk-item]:has-text("Create Edge Function Secret")`},
			{"op": "wait", "url": fns + "/secrets", "text": "MY_VAR"},
			{"op": "goto", "url": fns + "?create=cli"},
			{"op": "wait", "contains": "/functions?create=cli", "text": "hello"},
			{"op": "pause", "ms": 3000},
			// 11
			{"op": "eval", "expr": "[!!document.querySelector('[role=dialog]'), document.body.innerText.includes('supabase functions new')]"},
		})
		if got := string(v[5]); got != "[false,false,false]" {
			t.Errorf("the menu's Create…: [via Editor, via CLI, via AI] = %s, want none", got)
		}
		if got := string(v[11]); got != "[false,false]" {
			t.Errorf("?create=cli: [a dialog, upstream's command] = %s, want [false,false]", got)
		}
	})

	// quick Sends from the sheet by one developer: twenty at once, then one a second; the one
	// refused is shown in the sheet with its status; another developer of the project is served
	allowance := 0
	t.Run("allowance", func(t *testing.T) {
		engine, sub := dashEngines[0], "reach-fn-al"
		dashMemberLive(t, S.Ref, sub, dashcfg.RoleDeveloper)
		t.Cleanup(func() { dashFnMemberRemove(t, S, sub) })
		v := dashDoorRun(t, engine, sub, hosts, []map[string]any{
			{"op": "goto", "url": fns + "/hello"},
			{"op": "wait", "contains": "/functions/hello/details", "text": "Verify JWT"},
			{"op": "click", "selector": `button:has-text("Test")`},
			{"op": "wait", "url": fns + "/hello/details", "text": "Send Request"},
			{"op": "eval", "expr": dashFnSends},
		})
		var r struct {
			Sends, Ms         int
			Allowance, Status bool
		}
		if err := json.Unmarshal(v[4], &r); err != nil {
			t.Fatalf("the Sends: %v: %s", err, v[4])
		}
		t.Logf("FACT: %s", v[4])
		allowance = r.Sends - 1
		// twenty at once, and at most one more for each second the Sends took
		if served := r.Sends - 1; served < 20 || served > 20+r.Ms/1000+1 || !r.Allowance || !r.Status {
			t.Errorf("Sends until refused: %+v, want 20 served (plus one a second) then the allowance shown as not sent", r)
		}
		other := "reach-fn-al2"
		dashMemberLive(t, S.Ref, other, dashcfg.RoleDeveloper)
		t.Cleanup(func() { dashFnMemberRemove(t, S, other) })
		body, _ := json.Marshal(map[string]any{"url": "/functions/v1/hello?t=mark", "method": "GET"})
		res, err := dashFnClient(t, S.Ref, signIn(t, S.Ref, other)).Post(origin+"/api/edge-functions/test", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("another developer's test: %v", err)
		}
		var a struct{ Status int }
		json.NewDecoder(res.Body).Decode(&a)
		res.Body.Close()
		if res.StatusCode != 200 || a.Status != 200 {
			t.Errorf("another developer's test: %d/%d, want 200/200", res.StatusCode, a.Status)
		}
	})

	t.Run("record", func(t *testing.T) {
		tests, results := dashFnTests(t, S.Ref)
		want := map[string]int{"reach-fn-al": allowance, "reach-fn-al2": 1}
		for _, engine := range dashEngines {
			// the sheet's call and the route's three served cases; a read-only member's none
			want["reach-fn-"+engine], want["reach-fn-ro-"+engine] = 4, 0
		}
		for sub, n := range want {
			// one record before each call that was sent, one after it with the function's status
			if tests[sub] != n || results[sub]["200"] != n || len(results[sub]) > min(n, 1) {
				t.Errorf("%s on the record: %d function_test, function_result by status %v; want %d of each, status 200",
					sub, tests[sub], results[sub], n)
			}
		}
	})

	// 66 calls at once, six from each of eleven members (a member is issued six tokens at once):
	// what is served and what is refused, by whom
	t.Run("at_once", func(t *testing.T) {
		const members, each = 11, 6
		clients := make([]*http.Client, members)
		for i := range clients {
			sub := fmt.Sprintf("reach-fn-cc-%d", i)
			dashMemberLive(t, S.Ref, sub, dashcfg.RoleDeveloper)
			t.Cleanup(func() { dashFnMemberRemove(t, S, sub) })
			clients[i] = dashFnClient(t, S.Ref, signIn(t, S.Ref, sub))
		}
		body, _ := json.Marshal(map[string]any{"url": "/functions/v1/open?t=sleep&ms=3000", "method": "GET"})
		var mu sync.Mutex
		outcomes := map[string]int{}
		var wg sync.WaitGroup
		start := time.Now()
		for i := 0; i < members*each; i++ {
			wg.Add(1)
			go func(c *http.Client) {
				defer wg.Done()
				out := "error"
				if r, err := c.Post(origin+"/api/edge-functions/test", "application/json", bytes.NewReader(body)); err == nil {
					var a struct {
						Status int `json:"status"`
						Code   string
						Error  struct{ Message string }
					}
					json.NewDecoder(r.Body).Decode(&a)
					r.Body.Close()
					out = fmt.Sprintf("%d/%d %s%s", r.StatusCode, a.Status, a.Code, a.Error.Message)
				} else {
					out = errText(err)
				}
				mu.Lock()
				outcomes[out]++
				mu.Unlock()
			}(clients[i%members])
		}
		wg.Wait()
		keys := make([]string, 0, len(outcomes))
		for k := range outcomes {
			keys = append(keys, fmt.Sprintf("%dx %s", outcomes[k], k))
		}
		sort.Strings(keys)
		t.Logf("FACT: %d tester calls at once in %v: %s", members*each, time.Since(start).Round(time.Millisecond), strings.Join(keys, "; "))
		tests, results := dashFnTests(t, S.Ref)
		audited, answered := 0, 0
		for i := 0; i < members; i++ {
			sub := fmt.Sprintf("reach-fn-cc-%d", i)
			audited += tests[sub]
			answered += results[sub]["200"]
		}
		t.Logf("FACT: %d of them on the record, %d with the function's 200; results by member %v", audited, answered, results)
		if audited < outcomes["200/200 "] || answered != outcomes["200/200 "] {
			t.Errorf("%d calls served, %d on the record before, %d after with 200", outcomes["200/200 "], audited, answered)
		}
		if outcomes["200/200 "] == 0 {
			t.Errorf("no call was served")
		}
		for k := range outcomes {
			if !strings.HasPrefix(k, "200/200 ") && !strings.HasPrefix(k, "429/") && !strings.HasPrefix(k, "200/429 ") {
				t.Errorf("an outcome that is neither served nor refused for a limit: %q", k)
			}
		}
	})

	// one developer's four slow tests hold the person's running tests: the fifth Send is refused
	// in the sheet at once, another developer is served meanwhile, and the four end served
	t.Run("running", func(t *testing.T) {
		busy, other := "reach-fn-busy", "reach-fn-busy2"
		for _, sub := range []string{busy, other} {
			dashMemberLive(t, S.Ref, sub, dashcfg.RoleDeveloper)
			t.Cleanup(func() { dashFnMemberRemove(t, S, sub) })
		}
		post := func(c *http.Client, url string) string {
			body, _ := json.Marshal(map[string]any{"url": url, "method": "GET"})
			r, err := c.Post(origin+"/api/edge-functions/test", "application/json", bytes.NewReader(body))
			if err != nil {
				return errText(err)
			}
			defer r.Body.Close()
			var a struct {
				Status int
				Code   string
				Error  struct{ Message string }
			}
			json.NewDecoder(r.Body).Decode(&a)
			return fmt.Sprintf("%d/%d %s", r.StatusCode, a.Status, a.Error.Message)
		}
		const hold = 25 * time.Second // a function's response must begin within 30 s
		busyClient := dashFnClient(t, S.Ref, signIn(t, S.Ref, busy))
		held := make(chan string, 4)
		start := time.Now()
		for range 4 {
			go func() { held <- post(busyClient, fmt.Sprintf("/functions/v1/open?t=sleep&ms=%d", hold.Milliseconds())) }()
		}
		time.Sleep(2 * time.Second) // the four are in the function by now
		v := dashDoorRun(t, dashEngines[0], busy, hosts, []map[string]any{
			{"op": "goto", "url": fns + "/hello"},
			{"op": "wait", "contains": "/functions/hello/details", "text": "Verify JWT"},
			{"op": "click", "selector": `button:has-text("Test")`},
			{"op": "wait", "url": fns + "/hello/details", "text": "Send Request"},
			{"op": "click", "selector": `button:has-text("Send Request")`},
			{"op": "wait", "url": fns + "/hello/details", "text": "Too many tests running"},
			{"op": "eval", "expr": "[document.body.innerText.includes('Not sent'), document.body.innerText.includes('Function responded')]"},
		})
		// the dashboard's own refusal, never titled as the function's answer
		if string(v[6]) != "[true,false]" {
			t.Errorf("the sheet's title of the refusal: [Not sent, Function responded] = %s, want [true,false]", v[6])
		}
		served := post(dashFnClient(t, S.Ref, signIn(t, S.Ref, other)), "/functions/v1/hello?t=mark")
		again := post(busyClient, "/functions/v1/hello?t=mark")
		meanwhile := time.Since(start)
		t.Logf("FACT: while %s's four were held (%v in): another developer %q, a fifth of %s %q",
			busy, meanwhile.Round(time.Millisecond), served, busy, again)
		if meanwhile >= hold {
			t.Fatalf("the four were no longer held: %v", meanwhile)
		}
		if served != "200/200 " {
			t.Errorf("another developer's test while the four ran: %q, want 200/200", served)
		}
		if !strings.HasPrefix(again, "429/429 Too many tests running: you have 4 running, 4 per person.") {
			t.Errorf("the person's fifth: %q, want 429 tests_busy", again)
		}
		for range 4 {
			if out := <-held; out != "200/200 " {
				t.Errorf("a held test: %q, want 200/200", out)
			}
		}
		tests, results := dashFnTests(t, S.Ref)
		if tests[busy] != 4 || results[busy]["200"] != 4 || len(results[busy]) != 1 || tests[other] != 1 {
			t.Errorf("on the record: %s %d before, %v after; %s %d; want 4, 4 x 200, 1", busy, tests[busy], results[busy], other, tests[other])
		}
	})

	// no token in the logs of the gateway, Studio or the functions' runtime since the test began
	for _, c := range append([]string{"sp-gateway", "sp-studio"}, runtimesOf(t, S.Ref)...) {
		out, _ := exec.Command("docker", "logs", "--since", since.UTC().Format(time.RFC3339), c).CombinedOutput()
		if strings.Contains(string(out), "eyJ") {
			t.Errorf("the log of %s holds a JWT", c)
		}
		if strings.Contains(string(out), dashFnSecret) {
			t.Errorf("the log of %s holds a secret's value", c)
		}
	}
}

// dashFnClient is a client of ref's origin with session that keeps one HTTP/2 connection, so
// that many requests at once are one source's streams, not one connection each.
func dashFnClient(t testing.TB, ref string, session *http.Cookie) *http.Client {
	e := gatewayAt(t)
	origin := "https://" + ref + "." + needDash(t)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true,
		MaxConnsPerHost: 1, TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer(netip.Addr{}).DialContext(ctx, network, e.addr.String())
		}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Timeout: 2 * time.Minute, Transport: dashFetch{tr, origin, []*http.Cookie{session}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// dashFnTests is the number of the tester's records on ref's record, by member: those before a
// call, and those after it by the status they name.
func dashFnTests(t *testing.T, ref string) (tests map[string]int, results map[string]map[string]int) {
	t.Helper()
	var a struct {
		Records []struct{ Sub, Kind, Status string }
	}
	decode(t, "project audit", auditRecords(t, ref, 1000), &a)
	tests, results = map[string]int{}, map[string]map[string]int{}
	for _, r := range a.Records {
		switch r.Kind {
		case "function_test":
			tests[r.Sub]++
		case "function_result":
			if results[r.Sub] == nil {
				results[r.Sub] = map[string]int{}
			}
			results[r.Sub][r.Status]++
		}
	}
	return tests, results
}

func hasAll(have []string, want ...string) bool {
	for _, w := range want {
		found := false
		for _, h := range have {
			found = found || strings.EqualFold(h, w)
		}
		if !found {
			return false
		}
	}
	return true
}

func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
