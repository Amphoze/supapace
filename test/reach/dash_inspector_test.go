//go:build reach && dash

package reach

// The Realtime inspector in three engines, over the gateway's door: a member
// joins a channel and sees the broadcast it sends; the socket ends, and the
// page says so instead of reconnecting, after a log-out in another tab and
// after the member is removed; a read-only member gets the notice, not the
// page. The token is in no browser storage and in no log.

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

const (
	dashInspectorStopped = "Listening stopped"
	dashInspectorSession = "your session has ended or your access to this project has changed"
	dashInspectorRO      = "Read-only access: Realtime is not available to you"
)

// dashInspectorWatch counts the page's sockets from then on (window.__ws, window.__wslog) and the
// channel joins the server answered (window.__joins); while window.__holdJoin is set, a join's
// answer is kept from the page, so that its channel stays unjoined.
const dashInspectorWatch = `window.__ws = 0; window.__joins = 0; { const W = window.WebSocket; window.WebSocket = class extends W { constructor(...a) { super(...a); window.__ws++; const n = window.__ws; window.__wslog = (window.__wslog || []).concat('open ' + n); this.addEventListener('close', (e) => (window.__wslog = window.__wslog.concat('close ' + n + ' ' + e.code))); this.addEventListener('message', (e) => { const d = String(e.data); if (!d.includes('"phx_reply"') || !d.includes('"realtime:') || !d.includes('"status":"ok"')) return; if (window.__holdJoin) { e.stopImmediatePropagation(); return } window.__joins++ }) } } }; true`

// dashInspectorListen joins channel on the open inspector page and waits for the server's answer
// to the n-th join.
func dashInspectorListen(page, channel string, n int) []map[string]any {
	return []map[string]any{
		{"op": "click", "selector": `button:has-text("Join a channel")`},
		{"op": "fill", "selector": `input[placeholder="Enter a channel name"]`, "value": channel},
		{"op": "click", "selector": "text=Listen to channel"},
		{"op": "wait", "url": page, "text": "Stop listening", "until": "window.__joins >= " + strconv.Itoa(n)},
	}
}

// dashInspectorBroadcast sends the modal's default message ("Hello World").
var dashInspectorBroadcast = []map[string]any{
	{"op": "click", "selector": `button:has-text("Broadcast a message") >> nth=0`},
	{"op": "click", "selector": `button:has-text("Confirm")`},
}

// dashInspectorJoin opens the inspector of ref at origin, watches its sockets, joins channel and
// broadcasts the modal's default message, which the page shows.
func dashInspectorJoin(origin, ref, channel string) []map[string]any {
	page := origin + "/project/" + ref + "/realtime/inspector"
	steps := []map[string]any{
		{"op": "goto", "url": page},
		{"op": "wait", "url": page, "text": "Join a channel"},
		{"op": "eval", "expr": dashInspectorWatch},
	}
	steps = append(steps, dashInspectorListen(page, channel, 1)...)
	steps = append(steps, dashInspectorBroadcast...)
	return append(steps, map[string]any{"op": "wait", "url": page, "text": "Hello World"})
}

// dashInspectorState: [stopped notice in the page, the session text in it, signed-out or no-access
// state shown, sockets the page opened since the join]. The notice is read from the page's text
// content: the signed-out state hides the page it covers.
const dashInspectorState = "[document.body.textContent.includes(" + `"` + dashInspectorStopped + `"` + "), " +
	"document.body.textContent.includes(" + `"` + dashInspectorSession + `"` + "), " +
	"document.getElementById('supapace-signed-out') !== null, window.__ws]"

// dashStorageDump lists what the page's origin keeps: every localStorage and sessionStorage entry
// whose key or value holds a JWT's first bytes, and the IndexedDB databases' names.
const dashStorageDump = `(async () => {
  const hit = (s) => Object.keys(s).filter((k) => (k + String(s.getItem(k))).includes('eyJ'))
  const dbs = indexedDB.databases ? (await indexedDB.databases()).map((d) => d.name) : ['(not listed)']
  return { local: hit(localStorage), session: hit(sessionStorage), localKeys: Object.keys(localStorage).length, sessionKeys: Object.keys(sessionStorage).length, idb: dbs }
})()`

func TestDash25_RealtimeInspector_Browser(t *testing.T) {
	needSvcNode(t)
	S := scratchServed(t)
	realtimeOn(t, S)
	studio := needDash(t)
	origin := "https://" + S.Ref + "." + studio
	hosts := map[string]bool{S.Ref + "." + studio: true}
	since := time.Now()

	for _, engine := range dashEngines {
		t.Run(engine+"/log_out_in_another_tab", func(t *testing.T) {
			sub := "reach-inspector-" + engine
			dashMemberLive(t, S.Ref, sub, dashcfg.RoleDeveloper)
			steps := dashInspectorJoin(origin, S.Ref, "reach-"+engine)
			joined := len(steps)
			steps = append(steps,
				map[string]any{"op": "eval", "expr": dashInspectorState},
				map[string]any{"op": "eval", "expr": dashStorageDump},
				map[string]any{"op": "newTab"},
				map[string]any{"op": "goto", "tab": 1, "url": origin + "/project/" + S.Ref},
				map[string]any{"op": "wait", "tab": 1, "url": origin + "/project/" + S.Ref},
				map[string]any{"op": "pause", "ms": 2000},
				map[string]any{"op": "click", "tab": 1, "selector": `header button:has(.sr-only:text-is("Account"))`},
				map[string]any{"op": "click", "tab": 1, "selector": "text=Log out"},
				map[string]any{"op": "wait", "tab": 1, "contains": "/-/auth/signed-out"},
				// the door is judged again every 15 s
				map[string]any{"op": "pause", "ms": 20000},
				map[string]any{"op": "eval", "expr": dashInspectorState},
				// nothing more follows: no socket is opened again
				map[string]any{"op": "pause", "ms": 15000},
				map[string]any{"op": "eval", "expr": dashInspectorState},
				map[string]any{"op": "eval", "expr": "window.__wslog"},
			)
			v := dashDoorRun(t, engine, sub, hosts, steps)
			t.Logf("FACT %s: the page's sockets: %s", engine, v[len(v)-1])
			v = v[:len(v)-1]
			if string(v[joined]) != "[false,false,false,1]" {
				t.Fatalf("control: after the join and a broadcast, [stopped, session text, signed-out, sockets] = %s, want [false,false,false,1]", v[joined])
			}
			var dump struct {
				Local, Session []string
				LocalKeys      int `json:"localKeys"`
				SessionKeys    int `json:"sessionKeys"`
				IDB            []string
			}
			if err := json.Unmarshal(v[joined+1], &dump); err != nil {
				t.Fatalf("the storage dump: %v: %s", err, v[joined+1])
			}
			t.Logf("FACT %s: storage while listening: localStorage %d keys, sessionStorage %d keys, IndexedDB %v; entries holding a JWT: %v %v",
				engine, dump.LocalKeys, dump.SessionKeys, dump.IDB, dump.Local, dump.Session)
			if len(dump.Local)+len(dump.Session) > 0 {
				t.Errorf("a token-like value is kept in the browser's storage: local %v, session %v", dump.Local, dump.Session)
			}
			after, later := v[len(v)-3], v[len(v)-1]
			if string(after) != "[true,true,true,1]" {
				t.Errorf("20 s after a log-out in another tab: [stopped, session text, signed-out, sockets] = %s, want [true,true,true,1]", after)
			}
			if string(later) != string(after) {
				t.Errorf("15 s later the page changed (a reconnect?): %s, then %s", after, later)
			}
		})

		t.Run(engine+"/member_removed", func(t *testing.T) {
			sub := "reach-inspector-removed-" + engine
			dashMemberLive(t, S.Ref, sub, dashcfg.RoleDeveloper)
			// the test removes the member; this is for a run that stopped before
			t.Cleanup(func() { exec.Command(cliBin, "member", "remove", S.Ref, "--subject", sub).Run() })
			// removed once the page's socket is open (the gateway's door line), while the page waits
			removed := make(chan string, 1)
			go func() {
				deadline := time.Now().Add(150 * time.Second)
				for time.Now().Before(deadline) {
					out, _ := exec.Command("docker", "logs", "--since", since.UTC().Format(time.RFC3339), "sp-gateway").CombinedOutput()
					for _, l := range strings.Split(string(out), "\n") {
						if strings.Contains(l, `"sub":"`+sub+`"`) && strings.Contains(l, `"door":"realtime","event":"open"`) {
							out, err := exec.Command(cliBin, "member", "remove", S.Ref, "--subject", sub).CombinedOutput()
							removed <- fmt.Sprintf("%v %s", err, brief(string(out)))
							return
						}
					}
					time.Sleep(time.Second)
				}
				removed <- "never opened"
			}()
			steps := append(dashInspectorJoin(origin, S.Ref, "reach-rm-"+engine),
				map[string]any{"op": "pause", "ms": 30000},
				map[string]any{"op": "eval", "expr": dashInspectorState},
				map[string]any{"op": "eval", "expr": "document.body.innerText.includes('You no longer have access to this project')"},
			)
			v := dashDoorRun(t, engine, sub, hosts, steps)
			if r := <-removed; !strings.HasPrefix(r, "<nil> ") {
				t.Fatalf("member remove: %s", r)
			}
			if got := string(v[len(v)-2]); got != "[true,true,true,1]" {
				t.Errorf("after the removal: [stopped, session text, no-access state, sockets] = %s, want [true,true,true,1]", got)
			}
			if string(v[len(v)-1]) != "true" {
				t.Errorf("the page does not say the member no longer has access")
			}
		})

		t.Run(engine+"/renewal", func(t *testing.T) {
			// past the token's 300 s: the page renews it before it ends, and the socket goes on
			sub := "reach-inspector-renew-" + engine
			dashMemberLive(t, S.Ref, sub, dashcfg.RoleDeveloper)
			t.Cleanup(func() { cli(t, "member", "remove", S.Ref, "--subject", sub) })
			start := time.Now()
			steps := append(dashInspectorJoin(origin, S.Ref, "reach-renew-"+engine),
				map[string]any{"op": "pause", "ms": 340000},
				map[string]any{"op": "eval", "expr": dashInspectorState},
				dashInspectorBroadcast[0], dashInspectorBroadcast[1],
				map[string]any{"op": "wait", "url": origin + "/project/" + S.Ref + "/realtime/inspector",
					"until": "document.body.innerText.split('Hello World').length - 1 >= 2"},
				map[string]any{"op": "eval", "expr": "document.body.innerText.split('Hello World').length - 1"},
			)
			v := dashDoorRun(t, engine, sub, hosts, steps)
			if got := string(v[len(v)-5]); got != "[false,false,false,1]" {
				t.Errorf("340 s after the join: [stopped, session text, signed-out, sockets] = %s, want [false,false,false,1]", got)
			}
			if n, _ := strconv.Atoi(string(v[len(v)-1])); n < 2 {
				t.Errorf("a broadcast after 340 s is not received on the same socket: %d messages shown", n)
			}
			out, _ := exec.Command("docker", "logs", "--since", start.UTC().Format(time.RFC3339), "sp-gateway").CombinedOutput()
			asked := 0
			for _, l := range strings.Split(string(out), "\n") {
				if strings.Contains(l, `"sub":"`+sub+`"`) && strings.Contains(l, `api-keys/temporary","status":200`) {
					asked++
				}
			}
			t.Logf("FACT %s: tokens issued to the page in %v: %d", engine, time.Since(start).Round(time.Second), asked)
			if asked < 2 {
				t.Errorf("the token was not renewed: %d issued", asked)
			}
		})

		t.Run(engine+"/per_source_cap", func(t *testing.T) {
			// the gateway relays at most half its 64 connections per source as sockets: one page
			// opening 40 has 32 open, the rest refused, and its requests still served
			sub := "reach-inspector-cap-" + engine
			dashMemberLive(t, S.Ref, sub, dashcfg.RoleDeveloper)
			t.Cleanup(func() { cli(t, "member", "remove", S.Ref, "--subject", sub) })
			page := origin + "/project/" + S.Ref + "/realtime/inspector"
			v := dashDoorRun(t, engine, sub, hosts, []map[string]any{
				{"op": "goto", "url": page},
				{"op": "wait", "url": page, "text": "Join a channel"},
				{"op": "eval", "expr": `(async () => {
  const k = (await (await fetch('/api/platform/projects/` + S.Ref + `/api-keys/temporary', { method: 'POST' })).json()).api_key
  const ws = []
  for (let i = 0; i < 40; i++) ws.push(new WebSocket('wss://' + location.host + '/realtime/v1/websocket?vsn=1.0.0&apikey=' + encodeURIComponent(k)))
  await new Promise((ok) => setTimeout(ok, 8000))
  const open = ws.filter((w) => w.readyState === 1).length
  const served = (await fetch('/api/platform/profile')).status
  ws.forEach((w) => w.close())
  await new Promise((ok) => setTimeout(ok, 3000))
  return [open, ws.length - open, served]
})()`},
			})
			t.Logf("FACT %s: 40 sockets from one page: [open, refused, a request meanwhile] = %s", engine, v[2])
			if string(v[2]) != "[32,8,200]" {
				t.Errorf("40 sockets from one source: %s, want [32,8,200]", v[2])
			}
		})

		t.Run(engine+"/early_broadcast", func(t *testing.T) {
			// a broadcast before the channel is joined leaves over the socket or not at all: the
			// page says it failed, and no request goes to Realtime's HTTP address
			sub := "reach-inspector-early-" + engine
			dashMemberLive(t, S.Ref, sub, dashcfg.RoleDeveloper)
			t.Cleanup(func() { cli(t, "member", "remove", S.Ref, "--subject", sub) })
			page := origin + "/project/" + S.Ref + "/realtime/inspector"
			steps := []map[string]any{
				{"op": "goto", "url": page},
				{"op": "wait", "url": page, "text": "Join a channel"},
				{"op": "eval", "expr": dashInspectorWatch + "; window.__holdJoin = true"},
				{"op": "click", "selector": `button:has-text("Join a channel")`},
				{"op": "fill", "selector": `input[placeholder="Enter a channel name"]`, "value": "reach-early-" + engine},
				{"op": "click", "selector": "text=Listen to channel"},
				{"op": "wait", "url": page, "text": "Stop listening", "until": "window.__ws >= 1"},
				{"op": "requests"},
				dashInspectorBroadcast[0], dashInspectorBroadcast[1],
				// the broadcast's own failure, not the one of a channel not set
				{"op": "wait", "url": page, "until": "[...document.querySelectorAll('[data-sonner-toast] [data-title]')].some((e) => e.textContent.trim() === 'Failed to broadcast message')"},
				{"op": "requests"},
				{"op": "eval", "expr": "[window.__joins, performance.getEntriesByType('resource').filter((e) => e.name.includes('/realtime/')).map((e) => e.name.split('?')[0])]"},
			}
			v := dashDoorRun(t, engine, sub, hosts, steps)
			var reqs []struct{ Method, URL string }
			if err := json.Unmarshal(v[len(v)-2], &reqs); err != nil {
				t.Fatalf("the requests: %v: %s", err, v[len(v)-2])
			}
			for _, r := range reqs {
				if strings.Contains(r.URL, "/realtime/v1/api/") {
					t.Errorf("a broadcast before the join was sent over HTTP: %s %s", r.Method, strings.Split(r.URL, "?")[0])
				}
			}
			t.Logf("FACT %s: requests while broadcasting unjoined: %d, none to Realtime's HTTP address; [joins, resource entries under /realtime/] = %s", engine, len(reqs), v[len(v)-1])
			if got := string(v[len(v)-1]); got != "[0,[]]" {
				t.Errorf("[joins, resource entries under /realtime/] = %s, want [0,[]]", got)
			}
		})

		t.Run(engine+"/key_rotated", func(t *testing.T) {
			// the service key is rotated while the page listens: the token the page kept ends
			// with it; listening again works at once, with a token asked anew
			sub := "reach-inspector-rot-" + engine
			dashMemberLive(t, S.Ref, sub, dashcfg.RoleDeveloper)
			t.Cleanup(func() { cli(t, "member", "remove", S.Ref, "--subject", sub) })
			page := origin + "/project/" + S.Ref + "/realtime/inspector"
			start := time.Now()
			// the rotation belongs to this subtest: it is not made once the subtest ends
			rotated, stop, done := make(chan string, 1), make(chan struct{}), make(chan struct{})
			t.Cleanup(func() { close(stop); <-done })
			go func() {
				defer close(done)
				deadline := time.Now().Add(150 * time.Second)
				for time.Now().Before(deadline) {
					select {
					case <-stop:
						rotated <- "stopped"
						return
					default:
					}
					out, _ := exec.Command("docker", "logs", "--since", start.UTC().Format(time.RFC3339), "sp-gateway").CombinedOutput()
					if strings.Contains(string(out), `"sub":"`+sub+`"`) && strings.Contains(string(out), `"door":"realtime","event":"open"`) {
						select { // the join and its broadcast first
						case <-stop:
							rotated <- "stopped"
							return
						case <-time.After(10 * time.Second):
						}
						out, err := exec.Command(cliBin, "project", "rotate-key", S.Ref, "--service").CombinedOutput()
						rotated <- fmt.Sprintf("%v %s", err, brief(string(out)))
						return
					}
					time.Sleep(time.Second)
				}
				rotated <- "never opened"
			}()
			steps := append(dashInspectorJoin(origin, S.Ref, "reach-rot-"+engine),
				map[string]any{"op": "wait", "url": page, "until": "document.body.textContent.includes('" + dashInspectorStopped + "')"},
				map[string]any{"op": "eval", "expr": "window.__wslog"},
			)
			atRotation := len(steps) - 1
			steps = append(steps, dashInspectorListen(page, "reach-rot2-"+engine, 2)...)
			steps = append(steps, dashInspectorBroadcast...)
			steps = append(steps,
				map[string]any{"op": "wait", "url": page, "text": "Hello World"},
				map[string]any{"op": "eval", "expr": dashInspectorState},
			)
			v := dashDoorRun(t, engine, sub, hosts, steps)
			if r := <-rotated; !strings.HasPrefix(r, "<nil> ") {
				t.Fatalf("rotate-key: %s", r)
			}
			t.Logf("FACT %s: the page's sockets at the rotation: %s; then %s", engine, v[atRotation], v[len(v)-1])
			if got := string(v[len(v)-1]); got != "[false,false,false,2]" {
				t.Errorf("listening again after the rotation: [stopped, session text, signed-out, sockets] = %s, want [false,false,false,2]", got)
			}
			out, _ := exec.Command("docker", "logs", "--since", start.UTC().Format(time.RFC3339), "sp-gateway").CombinedOutput()
			asked := 0
			for _, l := range strings.Split(string(out), "\n") {
				if strings.Contains(l, `"sub":"`+sub+`"`) && strings.Contains(l, `api-keys/temporary","status":200`) {
					asked++
				}
			}
			if asked < 2 {
				t.Errorf("no token was asked after the rotation: %d issued", asked)
			}
		})

		t.Run(engine+"/policies", func(t *testing.T) {
			// Realtime's policies page is served to the owner (only its settings are guarded)
			sub := "reach-inspector-pol-" + engine
			dashMemberLive(t, S.Ref, sub, dashcfg.RoleOwner)
			t.Cleanup(func() { cli(t, "member", "remove", S.Ref, "--subject", sub) })
			page := origin + "/project/" + S.Ref + "/realtime/policies"
			v := dashDoorRun(t, engine, sub, hosts, []map[string]any{
				{"op": "goto", "url": page},
				{"op": "wait", "url": page, "text": "Control access to your realtime channels"},
				{"op": "eval", "expr": "[document.body.innerText.includes('Not available on this platform yet'), document.body.innerText.includes('" + dashInspectorRO + "')]"},
			})
			if got := string(v[2]); got != "[false,false]" {
				t.Errorf("the owner on Realtime's policies page: [guard notice, read-only notice] = %s, want [false,false]", got)
			}
		})

		t.Run(engine+"/read_only", func(t *testing.T) {
			sub := "reach-inspector-ro-" + engine
			dashMemberLive(t, S.Ref, sub, dashcfg.RoleReadOnly)
			page := origin + "/project/" + S.Ref + "/realtime/inspector"
			policies := origin + "/project/" + S.Ref + "/realtime/policies"
			v := dashDoorRun(t, engine, sub, hosts, []map[string]any{
				{"op": "goto", "url": page},
				{"op": "wait", "url": page, "text": dashInspectorRO},
				{"op": "eval", "expr": "document.body.innerText.includes('Join a channel')"},
				// the token route refuses the role, whatever the page shows
				{"op": "eval", "expr": "fetch('/api/platform/projects/" + S.Ref + "/api-keys/temporary', {method: 'POST'}).then(async (r) => [r.status, (await r.json()).code])"},
				// Realtime's policies page is Realtime's: the same notice
				{"op": "goto", "url": policies},
				{"op": "wait", "url": policies, "text": dashInspectorRO},
				{"op": "eval", "expr": "document.body.innerText.includes('Control access to your realtime channels')"},
			})
			if string(v[len(v)-1]) != "false" {
				t.Errorf("a read-only member sees Realtime's policies page")
			}
			if string(v[2]) != "false" {
				t.Errorf("a read-only member sees the inspector")
			}
			if string(v[3]) != `[403,"read_only"]` {
				t.Errorf("a read-only member's POST of the token route: %s, want [403,\"read_only\"]", v[3])
			}
		})
	}

	// no token in the logs of the gateway, Realtime or Studio since the test began
	for _, c := range []string{"sp-gateway", "sp-realtime", "sp-studio"} {
		out, _ := exec.Command("docker", "logs", "--since", since.UTC().Format(time.RFC3339), c).CombinedOutput()
		if strings.Contains(string(out), "eyJ") {
			t.Errorf("the log of %s holds a JWT", c)
		}
	}
}

// TestDash27_InspectorKeepsAppsDatabaseChanges: an app's client with the anon
// key subscribed to a table's inserts keeps receiving them while a member's
// inspector listens, in three engines, with and without the operator's
// service-role opt-in. Without it the inspector does not ask for database
// changes (it shows none, Realtime logs no refused role) and its filter says
// why and names the command; with it the inspector shows the inserts too.
func TestDash27_InspectorKeepsAppsDatabaseChanges(t *testing.T) {
	needSvcNode(t)
	S := scratchServed(t)
	realtimeOn(t, S)
	studio := needDash(t)
	origin := "https://" + S.Ref + "." + studio
	hosts := map[string]bool{S.Ref + "." + studio: true}
	for _, stmt := range []string{
		"create table public.rt_items(id bigserial primary key, v text)",
		"grant select, insert on public.rt_items to anon",
		"alter table public.rt_items enable row level security",
		"create policy rt_items_read on public.rt_items for select to anon using (true)",
		"alter publication supabase_realtime add table public.rt_items",
	} {
		if _, err := adminSQL(t, S, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	insert := func(v string) {
		if _, err := adminSQL(t, S, "insert into public.rt_items(v) values ('"+v+"')"); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	cmd := "supapace service enable " + S.Ref + " realtime --service-role"

	for _, optIn := range []bool{false, true} {
		if optIn {
			out, code := cli(t, "service", "enable", S.Ref, "realtime", "--service-role", "--no-wait")
			var m mutationJSON
			decode(t, "service enable --service-role", out, &m)
			if code != 0 || m.OperationID == 0 {
				t.Fatalf("service enable --service-role: exit %d: %s", code, brief(out))
			}
			if op := waitOp(t, m.OperationID); op.State != "done" {
				t.Fatalf("service enable --service-role: %s at %q: %s", op.State, op.Step, op.LastError)
			}
			// the dashboard's server keeps a project's answer in memory this long: past it, the page
			// learns the opt-in (the docs give the same bound)
			time.Sleep(time.Duration(dashcfg.Limits.ResolveMemorySecs+1) * time.Second)
		}
		for _, engine := range dashEngines {
			name := map[bool]string{false: "/without_opt_in", true: "/with_opt_in"}[optIn]
			t.Run(engine+name, func(t *testing.T) {
				since := time.Now()
				sub := "reach-inspector-db-" + engine
				dashMemberLive(t, S.Ref, sub, dashcfg.RoleDeveloper)
				// the app: the anon key, a channel with the table's inserts
				app, resp := rtOpen(t, S, S.AnonKey)
				if app == nil {
					t.Fatalf("the app's socket: %s", describe(resp))
				}
				defer app.ws.rw.Close()
				app.send(t, rtJoin("app-"+engine, "1", false, "", `,"postgres_changes":[{"event":"INSERT","schema":"public","table":"rt_items"}]`))
				if !app.wait(45*time.Second, joinOK("1"), "Subscribed to PostgreSQL") {
					t.Fatalf("the app's join: %s", brief(app.text()))
				}
				stop := make(chan struct{})
				defer close(stop)
				go func() { // the app's heartbeat
					for {
						select {
						case <-stop:
							return
						case <-time.After(20 * time.Second):
							app.ws.Send(`{"topic":"phoenix","event":"heartbeat","payload":{},"ref":"hb"}`)
						}
					}
				}()
				control := "control-" + rtMark()
				insert(control)
				if !app.wait(30*time.Second, control) {
					t.Fatalf("control: the app did not receive an insert before the inspector: %s", brief(app.text()))
				}

				// while the inspector listens (its socket open at the gateway, then its join),
				// a row whose value the page and the app look for
				mark := "listening-" + rtMark()
				inserted := make(chan string, 1)
				go func() {
					deadline := time.Now().Add(150 * time.Second)
					for time.Now().Before(deadline) {
						out, _ := exec.Command("docker", "logs", "--since", since.UTC().Format(time.RFC3339), "sp-gateway").CombinedOutput()
						if strings.Contains(string(out), `"sub":"`+sub+`"`) && strings.Contains(string(out), `"door":"realtime","event":"open"`) {
							time.Sleep(10 * time.Second)
							_, err := adminSQL(t, S, "insert into public.rt_items(v) values ('"+mark+"')")
							inserted <- fmt.Sprint(err)
							return
						}
						time.Sleep(time.Second)
					}
					inserted <- "the inspector's socket was not seen"
				}()
				page := origin + "/project/" + S.Ref + "/realtime/inspector"
				steps := dashInspectorJoin(origin, S.Ref, "reach-db-"+engine)
				steps = append(steps,
					// Realtime on and Edge Functions off: the one in the navigation, the other not
					map[string]any{"op": "eval", "expr": `[!!document.querySelector('a[href$="/functions"]'), !!document.querySelector('a[href$="/realtime/inspector"]')]`},
					map[string]any{"op": "pause", "ms": 30000},
					map[string]any{"op": "eval", "expr": "document.body.textContent.includes(" + strconv.Quote(mark) + ")"},
					map[string]any{"op": "click", "selector": `button:has-text("Filter messages")`},
					map[string]any{"op": "wait", "url": page, "text": "Database changes"},
					map[string]any{"op": "eval", "expr": "[document.getElementById('toggle-db-changes').disabled, document.body.textContent.includes(" + strconv.Quote(cmd) + ")]"},
				)
				v := dashDoorRun(t, engine, sub, hosts, steps)
				select {
				case r := <-inserted:
					if r != "<nil>" {
						t.Fatalf("the insert while the inspector listens: %s", r)
					}
				case <-time.After(60 * time.Second):
					t.Fatal("the insert while the inspector listens did not end")
				}
				if !app.wait(30*time.Second, mark) {
					t.Errorf("the app did not receive the insert made while the inspector listened: %s", brief(app.text()))
				}
				shown, filter := string(v[len(v)-4]), string(v[len(v)-1])
				if nav := string(v[len(v)-6]); nav != "[false,true]" {
					t.Errorf("the navigation: [Edge Functions, Realtime] = %s, want [false,true]", nav)
				}
				want := map[bool][2]string{false: {"false", "[true,true]"}, true: {"true", "[false,false]"}}[optIn]
				if shown != want[0] || filter != want[1] {
					t.Errorf("the inspector: the insert shown %s, want %s; [switch disabled, command named] %s, want %s", shown, want[0], filter, want[1])
				}
				logs, _ := exec.Command("docker", "logs", "--since", since.UTC().Format(time.RFC3339), svccfg.RealtimeName).CombinedOutput()
				if strings.Contains(string(logs), `permission denied to set role`) {
					t.Errorf("Realtime refused a role while the inspector listened")
				}
			})
		}
	}
}
