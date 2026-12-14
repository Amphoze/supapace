//go:build reach && dash

package reach

// What a member meets on the way out of a page in three engines: a SQL
// editor address naming a query that was never saved (a read-only member's,
// after a Run) lands on a usable editor with a plain message, on a reload, a
// bookmark and Back; Back after Log out says the page is signed out, and
// shows nothing of the project.

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

// dashNotSaved is the message of an address that names a query the store does not hold.
const dashNotSaved = "This query was not saved, or no longer exists. A new query is open."

// dashWalkRun runs steps in engine as sub on ref's origin and returns each step's value
// (of an errors or a requests step, its list).
func dashWalkRun(t *testing.T, engine, ref, sub string, steps []map[string]any) []json.RawMessage {
	t.Helper()
	studio := needDash(t)
	issuer(t).SetSubject(t, sub)
	t.Cleanup(func() { issuer(t).SetSubject(t, dashOwnerA) })
	gatewayHasIssuer(t, ref)
	node := gatewayAt(t).addr.Addr().String()
	sc := dashScenario{Engine: engine, Timeout: 60000, Hosts: map[string]string{
		ref + "." + studio: node, dashcfg.SignInLabel + "." + studio: node, issuer(t).Host: "127.0.0.1"}, Steps: steps}
	res := browsers(t, sc)
	if e, _ := res["error"].(string); e != "" {
		t.Fatalf("%s: the browser: %s; tabs %v", engine, e, res["tabs"])
	}
	var out []struct {
		Value    json.RawMessage `json:"value"`
		Errors   json.RawMessage `json:"errors"`   // of an errors step
		Requests json.RawMessage `json:"requests"` // of a requests step
	}
	b, _ := json.Marshal(res["steps"])
	if err := json.Unmarshal(b, &out); err != nil || len(out) != len(steps) {
		t.Fatalf("%s: the browser's steps: %v (%d of %d)", engine, err, len(out), len(steps))
	}
	vals := make([]json.RawMessage, len(out))
	for i, s := range out {
		vals[i] = s.Value
	}
	for i, s := range out {
		if s.Errors != nil {
			vals[i] = s.Errors
		}
		if s.Requests != nil {
			vals[i] = s.Requests
		}
	}
	return vals
}

func TestDash22_WalkTwo_Browser(t *testing.T) {
	A, _ := fixtureAB(t)
	origin := "https://" + A.Ref + "." + needDash(t)
	sql := origin + "/project/" + A.Ref + "/sql/"
	editor := "document.querySelector('.monaco-editor') !== null"
	notice := "document.body.innerText.includes(" + strconv.Quote(dashNotSaved) + ")"
	where := "[location.pathname, " + editor + ", " + notice + ", document.querySelectorAll('.animate-spin').length, document.body.innerText.slice(0, 300)]"
	for _, engine := range dashEngines {
		t.Run(engine+"/unsaved_query", func(t *testing.T) {
			var s []map[string]any
			add := func(m map[string]any) int { s = append(s, m); return len(s) - 1 }
			// a bookmark of a query that was never saved
			add(map[string]any{"op": "goto", "url": sql + newUUID()})
			add(map[string]any{"op": "wait", "contains": sql + "new", "text": dashNotSaved})
			add(map[string]any{"op": "pause", "ms": 2000})
			bookmark := add(map[string]any{"op": "eval", "expr": where})
			ran, back, reload := -1, -1, -1
			backErrors := -1
			// The harness cannot type into the editor in Firefox: there the bookmark alone (the
			// reload and Back of such an address are the same load).
			if engine != "firefox" {
				// a Run in a new query: a read-only member's address then names a query never saved
				add(map[string]any{"op": "goto", "url": sql + "new"})
				add(map[string]any{"op": "wait", "contains": sql + "new"})
				add(map[string]any{"op": "pause", "ms": 3000})
				add(map[string]any{"op": "fill", "selector": ".monaco-editor textarea", "value": "select 1 as walk_two_ok"})
				add(map[string]any{"op": "click", "selector": `button:has-text("Run")`})
				add(map[string]any{"op": "wait", "contains": sql, "text": "walk_two_ok"})
				add(map[string]any{"op": "pause", "ms": 2000})
				ran = add(map[string]any{"op": "eval", "expr": "location.pathname"})
				// Back: away to the project's home, then back to that address
				add(map[string]any{"op": "goto", "url": origin + "/project/" + A.Ref})
				add(map[string]any{"op": "wait", "url": origin + "/project/" + A.Ref})
				add(map[string]any{"op": "errors"})
				// Back after the eval has returned: a Back inside it may destroy the context the
				// result is read from (Chromium), and the step fails though the page is fine.
				add(map[string]any{"op": "eval", "expr": "setTimeout(() => history.back(), 0), true"})
				add(map[string]any{"op": "wait", "contains": sql})
				add(map[string]any{"op": "pause", "ms": 12000})
				back = add(map[string]any{"op": "eval", "expr": where})
				backErrors = add(map[string]any{"op": "errors"})
				// a reload of that address
				add(map[string]any{"op": "goto", "url": sql + "new"})
				add(map[string]any{"op": "wait", "contains": sql + "new"})
				add(map[string]any{"op": "pause", "ms": 3000})
				add(map[string]any{"op": "fill", "selector": ".monaco-editor textarea", "value": "select 2 as walk_two_again"})
				add(map[string]any{"op": "click", "selector": `button:has-text("Run")`})
				add(map[string]any{"op": "wait", "contains": sql, "text": "walk_two_again"})
				add(map[string]any{"op": "pause", "ms": 2000})
				add(map[string]any{"op": "reload"})
				add(map[string]any{"op": "wait", "contains": sql + "new", "text": dashNotSaved})
				add(map[string]any{"op": "pause", "ms": 2000})
				reload = add(map[string]any{"op": "eval", "expr": where})
			}
			v := dashWalkRun(t, engine, A.Ref, dashReadOnlyA, s)
			check := func(name string, got json.RawMessage, wantNotice bool) {
				t.Helper()
				var w []any
				if json.Unmarshal(got, &w) != nil || len(w) != 5 {
					t.Fatalf("%s: %s", name, got)
				}
				if w[1] != true {
					t.Errorf("%s: no editor on %v (%v spinners): %v", name, w[0], w[3], w[4])
				}
				if wantNotice && (w[0] != "/project/"+A.Ref+"/sql/new" || w[2] != true) {
					t.Errorf("%s: %v, want the new query and the message", name, w)
				}
			}
			check("bookmark", v[bookmark], true)
			if ran < 0 {
				return
			}
			check("reload", v[reload], true)
			// Back may land on the address it left (the page restored, its query in memory) or
			// on a new query with the message: either way a usable editor. (A Back that loads the
			// address anew and matches nothing is reloaded once by the page, a few seconds on.)
			t.Logf("FACT %s: Back to the address of a Run: %s; page errors since the Back: %s", engine, v[back], v[backErrors])
			check("back", v[back], false)
			var path string
			if json.Unmarshal(v[ran], &path) != nil || !strings.HasPrefix(path, "/project/"+A.Ref+"/sql/") || strings.HasSuffix(path, "/new") {
				t.Errorf("control: after a Run the address is %s, not a query's", v[ran])
			}
		})
		t.Run(engine+"/back_after_log_out", func(t *testing.T) {
			var s []map[string]any
			add := func(m map[string]any) int { s = append(s, m); return len(s) - 1 }
			add(map[string]any{"op": "goto", "url": origin + "/project/" + A.Ref + "/editor"})
			add(map[string]any{"op": "wait", "contains": origin + "/project/" + A.Ref + "/editor"})
			add(map[string]any{"op": "pause", "ms": 2000})
			add(map[string]any{"op": "click", "selector": `header button:has(.sr-only:text-is("Account"))`})
			add(map[string]any{"op": "click", "selector": "text=Log out"})
			add(map[string]any{"op": "wait", "contains": "/-/auth/signed-out"})
			// Back after the eval has returned (see unsaved_query), then the address it lands on
			// loaded: the editor's, answered by the gateway's signed-out page.
			add(map[string]any{"op": "eval", "expr": "setTimeout(() => history.back(), 0), true"})
			add(map[string]any{"op": "wait", "contains": origin + "/project/" + A.Ref + "/editor"})
			add(map[string]any{"op": "pause", "ms": 4000})
			after := add(map[string]any{"op": "eval", "expr": "[location.href, document.body ? document.body.innerText : '']"})
			v := dashWalkRun(t, engine, A.Ref, dashOwnerA, s)
			var w []string
			if json.Unmarshal(v[after], &w) != nil || len(w) != 2 {
				t.Fatalf("after Back: %s", v[after])
			}
			t.Logf("FACT %s: Back after log-out at %s", engine, dashShort(w[0]))
			text := w[1]
			if strings.Contains(text, A.Ref) && strings.Contains(w[0], "/project/") && !strings.Contains(text, "not signed in") {
				t.Errorf("Back after log-out shows the project: %s", brief(text))
			}
			// what Back shows when it replays the sign-in: true for a member who logged out
			if strings.Contains(text, "session cookie") && !strings.Contains(text, "If you have just logged out") {
				t.Errorf("Back after log-out blames the browser's cookies alone: %s", brief(text))
			}
			if !strings.Contains(text, "If you have just logged out") && !strings.Contains(text, "Signed out") && !strings.Contains(text, "You are signed out") {
				t.Errorf("Back after log-out does not say the page is signed out: %s", brief(text))
			}
			if strings.Contains(text, "then start again") {
				t.Errorf("Back after log-out offers to start again instead of signing in: %s", brief(text))
			}
		})
	}
}

// A read-only member's table editor shows the table's record count: its count statement is the
// form without a temporary function, which a read-only transaction would refuse.
func TestDash22_ReadOnlyRecordCount_Browser(t *testing.T) {
	A, _ := fixtureAB(t)
	const table = "reach_walk_count"
	if _, err := sqlAs(t, A, "postgres", "create table public."+table+" (v int); insert into public."+table+" values (1), (2), (3)"); err != nil {
		t.Fatal(err)
	}
	// dropped afterwards: a table more in the schema changes what the table editor asks on its load
	t.Cleanup(func() { sqlAs(t, A, "postgres", "drop table if exists public."+table) })
	oid, err := sqlAs(t, A, "postgres", "select 'public."+table+"'::regclass::oid::text")
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimSpace(oid)
	origin := "https://" + A.Ref + "." + needDash(t)
	for _, engine := range dashEngines {
		t.Run(engine, func(t *testing.T) {
			v := dashWalkRun(t, engine, A.Ref, dashReadOnlyA, []map[string]any{
				{"op": "goto", "url": origin + "/project/" + A.Ref + "/editor/" + id},
				{"op": "wait", "contains": origin + "/project/" + A.Ref + "/editor/", "text": "3 records"},
				{"op": "eval", "expr": "document.body.innerText.includes('3 records')"},
			})
			if string(v[2]) != "true" {
				t.Errorf("a read-only member's record count is not shown")
			}
		})
	}
}
