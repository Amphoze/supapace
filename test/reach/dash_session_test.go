//go:build reach && dash

package reach

// The recorded session of the dashboard's pages: every request a page makes
// on its load, as each role, in a real browser through the gateway.
//
// TestDashSession_Record loads every page of dashSessionPages as an owner, a
// developer and a read_only member of A and, when asked (-dash.session-out),
// writes what it saw in the form of studio/session.tsv. Nothing secret
// reaches the file: a query value is written as its length (but the value of
// reveal), and the test fails when a field of the file holds a key, a
// password or a session cookie of the node.
//
// TestDashSession_Replay loads every page of the committed file as its role
// and fails on a request the file does not list for that page, a request to
// something not served, a request to another origin, and a reveal of a key
// on a page's load. A page the file marks guarded must show the notice.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

// dashSessionOut, when set, is where TestDashSession_Record writes the file
// (a path in the node).
var dashSessionOut = flag.String("dash.session-out", "", "where TestDashSession_Record writes the recorded session")

// dashSessionFile is the committed recording as the suite's build copies it
// beside the test binary.
const dashSessionFile = "/opt/supapace/build/session.tsv"

// dashGuardNotice is what a guarded page shows in place of its content.
const dashGuardNotice = "Not available on this platform yet"

// dashSessionPages are the pages under /project/<ref> the session loads (and
// /account/me, Preferences, added by the recorder): the
// kept ones, and the ones a menu of a kept page links to that are guarded.
var dashSessionPages = []struct {
	path string
	kept bool
}{
	{"", true},
	{"/editor", true},
	{"/sql/new", true},
	{"/database/schemas", true},
	{"/database/tables", true},
	{"/database/functions", true},
	{"/database/triggers", true},
	{"/database/types", true},
	{"/database/extensions", true},
	{"/database/indexes", true},
	{"/database/roles", true},
	{"/database/policies", true},
	{"/database/publications", true},
	{"/database/column-privileges", true},
	{"/database/migrations", true},
	{"/database/settings", true},
	{"/integrations", true},
	{"/integrations/cron/overview", true},
	{"/integrations/queues/overview", true},
	{"/integrations/vault/overview", true},
	{"/settings/general", true},
	{"/settings/api-keys", true},
	{"/settings/jwt", true},
	{"/settings/api", true},
	{"/auth/users", false},
	{"/storage/files", false},
	{"/functions", false},
	{"/realtime/inspector", false},
	{"/advisors/security", false},
	{"/logs/explorer", false},
	{"/observability", false},
	{"/database/backups/scheduled", false},
	{"/database/replication", false},
	{"/settings/infrastructure", false},
	{"/settings/integrations", false},
	{"/settings/addons", false},
	{"/settings/log-drains", false},
	{"/settings/billing/usage", false},
	{"/settings/api-keys/legacy", true},
	{"/settings/jwt/legacy", false},
	{"/branches", false},
	{"/integrations/webhooks/overview", false},
	{"/integrations/data_api/overview", true},
	{"/integrations/graphiql", false},
}

// dashSessionRoles are the fixture members of A the session runs as.
var dashSessionRoles = []struct{ role, sub string }{
	{dashcfg.RoleOwner, dashOwnerA}, {dashcfg.RoleDeveloper, dashDeveloperA}, {dashcfg.RoleReadOnly, dashReadOnlyA},
}

// dashSeen is one request a page made, with the gateway's answer to it.
type dashSeen struct {
	Method, URL, Type string
	Status            int // 0: another origin, or no answer the gateway logged
}

// dashLoadedPage is what loading one page gave: its requests and whether it showed
// the guard's notice.
type dashLoadedPage struct {
	Path    string
	Seen    []dashSeen
	Guarded bool
}

// dashRow is one line of the file.
type dashRow struct {
	Role, Page, Method, Path, Query, Trigger, Outcome string
}

func (r dashRow) String() string {
	return strings.Join([]string{r.Role, r.Page, r.Method, r.Path, r.Query, r.Trigger, r.Outcome}, "\t")
}

// dashServed: the answer is one a served route gives — not the request
// guard's 404 or 405, not a server error, and not missing.
func dashServed(status int) bool {
	return status != 0 && status != 404 && status != 405 && status < 500
}

// dashOriginDigest is the first 16 hexadecimal digits of the SHA-256 of the
// lower-cased scheme://host, as studio/origins.txt writes an origin.
func dashOriginDigest(u *url.URL) string {
	s := sha256.Sum256([]byte(strings.ToLower(u.Scheme + "://" + u.Host)))
	return hex.EncodeToString(s[:])[:16]
}

// dashTemplate is p with every segment equal to ref (in any letter case)
// written {ref}.
func dashTemplate(p, ref string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if strings.EqualFold(s, ref) {
			segs[i] = "{ref}"
		}
	}
	return strings.Join(segs, "/")
}

// dashQuery is q with each value replaced by its length, but the value of
// reveal; "-" when there is none. Names keep their order.
func dashQuery(raw string) string {
	if raw == "" {
		return "-"
	}
	var out []string
	for _, kv := range strings.Split(raw, "&") {
		name, value, _ := strings.Cut(kv, "=")
		if n, err := url.QueryUnescape(name); err == nil {
			name = n
		}
		if v, err := url.QueryUnescape(value); err == nil {
			value = v
		}
		if name != "reveal" {
			value = strconv.Itoa(len(value))
		}
		out = append(out, name+"="+value)
	}
	return strings.Join(out, "&")
}

// dashNames is the parameter names of a dashQuery form, in order.
func dashNames(q string) string {
	if q == "-" {
		return q
	}
	var names []string
	for _, kv := range strings.Split(q, "&") {
		n, _, _ := strings.Cut(kv, "=")
		names = append(names, n)
	}
	return strings.Join(names, "&")
}

// dashRecorded: a request that leaves the page (not a blob: or data: URL,
// which the page holds itself) and is not a file of the build's assets, whose
// names change with every build.
func dashRecorded(u *url.URL, origin string) bool {
	if u.Scheme == "blob" || u.Scheme == "data" {
		return false
	}
	return u.Scheme+"://"+u.Host != origin || !strings.HasPrefix(u.Path, "/assets/")
}

// dashRows turns one page's requests into rows of the file.
func dashRows(role, ref, origin string, kept bool, pg dashLoadedPage) []dashRow {
	var rows []dashRow
	for _, s := range pg.Seen {
		u, err := url.Parse(s.URL)
		if err != nil || !dashRecorded(u, origin) {
			continue
		}
		r := dashRow{Role: role, Page: dashTemplate(pg.Path, ref), Method: s.Method, Trigger: "load"}
		if u.Scheme+"://"+u.Host != origin {
			r.Path, r.Query, r.Outcome = "origin:"+dashOriginDigest(u), "-", "removed"
		} else {
			r.Path, r.Query = dashTemplate(u.EscapedPath(), ref), dashQuery(u.RawQuery)
			switch {
			case !kept:
				r.Outcome = "guarded"
			case dashServed(s.Status):
				r.Outcome = "served"
			default:
				r.Outcome = "removed"
			}
		}
		rows = append(rows, r)
	}
	return rows
}

// dashLeak names the first field of rows that holds one of secrets; "" when
// none does. A field is read as written and percent-decoded once (a path
// carries a value escaped); a secret of 32 bytes or more is also found by
// its first or its last 16 bytes (a value cut short or masked). Secrets
// shorter than 8 bytes are ignored: a length or a method would match them by
// chance.
func dashLeak(rows []dashRow, secrets map[string]string) string {
	for _, r := range rows {
		for _, f := range []string{r.Role, r.Page, r.Method, r.Path, r.Query, r.Trigger, r.Outcome} {
			forms := []string{f}
			if d, err := url.PathUnescape(f); err == nil && d != f {
				forms = append(forms, d)
			}
			for name, s := range secrets {
				if len(s) < 8 {
					continue
				}
				parts := []string{s}
				if len(s) >= 32 {
					parts = append(parts, s[:16], s[len(s)-16:])
				}
				for _, form := range forms {
					for _, p := range parts {
						if strings.Contains(form, p) {
							return fmt.Sprintf("%s (length %d) in a field of length %d", name, len(s), len(f))
						}
					}
				}
			}
		}
	}
	return ""
}

// dashLoadPages signs sub in, in Chromium, and loads each page of A in turn:
// for each the requests it made on its load, with the gateway's answers.
func dashLoadPages(t *testing.T, ref, sub string, pages []string) ([]dashLoadedPage, map[string]string) {
	t.Helper()
	studio := needDash(t)
	origin := "https://" + ref + "." + studio
	issuer(t).SetSubject(t, sub)
	t.Cleanup(func() { issuer(t).SetSubject(t, dashOwnerA) })
	gatewayHasIssuer(t, ref)

	node := gatewayAt(t).addr.Addr().String()
	sc := dashScenario{Engine: "chromium", Timeout: 60000, Hosts: map[string]string{
		ref + "." + studio: node, dashcfg.SignInLabel + "." + studio: node, issuer(t).Host: "127.0.0.1"}}
	step := func(m map[string]any) { sc.Steps = append(sc.Steps, m) }
	step(map[string]any{"op": "goto", "url": origin + "/project/" + ref})
	step(map[string]any{"op": "wait", "url": origin + "/project/" + ref})
	step(map[string]any{"op": "pause", "ms": 3000})
	step(map[string]any{"op": "requests"})
	for _, p := range pages {
		step(map[string]any{"op": "eval", "expr": "Date.now()"})
		step(map[string]any{"op": "goto", "url": origin + p})
		// a project page stays under its project; another kept page (Preferences) at its own address
		at := origin + "/project/" + ref
		if !strings.HasPrefix(p, "/project/") {
			at = origin + p
		}
		step(map[string]any{"op": "wait", "contains": at})
		step(map[string]any{"op": "pause", "ms": 5000})
		step(map[string]any{"op": "eval", "expr": "[Date.now(), document.body ? document.body.innerText.includes(" + strconv.Quote(dashGuardNotice) + ") : false]"})
		step(map[string]any{"op": "requests"})
	}
	step(map[string]any{"op": "cookies"})
	since := time.Now().Add(-2 * time.Second)
	res := browsers(t, sc)
	if e, _ := res["error"].(string); e != "" {
		t.Fatalf("%s: the browser: %s; tabs %v", sub, e, res["tabs"])
	}
	var steps []struct {
		Value    json.RawMessage `json:"value"`
		Requests []struct {
			Method, URL, ResourceType string
		} `json:"requests"`
		Cookies []struct{ Name, Value string } `json:"cookies"`
	}
	b, _ := json.Marshal(res["steps"])
	if err := json.Unmarshal(b, &steps); err != nil || len(steps) != len(sc.Steps) {
		t.Fatalf("%s: the browser's steps: %v (%d of %d)", sub, err, len(steps), len(sc.Steps))
	}
	access := dashSessionAccess(t, since, sub)
	out := make([]dashLoadedPage, len(pages))
	for i, p := range pages {
		base := 4 + i*6
		var t0 int64
		var end struct {
			T       int64
			Guarded bool
		}
		var pair []json.RawMessage
		json.Unmarshal(steps[base].Value, &t0)
		if json.Unmarshal(steps[base+4].Value, &pair) != nil || len(pair) != 2 {
			t.Fatalf("%s %s: the page's end: %s", sub, p, steps[base+4].Value)
		}
		json.Unmarshal(pair[0], &end.T)
		json.Unmarshal(pair[1], &end.Guarded)
		out[i] = dashLoadedPage{Path: p, Guarded: end.Guarded}
		for _, r := range steps[base+5].Requests {
			s := dashSeen{Method: r.Method, URL: r.URL, Type: r.ResourceType}
			if u, err := url.Parse(r.URL); err == nil && u.Scheme+"://"+u.Host == origin {
				s.Status = access.status(r.Method, u.EscapedPath(), t0, end.T+2000)
				if s.Status == 0 {
					// Taken from the browser's cache, it reached no gateway: the answer is the one the
					// gateway gave the same method and path earlier in the run.
					s.Status = access.status(r.Method, u.EscapedPath(), 0, end.T+2000)
				}
			} else if err == nil {
				t.Logf("%s %s: a request to another origin: %s %s://%s", sub, p, r.Method, u.Scheme, u.Host)
			}
			out[i].Seen = append(out[i].Seen, s)
		}
	}
	secrets := map[string]string{}
	for _, c := range steps[len(steps)-1].Cookies {
		secrets["cookie "+c.Name] = c.Value
	}
	return out, secrets
}

// dashSessionLine is one access line of the gateway: one per forwarded request.
type dashSessionLine struct {
	T                         time.Time
	Sub, Method, Path, Status string
}

type dashSessionLog []dashSessionLine

// dashSessionAccess reads the gateway's access lines of sub since since.
func dashSessionAccess(t testing.TB, since time.Time, sub string) dashSessionLog {
	t.Helper()
	r, err := run(cmdTimeout, nil, "docker", "logs", "--since", since.UTC().Format(time.RFC3339), gatewayName)
	if err != nil {
		t.Fatalf("the gateway's log: %v", err)
	}
	var out dashSessionLog
	for _, l := range strings.Split(r.stdout+"\n"+r.stderr, "\n") {
		i := strings.Index(l, `{"t":`)
		if i < 0 {
			continue
		}
		var a struct {
			T, Sub, Method, Path string
			Status               json.Number
		}
		if json.Unmarshal([]byte(l[i:]), &a) != nil || a.Sub != sub {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, a.T)
		if err != nil {
			continue
		}
		out = append(out, dashSessionLine{ts, a.Sub, a.Method, a.Path, a.Status.String()})
	}
	return out
}

// status is the gateway's answer to method path between from and to (Unix
// milliseconds): the first that is not served when there are several, 0
// when there is none.
func (l dashSessionLog) status(method, path string, from, to int64) int {
	got := 0
	for _, a := range l {
		ms := a.T.UnixMilli()
		if a.Method != method || a.Path != path || ms < from || ms > to {
			continue
		}
		n, _ := strconv.Atoi(a.Status)
		if got == 0 || !dashServed(n) {
			got = n
		}
	}
	return got
}

// dashNodeSecrets are what of the node the file must never hold: A's and B's
// keys and database passwords, and their refs (a ref is written {ref}; one left
// inside a longer segment is a value of the run).
func dashNodeSecrets(t testing.TB) map[string]string {
	A, B := fixtureAB(t)
	return map[string]string{
		"A anon key": A.AnonKey, "A service key": A.ServiceKey, "A password": A.PostgresPassword,
		"B anon key": B.AnonKey, "B service key": B.ServiceKey, "B password": B.PostgresPassword,
		"A ref": A.Ref, "B ref": B.Ref,
	}
}

func TestDashSession_Record(t *testing.T) {
	A, _ := fixtureAB(t)
	var pages []string
	kept := map[string]bool{}
	for _, p := range dashSessionPages {
		pages = append(pages, "/project/"+A.Ref+p.path)
		kept[dashTemplate("/project/"+A.Ref+p.path, A.Ref)] = p.kept
	}
	// Preferences, the one kept page outside the project's pages
	pages = append(pages, "/account/me")
	kept["/account/me"] = true
	origin := "https://" + A.Ref + "." + needDash(t)
	secrets := dashNodeSecrets(t)
	var rows []dashRow
	for _, m := range dashSessionRoles {
		got, cookies := dashLoadPages(t, A.Ref, m.sub, pages)
		for k, v := range cookies {
			secrets[m.role+" "+k] = v
		}
		for _, pg := range got {
			rows = append(rows, dashRows(m.role, A.Ref, origin, kept[dashTemplate(pg.Path, A.Ref)], pg)...)
		}
	}
	// Control on the same path: a row holding a session cookie is caught.
	var session string
	for name, v := range secrets {
		if strings.HasSuffix(name, "__Host-sp-session") {
			session = v
		}
	}
	if session == "" {
		t.Fatal("no session cookie was recorded: the check below would have nothing to find")
	}
	if dashLeak([]dashRow{{Path: "/x/" + session}}, secrets) == "" {
		t.Fatal("the secret check does not find a session cookie in a row (control)")
	}
	if len(session) >= 32 && dashLeak([]dashRow{{Path: "/x/" + url.PathEscape(session[:16]+"/")}}, secrets) == "" {
		t.Fatal("the secret check does not find a session cookie cut short and escaped (control)")
	}
	if leak := dashLeak(rows, secrets); leak != "" {
		t.Fatalf("a secret reaches the recording: %s", leak)
	}
	rows = dashUnique(rows)
	for _, r := range rows {
		if r.Outcome != "served" {
			t.Logf("not served: %s", r)
		}
		if strings.Contains(r.Query, "reveal=true") {
			t.Logf("reveal on load: %s", r)
		}
		if strings.HasPrefix(r.Path, "origin:") {
			t.Errorf("a page asks another origin on its load: %s", r)
		}
	}
	if *dashSessionOut == "" {
		return
	}
	// The removed rows of the committed file stay: their entry points are gone,
	// so a recording of the patched image no longer makes them.
	if old, err := dashReadSession(dashSessionFile); err == nil {
		for _, r := range old {
			if r.Outcome == "removed" {
				rows = append(rows, r)
			}
		}
		rows = dashUnique(rows)
	}
	var b strings.Builder
	b.WriteString(dashSessionHeader)
	for _, r := range rows {
		b.WriteString(r.String() + "\n")
	}
	if err := os.WriteFile(*dashSessionOut, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

const dashSessionHeader = `# The recorded session of the dashboard's pages (test/reach/dash_session_test.go): every request
# a page makes on its load, as each role, through the gateway. Seven tab-separated columns:
#   role     owner, developer or read_only (members of one project)
#   page     the page loaded, its ref written {ref}
#   method   the request's method
#   path     the request's path, its ref written {ref}; for another origin, origin: and the
#            digest studio/origins.txt gives it
#   query    name=length for each parameter, in order (the value itself only for reveal); - for none
#   trigger  load: the page's load caused it
#   outcome  served (a route of the build answers it), guarded (the page shows the notice that it
#            is not available) or removed (the request is no longer made)
# Regenerate with TestDashSession_Record -dash.session-out; TestDashSession_Replay holds it.
`

// dashUnique sorts rows and drops repeats.
func dashUnique(rows []dashRow) []dashRow {
	sort.Slice(rows, func(i, j int) bool { return rows[i].String() < rows[j].String() })
	return slices.CompactFunc(rows, func(a, b dashRow) bool { return a == b })
}

// dashReadSession reads a recording.
func dashReadSession(path string) ([]dashRow, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rows []dashRow
	for i, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 7 {
			return nil, fmt.Errorf("%s:%d: %d fields, want 7", path, i+1, len(f))
		}
		rows = append(rows, dashRow{f[0], f[1], f[2], f[3], f[4], f[5], f[6]})
	}
	return rows, nil
}

func TestDashSession_Replay(t *testing.T) {
	A, _ := fixtureAB(t)
	rows, err := dashReadSession(dashSessionFile)
	if err != nil {
		t.Fatalf("the recording: %v", err)
	}
	origin := "https://" + A.Ref + "." + needDash(t)
	type key struct{ role, page string }
	listed := map[key]map[string]bool{}
	guarded := map[key]bool{}
	var order []key
	for _, r := range rows {
		k := key{r.Role, r.Page}
		if listed[k] == nil {
			listed[k] = map[string]bool{}
			order = append(order, k)
		}
		switch r.Outcome {
		case "served":
			listed[k][r.Method+" "+r.Path+" "+dashNames(r.Query)] = true
		case "guarded":
			// what the layout around the notice asks: the page itself must ask nothing more
			listed[k][r.Method+" "+r.Path+" "+dashNames(r.Query)] = true
			guarded[k] = true
		}
	}
	if len(order) == 0 {
		t.Fatal("the recording lists no page")
	}
	for _, m := range dashSessionRoles {
		var pages []string
		for _, k := range order {
			if k.role == m.role {
				pages = append(pages, strings.ReplaceAll(k.page, "{ref}", A.Ref))
			}
		}
		if len(pages) == 0 {
			t.Errorf("the recording lists no page for %s", m.role)
			continue
		}
		got, _ := dashLoadPages(t, A.Ref, m.sub, pages)
		for _, pg := range got {
			k := key{m.role, dashTemplate(pg.Path, A.Ref)}
			if guarded[k] && !pg.Guarded {
				t.Errorf("%s %s: the page is guarded in the recording and does not show the notice", m.role, k.page)
			}
			for _, s := range pg.Seen {
				u, err := url.Parse(s.URL)
				if err != nil || !dashRecorded(u, origin) {
					continue
				}
				if u.Scheme+"://"+u.Host != origin {
					t.Errorf("%s %s: a request to another origin (%s)", m.role, k.page, dashOriginDigest(u))
					continue
				}
				q := dashQuery(u.RawQuery)
				path := dashTemplate(u.EscapedPath(), A.Ref)
				if strings.Contains(q, "reveal=true") {
					t.Errorf("%s %s: a key is revealed on the page's load: %s %s", m.role, k.page, s.Method, path)
				}
				if !dashServed(s.Status) {
					t.Errorf("%s %s: %s %s?%s is not served (%d)", m.role, k.page, s.Method, path, q, s.Status)
				}
				if !listed[k][s.Method+" "+path+" "+dashNames(q)] {
					t.Errorf("%s %s: %s %s?%s is not in the recording", m.role, k.page, s.Method, path, q)
				}
			}
		}
	}
}

// TestDashSession_SecondTabAfterLogOut: after a log-out in one tab, a second open tab of the
// same project whose next request is refused 401 login_required shows the signed-out state
// and starts no sign-in by itself — no request to the gateway's sign-in, none to the issuer
// (whose own session would sign the member back in). Control: before the log-out the same
// click in the second tab loads its page.
func TestDashSession_SecondTabAfterLogOut(t *testing.T) {
	A, _ := fixtureAB(t)
	studio := needDash(t)
	origin := "https://" + A.Ref + "." + studio
	issuer(t).SetSubject(t, dashOwnerA)
	gatewayHasIssuer(t, A.Ref)
	node := gatewayAt(t).addr.Addr().String()
	signedOut := "document.getElementById('supapace-signed-out') !== null"
	// a table of A with one row; its value must not stay readable once the session has ended
	table, marker := "reach_second_tab", "reach-second-tab-"+newUUID()[:8]
	if _, err := sqlAs(t, A, "postgres", "create table if not exists public."+table+" (v text); delete from public."+table+"; insert into public."+table+" values ('"+marker+"')"); err != nil {
		t.Fatal(err)
	}
	// dropped afterwards: a table more in the schema changes what the table editor asks on its load
	t.Cleanup(func() { sqlAs(t, A, "postgres", "drop table if exists public."+table) })
	readable := "document.body.innerText.includes(" + strconv.Quote(marker) + ")"
	sc := dashScenario{Engine: "chromium", Timeout: 60000, Hosts: map[string]string{
		A.Ref + "." + studio: node, dashcfg.SignInLabel + "." + studio: node, issuer(t).Host: "127.0.0.1"}}
	sc.Steps = []map[string]any{
		{"op": "goto", "url": origin + "/project/" + A.Ref},
		{"op": "wait", "url": origin + "/project/" + A.Ref},
		{"op": "newTab"},
		{"op": "goto", "tab": 1, "url": origin + "/project/" + A.Ref + "/sql/new"},
		{"op": "wait", "tab": 1, "contains": origin + "/project/" + A.Ref + "/sql/"},
		{"op": "pause", "ms": 3000},
		// the second tab shows the table's row: a statement run in its SQL editor
		{"op": "fill", "tab": 1, "selector": ".monaco-editor textarea", "value": "select v from public." + table},
		{"op": "click", "tab": 1, "selector": `button:has-text("Run")`},
		{"op": "wait", "tab": 1, "contains": origin + "/project/" + A.Ref + "/sql/", "text": marker},
		// control: the row is readable and no signed-out state shows while the session holds
		{"op": "eval", "tab": 1, "expr": "[" + signedOut + ", " + readable + "]"},
		// log out from the first tab, through its account menu
		{"op": "click", "selector": `header button:has(.sr-only:text-is("Account"))`},
		{"op": "click", "selector": "text=Log out"},
		{"op": "wait", "contains": "/-/auth/signed-out"},
		{"op": "requests"},
		// the second tab's next background request after the log-out: the SQL editor saves what is
		// typed into it (no document loads)
		{"op": "fill", "tab": 1, "selector": ".monaco-editor textarea", "value": "select 1 as second_tab"},
		{"op": "pause", "ms": 6000},
		// then the tab is shown again (a focus, a refetch): still nothing starts a sign-in
		{"op": "eval", "tab": 1, "expr": "document.dispatchEvent(new Event('visibilitychange')); dispatchEvent(new Event('focus')); true"},
		{"op": "pause", "ms": 4000},
		{"op": "eval", "tab": 1, "expr": "[location.origin + location.pathname, " + signedOut + ", " + readable + "]"},
		{"op": "requests"},
	}
	res := browsers(t, sc)
	if e, _ := res["error"].(string); e != "" {
		t.Fatalf("the browser: %s; tabs %v", e, res["tabs"])
	}
	var steps []struct {
		Value    json.RawMessage `json:"value"`
		Requests []struct {
			Tab               int
			URL, ResourceType string
		} `json:"requests"`
	}
	b, _ := json.Marshal(res["steps"])
	if err := json.Unmarshal(b, &steps); err != nil || len(steps) != len(sc.Steps) {
		t.Fatalf("the browser's steps: %v (%d of %d)", err, len(steps), len(sc.Steps))
	}
	if string(steps[9].Value) != "[false,true]" {
		t.Fatalf("control: while the session holds, [signed-out state, row readable] = %s, want [false,true]", steps[9].Value)
	}
	var after []any
	if json.Unmarshal(steps[len(steps)-2].Value, &after) != nil || len(after) != 3 {
		t.Fatalf("the second tab after the log-out: %s", steps[len(steps)-2].Value)
	}
	if after[1] != true {
		t.Errorf("the second tab does not show the signed-out state after the log-out: %v", after)
	}
	if at, _ := after[0].(string); !strings.HasPrefix(at, origin+"/project/") {
		t.Errorf("the second tab left the project's page by itself: %s", at)
	}
	if after[2] != false {
		t.Errorf("behind the signed-out state the table's row is still readable in the page's text")
	}
	for _, r := range steps[len(steps)-1].Requests {
		if t.Failed() {
			t.Logf("  tab %d %s %s", r.Tab, r.ResourceType, r.URL)
		}
		u, err := url.Parse(r.URL)
		if err != nil {
			continue
		}
		if u.Host == issuer(t).Host || strings.HasPrefix(u.Host, issuer(t).Host+":") || strings.HasPrefix(u.Path, "/-/auth/login") {
			t.Errorf("after the log-out, tab %d asked %s://%s%s by itself", r.Tab, u.Scheme, u.Host, u.Path)
		}
	}
}
