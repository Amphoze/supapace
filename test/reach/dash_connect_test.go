//go:build reach && dash

package reach

// The connect sheet ("Connect to your project") as members meet it: what
// Studio's server gives each member role for it, and what the sheet shows in
// a browser, on a node with a pooler label and on one without; on a node with
// one, the string the sheet shows an owner connects once the operator's
// password is put in its placeholder.

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

// The sheet's own sentences (Studio's patch series).
const (
	dashNoEndpoint   = "This node has no database endpoint for clients. Connections from outside the node are not available here."
	dashRevealRoles  = "Only an owner or developer of this project can reveal this key"
	dashPasswordNote = "A project owner sets the database password under Database Settings; a project's owners and developers share it."
	dashReadOnlyNote = "The read-only login's password is issued by the platform's operator, and a project's read-only members share it."
	dashRootCertNote = "psql and other libpq clients need a root certificate for verify-full: set PGSSLROOTCERT=system (libpq 16 or later) or the path of your CA bundle."
	dashPlaceholder  = "[YOUR-PASSWORD]"
)

var dashJWT = regexp.MustCompile(`^eyJ[\w-]+\.[\w-]+\.[\w-]+$`)

// dashLoginOf is the platform login of a member role.
func dashLoginOf(role string) string {
	if role == dashcfg.RoleReadOnly {
		return dashcfg.LoginRO
	}
	return dashcfg.LoginRW
}

// dashPoolerWant is the settings answer's pooler for a member of ref with
// role: nil on a node without a pooler label.
func dashPoolerWant(t testing.TB, ref, role string) map[string]any {
	t.Helper()
	label := poolerLabel(t)
	if label == "" {
		return nil
	}
	return map[string]any{"host": poolcfg.Host(nodeConf(t).Domain, label, ref), "user": dashLoginOf(role) + "." + ref,
		"session_port": float64(poolcfg.SessionPort), "transaction_port": float64(poolcfg.TxnPort)}
}

// dashSheetString is the string the sheet shows a member of ref with role at port.
func dashSheetString(t testing.TB, ref, role string, port int) string {
	t.Helper()
	return dashSheetBase(t, ref, role, port) + "?sslmode=verify-full"
}

// dashSheetBase is a string of the sheet without its query.
func dashSheetBase(t testing.TB, ref, role string, port int) string {
	t.Helper()
	return fmt.Sprintf("postgresql://%s.%s:%s@%s:%d/postgres",
		dashLoginOf(role), ref, dashPlaceholder, poolcfg.Host(nodeConf(t).Domain, poolerLabel(t), ref), port)
}

// dashNoteOf is the password note a member of role reads.
func dashNoteOf(role string) string {
	if role == dashcfg.RoleReadOnly {
		return dashReadOnlyNote
	}
	return dashPasswordNote
}

// dashConnectLeak names the first secret text holds, or a connection string with a
// password; "" when none.
func dashConnectLeak(text string, secrets map[string]string) string {
	for name, s := range secrets {
		if len(s) >= 8 && strings.Contains(text, s) {
			return name
		}
	}
	if dashConnString.MatchString(text) {
		return "a connection string with a password"
	}
	return ""
}

// dashAnswerText is an answer's headers and body, as one text to search.
func dashAnswerText(w *http.Response) string {
	var b strings.Builder
	for k, vs := range w.Header {
		fmt.Fprintf(&b, "%s: %s\n", k, strings.Join(vs, ", "))
	}
	b.Write(bodyOf(w))
	return b.String()
}

// dashConnectSecrets is what no answer the sheet reads may hold: A's database
// password and service key, and on a node with a pooler the read-only login's
// password as the operator issues it.
func dashConnectSecrets(t testing.TB, A Project) map[string]string {
	t.Helper()
	s := map[string]string{"A's database password": A.PostgresPassword, "A's service key": A.ServiceKey}
	if poolerLabel(t) != "" {
		s["the read-only login's password"] = connection(t, A.Ref, dashcfg.RoleReadOnly, "session").Password
	}
	return s
}

// TestDash30_ConnectSheet: the settings answer Studio's server gives each
// member role carries the pooler's names and ports for that member's login
// exactly when the node has a pooler label, and null or nothing otherwise;
// none of the answers the sheet reads holds a password, the service key or a
// connection string with a password.
func TestDash30_ConnectSheet(t *testing.T) {
	A, _ := fixtureAB(t)
	gatewayHasIssuer(t, A.Ref)
	t.Logf("FACT the node's pooler label: %q", poolerLabel(t))
	secrets := dashConnectSecrets(t, A)
	reads := []string{
		"/api/platform/projects/" + A.Ref + "/settings",
		"/api/platform/projects/" + A.Ref + "/databases",
		"/api/platform/projects/" + A.Ref,
		"/api/platform/props/project/" + A.Ref + "/api",
		"/api/v1/projects/" + A.Ref + "/api-keys",
		"/api/v1/projects/" + A.Ref + "/api-keys/service_role",
	}
	for _, m := range dashSessionRoles {
		t.Run(m.role, func(t *testing.T) {
			// on a new node the fixture members reach the gateway a push after the setup
			dashMemberLive(t, A.Ref, m.sub, m.role)
			c := dash(t, A.Ref, signIn(t, A.Ref, m.sub))
			w := dashDo(t, c.H1, "GET", c.Origin+reads[0], "")
			if w.StatusCode != http.StatusOK {
				t.Fatalf("the settings answer: %s", describe(w))
			}
			var s map[string]json.RawMessage
			decode(t, "the settings answer", string(bodyOf(w)), &s)
			raw, present := s["pooler"]
			want := dashPoolerWant(t, A.Ref, m.role)
			switch {
			case want == nil && present && string(raw) != "null":
				t.Errorf("on a node without a pooler label the settings answer's pooler is %s, want null or none", raw)
			case want != nil:
				var got map[string]any
				if json.Unmarshal(raw, &got) != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("the settings answer's pooler: %s, want %v", raw, want)
				} else {
					t.Logf("RECORD %s's pooler: %s", m.role, raw)
				}
			}
			var codes []int
			for _, p := range reads {
				w := dashDo(t, c.H1, "GET", c.Origin+p, "")
				codes = append(codes, w.StatusCode)
				if leak := dashConnectLeak(dashAnswerText(w), secrets); leak != "" {
					t.Errorf("GET %s (%d) holds %s", p, w.StatusCode, leak)
				}
			}
			t.Logf("RECORD %s: the statuses of the sheet's reads %v", m.role, codes)
		})
	}
}

// dashSheetState is what a step reads of the open sheet.
type dashSheetState struct {
	Title, Text      string
	Modes, Selected  []string
	Radios, Values   []string
	Reveal, Hide     bool
	Copied           bool
	CopiedText       string  `json:"copiedText"`
	Millis           float64 `json:"at"` // the page's clock
	NoDialog         bool    `json:"noDialog"`
	ConnectionString []string
	// Clipped: an element showing the reveal-roles sentence is narrower than
	// its text (cut); null when none can be measured.
	Clipped *bool
}

// dashSheetExpr reads the open sheet: its title and text, the mode buttons
// (and the selected one), the radio items' labels, the values a copied prompt
// leaves out, the reveal and hide buttons of the service_role key, what a
// Copy prompt put on the clipboard, and the page's clock.
const dashSheetExpr = `(() => {
  const d = document.querySelector('[role="dialog"]');
  if (!d) return JSON.stringify({noDialog: true});
  const first = (e) => e.innerText.split('\n')[0].trim();
  return JSON.stringify({
    title: (h => h ? h.textContent : '')(d.querySelector('h2')),
    text: d.innerText,
    modes: [...d.querySelectorAll('button[aria-pressed]')].map(first),
    selected: [...d.querySelectorAll('button[aria-pressed="true"]')].map(first),
    radios: [...d.querySelectorAll('[role="radio"]')].map(first),
    values: [...d.querySelectorAll('[data-connect-prompt-ignore]')].map(e => e.textContent),
    reveal: !!d.querySelector('button[aria-label="Reveal service_role key"]'),
    hide: !!d.querySelector('button[aria-label="Hide service_role key"]'),
    copied: window.__copied !== undefined,
    copiedText: window.__copied || '',
    at: Date.now(),
    connectionString: d.innerText.match(/postgres(?:ql)?:\/\/[^\s"'\x60]+/g) || [],
    clipped: (ns => ns.length ? ns.some(e => e.scrollWidth > e.clientWidth + 1) : null)(
      [...d.querySelectorAll('*')].filter(e => e.children.length === 0 && e.clientWidth > 0 && e.textContent.includes('Only an owner or developer of this project can reveal this key'))),
  });
})()`

// dashClipboard keeps what the page writes to the clipboard in window.__copied.
const dashClipboard = `(() => {
  document.hasFocus = () => true;
  const keep = (t) => { window.__copied = t; return Promise.resolve(); };
  navigator.clipboard.writeText = keep;
  navigator.clipboard.write = async (items) => keep(await (await items[0].getType('text/plain')).text());
  return true;
})()`

// dashUntilSheet is true in the page once the open sheet's text holds one of texts.
func dashUntilSheet(texts ...string) string {
	b, _ := json.Marshal(texts)
	return `(d => !!d && ` + string(b) + `.some(s => d.innerText.includes(s)))(document.querySelector('[role="dialog"]'))`
}

// dashJWTShown is true in the page while a value of the sheet is a JWT other than the anon key.
func dashJWTShown(anon string) string {
	return `[...document.querySelectorAll('[role="dialog"] [data-connect-prompt-ignore]')].some(e => /^eyJ[\w-]+\.[\w-]+\.[\w-]+$/.test(e.textContent) && e.textContent !== ` + dashJS(anon) + `)`
}

// TestDash30_ConnectSheet_Browser: the sheet in Chromium. An owner sees the
// four tabs Framework, Server, Direct and ORM and no other; Direct and ORM
// show the pooler's strings with the password's placeholder and the note of
// the member's login on a node with a pooler label (Direct and Drizzle
// verify-full with the root certificate line, Prisma require with
// sslaccept=strict), the one sentence and no string on a node without;
// Server reveals the service_role key on a click, keeps it shown until Hide
// (no timer), and a copied prompt holds no key. A developer has the reveal
// and copy controls too; a read-only member reads the whole refusal, has
// neither, and its string names the read-only login, with its own note. Every answer the owner's sheet
// read, fetched again, holds no secret. The table editor's CLI export names
// the pooler's session string, or the sentence, never the API host. On a node
// with a pooler label the owner's strings, with the operator's password,
// connect in both modes.
func TestDash30_ConnectSheet_Browser(t *testing.T) {
	A, _ := fixtureAB(t)
	origin := "https://" + A.Ref + "." + needDash(t)
	home := origin + "/project/" + A.Ref
	pooled := poolerLabel(t) != ""
	t.Logf("FACT the node's pooler label: %q", poolerLabel(t))
	const engine = "chromium" // the sheet is the page's own script: one engine suffices
	sheet := func(s *dashScript, query string, until ...string) int {
		s.add(dashGoto(home+"?showConnect=true&"+query),
			dashStep{"op": "wait", "contains": home, "until": dashUntilSheet(until...)},
			dashStep{"op": "pause", "ms": 500})
		return s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
	}
	read := func(t *testing.T, v []json.RawMessage, i int) dashSheetState {
		t.Helper()
		var js string
		var st dashSheetState
		if json.Unmarshal(v[i], &js) != nil || json.Unmarshal([]byte(js), &st) != nil || st.NoDialog {
			t.Fatalf("step %d: no sheet: %s", i, v[i])
		}
		return st
	}
	dbState := []string{"postgresql://", dashNoEndpoint}
	// checkDB: Direct or ORM as the node is: the string at port with the
	// placeholder and the note, or the sentence and no string.
	checkDB := func(t *testing.T, what string, st dashSheetState, role string, port int) {
		t.Helper()
		if !pooled {
			if !strings.Contains(st.Text, dashNoEndpoint) || len(st.ConnectionString) != 0 || strings.Contains(st.Text, dashPlaceholder) {
				t.Errorf("%s on a node without a pooler: strings %q; text %s", what, st.ConnectionString, brief(st.Text))
			}
			return
		}
		want := dashSheetString(t, A.Ref, role, port)
		if !slices.Contains(st.ConnectionString, want) || strings.Contains(st.Text, dashNoEndpoint) {
			t.Errorf("%s: strings %q, want %s", what, st.ConnectionString, want)
		}
		if !strings.Contains(st.Text, dashNoteOf(role)) {
			t.Errorf("%s: no note %q: %s", what, dashNoteOf(role), brief(st.Text))
		}
		if !strings.Contains(st.Text, dashRootCertNote) {
			t.Errorf("%s: no root certificate note: %s", what, brief(st.Text))
		}
	}
	var owner struct{ session, transaction string }
	for _, m := range dashSessionRoles {
		dashMemberLive(t, A.Ref, m.sub, m.role)
	}

	t.Run("owner", func(t *testing.T) {
		var s dashScript
		direct := sheet(&s, "connectTab=direct&method=session", dbState...)
		directTx := sheet(&s, "connectTab=direct&method=transaction", dbState...)
		psql := sheet(&s, "connectTab=direct&method=session&type=psql", dbState[1], "psql")
		jdbc := sheet(&s, "connectTab=direct&method=session&type=jdbc", dbState[1], "jdbc:")
		prisma := sheet(&s, "connectTab=orms&framework=prisma", dbState...)
		drizzle := sheet(&s, "connectTab=orms&framework=drizzle", dbState...)
		server := sheet(&s, "connectTab=server", "SUPABASE_SERVICE_ROLE_KEY")
		s.add(dashStep{"op": "eval", "expr": dashClipboard})
		s.add(dashClick(0, `[role="dialog"] button[aria-label="Reveal service_role key"]`))
		s.add(dashStep{"op": "wait", "contains": home, "until": dashJWTShown(A.AnonKey)})
		revealed := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
		s.add(dashClick(0, `[role="dialog"] button:has-text("Copy prompt")`))
		s.add(dashStep{"op": "pause", "ms": 1000})
		copied := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
		// No timer hides it: still shown well past the ten seconds the sheet once kept it.
		s.add(dashStep{"op": "pause", "ms": 12000})
		kept := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
		s.add(dashClick(0, `[role="dialog"] button[aria-label="Hide service_role key"]`))
		s.add(dashStep{"op": "wait", "contains": home, "until": "!(" + dashJWTShown(A.AnonKey) + ")"})
		hidden := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
		reqs := s.add(dashRequests())
		errs := s.add(dashStep{"op": "errors"})
		v := dashWalkRun(t, engine, A.Ref, dashOwnerA, s.s)

		st := read(t, v, direct)
		if st.Title != "Connect to your project" {
			t.Errorf("the sheet's title: %q", st.Title)
		}
		if want := []string{"Framework", "Server", "Direct", "ORM"}; !slices.Equal(st.Modes, want) {
			t.Errorf("the sheet's tabs: %q, want %q", st.Modes, want)
		}
		if !slices.Equal(st.Selected, []string{"Direct"}) {
			t.Errorf("the selected tab: %q, want Direct", st.Selected)
		}
		if pooled && !slices.Equal(st.Radios, []string{"Session pooler", "Transaction pooler"}) &&
			!slices.Equal(st.Radios, []string{"Transaction pooler", "Session pooler"}) {
			t.Errorf("Direct's methods: %q, want the session and the transaction pooler only", st.Radios)
		}
		t.Logf("RECORD the owner's Direct: methods %q, strings %q", st.Radios, st.ConnectionString)
		checkDB(t, "Direct (session)", st, dashcfg.RoleOwner, poolcfg.SessionPort)
		stTx := read(t, v, directTx)
		checkDB(t, "Direct (transaction)", stTx, dashcfg.RoleOwner, poolcfg.TxnPort)
		// Other types of Direct: the pooler's host and login with the note, the
		// API host never a database host; JDBC without the libpq line.
		api := A.Ref + "." + nodeConf(t).Domain
		for name, i := range map[string]int{"PSQL": psql, "JDBC": jdbc} {
			o := read(t, v, i)
			if strings.Contains(o.Text, "@"+api) || strings.Contains(o.Text, "-h "+api) || strings.Contains(o.Text, "//"+api) {
				t.Errorf("Direct (%s): the API host %s as a database host: %s", name, api, brief(o.Text))
			}
			if !pooled {
				if !strings.Contains(o.Text, dashNoEndpoint) {
					t.Errorf("Direct (%s) on a node without a pooler: %s", name, brief(o.Text))
				}
				continue
			}
			host := poolcfg.Host(nodeConf(t).Domain, poolerLabel(t), A.Ref)
			if !strings.Contains(o.Text, host) || !strings.Contains(o.Text, dashcfg.LoginRW+"."+A.Ref) || !strings.Contains(o.Text, dashPasswordNote) {
				t.Errorf("Direct (%s): want %s, the login %s.%s and the note: %s", name, host, dashcfg.LoginRW, A.Ref, brief(o.Text))
			}
			if has := strings.Contains(o.Text, dashRootCertNote); has != (name != "JDBC") {
				t.Errorf("Direct (%s): the root certificate line shown %v", name, has)
			}
		}
		for name, i := range map[string]int{"ORM (Prisma)": prisma, "ORM (Drizzle)": drizzle} {
			o := read(t, v, i)
			if !slices.Equal(o.Selected, []string{"ORM"}) {
				t.Errorf("%s: the selected tab: %q", name, o.Selected)
			}
			if pooled {
				// Prisma: TLS as its engine reads it (require, the certificate
				// checked strictly), pgbouncer=true on the transaction port;
				// Drizzle: the pooler's verify-full strings.
				tx, ss := dashSheetString(t, A.Ref, dashcfg.RoleOwner, poolcfg.TxnPort), dashSheetString(t, A.Ref, dashcfg.RoleOwner, poolcfg.SessionPort)
				if i == prisma {
					tx = dashSheetBase(t, A.Ref, dashcfg.RoleOwner, poolcfg.TxnPort) + "?sslmode=require&sslaccept=strict&pgbouncer=true"
					ss = dashSheetBase(t, A.Ref, dashcfg.RoleOwner, poolcfg.SessionPort) + "?sslmode=require&sslaccept=strict"
					if !slices.Contains(o.ConnectionString, tx) || !slices.Contains(o.ConnectionString, ss) {
						t.Errorf("%s: strings %q, want %s and %s", name, o.ConnectionString, tx, ss)
					}
				}
				if len(o.ConnectionString) == 0 {
					t.Errorf("%s: no string: %s", name, brief(o.Text))
				}
				for _, cs := range o.ConnectionString {
					if cs != tx && cs != ss {
						t.Errorf("%s: a string not the pooler's: %s", name, cs)
					}
				}
				if !strings.Contains(o.Text, dashPasswordNote) {
					t.Errorf("%s: no note that the operator issues the password: %s", name, brief(o.Text))
				}
				t.Logf("RECORD %s: strings %q", name, o.ConnectionString)
			} else {
				checkDB(t, name, o, dashcfg.RoleOwner, 0)
			}
		}
		if pooled {
			owner.session, owner.transaction = dashSheetString(t, A.Ref, dashcfg.RoleOwner, poolcfg.SessionPort), dashSheetString(t, A.Ref, dashcfg.RoleOwner, poolcfg.TxnPort)
			if !slices.Contains(st.ConnectionString, owner.session) || !slices.Contains(stTx.ConnectionString, owner.transaction) {
				owner.session, owner.transaction = "", ""
			}
		}

		sv := read(t, v, server)
		for _, w := range []string{"npm install @supabase/supabase-js", "SUPABASE_URL=", "SUPABASE_ANON_KEY=", "SUPABASE_SERVICE_ROLE_KEY="} {
			if !strings.Contains(sv.Text, w) {
				t.Errorf("Server: no %q: %s", w, brief(sv.Text))
			}
		}
		if !sv.Reveal || strings.Contains(sv.Text, dashRevealRoles) || slices.Contains(sv.Values, A.ServiceKey) {
			t.Errorf("Server, an owner's, before a click: reveal button %v, values %s", sv.Reveal, redact(fmt.Sprintf("%q", sv.Values)))
		}
		rv := read(t, v, revealed)
		if !slices.Contains(rv.Values, A.ServiceKey) || !dashJWT.MatchString(A.ServiceKey) || !rv.Hide {
			t.Errorf("after Reveal: the service key is not shown (hide button %v)", rv.Hide)
		}
		cp := read(t, v, copied)
		switch {
		case !cp.Copied:
			t.Errorf("Copy prompt put nothing on the clipboard")
		default:
			t.Logf("RECORD the copied prompt, %d bytes, while the key was shown", len(cp.CopiedText))
			for name, k := range map[string]string{"the service key": A.ServiceKey, "the anon key": A.AnonKey} {
				if strings.Contains(cp.CopiedText, k) {
					t.Errorf("the copied prompt holds %s", name)
				}
			}
			if !strings.Contains(cp.CopiedText, "SUPABASE_SERVICE_ROLE_KEY") {
				t.Errorf("the copied prompt does not name the variables: %s", brief(cp.CopiedText))
			}
		}
		kp := read(t, v, kept)
		if took := time.Duration(kp.Millis-rv.Millis) * time.Millisecond; !slices.Contains(kp.Values, A.ServiceKey) || !kp.Hide {
			t.Errorf("%v after Reveal the key is no longer shown (hide button %v): want it shown until Hide", took.Round(100*time.Millisecond), kp.Hide)
		}
		if hd := read(t, v, hidden); slices.Contains(hd.Values, A.ServiceKey) || !hd.Reveal {
			t.Errorf("after Hide: reveal button %v, the key still shown %v", hd.Reveal, slices.Contains(hd.Values, A.ServiceKey))
		}
		var es []any
		if json.Unmarshal(v[errs], &es) == nil && len(es) > 0 {
			t.Logf("FACT the page's errors: %v", es)
		}

		// The answers the sheet read, fetched again with the owner's session.
		var rs []dashReq
		if err := json.Unmarshal(v[reqs], &rs); err != nil {
			t.Fatalf("the requests: %v", err)
		}
		secrets := dashConnectSecrets(t, A)
		c := dash(t, A.Ref, signIn(t, A.Ref, dashOwnerA))
		seen := map[string]bool{}
		for _, q := range rs {
			u, err := url.Parse(q.URL)
			if err != nil || "https://"+u.Host != origin || q.Method != http.MethodGet || !strings.HasPrefix(u.Path, "/api/") ||
				u.Query().Get("reveal") == "true" || seen[u.RequestURI()] {
				continue
			}
			seen[u.RequestURI()] = true
			w := dashDo(t, c.H1, "GET", origin+u.RequestURI(), "")
			text := dashAnswerText(w)
			if leak := dashConnectLeak(text, secrets); leak != "" {
				t.Errorf("GET %s (%d), which the sheet read, holds %s", u.Path, w.StatusCode, leak)
			}
		}
		t.Logf("FACT %d answers the owner's page read were searched", len(seen))
		if len(seen) == 0 {
			t.Errorf("no answer of the sheet was searched")
		}
		for _, i := range []int{direct, directTx, prisma, drizzle, server, revealed, kept, hidden} {
			if leak := dashConnectLeak(read(t, v, i).Text, map[string]string{"A's database password": A.PostgresPassword}); leak != "" {
				t.Errorf("step %d: the sheet shows %s", i, leak)
			}
		}
	})

	t.Run("developer", func(t *testing.T) {
		var s dashScript
		server := sheet(&s, "connectTab=server", "SUPABASE_SERVICE_ROLE_KEY")
		direct := sheet(&s, "connectTab=direct&method=session", dbState...)
		v := dashWalkRun(t, engine, A.Ref, dashDeveloperA, s.s)
		// A developer may reveal: the controls an owner has, the key not shown before a click.
		sv := read(t, v, server)
		if strings.Contains(sv.Text, dashRevealRoles) || !sv.Reveal || slices.Contains(sv.Values, A.ServiceKey) {
			t.Errorf("Server, a developer's: refusal %v, reveal button %v: %s", strings.Contains(sv.Text, dashRevealRoles), sv.Reveal, redact(brief(sv.Text)))
		}
		checkDB(t, "a developer's Direct", read(t, v, direct), dashcfg.RoleDeveloper, poolcfg.SessionPort)
	})

	t.Run("read_only", func(t *testing.T) {
		var s dashScript
		server := sheet(&s, "connectTab=server", "SUPABASE_SERVICE_ROLE_KEY")
		direct := sheet(&s, "connectTab=direct&method=session", dbState...)
		orm := sheet(&s, "connectTab=orms&framework=drizzle", dbState...)
		v := dashWalkRun(t, engine, A.Ref, dashReadOnlyA, s.s)
		sv := read(t, v, server)
		if !strings.Contains(sv.Text, dashRevealRoles) || sv.Reveal || sv.Hide {
			t.Errorf("Server, a read-only member's: reveal button %v: %s", sv.Reveal, brief(sv.Text))
		}
		switch {
		case sv.Clipped == nil:
			t.Logf("FACT the reveal-roles sentence's element could not be measured")
		case *sv.Clipped:
			t.Errorf("Server, a read-only member's: the reveal-roles sentence is cut short")
		}
		st := read(t, v, direct)
		checkDB(t, "a read-only member's Direct", st, dashcfg.RoleReadOnly, poolcfg.SessionPort)
		t.Logf("RECORD a read-only member's Direct: %q", st.ConnectionString)
		if o := read(t, v, orm); pooled && (!strings.Contains(o.Text, dashReadOnlyNote) || strings.Contains(o.Text, dashPasswordNote)) {
			t.Errorf("a read-only member's ORM: not the read-only login's note: %s", brief(o.Text))
		}
	})

	// The table editor's Export table via CLI, an owner's: the pooler's session
	// string without a password for psql and pg_dump, or the sentence; never
	// the API host as a database host.
	t.Run("export_cli", func(t *testing.T) {
		const table = "reach_connect_export"
		if _, err := sqlAs(t, A, "postgres", "create table if not exists public."+table+" (v int)"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sqlAs(t, A, "postgres", "drop table if exists public."+table) })
		oid, err := sqlAs(t, A, "postgres", "select 'public."+table+"'::regclass::oid::text")
		if err != nil {
			t.Fatal(err)
		}
		editor := home + "/editor/" + strings.TrimSpace(oid)
		var s dashScript
		s.add(dashGoto(editor), dashWaitHas(editor), dashStep{"op": "pause", "ms": 2000})
		s.add(dashClick(0, `button[aria-label="More options for `+table+`"]`))
		s.add(dashClick(0, `[role="menuitem"]:has-text("Export data")`))
		s.add(dashClick(0, `[role="menuitem"]:has-text("Export table via CLI")`))
		s.add(dashStep{"op": "wait", "contains": editor, "until": dashUntilSheet("psql", dashNoEndpoint)}, dashStep{"op": "pause", "ms": 500})
		csv := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
		sql := -1
		if pooled {
			s.add(dashClick(0, `[role="dialog"] [role="tab"]:has-text("As SQL")`))
			s.add(dashStep{"op": "wait", "contains": editor, "until": dashUntilSheet("pg_dump -d")}, dashStep{"op": "pause", "ms": 300})
			sql = s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
		}
		v := dashWalkRun(t, engine, A.Ref, dashOwnerA, s.s)
		api := A.Ref + "." + nodeConf(t).Domain
		texts := []string{read(t, v, csv).Text}
		if sql >= 0 {
			texts = append(texts, read(t, v, sql).Text)
		}
		for i, txt := range texts {
			if !strings.Contains(txt, "Export table data via CLI") {
				t.Errorf("export %d: not the CLI export dialog: %s", i, brief(txt))
			}
			if strings.Contains(txt, "@"+api) || strings.Contains(txt, "-h "+api) {
				t.Errorf("export %d: the API host %s as a database host: %s", i, api, brief(txt))
			}
			if dashConnString.MatchString(txt) || strings.Contains(txt, A.PostgresPassword) {
				t.Errorf("export %d: a password in the dialog", i)
			}
		}
		if !pooled {
			if !strings.Contains(texts[0], dashNoEndpoint) || strings.Contains(texts[0], "postgresql://") {
				t.Errorf("export without a pooler: %s", brief(texts[0]))
			}
			return
		}
		target := fmt.Sprintf(`"postgresql://%s.%s@%s:%d/postgres?sslmode=verify-full"`, dashcfg.LoginRW, A.Ref,
			poolcfg.Host(nodeConf(t).Domain, poolerLabel(t), A.Ref), poolcfg.SessionPort)
		if !strings.Contains(texts[0], "psql "+target) {
			t.Errorf("export as CSV: no psql %s: %s", target, brief(texts[0]))
		}
		if !strings.Contains(texts[1], "pg_dump -d "+target) {
			t.Errorf("export as SQL: no pg_dump -d %s: %s", target, brief(texts[1]))
		}
		if !strings.Contains(texts[0], "> '"+table+"_rows.csv'") || !strings.Contains(texts[0], "-c 'COPY (") {
			t.Errorf("export as CSV: the statement or the output file not single-quoted: %s", brief(texts[0]))
		}
		if !strings.Contains(texts[1], "--table='public."+table+"'") || !strings.Contains(texts[1], "> '"+table+"_rows.sql'") {
			t.Errorf("export as SQL: the table or the output file not single-quoted: %s", brief(texts[1]))
		}
		if !strings.Contains(texts[0], dashRootCertNote) {
			t.Errorf("export: no root certificate note")
		}
		t.Logf("RECORD the CLI export's target: %s", target)
	})

	t.Run("the_string_connects", func(t *testing.T) {
		needPooler(t)
		if owner.session == "" {
			t.Fatal("the owner's sheet did not show both strings")
		}
		pw := connection(t, A.Ref, dashcfg.RoleOwner, "session").Password
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(nodeCA(t))) {
			t.Fatal("the node's CA certificate does not parse")
		}
		mask := func(err error) string { return strings.ReplaceAll(err.Error(), pw, "[MASKED]") }
		for mode, s := range map[string]string{"session": owner.session, "transaction": owner.transaction} {
			// The placeholder's brackets are not valid in a URL's user part: the
			// password replaces them before the string is a URL.
			u, err := url.Parse(strings.Replace(s, dashPlaceholder, "placeholder", 1))
			if err != nil {
				t.Fatalf("%s: the sheet's string does not parse: %v", mode, err)
			}
			u.User = url.UserPassword(u.User.Username(), pw)
			cfg, err := pgx.ParseConfig(u.String())
			if err != nil {
				t.Fatalf("%s: the string with the password does not parse: %s", mode, mask(err))
			}
			host := cfg.Host
			if cfg.TLSConfig == nil || cfg.TLSConfig.ServerName != host || cfg.Password != pw {
				t.Fatalf("%s: the string does not ask for TLS verified under %s", mode, host)
			}
			// The pooler's name resolves to its ingress address on this node; the
			// certificate is still verified under that name, against the node's CA.
			cfg.Host, cfg.Fallbacks = poolcfg.Static(nodeConf(t)).PoolerIngress.String(), nil
			cfg.TLSConfig.RootCAs = roots
			cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
			c, err := poolDial(t, cfg)
			if err != nil {
				t.Fatalf("%s: the sheet's string with the operator's password: %s", mode, mask(err))
			}
			got, err := query1(c, "select 1")
			if err != nil || got != "1" {
				t.Errorf("%s: select 1: %q, %v", mode, got, err)
			}
			c.Close(context.Background())
			t.Logf("RECORD the owner's %s string (%s:%d as %s) answered select 1", mode, host, cfg.Port, cfg.User)
		}
	})
}
