//go:build reach && dash

package reach

// The service_role key and the database password in the dashboard: an owner
// or a developer reveals and copies the key, a read-only member never; an
// owner sets the database password from Database Settings or the Connect
// sheet, on a node with a pooler; a developer's exit leaves the key they
// could read valid unless the removal rotates it.

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

// The dashboard's sentences of the key and the password (Studio's patch
// series); the wording may move, the behaviour may not.
const (
	dashResetOwnerOnly   = "Only an owner of this project can reset the database password."
	dashNewPasswordShown = "New password shown until this sheet closes."
	dashResetDone        = "Database password reset started. Connections using the old password end within seconds."
	dashPolicyText       = "The password must be 32 to 128 characters long, each a printable ASCII character other than a space, with at least 8 different characters."
	// The reset dialog's notes: the password is generated, never typed.
	dashGeneratedNote      = "The new password is generated. Copy it now: it is not shown again after this dialog closes."
	dashGeneratedNoteSheet = "The new password is generated. It stays in the connection strings below until this sheet closes."
	dashStillReadable      = "which this member can still read"
	// The causes a busy refusal names (its minute count is not asserted).
	dashBusySettling = "is still settling"
	dashBusyQueued   = "is waiting to run"
	// The dialog's read-only field of the generated password, its controls,
	// and the confirm button (the last of its name: the Direct tab's opener
	// has the same name and comes first in the page).
	dashResetInput   = `[role="dialog"] input[aria-label="New password"]`
	dashResetAnother = `[role="dialog"] button:has-text("Generate another")`
	dashResetConfirm = `[role="dialog"] button:has-text("Reset database password") >> nth=-1`
	dashResetValue   = `document.querySelector('` + dashResetInput + `').value`
)

// dashGenerated is a generated password as the dialog makes it.
var dashGenerated = regexp.MustCompile(`^[A-Za-z0-9]{40}$`)

// dashTypeInto tries to change the generated password from the page as a
// person would, typing (the editing command a key press runs) and pasting,
// and answers the field's read-only state and its value before and after.
const dashTypeInto = `(() => {
  const f = document.querySelector('` + dashResetInput + `'), before = f.value;
  f.focus(); f.select();
  const typed = document.execCommand('insertText', false, 'Typed-By-A-Person-1234567890-abcdefgh');
  const dt = new DataTransfer(); dt.setData('text/plain', 'Pasted-By-A-Person-1234567890-abcdefgh');
  f.dispatchEvent(new ClipboardEvent('paste', {clipboardData: dt, bubbles: true, cancelable: true}));
  return JSON.stringify({readOnly: f.readOnly, before, after: f.value, typed});
})()`

// dashFieldFits measures the generated password's field: whether its value
// overflows it, whether the copy control's box meets the box of the value's
// text, and whether "Generate another" sits on a row below the field.
const dashFieldFits = `(() => {
  const f = document.querySelector('` + dashResetInput + `'), r = f.getBoundingClientRect(), cs = getComputedStyle(f);
  const ctx = document.createElement('canvas').getContext('2d');
  ctx.font = cs.font || (cs.fontSize + ' ' + cs.fontFamily);
  const left = r.left + parseFloat(cs.borderLeftWidth) + parseFloat(cs.paddingLeft);
  const text = {left, right: left + ctx.measureText(f.value).width, top: r.top, bottom: r.bottom};
  const isCopy = (b) => /copy/i.test(b.innerText + (b.getAttribute('aria-label') || ''));
  let e = f;
  while (e && ![...e.querySelectorAll('button')].some(isCopy)) e = e.parentElement;
  const c = e ? [...e.querySelectorAll('button')].find(isCopy).getBoundingClientRect() : null;
  const g = [...document.querySelectorAll('[role="dialog"] button')].find(b => b.innerText.trim() === 'Generate another');
  return JSON.stringify({scrollWidth: f.scrollWidth, clientWidth: f.clientWidth, length: f.value.length,
    copy: !!c, overlap: !!c && c.left < text.right && c.right > text.left && c.top < text.bottom && c.bottom > text.top,
    below: !!g && g.getBoundingClientRect().top >= r.bottom - 1, textRight: Math.round(text.right), copyLeft: c ? Math.round(c.left) : 0});
})()`

// dashFit is what dashFieldFits answers.
type dashFit struct {
	ScrollWidth, ClientWidth, Length int
	Copy, Overlap, Below             bool
	TextRight, CopyLeft              int
}

// dashFitsWhole fails t unless the dialog shows every character of the
// generated password, clear of its copy control, "Generate another" below.
func dashFitsWhole(t *testing.T, what string, v json.RawMessage) {
	t.Helper()
	var f dashFit
	if json.Unmarshal([]byte(dashStr1(v)), &f) != nil || f.Length != 40 {
		t.Errorf("%s: the field's measure: %s", what, v)
		return
	}
	if f.ScrollWidth > f.ClientWidth || !f.Copy || f.Overlap || !f.Below {
		t.Errorf("%s: the value overflows %v (%d > %d), copy control %v over the text %v (text ends at %d, copy starts at %d), Generate another below %v",
			what, f.ScrollWidth > f.ClientWidth, f.ScrollWidth, f.ClientWidth, f.Copy, f.Overlap, f.TextRight, f.CopyLeft, f.Below)
	}
	t.Logf("RECORD %s: field %d/%d px, text ends at %d, copy starts at %d, Generate another below %v", what, f.ScrollWidth, f.ClientWidth, f.TextRight, f.CopyLeft, f.Below)
}

// dashCopyGenerated presses the copy control beside the generated password.
const dashCopyGenerated = `(() => {
  let e = document.querySelector('` + dashResetInput + `');
  const copy = (n) => [...n.querySelectorAll('button')].find(b => /copy/i.test(b.innerText + (b.getAttribute('aria-label') || '')));
  while (e && !copy(e)) e = e.parentElement;
  if (!e) return false;
  copy(e).click();
  return true;
})()`

// dashKeyRoutes are the two routes that reveal the service_role key.
func dashKeyRoutes(ref string) []string {
	return []string{"/api/v1/projects/" + ref + "/api-keys?reveal=true", "/api/v1/projects/" + ref + "/api-keys/service_role?reveal=true"}
}

// dashKeyIn is the service_role key of a reveal answer, "" when it holds none.
func dashKeyIn(body []byte) string {
	var one struct {
		Name   string `json:"name"`
		APIKey string `json:"api_key"`
	}
	var list []struct {
		Name   string `json:"name"`
		APIKey string `json:"api_key"`
	}
	if json.Unmarshal(body, &list) == nil {
		for _, k := range list {
			if k.Name == "service_role" {
				return k.APIKey
			}
		}
		return ""
	}
	if json.Unmarshal(body, &one) == nil && one.Name == "service_role" {
		return one.APIKey
	}
	return ""
}

var dashAnyJWT = regexp.MustCompile(`eyJ[\w-]+\.[\w-]+\.[\w-]+`)

// dashJWTRoles is the role claim of every JWT text holds.
func dashJWTRoles(text string) []string {
	var roles []string
	for _, tok := range dashAnyJWT.FindAllString(text, -1) {
		var c struct{ Role string }
		b, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
		if err != nil || json.Unmarshal(b, &c) != nil {
			roles = append(roles, "?")
			continue
		}
		roles = append(roles, c.Role)
	}
	return roles
}

// dashPW is a throwaway password within the rule (41 characters) that holds
// every character a connection URI must encode and a double quote.
func dashPW(t testing.TB) string {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "Rk" + hex.EncodeToString(b) + `@:/?#%&+!'()*"z`
}

// dashMask replaces each password in s.
func dashMask(s string, pws ...string) string {
	for _, p := range pws {
		if p != "" {
			s = strings.ReplaceAll(strings.ReplaceAll(s, p, "[MASKED]"), url.QueryEscape(p), "[MASKED]")
		}
	}
	return s
}

// dashSetPassword is an owner's (or anyone's) PATCH of ref's database
// password through the gateway with session: status, code and message.
func dashSetPassword(t testing.TB, ref string, session *http.Cookie, pw string, h ...string) (int, string, string) {
	t.Helper()
	c := dash(t, ref, session)
	body, _ := json.Marshal(map[string]string{"password": pw})
	w := dashDo(t, c.H1, "PATCH", c.Origin+"/api/platform/projects/"+ref+"/db-password", string(body),
		append([]string{"Content-Type", "application/json"}, h...)...)
	var a struct{ Code, Message string }
	b := bodyOf(w)
	json.Unmarshal(b, &a)
	if strings.Contains(string(b), pw) || strings.Contains(w.Header.Get("Location"), pw) {
		t.Errorf("the PATCH's answer (%d) holds the password", w.StatusCode)
	}
	return w.StatusCode, a.Code, a.Message
}

// dashPoolLogins is whether pw logs in as postgres on ref's session and
// transaction ports. Each refused try counts toward the pooler's ban of this
// address: callers try a wrong password at most twice before an unban.
func dashPoolLogins(t testing.TB, ref, pw string) (session, transaction error) {
	t.Helper()
	return pooledLogin(t, ref, "postgres", pw, poolcfg.SessionPort), pooledLogin(t, ref, "postgres", pw, poolcfg.TxnPort)
}

// dashUnban clears the pooler's bans of ref (the tries of a refused password).
func dashUnban(t testing.TB, ref string) {
	t.Helper()
	if out, code := cli(t, "project", "pooler-unban", ref); code != 0 {
		t.Errorf("pooler-unban %s: exit %d: %s", ref, code, brief(out))
	}
}

// dashOldRefused waits until the old password is refused on both ports, at
// most within d of since, and returns when. A port is not tried again once
// it refused: an accepted login does not count toward the pooler's ban, so
// at most two refusals are made.
func dashOldRefused(t testing.TB, ref, old string, since time.Time, d time.Duration) time.Duration {
	t.Helper()
	defer dashUnban(t, ref)
	var s, x error
	for {
		if s == nil {
			s = pooledLogin(t, ref, "postgres", old, poolcfg.SessionPort)
		}
		if x == nil {
			x = pooledLogin(t, ref, "postgres", old, poolcfg.TxnPort)
		}
		took := time.Since(since)
		if s != nil && x != nil {
			if took > d {
				t.Errorf("the old password was refused on both ports only %v after the reset, want within %v", took.Round(time.Second), d)
			}
			return took
		}
		if took > d {
			t.Errorf("the old password still logs in %v after the reset (session %v, transaction %v)", d, s == nil, x == nil)
			return 0
		}
		time.Sleep(time.Second)
	}
}

// dashCLIHas is whether project connection prints pw for an owner (compared, never printed).
func dashCLIHas(t testing.TB, ref, pw string) bool {
	t.Helper()
	return connection(t, ref, dashcfg.RoleOwner, "session").Password == pw
}

// dashDoorWithin waits until the owner's dashboard runs a query on ref, at
// most d after since, and returns when.
func dashDoorWithin(t testing.TB, ref string, session *http.Cookie, since time.Time, d time.Duration) time.Duration {
	t.Helper()
	for {
		code, body := door(t, ref, session, "select 1 as reach_ok")
		if code == http.StatusOK {
			return time.Since(since)
		}
		if time.Since(since) > d {
			t.Errorf("the dashboard's own query %v after the reset: %d %s", time.Since(since).Round(time.Second), code, brief(body))
			return 0
		}
		time.Sleep(time.Second)
	}
}

// dashStringConnects logs in with a connection string as the sheet shows it:
// the pooler's name, verified against the node's CA, at its ingress address.
func dashStringConnects(t testing.TB, s, pw string) error {
	t.Helper()
	cfg, err := pgx.ParseConfig(s)
	if err != nil {
		return fmt.Errorf("does not parse: %s", dashMask(err.Error(), pw))
	}
	if cfg.Password != pw {
		return fmt.Errorf("its password is not the one set")
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(nodeCA(t)))
	if cfg.TLSConfig == nil || cfg.TLSConfig.ServerName != cfg.Host {
		return fmt.Errorf("does not ask for TLS verified under %s", cfg.Host)
	}
	cfg.Host, cfg.Fallbacks = poolcfg.Static(nodeConf(t)).PoolerIngress.String(), nil
	cfg.TLSConfig.RootCAs = roots
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	c, err := poolDial(t, cfg)
	if err != nil {
		return fmt.Errorf("%s", dashMask(err.Error(), pw))
	}
	defer c.Close(context.Background())
	if got, err := query1(c, "select 1"); err != nil || got != "1" {
		return fmt.Errorf("select 1: %q %v", got, err)
	}
	return nil
}

// dashNewestOp is ref's newest operation.
func dashNewestOp(t testing.TB, ref string) Op {
	t.Helper()
	out, code := cli(t, "op", "list", ref)
	var ops opsJSON
	if code != 0 || json.Unmarshal([]byte(out), &ops) != nil || len(ops.Operations) == 0 {
		t.Fatalf("op list %s: exit %d", ref, code)
	}
	return ops.Operations[0]
}

// dashCountReveals is how many requests of a requests step asked for a reveal.
func dashCountReveals(t testing.TB, v json.RawMessage) int {
	t.Helper()
	var rs []dashReq
	if err := json.Unmarshal(v, &rs); err != nil {
		t.Fatalf("requests: %v", err)
	}
	n := 0
	for _, q := range rs {
		if u, err := url.Parse(q.URL); err == nil && u.Query().Get("reveal") == "true" {
			n++
		}
	}
	return n
}

// dashPatches is the PATCHes of the database password route among a requests step's.
func dashPatches(t testing.TB, v json.RawMessage) []dashReq {
	t.Helper()
	var rs, out []dashReq
	if err := json.Unmarshal(v, &rs); err != nil {
		t.Fatalf("requests: %v", err)
	}
	for _, q := range rs {
		if strings.Contains(q.URL, "/db-password") {
			out = append(out, q)
		}
	}
	return out
}

// dashStr1 is a JSON string step value.
func dashStr1(v json.RawMessage) string {
	var s string
	json.Unmarshal(v, &s)
	return s
}

// TestDash31_KeyReveal: an owner's and a developer's reveal, on both key
// routes, carry the project's service_role key, which the project's API
// takes; a read-only member's carry none, and nothing it can read is a key
// of another role than anon. Forged and replayed purposes reveal nothing:
// another project's key through a developer's session, a developer's
// assertion claiming an owner's database password purpose, a purpose on a
// route it does not belong to, an assertion of ten minutes ago. On a node
// without a pooler an owner's database password request is 409 no_pooler and
// changes nothing.
func TestDash31_KeyReveal(t *testing.T) {
	A, B := fixtureAB(t)
	gatewayHasIssuer(t, A.Ref)
	gatewayHasIssuer(t, B.Ref)
	sessions := map[string]*http.Cookie{}
	for _, m := range dashSessionRoles {
		dashMemberLive(t, A.Ref, m.sub, m.role)
		sessions[m.role] = signIn(t, A.Ref, m.sub)
		c := dash(t, A.Ref, sessions[m.role])
		for _, p := range dashKeyRoutes(A.Ref) {
			w := dashDo(t, c.H1, "GET", c.Origin+p, "")
			body := bodyOf(w)
			key := dashKeyIn(body)
			if m.role == dashcfg.RoleReadOnly {
				if strings.Contains(string(body), A.ServiceKey) || key != "" {
					t.Errorf("%s GET %s: %d, holds the service key", m.role, pathOnly(p), w.StatusCode)
				}
				for _, r := range dashJWTRoles(string(body)) {
					if r != "anon" {
						t.Errorf("%s GET %s: a key of role %q", m.role, pathOnly(p), r)
					}
				}
				t.Logf("RECORD %s's reveal at %s: %d, no service key", m.role, strings.TrimPrefix(p, "/api/v1/projects/"+A.Ref), w.StatusCode)
				continue
			}
			if w.StatusCode != http.StatusOK || key != A.ServiceKey {
				t.Errorf("%s GET %s: %d, the service key %v", m.role, pathOnly(p), w.StatusCode, key == A.ServiceKey)
				continue
			}
			if cc := w.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
				t.Errorf("%s's reveal at %s: Cache-Control %q, want no-store", m.role, pathOnly(p), cc)
			}
		}
		// Without ?reveal=true no role gets the key.
		if w := dashDo(t, c.H1, "GET", c.Origin+"/api/v1/projects/"+A.Ref+"/api-keys", ""); strings.Contains(string(bodyOf(w)), A.ServiceKey) {
			t.Errorf("%s: the key list without reveal holds the service key", m.role)
		}
	}
	// The developer's revealed key is the project's: its API takes it.
	c := dash(t, A.Ref, sessions[dashcfg.RoleDeveloper])
	if key := dashKeyIn(bodyOf(dashDo(t, c.H1, "GET", c.Origin+dashKeyRoutes(A.Ref)[1], ""))); key == "" || apiStatus(t, A.Ref, key) != http.StatusOK {
		t.Errorf("the developer's revealed key does not pass A's API")
	}
	// A read-only member's anon key passes as anon only: whoami() answers the anon role.
	for _, r := range dashJWTRoles(A.AnonKey) {
		if r != "anon" {
			t.Errorf("the anon key's role: %q", r)
		}
	}

	t.Run("forged", func(t *testing.T) {
		dev := dash(t, A.Ref, sessions[dashcfg.RoleDeveloper])
		// A's developer session on B's host is no session there.
		onB := dash(t, B.Ref, sessions[dashcfg.RoleDeveloper])
		for _, p := range dashKeyRoutes(B.Ref) {
			if w := dashDo(t, onB.H1, "GET", onB.Origin+p, ""); w.StatusCode != http.StatusUnauthorized || strings.Contains(string(bodyOf(w)), B.ServiceKey) {
				t.Errorf("A's developer session on B's host, %s: %s", pathOnly(p), describe(w))
			}
		}
		// An assertion a developer forges for B's owner, on A's host, with B's routes.
		forged, err := dashAssert(dashNodeKey(t), dashAssertionFor(t, B.Ref, dashDeveloperA, dashcfg.RoleOwner, "reveal"), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range append(dashKeyRoutes(B.Ref), dashKeyRoutes(A.Ref)...) {
			w := dashDo(t, dev.H1, "GET", dev.Origin+p, "", "X-Supapace-Assertion", forged)
			if strings.Contains(string(bodyOf(w)), B.ServiceKey) {
				t.Errorf("a developer's forged assertion revealed B's key at %s: %d", pathOnly(p), w.StatusCode)
			}
		}
		// A read-only member's forged owner reveal, on the single-key route.
		ro := dash(t, A.Ref, sessions[dashcfg.RoleReadOnly])
		forgedRO, _ := dashAssert(dashNodeKey(t), dashAssertionFor(t, A.Ref, dashReadOnlyA, dashcfg.RoleOwner, "reveal"), time.Now())
		if w := dashDo(t, ro.H1, "GET", ro.Origin+dashKeyRoutes(A.Ref)[1], "", "X-Supapace-Assertion", forgedRO); strings.Contains(string(bodyOf(w)), A.ServiceKey) {
			t.Errorf("a read-only member's forged assertion revealed the key: %d", w.StatusCode)
		}
		// The database password route: a developer's forged owner assertion
		// with the password purpose is refused at the gateway; the password
		// breaks the rule, so a forgery that got through would still change
		// nothing (and answer bad_password, not owner_only).
		forgedPW, _ := dashAssert(dashNodeKey(t), dashAssertionFor(t, A.Ref, dashDeveloperA, dashcfg.RoleOwner, "dbpass"), time.Now())
		if st, code, _ := dashSetPassword(t, A.Ref, sessions[dashcfg.RoleDeveloper], "short", "X-Supapace-Assertion", forgedPW); st != http.StatusForbidden || code != "owner_only" {
			t.Errorf("a developer's forged password assertion: %d %s, want 403 owner_only", st, code)
		}
		if st, code, _ := dashSetPassword(t, A.Ref, sessions[dashcfg.RoleReadOnly], "short", "X-Supapace-Assertion", forgedPW); st != http.StatusForbidden || code != "read_only" {
			t.Errorf("a read-only member's forged password assertion: %d %s, want 403 read_only", st, code)
		}
		// An owner's request with a query is not the exact request: no purpose.
		own := dash(t, A.Ref, sessions[dashcfg.RoleOwner])
		w := dashDo(t, own.H1, "PATCH", own.Origin+"/api/platform/projects/"+A.Ref+"/db-password?via=query", `{"password":"short"}`, "Content-Type", "application/json")
		var a struct{ Code string }
		json.Unmarshal(bodyOf(w), &a)
		if (w.StatusCode != http.StatusForbidden && w.StatusCode != http.StatusBadRequest) || a.Code == "bad_password" || a.Code == "" {
			t.Errorf("an owner's PATCH with a query: %d %q, want a refusal before the rule", w.StatusCode, a.Code)
		}
		t.Logf("RECORD an owner's PATCH with a query: %d %s", w.StatusCode, a.Code)
		// Other spellings of the route: refused to a developer and a read-only
		// member at the gateway, 403 for the route's letters, the gateway's own
		// 400 for a path it does not take as written (the password breaks the
		// rule, so a request that got through would still change nothing).
		for _, path := range []string{"db%2Dpassword", "db%2dpassword", "DB-PASSWORD", "Db-Password", "db-Password",
			"db-password/", "db-password//", "db-password%2F", "./db-password"} {
			for _, role := range []string{dashcfg.RoleDeveloper, dashcfg.RoleReadOnly} {
				c := dash(t, A.Ref, sessions[role])
				w := dashDo(t, c.H1, "PATCH", c.Origin+"/api/platform/projects/"+A.Ref+"/"+path, `{"password":"short"}`, "Content-Type", "application/json")
				if w.StatusCode != http.StatusForbidden && !(w.StatusCode == http.StatusBadRequest && dashGatewayRefused(w, "bad_request")) {
					t.Errorf("a %s's PATCH of %s: %s, want the gateway's refusal", role, path, describe(w))
				}
			}
		}
		// A body over 1 KiB: 413 at the gateway, for an owner too.
		big := `{"password":"` + strings.Repeat("Ab1!", 300) + `"}`
		for _, role := range []string{dashcfg.RoleOwner, dashcfg.RoleDeveloper} {
			c := dash(t, A.Ref, sessions[role])
			w := dashDo(t, c.H1, "PATCH", c.Origin+"/api/platform/projects/"+A.Ref+"/db-password", big, "Content-Type", "application/json")
			if w.StatusCode != http.StatusRequestEntityTooLarge && (role == dashcfg.RoleOwner || w.StatusCode != http.StatusForbidden) {
				t.Errorf("a %s's PATCH with a body of %d bytes: %s, want 413", role, len(big), describe(w))
			}
			t.Logf("RECORD a %s's PATCH of %d bytes: %d", role, len(big), w.StatusCode)
		}
	})

	t.Run("socket", func(t *testing.T) {
		key := dashNodeKey(t)
		at := func(ref, sub, role, purpose string, when time.Time) string {
			return dashAssertFor(t, key, ref, sub, role, purpose, when)
		}
		now := time.Now()
		want := func(what, path, a string, status int, code string) {
			t.Helper()
			got, body := dashSocketCall(t, dashcfg.StudioUID, path, a)
			if got != status || code != "" && !strings.Contains(body, `"code":"`+code+`"`) {
				t.Errorf("%s: %d %s, want %d %s", what, got, dashQuiet(body), status, code)
			}
		}
		pw := "/v1/db-password"
		want("an owner's reveal purpose on the password route", pw, at(A.Ref, dashOwnerA, dashcfg.RoleOwner, "reveal", now), 403, "not_allowed")
		want("an owner without a purpose on the password route", pw, at(A.Ref, dashOwnerA, dashcfg.RoleOwner, "", now), 403, "not_allowed")
		want("a developer's password purpose", pw, at(A.Ref, dashDeveloperA, dashcfg.RoleDeveloper, "dbpass", now), 403, "not_owner")
		want("a read-only member's password purpose", pw, at(A.Ref, dashReadOnlyA, dashcfg.RoleReadOnly, "dbpass", now), 403, "")
		want("a developer claiming the owner role", pw, at(A.Ref, dashDeveloperA, dashcfg.RoleOwner, "dbpass", now), 403, "not_a_member")
		want("A's owner asserted on B", pw, at(B.Ref, dashOwnerA, dashcfg.RoleOwner, "dbpass", now), 403, "not_a_member")
		want("an owner's password assertion of ten minutes ago", pw, at(A.Ref, dashOwnerA, dashcfg.RoleOwner, "dbpass", now.Add(-10*time.Minute)), 401, "bad_assertion")
		want("a developer's reveal of ten minutes ago", "/v1/keys", at(A.Ref, dashDeveloperA, dashcfg.RoleDeveloper, "reveal", now.Add(-10*time.Minute)), 401, "bad_assertion")
		// Control: an owner's exact purpose, no body: refused only for its body,
		// or, on a node without a pooler, before it.
		if poolerLabel(t) != "" {
			want("control: an owner's password purpose without a body", pw, at(A.Ref, dashOwnerA, dashcfg.RoleOwner, "dbpass", now), 400, "bad_request")
		} else {
			want("an owner's password purpose on a node without a pooler", pw, at(A.Ref, dashOwnerA, dashcfg.RoleOwner, "dbpass", now), 409, "no_pooler")
		}
	})

	t.Run("no_pooler", func(t *testing.T) {
		if poolerLabel(t) != "" {
			t.Skip("the node has a pooler label")
		}
		before := string(platformSecret(t, A, "pg.postgres.password"))
		st, code, msg := dashSetPassword(t, A.Ref, sessions[dashcfg.RoleOwner], dashPW(t))
		if st != http.StatusConflict || code != "no_pooler" {
			t.Errorf("an owner's reset on a node without a pooler: %d %s %q, want 409 no_pooler", st, code, msg)
		}
		t.Logf("RECORD no pooler: %d %s %q", st, code, msg)
		if string(platformSecret(t, A, "pg.postgres.password")) != before {
			t.Errorf("a refused reset changed A's stored password")
		}
	})
}

// dashKeyPage reads the API keys page: the service_role field's value and
// placeholder, whether a value of the page or its markup is what the
// clipboard holds, and its controls.
const dashKeyPage = `JSON.stringify((() => {
  const ins = [...document.querySelectorAll('input')];
  const c = window.__copied || '';
  return {
    copied: c,
    shown: c !== '' && (ins.some(i => i.value === c) || document.documentElement.outerHTML.includes(c)),
    jwts: ins.filter(i => /^eyJ/.test(i.value)).length,
    placeholders: ins.map(i => i.placeholder).filter(p => p),
    reveal: [...document.querySelectorAll('button')].some(b => b.innerText.trim() === 'Reveal'),
    copy: !!document.querySelector('button[aria-label="Copy service_role key"]'),
    text: document.body.innerText,
  };
})())`

type dashKeyState struct {
	Copied       string
	Shown        bool
	JWTs         int
	Placeholders []string
	Reveal, Copy bool
	Text         string
}

// TestDash31_KeyReveal_Browser: as an owner and as a developer, the API keys
// page and the Connect sheet's Server tab ask for no reveal on their load;
// the copy control asks once and puts the project's key on the clipboard
// without showing it; Reveal asks once and shows it. In the sheet the key
// stays shown past ten seconds and is hidden by Hide, by a tab change and by
// the sheet's closing. A read-only member reads why it may not, has neither
// control, and asks for no reveal.
func TestDash31_KeyReveal_Browser(t *testing.T) {
	A, _ := fixtureAB(t)
	origin := "https://" + A.Ref + "." + needDash(t)
	home := origin + "/project/" + A.Ref
	page := home + "/settings/api-keys/legacy"
	const engine = "chromium"
	for _, m := range dashSessionRoles {
		dashMemberLive(t, A.Ref, m.sub, m.role)
	}
	readKeys := func(t *testing.T, v json.RawMessage) dashKeyState {
		t.Helper()
		var st dashKeyState
		if json.Unmarshal([]byte(dashStr1(v)), &st) != nil {
			t.Fatalf("the key page: %s", v)
		}
		return st
	}
	readSheet := func(t *testing.T, v json.RawMessage) dashSheetState {
		t.Helper()
		var st dashSheetState
		if json.Unmarshal([]byte(dashStr1(v)), &st) != nil || st.NoDialog {
			t.Fatalf("no sheet: %s", v)
		}
		return st
	}
	shownExpr := dashJWTShown(A.AnonKey)
	for _, m := range dashSessionRoles[:2] {
		t.Run(m.role, func(t *testing.T) {
			var s dashScript
			s.add(dashGoto(page), dashStep{"op": "wait", "contains": page, "text": "service_role"}, dashStep{"op": "pause", "ms": 3000})
			load := s.add(dashRequests())
			s.add(dashStep{"op": "eval", "expr": dashClipboard})
			s.add(dashClick(0, `button[aria-label="Copy service_role key"]`), dashStep{"op": "pause", "ms": 1500})
			copyReqs := s.add(dashRequests())
			copied := s.add(dashStep{"op": "eval", "expr": dashKeyPage})
			s.add(dashClick(0, `button:has-text("Reveal")`))
			s.add(dashStep{"op": "wait", "contains": page, "until": `[...document.querySelectorAll('input')].some(i => i.value === window.__copied)`})
			revealReqs := s.add(dashRequests())
			revealed := s.add(dashStep{"op": "eval", "expr": dashKeyPage})

			// The Server tab.
			s.add(dashGoto(home+"?showConnect=true&connectTab=server"),
				dashStep{"op": "wait", "contains": home, "until": dashUntilSheet("SUPABASE_SERVICE_ROLE_KEY")}, dashStep{"op": "pause", "ms": 1500})
			sheetLoad := s.add(dashRequests())
			s.add(dashStep{"op": "eval", "expr": dashClipboard})
			s.add(dashClick(0, `[role="dialog"] button[aria-label="Copy service_role key"]`), dashStep{"op": "pause", "ms": 1500})
			sheetCopyReqs := s.add(dashRequests())
			sheetCopied := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
			reveal := func() {
				s.add(dashClick(0, `[role="dialog"] button[aria-label="Reveal service_role key"]`))
				s.add(dashStep{"op": "wait", "contains": home, "until": shownExpr})
			}
			reveal()
			first := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
			s.add(dashStep{"op": "pause", "ms": 12000})
			kept := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
			s.add(dashClick(0, `[role="dialog"] button[aria-label="Hide service_role key"]`), dashStep{"op": "pause", "ms": 500})
			hidden := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
			reveal()
			s.add(dashClick(0, `[role="dialog"] button[aria-pressed]:has-text("Direct")`), dashStep{"op": "pause", "ms": 800})
			s.add(dashClick(0, `[role="dialog"] button[aria-pressed]:has-text("Server")`))
			s.add(dashStep{"op": "wait", "contains": home, "until": dashUntilSheet("SUPABASE_SERVICE_ROLE_KEY")}, dashStep{"op": "pause", "ms": 800})
			afterTab := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
			reveal()
			s.add(dashClick(0, `[role="dialog"] button:has-text("Close")`), dashStep{"op": "pause", "ms": 800})
			closed := s.add(dashStep{"op": "eval", "expr": `!document.querySelector('[role="dialog"]') && !(` + shownExpr + `)`})
			s.add(dashClick(0, `button[aria-label="Connect"]`))
			s.add(dashStep{"op": "wait", "contains": home, "until": `!!document.querySelector('[role="dialog"] button[aria-pressed]')`})
			s.add(dashClick(0, `[role="dialog"] button[aria-pressed]:has-text("Server")`))
			s.add(dashStep{"op": "wait", "contains": home, "until": dashUntilSheet("SUPABASE_SERVICE_ROLE_KEY")}, dashStep{"op": "pause", "ms": 800})
			reopened := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
			sheetReveals := s.add(dashRequests())
			errs := s.add(dashStep{"op": "errors"})
			v := dashWalkRun(t, engine, A.Ref, m.sub, s.s)

			// The API keys page.
			if n := dashCountReveals(t, v[load]); n != 0 {
				t.Errorf("the key page asked for %d reveals on its load", n)
			}
			if n := dashCountReveals(t, v[copyReqs]); n != 1 {
				t.Errorf("the key page's copy control: %d reveal requests, want 1", n)
			}
			cp := readKeys(t, v[copied])
			if cp.Copied != A.ServiceKey || cp.Shown || cp.JWTs != 1 {
				t.Errorf("after the copy control: the clipboard holds the key %v, the page shows it %v (%d keys shown, want the anon key only)",
					cp.Copied == A.ServiceKey, cp.Shown, cp.JWTs)
			}
			if cp.Copied != "" && apiStatus(t, A.Ref, cp.Copied) != http.StatusOK {
				t.Errorf("the copied key does not pass A's API")
			}
			if n := dashCountReveals(t, v[revealReqs]); n != 1 {
				t.Errorf("the key page's Reveal: %d reveal requests, want 1", n)
			}
			if rv := readKeys(t, v[revealed]); !rv.Shown || rv.JWTs != 2 {
				t.Errorf("after Reveal the key page does not show the key (%d keys shown)", rv.JWTs)
			}

			// The Server tab.
			if n := dashCountReveals(t, v[sheetLoad]); n != 0 {
				t.Errorf("the sheet asked for %d reveals on its load", n)
			}
			if n := dashCountReveals(t, v[sheetCopyReqs]); n != 1 {
				t.Errorf("the sheet's copy control: %d reveal requests, want 1", n)
			}
			sc := readSheet(t, v[sheetCopied])
			if sc.CopiedText != A.ServiceKey || slices.Contains(sc.Values, A.ServiceKey) || !sc.Reveal {
				t.Errorf("the sheet's copy control: the clipboard holds the key %v, shown %v", sc.CopiedText == A.ServiceKey, slices.Contains(sc.Values, A.ServiceKey))
			}
			f, k := readSheet(t, v[first]), readSheet(t, v[kept])
			if !slices.Contains(f.Values, A.ServiceKey) || !slices.Contains(k.Values, A.ServiceKey) || !k.Hide {
				t.Errorf("Reveal: shown %v, still shown %v later %v", slices.Contains(f.Values, A.ServiceKey), time.Duration(k.Millis-f.Millis)*time.Millisecond,
					slices.Contains(k.Values, A.ServiceKey))
			}
			for name, i := range map[string]int{"Hide": hidden, "a tab change": afterTab, "the sheet closed and opened again": reopened} {
				if h := readSheet(t, v[i]); slices.Contains(h.Values, A.ServiceKey) || !h.Reveal {
					t.Errorf("after %s the key is still shown", name)
				}
			}
			if string(v[closed]) != "true" {
				t.Errorf("the sheet's Close: a sheet or the key is still there")
			}
			if n := dashCountReveals(t, v[sheetReveals]); n != 3 {
				t.Errorf("three Reveal clicks in the sheet made %d reveal requests, want 3", n)
			}
			var es []any
			if json.Unmarshal(v[errs], &es) == nil && len(es) > 0 {
				t.Logf("FACT the page's errors: %v", es)
			}
		})
	}
	// A copy the control plane refuses leaves the clipboard as it was: a
	// developer whose page is open is lowered to read_only before the click.
	t.Run("refused_copy", func(t *testing.T) {
		const sub = "reach-copy-refused"
		dashMemberLive(t, A.Ref, sub, dashcfg.RoleDeveloper)
		t.Cleanup(func() { cli(t, "member", "remove", A.Ref, "--subject", sub, "--keep-db-password") })
		var s dashScript
		s.add(dashGoto(page), dashStep{"op": "wait", "contains": page, "text": "service_role"})
		s.add(dashStep{"op": "eval", "expr": dashClipboard}, dashStep{"op": "eval", "expr": "window.__copied = 'reach-untouched', true"})
		hasCopy := s.add(dashStep{"op": "eval", "expr": `!!document.querySelector('button[aria-label="Copy service_role key"]')`})
		s.add(dashStep{"op": "pause", "ms": 25000}) // the lowering below is in force by now
		s.add(dashRequests())
		s.add(dashClick(0, `button[aria-label="Copy service_role key"]`), dashStep{"op": "pause", "ms": 2000})
		reqs := s.add(dashRequests())
		after := s.add(dashStep{"op": "eval", "expr": "window.__copied"})
		toast := s.add(dashStep{"op": "eval", "expr": `[...document.querySelectorAll('[data-sonner-toast]')].map(e => e.innerText).join(' | ')`})
		lowered := make(chan string, 1)
		go func() {
			time.Sleep(12 * time.Second)
			r, err := run(cmdTimeout, nil, append([]string{cliBin}, "member", "set-role", A.Ref, "--subject", sub, "--role", "read_only", "--keep-db-password")...)
			lowered <- fmt.Sprintf("exit %d %v", r.code, err)
		}()
		v := dashWalkRun(t, engine, A.Ref, sub, s.s)
		if got := <-lowered; got != "exit 0 <nil>" {
			t.Fatalf("lowering the developer during the walk: %s", got)
		}
		if string(v[hasCopy]) != "true" {
			t.Fatalf("control: the developer's page has no copy control")
		}
		if n := dashCountReveals(t, v[reqs]); n != 1 {
			t.Errorf("the refused copy made %d reveal requests, want 1", n)
		}
		if got := dashStr1(v[after]); got != "reach-untouched" {
			t.Errorf("a refused copy changed the clipboard (it holds the key: %v)", got == A.ServiceKey)
		}
		t.Logf("RECORD a refused copy: the clipboard untouched; toast %q", dashStr1(v[toast]))
	})
	t.Run(dashcfg.RoleReadOnly, func(t *testing.T) {
		var s dashScript
		s.add(dashGoto(page), dashStep{"op": "wait", "contains": page, "text": "service_role"}, dashStep{"op": "pause", "ms": 3000})
		keys := s.add(dashStep{"op": "eval", "expr": dashKeyPage})
		s.add(dashGoto(home+"?showConnect=true&connectTab=server"),
			dashStep{"op": "wait", "contains": home, "until": dashUntilSheet("SUPABASE_SERVICE_ROLE_KEY")}, dashStep{"op": "pause", "ms": 1500})
		sheet := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
		controls := s.add(dashStep{"op": "eval", "expr": `!!document.querySelector('[role="dialog"] button[aria-label="Copy service_role key"]')`})
		reqs := s.add(dashRequests())
		v := dashWalkRun(t, engine, A.Ref, dashReadOnlyA, s.s)
		k := readKeys(t, v[keys])
		if !slices.Contains(k.Placeholders, dashRevealRoles) || k.Reveal || k.Copy || k.JWTs != 1 {
			t.Errorf("the key page, a read-only member's: placeholders %q, Reveal %v, copy control %v, %d keys shown",
				k.Placeholders, k.Reveal, k.Copy, k.JWTs)
		}
		sv := readSheet(t, v[sheet])
		if !strings.Contains(sv.Text, dashRevealRoles) || sv.Reveal || string(v[controls]) == "true" {
			t.Errorf("the Server tab, a read-only member's: the sentence %v, Reveal %v, copy control %s",
				strings.Contains(sv.Text, dashRevealRoles), sv.Reveal, v[controls])
		}
		if n := dashCountReveals(t, v[reqs]); n != 0 {
			t.Errorf("a read-only member's pages asked for %d reveals", n)
		}
	})
}

// dashPanelExpr reads Database Settings' password panel: its text and whether
// it offers the reset.
const dashPanelExpr = `JSON.stringify((e => e ? {text: e.innerText, reset: [...e.querySelectorAll('button')].some(b => b.innerText.includes('Reset password'))} : null)(document.querySelector('#database-password')))`

type dashPanel struct {
	Text  string
	Reset bool
}

// dashStorageExpr is whether the page's storage, cookies, caches or markup
// hold the password the page expression pw names, or its encoded form.
func dashStorageExpr(pw string) string {
	return `(async () => {
  const p = ` + pw + `, e = encodeURIComponent(p), has = (s) => s.includes(p) || s.includes(e);
  let cache = '';
  for (const k of await caches.keys()) for (const r of await (await caches.open(k)).keys()) cache += r.url;
  return JSON.stringify({local: has(JSON.stringify(Object.entries(localStorage))), session: has(JSON.stringify(Object.entries(sessionStorage))),
    cookie: has(document.cookie), cache: has(cache), markup: has(document.documentElement.outerHTML),
    idb: indexedDB.databases ? (await indexedDB.databases()).map(d => d.name) : []});
})()`
}

type dashStored struct {
	Local, Session, Cookie, Cache, Markup bool
	IDB                                   []string
}

// TestDash32_DBPassword_Browser: on a node with a pooler, an owner resets the
// database password from the Connect sheet's Direct tab and from Database
// Settings; the dialog offers a generated password only (40 letters and
// digits, read-only, copyable, another on request). After each: the old password is refused
// at the pooler within 30 s, the new one connects in session and transaction
// mode, project connection prints it, the dashboard's own queries work again
// within 60 s without a sign-out, and the control plane records who set it.
// The sheet shows the new password, percent-encoded, until it closes; no
// storage and no answer the page loaded holds it. A developer and a
// read-only member see the panel without the action and are refused; over
// the route, a password outside the rule (32 to 128 characters) or in use by
// the read-only login is refused, and one of special characters is taken
// and connects through the strings the sheet would show; a second reset at once is busy, and
// a developer removed right after a reset gets a password of its own, not the
// owner's. On a node without a pooler there is no panel and no reset action.
func TestDash32_DBPassword_Browser(t *testing.T) {
	A, _ := fixtureAB(t)
	const engine = "chromium"
	if poolerLabel(t) == "" {
		home := "https://" + A.Ref + "." + needDash(t) + "/project/" + A.Ref
		var s dashScript
		s.add(dashGoto(home+"/database/settings"), dashWaitHas(home+"/database/settings"), dashStep{"op": "pause", "ms": 4000})
		panel := s.add(dashStep{"op": "eval", "expr": dashPanelExpr})
		text := s.add(dashText())
		s.add(dashGoto(home+"?showConnect=true&connectTab=direct&method=session"),
			dashStep{"op": "wait", "contains": home, "until": dashUntilSheet(dashNoEndpoint)}, dashStep{"op": "pause", "ms": 800})
		sheet := s.add(dashStep{"op": "eval", "expr": `JSON.stringify([...document.querySelectorAll('[role="dialog"] button')].map(b => b.innerText.trim()))`})
		v := dashWalkRun(t, engine, A.Ref, dashOwnerA, s.s)
		if string(v[panel]) != `"null"` || strings.Contains(dashStr1(v[text]), "Reset database password") {
			t.Errorf("Database Settings on a node without a pooler: panel %s", v[panel])
		}
		if strings.Contains(dashStr1(v[sheet]), "Reset database password") {
			t.Errorf("the Direct tab on a node without a pooler offers the reset")
		}
		return
	}
	needPooler(t)
	t.Run("connect_sheet", func(t *testing.T) { dashResetFromSheet(t, engine) })
	t.Run("database_settings", func(t *testing.T) { dashResetFromSettings(t, engine) })
}

// dashPWMembers adds an owner, a developer and a read-only member of this
// run to ref and returns their subjects by role.
func dashPWMembers(t *testing.T, ref, tag string) map[string]string {
	t.Helper()
	subs := map[string]string{dashcfg.RoleOwner: "reach-pw-owner-" + tag, dashcfg.RoleDeveloper: "reach-pw-dev-" + tag, dashcfg.RoleReadOnly: "reach-pw-ro-" + tag}
	for role, sub := range subs {
		dashMemberLive(t, ref, sub, role)
	}
	return subs
}

// dashResetChecks is what holds after a reset set pw at since: the old
// password refused at the pooler within 30 s, the new one logs in on both
// ports, project connection prints it, the owner's dashboard queries again
// within 60 s, and the control plane names the member who set it.
func dashResetChecks(t *testing.T, ref, sub, old, pw string, owner *http.Cookie, since time.Time, logAt int64) {
	t.Helper()
	took := dashOldRefused(t, ref, old, since, 30*time.Second)
	t.Logf("RECORD (a) the old password refused at the pooler %v after the reset", took.Round(100*time.Millisecond))
	if s, x := dashPoolLogins(t, ref, pw); s != nil || x != nil {
		t.Errorf("(b) the new password: session %s, transaction %s", dashMask(fmt.Sprint(s), pw, old), dashMask(fmt.Sprint(x), pw, old))
	}
	if !dashCLIHas(t, ref, pw) {
		t.Errorf("(c) project connection does not print the new password")
	}
	took = dashDoorWithin(t, ref, owner, since, 60*time.Second)
	t.Logf("RECORD (d) the dashboard's own query answered %v after the reset", took.Round(100*time.Millisecond))
	// project connection records an issuance of its own: the dashboard's is the newest of its kind.
	rec, err := cpPsql("select login || '|' || role || '|' || asked_by from issuance where ref = '" + ref + "' and asked_by like 'dashboard %' order by id desc limit 1")
	if want := fmt.Sprintf("postgres|owner|dashboard %q %q", issuer(t).Iss, sub); err != nil || rec != want {
		t.Errorf("(e) the newest issuance of %s: %q %v, want %q", ref, rec, err, want)
	}
	op := dashNewestOp(t, ref)
	out, _ := cli(t, "op", "show", strconv.FormatInt(op.ID, 10))
	t.Logf("RECORD (e) the operator: issuance %q; op %d %s %s; op show names the member: %v", rec, op.ID, op.Kind, op.State, strings.Contains(out, sub))
	logs := logSince(t, logAt)
	if !strings.Contains(logs, "dashboard database password set") || !strings.Contains(logs, sub) {
		t.Errorf("(e) no daemon log line naming the reset and its member")
	}
	if strings.Contains(logs, pw) || strings.Contains(logs, url.QueryEscape(pw)) || strings.Contains(out, pw) {
		t.Errorf("the daemon's log or op show holds the new password")
	}
	if l, _ := run(cmdTimeout, nil, "docker", "logs", "--since", since.Add(-time.Minute).Format(time.RFC3339), dashcfg.StudioName); strings.Contains(l.stdout+l.stderr, pw) {
		t.Errorf("Studio's log holds the new password")
	}
}

// dashResetFromSheet: an owner sets the password from the Direct tab; the
// checks; the busy refusal; a developer removed at once.
func dashResetFromSheet(t *testing.T, engine string) {
	S := fixtureScratch(t)
	subs := dashPWMembers(t, S.Ref, "s")
	owner := signIn(t, S.Ref, subs[dashcfg.RoleOwner])
	home := "https://" + S.Ref + "." + needDash(t) + "/project/" + S.Ref
	old := connection(t, S.Ref, dashcfg.RoleOwner, "session").Password
	if s, x := dashPoolLogins(t, S.Ref, old); s != nil || x != nil {
		t.Fatalf("control: the old password before the reset: %v %v", s, x)
	}
	logAt := logSize(t)

	var s dashScript
	s.add(dashGoto(home+"?showConnect=true&connectTab=direct&method=session"),
		dashStep{"op": "wait", "contains": home, "until": dashUntilSheet("postgresql://")}, dashStep{"op": "pause", "ms": 1000})
	s.add(dashStep{"op": "eval", "expr": dashClipboard})
	s.add(dashRequests())
	s.add(dashClick(0, `[role="dialog"] button:has-text("Reset database password")`))
	s.add(dashStep{"op": "wait", "contains": home, "until": `!!document.querySelector('` + dashResetInput + `') && /^[A-Za-z0-9]{40}$/.test(` + dashResetValue + `)`})
	note := s.add(dashText())
	fitsSheet := s.add(dashStep{"op": "eval", "expr": dashFieldFits})
	first := s.add(dashStep{"op": "eval", "expr": dashResetValue})
	// Nothing a person types or pastes reaches the field.
	typed := s.add(dashStep{"op": "eval", "expr": dashTypeInto})
	s.add(dashClick(0, dashResetAnother), dashStep{"op": "pause", "ms": 500})
	another := s.add(dashStep{"op": "eval", "expr": dashResetValue})
	s.add(dashStep{"op": "eval", "expr": dashCopyGenerated}, dashStep{"op": "pause", "ms": 500})
	copied := s.add(dashStep{"op": "eval", "expr": "window.__copied || ''"})
	unsent := s.add(dashRequests())
	// Cancel forgets it: the dialog opened again holds another one.
	s.add(dashClick(0, `[role="dialog"] button:has-text("Cancel")`), dashStep{"op": "pause", "ms": 800})
	s.add(dashClick(0, `[role="dialog"] button:has-text("Reset database password")`))
	s.add(dashStep{"op": "wait", "contains": home, "until": `!!document.querySelector('` + dashResetInput + `') && /^[A-Za-z0-9]{40}$/.test(` + dashResetValue + `)`})
	gen := s.add(dashStep{"op": "eval", "expr": "(window.__gen = " + dashResetValue + ")"})
	s.add(dashClick(0, dashResetConfirm))
	s.add(dashStep{"op": "wait", "contains": home, "text": dashResetDone})
	at := s.add(dashClock())
	s.add(dashStep{"op": "pause", "ms": 1000})
	done := s.add(dashStep{"op": "eval", "expr": `[...document.querySelectorAll('[data-sonner-toast]')].map(e => e.innerText).join(' | ')`})
	session := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
	setReqs := s.add(dashRequests())
	s.add(dashClick(0, `[role="dialog"] [role="radio"]:has-text("Transaction pooler")`), dashStep{"op": "pause", "ms": 800})
	txn := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
	open := s.add(dashStep{"op": "eval", "expr": dashStorageExpr("window.__gen")})
	s.add(dashClick(0, `[role="dialog"] button:has-text("Close")`), dashStep{"op": "pause", "ms": 800})
	closed := s.add(dashStep{"op": "eval", "expr": dashStorageExpr("window.__gen")})
	s.add(dashClick(0, `button[aria-label="Connect"]`))
	s.add(dashStep{"op": "wait", "contains": home, "until": `!!document.querySelector('[role="dialog"] button[aria-pressed]')`})
	s.add(dashClick(0, `[role="dialog"] button[aria-pressed]:has-text("Direct")`))
	s.add(dashStep{"op": "wait", "contains": home, "until": dashUntilSheet("postgresql://")}, dashStep{"op": "pause", "ms": 800})
	reopened := s.add(dashStep{"op": "eval", "expr": dashSheetExpr})
	after := s.add(dashStep{"op": "eval", "expr": dashStorageExpr("window.__gen")})
	loaded := s.add(dashRequests())
	v := dashWalkRun(t, engine, S.Ref, subs[dashcfg.RoleOwner], s.s)
	pw := dashStr1(v[gen])
	var ms float64
	json.Unmarshal(v[at], &ms)
	since := time.UnixMilli(int64(ms))

	dashFitsWhole(t, "the Direct tab's dialog", v[fitsSheet])
	if !strings.Contains(dashStr1(v[note]), dashGeneratedNoteSheet) {
		t.Errorf("the Direct tab's dialog does not say %q", dashGeneratedNoteSheet)
	}
	g1, g2 := dashStr1(v[first]), dashStr1(v[another])
	if !dashGenerated.MatchString(g1) || !dashGenerated.MatchString(g2) || !dashGenerated.MatchString(pw) {
		t.Fatalf("the dialog's passwords are not 40 letters and digits (%d, %d, %d characters)", len(g1), len(g2), len(pw))
	}
	if g1 == g2 || pw == g2 {
		t.Errorf("Generate another, or the dialog opened again after Cancel, kept the same password: %v %v", g1 == g2, pw == g2)
	}
	var ty struct {
		ReadOnly      bool
		Before, After string
		Typed         bool
	}
	json.Unmarshal([]byte(dashStr1(v[typed])), &ty)
	if !ty.ReadOnly || ty.Before != g1 || ty.After != g1 {
		t.Errorf("the field takes typing or pasting: read-only %v, unchanged %v", ty.ReadOnly, ty.After == g1)
	}
	t.Logf("RECORD typing into the field: read-only %v, the editing command ran %v, value unchanged %v", ty.ReadOnly, ty.Typed, ty.After == g1)
	if got := dashStr1(v[copied]); got != g2 {
		t.Errorf("the copy control put %d characters on the clipboard, not the shown password", len(got))
	}
	if p := dashPatches(t, v[unsent]); len(p) != 0 {
		t.Errorf("the dialog sent %d requests before its confirm", len(p))
	}
	if got := dashStr1(v[done]); !strings.Contains(got, dashResetDone) {
		t.Errorf("the reset's toast reads %q, want %q", dashMask(got, pw), dashResetDone)
	}
	if p := dashPatches(t, v[setReqs]); len(p) != 1 || p[0].Method != http.MethodPatch || strings.Contains(p[0].URL, pw) {
		t.Errorf("the reset: %d requests to the route, want one PATCH with no password in its address", len(p))
	}
	// (f) the strings show the new password, encoded, in both modes; they connect.
	enc := url.QueryEscape(pw)
	for mode, i := range map[string]int{"session": session, "transaction": txn} {
		st := dashStateOf(t, v[i])
		port := map[string]int{"session": poolcfg.SessionPort, "transaction": poolcfg.TxnPort}[mode]
		want := strings.Replace(dashSheetString(t, S.Ref, dashcfg.RoleOwner, port), dashPlaceholder, enc, 1)
		if !slices.Contains(st.ConnectionString, want) || !strings.Contains(st.Text, dashNewPasswordShown) {
			t.Errorf("(f) %s: the sheet does not show the string with the new password encoded: %q", mode, dashMask(strings.Join(st.ConnectionString, " "), pw))
			continue
		}
		if err := dashStringConnects(t, want, pw); err != nil {
			t.Errorf("(f) %s: the shown string: %v", mode, err)
		} else {
			t.Logf("RECORD (f) the %s string as shown, with the new password encoded, answered select 1", mode)
		}
	}
	// Opened again (it keeps the last method): the placeholder, not the password.
	re := dashStateOf(t, v[reopened])
	if strings.Contains(re.Text, enc) || strings.Contains(re.Text, pw) || !slices.ContainsFunc(re.ConnectionString, func(c string) bool {
		return c == dashSheetString(t, S.Ref, dashcfg.RoleOwner, poolcfg.SessionPort) || c == dashSheetString(t, S.Ref, dashcfg.RoleOwner, poolcfg.TxnPort)
	}) {
		t.Errorf("(f) the sheet opened again does not show the placeholder: %q", dashMask(strings.Join(re.ConnectionString, " "), pw))
	}
	for name, i := range map[string]int{"open": open, "closed": closed, "opened again": after} {
		var st dashStored
		json.Unmarshal([]byte(dashStr1(v[i])), &st)
		if st.Local || st.Session || st.Cookie || st.Cache || (name != "open" && st.Markup) {
			t.Errorf("(f) the sheet %s: the password is in storage %+v", name, st)
		}
		if name == "open" {
			t.Logf("FACT the page's IndexedDB databases: %q", st.IDB)
		}
	}
	// The answers the page loaded, fetched again.
	rs := dashReqList(v[loaded])
	c := dash(t, S.Ref, owner)
	n := 0
	for _, q := range append(rs, dashReqList(v[setReqs])...) {
		u, err := url.Parse(q.URL)
		if err != nil || q.Method != http.MethodGet || !strings.HasPrefix(u.Path, "/api/") || u.Query().Get("reveal") == "true" {
			continue
		}
		n++
		if text := dashAnswerText(dashDo(t, c.H1, "GET", c.Origin+u.RequestURI(), "")); strings.Contains(text, pw) || strings.Contains(text, enc) {
			t.Errorf("(f) GET %s holds the new password", u.Path)
		}
	}
	t.Logf("FACT %d answers the page loaded were searched for the new password", n)

	dashResetChecks(t, S.Ref, subs[dashcfg.RoleOwner], old, pw, owner, since, logAt)
	chosen := dashNewestOp(t, S.Ref)

	// A second reset at once: busy, nothing stored.
	pw2 := dashPW(t)
	st, code, msg := dashSetPassword(t, S.Ref, owner, pw2)
	if st != http.StatusConflict || code != "busy" || !strings.Contains(msg, dashBusySettling) {
		t.Errorf("a second reset at once: %d %s %q, want 409 busy naming the settling change", st, code, msg)
	}
	t.Logf("RECORD busy: %d %s %q, %v after the first", st, code, msg, time.Since(since).Round(time.Second))
	var b dashScript
	b.add(dashGoto(home+"/database/settings"), dashStep{"op": "wait", "contains": home, "until": `!!document.querySelector('#database-password button')`})
	b.add(dashClick(0, `#database-password button:has-text("Reset password")`))
	b.add(dashStep{"op": "wait", "contains": home, "until": `!!document.querySelector('` + dashResetInput + `') && /^[A-Za-z0-9]{40}$/.test(` + dashResetValue + `)`})
	b.add(dashClick(0, dashResetConfirm))
	b.add(dashStep{"op": "wait", "contains": home, "until": `!!document.querySelector('[data-sonner-toast]')`}, dashStep{"op": "pause", "ms": 500})
	toast := b.add(dashStep{"op": "eval", "expr": `[...document.querySelectorAll('[data-sonner-toast]')].map(e => e.innerText).join(' | ')`})
	v = dashWalkRun(t, engine, S.Ref, subs[dashcfg.RoleOwner], b.s)
	if tt := dashStr1(v[toast]); msg == "" || !strings.Contains(tt, msg) {
		t.Errorf("the dialog's busy refusal reads %q, want the control plane's %q", tt, msg)
	} else {
		t.Logf("RECORD the dialog's busy refusal: %q", tt)
	}
	if !dashCLIHas(t, S.Ref, pw) {
		t.Errorf("a refused reset changed the password")
	}

	// A developer removed right after the reset, asking for the rotation:
	// its re-key is queued behind the owner's and makes a password of its own.
	d, out, rc := memberCLI(t, "member", "remove", S.Ref, "--subject", subs[dashcfg.RoleDeveloper], "--rotate-db-password")
	if rc != 0 || d.DBPassword == nil || d.DBPassword.Kept || d.DBStillValid != nil {
		t.Fatalf("member remove --rotate-db-password of the developer: exit %d: %s", rc, brief(out))
	}
	t.Logf("RECORD the removal right after the reset (%v after it, the node's settle time %v): service_key %s, still_valid %v",
		time.Since(since).Round(time.Second), rekeySettle(t), d.ServiceKey, d.StillValid != nil)
	op, ok := pollOp(t, chosen.ID, time.Now().Add(settleBound(t)))
	if !ok || op.State != "done" {
		t.Fatalf("the reset's operation %d: %s at %s", chosen.ID, op.State, op.Step)
	}
	t.Logf("RECORD the reset's operation %d done %v after the reset: no reset is accepted before", chosen.ID, time.Since(since).Round(time.Second))
	// The removal's re-key, queued or just started, is the cause now.
	st, code, msg = dashSetPassword(t, S.Ref, owner, dashPW(t))
	t.Logf("RECORD a reset right after the owner's re-key ended (the removal's re-key next): %d %s %q", st, code, msg)
	if st != http.StatusConflict || code != "busy" || !(strings.Contains(msg, dashBusyQueued) || strings.Contains(msg, dashBusySettling)) {
		t.Errorf("a reset beside the removal's re-key: %d %s %q, want 409 busy naming the member change's re-key", st, code, msg)
	}
	var mine Op
	for deadline := time.Now().Add(5 * time.Minute); ; time.Sleep(2 * time.Second) {
		mine = dashNewestOp(t, S.Ref)
		_, res := opDoc(t, mine.ID)
		if mine.ID != chosen.ID && mine.Kind == "rekey-login" && (res["rekeyed_at"] != nil || mine.State == "done") {
			break
		}
		if time.Now().After(deadline) || mine.State == "failed" {
			t.Fatalf("the removal's re-key did not run within 5 min of the owner's: %+v", mine)
		}
	}
	fresh := connection(t, S.Ref, dashcfg.RoleOwner, "session").Password
	if fresh == pw || fresh == old {
		t.Errorf("after the removal's re-key the password is the owner's chosen one %v, or the first one %v", fresh == pw, fresh == old)
	}
	if s, x := dashPoolLogins(t, S.Ref, fresh); s != nil || x != nil {
		t.Errorf("the removal's new password: %s %s", dashMask(fmt.Sprint(s), fresh), dashMask(fmt.Sprint(x), fresh))
	}
	if s, x := dashPoolLogins(t, S.Ref, pw); s == nil || x == nil {
		t.Errorf("the owner's chosen password still logs in after the removal's re-key")
	}
	dashUnban(t, S.Ref)
	t.Logf("RECORD the removal's re-key (op %d) made a password of its own %v after the reset", mine.ID, time.Since(since).Round(time.Second))
}

// dashResetFromSettings: role refusals and the panel as each role sees it,
// the rule's refusals, then an owner's generated password from Database
// Settings and the checks.
func dashResetFromSettings(t *testing.T, engine string) {
	S := fixtureScratch(t)
	subs := dashPWMembers(t, S.Ref, "d")
	sess := map[string]*http.Cookie{}
	for role, sub := range subs {
		sess[role] = signIn(t, S.Ref, sub)
	}
	home := "https://" + S.Ref + "." + needDash(t) + "/project/" + S.Ref
	settings := home + "/database/settings"
	old := connection(t, S.Ref, dashcfg.RoleOwner, "session").Password
	roPW := connection(t, S.Ref, dashcfg.RoleReadOnly, "session").Password
	if len(roPW) < 32 {
		t.Fatalf("the read-only login's password has %d characters: outside the rule, password_in_use cannot be reached", len(roPW))
	}

	// Refused, nothing changed.
	try := dashPW(t)
	for _, c := range []struct {
		role, pw, what string
		status         int
		code           string
	}{
		{dashcfg.RoleDeveloper, try, "a developer's", 403, "owner_only"},
		{dashcfg.RoleReadOnly, try, "a read-only member's", 403, "read_only"},
		{dashcfg.RoleOwner, "abcdefghijklmnopqrstuvwxyz01234", "31 characters", 400, "bad_password"},
		{dashcfg.RoleOwner, strings.Repeat("Ab1!", 32) + "x", "129 characters", 400, "bad_password"},
		{dashcfg.RoleOwner, "has a space Ab1!" + strings.Repeat("Cd2@", 5), "a space", 400, "bad_password"},
		{dashcfg.RoleOwner, "pässwörd-Ab1!xyz" + strings.Repeat("Cd2@", 5), "not ASCII", 400, "bad_password"},
		{dashcfg.RoleOwner, strings.Repeat("abcdefg", 5), "seven different characters", 400, "bad_password"},
		{dashcfg.RoleOwner, roPW, "the read-only login's password", 400, "password_in_use"},
	} {
		st, code, msg := dashSetPassword(t, S.Ref, sess[c.role], c.pw)
		if st != c.status || code != c.code || (c.code == "bad_password" && msg != dashPolicyText) {
			t.Errorf("%s: %d %s %q, want %d %s", c.what, st, code, dashMask(msg, c.pw, roPW), c.status, c.code)
		}
		if c.code == "password_in_use" {
			t.Logf("RECORD the read-only login's password as the owner's: %d %s %q", st, code, dashMask(msg, roPW))
		}
	}
	if s, x := dashPoolLogins(t, S.Ref, old); s != nil || x != nil || !dashCLIHas(t, S.Ref, old) {
		t.Fatalf("after the refusals the old password no longer logs in or is not the one issued: %v %v", s, x)
	}
	if err := pooledLogin(t, S.Ref, dashcfg.LoginRO, roPW, poolcfg.SessionPort); err != nil {
		t.Errorf("after the refusals the read-only login no longer logs in: %s", dashMask(err.Error(), roPW))
	}

	// A reset asked while the project is stopped: taken, and applied by the
	// project's start. It opens the busy window measured below.
	projectOp(t, "stop", S.Ref)
	stopped := dashPW(t)
	st, code, msg := dashSetPassword(t, S.Ref, sess[dashcfg.RoleOwner], stopped)
	first := time.Now()
	t.Logf("RECORD a reset with the project stopped: %d %s %q", st, code, msg)
	if st != http.StatusOK {
		t.Fatalf("a reset of a stopped project: %d %s %q", st, code, msg)
	}
	window := dashNewestOp(t, S.Ref)
	// The project's start is taken beside a settling re-key only.
	if !waitUntil(4*time.Minute, func() bool { op, res := opDoc(t, window.ID); return res["settle_after"] != nil || op.State == "done" }) {
		op, _ := opDoc(t, window.ID)
		t.Fatalf("the stopped project's reset, operation %d: %s at %s, not settling within 4 min: %s", window.ID, op.State, op.Step, brief(op.LastError))
	}
	t.Logf("RECORD the stopped project's reset is settling %v after it was asked", time.Since(first).Round(time.Second))
	projectOp(t, "start", S.Ref)
	if !waitUntil(90*time.Second, func() bool { return pooledLogin(t, S.Ref, "postgres", stopped, poolcfg.SessionPort) == nil }) {
		t.Fatalf("after the start the password set while stopped does not log in through the pooler within 90 s")
	}
	if !dashCLIHas(t, S.Ref, stopped) {
		t.Errorf("after the start project connection does not print the password set while stopped")
	}
	// The strings the sheet shows, with this password percent-encoded, connect.
	for _, port := range []int{poolcfg.SessionPort, poolcfg.TxnPort} {
		str := strings.Replace(dashSheetString(t, S.Ref, dashcfg.RoleOwner, port), dashPlaceholder, url.QueryEscape(stopped), 1)
		if err := dashStringConnects(t, str, stopped); err != nil {
			t.Errorf("the string of port %d with the special characters encoded: %v", port, err)
		} else {
			t.Logf("RECORD the string of port %d with ``@:/?#%%&+!'()*\"`` encoded answered select 1", port)
		}
	}
	dashOldRefused(t, S.Ref, old, first, 3*time.Minute)
	st, code, msg = dashSetPassword(t, S.Ref, sess[dashcfg.RoleOwner], dashPW(t))
	if st != http.StatusConflict || code != "busy" || !strings.Contains(msg, dashBusySettling) {
		t.Errorf("a reset after the stopped project's: %d %s %q, want 409 busy naming the settling change", st, code, msg)
	}
	t.Logf("RECORD the reset after the stopped project's asked %v after it (the node's settle time %v)", time.Since(first).Round(time.Second), rekeySettle(t))
	old = stopped
	// The window, measured once: the next reset is the dialog's below, asked
	// as soon as the operation has ended.
	if op, ok := pollOp(t, window.ID, time.Now().Add(settleBound(t))); !ok || op.State != "done" {
		t.Fatalf("the stopped project's reset, operation %d: %s at %s", window.ID, op.State, op.Step)
	}
	t.Logf("RECORD the reset's operation %d ended %v after it was asked", window.ID, time.Since(first).Round(time.Second))

	// The panel as a developer and a read-only member see it.
	for _, role := range []string{dashcfg.RoleDeveloper, dashcfg.RoleReadOnly} {
		var s dashScript
		s.add(dashGoto(settings), dashStep{"op": "wait", "contains": settings, "until": `!!document.querySelector('#database-password')`}, dashStep{"op": "pause", "ms": 1000})
		panel := s.add(dashStep{"op": "eval", "expr": dashPanelExpr})
		v := dashWalkRun(t, engine, S.Ref, subs[role], s.s)
		var p dashPanel
		if json.Unmarshal([]byte(dashStr1(v[panel])), &p) != nil || p.Reset || !strings.Contains(p.Text, dashResetOwnerOnly) {
			t.Errorf("the panel as %s: %+v, want the sentence and no reset", role, p)
		}
	}

	// An owner's generated password.
	logAt := logSize(t)
	var s dashScript
	s.add(dashGoto(settings), dashStep{"op": "wait", "contains": settings, "until": `!!document.querySelector('#database-password button')`})
	owned := s.add(dashStep{"op": "eval", "expr": dashPanelExpr})
	s.add(dashRequests())
	s.add(dashClick(0, `#database-password button:has-text("Reset password")`))
	s.add(dashStep{"op": "wait", "contains": settings, "until": `!!document.querySelector('` + dashResetInput + `') && /^[A-Za-z0-9]{40}$/.test(` + dashResetValue + `)`})
	note := s.add(dashText())
	fits := s.add(dashStep{"op": "eval", "expr": dashFieldFits})
	typed := s.add(dashStep{"op": "eval", "expr": dashTypeInto})
	s.add(dashClick(0, dashResetAnother), dashStep{"op": "pause", "ms": 500})
	gen := s.add(dashStep{"op": "eval", "expr": dashResetValue})
	s.add(dashClick(0, dashResetConfirm))
	s.add(dashStep{"op": "wait", "contains": settings, "text": dashResetDone})
	at := s.add(dashClock())
	reqs := s.add(dashRequests())
	s.add(dashStep{"op": "pause", "ms": 1000})
	gone := s.add(dashStep{"op": "eval", "expr": `!document.querySelector('` + dashResetInput + `')`})
	v := dashWalkRun(t, engine, S.Ref, subs[dashcfg.RoleOwner], s.s)
	pw := dashStr1(v[gen])
	var ms float64
	json.Unmarshal(v[at], &ms)
	since := time.UnixMilli(int64(ms))
	var p dashPanel
	if json.Unmarshal([]byte(dashStr1(v[owned])), &p) != nil || !p.Reset || strings.Contains(p.Text, dashResetOwnerOnly) {
		t.Errorf("the panel as an owner: %+v, want the reset", p)
	}
	if !dashGenerated.MatchString(pw) {
		t.Fatalf("the generated password is not 40 letters and digits (%d characters)", len(pw))
	}
	dashFitsWhole(t, "Database Settings' dialog", v[fits])
	if !strings.Contains(dashStr1(v[note]), dashGeneratedNote) {
		t.Errorf("Database Settings' dialog does not say %q", dashGeneratedNote)
	}
	var ty struct {
		ReadOnly      bool
		Before, After string
	}
	json.Unmarshal([]byte(dashStr1(v[typed])), &ty)
	if !ty.ReadOnly || ty.After != ty.Before || ty.Before == pw {
		t.Errorf("Database Settings' field: read-only %v, unchanged by typing %v, Generate another changed it %v", ty.ReadOnly, ty.After == ty.Before, ty.Before != pw)
	}
	t.Logf("RECORD the generated password: %d characters", len(pw))
	if r := dashPatches(t, v[reqs]); len(r) != 1 || r[0].Method != http.MethodPatch {
		t.Errorf("the reset: %d requests to the route, want one PATCH", len(r))
	}
	if string(v[gone]) != "true" {
		t.Errorf("the dialog is still open after the reset")
	}
	dashResetChecks(t, S.Ref, subs[dashcfg.RoleOwner], old, pw, sess[dashcfg.RoleOwner], since, logAt)

	t.Logf("RECORD the busy window: the next reset was accepted %v after the previous one was asked", since.Sub(first).Round(time.Second))
}

// dashStateOf is a sheet step's state.
func dashStateOf(t testing.TB, v json.RawMessage) dashSheetState {
	t.Helper()
	var st dashSheetState
	if json.Unmarshal([]byte(dashStr1(v)), &st) != nil || st.NoDialog {
		t.Fatalf("no sheet: %s", v)
	}
	return st
}

// dashReqList is a requests step's list.
func dashReqList(v json.RawMessage) []dashReq {
	var rs []dashReq
	json.Unmarshal(v, &rs)
	return rs
}

// TestDash33_DeveloperExit: a developer removed, or lowered to read_only,
// by the CLI or from the Team page, is told the service_role key it could
// read stays valid and how to rotate it, and the key it revealed still
// passes the API; removed with --rotate-service-key, that key is refused.
func TestDash33_DeveloperExit(t *testing.T) {
	needDash(t)
	S := scratchServed(t)
	revealAs := func(sub string) string {
		t.Helper()
		s := memberOn(t, S.Ref, sub, dashcfg.RoleDeveloper)
		c := dash(t, S.Ref, s)
		key := dashKeyIn(bodyOf(dashDo(t, c.H1, "GET", c.Origin+dashKeyRoutes(S.Ref)[1], "")))
		if key == "" || key != serviceKey(t, S.Ref) {
			t.Fatalf("%s's reveal: not the project's key", sub)
		}
		return key
	}
	says := func(what, text string) {
		t.Helper()
		if !strings.Contains(text, dashKeyStaysValid) || !strings.Contains(text, dashRotateServiceCmd) {
			t.Errorf("%s does not say the key stays valid and how to rotate it: %s", what, brief(text))
		}
	}

	key := revealAs("reach-exit-dev-1")
	d, out, code := memberCLI(t, "member", "remove", S.Ref, "--subject", "reach-exit-dev-1", "--keep-db-password")
	if code != 0 || d.ServiceKey != "unchanged" || d.StillValid == nil {
		t.Fatalf("member remove of a developer: exit %d: %s", code, brief(out))
	}
	says("the CLI's removal", *d.StillValid)
	t.Logf("RECORD the CLI's removal of a developer: %s", *d.StillValid)
	keyAnswers(t, S, key, http.StatusOK, time.Minute)

	// An owner lowered to developer with the key kept: the member can still read it.
	memberOn(t, S.Ref, "reach-exit-owner", dashcfg.RoleOwner)
	d, out, code = memberCLI(t, "member", "set-role", S.Ref, "--subject", "reach-exit-owner", "--role", "developer", "--keep-service-key", "--keep-db-password")
	if code != 0 || d.StillValid == nil || !strings.Contains(*d.StillValid, dashStillReadable) {
		t.Errorf("an owner lowered to developer with the key kept: exit %d: %s", code, brief(out))
	} else {
		t.Logf("RECORD an owner lowered to developer, the key kept: %s", *d.StillValid)
	}

	revealAs("reach-exit-dev-2")
	d, out, code = memberCLI(t, "member", "set-role", S.Ref, "--subject", "reach-exit-dev-2", "--role", "read_only", "--keep-db-password")
	if code != 0 || d.StillValid == nil {
		t.Fatalf("member set-role of a developer to read_only: exit %d: %s", code, brief(out))
	}
	says("the CLI's lowering", *d.StillValid)
	keyAnswers(t, S, key, http.StatusOK, time.Second)

	// The Team page.
	gatewayHasIssuer(t, "_")
	if out, code := dashAdminCLI(t, "add", dashAdminSub); code != 0 {
		t.Fatalf("dashboard admin add: exit %d: %s", code, brief(out))
	}
	t.Cleanup(func() { dashAdminCLI(t, "remove", dashAdminSub) })
	admin := signIn(t, "_", dashAdminSub)
	dashTeamUntil(t, "the Team page", admin, func(b string) bool { return b != "" })
	token := dashFormToken(admin)
	revealAs("reach-exit-dev-3")
	dashChange(t, admin, token, S.Ref, "reach-exit-dev-3", "none", dashDB(t, "removed_key"), "")
	revealAs("reach-exit-dev-4")
	dashChange(t, admin, token, S.Ref, "reach-exit-dev-4", "read_only", dashDB(t, "changed_key"), dashcfg.RoleReadOnly)
	keyAnswers(t, S, key, http.StatusOK, time.Second)
	t.Log("RECORD a developer's exit leaves the key valid: the CLI and the Team page say so")

	// --rotate-service-key.
	revealAs("reach-exit-dev-5")
	d, out, code = memberCLI(t, "member", "remove", S.Ref, "--subject", "reach-exit-dev-5", "--rotate-service-key", "--keep-db-password")
	if code != 0 || d.ServiceKey != "rotated" {
		t.Fatalf("member remove --rotate-service-key: exit %d: %s", code, brief(out))
	}
	took := keyAnswers(t, S, key, http.StatusUnauthorized, 5*time.Second)
	keyAnswers(t, S, serviceKey(t, S.Ref), http.StatusOK, time.Second)
	t.Logf("RECORD with --rotate-service-key the revealed key is refused %v after the answer", took.Round(time.Millisecond))
}
