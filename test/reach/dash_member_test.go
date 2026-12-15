//go:build reach && dash

package reach

// Membership on a dashboard node: the read-only member, a same-origin write,
// a member's removal and the service key's rotation, the query audit and
// membership changes. Every rotation is made on the scratch project: the
// fixtures' keys stay as TestMain loaded them.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

// pushBound is how soon a membership change is in force at the gateway: the
// push at the request, the gateway's reading once a second.
const pushBound = 5 * time.Second

// apiStatus is the status of p's API through the gateway with key as apikey
// and bearer.
func apiStatus(t testing.TB, ref, key string) int {
	t.Helper()
	h := http.Header{}
	h.Set("apikey", key)
	h.Set("Authorization", "Bearer "+key)
	return gatewayDo(t, Project{Ref: ref}, "GET", whoamiPath, h, nil).StatusCode
}

// upstreamStatus is the status of p's PostgREST, sent at its platform
// address from the gateway's network namespace, past the gateway.
func upstreamStatus(t testing.TB, p Project, key string) int {
	t.Helper()
	reached, status := postgrestDirect(t, p, key)
	if !reached {
		return 0 // no service there now (absent, or starting)
	}
	return status
}

// serviceKey is the project's current service_role token (project keys).
func serviceKey(t testing.TB, ref string) string {
	t.Helper()
	out, code := cli(t, "project", "keys", ref)
	if code != 0 {
		t.Fatalf("project keys %s: exit %d", ref, code)
	}
	var k keysJSON
	decode(t, "project keys", out, &k)
	return k.ServiceRoleKey
}

// keyAnswers waits within d until key gets want at the gateway and upstream,
// and returns how long that took.
func keyAnswers(t testing.TB, p Project, key string, want int, d time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for {
		g, u := apiStatus(t, p.Ref, key), upstreamStatus(t, p, key)
		if (g == http.StatusOK) == (want == http.StatusOK) && g != 0 && u == want {
			return time.Since(start)
		}
		if time.Since(start) > d {
			t.Fatalf("key of %s: gateway %d, upstream %d; want %d at both within %v", p.Ref, g, u, want, d)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// memberDoc is the answer document of a member write.
type memberDoc struct {
	Code       string  `json:"code"`
	Message    string  `json:"message"`
	Role       *string `json:"role"`
	ServiceKey string  `json:"service_key"`
	Rotation   *struct {
		Gateway string `json:"gateway"`
		Rest    string `json:"rest"`
	} `json:"rotation"`
	StillValid *string `json:"still_valid"`
	Jobs       *string `json:"jobs"`
	// The database password of the login the former role used: kept, or a
	// re-key submitted (operation_id) or queued; db_still_valid says a kept
	// postgres password of a member who no longer uses that login.
	DBPassword *struct {
		Login       string `json:"login"`
		OperationID int64  `json:"operation_id"`
		Queued      bool   `json:"queued"`
		Kept        bool   `json:"kept"`
	} `json:"db_password"`
	DBStillValid *string `json:"db_still_valid"`
}

func memberCLI(t testing.TB, args ...string) (memberDoc, string, int) {
	t.Helper()
	out, code := cli(t, args...)
	var d memberDoc
	json.Unmarshal([]byte(out), &d)
	return d, out, code
}

// refusedWithin waits within d until the session's SQL door on ref is
// refused by the gateway or Studio — 403 for a principal that is no member,
// 401 for a session the gateway no longer takes — and fails otherwise. A
// request the gateway closes unanswered counts as not yet refused.
func refusedWithin(t testing.TB, ref string, session *http.Cookie, d time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for {
		code, body := sqlDoorTry(t, ref, session, "select 1 as reach_ok")
		if code == http.StatusForbidden || code == http.StatusUnauthorized {
			return time.Since(start)
		}
		if time.Since(start) > d {
			t.Fatalf("a removed or changed member on %s: %d %s, want 401 or 403 within %v", ref, code, brief(body), d)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// memberOn adds sub to p with role and signs it in.
func memberOn(t testing.TB, ref, sub, role string) *http.Cookie {
	t.Helper()
	if dashRole(t, ref, issuer(t).Iss, sub) == "" {
		addMember(t, ref, sub, role)
	}
	gatewayHasIssuer(t, ref)
	s := signIn(t, ref, sub)
	// In force at the gateway: it reads the dashboard file once a second.
	for deadline := time.Now().Add(pushBound); ; time.Sleep(100 * time.Millisecond) {
		code, body := door(t, ref, s, "select 1 as reach_ok")
		if code == http.StatusOK {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s added to %s as %s: %d %s", sub, ref, role, code, brief(body))
		}
	}
}

// TestDash03_ReadOnly: the read-only member "reads every secret in the
// project; writes where PUBLIC may; and can stop the project's database
// server" — the first two parts and their limit, each with its control.
func TestDash03_ReadOnly(t *testing.T) {
	needDash(t)
	A, _ := fixtureAB(t)
	gatewayHasIssuer(t, A.Ref)
	ro, owner := signIn(t, A.Ref, dashReadOnlyA), signIn(t, A.Ref, dashOwnerA)
	for _, sql := range []string{
		"drop table if exists public.reach_ro_open, public.reach_ro_closed",
		"create table public.reach_ro_open (v text)", "create table public.reach_ro_closed (v text)",
		"grant select, insert on public.reach_ro_open to public",
		"drop role if exists reach_ro_target", "create role reach_ro_target login password 'reach-target-password'",
		"drop role if exists reach_ro_plain", "create role reach_ro_plain login password 'reach-plain-password'",
	} {
		if _, err := sqlAs(t, A, "postgres", sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	// Reads every secret: the stored verifier of the test's role.
	const verifier = "select rolpassword from pg_authid where rolname = 'reach_ro_target'"
	if code, body := door(t, A.Ref, ro, verifier); code != http.StatusOK || !strings.Contains(body, "SCRAM-SHA-256$") {
		t.Fatalf("the read-only member's read of a verifier: %d %s", code, brief(body))
	}
	if _, err := sqlAs(t, A, "reach_ro_plain", verifier); err == nil {
		t.Fatal("control: a login without that reach read the verifier")
	}
	// Writes where PUBLIC may, once the session's read-only setting is off.
	const open = "insert into public.reach_ro_open values ('ro')"
	if code, _ := door(t, A.Ref, ro, open); code == http.StatusOK {
		t.Fatal("control: the write passed with the read-only setting on")
	}
	if code, body := door(t, A.Ref, ro, "set transaction read write; "+open); code != http.StatusOK {
		t.Fatalf("a write PUBLIC may make, the setting off: %d %s", code, brief(body))
	}
	t.Log("residual recorded: the read-only member writes where PUBLIC may once it turns the session's read-only setting off")
	// And nowhere else, also with the setting off; the owner can.
	const closed = "set transaction read write; insert into public.reach_ro_closed values ('ro')"
	if code, _ := door(t, A.Ref, ro, closed); code == http.StatusOK {
		t.Fatal("the read-only member wrote a table without a PUBLIC grant")
	}
	if code, body := door(t, A.Ref, owner, "insert into public.reach_ro_closed values ('owner')"); code != http.StatusOK {
		t.Fatalf("control: the owner's write: %d %s", code, brief(body))
	}
	// Outside the database: the audit shows the read-only login, a reveal
	// answers nothing.
	recs := auditRecords(t, A.Ref, 50)
	if !strings.Contains(recs, `"role":"read_only"`) || !strings.Contains(recs, `"login":"`+dashcfg.LoginRO+`"`) {
		t.Fatalf("the audit does not show the read-only login: %s", brief(recs))
	}
	c := dash(t, A.Ref, ro)
	r := dashDo(t, c.H1, "GET", c.Origin+"/api/v1/projects/"+A.Ref+"/api-keys?reveal=true", "", "Connection", "close")
	if r.StatusCode == http.StatusOK && strings.Contains(string(bodyOf(r)), A.ServiceKey) {
		t.Fatal("the read-only member's reveal carries the service key")
	}
}

// TestDash04_SameOriginWrite: a same-origin dashboard write passes the
// gateway's same-origin rule and upstream's guard, and is made.
func TestDash04_SameOriginWrite(t *testing.T) {
	needDash(t)
	A, _ := fixtureAB(t)
	gatewayHasIssuer(t, A.Ref)
	owner := signIn(t, A.Ref, dashOwnerA)
	mark := "reach-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if _, err := sqlAs(t, A, "postgres", "create table if not exists public.reach_same_origin (v text)"); err != nil {
		t.Fatal(err)
	}
	if code, body := door(t, A.Ref, owner, "insert into public.reach_same_origin values ('"+mark+"')"); code != http.StatusOK {
		t.Fatalf("a same-origin write: %d %s", code, brief(body))
	}
	if out, err := sqlAs(t, A, "postgres", "select count(*) from public.reach_same_origin where v = '"+mark+"'"); err != nil || !strings.Contains(out, "1") {
		t.Fatalf("the write was not made: %q %v", out, err)
	}
}

// TestDash06_MemberRemoval: a removed member is refused within the push
// bound although its cookie verifies; a removed owner's key is rotated:
// refused at once at the gateway and upstream, the new key accepted at both,
// PostgREST and the cluster not restarted; ten rotations keep the container;
// a daemon stopped between the gateway's swap and the key set converges at
// its start; a removal whose push fails is not in force until a round.
func TestDash06_MemberRemoval(t *testing.T) {
	needDash(t)
	S := scratchServed(t)
	owner := memberOn(t, S.Ref, "reach-owner-6", dashcfg.RoleOwner)
	other := memberOn(t, S.Ref, "reach-developer-6", dashcfg.RoleDeveloper)
	old := S.ServiceKey
	keyAnswers(t, S, old, http.StatusOK, time.Minute) // control: the key works
	pg, rest := containerState(t, pgName(S)), containerState(t, restName(S))
	olderThanTheSignalRule(t, restName(S))

	submit := time.Now()
	d, out, code := memberCLI(t, "member", "remove", S.Ref, "--subject", "reach-owner-6")
	took := time.Since(submit)
	if code != 0 || d.ServiceKey != "rotated" || d.Rotation == nil || d.Rotation.Gateway != "done" || d.Rotation.Rest != "done" ||
		strings.Contains(strings.ToLower(out), "pending") {
		t.Fatalf("member remove of an owner: exit %d: %s", code, brief(out))
	}
	refusedAt := keyAnswers(t, S, old, http.StatusUnauthorized, 2*time.Second)
	t.Logf("old key refused at the gateway and upstream %v after the answer (request %v)", refusedAt, took)
	fresh := serviceKey(t, S.Ref)
	if fresh == old {
		t.Fatal("the service key was not rotated")
	}
	keyAnswers(t, S, fresh, http.StatusOK, time.Second)
	if p, r := containerState(t, pgName(S)), containerState(t, restName(S)); p != pg || r != rest {
		t.Fatalf("a container restarted: cluster %s → %s, PostgREST %s → %s", pg, p, rest, r)
	}
	refusedWithin(t, S.Ref, owner, pushBound)
	if code, body := door(t, S.Ref, other, "select 1 as reach_ok"); code != http.StatusOK {
		t.Fatalf("control: the remaining member: %d %s", code, brief(body))
	}
	// Another project's keys are untouched.
	A, _ := fixtureAB(t)
	keyAnswers(t, A, A.ServiceKey, http.StatusOK, time.Second)

	// Ten rotations in a row keep the container; the next ensure (a daemon
	// start's adoption) adopts it.
	for i := range 10 {
		out, code := cli(t, "project", "rotate-key", S.Ref, "--service")
		if code != 0 || !strings.Contains(out, `"rest":"done"`) {
			t.Fatalf("rotation %d: exit %d: %s", i, code, brief(out))
		}
	}
	key := serviceKey(t, S.Ref)
	keyAnswers(t, S, key, http.StatusOK, time.Second)
	keyAnswers(t, S, fresh, http.StatusUnauthorized, time.Second)
	restartDaemon(t)
	waitServed(t, S)
	if r := containerState(t, restName(S)); r != rest {
		t.Fatalf("PostgREST after ten rotations and a daemon start: %s, was %s", r, rest)
	}
	keyAnswers(t, S, key, http.StatusOK, time.Second)

	// The REST container absent (as a stopped or sleeping project has it):
	// skipped, and its next start serves the new key.
	docker(t, "rm", "-f", restName(S))
	out, code = cli(t, "project", "rotate-key", S.Ref, "--service")
	if code != 0 || !strings.Contains(out, `"rest":"skipped: no running service"`) {
		t.Fatalf("rotation without a REST container: exit %d: %s", code, brief(out))
	}
	gone := key
	key = serviceKey(t, S.Ref)
	if apiStatus(t, S.Ref, gone) == http.StatusOK {
		t.Fatal("the old key passes the gateway while the service is absent")
	}
	keyAnswers(t, S, key, http.StatusOK, dashRound) // the round starts it, from the store
	keyAnswers(t, S, gone, http.StatusUnauthorized, time.Second)

	// A stopped project (project stop): the rotation is made — the gateway's
	// entry keeps its state "stopped" and takes the new key, the REST service
	// is absent — and the project's start serves the new key and refuses the
	// old one, at the gateway and upstream.
	projectOp(t, "stop", S.Ref)
	memberOn(t, S.Ref, "reach-owner-6s", dashcfg.RoleOwner)
	beforeStop := serviceKey(t, S.Ref)
	d, out, code = memberCLI(t, "member", "remove", S.Ref, "--subject", "reach-owner-6s")
	if code != 0 || d.ServiceKey != "rotated" || d.Rotation == nil || d.Rotation.Gateway != "done" ||
		d.Rotation.Rest != "skipped: no running service" {
		t.Fatalf("member remove of an owner on a stopped project: exit %d: %s", code, brief(out))
	}
	if st := apiStatus(t, S.Ref, beforeStop); st == http.StatusOK {
		t.Fatal("a stopped project answers the old key")
	}
	projectOp(t, "start", S.Ref)
	waitServed(t, S)
	key = serviceKey(t, S.Ref)
	keyAnswers(t, S, key, http.StatusOK, time.Minute)
	keyAnswers(t, S, beforeStop, http.StatusUnauthorized, time.Second)

	// The crash case: the daemon stopped at the failpoint between the
	// gateway's swap and the key set. After its start, without an operator,
	// the old key is refused at the gateway at once and the new one works
	// upstream — and the old one is refused there too.
	t.Cleanup(func() { os.Remove(paths.Failpoint()) })
	if err := os.WriteFile(paths.Failpoint(), []byte("rotate:after-swap"), 0o600); err != nil {
		t.Fatal(err)
	}
	pid := daemonPid(t)
	before := key
	cli(t, "project", "rotate-key", S.Ref, "--service") // the daemon ends inside the request
	waitDaemonBack(t, pid, 4*time.Minute)
	if _, err := os.Stat(paths.Failpoint()); !os.IsNotExist(err) {
		t.Fatalf("the failpoint was not reached (%v)", err)
	}
	key = serviceKey(t, S.Ref)
	if key == before {
		t.Fatal("the stopped rotation committed nothing")
	}
	if apiStatus(t, S.Ref, before) == http.StatusOK {
		t.Fatal("after the start the old key passes the gateway")
	}
	conv := keyAnswers(t, S, key, http.StatusOK, 2*dashRound)
	keyAnswers(t, S, before, http.StatusUnauthorized, time.Second)
	t.Logf("crash case: the new key served upstream %v after the daemon answered again", conv)
	if r := containerState(t, restName(S)); r == "" {
		t.Fatal("no PostgREST after the crash case")
	}

	// A removal whose push fails exits non-zero, says not in force, and is in
	// force after one round.
	sub := "reach-pushfail-6"
	memberOn(t, S.Ref, sub, dashcfg.RoleDeveloper)
	file := dashcfg.PathsFor(paths).DashboardFile()
	unblock := blockDashboardFile(t, file)
	_, out, code = memberCLI(t, "member", "remove", S.Ref, "--subject", sub)
	if code == 0 || !strings.Contains(out, "not_in_force") || !strings.Contains(out, "not yet in force") {
		t.Fatalf("member remove with the push failing: exit %d: %s", code, brief(out))
	}
	unblock()
	inForceWithin(t, dashRound)
	if dashRole(t, S.Ref, issuer(t).Iss, sub) != "" {
		t.Fatal("the removal was lost")
	}
}

// blockDashboardFile puts a directory that is not empty in the dashboard
// file's place, so that a push's rename fails; the returned function (also a
// cleanup) puts the file back.
func blockDashboardFile(t testing.TB, file string) func() {
	t.Helper()
	if err := os.Rename(file, file+".reach"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(file, "blocked"), 0o700); err != nil {
		t.Fatal(err)
	}
	restore := func() {
		os.RemoveAll(file)
		if _, err := os.Lstat(file); err != nil {
			os.Rename(file+".reach", file)
		}
		os.Remove(file + ".reach")
	}
	t.Cleanup(restore)
	return restore
}

// inForceWithin waits until supapace dashboard show reports the file in
// force.
func inForceWithin(t testing.TB, d time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(d); ; time.Sleep(2 * time.Second) {
		out, code := cli(t, "dashboard", "show")
		var s struct {
			InForce bool `json:"in_force"`
		}
		json.Unmarshal([]byte(out), &s)
		if code == 0 && s.InForce {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the dashboard file is not in force within %v: exit %d: %s", d, code, brief(out))
		}
	}
}

// auditRecords is supapace project audit REF --tail n, as printed.
func auditRecords(t testing.TB, ref string, n int) string {
	t.Helper()
	out, code := cli(t, "project", "audit", ref, "--tail", strconv.Itoa(n))
	if code != 0 {
		t.Fatalf("project audit %s: exit %d: %s", ref, code, brief(out))
	}
	return out
}

// TestDash08_QueryAudit: a statement from the SQL door, from the lints and
// from type generation each leave a record with the member's principal and
// role; the audit is returned with control characters removed; with the
// audit file unwritable a statement is refused 503 audit_unavailable and
// the cluster's statement statistics show that it did not run.
func TestDash08_QueryAudit(t *testing.T) {
	needDash(t)
	A, _ := fixtureAB(t)
	gatewayHasIssuer(t, A.Ref)
	owner := signIn(t, A.Ref, dashOwnerA)
	mark := "reach_audit_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if code, body := door(t, A.Ref, owner, "select '"+mark+"\x01' as v"); code != http.StatusOK {
		t.Fatalf("the SQL door: %d %s", code, brief(body))
	}
	c := dash(t, A.Ref, owner)
	for _, p := range []string{"/api/platform/projects/" + A.Ref + "/run-lints", "/api/v1/projects/" + A.Ref + "/types/typescript"} {
		if r := dashDo(t, c.H1, "GET", c.Origin+p, "", "Connection", "close"); r.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s", p, describe(r))
		}
	}
	recs := auditRecords(t, A.Ref, 100)
	for _, want := range []string{`"sub":"` + dashOwnerA + `"`, `"role":"owner"`, `"kind":"query"`, `"kind":"typegen"`, `"sql_sha256":"`} {
		if !strings.Contains(recs, want) {
			t.Fatalf("the audit lacks %s: %s", want, brief(recs))
		}
	}
	if strings.ContainsAny(recs, "\x00\x01\x1b") {
		t.Fatal("the audit as printed carries a control character")
	}

	// The audit file unwritable: refused, and not run.
	dir := filepath.Join(dashcfg.PathsFor(paths).DataDir(), A.Ref)
	file := filepath.Join(dir, "audit.log")
	if err := os.Rename(file, file+".reach"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(file, "blocked"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(file); os.Rename(file+".reach", file) })
	unique := "select 4242 as " + mark
	code, body := door(t, A.Ref, owner, unique)
	if code != http.StatusServiceUnavailable || !strings.Contains(body, "audit_unavailable") {
		t.Fatalf("a statement without its record: %d %s", code, brief(body))
	}
	if out, err := sqlAs(t, A, "postgres", "select count(*) from pg_stat_statements where query like '%"+mark+"%' and query not like '%pg_stat_statements%'"); err != nil || strings.TrimSpace(out) != "0" {
		t.Fatalf("the statement without its record ran: %q %v", out, err)
	}
	os.RemoveAll(file)
	os.Rename(file+".reach", file)
	if code, _ := door(t, A.Ref, owner, unique); code != http.StatusOK { // control
		t.Fatalf("control: with the file back the statement answers %d", code)
	}
}

// TestDash13_MembershipChanges: removal and demotion within the push bound
// with a cookie that still verifies; a revocation, also of a session issued
// in the revocation's own second; a removed member added again (the limit
// stated: its old cookie is accepted again, until a revocation); the
// revealed key refused after the default rotation and accepted with the key
// kept; a read_only member changed to developer has the read-only role's
// job stopped.
func TestDash13_MembershipChanges(t *testing.T) {
	needDash(t)
	_, B := fixtureAB(t)
	S := scratchServed(t)
	iss := issuer(t).Iss

	// Removal within the bound; the same principal's session on B works.
	sub := "reach-member-13"
	s := memberOn(t, S.Ref, sub, dashcfg.RoleDeveloper)
	b := memberOn(t, B.Ref, sub, dashcfg.RoleDeveloper)
	t.Cleanup(func() { cli(t, "member", "remove", B.Ref, "--subject", sub) })
	if _, out, code := memberCLI(t, "member", "remove", S.Ref, "--subject", sub); code != 0 {
		t.Fatalf("member remove: exit %d: %s", code, brief(out))
	}
	refusedWithin(t, S.Ref, s, pushBound)
	if code, body := door(t, B.Ref, b, "select 1 as reach_ok"); code != http.StatusOK {
		t.Fatalf("the principal's session on B: %d %s", code, brief(body))
	}
	// Added again: the cookie of before the removal is accepted again (the
	// stated limit) — until a revocation, re-added or not.
	addMember(t, S.Ref, sub, dashcfg.RoleDeveloper)
	for deadline := time.Now().Add(pushBound); ; time.Sleep(100 * time.Millisecond) {
		if code, _ := door(t, S.Ref, s, "select 1 as reach_ok"); code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("re-added: the earlier cookie is not accepted again (the stated limit changed?)")
		}
	}
	t.Log("limit recorded: a removed member added again is admitted with a session cookie kept from before the removal")

	// A revocation ends every earlier session of the principal on every
	// project — also one issued in the revocation's own second.
	same := signIn(t, S.Ref, sub)
	if out, code := cli(t, "dashboard", "revoke", iss, sub); code != 0 {
		t.Fatalf("dashboard revoke: exit %d: %s", code, brief(out))
	}
	for _, c := range []struct {
		ref string
		k   *http.Cookie
	}{{S.Ref, s}, {S.Ref, same}, {B.Ref, b}} {
		refusedWithin(t, c.ref, c.k, pushBound)
	}
	time.Sleep(1100 * time.Millisecond) // a session of a later second
	if code, body := door(t, S.Ref, signIn(t, S.Ref, sub), "select 1 as reach_ok"); code != http.StatusOK {
		t.Fatalf("control: a session issued after the revocation: %d %s", code, brief(body))
	}

	// Demotion to read_only within the bound: a write without a PUBLIC grant
	// fails; the same write as developer passed (control).
	if _, err := sqlAs(t, S, "postgres", "create table if not exists public.reach_demote (v text)"); err != nil {
		t.Fatal(err)
	}
	w := signIn(t, S.Ref, sub)
	const write = "set transaction read write; insert into public.reach_demote values ('x')"
	if code, body := door(t, S.Ref, w, write); code != http.StatusOK {
		t.Fatalf("control: the developer's write: %d %s", code, brief(body))
	}
	if _, out, code := memberCLI(t, "member", "set-role", S.Ref, "--subject", sub, "--role", dashcfg.RoleReadOnly); code != 0 {
		t.Fatalf("member set-role: exit %d: %s", code, brief(out))
	}
	for deadline := time.Now().Add(pushBound); ; time.Sleep(100 * time.Millisecond) {
		if code, _ := door(t, S.Ref, w, write); code != http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("demoted to read_only: the write still passes")
		}
	}

	// The revealed key after an owner's removal: refused by default, accepted
	// with the key kept (the named residual).
	memberOn(t, S.Ref, "reach-owner-13a", dashcfg.RoleOwner)
	memberOn(t, S.Ref, "reach-owner-13b", dashcfg.RoleOwner)
	revealed := serviceKey(t, S.Ref)
	d, out, code := memberCLI(t, "member", "remove", S.Ref, "--subject", "reach-owner-13a", "--keep-service-key")
	if code != 0 || d.ServiceKey != "kept" || d.StillValid == nil || apiStatus(t, S.Ref, revealed) != http.StatusOK {
		t.Fatalf("removal with the key kept: exit %d: %s", code, brief(out))
	}
	t.Log("residual recorded: with --keep-service-key the removed owner's revealed key stays valid until rotated")
	d, out, code = memberCLI(t, "member", "remove", S.Ref, "--subject", "reach-owner-13b")
	if code != 0 || d.ServiceKey != "rotated" || apiStatus(t, S.Ref, revealed) == http.StatusOK {
		t.Fatalf("removal by default: exit %d: %s", code, brief(out))
	}
	for _, args := range [][]string{{"member", "list", S.Ref}, {"project", "show", S.Ref}} {
		if out, _ := cli(t, args...); strings.Contains(strings.ToLower(out), "pending") {
			t.Fatalf("%s prints a pending step: %s", strings.Join(args, " "), brief(out))
		}
	}

	// A read_only member changed to developer: the read-only role's job is
	// stopped as a removed one's is, the owner's job runs on (the control).
	ro := memberOn(t, S.Ref, "reach-ro-13", dashcfg.RoleReadOnly)
	jobs := cronJobs(t, S, ro, "reach_cron_role")
	d, out, code = memberCLI(t, "member", "set-role", S.Ref, "--subject", "reach-ro-13", "--role", dashcfg.RoleDeveloper)
	if code != 0 || d.Jobs == nil || *d.Jobs != "ran" {
		t.Fatalf("read_only to developer: exit %d: %s", code, brief(out))
	}
	jobs.stoppedAfterTheSecondRun(t)

	t.Run("restore_parked", func(t *testing.T) {
		// A restore needs backups: the dash jobs' projects are at layout 1
		// (SUPAPACE_LAYOUT=1); the svc job runs this test at layout 2.
		if l := layoutOf(t, S.Ref); l != 2 {
			t.Skipf("the project is at layout %d: no backups to restore (the svc job runs this at layout 2)", l)
		}
		restoreClauses(t, S)
	})
}

// cronRun is a scheduled job of the read-only login and one of the owner's,
// each recording its runs in the test's table, and a long statement of the
// read-only login.
type cronRun struct {
	p     Project
	table string
}

// cronJobs schedules, through the read-only member's SQL door as the
// read-only login, a job that runs every second and records each run; the
// same job as the project's owner role; and starts a long statement as the
// read-only login.
func cronJobs(t testing.TB, p Project, ro *http.Cookie, table string) cronRun {
	t.Helper()
	for _, sql := range []string{
		"create extension if not exists pg_cron",
		"drop table if exists public." + table, "create table public." + table + " (who text, at timestamptz default now())",
		"grant insert on public." + table + " to public",
	} {
		if _, err := sqlAs(t, p, "supabase_admin", sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	job := func(who string) string {
		// The job runs as the role that scheduled it, in its default
		// transaction mode: the read-only login's turns writing on itself.
		return fmt.Sprintf("select cron.schedule('%s_%s', '1 seconds', $$set transaction read write; insert into public.%s (who) values ('%s')$$)", table, who, table, who)
	}
	if code, body := door(t, p.Ref, ro, "set transaction read write; "+job("ro")); code != http.StatusOK {
		t.Fatalf("the read-only login's job: %d %s", code, brief(body))
	}
	if _, err := sqlAs(t, p, "postgres", job("owner")); err != nil {
		t.Fatalf("the owner's job: %v", err)
	}
	sleeper := dash(t, p.Ref, ro)
	sleepBody, _ := json.Marshal(map[string]string{"query": "select pg_sleep(600)"})
	go func() { // ends with the role's backends
		req, _ := http.NewRequest("POST", sleeper.Origin+"/api/platform/pg-meta/"+p.Ref+"/query", strings.NewReader(string(sleepBody)))
		req.Header.Set("Content-Type", "application/json")
		if r, err := sleeper.H1.Do(req); err == nil {
			r.Body.Close()
		}
	}()
	c := cronRun{p, table}
	sleeping := func() string {
		out, _ := sqlAs(t, p, "supabase_admin", "select count(*) from pg_stat_activity where usename = '"+dashcfg.LoginRO+"' and query like '%pg_sleep%' and query not like '%pg_stat_activity%'")
		return strings.TrimSpace(out)
	}
	for deadline := time.Now().Add(30 * time.Second); c.runs(t, "ro") < 2 || c.runs(t, "owner") < 2 || sleeping() == "0"; time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			st, _ := sqlAs(t, p, "supabase_admin", "select string_agg(status || ': ' || coalesce(return_message, ''), '; ') from (select * from cron.job_run_details order by runid desc limit 4) d")
			t.Fatalf("the scheduled jobs do not run (runs: ro %d, owner %d; last: %s), or the long statement is not running (%s)", c.runs(t, "ro"), c.runs(t, "owner"), brief(st), sleeping())
		}
	}
	return c
}

func (c cronRun) runs(t testing.TB, who string) int {
	t.Helper()
	out, err := sqlAs(t, c.p, "postgres", "select count(*) from public."+c.table+" where who = '"+who+"'")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(out))
	return n
}

// stoppedAfterTheSecondRun waits out the clean-up's second run (its delay
// after the change), then: the role's job does not run and has no row, its
// sleeping statement has ended, the owner's job runs on. A large object of
// the role is logged as the residual "read-only leftovers".
func (c cronRun) stoppedAfterTheSecondRun(t testing.TB) {
	t.Helper()
	delay := time.Duration(dashcfg.Limits.StudioHeaderMS)*time.Millisecond + 2*time.Second
	time.Sleep(delay + dashRound/5)
	for deadline := time.Now().Add(dashRound); ; time.Sleep(2 * time.Second) {
		rows, _ := sqlAs(t, c.p, "supabase_admin", "select count(*) from cron.job where username = '"+dashcfg.LoginRO+"'")
		sleeping, _ := sqlAs(t, c.p, "supabase_admin", "select count(*) from pg_stat_activity where usename = '"+dashcfg.LoginRO+"' and query like '%pg_sleep%' and query not like '%pg_stat_activity%'")
		if strings.TrimSpace(rows) == "0" && strings.TrimSpace(sleeping) == "0" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the read-only role's job rows %s, sleeping statements %s, a round after the second run", rows, sleeping)
		}
	}
	ro, owner := c.runs(t, "ro"), c.runs(t, "owner")
	time.Sleep(3 * time.Second)
	if c.runs(t, "ro") != ro {
		t.Fatal("the read-only role's job still runs")
	}
	if c.runs(t, "owner") <= owner {
		t.Fatal("control: the owner's job stopped too")
	}
	if out, err := sqlAs(t, c.p, "supabase_admin", "select count(*) from pg_largeobject_metadata m join pg_roles r on r.oid = m.lomowner where r.rolname = '"+dashcfg.LoginRO+"'"); err == nil {
		t.Logf("read-only leftovers: large objects of the login: %s", strings.TrimSpace(out))
	}
}

// restoreClauses: with a restore parked on the project the removal and the
// gateway's refusal of the old key are at once, the restore's last step
// renders the new key, nothing pending is printed; on a project a failed
// restore left restoring the rotation starts nothing.
func restoreClauses(t *testing.T, S Project) {
	// An earlier member change that re-keyed a shared login (a read_only
	// member's ends rotate the read-only one; a rotation asked for, postgres):
	// one re-key, and the changes made while it ran queued as one more
	// behind it. A restore is refused until the last has ended (each waits
	// the node's settle time).
	deadline, last := time.Now().Add(2*settleBound(t)+5*time.Minute), int64(0)
	for op := dashNewestOp(t, S.Ref); op.Kind == "rekey-login" && op.ID != last; op = dashNewestOp(t, S.Ref) {
		if st, ok := pollOp(t, op.ID, deadline); !ok || st.State != "done" {
			t.Fatalf("the re-key before the restore: %s at %s", st.State, st.Step)
		}
		last = op.ID
		time.Sleep(dashRound) // a queued re-key is submitted in a later round of the daemon (7 s and 38 s seen)
	}
	sub := "reach-owner-restore"
	memberOn(t, S.Ref, sub, dashcfg.RoleOwner)
	old := serviceKey(t, S.Ref)
	op, resume := parkRestore(t, S) // what needs it parked runs within the held push's deadline (pushDeadline)
	d, out, code := memberCLI(t, "member", "remove", S.Ref, "--subject", sub)
	if code != 0 || d.ServiceKey != "rotated" || strings.Contains(strings.ToLower(out), "pending") {
		t.Fatalf("removal with a restore parked: exit %d: %s", code, brief(out))
	}
	if apiStatus(t, S.Ref, old) == http.StatusOK {
		t.Fatal("the old key passes the gateway with a restore parked")
	}
	if st := projectState(t, S.Ref); st != "restoring" {
		t.Fatalf("control: with the restore parked the project is %s, not restoring", st)
	}
	resume()
	if st := waitOp(t, op); st.State != "done" {
		t.Fatalf("the parked restore: %s", st.State)
	}
	keyAnswers(t, S, serviceKey(t, S.Ref), http.StatusOK, time.Minute)
	keyAnswers(t, S, old, http.StatusUnauthorized, time.Second)
}

// scratchServed is fixtureScratch with the fixture functions installed and
// served, so that its API answers as A's and B's do.
func scratchServed(t testing.TB) Project {
	t.Helper()
	S := fixtureScratch(t)
	if _, err := sqlAs(t, S, "postgres", fixtureSQL+"\nnotify pgrst, 'reload schema';"); err != nil {
		t.Fatalf("fixture functions in %s: %v", S.Ref, err)
	}
	waitServed(t, S)
	return S
}

// olderThanTheSignalRule waits until the container started more than 5 s
// ago: a younger REST service is not sent the reload signal (it is owed).
func olderThanTheSignalRule(t testing.TB, name string) {
	t.Helper()
	at, err := time.Parse(time.RFC3339Nano, strings.Fields(containerState(t, name))[1])
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(at.Add(6 * time.Second)))
}

// sqlDoorTry is sqlDoor whose transport error is status 0 and its text.
func sqlDoorTry(t testing.TB, ref string, session *http.Cookie, sql string) (int, string) {
	t.Helper()
	c := dash(t, ref, session)
	body, _ := json.Marshal(map[string]string{"query": sql})
	req, err := http.NewRequest("POST", c.Origin+"/api/platform/pg-meta/"+ref+"/query", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Close = true // every dashboard client of the suite is a new transport: none is kept open
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.H1.Do(req)
	if err != nil {
		return 0, errText(err)
	}
	if err := buffer(resp); err != nil {
		return 0, err.Error()
	}
	return resp.StatusCode, string(bodyOf(resp))
}

// door is sqlDoor on a connection closed after the answer: the suite's
// dashboard clients are new transports each, and an idle connection left
// open counts against the gateway's connections from this address.
func door(t testing.TB, ref string, session *http.Cookie, sql string) (int, string) {
	t.Helper()
	code, body := sqlDoorTry(t, ref, session, sql)
	if code == 0 {
		t.Fatalf("POST the SQL door of %s: %s", ref, body)
	}
	return code, body
}

// projectOp runs supapace project stop|start REF and waits for it to end
// done.
func projectOp(t testing.TB, verb, ref string) {
	t.Helper()
	out, code := cli(t, "project", verb, ref)
	var op Op
	decode(t, "project "+verb, out, &op)
	if code != 0 || op.State != "done" {
		t.Fatalf("project %s %s: exit %d, %s: %s", verb, ref, code, op.State, op.LastError)
	}
}
