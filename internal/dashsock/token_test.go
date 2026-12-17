package dashsock

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/jwtx"
)

// token asks /v1/token as sub in role on ref and returns the status, the body
// and, on 200, the decoded answer.
func (r *rig) token(ref, sub, role string) (int, []byte, TokenAnswer) {
	r.t.Helper()
	st, b := r.call("/v1/token", r.assertion(ref, sub, role, "token"))
	var a TokenAnswer
	if st == 200 {
		if err := json.Unmarshal(b, &a); err != nil {
			r.t.Fatalf("%s: %v", b, err)
		}
	}
	return st, b, a
}

// issued returns the token lines of the log.
func issued(t *testing.T, logs string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if m["msg"] == "dashboard token issued" {
			out = append(out, m)
		}
	}
	return out
}

func TestToken_RolesLifetimeAudit(t *testing.T) {
	r := tokenRig(t)
	var toks []string
	// owner and developer of each project get a token of that project, of 300 s
	for _, tc := range []struct{ ref, sub, role string }{
		{refA, "owner-1", dashcfg.RoleOwner}, {refA, "dev-1", dashcfg.RoleDeveloper},
		{refB, "owner-1", dashcfg.RoleOwner}, {refB, "dev-1", dashcfg.RoleDeveloper},
	} {
		st, b, a := r.token(tc.ref, tc.sub, tc.role)
		if st != 200 {
			t.Fatalf("%s %s: %d %s", tc.ref, tc.role, st, b)
		}
		k, c, err := jwtx.Verify(a.Token, r.f.pub, t0)
		if err != nil || k.Class != "service_role" || c.Role != "service_role" {
			t.Fatalf("%s %s: key %v claims %+v: %v", tc.ref, tc.role, k.Class, c, err)
		}
		var claims map[string]any
		parts := strings.Split(a.Token, ".")
		raw, _ := b64.DecodeString(parts[1])
		json.Unmarshal(raw, &claims)
		if claims["ref"] != tc.ref || claims["iat"] != float64(t0.Unix()) || claims["exp"] != float64(t0.Add(300*time.Second).Unix()) ||
			a.ExpiresAt != "2027-01-15T08:05:00Z" {
			t.Fatalf("%s %s: claims %v, expires %s", tc.ref, tc.role, claims, a.ExpiresAt)
		}
		if _, _, err := jwtx.Verify(a.Token, r.f.pub, t0.Add(301*time.Second)); err == nil {
			t.Fatal("the token is still good after 300 s")
		}
		toks = append(toks, a.Token)
	}
	r.f.take()

	// read_only gets none, and nothing is signed for it (control above: developer)
	st, b, _ := r.token(refA, "ro-1", dashcfg.RoleReadOnly)
	wantRefusal(t, st, b, 403, "read_only")
	for _, c := range r.f.take() {
		if strings.HasPrefix(c, "ServiceToken") {
			t.Fatalf("a token was signed for read_only: %v", c)
		}
	}

	// The role is the member's at the time of the call: a developer demoted to
	// read_only, or removed, since its assertion was signed gets none.
	tok := r.assertion(refA, "dev-1", dashcfg.RoleDeveloper, "token")
	if st, b := r.call("/v1/token", tok); st != 200 {
		t.Fatalf("control: %d %s", st, b)
	}
	r.f.mu.Lock()
	r.f.members[[3]string{refA, iss, "dev-1"}] = dashcfg.RoleReadOnly
	r.f.mu.Unlock()
	st, b = r.call("/v1/token", tok)
	wantRefusal(t, st, b, 403, "not_a_member")
	r.f.mu.Lock()
	delete(r.f.members, [3]string{refA, iss, "dev-1"})
	r.f.mu.Unlock()
	st, b = r.call("/v1/token", tok)
	wantRefusal(t, st, b, 403, "not_a_member")

	// Nothing of the request names the project or the lifetime: a query is no path.
	st, b = r.call("/v1/token?ref="+refB+"&exp=3600", r.assertion(refA, "owner-1", dashcfg.RoleOwner, ""))
	wantRefusal(t, st, b, 404, "not_found")

	// One line for each token issued, naming who, the project and the role;
	// never a token, a key or a password; none for a refusal.
	logs := r.logs.String()
	lines := issued(t, logs)
	if len(lines) != 5 {
		t.Fatalf("%d issue lines, want 5:\n%s", len(lines), logs)
	}
	for i, want := range [][3]string{{refA, "owner-1", "owner"}, {refA, "dev-1", "developer"}, {refB, "owner-1", "owner"},
		{refB, "dev-1", "developer"}, {refA, "dev-1", "developer"}} {
		m := lines[i]
		if m["ref"] != want[0] || m["sub"] != want[1] || m["role"] != want[2] || m["iss"] != iss {
			t.Fatalf("issue line %d: %v", i, m)
		}
	}
	for _, s := range append(secrets(), toks...) {
		if strings.Contains(logs, s) {
			t.Fatalf("the log holds a token or a secret:\n%s", logs)
		}
	}
}

func TestToken_RatePerMember(t *testing.T) {
	r := tokenRig(t)
	for i := range 6 {
		if st, b, _ := r.token(refA, "owner-1", dashcfg.RoleOwner); st != 200 {
			t.Fatalf("token %d: %d %s", i, st, b)
		}
	}
	st, b, _ := r.token(refA, "owner-1", dashcfg.RoleOwner)
	wantRefusal(t, st, b, 429, "rate_limited")
	// another member of the project, and the same member's resolve, are not held back
	if st, b, _ := r.token(refA, "dev-1", dashcfg.RoleDeveloper); st != 200 {
		t.Fatalf("control, another member: %d %s", st, b)
	}
	if st, b := r.call("/v1/resolve", r.assertion(refA, "owner-1", dashcfg.RoleOwner, "")); st != 200 {
		t.Fatalf("control, resolve: %d %s", st, b)
	}
	r.advance(perToken)
	if st, b, _ := r.token(refA, "owner-1", dashcfg.RoleOwner); st != 200 {
		t.Fatalf("after %v: %d %s", perToken, st, b)
	}
	st, b, _ = r.token(refA, "owner-1", dashcfg.RoleOwner)
	wantRefusal(t, st, b, 429, "rate_limited")
}

func TestResolve_Services(t *testing.T) {
	r := newRig(t)
	r.f.mu.Lock()
	fa := r.f.facts[refA]
	fa.Services = Services{Realtime: true}
	r.f.facts[refA] = fa
	r.f.mu.Unlock()
	_, raw := resolve(t, r, refA, "ro-1", dashcfg.RoleReadOnly)
	if string(raw["services"]) != `{"storage":false,"realtime":true,"functions":false,"realtime_service_role":false,"auth":false}` {
		t.Fatalf("services %s", raw["services"])
	}
	_, raw = resolve(t, r, refB, "ro-1", dashcfg.RoleReadOnly)
	if string(raw["services"]) != `{"storage":false,"realtime":false,"functions":false,"realtime_service_role":false,"auth":false}` {
		t.Fatalf("services %s", raw["services"])
	}
}

// TestToken_RatePerProjectAndNoLineWithoutAToken: a member's tokens of one
// project are not counted against the same member's of another; a token that
// could not be signed is answered unavailable, with nothing of the failure in
// the answer or the log, and is not logged as issued.
func TestToken_RatePerProjectAndNoLineWithoutAToken(t *testing.T) {
	r := tokenRig(t)
	for i := range 6 {
		if st, b, _ := r.token(refA, "owner-1", dashcfg.RoleOwner); st != 200 {
			t.Fatalf("token %d: %d %s", i, st, b)
		}
	}
	st, b, _ := r.token(refA, "owner-1", dashcfg.RoleOwner)
	wantRefusal(t, st, b, 429, "rate_limited")
	if st, b, _ := r.token(refB, "owner-1", dashcfg.RoleOwner); st != 200 {
		t.Fatalf("the same member on another project: %d %s", st, b)
	}
	before := len(issued(t, r.logs.String()))
	r.f.mu.Lock()
	r.f.failWith = "ServiceToken"
	r.f.mu.Unlock()
	st, b, _ = r.token(refB, "owner-1", dashcfg.RoleOwner)
	wantRefusal(t, st, b, 503, "unavailable")
	logs := r.logs.String()
	if n := len(issued(t, logs)); n != before {
		t.Errorf("%d issue lines after a token that was not signed, want %d", n, before)
	}
	for _, s := range secrets() {
		if strings.Contains(logs, s) || strings.Contains(string(b), s) {
			t.Fatal("the failure's text reached the log or the answer")
		}
	}
}

// tokenRig is a rig whose two projects have a service on that needs a token.
func tokenRig(t *testing.T) *rig {
	r := newRig(t)
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	for _, ref := range []string{refA, refB} {
		fa := r.f.facts[ref]
		fa.Services = Services{Realtime: true}
		r.f.facts[ref] = fa
	}
	return r
}

// The token is bound to its route: an assertion the gateway made for any
// other request (no purpose, the reveal, the password reset) gets none, and nothing is signed.
// Control: the same member with the token purpose.
func TestToken_OnlyUnderTheTokenPurpose(t *testing.T) {
	r := tokenRig(t)
	for _, p := range []string{"", "reveal", "dbpass"} {
		st, b := r.call("/v1/token", r.assertion(refA, "owner-1", dashcfg.RoleOwner, p))
		wantRefusal(t, st, b, 403, "not_allowed")
	}
	for _, c := range r.f.take() {
		if strings.HasPrefix(c, "ServiceToken") {
			t.Fatalf("a token was signed without the token purpose: %v", c)
		}
	}
	if st, b, _ := r.token(refA, "owner-1", dashcfg.RoleOwner); st != 200 {
		t.Fatalf("control: %d %s", st, b)
	}
}

// No token while no service that needs one is on: 409 with a plain message.
// Control: the same member once Realtime is on.
func TestToken_OnlyWhileAServiceIsOn(t *testing.T) {
	r := newRig(t)
	st, b, _ := r.token(refA, "owner-1", dashcfg.RoleOwner)
	if st != 409 || !strings.Contains(string(b), `"code":"no_service"`) || !strings.Contains(string(b), "No service of this project that needs a token is enabled.") {
		t.Fatalf("no service on: %d %s", st, b)
	}
	for _, c := range r.f.take() {
		if strings.HasPrefix(c, "ServiceToken") {
			t.Fatalf("a token was signed with no service on: %v", c)
		}
	}
	for _, sv := range []Services{{Storage: true}, {Realtime: true}, {Functions: true}, {Auth: true}} {
		r.f.mu.Lock()
		fa := r.f.facts[refA]
		fa.Services = sv
		r.f.facts[refA] = fa
		r.f.mu.Unlock()
		r.advance(perToken)
		if st, b, _ := r.token(refA, "owner-1", dashcfg.RoleOwner); st != 200 {
			t.Fatalf("with %+v on: %d %s", sv, st, b)
		}
	}
}

// The role that counts is the one read with the key: a member removed (or
// demoted) after the membership check and before the signing gets no token
// and no issue line.
func TestToken_RoleReadWithTheKey(t *testing.T) {
	r := tokenRig(t)
	r.f.mu.Lock()
	r.f.signRole = map[[3]string]string{{refA, iss, "dev-1"}: dashcfg.RoleReadOnly}
	r.f.mu.Unlock()
	before := len(issued(t, r.logs.String()))
	st, b, _ := r.token(refA, "dev-1", dashcfg.RoleDeveloper)
	wantRefusal(t, st, b, 403, "not_a_member")
	if n := len(issued(t, r.logs.String())); n != before {
		t.Errorf("an issue line for a token not given")
	}
	// control: the other developer of the project
	r.f.mu.Lock()
	r.f.members[[3]string{refA, iss, "dev-2"}] = dashcfg.RoleDeveloper
	r.f.mu.Unlock()
	if st, b, _ := r.token(refA, "dev-2", dashcfg.RoleDeveloper); st != 200 {
		t.Fatalf("control: %d %s", st, b)
	}
}

// TestToken_TheTestersOwnAllowance: the functions' tester's tokens (purpose
// "test") are counted apart from the page's: twenty at once, then one a
// second, per member and project; neither allowance draws on the other. The
// tester's needs Functions on.
func TestToken_TheTestersOwnAllowance(t *testing.T) {
	if perTest != time.Second || testBurst != 20*time.Second || perToken != 10*time.Second || tokenBurst != 60*time.Second {
		t.Fatalf("the allowances are pinned: tests %v/%v, tokens %v/%v", testBurst, perTest, tokenBurst, perToken)
	}
	r := tokenRig(t)
	test := func(ref, sub, role string) (int, []byte) {
		t.Helper()
		return r.call("/v1/token", r.assertion(ref, sub, role, "test"))
	}
	// Functions off: no token for the tester, whatever else is on
	if st, b := test(refA, "dev-1", dashcfg.RoleDeveloper); st != 409 || !strings.Contains(string(b), `"code":"no_service"`) {
		t.Fatalf("Functions off: %d %s, want 409 no_service", st, b)
	}
	r.f.mu.Lock()
	fa := r.f.facts[refA]
	fa.Services.Functions = true
	r.f.facts[refA] = fa
	r.f.mu.Unlock()

	// the page's six spent first: the tester's twenty are all there
	for i := range 6 {
		if st, b, _ := r.token(refA, "dev-1", dashcfg.RoleDeveloper); st != 200 {
			t.Fatalf("page token %d: %d %s", i, st, b)
		}
	}
	for i := range 20 {
		if st, b := test(refA, "dev-1", dashcfg.RoleDeveloper); st != 200 {
			t.Fatalf("test %d: %d %s", i+1, st, b)
		}
	}
	st, b := test(refA, "dev-1", dashcfg.RoleDeveloper)
	wantRefusal(t, st, b, 429, "tests_limited")
	// another member of the project is not held back; nor the same member's page after its own wait
	if st, b := test(refA, "owner-1", dashcfg.RoleOwner); st != 200 {
		t.Fatalf("another member's test: %d %s", st, b)
	}
	r.advance(perTest)
	if st, b := test(refA, "dev-1", dashcfg.RoleDeveloper); st != 200 {
		t.Fatalf("after %v: %d %s", perTest, st, b)
	}
	st, b, _ = r.token(refA, "dev-1", dashcfg.RoleDeveloper)
	wantRefusal(t, st, b, 429, "rate_limited") // the page's six are still spent: 1 s gave it nothing
	r.advance(perToken)
	if st, b, _ := r.token(refA, "dev-1", dashcfg.RoleDeveloper); st != 200 {
		t.Fatalf("the page's token after %v: %d %s", perToken, st, b)
	}
	// and the other way: the owner's tester's allowance spent leaves its page its six
	spent := 0
	for st, _ := test(refA, "owner-1", dashcfg.RoleOwner); st == 200; st, _ = test(refA, "owner-1", dashcfg.RoleOwner) {
		if spent++; spent > 20 {
			t.Fatal("the tester's allowance does not end")
		}
	}
	for i := range 6 {
		if st, b, _ := r.token(refA, "owner-1", dashcfg.RoleOwner); st != 200 {
			t.Fatalf("page token %d after the tester's twenty: %d %s", i, st, b)
		}
	}
	if n := len(issued(t, r.logs.String())); n != 6+20+1+1+1+spent+6 {
		t.Errorf("%d issue lines, want one per token", n)
	}
}

// With Auth alone on, the Auth admin API's token is an owner's or a
// developer's: a read_only member gets none, under any purpose.
func TestToken_AuthOnReadOnlyGetsNone(t *testing.T) {
	r := newRig(t)
	r.f.mu.Lock()
	fa := r.f.facts[refA]
	fa.Services = Services{Auth: true}
	r.f.facts[refA] = fa
	r.f.mu.Unlock()
	for _, p := range []string{"", "reveal", "token", "test", "dbpass", "authcfg"} {
		st, b := r.call("/v1/token", r.assertion(refA, "ro-1", dashcfg.RoleReadOnly, p))
		if want := map[bool]string{true: "read_only", false: "not_allowed"}[p == "token" || p == "test"]; st != 403 || code(t, b) != want {
			t.Fatalf("%q: %d %s", p, st, b)
		}
		r.advance(perToken)
	}
	for _, c := range r.f.take() {
		if strings.HasPrefix(c, "ServiceToken") {
			t.Fatalf("a token was signed for read_only: %v", c)
		}
	}
	if st, b := r.call("/v1/token", r.assertion(refA, "dev-1", dashcfg.RoleDeveloper, "token")); st != 200 {
		t.Fatalf("control: %d %s", st, b)
	}
}
