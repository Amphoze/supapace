package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashfile"
)

// mcpTok is a token of the form, distinct per n.
func mcpTok(n byte) string { return MCPTokenPrefix + strings.Repeat(string('A'+n), 43) }

func mcpRow(id string, member int, role, tok string, iat, exp int64) dashfile.MCPToken {
	h := sha256.Sum256([]byte(tok))
	return dashfile.MCPToken{ID: id, Member: member, Role: role, SHA256: hex.EncodeToString(h[:]), Iat: iat, Exp: exp}
}

// mcpEnv is the fixture table with A's MCP endpoint on: tokens 0 (owner),
// 1 (developer), 2 (read_only), 3 (owner, expired), 4 (developer, issued as
// owner: the member's role has changed); B's endpoint on with token 5 (B's
// owner).
func mcpEnv(t *testing.T, change func(*dashfile.File)) *dashEnv {
	t.Helper()
	e := newDashEnv(t, active(), true)
	now := time.Now().Unix()
	f := dfile(2)
	a := f.Projects[refA]
	a.MCP = &dashfile.MCP{Tokens: []dashfile.MCPToken{
		mcpRow("00000000000000a0", 0, "owner", mcpTok(0), now-60, now+3600),
		mcpRow("00000000000000a1", 1, "developer", mcpTok(1), now-60, now+3600),
		mcpRow("00000000000000a2", 2, "read_only", mcpTok(2), now-60, now+3600),
		mcpRow("00000000000000a3", 0, "owner", mcpTok(3), now-7200, now-1),
		mcpRow("00000000000000a4", 1, "owner", mcpTok(4), now-60, now+3600),
	}}
	f.Projects[refA] = a
	b := f.Projects[refB]
	b.MCP = &dashfile.MCP{Tokens: []dashfile.MCPToken{mcpRow("00000000000000b0", 0, "owner", mcpTok(5), now-60, now+3600)}}
	f.Projects[refB] = b
	if change != nil {
		change(&f)
	}
	writeDashFile(t, e.path(), f)
	if err := e.d.table.Reload(); err != nil {
		t.Fatal(err)
	}
	return e
}

func mcpReq(method, host, raw, tok string) *http.Request {
	r := rawReq(method, host, raw)
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	return r
}

func TestDashMCP_TokenAdmitsItsMemberInItsRole(t *testing.T) {
	e := mcpEnv(t, nil)
	for i, want := range map[byte][2]string{0: {subOwnerA, "owner"}, 1: {subDevA, "developer"}, 2: {subROA, "read_only"}} {
		dr := e.passes(t, "token "+string('0'+i), mcpReq("POST", dhostA, "/api/mcp", mcpTok(i)))
		if dr.Session.Sub != want[0] || dr.Session.Iss != issuer || dr.Role != want[1] || dr.Purpose != "mcp:00000000000000a"+string('0'+i) || dr.Ref != refA {
			t.Errorf("token %d: sub %q role %q purpose %q ref %q", i, dr.Session.Sub, dr.Role, dr.Purpose, dr.Ref)
		}
	}
	dr := e.passes(t, "B's token on B", mcpReq("POST", dhostB, "/api/mcp", mcpTok(5)))
	if dr.Session.Sub != subOwnerB || dr.Ref != refB {
		t.Errorf("B: %+v", dr.Session)
	}
}

func TestDashMCP_Refused(t *testing.T) {
	e := mcpEnv(t, nil)
	for name, r := range map[string]*http.Request{
		"no token":        mcpReq("POST", dhostA, "/api/mcp", ""),
		"unknown token":   mcpReq("POST", dhostA, "/api/mcp", mcpTok(9)),
		"B's token on A":  mcpReq("POST", dhostA, "/api/mcp", mcpTok(5)),
		"A's token on B":  mcpReq("POST", dhostB, "/api/mcp", mcpTok(0)),
		"expired":         mcpReq("POST", dhostA, "/api/mcp", mcpTok(3)),
		"role changed":    mcpReq("POST", dhostA, "/api/mcp", mcpTok(4)),
		"not of the form": mcpReq("POST", dhostA, "/api/mcp", mcpTok(0)+"x"),
		"another scheme": func() *http.Request {
			r := rawReq("POST", dhostA, "/api/mcp")
			r.Header.Set("Authorization", "Basic "+mcpTok(0))
			return r
		}(),
		"lower-case scheme": func() *http.Request {
			r := rawReq("POST", dhostA, "/api/mcp")
			r.Header.Set("Authorization", "bearer "+mcpTok(0))
			return r
		}(),
		"token in the query": rawReq("POST", dhostA, "/api/mcp?access_token="+mcpTok(0)),
		"two authorizations": func() *http.Request {
			r := mcpReq("POST", dhostA, "/api/mcp", mcpTok(0))
			r.Header.Add("Authorization", "Bearer "+mcpTok(0))
			return r
		}(),
		"a session, no token": e.as(t, rawReq("POST", dhostA, "/api/mcp"), refA, subOwnerA),
	} {
		w := e.dexpect(t, name, r, 401, "invalid_token")
		if w.Code == 401 && !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("%s: WWW-Authenticate %q", name, w.Header().Get("WWW-Authenticate"))
		}
	}
	for _, m := range []string{"GET", "PUT", "DELETE", "OPTIONS", "PATCH"} {
		e.dexpect(t, m, mcpReq(m, dhostA, "/api/mcp", mcpTok(0)), 405, "method_not_allowed")
	}
	cross := mcpReq("POST", dhostA, "/api/mcp", mcpTok(0))
	cross.Header.Set("Sec-Fetch-Site", "cross-site")
	e.dexpect(t, "cross-site", cross, 403, "cross_origin")
	big := mcpReq("POST", dhostA, "/api/mcp", mcpTok(0))
	big.ContentLength = 3 << 20
	e.dexpect(t, "413", big, 413, "body_too_large")
	up := mcpReq("POST", dhostA, "/api/mcp", mcpTok(0))
	up.Header.Set("Upgrade", "websocket")
	e.dexpect(t, "upgrade", up, 400, "upgrade_not_supported")
	// A token reaches the endpoint only: anywhere else it is no credential.
	for _, p := range []string{"/api/platform/pg-meta/" + refA + "/query", "/", "/api/mcpx"} {
		e.dexpect(t, "token on "+p, mcpReq("POST", dhostA, p, mcpTok(0)), 401, "login_required")
	}
	// Other spellings and paths under /api/mcp stay refused as before.
	for _, p := range []string{"/api/mcp/x", "/API/MCP", "/api/%6dcp", "/Api/Mcp", "/api/ai/chat"} {
		e.dexpect(t, "path "+p, mcpReq("POST", dhostA, p, mcpTok(0)), 404, "not_found")
	}
}

// A principal revocation voids the tokens issued before it; the cookie and
// the token header never reach Studio.
func TestDashMCP_RevocationAndForwardedHeaders(t *testing.T) {
	e := mcpEnv(t, func(f *dashfile.File) {
		f.Revoked = []dashfile.Revocation{{Iss: issuer, Sub: subDevA, NotBefore: time.Now().Unix()}}
	})
	e.dexpect(t, "revoked principal", mcpReq("POST", dhostA, "/api/mcp", mcpTok(1)), 401, "invalid_token")
	r := mcpReq("POST", dhostA, "/api/mcp", mcpTok(0))
	r.AddCookie(&http.Cookie{Name: "other", Value: "x"})
	// What the forwarder is handed, not the caller's request.
	var sent http.Header
	fwd := dashForward
	dashForward = func(w http.ResponseWriter, r *http.Request, dr *dashRequest) {
		sent = r.Header.Clone()
		fwd(w, r, dr)
	}
	e.passes(t, "cookie dropped", r)
	dashForward = fwd
	if sent == nil || len(sent.Values("Cookie")) != 0 {
		t.Errorf("cookie kept: %q", sent.Values("Cookie"))
	}
}

// Off at either level, the file carries no MCP member: every spelling and
// every credential is refused 404 before anything else, as before.
func TestDashMCP_OffIsNotFound(t *testing.T) {
	e := mcpEnv(t, func(f *dashfile.File) {
		a := f.Projects[refA]
		a.MCP = nil
		f.Projects[refA] = a
	})
	for _, m := range allMethods {
		e.dexpect(t, m+" token", mcpReq(m, dhostA, "/api/mcp", mcpTok(0)), 404, "not_found")
		e.dexpect(t, m+" session", e.as(t, rawReq(m, dhostA, "/api/mcp"), refA, subOwnerA), 404, "not_found")
	}
	e.passes(t, "B still on", mcpReq("POST", dhostB, "/api/mcp", mcpTok(5)))
	// On with no token: served, every token refused.
	e = mcpEnv(t, func(f *dashfile.File) { f.Projects[refA].MCP.Tokens = nil })
	e.dexpect(t, "no rows", mcpReq("POST", dhostA, "/api/mcp", mcpTok(0)), 401, "invalid_token")
}

// One MCP request of a project is in flight at a time, whatever its token;
// the project's dashboard users and another project's tokens are served
// beside it. Then the token's rate.
func TestDashMCP_ProjectInFlightAndRate(t *testing.T) {
	e := mcpEnv(t, nil)
	hold := make(chan struct{})
	e.mu.Lock()
	e.hold, e.entered = hold, make(chan struct{}, 8)
	e.mu.Unlock()
	done := make(chan int, 8)
	go func() { done <- e.do(mcpReq("POST", dhostA, "/api/mcp", mcpTok(0))).Code }()
	<-e.entered
	e.mu.Lock()
	e.hold, e.entered = nil, nil
	e.mu.Unlock()
	e.dexpect(t, "second of A, same token", mcpReq("POST", dhostA, "/api/mcp", mcpTok(0)), 429, "too_many_requests")
	e.dexpect(t, "second of A, another token", mcpReq("POST", dhostA, "/api/mcp", mcpTok(1)), 429, "too_many_requests")
	e.passes(t, "A's dashboard user beside it", e.as(t, rawReq("POST", dhostA, "/api/platform/pg-meta/"+refA+"/query"), refA, subDevA))
	e.passes(t, "B's token beside it", mcpReq("POST", dhostB, "/api/mcp", mcpTok(5)))
	close(hold)
	if c := <-done; c != 200 {
		t.Errorf("held: %d", c)
	}
	e.passes(t, "A again once it is done", mcpReq("POST", dhostA, "/api/mcp", mcpTok(1)))
	// The token's rate: its burst passes, then 429.
	n := 0
	for range 4 * mcpRate.token.Burst {
		if e.do(mcpReq("POST", dhostA, "/api/mcp", mcpTok(2))).Code == 429 {
			break
		}
		n++
	}
	if n >= 4*mcpRate.token.Burst || n < mcpRate.token.Burst-4 {
		t.Errorf("token rate: %d passed before 429, burst %d", n, mcpRate.token.Burst)
	}
}

// A read-only token is carried as its own purpose; the access line names the
// token's id and never the token (the forward seam is a recorder here: the
// line of a refusal after the token's check stands for it).
func TestDashMCP_ReadOnlyPurposeAndAccessLine(t *testing.T) {
	e := mcpEnv(t, func(f *dashfile.File) {
		f.Projects[refA].MCP.Tokens[0].ReadOnly = true
	})
	buf := accessLines(t)
	dr := e.passes(t, "read-only owner token", mcpReq("POST", dhostA, "/api/mcp", mcpTok(0)))
	if dr.Purpose != "mcp-ro:00000000000000a0" || dr.Role != "owner" || dr.Token != "00000000000000a0" {
		t.Errorf("purpose %q role %q token %q", dr.Purpose, dr.Role, dr.Token)
	}
	if dr := e.passes(t, "developer token", mcpReq("POST", dhostA, "/api/mcp", mcpTok(1))); dr.Purpose != "mcp:00000000000000a1" {
		t.Errorf("purpose %q", dr.Purpose)
	}
	e.dexpect(t, "a refusal after the token is logged", mcpReq("GET", dhostA, "/api/mcp", mcpTok(0)), 405, "method_not_allowed")
	out := buf.String()
	if strings.Contains(out, mcpTok(0)[6:]) || !strings.Contains(out, `"token_id":"00000000000000a0"`) {
		t.Errorf("access lines: %s", out)
	}
}

// The token's project is the host's, whoever its member is: a member of both
// projects cannot use a token of one on the other.
func TestDashMCP_TokenOfAnotherProjectOfTheSameMember(t *testing.T) {
	e := mcpEnv(t, func(f *dashfile.File) {
		a := f.Projects[refA]
		a.Members = append(a.Members, dashfile.Member{Iss: issuer, Sub: subOwnerB, Role: "owner"})
		f.Projects[refA] = a
	})
	e.dexpect(t, "B's token on A, its member an owner of both", mcpReq("POST", dhostA, "/api/mcp", mcpTok(5)), 401, "invalid_token")
	e.passes(t, "the same token on B", mcpReq("POST", dhostB, "/api/mcp", mcpTok(5)))
}

// A body past the cap is cut while it is read, declared or not.
func TestDashMCP_BodyCap(t *testing.T) {
	e := mcpEnv(t, nil)
	e.readBody = true
	limit := int(dashcfg.Limits.BodyBytes)
	for _, c := range []struct {
		name     string
		size     int
		tooLarge bool
	}{{"undeclared at the cap", limit, false}, {"undeclared above the cap", limit + 1, true}} {
		r := mcpReq("POST", dhostA, "/api/mcp", mcpTok(0))
		r.Body, r.ContentLength = io.NopCloser(strings.NewReader(strings.Repeat("x", c.size))), -1
		e.passes(t, c.name, r)
		var tooLarge *http.MaxBytesError
		if got := errors.As(e.bodyErr, &tooLarge); got != c.tooLarge {
			t.Errorf("%s: body error %v", c.name, e.bodyErr)
		}
	}
}

// The endpoint's limits by themselves: a refusal by rate leaves no place in
// flight taken, and the project's rate holds across its tokens.
func TestMCPLimits_Take(t *testing.T) {
	var l mcpLimits
	now := time.Now()
	for i := range mcpRate.token.Burst {
		release, ok := l.take(refA, "t", now)
		if !ok {
			t.Fatalf("token burst: refused at %d of %d", i, mcpRate.token.Burst)
		}
		release()
	}
	if _, ok := l.take(refA, "t", now); ok {
		t.Fatal("no token rate")
	}
	release, ok := l.take(refA, "u", now)
	if !ok {
		t.Fatal("a refusal by rate kept the project's place in flight")
	}
	if _, ok := l.take(refA, "v", now); ok {
		t.Fatal("two of a project in flight")
	}
	release()
	// The project's burst, spent by tokens each within its own.
	l = mcpLimits{}
	for i := range mcpRate.project.Burst {
		release, ok := l.take(refA, "t"+strconv.Itoa(i), now)
		if !ok {
			t.Fatalf("project burst: refused at %d of %d", i, mcpRate.project.Burst)
		}
		release()
	}
	if _, ok := l.take(refA, "fresh", now); ok {
		t.Fatal("no project rate")
	}
	if release, ok := l.take(refB, "fresh", now); !ok {
		t.Fatal("another project is held to this one's rate")
	} else {
		release()
	}
}
