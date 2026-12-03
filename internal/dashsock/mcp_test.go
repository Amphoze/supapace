package dashsock

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashtok"
)

const tokA = "00000000000000a0"

// mcpRig has A's endpoint on and one token of A's developer.
func mcpRig(t *testing.T) *rig {
	r := newRig(t)
	r.f.mu.Lock()
	fa := r.f.facts[refA]
	fa.MCP = true
	r.f.facts[refA] = fa
	r.f.mcpTokens = map[[2]string]MCPToken{{refA, tokA}: {Iss: iss, Sub: "dev-1", Role: dashcfg.RoleDeveloper,
		ExpiresAt: r.clock.now.Add(time.Hour)}}
	r.f.mu.Unlock()
	return r
}

func (r *rig) setToken(f func(*MCPToken)) {
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	t := r.f.mcpTokens[[2]string{refA, tokA}]
	f(&t)
	r.f.mcpTokens[[2]string{refA, tokA}] = t
}

// resolve tells Studio whether the endpoint is on.
func TestMCP_ResolveAnswersTheSwitch(t *testing.T) {
	r := newRig(t)
	if a, raw := resolve(t, r, refA, "owner-1", dashcfg.RoleOwner); a.MCP || string(raw["mcp"]) != "false" {
		t.Fatalf("off: mcp %s", raw["mcp"])
	}
	r = mcpRig(t)
	if a, _ := resolve(t, r, refA, "owner-1", dashcfg.RoleOwner); !a.MCP {
		t.Fatal("on: mcp false")
	}
}

// The purpose decides first: an MCP call is answered on resolve and keys
// alone, and only while its token, read now, is there, unexpired, of the
// assertion's member, role and kind, with both switches on.
func TestMCP_EveryCallChecksTheTokenNow(t *testing.T) {
	r := mcpRig(t)
	p := "mcp:" + tokA
	ok := func(name, path, purpose string) {
		t.Helper()
		if st, b := r.call(path, r.assertion(refA, "dev-1", dashcfg.RoleDeveloper, purpose)); st != 200 {
			t.Errorf("%s %s: %d %s", name, path, st, b)
		}
	}
	no := func(name, path, sub, role, purpose string, status int, code string) {
		t.Helper()
		st, b := r.call(path, r.assertion(refA, sub, role, purpose))
		if st != status || st != 200 && codeOf(b) != code {
			t.Errorf("%s %s: %d %s, want %d %s", name, path, st, b, status, code)
		}
	}
	ok("valid", "/v1/resolve", p)
	ok("valid", "/v1/keys", p)
	for _, path := range []string{"/v1/functions", "/v1/token"} {
		no("other path", path, "dev-1", dashcfg.RoleDeveloper, p, 404, "no_mcp")
	}
	no("no path", "/v1/other", "dev-1", dashcfg.RoleDeveloper, p, 404, "not_found")
	no("unknown id", "/v1/resolve", "dev-1", dashcfg.RoleDeveloper, "mcp:00000000000000ff", 404, "no_mcp")
	no("read-only kind of a writing token", "/v1/resolve", "dev-1", dashcfg.RoleDeveloper, "mcp-ro:"+tokA, 404, "no_mcp")
	no("another member", "/v1/resolve", "owner-1", dashcfg.RoleOwner, p, 404, "no_mcp")
	no("another role", "/v1/resolve", "dev-1", dashcfg.RoleOwner, p, 404, "no_mcp")
	// Another member in the token's own role, by subject and by issuer.
	const otherIss = "https://other.test"
	r.f.mu.Lock()
	r.f.members[[3]string{refA, iss, "dev-2"}] = dashcfg.RoleDeveloper
	r.f.members[[3]string{refA, otherIss, "dev-1"}] = dashcfg.RoleDeveloper
	r.f.mu.Unlock()
	no("another member in the same role", "/v1/resolve", "dev-2", dashcfg.RoleDeveloper, p, 404, "no_mcp")
	r.clock.Lock()
	at := r.clock.now.Unix()
	r.clock.Unlock()
	other, err := dashtok.SignAssertion(r.priv, dashtok.Assertion{Node: node, Iss: otherIss, Sub: "dev-1", Name: "N",
		Ref: refA, Role: dashcfg.RoleDeveloper, Purpose: p, Iat: at, Exp: at + 30})
	if err != nil {
		t.Fatal(err)
	}
	if st, b := r.call("/v1/resolve", other); st != 404 || codeOf(b) != "no_mcp" {
		t.Errorf("the same subject at another issuer: %d %s", st, b)
	}
	// Each later change is seen at once, whatever the gateway's file says.
	r.setToken(func(t *MCPToken) { t.Role = dashcfg.RoleOwner }) // the store says the token is of another role
	no("role changed", "/v1/resolve", "dev-1", dashcfg.RoleDeveloper, p, 404, "no_mcp")
	r.setToken(func(t *MCPToken) { t.Role = dashcfg.RoleDeveloper; t.ExpiresAt = r.clock.now })
	no("expired", "/v1/resolve", "dev-1", dashcfg.RoleDeveloper, p, 404, "no_mcp")
	r.setToken(func(t *MCPToken) { t.ExpiresAt = r.clock.now.Add(time.Hour) })
	ok("valid again", "/v1/resolve", p)
	r.f.mu.Lock()
	delete(r.f.members, [3]string{refA, iss, "dev-1"}) // removed: the token row would go too; the member check alone stops it
	r.f.mu.Unlock()
	no("member removed", "/v1/resolve", "dev-1", dashcfg.RoleDeveloper, p, 403, "not_a_member")
	r.f.mu.Lock()
	r.f.members[[3]string{refA, iss, "dev-1"}] = dashcfg.RoleDeveloper
	delete(r.f.mcpTokens, [2]string{refA, tokA})
	r.f.mu.Unlock()
	no("revoked", "/v1/resolve", "dev-1", dashcfg.RoleDeveloper, p, 404, "no_mcp")
	r.setToken(func(t *MCPToken) {
		*t = MCPToken{Iss: iss, Sub: "dev-1", Role: dashcfg.RoleDeveloper, ExpiresAt: r.clock.now.Add(time.Hour)}
	})
	r.f.mu.Lock()
	fa := r.f.facts[refA]
	fa.MCP = false
	r.f.facts[refA] = fa
	r.f.mu.Unlock()
	no("switch off", "/v1/resolve", "dev-1", dashcfg.RoleDeveloper, p, 404, "no_mcp")
	no("switch off, keys", "/v1/keys", "dev-1", dashcfg.RoleDeveloper, p, 404, "no_mcp")
}

// A read-only token is its own purpose; the socket compares it with the row.
func TestMCP_ReadOnlyToken(t *testing.T) {
	r := mcpRig(t)
	r.setToken(func(t *MCPToken) { t.ReadOnly = true })
	if st, b := r.call("/v1/resolve", r.assertion(refA, "dev-1", dashcfg.RoleDeveloper, "mcp-ro:"+tokA)); st != 200 {
		t.Fatalf("read-only: %d %s", st, b)
	}
	st, b := r.call("/v1/resolve", r.assertion(refA, "dev-1", dashcfg.RoleDeveloper, "mcp:"+tokA))
	wantRefusal(t, st, b, 404, "no_mcp")
}

// MCP calls are counted apart: a flood of them leaves the project's
// dashboard calls their own bucket.
func TestMCP_OwnBucket(t *testing.T) {
	r := mcpRig(t)
	limited := false
	for range 100 {
		if st, _ := r.call("/v1/resolve", r.assertion(refA, "dev-1", dashcfg.RoleDeveloper, "mcp:"+tokA)); st == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("no MCP rate")
	}
	if st, b := r.call("/v1/resolve", r.assertion(refA, "dev-1", dashcfg.RoleDeveloper, "")); st != 200 {
		t.Fatalf("dashboard call after an MCP flood: %d %s", st, b)
	}
}

func codeOf(b []byte) string {
	var c struct{ Code string }
	json.Unmarshal(b, &c)
	return c.Code
}
