package dashtok

import (
	"crypto/ed25519"
	"testing"
	"time"
)

func TestMCPPurpose(t *testing.T) {
	for p, want := range map[string][2]any{
		"mcp:0123456789abcdef":    {"0123456789abcdef", false},
		"mcp-ro:0123456789abcdef": {"0123456789abcdef", true},
	} {
		id, ro, ok := MCPPurpose(p)
		if !ok || id != want[0] || ro != want[1] {
			t.Errorf("%q: %q %v %v", p, id, ro, ok)
		}
	}
	for _, p := range []string{"", "mcp", "mcp:", "mcp:0123456789ABCDEF", "mcp:0123456789abcde", "mcp:0123456789abcdef0",
		"mcp-ro:", "MCP:0123456789abcdef", "mcp-rw:0123456789abcdef", "reveal", "mcp:0123456789abcdeg"} {
		if _, _, ok := MCPPurpose(p); ok {
			t.Errorf("%q accepted", p)
		}
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	now := time.Now().Unix()
	a := Assertion{Node: "n", Iss: "i", Sub: "s", Name: "MCP token 0123456789abcdef", Ref: "abcdefghij0123456789", Role: "read_only",
		Iat: now, Exp: now + 30}
	for _, p := range []string{"mcp:0123456789abcdef", "mcp-ro:0123456789abcdef"} {
		a.Purpose = p
		tok, err := SignAssertion(priv, a)
		if err != nil {
			t.Fatal(p, err)
		}
		if got, err := VerifyAssertion(priv.Public().(ed25519.PublicKey), tok, "n", time.Now()); err != nil || got.Purpose != p {
			t.Fatalf("%s: %v %q", p, err, got.Purpose)
		}
	}
	a.Purpose = "mcp"
	if _, err := SignAssertion(priv, a); err != ErrField {
		t.Fatalf("bare mcp: %v", err)
	}
}
