package dashfile

import (
	"strings"
	"testing"
)

const sum = "abababababababababababababababababababababababababababababababab"

func withMCP(mcp string) string {
	return strings.Replace(good, `{"iss":"https://issuer.test","sub":"user-2","role":"read_only"}]}`,
		`{"iss":"https://issuer.test","sub":"user-2","role":"read_only"}],"mcp":`+mcp+`}`, 1)
}

func tok(id, member, sha, extra string) string {
	return `{"id":"` + id + `","member":` + member + `,"role":"read_only","sha256":"` + sha + `","read_only":true,"iat":1,"exp":2` + extra + `}`
}

// The MCP member is optional, and strict when present.
func TestDashfile_MCPMember(t *testing.T) {
	ok := withMCP(`{"tokens":[` + tok("00000000000000a0", "1", sum, "") + `]}`)
	f, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	m := f.Projects[ref1].MCP
	if m == nil || len(m.Tokens) != 1 || m.Tokens[0].Member != 1 || !m.Tokens[0].ReadOnly || f.Projects[ref2].MCP != nil {
		t.Fatalf("%+v", f.Projects)
	}
	if b, err := f.Marshal(); err != nil || string(b) != ok {
		t.Fatalf("round trip: %v\n%s\n%s", err, b, ok)
	}
	if _, err := Parse([]byte(withMCP(`{"tokens":[]}`))); err != nil {
		t.Fatalf("on, no token: %v", err)
	}
	five := make([]string, 5)
	for i := range five {
		five[i] = tok("00000000000000a"+string(rune('0'+i)), "1", strings.Repeat(string(rune('a'+i)), 64), "")
	}
	for name, mcp := range map[string]string{
		"null":           `null`,
		"no tokens":      `{}`,
		"unknown member": `{"tokens":[],"x":1}`,
		"token member":   `{"tokens":[` + tok("00000000000000a0", "1", sum, `,"x":1`) + `]}`,
		"member index":   `{"tokens":[` + tok("00000000000000a0", "2", sum, "") + `]}`,
		"negative index": `{"tokens":[` + tok("00000000000000a0", "-1", sum, "") + `]}`,
		"bad id":         `{"tokens":[` + tok("00000000000000A0", "1", sum, "") + `]}`,
		"bad sum":        `{"tokens":[` + tok("00000000000000a0", "1", sum[1:], "") + `]}`,
		"repeated id":    `{"tokens":[` + tok("00000000000000a0", "1", sum, "") + `,` + tok("00000000000000a0", "0", strings.Repeat("c", 64), "") + `]}`,
		"repeated sum":   `{"tokens":[` + tok("00000000000000a0", "1", sum, "") + `,` + tok("00000000000000a1", "0", sum, "") + `]}`,
		"five of one":    `{"tokens":[` + strings.Join(five, ",") + `]}`,
		"string bool":    `{"tokens":[` + strings.Replace(tok("00000000000000a0", "1", sum, ""), "true", `"true"`, 1) + `]}`,
	} {
		if _, err := Parse([]byte(withMCP(mcp))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
