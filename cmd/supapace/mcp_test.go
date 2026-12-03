package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestParse_MCPCommands(t *testing.T) {
	want := func(args []string, method, path, body string) {
		t.Helper()
		c, err := parse(args)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		b, _ := json.Marshal(c.body)
		if c.body == nil {
			b = nil
		}
		if c.method != method || c.path != path || string(b) != body || c.ref != svcRef {
			t.Errorf("%v: %s %s %s ref %q", args, c.method, c.path, b, c.ref)
		}
	}
	p := "/v1/projects/" + svcRef
	want([]string{"service", "enable", svcRef, "mcp"}, "PUT", p+"/mcp", `{"enabled":true}`)
	want([]string{"service", "disable", svcRef, "mcp"}, "PUT", p+"/mcp", `{"enabled":false}`)
	want([]string{"mcp", "token", "issue", svcRef, "--subject", "user-1"}, "POST", p+"/mcp/tokens", `{"subject":"user-1"}`)
	want([]string{"mcp", "token", "issue", svcRef, "--subject", "u", "--issuer", "https://i.test", "--days", "7"}, "POST", p+"/mcp/tokens",
		`{"issuer":"https://i.test","subject":"u","days":7}`)
	want([]string{"mcp", "token", "list", svcRef}, "GET", p+"/mcp/tokens", "")
	want([]string{"mcp", "token", "revoke", svcRef, "00000000000000a0"}, "POST", p+"/mcp/tokens/00000000000000a0/revoke", "")
	var ue usageError
	for _, args := range [][]string{
		{"service", "enable", svcRef, "mcp", "--no-wait"},
		{"service", "enable", svcRef, "mcp", "--mem-mb", "256"},
		{"mcp", "token", "issue", svcRef},
		{"mcp", "token", "issue", svcRef, "--subject", "u", "--days", "91"},
		{"mcp", "token", "issue", svcRef, "--subject", "u", "--days", "0"},
		{"mcp", "token", "revoke", svcRef},
		{"mcp", "token", "list"},
	} {
		if _, err := parse(args); !errors.As(err, &ue) {
			t.Errorf("%v: %v, want a usage error", args, err)
		}
	}
	if u := commandUsage("mcp token issue"); !strings.Contains(u, "shown this once") {
		t.Errorf("usage: %q", u)
	}
}
