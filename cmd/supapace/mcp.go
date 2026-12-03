package main

import (
	"errors"
	"flag"
	"net/url"
	"strconv"
)

// The project MCP endpoint: its project switch is "service enable|disable REF
// mcp" (svcCall hands it here); its tokens are "mcp token issue|list|revoke".
// A token's text is printed once, in the answer of its issue.

const mcpUsage = `The MCP endpoint (a node with "dashboard_mcp": true in node.json):
  service enable REF mcp   the project's MCP endpoint, for its members'
                           tokens: an owner's consent for the project
  service disable REF mcp  off again; every token of the project is deleted
  mcp token issue REF --subject SUB [--issuer ISS] [--days N] [--read-only]
                           a token of the member, in the member's role, for
                           N days (default 30, at most 90), issued by the
                           operator on the member's behalf. The answer's
                           "token" is shown this once and stored nowhere:
                           only its SHA-256 is kept. A change of the
                           member's role, its removal or 'dashboard revoke'
                           ends it; a sign-out does not.
      --read-only          the token cannot write: its statements run as
                           the read-only login, whatever the client asks
                           (recommended for agents). At most 4 tokens per
                           member and 32 per project.
  mcp token list REF       the project's tokens: id, member, role, expiry
  mcp token revoke REF ID  ends the token at once

`

// mcpSwitchCall is "service enable|disable REF mcp".
func mcpSwitchCall(verb, project, ref string) call {
	body := struct {
		Enabled bool `json:"enabled"`
	}{verb == "service enable"}
	return call{method: "PUT", path: project + "/mcp", body: body, ref: ref, look: "'supapace mcp token list " + ref + "'"}
}

// mcpCall registers the flags of an mcp command on fs and returns the
// function that builds its call; nil for any other command.
func mcpCall(verb string, fs *flag.FlagSet) func(pos []string, project string) (call, error) {
	switch verb {
	case "mcp token list":
		return func(pos []string, project string) (call, error) {
			return call{method: "GET", path: project + "/mcp/tokens", ref: pos[0]}, nil
		}
	case "mcp token revoke":
		return func(pos []string, project string) (call, error) {
			return call{method: "POST", path: project + "/mcp/tokens/" + url.PathEscape(pos[1]) + "/revoke", ref: pos[0],
				look: "'supapace mcp token list " + pos[0] + "'"}, nil
		}
	case "mcp token issue":
		var subject string
		var issuer *string
		var days *int
		var readOnly bool
		fs.BoolVar(&readOnly, "read-only", false, "")
		fs.StringVar(&subject, "subject", "", "")
		fs.Func("issuer", "", func(s string) error {
			if s == "" {
				return errors.New("empty issuer; leave the flag out to mean the dashboard issuer")
			}
			issuer = &s
			return nil
		})
		fs.Func("days", "", func(s string) error {
			n, err := strconv.Atoi(s)
			if err != nil || n < 1 || n > 90 {
				return errors.New("want 1 to 90")
			}
			days = &n
			return nil
		})
		return func(pos []string, project string) (call, error) {
			if subject == "" {
				return call{}, usagef("mcp token issue: --subject is required")
			}
			body := struct {
				Issuer   *string `json:"issuer,omitempty"`
				Subject  string  `json:"subject"`
				Days     *int    `json:"days,omitempty"`
				ReadOnly bool    `json:"read_only,omitempty"`
			}{issuer, subject, days, readOnly}
			// A lost answer is a lost token: list, revoke what is not known, issue again.
			return call{method: "POST", path: project + "/mcp/tokens", body: body, ref: pos[0],
				look: "'supapace mcp token list " + pos[0] + "' (a token whose answer was lost cannot be shown again: revoke it)"}, nil
		}
	}
	return nil
}
