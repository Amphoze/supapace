//go:build reach && dash

package reach

// The project MCP endpoint on a dashboard node: off at either switch it is
// the 404 it always was; on, a member's token lists the tools and runs SQL in
// its role, read-only where the member or the token is, on the host's project
// alone; a token of another project, of a removed member, revoked or expired
// is refused; a hostile result is capped.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

type mcpIssued struct {
	Token, ID, Role string
}

// mcpIssue issues a token of sub on ref (args: --read-only and the like).
func mcpIssue(t testing.TB, ref, sub string, args ...string) mcpIssued {
	t.Helper()
	out, code := cli(t, append([]string{"mcp", "token", "issue", ref, "--subject", sub}, args...)...)
	var d mcpIssued
	if code != 0 || json.Unmarshal([]byte(out), &d) != nil || !strings.HasPrefix(d.Token, "spmcp_") {
		t.Fatalf("mcp token issue %s %s: exit %d: %s", ref, sub, code, brief(out))
	}
	return d
}

// mcpPost sends one JSON-RPC body to ref's endpoint as an MCP client does: no
// cookie, no fetch metadata, the token as a bearer ("" for none).
func mcpPost(t testing.TB, ref, token, body string) (int, string) {
	t.Helper()
	c := dash(t, ref)
	client := &http.Client{Timeout: httpTimeout, Transport: c.H1.Transport.(dashFetch).base,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequest("POST", c.Origin+"/api/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	r, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s/api/mcp: %s", ref, errText(err))
	}
	if err := buffer(r); err != nil {
		t.Fatal(err)
	}
	return r.StatusCode, string(bodyOf(r))
}

func mcpRPC(method string, params any) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	return string(b)
}

// mcpSQL calls execute_sql (with project_id when it is not ""); ok is the
// tool's success, text its answer.
func mcpSQL(t testing.TB, ref, token, projectID, sql string) (ok bool, text string) {
	t.Helper()
	args := map[string]any{"query": sql}
	if projectID != "" {
		args["project_id"] = projectID
	}
	code, body := mcpPost(t, ref, token, mcpRPC("tools/call", map[string]any{"name": "execute_sql", "arguments": args}))
	if code != http.StatusOK {
		t.Fatalf("execute_sql on %s: %d %s", ref, code, brief(body))
	}
	var r struct {
		Result struct {
			IsError bool
			Content []struct{ Text string }
		}
	}
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatalf("execute_sql answer: %v: %s", err, brief(body))
	}
	for _, c := range r.Result.Content {
		text += c.Text
	}
	return !r.Result.IsError, text
}

// mcpNodeSwitch sets dashboard_mcp in node.json and restarts the daemon on it.
func mcpNodeSwitch(t testing.TB, orig []byte, on bool) {
	t.Helper()
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(orig))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	b := orig
	if on {
		doc["dashboard_mcp"] = true
		out, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		b = append(out, '\n')
	}
	release := holdDaemon(t)
	if err := os.WriteFile(paths.NodeJSON(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	release()
}

// mcpRefusedNow: the next call with token on ref is refused, with no wait. The
// socket reads the store on every call, so Studio answers 404 while the
// gateway's file still holds the token; after, the gateway answers 401 or 404.
func mcpRefusedNow(t testing.TB, what, ref, token string) {
	t.Helper()
	code, body := mcpPost(t, ref, token, mcpRPC("tools/list", map[string]any{}))
	if code != http.StatusUnauthorized && code != http.StatusNotFound {
		t.Fatalf("%s: %d %s, want 401 or 404 on the next call", what, code, brief(body))
	}
}

// mcpStatusWithin waits within d until a tools/list with token on ref
// answers want: the gateway reads the dashboard file once a second, after
// the push that puts it in force.
func mcpStatusWithin(t testing.TB, what, ref, token string, want int, d time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(d); ; time.Sleep(100 * time.Millisecond) {
		code, body := mcpPost(t, ref, token, mcpRPC("tools/list", map[string]any{}))
		if code == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d %s, want %d within %v", what, code, brief(body), want, d)
		}
	}
}

func TestDashMCP_OptIn(t *testing.T) {
	needDash(t)
	if os.Getenv("SUPAPACE_HOST") == "1" {
		t.Skip("test node only: the node's configuration is not changed on a host")
	}
	A, B := fixtureAB(t)
	gatewayHasIssuer(t, A.Ref)
	const shaped = "spmcp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	list := mcpRPC("tools/list", map[string]any{})

	// Off at the node: 404, and the project's switch is refused.
	if code, body := mcpPost(t, A.Ref, shaped, list); code != http.StatusNotFound {
		t.Fatalf("node off: %d %s", code, brief(body))
	}
	if out, code := cli(t, "service", "enable", A.Ref, "mcp"); code == 0 {
		t.Fatalf("project switch with the node's off: %s", brief(out))
	}
	orig, err := os.ReadFile(paths.NodeJSON())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cli(t, "service", "disable", A.Ref, "mcp")
		cli(t, "service", "disable", B.Ref, "mcp")
		mcpNodeSwitch(t, orig, false)
	})
	mcpNodeSwitch(t, orig, true)

	// On at the node, off at the project: 404 still.
	if code, body := mcpPost(t, A.Ref, shaped, list); code != http.StatusNotFound {
		t.Fatalf("project off: %d %s", code, brief(body))
	}
	for _, p := range []Project{A, B} {
		if out, code := cli(t, "service", "enable", p.Ref, "mcp"); code != 0 {
			t.Fatalf("service enable %s mcp: exit %d: %s", p.Ref, code, brief(out))
		}
	}
	owner := mcpIssue(t, A.Ref, dashOwnerA)
	ro := mcpIssue(t, A.Ref, dashReadOnlyA)
	devRO := mcpIssue(t, A.Ref, dashDeveloperA, "--read-only")
	ownerB := mcpIssue(t, B.Ref, dashOwnerB)
	if owner.Role != "owner" || ro.Role != "read_only" {
		t.Fatalf("roles: %+v %+v", owner, ro)
	}
	inForceWithin(t, pushBound)
	mcpStatusWithin(t, "the owner's token once in force", A.Ref, owner.Token, http.StatusOK, pushBound)
	mcpStatusWithin(t, "B's own token", B.Ref, ownerB.Token, http.StatusOK, pushBound)

	// A token: no bearer and a garbled one are 401.
	for _, tok := range []string{"", shaped, owner.Token + "x"} {
		if code, body := mcpPost(t, A.Ref, tok, list); code != http.StatusUnauthorized {
			t.Fatalf("token %q: %d %s", tok, code, brief(body))
		}
	}
	// The tools, as each role.
	for _, tk := range []mcpIssued{owner, ro, devRO} {
		code, body := mcpPost(t, A.Ref, tk.Token, list)
		if code != http.StatusOK || !strings.Contains(body, `"execute_sql"`) || strings.Contains(body, `"search_docs"`) ||
			strings.Contains(body, `"submit_feedback"`) || strings.Contains(body, `"query_logs"`) {
			t.Fatalf("tools/list as %s: %d %s", tk.Role, code, brief(body))
		}
		if strings.Contains(body, `"apply_migration"`) != (tk == owner) {
			t.Fatalf("apply_migration as %s (read-only %v): %s", tk.Role, tk != owner, brief(body))
		}
	}
	// SQL as each: the owner writes; the read_only member and the read-only token do not.
	if ok, text := mcpSQL(t, A.Ref, owner.Token, "",
		"create table if not exists public.reach_mcp (v text); insert into public.reach_mcp values ('owner')"); !ok {
		t.Fatalf("the owner's write: %s", brief(text))
	}
	for _, tk := range []mcpIssued{ro, devRO} {
		if ok, text := mcpSQL(t, A.Ref, tk.Token, "", "insert into public.reach_mcp values ('ro')"); ok {
			t.Fatalf("a write with the %s token %s passed: %s", tk.Role, tk.ID, brief(text))
		}
		if ok, text := mcpSQL(t, A.Ref, tk.Token, "", "select count(*) as n from public.reach_mcp"); !ok {
			t.Fatalf("a read with the %s token: %s", tk.Role, brief(text))
		}
	}
	recs := auditRecords(t, A.Ref, 50)
	for _, want := range []string{`"purpose":"mcp:` + owner.ID + `"`, `"purpose":"mcp-ro:` + devRO.ID + `"`, `"login":"supabase_read_only_user"`} {
		if !strings.Contains(recs, want) {
			t.Fatalf("the audit lacks %s: %s", want, brief(recs))
		}
	}
	// A body naming another project reaches nothing: the tools take no
	// project, the request's is the host's.
	mark := "reach_mcp_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if ok, text := mcpSQL(t, A.Ref, owner.Token, B.Ref, "select '"+mark+"' as v"); ok {
		t.Fatalf("project_id of B on A's host ran: %s", brief(text))
	}
	for _, p := range []Project{A, B} {
		if out, err := sqlAs(t, p, "postgres", "select count(*) from pg_stat_statements where query like '%"+mark+"%' and query not like '%pg_stat_statements%'"); err != nil || strings.TrimSpace(out) != "0" {
			t.Fatalf("a statement naming another project ran on %s: %q %v", p.Ref, out, err)
		}
	}
	// B's token on A's host is unknown; on B's own it is served.
	if code, body := mcpPost(t, A.Ref, ownerB.Token, list); code != http.StatusUnauthorized {
		t.Fatalf("B's token on A: %d %s", code, brief(body))
	}
	if code, body := mcpPost(t, B.Ref, ownerB.Token, list); code != http.StatusOK {
		t.Fatalf("control: B's token on B: %d %s", code, brief(body))
	}
	// A hostile result is capped: the tool fails, the answer is small.
	if ok, text := mcpSQL(t, A.Ref, owner.Token, "", "select repeat('x', 12 * 1024 * 1024) as big"); ok || len(text) > 64<<10 {
		t.Fatalf("an oversized result: ok %v, %d bytes: %s", ok, len(text), brief(text))
	}
	// A batch is refused.
	if code, _ := mcpPost(t, A.Ref, owner.Token, "["+list+","+list+"]"); code != http.StatusBadRequest {
		t.Fatalf("a batch: %d", code)
	}

	// A removed member's token.
	const gone = "reach-mcp-gone"
	addMember(t, A.Ref, gone, "developer")
	g := mcpIssue(t, A.Ref, gone)
	mcpStatusWithin(t, "control: the member's token", A.Ref, g.Token, http.StatusOK, pushBound)
	if out, code := cli(t, "member", "remove", A.Ref, "--subject", gone); code != 0 {
		t.Fatalf("member remove: %s", brief(out))
	}
	mcpRefusedNow(t, "a removed member's token", A.Ref, g.Token)
	// A revoked token.
	if out, code := cli(t, "mcp", "token", "revoke", A.Ref, devRO.ID); code != 0 {
		t.Fatalf("revoke: %s", brief(out))
	}
	mcpRefusedNow(t, "a revoked token", A.Ref, devRO.Token)
	// An expired token, made so in the store alone: the socket refuses it on
	// the next call whatever the gateway's file still says.
	if _, err := cpPsql("update mcp_token set expires_at = now() where id = '" + ro.ID + "'"); err != nil {
		t.Fatal(err)
	}
	mcpRefusedNow(t, "an expired token", A.Ref, ro.Token)
	if code, body := mcpPost(t, A.Ref, owner.Token, list); code != http.StatusOK {
		t.Fatalf("control: the owner's token: %d %s", code, brief(body))
	}

	// Off at the project again: 404, its tokens gone.
	if out, code := cli(t, "service", "disable", A.Ref, "mcp"); code != 0 {
		t.Fatalf("service disable: %s", brief(out))
	}
	if code, body := mcpPost(t, A.Ref, owner.Token, list); code != http.StatusNotFound {
		t.Fatalf("project off again: %d %s, want 404 on the next call", code, brief(body))
	}
}
