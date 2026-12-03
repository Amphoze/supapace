package adminapi

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

type mcpCap struct{ on bool }

func (c mcpCap) DashboardMCP() bool { return c.on }

// withMCP is withDash "dprj" with the deployment's switch.
func (e *env) withMCP(t *testing.T, on bool) *dash {
	t.Helper()
	d := e.withDash(t, "dprj")
	e.h = New(e.st, e.kek, struct {
		*fakeOps
		domainCap
		pushCap
		rotCap
		jobsCap
		mcpCap
	}{e.ops, domainCap{d}, pushCap{d}, rotCap{d}, jobsCap{d}, mcpCap{on}}, "sp.test", e.p)
	return d
}

var tokenRE = regexp.MustCompile(`^spmcp_[A-Za-z0-9_-]{43}$`)

func TestMCP_SwitchesTokensAndTheTextShownOnce(t *testing.T) {
	e := newEnv(t)
	e.withMCP(t, false)
	e.active(t, demoRef)
	e.setIssuer(t)
	e.member(t, "/members", `{"subject":"alice","role":"developer"}`, 200)
	p := "/v1/projects/" + demoRef

	// The deployment's switch is off: the project's cannot be turned on; off is served.
	if st, b := e.do(t, "PUT", p+"/mcp", `{"enabled":true}`); st != 409 || !strings.Contains(string(b), "dashboard_mcp") {
		t.Fatalf("node off: %d %s", st, b)
	}
	e.wantOK(t, "PUT", p+"/mcp", `{"enabled":false}`, 200)
	e.withMCP(t, true)
	if st, b := e.do(t, "POST", p+"/mcp/tokens", `{"subject":"alice"}`); st != 409 {
		t.Fatalf("project off: %d %s", st, b)
	}
	b := e.wantOK(t, "PUT", p+"/mcp", `{"enabled":true}`, 200)
	if !strings.Contains(string(b), `"endpoint":"https://`+demoRef+`.studio.example.test/api/mcp"`) {
		t.Fatalf("enable: %s", b)
	}
	if st, _ := e.do(t, "POST", p+"/mcp/tokens", `{"subject":"nobody"}`); st != 404 {
		t.Fatalf("not a member: %d", st)
	}
	for _, body := range []string{`{"subject":"alice","days":0}`, `{"subject":"alice","days":91}`, `{"subject":""}`} {
		if st, _ := e.do(t, "POST", p+"/mcp/tokens", body); st != 400 {
			t.Fatalf("%s: %d", body, st)
		}
	}
	var iss struct {
		Token, ID, Role string
		ExpiresAt       string `json:"expires_at"`
	}
	if err := json.Unmarshal(e.wantOK(t, "POST", p+"/mcp/tokens", `{"subject":"alice","days":7}`, 200), &iss); err != nil {
		t.Fatal(err)
	}
	if !tokenRE.MatchString(iss.Token) || iss.Role != "developer" || len(iss.ID) != 16 {
		t.Fatalf("issue: %+v", iss)
	}
	// The store holds the hash, never the text; the list shows neither.
	sum := sha256.Sum256([]byte(iss.Token))
	tb, err := e.st.DashboardTable(t.Context())
	must(t, err)
	if len(tb.Projects) != 1 || len(tb.Projects[0].Tokens) != 1 || string(tb.Projects[0].Tokens[0].Hash) != string(sum[:]) {
		t.Fatalf("stored: %+v", tb.Projects)
	}
	l := string(e.wantOK(t, "GET", p+"/mcp/tokens", "", 200))
	if strings.Contains(l, iss.Token) || strings.Contains(l, iss.Token[6:]) || !strings.Contains(l, iss.ID) || !strings.Contains(l, `"node_enabled":true`) {
		t.Fatalf("list: %s", l)
	}
	if st, _ := e.do(t, "POST", p+"/mcp/tokens/zz/revoke", ""); st != 400 {
		t.Fatalf("bad id: %d", st)
	}
	e.wantOK(t, "POST", p+"/mcp/tokens/"+iss.ID+"/revoke", "", 200)
	if st, _ := e.do(t, "POST", p+"/mcp/tokens/"+iss.ID+"/revoke", ""); st != http.StatusNotFound {
		t.Fatalf("revoked twice: %d", st)
	}
}
