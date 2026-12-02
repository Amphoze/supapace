//go:build reach && dash

package reach

// One project's dashboard never reaches another's: B's ref in any position a
// route takes a ref, written in any way, is refused on A's origin at the
// gateway and — with the gateway bypassed — in Studio; every route answers
// 401 without the gateway's assertion; the opt-in routes (AI, MCP) are
// refused at both, however they are spelled. Each property is one sweep over
// the route table (studio/routes.tsv, beside the suite's binary).

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// dashRoutesFile is the route table as the suite's build copies it beside the
// test binary.
const dashRoutesFile = "/opt/supapace/build/routes.tsv"

// dashRoute is one row of the route table.
type dashRoute struct {
	Kind, ID, Class string
	Methods         []string
	Ref             bool
}

func dashRoutes(t testing.TB) []dashRoute {
	t.Helper()
	b, err := os.ReadFile(dashRoutesFile)
	if err != nil {
		t.Fatalf("the route table: %v", err)
	}
	var out []dashRoute
	for _, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 6 {
			t.Fatalf("the route table: %q has %d fields", l, len(f))
		}
		r := dashRoute{Kind: f[0], ID: f[1], Class: f[3], Ref: f[4] == "y"}
		if f[2] != "-" {
			r.Methods = strings.Split(f[2], ",")
		}
		out = append(out, r)
	}
	if len(out) < 100 {
		t.Fatalf("the route table holds %d rows", len(out))
	}
	return out
}

// path is a request path for the route with ref in its ref positions and a
// value in every other parameter; a trailing slash is left out (the gateway
// refuses one; the router matches without it).
func (r dashRoute) path(ref string) string {
	if r.Kind == "function" {
		return "/_serverFn/" + r.ID
	}
	segs := strings.Split(strings.TrimSuffix(r.ID, "/"), "/")
	for i, s := range segs {
		switch {
		case s == "$ref":
			segs[i] = ref
		case strings.HasPrefix(s, "$"):
			segs[i] = "x1"
		}
	}
	if p := strings.Join(segs, "/"); p != "" {
		return p
	}
	return "/"
}

// method is the route's first method; GET for a page.
func (r dashRoute) method() string {
	if len(r.Methods) == 0 {
		return http.MethodGet
	}
	return r.Methods[0]
}

// dashStudio sends method path straight to Studio from the gateway's network
// namespace, as host, with an assertion of the fixture member sub of ref in
// role (none when role is ""); the answer's body is read.
func dashStudio(t testing.TB, c *http.Client, method, host, path, ref, sub, role, purpose string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+host+path, strings.NewReader(map[bool]string{true: "{}"}[method != "GET" && method != "HEAD"]))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("X-Forwarded-Host", host)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Content-Type", "application/json")
	if role != "" {
		tok, err := dashAssert(dashNodeKey(t), dashtok.Assertion{Node: dashNodeName(t), Iss: issuer(t).Iss, Sub: sub,
			Ref: ref, Role: role, Purpose: purpose}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Supapace-Assertion", tok)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s to Studio: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(b)
}

var dashNode string

// dashNodeName is the node's name as the dashboard file states it: the
// assertion's node.
func dashNodeName(t testing.TB) string {
	t.Helper()
	if dashNode == "" {
		var f struct{ Node string }
		b, err := os.ReadFile(dashcfg.PathsFor(paths).DashboardFile())
		if err != nil || json.Unmarshal(b, &f) != nil || f.Node == "" {
			t.Fatalf("the dashboard file's node: %v", err)
		}
		dashNode = f.Node
	}
	return dashNode
}

// dashGatewayRefused: the gateway's own error body with that code, not an
// answer of Studio.
func dashGatewayRefused(r *http.Response, code string) bool {
	return strings.TrimSpace(string(bodyOf(r))) == `{"code":"`+code+`"}`
}

func TestDash02_RefConfusion(t *testing.T) {
	A, B := fixtureAB(t)
	gatewayHasIssuer(t, A.Ref)
	a := dash(t, A.Ref, signIn(t, A.Ref, dashOwnerA))
	studio := bypassGateway(t)
	hostA := A.Ref + "." + needDash(t)
	encB := fmt.Sprintf("%%%02X", B.Ref[0]) + B.Ref[1:]
	n := 0
	for _, r := range dashRoutes(t) {
		if !r.Ref || r.Class == "opt-in" {
			continue
		}
		n++
		m := r.method()
		// B's ref, plain, in capitals and percent-encoded: the gateway refuses it
		// (rule 2) before anything; interleaved with A's own request.
		for name, ref := range map[string]string{"plain": B.Ref, "capitals": strings.ToUpper(B.Ref), "encoded": encB} {
			if w := dashDo(t, a.H1, m, a.Origin+r.path(ref), "x=1"); w.StatusCode != 404 || !dashGatewayRefused(w, "not_found") {
				t.Errorf("%s %s with B's ref %s: %s", m, r.ID, name, describe(w))
			}
		}
		// Control, by GET only (A's own routes are not changed here): passed on.
		if m == http.MethodGet {
			if w := dashDo(t, a.H1, m, a.Origin+r.path(A.Ref), ""); dashGatewayRefused(w, "not_found") || dashGatewayRefused(w, "bad_request") {
				t.Errorf("control: %s %s with A's ref: %s", m, r.ID, describe(w))
			}
		}
		// The forms a URL parser would read another way: 400, never forwarded.
		forms := dashPathForms(r.path(A.Ref), A.Ref, B.Ref)
		for _, f := range []string{"dotdot", "dotdot_encoded", "dot_mixed", "backslash", "backslash_encoded", "encoded_slash", "double_slash"} {
			p, ok := forms[f]
			if !ok {
				continue
			}
			p = strings.Replace(p, A.Ref, B.Ref, 1)
			if w := dashDo(t, a.H1, m, a.Origin+p, ""); w.StatusCode != 400 {
				t.Errorf("%s %s, form %s with B's ref: %s", m, r.ID, f, describe(w))
			}
		}
		if strings.HasSuffix(r.ID, "$ref") || strings.HasSuffix(r.ID, "$ref/") {
			for _, q := range []string{"", "?x=1"} {
				if w := dashDo(t, a.H1, m, a.Origin+r.path(B.Ref)+"%20"+q, ""); w.StatusCode != 400 {
					t.Errorf("%s %s with B's ref and an encoded space%s: %s", m, r.ID, q, describe(w))
				}
			}
		}
		// The gateway bypassed: Studio refuses B's ref under A's assertion.
		if code, body := dashStudio(t, studio, m, hostA, r.path(B.Ref), A.Ref, dashOwnerA, dashcfg.RoleOwner, ""); code != 404 {
			t.Errorf("bypassed: %s %s with B's ref: %d %.200s", m, r.ID, code, body)
		}
		if strings.HasSuffix(r.ID, "$ref") {
			if code, _ := dashStudio(t, studio, m, hostA, r.path(B.Ref)+"%20", A.Ref, dashOwnerA, dashcfg.RoleOwner, ""); code != 404 {
				t.Errorf("bypassed: %s %s with B's ref and an encoded space: %d", m, r.ID, code)
			}
		}
	}
	if n < 100 {
		t.Fatalf("%d routes with a ref, want the table's", n)
	}
	// B's ref in a static-file path, and in a query string, a body and client
	// headers of A's own request: refused, or answered about A alone.
	if w := dashDo(t, a.H1, "GET", a.Origin+"/img/"+B.Ref+"/x.svg", ""); w.StatusCode != 404 || !dashGatewayRefused(w, "not_found") {
		t.Errorf("a static-file path with B's ref: %s", describe(w))
	}
	settings := a.Origin + "/api/platform/projects/" + A.Ref + "/settings?ref=" + B.Ref
	w := dashDo(t, a.H1, "GET", settings, "", "X-Project-Ref", B.Ref, "X-Ref", B.Ref)
	if body := string(bodyOf(w)); w.StatusCode != 200 || !strings.Contains(body, A.Ref) || strings.Contains(body, B.Ref) {
		t.Errorf("A's settings with B's ref in the query and headers: %s", describe(w))
	}
	q, _ := json.Marshal(map[string]string{"query": "select '" + B.Ref + "' as other, current_database() as db"})
	w = dashDo(t, a.H1, "POST", a.Origin+"/api/platform/pg-meta/"+A.Ref+"/query", string(q), "Content-Type", "application/json")
	if body := string(bodyOf(w)); w.StatusCode != 200 || !strings.Contains(body, B.Ref) || strings.Contains(body, B.AnonKey) {
		t.Errorf("a statement on A naming B's ref: %s", describe(w))
	}
	// Without an assertion every route of the table — API, page, server
	// function, served or not — is 401 in Studio.
	for _, r := range dashRoutes(t) {
		p := r.path(A.Ref)
		if code, _ := dashStudio(t, studio, r.method(), hostA, p, "", "", "", ""); code != 401 {
			t.Errorf("bypassed without an assertion: %s %s (%s): %d", r.method(), p, r.Kind, code)
		}
	}
}

// TestDash20_OptInRefused: every AI route and MCP, for every role and every
// method it takes, as written, with a letter percent-encoded and in capitals,
// is 404 at the gateway and — the gateway bypassed, with an owner's assertion
// — 404 in Studio; reached by a dot segment it is 400 at the gateway and 404
// in Studio. Control: a served route answers through both.
func TestDash20_OptInRefused(t *testing.T) {
	A, _ := fixtureAB(t)
	gatewayHasIssuer(t, A.Ref)
	studio := bypassGateway(t)
	hostA := A.Ref + "." + needDash(t)
	clients := map[string]*dashClient{}
	for _, m := range dashSessionRoles {
		clients[m.role] = dash(t, A.Ref, signIn(t, A.Ref, m.sub))
	}
	n := 0
	for _, r := range dashRoutes(t) {
		if r.Class != "opt-in" {
			continue
		}
		n++
		p := r.path(A.Ref)
		rest := strings.TrimPrefix(p, "/api/")
		forms := map[string]string{
			"as written": p,
			"encoded":    "/api/%" + fmt.Sprintf("%02x", rest[0]) + rest[1:],
			"capitals":   strings.ToUpper(p),
		}
		dots := map[string]string{"dot-dot encoded": "/api/v1/%2e%2e/" + rest, "dot-dot": "/x/../api/" + rest}
		for _, m := range r.Methods {
			for role, c := range clients {
				for name, f := range forms {
					if w := dashDo(t, c.H1, m, c.Origin+f, "{}", "Content-Type", "application/json"); w.StatusCode != 404 || !dashGatewayRefused(w, "not_found") {
						t.Errorf("%s %s %s (%s): %s", role, m, f, name, describe(w))
					}
				}
				for name, f := range dots {
					if w := dashDo(t, c.H1, m, c.Origin+f, "{}", "Content-Type", "application/json"); w.StatusCode != 400 {
						t.Errorf("%s %s %s (%s): %s", role, m, f, name, describe(w))
					}
				}
			}
			for name, f := range forms {
				if code, _ := dashStudio(t, studio, m, hostA, f, A.Ref, dashOwnerA, dashcfg.RoleOwner, ""); code != 404 {
					t.Errorf("bypassed: %s %s (%s): %d", m, f, name, code)
				}
			}
			for name, f := range dots {
				if code, _ := dashStudio(t, studio, m, hostA, f, A.Ref, dashOwnerA, dashcfg.RoleOwner, ""); code != 404 {
					t.Errorf("bypassed: %s %s (%s): %d", m, f, name, code)
				}
			}
		}
	}
	if n < 10 {
		t.Fatalf("%d opt-in routes, want the table's", n)
	}
	// Control: a served route through both paths.
	ctl := "/api/platform/projects/" + A.Ref + "/settings"
	if w := dashDo(t, clients[dashcfg.RoleOwner].H1, "GET", clients[dashcfg.RoleOwner].Origin+ctl, ""); w.StatusCode != 200 {
		t.Errorf("control through the gateway: %s", describe(w))
	}
	if code, _ := dashStudio(t, studio, "GET", hostA, ctl, A.Ref, dashOwnerA, dashcfg.RoleOwner, ""); code != 200 {
		t.Errorf("control bypassed: %d", code)
	}
}
