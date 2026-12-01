package gateway

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/routes"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files of this package")

// TestServeProject_FileWithoutMembersAsBefore sends a fixed set of REST
// requests, accepted and refused, through a route file without service
// members and compares every answer and every request the upstream saw with
// the record taken before the project API had classes. Tokens are replaced
// by their names, so the record does not depend on the run's keys.
func TestServeProject_FileWithoutMembersAsBefore(t *testing.T) {
	wantGolden(t, restAnswers(t, nil))
}

// TestServeProject_UnservedMembersAsBefore: a file whose entries carry
// service members loads, and a member no class serves yet changes no
// answer: its paths are 404, as for a service that is off. (Realtime's is
// served: relay_test.go; the functions': fn_test.go.)
func TestServeProject_UnservedMembersAsBefore(t *testing.T) {
	wantGolden(t, restAnswers(t, func(f *routes.File) {
		f.Storage = "http://10.212.0.10:5000"
		for ref, p := range f.Projects {
			p.Storage = &routes.StorageRoute{State: "active", SignKID: "k1", BodyMB: 50, Resumable: 4}
			f.Projects[ref] = p
		}
	}))
}

// restAnswers runs the recorded cases through files of each state, changed
// by mod when it is not nil, and returns what they answered and sent.
func restAnswers(t *testing.T, mod func(*routes.File)) string {
	a, b, _ := keys()
	anon, svc, user := a.anon.token(t, "anon"), a.svc.token(t, "service_role"), a.iss.token(t, "authenticated")
	anonB := b.anon.token(t, "anon")
	names := strings.NewReplacer(anon, "<anon-A>", svc, "<service-A>", user, "<user-A>", anonB, "<anon-B>")
	type tc struct {
		name, state, method, host, target, body string
		h                                       []string
	}
	cases := []tc{
		{"rest anon header", "active", "GET", hostA, "/rest/v1/todos?select=*&order=id", "", []string{"apikey", anon}},
		{"rest anon query", "active", "GET", hostA, "/rest/v1/todos?apikey=" + anon + "&select=id", "", nil},
		{"rest service", "active", "DELETE", hostA, "/rest/v1/todos?id=eq.1", "", []string{"apikey", svc}},
		{"rest user bearer and client headers", "active", "POST", hostA, "/rest/v1/rpc/f", `{"a":1}`, []string{"apikey", anon,
			"Authorization", "Bearer " + user, "X-Forwarded-Host", "evil.test", "Forwarded", "for=203.0.113.9",
			"X-Real-IP", "203.0.113.9", "x-api-key", anonB, "X-Pg-Application-Name", "evil", "Connection", "x-marker", "x-marker", "1"}},
		{"rest escaped path", "active", "GET", hostA, "/rest/v1/a%2Fb/%2e%2e/c", "", []string{"apikey", anon}},
		{"graphql", "active", "POST", hostA, "/graphql/v1", `{"query":"{x}"}`, []string{"apikey", anon}},
		{"graphql get", "active", "GET", hostA, "/graphql/v1", "", []string{"apikey", anon}},
		{"unknown path good key", "active", "GET", hostA, "/auth/v1/user", "", []string{"apikey", anon}},
		{"unknown path bad key", "active", "GET", hostA, "/auth/v1/user", "", []string{"apikey", "x.y.z"}},
		{"unknown path no key", "active", "GET", hostA, "/storage/v1/object/b/k", "", nil},
		{"realtime socket no upgrade", "active", "GET", hostA, "/realtime/v1/websocket?vsn=1.0.0", "", []string{"apikey", anon}},
		{"realtime socket upgrade", "active", "GET", hostA, "/realtime/v1/websocket?apikey=" + anon, "", []string{"Connection", "Upgrade",
			"Upgrade", "websocket", "Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version", "13"}},
		{"realtime broadcast", "active", "POST", hostA, "/realtime/v1/api/broadcast", `{"messages":[]}`, []string{"apikey", anon}},
		{"functions", "active", "POST", hostA, "/functions/v1/hello", "{}", []string{"apikey", anon}},
		{"rest upgrade", "active", "GET", hostA, "/rest/v1/", "", []string{"apikey", anon, "Upgrade", "h2c"}},
		{"rest head", "active", "HEAD", hostA, "/rest/v1/todos", "", []string{"apikey", anon}},
		{"rest options", "active", "OPTIONS", hostA, "/rest/v1/todos", "", []string{"apikey", anon}},
		{"rest put", "active", "PUT", hostA, "/rest/v1/todos?id=eq.1", `{"id":1}`, []string{"apikey", anon}},
		{"rest patch", "active", "PATCH", hostA, "/rest/v1/todos?id=eq.1", `{"x":1}`, []string{"apikey", anon}},
		{"functions head", "active", "HEAD", hostA, "/functions/v1/hello", "", []string{"apikey", anon}},
		{"functions options no key", "active", "OPTIONS", hostA, "/functions/v1/hello", "", nil},
		{"functions put", "active", "PUT", hostA, "/functions/v1/hello/x", "{}", []string{"apikey", anon}},
		{"functions patch", "active", "PATCH", hostA, "/functions/v1/hello", "{}", []string{"apikey", anon}},
		{"other project's key", "active", "GET", hostA, "/rest/v1/todos", "", []string{"apikey", anonB}},
		{"header and query differ", "active", "GET", hostA, "/rest/v1/todos?apikey=" + svc, "", []string{"apikey", anon}},
		{"semicolon query", "active", "GET", hostA, "/rest/v1/todos?a=1;b=2", "", []string{"apikey", anon}},
		{"unknown host", "active", "GET", "cccccccccccccccccccc.sp.test", "/rest/v1/todos", "", []string{"apikey", anon}},
		{"draining", "draining", "GET", hostA, "/rest/v1/todos", "", []string{"apikey", anon}},
		{"draining realtime", "draining", "GET", hostA, "/realtime/v1/websocket", "", []string{"apikey", anon}},
		{"stopped", "stopped", "POST", hostA, "/realtime/v1/api/broadcast", "", []string{"apikey", anon}},
	}
	envs := map[string]*env{}
	var out bytes.Buffer
	for _, c := range cases {
		e := envs[c.state]
		if e == nil {
			f := file(1, c.state)
			if mod != nil {
				mod(&f)
			}
			e = newEnv(t, &f)
			envs[c.state] = e
		}
		e.reset()
		r := req(c.method, c.host, c.target, strings.NewReader(c.body))
		for i := 0; i < len(c.h); i += 2 {
			r.Header.Add(c.h[i], c.h[i+1])
		}
		w := e.do(r)
		fmt.Fprintf(&out, "== %s\n%d %s\n", c.name, w.Code, strings.TrimSpace(w.Body.String()))
		writeHeader(&out, "  ", w.Header())
		for _, s := range e.requests() {
			fmt.Fprintf(&out, "  upstream %s %s raw=%q query=%q host=%s body=%q\n", s.Method, s.Path, s.RawPath, s.RawQuery, s.Host, s.Body)
			writeHeader(&out, "    ", s.Header)
		}
	}
	return names.Replace(out.String())
}

func wantGolden(t *testing.T, got string) {
	t.Helper()
	golden := filepath.Join("testdata", "serve_rest.golden")
	if *updateGolden {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("answers differ from %s:\n%s", golden, got)
	}
}

// writeHeader writes h sorted, without the upstream's Date.
func writeHeader(w io.Writer, indent string, h http.Header) {
	keys := make([]string, 0, len(h))
	for k := range h {
		if k != "Date" {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "%s%s: %q\n", indent, k, h[k])
	}
}

// withClasses replaces the class table for one test.
func withClasses(t *testing.T, rows ...class) {
	old := classes
	classes = rows
	t.Cleanup(func() { stopServers(t); classes = old })
}

// TestServeProject_ClassOrder runs a request of a class through each step
// of serveProject: a refusal at one step reaches no later one, and an
// unclean path or another method is REST's.
func TestServeProject_ClassOrder(t *testing.T) {
	a, b, _ := keys()
	anon := a.anon.token(t, "anon")
	var got []string
	member := false
	row := class{name: "t", methods: []string{"GET"}, path: "/svc/v1/x",
		member: func(*project) bool { got = append(got, "member"); return member },
		awakeFn: func(g *Gateway, w http.ResponseWriter, r *http.Request, ref string, p *project) (*project, bool) {
			got = append(got, "wake")
			return p, true
		},
		forward: func(g *Gateway, w http.ResponseWriter, r *http.Request, c *classReq) {
			got = append(got, "forward "+c.ref+" "+c.query+" "+names(c.bearer == anon))
			w.WriteHeader(299)
		}}
	up := row
	up.path, up.forward = "/svc/v1/up", nil
	up.upgrade = func(g *Gateway, w http.ResponseWriter, r *http.Request, c *classReq) {
		got = append(got, "upgrade")
		w.WriteHeader(298)
	}
	pre := row
	pre.path, pre.prefix = "/svcp/", true
	withClasses(t, row, up, pre)
	e := newEnv(t, active())
	run := func(name string, r *http.Request, status int, code string, steps ...string) {
		t.Helper()
		got = nil
		e.expect(t, name, r, status, code)
		if !slices.Equal(got, steps) {
			t.Errorf("%s: steps %q, want %q", name, got, steps)
		}
	}
	k := func(r *http.Request) *http.Request { return withKey(r, anon) }
	run("member absent", k(req("GET", hostA, "/svc/v1/x?a=1", nil)), 404, "not_found", "member")
	member = true
	run("control: served", k(req("GET", hostA, "/svc/v1/x?a=1&apikey="+anon, nil)), 299, "", "member", "wake", "forward "+refA+" a=1 key")
	run("no key", req("GET", hostA, "/svc/v1/x", nil), 401, "no_apikey")
	run("other project's key", withKey(req("GET", hostA, "/svc/v1/x", nil), b.anon.token(t, "anon")), 401, "invalid_apikey")
	run("other method is REST's", k(req("POST", hostA, "/svc/v1/x", nil)), 404, "not_found")
	for _, p := range []string{"/svc/v1/%78", "/svc/v1//x", "/svcp/a/../b", "/svcp/a/%2e%2e/b", "/svcp/a%2fb", "/svcp/a%5Cb", "/svcp//a", "/svcp/a/", "/svcp/./a"} {
		run("unclean "+p, k(req("GET", hostA, p, nil)), 404, "not_found")
	}
	run("control: prefix", k(req("GET", hostA, "/svcp/a/b", nil)), 299, "", "member", "wake", "forward "+refA+"  key")
	upg := func(path string) *http.Request {
		r := req("GET", hostA, path, nil)
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
		return r
	}
	run("upgrade on a class without upgrades", upg("/svc/v1/x"), 400, "upgrade_not_supported")
	run("upgrade without key", upg("/svc/v1/up"), 401, "no_apikey")
	run("control: upgrade", k(upg("/svc/v1/up")), 298, "", "member", "wake", "upgrade")
	run("plain request on an upgrade-only class", k(req("GET", hostA, "/svc/v1/up", nil)), 400, "bad_request", "member", "wake")
	big := k(req("GET", hostA, "/svc/v1/x", nil))
	big.ContentLength = maxBody + 1
	run("body over the cap", big, 413, "body_too_large")

	withClasses(t, class{name: "t", path: "/svc/v1/x", member: row.member, forward: row.forward,
		auth: func(*http.Request, []string, *project, time.Time) (string, string, string) {
			return "", "invalid_token", "x"
		}})
	run("class authenticator", k(req("GET", hostA, "/svc/v1/x", nil)), 401, "invalid_token")

	f := file(1, "draining")
	e = newEnv(t, &f)
	run("draining first", k(req("GET", hostA, "/svc/v1/x", nil)), 503, "project_restarting")
}

func names(ok bool) string {
	if ok {
		return "key"
	}
	return "other"
}
