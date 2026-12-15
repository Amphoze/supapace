//go:build reach && dash

package reach

// What the dashboard answers keeps every secret where it belongs: deleted
// routes answer 404 and no answer names jwt_secret; a project's origin binds
// its session, its ref and its headers; no answer, page or container of the
// dashboard holds a project's secret or anything of another project; and the
// image's build record shows every gate refusing its seeds.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// dashAnswer is one answer of a sweep: its request, status, headers and body.
type dashAnswer struct {
	What   string
	Status int
	Text   string // the headers and the body, as one text to search
}

// dashSweep requests, with c, every served API route the table lists for GET
// and every served page, on A's origin; pages only when pages is true.
func dashSweep(t *testing.T, c *dashClient, ref string, pages bool) []dashAnswer {
	t.Helper()
	var out []dashAnswer
	for _, r := range dashRoutes(t) {
		if r.Class != "served" || r.Kind == "function" || r.Kind == "page" && !pages ||
			r.Kind == "api" && !slices.Contains(r.Methods, http.MethodGet) {
			continue
		}
		h := []string{}
		if r.Kind == "page" {
			h = []string{"Accept", "text/html"}
		}
		w := dashDo(t, c.H1, "GET", c.Origin+r.path(ref), "", h...)
		var text strings.Builder
		for k, vs := range w.Header {
			fmt.Fprintf(&text, "%s: %s\n", k, strings.Join(vs, ", "))
		}
		text.Write(bodyOf(w))
		out = append(out, dashAnswer{"GET " + r.path(ref), w.StatusCode, text.String()})
	}
	// A sweep of refusals would find nothing whatever the product answers.
	served := 0
	for _, a := range out {
		if a.Status == http.StatusOK {
			served++
		}
	}
	t.Logf("FACT the sweep: %d answers, %d of them 200", len(out), served)
	if served == 0 {
		t.Fatalf("the sweep: none of %d answers is 200: nothing was searched", len(out))
	}
	return out
}

func TestDash05_DeletedRoutes(t *testing.T) {
	A, _ := fixtureAB(t)
	gatewayHasIssuer(t, A.Ref)
	a := dash(t, A.Ref, signIn(t, A.Ref, dashOwnerA))
	n := 0
	for _, r := range dashRoutes(t) {
		if r.Class != "deleted" {
			continue
		}
		n++
		for _, m := range append(slices.Clone(r.Methods), "GET") {
			if w := dashDo(t, a.H1, m, a.Origin+r.path(A.Ref), "{}", "Content-Type", "application/json"); w.StatusCode != 404 {
				t.Errorf("deleted %s %s: %s", m, r.ID, describe(w))
			}
		}
	}
	if n < 50 {
		t.Fatalf("%d deleted routes, want the table's", n)
	}
	for _, ans := range dashSweep(t, a, A.Ref, true) {
		if strings.Contains(ans.Text, "jwt_secret") {
			t.Errorf("%s names jwt_secret", ans.What)
		}
	}
	// The JWT keys page lists the project's real public keys: the key of the
	// issuer A was created with.
	w := dashDo(t, a.H1, "GET", a.Origin+"/api/v1/projects/"+A.Ref+"/config/auth/signing-keys", "")
	if w.StatusCode != 200 || !strings.Contains(string(bodyOf(w)), A.IssuerKID) {
		t.Errorf("the signing keys of A: %s, want the key %s", describe(w), A.IssuerKID)
	}
}

func TestDash09_OriginBinding(t *testing.T) {
	A, B := fixtureAB(t)
	gatewayHasIssuer(t, A.Ref)
	gatewayHasIssuer(t, B.Ref)
	sessA := signIn(t, A.Ref, dashOwnerA)
	a, onB := dash(t, A.Ref, sessA), dash(t, B.Ref, sessA)
	// A's session on B's host is no session there.
	if w := dashDo(t, onB.H1, "GET", onB.Origin+"/project/"+B.Ref, "", "Accept", "text/html"); w.StatusCode != 302 ||
		!strings.HasPrefix(w.Header.Get("Location"), "/-/auth/login") {
		t.Errorf("A's session on B's host, a page: %s", describe(w))
	}
	if w := dashDo(t, onB.H1, "GET", onB.Origin+"/api/platform/projects/"+B.Ref+"/settings", ""); w.StatusCode != 401 || !dashGatewayRefused(w, "login_required") {
		t.Errorf("A's session on B's host, an API: %s", describe(w))
	}
	// Control: on A's own host the same requests are served.
	if w := dashDo(t, a.H1, "GET", a.Origin+"/project/"+A.Ref, "", "Accept", "text/html"); w.StatusCode != 200 {
		t.Errorf("control, A's page: %s", describe(w))
	}
	settings := a.Origin + "/api/platform/projects/" + A.Ref + "/settings"
	if w := dashDo(t, a.H1, "GET", settings, ""); w.StatusCode != 200 {
		t.Errorf("control, A's settings: %s", describe(w))
	}
	// No service worker.
	if w := dashDo(t, a.H1, "GET", a.Origin+"/sw.js", "", "Service-Worker", "script"); w.StatusCode != 404 || !dashGatewayRefused(w, "not_found") {
		t.Errorf("Service-Worker: script: %s", describe(w))
	}

	// An assertion a read_only member forges for an owner's reveal does not
	// reveal, through the real gateway. (Studio's own behaviour does not tell
	// a gateway that passes the header on from one that does not: the
	// recorder below does.)
	ro := dash(t, A.Ref, signIn(t, A.Ref, dashReadOnlyA))
	forged, err := dashAssert(dashNodeKey(t), dashAssertionFor(t, A.Ref, dashReadOnlyA, dashcfg.RoleOwner, "reveal"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	keys := a.Origin + "/api/v1/projects/" + A.Ref + "/api-keys?reveal=true"
	if w := dashDo(t, ro.H1, "GET", keys, "", "X-Supapace-Assertion", forged); strings.Contains(string(bodyOf(w)), A.ServiceKey) {
		t.Errorf("a forged assertion revealed the service key: %d", w.StatusCode)
	}
	if w := dashDo(t, a.H1, "GET", keys, ""); w.StatusCode != 200 || !strings.Contains(string(bodyOf(w)), A.ServiceKey) {
		t.Errorf("control, the owner's reveal: %s", describe(w))
	}
	// What a client sends in the headers the gateway sets or removes does not
	// reach Studio: a recorder takes Studio's place for one request.
	forged2, _ := dashAssert(dashNodeKey(t), dashAssertionFor(t, B.Ref, dashOwnerA, dashcfg.RoleOwner, "reveal"), time.Now())
	sent := map[string]string{
		"X-Supapace-Assertion": forged2, "X-Forwarded-Host": B.Ref + "." + needDash(t), "X-Connection-Encrypted": "reach-marker-conn",
		"X-Http-Method-Override": "DELETE", "X-Http-Method": "DELETE", "X-Method-Override": "DELETE",
		"X-Original-Url": "/api/v1/projects/" + B.Ref + "/api-keys", "X-Rewrite-Url": "/api/v1/projects/" + B.Ref + "/api-keys",
		"X-Reach-Marker": "kept", // control: a header of the client's own arrives
	}
	got := dashRecorded1(t, func() {
		var h []string
		for k, v := range sent {
			h = append(h, k, v)
		}
		dashDo(t, a.H1, "GET", a.Origin+"/api/platform/projects/"+A.Ref+"/settings", "", h...)
	})
	if got.Get("X-Reach-Marker") != "kept" {
		t.Fatalf("control: the client's own header did not reach the recorder: %v", got)
	}
	for k, v := range sent {
		if k == "X-Reach-Marker" {
			continue
		}
		for _, have := range got.Values(k) {
			if have == v {
				t.Errorf("the client's %s reached Studio", k)
			}
		}
	}
	if got.Get("X-Forwarded-Host") != A.Ref+"."+needDash(t) || len(got.Values("X-Supapace-Assertion")) != 1 {
		t.Errorf("the gateway's own X-Forwarded-Host %q, assertions %d", got.Get("X-Forwarded-Host"), len(got.Values("X-Supapace-Assertion")))
	}
	// Studio is A's upstream again once the gateway has re-read the file.
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		if w := dashDo(t, a.H1, "GET", settings, ""); w.StatusCode == 200 && strings.Contains(string(bodyOf(w)), A.Ref) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Studio is not the upstream again within 30 s")
		}
	}
}

// dashRecorded1 points the gateway's dashboard upstream at a recorder in the
// gateway's own network namespace (127.0.0.1 and Studio's port) for as long
// as do runs, and returns the headers of the first request it received.
// The dashboard file is put back as it was; the gateway re-reads it within a
// second.
func dashRecorded1(t *testing.T, do func()) http.Header {
	t.Helper()
	pid, _ := containerPid(t, gatewayName)
	var ln net.Listener
	var lerr error
	if err := inNetns(pid, func() { ln, lerr = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", dashcfg.StudioPort)) }); err != nil || lerr != nil {
		t.Fatalf("the recorder: %v %v", err, lerr)
	}
	got := make(chan http.Header, 64)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case got <- r.Header.Clone():
		default:
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	})}
	go srv.Serve(ln)
	defer srv.Close()

	file := dashcfg.PathsFor(paths).DashboardFile()
	orig, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(file)
	st := fi.Sys().(*syscall.Stat_t)
	put := func(b []byte) {
		tmp := file + ".reach"
		if err := os.WriteFile(tmp, b, fi.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		os.Chown(tmp, int(st.Uid), int(st.Gid))
		if err := os.Rename(tmp, file); err != nil {
			t.Fatal(err)
		}
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(orig, &doc); err != nil {
		t.Fatal(err)
	}
	doc["studio"], _ = json.Marshal(fmt.Sprintf("http://127.0.0.1:%d", dashcfg.StudioPort))
	b, _ := json.Marshal(doc)
	put(b)
	// Put back only what is still this test's: a file the daemon wrote
	// meanwhile is newer than orig and stays.
	defer func() {
		if cur, err := os.ReadFile(file); err != nil || bytes.Equal(cur, b) {
			put(orig)
		}
	}()
	for deadline := time.Now().Add(20 * time.Second); ; {
		do()
		select {
		case h := <-got:
			return h
		case <-time.After(1500 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("the recorder received nothing within 20 s")
		}
	}
}

// dashAssertionFor is the assertion of the fixture member sub of ref in role.
func dashAssertionFor(t testing.TB, ref, sub, role, purpose string) dashtok.Assertion {
	return dashtok.Assertion{Node: dashNodeName(t), Iss: issuer(t).Iss, Sub: sub, Ref: ref, Role: role, Purpose: purpose}
}

func TestDash16_NoSecretInResponses(t *testing.T) {
	A, B := fixtureAB(t)
	gatewayHasIssuer(t, A.Ref)
	keyDir := dashcfg.PathsFor(paths).StudioKeys()
	file := func(name string) string {
		b, err := os.ReadFile(filepath.Join(keyDir, name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	crypto := file("crypto.key")
	secrets := map[string]string{
		"A's database password": A.PostgresPassword, "the header-encryption key": crypto, "the cache key": file("cache.key"),
		"B's ref": B.Ref, "B's anon key": B.AnonKey, "B's service key": B.ServiceKey, "B's database password": B.PostgresPassword,
	}
	leak := func(text string, more map[string]string) string {
		for name, s := range more {
			if len(s) >= 8 && strings.Contains(text, s) {
				return name
			}
		}
		if m := dashConnString.FindString(text); m != "" {
			return "a connection string with a password"
		}
		low := strings.ToLower(text)
		for _, p := range []string{"x-supapace-assertion", "jwt_secret"} {
			if strings.Contains(low, p) {
				return p
			}
		}
		return ""
	}
	for name, s := range secrets {
		if len(s) < 8 {
			t.Fatalf("%s is %d bytes: too short to search for", name, len(s))
		}
	}
	withService := func(m map[string]string) map[string]string {
		m = dashCopy(m)
		m["A's service key"] = A.ServiceKey
		return m
	}
	for _, m := range dashSessionRoles {
		c := dash(t, A.Ref, signIn(t, A.Ref, m.sub))
		answers := dashSweep(t, c, A.Ref, m.role == dashcfg.RoleOwner)
		if len(answers) < 100 && m.role == dashcfg.RoleOwner || len(answers) < 20 {
			t.Fatalf("%s: %d answers", m.role, len(answers))
		}
		for _, ans := range answers {
			if s := leak(ans.Text, withService(secrets)); s != "" {
				t.Errorf("%s, %s: holds %s", m.role, ans.What, s)
			}
		}
		// The service key only in an owner's or a developer's reveal.
		w := dashDo(t, c.H1, "GET", c.Origin+"/api/v1/projects/"+A.Ref+"/api-keys?reveal=true", "")
		if has := strings.Contains(string(bodyOf(w)), A.ServiceKey); has != (m.role != dashcfg.RoleReadOnly) {
			t.Errorf("%s's reveal: %d, holds the service key %v", m.role, w.StatusCode, has)
		}
	}

	// In a browser, as an owner: every page of the recording loads and runs
	// (it makes requests of its recording), and none reveals a key on its load.
	rows, err := dashReadSession(dashSessionFile)
	if err != nil {
		t.Fatal(err)
	}
	recorded := map[string]map[string]bool{}
	var pages []string
	for _, r := range rows {
		if r.Role != dashcfg.RoleOwner || r.Outcome != "served" || strings.Contains(r.Query, "reveal=true") ||
			!strings.HasPrefix(r.Path, "/api/") {
			continue
		}
		p := strings.ReplaceAll(r.Page, "{ref}", A.Ref)
		if recorded[p] == nil {
			recorded[p] = map[string]bool{}
			pages = append(pages, p)
		}
		recorded[p][r.Method+" "+r.Path] = true
	}
	if len(pages) < 10 {
		t.Fatalf("%d pages of the recording", len(pages))
	}
	loaded, _ := dashLoadPages(t, A.Ref, dashOwnerA, pages)
	for _, pg := range loaded {
		ran := false
		for _, s := range pg.Seen {
			u, err := url.Parse(s.URL)
			if err != nil {
				continue
			}
			if u.Query().Get("reveal") == "true" {
				t.Errorf("%s: a key revealed on the page's load: %s %s", pg.Path, s.Method, u.EscapedPath())
			}
			ran = ran || recorded[pg.Path][s.Method+" "+dashTemplate(u.EscapedPath(), A.Ref)]
		}
		if !ran {
			t.Errorf("%s: none of the page's recorded requests was made: the page did not load", pg.Path)
		}
	}
	// The reveal is a click: on the key page, exactly one reveal follows it.
	dashRevealByClick(t, A.Ref)

	// No project secret in the environment or the mounts of Studio and the
	// two postgres-meta containers; control: the header-encryption key is.
	found := map[string]bool{}
	for _, name := range []string{dashcfg.StudioName, dashcfg.PgMeta0Name, dashcfg.PgMeta1Name} {
		var info []struct {
			Config struct{ Env []string }
			Mounts []struct{ Source string }
		}
		if err := json.Unmarshal([]byte(docker(t, "inspect", name)), &info); err != nil || len(info) != 1 {
			t.Fatalf("inspect %s: %v", name, err)
		}
		// The whole description — command, labels and host settings too — and
		// the environment as its values are.
		texts := []string{docker(t, "inspect", name), strings.Join(info[0].Config.Env, "\n")}
		for _, mnt := range info[0].Mounts {
			filepath.WalkDir(mnt.Source, func(p string, d fs.DirEntry, err error) error {
				if err == nil && d.Type().IsRegular() {
					if fi, err := d.Info(); err == nil && fi.Size() <= 1<<20 {
						if b, err := os.ReadFile(p); err == nil {
							texts = append(texts, string(b))
						}
					}
				}
				return nil
			})
		}
		project := map[string]string{"A's database password": A.PostgresPassword, "A's service key": A.ServiceKey, "A's anon key": A.AnonKey,
			"B's database password": B.PostgresPassword, "B's service key": B.ServiceKey}
		for _, text := range texts {
			for what, s := range project {
				if strings.Contains(text, s) {
					t.Errorf("%s: %s in its environment or mounts", name, what)
				}
			}
			found[name] = found[name] || strings.Contains(text, crypto)
		}
	}
	if !found[dashcfg.PgMeta0Name] {
		t.Errorf("control: the header-encryption key is not found in %s's mounts", dashcfg.PgMeta0Name)
	}
}

func dashCopy(m map[string]string) map[string]string {
	out := make(map[string]string, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// dashRevealByClick opens A's key page as its owner, lets it load, presses
// the first reveal button and counts the reveal requests before and after.
func dashRevealByClick(t *testing.T, ref string) {
	t.Helper()
	studio := needDash(t)
	origin := "https://" + ref + "." + studio
	page := origin + "/project/" + ref + "/settings/api-keys/legacy"
	issuer(t).SetSubject(t, dashOwnerA)
	node := gatewayAt(t).addr.Addr().String()
	sc := dashScenario{Engine: "chromium", Timeout: 60000, Hosts: map[string]string{
		ref + "." + studio: node, dashcfg.SignInLabel + "." + studio: node, issuer(t).Host: "127.0.0.1"}}
	for _, s := range []map[string]any{
		{"op": "goto", "url": page}, {"op": "wait", "url": page}, {"op": "pause", "ms": 5000}, {"op": "requests"},
		{"op": "click", "selector": `button:has-text("Reveal")`}, {"op": "pause", "ms": 3000}, {"op": "requests"},
	} {
		sc.Steps = append(sc.Steps, s)
	}
	res := browsers(t, sc)
	if e, _ := res["error"].(string); e != "" {
		t.Fatalf("the key page: %s; tabs %v", e, res["tabs"])
	}
	var steps []struct {
		Requests []struct{ Method, URL string } `json:"requests"`
	}
	b, _ := json.Marshal(res["steps"])
	if err := json.Unmarshal(b, &steps); err != nil || len(steps) != len(sc.Steps) {
		t.Fatalf("the key page's steps: %v", err)
	}
	count := func(i int) int {
		n := 0
		for _, q := range steps[i].Requests {
			if u, err := url.Parse(q.URL); err == nil && u.Query().Get("reveal") == "true" {
				n++
			}
		}
		return n
	}
	if before, after := count(3), count(6); before != 0 || after != 1 {
		t.Errorf("the key page: %d reveal requests on its load, %d after the click; want 0 and 1", before, after)
	}
}

// TestDash19_BuildGates: the image's build record shows every gate of the
// build refusing each of its seeds, no gate without a seed, and the seeds the
// design names among them.
func TestDash19_BuildGates(t *testing.T) {
	out := docker(t, "run", "--rm", "--label", testLabel, "--entrypoint", "cat", dashcfg.StudioImage, "/opt/supapace/build-record.json")
	var rec struct {
		Gates []struct{ Gate, Seed, Result string }
	}
	if err := json.Unmarshal([]byte(out), &rec); err != nil {
		t.Fatalf("the build record: %v", err)
	}
	gates := []string{"10-delete", "20-apply", "30-dotenv", "40-compat", "45-paths", "50-routes", "55-record", "60-env", "65-devtools",
		"70-public", "80-licence", "85-single-caller"}
	seeds := map[string]int{}
	names := map[string]bool{}
	for _, g := range rec.Gates {
		if !slices.Contains(gates, g.Gate) {
			t.Errorf("a seed of an unknown gate: %s %s", g.Gate, g.Seed)
		}
		// One seed is a patch that only a build of its own can run: the record
		// says so of that seed, and of no other.
		switch {
		case g.Result == "refused":
			seeds[g.Gate]++
		case g.Seed != "40-compat.unshimmed.patch" || g.Result != "needs a build":
			t.Errorf("seed %s: %s, want refused", g.Seed, g.Result)
		}
		names[g.Seed] = true
	}
	for _, g := range gates {
		if seeds[g] == 0 {
			t.Errorf("gate %s refused none of its seeds in the record", g)
		}
	}
	for _, s := range []string{"50-routes.added-api-route", "50-routes.opt-in-outside", "30-dotenv.in-tree", "70-public.hosted-url",
		"70-public.unlisted-hosted-value", "85-single-caller.second-reader"} {
		if !names[s] {
			t.Errorf("seed %s is not in the record", s)
		}
	}
}

// dashConnString is a connection string that carries a password (a
// placeholder in brackets is none).
var dashConnString = regexp.MustCompile(`postgres(ql)?://[^:/@\s"'\[]+:[^@\s"'\[\]]+@`)
