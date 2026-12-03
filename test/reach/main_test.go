//go:build reach

package reach

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/routes"
)

// TestMain resets the node (drift hold, failpoint, our tables, scratch
// objects, the second source address), then builds fixture projects A and B,
// runs the tests and runs the fixtures' cleanups. A and B are kept on the node
// between runs (a reboot test needs tenants that existed before the reboot),
// but only for the daemon build that created them: suiteDir records that
// build's sha256 beside the issuer keys. -test.list touches nothing.
func TestMain(m *testing.M) {
	flag.Parse()
	if f := flag.Lookup("test.list"); f != nil && f.Value.String() != "" {
		os.Exit(m.Run())
	}
	if v := os.Getenv(layoutEnv); v != "" && v != "1" && v != "2" {
		fmt.Fprintf(os.Stderr, "reach: %s=%q: the suite's layout is 1 or 2 (unset: 2)\n", layoutEnv, v)
		os.Exit(2)
	}
	if msg := preflight(); msg != "" {
		fmt.Fprintf(os.Stderr, "reach: cannot run on this node:\n%s", msg)
		os.Exit(1)
	}
	if err := suiteReset(); err != nil {
		fmt.Fprintln(os.Stderr, "reach: suite reset:", err)
		os.Exit(1)
	}
	if err := adminListening(30 * time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "reach: admin socket %s: %v: supapaced serve is not running\n", paths.AdminSock(), err)
		os.Exit(1)
	}
	mt := &mainT{}
	if !mt.run(buildFixtures) {
		mt.cleanup()
		fmt.Fprintln(os.Stderr, "reach: fixture projects A and B could not be built; no test ran")
		os.Exit(1)
	}
	if !mt.run(func(t testing.TB) {
		for _, h := range suiteHooks {
			h(t)
		}
	}) {
		mt.cleanup()
		fmt.Fprintln(os.Stderr, "reach: a suite hook failed; no test ran")
		os.Exit(1)
	}
	code := m.Run()
	// A fixture pair of the first layout is still at it: no restart raised it.
	if code == 0 && fixA != nil && suiteLayout() == 1 && !mt.run(func(t testing.TB) {
		for _, p := range []*Project{fixA, fixB} {
			if l := layoutOf(t, p.Ref); l != 1 {
				t.Errorf("fixture %s ends the run at layout %d, want 1", p.Ref, l)
			}
		}
	}) {
		fmt.Fprintln(os.Stderr, "reach: a fixture of the first layout was raised to the second")
		code = 1
	}
	mt.cleanup()
	os.Exit(code)
}

// adminListening dials the admin socket until a dial is accepted, for at most
// d: a socket file left by a daemon that is gone, or one not yet listening,
// is not a running daemon. It returns the last dial's error.
func adminListening(d time.Duration) error {
	for end := time.Now().Add(d); ; time.Sleep(200 * time.Millisecond) {
		c, err := net.DialTimeout("unix", paths.AdminSock(), 5*time.Second)
		if err == nil {
			return c.Close()
		}
		if time.Now().After(end) {
			return err
		}
	}
}

// suiteHooks run in TestMain after the fixtures are built, before any test;
// files of other build tags register them in init. None is registered in a
// build with the reach tag alone.
var suiteHooks []func(testing.TB)

// preflight names every missing piece the suite needs.
func preflight() string {
	var b strings.Builder
	if os.Geteuid() != 0 {
		b.WriteString("  not root: the suite runs on the node as root\n")
	}
	for _, c := range []struct{ path, what string }{
		{daemonBin, "the daemon supapaced"}, {cliBin, "the CLI supapace"}, {probeBin, "the probe sp-probe"},
	} {
		if fi, err := os.Stat(c.path); err != nil || fi.Mode()&0o111 == 0 {
			fmt.Fprintf(&b, "  %s not found: %s is not built\n", c.path, c.what)
		}
	}
	for _, tool := range []string{"docker", "nsenter", "nft", "ss", "ip"} {
		if _, err := exec.LookPath(tool); err != nil {
			fmt.Fprintf(&b, "  %s not on PATH\n", tool)
		}
	}
	return b.String()
}

// suiteReset is the reset the Makefile also runs before and after the binary:
// no drift hold, no failpoint, our tables loaded, no object labelled
// supapace.test=1, no second source address.
func suiteReset() error {
	var errs []error
	if err := os.Remove(paths.Failpoint()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	if r, err := run(cmdTimeout, nil, daemonBin, "nft", "load"); err != nil || r.code != 0 {
		return fmt.Errorf("supapaced nft load: %v exit %d %s", err, r.code, brief(r.stderr))
	}
	for _, kind := range [][]string{{"ps", "-aq"}, {"network", "ls", "-q"}} {
		r, err := run(cmdTimeout, nil, append(append([]string{"docker"}, kind...), "--filter", "label="+testLabel)...)
		if err != nil || r.code != 0 {
			errs = append(errs, fmt.Errorf("docker %s: %v %s", kind[0], err, brief(r.stderr)))
			continue
		}
		ids := strings.Fields(r.stdout)
		if len(ids) == 0 {
			continue
		}
		rm := []string{"docker", "rm", "-f", "-v"}
		if kind[0] == "network" {
			rm = []string{"docker", "network", "rm"}
		}
		if r, err := run(cmdTimeout, nil, append(rm, ids...)...); err != nil || r.code != 0 {
			errs = append(errs, fmt.Errorf("removing scratch objects: %v %s", err, brief(r.stderr)))
		}
	}
	// Probe listeners of a killed run keep scratch namespaces (and the routed
	// neighbour's veth) alive.
	if r, err := run(cmdTimeout, nil, "pkill", "-x", "-f", probeBin+" listen .*"); err != nil || r.code > 1 {
		errs = append(errs, fmt.Errorf("pkill of left-over listeners: %v exit %d", err, r.code))
	}
	if r, err := run(cmdTimeout, nil, "ip", "link", "del", "sp-nb0"); err != nil || (r.code != 0 && !strings.Contains(r.stderr, "Cannot find")) {
		errs = append(errs, fmt.Errorf("ip link del sp-nb0: %v %s", err, brief(r.stderr)))
	}
	if err := delSourceAddr(); err != nil {
		errs = append(errs, err)
	}
	// The drift hold goes last: scratch networks and members are gone by now.
	if err := os.Remove(paths.DriftHold()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func buildFixtures(t testing.TB) {
	if err := os.MkdirAll(suiteDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(suiteDir, 0o700); err != nil {
		t.Fatal(err)
	}
	build := daemonSum(t)
	stored, _ := os.ReadFile(buildFile())
	sameBuild := string(stored) == build
	out, code := cli(t, "project", "list")
	if code != 0 {
		t.Fatalf("project list: exit %d", code)
	}
	var list projectsJSON
	decode(t, "project list", out, &list)
	for _, p := range list.Projects {
		if p.Name != scratchName {
			continue
		}
		// A killed run of test 14 can leave the include of a FIFO behind,
		// which makes every retry of the project's restart fail.
		if p.State == "restarting" {
			if err := dropFifoInclude(t, p.Ref, p.UID); err != nil {
				t.Fatal(err)
			}
		}
		if !removeProject(t, p.Ref) {
			t.Fatalf("a scratch project of an earlier run (%s) cannot be removed", p.Ref)
		}
	}
	buildPair(t, list.Projects, suiteLayout(), sameBuild)
	if err := os.WriteFile(buildFile(), []byte(build), 0o600); err != nil {
		t.Fatal(err)
	}
}

// fixtureNames are the names of the fixture pair of each layout.
var fixtureNames = map[int][2]string{1: {"reach-a", "reach-b"}, 2: {"reach-a2", "reach-b2"}}

// buildPair makes fixA and fixB the pair of layout. One pair is on the node
// at a time — a node of the suite's size admits four projects, and a test
// needs room for its scratch projects — so the other layout's pair is
// removed first.
func buildPair(t testing.TB, existing []listedProject, layout int, reuse bool) {
	other := fixtureNames[3-layout]
	for _, e := range existing {
		if (e.Name == other[0] || e.Name == other[1]) && !removeProject(t, e.Ref) {
			t.Fatalf("fixture %s (%s) of the other layout cannot be removed", e.Name, e.Ref)
		}
	}
	fixA, fixB = nil, nil
	names := fixtureNames[layout]
	a := suiteProject(t, existing, names[0], true, reuse, layout)
	b := suiteProject(t, existing, names[1], false, reuse, layout)
	fixA, fixB = &a, &b
	// Issuer keys of any other ref are stale.
	files, _ := filepath.Glob(filepath.Join(suiteDir, "issuer-*.der"))
	for _, f := range files {
		if f != issuerFile(a.Ref) && f != issuerFile(b.Ref) {
			if err := os.Remove(f); err != nil {
				t.Errorf("removing a stale issuer key: %v", err)
			}
		}
	}
}

func buildFile() string { return filepath.Join(suiteDir, "supapaced.sha256") }

// daemonSum is the sha256 of the supapaced binary, in hex.
func daemonSum(t testing.TB) string {
	f, err := os.Open(daemonBin)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// fixtureSQL creates the whoami() and headers() functions.
const fixtureSQL = `create or replace function public.whoami() returns text language sql stable as $$ select current_setting('request.jwt.claims', true)::json->>'role' $$;
create or replace function public.headers() returns json language sql stable as $$ select current_setting('request.headers', true)::json $$;
grant execute on function public.whoami(), public.headers() to anon, authenticated, service_role;`

// suiteProject returns the project called name: when reuse is set, an active
// one at layout whose issuer key this suite kept; every other project of that
// name is taken to a terminal state and a fresh one, created at layout (named
// only when it is not the default, 2). It then installs the
// fixture functions (and pg_graphql when graphql is set) and waits until the
// gateway serves them.
func suiteProject(t testing.TB, existing []listedProject, name string, graphql, reuse bool, layout int) Project {
	var p *Project
	for _, e := range existing {
		if e.Name != name {
			continue
		}
		if reuse && e.State == "active" && p == nil && layoutOf(t, e.Ref) == layout {
			if priv, err := loadIssuer(e.Ref); err == nil {
				lp := loadProject(t, e.Ref, priv, jwtx.KID(&priv.PublicKey))
				// Just after a boot the daemon serves before its first round has
				// started the tenants; a kept project already has its fixture
				// functions, so it is served once it can take them again.
				waitServed(t, lp)
				p = &lp
				continue
			}
		}
		if !removeProject(t, e.Ref) {
			t.Fatalf("project %s (%s) of an earlier run cannot be removed", name, e.Ref)
		}
	}
	if p == nil {
		priv, kid, jwks := newIssuer(t)
		args := []string{"project", "create", "--name", name, "--issuer-jwks", jwks}
		if layout != 2 {
			args = append(args, "--layout", strconv.Itoa(layout))
		}
		out, code := cli(t, args...)
		var op Op
		decode(t, "project create", out, &op)
		if code != 0 || op.State != "done" {
			t.Fatalf("creating %s: exit %d, operation %s at step %q: %s", name, code, op.State, op.Step, op.LastError)
		}
		saveIssuer(t, op.Ref, priv)
		lp := loadProject(t, op.Ref, priv, kid)
		p = &lp
	}
	if l := layoutOf(t, p.Ref); l != layout {
		t.Fatalf("fixture %s (%s) was created at layout %d, want %d", name, p.Ref, l, layout)
	}
	sql := fixtureSQL
	if graphql {
		sql += "\ncreate extension if not exists pg_graphql;"
	}
	if _, err := sqlAs(t, *p, "postgres", sql+"\nnotify pgrst, 'reload schema';"); err != nil {
		t.Fatalf("fixture functions in %s: %v", name, err)
	}
	waitServed(t, *p)
	return *p
}

func issuerFile(ref string) string { return filepath.Join(suiteDir, "issuer-"+ref+".der") }

func saveIssuer(t testing.TB, ref string, k *rsa.PrivateKey) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issuerFile(ref), der, 0o600); err != nil {
		t.Fatal(err)
	}
}

func loadIssuer(ref string) (*rsa.PrivateKey, error) {
	der, err := os.ReadFile(issuerFile(ref))
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA key")
	}
	return priv, nil
}

// gatewayCurrent is nil when the route file shows every one of ps active and
// the gateway has loaded that file's generation (or a later one). A 200 from
// a gateway still holding an older table proves nothing about the routes now:
// a daemon drains every route at its start, and the gateway reads the file
// once a second.
func gatewayCurrent(t testing.TB, ps ...Project) error {
	b, err := os.ReadFile(filepath.Join(paths.GatewayDir(), "routes.json"))
	if err != nil {
		return err
	}
	f, err := routes.Parse(b)
	if err != nil {
		return err
	}
	for _, p := range ps {
		if s := f.Projects[p.Ref].State; s != "active" {
			return fmt.Errorf("%s's route is %q", p.Ref, s)
		}
	}
	resp, err := gatewayRoundTrip(t, ps[0], "GET", "/-/health", nil, nil, netip.Addr{})
	if err != nil {
		return err
	}
	var health struct {
		Generation int64 `json:"generation"`
	}
	if err := json.Unmarshal(bodyOf(resp), &health); err != nil || health.Generation < f.Generation {
		return fmt.Errorf("the gateway serves route generation %d, the file is at %d (%v)", health.Generation, f.Generation, err)
	}
	return nil
}

// waitServed waits up to 60 s until the gateway serves the current routes
// (gatewayCurrent) and p's whoami() answers through it both "anon" for p's
// anon key and "authenticated" for a token of p's issuer (which shows the
// kept issuer key is the one the project trusts).
func waitServed(t testing.TB, p Project) {
	deadline := time.Now().Add(time.Minute)
	for _, c := range []struct{ auth, role string }{{"", "anon"}, {"Bearer " + p.UserToken("authenticated", nil), "authenticated"}} {
		last := ""
		for {
			h := http.Header{}
			h.Set("apikey", p.AnonKey)
			if c.auth != "" {
				h.Set("Authorization", c.auth)
			}
			var resp *http.Response
			err := gatewayCurrent(t, p)
			if err == nil {
				resp, err = gatewayRoundTrip(t, p, "GET", whoamiPath, h, nil, netip.Addr{})
			}
			switch {
			case err != nil:
				last = errText(err)
			case resp.StatusCode == 200 && strings.TrimSpace(string(bodyOf(resp))) == `"`+c.role+`"`:
				last = ""
			default:
				last = redact(fmt.Sprintf("status %d: %s", resp.StatusCode, brief(string(bodyOf(resp)))))
			}
			if last == "" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("project %s: whoami() as %s not served through the gateway within 60 s (last: %s)", p.Ref, c.role, last)
			}
			time.Sleep(time.Second)
		}
	}
}

// fixtureAB returns the fixture pair, of the suite's layout; one that a
// failed build left nil is built again.
func fixtureAB(t testing.TB) (A, B Project) {
	t.Helper()
	if fixA == nil || fixB == nil {
		t.Logf("building the fixture pair of layout %d", suiteLayout())
		out, code := cli(t, "project", "list")
		if code != 0 {
			t.Fatalf("project list: exit %d", code)
		}
		var list projectsJSON
		decode(t, "project list", out, &list)
		buildPair(t, list.Projects, suiteLayout(), true)
	}
	return *fixA, *fixB
}
