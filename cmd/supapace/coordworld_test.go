package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/repl"
	"github.com/Amphoze/supapace/internal/s3x"
)

// memLedger is a versioned bucket in memory: the ledger's store for the
// coordinator's tests.
type memLedger struct {
	mu     sync.Mutex
	keys   map[string][][]byte // oldest first
	fail   map[string]bool     // keys whose listing fails
	marked map[string]bool     // keys whose latest version is a delete marker
}

func vid(i int) string { return fmt.Sprintf("v%04d", i) }

func (m *memLedger) Put(_ context.Context, key string, body []byte, _ map[string]string, ifAbsent bool) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ifAbsent && len(m.keys[key]) > 0 {
		return "", s3x.ErrExists
	}
	m.keys[key] = append(m.keys[key], bytes.Clone(body))
	return vid(len(m.keys[key]) - 1), nil
}

func (m *memLedger) Get(_ context.Context, key, v string, w io.Writer, max int64) (s3x.Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, b := range m.keys[key] {
		if vid(i) == v && int64(len(b)) <= max {
			w.Write(b)
			return s3x.Object{Key: key, VersionID: v, Size: int64(len(b))}, nil
		}
	}
	return s3x.Object{}, s3x.ErrNotFound
}

func (m *memLedger) sorted(prefix string) []string {
	var ks []string
	for k := range m.keys {
		if strings.HasPrefix(k, prefix) {
			ks = append(ks, k)
		}
	}
	slices.Sort(ks)
	return ks
}

func (m *memLedger) ListVersions(_ context.Context, prefix, km, _ string) ([]s3x.Object, string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail[prefix] || km != "" {
		return nil, "", "", s3x.ErrDenied
	}
	var out []s3x.Object
	for _, k := range m.sorted(prefix) {
		if m.marked[k] {
			out = append(out, s3x.Object{Key: k, VersionID: "vmark", DeleteMarker: true})
		}
		for i := len(m.keys[k]) - 1; i >= 0; i-- {
			out = append(out, s3x.Object{Key: k, VersionID: vid(i), Size: int64(len(m.keys[k][i]))})
		}
	}
	return out, "", "", nil
}

// coordWorld is a coordinator's directory over a memLedger, with a store
// probe that passes, and nodes whose channels are scripts answering from
// files.
type coordWorld struct {
	t      *testing.T
	dir    string
	root   ed25519.PrivateKey
	ledger *memLedger
}

func newCoordWorld(t *testing.T) *coordWorld {
	t.Helper()
	w := &coordWorld{t: t, dir: t.TempDir(), root: genKey(t), ledger: &memLedger{keys: map[string][][]byte{}, fail: map[string]bool{}}}
	f := coordFile{Fleet: "f1", RootPub: hex.EncodeToString(w.root.Public().(ed25519.PublicKey)),
		Ledger: ledgerLoc{Endpoint: "https://ledger.example.test:9443", Region: "us-east-1", PathStyle: true, Bucket: "sp-ledger", Addrs: []string{"127.0.0.1:1"}}}
	b, _ := json.Marshal(f)
	os.Mkdir(filepath.Join(w.dir, "nodes"), 0o700)
	for n, v := range map[string]string{"fleet.json": string(b), writeKeyFile: "AKW\nsecret-w\n", readKeyFile: "AKR\nsecret-r\n"} {
		os.WriteFile(filepath.Join(w.dir, n), []byte(v), 0o600)
	}
	oldL, oldP := newLedgerClient, runStoreProbe
	newLedgerClient = func(s3x.Config) (ledgerClient, error) { return w.ledger, nil }
	runStoreProbe = func(fleetCall, ledgerLoc, repl.Keys, repl.Keys, int) ([]fleet.ProbeRow, error, error) {
		return nil, nil, nil
	}
	t.Cleanup(func() { newLedgerClient, runStoreProbe = oldL, oldP })
	return w
}

// wNode is one node of the world: its request, its enrolment signed by the
// root, and its channel's files.
type wNode struct {
	w      *coordWorld
	name   string
	req    fleet.Request
	enrol  []byte
	file   string // the enrolment's file
	dir    string // the channel's files: id.json, probe-N.json, log
	script string
}

func (w *coordWorld) node(name string, i int) *wNode {
	t := w.t
	n := &wNode{w: w, name: name, dir: t.TempDir()}
	n.req = fleet.Request{Fleet: "f1", Node: name, PublicKey: hex.EncodeToString(genKey(t).Public().(ed25519.PublicKey)),
		Endpoint: fmt.Sprintf("https://s3%c.example.test:9443", 'a'+i), Bucket: "sp-projects", Prefix: name, Domain: "sp.test",
		Addrs: []string{fmt.Sprintf("192.0.2.%d", 10+i)}, Image: "sha256:" + strings.Repeat("ab", 32), Arch: "amd64"}
	o, err := n.req.Enrolment()
	if err != nil {
		t.Fatal(err)
	}
	if n.enrol, err = fleet.Sign(w.root, o); err != nil {
		t.Fatal(err)
	}
	n.file = filepath.Join(n.dir, "enrolment")
	os.WriteFile(n.file, n.enrol, 0o600)
	n.answer("id.json", 200, n.identity())
	for peers := range 4 {
		n.answer(fmt.Sprintf("probe-%d.json", peers), 200, probeAnswer{OK: true, Rows: fullRows(peers)})
	}
	n.script = filepath.Join(n.dir, "channel.sh")
	os.WriteFile(n.script, []byte(fmt.Sprintf(`#!/bin/sh
req=$(cat)
printf '%%s\n' "$req" >>%[1]s/log
case "$req" in
*/v1/fleet/identity*) cat %[1]s/id.json ;;
*) cat %[1]s/probe-$(printf '%%s' "$req" | grep -o '"region"' | wc -l | tr -d ' ').json ;;
esac
`, n.dir)), 0o700)
	return n
}

func (n *wNode) identity() adminapi.FleetIdentity {
	return adminapi.FleetIdentity{Request: n.req, Enrolment: "absent", Location: adminapi.FleetLocation{Endpoint: n.req.Endpoint,
		Region: "us-east-1", PathStyle: true, Bucket: n.req.Bucket, Prefix: n.req.Prefix}}
}

// answer writes the channel's answer file name: status and body.
func (n *wNode) answer(name string, status int, body any) {
	b, err := json.Marshal(body)
	if err != nil {
		n.w.t.Fatal(err)
	}
	a, _ := json.Marshal(rpcAnswer{Status: status, Body: b})
	os.WriteFile(filepath.Join(n.dir, name), a, 0o600)
}

// requests is what the node's channel was sent, one request a line.
func (n *wNode) requests() []string {
	b, _ := os.ReadFile(filepath.Join(n.dir, "log"))
	return strings.Fields(strings.TrimSpace(string(b)))
}

// fullRows are a node's rows, all passing, asked to probe peers locations.
func fullRows(peers int) []fleet.ProbeRow {
	rows := []fleet.ProbeRow{{Name: "ledger-read", OK: true, Detail: "listed"},
		{Name: "ledger-write-refused", OK: true, Detail: "ledger-read: a create, a put, a delete marker and a version delete were refused (403)"}}
	for _, c := range []string{"projects-write", "cp-write"} {
		rows = append(rows, fleet.ProbeRow{Name: "ledger-write-refused", OK: true, Detail: c + ": refused"})
		for range peers {
			rows = append(rows, fleet.ProbeRow{Name: "peer-write-refused", OK: true, Detail: c + " at x: refused"})
		}
	}
	return rows
}

// add runs node add for n.
func (n *wNode) add(extra ...string) (int, string, string) {
	args := append([]string{"fleet", "node", "add", "--dir", n.w.dir, "--enrolment", n.file, "--exec", n.script, "--rounds", "1"}, extra...)
	out, errOut, code := runCLI(args...)
	return code, out, errOut
}

func (n *wNode) published() bool {
	n.w.ledger.mu.Lock()
	defer n.w.ledger.mu.Unlock()
	return len(n.w.ledger.keys[fleet.EnrolKey(n.name)]) > 0
}

func (n *wNode) channelKept() bool {
	_, err := os.Stat(filepath.Join(n.w.dir, "nodes", n.name+".json"))
	return err == nil
}

// node add publishes nothing while a row of a node's probe fails or is
// missing: its ledger-read credential accepted a write at the ledger, a write
// credential did, no row for the ledger-read credential, a row dropped.
// Control: every row passes, the enrolment is published and the channel kept.
func TestFleetNodeAdd_FailedOrMissingRowRefused(t *testing.T) {
	for name, c := range map[string]struct {
		rows func() []fleet.ProbeRow
		want string
	}{
		"ledger-read credential writes": {func() []fleet.ProbeRow {
			r := fullRows(0)
			r[1].OK, r[1].Detail = false, "ledger-read: the location accepted a write with this credential"
			return r
		}, `row "node-a: ledger-write-refused" failed`},
		"write credential writes": {func() []fleet.ProbeRow { r := fullRows(0); r[2].OK = false; return r }, "failed"},
		"no ledger-read row": {func() []fleet.ProbeRow {
			r := fullRows(0)
			r[1].Detail = "projects-write: refused"
			return r
		}, "no row for its ledger-read credential"},
		"a row dropped": {func() []fleet.ProbeRow { return fullRows(0)[1:] }, "0 ledger-read rows"},
		"a row added":   {func() []fleet.ProbeRow { return append(fullRows(0), fleet.ProbeRow{Name: "other", OK: true}) }, "5 rows, not 4"},
		"control":       {func() []fleet.ProbeRow { return fullRows(0) }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := newCoordWorld(t)
			a := w.node("node-a", 0)
			a.answer("probe-0.json", 200, probeAnswer{OK: true, Rows: c.rows()})
			code, out, errOut := a.add()
			if c.want == "" {
				if code != 0 || !a.published() || !a.channelKept() {
					t.Fatalf("control: %d %s %s", code, out, errOut)
				}
				return
			}
			if code != 1 || !strings.Contains(errOut, c.want) {
				t.Errorf("%d %q %q", code, out, errOut)
			}
			if a.published() || a.channelKept() {
				t.Error("published or kept after a failed probe")
			}
		})
	}
}

// probeBody is the body of the probe request a channel was sent.
func probeBody(t *testing.T, reqs []string) []adminapi.FleetPeer {
	t.Helper()
	for _, r := range reqs {
		var req struct {
			Method, Path string
			Body         struct{ Peers []adminapi.FleetPeer }
		}
		if json.Unmarshal([]byte(r), &req) == nil && req.Path == "/v1/fleet/probe" {
			return req.Body.Peers
		}
	}
	t.Fatalf("no probe request in %q", reqs)
	return nil
}

// Each node is given the other as its enrolment: the new node gets the added
// node's enrolment as the ledger holds it, the added node the new node's;
// with the region, addressing and CA each answered. Control: the first node
// is given none.
func TestFleetNodeAdd_PeersGivenAsEnrolments(t *testing.T) {
	w := newCoordWorld(t)
	a, b := w.node("node-a", 0), w.node("node-b", 1)
	if code, out, errOut := a.add(); code != 0 {
		t.Fatalf("node-a: %d %s %s", code, out, errOut)
	}
	if p := probeBody(t, a.requests()); len(p) != 0 {
		t.Errorf("the first node was given peers: %+v", p)
	}
	os.Remove(filepath.Join(a.dir, "log"))
	if code, out, errOut := b.add(); code != 0 {
		t.Fatalf("node-b: %d %s %s", code, out, errOut)
	}
	if p := probeBody(t, b.requests()); len(p) != 1 || !bytes.Equal(p[0].Enrolment, a.enrol) || p[0].Region != "us-east-1" || !p[0].PathStyle {
		t.Errorf("node-b was given %+v", p)
	}
	if p := probeBody(t, a.requests()); len(p) != 1 || !bytes.Equal(p[0].Enrolment, b.enrol) {
		t.Errorf("node-a was given %+v", p)
	}
}

// unsafeText is text a node may answer that must not reach the terminal as it
// is: an escape sequence, a carriage return, a bidirectional override, a
// C1 control and a line far over any bound.
const unsafeText = "\x1b[2K\rsupapace: ok ‮gnp.exe\u0085" + "\x1b]0;title\x07"

func clean(t *testing.T, what, s string) {
	t.Helper()
	for _, bad := range []string{"\x1b", "\r", "‮", "\u0085", "\x07"} {
		if strings.Contains(s, bad) {
			t.Errorf("%s: %q reached the output: %q", what, bad, s)
		}
	}
	for _, line := range strings.Split(s, "\n") {
		if len(line) > 4*maxNodeText {
			t.Errorf("%s: a line of %d bytes", what, len(line))
		}
	}
}

// Text a node answers is printed only once sanitised: a failed row's name
// and detail (stderr and the JSON on stdout), a non-2xx body, the channel's
// stderr, and a request fleet-rpc refuses. Control: the readable part is kept.
func TestFleetNodeText_Sanitised(t *testing.T) {
	w := newCoordWorld(t)
	a := w.node("node-a", 0)
	rows := fullRows(0)
	rows[2].OK, rows[2].Detail = false, unsafeText+strings.Repeat("x", 1<<16)
	rows[3].Name = "ledger-read" + unsafeText // also an unknown row name: the row set is refused
	a.answer("probe-0.json", 200, probeAnswer{OK: true, Rows: rows})
	code, out, errOut := a.add()
	clean(t, "rows", out+errOut)
	if code != 1 {
		t.Errorf("%d %q", code, errOut)
	}
	rows = fullRows(0)
	rows[2].OK, rows[2].Detail = false, unsafeText+strings.Repeat("x", 1<<16)
	a.answer("probe-0.json", 200, probeAnswer{OK: true, Rows: rows})
	code, out, errOut = a.add()
	clean(t, "a failed row", out+errOut)
	if code != 1 || !strings.Contains(errOut, "supapace: ok gnp.exe") {
		t.Errorf("control: %d %q", code, errOut)
	}
	a.answer("id.json", 500, unsafeText+strings.Repeat("y", 1<<16))
	code, out, errOut = a.add()
	clean(t, "a 500 body", out+errOut)
	if code != 1 || !strings.Contains(errOut, "answered 500") {
		t.Errorf("%d %q", code, errOut)
	}
	os.WriteFile(a.script, []byte("#!/bin/sh\nprintf '"+strings.ReplaceAll(unsafeText, "\x1b", "\\033")+"' >&2\nexit 3\n"), 0o700)
	code, out, errOut = a.add()
	clean(t, "the channel's stderr", out+errOut)
	if code != 1 || !strings.Contains(errOut, "the node's channel") {
		t.Errorf("%d %q", code, errOut)
	}
	var o, e bytes.Buffer
	req, _ := json.Marshal(rpcRequest{Method: unsafeText, Path: "/x" + unsafeText})
	if code := fleetRPC(nil, client{sock: "/nonexistent"}, bytes.NewReader(req), &o, &e); code != 2 || !strings.Contains(e.String(), "not a request this channel carries") {
		t.Errorf("fleet-rpc: %d %q", code, e.String())
	}
	clean(t, "fleet-rpc", o.String()+e.String())
}

// The nodes a new node is probed with are the ledger's, not the directory's:
// a node enrolled in the ledger whose channel file is missing refuses the
// add, naming it (control: with its channel back, both directions are
// probed); a channel file of a name the ledger does not enrol is not asked
// anything; a node declared lost is left out and named; a node whose
// enrolment cannot be read refuses; an added node whose answer is no longer
// its enrolment in the ledger refuses.
func TestFleetNodeAdd_EnrolledNodesFromTheLedger(t *testing.T) {
	w := newCoordWorld(t)
	a, b := w.node("node-a", 0), w.node("node-b", 1)
	if code, out, errOut := a.add(); code != 0 {
		t.Fatalf("node-a: %d %s %s", code, out, errOut)
	}
	chA := filepath.Join(w.dir, "nodes", "node-a.json")
	kept, _ := os.ReadFile(chA)
	os.Remove(chA)
	if code, out, errOut := b.add(); code != 1 || !strings.Contains(errOut, "node node-a is enrolled in the ledger and this directory holds no channel") {
		t.Errorf("a channel missing: %d %s %s", code, out, errOut)
	}
	if b.published() {
		t.Fatal("published without a probe with node-a")
	}
	os.WriteFile(chA, kept, 0o600)

	// A channel of a name the ledger does not enrol: never asked.
	ghost := w.node("ghost", 3)
	gb, _ := json.Marshal(nodeFile{Exec: []string{ghost.script}})
	os.WriteFile(filepath.Join(w.dir, "nodes", "ghost.json"), gb, 0o600)

	// An added node whose answer names another location than its enrolment.
	moved := a.identity()
	moved.Location.Bucket = "sp-elsewhere"
	a.answer("id.json", 200, moved)
	if code, _, errOut := b.add(); code != 1 || !strings.Contains(errOut, "node node-a: ") || !strings.Contains(errOut, "another projects location") {
		t.Errorf("an added node elsewhere: %d %s", code, errOut)
	}
	a.answer("id.json", 200, a.identity())

	// node-a's enrolment unreadable: refused, never read as no node.
	w.ledger.mu.Lock()
	w.ledger.fail[fleet.EnrolKey("node-a")] = true
	w.ledger.mu.Unlock()
	if code, _, errOut := b.add(); code != 1 || !strings.Contains(errOut, "node node-a: its enrolment could not be read") {
		t.Errorf("an unreadable enrolment: %d %s", code, errOut)
	}
	w.ledger.mu.Lock()
	delete(w.ledger.fail, fleet.EnrolKey("node-a"))
	w.ledger.mu.Unlock()

	os.Remove(filepath.Join(a.dir, "log"))
	if code, out, errOut := b.add(); code != 0 || !b.published() {
		t.Fatalf("control: %d %s %s", code, out, errOut)
	}
	if p := probeBody(t, a.requests()); len(p) != 1 || !bytes.Equal(p[0].Enrolment, b.enrol) {
		t.Errorf("node-a was not probed with node-b: %+v", p)
	}
	if len(ghost.requests()) != 0 {
		t.Errorf("a channel the ledger does not enrol was asked: %q", ghost.requests())
	}

	// node-a declared lost: left out of node-c's probes, and named.
	decl, err := fleet.Sign(w.root, fleet.Object{Type: fleet.TypeLost, Fleet: "f1", Node: "node-a", Enrol: fleet.HashOf(a.enrol)})
	if err != nil {
		t.Fatal(err)
	}
	w.ledger.Put(context.Background(), fleet.LostKey("node-a"), decl, nil, false)
	os.Remove(chA)
	c := w.node("node-c", 2)
	code, out, errOut := c.add()
	if code != 0 || !strings.Contains(out, `"not_probed_lost":["node-a"]`) {
		t.Fatalf("a lost node: %d %s %s", code, out, errOut)
	}
	if p := probeBody(t, c.requests()); len(p) != 1 || !bytes.Equal(p[0].Enrolment, b.enrol) {
		t.Errorf("node-c was given %+v", p)
	}
}

// fleet-rpc takes no argument and a request of at most maxBody bytes; either
// refused never reaches the daemon (exit 2). Control: the same request
// without the argument, and one at the bound, are carried.
func TestFleetRPC_ArgumentsAndBound(t *testing.T) {
	var reached int
	sock := filepath.Join(t.TempDir(), "admin.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++; w.Write([]byte(`{}`)) })}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	req := `{"method":"GET","path":"/v1/fleet/identity"}`
	at := func(n int) string { return req[:len(req)-1] + strings.Repeat(" ", n-len(req)) + "}" }
	for _, c := range []struct {
		args []string
		req  string
		code int
	}{
		{[]string{"--anything"}, req, 2}, {[]string{"/v1/projects"}, req, 2}, {nil, at(maxBody + 1), 2},
		{nil, req, 0}, {nil, at(maxBody), 0},
	} {
		before := reached
		var o, e bytes.Buffer
		if code := fleetRPC(c.args, client{sock: sock}, strings.NewReader(c.req), &o, &e); code != c.code || (reached > before) != (c.code == 0) {
			t.Errorf("%q, %d bytes: exit %d, reached %v: %s", c.args, len(c.req), code, reached > before, e.String())
		}
	}
}

// root enrol refuses a name declared lost, one whose declaration cannot be
// read (a lost name is never enrolled again), and another fleet's request. Control: an absent
// declaration, and nothing is written for a refused one.
func TestFleetRootEnrol_LostOrUnreadableRefused(t *testing.T) {
	w := newCoordWorld(t)
	os.WriteFile(filepath.Join(w.dir, rootKeyFile), pemKey(t, w.root), 0o600)
	a := w.node("node-a", 0)
	rb, _ := json.Marshal(a.req)
	rf := filepath.Join(t.TempDir(), "request")
	os.WriteFile(rf, rb, 0o600)
	enrol := func() (int, string, string) {
		out := filepath.Join(t.TempDir(), "enrolment")
		o, e, code := runCLI("fleet", "root", "enrol", "--dir", w.dir, "--request", rf, "--out", out)
		if _, err := os.Stat(out); (err == nil) != (code == 0) {
			t.Errorf("exit %d and the enrolment file: %v", code, err)
		}
		return code, o, e
	}
	if code, out, errOut := enrol(); code != 0 || !strings.Contains(out, "nodes/node-a.enrol") {
		t.Fatalf("control: %d %s %s", code, out, errOut)
	}
	other := a.req
	other.Fleet = "f2"
	ob, _ := json.Marshal(other)
	os.WriteFile(rf, ob, 0o600)
	if code, _, errOut := enrol(); code != 1 || !strings.Contains(errOut, `the request is for fleet "f2", not "f1"`) {
		t.Errorf("another fleet's request: %d %s", code, errOut)
	}
	os.WriteFile(rf, rb, 0o600)
	w.ledger.mu.Lock()
	w.ledger.fail[fleet.LostKey("node-a")] = true
	w.ledger.mu.Unlock()
	if code, _, errOut := enrol(); code != 1 || !strings.Contains(errOut, "declaration is unknown") {
		t.Errorf("unreadable: %d %s", code, errOut)
	}
	w.ledger.mu.Lock()
	delete(w.ledger.fail, fleet.LostKey("node-a"))
	w.ledger.mu.Unlock()
	w.ledger.Put(context.Background(), fleet.EnrolKey("node-a"), a.enrol, nil, true)
	decl, err := fleet.Sign(w.root, fleet.Object{Type: fleet.TypeLost, Fleet: "f1", Node: "node-a", Enrol: fleet.HashOf(a.enrol)})
	if err != nil {
		t.Fatal(err)
	}
	w.ledger.Put(context.Background(), fleet.LostKey("node-a"), decl, nil, false)
	if code, _, errOut := enrol(); code != 1 || !strings.Contains(errOut, "declaration is valid") {
		t.Errorf("lost: %d %s", code, errOut)
	}
}

func pemKey(t *testing.T, k ed25519.PrivateKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// root init refuses a directory that holds a fleet and leaves its files as
// they were. Control: an empty directory gets the fleet, its files 0600 in
// a 0700 directory, and no key is printed.
func TestFleetRootInit_ExistingFleetRefused(t *testing.T) {
	w := newCoordWorld(t)
	keys := t.TempDir()
	os.WriteFile(filepath.Join(keys, "w"), []byte("AKW2\nsecret-w2\n"), 0o600)
	os.WriteFile(filepath.Join(keys, "r"), []byte("AKR2\nsecret-r2\n"), 0o600)
	before, _ := os.ReadFile(filepath.Join(w.dir, "fleet.json"))
	args := func(dir string) []string {
		return []string{"fleet", "root", "init", "--dir", dir, "--fleet", "f2", "--endpoint", "https://ledger.example.test", "--bucket", "sp-ledger",
			"--write-keys", filepath.Join(keys, "w"), "--read-keys", filepath.Join(keys, "r")}
	}
	if _, errOut, code := runCLI(args(w.dir)...); code != 1 || !strings.Contains(errOut, "holds a fleet already") {
		t.Errorf("%d %s", code, errOut)
	}
	after, _ := os.ReadFile(filepath.Join(w.dir, "fleet.json"))
	if !bytes.Equal(before, after) {
		t.Error("the existing fleet's file changed")
	}
	if b, _ := os.ReadFile(filepath.Join(w.dir, writeKeyFile)); string(b) != "AKW\nsecret-w\n" {
		t.Error("the existing write keys changed")
	}
	dir := filepath.Join(t.TempDir(), "coord")
	out, errOut, code := runCLI(args(dir)...)
	if code != 0 || strings.Contains(out+errOut, "secret") || strings.Contains(out+errOut, "PRIVATE") {
		t.Fatalf("control: %d %s %s", code, out, errOut)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the directory: %v %v", fi.Mode(), err)
	}
	for _, f := range []string{rootKeyFile, writeKeyFile, readKeyFile, "fleet.json"} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v", f, err)
		}
	}
}

// A delete marker over an enrolment's key hides it from a listing of current
// objects and from nothing else: its enrolment is still valid for every exact
// read. node add still probes the node with a new one, and node list lists it.
func TestFleetNodeAdd_EnrolmentUnderADeleteMarkerIsStillANode(t *testing.T) {
	w := newCoordWorld(t)
	a, b := w.node("node-a", 0), w.node("node-b", 1)
	if code, out, errOut := a.add(); code != 0 {
		t.Fatalf("node-a: %d %s %s", code, out, errOut)
	}
	w.ledger.mu.Lock()
	w.ledger.marked = map[string]bool{fleet.EnrolKey("node-a"): true}
	w.ledger.mu.Unlock()
	l := fleet.NewLedger(w.ledger, w.root.Public().(ed25519.PublicKey), "f1")
	if v := l.Read(context.Background(), fleet.EnrolKey("node-a")); v.State != fleet.Valid {
		t.Fatalf("control: node-a's enrolment reads %s", v.State)
	}
	os.Remove(filepath.Join(a.dir, "log"))
	code, out, errOut := b.add()
	if code != 0 {
		t.Fatalf("node-b: %d %s %s", code, out, errOut)
	}
	if p := probeBody(t, a.requests()); len(p) != 1 || !bytes.Equal(p[0].Enrolment, b.enrol) {
		t.Errorf("node-b was published without a probe with node-a (enrolled, under a delete marker): %+v", p)
	}
	if out, _, code := runCLI("fleet", "node", "list", "--dir", w.dir); code != 0 || !strings.Contains(out, `"node-a"`) {
		t.Errorf("node list leaves out node-a: %s", out)
	}
}

// Whether an enrolled node is declared lost cannot be read: the add is
// refused (an unread declaration is never read as lost, nor as not lost). An
// added node whose probe answer lacks a row it owes refuses the add too.
// Control: with the declaration readable and every row, the add passes.
func TestFleetNodeAdd_UnreadDeclarationOrShortAnswerOfAnAddedNodeRefused(t *testing.T) {
	w := newCoordWorld(t)
	a, b := w.node("node-a", 0), w.node("node-b", 1)
	if code, out, errOut := a.add(); code != 0 {
		t.Fatalf("node-a: %d %s %s", code, out, errOut)
	}
	unread := func(v bool) {
		w.ledger.mu.Lock()
		w.ledger.fail[fleet.LostKey("node-a")] = v
		w.ledger.mu.Unlock()
	}
	unread(true)
	if code, _, errOut := b.add(); code != 1 || !strings.Contains(errOut, "node node-a: whether it is declared lost could not be read") {
		t.Errorf("an unread declaration: %d %s", code, errOut)
	}
	unread(false)
	a.answer("probe-1.json", 200, probeAnswer{OK: true, Rows: fullRows(1)[:5]})
	if code, _, errOut := b.add(); code != 1 || !strings.Contains(errOut, "node node-a: the node answered") {
		t.Errorf("an added node's short answer: %d %s", code, errOut)
	}
	if b.published() {
		t.Fatal("published after a refusal")
	}
	a.answer("probe-1.json", 200, probeAnswer{OK: true, Rows: fullRows(1)})
	if code, out, errOut := b.add(); code != 0 || !b.published() {
		t.Errorf("control: %d %s %s", code, out, errOut)
	}
}
