package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/s3x"
)

// memBucket is a versioned bucket in memory: conditional creates (refused
// while the current version is an object), delete markers, version listings
// newest first, and a record of every put.
type memBucket struct {
	mu      sync.Mutex
	keys    map[string][]memVersion // oldest first
	n       int
	puts    []string
	fail    error  // every call answers it when set
	failGet string // a Get of this key fails
}

type memVersion struct {
	id   string
	body []byte
	del  bool // a delete marker
}

// del puts a delete marker over key, as a DELETE without a version id does.
func (m *memBucket) del(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.n++
	m.keys[key] = append(m.keys[key], memVersion{id: fmt.Sprintf("v%04d", m.n), del: true})
}

func (m *memBucket) raw(key string, body []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.n++
	m.keys[key] = append(m.keys[key], memVersion{id: fmt.Sprintf("v%04d", m.n), body: bytes.Clone(body)})
}

func (m *memBucket) Put(_ context.Context, key string, body []byte, _ map[string]string, ifAbsent bool) (string, error) {
	m.mu.Lock()
	m.puts = append(m.puts, key)
	if m.fail != nil {
		m.mu.Unlock()
		return "", m.fail
	}
	if vs := m.keys[key]; ifAbsent && len(vs) > 0 && !vs[len(vs)-1].del {
		m.mu.Unlock()
		return "", s3x.ErrExists
	}
	m.mu.Unlock()
	m.raw(key, body)
	return "", nil
}

func (m *memBucket) Get(_ context.Context, key, vid string, w io.Writer, max int64) (s3x.Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil || key == m.failGet {
		return s3x.Object{}, errors.New("connection reset")
	}
	for _, v := range m.keys[key] {
		if v.id == vid && !v.del {
			w.Write(v.body)
			return s3x.Object{Key: key, VersionID: v.id, Size: int64(len(v.body))}, nil
		}
	}
	return s3x.Object{}, s3x.ErrNotFound
}

func (m *memBucket) ListVersions(_ context.Context, prefix, km, vm string) ([]s3x.Object, string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return nil, "", "", m.fail
	}
	var all []s3x.Object
	for _, k := range slices.Sorted(mapKeys(m.keys)) {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		vs := m.keys[k]
		for i := len(vs) - 1; i >= 0; i-- {
			all = append(all, s3x.Object{Key: k, VersionID: vs[i].id, Size: int64(len(vs[i].body)), Latest: i == len(vs)-1, DeleteMarker: vs[i].del})
		}
	}
	return all, "", "", nil
}

func (m *memBucket) versions(key string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.keys[key])
}

// fakeNode answers a node's channel: its pending tokens, the keys it was told
// of, and any route the test adds.
type fakeNode struct {
	down      bool
	pending   []pendingToken
	published [][]string
	routes    map[string]func(body json.RawMessage) (int, any) // "METHOD path"
	asked     []string
}

// testFleet is a coordinator's directory, a ledger in memory, and nodes whose
// channels answer in-process.
type testFleet struct {
	t     *testing.T
	dir   string
	root  ed25519.PrivateKey
	keys  map[string]ed25519.PrivateKey
	enrol map[string][]byte
	b     *memBucket
	nodes map[string]*fakeNode
}

const testFleetName = "f1"

func newTestFleet(t *testing.T, names ...string) *testFleet {
	f := &testFleet{t: t, dir: t.TempDir(), root: genKey(t), keys: map[string]ed25519.PrivateKey{}, enrol: map[string][]byte{},
		b: &memBucket{keys: map[string][]memVersion{}}, nodes: map[string]*fakeNode{}}
	cf := coordFile{Fleet: testFleetName, RootPub: hex.EncodeToString(f.root.Public().(ed25519.PublicKey)),
		Ledger: ledgerLoc{Endpoint: "https://ledger.example.test:9443", Region: "us-east-1", PathStyle: true, Bucket: "sp-ledger"}}
	b, _ := json.Marshal(cf)
	os.MkdirAll(filepath.Join(f.dir, "nodes"), 0o700)
	for n, v := range map[string]string{"fleet.json": string(b), writeKeyFile: "AKW\nsecret-w\n", readKeyFile: "AKR\nsecret-r\n"} {
		os.WriteFile(filepath.Join(f.dir, n), []byte(v), 0o600)
	}
	for _, n := range names {
		f.keys[n] = genKey(t)
		f.enrol[n] = f.sign(f.root, fleet.Object{Type: fleet.TypeEnrol, Fleet: testFleetName, Node: n,
			PublicKey: f.keys[n].Public().(ed25519.PublicKey), Endpoint: "https://s3.example.test:9443", Bucket: "sp-" + n,
			Domain: "projects.example.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
			Image: "sha256:" + strings.Repeat("ab", 32), Arch: "amd64"})
		f.b.raw(fleet.EnrolKey(n), f.enrol[n])
		f.nodes[n] = &fakeNode{routes: map[string]func(json.RawMessage) (int, any){}}
		nb, _ := json.Marshal(nodeFile{Exec: []string{n}})
		os.WriteFile(filepath.Join(f.dir, "nodes", n+".json"), nb, 0o600)
	}
	oldL, oldC, oldP, oldIn := openLedger, runChannel, fleetPoll, stdin
	t.Cleanup(func() { openLedger, runChannel, fleetPoll, stdin = oldL, oldC, oldP, oldIn })
	fleetPoll = 0
	stdin = strings.NewReader("")
	openLedger = func(co *coord) (*fleet.Ledger, ledgerStore, error) {
		return fleet.NewLedger(f.b, co.rootPub(), co.f.Fleet), f.b, nil
	}
	runChannel = func(_ context.Context, n nodeFile, in io.Reader, out io.Writer) error {
		node := f.nodes[n.Exec[0]]
		if node == nil || node.down {
			return errors.New("the node's channel: connection refused")
		}
		var req rpcRequest
		if err := json.NewDecoder(in).Decode(&req); err != nil {
			return err
		}
		node.asked = append(node.asked, req.Method+" "+req.Path)
		status, body := 404, any(map[string]string{"code": "not_found"})
		switch r := req.Method + " " + req.Path; {
		case node.routes[r] != nil:
			status, body = node.routes[r](req.Body)
		case r == "GET /v1/fleet/pending":
			status, body = 200, map[string]any{"tokens": node.pending}
		case r == "POST /v1/fleet/published":
			var k struct{ Keys []string }
			json.Unmarshal(req.Body, &k)
			node.published = append(node.published, k.Keys)
			status, body = 200, map[string]any{"read": []keyRead{}}
		}
		b, _ := json.Marshal(body)
		return json.NewEncoder(out).Encode(rpcAnswer{Status: status, Body: b})
	}
	return f
}

func (f *testFleet) sign(k ed25519.PrivateKey, o fleet.Object) []byte {
	f.t.Helper()
	b, err := fleet.Sign(k, o)
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

// token is a project's object signed by node n under its enrolment.
func (f *testFleet) token(n string, o fleet.Object) []byte {
	o.Fleet, o.Signer, o.SignerEnrol = testFleetName, n, fleet.HashOf(f.enrol[n])
	return f.sign(f.keys[n], o)
}

func (f *testFleet) claim(n, ref string) []byte {
	return f.token(n, fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 1, Kind: fleet.KindCreate})
}

func (f *testFleet) tomb(n, ref string, claim []byte) []byte {
	return f.token(n, fleet.Object{Type: fleet.TypeTomb, Ref: ref, Epoch: 1, Auth: fleet.HashOf(claim)})
}

// at puts b at its own key in the ledger, as an earlier publication did.
func (f *testFleet) at(b []byte) []byte {
	o, err := fleet.Decode(b)
	if err != nil {
		f.t.Fatal(err)
	}
	f.b.raw(o.Key, b)
	return b
}

// hold makes node n hold b as a pending token.
func (f *testFleet) hold(n string, b []byte) string {
	o, err := fleet.Decode(b)
	if err != nil {
		f.t.Fatal(err)
	}
	f.nodes[n].pending = append(f.nodes[n].pending, pendingToken{Ref: o.Ref, Epoch: o.Epoch, Kind: string(o.Type), Key: o.Key,
		Hash: fleet.HashOf(b).String(), Body: b})
	return o.Key
}

func (f *testFleet) read(key string) fleet.Verdict {
	return fleet.NewLedger(f.b, f.root.Public().(ed25519.PublicKey), testFleetName).Read(context.Background(), key)
}

func (f *testFleet) put(key string) bool { return slices.Contains(f.b.puts, key) }

const (
	refA = "aaaaaaaaaaaaaaaaaaa1"
	refB = "bbbbbbbbbbbbbbbbbbb2"
	refC = "ccccccccccccccccccc3"
	refD = "ddddddddddddddddddd4"
)

// sync publishes a pending create claim and a pending tombstone; a move claim
// and a release, each one the rule would admit, are reported and never put.
func TestFleetSync_PublishesCreateAndTombOnly(t *testing.T) {
	f := newTestFleet(t, "n1", "n2")
	claimA := f.claim("n1", refA)
	keyA := f.hold("n1", claimA)
	claimB := f.at(f.claim("n1", refB))
	keyTomb := f.hold("n1", f.tomb("n1", refB, claimB))
	claimC := f.at(f.claim("n1", refC))
	rel := f.token("n1", fleet.Object{Type: fleet.TypeRelease, Ref: refC, Epoch: 1, Target: "n2", Auth: fleet.HashOf(claimC), LSN: "0/16B3748"})
	keyRel := f.hold("n1", rel)
	f.at(rel) // so that the move claim below is valid too
	keyMove := f.hold("n2", f.token("n2", fleet.Object{Type: fleet.TypeClaim, Ref: refC, Epoch: 2, Kind: fleet.KindMove, Auth: fleet.HashOf(rel)}))
	f.b.puts = nil

	out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", f.dir, "--yes")
	if code != 0 {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	for _, k := range []string{keyA, keyTomb} {
		if v := f.read(k); v.State != fleet.Valid {
			t.Errorf("%s: %s", k, v.State)
		}
	}
	for _, k := range []string{keyRel, keyMove} {
		if f.put(k) || !strings.Contains(errOut, "not published: "+k) {
			t.Errorf("%s: put %v, stderr %q", k, f.put(k), errOut)
		}
	}
	if v := f.read(keyMove); v.State != fleet.Absent {
		t.Errorf("the move claim is %s", v.State)
	}
	if got := f.nodes["n1"].published; len(got) != 1 || !slices.Equal(got[0], []string{keyA, keyTomb}) {
		t.Errorf("n1 told of %q", got)
	}
	if len(f.nodes["n2"].published) != 0 {
		t.Errorf("n2 told of %q", f.nodes["n2"].published)
	}
}

// Create claims wait for the operator: the refs are listed, and without a
// typed yes none is published (a tombstone still is); a typed yes, or --yes
// without reading anything, publishes them.
func TestFleetSync_CreateClaimsNeedConfirmation(t *testing.T) {
	for _, c := range []struct {
		name, typed string
		yes, want   bool
	}{{"declined", "no\n", false, false}, {"nothing typed", "", false, false}, {"typed", "yes\n", false, true}, {"--yes", "", true, true}} {
		t.Run(c.name, func(t *testing.T) {
			f := newTestFleet(t, "n1")
			keyA := f.hold("n1", f.claim("n1", refA))
			claimB := f.at(f.claim("n1", refB))
			keyTomb := f.hold("n1", f.tomb("n1", refB, claimB))
			stdin = strings.NewReader(c.typed)
			args := []string{"fleet", "ledger", "sync", "--dir", f.dir}
			if c.yes {
				args = append(args, "--yes")
			}
			out, errOut, code := runCLI(args...)
			// Left behind unconfirmed: exit 1, said on stderr; published: 0.
			if want := map[bool]int{true: 0, false: 1}[c.want]; code != want || !strings.Contains(errOut, "node n1, project "+refA) ||
				strings.Contains(errOut, "left unpublished") == c.want {
				t.Fatalf("%d %q %q", code, out, errOut)
			}
			if got := f.read(keyA).State == fleet.Valid; got != c.want || f.put(keyA) != c.want {
				t.Errorf("claim published %v, want %v", got, c.want)
			}
			if f.read(keyTomb).State != fleet.Valid {
				t.Error("the tombstone was not published")
			}
			if c.yes && strings.Contains(errOut, "type yes") {
				t.Error("--yes asked")
			}
		})
	}
}

// The pending order is kept: a claim listed before its tombstone makes both
// valid. Listed the other way round, the tombstone is refused with its
// reason and the run goes on to publish the claim (exit 1).
func TestFleetSync_ClaimBeforeItsTomb(t *testing.T) {
	f := newTestFleet(t, "n1")
	claim := f.claim("n1", refA)
	keyC := f.hold("n1", claim)
	keyT := f.hold("n1", f.tomb("n1", refA, claim))
	if out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", f.dir, "--yes"); code != 0 {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if f.read(keyC).State != fleet.Valid || f.read(keyT).State != fleet.Valid {
		t.Errorf("claim %s, tomb %s", f.read(keyC).State, f.read(keyT).State)
	}

	g := newTestFleet(t, "n1")
	claim = g.claim("n1", refB)
	keyT = g.hold("n1", g.tomb("n1", refB, claim))
	keyC = g.hold("n1", claim)
	out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", g.dir, "--yes")
	if code != 1 || !strings.Contains(errOut, "not published: "+keyT+" (fleet: not published: the object is not valid (no-claim))") {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if g.put(keyT) || g.read(keyC).State != fleet.Valid {
		t.Errorf("tomb put %v, claim %s", g.put(keyT), g.read(keyC).State)
	}
	var doc struct {
		Published    []syncRow `json:"published"`
		NotPublished []syncRow `json:"not_published"`
	}
	json.Unmarshal([]byte(out), &doc)
	if len(doc.Published) != 1 || len(doc.NotPublished) != 1 || doc.NotPublished[0].Key != keyT {
		t.Errorf("%s", out)
	}
}

// A token a node hands over that another node signed is not published (its
// own is), and an unreachable node is reported while the others go on.
func TestFleetSync_OnlyTheNodesOwnTokens(t *testing.T) {
	f := newTestFleet(t, "n1", "n2", "n3")
	keyA := f.hold("n1", f.claim("n2", refA))
	keyB := f.hold("n2", f.claim("n2", refB))
	f.nodes["n3"].down = true
	out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", f.dir, "--yes")
	if code != 1 || f.put(keyA) || !strings.Contains(errOut, "not published: "+keyA) || !strings.Contains(errOut, "node n3") {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if f.read(keyB).State != fleet.Valid {
		t.Error("the node's own claim was not published")
	}
}

// check names, per key, each version that is not valid and each beyond the
// first, by version id; a key of one valid version is not named; nothing is
// removed or written.
func TestFleetLedgerCheck_NamesVersions(t *testing.T) {
	f := newTestFleet(t, "n1", "n2")
	f.b.raw(fleet.EnrolKey("n2"), []byte("garbage"))                        // a second version of a valid enrolment
	f.b.raw(fleet.ProjectKey(fleet.TypeClaim, refA, 1), []byte("squatted")) // garbage first
	f.at(f.claim("n1", refA))                                               // the valid claim, second
	f.at(f.claim("n1", refB))                                               // one valid version: not named
	kt := fleet.ProjectKey(fleet.TypeTomb, refB, 1)
	f.b.raw(kt, []byte("squatted"))                                                        // garbage first,
	f.at(f.tomb("n1", refB, f.b.keys[fleet.ProjectKey(fleet.TypeClaim, refB, 1)][0].body)) // then the tombstone: the key's object
	f.b.del(kt)                                                                            // and a delete marker over both
	before := map[string]int{}
	for k := range f.b.keys {
		before[k] = f.b.versions(k)
	}
	out, errOut, code := runCLI("fleet", "ledger", "check", "--dir", f.dir)
	if code != 1 { // findings: exit 1
		t.Fatalf("%d %q", code, errOut)
	}
	var doc struct {
		Keys []struct {
			Key      string
			Versions []checkedVersion
		}
		Reported int
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string][]checkedVersion{}
	for _, k := range doc.Keys {
		got[k.Key] = k.Versions
	}
	ka := fleet.ProjectKey(fleet.TypeClaim, refA, 1)
	want := map[string][]checkedVersion{
		fleet.EnrolKey("n2"): {{VersionID: f.b.keys[fleet.EnrolKey("n2")][1].id, Index: 1, State: "invalid", Reason: "malformed"}},
		ka: {{VersionID: f.b.keys[ka][0].id, Index: 0, State: "invalid", Reason: "malformed", Object: true},
			{VersionID: f.b.keys[ka][1].id, Index: 1, State: "valid"}},
		kt: {{VersionID: f.b.keys[kt][0].id, Index: 0, State: "invalid", Reason: "malformed"},
			{VersionID: f.b.keys[kt][1].id, Index: 1, State: "valid", Object: true},
			{VersionID: f.b.keys[kt][2].id, Index: -1, State: "delete-marker"}},
	}
	if len(got) != len(want) || doc.Reported != 6 {
		t.Fatalf("%s", out)
	}
	for k, w := range want {
		if !slices.Equal(got[k], w) {
			t.Errorf("%s: %+v, want %+v", k, got[k], w)
		}
	}
	if len(f.b.puts) != 0 {
		t.Errorf("check wrote %q", f.b.puts)
	}
	for k, n := range before {
		if f.b.versions(k) != n {
			t.Errorf("%s: %d versions, was %d", k, f.b.versions(k), n)
		}
	}
}

// check exits 0 only for a clean ledger read whole; one version that cannot
// be read makes it 1. Control: the same ledger, read whole, exits 0.
func TestFleetLedgerCheck_ExitStatus(t *testing.T) {
	f := newTestFleet(t, "n1")
	f.at(f.claim("n1", refA))
	out, errOut, code := runCLI("fleet", "ledger", "check", "--dir", f.dir)
	if code != 0 || !strings.Contains(out, `"reported":0`) {
		t.Fatalf("clean: %d %q %q", code, out, errOut)
	}
	f.b.failGet = fleet.ProjectKey(fleet.TypeClaim, refA, 1)
	out, errOut, code = runCLI("fleet", "ledger", "check", "--dir", f.dir)
	if code != 1 || !strings.Contains(out, `"state":"unknown"`) || !strings.Contains(errOut, "not clean") ||
		!strings.Contains(errOut, "unread (unreadable); it may be the key's object: do not remove it") {
		t.Fatalf("unreadable: %d %q %q", code, out, errOut)
	}
}

// Adopt and return claims, each one the rule admits (a valid declaration
// and, for the return, a release naming the lost node), are reported and
// never put by sync. Control: a create claim held beside them is published.
func TestFleetSync_AdoptAndReturnClaimsNotPublished(t *testing.T) {
	f := newTestFleet(t, "n1", "n2", "n3")
	lost := func(n string) []byte {
		return f.at(f.sign(f.root, fleet.Object{Type: fleet.TypeLost, Fleet: testFleetName, Node: n, Enrol: fleet.HashOf(f.enrol[n])}))
	}
	// Adopt: refA owned by n1, n1 declared lost, n2 adopts at 2.
	f.at(f.claim("n1", refA))
	lostN1 := lost("n1")
	keyAdopt := f.hold("n2", f.token("n2", fleet.Object{Type: fleet.TypeClaim, Ref: refA, Epoch: 2, Kind: fleet.KindAdopt, Auth: fleet.HashOf(lostN1)}))
	// Return: refB owned by n2, released to n3, n3 declared lost, n2 takes it back at 2.
	claimB := f.at(f.claim("n2", refB))
	f.at(f.token("n2", fleet.Object{Type: fleet.TypeRelease, Ref: refB, Epoch: 1, Target: "n3", Auth: fleet.HashOf(claimB), LSN: "0/16B3748"}))
	lostN3 := lost("n3")
	keyReturn := f.hold("n2", f.token("n2", fleet.Object{Type: fleet.TypeClaim, Ref: refB, Epoch: 2, Kind: fleet.KindReturn, Auth: fleet.HashOf(lostN3)}))
	keyCreate := f.hold("n2", f.claim("n2", refC))
	// The two would be admitted by the rule: the refusal is sync's, not the rule's.
	for _, k := range []string{keyAdopt, keyReturn} {
		var b []byte
		for _, t := range f.nodes["n2"].pending {
			if t.Key == k {
				b = t.Body
			}
		}
		if v := fleet.Check(f.root.Public().(ed25519.PublicKey), testFleetName, k, b, f.read); v.State != fleet.Valid {
			t.Fatalf("%s is %s (%s): the test proves nothing", k, v.State, v.Reason)
		}
	}
	f.b.puts = nil
	out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", f.dir, "--yes")
	if code != 0 {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	for _, k := range []string{keyAdopt, keyReturn} {
		if f.put(k) || !strings.Contains(errOut, "not published: "+k) {
			t.Errorf("%s: put %v, stderr %q", k, f.put(k), errOut)
		}
	}
	if f.read(keyCreate).State != fleet.Valid {
		t.Error("control: the create claim was not published")
	}
}

func TestFleetLedger_Usage(t *testing.T) {
	for _, args := range [][]string{
		{"fleet", "ledger", "sync"}, {"fleet", "ledger", "check"}, {"fleet", "ledger", "sync", "--dir", "d", "x"},
		{"fleet", "project", "create", "--dir", "d"}, {"fleet", "project", "list"},
		{"fleet", "project", "create", "--dir", "d", "--node", "n1", "--name", "p", "--issuer-jwks", "j", "--no-wait"},
	} {
		if out, _, code := runCLI(args...); code != 2 || out != "" {
			t.Errorf("%q: %d %q", args, code, out)
		}
	}
}

// The store probe's own leftovers below ".probe/" (keys of its exact naming)
// are counted on one line and not reported; any other key below ".probe/" is
// a finding. Control: the same check with a squatted probe-like key exits 1.
func TestFleetLedgerCheck_ProbeLeftoversNotReported(t *testing.T) {
	f := newTestFleet(t, "n1")
	f.at(f.claim("n1", refA))
	for _, k := range []string{".probe/fleet-0123456789abcdef/race-1", ".probe/fleet-0123456789abcdef/race-1",
		".probe/fleet-0123456789abcdef/lr-7", ".probe/fleet-fedcba9876543210/lock-12"} {
		f.b.raw(k, []byte("probe"))
	}
	out, errOut, code := runCLI("fleet", "ledger", "check", "--dir", f.dir)
	if code != 0 || !strings.Contains(out, `"reported":0`) || !strings.Contains(out, `"probe_versions":4`) ||
		!strings.Contains(errOut, "4 versions below .probe/ are the store probe's own") {
		t.Fatalf("probe only: %d %q %q", code, out, errOut)
	}
	for _, k := range []string{".probe/fleet-0123456789abcdef/race-1/x", ".probe/fleet-0123456789ABCDEF/race-1",
		".probe/fleet-0123/race-1", ".probe/fleet-0123456789abcdef/claim-1", ".probe/fleet-0123456789abcdef/race-0", ".probe/other"} {
		g := newTestFleet(t, "n1")
		g.b.raw(k, []byte("probe"))
		out, errOut, code := runCLI("fleet", "ledger", "check", "--dir", g.dir)
		if code != 1 || !strings.Contains(out, `"key":"`+k+`"`) {
			t.Errorf("%s: %d %q %q", k, code, out, errOut)
		}
	}
}

// With the ledger's store not answering, node list and dns list say what
// they wait on, then refuse in the words of the other fleet views.
func TestFleetViews_LedgerUnanswered(t *testing.T) {
	f := newTestFleet(t, "node-a")
	f.b.fail = errors.New("Client.Timeout exceeded while awaiting headers")
	old := newLedgerClient
	t.Cleanup(func() { newLedgerClient = old })
	newLedgerClient = func(s3x.Config) (ledgerClient, error) { return f.b, nil }
	for _, args := range [][]string{{"fleet", "node", "list", "--dir", f.dir}, {"fleet", "dns", "list", "--dir", f.dir}} {
		out, errOut, code := runCLI(args...)
		if code != 1 || out != "" || !strings.Contains(errOut, "reading the ledger") ||
			!strings.Contains(errOut, "the ledger's listing was not answered: try again once its store answers") {
			t.Errorf("%s: %d %q %s", args[1], code, out, errOut)
		}
	}
}
