package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/s3x"
)

// hookBucket is memBucket with what a faulty store adds: paged version
// listings, failures on chosen calls, and a hook that runs before a put (a
// second writer racing this one).
type hookBucket struct {
	*memBucket
	page      int
	failList  func(prefix string) bool
	failGet   func(key string) bool
	failVer   string // a Get of this version id fails
	honourMax bool   // a Get over max fails, as the real client's does
	beforePut func(key string)
	listed    int
}

var errReset = errors.New("connection reset by peer")

func (h *hookBucket) marker(key string) { h.del(key) }

func (h *hookBucket) ListVersions(ctx context.Context, prefix, km, vm string) ([]s3x.Object, string, string, error) {
	h.listed++
	if h.failList != nil && h.failList(prefix) {
		return nil, "", "", errReset
	}
	all, _, _, err := h.memBucket.ListVersions(ctx, prefix, "", "")
	if err != nil {
		return nil, "", "", err
	}
	if km != "" {
		for i, o := range all {
			if o.Key == km && o.VersionID == vm {
				all = all[i+1:]
				break
			}
		}
	}
	if h.page > 0 && len(all) > h.page {
		last := all[h.page-1]
		return all[:h.page], last.Key, last.VersionID, nil
	}
	return all, "", "", nil
}

func (h *hookBucket) Get(ctx context.Context, key, vid string, w io.Writer, max int64) (s3x.Object, error) {
	if h.failGet != nil && h.failGet(key) || vid != "" && vid == h.failVer {
		return s3x.Object{}, errReset
	}
	if h.honourMax {
		var b strings.Builder
		o, err := h.memBucket.Get(ctx, key, vid, &b, max)
		if err == nil && int64(b.Len()) > max {
			return o, fmt.Errorf("%d bytes, over %d", b.Len(), max)
		}
		io.WriteString(w, b.String())
		return o, err
	}
	return h.memBucket.Get(ctx, key, vid, w, max)
}

func (h *hookBucket) Put(ctx context.Context, key string, body []byte, meta map[string]string, ifAbsent bool) (string, error) {
	if h.beforePut != nil {
		h.beforePut(key)
	}
	return h.memBucket.Put(ctx, key, body, meta, ifAbsent)
}

// hook puts a hookBucket in front of the test fleet's bucket.
func (f *testFleet) hook() *hookBucket {
	h := &hookBucket{memBucket: f.b}
	openLedger = func(co *coord) (*fleet.Ledger, ledgerStore, error) {
		return fleet.NewLedger(h, co.rootPub(), co.f.Fleet), h, nil
	}
	return h
}

func (f *testFleet) readVia(st fleet.Store, key string) fleet.Verdict {
	return fleet.NewLedger(st, f.root.Public().(ed25519.PublicKey), testFleetName).Read(context.Background(), key)
}

// opEnds makes operation 7 of node n answer running for polls rounds, then state.
func (f *testFleet) opEnds(n, ref string, polls int, state string) {
	i := 0
	f.nodes[n].routes["GET /v1/operations/7"] = func(json.RawMessage) (int, any) {
		i++
		st := "running"
		if i > polls {
			st = state
		}
		return 200, operation{ID: 7, Ref: ref, Kind: "create", State: st, Step: "10f"}
	}
}

// acceptCreate makes node n accept a create of ref as operation 7 and hold
// the tokens given (and nothing of its own) as pending.
func (f *testFleet) acceptCreate(n, ref string, hold ...[]byte) {
	f.nodes[n].routes["POST /v1/projects"] = func(json.RawMessage) (int, any) {
		for _, b := range hold {
			f.hold(n, b)
		}
		return 202, map[string]any{"ref": ref, "operation_id": 7}
	}
	f.nodes[n].routes["GET /v1/projects/"+ref] = func(json.RawMessage) (int, any) {
		return 200, map[string]any{"ref": ref, "state": "active", "services": []string{}}
	}
}

func syncDoc(t *testing.T, out string) (pub, notPub []syncRow) {
	t.Helper()
	var doc struct {
		Published    []syncRow `json:"published"`
		NotPublished []syncRow `json:"not_published"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("%v: %q", err, out)
	}
	return doc.Published, doc.NotPublished
}

func keysOf(rows []syncRow) []string {
	var k []string
	for _, r := range rows {
		k = append(k, r.Key)
	}
	return k
}

// A node handing over what is not its own to publish: another node's claim,
// its own name on another node's signature, a tombstone of another node's
// project, a create claim at epoch 2, a claim of another fleet, an
// enrolment. None is written; its own valid claim is (control); the node is
// told of that key alone; the run ends 1.
func TestSync_ForeignAndForgedTokens(t *testing.T) {
	f := newTestFleet(t, "n1", "n2")
	h := f.hook()
	own := f.claim("n1", refA)
	keyOwn := f.hold("n1", own)
	theirs := f.at(f.claim("n2", refB))
	forged := func(o fleet.Object) []byte { // names n1 as signer, signed by n2's key
		o.Fleet, o.Signer, o.SignerEnrol = testFleetName, "n1", fleet.HashOf(f.enrol["n1"])
		return f.sign(f.keys["n2"], o)
	}
	bad := map[string][]byte{
		"another node's claim":     f.claim("n2", refC),
		"forged signature":         forged(fleet.Object{Type: fleet.TypeClaim, Ref: refD, Epoch: 1, Kind: fleet.KindCreate}),
		"tomb of n2's project":     f.token("n1", fleet.Object{Type: fleet.TypeTomb, Ref: refB, Epoch: 1, Auth: fleet.HashOf(theirs)}),
		"create claim at epoch 2":  f.token("n1", fleet.Object{Type: fleet.TypeClaim, Ref: "fffffffffffffffffff6", Epoch: 2, Kind: fleet.KindCreate}),
		"tomb of an epoch unowned": f.token("n1", fleet.Object{Type: fleet.TypeTomb, Ref: refA, Epoch: 2, Auth: fleet.HashOf(own)}),
		"other fleet": f.sign(f.keys["n1"], fleet.Object{Type: fleet.TypeClaim, Fleet: "f2", Signer: "n1", SignerEnrol: fleet.HashOf(f.enrol["n1"]),
			Ref: "ggggggggggggggggggg7", Epoch: 1, Kind: fleet.KindCreate}),
		"an enrolment": f.enrol["n1"],
	}
	var badKeys []string
	for _, b := range bad {
		badKeys = append(badKeys, f.hold("n1", b))
	}
	f.b.puts = nil
	out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", f.dir, "--yes")
	if code != 1 {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	pub, notPub := syncDoc(t, out)
	if !slices.Equal(keysOf(pub), []string{keyOwn}) || len(notPub) != len(bad) {
		t.Errorf("published %q, not published %q", keysOf(pub), keysOf(notPub))
	}
	for _, k := range f.b.puts {
		if k != keyOwn {
			t.Errorf("put %s", k)
		}
	}
	for _, k := range badKeys {
		if k == fleet.EnrolKey("n1") {
			continue
		}
		if v := f.readVia(h, k); v.State == fleet.Valid && k != fleet.ProjectKey(fleet.TypeClaim, refB, 1) {
			t.Errorf("%s became valid", k)
		}
	}
	if got := f.nodes["n1"].published; len(got) != 1 || !slices.Equal(got[0], []string{keyOwn}) {
		t.Errorf("n1 told of %q", got)
	}
}

// The same token listed twice, a claim already published, a tombstone
// already published: each key keeps exactly the versions it had plus at most
// the one publication; nothing is reported as failed.
func TestSync_DuplicateAndReplayedTokens(t *testing.T) {
	f := newTestFleet(t, "n1")
	claimA := f.claim("n1", refA)
	keyA := f.hold("n1", claimA)
	f.hold("n1", claimA)
	claimB := f.at(f.claim("n1", refB))
	keyB := f.hold("n1", claimB)
	tombB := f.at(f.tomb("n1", refB, claimB))
	keyTB := f.hold("n1", tombB)
	f.hold("n1", tombB)
	out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", f.dir, "--yes")
	if code != 0 {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	for _, k := range []string{keyA, keyB, keyTB} {
		if n := f.b.versions(k); n != 1 {
			t.Errorf("%s: %d versions", k, n)
		}
		if f.read(k).State != fleet.Valid {
			t.Errorf("%s: %s", k, f.read(k).State)
		}
	}
	// A replay at a key a squat holds first: the key keeps the squat; the
	// replay is reported, not written, the node not told.
	g := newTestFleet(t, "n1")
	g.b.raw(fleet.ProjectKey(fleet.TypeClaim, refC, 1), []byte("squatted"))
	again := g.claim("n1", refC)
	k := g.hold("n1", again)
	out, errOut, code = runCLI("fleet", "ledger", "sync", "--dir", g.dir, "--yes")
	if code != 1 || !strings.Contains(errOut, "not published: "+k) || g.b.versions(k) != 1 {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if len(g.nodes["n1"].published) != 0 {
		t.Errorf("told of %q", g.nodes["n1"].published)
	}
}

// A tombstone listed after a newer claim of its project (the project moved
// on): refused, not written, reported, exit 1; the move claim stays valid.
func TestSync_TombAfterNewerClaim(t *testing.T) {
	f := newTestFleet(t, "n1", "n2")
	claim := f.at(f.claim("n1", refA))
	rel := f.at(f.token("n1", fleet.Object{Type: fleet.TypeRelease, Ref: refA, Epoch: 1, Target: "n2", Auth: fleet.HashOf(claim), LSN: "0/16B3748"}))
	move := f.at(f.token("n2", fleet.Object{Type: fleet.TypeClaim, Ref: refA, Epoch: 2, Kind: fleet.KindMove, Auth: fleet.HashOf(rel)}))
	keyT := f.hold("n1", f.tomb("n1", refA, claim))
	f.b.puts = nil
	out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", f.dir, "--yes")
	if code != 1 || f.put(keyT) || !strings.Contains(errOut, "not published: "+keyT) {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if v := f.read(fleet.ProjectKey(fleet.TypeClaim, refA, 2)); v.State != fleet.Valid || v.Hash != fleet.HashOf(move) {
		t.Errorf("the move claim is %s", v.State)
	}
	if len(f.nodes["n1"].published) != 0 {
		t.Errorf("told of %q", f.nodes["n1"].published)
	}
}

// A tombstone before its claim, and the claim not confirmed: neither is
// written; the tombstone is reported with its reason; exit 1.
func TestSync_TombBeforeUnconfirmedClaim(t *testing.T) {
	f := newTestFleet(t, "n1")
	claim := f.claim("n1", refA)
	keyC := f.hold("n1", claim)
	keyT := f.hold("n1", f.tomb("n1", refA, claim))
	stdin = strings.NewReader("no\n")
	out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", f.dir)
	if code != 1 || f.put(keyC) || f.put(keyT) || !strings.Contains(errOut, "not published: "+keyT) {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
}

// The prompt takes "yes" typed and nothing else: an empty line, EOF, "y",
// "YES " are no; --yes asks nothing and reads nothing. The refs are listed
// before the question. A run that holds no create claim asks nothing.
func TestSync_ConfirmationInputs(t *testing.T) {
	for _, c := range []struct {
		name, typed string
		yes, want   bool
	}{
		{"empty line", "\n", false, false},
		{"EOF", "", false, false},
		{"y", "y\n", false, false},
		{"YES and a space", "YES \n", false, false},
		{"yes later", "\nyes\n", false, false},
		{"yes inside a word", "yess\n", false, false},
		{"yes after words", "no yes\n", false, false},
		{"yes with spaces", "  yes \n", false, true},
		{"--yes", "no\n", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newTestFleet(t, "n1", "n2")
			keyA := f.hold("n1", f.claim("n1", refA))
			keyB := f.hold("n2", f.claim("n2", refB))
			in := strings.NewReader(c.typed)
			stdin = in
			args := []string{"fleet", "ledger", "sync", "--dir", f.dir}
			if c.yes {
				args = append(args, "--yes")
			}
			out, errOut, code := runCLI(args...)
			if want := map[bool]int{true: 0, false: 1}[c.want]; code != want {
				t.Fatalf("exit %d, want %d: %q %q", code, want, out, errOut)
			}
			for _, k := range []string{keyA, keyB} {
				if f.put(k) != c.want || (f.read(k).State == fleet.Valid) != c.want {
					t.Errorf("%s published %v, want %v", k, f.put(k), c.want)
				}
			}
			ia, ib, iq := strings.Index(errOut, "project "+refA), strings.Index(errOut, "project "+refB), strings.Index(errOut, "type yes")
			switch {
			case c.yes && (iq >= 0 || in.Len() != len(c.typed)):
				t.Errorf("--yes asked or read: %q", errOut)
			case !c.yes && (ia < 0 || ib < 0 || iq < ia || iq < ib || strings.Count(errOut, "type yes") != 1):
				t.Errorf("refs not listed before one question: %q", errOut)
			}
			if !c.want && !strings.Contains(out, "not confirmed") {
				t.Errorf("%s", out)
			}
		})
	}
	f := newTestFleet(t, "n1")
	claim := f.at(f.claim("n1", refA))
	keyT := f.hold("n1", f.tomb("n1", refA, claim))
	in := strings.NewReader("no\n")
	stdin = in
	if out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", f.dir); code != 0 || strings.Contains(errOut, "type yes") || in.Len() != 3 || f.read(keyT).State != fleet.Valid {
		t.Errorf("tombstone only: %d %q %q", code, out, errOut)
	}
}

// A ledger read that fails while sync runs: the tombstone whose later claim
// cannot be read is not written (unknown, never absent) and the run ends 1;
// the next token goes on.
func TestSync_ReadFailsMidRun(t *testing.T) {
	f := newTestFleet(t, "n1")
	h := f.hook()
	claimA := f.at(f.claim("n1", refA))
	keyT := f.hold("n1", f.tomb("n1", refA, claimA))
	keyB := f.hold("n1", f.claim("n1", refB))
	h.failList = func(p string) bool { return p == fleet.ProjectKey(fleet.TypeClaim, refA, 2) }
	f.b.puts = nil
	out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", f.dir, "--yes")
	if code != 1 || f.put(keyT) || !strings.Contains(errOut, "not published: "+keyT) {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if f.read(keyB).State != fleet.Valid {
		t.Error("the run did not go on")
	}
	// The store fails on the claim's own key after the put: undecided,
	// reported, the node not told.
	g := newTestFleet(t, "n1")
	hg := g.hook()
	keyC := g.hold("n1", g.claim("n1", refC))
	put := false
	hg.beforePut = func(string) { put = true }
	hg.failList = func(p string) bool { return put && p == keyC }
	out, errOut, code = runCLI("fleet", "ledger", "sync", "--dir", g.dir, "--yes")
	if code != 1 || !strings.Contains(errOut, "not published: "+keyC) || len(g.nodes["n1"].published) != 0 {
		t.Fatalf("%d %q %q %q", code, out, errOut, g.nodes["n1"].published)
	}
}

// A second coordinator publishes the same key while this one runs. The same
// token first: this run's create is no loss (one version, published). Another
// node's claim first: this run loses, reports it, does not tell the node,
// ends 1; the winner stays.
func TestSync_ConcurrentPublisher(t *testing.T) {
	f := newTestFleet(t, "n1")
	h := f.hook()
	claim := f.claim("n1", refA)
	key := f.hold("n1", claim)
	h.beforePut = func(k string) {
		if k == key && f.b.versions(k) == 0 {
			f.b.raw(k, claim)
		}
	}
	out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", f.dir, "--yes")
	if code != 0 || f.b.versions(key) != 1 || f.read(key).State != fleet.Valid {
		t.Fatalf("same token: %d %q %q", code, out, errOut)
	}

	g := newTestFleet(t, "n1", "n2")
	hg := g.hook()
	mine := g.claim("n1", refA)
	theirs := g.claim("n2", refA)
	key = g.hold("n1", mine)
	hg.beforePut = func(k string) {
		if k == key && g.b.versions(k) == 0 {
			g.b.raw(k, theirs)
		}
	}
	out, errOut, code = runCLI("fleet", "ledger", "sync", "--dir", g.dir, "--yes")
	if code != 1 || !strings.Contains(errOut, "not published: "+key) || len(g.nodes["n1"].published) != 0 {
		t.Fatalf("lost: %d %q %q", code, out, errOut)
	}
	if v := g.read(key); v.Hash != fleet.HashOf(theirs) || g.b.versions(key) != 1 {
		t.Errorf("the winner changed: %s %d", v.State, g.b.versions(key))
	}
	if pub, _ := syncDoc(t, out); len(pub) != 0 {
		t.Errorf("published %q", keysOf(pub))
	}
}

// check over a bucket with a squat, extra versions, delete markers (newest,
// between, alone), a version too large, a version the store does not answer,
// and a listing paged two at a time: every row is named with its version
// id; nothing is put; the index skips delete markers.
func TestCheck_VersionsMarkersAndNoWrite(t *testing.T) {
	f := newTestFleet(t, "n1")
	h := f.hook()
	h.page = 2
	ka := fleet.ProjectKey(fleet.TypeClaim, refA, 1)
	kb := fleet.ProjectKey(fleet.TypeClaim, refB, 1)
	kc := fleet.ProjectKey(fleet.TypeClaim, refC, 1)
	kd := fleet.ProjectKey(fleet.TypeClaim, refD, 1)
	kt := fleet.ProjectKey(fleet.TypeTomb, refA, 1)
	claimA := f.at(f.claim("n1", refA))
	h.marker(ka)                // newest: a delete marker over a valid claim
	f.at(f.claim("n1", refB))   // valid
	h.marker(kb)                // a marker between
	f.b.raw(kb, []byte("junk")) // a third: invalid, index 1
	h.marker(kc)                // a marker alone
	f.at(f.claim("n1", refD))   // valid, but its body will not be answered
	f.at(f.tomb("n1", refA, claimA))
	f.at(f.tomb("n1", refA, claimA)) // the same tombstone again: beyond the first
	h.failGet = func(k string) bool { return k == kd }
	f.b.puts = nil
	before := h.listed
	out, errOut, code := runCLI("fleet", "ledger", "check", "--dir", f.dir)
	if code != 1 {
		t.Fatalf("%d %q", code, errOut)
	}
	if h.listed-before < 3 {
		t.Errorf("the listing was not paged (%d calls)", h.listed-before)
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
	n := 0
	for _, k := range doc.Keys {
		got[k.Key] = k.Versions
		n += len(k.Versions)
	}
	id := func(k string, i int) string { return f.b.keys[k][i].id }
	want := map[string][]checkedVersion{
		ka: {{VersionID: id(ka, 1), Index: -1, State: "delete-marker"}},
		kb: {{VersionID: id(kb, 1), Index: -1, State: "delete-marker"}, {VersionID: id(kb, 2), Index: 1, State: "invalid", Reason: "malformed"}},
		kc: {{VersionID: id(kc, 0), Index: -1, State: "delete-marker"}},
		kd: {{VersionID: id(kd, 0), Index: 0, State: "unknown", Reason: "unreadable", Object: true}},
		kt: {{VersionID: id(kt, 1), Index: 1, State: "valid", Object: true}},
	}
	for k, w := range want {
		if !slices.Equal(got[k], w) {
			t.Errorf("%s: %+v, want %+v", k, got[k], w)
		}
	}
	if len(got) != len(want) || doc.Reported != n {
		t.Errorf("%s", out)
	}
	if len(f.b.puts) != 0 {
		t.Errorf("check wrote %q", f.b.puts)
	}
}

// A version whose body comes back another length, or as another version id,
// than listed is unknown, never judged valid.
func TestCheck_AnswerNotTheVersionListed(t *testing.T) {
	for _, c := range []string{"length", "version"} {
		t.Run(c, func(t *testing.T) {
			f := newTestFleet(t, "n1")
			ka := fleet.ProjectKey(fleet.TypeClaim, refA, 1)
			f.at(f.claim("n1", refA))
			lie := &lyingBucket{hookBucket: f.hook(), key: ka, how: c}
			openLedger = func(co *coord) (*fleet.Ledger, ledgerStore, error) {
				return fleet.NewLedger(lie, co.rootPub(), co.f.Fleet), lie, nil
			}
			out, errOut, code := runCLI("fleet", "ledger", "check", "--dir", f.dir)
			if code != 1 || !strings.Contains(out, `"state": "unknown"`) && !strings.Contains(out, `"state":"unknown"`) {
				t.Fatalf("%d %q %q", code, out, errOut)
			}
		})
	}
}

type lyingBucket struct {
	*hookBucket
	key, how string
}

func (l *lyingBucket) Get(ctx context.Context, key, vid string, w io.Writer, max int64) (s3x.Object, error) {
	if key != l.key {
		return l.hookBucket.Get(ctx, key, vid, w, max)
	}
	var b strings.Builder
	o, err := l.hookBucket.Get(ctx, key, vid, &b, max)
	if l.how == "length" {
		io.WriteString(w, b.String()+"\n")
		return o, err
	}
	io.WriteString(w, b.String())
	o.VersionID = "v9999"
	return o, err
}

// A listing that fails on its second page: the command fails and prints no
// partial answer.
func TestCheck_ListingFailsMidway(t *testing.T) {
	f := newTestFleet(t, "n1", "n2")
	h := f.hook()
	h.page = 1
	calls := 0
	h.failList = func(p string) bool {
		if p != "" {
			return false
		}
		calls++
		return calls == 2
	}
	out, errOut, code := runCLI("fleet", "ledger", "check", "--dir", f.dir)
	if code != 1 || out != "" || !strings.Contains(errOut, "listing") {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
}

// list: an invalid object newest at a claim's key does not unseat the valid
// oldest; an invalid object oldest at epoch 2 does not unseat epoch 1; an
// invalid object oldest at epoch 1 is the ref's state.
func TestList_InvalidNewest(t *testing.T) {
	f := newTestFleet(t, "n1")
	f.at(f.claim("n1", refA))
	f.b.raw(fleet.ProjectKey(fleet.TypeClaim, refA, 1), []byte("squatted later"))
	f.at(f.claim("n1", refB))
	f.b.raw(fleet.ProjectKey(fleet.TypeClaim, refB, 2), []byte("squatted epoch 2"))
	f.b.raw(fleet.ProjectKey(fleet.TypeClaim, refC, 1), []byte("squatted first"))
	f.at(f.claim("n1", refC))
	f.b.raw(fleet.ProjectKey(fleet.TypeTomb, refA, 1), []byte("a junk tombstone"))
	out, errOut, code := runCLI("fleet", "project", "list", "--dir", f.dir)
	if code != 0 {
		t.Fatalf("%d %q", code, errOut)
	}
	var doc struct{ Projects []listedProject }
	json.Unmarshal([]byte(out), &doc)
	want := []listedProject{
		{Ref: refA, State: "valid", Owner: "n1", Epoch: 1, Movable: "unknown"},
		{Ref: refB, State: "valid", Owner: "n1", Epoch: 1, Movable: "unknown"},
		{Ref: refC, State: "invalid", Reason: "malformed"},
	}
	if !slices.Equal(doc.Projects, want) {
		t.Errorf("%+v", doc.Projects)
	}
}

// list over a real bucket's listing: a delete marker newest at a project's
// only key hides the key from a listing of current keys, while the ledger
// still reads the claim valid. The project must still be listed.
func TestList_DeleteMarkerHidesNoProject(t *testing.T) {
	f := newTestFleet(t, "n1")
	h := f.hook()
	f.at(f.claim("n1", refA))
	h.marker(fleet.ProjectKey(fleet.TypeClaim, refA, 1))
	if v := f.readVia(h, fleet.ProjectKey(fleet.TypeClaim, refA, 1)); v.State != fleet.Valid {
		t.Fatalf("the ledger reads %s", v.State)
	}
	out, errOut, code := runCLI("fleet", "project", "list", "--dir", f.dir)
	if code != 0 {
		t.Fatalf("%d %q", code, errOut)
	}
	var doc struct{ Projects []listedProject }
	json.Unmarshal([]byte(out), &doc)
	if len(doc.Projects) != 1 || doc.Projects[0].Ref != refA || doc.Projects[0].Owner != "n1" {
		t.Errorf("a project the ledger holds is not listed: %+v", doc.Projects)
	}
}

// list while reads fail: a claim of a later epoch, a tombstone or a release
// that cannot be read makes the ref unknown, never a valid owner shown as
// not deleted or not released; a listing that fails fails the command.
func TestList_ReadsFail(t *testing.T) {
	for _, c := range []string{"claim 2", "tomb", "release"} {
		t.Run(c, func(t *testing.T) {
			f := newTestFleet(t, "n1")
			h := f.hook()
			f.at(f.claim("n1", refA))
			k := map[string]string{
				"claim 2": fleet.ProjectKey(fleet.TypeClaim, refA, 2),
				"tomb":    fleet.ProjectKey(fleet.TypeTomb, refA, 1),
				"release": fleet.ProjectKey(fleet.TypeRelease, refA, 1),
			}[c]
			h.failList = func(p string) bool { return p == k }
			out, errOut, code := runCLI("fleet", "project", "list", "--dir", f.dir)
			if code != 0 {
				t.Fatalf("%d %q", code, errOut)
			}
			var doc struct{ Projects []listedProject }
			json.Unmarshal([]byte(out), &doc)
			if len(doc.Projects) != 1 || doc.Projects[0].State != "unknown" || doc.Projects[0].Movable != "" {
				t.Errorf("%+v", doc.Projects)
			}
		})
	}
	f := newTestFleet(t, "n1")
	h := f.hook()
	f.at(f.claim("n1", refA))
	h.failList = func(p string) bool { return p == "owners/" }
	h.page = 0
	if out, _, code := runCLI("fleet", "project", "list", "--dir", f.dir); code != 1 || out != "" {
		t.Errorf("%d %q", code, out)
	}
}

// create: the node hands over, at the create's own key, another node's
// claim, its own name on another's signature, or a move claim; or answers
// done without a claim; or a malformed ref. Nothing is written; exit 1.
func TestCreate_NodeHandsWrongToken(t *testing.T) {
	key := fleet.ProjectKey(fleet.TypeClaim, refA, 1)
	for _, c := range []string{"another node's claim", "forged", "move claim", "done without a claim", "bad ref", "zero operation"} {
		t.Run(c, func(t *testing.T) {
			f := newTestFleet(t, "n1", "n2")
			var hold [][]byte
			ref := refA
			switch c {
			case "another node's claim":
				hold = append(hold, f.claim("n2", refA))
			case "forged":
				o := fleet.Object{Type: fleet.TypeClaim, Fleet: testFleetName, Signer: "n1", SignerEnrol: fleet.HashOf(f.enrol["n1"]), Ref: refA, Epoch: 1, Kind: fleet.KindCreate}
				hold = append(hold, f.sign(f.keys["n2"], o))
			case "move claim":
				hold = append(hold, f.token("n1", fleet.Object{Type: fleet.TypeClaim, Ref: refA, Epoch: 1, Kind: fleet.KindMove}))
			case "bad ref":
				ref = "../../etc"
			}
			f.acceptCreate("n1", ref, hold...)
			if c == "zero operation" {
				f.nodes["n1"].routes["POST /v1/projects"] = func(json.RawMessage) (int, any) {
					return 202, map[string]any{"ref": refA, "operation_id": 0}
				}
			}
			polls := 3
			state := "aborted"
			if c == "done without a claim" {
				polls, state = 0, "done"
			}
			f.opEnds("n1", ref, polls, state)
			f.b.puts = nil
			out, errOut, code := runCLI("fleet", "project", "create", "--dir", f.dir, "--node", "n1", "--name", "shop", "--issuer-jwks", fleetJWKS(t))
			if code != 1 || out != "" {
				t.Fatalf("%d %q %q", code, out, errOut)
			}
			if len(f.b.puts) != 0 || f.read(key).State != fleet.Absent {
				t.Errorf("put %q, key %s", f.b.puts, f.read(key).State)
			}
			if len(f.nodes["n1"].published) != 0 {
				t.Errorf("told of %q", f.nodes["n1"].published)
			}
		})
	}
}

// create: the ledger does not answer (the signer's enrolment) for two rounds
// after the node holds its claim; the command waits (unknown is not a refusal) and publishes once
// it answers. A second coordinator's claim of another node at the key
// first: the create says it aborts; a node then answering done is not
// believed (the key is another's): exit 1, the node never told.
func TestCreate_ReadFailsThenRace(t *testing.T) {
	f := newTestFleet(t, "n1")
	h := f.hook()
	key := fleet.ProjectKey(fleet.TypeClaim, refA, 1)
	f.createOn("n1", refA)
	fails := 0
	h.failList = func(p string) bool {
		if p == fleet.EnrolKey("n1") && fails < 2 && len(f.nodes["n1"].pending) > 1 {
			fails++
			return true
		}
		return false
	}
	out, errOut, code := runCLI("fleet", "project", "create", "--dir", f.dir, "--node", "n1", "--name", "shop", "--issuer-jwks", fleetJWKS(t))
	if code != 0 || fails != 2 || f.read(key).State != fleet.Valid {
		t.Fatalf("%d %q %q", code, out, errOut)
	}

	g := newTestFleet(t, "n1", "n2")
	hg := g.hook()
	theirs := g.claim("n2", refA)
	g.acceptCreate("n1", refA, g.claim("n1", refA))
	hg.beforePut = func(k string) {
		if k == key && g.b.versions(k) == 0 {
			g.b.raw(k, theirs)
		}
	}
	g.opEnds("n1", refA, 1, "done")
	out, errOut, code = runCLI("fleet", "project", "create", "--dir", g.dir, "--node", "n1", "--name", "shop", "--issuer-jwks", fleetJWKS(t))
	if code != 1 || out != "" || !strings.Contains(errOut, "the create aborts") {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if v := g.read(key); v.Hash != fleet.HashOf(theirs) || len(g.nodes["n1"].published) != 0 {
		t.Errorf("key %s, told %q", v.State, g.nodes["n1"].published)
	}
}

// A tombstone's key holds any valid version: a version of it that could not
// be read may be its object, and check must never mark it as one whose
// removal changes nothing (object false invites the administrator to remove
// what may be the project's deletion).
func TestCheck_UnreadableTombVersionIsNeverNotTheObject(t *testing.T) {
	f := newTestFleet(t, "n1")
	h := f.hook()
	claim := f.at(f.claim("n1", refA))
	kt := fleet.ProjectKey(fleet.TypeTomb, refA, 1)
	f.b.raw(kt, []byte("junk first"))
	f.at(f.tomb("n1", refA, claim))
	h.failVer = f.b.keys[kt][1].id
	out, errOut, code := runCLI("fleet", "ledger", "check", "--dir", f.dir)
	if code > 1 || out == "" {
		t.Fatalf("%d %q", code, errOut)
	}
	var doc struct {
		Keys []struct {
			Key      string
			Versions []checkedVersion
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	for _, k := range doc.Keys {
		for _, v := range k.Versions {
			if k.Key == kt && v.VersionID == f.b.keys[kt][1].id && (v.State != "unknown" || !v.Object) {
				t.Errorf("the unread tombstone version is named %+v", v)
			}
		}
	}
	if !strings.Contains(out, f.b.keys[kt][1].id) {
		t.Errorf("the unread version is not named: %s", out)
	}
}

// One failure alone fails the run: a token the node hands over that is not
// its own, or a node that does not answer.
func TestSync_OneFailureAloneExits1(t *testing.T) {
	f := newTestFleet(t, "n1", "n2")
	k := f.hold("n1", f.claim("n2", refA))
	if out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", f.dir, "--yes"); code != 1 || f.put(k) {
		t.Errorf("foreign token: %d %q %q", code, out, errOut)
	}
	g := newTestFleet(t, "n1", "n2")
	g.nodes["n2"].down = true
	if out, errOut, code := runCLI("fleet", "ledger", "sync", "--dir", g.dir, "--yes"); code != 1 || !strings.Contains(out, "n2") {
		t.Errorf("unreachable: %d %q %q", code, out, errOut)
	}
}

// A version listed over the object bound is invalid (too large) without its
// body being asked for, as the real client refuses such a body.
func TestCheck_OversizedVersion(t *testing.T) {
	f := newTestFleet(t, "n1")
	h := f.hook()
	h.honourMax = true
	k := fleet.ProjectKey(fleet.TypeClaim, refA, 1)
	f.b.raw(k, make([]byte, fleet.MaxObject+1))
	out, errOut, code := runCLI("fleet", "ledger", "check", "--dir", f.dir)
	if code != 1 || !strings.Contains(out, "too-large") || strings.Contains(out, "unreadable") {
		t.Errorf("%d %q %q", code, out, errOut)
	}
}

// list takes names of refs only: a key under owners/ that names no ref is
// not a project.
func TestList_JunkKeysAreNoProjects(t *testing.T) {
	f := newTestFleet(t, "n1")
	f.b.raw("owners/NOT-A-REF/1.claim", []byte("junk"))
	f.b.raw("owners/short/1.claim", []byte("junk"))
	f.b.raw("owners/"+refA, []byte("junk"))
	out, errOut, code := runCLI("fleet", "project", "list", "--dir", f.dir)
	var doc struct{ Projects []listedProject }
	if code != 0 || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Projects) != 0 {
		t.Errorf("%d %q %q", code, out, errOut)
	}
}
