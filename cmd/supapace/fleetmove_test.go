package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/s3x"
)

const (
	mvRef    = "abcdefghij0123456789"
	otherRef = "zzzzzzzzzz0123456789"
	nodeA    = "node-a"
	nodeB    = "node-b"
)

// fakeLedger judges nothing: a key is what the test put there, and Publish
// stores what it is given as valid (the publication rule is the fleet
// package's; the move's own filter is what these tests check).
type fakeLedger struct {
	mu        sync.Mutex
	v         map[string]fleet.Verdict
	bodies    map[string][]byte
	unknown   map[string]bool
	mod       map[string]time.Time
	published []string
	undecided map[string]int // publications of the key that end undecided, unwritten
	listFail  error          // every listing fails with it
}

func newFakeLedger() *fakeLedger {
	return &fakeLedger{v: map[string]fleet.Verdict{}, bodies: map[string][]byte{}, unknown: map[string]bool{}, mod: map[string]time.Time{}, undecided: map[string]int{}}
}

func (l *fakeLedger) Read(_ context.Context, key string) fleet.Verdict {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.unknown[key] {
		return fleet.Verdict{State: fleet.Unknown, Reason: fleet.ReasonUnreadable}
	}
	if v, ok := l.v[key]; ok {
		return v
	}
	return fleet.Verdict{State: fleet.Absent}
}

func (l *fakeLedger) Publish(_ context.Context, body []byte) (fleet.Outcome, fleet.Verdict, error) {
	o, err := fleet.Decode(body)
	if err != nil {
		return fleet.Undecided, fleet.Verdict{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.undecided[o.Key] > 0 {
		l.undecided[o.Key]--
		return fleet.Undecided, fleet.Verdict{State: fleet.Unknown, Reason: fleet.ReasonUnreadable}, nil
	}
	if b, ok := l.bodies[o.Key]; ok {
		return map[bool]fleet.Outcome{true: fleet.Won, false: fleet.Lost}[bytes.Equal(b, body)], l.v[o.Key], nil
	}
	l.bodies[o.Key], l.v[o.Key] = body, fleet.Verdict{State: fleet.Valid, Obj: o}
	l.published = append(l.published, o.Key)
	return fleet.Won, l.v[o.Key], nil
}

func (l *fakeLedger) List(_ context.Context, prefix string) ([]s3x.Object, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.listFail != nil {
		return nil, l.listFail
	}
	var out []s3x.Object
	for _, m := range []map[string]bool{verdictKeys(l.v), l.unknown} {
		for k := range m {
			if strings.HasPrefix(k, prefix) {
				out = append(out, s3x.Object{Key: k, Modified: l.mod[k]})
			}
		}
	}
	return out, nil
}

func verdictKeys(m map[string]fleet.Verdict) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

func (l *fakeLedger) claim(ref string, epoch uint64, signer string) {
	l.v[fleet.ProjectKey(fleet.TypeClaim, ref, epoch)] = fleet.Verdict{State: fleet.Valid,
		Obj: &fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: epoch, Signer: signer}}
}

func (l *fakeLedger) enrol(node string, at time.Time, addrs ...string) {
	o := &fleet.Object{Type: fleet.TypeEnrol, Node: node, Domain: "sp.test"}
	for _, a := range addrs {
		o.Addrs = append(o.Addrs, netip.MustParseAddr(a))
	}
	l.v[fleet.EnrolKey(node)] = fleet.Verdict{State: fleet.Valid, Obj: o}
	l.mod[fleet.EnrolKey(node)] = at
}

type fakeOp struct {
	node   string
	op     moveOp
	left   int         // reads before it may end
	ready  func() bool // nil: may end
	onDone func()
}

// world is two nodes behind their channels and the ledger. Every request
// goes through the real client framing (rpc, rpcGetBlob, rpcPutBlob).
type world struct {
	t           *testing.T
	dir         string
	l           *fakeLedger
	mu          sync.Mutex
	keys        map[string]ed25519.PrivateKey
	state       map[string]string
	ops         map[int64]*fakeOp
	nextOp      int64
	pending     map[string][]moveToken
	calls       []string
	fail        map[string]int  // a call that fails at the channel, so many times
	down        map[string]bool // every call to the node fails at the channel
	unread      map[string]string
	pf          movePreflight
	put         map[string][]byte
	issuer      string
	held        map[string]string // the offer each node holds, by its hash
	nextOffer   int
	importReady bool
	nodeSays    map[string]string   // node+" "+key: the state the node answers, whatever the ledger holds
	failKind    map[string]bool     // operations of this kind end failed
	failSays    map[string]string   // kind: the last error such a failed operation carries
	extraOps    map[string][]moveOp // node: operations of other projects it lists too
	outOffer    string              // the offer the move-out names, when set
	importOffer string              // the offer the import names, when set
	importSays  map[string]any      // fields of the import's result replaced; a nil value removes the field
	answer      map[string][]string // node+" "+method+" "+path: 409 codes answered first, one per call
	wipeNoRows  bool                // the wipe answers {"operation":0}
	base        uint64              // the source's epoch when the move begins (1: the ref never moved)
	full        string              // the target's admission answers node_full with this message
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, dir: t.TempDir(), l: newFakeLedger(), keys: map[string]ed25519.PrivateKey{},
		state: map[string]string{nodeA: "active"}, ops: map[int64]*fakeOp{}, pending: map[string][]moveToken{},
		fail: map[string]int{}, down: map[string]bool{}, unread: map[string]string{}, put: map[string][]byte{}, issuer: "iss", held: map[string]string{}, importReady: true,
		nodeSays: map[string]string{}, failKind: map[string]bool{}, answer: map[string][]string{}, base: 1}
	for _, n := range []string{nodeA, nodeB, "node-c"} {
		w.keys[n] = genKey(t)
	}
	w.l.enrol(nodeA, time.Unix(100, 0), "192.0.2.10")
	w.l.enrol(nodeB, time.Unix(200, 0), "192.0.2.20", "2001:db8::20")
	w.l.claim(mvRef, 1, nodeA)
	w.pf.State, w.pf.OwnerEpoch, w.pf.Set, w.pf.RecordRows, w.pf.Uses.Issuer = "active", 1, "20261201-000000F", 12, "iss"
	w.pf.Need = &struct {
		MemMB int64 `json:"mem_mb"`
		Pids  int64 `json:"pids"`
		Conns int64 `json:"conns"`
	}{768, 200, 10}
	f := coordFile{Fleet: "f1", RootPub: hex.EncodeToString(genKey(t).Public().(ed25519.PublicKey)),
		Ledger: ledgerLoc{Endpoint: "https://ledger.example.test:9443", Region: "us-east-1", PathStyle: true, Bucket: "sp-ledger"}}
	b, _ := json.Marshal(f)
	os.MkdirAll(filepath.Join(w.dir, "nodes"), 0o700)
	for n, v := range map[string]string{"fleet.json": string(b), writeKeyFile: "AKW\nsecret-w\n", readKeyFile: "AKR\nsecret-r\n",
		"nodes/node-a.json": `{"exec":["node-a"]}`, "nodes/node-b.json": `{"exec":["node-b"]}`,
		"nodes/node-a.transfer.keys": "AKT\nsecret-t\n"} {
		if err := os.WriteFile(filepath.Join(w.dir, n), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldCh, oldL, oldPoll, oldWait := runChannel, openMoveLedger, movePoll, moveRetryWait
	t.Cleanup(func() { runChannel, openMoveLedger, movePoll, moveRetryWait = oldCh, oldL, oldPoll, oldWait })
	runChannel, movePoll, moveRetryWait = w.channel, time.Millisecond, time.Millisecond
	openMoveLedger = func(*coord) (moveLedger, error) { return w.l, nil }
	return w
}

func (w *world) move(verb string, extra ...string) (string, string, int) {
	return runCLI(append([]string{"fleet", "move", verb, "--dir", w.dir, "--ref", mvRef, "--to", nodeB}, extra...)...)
}

func (w *world) token(signer string, t fleet.Type, ref string, epoch uint64, kind, target string) moveToken {
	b, err := fleet.Sign(w.keys[signer], fleet.Object{Type: t, Fleet: "f1", Ref: ref, Epoch: epoch, Kind: kind, Signer: signer,
		Target: target, LSN: "0/3000060"})
	if err != nil {
		w.t.Fatal(err)
	}
	return moveToken{Key: fleet.ProjectKey(t, ref, epoch), Body: b}
}

func (w *world) newOp(node, kind string, result any, ready func() bool, onDone func()) int64 {
	w.nextOp++
	r, _ := json.Marshal(result)
	w.ops[w.nextOp] = &fakeOp{node: node, op: moveOp{ID: w.nextOp, Kind: kind, State: "running", Result: r}, left: 1, ready: ready, onDone: onDone}
	return w.nextOp
}

func (w *world) has(key string) func() bool {
	return func() bool { return w.l.Read(context.Background(), key).State == fleet.Valid }
}

func (w *world) callIndex(call string) int { return slices.Index(w.calls, call) }

func (w *world) count(call string) (n int) {
	for _, c := range w.calls {
		if c == call {
			n++
		}
	}
	return n
}

// channel is runChannel: one request in the client's framing, answered as
// fleet-rpc would frame the node's answer.
func (w *world) channel(_ context.Context, n nodeFile, stdin io.Reader, stdout io.Writer) error {
	node := n.Exec[0]
	br := bufio.NewReader(stdin)
	line, err := readLine(br, maxBody)
	if err != nil {
		return err
	}
	var head struct {
		Method    string          `json:"method"`
		Path      string          `json:"path"`
		Body      json.RawMessage `json:"body"`
		BodyBytes *int64          `json:"body_bytes"`
	}
	if err := json.Unmarshal(line, &head); err != nil {
		return err
	}
	body := []byte(head.Body)
	if head.BodyBytes != nil {
		body, _ = io.ReadAll(br)
	}
	if rt, ok := rpcMatch(head.Method, head.Path); !ok || (rt.max > 0) != (head.BodyBytes != nil) {
		return errors.New("the node's channel: exit status 2: not a request this channel carries")
	}
	w.mu.Lock()
	call := node + " " + head.Method + " " + head.Path
	w.calls = append(w.calls, call)
	if w.down[node] || w.fail[call] > 0 {
		w.fail[call]--
		w.mu.Unlock()
		return errors.New("the channel failed")
	}
	status, ans := w.serve(node, head.Method, head.Path, body)
	w.mu.Unlock()
	if head.BodyBytes != nil {
		hb, _ := json.Marshal(map[string]any{"status": status, "body_bytes": len(ans)})
		stdout.Write(append(hb, '\n'))
		stdout.Write(ans)
		return nil
	}
	if len(ans) == 0 {
		ans = []byte("null")
	}
	out, _ := json.Marshal(rpcAnswer{Status: status, Body: ans})
	stdout.Write(out)
	return nil
}

func (w *world) serve(node, method, path string, body []byte) (int, []byte) {
	j := func(status int, v any) (int, []byte) { b, _ := json.Marshal(v); return status, b }
	op := func(id int64) (int, []byte) { return j(202, map[string]int64{"operation": id}) }
	other := map[string]string{nodeA: nodeB, nodeB: nodeA}[node]
	proj, imp := "/v1/projects/"+mvRef, "/v1/fleet/import/"+mvRef
	if q := w.answer[node+" "+method+" "+path]; len(q) > 0 {
		w.answer[node+" "+method+" "+path] = q[1:]
		return j(409, map[string]string{"code": q[0], "message": "refused"})
	}
	switch method + " " + path {
	case "GET /v1/fleet/self":
		s := nodeSelf{Node: node, Fleet: "f1", Image: "sha256:" + strings.Repeat("ab", 32), Arch: "amd64", Schema: 11}
		s.Services.Realtime, s.Services.Functions, s.Services.Pooler, s.Services.MCP, s.Services.Issuer = true, true, true, true, w.issuer
		s.Admission.FreeSlices = 3
		return j(200, s)
	case "GET /v1/fleet/identity":
		return j(200, adminapi.FleetIdentity{Location: adminapi.FleetLocation{Endpoint: "https://s3.example.test", Region: "r", Bucket: "sp-" + node}})
	case "POST /v1/fleet/published":
		var b struct{ Keys []string }
		json.Unmarshal(body, &b)
		var read []map[string]string
		for _, k := range b.Keys {
			s := w.l.Read(context.Background(), k).State.String()
			if w.unread[node] == k {
				s = "unknown"
			}
			if says, ok := w.nodeSays[node+" "+k]; ok {
				s = says
			}
			read = append(read, map[string]string{"key": k, "state": s})
		}
		return j(200, map[string]any{"read": read})
	case "GET /v1/fleet/pending":
		return j(200, map[string]any{"tokens": w.pending[node]})
	case "GET " + proj:
		if w.state[node] == "" {
			return j(404, map[string]string{"code": "not_found"})
		}
		return j(200, map[string]string{"ref": mvRef, "state": w.state[node]})
	case "GET " + proj + "/move/preflight":
		return j(200, w.pf)
	case "GET " + proj + "/backups":
		return j(200, map[string]any{"sets": []map[string]any{{"label": "s1", "replicated": true}}, "quota": map[string]int{"repo_used_mb": 40, "disk_used_mb": 90}})
	case "GET /v1/operations?ref=" + mvRef:
		var list []moveOp
		for _, o := range w.ops {
			if o.node == node {
				o.op.Ref = mvRef
				list = append(list, o.op)
			}
		}
		list = append(list, w.extraOps[node]...)
		return j(200, map[string]any{"operations": list})
	case "POST " + imp + "/offer":
		w.nextOffer++
		offer := []byte("signed offer " + strconv.Itoa(w.nextOffer))
		w.held[node] = fleet.HashOf(offer).String()
		return j(200, map[string][]byte{"offer": offer})
	case "POST " + proj + "/move/out":
		var b struct{ Offer []byte }
		json.Unmarshal(body, &b)
		w.state[node] = "parked"
		named := fleet.HashOf(b.Offer).String()
		if w.outOffer != "" {
			named = w.outOffer
		}
		return op(w.newOp(node, "move-out", map[string]any{"lsn": "0/3000060", "timeline": 1, "prev": "0/2FFFFA0", "offer": named}, nil, nil))
	case "GET " + proj + "/move/bundle", "GET " + proj + "/move/record":
		return 200, []byte(path[strings.LastIndex(path, "/")+1:] + " bytes\x00\xff")
	case "PUT " + imp + "/bundle", "PUT " + imp + "/record":
		w.put[path[strings.LastIndex(path, "/")+1:]] = body
		return 204, nil
	case "POST " + imp + "/rows":
		w.state[node] = "importing"
		named := w.held[node]
		if w.importOffer != "" {
			named = w.importOffer
		}
		r := map[string]any{"ready": w.importReady, "lsn": "0/3000060", "timeline": 1,
			"min_recovery_lsn": "0/3000000", "min_recovery_timeline": 1, "offer": named}
		for k, v := range w.importSays {
			if v == nil {
				delete(r, k)
			} else {
				r[k] = v
			}
		}
		return op(w.newOp(node, "import", r, nil, nil))
	case "POST " + proj + "/move/release":
		if w.state[node] == "parked" {
			w.state[node] = "moved"
		}
		if w.state[node] != "moved" {
			return j(409, map[string]string{"code": "conflict"})
		}
		return j(200, w.token(node, fleet.TypeRelease, mvRef, w.base, "", other))
	case "POST " + imp + "/promote":
		key := fleet.ProjectKey(fleet.TypeClaim, mvRef, w.base+1)
		w.pending[node] = append(w.pending[node], w.token(node, fleet.TypeClaim, mvRef, w.base+1, fleet.KindMove, ""))
		return op(w.newOp(node, "import-promote", nil, w.has(key), func() { w.state[node] = "active" }))
	case "POST " + proj + "/move/resume":
		return op(w.newOp(node, "move-resume", nil, nil, func() { w.state[node] = "active" }))
	case "POST " + imp + "/admission":
		if w.full != "" {
			return j(409, map[string]string{"code": "node_full", "message": w.full})
		}
		return j(200, map[string]bool{"admitted": true})
	case "POST " + imp + "/wipe":
		if w.wipeNoRows {
			return op(0)
		}
		return op(w.newOp(node, "import-wipe", nil, nil, func() { w.state[node] = "aborted" }))
	case "POST " + imp + "/give-back":
		w.state[node] = "moved"
		return j(200, map[string]any{"tokens": []moveToken{w.token(node, fleet.TypeClaim, mvRef, w.base+1, fleet.KindMove, ""),
			w.token(node, fleet.TypeRelease, mvRef, w.base+1, "", other)}})
	case "POST " + proj + "/move/take-back":
		key := fleet.ProjectKey(fleet.TypeClaim, mvRef, w.base+2)
		w.pending[node] = append(w.pending[node], w.token(node, fleet.TypeClaim, mvRef, w.base+2, fleet.KindMove, ""))
		return op(w.newOp(node, "move-resume", nil, w.has(key), func() { w.state[node] = "active" }))
	case "POST " + proj + "/move/cleanup":
		return op(w.newOp(node, "move-cleanup", nil, nil, nil))
	}
	if id, err := strconv.ParseInt(strings.TrimPrefix(path, "/v1/operations/"), 10, 64); err == nil && method == "GET" {
		o := w.ops[id]
		if o == nil || o.node != node {
			return j(404, map[string]string{"code": "not_found"})
		}
		if o.left--; o.op.State == "running" && o.left < 0 && w.failKind[o.op.Kind] {
			o.op.State, o.op.LastError = "failed", cmp.Or(w.failSays[o.op.Kind], "it failed")
		}
		if o.op.State == "running" && o.left < 0 && (o.ready == nil || o.ready()) {
			o.op.State = "done"
			if o.onDone != nil {
				o.onDone()
			}
		}
		return j(200, o.op)
	}
	w.t.Errorf("unexpected request %s %s %s", node, method, path)
	return j(404, map[string]string{"code": "not_found"})
}

// The calls of a move, in order: both nodes' reads of the ledger, then the
// source's move-out, the target's import, the source's release, the target's
// promotion. The bundle and the record reach the target byte for byte, the
// spool is left empty, and the ledger receives the release and the claim.
func TestMove_StepOrder(t *testing.T) {
	w := newWorld(t)
	out, errOut, code := w.move("start")
	if code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	proj, imp := "/v1/projects/"+mvRef, "/v1/fleet/import/"+mvRef
	order := []string{nodeB + " POST " + imp + "/offer", nodeA + " POST /v1/fleet/published", nodeB + " POST /v1/fleet/published",
		nodeA + " POST " + proj + "/move/out", nodeB + " PUT " + imp + "/bundle", nodeB + " PUT " + imp + "/record",
		nodeB + " POST " + imp + "/rows", nodeA + " POST " + proj + "/move/release", nodeB + " POST " + imp + "/promote"}
	last := -1
	for _, c := range order {
		i := w.callIndex(c)
		if i <= last {
			t.Fatalf("%q at %d, after %d: %q", c, i, last, w.calls)
		}
		last = i
	}
	// The last read of both nodes comes between the import and the release.
	rows, rel := w.callIndex(nodeB+" POST "+imp+"/rows"), w.callIndex(nodeA+" POST "+proj+"/move/release")
	for _, n := range []string{nodeA, nodeB} {
		if !slices.Contains(w.calls[rows:rel], n+" POST /v1/fleet/published") {
			t.Errorf("%s did not read the ledger before the release", n)
		}
	}
	if !bytes.Equal(w.put["bundle"], []byte("bundle bytes\x00\xff")) || !bytes.Equal(w.put["record"], []byte("record bytes\x00\xff")) {
		t.Errorf("blobs: %q", w.put)
	}
	if ents, _ := os.ReadDir(filepath.Join(w.dir, "spool")); len(ents) != 0 {
		t.Errorf("spool left: %v", ents)
	}
	want := []string{fleet.ProjectKey(fleet.TypeRelease, mvRef, 1), fleet.ProjectKey(fleet.TypeClaim, mvRef, 2)}
	if !slices.Equal(w.l.published, want) || w.state[nodeB] != "active" {
		t.Errorf("published %q, target %s", w.l.published, w.state[nodeB])
	}
	if !strings.Contains(out, `"name":"`+mvRef+`.sp.test","type":"AAAA","value":"2001:db8::20","ttl":60`) {
		t.Errorf("no record printed: %s", out)
	}
}

// A key either node cannot read, or a move key that already holds an object,
// stops the move before the source parks; control: both read, it starts.
func TestMove_DoesNotStartOnUnknown(t *testing.T) {
	moveOut := nodeA + " POST /v1/projects/" + mvRef + "/move/out"
	for _, c := range []struct {
		name string
		set  func(w *world)
		says string
	}{
		{"source unread", func(w *world) { w.unread[nodeA] = fleet.ProjectKey(fleet.TypeRelease, mvRef, 1) }, "could not read"},
		{"target unread", func(w *world) { w.unread[nodeB] = fleet.ProjectKey(fleet.TypeClaim, mvRef, 2) }, "could not read"},
		{"coordinator unread", func(w *world) { w.l.unknown[fleet.ProjectKey(fleet.TypeRelease, mvRef, 1)] = true }, "could not be read"},
		{"key taken", func(w *world) {
			w.l.v[fleet.ProjectKey(fleet.TypeClaim, mvRef, 2)] = fleet.Verdict{State: fleet.Invalid, Reason: fleet.ReasonWrongSigner}
		}, "holds an object"},
	} {
		w := newWorld(t)
		c.set(w)
		_, errOut, code := w.move("start")
		if code != 1 || !strings.Contains(errOut, c.says) || w.count(moveOut) != 0 || w.state[nodeA] != "active" {
			t.Errorf("%s: %d %q %q", c.name, code, errOut, w.calls)
		}
	}
	w := newWorld(t)
	if _, errOut, code := w.move("start"); code != 0 || w.count(moveOut) != 1 {
		t.Errorf("control: %d %s", code, errOut)
	}
}

// A move cut at any step goes on from that step with resume, from both nodes'
// state and operations and the ledger: the source parks once, the offer is
// made once, the target ends active with its claim in the ledger.
func TestMove_ResumeFromEachStep(t *testing.T) {
	proj, imp := "/v1/projects/"+mvRef, "/v1/fleet/import/"+mvRef
	for _, cut := range []string{
		nodeA + " GET /v1/operations/1", // the move-out is running
		nodeA + " GET " + proj + "/move/bundle",
		nodeB + " PUT " + imp + "/record",
		nodeB + " POST " + imp + "/rows",
		nodeB + " GET /v1/operations/2", // the import is running
		nodeA + " POST " + proj + "/move/release",
		nodeB + " POST " + imp + "/promote",
		nodeB + " GET /v1/fleet/pending", // the promotion waits for its claim
		nodeB + " GET " + proj,           // promoted, not reported
	} {
		w := newWorld(t)
		w.fail[cut] = 1
		if _, errOut, code := w.move("start"); code != 1 {
			t.Fatalf("%s: the cut did not stop the move: %d %s", cut, code, errOut)
		}
		_, errOut, code := w.move("resume")
		if code != 0 || w.state[nodeB] != "active" || w.l.Read(context.Background(), fleet.ProjectKey(fleet.TypeClaim, mvRef, 2)).State != fleet.Valid {
			t.Errorf("%s: resume: %d %s", cut, code, errOut)
		}
		if w.count(nodeA+" POST "+proj+"/move/out") != 1 || w.count(nodeB+" POST "+imp+"/offer") != 1 {
			t.Errorf("%s: a step ran twice: %q", cut, w.calls)
		}
	}
	// Nothing under way: resume says so.
	w := newWorld(t)
	if _, errOut, code := w.move("resume"); code != 1 || !strings.Contains(errOut, "no move") {
		t.Errorf("no move: %d %s", code, errOut)
	}
}

// Of the target's pending tokens, only the move's claim is published: not a
// claim of another ref, not a token at the move's key signed by a third node.
func TestMove_PublishesOnlyItsTokens(t *testing.T) {
	w := newWorld(t)
	w.pending[nodeB] = []moveToken{
		w.token(nodeB, fleet.TypeClaim, otherRef, 1, fleet.KindCreate, ""),
		w.token("node-c", fleet.TypeClaim, mvRef, 2, fleet.KindMove, ""),
		w.token(nodeB, fleet.TypeTomb, otherRef, 1, "", ""),
	}
	_, errOut, code := w.move("start")
	if code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	// Tokens at other keys are left alone, not even reported as refused.
	if strings.Contains(errOut, otherRef) {
		t.Errorf("another ref's token was handled: %s", errOut)
	}
	want := []string{fleet.ProjectKey(fleet.TypeRelease, mvRef, 1), fleet.ProjectKey(fleet.TypeClaim, mvRef, 2)}
	if !slices.Equal(w.l.published, want) || w.l.v[want[1]].Obj.Signer != nodeB {
		t.Errorf("published %q", w.l.published)
	}
	// The filter alone: another ref's token at no key of the move, refused; the move's own, taken.
	m := &mover{c: fleetCall{stderr: io.Discard}, l: newFakeLedger(), ref: mvRef, from: nodeA, to: nodeB, n: 1,
		nodes: map[string]nodeFile{nodeA: {Exec: []string{nodeA}}, nodeB: {Exec: []string{nodeB}}}}
	key := fleet.ProjectKey(fleet.TypeClaim, mvRef, 2)
	if err := m.publish(context.Background(), w.token(nodeB, fleet.TypeClaim, otherRef, 2, fleet.KindMove, "").Body, key, nodeB, ""); err == nil {
		t.Error("another ref's claim was published")
	}
	if err := m.publish(context.Background(), w.token(nodeB, fleet.TypeRelease, mvRef, 2, "", "node-c").Body, fleet.ProjectKey(fleet.TypeRelease, mvRef, 2), nodeB, nodeA); err == nil {
		t.Error("a release naming a third node was published")
	}
	if err := m.publish(context.Background(), w.token(nodeB, fleet.TypeClaim, mvRef, 2, fleet.KindMove, "").Body, key, nodeB, ""); err != nil {
		t.Errorf("control: %v", err)
	}
}

// Abort resumes the source before it asks anything of the target, and ends
// with the source active though the target does not answer. After the
// release it is refused and the source is not resumed.
func TestMove_AbortDoesNotWaitForTarget(t *testing.T) {
	proj, imp := "/v1/projects/"+mvRef, "/v1/fleet/import/"+mvRef
	w := newWorld(t)
	w.fail[nodeB+" POST "+imp+"/rows"] = 1
	w.move("start")
	w.down[nodeB] = true
	from := len(w.calls)
	_, errOut, code := w.move("abort")
	calls := w.calls[from:]
	resume := slices.Index(calls, nodeA+" POST "+proj+"/move/resume")
	firstB := slices.IndexFunc(calls, func(c string) bool { return strings.HasPrefix(c, nodeB+" ") })
	if code != 0 || resume < 0 || firstB < resume || w.state[nodeA] != "active" || !strings.Contains(errOut, "24 hours") {
		t.Errorf("%d %s %q", code, errOut, calls)
	}

	w = newWorld(t)
	w.fail[nodeB+" POST "+imp+"/promote"] = 1
	w.move("start")
	if _, errOut, code := w.move("abort"); code != 1 || !strings.Contains(errOut, "release is committed") || w.count(nodeA+" POST "+proj+"/move/resume") != 0 {
		t.Errorf("after the release: %d %s", code, errOut)
	}
}

// Confirm is refused before the target's claim is valid and cleans nothing;
// after the move it runs the source's cleanup.
func TestMove_ConfirmNeedsTargetClaim(t *testing.T) {
	cleanup := nodeA + " POST /v1/projects/" + mvRef + "/move/cleanup"
	w := newWorld(t)
	w.fail[nodeB+" POST /v1/fleet/import/"+mvRef+"/promote"] = 1
	w.move("start")
	if _, errOut, code := w.move("confirm", "--yes"); code != 1 || w.count(cleanup) != 0 {
		t.Errorf("before the claim: %d %s", code, errOut)
	}
	w.state[nodeB] = "active" // what the target says decides nothing without its claim
	if _, errOut, code := w.move("confirm", "--yes"); code != 1 || !strings.Contains(errOut, "not valid yet") || w.count(cleanup) != 0 {
		t.Errorf("before the claim, the target active: %d %s", code, errOut)
	}
	w.state[nodeB] = "importing"
	if _, errOut, code := w.move("resume"); code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	if _, errOut, code := w.move("confirm", "--yes"); code != 0 || w.count(cleanup) != 1 {
		t.Errorf("control: %d %s", code, errOut)
	}
}

// Confirm removes the source's files only once the operator types yes (or
// passes --yes); anything else removes nothing. --yes is refused on any
// other verb: a start is never asked.
func TestMove_ConfirmAsksForTypedYes(t *testing.T) {
	cleanup := nodeA + " POST /v1/projects/" + mvRef + "/move/cleanup"
	w := newWorld(t)
	if _, errOut, code := w.move("start", "--yes"); code != 2 || !strings.Contains(errOut, "confirm's alone") || len(w.calls) != 0 {
		t.Fatalf("start --yes: %d %s", code, errOut)
	}
	if _, errOut, code := w.move("start"); code != 0 {
		t.Fatalf("start: %d %s", code, errOut)
	}
	old := stdin
	t.Cleanup(func() { stdin = old })
	stdin = strings.NewReader("no\n")
	if _, errOut, code := w.move("confirm"); code != 1 || !strings.Contains(errOut, "type yes to remove them") || w.count(cleanup) != 0 {
		t.Fatalf("answered no: %d %s", code, errOut)
	}
	stdin = strings.NewReader("yes\n")
	if _, errOut, code := w.move("confirm"); code != 0 || w.count(cleanup) != 1 {
		t.Fatalf("control, typed yes: %d %s", code, errOut)
	}
}

// The plan refuses a project that uses Storage, one with functions without
// the flag and one whose members cannot travel, each with its sentence;
// control: the flag, or no use, passes.
func TestMove_PlanRefusals(t *testing.T) {
	for _, c := range []struct {
		name  string
		set   func(w *world)
		flags []string
		says  string
	}{
		{"storage", func(w *world) { w.pf.Uses.Storage = true }, nil, sayStorage},
		{"functions", func(w *world) { w.pf.Uses.Functions = 2 }, nil, sayFunctions},
		{"functions acknowledged", func(w *world) { w.pf.Uses.Functions = 2 }, []string{"--redeploy-functions"}, ""},
		{"issuers", func(w *world) { w.issuer = "other" }, nil, sayIssuers},
		{"members dropped", func(w *world) { w.issuer = "other" }, []string{"--drop-members"}, ""},
		{"owed duty", func(w *world) {
			w.pf.Refusals = append(w.pf.Refusals, struct {
				Code   string `json:"code"`
				Detail string `json:"detail"`
			}{"rekey_pending", "a re-key is pending"})
		}, nil, "rekey_pending"},
		{"plain", func(*world) {}, nil, ""},
		// A move at epoch N leaves room for its give-back's claim at N+2.
		{"epoch 33", func(w *world) { w.atEpoch(33) }, nil, ""},
		{"epoch 34", func(w *world) { w.atEpoch(34) }, nil, "owner epoch is 34: the ownership-change ceiling is reached (a move starts at epoch 33 at most"},
		{"epoch 35", func(w *world) { w.atEpoch(35) }, nil, "owner epoch is 35: the ownership-change ceiling is reached"},
	} {
		w := newWorld(t)
		c.set(w)
		out, errOut, code := w.move("plan", c.flags...)
		switch {
		case c.says != "" && (code != 1 || !strings.Contains(errOut, c.says)):
			t.Errorf("%s: %d %s", c.name, code, errOut)
		case c.says == "" && (code != 0 || !strings.Contains(out, `"repo_used_mb":40`) || !strings.Contains(out, "is offline while it moves")):
			t.Errorf("%s: %d %s %s", c.name, code, out, errOut)
		}
		if len(w.l.published) != 0 || slices.ContainsFunc(w.calls, func(c string) bool { return strings.Contains(c, " POST ") && !strings.HasSuffix(c, "/admission") }) {
			t.Errorf("%s: the plan changed something: %q", c.name, w.calls)
		}
	}
}

// Give-back, after the release: the target's claim and its release naming
// the source are published, then the source's claim at N+2; the source ends
// active. Before the release it is refused.
func TestMove_GiveBack(t *testing.T) {
	w := newWorld(t)
	w.fail[nodeA+" POST /v1/projects/"+mvRef+"/move/release"] = 1
	w.move("start")
	if _, errOut, code := w.move("give-back"); code != 1 || !strings.Contains(errOut, "abort") {
		t.Errorf("before the release: %d %s", code, errOut)
	}
	w = newWorld(t)
	w.fail[nodeB+" POST /v1/fleet/import/"+mvRef+"/promote"] = 1
	w.move("start")
	if _, errOut, code := w.move("give-back"); code != 0 || w.state[nodeA] != "active" {
		t.Fatalf("%d %s", code, errOut)
	}
	want := []string{fleet.ProjectKey(fleet.TypeRelease, mvRef, 1), fleet.ProjectKey(fleet.TypeClaim, mvRef, 2),
		fleet.ProjectKey(fleet.TypeRelease, mvRef, 2), fleet.ProjectKey(fleet.TypeClaim, mvRef, 3)}
	if !slices.Equal(w.l.published, want) {
		t.Errorf("published %q", w.l.published)
	}
	if _, errOut, code := w.move("give-back"); code != 0 {
		t.Errorf("again: %d %s", code, errOut)
	}
}

func TestMove_Usage(t *testing.T) {
	for _, args := range [][]string{
		{"fleet", "move", "start"}, {"fleet", "move", "plan", "--dir", "d", "--ref", "x", "--to", "node-b"},
		{"fleet", "move", "abort", "--dir", "d", "--ref", mvRef, "--to", "Node B"}, {"fleet", "dns", "list"},
	} {
		if _, _, code := runCLI(args...); code != 2 {
			t.Errorf("%q: %d", args, code)
		}
	}
	for _, v := range []string{"plan", "start", "resume", "abort", "give-back", "confirm"} {
		if fleetVerbs["fleet move "+v] == nil {
			t.Errorf("fleet move %s is not registered", v)
		}
	}
}

// An object at the source's release key that is not valid decides nothing:
// abort goes on (with a note) and the source resumes. A valid one refuses.
func TestMove_AbortPastInvalidRelease(t *testing.T) {
	resume := nodeA + " POST /v1/projects/" + mvRef + "/move/resume"
	w := newWorld(t)
	w.fail[nodeB+" POST /v1/fleet/import/"+mvRef+"/rows"] = 1
	w.move("start")
	w.l.v[hRel1] = fleet.Verdict{State: fleet.Invalid, Reason: fleet.ReasonWrongSigner}
	if _, errOut, code := w.move("abort"); code != 0 || w.count(resume) != 1 || w.state[nodeA] != "active" || !strings.Contains(errOut, "invalid") {
		t.Errorf("invalid release: %d %s", code, errOut)
	}
	w = newWorld(t)
	w.fail[nodeB+" POST /v1/fleet/import/"+mvRef+"/rows"] = 1
	w.move("start")
	w.l.v[hRel1] = fleet.Verdict{State: fleet.Valid, Obj: &fleet.Object{Type: fleet.TypeRelease, Signer: nodeA, Target: nodeB}}
	if _, errOut, code := w.move("abort"); code != 1 || w.count(resume) != 0 {
		t.Errorf("valid release: %d %s", code, errOut)
	}
}

// The release is asked for only when the target's import ended ready for
// the offer the source's move-out carried: not on an import that ended short,
// nor on an earlier attempt's finished import (resume carries the bundle
// again and runs a new import first).
func TestMove_ReleaseOnlyForThisAttemptsReadyImport(t *testing.T) {
	release := nodeA + " POST /v1/projects/" + mvRef + "/move/release"
	rows := nodeB + " POST /v1/fleet/import/" + mvRef + "/rows"
	w := newWorld(t)
	w.importReady = false
	for _, verb := range []string{"start", "resume"} {
		if _, errOut, code := w.move(verb); code != 1 || w.count(release) != 0 || len(w.l.published) != 0 {
			t.Errorf("not ready: %s: %d %s", verb, code, errOut)
		}
	}

	w = newWorld(t)
	w.importOffer = fleet.HashOf([]byte("an earlier offer")).String()
	if _, errOut, code := w.move("start"); code != 1 || w.count(release) != 0 || !strings.Contains(errOut, "ready for this move's offer") {
		t.Errorf("an import ready for another offer: %d %s", code, errOut)
	}

	w = newWorld(t)
	w.fail[rows] = 1
	w.move("start")
	w.state[nodeB] = "importing" // an earlier attempt's row, and its finished import
	old := w.newOp(nodeB, "import", map[string]any{"ready": true, "offer": fleet.HashOf([]byte("an earlier offer")).String()}, nil, nil)
	w.ops[old].op.State = "done"
	if _, errOut, code := w.move("resume"); code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	if w.count(rows) != 2 || w.callIndex(release) < slices.Index(w.calls, rows) || w.callIndex(release) < w.lastIndex(rows) {
		t.Errorf("the release came before this attempt's import: %q", w.calls)
	}
}

// The target's held position against the source's stop L = 0/3000060 on
// timeline 1: seg0(L) = 0/3000000. Short, long, missing or malformed values,
// and another lsn or timeline, stop before the release, in start and resume.
func TestMove_StopPositionChecked(t *testing.T) {
	release := nodeA + " POST /v1/projects/" + mvRef + "/move/release"
	for _, c := range []struct {
		says map[string]any
		want string
	}{
		{map[string]any{"min_recovery_lsn": "0/2FFFFFF"}, "min_recovery_lsn is 0/2FFFFFF, want 0/3000000"},
		{map[string]any{"min_recovery_lsn": "0/3000060"}, "min_recovery_lsn is 0/3000060, want 0/3000000"},
		{map[string]any{"min_recovery_lsn": "0/4000000"}, "min_recovery_lsn is 0/4000000, want 0/3000000"},
		{map[string]any{"min_recovery_lsn": "1/3000000"}, "min_recovery_lsn is 1/3000000, want 0/3000000"},
		{map[string]any{"min_recovery_lsn": nil}, "names no min_recovery_lsn"},
		{map[string]any{"min_recovery_lsn": "3000000"}, "min_recovery_lsn \"3000000\" is not a position"},
		{map[string]any{"min_recovery_timeline": 2}, "min_recovery_timeline is 2, want 1"},
		{map[string]any{"min_recovery_timeline": nil}, "names no min_recovery_timeline"},
		{map[string]any{"lsn": "0/3000028"}, "lsn is 0/3000028, want 0/3000060"},
		{map[string]any{"lsn": "0/3000061"}, "lsn is 0/3000061, want 0/3000060"},
		{map[string]any{"lsn": nil}, "names no lsn"},
		{map[string]any{"timeline": 2}, "timeline is 2, want 1"},
		{map[string]any{"timeline": nil}, "names no timeline"},
		{map[string]any{"timeline": "1"}, "position.timeline of type int"},
	} {
		w := newWorld(t)
		w.importSays = c.says
		for _, verb := range []string{"start", "resume"} {
			if _, errOut, code := w.move(verb); code != 1 || w.count(release) != 0 || len(w.l.published) != 0 || !strings.Contains(errOut, c.want) {
				t.Errorf("%v: %s: %d %s", c.says, verb, code, errOut)
			}
		}
	}
	// the same values written otherwise are the same position
	w := newWorld(t)
	w.importSays = map[string]any{"min_recovery_lsn": "00/03000000", "lsn": "0/3000060"}
	if _, errOut, code := w.move("start"); code != 0 || w.count(release) != 1 {
		t.Errorf("the source's position: %d %s", code, errOut)
	}
}

func TestMove_StopPositionOfSource(t *testing.T) {
	m := &mover{from: nodeA, to: nodeB, ref: mvRef}
	imp := &moveOp{Result: json.RawMessage(`{"lsn":"1/FF000028","timeline":3,"min_recovery_lsn":"1/FF000000","min_recovery_timeline":3}`)}
	for _, c := range []struct {
		out  string
		fine bool
	}{
		{`{"lsn":"1/FF000028","timeline":3}`, true},
		{`{"lsn":"1/FF000028"}`, false},
		{`{"timeline":3}`, false},
		{`{"lsn":"1/FF000028","timeline":2}`, false},
		{`{"lsn":"1/FE000028","timeline":3}`, false},
	} {
		if err := m.heldAt(&moveOp{Result: json.RawMessage(c.out)}, imp); (err == nil) != c.fine {
			t.Errorf("%s: %v", c.out, err)
		}
	}
	// seg0 clears the low 24 bits, all of them
	out := &moveOp{Result: json.RawMessage(`{"lsn":"2/A5A50028","timeline":1}`)}
	for minRec, fine := range map[string]bool{"2/A5000000": true, "2/A5A50000": false, "2/A0000000": false} {
		imp := &moveOp{Result: json.RawMessage(`{"lsn":"2/A5A50028","timeline":1,"min_recovery_lsn":"` + minRec + `","min_recovery_timeline":1}`)}
		if err := m.heldAt(out, imp); (err == nil) != fine {
			t.Errorf("seg0 of 2/A5A50028 against %s: %v", minRec, err)
		}
	}
}

// atEpoch makes node-a the owner at epoch n.
func (w *world) atEpoch(n uint64) {
	for e := uint64(2); e <= n; e++ {
		w.l.claim(mvRef, e, nodeA)
	}
	w.pf.OwnerEpoch = n
}

// The target's 409s: ledger_unreadable and import_wiping are asked again;
// every other code stops at once, naming the code and what to run next.
func TestMove_TargetRefusalCodes(t *testing.T) {
	offer, rows := nodeB+" POST /v1/fleet/import/"+mvRef+"/offer", nodeB+" POST /v1/fleet/import/"+mvRef+"/rows"
	release := nodeA + " POST /v1/projects/" + mvRef + "/move/release"
	for _, c := range []struct {
		call  string
		codes []string
	}{{offer, []string{"import_wiping", "import_wiping"}}, {rows, []string{"ledger_unreadable"}}, {offer, []string{"ledger_unreadable"}}} {
		w := newWorld(t)
		w.answer[c.call] = c.codes
		if _, errOut, code := w.move("start"); code != 0 || w.count(c.call) != len(c.codes)+1 {
			t.Errorf("%s %v: %d %d %s", c.call, c.codes, code, w.count(c.call), errOut)
		}
	}
	w := newWorld(t)
	for range moveRetries {
		w.answer[offer] = append(w.answer[offer], "import_wiping")
	}
	if _, errOut, code := w.move("start"); code != 1 || w.count(offer) != moveRetries || !strings.Contains(errOut, "import_wiping") || !strings.Contains(errOut, "run the command again once") {
		t.Errorf("a wipe that does not end: %d %d %s", code, w.count(offer), errOut)
	}
	for _, c := range []struct{ call, code, next string }{
		{offer, "conflict", "fleet move plan"},
		{offer, "release_not_valid", "fleet ledger check"},
		{rows, "release_not_valid", "fleet ledger check"},
		{rows, "claim_not_valid", "fleet ledger check, then fleet move abort"},
		{rows, "not_owner", "fleet move abort and start again"},
	} {
		w := newWorld(t)
		w.answer[c.call] = []string{c.code, c.code}
		if _, errOut, code := w.move("start"); code != 1 || w.count(c.call) != 1 || w.count(release) != 0 ||
			!strings.Contains(errOut, `"code":"`+c.code+`"`) || !strings.Contains(errOut, c.next) {
			t.Errorf("%s %s: %d %d %s", c.call, c.code, code, w.count(c.call), errOut)
		}
	}
}

// The target active is the end only when its last promotion is done.
func TestMove_ActiveNeedsLastPromoteDone(t *testing.T) {
	promote := nodeB + " POST /v1/fleet/import/" + mvRef + "/promote"
	w := newWorld(t)
	if _, errOut, code := w.move("start"); code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	if _, errOut, code := w.move("resume"); code != 0 || w.count(promote) != 1 {
		t.Errorf("a finished move: %d %d %s", code, w.count(promote), errOut)
	}
	failed := w.newOp(nodeB, "import-promote", nil, nil, nil)
	w.ops[failed].op.State = "failed"
	if _, errOut, code := w.move("resume"); code != 0 || w.count(promote) != 2 {
		t.Errorf("active with its last promotion failed: %d %d %s", code, w.count(promote), errOut)
	}
}

func TestMove_AbortWipeAnswers(t *testing.T) {
	rows := nodeB + " POST /v1/fleet/import/" + mvRef + "/rows"
	w := newWorld(t)
	w.fail[rows] = 1
	w.move("start")
	w.wipeNoRows = true
	if out, errOut, code := w.move("abort"); code != 0 || !strings.Contains(out, `"target_wiped":true`) {
		t.Errorf("a wipe of no rows: %d %s %s", code, out, errOut)
	}
	w = newWorld(t)
	w.fail[rows] = 1
	w.move("start")
	// A refused wipe: the target's answer is printed, with the command that
	// asks again. No give-back is advised: the source serves, and a give-back
	// then is refused without asking the target anything.
	wipe := nodeB + " POST /v1/fleet/import/" + mvRef + "/wipe"
	w.answer[wipe] = []string{"conflict"}
	out, errOut, code := w.move("abort")
	if code != 0 || !strings.Contains(out, `"target_wiped":false`) || !strings.Contains(errOut, `"code":"conflict"`) ||
		!strings.Contains(errOut, "fleet move abort again") || strings.Contains(errOut, "give-back") || strings.Contains(errOut, "fleet move plan") {
		t.Errorf("a wipe refused: %d %s %s", code, out, errOut)
	}
	if _, errOut, code := w.move("give-back"); code == 0 || w.count(nodeB+" POST /v1/fleet/import/"+mvRef+"/give-back") != 0 {
		t.Errorf("a give-back with the source serving: %d %s", code, errOut)
	}
	if out, errOut, code := w.move("abort"); code != 0 || !strings.Contains(out, `"target_wiped":true`) || w.count(wipe) != 2 {
		t.Errorf("abort again: %d %s %s", code, out, errOut)
	}
}

func TestMove_SpoolMadeBeforeAnyNode(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	w := newWorld(t)
	os.Mkdir(filepath.Join(w.dir, "locks"), 0o700)
	os.Mkdir(filepath.Join(w.dir, "spool"), 0o500)
	t.Cleanup(func() { os.Chmod(filepath.Join(w.dir, "spool"), 0o700) })
	if _, errOut, code := w.move("start"); code != 1 || len(w.calls) != 0 {
		t.Errorf("a spool that takes no file: %d %q %s", code, w.calls, errOut)
	}
}

func (w *world) lastIndex(call string) int {
	for i := len(w.calls) - 1; i >= 0; i-- {
		if w.calls[i] == call {
			return i
		}
	}
	return -1
}

// A move key squatted after start, which both nodes still read absent: the
// coordinator's own read stops the release (control: absent, it goes on).
func TestMove_CoordinatorReadsKeysBeforeRelease(t *testing.T) {
	release := nodeA + " POST /v1/projects/" + mvRef + "/move/release"
	w := newWorld(t)
	w.fail[nodeB+" POST /v1/fleet/import/"+mvRef+"/rows"] = 1
	w.move("start")
	w.l.v[hCl2] = fleet.Verdict{State: fleet.Invalid, Reason: fleet.ReasonWrongSigner}
	for _, n := range []string{nodeA, nodeB} {
		w.nodeSays[n+" "+hCl2] = "absent"
	}
	if _, errOut, code := w.move("resume"); code != 1 || w.count(release) != 0 || !strings.Contains(errOut, "ledger check") {
		t.Errorf("squatted: %d %s", code, errOut)
	}
	delete(w.l.v, hCl2)
	if _, errOut, code := w.move("resume"); code != 0 || w.count(release) != 1 {
		t.Errorf("control: %d %s", code, errOut)
	}
}

// A node that answers a move key otherwise than the move needs (its claim
// at N absent, or the release present) stops the move before the source parks.
func TestMove_NodeReadsEachKey(t *testing.T) {
	moveOut := nodeA + " POST /v1/projects/" + mvRef + "/move/out"
	for _, c := range []struct{ key, says string }{{fleet.ProjectKey(fleet.TypeClaim, mvRef, 1), "absent"}, {hRel1, "valid"}, {hCl2, "invalid"}} {
		w := newWorld(t)
		w.nodeSays[nodeB+" "+c.key] = c.says
		if _, errOut, code := w.move("start"); code != 1 || w.count(moveOut) != 0 || !strings.Contains(errOut, "reads "+c.key) ||
			w.count(nodeB+" POST /v1/fleet/import/"+mvRef+"/wipe") != 1 {
			t.Errorf("%s %s: %d %s", c.key, c.says, code, errOut)
		}
	}
}

// Confirm with the target's release of the ref in the ledger (a give-back
// under way) leaves the source's files: they are what the take-back starts from.
func TestMove_ConfirmRefusedAfterGiveBackRelease(t *testing.T) {
	cleanup := nodeA + " POST /v1/projects/" + mvRef + "/move/cleanup"
	w := newWorld(t)
	w.move("start")
	w.l.v[hRel2] = fleet.Verdict{State: fleet.Valid, Obj: &fleet.Object{Type: fleet.TypeRelease, Signer: nodeB, Target: nodeA}}
	if _, errOut, code := w.move("confirm", "--yes"); code != 1 || w.count(cleanup) != 0 {
		t.Errorf("released back: %d %s", code, errOut)
	}
	w.l.unknown[hRel2] = true
	if _, errOut, code := w.move("confirm", "--yes"); code != 1 || w.count(cleanup) != 0 {
		t.Errorf("unread: %d %s", code, errOut)
	}
}

// Abort waits for the source to be back before it wipes the target: a
// resume that fails keeps the target's import.
func TestMove_AbortKeepsImportWhenSourceFails(t *testing.T) {
	wipe := nodeB + " POST /v1/fleet/import/" + mvRef + "/wipe"
	w := newWorld(t)
	w.fail[nodeA+" POST /v1/projects/"+mvRef+"/move/release"] = 1
	w.state[nodeA] = "active"
	w.move("start")
	w.state[nodeA] = "parked"
	w.failKind["move-resume"] = true
	if _, errOut, code := w.move("abort"); code != 1 || w.count(wipe) != 0 || !strings.Contains(errOut, "kept") {
		t.Errorf("%d %s", code, errOut)
	}
}

// What a killed command left in the spool is removed by the next command on the ref.
func TestMove_SpoolLeftoversRemoved(t *testing.T) {
	w := newWorld(t)
	os.MkdirAll(filepath.Join(w.dir, "spool"), 0o700)
	for _, n := range []string{"bundle", "record"} {
		os.WriteFile(filepath.Join(w.dir, "spool", mvRef+"."+n), []byte("left"), 0o600)
	}
	os.WriteFile(filepath.Join(w.dir, "spool", otherRef+".record"), []byte("other"), 0o600)
	w.move("plan")
	ents, _ := os.ReadDir(filepath.Join(w.dir, "spool"))
	if len(ents) != 1 || ents[0].Name() != otherRef+".record" {
		t.Errorf("spool: %v", ents)
	}
}

// A directory that does not exist is refused and not made, by a command
// that changes nothing too.
func TestMove_MissingDirNotMade(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "typo", "deeper")
	if _, errOut, code := runCLI("fleet", "move", "plan", "--dir", dir, "--ref", mvRef, "--to", nodeB); code != 1 || !strings.Contains(errOut, "coordinator's directory") {
		t.Errorf("%d %s", code, errOut)
	}
	if _, err := os.Stat(filepath.Dir(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the directory was made: %v", err)
	}
}

// A claim key that holds another object when the target's claim is
// published ends the command (no retry for ever); a release key likewise.
func TestMove_TakenKeyEndsTheCommand(t *testing.T) {
	for _, key := range []string{hCl2, hRel1} {
		w := newWorld(t)
		w.l.bodies[key] = []byte("another object")
		done := make(chan struct{})
		var errOut string
		var code int
		go func() { _, errOut, code = w.move("start"); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the command did not end", key)
		}
		if code != 1 || !strings.Contains(errOut, "ledger check") {
			t.Errorf("%s: %d %s", key, code, errOut)
		}
	}
}

// Claims 2 and 3 of the ref both by the target: the source would be the
// target itself; refused. Plan after the target's claim: refused as arrived.
func TestMove_SourceIsNotTheTarget(t *testing.T) {
	w := newWorld(t)
	w.l.claim(mvRef, 2, nodeB)
	if _, errOut, code := w.move("plan"); code != 1 || !strings.Contains(errOut, "is already on node-b: its claim at epoch 2") {
		t.Errorf("arrived: %d %s", code, errOut)
	}
	w.l.claim(mvRef, 3, nodeB)
	if _, errOut, code := w.move("plan"); code != 1 || !strings.Contains(errOut, "on node-b already") {
		t.Errorf("from == to: %d %s", code, errOut)
	}
}

// The one query the channel carries: a project's operations, by one ref.
func TestRPCAllow_OperationsOfRef(t *testing.T) {
	if !rpcAllow("GET", "/v1/operations?ref="+mvRef) {
		t.Error("the operations of a ref are refused")
	}
	for _, c := range [][2]string{{"GET", "/v1/operations"}, {"GET", "/v1/operations?ref="}, {"GET", "/v1/operations?ref=" + mvRef[1:]},
		{"GET", "/v1/operations?ref=" + mvRef + "&x=1"}, {"POST", "/v1/operations?ref=" + mvRef}, {"GET", "/v1/operations/1?ref=" + mvRef},
		{"GET", "/v1/operations?state=x"}, {"GET", "/v1/operations?ref=" + strings.ToUpper(mvRef)}, {"GET", "/v1/projects?ref=" + mvRef}} {
		if rpcAllow(c[0], c[1]) {
			t.Errorf("%s %s allowed", c[0], c[1])
		}
	}
}

// Another project's finished import, ready and naming this move's offer, is
// not this move's: the release waits for the ref's own import.
func TestMove_OperationsOfOtherRefIgnored(t *testing.T) {
	w := newWorld(t)
	w.failKind["import"] = true
	w.move("start")
	r, _ := json.Marshal(map[string]any{"ready": true, "offer": w.held[nodeB]})
	w.extraOps = map[string][]moveOp{nodeB: {{ID: 99, Ref: otherRef, Kind: "import", State: "done", Result: r}}}
	w.move("resume")
	if n := w.count(nodeA + " POST /v1/projects/" + mvRef + "/move/release"); n != 0 || len(w.l.published) != 0 {
		t.Errorf("released on another project's import: %d %q", n, w.l.published)
	}
}

// A move-out that names another offer than the one this command made (a
// second start ran): nothing is carried to the target.
func TestMove_MoveOutCarriesThisOffer(t *testing.T) {
	w := newWorld(t)
	w.outOffer = fleet.HashOf([]byte("another offer")).String()
	if _, errOut, code := w.move("start"); code != 1 || !strings.Contains(errOut, "another offer") || len(w.put) != 0 {
		t.Errorf("%d %s", code, errOut)
	}
}

// A publication whose outcome the store did not settle is not taken for
// one that won: the command stops, and resume publishes the same release.
func TestMove_UndecidedPublicationStops(t *testing.T) {
	w := newWorld(t)
	w.l.undecided[hRel1] = 1
	if _, errOut, code := w.move("start"); code != 1 || !strings.Contains(errOut, "run the command again") || w.count(nodeB+" POST /v1/fleet/import/"+mvRef+"/promote") != 0 {
		t.Errorf("undecided: %d %s", code, errOut)
	}
	if _, errOut, code := w.move("resume"); code != 0 || w.state[nodeB] != "active" {
		t.Errorf("resume: %d %s", code, errOut)
	}
}

// The coordinator's listing of the ledger finds a key whose latest version
// is a delete marker, once, as an exact read of it does; a key that holds
// only a marker is not listed.
func TestCoordLedger_ListsAKeyUnderADeleteMarker(t *testing.T) {
	m := &memLedger{keys: map[string][][]byte{"nodes/a.enrol": {[]byte("1"), []byte("2")}, "nodes/b.enrol": {[]byte("3")}, "nodes/c.enrol": nil},
		marked: map[string]bool{"nodes/a.enrol": true, "nodes/c.enrol": true}}
	got, err := coordLedger{cl: m}.List(context.Background(), "nodes/")
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, o := range got {
		if o.DeleteMarker {
			t.Fatalf("a delete marker is listed: %+v", o)
		}
		keys = append(keys, o.Key+"@"+o.VersionID)
	}
	if !slices.Equal(keys, []string{"nodes/a.enrol@" + vid(0), "nodes/b.enrol@" + vid(0)}) {
		t.Fatalf("listed %v", keys)
	}
}
