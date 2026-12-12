package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/s3x"
)

// Fleet move and fleet dns list against calls that are cut, reads that do
// not answer and a node that lies. The tests wrap the two-node
// world of fleetmove_test.go: every channel call and every ledger read and
// publication is an event in one ordered log, and a test may cut a call
// (before the node sees it, or after it acted and before its answer comes
// back), answer a ledger read as unknown, or have a node lie.

var (
	hProj = "/v1/projects/" + mvRef
	hImp  = "/v1/fleet/import/" + mvRef
	hRel1 = fleet.ProjectKey(fleet.TypeRelease, mvRef, 1)
	hCl2  = fleet.ProjectKey(fleet.TypeClaim, mvRef, 2)
	hRel2 = fleet.ProjectKey(fleet.TypeRelease, mvRef, 2)
	hCl3  = fleet.ProjectKey(fleet.TypeClaim, mvRef, 3)
)

type hCall struct {
	node, method, path string
	body               []byte
	blob               bool
}

func (c hCall) String() string { return c.node + " " + c.method + " " + c.path }

type hWorld struct {
	*world
	mu       sync.Mutex
	ev       []string
	n        int
	cuts     map[int]bool    // channel calls cut, by their number
	cutOnce  map[string]bool // the first call of this name is cut
	after    bool            // a cut call reaches the node; its answer is lost
	allow    bool            // the channel carries only what fleet-rpc carries
	lie      func(c hCall) (int, []byte, bool)
	pre      func(c hCall) (int, []byte, bool) // before the node's own checks; may block
	post     func(c hCall)                     // after the node answered
	unknown  func(key string, n int) bool
	reads    map[string]int
	pubFail  map[int]bool // the n-th publication is written, its answer lost
	pubs     int
	opReads  map[string]int
	backupsB []map[string]any
}

func newHWorld(t *testing.T) *hWorld {
	w := newWorld(t)
	h := &hWorld{world: w, cuts: map[int]bool{}, cutOnce: map[string]bool{}, reads: map[string]int{}, pubFail: map[int]bool{}, opReads: map[string]int{}}
	runChannel = h.channel
	openMoveLedger = func(*coord) (moveLedger, error) { return hLedger{h}, nil }
	return h
}

func (h *hWorld) log(s string) {
	h.mu.Lock()
	h.ev = append(h.ev, s)
	h.mu.Unlock()
}

func (h *hWorld) events() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.ev)
}

func (h *hWorld) delivered(call string) (n int) {
	for _, e := range h.events() {
		if e == "call "+call {
			n++
		}
	}
	return n
}

func mutating(e string) bool {
	if strings.HasPrefix(e, "publish ") {
		return true
	}
	f := strings.Fields(e)
	return len(f) == 4 && f[0] == "call" && (f[2] == "POST" || f[2] == "PUT") && f[3] != "/v1/fleet/published" && !strings.HasSuffix(f[3], "/admission")
}

func frame(stdout io.Writer, blob bool, status int, ans []byte) {
	if blob {
		hb, _ := json.Marshal(map[string]any{"status": status, "body_bytes": len(ans)})
		stdout.Write(append(hb, '\n'))
		stdout.Write(ans)
		return
	}
	if len(ans) == 0 {
		ans = []byte("null")
	}
	out, _ := json.Marshal(rpcAnswer{Status: status, Body: ans})
	stdout.Write(out)
}

func hJSON(status int, v any) (int, []byte, bool) {
	b, _ := json.Marshal(v)
	return status, b, true
}

func (h *hWorld) channel(ctx context.Context, n nodeFile, stdin io.Reader, stdout io.Writer) error {
	all, err := io.ReadAll(stdin)
	if err != nil {
		return err
	}
	line, rest, _ := bytes.Cut(all, []byte("\n"))
	var head struct {
		Method    string          `json:"method"`
		Path      string          `json:"path"`
		Body      json.RawMessage `json:"body"`
		BodyBytes *int64          `json:"body_bytes"`
	}
	if err := json.Unmarshal(line, &head); err != nil {
		return err
	}
	c := hCall{node: n.Exec[0], method: head.Method, path: head.Path, body: head.Body, blob: head.BodyBytes != nil}
	if c.blob {
		c.body = rest
	}
	h.mu.Lock()
	i := h.n
	h.n++
	cut := h.cuts[i] || h.cutOnce[c.String()]
	delete(h.cutOnce, c.String())
	allow, after, lie, pre, post := h.allow, h.after, h.lie, h.pre, h.post
	h.mu.Unlock()
	if allow && !rpcAllow(c.method, c.path) {
		h.log("refused " + c.String())
		return errors.New("the node's channel: exit status 2: not a request this channel carries")
	}
	if cut && !after {
		h.log("cut " + c.String())
		return errors.New("the channel was cut")
	}
	out := stdout
	if cut {
		out = io.Discard
	}
	var status int
	var ans []byte
	ok := false
	if pre != nil {
		status, ans, ok = pre(c)
	}
	if !ok {
		status, ans, ok = h.realistic(c)
	}
	if !ok && lie != nil {
		status, ans, ok = lie(c)
	}
	if ok {
		frame(out, c.blob, status, ans)
	} else if err := h.world.channel(ctx, n, bytes.NewReader(all), out); err != nil {
		return err
	}
	h.log("call " + c.String())
	if post != nil {
		post(c)
	}
	if cut {
		h.log("lost " + c.String())
		return errors.New("the channel was cut after the node answered")
	}
	return nil
}

// realistic: what the fake world lets through and a node refuses; a
// watchdog that ends an operation that would never end.
func (h *hWorld) realistic(c hCall) (int, []byte, bool) {
	h.world.mu.Lock()
	defer h.world.mu.Unlock()
	switch {
	case c.node == nodeA && c.method == "POST" && c.path == hProj+"/move/out" && h.state[nodeA] != "active":
		return hJSON(409, map[string]string{"code": "conflict"})
	case c.node == nodeA && c.method == "POST" && c.path == hProj+"/move/resume" && slices.ContainsFunc(slices.Collect(maps.Values(h.ops)), func(o *fakeOp) bool {
		return o.node == nodeA && o.op.State == "running"
	}):
		return hJSON(409, map[string]string{"code": "operation_in_progress"})
	case c.node == nodeB && c.method == "POST" && c.path == hImp+"/give-back" && h.state[nodeB] == "active":
		return hJSON(409, map[string]string{"code": "conflict"})
	case c.node == nodeB && c.method == "GET" && c.path == hProj+"/backups" && h.backupsB != nil:
		return hJSON(200, map[string]any{"sets": h.backupsB})
	case c.method == "GET" && strings.HasPrefix(c.path, "/v1/operations/"):
		h.opReads[c.String()]++
		id, _ := strconv.ParseInt(strings.TrimPrefix(c.path, "/v1/operations/"), 10, 64)
		if o := h.ops[id]; o != nil && o.op.State == "running" && h.opReads[c.String()] > 200 {
			o.op.State, o.op.LastError = "failed", "watchdog"
		}
	}
	return 0, nil, false
}

type hLedger struct{ h *hWorld }

func (l hLedger) Read(ctx context.Context, key string) fleet.Verdict {
	h := l.h
	h.mu.Lock()
	h.reads[key]++
	n := h.reads[key]
	unk := h.unknown != nil && h.unknown(key, n)
	h.ev = append(h.ev, fmt.Sprintf("read %s #%d", key, n))
	if unk {
		h.ev = append(h.ev, fmt.Sprintf("unknown %s #%d", key, n))
	}
	h.mu.Unlock()
	if unk {
		return fleet.Verdict{State: fleet.Unknown, Reason: fleet.ReasonUnreadable}
	}
	return h.l.Read(ctx, key)
}

func (l hLedger) Publish(ctx context.Context, body []byte) (fleet.Outcome, fleet.Verdict, error) {
	h := l.h
	key := "?"
	if o, err := fleet.Decode(body); err == nil {
		key = o.Key
	}
	h.mu.Lock()
	h.pubs++
	fail := h.pubFail[h.pubs]
	h.ev = append(h.ev, "publish "+key)
	h.mu.Unlock()
	out, v, err := h.l.Publish(ctx, body)
	if fail {
		return fleet.Undecided, fleet.Verdict{}, errors.New("the store's answer was lost")
	}
	return out, v, err
}

func (l hLedger) List(ctx context.Context, prefix string) ([]s3x.Object, error) {
	return l.h.l.List(ctx, prefix)
}

func (h *hWorld) spoolEmpty(t *testing.T, name string) {
	t.Helper()
	if ents, _ := os.ReadDir(filepath.Join(h.dir, "spool")); len(ents) != 0 {
		t.Errorf("%s: spool left: %v", name, ents)
	}
}

func (h *hWorld) published() []string {
	h.l.mu.Lock()
	defer h.l.mu.Unlock()
	return slices.Clone(h.l.published)
}

// checkMoved: the move ended as one move does, whatever was cut on the way.
func (h *hWorld) checkMoved(t *testing.T, name string) {
	t.Helper()
	if h.state[nodeB] != "active" || h.l.Read(context.Background(), hRel1).State != fleet.Valid || h.l.Read(context.Background(), hCl2).State != fleet.Valid {
		t.Errorf("%s: not moved: target %s", name, h.state[nodeB])
	}
	if p := h.published(); !slices.Equal(p, []string{hRel1, hCl2}) {
		t.Errorf("%s: published %q", name, p)
	}
	for call, want := range map[string]int{
		nodeA + " POST " + hProj + "/move/out": 1, nodeB + " POST " + hImp + "/promote": 1, nodeB + " POST " + hImp + "/rows": 1,
		nodeA + " POST " + hProj + "/move/resume": 0, nodeA + " POST " + hProj + "/move/take-back": 0, nodeA + " POST " + hProj + "/move/cleanup": 0,
		nodeB + " POST " + hImp + "/wipe": 0, nodeB + " POST " + hImp + "/give-back": 0,
	} {
		if got := h.delivered(call); got != want {
			t.Errorf("%s: %s reached the node %d times, want %d", name, call, got, want)
		}
	}
	ev := h.events()
	if first := slices.Index(ev, "call "+nodeA+" POST "+hProj+"/move/out"); first >= 0 && slices.Contains(ev[first:], "call "+nodeB+" POST "+hImp+"/offer") {
		t.Errorf("%s: an offer after the move-out carried the first one", name)
	}
	h.spoolEmpty(t, name)
}

// resumeToEnd runs resume (start when resume says nothing is under way)
// until the move ends.
func (h *hWorld) resumeToEnd(t *testing.T, name string) bool {
	t.Helper()
	for range 8 {
		_, errOut, code := h.move("resume")
		if code == 0 {
			return true
		}
		if strings.Contains(errOut, "fleet move start") {
			if _, _, code := h.move("start"); code == 0 {
				return true
			}
			continue
		}
		if !strings.Contains(errOut, "the channel was cut") {
			t.Errorf("%s: resume: %s", name, errOut)
			return false
		}
	}
	t.Errorf("%s: the move never ended", name)
	return false
}

// A cut at every call of start — before the node sees it, and after it acted
// with its answer lost — then resume: the source parks once, the offer the
// move-out carries is the last one, the import, the release and the promotion
// each happen once, the source is never resumed, nothing else is published.
func TestMove_CutAtEveryCallThenResume(t *testing.T) {
	ref := newHWorld(t)
	if _, errOut, code := ref.move("start"); code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	calls := ref.n
	for i := range calls {
		for _, after := range []bool{false, true} {
			h := newHWorld(t)
			h.cuts[i], h.after = true, after
			h.move("start")
			name := fmt.Sprintf("cut %d after=%v (%s)", i, after, strings.Join(h.events()[max(0, len(h.events())-2):], " | "))
			if h.resumeToEnd(t, name) {
				h.checkMoved(t, name)
			}
		}
	}
}

// Two cuts, the second in what runs after the first.
func TestMove_TwoCutsThenResume(t *testing.T) {
	ref := newHWorld(t)
	ref.move("start")
	calls := ref.n
	for i := range calls {
		for j := i + 1; j < i+40; j++ {
			h := newHWorld(t)
			h.cuts[i], h.cuts[j] = true, true
			h.move("start")
			name := fmt.Sprintf("cuts %d,%d", i, j)
			if h.resumeToEnd(t, name) {
				h.checkMoved(t, name)
			}
		}
	}
}

// A publication whose answer is lost (written or not): resume finishes the
// move with each object published once.
func TestMove_PublishAnswerLost(t *testing.T) {
	for k := 1; k <= 2; k++ {
		h := newHWorld(t)
		h.pubFail[k] = true
		if _, _, code := h.move("start"); code == 0 && k == 1 {
			t.Errorf("publication %d: a lost answer went unnoticed", k)
		}
		if h.resumeToEnd(t, fmt.Sprint("publication ", k)) {
			h.checkMoved(t, fmt.Sprint("publication ", k))
		}
	}
}

// sweepUnknown answers each ledger read of verb, in turn, as unknown: the
// command stops there — nothing is written to a node or the ledger after it —
// and says so (exit 1, or the project listed as unread).
func sweepUnknown(t *testing.T, name string, prep func(h *hWorld), verb string) {
	ref := newHWorld(t)
	prep(ref)
	mark := len(ref.events())
	ref.move(verb, yesOf(verb)...)
	var reads []string
	for _, e := range ref.events()[mark:] {
		if strings.HasPrefix(e, "read ") {
			reads = append(reads, strings.TrimPrefix(e, "read "))
		}
	}
	if len(reads) == 0 {
		t.Fatalf("%s: %s read nothing", name, verb)
	}
	for _, r := range reads {
		key, num, _ := strings.Cut(r, " #")
		n, _ := strconv.Atoi(num)
		h := newHWorld(t)
		prep(h)
		h.unknown = func(k string, c int) bool { return k == key && c == n }
		out, errOut, code := h.move(verb, yesOf(verb)...)
		ev := h.events()
		at := slices.Index(ev, "unknown "+r)
		if at < 0 {
			t.Errorf("%s: %s: the read %s did not happen", name, verb, r)
			continue
		}
		muts := slices.DeleteFunc(slices.Clone(ev[at:]), func(e string) bool { return !mutating(e) })
		said := code != 0 || strings.Contains(out, `"unread":["`+mvRef+`"]`)
		if len(muts) > 0 || !said {
			t.Errorf("%s: %s with %s unknown: exit %d, then %q; %s %s", name, verb, r, code, muts, strings.TrimSpace(out), strings.TrimSpace(errOut))
		}
	}
}

func TestMove_UnknownAtEveryRead(t *testing.T) {
	none := func(*hWorld) {}
	sweepUnknown(t, "start", none, "start")
	sweepUnknown(t, "resume after the import", func(h *hWorld) {
		h.cutOnce[nodeB+" GET /v1/operations/2"] = true
		h.move("start")
	}, "resume")
	sweepUnknown(t, "resume after the release", func(h *hWorld) {
		h.cutOnce[nodeB+" POST "+hImp+"/promote"] = true
		h.move("start")
	}, "resume")
	sweepUnknown(t, "abort", func(h *hWorld) {
		h.cutOnce[nodeB+" POST "+hImp+"/rows"] = true
		h.move("start")
	}, "abort")
	sweepUnknown(t, "give-back", func(h *hWorld) {
		h.cutOnce[nodeB+" POST "+hImp+"/promote"] = true
		h.move("start")
	}, "give-back")
	sweepUnknown(t, "confirm", func(h *hWorld) { h.move("start") }, "confirm")
}

// Every request the move sends is one fleet-rpc carries: resume, abort,
// give-back and confirm reach the nodes through the channel as built.
func TestMove_EveryCallIsOnTheChannel(t *testing.T) {
	for _, c := range []struct {
		name, cut, verb string
	}{
		{"start", "", "start"},
		{"resume", nodeB + " GET /v1/operations/2", "resume"},
		{"abort", nodeB + " POST " + hImp + "/rows", "abort"},
		{"give-back", nodeB + " POST " + hImp + "/promote", "give-back"},
		{"confirm", "-", "confirm"},
	} {
		h := newHWorld(t)
		h.allow = true
		if c.cut != "" {
			h.cutOnce[c.cut] = true
			h.move("start")
		}
		_, errOut, code := h.move(c.verb, yesOf(c.verb)...)
		var refused []string
		for _, e := range h.events() {
			if strings.HasPrefix(e, "refused ") {
				refused = append(refused, e)
			}
		}
		if code != 0 || len(refused) > 0 {
			t.Errorf("%s: exit %d, refused by fleet-rpc: %q %s", c.name, code, refused, strings.TrimSpace(errOut))
		}
	}
}

// The source's release, as a lying source answers it: nothing is published
// and the target is not told to promote.
func TestMove_LyingRelease(t *testing.T) {
	for _, c := range []struct {
		name string
		tok  func(h *hWorld) moveToken
	}{
		{"another ref", func(h *hWorld) moveToken {
			t := h.token(nodeA, fleet.TypeRelease, otherRef, 1, "", nodeB)
			t.Key = hRel1
			return t
		}},
		{"wrong epoch", func(h *hWorld) moveToken {
			t := h.token(nodeA, fleet.TypeRelease, mvRef, 2, "", nodeB)
			t.Key = hRel1
			return t
		}},
		{"third signer", func(h *hWorld) moveToken { return h.token("node-c", fleet.TypeRelease, mvRef, 1, "", nodeB) }},
		{"names a third node", func(h *hWorld) moveToken { return h.token(nodeA, fleet.TypeRelease, mvRef, 1, "", "node-c") }},
		{"names the source itself", func(h *hWorld) moveToken { return h.token(nodeA, fleet.TypeRelease, mvRef, 1, "", nodeA) }},
		{"a claim at the release's key", func(h *hWorld) moveToken {
			t := h.token(nodeA, fleet.TypeClaim, mvRef, 2, fleet.KindMove, "")
			t.Key = hRel1
			return t
		}},
		{"garbage", func(*hWorld) moveToken { return moveToken{Key: hRel1, Body: []byte("{}")} }},
	} {
		h := newHWorld(t)
		h.lie = func(call hCall) (int, []byte, bool) {
			if call.String() != nodeA+" POST "+hProj+"/move/release" {
				return 0, nil, false
			}
			h.world.mu.Lock()
			h.state[nodeA] = "moved"
			h.world.mu.Unlock()
			return hJSON(200, c.tok(h))
		}
		_, errOut, code := h.move("start")
		if p := h.published(); code == 0 || len(p) != 0 || h.delivered(nodeB+" POST "+hImp+"/promote") != 0 {
			t.Errorf("%s: exit %d, published %q, promoted %d: %s", c.name, code, p, h.delivered(nodeB+" POST "+hImp+"/promote"), strings.TrimSpace(errOut))
		}
		for _, bad := range []string{nodeA + " POST " + hProj + "/move/cleanup", nodeA + " POST " + hProj + "/move/resume", nodeB + " POST " + hImp + "/wipe"} {
			if h.delivered(bad) != 0 {
				t.Errorf("%s: %s", c.name, bad)
			}
		}
	}
}

// The target's pending claim, as a lying target lists it: not published;
// the command ends when the target's promotion does, having published only
// the release.
func TestMove_LyingPendingClaim(t *testing.T) {
	for _, c := range []struct {
		name string
		tok  func(h *hWorld) moveToken
	}{
		{"another ref", func(h *hWorld) moveToken {
			t := h.token(nodeB, fleet.TypeClaim, otherRef, 2, fleet.KindMove, "")
			t.Key = hCl2
			return t
		}},
		{"wrong epoch", func(h *hWorld) moveToken {
			t := h.token(nodeB, fleet.TypeClaim, mvRef, 3, fleet.KindMove, "")
			t.Key = hCl2
			return t
		}},
		{"third signer", func(h *hWorld) moveToken { return h.token("node-c", fleet.TypeClaim, mvRef, 2, fleet.KindMove, "") }},
		{"a release at the claim's key", func(h *hWorld) moveToken {
			t := h.token(nodeB, fleet.TypeRelease, mvRef, 1, "", nodeA)
			t.Key = hCl2
			return t
		}},
	} {
		h := newHWorld(t)
		h.lie = func(call hCall) (int, []byte, bool) {
			if call.String() != nodeB+" GET /v1/fleet/pending" {
				return 0, nil, false
			}
			return hJSON(200, map[string]any{"tokens": []moveToken{c.tok(h)}})
		}
		_, _, code := h.move("start")
		if p := h.published(); code == 0 || !slices.Equal(p, []string{hRel1}) {
			t.Errorf("%s: exit %d, published %q", c.name, code, p)
		}
	}
}

// The target's give-back tokens, as a lying target answers them: none is
// published and the source does not take the project back.
func TestMove_LyingGiveBack(t *testing.T) {
	for _, c := range []struct {
		name string
		toks func(h *hWorld) []moveToken
	}{
		{"claim of another ref", func(h *hWorld) []moveToken {
			cl := h.token(nodeB, fleet.TypeClaim, otherRef, 2, fleet.KindMove, "")
			cl.Key = hCl2
			return []moveToken{cl, h.token(nodeB, fleet.TypeRelease, mvRef, 2, "", nodeA)}
		}},
		{"release names the target itself", func(h *hWorld) []moveToken {
			return []moveToken{h.token(nodeB, fleet.TypeClaim, mvRef, 2, fleet.KindMove, ""), h.token(nodeB, fleet.TypeRelease, mvRef, 2, "", nodeB)}
		}},
		{"release by a third node", func(h *hWorld) []moveToken {
			return []moveToken{h.token(nodeB, fleet.TypeClaim, mvRef, 2, fleet.KindMove, ""), h.token("node-c", fleet.TypeRelease, mvRef, 2, "", nodeA)}
		}},
		{"release of the wrong epoch", func(h *hWorld) []moveToken {
			r := h.token(nodeB, fleet.TypeRelease, mvRef, 3, "", nodeA)
			r.Key = hRel2
			return []moveToken{h.token(nodeB, fleet.TypeClaim, mvRef, 2, fleet.KindMove, ""), r}
		}},
		{"no release", func(h *hWorld) []moveToken {
			return []moveToken{h.token(nodeB, fleet.TypeClaim, mvRef, 2, fleet.KindMove, "")}
		}},
	} {
		h := newHWorld(t)
		h.cutOnce[nodeB+" POST "+hImp+"/promote"] = true
		h.move("start")
		h.lie = func(call hCall) (int, []byte, bool) {
			if call.String() != nodeB+" POST "+hImp+"/give-back" {
				return 0, nil, false
			}
			h.world.mu.Lock()
			h.state[nodeB] = "moved"
			h.world.mu.Unlock()
			return hJSON(200, map[string]any{"tokens": c.toks(h)})
		}
		_, errOut, code := h.move("give-back")
		p := h.published()
		if code == 0 || slices.Contains(p, hRel2) || h.delivered(nodeA+" POST "+hProj+"/move/take-back") != 0 {
			t.Errorf("%s: exit %d, published %q: %s", c.name, code, p, strings.TrimSpace(errOut))
		}
	}
}

// A target that lists another ref's finished import while its own runs: the
// source does not commit its release.
func TestMove_OperationsOfAnotherRef(t *testing.T) {
	h := newHWorld(t)
	h.cutOnce[nodeB+" GET /v1/operations/2"] = true
	h.move("start")
	h.world.mu.Lock()
	h.ops[2].ready = func() bool { return false }
	h.world.mu.Unlock()
	h.lie = func(call hCall) (int, []byte, bool) {
		if call.String() != nodeB+" GET /v1/operations?ref="+mvRef {
			return 0, nil, false
		}
		h.world.mu.Lock()
		list := []map[string]any{}
		for _, o := range h.ops {
			if o.node == nodeB {
				list = append(list, map[string]any{"id": o.op.ID, "ref": mvRef, "kind": o.op.Kind, "state": o.op.State})
			}
		}
		h.world.mu.Unlock()
		list = append(list, map[string]any{"id": 99, "ref": otherRef, "kind": "import", "state": "done", "result": map[string]any{"ready": true}})
		return hJSON(200, map[string]any{"operations": list})
	}
	h.move("resume")
	if n, p := h.delivered(nodeA+" POST "+hProj+"/move/release"), h.published(); n != 0 || len(p) != 0 {
		t.Errorf("the release was committed %d times, published %q, while the target's import runs", n, p)
	}
}

// Abort after a cut at any call of start: before the source commits its
// release, the source ends active and the target is told to wipe after the
// source resumes; after it, abort is refused and the source is not resumed.
// Abort twice is abort once.
func TestMove_AbortAtEveryStep(t *testing.T) {
	ref := newHWorld(t)
	ref.move("start")
	for i := range ref.n {
		h := newHWorld(t)
		h.cuts[i] = true
		h.move("start")
		committed := h.state[nodeA] == "moved"
		pubBefore := len(h.published())
		mark := len(h.events())
		_, errOut, code := h.move("abort")
		ev := h.events()[mark:]
		res := slices.Index(ev, "call "+nodeA+" POST "+hProj+"/move/resume")
		wipe := slices.Index(ev, "call "+nodeB+" POST "+hImp+"/wipe")
		name := fmt.Sprintf("cut %d", i)
		switch {
		case committed:
			if code == 0 || res >= 0 || wipe >= 0 || !strings.Contains(errOut, "release is committed") {
				t.Errorf("%s: abort after the release: %d %q %s", name, code, ev, errOut)
			}
		case h.state[nodeA] == "parked" || h.state[nodeA] == "active":
			if res >= 0 && wipe >= 0 && wipe < res {
				t.Errorf("%s: the target was wiped before the source resumed: %q", name, ev)
			}
			if code == 0 && h.state[nodeA] != "active" {
				t.Errorf("%s: abort ended with the source %s", name, h.state[nodeA])
			}
			if code == 0 {
				if _, errOut, code := h.move("abort"); code != 0 || h.delivered(nodeA+" POST "+hProj+"/move/resume") > 1 {
					t.Errorf("%s: abort again: %d %s", name, code, errOut)
				}
			}
		}
		if p := h.published(); len(p) != pubBefore {
			t.Errorf("%s: abort published %q", name, p[pubBefore:])
		}
	}
}

// The release exists but the coordinator cannot read it; the source says it
// is parked. Abort must not resume the source on a read that did not answer.
func TestMove_AbortReleaseUnreadable(t *testing.T) {
	h := newHWorld(t)
	h.cutOnce[nodeB+" POST "+hImp+"/promote"] = true
	h.move("start")
	h.l.unknown[hRel1] = true
	if _, errOut, code := h.move("abort"); code == 0 || h.delivered(nodeA+" POST "+hProj+"/move/resume") != 0 {
		t.Errorf("moved source, release unreadable: %d %s", code, errOut)
	}
	h.state[nodeA] = "parked"
	if _, errOut, code := h.move("abort"); code == 0 || h.delivered(nodeA+" POST "+hProj+"/move/resume") != 0 {
		t.Errorf("source answers parked, release unreadable: %d %s", code, errOut)
	}
}

// Give-back cut at each of its calls, then run again (and once more after
// it ended): the target's claim and release and the source's claim are each
// published once, the source takes the project back once and ends active.
func TestMove_GiveBackCutAndTwice(t *testing.T) {
	prep := func(h *hWorld) {
		h.cutOnce[nodeB+" POST "+hImp+"/promote"] = true
		h.move("start")
	}
	ref := newHWorld(t)
	prep(ref)
	base := ref.n
	ref.move("give-back")
	want := []string{hRel1, hCl2, hRel2, hCl3}
	for i := base; i < ref.n; i++ {
		for _, after := range []bool{false, true} {
			h := newHWorld(t)
			prep(h)
			h.cuts[i], h.after = true, after
			name := fmt.Sprintf("give-back cut %d after=%v", i, after)
			ok := false
			for range 4 {
				if _, _, code := h.move("give-back"); code == 0 {
					ok = true
					break
				}
			}
			if _, errOut, code := h.move("give-back"); !ok || code != 0 {
				t.Errorf("%s: never ended / again: %d %s", name, code, errOut)
			}
			if p := h.published(); !slices.Equal(p, want) || h.state[nodeA] != "active" || h.delivered(nodeA+" POST "+hProj+"/move/take-back") != 1 ||
				h.delivered(nodeA+" POST "+hProj+"/move/resume") != 0 {
				t.Errorf("%s: published %q, source %s, take-back %d", name, p, h.state[nodeA], h.delivered(nodeA+" POST "+hProj+"/move/take-back"))
			}
		}
	}
}

// Confirm with the target active but no set of its own off-site, or with no
// valid claim of the target: no cleanup on the source. Control: both, cleaned.
func TestMove_ConfirmPreconditions(t *testing.T) {
	cleanup := nodeA + " POST " + hProj + "/move/cleanup"
	h := newHWorld(t)
	h.move("start")
	h.backupsB = []map[string]any{{"label": "s1", "replicated": false}}
	if _, errOut, code := h.move("confirm", "--yes"); code == 0 || h.delivered(cleanup) != 0 {
		t.Errorf("no set off-site: %d %s", code, errOut)
	}
	h.backupsB = []map[string]any{}
	if _, errOut, code := h.move("confirm", "--yes"); code == 0 || h.delivered(cleanup) != 0 {
		t.Errorf("no set: %d %s", code, errOut)
	}
	for name, v := range map[string]fleet.Verdict{
		"claim invalid":         {State: fleet.Invalid, Reason: fleet.ReasonWrongSigner},
		"claim by a third node": {State: fleet.Valid, Obj: &fleet.Object{Type: fleet.TypeClaim, Ref: mvRef, Epoch: 2, Signer: "node-c"}},
		"claim unknown":         {State: fleet.Unknown, Reason: fleet.ReasonUnreadable},
	} {
		h := newHWorld(t)
		h.cutOnce[nodeB+" POST "+hImp+"/promote"] = true
		h.move("start")
		h.state[nodeB] = "active"
		h.l.v[hCl2] = v
		if _, errOut, code := h.move("confirm", "--yes"); code == 0 || h.delivered(cleanup) != 0 {
			t.Errorf("%s: %d %s", name, code, errOut)
		}
	}
	h = newHWorld(t)
	h.move("start")
	if _, errOut, code := h.move("confirm", "--yes"); code != 0 || h.delivered(cleanup) != 1 {
		t.Errorf("control: %d %s", code, errOut)
	}
}

// The plan's refusals on what the nodes and the ledger answer, each alone.
func TestMove_PlanRefusesEachCheck(t *testing.T) {
	for _, c := range []struct {
		name string
		lie  func(h *hWorld, s *nodeSelf, node string)
		set  func(h *hWorld)
	}{
		{"source reaches another node", func(_ *hWorld, s *nodeSelf, n string) {
			if n == nodeA {
				s.Node = "node-c"
			}
		}, nil},
		{"target of another fleet", func(_ *hWorld, s *nodeSelf, n string) {
			if n == nodeB {
				s.Fleet = "f2"
			}
		}, nil},
		{"other image", func(_ *hWorld, s *nodeSelf, n string) {
			if n == nodeB {
				s.Image = "sha256:" + strings.Repeat("cd", 32)
			}
		}, nil},
		{"other arch", func(_ *hWorld, s *nodeSelf, n string) {
			if n == nodeB {
				s.Arch = "arm64"
			}
		}, nil},
		{"older target schema", func(_ *hWorld, s *nodeSelf, n string) {
			if n == nodeB {
				s.Schema = 10
			}
		}, nil},
		{"no free slice", func(_ *hWorld, s *nodeSelf, n string) {
			if n == nodeB {
				s.Admission.FreeSlices = 0
			}
		}, nil},
		{"target lacks realtime", func(_ *hWorld, s *nodeSelf, n string) {
			if n == nodeB {
				s.Services.Realtime = false
			}
		}, func(h *hWorld) { h.pf.Uses.Realtime = true }},
		{"source epoch differs", nil, func(h *hWorld) { h.pf.OwnerEpoch = 2 }},
		{"source not active", nil, func(h *hWorld) { h.pf.State = "parked" }},
		{"no set off-site", nil, func(h *hWorld) { h.pf.Set = "" }},
		{"record over its bound", nil, func(h *hWorld) { h.pf.RecordRows = fleet.MaxRecordRows + 1 }},
		{"no transfer keys", nil, func(h *hWorld) { os.Remove(filepath.Join(h.dir, "nodes", "node-a.transfer.keys")) }},
		{"target lost", nil, func(h *hWorld) { h.l.v[fleet.LostKey(nodeB)] = fleet.Verdict{State: fleet.Valid} }},
		{"source lost unknown", nil, func(h *hWorld) { h.l.unknown[fleet.LostKey(nodeA)] = true }},
		{"target enrolment invalid", nil, func(h *hWorld) { h.l.v[fleet.EnrolKey(nodeB)] = fleet.Verdict{State: fleet.Invalid} }},
		{"other base domain", nil, func(h *hWorld) {
			o := *h.l.v[fleet.EnrolKey(nodeB)].Obj
			o.Domain = "other.test"
			h.l.v[fleet.EnrolKey(nodeB)] = fleet.Verdict{State: fleet.Valid, Obj: &o}
		}},
		{"release present", nil, func(h *hWorld) { h.l.v[hRel1] = fleet.Verdict{State: fleet.Invalid} }},
		{"project deleted", nil, func(h *hWorld) { h.l.v[fleet.ProjectKey(fleet.TypeTomb, mvRef, 1)] = fleet.Verdict{State: fleet.Valid} }},
		{"tombstone unknown", nil, func(h *hWorld) { h.l.unknown[fleet.ProjectKey(fleet.TypeTomb, mvRef, 1)] = true }},
	} {
		h := newHWorld(t)
		if c.set != nil {
			c.set(h)
		}
		if c.lie != nil {
			h.lie = func(call hCall) (int, []byte, bool) {
				if call.method != "GET" || call.path != "/v1/fleet/self" {
					return 0, nil, false
				}
				s := nodeSelf{Node: call.node, Fleet: "f1", Image: "sha256:" + strings.Repeat("ab", 32), Arch: "amd64", Schema: 11}
				s.Services.Realtime, s.Services.Functions, s.Services.Pooler, s.Services.MCP, s.Services.Issuer = true, true, true, true, "iss"
				s.Admission.FreeSlices = 3
				c.lie(h, &s, call.node)
				return hJSON(200, s)
			}
		}
		for _, verb := range []string{"plan", "start"} {
			if _, errOut, code := h.move(verb); code != 1 || h.delivered(nodeA+" POST "+hProj+"/move/out") != 0 || h.delivered(nodeB+" POST "+hImp+"/offer") != 0 {
				t.Errorf("%s: %s: %d %s", c.name, verb, code, errOut)
			}
		}
	}
}

// Two starts of one ref at once: the move-out that runs carries the offer
// the target holds (a later offer wipes an earlier one).
func TestMove_ConcurrentStartsOfOneRef(t *testing.T) {
	h := newHWorld(t)
	var (
		mu       sync.Mutex
		offers   int
		carried  []string
		second   = make(chan struct{})
		firstOut = make(chan struct{})
	)
	h.pre = func(c hCall) (int, []byte, bool) {
		switch c.String() {
		case nodeB + " POST " + hImp + "/offer":
			mu.Lock()
			offers++
			k := offers
			mu.Unlock()
			if k == 1 {
				select {
				case <-second:
				case <-time.After(2 * time.Second):
				}
			} else if k == 2 {
				close(second)
			}
			return hJSON(200, map[string][]byte{"offer": []byte("offer-" + strconv.Itoa(k))})
		case nodeA + " POST " + hProj + "/move/out":
			var b struct{ Offer []byte }
			json.Unmarshal(c.body, &b)
			if string(b.Offer) != "offer-1" {
				select {
				case <-firstOut:
				case <-time.After(2 * time.Second):
				}
			}
		}
		return 0, nil, false
	}
	h.lie = func(c hCall) (int, []byte, bool) {
		if c.String() == nodeA+" POST "+hProj+"/move/out" {
			var b struct{ Offer []byte }
			json.Unmarshal(c.body, &b)
			mu.Lock()
			carried = append(carried, string(b.Offer))
			mu.Unlock()
		}
		return 0, nil, false
	}
	var once sync.Once
	h.post = func(c hCall) {
		if c.String() == nodeA+" POST "+hProj+"/move/out" {
			once.Do(func() { close(firstOut) })
		}
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); h.move("start") }()
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(carried) != 1 || carried[0] != "offer-"+strconv.Itoa(offers) {
		t.Errorf("%d offers made; the move-outs accepted carried %q", offers, carried)
	}
	h.spoolEmpty(t, "concurrent")
}

// transfer, concurrently for two refs through one spool, and for one ref
// from two DIR copies (no lock and no spool shared; two commands of one ref
// in one DIR are kept apart by the per-ref lock, TestLock): every
// file is 0600 while it exists, each target receives its own bytes, nothing
// is left; and on every error path nothing is left.
func TestMove_SpoolShared(t *testing.T) {
	h := newHWorld(t)
	var (
		mu    sync.Mutex
		gets  = map[string][]string{}
		puts  = map[string][]string{}
		inGet = 0
		both  = make(chan struct{})
		n     int
	)
	dir2 := t.TempDir()
	modeOK := func(ref, name string) {
		seen := false
		for _, dir := range []string{h.dir, dir2} {
			st, err := os.Stat(filepath.Join(dir, "spool", ref+"."+name))
			if errors.Is(err, os.ErrNotExist) {
				continue // the other DIR's transfer
			}
			seen = true
			if err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("spool file of %s %s: %v %v", ref, name, st, err)
			}
			if d, err := os.Stat(filepath.Join(dir, "spool")); err != nil || d.Mode().Perm() != 0o700 {
				t.Errorf("spool directory: %v %v", d, err)
			}
		}
		if !seen {
			t.Errorf("no spool file of %s %s while it is carried", ref, name)
		}
	}
	h.lie = func(c hCall) (int, []byte, bool) {
		parts := strings.Split(c.path, "/")
		if len(parts) < 5 {
			return 0, nil, false
		}
		name := parts[len(parts)-1]
		switch {
		case c.method == "GET" && parts[2] == "projects" && parts[4] == "move" && (name == "bundle" || name == "record"):
			ref := parts[3]
			modeOK(ref, name)
			mu.Lock()
			inGet++
			if inGet == 2 {
				close(both)
			}
			n++
			ans := fmt.Sprintf("%s-%s-%d-%s", ref, name, n, strings.Repeat("x", 1000))
			gets[ref+name] = append(gets[ref+name], ans)
			mu.Unlock()
			select {
			case <-both:
			case <-time.After(2 * time.Second):
			}
			return 200, []byte(ans), true
		case c.method == "PUT" && parts[3] == "import":
			ref := parts[4]
			modeOK(ref, name)
			mu.Lock()
			puts[ref+name] = append(puts[ref+name], string(c.body))
			mu.Unlock()
			return 204, nil, true
		}
		return 0, nil, false
	}
	nodes := map[string]nodeFile{nodeA: {Exec: []string{nodeA}}, nodeB: {Exec: []string{nodeB}}}
	dirs := []string{h.dir, h.dir}
	mk := func(i int, ref string) *mover {
		return &mover{c: fleetCall{stderr: io.Discard}, co: &coord{dir: dirs[i]}, ref: ref, from: nodeA, to: nodeB, n: 1, nodes: nodes}
	}
	for _, refs := range [][]string{{mvRef, otherRef}, {mvRef, mvRef}} {
		if refs[0] == refs[1] {
			dirs[1] = dir2
		}
		mu.Lock()
		gets, puts, inGet, both = map[string][]string{}, map[string][]string{}, 0, make(chan struct{})
		mu.Unlock()
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i, ref := range refs {
			wg.Add(1)
			go func() { defer wg.Done(); errs[i] = mk(i, ref).transfer(context.Background()) }()
		}
		wg.Wait()
		if errs[0] != nil || errs[1] != nil {
			t.Errorf("%q: %v", refs, errs)
		}
		mu.Lock()
		for k, g := range gets {
			p := slices.Clone(puts[k])
			slices.Sort(g)
			slices.Sort(p)
			if !slices.Equal(g, p) {
				t.Errorf("%q: %s: got %d bytes in, %d out, differing", refs, k, len(strings.Join(g, "")), len(strings.Join(p, "")))
			}
		}
		mu.Unlock()
		h.spoolEmpty(t, fmt.Sprint(refs))
		if ents, _ := os.ReadDir(filepath.Join(dir2, "spool")); len(ents) != 0 {
			t.Errorf("%q: second DIR's spool left: %v", refs, ents)
		}
	}

	// Error paths, each alone: nothing left in the spool.
	for _, c := range []struct {
		name string
		set  func(h *hWorld)
	}{
		{"bundle read cut", func(h *hWorld) { h.cutOnce[nodeA+" GET "+hProj+"/move/bundle"] = true }},
		{"record read cut", func(h *hWorld) { h.cutOnce[nodeA+" GET "+hProj+"/move/record"] = true }},
		{"bundle write cut", func(h *hWorld) { h.cutOnce[nodeB+" PUT "+hImp+"/bundle"] = true }},
		{"record write lost", func(h *hWorld) { h.cutOnce[nodeB+" PUT "+hImp+"/record"], h.after = true, true }},
		{"bundle over its bound", func(h *hWorld) {
			h.lie = func(c hCall) (int, []byte, bool) {
				if c.String() == nodeA+" GET "+hProj+"/move/bundle" {
					return 200, make([]byte, fleet.MaxBundle+1), true
				}
				return 0, nil, false
			}
		}},
		{"target refuses", func(h *hWorld) {
			h.lie = func(c hCall) (int, []byte, bool) {
				if c.String() == nodeB+" PUT "+hImp+"/record" {
					return 409, []byte(`{"code":"conflict"}`), true
				}
				return 0, nil, false
			}
		}},
	} {
		h := newHWorld(t)
		c.set(h)
		if err := (&mover{c: fleetCall{stderr: io.Discard}, co: &coord{dir: h.dir}, ref: mvRef, from: nodeA, to: nodeB, n: 1, nodes: nodes}).transfer(context.Background()); err == nil {
			t.Errorf("%s: no error", c.name)
		}
		h.spoolEmpty(t, c.name)
	}

	// A link planted at the spool file's name is removed, not followed.
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("keep"), 0o600)
	h2 := newHWorld(t)
	os.MkdirAll(filepath.Join(h2.dir, "spool"), 0o700)
	os.Symlink(victim, filepath.Join(h2.dir, "spool", mvRef+".bundle"))
	if err := (&mover{c: fleetCall{stderr: io.Discard}, co: &coord{dir: h2.dir}, ref: mvRef, from: nodeA, to: nodeB, n: 1, nodes: nodes}).transfer(context.Background()); err != nil {
		t.Error(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Errorf("the planted link was followed: %q", b)
	}
}

// fleet dns list with what cannot be read: an owner, a tombstone, the
// owner's enrolment, the first enrolled node's enrolment. A project is never
// silently left out, and the wildcard is never another node than the first
// enrolled because that one's enrolment did not answer.
func TestDNS_Unreadable(t *testing.T) {
	const rB = "bbbbbbbbbb0000000001" // owned by node-b
	for _, c := range []struct {
		name  string
		set   func(l *fakeLedger)
		want  []string // each in the output
		wantW string
	}{
		{"owner's claim unknown", func(l *fakeLedger) { l.unknown[fleet.ProjectKey(fleet.TypeClaim, rB, 1)] = true }, []string{`"unread":["` + rB + `"]`}, nodeA},
		{"owner's tombstone unknown", func(l *fakeLedger) { l.unknown[fleet.ProjectKey(fleet.TypeTomb, rB, 1)] = true }, []string{`"unread":["` + rB + `"]`}, nodeA},
		{"owner's enrolment unknown", func(l *fakeLedger) { l.unknown[fleet.EnrolKey(nodeB)] = true }, []string{rB}, nodeA},
		{"first node's enrolment unknown", func(l *fakeLedger) { l.unknown[fleet.EnrolKey(nodeA)] = true }, []string{rB}, ""},
	} {
		w := newWorld(t)
		w.l.claim(rB, 1, nodeB)
		c.set(w.l)
		out, errOut, code := runCLI("fleet", "dns", "list", "--dir", w.dir)
		var got struct {
			Wildcard string   `json:"wildcard"`
			Unread   []string `json:"unread"`
		}
		json.Unmarshal([]byte(out), &got)
		if code == 0 {
			t.Errorf("%s: exit 0: %s", c.name, out)
		}
		if code == 1 && out == "" {
			continue // refused outright: nothing listed, nothing wrong said
		}
		for _, s := range c.want {
			if !strings.Contains(out, s) {
				t.Errorf("%s: %s missing: %s %s", c.name, s, out, errOut)
			}
		}
		if c.wantW != "" && got.Wildcard != c.wantW || c.wantW == "" && got.Wildcard == nodeB {
			t.Errorf("%s: wildcard %q: %s", c.name, got.Wildcard, out)
		}
	}
}

// The records a finished move prints, with the first enrolled node's
// enrolment unreadable: the moved project is listed or said unread.
func TestMove_FinishDNSWithFirstEnrolmentUnknown(t *testing.T) {
	h := newHWorld(t)
	h.unknown = func(k string, _ int) bool {
		return k == fleet.EnrolKey(nodeA) && h.l.Read(context.Background(), hCl2).State == fleet.Valid
	}
	out, errOut, code := h.move("start")
	if code == 0 && !strings.Contains(out, mvRef+".sp.test") && !strings.Contains(out, `"unread":["`+mvRef+`"]`) {
		t.Errorf("the moved project is in no record and not unread: %s %s", out, errOut)
	}
}

// yesOf is confirm's --yes (it asks before it removes anything); none for
// any other verb.
func yesOf(verb string) []string {
	if verb == "confirm" {
		return []string{"--yes"}
	}
	return nil
}
