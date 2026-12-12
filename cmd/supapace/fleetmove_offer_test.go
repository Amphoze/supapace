package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
)

// The per-ref lock, the offer's identity and the stop position, and further
// variants of the cut calls and the unanswered reads.

var hRelease = nodeA + " POST " + hProj + "/move/release"

// editOut rewrites the result of the source's move-out as the node records
// it (fields set; a nil value removes the field).
func (h *hWorld) editOut(says map[string]any) {
	h.post = func(c hCall) {
		if c.String() != nodeA+" POST "+hProj+"/move/out" {
			return
		}
		h.world.mu.Lock()
		defer h.world.mu.Unlock()
		for _, o := range h.ops {
			if o.node == nodeA && o.op.Kind == "move-out" {
				r := map[string]any{}
				json.Unmarshal(o.op.Result, &r)
				for k, v := range says {
					if v == nil {
						delete(r, k)
					} else {
						r[k] = v
					}
				}
				o.op.Result, _ = json.Marshal(r)
			}
		}
	}
}

// noRelease: the source was never asked for its release and nothing was published.
func (h *hWorld) noRelease(t *testing.T, name string, code int, errOut string) {
	t.Helper()
	if code == 0 || h.delivered(hRelease) != 0 || len(h.published()) != 0 {
		t.Errorf("%s: exit %d, release asked %d, published %q: %s", name, code, h.delivered(hRelease), h.published(), strings.TrimSpace(errOut))
	}
}

// The one query route takes nothing but one ref; every verb's paths,
// including the give-back that re-runs and finds the target's pending tokens,
// are carried by the channel as built.
func TestQueryRouteAndGiveBackOnChannel(t *testing.T) {
	for _, p := range []string{"/v1/operations?ref=" + mvRef + "&ref=" + otherRef, "/v1/operations?ref=" + mvRef + "#x",
		"/v1/operations?ref=" + mvRef + "/", "/v1/operations/?ref=" + mvRef, "/v1/operations?ref=" + mvRef + "%00",
		"/v1/operations?Ref=" + mvRef, "/v1/operations?ref=" + mvRef + "x", "/v1/operations?ref=./" + mvRef[2:]} {
		if rpcAllow("GET", p) {
			t.Errorf("GET %s allowed", p)
		}
	}
	h := newHWorld(t)
	h.allow = true
	h.cutOnce[nodeB+" POST "+hImp+"/promote"] = true
	h.move("start")
	h.cutOnce[nodeB+" POST "+hImp+"/give-back"], h.after = true, true // recorded, answer lost
	h.move("give-back")
	h.after = false
	if _, errOut, code := h.move("give-back"); code != 0 || h.state[nodeA] != "active" {
		t.Errorf("give-back after a lost answer, on the channel: %d %s %q", code, errOut, h.events())
	}
	for _, e := range h.events() {
		if strings.HasPrefix(e, "refused ") {
			t.Errorf("%s", e)
		}
	}
}

// The target hides its own import and lists one of another ref, or one
// whose ref it leaves out, each finished, ready, naming this attempt's offer
// and the right position: the release is not asked for.
func TestImportOfAnotherOrNoRef(t *testing.T) {
	for _, ref := range []string{otherRef, ""} {
		h := newHWorld(t)
		h.cutOnce[nodeB+" GET /v1/operations/2"] = true
		h.move("start")
		h.world.mu.Lock()
		h.ops[2].ready = func() bool { return false }
		held := h.held[nodeB]
		h.world.mu.Unlock()
		h.lie = func(c hCall) (int, []byte, bool) {
			if c.String() != nodeB+" GET /v1/operations?ref="+mvRef {
				return 0, nil, false
			}
			return hJSON(200, map[string]any{"operations": []map[string]any{{"id": 7, "ref": ref, "kind": "import", "state": "done",
				"result": map[string]any{"ready": true, "offer": held, "lsn": "0/3000060", "timeline": 1, "min_recovery_lsn": "0/3000000", "min_recovery_timeline": 1}}}})
		}
		_, errOut, code := h.move("resume")
		h.noRelease(t, fmt.Sprintf("ref %q", ref), code, errOut)
	}
}

// An owner's enrolment that does not answer, behind the first enrolled,
// lists its project as unread; with --wildcard, the first one's unread
// enrolment makes its own projects unread, never omitted.
func TestDNSUnreadOwnerEnrolment(t *testing.T) {
	const rC, rA = "cccccccccc0000000001", "aaaaaaaaaa0000000009"
	w := newWorld(t)
	w.l.enrol("node-c", time.Unix(300, 0), "192.0.2.30")
	w.l.claim(rC, 1, "node-c")
	w.l.unknown[fleet.EnrolKey("node-c")] = true
	out, _, code := runCLI("fleet", "dns", "list", "--dir", w.dir)
	if code != 1 || !strings.Contains(out, `"unread":["`+rC+`"]`) || !strings.Contains(out, `"wildcard":"node-a"`) {
		t.Errorf("owner's enrolment unread: %d %s", code, out)
	}
	w = newWorld(t)
	w.l.claim(rA, 1, nodeA)
	w.l.unknown[fleet.EnrolKey(nodeA)] = true
	out, _, code = runCLI("fleet", "dns", "list", "--dir", w.dir, "--wildcard", nodeB)
	if code != 1 || !strings.Contains(out, rA) || !strings.Contains(out, mvRef) || strings.Contains(out, rA+".sp.test") {
		t.Errorf("--wildcard with the first enrolment unread: %d %s", code, out)
	}
}

// A valid release at N naming a third node, while the source says it is
// parked or active: abort refuses and the source is not resumed.
func TestAbortOnForeignRelease(t *testing.T) {
	for _, st := range []string{"parked", "active"} {
		h := newHWorld(t)
		h.cutOnce[nodeB+" POST "+hImp+"/rows"] = true
		h.move("start")
		h.state[nodeA] = st
		h.l.v[hRel1] = fleet.Verdict{State: fleet.Valid, Obj: &fleet.Object{Type: fleet.TypeRelease, Ref: mvRef, Epoch: 1, Signer: nodeA, Target: "node-c"}}
		if _, errOut, code := h.move("abort"); code == 0 || h.delivered(nodeA+" POST "+hProj+"/move/resume") != 0 || h.delivered(nodeB+" POST "+hImp+"/wipe") != 0 {
			t.Errorf("source %s: %d %s", st, code, errOut)
		}
	}
}

// Tokens at the right key and of the right ref, with the roles swapped:
// the source's release signed by the target; the target's claim signed by the
// source; the target's give-back release signed by the source. None is published.
func TestSwappedSigners(t *testing.T) {
	h := newHWorld(t)
	h.lie = func(c hCall) (int, []byte, bool) {
		if c.String() != hRelease {
			return 0, nil, false
		}
		h.world.mu.Lock()
		h.state[nodeA] = "moved"
		h.world.mu.Unlock()
		return hJSON(200, h.token(nodeB, fleet.TypeRelease, mvRef, 1, "", nodeB))
	}
	_, errOut, code := h.move("start")
	if p := h.published(); code == 0 || len(p) != 0 {
		t.Errorf("release signed by the target: %d %q %s", code, p, errOut)
	}

	h = newHWorld(t)
	h.lie = func(c hCall) (int, []byte, bool) {
		if c.String() != nodeB+" GET /v1/fleet/pending" {
			return 0, nil, false
		}
		return hJSON(200, map[string]any{"tokens": []moveToken{h.token(nodeA, fleet.TypeClaim, mvRef, 2, fleet.KindMove, "")}})
	}
	h.move("start")
	if p := h.published(); !slices.Equal(p, []string{hRel1}) {
		t.Errorf("claim signed by the source: %q", p)
	}

	h = newHWorld(t)
	h.cutOnce[nodeB+" POST "+hImp+"/promote"] = true
	h.move("start")
	h.lie = func(c hCall) (int, []byte, bool) {
		if c.String() != nodeB+" POST "+hImp+"/give-back" {
			return 0, nil, false
		}
		return hJSON(200, map[string]any{"tokens": []moveToken{h.token(nodeB, fleet.TypeClaim, mvRef, 2, fleet.KindMove, ""),
			h.token(nodeA, fleet.TypeRelease, mvRef, 2, "", nodeA)}})
	}
	h.move("give-back")
	if p := h.published(); slices.Contains(p, hRel2) || h.delivered(nodeA+" POST "+hProj+"/move/take-back") != 0 {
		t.Errorf("give-back release signed by the source: %q", p)
	}
}

// The source's claim at N+2 written, its publication's answer lost; the
// give-back is run again (twice): it ends active, publishing nothing twice.
func TestGiveBackAfterLostClaimAnswer(t *testing.T) {
	h := newHWorld(t)
	h.cutOnce[nodeB+" POST "+hImp+"/promote"] = true
	h.move("start")
	h.pubFail[h.pubs+3] = true // release N, then claim N+1, release N+1, claim N+2
	h.move("give-back")
	for i := range 2 {
		if _, errOut, code := h.move("give-back"); code != 0 || h.state[nodeA] != "active" {
			t.Errorf("run %d: %d %s", i, code, errOut)
		}
	}
	if p := h.published(); !slices.Equal(p, []string{hRel1, hCl2, hRel2, hCl3}) || h.delivered(nodeA+" POST "+hProj+"/move/take-back") != 1 {
		t.Errorf("published %q, take-backs %d", p, h.delivered(nodeA+" POST "+hProj+"/move/take-back"))
	}
}

// The per-ref lock: a held lock refuses any verb of the ref before a node or
// the ledger is asked; another ref is not held; a lock whose holder is gone
// (closed, or a killed process) holds nothing; a link at the lock's name is
// refused; files are 0600 in a 0700 directory.
func TestLock(t *testing.T) {
	w := newWorld(t)
	unlock, err := lockRef(w.dir, mvRef)
	if err != nil {
		t.Fatal(err)
	}
	// What the holder spools is the holder's: a refused command never touches it.
	os.MkdirAll(filepath.Join(w.dir, "spool"), 0o700)
	spooledFile := filepath.Join(w.dir, "spool", mvRef+".bundle")
	os.WriteFile(spooledFile, []byte("the holder's"), 0o600)
	for _, verb := range []string{"plan", "start", "resume", "abort", "give-back", "confirm"} {
		if _, errOut, code := w.move(verb); code != 1 || !strings.Contains(errOut, "another fleet move") || len(w.calls) != 0 {
			t.Errorf("%s while held: %d %s %q", verb, code, errOut, w.calls)
		}
	}
	if b, err := os.ReadFile(spooledFile); err != nil || string(b) != "the holder's" {
		t.Errorf("a refused command touched the holder's spool: %q %v", b, err)
	}
	os.Remove(spooledFile)
	if u2, err := lockRef(w.dir, otherRef); err != nil {
		t.Errorf("another ref is held: %v", err)
	} else {
		u2()
	}
	for p, want := range map[string]os.FileMode{filepath.Join(w.dir, "locks"): 0o700, filepath.Join(w.dir, "locks", mvRef+".lock"): 0o600} {
		if st, err := os.Stat(p); err != nil || st.Mode().Perm() != want {
			t.Errorf("%s: %v %v", p, st, err)
		}
	}
	unlock()
	if _, errOut, code := w.move("plan"); code != 0 {
		t.Errorf("after the holder closed: %d %s", code, errOut)
	}
	// A command that fails releases the lock.
	w.down[nodeB] = true
	w.move("start")
	w.down[nodeB] = false
	if u, err := lockRef(w.dir, mvRef); err != nil {
		t.Errorf("held after a failed command: %v", err)
	} else {
		u()
	}

	// Another process holds it, then is killed.
	lock := filepath.Join(w.dir, "locks", mvRef+".lock")
	if path, err := exec.LookPath("flock"); err == nil {
		cmd := exec.Command(path, "-x", lock, "sleep", "60")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // the holder and its child, killed together
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		held := false
		for range 200 {
			f, _ := os.Open(lock)
			if f != nil && syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
				held = true
			}
			if f != nil {
				f.Close()
			}
			if held {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !held {
			t.Error("the other process never held the lock")
		}
		if _, errOut, code := w.move("plan"); code != 1 || !strings.Contains(errOut, "another fleet move") {
			t.Errorf("held by another process: %d %s", code, errOut)
		}
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		cmd.Wait()
		// The group's other member (sleep) is reaped by init, not by Wait: the
		// lock goes when it is gone.
		for range 500 {
			if syscall.Kill(-cmd.Process.Pid, 0) != nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, errOut, code := w.move("plan"); code != 0 {
			t.Errorf("after the holder was killed: %d %s", code, errOut)
		}
	}

	// A link at the lock's name: refused, the target untouched.
	w = newWorld(t)
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("keep"), 0o644)
	os.MkdirAll(filepath.Join(w.dir, "locks"), 0o700)
	os.Symlink(victim, filepath.Join(w.dir, "locks", mvRef+".lock"))
	if _, _, code := w.move("plan"); code != 1 || len(w.calls) != 0 {
		t.Errorf("a link at the lock: %d %q", code, w.calls)
	}
	if st, _ := os.Stat(victim); st.Mode().Perm() != 0o644 {
		t.Errorf("victim changed: %v", st.Mode())
	}
}

// Two starts of one ref at once: one runs, the other is refused by the lock
// before it offers; one offer is made, and the move ends.
func TestConcurrentStartsLocked(t *testing.T) {
	h := newHWorld(t)
	gate := make(chan struct{})
	var once sync.Once
	h.pre = func(c hCall) (int, []byte, bool) {
		if c.String() == nodeA+" GET /v1/fleet/self" {
			once.Do(func() {
				select {
				case <-gate:
				case <-time.After(2 * time.Second):
				}
			})
		}
		return 0, nil, false
	}
	codes, errs := make([]int, 2), make([]string, 2)
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); _, errs[i], codes[i] = h.move("start") }()
	}
	time.Sleep(50 * time.Millisecond)
	close(gate)
	wg.Wait()
	refusedN := 0
	for i := range 2 {
		if codes[i] != 0 && strings.Contains(errs[i], "another fleet move") {
			refusedN++
		}
	}
	if refusedN != 1 || h.delivered(nodeB+" POST "+hImp+"/offer") != 1 || h.state[nodeB] != "active" {
		t.Errorf("codes %v, offers %d, target %s: %q", codes, h.delivered(nodeB+" POST "+hImp+"/offer"), h.state[nodeB], errs)
	}
}

// A DIR the operator cannot write: refused before anything is asked of a
// node; with locks/ made by an earlier run but no spool/, the source must not
// be parked for a transfer that cannot be spooled.
func TestReadOnlyDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	w := newWorld(t)
	os.Chmod(w.dir, 0o500)
	t.Cleanup(func() { os.Chmod(w.dir, 0o700) })
	if _, _, code := w.move("start"); code != 1 || len(w.calls) != 0 {
		t.Errorf("read-only DIR: %d %q", code, w.calls)
	}
	w2 := newWorld(t)
	os.MkdirAll(filepath.Join(w2.dir, "locks"), 0o700)
	os.Chmod(w2.dir, 0o500)
	t.Cleanup(func() { os.Chmod(w2.dir, 0o700) })
	_, errOut, code := w2.move("start")
	if code == 0 || w2.count(nodeA+" POST "+hProj+"/move/out") != 0 {
		t.Errorf("read-only DIR with locks/: exit %d, source parked %d times: %s", code, w2.count(nodeA+" POST "+hProj+"/move/out"), strings.TrimSpace(errOut))
	}
}

// The offer's identity: the move-out names none, names it in another form,
// names another attempt's; the target's import names another than the
// move-out. Each stops before the release; the first three before the transfer.
func TestOfferIdentity(t *testing.T) {
	other := fleet.HashOf([]byte("another offer")).String()
	for _, c := range []struct {
		name     string
		out      map[string]any
		imp      string
		transfer bool
	}{
		{"move-out names none", map[string]any{"offer": nil}, "", false},
		{"move-out names it in capitals", map[string]any{"offer": "CAPS"}, "", false},
		{"move-out names it as bytes", map[string]any{"offer": []byte("x")}, "", false},
		{"move-out names another attempt's", map[string]any{"offer": other}, "", false},
		{"the import names another", nil, other, true},
		{"the import names none", nil, "-", true},
	} {
		h := newHWorld(t)
		if c.out != nil {
			if c.out["offer"] == "CAPS" {
				h.post = func(hc hCall) {
					if hc.String() == nodeA+" POST "+hProj+"/move/out" {
						h.editOut(map[string]any{"offer": strings.ToUpper(h.held[nodeB])})
						h.post(hc)
					}
				}
			} else {
				h.editOut(c.out)
			}
		}
		switch c.imp {
		case "":
		case "-":
			h.importSays = map[string]any{"offer": nil}
		default:
			h.importOffer = c.imp
		}
		_, errOut, code := h.move("start")
		h.noRelease(t, c.name, code, errOut)
		if put := h.delivered(nodeB + " PUT " + hImp + "/bundle"); !c.transfer && put != 0 {
			t.Errorf("%s: carried to the target", c.name)
		}
		_, errOut, code = h.move("resume")
		h.noRelease(t, c.name+", resume", code, errOut)
	}
}

// The stop position, compared as numbers: each case is the target's or the
// source's result; ok says the release may be asked for.
func TestStopPosition(t *testing.T) {
	for _, c := range []struct {
		name string
		src  map[string]any
		dst  map[string]any
		ok   bool
	}{
		{"control", nil, nil, true},
		{"leading zeros", nil, map[string]any{"min_recovery_lsn": "000/03000000", "lsn": "0/03000060"}, true},
		{"lower case", map[string]any{"lsn": "0/3a000060"}, map[string]any{"min_recovery_lsn": "0/3A000000", "lsn": "0/3A000060"}, true},
		{"target lsn a number", nil, map[string]any{"lsn": 50331744}, false},
		{"target min a number", nil, map[string]any{"min_recovery_lsn": 50331648}, false},
		{"target timeline text", nil, map[string]any{"timeline": "1"}, false},
		{"target min timeline other", nil, map[string]any{"min_recovery_timeline": 2}, false},
		{"target min timeline missing", nil, map[string]any{"min_recovery_timeline": nil}, false},
		{"target lsn missing", nil, map[string]any{"lsn": nil}, false},
		{"target min is L", nil, map[string]any{"min_recovery_lsn": "0/3000060"}, false},
		{"target min below seg0", nil, map[string]any{"min_recovery_lsn": "0/2FFFFFF"}, false},
		{"target min the next segment", nil, map[string]any{"min_recovery_lsn": "0/4000000"}, false},
		{"target min spaced", nil, map[string]any{"min_recovery_lsn": " 0/3000000"}, false},
		{"target min signed", nil, map[string]any{"min_recovery_lsn": "+0/3000000"}, false},
		{"target min 0x", nil, map[string]any{"min_recovery_lsn": "0x0/3000000"}, false},
		{"target min no slash", nil, map[string]any{"min_recovery_lsn": "3000000"}, false},
		{"target min empty parts", nil, map[string]any{"min_recovery_lsn": "/"}, false},
		{"source lsn a number", map[string]any{"lsn": 50331744}, nil, false},
		{"source timeline missing", map[string]any{"timeline": nil}, nil, false},
		{"source lsn missing", map[string]any{"lsn": nil}, nil, false},
		{"high part 64-bit", map[string]any{"lsn": "FFFFFFFF/FF000028"}, map[string]any{"min_recovery_lsn": "FFFFFFFF/FF000000", "lsn": "FFFFFFFF/FF000028"}, true},
		{"high part dropped", map[string]any{"lsn": "FFFFFFFF/FF000028"}, map[string]any{"min_recovery_lsn": "0/FF000000", "lsn": "FFFFFFFF/FF000028"}, false},
		{"high part over 32 bits", map[string]any{"lsn": "1FFFFFFFF/FF000028"}, map[string]any{"min_recovery_lsn": "1FFFFFFFF/FF000000", "lsn": "1FFFFFFFF/FF000028"}, false},
		{"low part over 32 bits", nil, map[string]any{"min_recovery_lsn": "0/103000000"}, false},
		{"L at a segment's start", map[string]any{"lsn": "1/0"}, map[string]any{"min_recovery_lsn": "1/0", "lsn": "1/0"}, true},
		{"L at a segment's start, min one before", map[string]any{"lsn": "1/0"}, map[string]any{"min_recovery_lsn": "0/FF000000", "lsn": "1/0"}, false},
		{"L at a segment's last byte", map[string]any{"lsn": "0/FFFFFF"}, map[string]any{"min_recovery_lsn": "0/0", "lsn": "0/FFFFFF"}, true},
		{"L at a segment's last byte, min the next", map[string]any{"lsn": "0/FFFFFF"}, map[string]any{"min_recovery_lsn": "0/1000000", "lsn": "0/FFFFFF"}, false},
		{"across the 4 GiB line", map[string]any{"lsn": "0/FFFFFFFF"}, map[string]any{"min_recovery_lsn": "0/FF000000", "lsn": "0/FFFFFFFF"}, true},
		{"across the 4 GiB line, carried", map[string]any{"lsn": "0/FFFFFFFF"}, map[string]any{"min_recovery_lsn": "1/0", "lsn": "0/FFFFFFFF"}, false},
		{"target lsn on another timeline", map[string]any{"timeline": 2}, map[string]any{"min_recovery_timeline": 2}, false},
	} {
		h := newHWorld(t)
		if c.src != nil {
			h.editOut(c.src)
		}
		h.importSays = c.dst
		_, errOut, code := h.move("start")
		if c.ok {
			if code != 0 || h.state[nodeB] != "active" {
				t.Errorf("%s: %d %s", c.name, code, errOut)
			}
			continue
		}
		h.noRelease(t, c.name, code, errOut)
		_, errOut, code = h.move("resume")
		h.noRelease(t, c.name+", resume", code, errOut)
	}
}
