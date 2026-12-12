package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/store"
)

// unread is the gate's answer when the ledger did not answer a key.
func unread() fleet.GateResult {
	return fleet.GateResult{State: fleet.GateWait, Cause: "owners/" + mvRef + "/1.release"}
}

// The override covers a ledger that does not answer and nothing else: while
// it answers — the gate passes, or says the project's own claim is not valid
// — it is refused with nothing marked. Control: an unread key.
func TestFleetResume_RefusedWhileTheLedgerAnswers(t *testing.T) {
	ctx := context.Background()
	for name, gate := range map[string]fleet.GateResult{
		"the gate passes":            {State: fleet.GatePass},
		"the own claim is not valid": {State: fleet.GateWait, Cause: "own-claim"},
	} {
		e := newMvEnv(t)
		e.parked()
		e.fl.gate = gate
		if _, err := e.o.FleetResume(ctx, mvRef); !errors.Is(err, adminapi.ErrLedgerAnswers) || len(e.st.calls) != 0 || e.fl.gated != 1 {
			t.Errorf("%s: %v, writes %v, gate read %d times", name, err, e.st.calls, e.fl.gated)
		}
	}
	e := newMvEnv(t)
	e.parked()
	e.fl.gate = unread()
	if res, err := e.o.FleetResume(ctx, mvRef); err != nil || res.Operation != 42 {
		t.Fatalf("with the ledger unread: %+v %v", res, err)
	}
}

// What the override never does: a node that holds its own declaration, a
// fenced project, a project with a release stored, one that is neither
// parked nor a restore at its end, a fence or a foreign claim at the gate.
// Each leaves no mark, no alert and no operation.
func TestFleetResume_Refusals(t *testing.T) {
	ctx := context.Background()
	restoring := func(step string) func(e *mvEnv) {
		return func(e *mvEnv) {
			e.st.project.State = "restoring"
			e.st.opsOf = []store.Operation{{ID: 50, Kind: "restore", State: "pending", Step: step}}
		}
	}
	for name, c := range map[string]struct {
		spoil func(e *mvEnv)
		is    error
	}{
		"the node holds its declaration": {func(e *mvEnv) { e.st.tokens[mvKey("", 0, "lost")] = []byte("lost") }, store.ErrConflict},
		"a fenced project":               {func(e *mvEnv) { e.st.project.State = "fenced" }, store.ErrConflict},
		"a release is stored":            {func(e *mvEnv) { e.st.tokens[mvKey(mvRef, 1, "release")] = []byte("r") }, store.ErrReleased},
		"an active project":              {func(e *mvEnv) { e.st.project.State = "active" }, store.ErrConflict},
		"a moved project":                {func(e *mvEnv) { e.st.project.State = "moved" }, store.ErrConflict},
		"a restore not at its end":       {restoring("T7"), store.ErrConflict},
		"a project outside the ledger":   {func(e *mvEnv) { e.st.project.OwnerEpoch = 0 }, store.ErrConflict},
		"the gate fences":                {func(e *mvEnv) { e.fl.gate = fleet.GateResult{State: fleet.GateFence, Cause: "lost/node-a.lost"} }, store.ErrConflict},
		"the claim is another node's":    {func(e *mvEnv) { e.fl.gate = fleet.GateResult{State: fleet.GateForeign} }, store.ErrConflict},
		"a node in no fleet":             {func(e *mvEnv) { e.fl.member = false }, adminapi.ErrNotInFleet},
	} {
		e := newMvEnv(t)
		e.parked()
		e.fl.gate = unread()
		c.spoil(e)
		if _, err := e.o.FleetResume(ctx, mvRef); !errors.Is(err, c.is) || len(e.st.calls) != 0 {
			t.Errorf("%s: %v, writes %v", name, err, e.st.calls)
		}
	}
}

// A parked project: marked, an alert raised, its resume queued (which ends
// its move-out); the answer names the five keys nobody read. A resume that
// already waits at its gate is the one answered, not a second.
func TestFleetResume_ParkedProject(t *testing.T) {
	ctx := context.Background()
	e := newMvEnv(t)
	e.parked()
	e.fl.gate = unread()
	res, err := e.o.FleetResume(ctx, mvRef)
	if err != nil {
		t.Fatal(err)
	}
	wantCalls := "move-resume " + mvRef + " 1|token " + mvKey(mvRef, 1, "recheck") + "|alert " + mvRef + " fleet-resume-unchecked page"
	wantKeys := "lost/node-a.lost owners/" + mvRef + "/1.claim owners/" + mvRef + "/1.release owners/" + mvRef + "/1.tomb owners/" + mvRef + "/2.claim"
	if res.Operation != 42 || strings.Join(e.st.calls, "|") != wantCalls || strings.Join(res.NotChecked, " ") != wantKeys {
		t.Fatalf("%+v\ncalls %v", res, e.st.calls)
	}
	// Asked again while that resume waits: the same mark, the same operation.
	e.st.calls = nil
	e.st.opsOf = []store.Operation{{ID: 42, Kind: "move-resume", State: "pending", Step: "R1"}, {ID: 40, Kind: "move-out", State: "superseded"}}
	res, err = e.o.FleetResume(ctx, mvRef)
	if err != nil || res.Operation != 42 || strings.Contains(strings.Join(e.st.calls, "|"), "move-resume") {
		t.Fatalf("again: %+v %v, calls %v", res, err, e.st.calls)
	}
}

// A resume the store refuses leaves no mark and no alert: a later resume at
// this epoch must not pass its gate on a word given for an operation that
// never was. Control: TestFleetResume_ParkedProject.
func TestFleetResume_ARefusedSubmitLeavesNoMark(t *testing.T) {
	e := newMvEnv(t)
	e.parked()
	e.fl.gate = unread()
	e.st.submitErr = store.ErrNotParked
	_, err := e.o.FleetResume(context.Background(), mvRef)
	if !errors.Is(err, store.ErrNotParked) || strings.Join(e.st.calls, "|") != "move-resume "+mvRef+" 1" {
		t.Fatalf("%v, writes %v", err, e.st.calls)
	}
	if _, ok := e.st.tokens[mvKey(mvRef, 1, "recheck")]; ok {
		t.Fatal("the mark was stored for a resume that was refused")
	}
}

// A restore waiting at its end: marked, and its own operation is the answer.
func TestFleetResume_RestoreAtItsEnd(t *testing.T) {
	e := newMvEnv(t)
	e.fl.gate = unread()
	e.st.project.State = "restoring"
	e.st.opsOf = []store.Operation{{ID: 50, Kind: "restore", State: "pending", Step: resumeGateStep}}
	res, err := e.o.FleetResume(context.Background(), mvRef)
	if err != nil || res.Operation != 50 || len(res.NotChecked) != 5 ||
		strings.Join(e.st.calls, "|") != "token "+mvKey(mvRef, 1, "recheck")+"|alert "+mvRef+" fleet-resume-unchecked page" {
		t.Fatalf("%+v %v, calls %v", res, err, e.st.calls)
	}
}

// adminSocket serves h on the admin socket of a node rooted in a temporary
// directory, and points the command at that node.
func adminSocket(t *testing.T, h http.Handler) {
	t.Helper()
	root, err := os.MkdirTemp("", "sp-fr-")
	if err != nil {
		t.Fatal(err)
	}
	oldPaths, oldRoot := paths, rootOnly
	paths, rootOnly = nodecfg.Paths{Root: root}, false
	if err := os.MkdirAll(filepath.Dir(paths.AdminSock()), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", paths.AdminSock())
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); os.RemoveAll(root); paths, rootOnly = oldPaths, oldRoot })
}

func runResume(input string, args ...string) (code int, out, errOut string) {
	var o, e strings.Builder
	oldIn, oldOut, oldErr := stdin, stdout, stderr
	stdin, stdout, stderr = strings.NewReader(input), &o, &e
	defer func() { stdin, stdout, stderr = oldIn, oldOut, oldErr }()
	code = run(append([]string{"fleet", "resume"}, args...))
	return code, o.String(), e.String()
}

// The command asks the daemon only with the flag, a ref and the operator's
// typed word; it prints what was not checked, and a refusal with its code.
func TestFleetResume_Command(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	answer := func() (int, string) {
		return 202, `{"operation":42,"not_checked":["lost/node-a.lost","owners/` + mvRef + `/1.release"]}`
	}
	adminSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		asked = append(asked, r.Method+" "+r.URL.Path+" "+string(b))
		status, body := answer()
		mu.Unlock()
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	for name, c := range map[string]struct {
		input string
		args  []string
		code  int
	}{
		"no flag":           {resumeConfirm + "\n", []string{mvRef}, 2},
		"no ref":            {resumeConfirm + "\n", []string{"--ledger-unreadable"}, 2},
		"a malformed ref":   {resumeConfirm + "\n", []string{"nope", "--ledger-unreadable"}, 2},
		"another argument":  {resumeConfirm + "\n", []string{mvRef, "--ledger-unreadable", "--yes"}, 2},
		"not confirmed":     {"yes\n", []string{mvRef, "--ledger-unreadable"}, 1},
		"nothing typed":     {"", []string{mvRef, "--ledger-unreadable"}, 1},
		"confirmed in part": {"not declared\n", []string{mvRef, "--ledger-unreadable"}, 1},
	} {
		if code, out, _ := runResume(c.input, c.args...); code != c.code || out != "" {
			t.Errorf("%s: exit %d, stdout %q", name, code, out)
		}
	}
	if len(asked) != 0 {
		t.Fatalf("the daemon was asked without the flag or the word: %v", asked)
	}
	// Confirmed, in either order of the arguments.
	for _, args := range [][]string{{mvRef, "--ledger-unreadable"}, {"--ledger-unreadable", mvRef}} {
		code, out, errOut := runResume(resumeConfirm+"\n", args...)
		if code != 0 || !strings.Contains(out, "operation 42") || !strings.Contains(out, "lost/node-a.lost") ||
			!strings.Contains(out, "owners/"+mvRef+"/1.release") || !strings.Contains(errOut, "without a read of the fleet's ledger") {
			t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
		}
	}
	if len(asked) != 2 || asked[0] != "POST /v1/fleet/resume/"+mvRef+" {}" {
		t.Fatalf("asked %v", asked)
	}
	// The daemon's refusal: exit 1, its code and message, nothing on stdout.
	mu.Lock()
	answer = func() (int, string) {
		return 409, `{"code":"ledger_answers","message":"the fleet's ledger answers from this node: nothing is overridden"}`
	}
	mu.Unlock()
	code, out, errOut := runResume(resumeConfirm+"\n", mvRef, "--ledger-unreadable")
	if code != 1 || out != "" || !strings.Contains(errOut, "ledger_answers") || !strings.Contains(errOut, "nothing is overridden") {
		t.Fatalf("a refusal: exit %d\n%s\n%s", code, out, errOut)
	}
}

// Without root the command asks nothing.
func TestFleetResume_NeedsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("runs as root")
	}
	adminSocket(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the daemon was asked") }))
	rootOnly = true
	if code, _, errOut := runResume(resumeConfirm+"\n", mvRef, "--ledger-unreadable"); code != 1 || !strings.Contains(errOut, "root") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}
