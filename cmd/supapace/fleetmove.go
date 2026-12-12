package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/s3x"
)

// fleet move: a project goes from the node that owns it (the source, at
// epoch N) to another (--to). The coordinator keeps no state of its own: every
// step is a persisted operation on a node, and every verb derives where the
// move stands from both nodes' project state and operations and from the
// ledger. It publishes only what the move signs: the source's release at N,
// the target's claim at N+1 and, for a give-back, the target's release at N+1
// and the source's claim at N+2.

func init() {
	for verb, f := range map[string]func(context.Context, *mover) error{
		"plan": movePlan, "start": moveStart, "resume": moveResume,
		"abort": moveAbort, "give-back": moveGiveBack, "confirm": moveConfirm,
	} {
		fleetVerbs["fleet move "+verb] = moveVerb(f)
	}
}

// What the operator is told, in the words of the docs.
const (
	sayOffline   = "A project is offline while it moves, for about the time of a restore. `supapace fleet move plan` prints the sizes that time depends on (the backup set, the repository, the disk, the record), and no time estimate."
	sayHistory   = "Points in time before the last full backup preceding the move stay in the previous node's location and cannot be restored from the new node."
	sayDNS       = "You own the DNS zone and give every node the wildcard certificate. After a move or an adoption, change the records `supapace fleet dns list` prints."
	sayStorage   = "Objects are on the node's disk and in no backup. This project uses Storage: it cannot be moved."
	sayFunctions = "Function bundles are on the node's disk and in no backup. After a move or an adoption the project has no functions until you deploy them again; pass `--redeploy-functions` to go on."
	sayIssuers   = "Each node serves the dashboard of its own projects. The two nodes trust other dashboard issuers: the project's members cannot travel; pass `--drop-members` to move it without them."
)

// movePoll is how often a running operation is read again; a variable for the tests.
var movePoll = 5 * time.Second

// maxOwnerWalk bounds the claims read to find a project's owner.
const maxOwnerWalk = 4096

// moveLedger is the ledger as the move uses it: exact reads, the publication
// rule's write, and a listing that only feeds a view.
type moveLedger interface {
	Read(ctx context.Context, key string) fleet.Verdict
	Publish(ctx context.Context, body []byte) (fleet.Outcome, fleet.Verdict, error)
	List(ctx context.Context, prefix string) ([]s3x.Object, error)
}

type coordLedger struct {
	*fleet.Ledger
	cl ledgerClient
}

// List is one entry for each key under prefix that holds an object, with the
// time of its oldest version. It lists versions, as a read does: a key under
// a delete marker is left out of a listing of current objects while its
// object still reads valid.
func (c coordLedger) List(ctx context.Context, prefix string) ([]s3x.Object, error) {
	var out []s3x.Object
	at := map[string]int{}
	km, vm := "", ""
	for range 1000 {
		page, nk, nv, err := c.cl.ListVersions(ctx, prefix, km, vm)
		if err != nil {
			return nil, err
		}
		for _, o := range page {
			if o.DeleteMarker {
				continue
			}
			if i, seen := at[o.Key]; !seen {
				at[o.Key] = len(out)
				out = append(out, o)
			} else if !o.Modified.After(out[i].Modified) {
				out[i] = o
			}
		}
		if nk == "" {
			return out, nil
		}
		km, vm = nk, nv
	}
	return nil, fmt.Errorf("the ledger lists more keys under %s than a view reads", prefix)
}

// openMoveLedger is the ledger under the coordinator's write credential; a seam for the tests.
var openMoveLedger = func(co *coord) (moveLedger, error) {
	l, cl, err := co.ledger()
	if err != nil {
		return nil, err
	}
	return coordLedger{l, cl}, nil
}

var (
	errDeleted = errors.New("the project is deleted")
	errNoClaim = errors.New("the project has no valid claim in the ledger")
	errTaken   = errors.New("the key holds another object")
	// errReadRefused: a node answered a read of the move's keys, and not as
	// the move needs it.
	errReadRefused = errors.New("the move's keys as a node reads them")
)

// spooled are the two files a move carries through the operator's machine,
// each with its bound.
var spooled = []struct {
	name string
	max  int64
}{{"bundle", fleet.MaxBundle}, {"record", fleet.MaxRecord}}

// ownerOf is a project's highest valid claim, its epoch and the claim before
// it (nil at epoch 1). A read the ledger did not answer is an error, never an
// answer.
func ownerOf(ctx context.Context, l moveLedger, ref string) (uint64, *fleet.Object, *fleet.Object, error) {
	var n uint64
	var o, prev *fleet.Object
walk:
	for e := uint64(1); e <= maxOwnerWalk; e++ {
		key := fleet.ProjectKey(fleet.TypeClaim, ref, e)
		switch v := l.Read(ctx, key); v.State {
		case fleet.Valid:
			n, o, prev = e, v.Obj, o
		case fleet.Unknown:
			return 0, nil, nil, fmt.Errorf("%s could not be read (%s): try again", key, v.Reason)
		default:
			break walk
		}
	}
	if o == nil {
		return 0, nil, nil, errNoClaim
	}
	key := fleet.ProjectKey(fleet.TypeTomb, ref, n)
	switch v := l.Read(ctx, key); v.State {
	case fleet.Valid:
		return 0, nil, nil, errDeleted
	case fleet.Unknown:
		return 0, nil, nil, fmt.Errorf("%s could not be read (%s): try again", key, v.Reason)
	}
	return n, o, prev, nil
}

// mover is one move command: the ref, the source at epoch n and the target.
type mover struct {
	c              fleetCall
	co             *coord
	l              moveLedger
	ref, from, to  string
	n              uint64        // the source's epoch
	offer          string        // the offer this command made (its hash), "" when it made none
	prev           *fleet.Object // the claim before the owner's, nil at epoch 1
	arrived        bool          // the target's claim at n+1 is valid
	nodes          map[string]nodeFile
	drop, redeploy bool
	yes            bool // confirm: --yes, the removal asked for without the typed yes
	dir            string
	left           string // what this command has asked of the source so far: "", "asked" (its move-out), "parked" or "released" (its release asked)
}

// say prints the step a move command takes now on stderr.
func (m *mover) say(format string, a ...any) {
	fmt.Fprintf(m.c.stderr, "supapace: %s: "+format+"\n", append([]any{m.c.verb}, a...)...)
}

func moveVerb(f func(context.Context, *mover) error) func(fleetCall) int {
	return func(c fleetCall) int {
		dir, ref, to := c.fs.String("dir", "", ""), c.fs.String("ref", "", ""), c.fs.String("to", "", "")
		drop, redeploy := c.fs.Bool("drop-members", false, ""), c.fs.Bool("redeploy-functions", false, "")
		yes := c.fs.Bool("yes", false, "")
		if code, done := c.parse(); done {
			return code
		}
		switch {
		case *yes && c.verb != "fleet move confirm":
			return c.usage("--yes is confirm's alone")
		case *dir == "" || *ref == "" || *to == "":
			return c.usage("--dir, --ref and --to are required")
		case !rpcRefRE.MatchString(*ref):
			return c.usage("--ref is 20 of a-z and 0-9")
		case !fleet.ValidName(*to):
			return c.usage("--to is a node's name")
		}
		// An interrupt ends the command through its own returns, so that a
		// spooled file is removed; what a killed run left is removed here.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		unlock, err := lockRef(*dir, *ref)
		if err != nil {
			return c.fail(err)
		}
		defer unlock()
		for _, b := range spooled {
			os.Remove(filepath.Join(*dir, "spool", *ref+"."+b.name))
		}
		// The spool must take files before any node is asked anything: a
		// start that failed there would leave the source parked.
		if err := spoolWritable(*dir); err != nil {
			return c.fail(err)
		}
		m, err := newMover(ctx, c, *dir, *ref, *to)
		if err != nil {
			return c.fail(err)
		}
		m.drop, m.redeploy, m.yes, m.dir = *drop, *redeploy, *yes, *dir
		if err := f(ctx, m); err != nil {
			if c.verb == "fleet move start" || c.verb == "fleet move resume" {
				return m.ended(ctx, err)
			}
			return c.fail(err)
		}
		return 0
	}
}

// spoolWritable makes DIR/spool when missing and proves a file can be made there.
func spoolWritable(dir string) error {
	sd := filepath.Join(dir, "spool")
	if err := os.Mkdir(sd, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("the coordinator's directory: %w", err)
	}
	f, err := os.CreateTemp(sd, ".probe-")
	if err != nil {
		return fmt.Errorf("the coordinator's directory: %w", err)
	}
	f.Close()
	return os.Remove(f.Name())
}

// lockRef holds DIR/locks/<ref>.lock for one move command: a second command
// on the ref is refused while the first runs (two starts would each make an
// offer, and the move-out could carry the one the target no longer holds).
// The lock goes with the process, however it ends.
func lockRef(dir, ref string) (func(), error) {
	ld := filepath.Join(dir, "locks")
	// Mkdir, not MkdirAll: a mistyped DIR is refused, not created.
	if err := os.Mkdir(ld, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("the coordinator's directory: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(ld, ref+".lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another fleet move of %s is running from %s: wait for it to end, or interrupt it", ref, dir)
	}
	return func() { f.Close() }, nil
}

// newMover finds the source: the signer of the highest valid claim, or, once
// the target's claim at N+1 is valid, the signer of the claim before it.
func newMover(ctx context.Context, c fleetCall, dir, ref, to string) (*mover, error) {
	co, err := loadCoord(dir)
	if err != nil {
		return nil, err
	}
	nodes, err := co.nodes()
	if err != nil {
		return nil, err
	}
	l, err := openMoveLedger(co)
	if err != nil {
		return nil, err
	}
	n, o, prev, err := ownerOf(ctx, l, ref)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ref, err)
	}
	m := &mover{c: c, co: co, l: l, ref: ref, to: to, n: n, from: o.Signer, prev: prev, nodes: nodes}
	if o.Signer == to {
		if prev == nil {
			return nil, fmt.Errorf("%s is already on %s: it was created there", ref, to)
		}
		m.n, m.from, m.arrived = n-1, prev.Signer, true
	}
	for _, node := range []string{m.from, to} {
		if _, ok := nodes[node]; !ok {
			return nil, fmt.Errorf("node %s has no channel in %s", node, filepath.Join(dir, "nodes"))
		}
	}
	if m.from == to {
		return nil, fmt.Errorf("%s is on %s already", ref, to)
	}
	return m, nil
}

func (m *mover) key(t fleet.Type, e uint64) string { return fleet.ProjectKey(t, m.ref, e) }

func (m *mover) rpc(ctx context.Context, node, method, path string, body, v any) error {
	if v == nil {
		v = &json.RawMessage{}
	}
	for try := 1; ; try++ {
		err := rpc(ctx, m.nodes[node], method, path, body, v)
		if err == nil {
			return nil
		}
		code := nodeCode(err)
		err = fmt.Errorf("%s: %s %s: %w", node, method, path, err)
		// Only these two pass: an unanswered ledger read, an earlier
		// import still being wiped. Nothing was started on a 409.
		if (code == "ledger_unreadable" || code == "import_wiping") && try < moveRetries {
			select {
			case <-ctx.Done():
				return err
			case <-time.After(moveRetryWait):
			}
			continue
		}
		if next := hintFor(err); next != "" {
			return fmt.Errorf("%w: %s", err, next)
		}
		return err
	}
}

// moveRetries and moveRetryWait bound the retries of the two passing refusals
// (variables, for tests).
var moveRetries, moveRetryWait = 10, 6 * time.Second

// nodeOwnState is the hint for a 503 ledger_unreadable: not the ledger, the
// node's own state did not load.
const nodeOwnState = "the node could not read its own fleet state (its store or its fleet identity): look at the node's daemon log"

// hintFor is what to run next after a node's refusal, "" for none.
func hintFor(err error) string {
	code := nodeCode(err)
	if code == "ledger_unreadable" && strings.Contains(err.Error(), "the node answered 503: ") {
		return nodeOwnState
	}
	return nodeNext[code]
}

// nodeNext is what to run next after a node's 409 code.
var nodeNext = map[string]string{
	"ledger_unreadable": "the node could not read the ledger: make the ledger store reachable from it, then run the command again",
	"import_wiping":     "an earlier import of the project is still being wiped there: run the command again once that operation has ended",
	"release_not_valid": "an object at the release's key is not valid: fleet ledger check",
	"claim_not_valid":   "the claim the import rests on is not valid: fleet ledger check, then fleet move abort",
	"not_owner":         "the ledger does not show the source as the owner: fleet ledger check, then fleet move abort and start again",
	// The one refusal a give-back answers: the target signed its claim, so its
	// import is neither wiped nor replaced.
	"claim_signed": "the node has signed its claim of the project and keeps its import: the move ends there (fleet move resume) or the project is given back (fleet move give-back)",
	"conflict":     "the node refused the request as it stands: fleet move plan",
}

// admissionDetail is the message of a node's node_full answer: its shortfall.
func admissionDetail(err error) string {
	_, body, _ := strings.Cut(err.Error(), "the node answered 409: ")
	var a struct {
		Message string `json:"message"`
	}
	json.NewDecoder(strings.NewReader(body)).Decode(&a)
	return cmp.Or(a.Message, err.Error())
}

// nodeCode is the code of a node's 409 answer, "" for any other error.
func nodeCode(err error) string {
	// A 503 is the node's own "try again" (ledger_unreadable while whether it
	// is declared lost could not be read): its code is read as a 409's.
	_, body, ok := strings.Cut(err.Error(), "the node answered 409: ")
	if !ok {
		_, body, ok = strings.Cut(err.Error(), "the node answered 503: ")
	}
	var a struct {
		Code string `json:"code"`
	}
	// The answer's body is the first JSON value; what follows was added here.
	if !ok || json.NewDecoder(strings.NewReader(body)).Decode(&a) != nil {
		return ""
	}
	return a.Code
}

func (m *mover) project() string { return "/v1/projects/" + m.ref }
func (m *mover) imp() string     { return "/v1/fleet/import/" + m.ref }

func notFound(err error) bool {
	return err != nil && strings.Contains(err.Error(), "the node answered 404")
}

// refused: the node answered, and not with a success: nothing was started there.
func refused(err error) bool {
	return err != nil && strings.Contains(err.Error(), "the node answered ")
}

// state is the project's state on node; "" when the node has no such project.
func (m *mover) state(ctx context.Context, node string) (string, error) {
	var p struct {
		State string `json:"state"`
	}
	if err := m.rpc(ctx, node, "GET", m.project(), nil, &p); err != nil {
		if notFound(err) {
			return "", nil
		}
		return "", err
	}
	return p.State, nil
}

type moveOp struct {
	ID        int64           `json:"id"`
	Ref       string          `json:"ref"`
	Kind      string          `json:"kind"`
	State     string          `json:"state"`
	Step      string          `json:"step"`
	LastError string          `json:"last_error"`
	Result    json.RawMessage `json:"result"`
}

func (o *moveOp) open() bool {
	return o != nil && (o.State == "pending" || o.State == "running" || o.State == "waiting_job" || o.State == "aborting")
}

// lastOp is the node's latest operation of kind on the project, nil when none.
func (m *mover) lastOp(ctx context.Context, node, kind string) (*moveOp, error) {
	var a struct {
		Operations []moveOp `json:"operations"`
	}
	if err := m.rpc(ctx, node, "GET", "/v1/operations?ref="+m.ref, nil, &a); err != nil {
		return nil, err
	}
	var last *moveOp
	for i, o := range a.Operations {
		if o.Ref == m.ref && o.Kind == kind && (last == nil || o.ID > last.ID) {
			last = &a.Operations[i]
		}
	}
	return last, nil
}

// submit posts a route that queues an operation and returns its id.
func (m *mover) submit(ctx context.Context, node, path string, body any) (int64, error) {
	var a struct {
		Operation   int64 `json:"operation"`
		OperationID int64 `json:"operation_id"`
	}
	if err := m.rpc(ctx, node, "POST", path, body, &a); err != nil {
		return 0, err
	}
	if id := max(a.Operation, a.OperationID); id > 0 {
		return id, nil
	}
	return 0, fmt.Errorf("%s: POST %s answered no operation", node, path)
}

// wait reads the operation until it is done; tick runs between reads.
func (m *mover) wait(ctx context.Context, node string, id int64, tick func(context.Context) error) (moveOp, error) {
	start, shown := time.Now(), time.Duration(0)
	for {
		var o moveOp
		if err := m.rpc(ctx, node, "GET", "/v1/operations/"+strconv.FormatInt(id, 10), nil, &o); err != nil {
			return o, err
		}
		if t := time.Since(start); t-shown >= progressEvery {
			shown = t
			m.say("%s's operation %d (%s) is %s at step %q (%s so far)", node, o.ID, o.Kind, o.State, o.Step, t.Round(time.Second))
		}
		switch o.State {
		case "done":
			return o, nil
		case "failed", "aborted", "superseded":
			return o, &opEnded{node, o}
		}
		if tick != nil {
			if err := tick(ctx); err != nil {
				return o, err
			}
		}
		select {
		case <-ctx.Done():
			return o, ctx.Err()
		case <-time.After(movePoll):
		}
	}
}

// opEnded is a node's operation that ended without being done.
type opEnded struct {
	node string
	op   moveOp
}

func (e *opEnded) Error() string {
	return fmt.Sprintf("%s: operation %d (%s) ended %s at step %s: %s", e.node, e.op.ID, e.op.Kind, e.op.State, e.op.Step, e.op.LastError)
}

// readBoth has both nodes read the move's keys now: the source's claim at N
// must be valid and its release at N and the claim at N+1 absent, as each
// node reads them. A key either node could not read stops the move.
func (m *mover) readBoth(ctx context.Context) error {
	keys := []string{m.key(fleet.TypeClaim, m.n), m.key(fleet.TypeRelease, m.n), m.key(fleet.TypeClaim, m.n+1)}
	for _, node := range []string{m.from, m.to} {
		var a struct {
			Read []struct{ Key, State, Reason string } `json:"read"`
		}
		if err := m.rpc(ctx, node, "POST", "/v1/fleet/published", map[string]any{"keys": keys}, &a); err != nil {
			return err
		}
		got := map[string]string{}
		for _, r := range a.Read {
			if r.State == "unknown" {
				return fmt.Errorf("%w: %s could not read %s (%s): the move does not go on until both nodes read the ledger", errReadRefused, node, r.Key, r.Reason)
			}
			got[r.Key] = r.State
		}
		for i, k := range keys {
			want := map[bool]string{true: "valid", false: "absent"}[i == 0]
			if got[k] != want {
				return fmt.Errorf("%w: %s reads %s as %q, not %s: the move does not go on", errReadRefused, node, k, got[k], want)
			}
		}
	}
	return nil
}

// publish writes body to the ledger when it is the one object the move
// expects at want (a key of this ref): signed by signer and, a release, naming
// target ("" for a claim). The ledger's publication rule then decides. A key
// that holds another object is errTaken: no later try changes it.
func (m *mover) publish(ctx context.Context, body []byte, want, signer, target string) error {
	o, err := fleet.Decode(body)
	switch {
	case err != nil:
		return fmt.Errorf("the token for %s: %w", want, err)
	case o.Key != want || o.Signer != signer || o.Target != target:
		return fmt.Errorf("the token at %s signed by %s is not this move's: not published", o.Key, o.Signer)
	}
	out, v, err := m.l.Publish(ctx, body)
	switch {
	case err != nil:
		return fmt.Errorf("%s: %w", want, err)
	case out == fleet.Lost:
		return fmt.Errorf("%s was not published: %w, which is %s (%s): run fleet ledger check", want, errTaken, v.State, v.Reason)
	case out != fleet.Won:
		return fmt.Errorf("%s was not published: %s (%s): run the command again", want, out, v.Reason)
	}
	m.hasten(ctx, want)
	return nil
}

// hasten has both nodes read key now; a waiting operation reads it itself anyway.
func (m *mover) hasten(ctx context.Context, keys ...string) {
	for _, node := range []string{m.from, m.to} {
		m.rpc(ctx, node, "POST", "/v1/fleet/published", map[string]any{"keys": keys}, nil)
	}
}

type moveToken struct {
	Key  string `json:"key"`
	Body []byte `json:"body"`
}

// publishPending publishes node's pending claim at want, if it holds one
// that is this move's; every other pending token is left to its own command.
func (m *mover) publishPending(ctx context.Context, node, want string) (bool, error) {
	var p struct {
		Tokens []moveToken `json:"tokens"`
	}
	if err := m.rpc(ctx, node, "GET", "/v1/fleet/pending", nil, &p); err != nil {
		return false, err
	}
	for _, t := range p.Tokens {
		if t.Key != want {
			continue
		}
		err := m.publish(ctx, t.Body, want, node, "")
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, errTaken):
			return false, err
		}
		fmt.Fprintf(m.c.stderr, "supapace: %s: %v\n", m.c.verb, err)
	}
	return false, nil
}

// publishRelease asks the source for its committed release (the same answer
// again) and publishes it.
func (m *mover) publishRelease(ctx context.Context) error {
	var t moveToken
	if err := m.rpc(ctx, m.from, "POST", m.project()+"/move/release", map[string]string{"target": m.to}, &t); err != nil {
		return err
	}
	return m.publish(ctx, t.Body, m.key(fleet.TypeRelease, m.n), m.from, m.to)
}

// waitPublishing waits for an operation that signs the claim at key and waits
// to read it back: between reads, the node's pending claim is published.
func (m *mover) waitPublishing(ctx context.Context, node string, id int64, key string) error {
	done := false
	tick := func(ctx context.Context) (err error) {
		if !done {
			done, err = m.publishPending(ctx, node, key)
		}
		return err
	}
	if _, err := m.wait(ctx, node, id, tick); err != nil {
		return err
	}
	if v := m.l.Read(ctx, key); v.State != fleet.Valid {
		return fmt.Errorf("%s is %s in the ledger after %s's operation %d ended: run the command again", key, v.State, node, id)
	}
	return nil
}

type movePreflight struct {
	State      string `json:"state"`
	OwnerEpoch uint64 `json:"owner_epoch"`
	Refusals   []struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	} `json:"refusals"`
	Uses struct {
		Realtime  bool   `json:"realtime"`
		Pooler    bool   `json:"pooler"`
		MCP       bool   `json:"mcp"`
		Storage   bool   `json:"storage"`
		Functions int    `json:"functions"`
		Issuer    string `json:"issuer"`
	} `json:"uses"`
	Set        string `json:"set"`
	RecordRows int    `json:"record_rows"`
	Need       *struct {
		MemMB int64 `json:"mem_mb"`
		Pids  int64 `json:"pids"`
		Conns int64 `json:"conns"`
	} `json:"need"`
}

type nodeSelf struct {
	Node     string `json:"node"`
	Fleet    string `json:"fleet"`
	Image    string `json:"image"`
	Arch     string `json:"arch"`
	Schema   int    `json:"schema"`
	Services struct {
		Realtime  bool   `json:"realtime"`
		Functions bool   `json:"functions"`
		Pooler    bool   `json:"pooler"`
		MCP       bool   `json:"mcp"`
		Issuer    string `json:"issuer"`
	} `json:"services"`
	Admission struct {
		FreeSlices int `json:"free_slices"`
	} `json:"admission"`
}

type moveBackups struct {
	Sets []struct {
		Label      string `json:"label"`
		Replicated bool   `json:"replicated"`
	} `json:"sets"`
	Quota *struct {
		DiskUsedMB int64 `json:"disk_used_mb"`
		RepoUsedMB int64 `json:"repo_used_mb"`
	} `json:"quota"`
}

// keysTaken is the coordinator's own read of the two keys the move will
// write, the source's release at N and the claim at N+1: an error for each
// that is not absent.
func (m *mover) keysTaken(ctx context.Context) (bad []error) {
	for _, k := range []string{m.key(fleet.TypeRelease, m.n), m.key(fleet.TypeClaim, m.n+1)} {
		switch v := m.l.Read(ctx, k); v.State {
		case fleet.Absent:
		case fleet.Unknown:
			bad = append(bad, fmt.Errorf("%s could not be read (%s)", k, v.Reason))
		default:
			bad = append(bad, fmt.Errorf("%s holds an object that is %s: run fleet ledger check", k, v.State))
		}
	}
	return bad
}

// offerOf is the identity of the offer an operation carries, as its result
// names it: the SHA-256 of the offer's bytes; "" when it names none.
func offerOf(o *moveOp) string {
	var r struct {
		Offer string `json:"offer"`
	}
	if o == nil || json.Unmarshal(o.Result, &r) != nil || !hexRE64.MatchString(r.Offer) {
		return ""
	}
	return r.Offer
}

var hexRE64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// outOffer is the offer the source's finished move-out carried: this
// attempt's identity. When this command made the offer, it must be that one.
func (m *mover) outOffer(ctx context.Context) (string, error) {
	id, _, err := m.outDone(ctx)
	return id, err
}

// outDone is outOffer with the finished move-out itself.
func (m *mover) outDone(ctx context.Context) (string, *moveOp, error) {
	out, err := m.lastOp(ctx, m.from, "move-out")
	if err != nil {
		return "", nil, err
	}
	id := offerOf(out)
	switch {
	case out == nil || out.State != "done":
		return "", nil, fmt.Errorf("%s has no finished move-out of %s: fleet move abort", m.from, m.ref)
	case id == "":
		return "", nil, fmt.Errorf("%s's move-out of %s names no offer: fleet move abort", m.from, m.ref)
	case m.offer != "" && id != m.offer:
		return "", nil, fmt.Errorf("%s's move-out of %s carries another offer than this command made: another start ran; fleet move abort", m.from, m.ref)
	}
	return id, out, nil
}

// imported: the target's latest import of the ref ended ready for the offer
// the source's move-out carried, held where the source stopped. An import
// that ended short, or one of another attempt (another offer), is not this
// move's. The position: the target's minimum recovery location must be the
// start of the segment holding the source's shutdown checkpoint L (seg0(L)),
// on the source's timeline, and the target must report the source's lsn and
// timeline. A missing or differing value stops before the release.
func (m *mover) imported(ctx context.Context) error {
	want, out, err := m.outDone(ctx)
	if err != nil {
		return err
	}
	imp, err := m.lastOp(ctx, m.to, "import")
	if err != nil {
		return err
	}
	var r struct {
		Ready bool `json:"ready"`
	}
	if imp == nil || imp.State != "done" || json.Unmarshal(imp.Result, &r) != nil || !r.Ready || offerOf(imp) != want {
		return fmt.Errorf("%s has no import of %s ready for this move's offer: fleet move resume, or abort", m.to, m.ref)
	}
	return m.heldAt(out, imp)
}

// position is where a node reports a move stopped or was held.
type position struct {
	LSN         *string `json:"lsn"`
	Timeline    *int    `json:"timeline"`
	MinRecovery *string `json:"min_recovery_lsn"`
	MinTimeline *int    `json:"min_recovery_timeline"`
}

// heldAt compares the target's held position with the source's stop.
func (m *mover) heldAt(out, imp *moveOp) error {
	var src, dst position
	stop := func(format string, a ...any) error {
		return fmt.Errorf("%s's import of %s is not held where %s stopped: %s; never released: fleet move abort", m.to, m.ref, m.from, fmt.Sprintf(format, a...))
	}
	if err := json.Unmarshal(imp.Result, &dst); err != nil {
		return stop("the target's position could not be read (%v)", err)
	}
	err := json.Unmarshal(out.Result, &src)
	l, ok := lsnOf(src.LSN)
	if err != nil || !ok || src.Timeline == nil {
		return fmt.Errorf("%s's move-out of %s names no stop position (lsn and timeline): fleet move abort", m.from, m.ref)
	}
	seg0 := l &^ (1<<24 - 1)
	for _, c := range []struct {
		name string
		got  *string
		want uint64
	}{{"min_recovery_lsn", dst.MinRecovery, seg0}, {"lsn", dst.LSN, l}} {
		g, ok := lsnOf(c.got)
		switch {
		case c.got == nil:
			return stop("the target names no %s (want %s)", c.name, lsnText(c.want))
		case !ok:
			return stop("the target's %s %q is not a position (want %s)", c.name, *c.got, lsnText(c.want))
		case g != c.want:
			return stop("the target's %s is %s, want %s", c.name, lsnText(g), lsnText(c.want))
		}
	}
	for _, c := range []struct {
		name string
		got  *int
	}{{"min_recovery_timeline", dst.MinTimeline}, {"timeline", dst.Timeline}} {
		switch {
		case c.got == nil:
			return stop("the target names no %s (want %d)", c.name, *src.Timeline)
		case *c.got != *src.Timeline:
			return stop("the target's %s is %d, want %d", c.name, *c.got, *src.Timeline)
		}
	}
	return nil
}

// lsnOf reads a position X/Y (hex) as a number.
func lsnOf(s *string) (uint64, bool) {
	if s == nil {
		return 0, false
	}
	hi, lo, ok := strings.Cut(*s, "/")
	h, err1 := strconv.ParseUint(hi, 16, 32)
	l, err2 := strconv.ParseUint(lo, 16, 32)
	return h<<32 | l, ok && err1 == nil && err2 == nil
}

func lsnText(v uint64) string { return fmt.Sprintf("%X/%X", v>>32, uint32(v)) }

func (m *mover) transferKeys() string {
	return filepath.Join(m.co.dir, "nodes", m.from+".transfer.keys")
}

// check is the move's first step, which changes nothing: every refusal found,
// joined, or the plan's report.
func (m *mover) check(ctx context.Context) (map[string]any, error) {
	if err := m.there(); err != nil {
		return nil, err
	}
	bad := m.keysTaken(ctx)
	refuse := func(format string, a ...any) { bad = append(bad, fmt.Errorf(format, a...)) }
	enrol := map[string]*fleet.Object{}
	for _, node := range []string{m.from, m.to} {
		if v := m.l.Read(ctx, fleet.EnrolKey(node)); v.State == fleet.Valid {
			enrol[node] = v.Obj
		} else {
			refuse("%s's enrolment is %s", node, v.State)
		}
		switch v := m.l.Read(ctx, fleet.LostKey(node)); v.State {
		case fleet.Valid:
			refuse("%s is declared lost", node)
		case fleet.Unknown:
			refuse("whether %s is declared lost could not be read (%s)", node, v.Reason)
		}
	}
	if a, b := enrol[m.from], enrol[m.to]; a != nil && b != nil && a.Domain != b.Domain {
		refuse("%s's base domain is %s, %s's is %s", m.from, a.Domain, m.to, b.Domain)
	}
	var sa, sb nodeSelf
	if err := m.rpc(ctx, m.from, "GET", "/v1/fleet/self", nil, &sa); err != nil {
		return nil, err
	}
	if err := m.rpc(ctx, m.to, "GET", "/v1/fleet/self", nil, &sb); err != nil {
		return nil, err
	}
	for _, s := range []struct {
		self *nodeSelf
		name string
	}{{&sa, m.from}, {&sb, m.to}} {
		if s.self.Node != s.name || s.self.Fleet != m.co.f.Fleet {
			refuse("the channel of %s reaches %q of fleet %q", s.name, s.self.Node, s.self.Fleet)
		}
	}
	switch {
	case sa.Image != sb.Image:
		refuse("%s runs image %s, %s runs %s: the same image on both", m.from, sa.Image, m.to, sb.Image)
	case sa.Arch != sb.Arch:
		refuse("%s is %s, %s is %s", m.from, sa.Arch, m.to, sb.Arch)
	case sb.Schema < sa.Schema:
		refuse("%s's store schema %d is older than %s's %d: upgrade %s first", m.to, sb.Schema, m.from, sa.Schema, m.to)
	}
	if sb.Admission.FreeSlices < 1 {
		refuse("%s has no free slice", m.to)
	}
	var pf movePreflight
	if err := m.rpc(ctx, m.from, "GET", m.project()+"/move/preflight", nil, &pf); err != nil {
		return nil, err
	}
	if m.n+2 > fleet.MaxClaimEpoch {
		refuse("%s's owner epoch is %d: the ownership-change ceiling is reached (a move starts at epoch %d at most: giving it back claims epoch N+2, and a claim is reached at epoch %d at most)",
			m.ref, m.n, fleet.MaxClaimEpoch-2, fleet.MaxClaimEpoch)
	}
	if pf.State != "active" || pf.OwnerEpoch != m.n {
		refuse("%s is %s at epoch %d on %s; the ledger's epoch is %d", m.ref, pf.State, pf.OwnerEpoch, m.from, m.n)
	}
	for _, r := range pf.Refusals {
		refuse("%s: %s: %s", m.from, r.Code, r.Detail)
	}
	u, svc := pf.Uses, sb.Services
	if u.Storage {
		refuse("%s", sayStorage)
	}
	if u.Functions > 0 && !m.redeploy {
		refuse("%s", sayFunctions)
	}
	for _, s := range []struct {
		uses, offered bool
		what          string
	}{{u.Realtime, svc.Realtime, "Realtime"}, {u.Functions > 0, svc.Functions, "functions"}, {u.Pooler, svc.Pooler, "the pooler"}, {u.MCP, svc.MCP, "MCP"}} {
		if s.uses && !s.offered {
			refuse("the project uses %s, which %s does not offer", s.what, m.to)
		}
	}
	if u.Issuer != "" && u.Issuer != svc.Issuer && !m.drop {
		refuse("%s", sayIssuers)
	}
	// The target's admission, by the rule its import applies, before the
	// source stops serving; the import asks again (capacity may change).
	if pf.Need == nil {
		refuse("%s names no admission figures of %s", m.from, m.ref)
	} else if err := m.rpc(ctx, m.to, "POST", m.imp()+"/admission", pf.Need, nil); err != nil && nodeCode(err) == "node_full" {
		refuse("%s cannot admit %s: %s", m.to, m.ref, admissionDetail(err))
	} else if err != nil {
		// Unasked is not admitted; the refusals found so far stay with it
		// (a target of another image answers no such route).
		refuse("whether %s admits %s could not be asked: %v", m.to, m.ref, err)
	}
	if pf.Set == "" {
		refuse("%s has no backup set completely off-site in %s's location: wait for one", m.ref, m.from)
	}
	if pf.RecordRows > fleet.MaxRecordRows {
		refuse("the project's record has %d rows, over the bound of %d", pf.RecordRows, fleet.MaxRecordRows)
	}
	if _, err := readKeysFile(m.transferKeys()); err != nil {
		refuse("%s: write the read-only credential of %s's projects location there (%v)", m.transferKeys(), m.from, err)
	}
	var bk moveBackups
	if err := m.rpc(ctx, m.from, "GET", m.project()+"/backups", nil, &bk); err != nil {
		return nil, err
	}
	est := map[string]any{"set": pf.Set, "record_rows": pf.RecordRows, "time": nil}
	if bk.Quota != nil {
		est["repo_used_mb"], est["disk_used_mb"] = bk.Quota.RepoUsedMB, bk.Quota.DiskUsedMB
	}
	notes := []string{sayOffline, sayHistory, sayDNS}
	if u.Functions > 0 {
		notes = append(notes, sayFunctions)
	}
	return map[string]any{"ref": m.ref, "from": m.from, "to": m.to, "epoch": m.n, "estimate": est, "notes": notes}, errors.Join(bad...)
}

// there refuses a move to the node whose claim is the ledger's owner.
func (m *mover) there() error {
	if m.arrived {
		return fmt.Errorf("%s is already on %s: its claim at epoch %d is the ledger's owner (a move to it that has not ended: fleet move resume)", m.ref, m.to, m.n+1)
	}
	return nil
}

func movePlan(ctx context.Context, m *mover) error {
	rep, err := m.check(ctx)
	if err != nil {
		return err
	}
	m.c.json(rep)
	return nil
}

// moveStart runs the move from its first step: the checks, the target's
// offer, both nodes' ledger read, then the source's move-out and on.
func moveStart(ctx context.Context, m *mover) error {
	if err := m.there(); err != nil {
		return err
	}
	m.say("checking whether %s can move from %s to %s", m.ref, m.from, m.to)
	if _, err := m.check(ctx); err != nil {
		return err
	}
	var id adminapi.FleetIdentity
	if err := m.rpc(ctx, m.from, "GET", "/v1/fleet/identity", nil, &id); err != nil {
		return err
	}
	keys, err := readKeysFile(m.transferKeys())
	if err != nil {
		return err
	}
	var off struct {
		Offer []byte `json:"offer"`
	}
	body := map[string]any{"epoch": m.n + 1, "source": m.from, "location": id.Location,
		"transfer": map[string]string{"access_key": keys.Access, "secret_key": keys.Secret}}
	if err := m.rpc(ctx, m.to, "POST", m.imp()+"/offer", body, &off); err != nil {
		return err
	}
	m.offer = fleet.HashOf(off.Offer).String()
	err = m.readBoth(ctx)
	var op int64
	if err == nil {
		m.left = "asked" // an unread answer may still have parked it
		op, err = m.submit(ctx, m.from, m.project()+"/move/out", map[string]any{"target": m.to, "offer": off.Offer})
	}
	if errors.Is(err, errReadRefused) || refused(err) {
		// A node answered that the move may not start: the offer and what it
		// sealed are discarded. Unanswered, the source may have taken it
		// (fleet move resume or abort), and the target's own time limit ends
		// an offer nothing used.
		m.rpc(ctx, m.to, "POST", m.imp()+"/wipe", struct{}{}, nil)
	}
	if err != nil {
		return err
	}
	return m.drive(ctx, phOut, op)
}

type movePhase int

const (
	phOut            movePhase = iota // the source's move-out is running
	phTransfer                        // bundle and record to the target, then its import
	phRows                            // the target's import is running
	phRelease                         // both nodes read the ledger, then the source commits its release
	phPublishRelease                  // the source's release is committed: publish it
	phPromote                         // the target promotes; its claim is published
	phDone
)

// drive runs the move forward from ph; op is the running operation of ph, 0 when none.
func (m *mover) drive(ctx context.Context, ph movePhase, op int64) error {
	var err error
	if ph < phPublishRelease {
		m.left = "parked"
	} else {
		m.left = "released"
	}
	if ph == phOut {
		m.say("%s parks %s (offline from here) and stops it at a position", m.from, m.ref)
		if _, err := m.wait(ctx, m.from, op, nil); err != nil {
			return err
		}
		if _, err := m.outOffer(ctx); err != nil {
			return err
		}
		ph = phTransfer
	}
	if ph == phTransfer {
		m.say("carrying the bundle and the record from %s to %s", m.from, m.to)
		if err := m.transfer(ctx); err != nil {
			return err
		}
		if op, err = m.submit(ctx, m.to, m.imp()+"/rows", map[string]bool{"drop_members": m.drop, "redeploy_functions": m.redeploy}); err != nil {
			return err
		}
		ph = phRows
	}
	if ph == phRows {
		m.say("%s imports %s (fetch and restore of its backup set)", m.to, m.ref)
		if _, err := m.wait(ctx, m.to, op, nil); err != nil {
			return err
		}
		ph = phRelease
	}
	if ph == phRelease {
		m.say("checking both nodes before %s releases %s", m.from, m.ref)
		// The last checks before the step no verb undoes: the import is this
		// move's and ready, the coordinator reads the move's keys absent, and
		// so does each node.
		if err := m.imported(ctx); err != nil {
			return err
		}
		if bad := m.keysTaken(ctx); bad != nil {
			return fmt.Errorf("%w: the release is not asked for; fleet move resume once it is absent, or abort", errors.Join(bad...))
		}
		if err := m.readBoth(ctx); err != nil {
			return err
		}
		ph = phPublishRelease
	}
	if ph == phPublishRelease {
		m.say("publishing %s's release of %s", m.from, m.ref)
		m.left = "released"
		if err := m.publishRelease(ctx); err != nil {
			return err
		}
		ph, op = phPromote, 0
	}
	if ph == phPromote {
		m.say("%s starts %s and signs its claim", m.to, m.ref)
		if op == 0 {
			if op, err = m.submit(ctx, m.to, m.imp()+"/promote", map[string]string{"authority": "release"}); err != nil {
				return err
			}
		}
		if err := m.waitPublishing(ctx, m.to, op, m.key(fleet.TypeClaim, m.n+1)); err != nil {
			// The promotion came to sign its claim after a wipe of the import
			// was queued: the wipe goes on, and no promotion follows it.
			if e := (*opEnded)(nil); errors.As(err, &e) && strings.HasPrefix(e.op.LastError, "conflict:") {
				return fmt.Errorf("%w: the move is aborted on %s, whose import is being wiped: running this again does not help (after a committed release: fleet move give-back)", err, m.to)
			}
			return err
		}
	}
	return m.finish(ctx)
}

// finish reports the project active on the target and the records to change.
func (m *mover) finish(ctx context.Context) error {
	if s, err := m.state(ctx, m.to); err != nil {
		return err
	} else if s != "active" {
		return fmt.Errorf("%s is %s on %s: fleet move resume", m.ref, s, m.to)
	}
	wild, rows, unread, err := dnsRows(ctx, m.l, "", m.ref)
	if err != nil {
		return err
	}
	m.c.json(map[string]any{"ref": m.ref, "from": m.from, "to": m.to, "epoch": m.n + 1, "state": "active",
		"wildcard": wild, "dns": rows, "unread": unread})
	if len(rows) > 0 {
		fmt.Fprintf(m.c.stderr, "supapace: %s: change the records in \"dns\", then run supapace fleet move confirm\n", m.c.verb)
	} else {
		fmt.Fprintf(m.c.stderr, "supapace: %s: no DNS record to change: run supapace fleet move confirm\n", m.c.verb)
	}
	return nil
}

// transfer carries the bundle, then the record, from the source to the
// target through a spool file of the operator's (0600), removed after.
func (m *mover) transfer(ctx context.Context) error {
	dir := filepath.Join(m.co.dir, "spool")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, b := range spooled {
		path := filepath.Join(dir, m.ref+"."+b.name)
		if err := func() error {
			os.Remove(path)
			f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			defer os.Remove(path)
			defer f.Close()
			if err := rpcGetBlob(ctx, m.nodes[m.from], m.project()+"/move/"+b.name, f, b.max); err != nil {
				return fmt.Errorf("%s: the %s: %w", m.from, b.name, err)
			}
			size, err := f.Seek(0, io.SeekCurrent)
			if err != nil {
				return err
			}
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			if err := rpcPutBlob(ctx, m.nodes[m.to], m.imp()+"/"+b.name, f, size); err != nil {
				return fmt.Errorf("%s: the %s: %w", m.to, b.name, err)
			}
			return nil
		}(); err != nil {
			return err
		}
	}
	return nil
}

// derive is where the move stands, from the ledger and both nodes.
func (m *mover) derive(ctx context.Context) (movePhase, int64, error) {
	rel := m.l.Read(ctx, m.key(fleet.TypeRelease, m.n))
	switch {
	case m.arrived:
		return m.promotePhase(ctx)
	case rel.State == fleet.Valid && rel.Obj.Target == m.to:
		return m.promotePhase(ctx)
	case rel.State != fleet.Absent:
		return 0, 0, fmt.Errorf("%s is %s (%s): not this move's", m.key(fleet.TypeRelease, m.n), rel.State, rel.Reason)
	}
	as, err := m.state(ctx, m.from)
	if err != nil {
		return 0, 0, err
	}
	switch as {
	case "moved":
		return phPublishRelease, 0, nil
	case "parked", "active":
	default:
		return 0, 0, fmt.Errorf("%s is %q on %s", m.ref, as, m.from)
	}
	out, err := m.lastOp(ctx, m.from, "move-out")
	switch {
	case err != nil:
		return 0, 0, err
	case out.open():
		return phOut, out.ID, nil
	case as == "active" || out == nil:
		return 0, 0, fmt.Errorf("no move of %s is under way on %s: fleet move start", m.ref, m.from)
	case out.State != "done":
		return 0, 0, fmt.Errorf("%s's move-out ended %s at step %s (%s): fleet move abort", m.from, out.State, out.Step, out.LastError)
	}
	want, err := m.outOffer(ctx)
	if err != nil {
		return 0, 0, err
	}
	if bs, err := m.state(ctx, m.to); err != nil || bs != "importing" {
		return phTransfer, 0, err
	}
	// This attempt's import is the one that names the move-out's offer (an
	// offer wipes any earlier import of the ref, so a running one is this
	// attempt's; imported checks its offer when it ends).
	imp, err := m.lastOp(ctx, m.to, "import")
	switch {
	case err != nil:
		return 0, 0, err
	case imp.open():
		return phRows, imp.ID, nil
	case imp == nil || offerOf(imp) != want:
		return phTransfer, 0, nil
	case imp.State == "done":
		return phRelease, 0, nil
	}
	return 0, 0, fmt.Errorf("%s's import ended %s at step %s (%s): fleet move abort", m.to, imp.State, imp.Step, imp.LastError)
}

// promotePhase resumes the target's promotion: its open operation, or a new
// one. The target's "active" is the end only when its last promotion is done.
func (m *mover) promotePhase(ctx context.Context) (movePhase, int64, error) {
	bs, err := m.state(ctx, m.to)
	if err != nil {
		return 0, 0, err
	}
	p, err := m.lastOp(ctx, m.to, "import-promote")
	switch {
	case err != nil:
		return 0, 0, err
	case bs == "active" && p != nil && p.State == "done":
		return phDone, 0, nil
	case bs != "importing" && bs != "active":
		return 0, 0, fmt.Errorf("%s is %q on %s: not an import to promote", m.ref, bs, m.to)
	case p.open():
		return phPromote, p.ID, nil
	}
	return phPromote, 0, nil
}

func moveResume(ctx context.Context, m *mover) error {
	ph, op, err := m.derive(ctx)
	if err != nil {
		return err
	}
	if ph == phDone {
		return m.finish(ctx)
	}
	return m.drive(ctx, ph, op)
}

// moveAbort, before the source commits a release: the source resumes first,
// whatever the target answers, then the target is told to wipe its import.
func moveAbort(ctx context.Context, m *mover) error {
	after := fmt.Errorf("%s's release is committed: the move goes forward (fleet move resume) or back (fleet move give-back)", m.ref)
	if m.arrived {
		return after
	}
	// An object at the release's key that is not valid decides nothing (the
	// source's own row and gate do); a read that did not answer stops here.
	rel := m.key(fleet.TypeRelease, m.n)
	switch v := m.l.Read(ctx, rel); v.State {
	case fleet.Valid:
		return after
	case fleet.Unknown:
		return fmt.Errorf("%s could not be read (%s): try again; if the ledger stays unreadable, on %s as root: supapaced fleet resume %s --ledger-unreadable",
			rel, v.Reason, m.from, m.ref)
	case fleet.Invalid:
		fmt.Fprintf(m.c.stderr, "supapace: %s: %s holds an object that is invalid (%s): run fleet ledger check\n", m.c.verb, rel, v.Reason)
	}
	as, err := m.state(ctx, m.from)
	if err != nil {
		return err
	}
	var op int64
	switch as {
	case "moved":
		return after
	case "parked":
		if last, err := m.lastOp(ctx, m.from, "move-resume"); err != nil {
			return err
		} else if last.open() {
			op = last.ID
		} else if op, err = m.submit(ctx, m.from, m.project()+"/move/resume", struct{}{}); err != nil {
			return err
		}
	case "active":
		if out, err := m.lastOp(ctx, m.from, "move-out"); err != nil {
			return err
		} else if out.open() {
			return fmt.Errorf("%s's move-out has not parked %s yet: abort again when it has", m.from, m.ref)
		}
	default:
		return fmt.Errorf("%s is %q on %s", m.ref, as, m.from)
	}
	// The target's import is the way forward until the source is back: it is
	// wiped only then. The source's resume is already running, whatever the
	// target answers.
	if op != 0 {
		if _, err := m.wait(ctx, m.from, op, nil); err != nil {
			return fmt.Errorf("%w; %s's import is kept", err, m.to)
		}
	}
	// {"operation":0}: the import wrote no rows, nothing to wipe.
	wiped := true
	if err := m.rpc(ctx, m.to, "POST", m.imp()+"/wipe", struct{}{}, nil); err != nil && !notFound(err) {
		wiped = false
		switch nodeCode(err) {
		case "claim_signed":
			// The target signed its claim: no abort wipes that import. What to
			// run next is in the error.
			fmt.Fprintf(m.c.stderr, "supapace: %s: %v\n", m.c.verb, err)
		case "conflict":
			// The target's answer says why (an operation of the project open
			// there). The source serves again: there is nothing to give back,
			// and another abort asks for the wipe again.
			fmt.Fprintf(m.c.stderr, "supapace: %s: %v: %s keeps its import of %s, which %s serves again: fleet move abort again retries the wipe\n",
				m.c.verb, errors.Unwrap(err), m.to, m.ref, m.from)
		default:
			fmt.Fprintf(m.c.stderr, "supapace: %s: %v: an import that no release names wipes itself after 24 hours\n", m.c.verb, err)
		}
	}
	m.c.json(map[string]any{"ref": m.ref, "node": m.from, "state": "active", "target_wiped": wiped})
	return nil
}

// moveGiveBack, after the release and before the target serves the project:
// the target records that it will not, and releases epoch N+1 to the source,
// which claims N+2 and starts from its kept files.
func moveGiveBack(ctx context.Context, m *mover) error {
	as, err := m.state(ctx, m.from)
	if err != nil {
		return err
	}
	refuse := fmt.Errorf("%s is %q on %s: a give-back follows a committed release (before it: fleet move abort), or it ended already", m.ref, as, m.from)
	switch as {
	case "moved":
	case "active":
		// Active is the end of a give-back only when the ledger shows one:
		// after an abort, or with no move, there was nothing to give back.
		if given, err := m.givenBack(ctx); err != nil {
			return err
		} else if !given {
			return refuse
		}
		m.c.json(map[string]any{"ref": m.ref, "node": m.from, "epoch": m.n, "state": "active"})
		return nil
	default:
		return refuse
	}
	if m.arrived {
		// The target's claim is the owner's: it gives back only an import
		// that never served. Its valid release naming the source is that
		// give-back, signed: the target need not answer again.
		back := m.key(fleet.TypeRelease, m.n+1)
		v := m.l.Read(ctx, back)
		switch {
		case v.State == fleet.Unknown:
			return fmt.Errorf("%s could not be read (%s): try again", back, v.Reason)
		case v.State == fleet.Valid && v.Obj.Signer == m.to && v.Obj.Target == m.from:
		default:
			if s, err := m.state(ctx, m.to); err != nil {
				return err
			} else if s == "active" {
				return fmt.Errorf("%s is active on %s, which serves it: there is nothing to give back (fleet move confirm ends the move)", m.ref, m.to)
			}
		}
	}
	// The source's claim at N+2 may be published already (a give-back run
	// before, cut while the source took the project back): the ledger then
	// shows the give-back of the move below it.
	given, err := m.givenBack(ctx)
	if err != nil {
		return err
	}
	if given {
		m.n -= 2
	} else if err := m.giveBackTokens(ctx); err != nil {
		return err
	}
	op := int64(0)
	if last, err := m.lastOp(ctx, m.from, "move-resume"); err != nil {
		return err
	} else if last.open() {
		op = last.ID
	} else if op, err = m.submit(ctx, m.from, m.project()+"/move/take-back", struct{}{}); err != nil {
		return err
	}
	if err := m.waitPublishing(ctx, m.from, op, m.key(fleet.TypeClaim, m.n+2)); err != nil {
		return err
	}
	m.c.json(map[string]any{"ref": m.ref, "node": m.from, "epoch": m.n + 2, "state": "active"})
	return nil
}

// givenBack: the source's claim, the owner's at N, ends a give-back of this
// move, the one of the source's last move-out, whose release is at N-2. That
// release names the target; the target's claim at N-1 and its release at N-1
// name the source at the very record and position the source released (a
// node that served the project releases a later position: its own WAL went
// on from there); and the source's last move-out stopped at that position.
// An earlier ordinary move back to the source, with the same keys and
// signers, is not a give-back; nor is an earlier give-back once the source
// has begun another move.
func (m *mover) givenBack(ctx context.Context) (bool, error) {
	if m.arrived || m.n < 3 || m.prev == nil || m.prev.Signer != m.to {
		return false, nil
	}
	var rel [2]*fleet.Object
	for i, key := range []string{m.key(fleet.TypeRelease, m.n-2), m.key(fleet.TypeRelease, m.n-1)} {
		switch v := m.l.Read(ctx, key); v.State {
		case fleet.Valid:
			rel[i] = v.Obj
		case fleet.Unknown:
			return false, fmt.Errorf("%s could not be read (%s): try again", key, v.Reason)
		default:
			return false, nil
		}
	}
	out, back := rel[0], rel[1]
	if out.Signer != m.from || out.Target != m.to || back.Signer != m.to || back.Target != m.from ||
		back.Record != out.Record || back.LSN != out.LSN {
		return false, nil
	}
	last, err := m.lastOp(ctx, m.from, "move-out")
	if err != nil || last == nil || last.State != "done" {
		return false, err
	}
	var p position
	return json.Unmarshal(last.Result, &p) == nil && p.LSN != nil && *p.LSN == out.LSN, nil
}

// giveBackTokens publishes the source's release at N if it is not yet, then
// the target's give-back: its claim at N+1 and its release naming the source.
func (m *mover) giveBackTokens(ctx context.Context) error {
	if !m.arrived {
		if v := m.l.Read(ctx, m.key(fleet.TypeRelease, m.n)); v.State != fleet.Valid {
			if v.State == fleet.Unknown {
				return fmt.Errorf("%s could not be read (%s): try again", m.key(fleet.TypeRelease, m.n), v.Reason)
			}
			if err := m.publishRelease(ctx); err != nil {
				return err
			}
		}
	}
	claim, back := m.key(fleet.TypeClaim, m.n+1), m.key(fleet.TypeRelease, m.n+1)
	switch v := m.l.Read(ctx, back); v.State {
	case fleet.Valid:
	case fleet.Unknown:
		return fmt.Errorf("%s could not be read (%s): try again", back, v.Reason)
	default:
		var g struct {
			Tokens []moveToken `json:"tokens"`
		}
		gerr := m.rpc(ctx, m.to, "POST", m.imp()+"/give-back", struct{}{}, &g)
		if refused(gerr) {
			// A give-back the target recorded before (its answer was lost):
			// what it signed then waits among its pending tokens.
			if err := m.rpc(ctx, m.to, "GET", "/v1/fleet/pending", nil, &g); err != nil {
				return gerr
			}
		} else if gerr != nil {
			return gerr
		}
		for i, want := range []string{claim, back} {
			var body []byte
			for _, t := range g.Tokens {
				if t.Key == want {
					body = t.Body
				}
			}
			switch {
			case body != nil:
				if err := m.publish(ctx, body, want, m.to, []string{"", m.from}[i]); err != nil {
					return err
				}
			case want == back || m.l.Read(ctx, want).State != fleet.Valid:
				if gerr != nil {
					return gerr
				}
				return fmt.Errorf("%s's give-back answered no token for %s", m.to, want)
			}
		}
	}
	return nil
}

// moveConfirm: with the target's claim valid and a set of the target's
// off-site, the source cleans up its files (it keeps the row and the keys
// until keep_until).
func moveConfirm(ctx context.Context, m *mover) error {
	if !m.arrived {
		return fmt.Errorf("%s's claim at epoch %d is not valid yet: confirm after the move", m.to, m.n+1)
	}
	// The source's kept files are what a give-back starts from: with the
	// target's release in the ledger they stay, whatever the target answers.
	back := m.key(fleet.TypeRelease, m.n+1)
	switch v := m.l.Read(ctx, back); v.State {
	case fleet.Valid:
		return fmt.Errorf("%s released %s to %s (%s): the move is not confirmed", m.to, m.ref, v.Obj.Target, back)
	case fleet.Unknown:
		return fmt.Errorf("%s could not be read (%s): try again", back, v.Reason)
	}
	if s, err := m.state(ctx, m.to); err != nil {
		return err
	} else if s != "active" {
		return fmt.Errorf("%s is %q on %s: confirm once it is active", m.ref, s, m.to)
	}
	var bk moveBackups
	if err := m.rpc(ctx, m.to, "GET", m.project()+"/backups", nil, &bk); err != nil {
		return err
	}
	off := false
	for _, s := range bk.Sets {
		off = off || s.Replicated
	}
	if !off {
		return fmt.Errorf("%s has no backup set of %s off-site yet: confirm once one is", m.to, m.ref)
	}
	op := int64(0)
	if last, err := m.lastOp(ctx, m.from, "move-cleanup"); err != nil {
		return err
	} else if last.open() {
		op = last.ID
	} else if !confirm(m.c, m.yes, fmt.Sprintf("%s removes %s's cluster and files; only %s holds it then", m.from, m.ref, m.to), "remove them") {
		return errors.New("not confirmed: nothing was removed")
	} else if op, err = m.submit(ctx, m.from, m.project()+"/move/cleanup", struct{}{}); err != nil {
		return err
	}
	if _, err := m.wait(ctx, m.from, op, nil); err != nil {
		return err
	}
	m.c.json(map[string]any{"ref": m.ref, "node": m.to, "cleaned": m.from})
	return nil
}

// ended reports a start or resume that ended before the move did: the error
// (an interrupt says so), then, when the project may be offline, where it is
// as each node answers now (or as this command last left it, for a node that
// does not answer) and what to run next. Exit 130 for an interrupt, else 1.
func (m *mover) ended(ctx context.Context, err error) int {
	code := 1
	if ctx.Err() != nil {
		code = 130
		m.say("interrupted")
	} else if strings.Contains(err.Error(), "the daemon could not be reached") {
		m.say("a node's daemon did not answer (stopped or restarting?): %v", err)
	} else {
		m.c.fail(err)
	}
	if m.left == "" {
		return code // this command asked the source nothing: its error names the next step
	}
	qctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	src, serr := m.state(qctx, m.from)
	dst, derr := m.state(qctx, m.to)
	if serr == nil && src == "active" {
		return code // the source serves
	}
	args := fmt.Sprintf("--dir %s --ref %s --to %s", m.dir, m.ref, m.to)
	if serr != nil {
		// Where the project is on the source is unknown: only advice that is
		// safe in every state it may be in.
		m.say("%s did not answer (%v): where %s is on it is unknown", m.from, serr, m.ref)
		switch m.left {
		case "parked":
			m.say("this command last left %s parked there, its release not asked: once %s answers, supapace fleet move resume %s finishes the move, or supapace fleet move abort %s serves it on %s again", m.ref, m.from, args, args, m.from)
		default:
			m.say("this command asked %s's %s, answer unread: once %s answers, supapace fleet move resume %s goes on from where the move stands", m.from,
				map[string]string{"asked": "move-out", "released": "release"}[m.left], m.from, args)
		}
		return code
	}
	switch {
	case derr != nil:
		dst = "unknown (it did not answer)"
	case dst == "":
		dst = "absent"
	}
	m.say("%s is %s on %s and %s on %s", m.ref, src, m.from, dst, m.to)
	switch src {
	case "parked":
		if e := (*opEnded)(nil); errors.As(err, &e) && e.node == m.to && e.op.Kind == "import" {
			// An import that ended is not run again by a resume: only the
			// abort helps (the target's refusal may be node_full: free room
			// there, then start again).
			m.say("it is offline: %s's import ended, which a resume does not run again: supapace fleet move abort %s serves it on %s again", m.to, args, m.from)
			break
		}
		m.say("it is offline: supapace fleet move resume %s finishes the move, or supapace fleet move abort %s serves it on %s again", args, args, m.from)
	case "moved":
		if dst == "active" { // the target serves it: no give-back follows
			m.say("%s serves it: supapace fleet move resume %s finishes the move", m.to, args)
			break
		}
		m.say("%s's release is committed: supapace fleet move resume %s finishes the move, or supapace fleet move give-back %s serves it on %s again", m.from, args, args, m.from)
	default:
		m.say("supapace fleet move resume %s goes on from here, or supapace fleet move abort %s", args, args)
	}
	return code
}
