// Package saga is the node's operation worker: it carries project
// operations (create, restart, delete, purge) through their recorded steps
// against the control-plane store and the node agent, one operation at a
// time on the node.
//
// Every step first checks whether its effect already exists, so a worker
// that dies between a step's effect and recording the step only repeats a
// no-op when the operation resumes. Failures roll forward: a failed step is
// retried with back-off and, after the fifth attempt, the operation is
// failed at that step with nothing undone; only an explicit abort of a create
// (or a create that cannot be placed) runs the compensation list.
//
// The worker holds the project's ref lock for the whole of an attempt, so
// nothing else (an abort's compensation, the boot-time adoption loop) acts on
// the project beside a step. While the node's containment flag is set the
// worker takes no operation.
//
// Secrets never leave the store and the agent's spec in clear: no error, log
// line, last_error or operation parameter carries one, and text from a
// project's cluster or from Docker is sanitised and bounded before it is
// stored or logged.
package saga

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
)

// Agent is every node-agent method the steps call; *agent.Agent satisfies it.
type Agent interface {
	ControlData(ctx context.Context, ref string) (agent.ControlData, error) // move-out: a stopped cluster's final LSN
	CheckpointPrev(context.Context, string, int, string) (string, error)    // move-out: the record before the shutdown checkpoint at (timeline, lsn)
	EnsureDir(context.Context, agent.Spec) error                            // create 3
	SetQuota(context.Context, agent.Spec) error                             // restart R3 (cluster stopped)
	DiskUsage(context.Context, agent.Spec) (int64, error)                   // restart R1
	QuotaUse(context.Context, int) (agent.QuotaUse, error)                  // restart R1 (layout 2)
	EnsureNetwork(context.Context, agent.Spec) error                        // create 3
	RemoveNetwork(context.Context, string) error                            // delete D4, abort C6
	EnsureCluster(context.Context, agent.Spec) error                        // create 4a, 4 (one phase per call; FirstBoot only there); restart R3, R4
	VerifyCluster(context.Context, agent.Spec) error                        // restart R4
	StopCluster(context.Context, string) error                              // restart R3, delete D3, purge P1, abort C3
	Prevalidate(context.Context, agent.Spec) error                          // restart R1
	PromoteCandidate(context.Context, string) error                         // restart R3
	EnsurePostgREST(context.Context, agent.Spec) error                      // create 9, restart R5
	StopPostgREST(context.Context, string) error                            // restart R2, delete D2, purge P1, abort C2
	RouteFor(agent.Spec, string) routes.Project                             // create 11, restart R2, R5
	SetRoute(context.Context, string, *routes.Project) (int64, error)       // create 11, restart R2, R5, delete D1, abort C1
	GatewayGeneration(context.Context) (int64, error)                       // create 11, restart R5, delete D1
	ProbeREST(context.Context, string, string) error                        // create 11, restart R5
	RemoveRender(context.Context, string) error                             // purge P3, abort C5
	PurgeDir(context.Context, agent.Spec) error                             // purge P4, abort C6
	ContainmentFailed() bool                                                // Run takes no operation while true

	EnsureRepoDir(context.Context, agent.Spec) error                // create 3, restart S1, restore T1
	EnsureSpoolDirs(context.Context, agent.Spec) error              // restart S1
	GrantBackupRole(context.Context, agent.Spec) error              // restart S2
	PurgeRepo(context.Context, agent.Spec) error                    // purge P4, abort C6
	RemoveFetch(context.Context, agent.Spec) error                  // restore T5a, T11
	RenderCluster(context.Context, agent.Spec) error                // restore T1 (replaced node)
	WipeData(context.Context, agent.Spec) error                     // restore T5
	HostState(context.Context, agent.Spec) (agent.HostState, error) // restore submit and T1

	SetReadOnlyLogin(context.Context, agent.Spec) error // restart R6

	AttachProxy(context.Context, agent.Spec) error // create 7a, restart R2, R5; undone inside RemoveNetwork

	// The pooler tenant: each returns nil at once on a node without a pooler
	// label, but SetPoolerLogin, which the steps call only with one.
	RegisterPoolerTenant(context.Context, agent.Spec) error // create 8, restart R7, restore T11
	TerminatePoolerTenant(context.Context, string) error    // restart R2, restore T2
	RemovePoolerTenant(context.Context, string) error       // delete D1p, abort C1p, restart R7
	SetPoolerLogin(context.Context, agent.Spec) error       // restart R7, restore T11

	RekeyLogin(ctx context.Context, s agent.Spec, role, password string) (bootstrap.RekeyResult, error) // rekey-login L2, L5

	// The services (service V2-V4, W1-W3; delete and purge run every Disable).
	EnsureServices(ctx context.Context, live func(context.Context) ([]agent.Spec, error)) error
	EnableStorage(context.Context, agent.Spec) error
	DisableStorage(context.Context, agent.Spec) error
	EnableRealtime(context.Context, agent.Spec) error
	DisableRealtime(context.Context, agent.Spec) error
	RealtimeMissing(context.Context, []string) ([]string, error) // RehydrateRealtime
	RegisterRealtime(context.Context, agent.Spec) error          // RehydrateRealtime
	RemoveRealtimeTenant(ctx context.Context, ref string) error  // delete Ds, purge Ps
	EnableFunctions(context.Context, agent.Spec) error
	DisableFunctions(context.Context, agent.Spec) error
	ProbeService(ctx context.Context, ref, service, anonToken string) error
	ReplaceRoute(context.Context, string, routes.Project) (int64, bool, error) // RewriteRoute
	ServiceImage(context.Context, string) error                                // service V1
	RouteState(string) (string, error)                                         // service V4, V5, W1, W4; RewriteRoute: an asleep entry stays asleep
}

// Jobs is what the steps need from the backup job runner; *backup.Runner
// satisfies it.
type Jobs interface {
	Cancel(ctx context.Context, opID int64) error            // abort C0
	CancelSubject(ctx context.Context, subject string) error // delete D1, purge P1 and P4
	StopScheduled(ctx context.Context, subject string) error // restore T3: its scheduled check, verify, backup
	// PushNow asks for push jobs of subject until one is complete or wait is
	// over: ok, incomplete, timeout or failed; wait 0 asks and returns.
	PushNow(ctx context.Context, subject string, wait time.Duration) (outcome string, err error) // restart R2, create 12a
	Offsite() string                                                                             // "undeclared", "partial" or "declared"
}

// Fleet is the node's membership as the steps use it. Runner.fleet() returns
// nil when unset or when !Member().
type Fleet interface {
	Member() bool
	Self() string
	// Sign signs a claim, release or tomb only; it fills Fleet, Signer and SignerEnrol.
	Sign(ctx context.Context, o fleet.Object) ([]byte, error)
	// Gate answers whether the node may take the project into service at epoch.
	Gate(ctx context.Context, ref string, epoch uint64) (fleet.GateResult, error)
	// Judge reads exact keys and all they depend on.
	Judge(ctx context.Context, keys ...string) (map[string]fleet.Verdict, error)
}

// Sealer is the import key and the bundle's seal.
type Sealer interface {
	// Offer makes and seals the import key; it wipes an earlier one.
	Offer(ctx context.Context, ref string, epoch uint64, src offsite.ImportSecrets) ([]byte, error)
	Seal(ctx context.Context, h fleet.BundleHeader, body, offer []byte) ([]byte, error)
	// Open verifies the source's signature by its valid enrolment.
	Open(ctx context.Context, bundle []byte) (fleet.BundleHeader, []byte, error)
	// Forget destroys the import key and the transfer credential.
	Forget(ctx context.Context, ref string) error
}

// Records is a project's record between two stores.
type Records interface {
	// ExportBody is what a move carries of the project, the DEK in clear: seal
	// it at once, then clear it.
	ExportBody(ctx context.Context, ref string) ([]byte, error)
	// ImportBody refuses a body whose ref is not ref (the bundle header's),
	// before any write.
	ImportBody(ctx context.Context, ref string, body []byte, o store.ImportOptions) error
	WriteRecord(ctx context.Context, ref, set string, w io.Writer) (fleet.Hash, int, error)
	// CheckRecord answers whether WriteRecord would write a record of the set,
	// without writing one: store.ErrRecordUnhashed when a row cannot be fetched.
	CheckRecord(ctx context.Context, ref, set string) error
	LoadRecord(ctx context.Context, ref, loc string, r io.Reader, want fleet.Hash) (rows int, err error)
}

// Recoverer re-keys a restored cluster and returns its timeline (restore T8);
// LastReplayed is the commit time of the last transaction its recovery
// replayed (nil: none).
type Recoverer interface {
	Rekey(context.Context, agent.Spec) (timeline int, err error)
	LastReplayed(context.Context, agent.Spec) (*time.Time, error)
}

const (
	maxAttempts         = 5    // attempts of a step before the operation is failed
	maxCompensationRuns = 8    // failed compensation runs before an abort is parked
	maxLastError        = 1024 // bytes of last_error
	kekID               = "node"
	clusterPids         = 512 // the cluster container's pids limit (the project's admission share adds PostgREST's 64)
)

// Runner is the worker. Its unexported timing fields are shortened by tests.
type Runner struct {
	st  *store.Store
	ag  Agent
	kek secrets.KEK
	cfg nodecfg.Config
	p   nodecfg.Paths
	log *slog.Logger

	worker sync.Mutex // held by Run: one worker per runner

	backoff          []time.Duration // after failed attempt n: backoff[min(n, len)-1]
	stepDeadline     time.Duration
	attemptDeadline  time.Duration
	containmentRetry time.Duration // requeue delay of an operation refused while the node is not contained
	probeWindow      time.Duration // how long create 11 and restart R5 retry the end-to-end probe
	probeEvery       time.Duration
	idle             time.Duration // between polls of an empty or paused queue
	waitEvery        time.Duration // how soon a step that waits without a job (create 12b) is taken again
	cpWait           time.Duration // how long create 12b waits for the control plane's segment off-site

	jobs Jobs      // nil: a step that needs a job fails with code internal
	rc   Recoverer // nil: restore T8 fails with code internal

	fl  Fleet   // nil: the node is in no fleet
	sl  Sealer  // nil: no import or move
	rec Records // nil: no import or move
}

func New(st *store.Store, ag Agent, kek secrets.KEK, c nodecfg.Config, p nodecfg.Paths) *Runner {
	return &Runner{st: st, ag: ag, kek: kek, cfg: c, p: p, log: slog.Default(),
		backoff:      []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second, 60 * time.Second},
		stepDeadline: 300 * time.Second, attemptDeadline: 900 * time.Second, containmentRetry: 10 * time.Second,
		probeWindow: 60 * time.Second, probeEvery: time.Second, idle: time.Second,
		waitEvery: 5 * time.Second, cpWait: 900 * time.Second}
}

// SetJobs gives the runner its job runner; call it before Run.
func (r *Runner) SetJobs(j Jobs) { r.jobs = j }

// SetRecoverer gives the runner the restore's re-key; call it before Run.
func (r *Runner) SetRecoverer(rc Recoverer) { r.rc = rc }

// SetFleet, SetSealer and SetRecords give the runner the node's fleet
// membership, the bundle's seal and the record's store; call them before Run.
func (r *Runner) SetFleet(f Fleet)      { r.fl = f }
func (r *Runner) SetSealer(s Sealer)    { r.sl = s }
func (r *Runner) SetRecords(rc Records) { r.rec = rc }

// fleet is the node's membership, nil when unset or when the node is in no fleet.
func (r *Runner) fleet() Fleet {
	if r.fl == nil || !r.fl.Member() {
		return nil
	}
	return r.fl
}

// runsOnLostNode are the operations a node declared lost still runs: each
// only stops or removes what is here, and none signs anything for the ledger.
// Any other one (a create, a restart, a restore, a settings change, a
// service, an import, a promotion, a resume, a delete) ends before a step: a
// create through its compensation, which gives its admission back.
var runsOnLostNode = map[string]bool{"purge": true, "fence": true, "move-out": true, "move-cleanup": true, "import-wipe": true}

// RunsOnLostNode reports whether an operation of kind still runs on a node
// declared lost; the admin API refuses a retry of any other kind there.
func RunsOnLostNode(kind string) bool { return runsOnLostNode[kind] }

// errNodeLost ends an operation that would start a project on a node declared lost.
func errNodeLost() error {
	return final("node_lost", fleet.ErrNodeLost)
}

// nodeLost reports whether this node, a member of a fleet, stores its own
// valid loss declaration; false on a node in no fleet. A declaration that
// cannot be read (the store fails, a membership there does not load) is
// fleet.ErrLostUnknown, never "not lost": the caller starts nothing and the
// operation is taken again later, not counted against its attempts.
func (r *Runner) nodeLost(ctx context.Context) (bool, error) {
	l, ok := r.fl.(interface {
		Lost(context.Context) (bool, error)
	})
	if !ok || r.fleet() == nil {
		return false, nil
	}
	lost, err := l.Lost(ctx)
	if err != nil {
		return false, fmt.Errorf("%w: %w", fleet.ErrLostUnknown, err)
	}
	return lost, nil
}

func (r *Runner) backoffAfter(n int) time.Duration {
	return r.backoff[max(min(n, len(r.backoff)), 1)-1]
}

// The fence operation's steps (fence.go registers its table): X1 the route
// draining, X2 the registries and services as a delete's D1p, Ds and D2, X3
// the cluster stopped; retried until done, the row stays fenced.
const (
	stepFenceRoute    = "X1"
	stepFenceServices = "X2"
	stepFenceStop     = "X3"
)

// step is one row of a step table. Its id is what operation.step records.
type step struct {
	id string
	do func(*job, context.Context) error
}

// errFinished is returned by a step whose own write recorded it and ended
// the operation (create step 12).
var errFinished = errors.New("operation finished by its step")

var tables = map[string][]step{
	"create":   createSteps,
	"restart":  restartSteps,
	"delete":   deleteSteps,
	"purge":    purgeSteps,
	"restore":  restoreSteps,
	"settings": settingsSteps,
}

// job is one attempt at one operation.
type job struct {
	r      *Runner
	op     store.Operation
	held   func(context.Context) error // the ref lock is still held
	step   string                      // the step running
	layout int                         // a create's or a delete's project layout
}

// Run is the worker: it takes the next ready operation and runs one attempt
// of it, one operation at a time, until ctx ends. While the agent reports the
// node's containment as failed it takes nothing. A second Run on the same
// runner waits for the first to return.
func (r *Runner) Run(ctx context.Context) {
	r.worker.Lock()
	defer r.worker.Unlock()
	var queue queueErrors
	for ctx.Err() == nil {
		if !r.ag.ContainmentFailed() {
			op, ok, err := r.st.NextOperation(ctx)
			if ctx.Err() == nil {
				queue.report(r.log, time.Now(), err, r.text)
			}
			if ok {
				r.attempt(ctx, op)
				continue
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(r.idle):
		}
	}
}

// attempt runs one attempt of op under its ref lock.
func (r *Runner) attempt(ctx context.Context, op store.Operation) {
	unlock, held, err := r.st.LockRefChecked(ctx, op.Ref)
	if err != nil {
		if ctx.Err() == nil {
			r.log.Error("ref lock", "ref", op.Ref, "op", op.ID, "err", r.text(err))
		}
		return
	}
	defer unlock()
	x := &job{r: r, held: held}
	// Re-read under the lock: an abort or a retry may have come in between.
	cur, err := r.st.GetOperation(ctx, op.ID)
	if err != nil {
		r.log.Error("operation", "ref", op.Ref, "op", op.ID, "err", r.text(err))
		return
	}
	x.op = cur
	switch {
	case cur.State == "aborting":
		x.compensate(ctx, "")
		return
	case cur.State != "pending" && cur.State != "running":
		return
	case cur.Kind == "create" && compensating(cur.Params):
		// Its compensation has run: it never goes forward again, whatever
		// put it back in the queue (an `op retry` of a parked abort).
		x.resumeCompensation(ctx)
		return
	}
	if err := r.st.StartOperation(ctx, cur.ID); err != nil {
		x.afterError(ctx, err)
		return
	}
	x.op.State, x.op.Attempts = "running", cur.Attempts+1
	if cur.Kind != "fence" {
		// A fenced project is another node's: only its fence runs. An
		// operation queued before the fence ends here, under the lock, before
		// any step of it could write the route or start the cluster again.
		p, err := r.st.GetProject(ctx, cur.Ref)
		if err != nil {
			x.afterError(ctx, err)
			return
		}
		if p.State == "fenced" {
			x.finishFailed(ctx, final("fenced", errors.New("the project was fenced while this operation was queued: this node no longer serves it")))
			return
		}
	}
	if !runsOnLostNode[cur.Kind] {
		// A node that stores its own valid loss declaration starts nothing,
		// whatever the row's state or epoch: the operation ends before a step.
		// One where that could not be read starts nothing either: the
		// operation goes back to the queue.
		if lost, err := r.nodeLost(ctx); err != nil {
			x.afterError(ctx, err)
			return
		} else if lost {
			x.afterError(ctx, errNodeLost())
			return
		}
	}
	// Attempts are counted when started, so a step that ends the process
	// every time cannot be resumed forever.
	// The fifth counted failure of a job is ended here, with its own code and
	// message, kept in last_error.
	if x.op.Attempts-requeues(x.op.Params) > maxAttempts {
		if cur.LastError != "" {
			x.finishFailedMsg(ctx, cur.LastError)
			return
		}
		x.finishFailed(ctx, final("internal", errors.New("interrupted too many times before finishing a step (the daemon stopped during each attempt); the operator can retry it")))
		return
	}
	actx, cancel := context.WithTimeout(ctx, r.attemptDeadline)
	defer cancel()
	if err := x.steps(ctx, actx); err != nil {
		x.afterError(ctx, err)
	}
}

// errLockLost ends an attempt whose ref lock went with its connection:
// nothing more is recorded, the queue takes the operation again.
var errLockLost = errors.New("ref lock lost")

// record checks, before a step's completion is written, that the ref lock is
// still held.
func (x *job) record(ctx context.Context) error {
	if err := x.held(ctx); err != nil {
		return fmt.Errorf("%w: %v", errLockLost, err)
	}
	return nil
}

func (x *job) finishFailed(ctx context.Context, err error) {
	x.finishFailedMsg(ctx, x.r.lastError(err))
}

func (x *job) finishFailedMsg(ctx context.Context, msg string) {
	if x.record(ctx) != nil {
		return
	}
	msg = x.restoreNote(ctx, x.stranded(ctx, msg))
	x.quotaBack(ctx)
	if err := x.r.st.FinishOperation(ctx, x.op.ID, "failed", msg); err != nil {
		x.r.log.Error("recording a failed operation", "op", x.op.ID, "ref", x.op.Ref, "err", x.r.text(err))
		return
	}
	x.r.log.Warn("step failed", "op", x.op.ID, "ref", x.op.Ref, "kind", x.op.Kind, "after", x.op.Step,
		"attempt", x.op.Attempts, "final", true, "err", msg)
	x.finished("failed")
}

// steps runs the operation's table from the step after the recorded one,
// then finishes it done. Store bookkeeping uses ctx; steps run under actx
// (the attempt deadline) and each under its own step deadline.
func (x *job) steps(ctx, actx context.Context) error {
	table := tables[x.op.Kind]
	if table == nil {
		return final("internal", fmt.Errorf("unknown operation kind %q", x.op.Kind))
	}
	i, err := x.start(ctx, table)
	if err != nil {
		return err
	}
	if x.op.Kind == "restart" || x.op.Kind == "settings" || x.op.Kind == "service" {
		var lt *later
		if err := x.restartGate(actx); errors.As(err, &lt) {
			return x.requeue(ctx, lt)
		} else if err != nil {
			return err
		}
	}
	if x.op.Kind == "create" || x.op.Kind == "delete" {
		p, err := x.r.st.GetProject(ctx, x.op.Ref)
		if err != nil {
			return err
		}
		x.layout = p.Config.Layout
	}
	for ; i < len(table); i++ {
		s := table[i]
		if x.op.Kind == "create" && createLayout2[s.id] && x.layout != 2 ||
			x.op.Kind == "delete" && deleteLayout2[s.id] && x.layout != 2 ||
			x.op.Kind == "restart" && restartLayout2[s.id] && !x.toLayout2() {
			continue
		}
		hitFailpoint(x.r.p, x.op.Kind+":"+s.id)
		x.step = s.id
		sctx, cancel := context.WithTimeout(actx, x.r.stepDeadline)
		err := s.do(x, sctx)
		cancel()
		var pk *parked
		if errors.As(err, &pk) {
			return x.park(ctx, pk.job)
		}
		var lt *later
		if errors.As(err, &lt) {
			return x.requeue(ctx, lt)
		}
		var rw *rewind
		if errors.As(err, &rw) {
			if err := x.rewind(ctx, table, rw); err != nil {
				return err
			}
			if actx.Err() != nil {
				return actx.Err()
			}
			i = indexOf(table, rw.to) - 1
			continue
		}
		var rf *rollForward
		if errors.As(err, &rf) {
			// Restart R3 or R4 failed: write the rollback target first, so a resumed
			// operation continues the rollback, then re-enter R1.
			if err := x.rollForward(ctx, rf); err != nil {
				return err
			}
			if actx.Err() != nil {
				return actx.Err()
			}
			i = indexOf(table, "R1") - 1
			continue
		}
		if errors.Is(err, errFinished) {
			x.op.Step = s.id
			x.r.log.Info("step done", "op", x.op.ID, "ref", x.op.Ref, "kind", x.op.Kind, "step", s.id)
			x.finished("done")
			return nil
		}
		if err != nil {
			return err
		}
		if err := x.record(ctx); err != nil {
			return err
		}
		if err := x.r.st.AdvanceStep(ctx, x.op.ID, s.id); err != nil {
			return err
		}
		x.op.Step = s.id
		x.r.log.Info("step done", "op", x.op.ID, "ref", x.op.Ref, "kind", x.op.Kind, "step", s.id)
	}
	if err := x.record(ctx); err != nil {
		return err
	}
	state, note := x.outcome()
	if err := x.r.st.FinishOperation(ctx, x.op.ID, state, note); err != nil {
		return err
	}
	if note != "" {
		state = "rolled_back"
	}
	x.finished(state)
	return nil
}

// finished logs the one summary line of an operation that has ended: no
// error text (the failure's own line carries it), no parameters.
func (x *job) finished(outcome string) {
	level := slog.LevelInfo
	if outcome != "done" {
		level = slog.LevelWarn
	}
	x.r.log.Log(context.Background(), level, "operation finished", "op", x.op.ID, "ref", x.op.Ref, "kind", x.op.Kind,
		"outcome", outcome, "step", x.op.Step, "attempts", x.op.Attempts,
		"duration", time.Since(x.op.CreatedAt).Round(time.Millisecond).String())
}

// start returns the index of the first step to run: the one after the
// recorded step (create's step 1 is the admin API's, outside the table).
func (x *job) start(ctx context.Context, table []step) (int, error) {
	if x.op.Kind == "restart" {
		return x.restartStart(ctx, table)
	}
	return indexOf(table, x.op.Step) + 1, nil
}

func indexOf(table []step, id string) int {
	for i, s := range table {
		if s.id == id {
			return i
		}
	}
	return -1
}

// failure is an error the step tables mark with its last_error code and
// whether it is retried.
type failure struct {
	code  string
	final bool // not retried: the operation is failed at once
	err   error
}

func (f *failure) Error() string { return f.code + ": " + f.err.Error() }
func (f *failure) Unwrap() error { return f.err }

func final(code string, err error) error { return &failure{code: code, final: true, err: err} }

// code maps an error to its last_error code.
func code(err error) string {
	var f *failure
	switch {
	case errors.As(err, &f):
		return f.code
	case errors.Is(err, store.ErrNodeFull):
		return "node_full"
	case errors.Is(err, agent.ErrContainment) && !errors.Is(err, agent.ErrCheckIncomplete):
		return "containment_failed"
	case errors.Is(err, agent.ErrStaleGeneration):
		return "stale_generation"
	case errors.Is(err, agent.ErrEpochDivergence):
		return "epoch_divergence"
	case errors.Is(err, bootstrap.ErrAssertion):
		return "assertion"
	case errors.Is(err, pgsock.ErrPeer):
		return "peer"
	case pgsock.IsBudget(err):
		return "timeout"
	}
	return "internal"
}

// text sanitises and bounds an error's text for a log line or last_error.
func (r *Runner) text(err error) string {
	var f *failure
	if errors.As(err, &f) {
		err = f.err
	}
	return pgsock.Sanitize(err.Error(), maxLastError)
}

// lastError is "<code>: <message>", sanitised, at most 1 KiB.
func (r *Runner) lastError(err error) string {
	return pgsock.Sanitize(code(err)+": "+r.text(err), maxLastError)
}

// afterError applies the failure policy to an attempt of op that ended with
// err. It re-reads the operation first: an abort requested while the step
// ran makes the step's own writes fail with ErrConflict, and the worker that
// holds the lock compensates now.
func (x *job) afterError(ctx context.Context, err error) {
	r, op := x.r, x.op
	if ctx.Err() != nil {
		return // the worker is stopping; the operation resumes at its recorded step
	}
	if errors.Is(err, errLockLost) || x.record(ctx) != nil {
		r.log.Warn("ref lock lost; attempt ended, nothing recorded", "op", op.ID, "ref", op.Ref, "kind", op.Kind)
		return
	}
	cur, gerr := r.st.GetOperation(ctx, op.ID)
	if gerr != nil {
		r.log.Error("operation", "ref", op.Ref, "op", op.ID, "err", r.text(gerr))
		return
	}
	x.op = cur
	if cur.State == "aborting" {
		x.compensate(ctx, "")
		return
	}
	if cur.State != "running" {
		return
	}
	if errors.Is(err, fleet.ErrNodeLost) && !runsOnLostNode[op.Kind] {
		err = errNodeLost() // the signer's refusal: the operation's end, as the check before its steps
	}
	msg := r.lastError(err)
	// logRetry logs a failure that is not the operation's end; a final one
	// is logged as final once it is recorded.
	logRetry := func(in time.Duration) {
		r.log.Warn("step failed", "op", op.ID, "ref", op.Ref, "kind", op.Kind, "after", cur.Step,
			"attempt", cur.Attempts, "final", false, "retry_in", in.String(), "err", msg)
	}
	var f *failure
	var werr error
	requeued := requeues(cur.Params)
	switch {
	case (errors.Is(err, store.ErrNodeFull) || code(err) == codeRefTaken || code(err) == "node_lost") && op.Kind == "create":
		// Nothing to resume: straight to the compensation list.
		r.log.Warn("step failed", "op", op.ID, "ref", op.Ref, "kind", op.Kind, "after", cur.Step,
			"attempt", cur.Attempts, "final", true, "compensating", true, "err", msg)
		if _, werr = r.st.RequestAbort(ctx, op.Ref); werr == nil {
			cur, werr = r.st.GetOperation(ctx, op.ID)
		}
		if werr == nil {
			x.op = cur
			x.compensate(ctx, msg)
			return
		}
	case errors.Is(err, agent.ErrContainment) && r.ag.ContainmentFailed(), errors.Is(err, fleet.ErrLostUnknown):
		// The node's fault, not the project's: back in the queue, not
		// counted against the attempts, taken again once the flag clears.
		logRetry(r.containmentRetry)
		if werr = r.patchParams(ctx, &cur, "requeued", requeued+1); werr == nil {
			werr = r.st.FailAttempt(ctx, op.ID, msg, time.Now().Add(r.containmentRetry))
		}
	case errors.Is(err, agent.ErrContainment) && !errors.Is(err, agent.ErrCheckIncomplete), errors.Is(err, bootstrap.ErrAssertion), errors.Is(err, agent.ErrEpochDivergence),
		errors.As(err, &f) && f.final, cur.Attempts-requeued >= maxAttempts:
		msg = x.restoreNote(ctx, x.stranded(ctx, msg))
		x.quotaBack(ctx)
		if werr = r.st.FinishOperation(ctx, op.ID, "failed", msg); werr == nil {
			r.log.Warn("step failed", "op", op.ID, "ref", op.Ref, "kind", op.Kind, "after", cur.Step,
				"attempt", cur.Attempts, "final", true, "err", msg)
			x.finished("failed")
		}
	default:
		in := r.backoffAfter(cur.Attempts - requeued)
		logRetry(in)
		werr = r.st.FailAttempt(ctx, op.ID, msg, time.Now().Add(in))
	}
	if werr != nil {
		if errors.Is(werr, store.ErrConflict) {
			// An abort landed between the re-read and the write.
			if cur, gerr := r.st.GetOperation(ctx, op.ID); gerr == nil && cur.State == "aborting" {
				x.op = cur
				x.compensate(ctx, "")
				return
			}
		}
		r.log.Error("recording a failed attempt", "op", op.ID, "ref", op.Ref, "err", r.text(werr))
	}
}

// requeues is the number of attempts given back for a containment refusal.
func requeues(params json.RawMessage) int {
	var p struct {
		Requeued int `json:"requeued"`
	}
	json.Unmarshal(params, &p)
	return p.Requeued
}

// patchParams sets one member of the operation's parameters.
func (r *Runner) patchParams(ctx context.Context, op *store.Operation, key string, v any) error {
	m := map[string]json.RawMessage{}
	if len(op.Params) > 0 {
		if err := json.Unmarshal(op.Params, &m); err != nil {
			return err
		}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	m[key] = b
	params, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := r.st.SetOperationParams(ctx, op.ID, params); err != nil {
		return err
	}
	op.Params = params
	return nil
}

// Submit queues a restart or delete of an active project; creates are
// inserted by the admin API and picked up by Run. A restart's params are
// {"base_generation": N, "config": <complete target configuration>}; the
// operation stores {"base_generation", "prev": <configuration of N>,
// "next": <target>} and is refused with store.ErrConflict when the project is
// no longer at generation N. A delete takes no params.
func (r *Runner) Submit(ctx context.Context, kind, ref string, params json.RawMessage) (int64, error) {
	if kind == "restore" {
		return r.submitRestore(ctx, ref, params)
	}
	if kind == "settings" {
		return r.submitSettings(ctx, ref, params)
	}
	if kind != "restart" && kind != "delete" {
		return 0, fmt.Errorf("%w: operation kind %q cannot be submitted", store.ErrConflict, kind)
	}
	p, err := r.st.GetProject(ctx, ref)
	if err != nil {
		return 0, err
	}
	if kind == "delete" {
		return r.st.SubmitOperation(ctx, ref, kind, nil, p.Generation, time.Now())
	}
	var in struct {
		BaseGeneration int64               `json:"base_generation"`
		Config         store.ProjectConfig `json:"config"`
	}
	if err := strictJSON(params, &in); err != nil {
		return 0, fmt.Errorf("restart parameters: %w", err)
	}
	// prev is read outside the admitting transaction; the generation check
	// there proves it is still the configuration of base_generation.
	out, err := json.Marshal(restartParams{BaseGeneration: in.BaseGeneration, Prev: p.Config, Next: in.Config})
	if err != nil {
		return 0, err
	}
	return r.st.SubmitOperation(ctx, ref, kind, out, in.BaseGeneration, time.Now())
}

// Abort marks the ref's create aborting and returns its id; the worker that
// holds or next takes the ref lock compensates.
func (r *Runner) Abort(ctx context.Context, ref string) (int64, error) {
	return r.st.RequestAbort(ctx, ref)
}

// queueErrorEvery: while the queue cannot be read (the store is down), its
// error is logged at most this often.
const queueErrorEvery = 30 * time.Second

// queueErrors keeps the worker's log readable while the store is down: the
// first failure, then at most one line every queueErrorEvery while it
// persists, and one line when the queue can be read again.
type queueErrors struct {
	failing     bool
	since, last time.Time
	n           int // failures since the last line
}

func (q *queueErrors) report(log *slog.Logger, now time.Time, err error, text func(error) string) {
	switch {
	case err != nil && !q.failing:
		q.failing, q.since, q.last, q.n = true, now, now, 0
		log.Error("operation queue", "err", text(err))
	case err != nil:
		q.n++
		if now.Sub(q.last) >= queueErrorEvery {
			log.Error("operation queue", "err", text(err), "failures", q.n, "since", q.since.UTC().Format(time.RFC3339))
			q.last, q.n = now, 0
		}
	case q.failing:
		q.failing = false
		log.Info("operation queue readable again", "down_for", now.Sub(q.since).Round(time.Second).String())
	}
}
