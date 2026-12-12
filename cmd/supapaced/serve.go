package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/alert"
	"github.com/Amphoze/supapace/internal/backup"
	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashpush"
	"github.com/Amphoze/supapace/internal/dashsock"
	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/nft"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/reconcile"
	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/wakesock"
)

func init() { commands["serve"] = serveCmd }

// nodeAgent is what serve needs from *agent.Agent; the tests use a fake.
type nodeAgent interface {
	SetContainmentFailed(bool)
	ContainmentFailed() bool
	EnsurePlatformNetworks(context.Context) error
	EnsureImageFiles(context.Context) error
	EnsureControlPlaneDB(context.Context) error
	EnsureGateway(context.Context) error
	NodeCheck(context.Context) []nodecfg.CheckResult
	DrainAllRoutes(context.Context) (int64, error)
	StopAllTenants(context.Context) error
	EnsureCluster(context.Context, agent.Spec) error
	EnsurePostgREST(context.Context, agent.Spec) error
	CheckCluster(context.Context, agent.Spec) ([]nodecfg.CheckResult, error)
	CheckHost(context.Context, agent.Spec) []nodecfg.CheckResult
	CheckServices(context.Context, agent.Spec) []nodecfg.CheckResult // project check: svc-storage, svc-realtime, svc-functions
	RouteFor(agent.Spec, string) routes.Project
	SetRoute(context.Context, string, *routes.Project) (int64, error)
	EnsureServices(context.Context, func(context.Context) ([]agent.Spec, error)) error
	SetRouteRewriter(func(context.Context, string) (bool, error))

	EnsureBackupNetwork(context.Context) error
	ArchiveFailing(context.Context, agent.Spec) (bool, error)
	Timeline(context.Context, agent.Spec) (int, error)
	Rekey(context.Context, agent.Spec) (timeline int, err error)
	LastReplayed(context.Context, agent.Spec) (*time.Time, error)
	DiskUsage(context.Context, agent.Spec) (int64, error)
	QuotaUse(context.Context, int) (agent.QuotaUse, error)
	RepoSpace(context.Context) (sizeMB, freeMB int64, err error)
}

// refStore is what boot reads from the control-plane store.
type refStore interface {
	ListProjects(context.Context) ([]store.Project, error)
	GetProject(context.Context, string) (store.Project, error)
	ListOperations(context.Context, string) ([]store.Operation, error)
	TryLockRefChecked(context.Context, string) (unlock func(), held func(context.Context) error, ok bool, err error)
	GetSettings(context.Context, string) (store.ProjectSettings, error)

	EnsureBackupState(context.Context, string) error
	GetBackupState(context.Context, string) (store.BackupState, error)
	ListSets(context.Context, string) ([]store.BackupSet, error)
	LastJob(ctx context.Context, subject, kind string) (store.Job, bool, error)
	SubmitJob(context.Context, store.NewJob) (int64, error)
	LagCounts(ctx context.Context, push, repl time.Duration) (overPush, overRepl int, err error)
	RepoQuotaTotals(context.Context) (sumMB int64, maxMB int, err error)
	Notice(ctx context.Context, subject, code, text string) error
	Timelines(ctx context.Context, subject string) ([]store.Timeline, error)
	ArchiveFailing(context.Context) (bool, error)
}

// runner is what serve needs from *saga.Runner.
type runner interface {
	ResumeAll(context.Context) error
	Run(context.Context)
	SpecFor(context.Context, string) (agent.Spec, error)
	DrainSpec(context.Context, string) (agent.Spec, error)
	RewriteRoute(context.Context, string) (bool, error)
	LiveServices(context.Context) ([]agent.Spec, error)
	Submit(ctx context.Context, kind, ref string, params json.RawMessage) (int64, error)
	Abort(ctx context.Context, ref string) (int64, error)
	SetJobs(saga.Jobs)
	SetRecoverer(saga.Recoverer)
	SetFleet(saga.Fleet)
	SetSealer(saga.Sealer)
	SetRecords(saga.Records)
}

// jobRunner is what serve needs from *backup.Runner, which is also the
// operation worker's saga.Jobs.
type jobRunner interface {
	saga.Jobs
	Start(context.Context) error
	Run(context.Context)
	SetOffsite(offsite.Declaration, offsite.State, []netip.AddrPort)
}

// backend is the store and what is built on it. bk and res are nil only in
// tests that run no backup job.
type backend struct {
	st  refStore
	rn  runner
	bk  jobRunner
	res *resolver
	// fleet runs the ledger jobs (fleetjob.go); nil only in tests that run none.
	fleet *ledgerJobs
	// escrow builds the "rest" part of the escrow set from the node's
	// current state (nodeEscrow); nil only in tests that build none.
	escrow func(context.Context) ([]byte, error)
	api    func(adminapi.Ops) http.Handler
	close  func()
	// dash writes the dashboard file; nil only in tests that write none.
	dash dashPusher
	// code redeems the authorization codes of a dashboard sign-in with the
	// code flow; nil on a node without a studio domain.
	code wakesock.CodeHandler
	// The reconciler's pass and the alerts' sender, with the declaration it
	// reads; nil only in tests that run neither.
	loop      *reconcile.Loop
	alerts    *alert.Sender
	alertDecl func() (alert.Declaration, bool, error)
}

// daemon is one run of `supapaced serve`. Its function values and timings
// are the tests' seams.
type daemon struct {
	p   nodecfg.Paths
	cfg nodecfg.Config
	ag  nodeAgent
	on  opsState // the round's pooler state (opsnode.go)

	// nftEnsure renders the ruleset from the saved address set, writes the
	// file when it differs, loads when it wrote or the check fails, and
	// checks again (nft.EnsureRulesUnless): when held (nil: never) answers
	// true under the ruleset lock it does nothing and returns nft.ErrHeld.
	nftEnsure   func(ctx context.Context, held func() bool) (changed bool, err error)
	nftCheck    func(context.Context) error
	bridgeNF    func() error
	listTenants func(context.Context) ([]string, error) // names of the running tenant containers
	containers  func(ctx context.Context, label string) ([]dockerx.Container, error)
	connect     func(context.Context) (*backend, error)
	now         func() time.Time

	slots      int           // concurrent host-side adoptions
	budget     time.Duration // one project's host-side adoption
	retryEvery time.Duration // background retry of the pending-adoption set
	healthWait time.Duration // advisory check: wait for a started cluster to answer
	checkEvery time.Duration // advisory check: interval while not ready
	verifyMax  time.Duration // `project check`
	driftEvery time.Duration
	grace      time.Duration       // for in-flight admin requests at shutdown
	holdMax    time.Duration       // a drift hold older than this is ignored
	ticks      <-chan time.Time    // drift ticks; nil: a ticker of driftEvery
	archEvery  time.Duration       // the backup round: the archive check and the lag ages
	archCall   time.Duration       // one subject's archive check, from the dial to the answer
	archTicks  <-chan time.Time    // backup rounds after the first; nil: a ticker of archEvery
	takeUpMax  time.Duration       // how long a submission waits for the resolver's round on a declaration written since
	handMu     sync.Mutex          // one hand-over of the declaration at a time
	handed     offsite.Declaration // the declaration last handed to the job runner (under handMu)
	handedAny  bool

	be *backend // set by boot
	st refStore
	rn runner

	// The fleet engine, nil until the daemon's wiring sets it: the node's
	// membership as the steps use it, the bundle's seal, a project's record.
	fleet   saga.Fleet
	sealer  saga.Sealer
	records saga.Records

	mu          sync.Mutex
	pending     map[string]bool           // active projects not yet adopted since boot or the last containment failure
	drained     map[string]bool           // adopted projects whose route a failed repair drained
	refillDue   bool                      // the set must be filled again; until then every project counts as pending
	gen         uint64                    // refills and due marks, so an adoption never undoes a later refill
	wake        chan struct{}             // one slot: the drift timer cleared the flag
	strikes     int                       // consecutive unverifiable firewall checks (drift goroutine only)
	noBackupNet atomic.Bool               // the backup network could not be ensured yet
	healthy     atomic.Pointer[time.Time] // the end of the last round, with its monotonic reading, when it was healthy; nil when it was not
	// Since when this daemon has seen each subject never pushed, never
	// replicated, and with its archive command failing (under mu).
	neverPush, neverRepl, archFail map[string]time.Time
	// Adopted layout-2 projects whose cluster's timeline is still to be
	// compared with the record's (under mu).
	tlDue map[string]bool
	bg    sync.WaitGroup // advisory checks

	// The convergers of every round (convergers); the bounds of a push and of
	// the read-only clean-up; the dashboard socket's listener.
	conv                  *reconcile.Convergers
	keysAfter             string // the keys converger's place: the last ref it took (under mu)
	pushMax               time.Duration
	cleanBudget, cleanRun time.Duration
	listenDash            func(dashcfg.Paths) (net.Listener, error)
}

func newDaemon(p nodecfg.Paths, ag nodeAgent) *daemon {
	d := &daemon{p: p, ag: ag,
		nftCheck:    func(ctx context.Context) error { return nft.Check(ctx, p) },
		bridgeNF:    nft.EnsureBridgeNF,
		listTenants: runningTenants,
		containers:  dockerx.ListContainers,
		now:         time.Now,
		slots:       4, budget: 180 * time.Second, retryEvery: 60 * time.Second,
		healthWait: 90 * time.Second, checkEvery: 2 * time.Second, verifyMax: 75 * time.Second,
		driftEvery: 10 * time.Second, holdMax: agent.DriftHoldMax, grace: 10 * time.Second,
		archEvery: bklimit.PushInterval, archCall: 5 * time.Second, takeUpMax: 20 * time.Second,
		pending: map[string]bool{}, drained: map[string]bool{}, wake: make(chan struct{}, 1),
		neverPush: map[string]time.Time{}, neverRepl: map[string]time.Time{}, archFail: map[string]time.Time{},
		tlDue: map[string]bool{}, pushMax: pushMax, cleanBudget: cleanupBudget, cleanRun: cleanupRun, listenDash: dashsock.Listen}
	d.conv = d.convergers()
	d.setKeySource()
	return d
}

// serveCmd runs the daemon until SIGTERM or SIGINT. Exit 0 after a signal,
// 1 when start-up fails (the supervisor starts it again), 2 on usage.
func serveCmd(args []string) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: supapaced serve")
		return 2
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(stderr, nil)))
	fatal := func(what string, err error) int {
		slog.Error("serve: "+what, "err", clean(err))
		return 1
	}
	if err := pgsock.CheckEnv(); err != nil {
		return fatal("environment", err)
	}
	cfg, err := nodecfg.Load(paths.NodeJSON())
	if err != nil {
		return fatal("node configuration", err)
	}
	if cfg.NoFlowLimits { // said at every start: the operator set it, and it is not the usual node
		slog.Warn(nodecfg.NoFlowLimitsWarning)
	}
	kek, err := secrets.LoadKEK(paths.KEK())
	if err != nil {
		return fatal("key-encryption key", err)
	}
	ag := agent.New(cfg, paths)
	d := newDaemon(paths, ag)
	d.cfg = cfg
	d.nftEnsure = func(ctx context.Context, held func() bool) (bool, error) {
		return nft.EnsureRulesUnless(ctx, paths, cfg, held)
	}
	d.connect = func(ctx context.Context) (*backend, error) {
		st, err := openStore(ctx, paths, cfg)
		if err != nil {
			return nil, err
		}
		// The control plane's stanza passphrase: made by init, and here on a
		// node initialised before it existed. A file that does not open is
		// kept as it is; the control plane's jobs then fail and say so.
		if _, err := offsite.EnsureControlPlanePass(paths, kek); err != nil {
			slog.Error("serve: the control plane's stanza passphrase", "err", clean(err))
		}
		return wire(d, st, ag, kek, cfg, paths), nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		<-ctx.Done()
		stop() // a second signal ends the process during the bounded shutdown
	}()
	return d.serve(ctx)
}

// fullAgent is the node agent as the daemon, the operation worker and the
// job runner use it; *agent.Agent satisfies it.
type fullAgent interface {
	nodeAgent
	saga.Agent
	backup.Agent
}

// wire builds, on an open store, the operation worker, the job runner whose
// Projects are the worker's specs and this daemon's pending set, and the
// endpoint resolver.
func wire(d *daemon, st *store.Store, ag fullAgent, kek secrets.KEK, cfg nodecfg.Config, p nodecfg.Paths) *backend {
	rn := saga.New(st, ag, kek, cfg, p)
	res := newResolver(cfg, p, kek)
	bk, ledger := backup.New(st, ag, projects{d, rn}, kek, cfg, p), &ledgerJobs{ag: ag, res: res}
	// A fetch from another node's location reaches it through the resolver's set.
	bk.SetForeign(ledger.addrs)
	be := &backend{st: st, rn: rn, bk: bk, res: res, fleet: ledger, close: st.Close,
		// The set as `escrow show` and `escrow ack` build it, read from the
		// daemon's own store; only its "rest" part is kept.
		escrow: func(ctx context.Context) ([]byte, error) {
			all, key, rest, err := nodeEscrow(ctx, p, cfg, kek, st, time.Now())
			clear(all)
			clear(key)
			return rest, err
		},
		api:  func(o adminapi.Ops) http.Handler { return adminapi.New(st, kek, o, cfg.Domain, p) },
		dash: dashpush.New(st, cfg, p)}
	wireAlerts(be, d, st, ag, kek, cfg, p)
	// The node's membership, read from its files at each use: on a node in
	// no fleet both stand idle.
	fe := newFleetNode(d)
	d.fleet, d.sealer = fe, newFleetSealer(fe)
	d.records = store.NewRecords(st, kek)
	if cfg.StudioDomain != "" {
		be.code = newCodeExchange(st, kek, cfg.StudioDomain)
	}
	return be
}

// The store's records are what the worker moves a project with.
var _ saga.Records = (*store.Records)(nil)

// fleetClaimExisting brings the projects this node served before it was in a
// fleet into the ledger, a step each call: it signs their first claims for
// the coordinator to publish, and takes in those it reads back as published.
// On a node in no fleet it does nothing.
func (d *daemon) fleetClaimExisting(ctx context.Context) {
	fe, ok := d.fleet.(*fleetEngine)
	if !ok || !fe.Member() {
		return
	}
	if lost, err := d.nodeLost(ctx); err != nil || lost {
		return // lost, or not known: nothing is signed this round
	}
	n, err := fe.claimExisting(ctx)
	if err != nil {
		slog.Warn("fleet: the claims of the projects this node served before it joined; tried again at the next round", "err", clean(err))
	}
	if n > 0 {
		slog.Info("fleet: signed the first claims of projects this node served before it joined; `supapace fleet ledger sync` publishes them", "claims", n)
	}
}

// projects is the job runner's view of the projects (backup.Projects).
type projects struct {
	d  *daemon
	rn runner
}

func (p projects) SpecFor(ctx context.Context, ref string) (agent.Spec, error) {
	return p.rn.SpecFor(ctx, ref)
}

// Adopted: not in the pending set. After a recovery every listed project is
// pending until its restore has put it on this node.
func (p projects) Adopted(ref string) bool { return !p.d.isPending(ref) }

// openStore opens, migrates and registers the node in the control-plane
// database, retrying while the server that EnsureControlPlaneDB started
// comes up (its first start initialises the data directory).
func openStore(ctx context.Context, p nodecfg.Paths, c nodecfg.Config) (*store.Store, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	for {
		st, err := func() (*store.Store, error) {
			octx, ocancel := context.WithTimeout(ctx, 10*time.Second)
			defer ocancel()
			st, err := store.Open(octx, filepath.Join(p.CPDir(), "sock"))
			if err != nil {
				return nil, err
			}
			if err = st.Migrate(octx); err == nil {
				err = st.EnsureNode(octx, c)
			}
			if err != nil {
				st.Close()
				return nil, err
			}
			return st, nil
		}()
		if err == nil {
			return st, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("control-plane store: %w", err)
		case <-time.After(time.Second):
		}
	}
}

// serve is the start-up order, then the daemon's life until ctx ends.
func (d *daemon) serve(ctx context.Context) int {
	lock, err := claimRunDir(d.p.AdminSock())
	if err != nil {
		slog.Error("serve: refusing to start", "err", clean(err))
		return 1
	}
	defer lock.Close()
	d.setWakeDir()
	nftOK, ok := d.boot(ctx)
	if !ok {
		if ctx.Err() != nil {
			return 0
		}
		return 1
	}
	defer d.close()
	// The slice hold and the clean-up's delay, before the worker, the
	// convergers or the admin API can run.
	d.setDashboardSettings()

	if d.be.bk != nil {
		// The saved address set, when it can be read, before any job; then
		// every job container, recovery cluster and job file of the last run
		// is removed and its running jobs ended, before the worker resumes an
		// operation and before a lane picks a job.
		d.handOffsite()
		if err := d.be.bk.Start(ctx); err != nil {
			slog.Error("serve: backup jobs of the last run", "err", clean(err))
			return 1
		}
		d.rn.SetJobs(d.be.bk)
		d.rn.SetRecoverer(d.ag)
		if err := d.queueControlPlane(ctx); err != nil {
			slog.Error("serve: the control plane's stanza; tried again by the backup round", "err", clean(err))
		}
	}
	// Before the worker resumes an operation: its steps ask the fleet's gate.
	d.rn.SetFleet(d.fleet)
	d.rn.SetSealer(d.sealer)
	d.rn.SetRecords(d.records)
	// A writer of the agent outside an operation writes a route only through
	// the runner's lock-and-state rule.
	d.ag.SetRouteRewriter(d.rn.RewriteRoute)
	d.serveWake(ctx)
	// The dashboard file before the gateway that reads it: its files are in
	// place since boot, so the gateway is made once, with its dashboard class.
	if _, err := d.push(ctx); err != nil {
		slog.Error("serve: the dashboard push; repeated by every round", "err", clean(err))
	}
	if err := d.ag.EnsureGateway(ctx); err != nil {
		slog.Error("gateway", "err", clean(err))
	}
	if err := d.rn.ResumeAll(ctx); err != nil {
		slog.Error("serve: resuming operations", "err", clean(err))
		return 1
	}
	ln, err := listenAdmin(d.p.AdminSock())
	if err != nil {
		slog.Error("serve: admin socket", "err", clean(err))
		return 1
	}
	srv := &http.Server{Handler: d.api(d.adminOps()),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: d.verifyMax + 15*time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10,
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn)}
	var wg sync.WaitGroup
	run := func(f func()) { wg.Add(1); go func() { defer wg.Done(); f() }() }
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	run(func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("admin socket", "err", clean(err))
		}
	})
	dashSrv, dashLn := d.dashSocket()
	if dashSrv != nil {
		run(func() {
			if err := dashSrv.Serve(dashLn); err != nil && !errors.Is(err, net.ErrClosed) {
				slog.Error("dashboard socket", "err", clean(err))
			}
		})
	}
	run(func() { d.driftLoop(wctx) })
	run(func() { d.rn.Run(wctx) })
	run(func() { d.ensureLoop(wctx) })
	run(func() { d.fleetCheckLoop(wctx) })
	run(func() { d.importTTLLoop(wctx) })
	d.runAlerts(wctx, run)
	if d.be.bk != nil {
		if r := d.be.res; r != nil {
			r.onChange = func([]netip.AddrPort) { d.handOffsite() }
			run(func() { r.run(wctx) })
		}
		run(func() { d.be.bk.Run(wctx) })
		run(func() { d.backupLoop(wctx) })
	}
	slog.Info("serving", "socket", d.p.AdminSock(), "nft_ok", nftOK, "containment_failed", d.ag.ContainmentFailed())

	<-ctx.Done()
	slog.Info("stopping: tenant containers are left running; a running backup job is stopped and ended at the next start")
	sctx, scancel := context.WithTimeout(context.Background(), d.grace)
	if err := srv.Shutdown(sctx); err != nil {
		srv.Close() // handlers still running past the grace: cut them
	}
	scancel()
	if dashLn != nil {
		dashLn.Close() // its requests are bounded at 2 s each
	}
	cancel()
	wg.Wait()
	d.bg.Wait()
	return 0
}

// api is the admin handler; a backend without one (tests) answers 404.
func (d *daemon) api(o adminapi.Ops) http.Handler {
	if d.be.api == nil {
		return http.NotFoundHandler()
	}
	return d.be.api(o)
}

func (d *daemon) close() {
	if d.be.close != nil {
		d.be.close()
	}
}

// claimRunDir runs before anything else touches the node. It makes sure the
// directory of the admin socket is a real directory owned by this uid with
// mode 0700, takes an exclusive lock there held until the process ends
// (a second daemon refuses here, before any drain or stop), and refuses a
// socket path that holds anything but a socket.
func claimRunDir(sock string) (*os.File, error) {
	dir := filepath.Dir(sock)
	if err := checkRunDir(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "serve.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another supapaced serve is running (%s is locked)", f.Name())
		}
		return nil, err
	}
	if err := checkSocketPath(sock); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// checkRunDir creates dir 0700 when absent and refuses anything but a real
// directory owned by this uid that no one else can enter.
func checkRunDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 || int(fi.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return fmt.Errorf("%s must be a directory owned by uid %d with mode 0700 (is %v)", dir, os.Geteuid(), fi.Mode())
	}
	return nil
}

// checkSocketPath refuses a path that exists and is not a socket.
func checkSocketPath(path string) error {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case fi.Mode().Type() != fs.ModeSocket:
		return fmt.Errorf("%s exists and is not a socket (%v): refusing to replace it", path, fi.Mode().Type())
	}
	return nil
}

// listenAdmin listens on the admin socket, mode 0600 in a directory only
// its owner can enter. It refuses a path that exists and is not a socket,
// and a socket another daemon still answers on; a stale socket is removed.
func listenAdmin(path string) (net.Listener, error) {
	if err := checkRunDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := checkSocketPath(path); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); err == nil {
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("%s: another daemon is serving on it", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// runningTenants lists the running cluster and PostgREST containers.
func runningTenants(ctx context.Context) ([]string, error) {
	var names []string
	for _, role := range []string{"cluster", "postgrest"} {
		cs, err := dockerx.ListContainers(ctx, "supapace.role="+role)
		if err != nil {
			return nil, err
		}
		for _, c := range cs {
			if c.Running {
				names = append(names, c.Name)
			}
		}
	}
	return names, nil
}

// clean is an error's text as it may be logged: control characters removed,
// at most 1 KiB (it can carry Docker's or a cluster's words).
func clean(err error) string { return pgsock.Sanitize(err.Error(), 1024) }

// ensureServices is the service round (agent.EnsureServices), in every
// round of the ensure loop, the first at the start included, within the
// round's budget; a failure is logged and tried again at the next round.
func (d *daemon) ensureServices(ctx context.Context) {
	sctx, cancel := context.WithTimeout(ctx, d.budget)
	defer cancel()
	if err := d.ag.EnsureServices(sctx, d.liveChecked); err != nil {
		slog.Warn("repair: the services' round; retried at the next round", "err", clean(err))
	}
	// Realtime's registry: a tenant row it lost is written again, a bounded
	// number of projects a round.
	if rh, ok := d.rn.(interface {
		RehydrateRealtime(context.Context) (int, error)
	}); ok {
		n, err := rh.RehydrateRealtime(sctx)
		if n > 0 {
			slog.Info("repair: Realtime's registry: tenant rows written again", "projects", n)
		}
		if err != nil {
			slog.Warn("repair: Realtime's registry; retried at the next round", "err", clean(err))
		}
	}
}
