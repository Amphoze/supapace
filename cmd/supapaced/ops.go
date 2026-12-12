package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/backup"
	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/nodefs"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/store"
)

// ops is the admin API's view of the daemon (adminapi.Ops).
type ops struct{ d *daemon }

// Submit queues a restart, delete or restore through the worker. A project
// not yet adopted since boot (or since the last containment failure) is
// refused — but not its restore, nor the delete of a project left restoring:
// on a node that holds nothing of a project the adoption cannot succeed, and
// those two are the ways forward.
func (o ops) Submit(ctx context.Context, kind, ref string, params json.RawMessage) (int64, error) {
	o.d.takeUpDeclaration(ctx) // the worker judges by the store's declaration: by the one on disk now
	if lost, err := o.d.nodeLost(ctx); err != nil {
		return 0, err
	} else if lost {
		return 0, adminapi.ErrNodeLost
	}
	if err := o.NotAdopted(ref); err != nil && kind != "restore" {
		p, gerr := o.d.st.GetProject(ctx, ref)
		if kind != "delete" || gerr != nil || p.State != "restoring" {
			return 0, err
		}
	}
	id, err := o.d.rn.Submit(ctx, kind, ref, params)
	if err == nil && kind == "delete" {
		// The project leaves the dashboard file once its delete has marked it
		// deleting; whatever this push misses, the next round's makes.
		if _, perr := o.d.push(ctx); perr != nil {
			slog.Warn("dashboard push after a delete; repeated by the next round", "ref", ref, "err", clean(perr))
		}
	}
	return id, err
}

// NotAdopted refuses a change of a project not yet adopted since boot (or
// since the last containment failure) with store.ErrConflict, and asks for
// a round now: the caller's next try need not wait for the timer. Submit
// and the admin API's service and password changes ask it.
func (o ops) NotAdopted(ref string) error {
	if !o.d.isPending(ref) {
		return nil
	}
	o.d.signalEnsure()
	return fmt.Errorf("%w: not yet adopted", store.ErrConflict)
}

// NodeLost reports whether this node stores its own valid loss declaration;
// an error (fleet.ErrLostUnknown) when that could not be read.
func (o ops) NodeLost(ctx context.Context) (bool, error) { return o.d.nodeLost(ctx) }

// StudioDomain is the node's studio domain; "" on a node without one.
func (o ops) StudioDomain() string { return o.d.cfg.StudioDomain }

// DashboardMCP is the deployment's switch of the project MCP endpoint.
func (o ops) DashboardMCP() bool { return o.d.cfg.DashboardMCP }

// PushDashboard writes the dashboard file within pushMax; generation 0 means
// no file is in force.
func (o ops) PushDashboard(ctx context.Context) (int64, error) { return o.d.push(ctx) }

// DashboardInForce compares the file on disk with the store's rendering.
func (o ops) DashboardInForce(ctx context.Context) (int64, bool, error) { return o.d.inForce(ctx) }

func (o ops) Abort(ctx context.Context, ref string) (int64, error) { return o.d.rn.Abort(ctx, ref) }

// VerifyProject reads the project's host-side facts (its containers and its
// route), then opens one session to its cluster. The failing host-side rows
// come first in the drift; the session's operational facts decide the code;
// when the session passes, a failing host-side row makes the check fail with
// code internal and those rows in the message.
func (o ops) VerifyProject(ctx context.Context, ref string) (code, message string, drift []nodecfg.CheckResult) {
	ctx, cancel := context.WithTimeout(ctx, o.d.verifyMax)
	defer cancel()
	spec, err := o.d.rn.SpecFor(ctx, ref)
	var host []string
	if err == nil {
		rows := o.d.ag.CheckHost(ctx, spec)
		rows = append(rows, o.d.ag.CheckServices(ctx, spec)...)
		for _, r := range rows {
			if !r.OK {
				host = append(host, r.Name+": "+r.Detail)
			}
		}
		drift, err = o.d.ag.CheckCluster(ctx, spec)
		drift = append(rows, drift...)
	}
	switch {
	case err == nil && len(host) > 0:
		return "internal", pgsock.Sanitize("host-side: "+strings.Join(host, "; "), 1024), drift
	case err == nil:
		return "", "", drift
	case errors.Is(err, pgsock.ErrPeer):
		code = "peer"
	case pgsock.IsBudget(err):
		code = "timeout"
	default:
		code = "internal"
	}
	return code, clean(err), drift
}

// NodeCheck is the agent's rows followed by the daemon's own, which need the
// store. The daemon's rows never fail: each states a fact in its detail.
func (o ops) NodeCheck(ctx context.Context) []nodecfg.CheckResult {
	ctx, cancel := context.WithTimeout(ctx, o.d.verifyMax)
	defer cancel()
	return slices.Concat(o.d.ag.NodeCheck(ctx), o.d.backupRows(ctx), o.d.alertRows(ctx), o.d.imageRows(ctx))
}

func (o ops) ContainmentOK() bool { return !o.d.ag.ContainmentFailed() }

// DiskUsage reads the uid's user-quota accounting on the projects mount (at
// layout 2 from the quota report, which also has the repository's).
func (o ops) DiskUsage(ctx context.Context, uid int) (int64, error) {
	ps, err := o.d.st.ListProjects(ctx)
	if err != nil {
		return 0, err
	}
	for _, p := range ps {
		if p.UID != nil && *p.UID == uid && p.Config.Layout == 2 {
			return o.d.ag.DiskUsage(ctx, agent.Spec{Ref: p.Ref, UID: uid, Layout: 2})
		}
	}
	return nodefs.DiskUsage(ctx, o.d.p, uid)
}

// RepoSpace is the repository filesystem's size and free room, in MiB: a
// create and the raise of a project to layout 2 are refused without room.
func (o ops) RepoSpace(ctx context.Context) (sizeMB, freeMB int64, err error) {
	return o.d.ag.RepoSpace(ctx)
}

// Offsite is the state of the off-site declaration as it is on disk now:
// undeclared, partial or declared. While the declaration cannot be read, the
// state the job runner was last given.
func (o ops) Offsite() string {
	_, st, _ := o.d.declaration()
	return st
}

// TakeUp takes up a declaration written since the last hand-over, as Submit
// does: the create handler calls it before it reads the state.
func (o ops) TakeUp(ctx context.Context) { o.d.takeUpDeclaration(ctx) }

// declaration loads the off-site declaration; on an error (or in a daemon
// without a resolver) the state is the job runner's.
func (d *daemon) declaration() (offsite.Declaration, string, error) {
	if d.be.res != nil {
		dcl, st, err := d.be.res.load(d.be.res.paths, d.be.res.kek)
		if err == nil {
			return dcl, string(st), nil
		}
		return offsite.Declaration{}, d.be.bk.Offsite(), err
	}
	if d.be.bk != nil {
		return offsite.Declaration{}, d.be.bk.Offsite(), nil
	}
	return offsite.Declaration{}, string(offsite.StateUndeclared), nil
}

// handOffsite gives the job runner the declaration and the address set the
// tables hold. A set or a declaration that cannot be read is unknown, never
// empty: the runner keeps what it has. One hand-over at a time, so that the
// runner never ends with an older declaration than the last one read.
func (d *daemon) handOffsite() {
	if d.be.res == nil {
		return
	}
	d.handMu.Lock()
	defer d.handMu.Unlock()
	dcl, st, set, err := d.be.res.current()
	if err != nil {
		slog.Warn("offsite: the declaration or the saved address set cannot be read; the job runner keeps what it has", "err", clean(err))
		return
	}
	d.be.bk.SetOffsite(dcl, st, set)
	d.handed, d.handedAny = dcl, true
}

// takeUpDeclaration makes the job runner hold the declaration that is on disk
// now, when it is not the one last handed to it: a declaration written while
// the daemon runs is otherwise taken up only at the resolver's next round,
// and what is asked in between would be judged by the old one. The
// resolver's loop is asked for a round at once — it installs the endpoint's
// addresses when they changed and hands over itself — and waited for within
// takeUpMax; then the declaration is handed over as by every round. A
// declaration that cannot be read changes nothing.
func (d *daemon) takeUpDeclaration(ctx context.Context) {
	if d.be == nil || d.be.res == nil {
		return
	}
	dcl, _, err := d.declaration()
	d.handMu.Lock()
	same := d.handedAny && dcl == d.handed
	d.handMu.Unlock()
	if err != nil || same {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, d.takeUpMax)
	defer cancel()
	done := make(chan struct{})
	select {
	case d.be.res.kick <- done:
		select {
		case <-done:
		case <-ctx.Done():
		}
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		slog.Warn("offsite: the resolver's round did not end in time; the new declaration is handed over with the address set the tables hold", "waited", d.takeUpMax.String())
	}
	d.handOffsite()
}

// ───────── the control plane's stanza ─────────

const cpSubject = nodecfg.ControlPlaneSubject

// queueControlPlane makes the control plane's backup-state row and queues what
// its backups still lack — the stanza's creation, the first full backup and
// a check — each only while none of its kind is queued or running.
func (d *daemon) queueControlPlane(ctx context.Context) error {
	if err := d.st.EnsureBackupState(ctx, cpSubject); err != nil {
		return err
	}
	bs, err := d.st.GetBackupState(ctx, cpSubject)
	if err != nil {
		return err
	}
	kinds := []string{"stanza-create", "backup", "check"}
	if bs.StanzaCreated {
		sets, err := d.st.ListSets(ctx, cpSubject)
		if err != nil || len(sets) > 0 {
			return err
		}
		kinds = kinds[1:]
	}
	for _, k := range kinds {
		if last, ok, err := d.st.LastJob(ctx, cpSubject, k); err != nil {
			return err
		} else if ok && (last.State == "queued" || last.State == "running") {
			return nil // this pass is still on its way
		}
	}
	disk, repo := nodecfg.CPQuotas(d.cfg, d.p)
	for _, k := range kinds {
		dl, err := bklimit.Deadline(k, disk, repo)
		if err != nil {
			return err
		}
		if _, err := d.st.SubmitJob(ctx, store.NewJob{Subject: cpSubject, Lane: "backup", Kind: k, DeadlineS: int(dl / time.Second)}); err != nil {
			return err
		}
	}
	slog.Info("control plane: backup jobs queued", "kinds", strings.Join(kinds, ","))
	return nil
}

// ───────── the backup round ─────────

// backupLoop runs backupRound at once and then every archEvery, one round at
// a time, until ctx ends.
func (d *daemon) backupLoop(ctx context.Context) {
	ticks := d.archTicks
	if ticks == nil {
		t := time.NewTicker(d.archEvery)
		defer t.Stop()
		ticks = t.C
	}
	for first := true; ; first = false {
		if !first {
			d.handOffsite() // a declaration changed without its addresses (new credentials)
			if err := d.queueControlPlane(ctx); err != nil && ctx.Err() == nil {
				slog.Error("control plane: queuing its backup jobs", "err", clean(err))
			}
		}
		d.backupRound(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticks:
		}
	}
}

// backupRound is one round of the daemon's own look at the backups, inside
// one push interval: since when each subject — the control plane and every
// active or restarting project at layout 2 that has a backup-state row — has
// never completed a push or, with the store declared, a replication; and,
// for the control plane and every served project whose stanza exists, whether
// its server reports its archive command failing. The server's word is read
// in a session of its own per subject, at most four at a time, and decides
// only a notice on that subject and a count in the node check.
func (d *daemon) backupRound(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, d.archEvery)
	defer cancel()
	ps, err := d.st.ListProjects(ctx)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("backup round: listing projects; the lag ages stay as they are", "err", clean(err))
		}
		return
	}
	declared := d.be.bk != nil && d.be.bk.Offsite() == string(offsite.StateDeclared)
	now := d.now()
	seen, asked := map[string]bool{}, map[string]bool{} // asked: served, and its stanza exists or its row could not be read
	var check []string                                  // the subjects whose archiver is asked
	subject := func(name string, served bool) {
		bs, err := d.st.GetBackupState(ctx, name)
		if errors.Is(err, store.ErrNotFound) {
			return
		}
		seen[name], asked[name] = true, served
		if err != nil {
			return // not known this round: its ages stay
		}
		d.mu.Lock()
		since(d.neverPush, name, bs.LastPushOK == nil, now)
		since(d.neverRepl, name, declared && bs.LastReplOK == nil, now)
		d.mu.Unlock()
		if asked[name] = served && bs.StanzaCreated; asked[name] {
			check = append(check, name)
		}
	}
	subject(cpSubject, true)
	for _, p := range ps {
		// Layout 2 only: a switch that rolled back leaves a row at layout 1.
		if p.Config.Layout == 2 && (p.State == "active" || p.State == "restarting") {
			subject(p.Ref, p.State == "active" && !d.isPending(p.Ref))
		}
	}
	d.mu.Lock()
	for _, m := range []map[string]time.Time{d.neverPush, d.neverRepl} {
		for name := range m {
			if !seen[name] {
				delete(m, name)
			}
		}
	}
	for name := range d.archFail {
		if !asked[name] {
			delete(d.archFail, name) // no longer served: nothing is asked, nothing is counted
		}
	}
	d.mu.Unlock()
	if d.ag.ContainmentFailed() {
		return // every cluster is stopped: nothing to ask
	}
	slots := make(chan struct{}, d.slots)
	var wg sync.WaitGroup
	for _, name := range check {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Go(func() {
			defer func() { <-slots }()
			d.archiveCheck(ctx, name, now)
		})
	}
	wg.Wait()
}

// since keeps in m the time name was first seen in the state, and forgets
// it when the state no longer holds.
func since(m map[string]time.Time, name string, holds bool, now time.Time) {
	if !holds {
		delete(m, name)
	} else if _, ok := m[name]; !ok {
		m[name] = now
	}
}

// archiveCheck asks one subject's server whether its archive command is
// failing, within archCall. Failing: the age starts at the first such answer
// and, once it has lasted longer than the push-lag threshold, the notice is
// raised at each check. Not failing: the age is cleared. A session that
// fails or runs out of time is "not known" and leaves the age as it is.
func (d *daemon) archiveCheck(ctx context.Context, name string, now time.Time) {
	ctx, cancel := context.WithTimeout(ctx, d.archCall)
	defer cancel()
	var failing bool
	var err error
	if name == cpSubject {
		failing, err = d.st.ArchiveFailing(ctx)
	} else {
		var spec agent.Spec
		if spec, err = d.rn.SpecFor(ctx, name); err == nil {
			failing, err = d.ag.ArchiveFailing(ctx, spec)
		}
	}
	if err != nil {
		return
	}
	d.mu.Lock()
	since(d.archFail, name, failing, now)
	first, counted := d.archFail[name]
	d.mu.Unlock()
	if counted && now.Sub(first) > bklimit.PushLagShown {
		slog.Warn("archive command failing", "subject", name, "since", first.UTC().Format(time.RFC3339))
		if err := d.st.Notice(ctx, name, "archive-failing", "the server reports its archive command failing since "+first.UTC().Format(time.RFC3339)); err != nil {
			slog.Error("raising the archive-failing notice", "subject", name, "err", clean(err))
		}
	}
}

// older counts the subjects of m seen for longer than d.
func older(m map[string]time.Time, now time.Time, d time.Duration) (n int) {
	for _, t := range m {
		if now.Sub(t) > d {
			n++
		}
	}
	return n
}

// ───────── the daemon's node-check rows ─────────

// readSmall reads a file of the daemon's own configuration directory, at
// most 1 MiB.
func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// lastCheck reads the record of the last off-site check: its summary, and
// whether it passed — every row true, for the endpoint declared now.
func (d *daemon) lastCheck(endpoint string) (summary string, passed bool) {
	b, err := readSmall(d.p.OffsiteCheck())
	if errors.Is(err, fs.ErrNotExist) {
		return "no off-site check has run", false
	}
	var rec checkDoc
	if err == nil {
		err = json.Unmarshal(b, &rec)
	}
	if err != nil {
		return "the record of the last off-site check cannot be read", false
	}
	bad := 0
	for _, r := range rec.Rows {
		if r.OK == nil || !*r.OK {
			bad++
		}
	}
	at := "last off-site check " + pgsock.Sanitize(rec.At, 40) + ": "
	switch {
	case rec.Endpoint != endpoint:
		return at + "made for another endpoint than the one declared", false
	case bad > 0 || len(rec.Rows) == 0:
		return at + fmt.Sprintf("%d of %d rows not passed", bad, len(rec.Rows)), false
	}
	return at + fmt.Sprintf("passed (%d rows)", len(rec.Rows)), true
}

// escrowAcked reports whether the escrow set as it would be printed now is
// the one acknowledged: the hash of its "rest" part, by the one function the
// acknowledgement was written with, against the acknowledged hash.
func (d *daemon) escrowAcked(ctx context.Context) (acked bool, why string) {
	if d.be.escrow == nil {
		return false, "this build prints no escrow set"
	}
	rest, err := d.be.escrow(ctx)
	defer clear(rest) // it holds what only the set itself may show
	if err != nil {
		return false, "the escrow set cannot be built: " + pgsock.Sanitize(err.Error(), 256)
	}
	hash, err := offsite.EscrowRestHash(rest)
	if err != nil {
		return false, "the escrow set cannot be hashed"
	}
	have, err := readSmall(d.p.EscrowAcked())
	if err != nil || strings.TrimSpace(string(have)) != hash {
		return false, "run 'supapaced escrow show', store the set, then 'supapaced escrow ack'"
	}
	return true, ""
}

// backupRows are the daemon's rows of the node check. Each is OK with its
// fact in the detail — a failing row would read as a node that is not
// contained — and a fact that cannot be read says so.
func (d *daemon) backupRows(ctx context.Context) []nodecfg.CheckResult {
	row := func(name, format string, a ...any) nodecfg.CheckResult {
		return nodecfg.CheckResult{Name: name, OK: true, Detail: pgsock.Sanitize(fmt.Sprintf(format, a...), 1024)}
	}
	unknown := func(err error) string { return "not known: " + pgsock.Sanitize(err.Error(), 256) }
	var notReady []string

	// offsite
	dcl, state, derr := d.declaration()
	shown := map[string]string{"partial": "partly declared"}[state]
	if shown == "" {
		shown = state
	}
	if derr != nil {
		shown += " (the declaration cannot be read)"
	}
	summary, passed := d.lastCheck(dcl.Endpoint)
	rows := []nodecfg.CheckResult{row("offsite", "%s; %s", shown, summary)}
	if state != string(offsite.StateDeclared) || derr != nil {
		notReady = append(notReady, "off-site store not declared")
	}

	// escrow
	inc := "not known"
	if bs, err := d.st.GetBackupState(ctx, cpSubject); err == nil {
		inc = bs.Incarnation
	}
	if acked, why := d.escrowAcked(ctx); acked {
		rows = append(rows, row("escrow", "acknowledged for control-plane incarnation %s", inc))
	} else {
		rows = append(rows, row("escrow", "not acknowledged for control-plane incarnation %s: %s", inc, why))
		notReady = append(notReady, "escrow set not acknowledged")
	}
	if !passed {
		notReady = append(notReady, "off-site check not passed")
	}

	// repo-capacity: the quotas that can fill the repository filesystem — the
	// projects', the control plane's and the replicator's (twice the largest
	// project's, during a fetch) — against its size.
	capacity := row("repo-capacity", "%s", "not known")
	sum, largest, qerr := d.st.RepoQuotaTotals(ctx)
	size, free, serr := d.ag.RepoSpace(ctx)
	switch err := errors.Join(qerr, serr); {
	case err != nil:
		capacity.Detail = unknown(err)
		notReady = append(notReady, "repository capacity not known")
	default:
		_, cp := nodecfg.CPQuotas(d.cfg, d.p)
		f := nodecfg.RepoFactor(d.cfg)
		sum, largest = sum*int64(f), largest*f
		total := sum + int64(cp) + 2*int64(largest)
		capacity.Detail = fmt.Sprintf("quotas %d MiB (projects %d, control plane %d, replicator %d) on a filesystem of %d MiB, %d MiB free",
			total, sum, cp, 2*largest, size, free)
		if total > size {
			capacity.Detail += fmt.Sprintf("; overcommitted by %d MiB", total-size)
			notReady = append(notReady, "repository filesystem overcommitted")
		}
	}

	// backup-lag, and the projects that are not archived at all
	lag := row("backup-lag", "%s", "not known")
	ps, perr := d.st.ListProjects(ctx)
	overPush, overRepl, lerr := d.st.LagCounts(ctx, bklimit.PushLagShown, bklimit.ReplLagShown)
	if _, st, _ := d.declaration(); st == string(offsite.StateUndeclared) {
		overRepl = 0 // nothing is replicated to no store: no lag
	}
	if err := errors.Join(perr, lerr); err != nil {
		lag.Detail = unknown(err)
		notReady = append(notReady, "the projects' layout not known")
	} else {
		layout1 := 0
		for _, p := range ps {
			if p.State == "active" && p.Config.Layout != 2 {
				layout1++
			}
		}
		now := d.now()
		d.mu.Lock()
		neverPush, neverRepl := older(d.neverPush, now, bklimit.PushLagShown), older(d.neverRepl, now, bklimit.ReplLagShown)
		failing := older(d.archFail, now, bklimit.PushLagShown)
		d.mu.Unlock()
		lag.Detail = fmt.Sprintf("%d subjects over the push threshold (%ds), %d over the replication threshold (%ds); %d subjects never pushed, %d never replicated; %d subjects archive failing; %d projects not archived (layout 1)",
			overPush, int(bklimit.PushLagShown/time.Second), overRepl, int(bklimit.ReplLagShown/time.Second), neverPush, neverRepl, failing, layout1)
		if layout1 > 0 {
			notReady = append(notReady, fmt.Sprintf("%d active projects still at layout 1 (not archived, not backed up)", layout1))
		}
	}

	ready := row("real-data-ready", "yes")
	if len(notReady) > 0 {
		ready.Detail = "no: " + strings.Join(notReady, "; ")
	}
	return append(rows, ready, lag, d.cpQuotaRow(ctx), capacity, d.scheduleRow(ctx))
}

// scheduleRow names the subjects whose scheduled backups, checks or verifies
// are overdue (backup.Overdue): the control plane and the active projects
// with backups. A fact, never a failure.
func (d *daemon) scheduleRow(ctx context.Context) nodecfg.CheckResult {
	r := nodecfg.CheckResult{Name: "backup-schedule", OK: true}
	lister, ok := d.st.(interface {
		Schedule(context.Context) ([]store.SubjectSchedule, error)
	})
	if !ok {
		r.Detail = "not known"
		return r
	}
	rows, err := lister.Schedule(ctx)
	if err != nil {
		r.Detail = "not known: " + pgsock.Sanitize(err.Error(), 256)
		return r
	}
	var late []string
	served := 0
	cad := backup.CadenceOf(d.cfg, d.p)
	for _, x := range rows {
		if x.Subject != cpSubject && x.ProjectState != "active" {
			continue
		}
		served++
		if o := cad.Overdue(x.Subject, x, d.now()); len(o) > 0 && len(late) < 32 {
			late = append(late, x.Subject+" "+strings.Join(o, "+"))
		}
	}
	r.Detail = fmt.Sprintf("%d subjects scheduled, none overdue", served)
	if len(late) > 0 {
		r.Detail = fmt.Sprintf("%d subjects scheduled; overdue: %s", served, strings.Join(late, ", "))
	}
	return r
}

// cpFullKB: with less than this free under a quota the control plane is at
// it — the margin a project's disk quota is called full at.
const cpFullKB = agent.QuotaFullKB

// cpQuotaRow is the control plane's use of its two quotas, marked from half
// and when it is at one of them, where its database stops.
func (d *daemon) cpQuotaRow(ctx context.Context) nodecfg.CheckResult {
	r := nodecfg.CheckResult{Name: "control-plane-quota", OK: true}
	u, err := d.ag.QuotaUse(ctx, nodecfg.ControlPlaneUID)
	if err != nil {
		r.Detail = "not known: " + pgsock.Sanitize(err.Error(), 256)
		return r
	}
	part := func(what string, usedKB, hardKB int64) string {
		if hardKB <= 0 {
			return fmt.Sprintf("%s %d MiB, no quota set", what, usedKB>>10)
		}
		s := fmt.Sprintf("%s %d of %d MiB (%d%%)", what, usedKB>>10, hardKB>>10, usedKB*100/hardKB)
		switch {
		case usedKB+cpFullKB > hardKB:
			s += " FULL (less than 32 MiB free): the control-plane database stops at this quota; raise it in node.json"
		case usedKB*2 >= hardKB:
			s += " over half"
		}
		return s
	}
	r.Detail = part("data", u.DiskUsedKB, u.DiskHardKB) + ", " + part("repository", u.RepoUsedKB, u.RepoHardKB)
	return r
}

// The admin API's lost check is asked through this method's shape: a change
// to it must not leave the check silently unasked.
var _ interface {
	NodeLost(context.Context) (bool, error)
} = ops{}
