package backup

import (
	"context"
	"errors"
	"hash/fnv"
	"slices"
	"strconv"
	"time"

	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/store"
)

// The schedule: a full set every bklimit.FullEvery and a differential against
// it every bklimit.DiffEvery between, both at the subject's slot of the day;
// an expire whenever more full sets than KeepFulls are kept; a check every
// bklimit.CheckEvery and a verify every bklimit.VerifyEvery. Every due time is
// computed from the store's records — the sets, the last success of each
// kind, the jobs — never from this process's memory, so a restart neither
// loses nor repeats one: a slot missed while the daemon was down is run once
// after it starts, a subject's stagger later. Every job goes through the
// backup lane, one subject at a time (its slot), without an operation.
//
// Every interval is a share of the schedule's day: 24 h, or on a development
// node the node file's dev_schedule_day, so that a test sees weeks in
// minutes (Cadence).

// Cadence is the schedule's day.
type Cadence struct{ Day time.Duration }

// CadenceOf is the node's: dev_schedule_day on a development node, else 24 h.
func CadenceOf(c nodecfg.Config, p nodecfg.Paths) Cadence {
	if d, err := time.ParseDuration(c.DevScheduleDay); err == nil && d > 0 && nodecfg.DevNode(p) {
		return Cadence{Day: d}
	}
	return Cadence{Day: 24 * time.Hour}
}

// Of is d of a real day, as the same share of the cadence's day.
func (c Cadence) Of(d time.Duration) time.Duration {
	if c.Day == 24*time.Hour || c.Day <= 0 {
		return d
	}
	return time.Duration(float64(d) * float64(c.Day) / float64(24*time.Hour))
}

// schedStore is the store as the schedule pass reads it.
type schedStore interface {
	Schedule(context.Context) ([]store.SubjectSchedule, error)
	GetSettings(context.Context, string) (store.ProjectSettings, error)
	ListOperations(context.Context, string) ([]store.Operation, error)
	LastJob(ctx context.Context, subject, kind string) (store.Job, bool, error)
	SubmitJob(context.Context, store.NewJob) (int64, error)
}

// scheduledKinds are the kinds the pass submits, in the order it considers
// them: at most one is queued or running for a subject at a time.
var scheduledKinds = []string{"backup", "expire", "check", "verify"}

// hash32 is a subject's spread value: its slot's hour and minute when no
// hour is set, and its stagger after a daemon start.
func hash32(name string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(name))
	return h.Sum32()
}

// slotOf is the start of the subject's newest slot at or before now: its
// hour (UTC; from the ref when hour is nil) and a minute from the ref, of
// the cadence's day — whole days counted from the Unix epoch, a UTC
// midnight.
func (c Cadence) slotOf(name string, hour *int, now time.Time) time.Time {
	h := int(hash32(name) % 24)
	if hour != nil {
		h = *hour
	}
	m := int(hash32(name) / 24 % 60)
	off := c.Of(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute)
	since := now.UTC().Sub(time.Unix(0, 0).UTC()) - off
	days := since / c.Day
	if since < 0 && since%c.Day != 0 {
		days--
	}
	return time.Unix(0, 0).UTC().Add(days*c.Day + off)
}

// stagger is how long after a daemon start the subject's scheduled jobs wait.
func (c Cadence) stagger(name string) time.Duration {
	span := c.Of(bklimit.ScheduleStagger)
	if span <= 0 {
		return 0
	}
	return time.Duration(uint64(hash32(name)) % uint64(span))
}

// segNo is a segment name's position across timelines: its log and segment
// numbers as one count (16 MiB segments, 256 a log); -1 for no name.
func segNo(seg string) int64 {
	if len(seg) != 24 {
		return -1
	}
	log, err1 := strconv.ParseUint(seg[8:16], 16, 32)
	n, err2 := strconv.ParseUint(seg[16:], 16, 8)
	if err1 != nil || err2 != nil {
		return -1
	}
	return int64(log)<<8 | int64(n)
}

// advanced: something was written since the newest set — the archive holds
// more than one segment past the set's stop segment. The one segment after a
// set is the server's own: the checkpoint that follows the backup's segment
// switch, closed by archive_timeout. With no set, everything is new.
func advanced(x store.SubjectSchedule) bool {
	return x.NewestSetStopSegment == "" || segNo(x.NewestPushed) > segNo(x.NewestSetStopSegment)+1
}

// verifyNew: the repository took something since its last verify — a set
// finished after it, or WAL written since the newest set — or none was run.
// An idle project's repository is not read again.
func verifyNew(x store.SubjectSchedule) bool {
	return x.LastVerifyAt == nil || advanced(x) || x.NewestSetFinished != nil && x.NewestSetFinished.After(*x.LastVerifyAt)
}

// fullAt: a full falls on slot s — a full is owed, none is kept, or the
// newest is a FullEvery old, less half a day so that fulls fall on the same
// slot each week.
func (c Cadence) fullAt(x store.SubjectSchedule, s time.Time) bool {
	return x.FullDue || x.FullsKept == 0 || x.NewestFullStop == nil ||
		!x.NewestFullStop.After(s.Add(-(c.Of(bklimit.FullEvery) - c.Of(bklimit.DiffEvery)/2)))
}

// backupDue is the type of backup the subject is due for at its slot ("" none):
//   - "full" when a full is owed (full_due) or no full set is kept, at once;
//   - at a slot whose newest set is older than the slot, once something was
//     written since that set — a project nobody writes to takes no set and is
//     not counted late for it — "full" when a full falls on the slot, else
//     "diff";
//   - the control plane takes fulls only: a recovery from its escrow set
//     replays its archive from a full set.
func (c Cadence) backupDue(name string, x store.SubjectSchedule, slot time.Time) string {
	if x.FullDue || x.FullsKept == 0 {
		return "full"
	}
	if x.NewestSetFinished != nil && !x.NewestSetFinished.Before(slot) || !advanced(x) {
		return ""
	}
	if c.fullAt(x, slot) {
		return "full"
	}
	if name == nodecfg.ControlPlaneSubject {
		return ""
	}
	return "diff"
}

// KeepFor is how many full sets the subject keeps at now: retention_full when
// the node file sets it; else KeepFulls, or more when extra fulls (a
// restore's, a forced one) were taken — every full that stopped inside the
// retention window and the newest one before it, so that no expire shortens
// the window a node guarantees.
func (c Cadence) KeepFor(cfg nodecfg.Config, x store.SubjectSchedule, now time.Time) int {
	keep := nodecfg.KeepFulls(cfg, bklimit.FullEvery) // the retention and the week both unscaled
	d, err := time.ParseDuration(cfg.Retention)
	if cfg.RetentionFull > 0 || err != nil || d <= 0 {
		return keep
	}
	from, n := now.Add(-c.Of(d)), 1
	for _, s := range x.FullStops {
		if s.After(from) {
			n++
		}
	}
	return min(max(keep, n), nodecfg.MaxKeepFulls)
}

// since: t is nil or at least d before now.
func since(t *time.Time, d time.Duration, now time.Time) bool { return t == nil || now.Sub(*t) >= d }

// dueKind is the one kind the pass would submit for x at now, with the backup
// type for a backup ("" nothing). keep is the full sets kept; last gives the
// subject's last job of a kind (ok false: none).
func (c Cadence) dueKind(name string, x store.SubjectSchedule, slot, now time.Time, keep int,
	last func(kind string) (store.Job, bool)) (kind, typ string) {
	for _, k := range scheduledKinds {
		if j, ok := last(k); ok && busy(j) {
			return "", "" // one at a time: the next pass looks again
		}
	}
	retry := func(kind string, d time.Duration) bool {
		j, ok := last(kind)
		return !ok || now.Sub(j.CreatedAt) >= c.Of(d)
	}
	// An expire a daemon stop interrupted, before anything else: until one is
	// recorded the store names sets the repository may no longer hold.
	if j, ok := last("expire"); ok && j.State == "failed" && j.Code == "interrupted" {
		return "expire", ""
	}
	// An expire first: it frees the space the next backup takes, and a short
	// development day would otherwise give every pass to a backup.
	if x.FullsKept > keep && retry("expire", bklimit.ExpireHeldAfter) {
		return "expire", ""
	}
	// At most FullAttemptsPerDay a (real) day, and an hour apart.
	tries := bklimit.FullAttemptsPerDay * int(max(1, 24*time.Hour/c.Day))
	if t := c.backupDue(name, x, slot); t != "" && x.FullsToday < tries && retry("backup", bklimit.ScheduleRetry) {
		return "backup", t
	}
	switch {
	// A check, only when something was written since the newest set: the
	// check's own segment switch is then never what makes a project written
	// (the slot's set covers it), and an idle project takes no job at all.
	case x.Sets > 0 && advanced(x) && since(x.LastCheckOK, c.Of(bklimit.CheckEvery), now) && retry("check", bklimit.ScheduleRetry):
		return "check", ""
	case x.Sets > 0 && verifyNew(x) && since(x.LastVerifyAt, c.Of(bklimit.VerifyEvery), now) && retry("verify", bklimit.DiffEvery):
		// A verify reads the whole repository: one that ended without a verdict
		// (its deadline, a stop) is asked again a day later, not an hour.
		return "verify", ""
	}
	return "", ""
}

// schedulePass submits what each subject served is due for. A project takes
// a scheduled job only while it is active with no open operation; a slot
// missed before this process started waits the subject's stagger.
func (r *Runner) schedulePass(ctx context.Context, subs []subject) error {
	rows, err := r.ss.Schedule(ctx)
	if err != nil {
		return err
	}
	byName := map[string]store.SubjectSchedule{}
	for _, x := range rows {
		byName[x.Subject] = x
	}
	now, c := r.now(), r.cadence()
	var errs []error
	for _, s := range subs {
		x, ok := byName[s.name]
		if !ok {
			continue
		}
		if s.name != nodecfg.ControlPlaneSubject && x.ProjectState != "active" {
			continue
		}
		if now.Before(r.started.Add(c.stagger(s.name))) {
			continue
		}
		kind, typ, err := r.subjectDue(ctx, c, s.name, x, now, c.KeepFor(r.cfg, x, now))
		if err == nil && kind != "" {
			err = r.submitScheduled(ctx, s, kind, typ)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// cadence is the runner's: the node's (CadenceOf), unless a test set one.
func (r *Runner) cadence() Cadence {
	if r.cad.Day > 0 {
		return r.cad
	}
	return CadenceOf(r.cfg, r.p)
}

// subjectDue reads what dueKind needs of one subject: its hour, its open
// operations, its last jobs.
func (r *Runner) subjectDue(ctx context.Context, c Cadence, name string, x store.SubjectSchedule, now time.Time, keep int) (string, string, error) {
	var hour *int
	if name != nodecfg.ControlPlaneSubject {
		ops, err := r.ss.ListOperations(ctx, name)
		if err != nil {
			return "", "", err
		}
		if slices.ContainsFunc(ops, func(o store.Operation) bool { return slices.Contains(openStates, o.State) }) {
			return "", "", nil
		}
		set, err := r.ss.GetSettings(ctx, name)
		if err != nil {
			return "", "", err
		}
		if set.Backup != nil {
			hour = set.Backup.Hour
		}
	}
	lasts := map[string]store.Job{}
	var errs []error
	for _, k := range scheduledKinds {
		j, ok, err := r.ss.LastJob(ctx, name, k)
		if err != nil {
			errs = append(errs, err)
		} else if ok {
			lasts[k] = j
		}
	}
	if err := errors.Join(errs...); err != nil {
		return "", "", err
	}
	kind, typ := c.dueKind(name, x, c.slotOf(name, hour, now), now, keep, func(k string) (store.Job, bool) {
		j, ok := lasts[k]
		return j, ok
	})
	return kind, typ, nil
}

// submitScheduled queues one scheduled job; a backup with its type.
func (r *Runner) submitScheduled(ctx context.Context, s subject, kind, typ string) error {
	d, err := bklimit.Deadline(kind, s.diskMB, s.repoMB)
	if err != nil {
		return err
	}
	var params []byte
	if kind == "backup" {
		params = []byte(`{"type":"` + typ + `"}`)
	}
	_, err = r.ss.SubmitJob(ctx, store.NewJob{Subject: s.name, Lane: laneOf(kind), Kind: kind, Params: params, DeadlineS: int(d / time.Second)})
	if err == nil {
		r.log.Info("scheduled backup job", "subject", s.name, "kind", kind, "type", typ)
	}
	return err
}

// Plan is what `project backups` shows of a subject's schedule: when each
// kind is next due and the type of the next backup. A time not after now is
// due now (it runs at the next pass; a slot missed before a daemon start,
// after its stagger).
type Plan struct {
	Hour, Minute          int // the slot of the day, UTC
	NextBackup, NextFull  time.Time
	BackupType            string
	NextCheck, NextVerify time.Time
	Keep                  int
}

// PlanOf computes the plan of subject name from its records at now: the
// next backup now when one is due, else at the next slot (a full when a full
// falls on it); the next full at the first slot a full falls on — the
// control plane takes no other backup —; a check and a verify their
// interval after the last, now when there was none.
func (c Cadence) PlanOf(name string, x store.SubjectSchedule, hour *int, now time.Time, keep int) Plan {
	slot := c.slotOf(name, hour, now)
	p := Plan{Hour: int(hash32(name) % 24), Minute: int(hash32(name) / 24 % 60), Keep: keep, NextCheck: now, NextVerify: now}
	if hour != nil {
		p.Hour = *hour
	}
	due := c.backupDue(name, x, slot)
	p.NextFull = slot.Add(c.Day)
	for n := 0; !c.fullAt(x, p.NextFull) && n < 8; n++ {
		p.NextFull = p.NextFull.Add(c.Day)
	}
	switch {
	case due != "":
		p.NextBackup, p.BackupType = now, due
	case name == nodecfg.ControlPlaneSubject:
		p.NextBackup, p.BackupType = p.NextFull, "full"
	default:
		p.NextBackup, p.BackupType = slot.Add(c.Day), "diff"
		if c.fullAt(x, p.NextBackup) {
			p.BackupType = "full"
		}
	}
	if due == "full" {
		p.NextFull = now
	}
	if x.LastCheckOK != nil {
		p.NextCheck = x.LastCheckOK.Add(c.Of(bklimit.CheckEvery))
	}
	if x.LastVerifyAt != nil {
		p.NextVerify = x.LastVerifyAt.Add(c.Of(bklimit.VerifyEvery))
	}
	return p
}

// Overdue names what of a subject's schedule is late at now: "backup" when
// its newest set is older than its interval plus two hours — a differential
// a day for a project (bklimit.DeadmanMaxAge), a full a week for the control
// plane — although something was written since; "check" and "verify" when
// their last success is older than their interval plus a day.
func (c Cadence) Overdue(name string, x store.SubjectSchedule, now time.Time) []string {
	var late []string
	maxAge := c.Of(bklimit.DeadmanMaxAge)
	if name == nodecfg.ControlPlaneSubject {
		maxAge = c.Of(bklimit.FullEvery + bklimit.DeadmanMaxAge - bklimit.DiffEvery)
	}
	if newest := x.NewestSetFinished; newest != nil && now.Sub(*newest) > maxAge && advanced(x) {
		late = append(late, "backup")
	}
	if x.Sets > 0 && advanced(x) && x.LastCheckOK != nil && now.Sub(*x.LastCheckOK) > c.Of(bklimit.CheckEvery+bklimit.DiffEvery) {
		late = append(late, "check")
	}
	if x.Sets > 0 && verifyNew(x) && x.LastVerifyAt != nil && now.Sub(*x.LastVerifyAt) > c.Of(bklimit.VerifyEvery+bklimit.DiffEvery) {
		late = append(late, "verify")
	}
	return late
}

// deadman raises the page backup-deadman for every subject served whose
// backups are overdue, and clears it for every other one.
func (r *Runner) deadman(ctx context.Context, subs []subject) error {
	rows, err := r.ss.Schedule(ctx)
	if err != nil {
		return err
	}
	served := map[string]bool{}
	for _, s := range subs {
		served[s.name] = true
	}
	now, c := r.now(), r.cadence()
	var errs []error
	for _, x := range rows {
		if !served[x.Subject] {
			continue
		}
		if slices.Contains(c.Overdue(x.Subject, x, now), "backup") {
			age := int64(-1)
			if x.NewestSetFinished != nil {
				age = int64(now.Sub(*x.NewestSetFinished) / time.Hour)
			}
			errs = append(errs, r.st.RaiseAlert(ctx, x.Subject, "backup-deadman", "page", map[string]int64{"hours": age}))
		} else {
			errs = append(errs, r.st.ClearAlert(ctx, x.Subject, "backup-deadman"))
		}
		errs = append(errs, r.st.MarkSchedule(ctx, x.Subject, "deadman", now, true))
	}
	return errors.Join(errs...)
}
