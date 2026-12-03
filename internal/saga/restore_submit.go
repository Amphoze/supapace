package saga

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/pgconf"
	"github.com/Amphoze/supapace/internal/store"
)

// submitRestore applies the restore's rules — target, source, quota, in that
// order — from the store's record and the host's quota report, and only then
// queues the operation. params are {"to","timeline","from"}: to is latest, an
// RFC 3339 time or lsn:<hex>/<hex>; timeline 0 is the newest recorded one;
// from "" is the default. Every refusal wraps store.ErrConflict (a target the
// recovery pins refuse also pgconf.ErrGUCValue), except a target outside the
// window, which is a *store.WindowError. Nothing is written on a refusal.
func (r *Runner) submitRestore(ctx context.Context, ref string, params json.RawMessage) (int64, error) {
	var in struct {
		To        string `json:"to"`
		Timeline  int    `json:"timeline"`
		From      string `json:"from"`
		AcceptGap string `json:"accept_gap"`
	}
	// The decoder's text quotes the input: a fixed text instead.
	if strictJSON(params, &in) != nil || in.Timeline < 0 || in.Timeline > 1<<31-1 || in.From != "" && in.From != "local" && in.From != "offsite" ||
		in.AcceptGap != "" && !segmentRE.MatchString(in.AcceptGap) {
		return 0, fmt.Errorf("%w: restore parameters: want to, a timeline 1 to 2147483647 (0: the newest recorded), from local or offsite "+
			"and accept_gap a segment name", store.ErrConflict)
	}
	if in.AcceptGap != "" && in.To != "latest" {
		return 0, fmt.Errorf("%w: --accept-gap is taken with --to latest only", store.ErrConflict)
	}
	p, err := r.st.GetProject(ctx, ref)
	if err != nil {
		return 0, err
	}
	if p.State != "active" && p.State != "restarting" && p.State != "restoring" {
		return 0, fmt.Errorf("%w: restore needs an active project; it is %s", store.ErrConflict, p.State)
	}
	if p.Config.Layout != 2 {
		return 0, fmt.Errorf("%w: the project has no backups (layout 1): nothing of it can be restored; 'supapace project restart %s' turns them on", store.ErrConflict, ref)
	}
	tls, err := r.st.Timelines(ctx, ref)
	if err != nil {
		return 0, err
	}
	if newestRecorded(tls) == 0 { // no stanza yet
		return 0, fmt.Errorf("%w: no completed backup yet; the first full backup follows the project's stanza; see 'supapace project backups %s'", store.ErrConflict, ref)
	}
	if in.Timeline > 0 && !recordedTimeline(tls, in.Timeline) {
		return 0, fmt.Errorf("%w: timeline %d is not a recorded timeline", store.ErrConflict, in.Timeline)
	}
	t, err := renderTarget(in.To, in.Timeline, tls)
	if errors.Is(err, pgconf.ErrGUCValue) {
		return 0, fmt.Errorf("%w: %w", store.ErrConflict, err)
	}
	if err != nil {
		return 0, err
	}
	follow := in.Timeline
	if follow == 0 {
		follow = newestRecorded(tls)
	}
	bs, err := r.st.GetBackupState(ctx, ref)
	if errors.Is(err, store.ErrNotFound) {
		return 0, fmt.Errorf("%w: no completed backup yet; the first full backup follows the project's stanza; see 'supapace project backups %s'", store.ErrConflict, ref)
	}
	if err != nil {
		return 0, err
	}
	all, err := r.st.ListSets(ctx, ref)
	if err != nil {
		return 0, err
	}
	if len(all) == 0 {
		return 0, fmt.Errorf("%w: no completed backup yet; the first full backup follows the project's stanza; see 'supapace project backups %s'", store.ErrConflict, ref)
	}
	window := &store.WindowError{From: all[0].StopAt}
	if bs.LastPushOK != nil {
		window.To = *bs.LastPushOK
	}
	sets, err := r.lineage(ctx, all, tls, follow)
	if err != nil {
		return 0, err
	}
	// The source is decided before a set is chosen, so that a refusal names
	// only times the same rule accepts: off-site when chosen, or on a node that
	// holds nothing of the project (no cluster of it was ever started here; T1
	// makes the directory); else local, which falls to off-site for a target
	// only a set this node's expire removed, or one that stopped before the
	// stanza was seeded, serves.
	spec, err := r.SpecFor(ctx, ref)
	if err != nil {
		return 0, err
	}
	hs, err := r.ag.HostState(ctx, spec)
	if err != nil {
		return 0, err
	}
	offState := "undeclared"
	if r.jobs != nil {
		offState = r.jobs.Offsite()
	}
	from := in.From
	if from == "" {
		from = "local"
	}
	if !hs.StateFile {
		from = "offsite"
	}
	preSeed := func(s store.BackupSet) bool { return bs.SeededAt != nil && s.StopAt.Before(*bs.SeededAt) }
	offsite := slices.DeleteFunc(slices.Clone(sets), func(s store.BackupSet) bool { return !s.Replicated || s.ListedAt == nil })
	// named: the sets a refusal may name, those a second submit is served
	// from: the source's, and the off-site ones where local falls to them.
	named := offsite
	if from == "local" {
		named = slices.DeleteFunc(slices.Clone(sets), func(s store.BackupSet) bool {
			return (s.ExpiredLocalAt != nil || preSeed(s)) && (in.From == "local" || offState != "declared" || !s.Replicated || s.ListedAt == nil)
		})
	}
	// A spool drop that is running records its gap only at its end, before its
	// job ends: refused here, before the gaps are read, so that a drop found
	// ended has its gap in what is read (one still queued is not picked once
	// this operation is open).
	if j, ok, err := r.st.LastJob(ctx, ref, "drop-spool"); err != nil {
		return 0, err
	} else if ok && j.State == "running" {
		return 0, fmt.Errorf("%w: a drop of the project's spool is running; submit the restore again when it has ended (within a minute)", store.ErrConflict)
	}
	gaps, ats, err := r.st.ListGaps(ctx, ref)
	if err != nil {
		return 0, err
	}
	// clear: a time a set serves is not refused for a spool-drop gap.
	clear := func(s store.BackupSet, at time.Time) bool {
		_, err := gapCheck(gaps, ats, named, s, follow, pgconf.RecoveryTarget{Time: at}, false, "")
		return err == nil
	}
	// The window starts at the oldest set whose stop is a target taken.
	if i := slices.IndexFunc(named, func(s store.BackupSet) bool { return clear(s, s.StopAt) }); i >= 0 {
		window.From = named[i].StopAt
	}
	if !t.Time.IsZero() && t.Time.After(time.Now()) {
		return 0, window
	}
	var set store.BackupSet
	if from == "local" {
		local := slices.DeleteFunc(slices.Clone(sets), func(s store.BackupSet) bool { return s.ExpiredLocalAt != nil || preSeed(s) })
		ok := false
		if set, ok = chooseSet(local, t); !ok {
			const gone = "this node no longer keeps the backup set this target needs (expired by retention)"
			s, keptOK := chooseSet(slices.DeleteFunc(slices.Clone(sets), func(s store.BackupSet) bool { return s.ExpiredLocalAt != nil }), t)
			anyOK := keptOK
			if !keptOK {
				s, anyOK = chooseSet(sets, t)
			}
			switch {
			case !anyOK && in.From != "local" && offState == "declared":
				return 0, unserved(t, window, clear, local, offsite)
			case !anyOK:
				return 0, unserved(t, window, clear, local)
			case preSeed(s) && in.From == "local":
				return 0, fmt.Errorf("%w: this backup set is restorable from the off-site store only; restore without --from local", store.ErrConflict)
			case keptOK:
			case in.From == "local":
				return 0, fmt.Errorf("%w: %s; restore without --from local", store.ErrConflict, gone)
			case offState != "declared":
				return 0, fmt.Errorf("%w: %s, and no off-site store is declared", store.ErrConflict, gone)
			}
			from = "offsite"
		}
	}
	if from == "offsite" {
		switch offState {
		case "declared":
		case "partial":
			return 0, fmt.Errorf("%w: off-site store partly declared; run 'supapaced offsite set' on this node to give the projects' bucket its credentials", store.ErrConflict)
		default:
			return 0, fmt.Errorf("%w: off-site store not declared; restore without --from offsite, or declare it with 'supapaced offsite set'", store.ErrConflict)
		}
		if len(offsite) == 0 {
			return 0, fmt.Errorf("%w: no backup of the project is completely off-site yet", store.ErrConflict)
		}
		ok := false
		if set, ok = chooseSet(offsite, t); !ok {
			return 0, unserved(t, window, clear, offsite)
		}
	}
	// A spool-drop gap the replay would cross (gaps, read above): refused
	// here, before anything is stopped or wiped (gapCheck).
	accepted, err := gapCheck(gaps, ats, named, set, follow, t, in.To == "latest", in.AcceptGap)
	if err != nil {
		return 0, err
	}
	// An expire still running may be removing the set chosen: what it leaves
	// is recorded only at its end, and it ends before any job of this restore.
	if from == "local" {
		if j, ok, err := r.st.LastJob(ctx, ref, "expire"); err != nil {
			return 0, err
		} else if ok && j.State == "running" {
			return 0, fmt.Errorf("%w: an expire of the project's repository is running; submit the restore again when it has ended (within minutes)", store.ErrConflict)
		}
	}
	if hs.QuotaFull {
		return 0, fmt.Errorf("%w: disk quota full; restart the project with a larger quota first", store.ErrConflict)
	}
	// What T4p and T4r must do before the wipe, refused here while it cannot
	// succeed: neither the budget nor the quota can be raised once the project
	// is restoring (no restart takes it). The repository is full when the
	// newest push job found it so, or the last push's quota report leaves less
	// than the disk quota's margin (two segments) free under it —
	// a figure of this node's own repository: not on a node that never
	// started the project (a replaced node restores from off-site).
	if hs.StateFile {
		full := bs.RepoHardKB != nil && bs.RepoUsedKB != nil && *bs.RepoHardKB > 0 && *bs.RepoUsedKB+agent.QuotaFullKB > *bs.RepoHardKB
		if j, ok, err := r.st.LastJob(ctx, ref, "push"); err != nil {
			return 0, err
		} else if ok && j.State == "failed" && j.Code == "repository_quota" {
			full = true
		}
		switch {
		case full && p.State == "restoring":
			return 0, fmt.Errorf("%w: repository quota full; a project left restoring takes no restart to raise it: "+
				"'supapace project delete %s' removes it", store.ErrConflict, ref)
		case full:
			return 0, fmt.Errorf("%w: repository quota full; restart the project with a larger quota first", store.ErrConflict)
		}
	}
	if r.jobs != nil && r.jobs.Offsite() == "declared" && bs.ReplPausedUntil != nil && bs.ReplPausedUntil.After(time.Now()) {
		return 0, fmt.Errorf("%w: replication is paused for the project's daily upload budget until %s; a restore replicates "+
			"before it wipes: submit it again after then", store.ErrConflict, bs.ReplPausedUntil.UTC().Format(time.RFC3339))
	}
	kv := map[string]any{"to": in.To, "timeline": in.Timeline, "from": from, "set": set.Label, "set_start_segment": set.StartSegment,
		"set_stop": set.StopAt.UTC().Format(time.RFC3339Nano)}
	if accepted != "" {
		kv["accept_gap"] = accepted
	}
	out, err := json.Marshal(kv)
	if err != nil {
		return 0, err
	}
	id, _, err := r.st.SubmitRestore(ctx, ref, out)
	if err == nil && accepted != "" {
		// The operator's acceptance is kept with the project's notices and in the log.
		d := fmt.Sprintf("restore operation %d accepted the gap from segment %s (the operator, through the admin socket): "+
			"it ends at the gap", id, accepted)
		r.log.Warn("restore accepts a spool-drop gap", "op", id, "ref", ref, "gap", accepted)
		if nerr := r.st.Notice(ctx, ref, "restore-shortfall", d); nerr != nil {
			r.log.Error("recording a notice", "ref", ref, "err", r.text(nerr))
		}
	}
	return id, err
}

// chooseSet is the newest of sets (oldest first) that serves target t: any
// for the end of the archive, else the newest that stopped at or before the
// time or position. For a time, a set serves it at its stop (its consistent
// point) or from the next whole second on, never inside its stop second:
// the repository records the stop to the second, the backup's real end lies
// later in that second, and a time before it is before the set's consistent
// point, which no recovery from that set reaches. The recorded stop is the
// whole second of a server clock reading taken after the backup's stop call
// returned, so the next second is after the backup's end unless that clock
// stepped back in between.
func chooseSet(sets []store.BackupSet, t pgconf.RecoveryTarget) (store.BackupSet, bool) {
	for i := len(sets) - 1; i >= 0; i-- {
		s := sets[i]
		switch {
		case !t.Time.IsZero() && (s.StopAt.After(t.Time) || insideStopSecond(s, t.Time)):
		case t.LSN != "" && lsnValue(s.StopLSN) > lsnValue(t.LSN):
		default:
			return s, true
		}
	}
	return store.BackupSet{}, false
}

// stopGrain is how finely the repository records a set's stop time.
const stopGrain = time.Second

// insideStopSecond: at is after set s's recorded stop and before the next
// whole second, where the backup's real end may still lie after it.
func insideStopSecond(s store.BackupSet, at time.Time) bool {
	return at.After(s.StopAt) && at.Before(s.StopAt.Add(stopGrain))
}

// unserved is the refusal of a time no set of the source serves: inside the
// stop second of the oldest set of lists (each oldest first, searched in
// order) that could (no set before it serves the time), with the times that
// can certainly be reached, those clear of a spool-drop gap; else the window.
func unserved(t pgconf.RecoveryTarget, window error, clear func(store.BackupSet, time.Time) bool, lists ...[]store.BackupSet) error {
	if t.Time.IsZero() {
		return window
	}
	for _, sets := range lists {
		for _, s := range sets {
			if !insideStopSecond(s, t.Time) || !clear(s, s.StopAt) {
				continue
			}
			stop, next := s.StopAt.UTC().Format(time.RFC3339), s.StopAt.Add(stopGrain)
			later := "; not the next second: replay from that set meets a spool-drop gap"
			if clear(s, next) {
				later = " and from " + next.UTC().Format(time.RFC3339) + " on"
			}
			return fmt.Errorf("%w: the target lies inside the second in which backup set %s stopped (%s): the repository records a set's end to the second, and the backup's real end may lie after the target, before which no recovery from that set can stop; no earlier set serves the target; certainly reachable: %s (the consistent point of set %s)%s",
				store.ErrConflict, s.Label, stop, stop, s.Label, later)
		}
	}
	return window
}

// lsnValue is a position hex/hex as a number; a malformed one is the
// highest, so that no set is taken on its word.
func lsnValue(s string) uint64 {
	hi, lo, ok := strings.Cut(s, "/")
	h, err1 := strconv.ParseUint(hi, 16, 32)
	l, err2 := strconv.ParseUint(lo, 16, 32)
	if !ok || err1 != nil || err2 != nil {
		return 1<<64 - 1
	}
	return h<<32 | l
}

func recordedTimeline(tls []store.Timeline, tli int) bool {
	for _, t := range tls {
		if t.TLI == tli && t.State == "recorded" {
			return true
		}
	}
	return false
}

// newestRecorded is the highest recorded timeline, 0 when none is.
func newestRecorded(tls []store.Timeline) int {
	n := 0
	for _, t := range tls {
		if t.State == "recorded" {
			n = max(n, t.TLI)
		}
	}
	return n
}

// renderTarget is the restore's stored target as the recovery start takes
// it, checked by pgconf.RecoveryPins — the same at the submit, at T1 and at
// T7: to parsed from its stored text, timeline 0 resolved to the newest
// recorded timeline, rendered as its decimal for every target.
func renderTarget(to string, timeline int, tls []store.Timeline) (pgconf.RecoveryTarget, error) {
	var t pgconf.RecoveryTarget
	switch lsn, isLSN := strings.CutPrefix(to, "lsn:"); {
	case to == "latest":
	case isLSN:
		t.LSN = lsn
	default:
		tm, err := time.Parse(time.RFC3339, to)
		if err != nil {
			return t, fmt.Errorf("%w: restore target %.40q: want latest, an RFC 3339 time or lsn:<hex>/<hex>", pgconf.ErrGUCValue, to)
		}
		t.Time = tm
	}
	// The timeline followed, as its decimal, for every target: with "latest"
	// the server would follow the newest history the archive holds, a branch
	// no restore finished included.
	switch {
	case timeline > 0:
		t.Timeline = strconv.Itoa(timeline)
	default:
		n := newestRecorded(tls)
		if n == 0 {
			return t, fmt.Errorf("%w: no recorded timeline", store.ErrConflict)
		}
		t.Timeline = strconv.Itoa(n)
	}
	_, err := pgconf.RecoveryPins(t)
	return t, err
}

// lineage is the sets that lead to timeline k, oldest first: the sets taken
// on k and, when a restore recorded k, the lineage of the set that restore
// was made from, cut at that set's stop — read down the chain from the
// record (the timeline row names its operation, whose parameters name its
// set). A timeline no known restore made (timeline 1, a row without its
// operation) contributes its own sets only.
func (r *Runner) lineage(ctx context.Context, all []store.BackupSet, tls []store.Timeline, k int) ([]store.BackupSet, error) {
	var out []store.BackupSet
	cut := time.Time{} // zero: no cut yet
	for range tls {    // each turn goes to an older timeline: at most one a row
		for _, s := range all {
			if s.TLI == k && (cut.IsZero() || !s.StopAt.After(cut)) {
				out = append(out, s)
			}
		}
		i := slices.IndexFunc(tls, func(t store.Timeline) bool { return t.TLI == k })
		if k <= 1 || i < 0 || tls[i].OpID == 0 {
			break
		}
		op, err := r.st.GetOperation(ctx, tls[i].OpID)
		if errors.Is(err, store.ErrNotFound) {
			break
		}
		if err != nil {
			return nil, err
		}
		var p struct {
			Set string `json:"set"`
		}
		json.Unmarshal(op.Params, &p)
		j := slices.IndexFunc(all, func(s store.BackupSet) bool { return s.Label == p.Set && s.TLI < k })
		if j < 0 || !cut.IsZero() && all[j].StopAt.After(cut) {
			break
		}
		cut, k = all[j].StopAt, all[j].TLI
	}
	slices.SortStableFunc(out, func(a, b store.BackupSet) int { return a.StopAt.Compare(b.StopAt) })
	return out, nil
}
