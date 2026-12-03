package saga

import (
	"fmt"
	"strconv"
	"time"

	"github.com/Amphoze/supapace/internal/pgconf"
	"github.com/Amphoze/supapace/internal/store"
)

// gapCheck is the restore's rule at a spool-drop gap, read from the control
// plane's own record of the drop. Replay from set meets the oldest such gap at
// or after the set's start on a timeline the replay can be on: the set's own
// or a later one up to follow, the timeline followed (a gap of an older
// timeline, or of one past follow, is not on its way; one of the set's own
// timeline past the point where follow left it is taken as on its way). A
// target it would have to cross that gap to reach
// — latest, a time after the set's stop, a position after it, or any target
// of a set whose own WAL the gap holds — is refused, naming the gap, the stop
// of the newest set before it (certainly reachable), the stop of the oldest
// set after it, and the line that restores up to the gap. accept is that
// line's segment: taken only with latest, only when it is the first segment
// of the gap replay meets, and only from a set that stops before it; the
// restore then ends at the gap by itself (no target is set). sets are those
// a second submit is served from: no other is named, and the line is given
// only when the newest of them stops before the gap (latest starts from
// it). It returns the gap accepted, or "".
func gapCheck(gaps []store.Gap, ats []time.Time, sets []store.BackupSet, set store.BackupSet, follow int, t pgconf.RecoveryTarget,
	latest bool, accept string) (string, error) {
	gi := -1
	for i, g := range gaps {
		if g.Cause != "spool-drop" || !segmentRE.MatchString(g.First) || !segmentRE.MatchString(g.Last) ||
			segNum(g.Last) < segNum(set.StartSegment) {
			continue
		}
		// By both ends: a drop's names are the project's, and may span timelines.
		lo, _ := strconv.ParseUint(g.First[:8], 16, 32)
		if hi, _ := strconv.ParseUint(g.Last[:8], 16, 32); hi < uint64(set.TLI) || lo > uint64(follow) {
			continue
		}
		if gi < 0 || segNum(g.First) < segNum(gaps[gi].First) {
			gi = i
		}
	}
	if gi < 0 {
		if accept != "" {
			return "", fmt.Errorf("%w: --accept-gap %s: replay from set %s meets no spool-drop gap", store.ErrConflict, accept, set.Label)
		}
		return "", nil
	}
	g, at := gaps[gi], ats[gi]
	var before, after *store.BackupSet // sets: oldest first
	for i := range sets {
		s := &sets[i]
		if segNum(s.StopSegment) < segNum(g.First) {
			before = s
		}
		if after == nil && segNum(s.StartSegment) > segNum(g.Last) {
			after = s
		}
	}
	inside := segNum(set.StopSegment) >= segNum(g.First) // the set's own WAL was dropped
	if !inside && !latest && (t.Time.IsZero() || !t.Time.After(set.StopAt)) && (t.LSN == "" || lsnValue(t.LSN) <= lsnValue(set.StopLSN)) {
		if accept != "" {
			return "", fmt.Errorf("%w: --accept-gap %s: this target is reached before the gap", store.ErrConflict, accept)
		}
		return "", nil
	}
	if latest && !inside && accept == g.First {
		return g.First, nil
	}
	msg := fmt.Sprintf("the archive has a gap: segments %s to %s were dropped from the spool at %s, and replay from set %s "+
		"to this target would cross it", g.First, g.Last, at.UTC().Format(time.RFC3339), set.Label)
	if before != nil {
		msg += fmt.Sprintf("; certainly reachable: %s (the stop of set %s, the newest before the gap): restore with --to %[1]s",
			before.StopAt.UTC().Format(time.RFC3339), before.Label)
	} else {
		msg += "; no set stops before the gap"
	}
	if after != nil {
		msg += fmt.Sprintf("; the oldest time after the gap: %s (the stop of set %s)", after.StopAt.UTC().Format(time.RFC3339), after.Label)
	} else {
		msg += "; no set after the gap yet (the full owed since the drop is the first)"
	}
	// The opt-in is taken from the newest set alone (latest starts there).
	if before != nil && !inside && segNum(sets[len(sets)-1].StopSegment) < segNum(g.First) {
		msg += fmt.Sprintf("; or restore up to the gap with --to latest --accept-gap %s (what was written after it, up to the next set, "+
			"is not in that restore)", g.First)
	}
	if accept != "" && accept != g.First {
		msg = fmt.Sprintf("--accept-gap %s is not the gap this replay meets; ", accept) + msg
	}
	return "", fmt.Errorf("%w: %s", store.ErrConflict, msg)
}
