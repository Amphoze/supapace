package saga

import (
	"context"
	"slices"
)

// RewriteRoute writes ref's route entry again from RouteFor, for a writer
// that is not an operation's step (the Storage round, a capture of Storage's
// rows, a deploy, an environment change, a runtime's wake and idle stop). It
// writes only under the project's lock, taken without waiting, while the
// project is active, has no open operation and its entry is there, not
// draining and in the state the project's settings give it (a stopped
// project's stays stopped): anything else writes nothing and returns false,
// and the caller answers busy or skips the project. Nothing outside an operation writes a
// route any other way.
func (r *Runner) RewriteRoute(ctx context.Context, ref string) (written bool, err error) {
	unlock, held, ok, err := r.st.TryLockRefChecked(ctx, ref)
	if err != nil || !ok {
		return false, err
	}
	defer unlock()
	p, err := r.st.GetProject(ctx, ref)
	if err != nil || p.State != "active" {
		return false, err
	}
	ops, err := r.st.ListOperations(ctx, ref)
	if err != nil {
		return false, err
	}
	for _, o := range ops {
		if slices.Contains([]string{"pending", "running", "waiting_job", "aborting"}, o.State) {
			return false, nil
		}
	}
	s, err := r.SpecFor(ctx, ref)
	if err != nil {
		return false, err
	}
	if err := held(ctx); err != nil { // the lock's connection died: an operation may own the project now
		return false, err
	}
	_, written, err = r.ag.ReplaceRoute(ctx, ref, r.ag.RouteFor(s, "active"))
	return written, err
}
