package store

import (
	"context"
	"testing"
)

// The newest-operation rule of a move's operations reads its own project's
// operations only: a later operation of another project, of any kind, does
// not stop the retry. And a later operation of its own project stops it
// whatever that operation's kind and end — failed, aborted or a fence.
func TestRetryOperation_MoveKindsNewestOfTheirOwnProject(t *testing.T) {
	ctx := context.Background()
	for _, kind := range moveKinds {
		s := newStore(t, testConfig())
		r := newActive(t, s, 1)
		old := opOf(t, s, r, kind, "failed")
		other := newActive(t, s, 2)
		opOf(t, s, other, "move-out", "failed")
		opOf(t, s, other, "settings", "done")
		must(t, s.RetryOperation(ctx, old))
		wantOpState(t, s, old, "pending")

		for _, later := range [][2]string{{"settings", "failed"}, {"restart", "aborted"}, {"fence", "done"}, {kind, "failed"}} {
			sqlExec(t, s, "update operation set state = 'failed' where id = $1", old)
			newer := opOf(t, s, r, later[0], later[1])
			if err := s.RetryOperation(ctx, old); err == nil {
				t.Errorf("%s retried behind a later %s that ended %s", kind, later[0], later[1])
			}
			wantOpState(t, s, old, "failed")
			sqlExec(t, s, "delete from operation where id = $1", newer)
		}
	}
}
