package agent

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/pgsock"
)

// archiveFailingMax bounds ArchiveFailing and Timeline from the dial to the answer.
const archiveFailingMax = 5 * time.Second

// archiveFailingSQL: the last failure of the archive command is newer than
// its last success, or it has failed and never succeeded. The view is named
// with its schema; nothing else of the server is read.
const archiveFailingSQL = `select last_failed_time is not null and (last_archived_time is null or last_failed_time > last_archived_time)
	from pg_catalog.pg_stat_archiver`

// readArchiveFailing runs the read in an open session; tests substitute it.
var readArchiveFailing = func(ctx context.Context, conn *pgx.Conn) (failing bool, err error) {
	err = conn.QueryRow(ctx, archiveFailingSQL).Scan(&failing)
	return failing, err
}

// ArchiveFailing asks the project's running cluster, in one platform session
// of its own to the recorded postmaster bounded at 5 s, whether its archive
// command is failing. It is the cluster's word about itself: a notice on that
// project's own state may follow from it, nothing else. An error — no cluster
// started normally, a session that fails or runs out of time — means "not
// known", never "failing".
func (a *Agent) ArchiveFailing(ctx context.Context, s Spec) (failing bool, err error) {
	err = a.clusterRead(ctx, s, func(ctx context.Context, conn *pgx.Conn) error {
		if failing, err = readArchiveFailing(ctx, conn); err != nil {
			failing = false
			return fmt.Errorf("archiver state: %w", pgsock.Clean(err))
		}
		return nil
	})
	return failing, err
}

// Timeline asks the project's running cluster for its current timeline, in
// one platform session of its own to the recorded postmaster bounded at 5 s.
// The session sends that one read: no password is set and nothing is reset.
// It is the cluster's word about itself. An error — no cluster started
// normally, a session that fails or runs out of time — gives no timeline.
func (a *Agent) Timeline(ctx context.Context, s Spec) (timeline int, err error) {
	err = a.clusterRead(ctx, s, func(ctx context.Context, conn *pgx.Conn) error {
		if timeline, err = bootstrapReadTimeline(ctx, conn); err != nil {
			timeline = 0
			return fmt.Errorf("timeline: %w", pgsock.Clean(err))
		}
		return nil
	})
	return timeline, err
}

// clusterRead runs read in one platform session to the recorded postmaster
// of a cluster started normally, bounded at archiveFailingMax from the dial
// to the answer.
func (a *Agent) clusterRead(ctx context.Context, s Spec, read func(context.Context, *pgx.Conn) error) error {
	if err := a.clusterSpec(s); err != nil {
		return err
	}
	st, have, err := a.readState(s.Ref)
	if err != nil {
		return err
	}
	if err := checkState(st, have, s); err != nil {
		return err
	}
	if !have || st.Phase != PhaseB {
		return fmt.Errorf("agent: %s: cluster not started in phase B", s.Ref)
	}
	ctx, cancel := context.WithTimeout(ctx, archiveFailingMax)
	defer cancel()
	conn, err := pgDial(ctx, a.clusterTarget(s, st, false))
	if err != nil {
		return fmt.Errorf("agent: %s: %w", s.Ref, err)
	}
	defer closeSession(conn)
	if err := read(ctx, conn); err != nil {
		return fmt.Errorf("agent: %s: %w", s.Ref, err)
	}
	return nil
}
