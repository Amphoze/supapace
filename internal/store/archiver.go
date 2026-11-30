package store

import (
	"context"
	"time"
)

// archiveFailingMax bounds ArchiveFailing from the connection to the answer.
const archiveFailingMax = 5 * time.Second

// archiveFailingSQL reads the control plane's own archiver: failing when its
// last failure is newer than its last success, or it has failed and never
// succeeded. The view is named with its schema.
const archiveFailingSQL = `select last_failed_time is not null and (last_archived_time is null or last_failed_time > last_archived_time)
	from pg_catalog.pg_stat_archiver`

// ArchiveFailing reports whether the control-plane database's archive command
// is failing, within 5 s. An error means "not known", never "failing".
func (s *Store) ArchiveFailing(ctx context.Context) (failing bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, archiveFailingMax)
	defer cancel()
	err = s.pool.QueryRow(ctx, archiveFailingSQL).Scan(&failing)
	return failing && err == nil, wrap(err)
}
