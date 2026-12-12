package backup

import (
	"context"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/store"
)

// A set taken over from another node arrives neither replicated nor listed
// (ImportBody). This node's first complete copy uploads the info files and
// lists the set then, so an off-site restore from it plans them. Control: a
// set that kept the source's earlier listed_at plans none of this node's
// info files, since RecordUploads never moves a listed_at already set.
func TestPlan_ImportedSetPlansTheCopiedInfoFiles(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	stop := time.Unix(1_700_000_000, 0).UTC() // backupSetOf's stop_at
	copied := stop.Add(2 * time.Hour)         // this node's first copy
	sourceListed := stop.Add(time.Minute)
	for _, carried := range []bool{false, true} {
		ref := e.project("restoring")
		e.rebuilt(ref)
		e.backupSetOf(ref, planSet, 1, "000000010000000000000004", nil)
		if carried {
			_, err := e.db.Exec(ctx, "update backup_set set replicated = true, listed_at = $2 where subject = $1", ref, sourceListed)
			must(t, err)
		}
		_, err := e.st.RecordUploads(ctx, ref, store.Uploads{
			Info: []store.InfoVersion{
				{Name: "archive.info", VersionID: "a", SHA256: h32(1), UploadedAt: copied},
				{Name: "backup.info", VersionID: "b", SHA256: h32(2), UploadedAt: copied},
			},
			SetsComplete: []string{planSet}, Complete: true, At: copied.Add(time.Second), Launch: 1,
		})
		must(t, err)
		st := ref + "-1"
		pl := e.mustPlan(ref, "latest", 0, nil)
		got := has(pl, "archive/"+st+"/archive.info") && has(pl, "backup/"+st+"/backup.info")
		if got == carried {
			t.Fatalf("carried listed_at %v: plan %q", carried, keysOf(pl))
		}
	}
}
