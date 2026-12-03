//go:build reach

package reach

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// repoBytes sums the sizes of ref's repository files under prefix (relative
// to repo/), without following a link.
func repoBytes(t testing.TB, ref, prefix string) int64 {
	t.Helper()
	var n int64
	top := filepath.Join(repoDir(ref), prefix)
	err := filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			fi, err := d.Info()
			if err != nil {
				return err
			}
			n += fi.Size()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("repository of %s under %s: %v", ref, prefix, err)
	}
	return n
}

// TestMeasure_RepoSize (SUPAPACE_MEASURE=1, SUPAPACE_BACKUP=1, alone, on a node
// without the object-store stand-in: its 2 GiB would not hold the load):
// what a project puts in its repository for about 1 GiB of table data (a disk
// quota of 4 GiB) — a full of it, a differential after a tenth of its rows changed,
// the WAL of the load, and an idle forced segment (a day of them is 288 at
// archive_timeout 300 s). The figures are logged as MEASURE lines for
// docs/measurements.md; the test fails only when a set is not taken.
func TestMeasure_RepoSize(t *testing.T) {
	if os.Getenv("SUPAPACE_MEASURE") != "1" {
		t.Skip("a measurement: it runs with SUPAPACE_MEASURE=1")
	}
	needBackups(t)
	if _, err := os.Stat(filepath.Join(s3Dir, "endpoint")); err == nil {
		t.Fatal("the measurement runs on a node without the stand-in (make node-up SP_OFFSITE=0)")
	}
	withNodeFile(t, map[string]any{"dev_schedule_day": "1m", "retention_full": 2})
	S := fixtureScratch(t, "--disk-quota", "4g")
	b := waitPush(t, S.Ref)
	stanza := b.Stanza
	arch := "archive/" + stanza
	mb := func(n int64) string { return fmt.Sprintf("%.1f", float64(n)/(1<<20)) }
	labels := func() []string {
		var out []string
		for _, s := range backups(t, S.Ref).Sets {
			out = append(out, s.Label)
		}
		return out
	}
	waitSet := func(what string, isNew func(string) bool) string {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Minute); ; time.Sleep(15 * time.Second) {
			if i := slices.IndexFunc(labels(), isNew); i >= 0 {
				return labels()[i]
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: no set within 30 minutes (sets %v)", what, labels())
			}
		}
	}

	// An idle forced segment: a switch with nothing written.
	waitPush(t, S.Ref)
	a0 := repoBytes(t, S.Ref, arch)
	switchWAL(t, S)
	waitPush(t, S.Ref)
	idle := repoBytes(t, S.Ref, arch) - a0

	// The load: about 1 GiB of rows, half random hex, half repeated text, in
	// three parts, each pushed before the next (the WAL then recycles).
	a1 := repoBytes(t, S.Ref, arch)
	mustSQL(t, S, "postgres", "create table public.measure(id int primary key, pad text)")
	const part = 1000000
	for i := range 3 {
		mustSQL(t, S, "postgres", fmt.Sprintf(`insert into public.measure select i, md5(random()::text) || md5(random()::text) ||
			md5(random()::text) || md5(random()::text) || repeat(md5(i::text), 4) from generate_series(%d, %d) i`, i*part+1, (i+1)*part))
		switchWAL(t, S)
		waitPush(t, S.Ref)
	}
	db := mustSQL(t, S, "postgres", "select pg_database_size('postgres')")
	wal := repoBytes(t, S.Ref, arch) - a1

	// A full of it: owed now, taken at the next pass.
	before := labels()
	if err := wnStore(t).SetFullDue(context.Background(), S.Ref, true); err != nil {
		t.Fatal(err)
	}
	full := waitSet("the full", func(l string) bool { return strings.HasSuffix(l, "F") && !slices.Contains(before, l) })
	fullB := repoBytes(t, S.Ref, "backup/"+stanza+"/"+full)

	// A tenth of the rows changed, then the differential against that full.
	// (The archive's growth here is no figure: the expire after the full
	// removes WAL in the same minutes.)
	mustSQL(t, S, "postgres", "update public.measure set pad = md5(random()::text) || substr(pad, 33) where id % 10 = 0")
	switchWAL(t, S)
	waitPush(t, S.Ref)
	diff := waitSet("the differential", func(l string) bool { return strings.HasPrefix(l, full+"_") && strings.HasSuffix(l, "D") })
	diffB := repoBytes(t, S.Ref, "backup/"+stanza+"/"+diff)

	t.Logf("MEASURE database_bytes=%s full_mb=%s diff_mb=%s (a tenth of the rows) wal_load_mb=%s idle_segment_kb=%.1f idle_day_mb=%s",
		db, mb(fullB), mb(diffB), mb(wal), float64(idle)/1024, mb(288*idle))
}
