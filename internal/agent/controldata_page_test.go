package agent

import (
	"context"
	"strings"
	"testing"
)

// cdFull is a whole pg_controldata page as a recent server prints it, every
// line, so that the figures sit between their real neighbours.
func cdFull(state, lsn, tli, minLSN, minTLI string) string {
	return strings.Join([]string{
		"pg_control version number:            1700",
		"Catalog version number:               202406281",
		"Database system identifier:           7412345678901234567",
		"Database cluster state:               " + state,
		"pg_control last modified:             Thu 03 Dec 2026 17:46:31 UTC",
		"Latest checkpoint location:           " + lsn,
		"Latest checkpoint's REDO location:    " + lsn,
		"Latest checkpoint's REDO WAL file:    000000010000000000000006",
		"Latest checkpoint's TimeLineID:       " + tli,
		"Latest checkpoint's PrevTimeLineID:   " + tli,
		"Latest checkpoint's full_page_writes: on",
		"Latest checkpoint's NextXID:          0:745",
		"Latest checkpoint's NextOID:          24576",
		"Latest checkpoint's NextMultiXactId:  1",
		"Latest checkpoint's NextMultiOffset:  0",
		"Latest checkpoint's oldestXID:        730",
		"Latest checkpoint's oldestXID's DB:   1",
		"Latest checkpoint's oldestActiveXID:  0",
		"Latest checkpoint's oldestMultiXid:   1",
		"Latest checkpoint's oldestMulti's DB: 1",
		"Latest checkpoint's oldestCommitTsXid:0",
		"Latest checkpoint's newestCommitTsXid:0",
		"Time of latest checkpoint:            Thu 03 Dec 2026 17:46:31 UTC",
		"Fake LSN counter for unlogged rels:   0/3E8",
		"Minimum recovery ending location:     " + minLSN,
		"Min recovery ending loc's timeline:   " + minTLI,
		"Backup start location:                0/0",
		"Backup end location:                  0/0",
		"End-of-backup record required:        no",
		"wal_level setting:                    replica",
		"wal_log_hints setting:                off",
		"max_connections setting:              100",
		"max_worker_processes setting:         8",
		"max_wal_senders setting:              10",
		"max_prepared_xacts setting:           0",
		"max_locks_per_xact setting:           64",
		"track_commit_timestamp setting:       off",
		"Maximum data alignment:               8",
		"Database block size:                  8192",
		"Blocks per segment of large relation: 131072",
		"WAL block size:                       8192",
		"Bytes per WAL segment:                16777216",
		"Maximum length of identifiers:        64",
		"Maximum columns in an index:          32",
		"Maximum size of a TOAST chunk:        1996",
		"Size of a large-object chunk:         2048",
		"Date/time type storage:               64-bit integers",
		"Float8 argument passing:              by value",
		"Data page checksum version:           0",
		"Mock authentication nonce:            0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9",
		""}, "\n")
}

// A whole page, with and without line ends (a task's output reaches the agent
// without them), padded as a newer server prints it, and with a high part.
func TestControlData_WholePage(t *testing.T) {
	for name, c := range map[string]struct {
		out  string
		want ControlData
	}{
		"clean stop": {cdFull("shut down", "0/6000028", "1", "0/0", "0"),
			ControlData{State: "shut down", CheckpointLSN: "0/6000028", Timeline: 1, SystemID: "7412345678901234567", MinRecoveryLSN: "0/0"}},
		"held replica": {cdFull("shut down in recovery", "0/3000080", "2", "0/6000000", "2"),
			ControlData{State: "shut down in recovery", CheckpointLSN: "0/3000080", Timeline: 2, SystemID: "7412345678901234567", MinRecoveryLSN: "0/6000000", MinRecoveryTimeline: 2}},
		"padded": {cdFull("shut down", "00000000/06000028", "1", "00000000/00000000", "0"),
			ControlData{State: "shut down", CheckpointLSN: "00000000/06000028", Timeline: 1, SystemID: "7412345678901234567", MinRecoveryLSN: "00000000/00000000"}},
		"high part": {cdFull("shut down", "1A/28", "7", "0/0", "0"),
			ControlData{State: "shut down", CheckpointLSN: "1A/28", Timeline: 7, SystemID: "7412345678901234567", MinRecoveryLSN: "0/0"}},
		"an LSN ending in hex digits": {cdFull("shut down", "0/60000AB", "1", "0/FFFFFFFF", "1"),
			ControlData{State: "shut down", CheckpointLSN: "0/60000AB", Timeline: 1, SystemID: "7412345678901234567", MinRecoveryLSN: "0/FFFFFFFF", MinRecoveryTimeline: 1}},
	} {
		for _, joined := range []bool{false, true} {
			out := c.out
			if joined {
				out = strings.ReplaceAll(out, "\n", "")
			}
			got, err := parseControlData(out)
			if err != nil || got != c.want {
				t.Errorf("%s (joined %v): %+v %v, want %+v", name, joined, got, err, c.want)
			}
		}
	}
	// Through the task: the same page read for a stopped cluster.
	a, _, s, pg := cdSetup(t)
	pg.taskOut["controldata"] = cdFull("shut down", "0/6000028", "1", "0/0", "0")
	if cd, err := a.ControlData(context.Background(), s.Ref); err != nil || cd.CheckpointLSN != "0/6000028" || cd.State != "shut down" {
		t.Fatalf("%+v %v", cd, err)
	}
}

// Pages out of shape: localized labels, states that are not shut down
// spelled as a prefix of one, a figure extended by text, two checkpoint
// lines once joined, a segment size spelled another way.
func TestControlData_PagesOutOfShape(t *testing.T) {
	good := cdFull("shut down", "0/6000028", "1", "0/0", "0")
	for name, out := range map[string]string{
		"localized labels":            strings.NewReplacer("Database cluster state:", "Zustand des Datenbank-Clusters:", "Latest checkpoint location:", "Position des letzten Checkpoints:").Replace(good),
		"a state lowercase-extended":  strings.Replace(good, "shut down\n", "shut downish\n", 1),
		"an LSN with lowercase tail":  strings.Replace(good, "location:           0/6000028", "location:           0/6000028abc", 1),
		"an LSN of nine digits":       strings.Replace(good, "location:           0/6000028", "location:           0/160000028", 1),
		"a high part of nine digits":  strings.Replace(good, "location:           0/6000028", "location:           100000000/28", 1),
		"no value":                    strings.Replace(good, "location:           0/6000028", "location:           ", 1),
		"timeline over 31 bits":       strings.Replace(good, "TimeLineID:       1\n", "TimeLineID:       4294967296\n", 1),
		"a negative timeline":         strings.Replace(good, "TimeLineID:       1\n", "TimeLineID:       -1\n", 1),
		"a segment size with a unit":  strings.Replace(good, "16777216", "16 MB", 1),
		"a segment size of 32 MiB":    strings.Replace(good, "16777216", "33554432", 1),
		"the min LSN printed twice":   good + "Minimum recovery ending location:     0/6000000\n",
		"the state printed twice":     good + "Database cluster state:               in production\n",
		"a system identifier of zero": strings.Replace(good, "7412345678901234567", "0", 1),
	} {
		for _, joined := range []bool{false, true} {
			o := out
			if joined {
				o = strings.ReplaceAll(o, "\n", "")
			}
			if cd, err := parseControlData(o); err == nil {
				t.Errorf("%s (joined %v): read as %+v", name, joined, cd)
			}
		}
	}
}

// The record before a shutdown checkpoint, at the edges: a checkpoint in a
// log file with a non-zero high part and its record before in the previous
// log file; padded and unpadded locations asked for and printed; a record
// before at the location just under the checkpoint.
func TestCheckpointPrev_Edges(t *testing.T) {
	a, _, s, pg := cdSetup(t)
	ctx := context.Background()
	shutdown := func(redo string) string {
		return "CHECKPOINT_SHUTDOWN redo " + redo + "; tli 3; prev tli 3; fpw true; xid 0:745; oid 24576; multi 1; offset 0; shutdown"
	}
	for name, c := range map[string]struct {
		asked, out, want string
		tli              int
	}{
		"across a log file":           {"1/28", wdLine("1/00000028", "0/FFFFFF60", shutdown("1/28")), "0/FFFFFF60", 3},
		"asked padded, printed bare":  {"00000001/00000028", wdLine("1/28", "0/FFFFFF60", shutdown("1/28")), "0/FFFFFF60", 3},
		"high parts both non-zero":    {"A/7000028", wdLine("A/07000028", "A/06FFFFF8", shutdown("A/7000028")), "A/6FFFFF8", 3},
		"the location just under":     {"0/8000028", wdLine("0/08000028", "0/08000027", shutdown("0/8000028")), "0/8000027", 3},
		"a record before of location": {"0/8000028", wdLine("0/08000028", "0/0", shutdown("0/8000028")), "0/0", 3},
	} {
		pg.taskOut["waldump"] = c.out
		if got, err := a.CheckpointPrev(ctx, s.Ref, c.tli, c.asked); err != nil || got != c.want {
			t.Errorf("%s: %q %v, want %q", name, got, err, c.want)
		}
	}
	for name, c := range map[string]struct{ asked, out string }{
		"a record in another log file":  {"1/28", wdLine("0/00000028", "0/FFFFFF60", shutdown("0/28"))},
		"a redo in another log file":    {"1/28", wdLine("1/00000028", "0/FFFFFF60", shutdown("0/28"))},
		"a record before above it":      {"0/8000028", wdLine("0/08000028", "1/0", shutdown("0/8000028"))},
		"a record before of nine digit": {"0/8000028", wdLine("0/08000028", "0/100000000", shutdown("0/8000028"))},
		"a lowercase record location":   {"0/8000028", wdLine("0/0800002a", "0/070000F8", shutdown("0/8000028"))},
	} {
		pg.taskOut["waldump"] = c.out
		if got, err := a.CheckpointPrev(ctx, s.Ref, 3, c.asked); err == nil {
			t.Errorf("%s: read as %q", name, got)
		}
	}
}
