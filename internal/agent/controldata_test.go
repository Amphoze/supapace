package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// cdOutput is pg_controldata's output for a cluster stopped cleanly, with
// the lines the read takes among others.
func cdOutput(state, lsn, tli, sysid, segBytes string) string {
	return strings.Join([]string{
		"pg_control version number:            1300",
		"Catalog version number:               202406281",
		"Database system identifier:           " + sysid,
		"Database cluster state:               " + state,
		"pg_control last modified:             Thu 01 Jan 1970 00:00:00 UTC",
		"Latest checkpoint location:           " + lsn,
		"Latest checkpoint's REDO location:    " + lsn,
		"Latest checkpoint's REDO WAL file:    000000010000000000000003",
		"Latest checkpoint's TimeLineID:       " + tli,
		"Latest checkpoint's PrevTimeLineID:   " + tli,
		"Minimum recovery ending location:     0/0",
		"Min recovery ending loc's timeline:   0",
		"Backup start location:                0/0",
		"Bytes per WAL segment:                " + segBytes,
		""}, "\n")
}

var cdGood = cdOutput("shut down", "0/3000028", "1", "7412345678901234567", "16777216")

// cdSetup is a project whose cluster ran and was stopped, its data directory
// owned by the project's uid.
func cdSetup(t *testing.T) (*Agent, *fakeHost, Spec, *clPG) {
	t.Helper()
	a, f, s, pg := clSetup(t)
	clToPhaseB(t, a, f, s)
	if err := a.StopCluster(context.Background(), s.Ref); err != nil {
		t.Fatal(err)
	}
	f.resetLog()
	old := dataOwner
	dataOwner = func(string) (int, int, error) { return s.UID, s.GID, nil }
	t.Cleanup(func() { dataOwner = old })
	return a, f, s, pg
}

// The read is one hardened task at the project's uid, without network, the
// data directory its only mount and read-only; it returns the four figures.
func TestControlData_ShutDown(t *testing.T) {
	a, f, s, pg := cdSetup(t)
	pg.taskOut["controldata"] = cdGood
	cd, err := a.ControlData(context.Background(), s.Ref)
	if err != nil {
		t.Fatal(err)
	}
	if cd != (ControlData{State: "shut down", CheckpointLSN: "0/3000028", Timeline: 1, SystemID: "7412345678901234567", MinRecoveryLSN: "0/0"}) {
		t.Fatalf("%+v", cd)
	}
	args := clOneRun(t, f, "task-"+s.Ref+"-controldata")
	clHardenedTask(t, a, s, args, "controldata")
	data := filepath.Join(a.p.ProjectDir(s.Ref), "data")
	clWantPairs(t, "controldata", args, "-v", data+":/var/lib/postgresql/data:ro", "--entrypoint", "pg_controldata")
	if v := flagValues(args, "-v"); len(v) != 1 {
		t.Errorf("mounts %q, want the data directory only", v)
	}
	if got, want := positional(args), []string{a.cfg.Images.Postgres, "-D", "/var/lib/postgresql/data"}; !slices.Equal(got, want) {
		t.Errorf("command %q, want %q", got, want)
	}
	for _, c := range f.mutations() {
		if !strings.Contains(c, "task-"+s.Ref+"-controldata") {
			t.Errorf("the read changed something: %s", c)
		}
	}
}

// A state other than "shut down" is returned as it is: the caller refuses it.
func TestControlData_ReturnsTheStateItReads(t *testing.T) {
	a, _, s, pg := cdSetup(t)
	pg.taskOut["controldata"] = cdOutput("in production", "0/3000028", "1", "7412345678901234567", "16777216")
	cd, err := a.ControlData(context.Background(), s.Ref)
	if err != nil || cd.State != "in production" {
		t.Fatalf("%+v %v", cd, err)
	}
}

// A cluster stopped while it recovered says how far its recovery must reach
// at least, and on which timeline: both are returned as printed.
func TestControlData_MinimumRecoveryLocation(t *testing.T) {
	a, _, s, pg := cdSetup(t)
	out := cdOutput("shut down in recovery", "0/5000060", "2", "7412345678901234567", "16777216")
	out = strings.Replace(out, "ending location:     0/0", "ending location:     0/8000000", 1)
	pg.taskOut["controldata"] = strings.Replace(out, "loc's timeline:   0", "loc's timeline:   2", 1)
	cd, err := a.ControlData(context.Background(), s.Ref)
	if err != nil || cd.State != "shut down in recovery" || cd.MinRecoveryLSN != "0/8000000" || cd.MinRecoveryTimeline != 2 || cd.CheckpointLSN != "0/5000060" {
		t.Fatalf("%+v %v", cd, err)
	}
	for name, bad := range map[string]string{
		"a minimum location that is no LSN": strings.Replace(cdGood, "ending location:     0/0", "ending location:     0/x", 1),
		"a minimum timeline of text":        strings.Replace(cdGood, "loc's timeline:   0", "loc's timeline:   one", 1),
		"no minimum location":               strings.Replace(cdGood, "Minimum recovery ending location:", "Minimum location:", 1),
		"no minimum timeline":               strings.Replace(cdGood, "Min recovery ending loc's timeline:", "Min timeline:", 1),
	} {
		pg.taskOut["controldata"] = bad
		if cd, err := a.ControlData(context.Background(), s.Ref); err == nil {
			t.Errorf("%s: read as %+v", name, cd)
		}
	}
}

// wdLine is the line pg_waldump prints of one record.
func wdLine(lsn, prev, desc string) string {
	return "rmgr: XLOG        len (rec/tot):    114/   114, tx:          0, lsn: " + lsn + ", prev " + prev + ", desc: " + desc + "\n"
}

const wdShutdown = "CHECKPOINT_SHUTDOWN redo 0/8000028; tli 1; prev tli 1; fpw true; xid 0:745; oid 24576; multi 1; offset 0; shutdown"

// The record before a shutdown checkpoint is read with one hardened task on
// the stopped cluster's own WAL, mounted read-only; the tool pads the
// locations it prints, the answer is in the control file's shape.
func TestCheckpointPrev_ReadsTheRecordBefore(t *testing.T) {
	a, f, s, pg := cdSetup(t)
	pg.taskOut["waldump"] = wdLine("0/08000028", "0/070000F8", wdShutdown)
	prev, err := a.CheckpointPrev(context.Background(), s.Ref, 1, "0/8000028")
	if err != nil || prev != "0/70000F8" {
		t.Fatalf("%q %v", prev, err)
	}
	args := clOneRun(t, f, "task-"+s.Ref+"-waldump")
	clHardenedTask(t, a, s, args, "waldump")
	data := filepath.Join(a.p.ProjectDir(s.Ref), "data")
	clWantPairs(t, "waldump", args, "-v", data+":/var/lib/postgresql/data:ro", "--entrypoint", "pg_waldump")
	if v := flagValues(args, "-v"); len(v) != 1 {
		t.Errorf("mounts %q, want the data directory only", v)
	}
	want := []string{a.cfg.Images.Postgres, "-p", "/var/lib/postgresql/data/pg_wal", "-t", "1", "-s", "0/8000028", "-n", "1"}
	if got := positional(args); !slices.Equal(got, want) {
		t.Errorf("command %q, want %q", got, want)
	}
}

// Only the one line of the shutdown checkpoint at the location asked for is
// taken; each refusal beside the line that passes.
func TestCheckpointPrev_TakesOnlyTheExactRecord(t *testing.T) {
	a, f, s, pg := cdSetup(t)
	ctx := context.Background()
	good := wdLine("0/08000028", "0/070000F8", wdShutdown)
	for name, out := range map[string]string{
		"a record at another location":      wdLine("0/08000098", "0/070000F8", wdShutdown),
		"a redo that is not the record":     wdLine("0/08000028", "0/070000F8", strings.Replace(wdShutdown, "redo 0/8000028", "redo 0/7000028", 1)),
		"an online checkpoint":              wdLine("0/08000028", "0/070000F8", strings.Replace(wdShutdown, "CHECKPOINT_SHUTDOWN", "CHECKPOINT_ONLINE", 1)),
		"a segment switch":                  wdLine("0/08000028", "0/070000F8", "SWITCH"),
		"two records":                       good + wdLine("0/080000A0", "0/08000028", "SWITCH"),
		"the same record twice":             good + good,
		"a record before itself":            wdLine("0/08000028", "0/08000028", wdShutdown),
		"a record of a transaction":         strings.Replace(good, "tx:          0", "tx:        745", 1),
		"a record of another manager":       strings.Replace(good, "rmgr: XLOG ", "rmgr: Heap ", 1),
		"a location that is no LSN":         wdLine("0/0800002G", "0/070000F8", wdShutdown),
		"text before the record":            "pg_waldump: first record is after 0/8000028\n" + good,
		"nothing":                           "",
		"a warning of the tool with a line": "WARNING: something\n" + good,
	} {
		pg.taskOut["waldump"] = out
		if prev, err := a.CheckpointPrev(ctx, s.Ref, 1, "0/8000028"); err == nil {
			t.Errorf("%s: read as %q", name, prev)
		}
	}
	pg.taskOut["waldump"], pg.taskErr["waldump"] = good, "pg_waldump: error: something"
	if _, err := a.CheckpointPrev(ctx, s.Ref, 1, "0/8000028"); err == nil {
		t.Error("a line on stderr passed")
	}
	pg.taskErr["waldump"], pg.taskExit["waldump"] = "", "1"
	if _, err := a.CheckpointPrev(ctx, s.Ref, 1, "0/8000028"); err == nil {
		t.Error("a non-zero exit with a record passed")
	}
	pg.taskExit["waldump"] = "0"
	// Nothing is launched for a location or a timeline out of shape, nor for a
	// cluster that still has its container.
	f.resetLog()
	for _, bad := range []string{"", "8000028", "0/800002g", "0/8000028 -n 9", "-s/0", "0/123456789"} {
		if prev, err := a.CheckpointPrev(ctx, s.Ref, 1, bad); err == nil {
			t.Errorf("location %q: read as %q", bad, prev)
		}
	}
	if _, err := a.CheckpointPrev(ctx, s.Ref, 0, "0/8000028"); err == nil {
		t.Error("timeline 0 was read")
	}
	if n := len(clRuns(f, "task-"+s.Ref+"-waldump")); n != 0 {
		t.Fatalf("%d tasks launched by refused reads", n)
	}
	// The control, with the record the location names read as the tool pads it or not.
	for _, out := range []string{good, wdLine("0/8000028", "0/70000F8", wdShutdown)} {
		pg.taskOut["waldump"] = out
		if prev, err := a.CheckpointPrev(ctx, s.Ref, 1, "0/8000028"); err != nil || prev != "0/70000F8" {
			t.Fatalf("the control: %q %v", prev, err)
		}
	}
}

// What the tool prints is checked figure by figure; each refusal beside the
// output that passes.
func TestControlData_RefusesOutputOutOfShape(t *testing.T) {
	a, _, s, pg := cdSetup(t)
	ctx := context.Background()
	for name, out := range map[string]string{
		"a location that is no LSN":    cdOutput("shut down", "0/30000zz", "1", "7412345678901234567", "16777216"),
		"timeline 0":                   cdOutput("shut down", "0/3000028", "0", "7412345678901234567", "16777216"),
		"a timeline that is no number": cdOutput("shut down", "0/3000028", "x", "7412345678901234567", "16777216"),
		"a system identifier of text":  cdOutput("shut down", "0/3000028", "1", "abc", "16777216"),
		"another segment size":         cdOutput("shut down", "0/3000028", "1", "7412345678901234567", "1048576"),
		"a state with control bytes":   cdOutput("shut \x1b[31mdown", "0/3000028", "1", "7412345678901234567", "16777216"),
		"a line printed twice":         cdGood + "Latest checkpoint location:           0/4000028\n",
		"a line missing":               strings.Replace(cdGood, "Database cluster state:", "Database state:", 1),
		"a warning of the tool":        "WARNING: Calculated CRC checksum does not match value stored in control file.\n" + cdGood,
		"nothing":                      "",
	} {
		pg.taskOut["controldata"] = out
		if cd, err := a.ControlData(ctx, s.Ref); err == nil {
			t.Errorf("%s: read as %+v", name, cd)
		}
	}
	pg.taskOut["controldata"], pg.taskErr["controldata"] = cdGood, "pg_controldata: warning: something"
	if _, err := a.ControlData(ctx, s.Ref); err == nil {
		t.Error("a line on stderr passed")
	}
	pg.taskErr["controldata"], pg.taskExit["controldata"] = "", "1"
	if _, err := a.ControlData(ctx, s.Ref); err == nil {
		t.Error("a non-zero exit with figures passed")
	}
	pg.taskExit["controldata"] = "0"
	if _, err := a.ControlData(ctx, s.Ref); err != nil {
		t.Fatalf("the control: %v", err)
	}
}

// Nothing is launched for a cluster that still has its container, a project
// without state or data directory, or a data directory root owns.
func TestControlData_RefusesBeforeLaunching(t *testing.T) {
	a, f, s, pg := clSetup(t)
	ctx := context.Background()
	pg.taskOut["controldata"] = cdGood
	old := dataOwner
	t.Cleanup(func() { dataOwner = old })
	owner := func(uid int) { dataOwner = func(string) (int, int, error) { return uid, uid, nil } }
	owner(s.UID)
	launched := func() int { return len(clRuns(f, "task-"+s.Ref+"-controldata")) }

	if _, err := a.ControlData(ctx, "not-a-ref"); err == nil {
		t.Error("a malformed ref was read")
	}
	if _, err := a.ControlData(ctx, s.Ref); err == nil { // no state.json
		t.Error("a project without applied state was read")
	}
	clToPhaseB(t, a, f, s)
	if _, err := a.ControlData(ctx, s.Ref); err == nil || !strings.Contains(err.Error(), "still exists") {
		t.Errorf("a cluster with its container: %v", err)
	}
	if err := a.StopCluster(ctx, s.Ref); err != nil {
		t.Fatal(err)
	}
	owner(0)
	if _, err := a.ControlData(ctx, s.Ref); err == nil {
		t.Error("a data directory of root was read")
	}
	dataOwner = old
	data := filepath.Join(a.p.ProjectDir(s.Ref), "data")
	if err := os.Rename(data, data+".away"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(data+".away", data); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ControlData(ctx, s.Ref); err == nil {
		t.Error("a data directory that is a link was read")
	}
	if n := launched(); n != 0 {
		t.Fatalf("%d tasks launched by refused reads", n)
	}
	// The control: the real directory, the project's owner.
	os.Remove(data)
	if err := os.Rename(data+".away", data); err != nil {
		t.Fatal(err)
	}
	owner(s.UID)
	if _, err := a.ControlData(ctx, s.Ref); err != nil || launched() != 1 {
		t.Fatalf("the control: %v, %d tasks", err, launched())
	}
}
