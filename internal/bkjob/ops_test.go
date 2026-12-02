package bkjob

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/jobio"
)

func opsInput(kind string) jobio.Input {
	return jobio.Input{Job: 7, Kind: kind, Subject: "ref", Stanza: "ref-1", UID: os.Getuid(), Timelines: []uint32{1}}
}

func codeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func infoDoc(labels ...string) string {
	doc := `[{"name":"ref-1","backup":[`
	for i, l := range labels {
		if i > 0 {
			doc += ","
		}
		typ := "full"
		if strings.HasSuffix(l, "D") {
			typ = "diff"
		}
		doc += `{"label":"` + l + `","type":"` + typ + `"}`
	}
	return doc + `]}]` + "\n"
}

// The expire runs with the repository alone, then reads the sets left.
func TestExpire_ThenTheSetsLeft(t *testing.T) {
	dir := fakeTool(t)
	script(t, dir, map[string]step{"expire": {}, "--output=json": {Out: "WARN: a note\n" + infoDoc("20261129-010000F", "20261128-010000F")}})
	r, err := Expire(context.Background(), opsInput("expire"))
	if err != nil {
		t.Fatal(err)
	}
	if !r.OK || !slices.Equal(r.Remaining, []string{"20261128-010000F", "20261129-010000F"}) {
		t.Errorf("result %+v", r)
	}
	cs := calls(t, dir)
	if len(cs) != 2 || !slices.Equal(cs[0].Args, []string{"expire"}) || !slices.Equal(cs[1].Args, []string{"info", "--output=json"}) {
		t.Errorf("calls %+v", cs)
	}
	// No set left is an empty list, not null.
	script(t, dir, map[string]step{"expire": {}, "--output=json": {Out: infoDoc()}})
	if r, err := Expire(context.Background(), opsInput("expire")); err != nil || r.Remaining == nil || len(r.Remaining) != 0 {
		t.Errorf("no set: %+v, %v", r, err)
	}
}

func TestExpire_FailuresArePgbackrest(t *testing.T) {
	for name, s := range map[string]map[string]step{
		"expire fails":       {"expire": {Exit: 50, Out: "ERROR: [050]: unable to acquire lock\n"}},
		"info fails":         {"expire": {}, "--output=json": {Exit: 1}},
		"another stanza":     {"expire": {}, "--output=json": {Out: `[{"name":"other-1","backup":[]}]`}},
		"two stanzas":        {"expire": {}, "--output=json": {Out: `[{"name":"ref-1","backup":[]},{"name":"ref-1","backup":[]}]`}},
		"a label of no form": {"expire": {}, "--output=json": {Out: infoDoc("20261129-010000F", "../x")}},
		"not the document":   {"expire": {}, "--output=json": {Out: "nothing\n"}},
	} {
		dir := fakeTool(t)
		script(t, dir, s)
		if _, err := Expire(context.Background(), opsInput("expire")); codeOf(err) != CodePgbackrest {
			t.Errorf("%s: %v", name, err)
		}
		if name == "expire fails" && len(calls(t, dir)) != 1 {
			t.Errorf("%s: info read after a failed expire", name)
		}
	}
}

// Nothing printed is read: "valid" printed with exit 1 is damaged, and so is
// anything printed with exit 0 — the tool reports a bad checksum so; only
// exit 0 with no output is ok.
func TestVerify_NeverParsesOutput(t *testing.T) {
	dir := fakeTool(t)
	for name, s := range map[string]step{
		"exit 1 printing valid":     {Exit: 1, Out: "valid\nstatus: ok\n"},
		"exit 0 printing a finding": {Out: "stanza: ref-1\nstatus: error\n  backup: 20261130-010000F, status: invalid\n"},
		"exit 0 printing ok":        {Out: "status: ok\n"},
		"exit 0 with a warning":     {Err: "WARN: something\n"},
		"exit 1, nothing printed":   {Exit: 1},
	} {
		script(t, dir, map[string]step{"verify": s})
		if _, err := Verify(context.Background(), opsInput("verify")); codeOf(err) != CodeDamaged {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Control on the same path: exit 0, nothing printed.
	script(t, dir, map[string]step{"verify": {}})
	if r, err := Verify(context.Background(), opsInput("verify")); err != nil || !r.OK {
		t.Errorf("exit 0, no output: %+v, %v", r, err)
	}
	if cs := calls(t, dir); len(cs) != 6 || !slices.Equal(cs[5].Args, []string{"--output=text", "verify"}) {
		t.Errorf("calls %+v", cs)
	}
}

// A tool that cannot run says nothing of the repository: no damaged.
func TestVerify_ToolThatDoesNotRunIsNoVerdict(t *testing.T) {
	old := Tool
	Tool = filepath.Join(t.TempDir(), "absent")
	t.Cleanup(func() { Tool = old })
	if _, err := Verify(context.Background(), opsInput("verify")); err == nil || codeOf(err) == CodeDamaged {
		t.Errorf("a tool that did not start: %v", err)
	}
}

// spoolDir is a spool with entries; a value "" makes an empty regular file.
func spoolDir(t *testing.T, names ...string) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(d, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func spoolNames(t *testing.T, d string) []string {
	t.Helper()
	es, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func TestDropSpool_RemovesSegmentsOnlyFollowsNoLink(t *testing.T) {
	d := spoolDir(t, "000000010000000000000003", "000000010000000000000004", "notes.txt", "000000010000000000000004.partial")
	other := t.TempDir()
	victim := filepath.Join(other, "000000010000000000000009")
	if err := os.WriteFile(victim, []byte("v"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A link named as a segment, a link into another tree, a directory named
	// as a segment with a segment inside.
	os.Symlink(victim, filepath.Join(d, "000000010000000000000005"))
	os.Symlink(other, filepath.Join(d, "elsewhere"))
	os.Mkdir(filepath.Join(d, "000000010000000000000006"), 0o700)
	os.WriteFile(filepath.Join(d, "000000010000000000000006", "000000010000000000000007"), []byte("x"), 0o600)

	r, err := DropSpool(context.Background(), opsInput("drop-spool"), d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Removed != 2 || r.OtherEntries != 5 {
		t.Errorf("removed %d, other %d; want 2 and 5", r.Removed, r.OtherEntries)
	}
	want := []string{"000000010000000000000004.partial", "000000010000000000000005", "000000010000000000000006", "elsewhere", "notes.txt"}
	if got := spoolNames(t, d); !slices.Equal(got, want) {
		t.Errorf("spool %q, want %q", got, want)
	}
	for _, p := range []string{victim, filepath.Join(d, "000000010000000000000006", "000000010000000000000007")} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestDropSpool_NeverRemovesAHistoryFileOrALabel(t *testing.T) {
	keep := []string{"000000010000000000000002.00000028.backup", "00000002.history"}
	d := spoolDir(t, append([]string{"000000010000000000000002"}, keep...)...)
	r, err := DropSpool(context.Background(), opsInput("drop-spool"), d)
	if err != nil {
		t.Fatal(err)
	}
	if got := spoolNames(t, d); !slices.Equal(got, keep) || r.Removed != 1 || r.OtherEntries != 2 {
		t.Errorf("spool %q, %+v", got, r)
	}
}

func TestDropSpool_ReportsFirstAndLast(t *testing.T) {
	var names []string
	for i := 1500; i >= 1; i-- { // more than one batch of the listing, highest first
		names = append(names, fmt.Sprintf("00000002%016X", i))
	}
	names = append(names, "000000010000000000000077")
	d := spoolDir(t, names...)
	r, err := DropSpool(context.Background(), opsInput("drop-spool"), d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Removed != 1501 || r.First != "000000010000000000000077" || r.Last != "0000000200000000000005DC" || len(spoolNames(t, d)) != 0 {
		t.Errorf("%+v", r)
	}
	// Nothing to drop: no names.
	if r, err := DropSpool(context.Background(), opsInput("drop-spool"), spoolDir(t, "00000002.history")); err != nil ||
		r.Removed != 0 || r.First != "" || r.Last != "" || r.OtherEntries != 1 {
		t.Errorf("empty: %+v, %v", r, err)
	}
	// A spool that cannot be opened is the code spool.
	if _, err := DropSpool(context.Background(), opsInput("drop-spool"), filepath.Join(t.TempDir(), "absent")); codeOf(err) != CodeSpool {
		t.Errorf("absent spool: %v", err)
	}
}

func TestDropSpool_TemporariesAsThePushJob(t *testing.T) {
	d := spoolDir(t, ".tmp-young")
	path := func(n string) string { return filepath.Join(d, n) }
	old := time.Now().Add(-bklimit.SpoolTmpAge - time.Minute)
	// Old: a FIFO (opening it would block) and an unreadable file.
	syscall.Mkfifo(path(".tmp-oldfifo"), 0o600)
	os.WriteFile(path(".tmp-oldfile"), []byte("o"), 0)
	os.Mkdir(path(".tmp-olddir"), 0o700)
	for _, n := range []string{".tmp-oldfifo", ".tmp-oldfile", ".tmp-olddir"} {
		lutimes(t, path(n), old)
	}
	r, err := DropSpool(context.Background(), opsInput("drop-spool"), d)
	if err != nil {
		t.Fatal(err)
	}
	if got := spoolNames(t, d); !slices.Equal(got, []string{".tmp-olddir", ".tmp-young"}) {
		t.Errorf("spool %q", got)
	}
	if r.Removed != 0 || r.First != "" || r.Last != "" || r.OtherEntries != 2 {
		t.Errorf("a temporary counted as dropped data, or the young one and the directory not counted: %+v", r)
	}
	// At most 1,024 a run; the rest counted.
	d2 := spoolDir(t)
	for i := range 1025 {
		p := filepath.Join(d2, fmt.Sprintf(".tmp-%04d", i))
		os.WriteFile(p, nil, 0o600)
		os.Chtimes(p, old, old)
	}
	r, err = DropSpool(context.Background(), opsInput("drop-spool"), d2)
	if err != nil || len(spoolNames(t, d2)) != 1 || r.OtherEntries != 1 || r.Removed != 0 {
		t.Errorf("1,025 old temporaries: %d left, %+v, %v", len(spoolNames(t, d2)), r, err)
	}
}

func TestCodes_OperationKinds(t *testing.T) {
	for kind, want := range map[string][]string{"expire": {CodePgbackrest}, "verify": {CodeDamaged}, "drop-spool": {CodeSpool}} {
		if got, ok := Codes(kind); !ok || !slices.Equal(got, want) {
			t.Errorf("Codes(%s) = %v, %v; want %v", kind, got, ok, want)
		}
	}
}

// A stop after segments were removed is a result naming them, never a
// failure: the drop's gap must be recorded.
func TestDropSpool_StoppedAfterRemovalsReportsThem(t *testing.T) {
	d := spoolDir(t, "000000010000000000000003", "000000010000000000000004")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, err := DropSpool(ctx, opsInput("drop-spool"), d)
	if err != nil || r.Removed != 2 || r.First != "000000010000000000000003" || r.Last != "000000010000000000000004" {
		t.Errorf("%+v, %v", r, err)
	}
}

// A drop that runs out of its own time stops after the entries it has read
// and reports what it removed: it never runs to the job's deadline, where it
// would be killed with its removals in no result.
func TestDropSpool_StopsAtItsBudgetAndReports(t *testing.T) {
	old := dropBudget
	dropBudget = 0
	t.Cleanup(func() { dropBudget = old })
	names := make([]string, 1100)
	for i := range names {
		names[i] = fmt.Sprintf("0000000100000000%08X", i)
	}
	d := spoolDir(t, names...)
	r, err := DropSpool(context.Background(), opsInput("drop-spool"), d)
	if left := len(spoolNames(t, d)); err != nil || r.Removed != 1024 || left != 76 || r.First == "" || r.Last < r.First {
		t.Fatalf("%+v, %v; %d entries left, want 1,024 removed and 76 left", r, err, left)
	}
	// Control: with its time, the same call removes the rest.
	dropBudget = old
	if r, err := DropSpool(context.Background(), opsInput("drop-spool"), d); err != nil || r.Removed != 76 || len(spoolNames(t, d)) != 0 {
		t.Fatalf("control: %+v, %v", r, err)
	}
}

// An expire told how many full sets to keep passes the count to the tool; the
// sets left may be differentials against a kept full; a count out of bounds is
// refused before the tool runs.
func TestExpire_KeepAndDifferentials(t *testing.T) {
	dir := fakeTool(t)
	diff := "20261128-010000F_20261129-010000D"
	script(t, dir, map[string]step{"--repo1-retention-full=8": {}, "--output=json": {Out: infoDoc("20261128-010000F", diff)}})
	in := opsInput("expire")
	in.Keep = 8
	r, err := Expire(context.Background(), in)
	if err != nil || !slices.Equal(r.Remaining, []string{"20261128-010000F", diff}) {
		t.Fatalf("%+v, %v", r, err)
	}
	if cs := calls(t, dir); len(cs) != 2 || !slices.Equal(cs[0].Args, []string{"expire", "--repo1-retention-full=8"}) {
		t.Fatalf("calls %+v", cs)
	}
	for _, k := range []int{-1, 100} {
		dir := fakeTool(t)
		in.Keep = k
		if _, err := Expire(context.Background(), in); codeOf(err) != CodePgbackrest || len(calls(t, dir)) != 0 {
			t.Errorf("keep %d: %v", k, err)
		}
	}
	// A differential's label on a set the tool calls full, or the reverse, is refused.
	for _, doc := range []string{`[{"name":"ref-1","backup":[{"label":"` + diff + `","type":"full"}]}]`,
		`[{"name":"ref-1","backup":[{"label":"20261128-010000F","type":"diff"}]}]`} {
		dir := fakeTool(t)
		script(t, dir, map[string]step{"expire": {}, "--output=json": {Out: doc + "\n"}})
		if _, err := Expire(context.Background(), opsInput("expire")); codeOf(err) != CodePgbackrest {
			t.Errorf("%s: %v", doc, err)
		}
	}
}
