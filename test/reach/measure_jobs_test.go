//go:build reach

package reach

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// jobStarts counts the job containers of ref started since, by kind.
func jobStarts(t testing.TB, ref string, since time.Time) map[string]int {
	t.Helper()
	out := docker(t, "events", "--since", strconv.FormatInt(since.Unix(), 10), "--until", strconv.FormatInt(time.Now().Unix(), 10),
		"--filter", "type=container", "--filter", "event=start", "--filter", "label=supapace.role=job",
		"--filter", "label=supapace.ref="+ref, "--format", `{{index .Actor.Attributes "supapace.kind"}}`)
	n := map[string]int{}
	for line := range strings.Lines(out) {
		if k := strings.TrimSpace(line); k != "" {
			n[k]++
		}
	}
	return n
}

func perHour(n map[string]int, window time.Duration) string {
	var kinds []string
	total := 0
	for k, v := range n {
		kinds = append(kinds, fmt.Sprintf("%s %.0f", k, float64(v)*float64(time.Hour)/float64(window)))
		total += v
	}
	slices.Sort(kinds)
	return fmt.Sprintf("%.0f (%s)", float64(total)*float64(time.Hour)/float64(window), strings.Join(kinds, ", "))
}

// TestMeasure_JobStarts (SUPAPACE_MEASURE=1, SUPAPACE_BACKUP=1, a node with the
// object-store stand-in): the backup job containers started in an hour for a
// project nothing writes to, the same project asleep (rest_idle_stop_s), and a
// project written to every 20 s, each over a window of SUPAPACE_MEASURE_MIN
// minutes (default 20), scaled to an hour. The figures are logged as MEASURE
// lines for docs/measurements.md; the test fails only when a figure cannot be
// read.
func TestMeasure_JobStarts(t *testing.T) {
	if os.Getenv("SUPAPACE_MEASURE") != "1" {
		t.Skip("a measurement: it runs with SUPAPACE_MEASURE=1")
	}
	needBackups(t)
	window := 20 * time.Minute
	if m, err := strconv.Atoi(os.Getenv("SUPAPACE_MEASURE_MIN")); err == nil && m > 0 {
		window = time.Duration(m) * time.Minute
	}
	A, B := fixtureAB(t)
	waitPush(t, A.Ref)
	waitPush(t, B.Ref)
	if _, err := sqlAs(t, B, "postgres", "create table if not exists measure_jobs (at timestamptz)"); err != nil {
		t.Fatal(err)
	}
	// The window: B written to every 20 s, A untouched.
	run := func() time.Time {
		t0 := time.Now()
		for time.Since(t0) < window {
			if _, err := sqlAs(t, B, "postgres", "insert into measure_jobs values (now())"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Second)
		}
		return t0
	}
	time.Sleep(2 * time.Minute) // what the fixture's creation queued has run
	t0 := run()
	idle, writing := jobStarts(t, A.Ref, t0), jobStarts(t, B.Ref, t0)
	t.Logf("MEASURE job starts an hour, idle project: %s", perHour(idle, window))
	t.Logf("MEASURE job starts an hour, written to every 20 s: %s", perHour(writing, window))

	withNodeFile(t, map[string]any{"rest_idle_stop_s": 1})
	waitSleeping(t, 3*time.Minute, A)
	t0 = run()
	if err := sleeping(t, A.Ref); err != nil {
		t.Fatalf("A woke during the window: %v", err)
	}
	t.Logf("MEASURE job starts an hour, asleep project: %s", perHour(jobStarts(t, A.Ref, t0), window))
	t.Logf("MEASURE job starts an hour, written to every 20 s (asleep REST): %s", perHour(jobStarts(t, B.Ref, t0), window))
}
