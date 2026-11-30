package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var testIO = IOLimits{ReadBPS: 128 << 20, WriteBPS: 64 << 20, ReadIOPS: 2000, WriteIOPS: 1000}

// ioCgroup makes the cgroup directory of c in the given form and fakes the
// projects filesystem's device as 7:3; the fake io.max keeps what is written,
// as the kernel shows it back.
func ioCgroup(t *testing.T, a *Agent, c *fakeCtr, systemd bool) string {
	t.Helper()
	d := a.host("/sys/fs/cgroup/docker/" + c.ID)
	if systemd {
		d = a.host("/sys/fs/cgroup/system.slice/docker-" + c.ID + ".scope")
	}
	mkdirs(t, d)
	if err := os.WriteFile(filepath.Join(d, "io.max"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(swap(&statDev, func(string) (uint64, error) { return 7<<8 | 3, nil }))
	return filepath.Join(d, "io.max")
}

func TestApplyIOLimits_BothCgroupForms(t *testing.T) {
	for _, systemd := range []bool{false, true} {
		a, f, s := newTestAgent(t)
		pg, _ := tenants(a, f, s)
		pg.ID = strings.Repeat("ab", 32)
		path := ioCgroup(t, a, pg, systemd)
		s.IO = testIO
		ctx := context.Background()
		if err := a.ApplyIOLimits(ctx, s); err != nil {
			t.Fatalf("systemd %v: %v", systemd, err)
		}
		want := "7:3 rbps=134217728 wbps=67108864 riops=2000 wiops=1000"
		if got := string(clRead(t, path)); got != want {
			t.Fatalf("systemd %v: io.max %q, want %q", systemd, got, want)
		}
		if err := a.CheckIOLimits(ctx, s); err != nil {
			t.Fatal(err)
		}
		// A write the kernel does not keep is the apply's failure: it reads back.
		restore := swap(&writeIOMax, func(string, []byte) error { return nil })
		os.WriteFile(path, nil, 0o644)
		if err := a.ApplyIOLimits(ctx, s); err == nil {
			t.Error("a write that left io.max empty passed")
		}
		restore()
		// Read back: another device's line, another value, "max" or no line fail.
		for _, held := range []string{"8:0 rbps=134217728 wbps=67108864 riops=2000 wiops=1000",
			"7:3 rbps=134217728 wbps=67108864 riops=2000 wiops=999", "7:3 rbps=max wbps=67108864 riops=2000 wiops=1000", ""} {
			os.WriteFile(path, []byte(held), 0o644)
			if err := a.CheckIOLimits(ctx, s); err == nil {
				t.Errorf("io.max %q read back as the limits", held)
			}
		}
		// The kernel's form, with other devices beside it.
		os.WriteFile(path, []byte("8:0 rbps=max wbps=max riops=max wiops=max\n"+want+"\n"), 0o644)
		if err := a.CheckIOLimits(ctx, s); err != nil {
			t.Errorf("kernel form: %v", err)
		}
	}
	// A zero IO writes nothing; a partial one is refused; no container, or
	// no cgroup directory, is an error.
	a, f, s := newTestAgent(t)
	ctx := context.Background()
	if err := a.ApplyIOLimits(ctx, s); err != nil || len(f.calls()) != 0 {
		t.Fatalf("zero IO: %v, %q", err, f.calls())
	}
	s.IO = testIO
	if err := a.ApplyIOLimits(ctx, s); err == nil || !strings.Contains(err.Error(), "no container") {
		t.Errorf("no container: %v", err)
	}
	pg, _ := tenants(a, f, s)
	pg.ID = strings.Repeat("cd", 32)
	if err := a.ApplyIOLimits(ctx, s); err == nil || !strings.Contains(err.Error(), "no cgroup directory") {
		t.Errorf("no cgroup: %v", err)
	}
	ioCgroup(t, a, pg, false)
	s.IO.WriteIOPS = 0
	if err := a.ApplyIOLimits(ctx, s); err == nil || !strings.Contains(err.Error(), "positive") {
		t.Errorf("a zero member: %v", err)
	}
}

// EnsureCluster writes the limits after every start and after an adoption,
// and a failure fails the ensure.
func TestEnsureCluster_AppliesIOLimitsAfterStartAndAdoption(t *testing.T) {
	a, f, s, _ := clSetup(t)
	s.IO = testIO
	var writes []string
	t.Cleanup(swap(&writeIOMax, func(path string, line []byte) error {
		writes = append(writes, path)
		return os.WriteFile(path, line, 0o644)
	}))
	t.Cleanup(swap(&statDev, func(string) (uint64, error) { return 7<<8 | 3, nil }))
	// The cgroup directory exists once the container does.
	f.before = func(args []string) {
		if args[0] == "start" {
			f.mu.Lock()
			id := f.ctrs[clLast(args)].ID
			f.mu.Unlock()
			os.MkdirAll(a.host("/sys/fs/cgroup/docker/"+id), 0o755)
		}
	}
	clToPhaseB(t, a, f, s) // the first start
	if len(writes) != 1 {
		t.Fatalf("after the first start: %d writes", len(writes))
	}
	if err := a.EnsureCluster(context.Background(), s); err != nil { // an adoption
		t.Fatal(err)
	}
	if len(writes) != 2 || clIndex(f.calls(), clPrefix("docker start")) >= 0 {
		t.Fatalf("after an adoption: %d writes, calls %q", len(writes), f.calls())
	}
	s.Generation = 2 // a new generation: a start
	if err := a.EnsureCluster(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if len(writes) != 3 {
		t.Fatalf("after a restart: %d writes", len(writes))
	}
	// A failure fails the ensure.
	t.Cleanup(swap(&writeIOMax, func(string, []byte) error { return errStr("io.max refused") }))
	if err := a.EnsureCluster(context.Background(), s); err == nil || !strings.Contains(err.Error(), "io.max refused") {
		t.Fatalf("a failed write: %v", err)
	}
}

// A projects filesystem on no block device (tmpfs, overlay: major 0) cannot
// be limited: a plain refusal, nothing written.
func TestApplyIOLimits_AnAnonymousDeviceIsRefused(t *testing.T) {
	a, f, s := newTestAgent(t)
	pg, _ := tenants(a, f, s)
	pg.ID = strings.Repeat("ef", 32)
	path := ioCgroup(t, a, pg, false)
	t.Cleanup(swap(&statDev, func(string) (uint64, error) { return 0<<8 | 45, nil }))
	s.IO = testIO
	if err := a.ApplyIOLimits(context.Background(), s); err == nil || !strings.Contains(err.Error(), "no block device") {
		t.Fatalf("an anonymous device: %v", err)
	}
	if b := clRead(t, path); len(b) != 0 {
		t.Fatalf("written: %q", b)
	}
}
