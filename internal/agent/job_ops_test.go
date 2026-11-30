package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/nodecfg"
)

// The three same-location kinds: their argv as the table pins it (no network,
// the project's ids, exactly their mounts), a passphrase for expire and verify
// only, no credential for any, each in the backup lane.
func TestRunJob_NewKindsMountsAndSecretsExact(t *testing.T) {
	for _, kind := range []string{"expire", "verify", "drop-spool"} {
		for _, subject := range []string{testRef, nodecfg.ControlPlaneSubject} {
			runKind(t, kind, subject)
		}
		if l := jobLane(kind); l != "backup" {
			t.Errorf("%s runs in the %s lane", kind, l)
		}
		e := newJobEnv(t)
		j := e.spec(t, kind, testRef, 9)
		if (len(j.SecretEnv) == 1) != (kind != "drop-spool") {
			t.Errorf("%s: the runner's secrets %v", kind, j.SecretEnv)
		}
		// drop-spool takes no passphrase; none of the three a credential.
		bad := j
		bad.SecretEnv = map[string]string{passName: "a-pass"}
		if kind != "drop-spool" {
			bad.SecretEnv = map[string]string{"AWS_SECRET_ACCESS_KEY": "x"}
		}
		withCred := j
		withCred.Cred = []byte("AKIDEXAMPLEKEY01\nsecret-key-material-0123456789")
		for name, s := range map[string]JobSpec{"secret": bad, "credential": withCred} {
			if _, err := e.a.RunJob(context.Background(), s); err == nil {
				t.Errorf("%s with a %s accepted", kind, name)
			}
		}
		if len(e.runs()) != 0 {
			t.Errorf("%s: a refused spec launched %d containers", kind, len(e.runs()))
		}
		// Control on the same path: the spec as the runner gives it runs.
		if _, err := e.a.RunJob(context.Background(), j); err != nil || len(e.runs()) != 1 {
			t.Errorf("%s: control: %v, %d runs", kind, err, len(e.runs()))
		}
	}
	for _, kind := range []string{"push", "replicate"} {
		if jobLane(kind) != "push" {
			t.Errorf("%s is not in the push lane", kind)
		}
	}
}

// deviceFlags is each --device-* flag's values, in order.
func deviceFlags(args []string) map[string][]string {
	out := map[string][]string{}
	for i := 0; i+1 < len(args); i++ {
		if strings.HasPrefix(args[i], "--device-") {
			out[args[i]] = append(out[args[i]], args[i+1])
		}
	}
	return out
}

// Every kind, the existing ones included, gets its lane's four rates for the
// device of each filesystem it mounts — the projects filesystem for the
// project's directories, the repository filesystem for repo/ and fetch/ —
// and a kind without a mount gets none.
func TestRunJob_DeviceRateFlagsPerLaneAndPerMountedFilesystem(t *testing.T) {
	lanes := map[string]bklimit.IOLimits{"push": {ReadBPS: 11, WriteBPS: 12, ReadIOPS: 13, WriteIOPS: 14},
		"backup": {ReadBPS: 21, WriteBPS: 22, ReadIOPS: 23, WriteIOPS: 24}}
	t.Cleanup(swap(&jobIO, func(l string) bklimit.IOLimits { return lanes[l] }))
	p3, r4 := "/dev/loop3", "/dev/loop4"
	for kind, want := range map[string]struct {
		lane string
		devs []string
	}{
		"push": {"push", []string{p3, r4}}, "replicate": {"push", []string{r4}},
		"stanza-create": {"backup", []string{p3, r4}}, "backup": {"backup", []string{p3, r4}}, "check": {"backup", []string{p3, r4}},
		"restore": {"backup", []string{p3, r4}}, "serve": {"backup", []string{p3, r4}}, "seed": {"backup", []string{r4}},
		"fetch": {"backup", []string{r4}}, "probe": {"backup", nil},
		"expire": {"backup", []string{r4}}, "verify": {"backup", []string{r4}}, "drop-spool": {"backup", []string{p3}},
	} {
		e := newJobEnv(t)
		j := e.spec(t, kind, testRef, 9)
		if kind == "probe" {
			j = probeSpec(t, e)
		}
		if _, err := e.a.RunJob(context.Background(), j); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		got := deviceFlags(e.runs()[0])
		io := lanes[want.lane]
		figure := map[string]int64{"--device-read-bps": io.ReadBPS, "--device-write-bps": io.WriteBPS,
			"--device-read-iops": io.ReadIOPS, "--device-write-iops": io.WriteIOPS}
		if len(want.devs) == 0 && len(got) != 0 {
			t.Errorf("%s has no mount and gets rates %v", kind, got)
		}
		for flag, n := range figure {
			var w []string
			for _, d := range want.devs {
				w = append(w, d+":"+itoa(n))
			}
			if !slices.Equal(got[flag], w) {
				t.Errorf("%s %s = %q, want %q", kind, flag, got[flag], w)
			}
		}
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// A filesystem on a partition is limited by its disk; one on no block device
// cannot be limited, and the job is refused before anything is launched.
func TestRunJob_DeviceRateOfAPartitionIsItsDisk_NoDeviceRefused(t *testing.T) {
	e := newJobEnv(t)
	p := e.a.p
	root := filepath.Join(p.Root, "sys")
	mkdirs(t, filepath.Join(root, "devices/nvme0n1/nvme0n1p2"))
	os.WriteFile(filepath.Join(root, "devices/nvme0n1/uevent"), []byte("MAJOR=259\nMINOR=0\nDEVNAME=nvme0n1\nDEVTYPE=disk\n"), 0o644)
	os.WriteFile(filepath.Join(root, "devices/nvme0n1/nvme0n1p2/uevent"), []byte("MAJOR=259\nMINOR=2\nDEVNAME=nvme0n1p2\nDEVTYPE=partition\n"), 0o644)
	os.WriteFile(filepath.Join(root, "devices/nvme0n1/nvme0n1p2/partition"), []byte("2\n"), 0o644)
	if err := os.Symlink("../../devices/nvme0n1/nvme0n1p2", filepath.Join(root, "dev/block/259:2")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(swap(&statDev, func(path string) (uint64, error) {
		if path == p.ProjectsDir() {
			return 259<<8 | 2, nil
		}
		return 0, nil // the repository filesystem on no block device
	}))
	// Whatever sysfs says of 0:0, an anonymous device is no block device.
	mkdirs(t, filepath.Join(root, "dev/block/0:0"))
	os.WriteFile(filepath.Join(root, "dev/block/0:0/uevent"), []byte("MAJOR=0\nMINOR=0\nDEVNAME=loop0\n"), 0o644)
	if _, err := e.a.RunJob(context.Background(), e.spec(t, "drop-spool", testRef, 9)); err != nil {
		t.Fatal(err)
	}
	if got := deviceFlags(e.runs()[0])["--device-write-bps"]; !slices.Equal(got, []string{"/dev/nvme0n1:" + itoa(bklimit.JobIO("backup").WriteBPS)}) {
		t.Errorf("a partition's job is limited on %q", got)
	}
	if _, err := e.a.RunJob(context.Background(), e.spec(t, "expire", testRef, 9)); err == nil {
		t.Error("a job on a filesystem of no block device was launched")
	}
	if len(e.runs()) != 1 {
		t.Errorf("%d runs: the refused job launched one", len(e.runs()))
	}
}
