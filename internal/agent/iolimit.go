package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// writeIOMax writes a cgroup's io.max, which must exist: it does where the
// io controller is enabled (a seam: the kernel parses what is written; a
// test's file does not).
var writeIOMax = func(path string, line []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, err = f.Write(line)
	return errors.Join(err, f.Close())
}

// ApplyIOLimits writes io.max of pg-<ref>'s cgroup for the device of the
// projects filesystem from s.IO, then reads it back. A zero s.IO writes
// nothing; a zero member of a non-zero one is refused. The limit is the
// cgroup's, not the container's configuration: it is not in the
// configuration label, and a container made again needs it written again,
// which EnsureCluster does after every start and adoption.
func (a *Agent) ApplyIOLimits(ctx context.Context, s Spec) error {
	if s.IO == (IOLimits{}) {
		return nil
	}
	io := s.IO
	if io.ReadBPS <= 0 || io.WriteBPS <= 0 || io.ReadIOPS <= 0 || io.WriteIOPS <= 0 {
		return fmt.Errorf("agent: %s: IO limits %+v: every member must be positive", s.Ref, io)
	}
	path, dev, err := a.ioMax(ctx, s.Ref)
	if err != nil {
		return err
	}
	line := fmt.Sprintf("%s rbps=%d wbps=%d riops=%d wiops=%d", dev, io.ReadBPS, io.WriteBPS, io.ReadIOPS, io.WriteIOPS)
	if err := writeIOMax(path, []byte(line)); err != nil {
		return fmt.Errorf("agent: %s: write io.max: %w", s.Ref, err)
	}
	return a.CheckIOLimits(ctx, s)
}

// CheckIOLimits reads io.max of pg-<ref>'s cgroup back: the line of the
// projects filesystem's device holds exactly s.IO. Nil for a zero s.IO.
func (a *Agent) CheckIOLimits(ctx context.Context, s Spec) error {
	if s.IO == (IOLimits{}) {
		return nil
	}
	path, dev, err := a.ioMax(ctx, s.Ref)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("agent: %s: read io.max: %w", s.Ref, err)
	}
	want := map[string]int64{"rbps": s.IO.ReadBPS, "wbps": s.IO.WriteBPS, "riops": s.IO.ReadIOPS, "wiops": s.IO.WriteIOPS}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || f[0] != dev {
			continue
		}
		have := map[string]int64{}
		for _, kv := range f[1:] {
			k, v, _ := strings.Cut(kv, "=")
			n, err := strconv.ParseInt(v, 10, 64) // "max" is no limit: it fails here
			if err == nil {
				have[k] = n
			}
		}
		for k, v := range want {
			if have[k] != v {
				return fmt.Errorf("agent: %s: io.max for %s holds %q, want %s=%d", s.Ref, dev, sc.Text(), k, v)
			}
		}
		return nil
	}
	return fmt.Errorf("agent: %s: io.max holds no limit for %s", s.Ref, dev)
}

// ioMax is the io.max file of pg-<ref>'s cgroup and the projects
// filesystem's device as "major:minor" — its disk's, when it is a
// partition. Docker puts a container's cgroup at
// one of two places: a systemd scope (systemd driver) or a directory named
// by its id (cgroupfs driver).
func (a *Agent) ioMax(ctx context.Context, ref string) (path, dev string, err error) {
	c, err := dockerInspectContainer(ctx, clusterName(ref))
	if err != nil {
		return "", "", err
	}
	if c == nil || !fullID.MatchString(c.ID) {
		return "", "", fmt.Errorf("agent: %s: no container to limit", clusterName(ref))
	}
	for _, d := range []string{"/sys/fs/cgroup/system.slice/docker-" + c.ID + ".scope", "/sys/fs/cgroup/docker/" + c.ID} {
		fi, err := os.Lstat(a.host(d))
		switch {
		case err == nil && fi.IsDir():
			path = filepath.Join(a.host(d), "io.max")
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return "", "", err
		}
		if path != "" {
			break
		}
	}
	if path == "" {
		return "", "", fmt.Errorf("agent: %s: no cgroup directory of %s", ref, clusterName(ref))
	}
	d, err := statDev(a.p.ProjectsDir())
	if err != nil {
		return "", "", fmt.Errorf("agent: device of the projects filesystem: %w", err)
	}
	// The kernel's dev_t: a 12-bit major and 20-bit minor, split as below.
	major := (d>>8)&0xfff | (d>>32)&^uint64(0xfff)
	minor := d&0xff | (d>>12)&^uint64(0xff)
	if major == 0 {
		return "", "", fmt.Errorf("agent: the projects filesystem is on no block device (%d:%d): it cannot be limited", major, minor)
	}
	dev = fmt.Sprintf("%d:%d", major, minor)
	// The kernel takes a limit for a whole disk only: a partition is limited by
	// its disk, whose directory in sysfs holds the partition's. The path goes
	// through the link, so it is not cleaned.
	sys := a.host("/sys/dev/block/" + dev)
	if _, err := os.Stat(sys + "/partition"); err == nil {
		b, err := os.ReadFile(sys + "/../dev")
		if err != nil {
			return "", "", fmt.Errorf("agent: the disk of partition %s: %w", dev, err)
		}
		dev = strings.TrimSpace(string(b))
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", "", err
	}
	return path, dev, nil
}
