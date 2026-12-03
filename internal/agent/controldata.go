package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// ControlData is what pg_controldata says of a stopped cluster: its state
// ("shut down" after a clean stop), the location of its last checkpoint (a
// move's final LSN), its timeline, its system identifier, and the location
// and timeline its recovery must reach at least ("0/0" and 0 for a cluster
// that was not recovering).
type ControlData struct {
	State               string
	CheckpointLSN       string
	Timeline            int
	SystemID            string
	MinRecoveryLSN      string // "Minimum recovery ending location"
	MinRecoveryTimeline int    // "Min recovery ending loc's timeline"
}

// walSegmentBytes is the only segment size the platform's segment names and
// arithmetic assume; a cluster of another size is refused.
const walSegmentBytes = 16 << 20

// dataOwner is the owner of a data directory that is a real directory (a
// link is refused); tests substitute it.
var dataOwner = func(dir string) (uid, gid int, err error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok {
		return 0, 0, errors.New("not a directory")
	}
	return int(st.Uid), int(st.Gid), nil
}

// ControlData reads the control data of ref's stopped cluster with
// pg_controldata, in a one-off container of the cluster's image at the
// project's uid, without network, the data directory mounted read-only. The
// uid is the data directory's owner: nothing but the ref is given, and a
// directory root owns is refused. A cluster whose container still exists is
// refused: its control file would be read while it changes. What the tool
// prints is the tenant's cluster's word: each figure is checked for its shape,
// a warning of the tool refuses the read, and so does a WAL segment size
// other than 16 MiB.
//
// ponytail: the node's image, whatever the project's own: a project on an
// image of another major version is refused here by the tool's own check;
// give the method the project's spec if such projects must move.
func (a *Agent) ControlData(ctx context.Context, ref string) (ControlData, error) {
	out, err := a.readStopped(ctx, ref, "controldata", "pg_controldata", "-D", stoppedData)
	if err != nil {
		return ControlData{}, err
	}
	cd, err := parseControlData(out)
	if err != nil {
		return ControlData{}, fmt.Errorf("agent: %s: control data: %v", ref, err)
	}
	return cd, nil
}

// stoppedData is where a read of a stopped cluster finds its data directory.
const stoppedData = "/var/lib/postgresql/data"

// readStopped runs one of the image's read-only tools on ref's stopped
// cluster, as ControlData describes, and returns what it printed. A tool
// that exits non-zero, warns, or writes anything to its error stream is not
// believed.
func (a *Agent) readStopped(ctx context.Context, ref, kind, tool string, args ...string) (string, error) {
	if err := checkRef(ref); err != nil {
		return "", err
	}
	fail := func(format string, args ...any) (string, error) {
		return "", fmt.Errorf("agent: %s: %s: "+format, append([]any{ref, kind}, args...)...)
	}
	if c, err := dockerInspectContainer(ctx, clusterName(ref)); err != nil {
		return "", err
	} else if c != nil {
		return fail("the cluster's container still exists; stop it first")
	}
	st, ok, err := a.readState(ref)
	if err != nil {
		return "", err
	}
	if !ok {
		return fail("the project has no applied state on this node")
	}
	if fi, err := os.Lstat(a.p.ProjectDir(ref)); err != nil || !fi.IsDir() {
		return fail("project directory missing or not a directory")
	}
	data := filepath.Join(a.p.ProjectDir(ref), "data")
	uid, gid, err := dataOwner(data)
	if err != nil {
		return fail("data directory: %v", err)
	}
	if uid <= 0 || gid <= 0 {
		return fail("the data directory's owner is %d:%d, not a project's", uid, gid)
	}
	s := Spec{Ref: ref, UID: uid, GID: gid, Epoch: st.Epoch, Generation: st.Generation}
	code, out, err := a.runTask(ctx, s, kind, []string{"-v", data + ":" + stoppedData + ":ro"}, tool, args...)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", taskFailed(kind, s, code, out)
	}
	if strings.Contains(out.stdout, "WARNING") || strings.TrimSpace(out.stderr) != "" {
		return fail("the tool warned; what it printed is not taken: %s", out)
	}
	return out.stdout, nil
}

// lsnPos is a location "hi/lo" in hexadecimal as a position.
func lsnPos(lsn string) (uint64, bool) {
	hi, lo, ok := strings.Cut(lsn, "/")
	h, err1 := strconv.ParseUint(hi, 16, 32)
	l, err2 := strconv.ParseUint(lo, 16, 32)
	return h<<32 | l, ok && err1 == nil && err2 == nil
}

// walRecordRE is the one line pg_waldump prints of a shutdown checkpoint:
// where the record is, where the record before it is, and where its redo
// starts.
var walRecordRE = regexp.MustCompile(`^rmgr: XLOG +len \(rec/tot\): *[0-9]+/ *[0-9]+, tx: *0, ` +
	`lsn: ([0-9A-F]{1,8}/[0-9A-F]{1,8}), prev ([0-9A-F]{1,8}/[0-9A-F]{1,8}), ` +
	`desc: CHECKPOINT_SHUTDOWN redo ([0-9A-F]{1,8}/[0-9A-F]{1,8}); `)

// CheckpointPrev returns the location of the record before the shutdown
// checkpoint at lsn of timeline, read from ref's stopped cluster's own
// pg_wal with pg_waldump as ControlData reads the control file. A cluster
// that archives writes that checkpoint as the first record of a segment it
// never archives; the record before it is the last one the archive holds,
// and so the location a replay of the archive can be told to stop after.
// Exactly one record is taken: the shutdown checkpoint at lsn whose redo is
// lsn. The location is returned in pg_controldata's shape.
func (a *Agent) CheckpointPrev(ctx context.Context, ref string, timeline int, lsn string) (string, error) {
	at, ok := lsnPos(lsn)
	if !ok || !cdFigures["Latest checkpoint location"].MatchString(lsn) || timeline < 1 {
		return "", fmt.Errorf("agent: %s: waldump: %.32q of timeline %d is no location", ref, lsn, timeline)
	}
	out, err := a.readStopped(ctx, ref, "waldump", "pg_waldump", "-p", stoppedData+"/pg_wal", "-t", strconv.Itoa(timeline), "-s", lsn, "-n", "1")
	if err != nil {
		return "", err
	}
	out = strings.TrimSpace(out)
	m := walRecordRE.FindStringSubmatch(out)
	if m == nil || strings.Count(out, "rmgr:") != 1 {
		return "", fmt.Errorf("agent: %s: waldump: the record at %s is not one shutdown checkpoint", ref, lsn)
	}
	rec, _ := lsnPos(m[1])
	prev, _ := lsnPos(m[2])
	redo, _ := lsnPos(m[3])
	if rec != at || redo != at || prev >= at {
		return "", fmt.Errorf("agent: %s: waldump: asked for the shutdown checkpoint at %s, read one at %s with redo %s after %s", ref, lsn, m[1], m[3], m[2])
	}
	return fmt.Sprintf("%X/%X", prev>>32, prev&0xffffffff), nil
}

// cdFigures are the lines the read takes: a label and the shape of its
// value. A task's output reaches the agent without its line ends, so each
// value is taken by its shape, which the text that follows cannot extend.
var cdFigures = map[string]*regexp.Regexp{
	"Database cluster state":         regexp.MustCompile(`^(shut down in recovery|shut down|shutting down|starting up|in crash recovery|in archive recovery|in production)`),
	"Latest checkpoint location":     regexp.MustCompile(`^[0-9A-F]{1,8}/[0-9A-F]{1,8}`),
	"Latest checkpoint's TimeLineID": regexp.MustCompile(`^[0-9]{1,10}`),
	"Database system identifier":     regexp.MustCompile(`^[1-9][0-9]{0,19}`),
	"Bytes per WAL segment":          regexp.MustCompile(`^[0-9]{1,10}`),
	cdMinLSN:                         regexp.MustCompile(`^[0-9A-F]{1,8}/[0-9A-F]{1,8}`),
	cdMinTimeline:                    regexp.MustCompile(`^[0-9]{1,10}`),
}

const (
	cdMinLSN      = "Minimum recovery ending location"
	cdMinTimeline = "Min recovery ending loc's timeline"
)

// parseControlData reads pg_controldata's "label: value" lines: the seven it
// needs, each exactly once and in shape.
func parseControlData(out string) (ControlData, error) {
	got := map[string]string{}
	for label, shape := range cdFigures {
		if strings.Count(out, label+":") != 1 {
			return ControlData{}, fmt.Errorf("%q is not printed exactly once", label)
		}
		_, rest, _ := strings.Cut(out, label+":")
		rest = strings.TrimLeft(rest, " \t")
		v := shape.FindString(rest)
		// What follows a value is the next line's label (they begin with a
		// capital, or pg_, wal_, max_ or track_), or nothing.
		tail := strings.TrimLeft(rest[len(v):], "\r\n")
		next := tail == "" || tail[0] >= 'A' && tail[0] <= 'Z' && !(strings.Contains(v, "/") && tail[0] <= 'F') ||
			strings.IndexByte("pwmt", tail[0]) >= 0
		if v == "" || !next {
			return ControlData{}, fmt.Errorf("the value of %q is out of shape", label)
		}
		got[label] = v
	}
	tli, err := strconv.ParseUint(got["Latest checkpoint's TimeLineID"], 10, 31)
	minTLI, err2 := strconv.ParseUint(got[cdMinTimeline], 10, 31)
	switch {
	case err != nil || tli == 0 || err2 != nil:
		return ControlData{}, errors.New("a timeline is out of shape")
	case got["Bytes per WAL segment"] != strconv.Itoa(walSegmentBytes):
		return ControlData{}, fmt.Errorf("the cluster's WAL segments are not %d bytes", walSegmentBytes)
	}
	return ControlData{State: got["Database cluster state"], CheckpointLSN: got["Latest checkpoint location"], Timeline: int(tli),
		SystemID: got["Database system identifier"], MinRecoveryLSN: got[cdMinLSN], MinRecoveryTimeline: int(minTLI)}, nil
}
