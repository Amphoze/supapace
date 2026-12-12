package pgconf

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ArchiveCommand and RestoreCommand are the archiving and restore commands of
// every project's cluster. The comment in ArchiveCommand is part of the value.
const (
	ArchiveCommand = "/opt/supapace/tools/supapace-arch push %p %f # pgbackrest"
	RestoreCommand = "/opt/supapace/tools/supapace-arch get %f %p"
)

// commandLineOnly are the override-file settings that Pins passes on the
// command line instead.
var commandLineOnly = []string{"archive_mode", "archive_command", "max_connections", "superuser_reserved_connections", "reserved_connections"}

// maxMemMB is the largest container memory Overrides accepts.
const maxMemMB = 1 << 30

// OverridesPinned is Overrides without the lines of archive_mode,
// archive_command, max_connections, superuser_reserved_connections and
// reserved_connections, which Pins sets on the command line. The checks are
// those of Overrides.
func OverridesPinned(gucs map[string]string, memMB int) ([]byte, error) {
	b, err := Overrides(gucs, memMB)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, l := range strings.SplitAfter(string(b), "\n") {
		if name, _, _ := strings.Cut(l, " = "); !slices.Contains(commandLineOnly, name) {
			out = append(out, l...)
		}
	}
	return out, nil
}

// Pins returns the -c flags (each flag and each name=value its own element)
// that set archiving, the restore command and the connection limits on the
// command line, where no configuration file the database server can write
// moves them: archive_mode, archive_command, restore_command, max_connections
// (the default merged with gucs), superuser_reserved_connections and
// reserved_connections, in that order, then the language of the server's
// messages, lc_messages=C: a refused login then reads the same whatever the
// image or a configuration file sets.
//
// gucs is checked as Overrides checks it. The bounds relative to the
// container's memory are not known here: OverridesPinned checks them.
func Pins(gucs map[string]string) ([]string, error) {
	if _, err := Overrides(gucs, maxMemMB); err != nil {
		return nil, err
	}
	mc, ok := gucs["max_connections"]
	if !ok {
		mc = defaultValue("max_connections")
	}
	return []string{
		"-c", "archive_mode=on",
		"-c", "archive_command=" + ArchiveCommand,
		"-c", "restore_command=" + RestoreCommand,
		"-c", "max_connections=" + mc,
		"-c", "superuser_reserved_connections=" + defaultValue("superuser_reserved_connections"),
		"-c", "reserved_connections=" + defaultValue("reserved_connections"),
		"-c", "lc_messages=C",
	}, nil
}

func defaultValue(name string) string {
	for _, d := range defaults {
		if d[0] == name {
			return d[1]
		}
	}
	panic("pgconf: no default for " + name)
}

// PinnedNames returns the settings a cluster of the given layout takes from
// the command line: layout 1 the two preload lists and the two of
// ExtensionPins, layout 2 also the seven names of Pins. Any other layout has
// none (nil).
func PinnedNames(layout int) []string {
	l1 := []string{"session_preload_libraries", "shared_preload_libraries", "pgtle.enable_clientauth", "pgtle.enable_password_check"}
	switch layout {
	case 1:
		return l1
	case 2:
		return append(l1, "archive_mode", "archive_command", "restore_command", "max_connections",
			"superuser_reserved_connections", "reserved_connections", "lc_messages")
	}
	return nil
}

// RecoveryTarget is where a restore stops: at Time, at the position LSN
// ("hex/hex"), with Immediate at the restored set's consistent point (the
// end of its own WAL), or — none set — at the end of the archive. Timeline is
// "latest" or a decimal timeline id for the end of the archive (the end of
// that timeline's archive), "current" or a decimal timeline id otherwise.
// Hold, with a position only, shuts the server down once replay reaches the
// target instead of promoting it. Where its data directory stops is not the
// target: the shutdown restartpoint may lie before it and the minimum
// recovery location after it; the caller reads the control data.
type RecoveryTarget struct {
	Time      time.Time
	LSN       string
	Immediate bool
	Timeline  string
	Hold      bool
}

// RecoveryPins returns the -c flags of a recovery start. The order is
// load-bearing: the server applies command-line settings in order and refuses
// to start when any recovery target setting, an empty one too, follows one
// that is set ("multiple recovery targets specified"). So every target the
// restore does not use comes first, emptied (a configuration file may have set
// it); then the settings that make recovery promote at the target without
// delay or extra commands; the chosen target, if any, last.
func RecoveryPins(t RecoveryTarget) ([]string, error) {
	hasTime, hasLSN := !t.Time.IsZero(), t.LSN != ""
	bad := func(why string) ([]string, error) {
		// Quoted and cut: the fields are operator input and the text reaches logs.
		return nil, fmt.Errorf("%w: recovery target (time %v, position %.40q, timeline %.40q): %s",
			ErrGUCValue, t.Time.UTC(), t.LSN, t.Timeline, why)
	}
	switch {
	case hasTime && hasLSN:
		return bad("a time and a position")
	case t.Immediate && (hasTime || hasLSN):
		return bad("the set's consistent point and a time or position")
	case hasTime && (t.Time.UTC().Year() < 1 || t.Time.UTC().Year() > 9999):
		return bad("want a year 1 to 9999")
	case !hasTime && !hasLSN && !t.Immediate && t.Timeline != "latest" && !timelineID(t.Timeline):
		return bad("no target needs timeline latest or a decimal id 1–4294967295")
	case (hasTime || hasLSN || t.Immediate) && t.Timeline != "current" && !timelineID(t.Timeline):
		return bad("want timeline current or a decimal id 1–4294967295")
	case hasLSN && !lsn(t.LSN):
		return bad("want a position hex/hex, at most 8 digits each")
	case t.Hold && !hasLSN:
		return bad("a hold needs a position")
	}
	action := "promote"
	if t.Hold {
		action = "shutdown"
	}
	out := []string{"-c", "recovery_target_name=", "-c", "recovery_target_xid="}
	if !t.Immediate {
		out = append([]string{"-c", "recovery_target="}, out...)
	}
	if !hasTime {
		out = append(out, "-c", "recovery_target_time=")
	}
	if !hasLSN {
		out = append(out, "-c", "recovery_target_lsn=")
	}
	out = append(out,
		"-c", "recovery_target_inclusive=on",
		"-c", "recovery_target_action="+action,
		"-c", "recovery_target_timeline="+t.Timeline,
		"-c", "recovery_min_apply_delay=0",
		"-c", "recovery_end_command=",
		"-c", "archive_cleanup_command=")
	switch {
	case hasTime:
		out = append(out, "-c", "recovery_target_time="+t.Time.UTC().Format("2006-01-02 15:04:05.999999+00"))
	case hasLSN:
		out = append(out, "-c", "recovery_target_lsn="+t.LSN)
	case t.Immediate:
		out = append(out, "-c", "recovery_target=immediate")
	}
	return out, nil
}

// timelineID: decimal digits (ParseUint takes no sign) without a leading
// zero (the server reads "0…" as octal or hex), 1 to 2^32-1.
func timelineID(s string) bool {
	if s == "" || s[0] == '0' {
		return false
	}
	_, err := strconv.ParseUint(s, 10, 32)
	return err == nil
}

// lsn: 1–8 hexadecimal digits, a slash, 1–8 hexadecimal digits; not 0/0,
// which is no position.
func lsn(s string) bool {
	hi, lo, _ := strings.Cut(s, "/")
	isHex := func(h string) bool {
		return h != "" && len(h) <= 8 && strings.Trim(h, "0123456789abcdefABCDEF") == ""
	}
	return isHex(hi) && isHex(lo) && strings.Trim(hi+lo, "0") != ""
}

// ExtensionPins returns the -c flags that switch off, in every start of a
// project's cluster, the login check and the password check an extension the
// image preloads can register: a login check runs at every login, the
// platform's included; a password check runs inside each password statement
// and is handed its text. Only the command line sets them.
func ExtensionPins() []string {
	return []string{"-c", "pgtle.enable_clientauth=off", "-c", "pgtle.enable_password_check=off"}
}

// RecoveryExtensionPins returns the -c flags that switch off, for a project's
// recovery start, the scheduled jobs of a restored database (they would start
// at promotion, beside the platform's session); the start carries
// ExtensionPins too. Only the command line can set it there. The project's
// recovery start puts these before RecoveryPins, so that the chosen target
// stays last.
func RecoveryExtensionPins() []string {
	return []string{"-c", "cron.launch_active_jobs=off"}
}
