package nodecfg

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestLock_KeepsEveryImageOfAnUpgradableRelease checks the history-row rule
// against the repository's releases: every image the lock of a release at or
// after UpgradeFrom named for postgres, postgrest or control_plane is still
// named by this lock. A release may drop such a row only by raising
// UpgradeFrom past every release that named it. Outside a git checkout with
// its tags it skips, except in CI, where the tags are fetched and a skip
// would hide a stranded node.
func TestLock_KeepsEveryImageOfAnUpgradableRelease(t *testing.T) {
	ci := os.Getenv("GITHUB_ACTIONS") == "true"
	git := func(args ...string) ([]byte, error) {
		c := exec.Command("git", args...)
		c.Dir = "../.."
		return c.Output()
	}
	// Only this repository's own tags: a source tree unpacked inside another
	// repository would otherwise read that one's.
	top, terr := git("rev-parse", "--show-toplevel")
	here, _ := filepath.Abs("../..")
	if terr != nil || filepath.Clean(strings.TrimSpace(string(top))) != filepath.Clean(here) {
		if ci {
			t.Fatalf("not this repository's git checkout (%s): %v", strings.TrimSpace(string(top)), terr)
		}
		t.Skip("not a git checkout of this repository")
	}
	out, err := git("tag", "--list", "v*")
	tags := strings.Fields(string(out))
	if err != nil || len(tags) == 0 {
		if ci {
			t.Fatalf("no release tags in the checkout (fetch-depth 0 is needed): %v", err)
		}
		t.Skip("not a git checkout with release tags")
	}
	found := false
	for _, tag := range tags {
		found = found || tag == UpgradeFrom
		if compareVersions(releaseVersion(tag), releaseVersion(UpgradeFrom)) < 0 {
			continue
		}
		prev, err := git("show", tag+":internal/nodecfg/images.lock")
		if err != nil {
			t.Errorf("release %s has no images.lock: %v", tag, err)
			continue
		}
		missing, err := lockKeeps(prev, imagesLock)
		if err != nil {
			t.Errorf("release %s: %v", tag, err)
		}
		for _, m := range missing {
			t.Errorf("release %s named %s, which this lock no longer names: keep it as a <key>@<version> row, or raise UpgradeFrom past %s", tag, m, tag)
		}
		moves, err := lockMajorMoves(prev, imagesLock)
		if err != nil {
			t.Errorf("release %s: %v", tag, err)
		}
		for _, m := range moves {
			t.Errorf("release %s: a major version change of %s strands its nodes (images upgrade refuses it, and no set of theirs is recoverable): raise UpgradeFrom past %s", tag, m, tag)
		}
	}
	if !found {
		t.Errorf("UpgradeFrom %s is not a release tag", UpgradeFrom)
	}
}

// A history row above its key's version, and a major change of postgres or
// the control plane against an earlier release, are lock errors.
func TestLock_HistoryNotAboveItsKeyAndNoMajorMove(t *testing.T) {
	if above, err := historyAbove(imagesLock); err != nil || len(above) != 0 {
		t.Fatalf("this lock: %v %v", above, err)
	}
	bad := upLock(upRow("postgres", "supabase/postgres:17.6.1", upD("a")),
		upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")), upRow("postgrest@16.6", "postgrest/postgrest:v16.6", upD("2")),
		upRow("control_plane", "postgres:17.5-alpine", upD("c")), upRow("control_plane@17.7", "postgres:17.7-alpine", upD("3")))
	if above, err := historyAbove(bad); err != nil || len(above) != 2 {
		t.Fatalf("rows above their key: %v %v", above, err)
	}
	if moves, err := lockMajorMoves(imagesLock, imagesLock); err != nil || len(moves) != 0 {
		t.Fatalf("same lock: %v %v", moves, err)
	}
	if moves, err := lockMajorMoves(movedLock, upLock(upRow("postgres", "supabase/postgres:18.1.0", upD("1")),
		upRow("postgrest", "postgrest/postgrest:v16.6", upD("2")), upRow("control_plane", "postgres:18-alpine", upD("3")))); err != nil || len(moves) != 2 {
		t.Fatalf("major moves: %v %v", moves, err)
	}
}
