package nodecfg

import (
	"strings"
	"testing"
)

// d is a digest of 64 copies of one hex digit.
func upD(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func upRow(key, tag, digest string) string {
	return `"` + key + `": {"tag": "` + tag + `", "digest": "` + digest + `"}`
}

func upLock(rows ...string) []byte { return []byte("{" + strings.Join(rows, ",\n") + "}") }

// The lock of a build that moved every one of the three keys, keeping the
// previous images as history rows.
var movedLock = upLock(
	upRow("postgres", "supabase/postgres:17.6.2", upD("1")),
	upRow("postgres@17.6.1", "supabase/postgres:17.6.1", upD("a")),
	upRow("postgrest", "postgrest/postgrest:v16.6", upD("2")),
	upRow("postgrest@16.5", "postgrest/postgrest:v16.5", upD("b")),
	upRow("control_plane", "postgres:17-alpine", upD("3")),
	upRow("control_plane@17", "postgres:17-alpine", upD("c")),
)

func upOld() Images {
	return Images{Postgres: "supabase/postgres@" + upD("a"), PostgREST: "postgrest/postgrest@" + upD("b"),
		ControlPlane: "postgres@" + upD("c"), Gateway: GatewayImage, Worker: WorkerImage}
}

func TestUpgradeImages_MovesEveryKeyToTheLock(t *testing.T) {
	next, ch, err := upgradeImages(movedLock, upOld())
	if err != nil {
		t.Fatal(err)
	}
	want := Images{Postgres: "supabase/postgres@" + upD("1"), PostgREST: "postgrest/postgrest@" + upD("2"),
		ControlPlane: "postgres@" + upD("3"), Gateway: GatewayImage, Worker: WorkerImage}
	if next != want || len(ch) != 3 {
		t.Fatalf("next %+v, changes %+v", next, ch)
	}
	if ch[0] != (ImageChange{Key: "postgres", From: upOld().Postgres, To: want.Postgres, FromVersion: "17.6.1", ToVersion: "17.6.2"}) {
		t.Errorf("change %+v", ch[0])
	}
	// Rerun on the result: nothing to change.
	again, ch, err := upgradeImages(movedLock, next)
	if err != nil || len(ch) != 0 || again != next {
		t.Fatalf("rerun: %+v %+v %v", again, ch, err)
	}
}

func TestUpgradeImages_Refusals(t *testing.T) {
	// Control: the same node file against the lock that names it is no change.
	if _, ch, err := upgradeImages(upLock(upRow("postgres", "supabase/postgres:17.6.1", upD("a")),
		upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")), upRow("control_plane", "postgres:17-alpine", upD("c"))), upOld()); err != nil || len(ch) != 0 {
		t.Fatalf("control: %v %v", ch, err)
	}
	for name, c := range map[string]struct {
		lock []byte
		want string
	}{
		"postgres major": {upLock(upRow("postgres", "supabase/postgres:18.1.0", upD("1")), upRow("postgres@17.6.1", "supabase/postgres:17.6.1", upD("a")),
			upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")), upRow("control_plane", "postgres:17-alpine", upD("c"))), "major version"},
		"control-plane major": {upLock(upRow("postgres", "supabase/postgres:17.6.1", upD("a")), upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")),
			upRow("control_plane", "postgres:18-alpine", upD("3")), upRow("control_plane@17", "postgres:17-alpine", upD("c"))), "major version"},
		"postgres downgrade": {upLock(upRow("postgres", "supabase/postgres:17.6.0", upD("1")), upRow("postgres@17.6.1", "supabase/postgres:17.6.1", upD("a")),
			upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")), upRow("control_plane", "postgres:17-alpine", upD("c"))), "older"},
		"postgrest downgrade": {upLock(upRow("postgres", "supabase/postgres:17.6.1", upD("a")), upRow("postgrest", "postgrest/postgrest:v16.4", upD("2")),
			upRow("postgrest@16.5", "postgrest/postgrest:v16.5", upD("b")), upRow("control_plane", "postgres:17-alpine", upD("c"))), "older"},
		// The node's image is named nowhere in this lock: a newer build's, or
		// an older one whose row was pruned. Both are said, with what to do.
		"unknown current": {upLock(upRow("postgres", "supabase/postgres:17.6.2", upD("1")),
			upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")), upRow("control_plane", "postgres:17-alpine", upD("c"))), "not named"},
		// Only the key's own rows name its image: another key's history row
		// naming the same reference does not count.
		"another key's row": {upLock(upRow("postgres", "supabase/postgres:17.6.2", upD("1")), upRow("postgrest@17.6.0", "supabase/postgres:17.6.0", upD("a")),
			upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")), upRow("control_plane", "postgres:17-alpine", upD("c"))), "not named"},
		// Two rows of the key name the node's image with different versions.
		"ambiguous version": {upLock(upRow("postgres", "supabase/postgres:17.6.2", upD("1")), upRow("postgres@17.6.0", "supabase/postgres:17.6.0", upD("a")),
			upRow("postgres@17.6.1", "supabase/postgres:17.6.1", upD("a")),
			upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")), upRow("control_plane", "postgres:17-alpine", upD("c"))), "two versions"},
	} {
		next, ch, err := upgradeImages(c.lock, upOld())
		if err == nil || !strings.Contains(err.Error(), c.want) || ch != nil || next != (Images{}) {
			t.Errorf("%s: %+v %+v %v; want a refusal naming %q", name, next, ch, err, c.want)
		}
	}
}

// The build's own lock moves nothing on a node file it wrote.
func TestUpgradeImages_EmbeddedLockKeepsItsOwnImages(t *testing.T) {
	im, err := LockedImages()
	if err != nil {
		t.Fatal(err)
	}
	if next, ch, err := UpgradeImages(im); err != nil || len(ch) != 0 || next != im {
		t.Fatalf("%+v %+v %v", next, ch, err)
	}
}

// The refusal of an image the lock does not name states both cases and what
// to do in each, naming the oldest release this build upgrades from.
func TestUpgradeImages_UnnamedImageStatesBothCases(t *testing.T) {
	_, _, err := upgradeImages(upLock(upRow("postgres", "supabase/postgres:17.6.2", upD("1")),
		upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")), upRow("control_plane", "postgres:17-alpine", upD("c"))), upOld())
	for _, s := range []string{"older than " + UpgradeFrom, "a release between", "newer build", "is not supported"} {
		if err == nil || !strings.Contains(err.Error(), s) {
			t.Errorf("refusal lacks %q: %v", s, err)
		}
	}
}

// lockKeeps: every image an earlier release's lock named for the three keys
// is named by the new lock, as its row or as a history row of the same key.
func TestLockKeeps(t *testing.T) {
	prev := upLock(upRow("postgres", "supabase/postgres:17.6.1", upD("a")), upRow("postgres@17.6.0", "supabase/postgres:17.6.0", upD("9")),
		upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")), upRow("control_plane", "postgres:17-alpine", upD("c")), upRow("node", "docker:29-dind", upD("8")))
	kept := upLock(upRow("postgres", "supabase/postgres:17.6.2", upD("1")), upRow("postgres@17.6.1", "supabase/postgres:17.6.1", upD("a")),
		upRow("postgres@17.6.0", "supabase/postgres:17.6.0", upD("9")),
		upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")), upRow("control_plane", "postgres:17-alpine", upD("c")))
	if missing, err := lockKeeps(prev, kept); err != nil || len(missing) != 0 {
		t.Fatalf("control: %v %v", missing, err)
	}
	for name, cur := range map[string][]byte{
		"replaced row dropped": upLock(upRow("postgres", "supabase/postgres:17.6.2", upD("1")), upRow("postgres@17.6.0", "supabase/postgres:17.6.0", upD("9")),
			upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")), upRow("control_plane", "postgres:17-alpine", upD("c"))),
		"history row pruned": upLock(upRow("postgres", "supabase/postgres:17.6.2", upD("1")), upRow("postgres@17.6.1", "supabase/postgres:17.6.1", upD("a")),
			upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")), upRow("control_plane", "postgres:17-alpine", upD("c"))),
		"kept under another key": upLock(upRow("postgres", "supabase/postgres:17.6.2", upD("1")), upRow("postgres@17.6.0", "supabase/postgres:17.6.0", upD("9")),
			upRow("postgrest@17.6.1", "supabase/postgres:17.6.1", upD("a")),
			upRow("postgrest", "postgrest/postgrest:v16.5", upD("b")), upRow("control_plane", "postgres:17-alpine", upD("c"))),
	} {
		if missing, err := lockKeeps(prev, cur); err != nil || len(missing) != 1 || !strings.HasPrefix(missing[0], "postgres: ") {
			t.Errorf("%s: %v %v", name, missing, err)
		}
	}
}

// recoverableCP: the lock's control-plane image, or a history row of it of
// the same major.
func TestRecoverableCP(t *testing.T) {
	l := upLock(upRow("control_plane", "postgres:17.7-alpine", upD("3")), upRow("control_plane@17.6", "postgres:17.6-alpine", upD("c")),
		upRow("control_plane@16", "postgres:16-alpine", upD("6")), upRow("postgres@17.6", "postgres:17.6-alpine", upD("7")))
	for img, want := range map[string]bool{
		"postgres@" + upD("3"): true,  // the lock's own
		"postgres@" + upD("c"): true,  // an older one of the same major
		"postgres@" + upD("6"): false, // another major
		"postgres@" + upD("7"): false, // another key's row
		"postgres@" + upD("0"): false, // named nowhere
	} {
		if got := recoverableCP(l, img); got != want {
			t.Errorf("%s: %v, want %v", img, got, want)
		}
	}
}
