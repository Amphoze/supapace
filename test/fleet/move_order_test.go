//go:build fleet

package fleet_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The order of a move's commit, seen on the nodes and in the ledger: the
// target's import is ready before the source releases, the source's record
// is "moved" before its release is in the ledger, the release is in the
// ledger before the target promotes, and a node reads the ledger before it
// serves. Each case stops a move where it needs it with what a node or the
// ledger's store offers: a daemon stopped at a step, a coordinator killed,
// the ledger's store refusing writes or unreachable, a node's own store put
// back to an earlier copy.

// mvMC runs the admin client of the ledger's store (alias "l").
func mvMC(t *testing.T, l lab, args ...string) {
	t.Helper()
	if os.Getenv("FLEET_S3") != "second" {
		t.Skip("needs the admin client of the ledger store's second implementation (FLEET_S3=second)")
	}
	admin, _ := os.ReadFile(filepath.Join(l.dir, "admin.keys"))
	img, _ := os.ReadFile(filepath.Join(l.dir, "client-image"))
	a := strings.Fields(string(admin))
	argv := append([]string{"run", "--rm", "--label", "supapace.test=1", "--network", ledgerC + "-net",
		"-e", "MC_HOST_l=https://" + a[0] + ":" + a[1] + "@" + l.addr, "--entrypoint", "mc", strings.TrimSpace(string(img)), "--insecure", "--quiet"}, args...)
	if code, out, errOut := run(t, nil, "docker", argv...); code != 0 {
		t.Fatalf("mc %v: %d %s %s", args, code, out, errOut)
	}
}

// mvLedgerReadOnly takes the right to write from the credential the
// coordinator publishes with: it still reads the ledger. The function
// answered gives the right back; it is also run at the test's end.
func mvLedgerReadOnly(t *testing.T, l lab) (writable func()) {
	t.Helper()
	k, _ := os.ReadFile(filepath.Join(l.dir, "ledger-write.keys"))
	user := strings.Fields(string(k))[0]
	mvMC(t, l, "admin", "policy", "attach", "l", "ledger-read", "--user", user)
	mvMC(t, l, "admin", "policy", "detach", "l", "ledger-write", "--user", user)
	done := false
	writable = func() {
		t.Helper()
		if done {
			return
		}
		done = true
		mvMC(t, l, "admin", "policy", "attach", "l", "ledger-write", "--user", user)
		mvMC(t, l, "admin", "policy", "detach", "l", "ledger-read", "--user", user)
	}
	t.Cleanup(writable)
	return writable
}

// mvRemoveObject removes the oldest version at key — the one the key reads
// as — as the bucket's administrator can.
func mvRemoveObject(t *testing.T, l lab, key string) {
	t.Helper()
	page, _, _, err := l.ledger(t).ListVersions(context.Background(), key, "", "")
	if err != nil {
		t.Fatalf("versions of %s: %v", key, err)
	}
	id := ""
	for _, o := range page { // newest first
		if o.Key == key && !o.DeleteMarker {
			id = o.VersionID
		}
	}
	if id == "" {
		t.Fatalf("%s has no version", key)
	}
	mvMC(t, l, "rm", "--version-id", id, "l/sp-ledger/"+key)
}

// mvToCommit runs a move of the project from node from to node to while the
// coordinator may not write the ledger. The move stops where the source has
// committed its release and nothing has published it: the source shows the
// project moved, the target holds a ready import, the ledger holds no
// release. It answers the release as the source hands it over.
func mvToCommit(t *testing.T, l lab, p mvProject, from, to string) []byte {
	t.Helper()
	mvPlanPasses(t, l, p.ref, to)
	writable := mvLedgerReadOnly(t, l)
	code, _, errOut := mvMove(t, l, "start", p.ref, to)
	writable()
	if s := mvState(t, from, p.ref); code == 0 || s != "moved" {
		t.Fatalf("a move with the ledger refusing writes: exit %d, %s shows %q: %s", code, from, s, errOut)
	}
	// The keys list in epoch order: the newest is the source's claim still.
	if keys := mvObjects(t, l, p.ref); !strings.HasSuffix(keys[len(keys)-1], ".claim") {
		t.Fatalf("the ledger holds %v after a move whose publication was refused", keys)
	}
	status, body := mvRPC(t, from, "POST", "/v1/projects/"+p.ref+"/move/release", map[string]string{"target": to})
	var rel struct{ Body []byte }
	if status != 200 || json.Unmarshal(body, &rel) != nil || len(rel.Body) == 0 {
		t.Fatalf("%s: the committed release: %d %s", from, status, body)
	}
	return rel.Body
}

// mvPlanPasses waits until `fleet move plan` passes for the project towards
// to: a source whose daemon has just started adopts the project at its next
// round, and a project's first backup set may still be replicating.
func mvPlanPasses(t *testing.T, l lab, ref, to string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Minute); ; time.Sleep(5 * time.Second) {
		code, _, errOut := mvMove(t, l, "plan", ref, to)
		if code == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("plan of %s to %s does not pass within 5 minutes: %s", ref, to, errOut)
		}
	}
}

// mvStoreCopy keeps a copy of node's own store under name, taken with the
// daemon and the store stopped; both run again when it returns.
func mvStoreCopy(t *testing.T, node, name string) {
	t.Helper()
	mvStoreSwap(t, node, "rm -rf /root/mv-store-"+name+" && cp -a /var/lib/supapace/projects/cp/data /root/mv-store-"+name)
	t.Cleanup(func() { nodeExec(t, node, "rm", "-rf", "/root/mv-store-"+name) })
}

// mvStoreBack puts the copy name in place of node's own store, and starts
// the daemon on it.
func mvStoreBack(t *testing.T, node, name string) {
	t.Helper()
	mvStoreSwap(t, node, "rm -rf /var/lib/supapace/projects/cp/data && cp -a /root/mv-store-"+name+" /var/lib/supapace/projects/cp/data")
}

func mvStoreSwap(t *testing.T, node, sh string) {
	t.Helper()
	start := mvStop(t, node)
	if code, out, errOut := nodeExec(t, node, "sh", "-c", "docker stop -t 60 sp-cp-db >/dev/null && "+sh+" && docker start sp-cp-db >/dev/null"); code != 0 {
		t.Fatalf("%s: its store: %s %s", node, out, errOut)
	}
	start()
}

// mvRead is how node reads each of the ledger's keys now: valid, absent,
// invalid or unknown.
func mvRead(t *testing.T, node string, keys ...string) map[string]string {
	t.Helper()
	status, body := mvRPC(t, node, "POST", "/v1/fleet/published", map[string]any{"keys": keys})
	var a struct {
		Read []struct{ Key, State, Reason string }
	}
	if status != 200 || json.Unmarshal(body, &a) != nil {
		t.Fatalf("%s: reading the ledger: %d %s", node, status, body)
	}
	got := map[string]string{}
	for _, r := range a.Read {
		got[r.Key] = r.State
	}
	return got
}

// mvRecheckEveryMinute has node's daemon read the ledger for every project it
// serves each minute, not each hour, until the test's end.
func mvRecheckEveryMinute(t *testing.T, node string) {
	t.Helper()
	set := func(sed string) {
		start := mvStop(t, node)
		if code, _, errOut := nodeExec(t, node, "sed", "-i", sed, "/etc/supapace/node.json"); code != 0 {
			t.Fatalf("%s: node.json: %s", node, errOut)
		}
		start()
	}
	set(`s/^{$/{\n  "fleet_recheck": "1m",/`)
	if code, _, _ := nodeExec(t, node, "grep", "-q", `"fleet_recheck": "1m"`, "/etc/supapace/node.json"); code != 0 {
		t.Fatalf("%s: fleet_recheck was not set", node)
	}
	t.Cleanup(func() { set(`/"fleet_recheck"/d`) })
}

// mvSegmentStart is the first position of the WAL segment that holds lsn
// (0/7000028: 0/7000000).
func mvSegmentStart(lsn string) string {
	hi, lo, _ := strings.Cut(lsn, "/")
	if len(lo) <= 6 {
		return hi + "/0"
	}
	return hi + "/" + lo[:len(lo)-6] + "000000"
}

// The target's import ends ready, its server stopped at the position the
// source signed, while the source is parked and the ledger holds no release.
// The move is then given up: the source serves again with every row and the
// target keeps nothing of the import.
func TestFleet2x_ImportIsReadyBeforeAnyRelease(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-ready")
	mvAdd(t, a, p, "one")
	imp := mvHalf(t, l, p, b)
	out, _ := mvLastOp(t, a, p.ref, "move-out")
	var o struct{ LSN string }
	var i struct {
		Ready bool
		LSN   string
		Min   string `json:"min_recovery_lsn"`
	}
	json.Unmarshal(out.Result, &o)
	json.Unmarshal(imp.Result, &i)
	if !i.Ready || o.LSN == "" || i.LSN != o.LSN || i.Min != mvSegmentStart(o.LSN) {
		t.Errorf("the import: %s; the source signed %q", imp.Result, o.LSN)
	}
	if keys := strings.Join(mvObjects(t, l, p.ref), " "); keys != "1.claim" {
		t.Errorf("the ledger holds %q with the import ready", keys)
	}
	if s := mvState(t, b, p.ref); s != "importing" {
		t.Errorf("%s shows %q", b, s)
	}
	mvRefuses(t, a, p)
	mvRefuses(t, b, p, 404, 503)

	code, r, errOut := mvMove(t, l, "abort", p.ref, b)
	if code != 0 || r.Node != a || r.State != "active" || r.TargetWiped == nil || !*r.TargetWiped {
		t.Fatalf("abort: %d %+v %s", code, r, errOut)
	}
	mvServes(t, a, p, "one")
	mvWaitOp(t, b, p.ref, "import-wipe", 2*time.Minute, "done")
	mvRefuses(t, b, p, 404, 503)
	if s := mvState(t, b, p.ref); s == "importing" || s == "active" {
		t.Errorf("%s shows %q after the abort", b, s)
	}
}

// The release is in the ledger before the target promotes: with the target's
// daemon stopped at the first step of its promotion, the ledger holds the
// source's release and no claim of the target, the source shows the project
// moved, and neither node serves it. Started again, the target promotes and
// `fleet move resume` ends with it serving every row.
func TestFleet2x_ReleaseIsPublishedBeforeTheTargetPromotes(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-held")
	mvAdd(t, a, p, "one")
	startB := mvStopAt(t, b, "import-promote:P1")
	if code, _, errOut := mvMove(t, l, "start", p.ref, b); code == 0 {
		t.Fatalf("the move passed with %s stopped before its promotion", b)
	} else {
		t.Logf("the move stopped: %s", strings.TrimSpace(errOut))
	}
	mvDown(t, b, 30*time.Second)
	if keys := strings.Join(mvObjects(t, l, p.ref), " "); keys != "1.claim 1.release" {
		t.Errorf("the ledger holds %q with the promotion not begun", keys)
	}
	if s := mvState(t, a, p.ref); s != "moved" {
		t.Errorf("%s shows %q", a, s)
	}
	mvRefuses(t, a, p)
	mvRefuses(t, b, p, 404, 503)
	startB()
	mvMoved(t, l, "resume", p.ref, b, 2)
	if keys := strings.Join(mvObjects(t, l, p.ref), " "); keys != "1.claim 1.release 2.claim" {
		t.Errorf("the ledger holds %q", keys)
	}
	mvOnly(t, b, p, "one")
}

// The source's record of the project is "moved" before its release is in the
// ledger: with the coordinator unable to write the ledger, the move stops
// with the source showing moved and refusing the host, the target holding a
// ready import it does not serve, and both nodes reading the release's key as
// absent. Control: once the coordinator may write, `fleet move resume`
// publishes that release, both nodes read it as valid, and the target serves.
func TestFleet2x_SourceIsMovedBeforeItsReleaseIsPublished(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-commit")
	mvAdd(t, a, p, "one")
	rel := mvToCommit(t, l, p, a, b)
	key := "owners/" + p.ref + "/1.release"
	for _, n := range nodes {
		if got := mvRead(t, n, key)[key]; got != "absent" {
			t.Errorf("%s reads %s as %q before its publication", n, key, got)
		}
	}
	mvRefuses(t, a, p)
	mvRefuses(t, b, p, 404, 503)
	mvMoved(t, l, "resume", p.ref, b, 2)
	for _, n := range nodes {
		if got := mvRead(t, n, key)[key]; got != "valid" {
			t.Errorf("%s reads %s as %q after its publication", n, key, got)
		}
	}
	var got bytes.Buffer
	if _, err := l.ledger(t).Get(context.Background(), key, "", &got, 1<<20); err != nil || !bytes.Equal(got.Bytes(), rel) {
		t.Errorf("the ledger's release is not the one the source committed (%v)", err)
	}
	mvOnly(t, b, p, "one")
}

// After a move and a restart of the source's daemon, the source answers 503
// for the project's host and 404 for a host no project of it ever had; so it
// does after the move is confirmed. Control: the target answers 200.
func TestFleet2x_SourceRefusesTheMovedHostAfterARestart(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-route")
	mvAdd(t, a, p, "one")
	mvMoved(t, l, "start", p.ref, b, 2)
	check := func(when string) {
		t.Helper()
		if code, body := mvGet(t, a, p.ref, p.anon); code != 503 {
			t.Errorf("%s: %s answers %d %q for the moved host, want 503", when, a, code, body)
		}
		if code, body := mvGet(t, a, "zzzzzzzzzzzzzzzzzzzz", p.anon); code != 404 {
			t.Errorf("%s: %s answers %d %q for an unknown host, want 404", when, a, code, body)
		}
	}
	check("after the move")
	mvStop(t, a)()
	check("after a restart")
	if code, r, errOut := mvMove(t, l, "confirm", p.ref, b); code != 0 || r.Cleaned != a {
		t.Fatalf("confirm: %d %+v %s", code, r, errOut)
	}
	mvStop(t, a)()
	check("after the confirmation and a restart")
	mvOnly(t, b, p, "one")
}

// The target keeps files for an import only while the import is in flight:
// they are there while it is ready (control), and gone after an abort, after
// a give-back and after the promotion.
func TestFleet2x_ImportFilesGoWhenTheImportEnds(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-files")
	mvAdd(t, a, p, "one")
	gone := func(after string) {
		t.Helper()
		if f := mvImportFiles(t, b); f != "" {
			t.Errorf("%s keeps import files after %s: %s", b, after, f)
		}
	}
	mvHalf(t, l, p, b)
	if mvImportFiles(t, b) == "" {
		t.Fatalf("control: %s keeps no file for a ready import", b)
	}
	if code, _, errOut := mvMove(t, l, "abort", p.ref, b); code != 0 {
		t.Fatalf("abort: %s", errOut)
	}
	mvWaitOp(t, b, p.ref, "import-wipe", 2*time.Minute, "done")
	gone("an abort")

	// A give-back with the target's promotion under way.
	startB := mvStopAt(t, b, "import-promote:P1")
	if code, _, _ := mvMove(t, l, "start", p.ref, b); code == 0 {
		t.Fatalf("the move passed with %s stopped before its promotion", b)
	}
	mvDown(t, b, 30*time.Second)
	if mvImportFiles(t, b) == "" {
		t.Fatalf("control: %s keeps no file for an import whose promotion has begun", b)
	}
	startB()
	if code, r, errOut := mvMove(t, l, "give-back", p.ref, b); code != 0 || r.Epoch != 3 {
		t.Fatalf("give-back: %d %+v %s", code, r, errOut)
	}
	mvWaitOp(t, b, p.ref, "import-wipe", 2*time.Minute, "done")
	gone("a give-back")
	mvServes(t, a, p, "one")

	mvMoved(t, l, "start", p.ref, b, 4)
	gone("the promotion")
	mvOnly(t, b, p, "one")
}

// A release of the same project and epoch that names another attempt's record
// and position does not promote an import. The source commits a release for a
// first attempt that is never published; its store is put back to before
// that attempt and it serves again; a second attempt, with one more row,
// comes to its own committed release. With the first attempt's release as the
// ledger's object, the target refuses to promote and the coordinator's resume
// stops; neither node serves. Control: with that object removed by the
// bucket's administrator, resume publishes the second attempt's release, and
// the target promotes and serves every row.
func TestFleet2x_PromotionRefusesAReleaseOfAnotherAttempt(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-twice")
	mvAdd(t, a, p, "one")
	mvStoreCopy(t, a, "before")
	first := mvToCommit(t, l, p, a, b)
	mvStoreBack(t, a, "before")
	waitState(t, a, p.ref, "active", 3*time.Minute)
	mvServes(t, a, p, "one")
	mvAdd(t, a, p, "two")
	second := mvToCommit(t, l, p, a, b)
	if bytes.Equal(first, second) {
		t.Fatal("the two attempts' releases are the same bytes")
	}
	key := "owners/" + p.ref + "/1.release"
	l.putObject(t, key, first)

	status, body := mvRPC(t, b, "POST", "/v1/fleet/import/"+p.ref+"/promote", map[string]string{"authority": "release"})
	if status/100 == 2 {
		// The promotion is an operation: its first step judges the release.
		op := mvWaitOp(t, b, p.ref, "import-promote", 3*time.Minute, "failed", "done")
		t.Logf("the promotion on %s: %s at step %q: %s", b, op.State, op.Step, op.LastError)
		if op.State != "failed" || !strings.Contains(op.LastError, "release_mismatch") {
			t.Errorf("the promotion on the other attempt's release ended %s: %s", op.State, op.LastError)
		}
	} else if !strings.Contains(string(body), "release_mismatch") {
		t.Errorf("the promotion on the other attempt's release: %d %s", status, body)
	}
	if code, _, errOut := mvMove(t, l, "resume", p.ref, b); code == 0 {
		t.Errorf("resume passed on the other attempt's release")
	} else {
		t.Logf("resume: %s", strings.TrimSpace(errOut))
	}
	mvRefuses(t, a, p)
	mvRefuses(t, b, p, 404, 503)

	mvRemoveObject(t, l, key)
	mvMoved(t, l, "resume", p.ref, b, 2)
	mvOnly(t, b, p, "one,two")
}

// mvFenced waits until node shows the project fenced and its fence has run,
// and then wants the host refused and no server of the project running.
func mvFenced(t *testing.T, node string, p mvProject) {
	t.Helper()
	waitState(t, node, p.ref, "fenced", 3*time.Minute)
	mvWaitOp(t, node, p.ref, "fence", 2*time.Minute, "done")
	mvRefuses(t, node, p)
}

// A source whose store is put back to a copy from before the move, and whose
// daemon is started on it, while the target holds a ready import it has not
// promoted. Control: while the release the source committed is in no ledger,
// the source serves the project again. With that release in the ledger, the
// same store and another start end with the project fenced: the host refused,
// its server stopped. The move then goes on to the target serving every row.
func TestFleet2x_SourceWithItsStoreSetBackServesOnlyWithoutARelease(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-setback")
	mvAdd(t, a, p, "one")
	mvStoreCopy(t, a, "before")
	rel := mvToCommit(t, l, p, a, b)
	mvStoreCopy(t, a, "after")

	mvStoreBack(t, a, "before")
	waitState(t, a, p.ref, "active", 3*time.Minute)
	mvServes(t, a, p, "one")

	l.putObject(t, "owners/"+p.ref+"/1.release", rel)
	mvStop(t, a)()
	mvFenced(t, a, p)
	mvRefuses(t, b, p, 404, 503)

	mvStoreBack(t, a, "after")
	mvMoved(t, l, "resume", p.ref, b, 2)
	mvOnly(t, b, p, "one")
}

// Bytes that are no claim, put as the oldest version at the key of a served
// project's next claim, do not fence it: the node reads the key as invalid
// and serves on through its periodic reads (each minute here). Control: a
// valid release of the project does — the one the node committed for a move,
// published while the node runs on a copy of its store from before that
// move: at its next periodic read the host is refused, the project's server
// is stopped and the project shows fenced. The move then goes on to the
// other node serving every row.
func TestFleet2x_OnlyAValidReleaseFencesAServedProject(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-fence")
	mvAdd(t, a, p, "one")
	mvRecheckEveryMinute(t, a)
	next := "owners/" + p.ref + "/2.claim"
	l.putObject(t, next, []byte("no claim"))
	if got := mvRead(t, a, next)[next]; got != "invalid" {
		t.Errorf("%s reads %s as %q", a, next, got)
	}
	time.Sleep(150 * time.Second)
	if s := mvState(t, a, p.ref); s != "active" {
		t.Fatalf("%s shows %q after two periodic reads with foreign bytes at %s", a, s, next)
	}
	mvServes(t, a, p, "one")
	mvRemoveObject(t, l, next)

	mvStoreCopy(t, a, "before")
	rel := mvToCommit(t, l, p, a, b)
	mvStoreCopy(t, a, "after")
	mvStoreBack(t, a, "before")
	waitState(t, a, p.ref, "active", 3*time.Minute)
	mvServes(t, a, p, "one")
	l.putObject(t, "owners/"+p.ref+"/1.release", rel)
	published := time.Now()
	waitState(t, a, p.ref, "fenced", 3*time.Minute)
	t.Logf("fenced %s after the release's publication", time.Since(published).Round(time.Second))
	mvFenced(t, a, p)

	mvStoreBack(t, a, "after")
	mvMoved(t, l, "resume", p.ref, b, 2)
	mvOnly(t, b, p, "one")
}

// A release signed for another epoch of the project, or for another project,
// is not valid at a release's key. One project is moved, given back and so
// served again by its first node two epochs on; its first release is then put
// at the key of its current epoch, and at the key of a second project the
// node serves. Both nodes read both keys as invalid (control: the first
// release reads valid at its own key); the node still serves both projects
// after a restart; a move of the first project is refused before anything
// changes, the object named as one that squats the key, and the project is
// served on. Control: with the objects removed by the bucket's
// administrator, the move ends with the target serving.
func TestFleet2x_ReleaseOfAnotherEpochOrProjectIsNotValid(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-epoch")
	q := mvNew(t, l, a, "mv-other")
	mvAdd(t, a, p, "one")
	mvAdd(t, a, q, "other")
	rel := mvToCommit(t, l, p, a, b)
	if code, r, errOut := mvMove(t, l, "give-back", p.ref, b); code != 0 || r.Epoch != 3 {
		t.Fatalf("give-back: %d %+v %s", code, r, errOut)
	}
	mvWaitOp(t, b, p.ref, "import-wipe", 2*time.Minute, "done")
	own, epoch, other := "owners/"+p.ref+"/1.release", "owners/"+p.ref+"/3.release", "owners/"+q.ref+"/1.release"
	l.putObject(t, epoch, rel)
	l.putObject(t, other, rel)
	for _, n := range nodes {
		if got := mvRead(t, n, own, epoch, other); got[own] != "valid" || got[epoch] != "invalid" || got[other] != "invalid" {
			t.Errorf("%s reads %v", n, got)
		}
	}
	mvStop(t, a)()
	mvServes(t, a, p, "one")
	mvServes(t, a, q, "other")

	// The object squats the key of the project's next release: no move
	// starts, and the project is served on.
	code, _, errOut := mvMove(t, l, "start", p.ref, b)
	if want := epoch + " holds an object that is invalid"; code == 0 || !strings.Contains(errOut, want) {
		t.Fatalf("a move with another epoch's release at its release's key: exit %d, want %q: %s", code, want, errOut)
	}
	if s := mvState(t, a, p.ref); s != "active" {
		t.Errorf("%s shows %q after the refused move", a, s)
	}
	mvServes(t, a, p, "one")
	mvRefuses(t, b, p, 404, 503)

	mvRemoveObject(t, l, epoch)
	mvRemoveObject(t, l, other)
	mvMoved(t, l, "start", p.ref, b, 4)
	mvOnly(t, b, p, "one")
	mvServes(t, a, q, "other")
}
