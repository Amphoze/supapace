//go:build fleet

package fleet_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The moves: a project goes from the node that owns it to the other one,
// through the real coordinator. Every case makes its own project on the fleet
// TestFleet made, looks at it from outside (its host through each node's
// gateway, its rows over SQL, each node's record and operations, the ledger's
// objects) and removes it at its end.

// mvDomain is the lab nodes' domain: a project's host is REF.sp.test.
const mvDomain = "sp.test"

// mvProject is a project and what its client holds.
type mvProject struct {
	ref, anon, service, pgpass string
}

func mvOther(node string) string {
	if node == nodes[0] {
		return nodes[1]
	}
	return nodes[0]
}

// mvKeys reads the project's keys and password of the superuser on node.
func mvKeys(t *testing.T, node, ref string) mvProject {
	t.Helper()
	code, out, errOut := nodeExec(t, node, nodeBin+"/supapace", "project", "keys", ref)
	var k struct {
		Anon    string `json:"anon_key"`
		Service string `json:"service_role_key"`
		PG      string `json:"postgres_password"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &k) != nil || k.Anon == "" || k.Service == "" || k.PG == "" {
		t.Fatalf("%s: project keys %s: %d %s", node, ref, code, errOut)
	}
	return mvProject{ref, k.Anon, k.Service, k.PG}
}

// mvNew creates a project on node with a table of notes the API serves, and
// removes it from the fleet at the test's end. The credential with which the
// other node fetches a moving project (one that only reads the source's
// location) is put where the coordinator looks for it.
func mvNew(t *testing.T, l lab, node, name string) mvProject {
	t.Helper()
	for _, n := range nodes {
		f := filepath.Join(coordDir, "nodes", n+".transfer.keys")
		if _, err := os.Stat(f); err == nil {
			continue
		}
		code, keys, errOut := nodeExec(t, n, "cat", "/var/lib/sp/s3/projects-read.keys")
		if code != 0 {
			t.Fatalf("%s: the location's read credential: %s", n, errOut)
		}
		if err := os.WriteFile(f, []byte(keys), 0o600); err != nil {
			t.Fatalf("the fleet's nodes are added by TestFleet, run before this test: %v", err)
		}
	}
	ref := l.create(t, node, name)
	t.Cleanup(func() { mvEnd(t, l, ref) })
	p := mvKeys(t, node, ref)
	mvMust(t, node, p, "create table public.mv (id serial primary key, note text not null); "+
		"grant select on public.mv to anon, service_role; notify pgrst, 'reload schema'")
	return p
}

// mvEnd leaves nothing of the project on the fleet, whatever state the test
// left it in: no stop point; a move stopped half-way given up (before the
// source's release) or given back (after it); the other node's row cleaned;
// the project deleted on the node that serves it and its tombstone published.
func mvEnd(t *testing.T, l lab, ref string) {
	for _, n := range nodes {
		nodeExec(t, n, "rm", "-f", "/run/supapace/failpoint", "/run/sp-hold")
		mvUp(t, n)
	}
	owner := func() string {
		for _, n := range nodes {
			if mvState(t, n, ref) == "active" {
				return n
			}
		}
		return ""
	}
	if owner() == "" {
		for _, n := range nodes {
			switch mvState(t, n, ref) {
			case "parked":
				mvMove(t, l, "abort", ref, mvOther(n))
			case "moved":
				mvMove(t, l, "give-back", ref, mvOther(n))
			}
		}
	}
	o := owner()
	if o == "" {
		t.Logf("project %s is served by no node at the test's end: %s %q, %s %q", ref, nodes[0], mvState(t, nodes[0], ref), nodes[1], mvState(t, nodes[1], ref))
		return
	}
	if mvState(t, mvOther(o), ref) == "importing" {
		mvRPC(t, mvOther(o), "POST", "/v1/fleet/import/"+ref+"/wipe", struct{}{})
	}
	mvMove(t, l, "confirm", ref, o)
	// A daemon started again by the test's own cleanups may not answer a
	// delete at once.
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(5 * time.Second) {
		code, out, errOut := nodeExec(t, o, nodeBin+"/supapace", "project", "delete", ref)
		if code == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Logf("%s: project delete %s: %s %s", o, ref, out, errOut)
			break
		}
	}
	l.supapace(t, "fleet", "ledger", "sync", "--dir", coordDir, "--yes")
}

// mvState is the project's state on node; "" when the node has no record of
// it or does not answer.
func mvState(t *testing.T, node, ref string) string {
	t.Helper()
	code, out, _ := nodeExec(t, node, nodeBin+"/supapace", "project", "show", ref)
	var p struct{ State string }
	if code != 0 || json.Unmarshal([]byte(out), &p) != nil {
		return ""
	}
	return p.State
}

type mvOp struct {
	ID        int64
	Kind      string
	State     string
	Step      string
	LastError string          `json:"last_error"`
	Created   time.Time       `json:"created_at"`
	Updated   time.Time       `json:"updated_at"`
	Result    json.RawMessage `json:"result"`
}

// mvLastOp is the project's newest operation of kind on node.
func mvLastOp(t *testing.T, node, ref, kind string) (mvOp, bool) {
	t.Helper()
	_, out, _ := nodeExec(t, node, nodeBin+"/supapace", "op", "list", ref)
	var v struct{ Operations []mvOp }
	json.Unmarshal([]byte(out), &v)
	for _, op := range v.Operations { // newest first
		if op.Kind == kind {
			return op, true
		}
	}
	return mvOp{}, false
}

// mvWaitOp waits until the project's newest operation of kind on node is in
// one of states, and returns it.
func mvWaitOp(t *testing.T, node, ref, kind string, within time.Duration, states ...string) mvOp {
	t.Helper()
	for deadline := time.Now().Add(within); ; time.Sleep(time.Second) {
		op, ok := mvLastOp(t, node, ref, kind)
		for _, s := range states {
			if ok && op.State == s {
				return op
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: the %s of %s is not %v within %s: %+v", node, kind, ref, states, within, op)
		}
	}
}

// mvSQL runs sql as the project's superuser in its server on node.
func mvSQL(t *testing.T, node string, p mvProject, sql string) (string, error) {
	t.Helper()
	code, out, errOut := run(t, nil, "docker", "exec", "-e", "PGPASSWORD="+p.pgpass, node, "docker", "exec", "-e", "PGPASSWORD", "pg-"+p.ref,
		"psql", "-X", "-w", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres", "-c", sql)
	if code != 0 {
		return "", fmt.Errorf("psql exit %d: %s", code, strings.TrimSpace(errOut))
	}
	return strings.TrimSpace(out), nil
}

func mvMust(t *testing.T, node string, p mvProject, sql string) string {
	t.Helper()
	out, err := mvSQL(t, node, p, sql)
	if err != nil {
		t.Fatalf("%s: sql in %s: %v", node, p.ref, err)
	}
	return out
}

// mvSwitchWAL closes the project's current WAL segment on node, so that its
// archive pushes it: as the backup role, the one role granted the switch, over
// the cluster's local socket as the container's user (peer).
func mvSwitchWAL(t *testing.T, node string, p mvProject) {
	t.Helper()
	code, _, errOut := nodeExec(t, node, "docker", "exec", "pg-"+p.ref,
		"psql", "-X", "-w", "-q", "-v", "ON_ERROR_STOP=1", "-U", "supapace_backup", "-d", "postgres", "-c", "select pg_switch_wal()")
	if code != 0 {
		t.Fatalf("%s: WAL switch in %s: exit %d: %s", node, p.ref, code, strings.TrimSpace(errOut))
	}
}

// mvAdd commits one note in the project on node.
func mvAdd(t *testing.T, node string, p mvProject, note string) {
	t.Helper()
	mvMust(t, node, p, "insert into public.mv (note) values ('"+note+"')")
}

// mvNotes are the project's notes on node in the order written, read over SQL.
func mvNotes(t *testing.T, node string, p mvProject) string {
	t.Helper()
	return mvMust(t, node, p, "select coalesce(string_agg(note, ',' order by id), '') from public.mv")
}

// mvAddr is the address at which node's gateway answers this machine.
func mvAddr(t *testing.T, node string) string {
	t.Helper()
	code, out, errOut := run(t, nil, "docker", "inspect", "-f", "{{.NetworkSettings.Networks.bridge.IPAddress}}", node)
	if code != 0 || strings.TrimSpace(out) == "" {
		t.Fatalf("%s: address: %s", node, errOut)
	}
	return strings.TrimSpace(out)
}

// mvGetAt asks the gateway at addr for the notes of host REF.sp.test with key
// as the API key, and returns the status and the body (status 0: no answer).
// The lab's nodes each sign their own certificate, so the certificate is not
// checked: the host is.
func mvGetAt(addr, ref, key string) (int, string) {
	host := ref + "." + mvDomain
	hc := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{ServerName: host, InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(addr, "443"))
		}}}
	req, _ := http.NewRequest("GET", "https://"+host+"/rest/v1/mv?select=note&order=id", nil)
	if key != "" {
		req.Header.Set("apikey", key)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	b.ReadFrom(resp.Body)
	return resp.StatusCode, b.String()
}

func mvGet(t *testing.T, node, ref, key string) (int, string) {
	t.Helper()
	return mvGetAt(mvAddr(t, node), ref, key)
}

// mvServes: node's gateway answers the project's host with the notes want,
// under each of the project's two keys, and the same notes are read over SQL.
func mvServes(t *testing.T, node string, p mvProject, want string) {
	t.Helper()
	for _, key := range []string{p.anon, p.service} {
		var code int
		var body string
		// The API reads its schema a moment after its server starts.
		for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
			if code, body = mvGet(t, node, p.ref, key); code == 200 || time.Now().After(deadline) {
				break
			}
		}
		var rows []struct{ Note string }
		json.Unmarshal([]byte(body), &rows)
		var notes []string
		for _, r := range rows {
			notes = append(notes, r.Note)
		}
		if got := strings.Join(notes, ","); code != 200 || got != want {
			t.Errorf("%s: the host of %s answers %d %q, want 200 with %q", node, p.ref, code, body, want)
		}
	}
	if got, err := mvSQL(t, node, p, "select coalesce(string_agg(note, ',' order by id), '') from public.mv"); err != nil || got != want {
		t.Errorf("%s: the notes of %s are %q (%v), want %q", node, p.ref, got, err, want)
	}
}

// mvRefuses: node's gateway does not serve the project's host — it answers
// 503, the answer for a host it knows, or one of the statuses given — and no
// server of the project runs on the node.
func mvRefuses(t *testing.T, node string, p mvProject, want ...int) {
	t.Helper()
	if len(want) == 0 {
		want = []int{503}
	}
	code, body := mvGet(t, node, p.ref, p.anon)
	ok := false
	for _, w := range want {
		ok = ok || code == w
	}
	if !ok {
		t.Errorf("%s: the host of %s answers %d %q, want %v", node, p.ref, code, body, want)
	}
	if mvRuns(t, node, p.ref) {
		t.Errorf("%s: a server of %s runs", node, p.ref)
	}
}

// mvOnly: owner serves the project with the notes want, and the other node
// knows its host and does not serve it.
func mvOnly(t *testing.T, owner string, p mvProject, want string) {
	t.Helper()
	mvServes(t, owner, p, want)
	mvRefuses(t, mvOther(owner), p)
}

// mvRuns: the project's database server runs on node.
func mvRuns(t *testing.T, node, ref string) bool {
	t.Helper()
	_, out, _ := nodeExec(t, node, "docker", "ps", "--format", "{{.Names}}")
	return strings.Contains(out, "pg-"+ref)
}

// mvRPC sends one request with a body over a node's channel.
func mvRPC(t *testing.T, node, method, path string, body any) (int, json.RawMessage) {
	t.Helper()
	req, _ := json.Marshal(map[string]any{"method": method, "path": path, "body": body})
	if body == nil {
		req, _ = json.Marshal(map[string]any{"method": method, "path": path})
	}
	code, out, errOut := run(t, req, "docker", "exec", "-i", node, nodeBin+"/supapace", "fleet-rpc")
	var a struct {
		Status int
		Body   json.RawMessage
	}
	if code != 0 || json.Unmarshal([]byte(out), &a) != nil {
		return 0, json.RawMessage(errOut)
	}
	return a.Status, a.Body
}

// mvResult is what a fleet move command prints.
type mvResult struct {
	Ref, From, To, Node, State, Wildcard, Cleaned string
	Epoch                                         int
	TargetWiped                                   *bool `json:"target_wiped"`
	DNS                                           []struct{ Name, Type, Value, Node string }
}

// mvMove runs `supapace fleet move VERB` for the project towards to; confirm
// is given its yes on the command line.
func mvMove(t *testing.T, l lab, verb, ref, to string, flags ...string) (int, mvResult, string) {
	t.Helper()
	if verb == "confirm" {
		flags = append(flags, "--yes")
	}
	code, out, errOut := l.supapace(t, append([]string{"fleet", "move", verb, "--dir", coordDir, "--ref", ref, "--to", to}, flags...)...)
	var r mvResult
	json.Unmarshal([]byte(out), &r)
	return code, r, errOut
}

// mvMoved runs a move command that must end with to serving the project at epoch.
func mvMoved(t *testing.T, l lab, verb, ref, to string, epoch int) mvResult {
	t.Helper()
	code, r, errOut := mvMove(t, l, verb, ref, to)
	if code != 0 || r.To != to || r.Epoch != epoch || r.State != "active" {
		t.Fatalf("fleet move %s %s to %s: %d %+v %s", verb, ref, to, code, r, errOut)
	}
	mvTimes(t, ref, mvOther(to), to)
	return r
}

// mvTimes logs what a finished move took on each node, and how many times the
// target replayed to its hold position before the position was proven.
func mvTimes(t *testing.T, ref, from, to string) {
	t.Helper()
	out, _ := mvLastOp(t, from, ref, "move-out")
	imp, _ := mvLastOp(t, to, ref, "import")
	pro, _ := mvLastOp(t, to, ref, "import-promote")
	_, log, _ := nodeExec(t, to, "grep", "-c", fmt.Sprintf("op=%d ref=%s kind=import step=I6 job=", imp.ID, ref), "/var/log/supapaced.log")
	sec := func(a, b time.Time) string { return b.Sub(a).Round(time.Second).String() }
	t.Logf("move of %s: source's move-out %s, then %s until the import began, import %s (replays to the hold position: %s), then %s until the promotion began, promotion %s; offline %s",
		ref, sec(out.Created, out.Updated), sec(out.Updated, imp.Created), sec(imp.Created, imp.Updated), strings.TrimSpace(log),
		sec(imp.Updated, pro.Created), sec(pro.Created, pro.Updated), sec(out.Created, pro.Updated))
}

// mvCoord is a coordinator's move command that runs beside the test.
type mvCoord struct {
	cmd    *exec.Cmd
	out    bytes.Buffer
	errOut bytes.Buffer
	done   chan struct{}
}

// mvBegin starts `supapace fleet move VERB` and does not wait for it.
func mvBegin(t *testing.T, l lab, verb, ref, to string) *mvCoord {
	t.Helper()
	c := &mvCoord{done: make(chan struct{})}
	c.cmd = exec.Command(filepath.Join(l.bin, "supapace"), "fleet", "move", verb, "--dir", coordDir, "--ref", ref, "--to", to)
	c.cmd.Stdout, c.cmd.Stderr = &c.out, &c.errOut
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { c.cmd.Wait(); close(c.done) }()
	t.Cleanup(c.kill)
	return c
}

// kill ends the coordinator at once, as a lost terminal or a crash does.
func (c *mvCoord) kill() {
	c.cmd.Process.Signal(syscall.SIGKILL)
	<-c.done
}

// end waits for the coordinator's own end and answers its exit status; after
// within it is killed (status -1).
func (c *mvCoord) end(within time.Duration) (int, string) {
	select {
	case <-c.done:
	case <-time.After(within):
		c.kill()
	}
	return c.cmd.ProcessState.ExitCode(), c.errOut.String()
}

// mvUp waits until node's daemon answers.
func mvUp(t *testing.T, node string) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(time.Second) {
		if code, _, _ := nodeExec(t, node, nodeBin+"/supapace", "project", "list"); code == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: the daemon does not answer", node)
		}
	}
}

// mvDown waits until no daemon runs on node.
func mvDown(t *testing.T, node string, within time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(within); ; time.Sleep(500 * time.Millisecond) {
		if code, _, _ := nodeExec(t, node, "pgrep", "-x", "-f", nodeBin+"/supapaced serve"); code != 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: the daemon still runs after %s", node, within)
		}
	}
}

// mvStopAt makes node's daemon stop the moment one of its operations reaches
// the step named (KIND:STEP, before the step runs), and stay stopped. The
// function answered starts it again; it is also run at the test's end.
func mvStopAt(t *testing.T, node, point string) (start func()) {
	t.Helper()
	if code, _, errOut := run(t, []byte(point), "docker", "exec", "-i", node, "sh", "-c", "touch /run/sp-hold && cat >/run/supapace/failpoint"); code != 0 {
		t.Fatalf("%s: stop point: %s", node, errOut)
	}
	return mvStarter(t, node)
}

// mvStop stops node's daemon now, and keeps it stopped until the function
// answered is run (also at the test's end).
func mvStop(t *testing.T, node string) (start func()) {
	t.Helper()
	nodeExec(t, node, "sh", "-c", "touch /run/sp-hold; pkill -KILL -x -f '"+nodeBin+"/supapaced serve'")
	mvDown(t, node, 30*time.Second)
	return mvStarter(t, node)
}

func mvStarter(t *testing.T, node string) func() {
	started := false
	start := func() {
		t.Helper()
		if started {
			return
		}
		started = true
		nodeExec(t, node, "rm", "-f", "/run/supapace/failpoint", "/run/sp-hold")
		mvUp(t, node)
	}
	t.Cleanup(start)
	return start
}

// mvObjects are the keys the ledger holds for the project, without their
// prefix (1.claim, 1.release, …).
func mvObjects(t *testing.T, l lab, ref string) []string {
	t.Helper()
	page, _, err := l.ledger(t).List(context.Background(), "owners/"+ref+"/", "")
	if err != nil {
		t.Fatalf("listing the ledger: %v", err)
	}
	var keys []string
	for _, o := range page {
		keys = append(keys, strings.TrimPrefix(o.Key, "owners/"+ref+"/"))
	}
	return keys
}

func mvHas(keys []string, key string) bool {
	for _, k := range keys {
		if k == key {
			return true
		}
	}
	return false
}

// mvImportFiles are the files node keeps for imports in progress.
func mvImportFiles(t *testing.T, node string) string {
	t.Helper()
	_, out, _ := nodeExec(t, node, "sh", "-c", "ls /etc/supapace/fleet-import 2>/dev/null")
	return strings.Join(strings.Fields(out), " ")
}

// mvLoc is node's own object-store location under the credential role of
// holder (a node's name; its files are the stand-in's). The stand-in is on
// node's lab networks only, which hold no address of this machine: each call
// is sp-probe s3 in node's container, dialling the stand-in's first address.
type mvLoc struct{ node, holder, role string }

func mvLocation(t *testing.T, node, holder, role string) mvLoc {
	t.Helper()
	return mvLoc{node, holder, role}
}

// probe runs sp-probe s3 args with an empty stdin and returns its exit status
// (0 done, 1 refused, 2 timeout) and output; any other status fails the test.
func (l mvLoc) probe(t *testing.T, args ...string) (int, string) {
	t.Helper()
	code, keys, errOut := nodeExec(t, l.holder, "cat", "/var/lib/sp/s3/"+l.role+".keys")
	if code != 0 {
		t.Fatalf("%s: %s.keys: %s", l.holder, l.role, errOut)
	}
	const script = `d=/var/lib/sp/s3 && k=$(mktemp) && cat >"$k" && e=$(cat $d/endpoint) && a=$(head -n 1 $d/addrs) &&
		{ ` + nodeBin + `/sp-probe s3 "$@" --endpoint "$e" --keys "$k" --ca $d/ca.pem --bucket sp-projects --addr "$a:${e##*:}" </dev/null; s=$?; rm -f "$k"; exit $s; }`
	code, out, errOut := run(t, []byte(keys), "docker", append([]string{"exec", "-i", l.node, "sh", "-c", script, "sh"}, args...)...)
	if code > 2 {
		t.Fatalf("%s: sp-probe s3 %s: exit %d: %s %s", l.node, args[0], code, out, errOut)
	}
	return code, out
}

// refused: the call is refused (denied), not merely unanswered.
func (l mvLoc) refused(t *testing.T, args ...string) bool {
	t.Helper()
	code, out := l.probe(t, args...)
	return code == 1 && strings.TrimSpace(out) == "denied"
}

// A project moved to the other node answers there at the same host with both
// of its keys and the same password; the rows committed after the source's
// last backup are there, and its Vault secret decrypts. The source knows the
// host and answers 503. The ledger holds the source's claim and release and
// the target's claim, the DNS list names the target, and the target keeps no
// import file. The project is then restored on the target to a time before
// the move, between two rows: the first is there and the second is not.
// Control: before the move the source serves the host and the target does
// not know it (404).
func TestFleet2x_MoveKeepsHostKeysSecretAndHistory(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-keep")
	mvMust(t, a, p, "select vault.create_secret('mv-secret-value', 'mv_secret')")
	mvAdd(t, a, p, "early")
	time.Sleep(1500 * time.Millisecond)
	at := time.Now().UTC().Truncate(time.Second)
	time.Sleep(1500 * time.Millisecond)
	mvAdd(t, a, p, "late")
	mvServes(t, a, p, "early,late")
	if code, body := mvGet(t, b, p.ref, p.anon); code != 404 {
		t.Fatalf("%s before the move: %d %s", b, code, body)
	}

	if code, _, errOut := mvMove(t, l, "plan", p.ref, b); code != 0 {
		t.Fatalf("plan: %s", errOut)
	}
	start := time.Now()
	r := mvMoved(t, l, "start", p.ref, b, 2)
	t.Logf("the move took %s", time.Since(start).Round(time.Second))
	if r.From != a {
		t.Errorf("the move's answer: %+v", r)
	}

	mvServes(t, b, p, "early,late")
	mvRefuses(t, a, p)
	if q := mvKeys(t, b, p.ref); q != p {
		t.Errorf("the keys on %s are not those the project had on %s", b, a)
	}
	if got := mvMust(t, b, p, "select decrypted_secret from vault.decrypted_secrets where name = 'mv_secret'"); got != "mv-secret-value" {
		t.Errorf("the Vault secret reads %q", got)
	}
	if sa, sb := mvState(t, a, p.ref), mvState(t, b, p.ref); sa != "moved" || sb != "active" {
		t.Errorf("states: %s %s, %s %s", a, sa, b, sb)
	}
	if keys := strings.Join(mvObjects(t, l, p.ref), " "); keys != "1.claim 1.release 2.claim" {
		t.Errorf("the ledger holds %q", keys)
	}
	// The DNS list names the project's host on the target when the wildcard is
	// the source's, and not when it is the target's own.
	host := `"name":"` + p.ref + "." + mvDomain + `"`
	if code, out, _ := l.supapace(t, "fleet", "dns", "list", "--dir", coordDir, "--wildcard", a); code != 0 || !strings.Contains(out, host) || !strings.Contains(out, `"node":"`+b+`"`) {
		t.Errorf("dns list with %s's wildcard: %d %s", a, code, out)
	}
	if code, out, _ := l.supapace(t, "fleet", "dns", "list", "--dir", coordDir, "--wildcard", b); code != 0 || strings.Contains(out, host) {
		t.Errorf("dns list with %s's wildcard: %d %s", b, code, out)
	}
	if f := mvImportFiles(t, b); f != "" {
		t.Errorf("%s keeps import files after the promotion: %s", b, f)
	}

	if code, out, errOut := nodeExec(t, b, nodeBin+"/supapace", "project", "restore", p.ref, "--to", at.Format(time.RFC3339)); code != 0 {
		t.Fatalf("restore on %s to %s: %s %s", b, at.Format(time.RFC3339), out, errOut)
	}
	mvServes(t, b, p, "early")
}

// mvHalf runs a move of the project to node to and kills the coordinator
// while the target imports: the source is parked, and the target's import
// ends ready with no release asked for. It answers the import.
func mvHalf(t *testing.T, l lab, p mvProject, to string) mvOp {
	t.Helper()
	c := mvBegin(t, l, "start", p.ref, to)
	mvKillDuring(t, c, to, p.ref, "import")
	imp := mvWaitOp(t, to, p.ref, "import", 5*time.Minute, "done")
	if s := mvState(t, mvOther(to), p.ref); s != "parked" {
		t.Fatalf("%s: %s is %q with the move stopped before its release, want parked", mvOther(to), p.ref, s)
	}
	return imp
}

// mvKillDuring kills the coordinator once the project's operation of kind is
// under way on node.
func mvKillDuring(t *testing.T, c *mvCoord, node, ref, kind string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Minute); ; time.Sleep(500 * time.Millisecond) {
		op, ok := mvLastOp(t, node, ref, kind)
		if ok && (op.State == "pending" || op.State == "running" || op.State == "waiting_job") {
			c.kill()
			t.Logf("the coordinator was killed while %s's %s was %s after step %q", node, kind, op.State, op.Step)
			return
		}
		select {
		case <-c.done:
			t.Fatalf("the coordinator ended before %s's %s was under way: %s", node, kind, c.errOut.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: no %s of %s under way within 5 minutes", node, kind, ref)
		}
	}
}

// mvCut drops all traffic between two nodes, in both directions, until the
// test's end: on each, a route that discards what goes to any address of the
// other. Their object stores and the ledger are other machines, still reached.
func mvCut(t *testing.T, a, b string) {
	t.Helper()
	for _, pair := range [][2]string{{a, b}, {b, a}} {
		from, to := pair[0], pair[1]
		_, out, _ := run(t, nil, "docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", to)
		for _, ip := range strings.Fields(out) {
			if code, _, errOut := nodeExec(t, from, "ip", "route", "add", "blackhole", ip+"/32"); code != 0 {
				t.Fatalf("%s: dropping traffic to %s: %s", from, ip, errOut)
			}
			t.Cleanup(func() { nodeExec(t, from, "ip", "route", "del", "blackhole", ip+"/32") })
		}
	}
}

// A move passes with all traffic between the two nodes dropped: the target
// fetches the project from the source's object store, and the coordinator
// carries the rest. Control: a ping from one node to the other passes before
// the rule and not after.
func TestFleet2x_MoveNeedsNoTrafficBetweenTheNodes(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-cut")
	mvAdd(t, a, p, "one")
	// b's address on a's own network: the one a reaches it at without a rule.
	_, peer, _ := run(t, nil, "docker", "inspect", "-f", `{{(index .NetworkSettings.Networks "`+a+`-net").IPAddress}}`, b)
	ping := func() int {
		code, _, _ := nodeExec(t, a, "ping", "-c", "1", "-W", "2", strings.TrimSpace(peer))
		return code
	}
	if ping() != 0 {
		t.Fatalf("control: %s does not reach %s at %s before the rule", a, b, peer)
	}
	mvCut(t, a, b)
	if ping() == 0 {
		t.Fatalf("the rule does not block a ping from %s to %s", a, b)
	}
	mvMoved(t, l, "start", p.ref, b, 2)
	mvOnly(t, b, p, "one")
}

// A move given up before the source released the project, with the target's
// daemon stopped: the source serves again with every row, and the coordinator
// says that the target was not wiped. Started again, the target still holds
// the import (control); once its offer is older than a day — here made so in
// the target's store — the daemon's next start wipes it, and the target keeps
// no file and no record of an import.
func TestFleet2x_AbortWithTheTargetStoppedAndItsImportLapses(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-abort")
	mvAdd(t, a, p, "one")
	mvHalf(t, l, p, b)
	mvRefuses(t, a, p)
	startB := mvStop(t, b)
	code, r, errOut := mvMove(t, l, "abort", p.ref, b)
	if code != 0 || r.Node != a || r.State != "active" || r.TargetWiped == nil || *r.TargetWiped {
		t.Fatalf("abort with %s stopped: %d %+v %s", b, code, r, errOut)
	}
	mvServes(t, a, p, "one")
	mvAdd(t, a, p, "two")
	startB()
	if s, f := mvState(t, b, p.ref), mvImportFiles(t, b); s != "importing" || f == "" {
		t.Fatalf("control: started again, %s shows %q and keeps %q, want the import kept", b, s, f)
	}
	mvLapse(t, b, p.ref)
	mvRefuses(t, b, p, 404, 503)
	mvServes(t, a, p, "one,two")
	if keys := strings.Join(mvObjects(t, l, p.ref), " "); keys != "1.claim" {
		t.Errorf("the ledger holds %q", keys)
	}
}

// mvStoreSQL runs sql in node's own store.
func mvStoreSQL(t *testing.T, node, sql string) string {
	t.Helper()
	code, out, errOut := nodeExec(t, node, "docker", "exec", "-u", "70:70", "sp-cp-db", "psql", "-qAt", "-v", "ON_ERROR_STOP=1",
		"-U", "supapaced", "-d", "supapaced", "-c", sql)
	if code != 0 {
		t.Fatalf("%s: its store: %s", node, errOut)
	}
	return strings.TrimSpace(out)
}

// A project that uses Storage is not moved, and one with deployed functions
// is not moved without --redeploy-functions: plan and start refuse, each
// with the sentence that says why, and the project is served on where it is.
// Control: the same project without Storage is not refused for it, and with
// --redeploy-functions it is not refused for its functions. What the project
// uses is set in the source's own store: the lab's nodes run neither service.
func TestFleet2x_StorageAndFunctionsAreRefusedWithTheirSentence(t *testing.T) {
	const (
		storage   = "Objects are on the node's disk and in no backup. This project uses Storage: it cannot be moved."
		functions = "Function bundles are on the node's disk and in no backup. After a move or an adoption the project has no functions until you deploy them again; pass `--redeploy-functions` to go on."
	)
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-uses")
	mvAdd(t, a, p, "one")
	refused := func(what, sentence string, want bool, flags ...string) {
		t.Helper()
		verbs := []string{"plan", "start"}
		if !want { // a control: a start would move the project
			verbs = verbs[:1]
		}
		for _, verb := range verbs {
			code, _, errOut := mvMove(t, l, verb, p.ref, b, flags...)
			if got := strings.Contains(errOut, sentence); got != want || (want && code == 0) {
				t.Errorf("%s %v with %s: exit %d, the sentence printed %v, want %v: %s", verb, flags, what, code, got, want, errOut)
			}
			if s := mvState(t, a, p.ref); s != "active" {
				t.Fatalf("%s shows %q after a refused %s", a, s, verb)
			}
		}
	}
	unset := func() {
		mvStoreSQL(t, a, "update project set settings = settings #- '{services,storage}' where ref = '"+p.ref+"'")
	}
	t.Cleanup(unset)
	mvStoreSQL(t, a, `update project set settings = jsonb_set(settings, '{services}', coalesce(settings->'services', '{}') || '{"storage":{}}') where ref = '`+p.ref+"'")
	refused("Storage", storage, true)
	unset()
	refused("no Storage (control)", storage, false)

	t.Cleanup(func() { mvStoreSQL(t, a, "delete from function where ref = '"+p.ref+"'") })
	mvStoreSQL(t, a, "insert into function (ref, slug, version, verify_jwt, sha256, bytes) values ('"+p.ref+"', 'hello', 1, true, '"+strings.Repeat("ab", 32)+"', 1)")
	refused("a function", functions, true)
	// With the flag the sentence is no refusal (the plan's answer carries it as
	// a note); a target that offers no functions still refuses for that.
	code, out, errOut := mvMove(t, l, "plan", p.ref, b, "--redeploy-functions")
	t.Logf("plan --redeploy-functions with a function: exit %d: %+v %s", code, out, strings.TrimSpace(errOut))
	if strings.Contains(errOut, functions) {
		t.Errorf("control: plan --redeploy-functions is refused with the functions' sentence: %s", errOut)
	}
	mvServes(t, a, p, "one")
}

// mvLapse makes the offer of node's import of the project older than the day
// an import may wait, in the node's own store, and restarts the daemon, whose
// start looks for such imports: it returns once the node shows no import and
// keeps no file of one.
func mvLapse(t *testing.T, node, ref string) {
	t.Helper()
	mvStoreSQL(t, node, "update fleet_token set created_at = created_at - interval '25 hours' where kind = 'offer' and ref = '"+ref+"'")
	mvStop(t, node)()
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(2 * time.Second) {
		s, f := mvState(t, node, ref), mvImportFiles(t, node)
		if s != "importing" && f == "" {
			t.Logf("%s shows the lapsed import as %q", node, s)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s still shows %q and keeps %q three minutes after the start that follows the offer's day", node, s, f)
		}
	}
}

// The coordinator stops between the source's release and its publication,
// and stays stopped past the day the target keeps an import: the target
// wipes it, as it reads no release. The move cannot go forward any more
// (resume ends without a serving target), and `fleet move give-back` still
// brings the project back: the source serves every row two epochs on.
func TestFleet2x_GiveBackAfterTheTargetsImportLapsed(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-lapse")
	mvAdd(t, a, p, "one")
	mvToCommit(t, l, p, a, b)
	mvLapse(t, b, p.ref)
	if code, _, errOut := mvMove(t, l, "resume", p.ref, b); code == 0 {
		t.Errorf("resume passed with the target's import wiped")
	} else {
		t.Logf("resume: %s", strings.TrimSpace(errOut))
	}
	mvRefuses(t, a, p)
	mvRefuses(t, b, p, 404, 503)
	code, r, errOut := mvMove(t, l, "give-back", p.ref, b)
	if code != 0 || r.Node != a || r.Epoch != 3 || r.State != "active" {
		t.Fatalf("give-back: %d %+v %s", code, r, errOut)
	}
	mvServes(t, a, p, "one")
	mvRefuses(t, b, p, 404, 503)
}

// The coordinator is killed while the source moves the project out, while the
// target imports and while the target promotes, and stopped once more between
// the source's release and its publication (its write to the ledger refused);
// each time `fleet move resume` goes on from where the move stood, and the
// last one ends with the target serving every row and the source refusing.
func TestFleet2x_MoveResumesAfterTheCoordinatorStopsAtEachStep(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-resume")
	mvAdd(t, a, p, "one")
	mvKillDuring(t, mvBegin(t, l, "start", p.ref, b), a, p.ref, "move-out")
	mvKillDuring(t, mvBegin(t, l, "resume", p.ref, b), b, p.ref, "import")
	mvRefuses(t, a, p)
	writable := mvLedgerReadOnly(t, l)
	code, _, errOut := mvMove(t, l, "resume", p.ref, b)
	writable()
	if s := mvState(t, a, p.ref); code == 0 || s != "moved" || mvHas(mvObjects(t, l, p.ref), "1.release") {
		t.Fatalf("resume with the ledger refusing writes: exit %d, %s shows %q, the ledger holds %v: %s", code, a, s, mvObjects(t, l, p.ref), errOut)
	}
	mvKillDuring(t, mvBegin(t, l, "resume", p.ref, b), b, p.ref, "import-promote")
	mvRefuses(t, a, p)
	mvMoved(t, l, "resume", p.ref, b, 2)
	mvOnly(t, b, p, "one")
}

// After the source released the project and before the target promoted it,
// the move is given back: the source serves again, at the epoch after the
// target's, with the rows committed after its last backup; the target runs
// nothing of the project and keeps no import file; the ledger holds the
// target's claim and its release back. Control: before the give-back the
// source refuses the host.
func TestFleet2x_GiveBackAfterTheReleaseReturnsTheProject(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-back")
	mvAdd(t, a, p, "one")
	mvToCommit(t, l, p, a, b)
	mvRefuses(t, a, p)
	code, r, errOut := mvMove(t, l, "give-back", p.ref, b)
	if code != 0 || r.Node != a || r.Epoch != 3 || r.State != "active" {
		t.Fatalf("give-back: %d %+v %s", code, r, errOut)
	}
	mvServes(t, a, p, "one")
	mvWaitOp(t, b, p.ref, "import-wipe", 2*time.Minute, "done")
	mvRefuses(t, b, p, 404, 503)
	if f := mvImportFiles(t, b); f != "" {
		t.Errorf("%s keeps import files after the give-back: %s", b, f)
	}
	if keys := strings.Join(mvObjects(t, l, p.ref), " "); keys != "1.claim 1.release 2.claim 2.release 3.claim" {
		t.Errorf("the ledger holds %q", keys)
	}
	// The project moves again from the epoch it came back at.
	mvAdd(t, a, p, "two")
	mvMoved(t, l, "start", p.ref, b, 4)
	mvOnly(t, b, p, "one,two")
}

// A project moved to the other node and back: the first node serves it again
// with what it wrote, what the other node wrote, and its Vault secret; the
// second move's source ran on the timeline its promotion began. The host is
// asked on both nodes all through the first move: what the client saw as
// offline is logged beside each node's own times.
func TestFleet2x_MoveBackCarriesWhatTheOtherNodeWrote(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-return")
	mvMust(t, a, p, "select vault.create_secret('mv-secret-value', 'mv_secret')")
	mvAdd(t, a, p, "here")
	addrA, addrB := mvAddr(t, a), mvAddr(t, b)
	stop, polled := make(chan struct{}), make(chan struct{})
	var lastA, firstB time.Time
	go func() {
		defer close(polled)
		for {
			select {
			case <-stop:
				return
			case <-time.After(250 * time.Millisecond):
			}
			if code, _ := mvGetAt(addrA, p.ref, p.anon); code == 200 {
				lastA = time.Now()
			}
			if firstB.IsZero() {
				if code, _ := mvGetAt(addrB, p.ref, p.anon); code == 200 {
					firstB = time.Now()
				}
			}
		}
	}()
	mvMoved(t, l, "start", p.ref, b, 2)
	close(stop)
	<-polled
	t.Logf("the host answered 200 on %s for the last time %s before it first answered 200 on %s", a, firstB.Sub(lastA).Round(time.Second), b)
	if code, r, errOut := mvMove(t, l, "confirm", p.ref, b); code != 0 || r.Cleaned != a {
		t.Fatalf("confirm: %d %+v %s", code, r, errOut)
	}
	mvAdd(t, b, p, "there")
	mvMoved(t, l, "start", p.ref, a, 3)
	mvOnly(t, a, p, "here,there")
	if got := mvMust(t, a, p, "select decrypted_secret from vault.decrypted_secrets where name = 'mv_secret'"); got != "mv-secret-value" {
		t.Errorf("the Vault secret reads %q", got)
	}
	out, _ := mvLastOp(t, b, p.ref, "move-out")
	imp, _ := mvLastOp(t, a, p.ref, "import")
	var o, i struct {
		Timeline    int
		MinTimeline int `json:"min_recovery_timeline"`
	}
	json.Unmarshal(out.Result, &o)
	json.Unmarshal(imp.Result, &i)
	if o.Timeline < 2 || i.Timeline != o.Timeline || i.MinTimeline != o.Timeline {
		t.Errorf("the move back: the source stopped on timeline %d, the import held on %d (minimum recovery on %d)", o.Timeline, i.Timeline, i.MinTimeline)
	}
}

// A parked project and the ledger. While the ledger answers, the root
// override is refused and `fleet move abort` makes the source serve again
// (control). With the ledger unreachable, abort changes nothing and the
// source's own resume waits: the project stays parked and refused. The root
// override, typed out, then starts it with the ledger still unreachable.
func TestFleet2x_ParkedProjectWaitsForTheLedger(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-ledger")
	mvAdd(t, a, p, "one")
	override := func() (int, string) {
		code, out, errOut := run(t, []byte("not declared lost\n"), "docker", "exec", "-i", a, nodeBin+"/supapaced", "fleet", "resume", p.ref, "--ledger-unreadable")
		return code, out + errOut
	}

	mvHalf(t, l, p, b)
	if code, out := override(); code == 0 || mvState(t, a, p.ref) != "parked" {
		t.Fatalf("the override while the ledger answers: exit %d, %s", code, out)
	}
	if code, r, errOut := mvMove(t, l, "abort", p.ref, b); code != 0 || r.State != "active" {
		t.Fatalf("control: abort with the ledger answering: %d %+v %s", code, r, errOut)
	}
	mvServes(t, a, p, "one")
	mvAdd(t, a, p, "two")

	mvHalf(t, l, p, b)
	startLedger := l.stopLedger(t)
	if code, _, errOut := mvMove(t, l, "abort", p.ref, b); code == 0 {
		t.Fatalf("abort with the ledger unreachable passed")
	} else {
		t.Logf("abort with the ledger unreachable: %s", strings.TrimSpace(errOut))
	}
	if code, body := mvRPC(t, a, "POST", "/v1/projects/"+p.ref+"/move/resume", struct{}{}); code/100 != 2 {
		t.Fatalf("the source's resume: %d %s", code, body)
	}
	time.Sleep(90 * time.Second)
	if s := mvState(t, a, p.ref); s != "parked" {
		t.Fatalf("%s shows %q 90 s after a resume with the ledger unreachable, want parked", a, s)
	}
	mvRefuses(t, a, p)
	if code, out := override(); code != 0 {
		t.Fatalf("the override with the ledger unreachable: exit %d, %s", code, out)
	}
	waitState(t, a, p.ref, "active", 3*time.Minute)
	mvServes(t, a, p, "one,two")
	startLedger()
}

// mvCount is the number of object versions (delete markers included) under
// prefix, as loc lists them.
func mvCount(t *testing.T, loc mvLoc, prefix string) int {
	t.Helper()
	code, out := loc.probe(t, "versions", prefix)
	if code != 0 {
		t.Fatalf("listing %s: exit %d: %s", prefix, code, out)
	}
	n := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "version ") || strings.HasPrefix(line, "marker ") {
			n++
		}
	}
	return n
}

// Once its move-out is done the source uploads nothing more for the project:
// its location holds the same versions after the move, a restart of the
// source's daemon and two more minutes. Control: while the source served the
// project, a commit reached the location. The target's own write credential
// is refused in the source's location, and so is a write with the credential
// the target fetched the project with (control: that one lists).
func TestFleet2x_SourceUploadsNothingOnceItHasMovedOut(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-quiet")
	loc := mvLocation(t, a, a, "projects-read")
	before := mvCount(t, loc, p.ref+"/")
	mvAdd(t, a, p, "one")
	mvSwitchWAL(t, a, p)
	for deadline := time.Now().Add(5 * time.Minute); mvCount(t, loc, p.ref+"/") == before; time.Sleep(5 * time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("control: nothing of %s reached %s's location within 5 minutes of a commit", p.ref, a)
		}
	}
	c := mvBegin(t, l, "start", p.ref, b)
	mvWaitOp(t, a, p.ref, "move-out", 5*time.Minute, "done")
	parked := mvCount(t, loc, p.ref+"/")
	if code, errOut := c.end(10 * time.Minute); code != 0 {
		t.Fatalf("the move: %d %s", code, errOut)
	}
	mvStop(t, a)()
	time.Sleep(2 * time.Minute)
	if after := mvCount(t, loc, p.ref+"/"); after != parked {
		t.Errorf("%s's location holds %d versions of %s, and held %d when the move-out ended", a, after, p.ref, parked)
	}
	mvOnly(t, b, p, "one")

	if !mvLocation(t, a, b, "projects-write").refused(t, "put", p.ref+"/mv-probe") {
		t.Errorf("%s's write credential was not refused a write into %s's location", b, a)
	}
	if !mvLocation(t, a, b, "projects-write").refused(t, "versions", p.ref+"/") {
		t.Errorf("%s's write credential was not refused a listing of %s's location", b, a)
	}
	if !loc.refused(t, "put", p.ref+"/mv-probe") {
		t.Errorf("the credential the target fetched with was not refused a write into %s's location", a)
	}
}

// The target's daemon and the project's containers on it are killed while the
// import replays to its hold position. Started again, the import ends ready
// at the position the source signed, and the move goes on to the target
// serving every row.
func TestFleet2x_ImportEndsReadyAfterItsReplayIsInterrupted(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	p := mvNew(t, l, a, "mv-replay")
	mvAdd(t, a, p, "one")
	// Enough change since the backup for the replay to last.
	mvMust(t, a, p, "create table public.mv_bulk as select g, repeat('x', 200) as pad from generate_series(1, 300000) g")
	c := mvBegin(t, l, "start", p.ref, b)
	for deadline := time.Now().Add(5 * time.Minute); ; time.Sleep(300 * time.Millisecond) {
		if op, ok := mvLastOp(t, b, p.ref, "import"); ok && op.Step == "I5" && op.State == "waiting_job" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: the import did not come to its replay", b)
		}
	}
	startB := mvStop(t, b)
	_, killed, _ := nodeExec(t, b, "sh", "-c", "docker ps -q --filter name="+p.ref+" | xargs -r docker kill")
	t.Logf("killed with the daemon: %d containers of the project", len(strings.Fields(killed)))
	c.end(time.Minute)
	startB()
	mvMoved(t, l, "resume", p.ref, b, 2)
	mvOnly(t, b, p, "one")
	if n := mvMust(t, b, p, "select count(*) from public.mv_bulk"); n != "300000" {
		t.Errorf("the bulk table has %s rows on %s", n, b)
	}
	out, _ := mvLastOp(t, a, p.ref, "move-out")
	imp, _ := mvLastOp(t, b, p.ref, "import")
	var o, i struct{ LSN string }
	json.Unmarshal(out.Result, &o)
	json.Unmarshal(imp.Result, &i)
	if o.LSN == "" || i.LSN != o.LSN {
		t.Errorf("the import held at %q, the source signed %q", i.LSN, o.LSN)
	}
}
