//go:build fleet

package fleet_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/secrets"
)

// Ownership on two nodes: who serves a project, what the ledger says of it,
// and what a node does when the ledger is stopped, names another owner or
// declares the node lost. Each test works on projects of its own, created
// through the coordinator on the fleet TestFleet made; the last one declares
// the first node lost, so it runs last and nothing runs after it.

// ownEventually polls f every two seconds until it answers true, and fails
// the test with f's last word after within.
func ownEventually(t *testing.T, within time.Duration, what string, f func() (bool, string)) {
	t.Helper()
	var last string
	for deadline := time.Now().Add(within); ; time.Sleep(2 * time.Second) {
		var ok bool
		if ok, last = f(); ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %s: %s", what, within, last)
		}
	}
}

// ownCLI runs the node's CLI as root on node.
func ownCLI(t *testing.T, node string, args ...string) (int, string, string) {
	t.Helper()
	return nodeExec(t, node, append([]string{nodeBin + "/supapace"}, args...)...)
}

// ownState is the project's state on node, "" when the node does not show it.
func ownState(t *testing.T, node, ref string) string {
	t.Helper()
	var p struct{ State string }
	if code, out, _ := ownCLI(t, node, "project", "show", ref); code != 0 || json.Unmarshal([]byte(out), &p) != nil {
		return ""
	}
	return p.State
}

var ownGW sync.Map // node -> *http.Transport to its gateway

// ownGateway sends GET /rest/v1/ for ref's host to node's gateway, as a
// client on the network does, with no key: 401 is a served project, 503 one
// the node does not serve now, 404 a host the node does not know. 0: no
// answer.
func ownGateway(t *testing.T, node, ref string) int {
	t.Helper()
	tr, ok := ownGW.Load(node)
	if !ok {
		code, ip, errOut := run(t, nil, "docker", "inspect", "-f", "{{.NetworkSettings.Networks.bridge.IPAddress}}", node)
		if code != 0 {
			t.Fatalf("%s: %s", node, errOut)
		}
		code, ca, errOut := nodeExec(t, node, "cat", "/etc/supapace/ca/ca.pem")
		pool := x509.NewCertPool()
		if code != 0 || !pool.AppendCertsFromPEM([]byte(ca)) {
			t.Fatalf("%s: the node's CA: %s", node, errOut)
		}
		addr := net.JoinHostPort(strings.TrimSpace(ip), "443")
		tr, _ = ownGW.LoadOrStore(node, &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}})
	}
	c := &http.Client{Transport: tr.(*http.Transport), Timeout: 20 * time.Second}
	resp, err := c.Get("https://" + ref + ".sp.test/rest/v1/")
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

// ownServes waits until node's gateway answers want for ref.
func ownServes(t *testing.T, node, ref string, want int, within time.Duration) {
	t.Helper()
	ownEventually(t, within, node+": the gateway for "+ref, func() (bool, string) {
		got := ownGateway(t, node, ref)
		return got == want, "answers " + strconv.Itoa(got) + ", want " + strconv.Itoa(want)
	})
}

// ownSQL runs one statement as postgres in the project's cluster on node.
func ownSQL(t *testing.T, node, ref, sql string) (string, bool) {
	t.Helper()
	var k struct {
		Password string `json:"postgres_password"`
	}
	if code, out, _ := ownCLI(t, node, "project", "keys", ref); code != 0 || json.Unmarshal([]byte(out), &k) != nil {
		return "", false
	}
	code, out, errOut := nodeExec(t, node, "docker", "exec", "-e", "PGPASSWORD="+k.Password, "pg-"+ref,
		"psql", "-h", "127.0.0.1", "-U", "postgres", "-tAc", sql)
	return strings.TrimSpace(out + errOut), code == 0
}

// ownAlerts is the node's open alert rows as its node check lists them
// ("code subject, …"), "" when the check does not answer.
func ownAlerts(t *testing.T, node string) string {
	t.Helper()
	_, out, _ := ownCLI(t, node, "node", "check")
	var v struct {
		Checks []struct{ Name, Detail string }
	}
	if json.Unmarshal([]byte(out), &v) != nil {
		return ""
	}
	for _, c := range v.Checks {
		if c.Name == "alerts" {
			return c.Detail
		}
	}
	return ""
}

// ownUp waits until node's daemon answers on its admin socket.
func ownUp(t *testing.T, node string) {
	t.Helper()
	ownEventually(t, 4*time.Minute, node+": the daemon answers", func() (bool, string) {
		_, out, errOut := ownCLI(t, node, "node", "check")
		return strings.Contains(out, `"checks"`), errOut
	})
}

// ownStopDaemon stops node's daemon (TERM) and waits until it has ended. The
// node's supervisor starts it again a second later unless the node is held.
func ownStopDaemon(t *testing.T, node string) {
	t.Helper()
	code, pid, _ := nodeExec(t, node, "pgrep", "-o", "-x", "-f", nodeBin+"/supapaced serve")
	if pid = strings.TrimSpace(pid); code != 0 || pid == "" {
		t.Fatalf("%s: no daemon runs", node)
	}
	if code, _, errOut := nodeExec(t, node, "kill", "-TERM", pid); code != 0 {
		t.Fatalf("%s: kill %s: %s", node, pid, errOut)
	}
	ownEventually(t, 2*time.Minute, node+": the daemon "+pid+" ends", func() (bool, string) {
		code, _, _ := nodeExec(t, node, "test", "-d", "/proc/"+pid)
		return code != 0, "still running"
	})
}

// ownRestart restarts node's daemon and waits until the new one answers.
func ownRestart(t *testing.T, node string) {
	t.Helper()
	ownStopDaemon(t, node)
	ownUp(t, node)
}

// ownHold stops node's daemon and keeps it stopped (the node's supervisor
// waits while /run/sp-hold exists); the function answered starts it again
// and waits until it answers. It also runs at the test's end.
func ownHold(t *testing.T, node string) (start func()) {
	t.Helper()
	if code, _, errOut := nodeExec(t, node, "touch", "/run/sp-hold"); code != 0 {
		t.Fatalf("%s: %s", node, errOut)
	}
	held := true
	start = func() {
		t.Helper()
		if !held {
			return
		}
		held = false
		if code, _, errOut := nodeExec(t, node, "rm", "-f", "/run/sp-hold"); code != 0 {
			t.Fatalf("%s: %s", node, errOut)
		}
		ownUp(t, node)
	}
	t.Cleanup(start)
	ownStopDaemon(t, node)
	return start
}

// ownListed is fleet project list's answer.
type ownListed struct {
	Projects []struct {
		Ref, State, Reason, Owner, Movable string
		Epoch                              int
		Deleted                            bool
		ReleasedTo                         string `json:"released_to"`
	}
	Nodes []struct {
		Node, Error string
		Admission   json.RawMessage
	}
}

func (l lab) ownList(t *testing.T) ownListed {
	t.Helper()
	code, out, errOut := l.supapace(t, "fleet", "project", "list", "--dir", coordDir)
	var v ownListed
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil {
		t.Fatalf("fleet project list: %d %s %s", code, out, errOut)
	}
	return v
}

// ownEntry is ref's entry in the list as one line ("" when not listed).
func (v ownListed) ownEntry(ref string) string {
	for _, p := range v.Projects {
		if p.Ref == ref {
			s := p.State + " owner=" + p.Owner + " epoch=" + strconv.Itoa(p.Epoch) + " deleted=" + strconv.FormatBool(p.Deleted)
			if p.ReleasedTo != "" {
				s += " released_to=" + p.ReleasedTo
			}
			if p.Movable != "" {
				s += " movable=" + p.Movable
			}
			return s
		}
	}
	return ""
}

// ownChecked is what fleet ledger check reports of the keys under prefix:
// key -> "state reason object", one per reported version.
func (l lab) ownChecked(t *testing.T, prefix string) map[string][]string {
	t.Helper()
	_, out, errOut := l.supapace(t, "fleet", "ledger", "check", "--dir", coordDir)
	var v struct {
		Keys []struct {
			Key      string
			Versions []struct {
				State, Reason string
				Object        bool
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("fleet ledger check: %s %s", out, errOut)
	}
	got := map[string][]string{}
	for _, k := range v.Keys {
		if strings.HasPrefix(k.Key, prefix) {
			for _, r := range k.Versions {
				got[k.Key] = append(got[k.Key], r.State+" "+r.Reason+" object="+strconv.FormatBool(r.Object))
			}
		}
	}
	return got
}

// ownRPC sends one JSON request over node's channel, as the coordinator
// does, and returns the admin API's status and body.
func ownRPC(t *testing.T, node, method, path string, body any) (int, json.RawMessage) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := json.Marshal(map[string]any{"method": method, "path": path, "body": json.RawMessage(b)})
	code, out, errOut := run(t, req, "docker", "exec", "-i", node, nodeBin+"/supapace", "fleet-rpc")
	var a struct {
		Status int
		Body   json.RawMessage
	}
	if code != 0 || json.Unmarshal([]byte(out), &a) != nil {
		t.Fatalf("%s: fleet-rpc %s %s: %d %q %s", node, method, path, code, out, errOut)
	}
	return a.Status, a.Body
}

// ownReads asks node to read keys of the ledger now and returns its verdict
// of each ("state reason").
func ownReads(t *testing.T, node string, keys ...string) map[string]string {
	t.Helper()
	code, body := ownRPC(t, node, "POST", "/v1/fleet/published", map[string]any{"keys": keys})
	var v struct {
		Read []struct{ Key, State, Reason string }
	}
	if code != 200 || json.Unmarshal(body, &v) != nil {
		t.Fatalf("%s: published: %d %s", node, code, body)
	}
	got := map[string]string{}
	for _, r := range v.Read {
		got[r.Key] = strings.TrimSpace(r.State + " " + r.Reason)
	}
	return got
}

// ownPending is node's unpublished tokens of ref as "kind epoch".
func ownPending(t *testing.T, node, ref string) []string {
	t.Helper()
	code, body := ownRPC(t, node, "GET", "/v1/fleet/pending", nil)
	var v struct {
		Tokens []struct {
			Ref, Kind string
			Epoch     int
		}
	}
	if code != 200 || json.Unmarshal(body, &v) != nil {
		t.Fatalf("%s: pending: %d %s", node, code, body)
	}
	var got []string
	for _, k := range v.Tokens {
		if k.Ref == ref {
			got = append(got, k.Kind+" "+strconv.Itoa(k.Epoch))
		}
	}
	return got
}

// ownObject is the bytes at key in the ledger (its only version).
func (l lab) ownObject(t *testing.T, key string) []byte {
	t.Helper()
	var b bytes.Buffer
	if _, err := l.ledger(t).Get(context.Background(), key, "", &b, fleet.MaxObject); err != nil {
		t.Fatalf("get %s: %v", key, err)
	}
	return b.Bytes()
}

// ownEnrolHash is the hash of node's enrolment as the root signed it.
func ownEnrolHash(t *testing.T, node string) fleet.Hash {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(coordDir, node+".enrolment"))
	if err != nil {
		t.Fatal(err)
	}
	return fleet.HashOf(b)
}

// ownNodeKey is node's signing key, read as root on that machine can read
// it: from its sealed membership file under its key-encryption key. It
// stands for a node whose root was taken, or for the owner's own signature.
func ownNodeKey(t *testing.T, node string) ed25519.PrivateKey {
	t.Helper()
	code1, kek, _ := nodeExec(t, node, "cat", "/etc/supapace/kek")
	code2, sealed, _ := nodeExec(t, node, "cat", "/etc/supapace/fleet.sealed")
	var k secrets.KEK
	if code1 != 0 || code2 != 0 || len(kek) != len(k) {
		t.Fatalf("%s: the node's key files", node)
	}
	copy(k[:], kek)
	plain, err := secrets.OpenNode(k, "fleet", []byte(sealed))
	if err != nil {
		t.Fatalf("%s: %v", node, err)
	}
	var w struct {
		NodeKey string `json:"node_key"`
	}
	seed, err := hex.DecodeString(func() string { json.Unmarshal(plain, &w); return w.NodeKey }())
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("%s: no signing key in the membership file", node)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// ownRootKey is the fleet root's key from the coordinator's directory.
func ownRootKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(coordDir, "root.key"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatal("root.key holds no PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return k.(ed25519.PrivateKey)
}

// ownSign signs o with key, or fails the test.
func ownSign(t *testing.T, key ed25519.PrivateKey, o fleet.Object) []byte {
	t.Helper()
	b, err := fleet.Sign(key, o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ownOp is one operation as op show prints it.
type ownOp struct {
	ID                int64
	Kind, State, Step string
	LastError         string `json:"last_error"`
}

func ownOperation(t *testing.T, node string, id int64) ownOp {
	t.Helper()
	var o ownOp
	code, out, errOut := ownCLI(t, node, "op", "show", strconv.FormatInt(id, 10))
	if code != 0 || json.Unmarshal([]byte(out), &o) != nil {
		t.Fatalf("%s: op show %d: %d %s %s", node, id, code, out, errOut)
	}
	return o
}

// ownRestore starts a restore of ref to the end of its archive and returns
// its operation.
func ownRestore(t *testing.T, node, ref string) int64 {
	t.Helper()
	var o struct {
		ID int64 `json:"operation_id"`
	}
	code, out, errOut := ownCLI(t, node, "project", "restore", ref, "--to", "latest", "--no-wait")
	if code != 0 || json.Unmarshal([]byte(out), &o) != nil || o.ID == 0 {
		t.Fatalf("%s: restore %s: %d %s %s", node, ref, code, out, errOut)
	}
	return o.ID
}

// ownOpEnds waits until the operation ends and returns it.
func ownOpEnds(t *testing.T, node string, id int64, within time.Duration) ownOp {
	t.Helper()
	var o ownOp
	ownEventually(t, within, node+": operation "+strconv.FormatInt(id, 10)+" ends", func() (bool, string) {
		o = ownOperation(t, node, id)
		switch o.State {
		case "done", "failed", "aborted", "superseded":
			return true, ""
		}
		return false, o.State + " after step " + o.Step + " " + o.LastError
	})
	return o
}

// ownServedRefs holds one served project per node, created once for the
// tests that only need a project their node serves and leave it served.
var ownServedRefs sync.Map

func (l lab) ownServed(t *testing.T, node string) string {
	t.Helper()
	if r, ok := ownServedRefs.Load(node); ok {
		return r.(string)
	}
	ref := l.create(t, node, "served")
	ownServedRefs.Store(node, ref)
	return ref
}

// ownRef is a new random ref.
func ownRef() string {
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 20)
	rand.Read(b)
	for i := range b {
		b[i] = alpha[int(b[i])%len(alpha)]
	}
	return string(b)
}

// A project created through the coordinator on the node named is served by
// that node and by no other, and the coordinator lists that node as its
// owner from the ledger, also while that node's daemon is stopped and cannot
// answer (control: running, it answers for its capacity, and the owner is
// the same).
func TestFleet10_CreatedOnTheNamedNodeAndListedWhileItIsDown(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	ref := l.ownServed(t, b)
	ownServes(t, b, ref, 401, time.Minute)
	if got := ownGateway(t, a, ref); got != 404 {
		t.Errorf("%s answers %d for a project created on %s, want 404", a, got, b)
	}
	if s := ownState(t, a, ref); s != "" {
		t.Errorf("%s shows the project: %s", a, s)
	}
	nodeCap := func(v ownListed) (string, bool) {
		for _, n := range v.Nodes {
			if n.Node == b {
				return n.Error, len(n.Admission) > 0
			}
		}
		return "not listed", false
	}
	// Control: the node runs.
	v := l.ownList(t)
	if e := v.ownEntry(ref); e != "valid owner="+b+" epoch=1 deleted=false movable=yes" {
		t.Errorf("listed with %s running: %q", b, e)
	}
	if e, adm := nodeCap(v); e != "" || !adm {
		t.Errorf("%s's capacity with it running: %q %v", b, e, adm)
	}
	start := ownHold(t, b)
	v = l.ownList(t)
	if e := v.ownEntry(ref); e != "valid owner="+b+" epoch=1 deleted=false movable=unknown" {
		t.Errorf("listed with %s's daemon stopped: %q", b, e)
	}
	if e, adm := nodeCap(v); e == "" || adm {
		t.Errorf("%s's capacity with its daemon stopped: %q %v", b, e, adm)
	}
	start()
	ownServes(t, b, ref, 401, 2*time.Minute)
}

// A claim of a project that node B owns, signed with node A's key and put
// in the ledger at the project's next epoch, is not valid: the coordinator
// keeps B as the owner and its check names the object, B reads it as not
// valid, and B serves the project through a restart, whose gate reads that
// key. Control on a second project of B: once B's own signature releases it
// to A, the same claim by A is valid, the coordinator names A, B reads it
// valid, and after the same restart B does not serve that project.
func TestFleet11_ClaimByAnotherNodeIsNotValid(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	kept := l.ownServed(t, b)
	given := l.create(t, b, "given")
	ka, kb := ownNodeKey(t, a), ownNodeKey(t, b)
	ea, eb := ownEnrolHash(t, a), ownEnrolHash(t, b)
	claimOf := func(ref string, auth fleet.Hash) []byte {
		return ownSign(t, ka, fleet.Object{Type: fleet.TypeClaim, Fleet: "f1", Ref: ref, Epoch: 2, Kind: fleet.KindMove,
			Signer: a, SignerEnrol: ea, Auth: auth})
	}
	k1, k2 := fleet.ProjectKey(fleet.TypeClaim, kept, 2), fleet.ProjectKey(fleet.TypeClaim, given, 2)
	// The claim that names B's first claim as what authorises it.
	l.putObject(t, k1, claimOf(kept, fleet.HashOf(l.ownObject(t, fleet.ProjectKey(fleet.TypeClaim, kept, 1)))))
	// Control: B releases the second project to A, then A claims it.
	rel := ownSign(t, kb, fleet.Object{Type: fleet.TypeRelease, Fleet: "f1", Ref: given, Epoch: 1, Signer: b, SignerEnrol: eb,
		Auth: fleet.HashOf(l.ownObject(t, fleet.ProjectKey(fleet.TypeClaim, given, 1))), Target: a,
		Record: fleet.HashOf([]byte("record")), LSN: "0/3000028"})
	l.putObject(t, fleet.ProjectKey(fleet.TypeRelease, given, 1), rel)
	l.putObject(t, k2, claimOf(given, fleet.HashOf(rel)))

	v := l.ownList(t)
	if e := v.ownEntry(kept); e != "valid owner="+b+" epoch=1 deleted=false movable=yes" {
		t.Errorf("the coordinator's owner after A's claim: %q", e)
	}
	if e := v.ownEntry(given); e != "valid owner="+a+" epoch=2 deleted=false movable=unknown" && e != "valid owner="+a+" epoch=2 deleted=false movable=yes" {
		t.Errorf("control, the coordinator's owner after B's release and A's claim: %q", e)
	}
	checked := l.ownChecked(t, "owners/")
	if r := checked[k1]; len(r) != 1 || !strings.HasPrefix(r[0], "invalid ") {
		t.Errorf("the check of %s: %v", k1, r)
	}
	for k, r := range checked {
		if strings.Contains(k, given) {
			t.Errorf("control: the check names %s: %v", k, r)
		}
	}
	reads := ownReads(t, b, k1, k2)
	if !strings.HasPrefix(reads[k1], "invalid") || reads[k2] != "valid" {
		t.Errorf("B reads A's claims: %v", reads)
	}
	ownRestart(t, b)
	ownServes(t, b, kept, 401, 3*time.Minute)
	waitState(t, b, kept, "active", time.Minute)
	waitState(t, b, given, "fenced", 2*time.Minute)
	ownServes(t, b, given, 503, time.Minute)
	if al := ownAlerts(t, b); !strings.Contains(al, "fleet-reported "+kept) || !strings.Contains(al, "fenced "+given) {
		t.Errorf("B's alerts: %s", al)
	}
}

// The same ref created at once on both nodes through the coordinator: one
// node's claim is the ledger's object, that node serves the project, and the
// other node's create aborts with ref_taken and leaves no token to publish,
// no claim in the ledger and no version reported. Control: the losing node
// creates the next ref it is given and serves it.
func TestFleet12_SameRefOnTwoNodesOneWins(t *testing.T) {
	l := setup(t)
	ref := ownRef()
	type res struct {
		code     int
		out, err string
	}
	got := map[string]res{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, n := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, out, errOut := run(t, nil, filepath.Join(l.bin, "supapace"), "fleet", "project", "create", "--dir", coordDir,
				"--node", n, "--name", "race", "--ref", ref, "--issuer-jwks", jwks(t))
			mu.Lock()
			got[n] = res{code, out, errOut}
			mu.Unlock()
		}()
	}
	wg.Wait()
	var winner, loser string
	for _, n := range nodes {
		t.Logf("%s: exit %d %s %s", n, got[n].code, got[n].out, got[n].err)
		if got[n].code == 0 {
			winner = n
		} else {
			loser = n
		}
	}
	if winner == "" || loser == "" {
		t.Fatalf("want one create done and one refused: %v", got)
	}
	if s := ownState(t, winner, ref); s != "active" {
		t.Errorf("%s (won): %s", winner, s)
	}
	ownServes(t, winner, ref, 401, time.Minute)
	waitState(t, loser, ref, "aborted", 2*time.Minute)
	var ops struct {
		Operations []ownOp
	}
	if code, out, _ := ownCLI(t, loser, "op", "list", ref); code != 0 || json.Unmarshal([]byte(out), &ops) != nil ||
		len(ops.Operations) == 0 || ops.Operations[len(ops.Operations)-1].Kind != "create" ||
		!strings.HasPrefix(ops.Operations[len(ops.Operations)-1].LastError, "ref_taken") {
		t.Errorf("%s's create of %s: %s", loser, ref, out)
	}
	if p := ownPending(t, loser, ref); len(p) != 0 {
		t.Errorf("%s holds tokens of %s: %v", loser, ref, p)
	}
	if e := l.ownList(t).ownEntry(ref); !strings.HasPrefix(e, "valid owner="+winner+" epoch=1 ") {
		t.Errorf("the coordinator's owner: %q", e)
	}
	if c := l.ownChecked(t, "owners/"+ref+"/"); len(c) != 0 {
		t.Errorf("the check reports versions of %s: %v", ref, c)
	}
	if got := ownGateway(t, loser, ref); got == 401 {
		t.Errorf("%s serves %s", loser, ref)
	}
	// Control: a ref nobody holds, on the node that lost.
	other := l.create(t, loser, "after the race")
	ownServes(t, loser, other, 401, time.Minute)
}

// With the ledger stopped, both nodes serve their projects (gateway and
// SQL), across a restart of each daemon, with the alert that the ledger was
// not read; a restore takes its full backup and replicates it and then waits
// at its end; a create whose claim the coordinator published before it was
// stopped waits for its own read of that claim. When the ledger answers
// again, the create and the restore finish on the nodes alone and both
// projects are served. Control: before the ledger stops, the same requests
// are served.
func TestFleet13_NodesServeWithoutTheLedgerAndCreateAndRestoreWaitForIt(t *testing.T) {
	l := setup(t)
	a, b := nodes[0], nodes[1]
	pa, pb := l.ownServed(t, a), l.ownServed(t, b)
	served := func(what string) {
		t.Helper()
		for n, p := range map[string]string{a: pa, b: pb} {
			ownServes(t, n, p, 401, 3*time.Minute)
			if out, ok := ownSQL(t, n, p, "select 40 + 2"); !ok || out != "42" {
				t.Errorf("%s: SQL on %s %s: %q", what, n, p, out)
			}
		}
	}
	served("control, the ledger answering")

	// A create on A whose claim the coordinator publishes while A cannot
	// read the ledger; then the coordinator is stopped and the ledger too.
	net := ledgerC + "-net"
	code, ip, errOut := run(t, nil, "docker", "inspect", "-f", "{{(index .NetworkSettings.Networks \""+net+"\").IPAddress}}", a)
	if ip = strings.TrimSpace(ip); code != 0 || ip == "" {
		t.Fatalf("%s's address on %s: %s", a, net, errOut)
	}
	if code, _, errOut := run(t, nil, "docker", "network", "disconnect", net, a); code != 0 {
		t.Fatalf("taking %s off the ledger: %s", a, errOut)
	}
	cut := true
	reconnect := func() {
		if cut {
			cut = false
			if code, _, errOut := run(t, nil, "docker", "network", "connect", "--ip", ip, net, a); code != 0 {
				t.Errorf("putting %s back on the ledger: %s", a, errOut)
			}
		}
	}
	t.Cleanup(reconnect)
	ref := ownRef()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	coord := ownStart(t, ctx, filepath.Join(l.bin, "supapace"), "fleet", "project", "create", "--dir", coordDir, "--node", a,
		"--name", "waits", "--ref", ref, "--issuer-jwks", jwks(t))
	key := fleet.ProjectKey(fleet.TypeClaim, ref, 1)
	ownEventually(t, 3*time.Minute, "the coordinator publishes "+key, func() (bool, string) {
		var buf bytes.Buffer
		_, err := l.ledger(t).Get(context.Background(), key, "", &buf, fleet.MaxObject)
		return err == nil, "not in the ledger"
	})
	coord.interrupt()
	if code, errOut := coord.wait(); code != 130 || !strings.Contains(errOut, "ledger sync") {
		t.Errorf("the coordinator interrupted: exit %d %s", code, errOut)
	}
	start := l.stopLedger(t)
	reconnect()
	if s := ownState(t, a, ref); s != "provisioning" {
		t.Errorf("the create on %s with the ledger stopped: %s", a, s)
	}

	served("the ledger stopped")
	ownRestart(t, a)
	ownRestart(t, b)
	served("the ledger stopped, after a restart of each daemon")
	for _, n := range nodes {
		if al := ownAlerts(t, n); !strings.Contains(al, "fleet-ledger-unreadable") {
			t.Errorf("%s's alerts with the ledger stopped: %s", n, al)
		}
	}

	// A restore on B: it backs the project up and replicates, then waits.
	sets := func() int {
		_, out, _ := ownCLI(t, b, "project", "backups", pb)
		return strings.Count(out, `"label"`)
	}
	before := sets()
	id := ownRestore(t, b, pb)
	ownEventually(t, 10*time.Minute, "the restore waits at its end", func() (bool, string) {
		o := ownOperation(t, b, id)
		return o.Step == "T10s" && o.State != "done", o.State + " after step " + o.Step + " " + o.LastError
	})
	if after := sets(); after <= before {
		t.Errorf("full sets of %s before the restore %d, at its wait %d", pb, before, after)
	}
	time.Sleep(30 * time.Second) // ponytail: a fixed look at both waits; a wait that ends early shows here
	if o := ownOperation(t, b, id); o.State == "done" || o.Step != "T10s" {
		t.Errorf("the restore with the ledger stopped: %+v", o)
	}
	if s := ownState(t, a, ref); s != "provisioning" {
		t.Errorf("the create on %s with the ledger stopped: %s", a, s)
	}
	if got := ownGateway(t, a, ref); got == 401 {
		t.Errorf("%s serves %s before its claim is read", a, ref)
	}

	start()
	if o := ownOpEnds(t, b, id, 5*time.Minute); o.State != "done" {
		t.Errorf("the restore after the ledger came back: %+v", o)
	}
	waitState(t, a, ref, "active", 3*time.Minute)
	ownServes(t, a, ref, 401, time.Minute)
	served("the ledger back")
	if e := l.ownList(t).ownEntry(ref); !strings.HasPrefix(e, "valid owner="+a+" epoch=1 ") {
		t.Errorf("the coordinator's owner of %s: %q", ref, e)
	}
}

// A project deleted on its node carries the alert that its tombstone is
// unpublished and is still listed live by the coordinator (control); fleet
// ledger sync publishes the tombstone, after which the coordinator lists the
// project deleted, the node holds no token of it and the alert is cleared.
func TestFleet14_DeleteTombstonePublishedBySync(t *testing.T) {
	l := setup(t)
	a := nodes[0]
	ref := l.create(t, a, "deleted")
	if code, out, errOut := ownCLI(t, a, "project", "delete", ref); code != 0 || !strings.Contains(errOut, "fleet ledger sync") {
		t.Fatalf("delete: %d %s %s", code, out, errOut)
	}
	waitState(t, a, ref, "deleted", time.Minute)
	if p := ownPending(t, a, ref); len(p) != 1 || p[0] != "tomb 1" {
		t.Errorf("%s's tokens of %s after the delete: %v", a, ref, p)
	}
	if al := ownAlerts(t, a); !strings.Contains(al, "fleet-tomb-unpublished "+ref) {
		t.Errorf("alerts after the delete: %s", al)
	}
	if e := l.ownList(t).ownEntry(ref); !strings.HasPrefix(e, "valid owner="+a+" epoch=1 deleted=false") {
		t.Errorf("control, listed before the sync: %q", e)
	}
	code, out, errOut := l.supapace(t, "fleet", "ledger", "sync", "--dir", coordDir)
	tomb := fleet.ProjectKey(fleet.TypeTomb, ref, 1)
	if code != 0 || !strings.Contains(out, `"key":"`+tomb+`"`) {
		t.Fatalf("fleet ledger sync: %d %s %s", code, out, errOut)
	}
	if e := l.ownList(t).ownEntry(ref); e != "valid owner="+a+" epoch=1 deleted=true" {
		t.Errorf("listed after the sync: %q", e)
	}
	if p := ownPending(t, a, ref); len(p) != 0 {
		t.Errorf("%s's tokens of %s after the sync: %v", a, ref, p)
	}
	ownEventually(t, time.Minute, "the alert cleared", func() (bool, string) {
		al := ownAlerts(t, a)
		return !strings.Contains(al, "fleet-tomb-unpublished "+ref), al
	})
	if c := l.ownChecked(t, "owners/"+ref+"/"); len(c) != 0 {
		t.Errorf("the check reports versions of %s: %v", ref, c)
	}
}

// B's store started on a machine without B's fleet key (the sealed file
// gone) starts none of its claimed projects: the host answers 503 and the
// node pages that its fleet key does not load. Control: the same store
// started with the key serves the project and clears the page.
func TestFleet15_StoreWithoutTheNodeKeyServesNothing(t *testing.T) {
	l := setup(t)
	b := nodes[1]
	ref := l.ownServed(t, b)
	ownServes(t, b, ref, 401, time.Minute)
	const sealed, away = "/etc/supapace/fleet.sealed", "/etc/supapace/fleet.sealed.away"
	restart := func(from, to string) {
		t.Helper()
		start := ownHold(t, b)
		if code, _, errOut := nodeExec(t, b, "mv", from, to); code != 0 {
			t.Fatalf("%s: mv %s %s: %s", b, from, to, errOut)
		}
		start()
	}
	restart(sealed, away)
	t.Cleanup(func() { nodeExec(t, b, "sh", "-c", "test -e "+sealed+" || mv "+away+" "+sealed) })
	ownEventually(t, 3*time.Minute, "the page fleet-node-key", func() (bool, string) {
		al := ownAlerts(t, b)
		return strings.Contains(al, "fleet-node-key"), al
	})
	for range 3 {
		if got := ownGateway(t, b, ref); got != 503 {
			t.Errorf("without the key: %s answers %d for %s", b, got, ref)
		}
		time.Sleep(10 * time.Second)
	}
	restart(away, sealed)
	ownServes(t, b, ref, 401, 3*time.Minute)
	ownEventually(t, 2*time.Minute, "the page cleared", func() (bool, string) {
		al := ownAlerts(t, b)
		return !strings.Contains(al, "fleet-node-key"), al
	})
}

// A project a node served before it was in a fleet (created here while the
// node's membership file is set aside: the lab enrols both nodes first) is
// claimed by the node at its next start: claim 1 is signed and held, the
// project stays served, and fleet ledger sync publishes it only once the
// operator types yes. Refused (no yes), nothing is published and the
// coordinator lists no owner; confirmed, the node is the owner and holds
// nothing unpublished.
func TestFleet16_ProjectsFromBeforeTheFleetClaimedAfterConfirmation(t *testing.T) {
	l := setup(t)
	a := nodes[0]
	const member, away = "/etc/supapace/fleet.json", "/etc/supapace/fleet.json.away"
	if code, _, errOut := nodeExec(t, a, "mv", member, away); code != 0 {
		t.Fatalf("%s", errOut)
	}
	back := func() { nodeExec(t, a, "sh", "-c", "test -e "+member+" || mv "+away+" "+member) }
	t.Cleanup(back)
	j, err := os.ReadFile(jwks(t))
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run(t, j, "docker", "exec", "-i", a, "sh", "-c", "cat >/root/own-jwks.json"); code != 0 {
		t.Fatal(errOut)
	}
	code, out, errOut := ownCLI(t, a, "project", "create", "--name", "before the fleet", "--issuer-jwks", "/root/own-jwks.json")
	back()
	var created struct{ Ref string }
	if code != 0 || json.Unmarshal([]byte(out), &created) != nil || len(created.Ref) != 20 {
		t.Fatalf("a create outside the fleet: %d %s %s", code, out, errOut)
	}
	ref := created.Ref
	waitState(t, a, ref, "active", time.Minute)
	if p := ownPending(t, a, ref); len(p) != 0 {
		t.Fatalf("tokens of a project created outside the fleet: %v", p)
	}
	ownRestart(t, a)
	ownEventually(t, 3*time.Minute, a+" holds the project's first claim", func() (bool, string) {
		p := ownPending(t, a, ref)
		return len(p) == 1 && p[0] == "claim 1", strings.Join(p, ",")
	})
	ownServes(t, a, ref, 401, time.Minute)

	key := fleet.ProjectKey(fleet.TypeClaim, ref, 1)
	code, out, errOut = run(t, []byte("no\n"), filepath.Join(l.bin, "supapace"), "fleet", "ledger", "sync", "--dir", coordDir)
	var refused struct {
		NotPublished []struct{ Key, Reason string } `json:"not_published"`
	}
	json.Unmarshal([]byte(out), &refused)
	if code != 1 || !strings.Contains(errOut, "not confirmed") || strings.Contains(out, `"key":"`+key+`"}`) ||
		len(refused.NotPublished) != 1 || refused.NotPublished[0].Key != key || refused.NotPublished[0].Reason != "not confirmed" {
		t.Errorf("sync not confirmed: %d %s %s", code, out, errOut)
	}
	if e := l.ownList(t).ownEntry(ref); e != "" {
		t.Errorf("listed after a sync not confirmed: %q", e)
	}
	if p := ownPending(t, a, ref); len(p) != 1 {
		t.Errorf("tokens after a sync not confirmed: %v", p)
	}
	code, out, errOut = run(t, []byte("yes\n"), filepath.Join(l.bin, "supapace"), "fleet", "ledger", "sync", "--dir", coordDir)
	if code != 0 || !strings.Contains(out, `"key":"`+key+`"`) {
		t.Fatalf("sync confirmed: %d %s %s", code, out, errOut)
	}
	if e := l.ownList(t).ownEntry(ref); e != "valid owner="+a+" epoch=1 deleted=false movable=yes" {
		t.Errorf("listed after the sync: %q", e)
	}
	ownEventually(t, time.Minute, a+" takes the claim in", func() (bool, string) {
		p := ownPending(t, a, ref)
		return len(p) == 0, strings.Join(p, ",")
	})
	ownServes(t, a, ref, 401, time.Minute)
}

// A loss declaration of node A signed by the root and put in the ledger
// stops A's next gate: a restore of A's project fails fenced, the project is
// fenced and its host answers 503. Control: the same restore, before the
// declaration, ends done and the project is served. The node stays declared:
// this test runs last.
func TestFleet17_NodeDeclaredLostPassesNoGate(t *testing.T) {
	l := setup(t)
	a := nodes[0]
	ref := l.ownServed(t, a)
	if o := ownOpEnds(t, a, ownRestore(t, a, ref), 10*time.Minute); o.State != "done" {
		t.Fatalf("control, the restore before the declaration: %+v", o)
	}
	waitState(t, a, ref, "active", time.Minute)
	ownServes(t, a, ref, 401, 2*time.Minute)

	l.putObject(t, fleet.LostKey(a), ownSign(t, ownRootKey(t), fleet.Object{Type: fleet.TypeLost, Fleet: "f1", Node: a,
		Enrol: ownEnrolHash(t, a)}))
	o := ownOpEnds(t, a, ownRestore(t, a, ref), 10*time.Minute)
	if o.State != "failed" || !strings.HasPrefix(o.LastError, "fenced") {
		t.Errorf("the restore after the declaration: %+v", o)
	}
	waitState(t, a, ref, "fenced", time.Minute)
	ownServes(t, a, ref, 503, time.Minute)
}

// ownProc is a command the test interrupts later.
type ownProc struct {
	cmd    *exec.Cmd
	stderr *bytes.Buffer
}

func ownStart(t *testing.T, ctx context.Context, name string, args ...string) ownProc {
	t.Helper()
	p := ownProc{cmd: exec.CommandContext(ctx, name, args...), stderr: &bytes.Buffer{}}
	p.cmd.Stderr = p.stderr
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p ownProc) interrupt() { p.cmd.Process.Signal(os.Interrupt) }

// wait waits for the command and returns its exit status and stderr.
func (p ownProc) wait() (int, string) {
	p.cmd.Wait()
	return p.cmd.ProcessState.ExitCode(), p.stderr.String()
}
