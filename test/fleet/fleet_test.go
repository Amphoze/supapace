//go:build fleet

// Package fleet_test is the fleet suite: two full nodes and a ledger store
// (make fleet-up), driven from this machine through the real coordinator and
// each node's channel (make reach-fleet). The cases build on one another and
// run in order:
//
//	F06  a node outside a fleet: its channel answers not_in_fleet, its node check passes
//	F02  the store probe passes on the ledger's store (FLEET_S3's implementation)
//	F07  fleet init with a ledger credential that writes keeps nothing (control: the node's own read credential)
//	F04  an enrolment signed by another key than the root is not published (control: the root's is)
//	F08  node add refuses a node whose ledger credential writes (FLEET_S3=second; control: F03)
//	F09  node add refuses a node whose ledger credential deletes (FLEET_S3=second; control: F03)
//	F03  each node's ledger credential and write credentials are refused at the ledger, and its
//	     write credentials at the other's location in both directions, each refusal with its control
//	F01  both nodes enrolled, listed from this machine; each node reads its own enrolment as valid
//	F05  a second version put at an enrolment's key is reported, and the oldest stays the object
package fleet_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
)

// nodes are the lab's two nodes and ledgerC its ledger store's container, as
// make fleet-up named them (FLEET_NODES, FLEET_LEDGER).
var (
	nodes   = strings.Fields(envOr("FLEET_NODES", "sp-fleet-a sp-fleet-b"))
	ledgerC = envOr("FLEET_LEDGER", "sp-fleet-ledger")
)

const (
	nodeBin = "/opt/supapace/bin"
	rounds  = "3"
)

type lab struct {
	dir, bin, endpoint, addr string
}

func setup(t *testing.T) lab {
	t.Helper()
	l := lab{dir: os.Getenv("FLEET_DIR"), bin: os.Getenv("SUPAPACE_BIN")}
	if l.dir == "" || l.bin == "" {
		t.Fatal("FLEET_DIR and SUPAPACE_BIN are required (make reach-fleet)")
	}
	read := func(n string) string {
		b, err := os.ReadFile(filepath.Join(l.dir, n))
		if err != nil {
			t.Fatalf("the ledger's files (make fleet-up): %v", err)
		}
		return strings.TrimSpace(string(b))
	}
	l.endpoint, l.addr = read("endpoint"), read("addr")
	return l
}

// run runs a command and returns its exit status, stdout and stderr.
func run(t *testing.T, stdin []byte, name string, args ...string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr, cmd.Stdin = &out, &errOut, bytes.NewReader(stdin)
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return code, out.String(), errOut.String()
}

func (l lab) supapace(t *testing.T, args ...string) (int, string, string) {
	return run(t, nil, filepath.Join(l.bin, "supapace"), args...)
}

func channel(node string) string {
	return "docker exec -i " + node + " " + nodeBin + "/supapace fleet-rpc"
}

// rpc sends one request over a node's channel and returns the status and body.
func rpc(t *testing.T, node, method, path string) (int, json.RawMessage) {
	t.Helper()
	req, _ := json.Marshal(map[string]string{"method": method, "path": path})
	code, out, errOut := run(t, req, "docker", "exec", "-i", node, nodeBin+"/supapace", "fleet-rpc")
	if code != 0 {
		t.Fatalf("%s: fleet-rpc: %d %s", node, code, errOut)
	}
	var a struct {
		Status int
		Body   json.RawMessage
	}
	if err := json.Unmarshal([]byte(out), &a); err != nil {
		t.Fatalf("%s: %q: %v", node, out, err)
	}
	return a.Status, a.Body
}

type row struct {
	Name, Detail string
	OK           bool
}

func TestFleet(t *testing.T) {
	l := setup(t)
	coord := coordDir
	ca := filepath.Join(l.dir, "ca.pem")
	store := []string{"--endpoint", l.endpoint, "--bucket", "sp-ledger", "--ca", ca, "--addr", l.addr,
		"--write-keys", filepath.Join(l.dir, "ledger-write.keys"), "--read-keys", filepath.Join(l.dir, "ledger-read.keys"), "--rounds", rounds}

	t.Run("F06_OutsideAFleet", func(t *testing.T) {
		for _, n := range nodes {
			if code, body := rpc(t, n, "GET", "/v1/fleet/identity"); code != 409 || !strings.Contains(string(body), "not_in_fleet") {
				t.Errorf("%s: %d %s", n, code, body)
			}
			if code, out, _ := run(t, nil, "docker", "exec", n, nodeBin+"/supapace", "node", "check"); code != 0 {
				t.Errorf("%s: node check: %s", n, out)
			}
		}
		// Control: a request the channel does not carry is refused before the daemon.
		// The channel carries a project's create and reads, and never its delete.
		req := []byte(`{"method":"DELETE","path":"/v1/projects/aaaaaaaaaaaaaaaaaaaa"}`)
		if code, out, _ := run(t, req, "docker", "exec", "-i", nodes[0], nodeBin+"/supapace", "fleet-rpc"); code != 2 || out != "" {
			t.Errorf("a project's delete over the channel: %d %q", code, out)
		}
	})

	t.Run("F02_StoreProbe", func(t *testing.T) {
		code, out, errOut := l.supapace(t, append([]string{"fleet", "store", "probe"}, store...)...)
		if code != 0 || !strings.Contains(out, `"ok":true`) {
			t.Fatalf("%d %s %s", code, out, errOut)
		}
		t.Logf("%s", out)
	})

	var rootPub string
	t.Run("RootInit", func(t *testing.T) {
		code, out, errOut := l.supapace(t, append([]string{"fleet", "root", "init", "--dir", coord, "--fleet", "f1"}, store...)...)
		var v struct {
			RootPub string `json:"root_pub"`
		}
		if code != 0 || json.Unmarshal([]byte(out), &v) != nil || len(v.RootPub) != 64 {
			t.Fatalf("%d %s %s", code, out, errOut)
		}
		rootPub = v.RootPub
	})
	if rootPub == "" {
		t.FailNow()
	}

	// initNode runs fleet init on node n with the ledger credential in keysFile.
	initNode := func(n, keysFile string, i int) (int, string, string) {
		keys, err := os.ReadFile(filepath.Join(l.dir, keysFile))
		if err != nil {
			t.Fatal(err)
		}
		cab, _ := os.ReadFile(ca)
		if code, _, errOut := run(t, keys, "docker", "exec", "-i", n, "sh", "-c", "umask 077 && cat >/root/ledger-read.keys"); code != 0 {
			t.Fatal(errOut)
		}
		if code, _, errOut := run(t, cab, "docker", "exec", "-i", n, "sh", "-c", "cat >/root/ledger-ca.pem"); code != 0 {
			t.Fatal(errOut)
		}
		defer run(t, nil, "docker", "exec", n, "rm", "-f", "/root/ledger-read.keys")
		return run(t, nil, "docker", "exec", n, nodeBin+"/supapaced", "fleet", "init", "--fleet", "f1", "--name", n,
			"--root-pub", rootPub, "--ledger-endpoint", l.endpoint, "--ledger-bucket", "sp-ledger", "--ledger-ca-file", "/root/ledger-ca.pem",
			"--ledger-read-keys", "/root/ledger-read.keys", "--public-addr", "192.0.2."+string(rune('1'+i)))
	}

	// F07: a node handed a credential that can write the ledger is not made a
	// member: fleet init shows, through the node's ledger job, that a write
	// with it is accepted, and keeps nothing. Control: the node's own read
	// credential (below).
	t.Run("F07_LedgerWriteKeysRefusedAtInit", func(t *testing.T) {
		code, out, errOut := initNode(nodes[0], "ledger-write.keys", 0)
		if code != 1 || out != "" || !strings.Contains(errOut, "not shown to be refused a write") || !strings.Contains(errOut, "not kept") {
			t.Fatalf("%d %s %s", code, out, errOut)
		}
		if code, body := rpc(t, nodes[0], "GET", "/v1/fleet/identity"); code != 409 || !strings.Contains(string(body), "not_in_fleet") {
			t.Errorf("a member after a refused init: %d %s", code, body)
		}
	})

	enrol := map[string]string{}
	requests := map[string]fleet.Request{}
	for i, n := range nodes {
		code, out, errOut := initNode(n, "ledger-read-"+n+".keys", i)
		var r fleet.Request
		if code != 0 || json.Unmarshal([]byte(out), &r) != nil {
			t.Fatalf("%s: fleet init: %d %s %s", n, code, out, errOut)
		}
		requests[n] = r
		rf := filepath.Join(coord, n+".request")
		os.WriteFile(rf, []byte(out), 0o600)
		enrol[n] = filepath.Join(coord, n+".enrolment")
		if code, out, errOut := l.supapace(t, "fleet", "root", "enrol", "--dir", coord, "--request", rf, "--out", enrol[n]); code != 0 {
			t.Fatalf("%s: enrol: %d %s %s", n, code, out, errOut)
		}
	}

	t.Run("F04_EnrolmentNotByTheRoot", func(t *testing.T) {
		_, other, _ := ed25519.GenerateKey(nil)
		o, err := requests[nodes[0]].Enrolment()
		if err != nil {
			t.Fatal(err)
		}
		b, err := fleet.Sign(other, o)
		if err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(coord, "forged.enrolment")
		os.WriteFile(f, b, 0o600)
		code, out, errOut := l.supapace(t, "fleet", "node", "add", "--dir", coord, "--enrolment", f, "--exec", channel(nodes[0]), "--rounds", rounds)
		if code != 1 || !strings.Contains(errOut, "not-root") {
			t.Errorf("%d %s %s", code, out, errOut)
		}
		// Nothing was published (control below: the root's enrolment is).
		code, out, _ = l.supapace(t, "fleet", "node", "list", "--dir", coord)
		if code != 0 || strings.Contains(out, nodes[0]) {
			t.Errorf("listed after a refused enrolment: %s", out)
		}
	})

	// grant attaches (or detaches) a policy of the ledger store to node A's
	// ledger credential, through the second implementation's admin client.
	grant := func(t *testing.T, op, policy string) {
		t.Helper()
		ak, _ := os.ReadFile(filepath.Join(l.dir, "ledger-read-"+nodes[0]+".keys"))
		admin, _ := os.ReadFile(filepath.Join(l.dir, "admin.keys"))
		img, _ := os.ReadFile(filepath.Join(l.dir, "client-image"))
		a := strings.Fields(string(admin))
		code, out, errOut := run(t, nil, "docker", "run", "--rm", "--label", "supapace.test=1", "--network", ledgerC+"-net",
			"-e", "MC_HOST_l=https://"+a[0]+":"+a[1]+"@"+l.addr, "--entrypoint", "mc", strings.TrimSpace(string(img)),
			"--insecure", "--quiet", "admin", "policy", op, "l", policy, "--user", strings.Fields(string(ak))[0])
		if code != 0 {
			t.Fatalf("policy %s %s: %d %s %s", op, policy, code, out, errOut)
		}
	}
	// refusedAdd: node add of node A is refused naming want; nothing is
	// published and no channel is kept.
	refusedAdd := func(t *testing.T, want string) {
		t.Helper()
		code, out, errOut := l.supapace(t, "fleet", "node", "add", "--dir", coord, "--enrolment", enrol[nodes[0]], "--exec", channel(nodes[0]), "--rounds", rounds)
		if code != 1 || !strings.Contains(errOut, want) {
			t.Errorf("%d %s %s", code, out, errOut)
		}
		if _, err := os.Stat(filepath.Join(coord, "nodes", nodes[0]+".json")); err == nil {
			t.Error("a channel was kept")
		}
		if code, out, _ := l.supapace(t, "fleet", "node", "list", "--dir", coord); code != 0 || strings.Contains(out, nodes[0]) {
			t.Errorf("listed after a refused add: %s", out)
		}
	}
	const secondOnly = "grants a credential rights for a while through the second implementation's admin client (FLEET_S3=second)"

	// F08: node add refuses a node whose ledger credential can write the ledger
	// (its rights grown at the store after fleet init): the node's probe shows
	// the write accepted, nothing is published and no channel is kept. Control:
	// the same node, its rights back to reading, is added in F03.
	t.Run("F08_NodeWhoseLedgerCredentialWritesRefused", func(t *testing.T) {
		if os.Getenv("FLEET_S3") != "second" {
			t.Skip(secondOnly)
		}
		grant(t, "attach", "ledger-write")
		defer grant(t, "detach", "ledger-write")
		refusedAdd(t, "ledger-read: the location accepted a write")
	})

	// F09: node add refuses a node whose ledger credential can delete from the
	// ledger, a version or by a delete marker, and write nothing: the node's
	// probe shows a delete not refused. Control: F03, as for F08.
	t.Run("F09_NodeWhoseLedgerCredentialDeletesRefused", func(t *testing.T) {
		if os.Getenv("FLEET_S3") != "second" {
			t.Skip(secondOnly)
		}
		grant(t, "attach", "ledger-delete")
		defer grant(t, "detach", "ledger-delete")
		refusedAdd(t, "ledger-read: a delete with this credential was not refused")
	})

	t.Run("F03_WritesRefused", func(t *testing.T) {
		for i, n := range nodes {
			code, out, errOut := l.supapace(t, "fleet", "node", "add", "--dir", coord, "--enrolment", enrol[n], "--exec", channel(n), "--rounds", rounds)
			var v struct {
				OK   bool
				Rows []row
			}
			if code != 0 || json.Unmarshal([]byte(out), &v) != nil || !v.OK {
				t.Fatalf("%s: node add: %d %s %s", n, code, out, errOut)
			}
			count := map[string]int{}
			for _, r := range v.Rows {
				t.Logf("%s: %-40s %v %s", n, r.Name, r.OK, r.Detail)
				if !r.OK {
					t.Errorf("%s: %s failed: %s", n, r.Name, r.Detail)
				}
				_, name, _ := strings.Cut(r.Name, ": ")
				count[name]++
				// A write credential's control: its own location took a write; the
				// ledger-read credential's: a listing with it was answered.
				if strings.HasSuffix(r.Name, "write-refused") && !strings.Contains(r.Detail, "own location accepted") &&
					!strings.Contains(r.Detail, "ledger-read: a create, a put, a delete marker and a version delete were refused (403); control: a listing with the same credential was answered") {
					t.Errorf("%s: %s without its control: %s", n, r.Name, r.Detail)
				}
			}
			// Each node: ledger-read, its ledger-read and its two write credentials
			// refused at the ledger; the second node also both directions at the
			// peer's location.
			want := map[string]int{"ledger-read": 1, "ledger-write-refused": 3}
			if i == 1 {
				want = map[string]int{"ledger-read": 2, "ledger-write-refused": 6, "peer-write-refused": 4}
			}
			for k, c := range want {
				if count[k] != c {
					t.Errorf("%s: %d rows %s, want %d", n, count[k], k, c)
				}
			}
		}
	})

	t.Run("F01_EnrolledAndListed", func(t *testing.T) {
		code, out, errOut := l.supapace(t, "fleet", "node", "list", "--dir", coord)
		var v struct {
			Nodes []struct {
				Node, State, Lost, Endpoint string
				Versions                    int
			}
		}
		if code != 0 || json.Unmarshal([]byte(out), &v) != nil || len(v.Nodes) != 2 {
			t.Fatalf("%d %s %s", code, out, errOut)
		}
		for i, n := range v.Nodes {
			if n.Node != nodes[i] || n.State != "valid" || n.Lost != "absent" || n.Versions != 1 || !strings.Contains(n.Endpoint, "s3"+string(rune('a'+i))) {
				t.Errorf("%+v", n)
			}
		}
		for _, n := range nodes {
			code, body := rpc(t, n, "GET", "/v1/fleet/identity")
			var id struct{ Enrolment, Reason string }
			if code != 200 || json.Unmarshal(body, &id) != nil || id.Enrolment != "valid" {
				t.Errorf("%s reads its enrolment: %d %s", n, code, body)
			}
		}
	})

	t.Run("F05_SecondVersionReported", func(t *testing.T) {
		other, _ := os.ReadFile(enrol[nodes[1]])
		l.putObject(t, fleet.EnrolKey(nodes[0]), other)
		code, out, _ := l.supapace(t, "fleet", "node", "list", "--dir", coord)
		var v struct {
			Nodes []struct {
				Node, State, Endpoint string
				Versions              int
			}
		}
		if code != 0 || json.Unmarshal([]byte(out), &v) != nil || len(v.Nodes) != 2 {
			t.Fatalf("%d %s", code, out)
		}
		if a := v.Nodes[0]; a.State != "valid" || a.Versions != 2 || !strings.Contains(a.Endpoint, "s3a") {
			t.Errorf("after a second version: %+v", a)
		}
		// Control: the other key is untouched.
		if b := v.Nodes[1]; b.Versions != 1 {
			t.Errorf("control: %+v", b)
		}
	})
}
