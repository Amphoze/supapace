//go:build fleet

package fleet_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/s3x"
)

// The lab's helpers for the cases that create, serve and move projects, and
// one test of them on the fleet TestFleet made.

// coordDir is the coordinator's directory, one for the run: the cases of
// every test function work from it. FLEET_COORD names an empty directory of
// the caller's (mode 0700) to use and keep instead, for work on the lab after
// the run.
var coordDir string

func TestMain(m *testing.M) {
	if coordDir = os.Getenv("FLEET_COORD"); coordDir != "" {
		os.Exit(m.Run())
	}
	d, err := os.MkdirTemp("", "fleet-coord-")
	if err != nil {
		panic(err)
	}
	coordDir = d
	code := m.Run()
	os.RemoveAll(d)
	os.Exit(code)
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// nodeExec runs a command in a node's container.
func nodeExec(t *testing.T, node string, args ...string) (int, string, string) {
	t.Helper()
	return run(t, nil, "docker", append([]string{"exec", node}, args...)...)
}

// ledger is a client of the ledger's bucket under the ledger-write credential.
func (l lab) ledger(t *testing.T) *s3x.Client {
	t.Helper()
	k, err := os.ReadFile(filepath.Join(l.dir, "ledger-write.keys"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(k)), "\n")
	ca, _ := os.ReadFile(filepath.Join(l.dir, "ca.pem"))
	cl, err := s3x.New(s3x.Config{Endpoint: l.endpoint, Region: "us-east-1", Bucket: "sp-ledger", PathStyle: true,
		AccessKey: lines[0], SecretKey: lines[1], CAPEM: string(ca), Addrs: []netip.AddrPort{netip.MustParseAddrPort(l.addr)},
		Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

// putObject puts body at key in the ledger, as anyone who holds the
// ledger-write credential can: a second version, or bytes at a key not yet
// written.
func (l lab) putObject(t *testing.T, key string, body []byte) {
	t.Helper()
	if _, err := l.ledger(t).Put(context.Background(), key, body, nil, false); err != nil {
		t.Fatalf("put %s: %v", key, err)
	}
}

// stopLedger takes the ledger's store off its network: no node and no
// coordinator reaches it, and it keeps what it holds. The function answered
// puts it back and waits until it answers; it is also run at the test's end.
func (l lab) stopLedger(t *testing.T) (start func()) {
	t.Helper()
	net := ledgerC + "-net"
	if code, _, errOut := run(t, nil, "docker", "network", "disconnect", net, ledgerC); code != 0 {
		t.Fatalf("stopping the ledger: %s", errOut)
	}
	stopped := true
	start = func() {
		t.Helper()
		if !stopped {
			return
		}
		stopped = false
		addr := netip.MustParseAddrPort(l.addr).Addr().String()
		if code, _, errOut := run(t, nil, "docker", "network", "connect", "--ip", addr, net, ledgerC); code != 0 {
			t.Fatalf("starting the ledger: %s", errOut)
		}
		cl := l.ledger(t)
		for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
			_, _, err := cl.List(context.Background(), "nodes/", "")
			if err == nil {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("the ledger did not answer within a minute of its start: %v", err)
			}
		}
	}
	t.Cleanup(start)
	return start
}

// waitState waits until node shows the project in state.
func waitState(t *testing.T, node, ref, state string, within time.Duration) {
	t.Helper()
	var out string
	for deadline := time.Now().Add(within); ; time.Sleep(2 * time.Second) {
		var p struct{ State string }
		var code int
		code, out, _ = nodeExec(t, node, nodeBin+"/supapace", "project", "show", ref)
		if code == 0 && json.Unmarshal([]byte(out), &p) == nil && p.State == state {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: project %s is not %s within %s: %s", node, ref, state, within, out)
		}
	}
}

// jwks writes an issuer's key set of one new RSA key and returns the file.
func jwks(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	set, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "lab-1",
		"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}}})
	f := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(f, set, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// create creates a project on node through the coordinator, which publishes
// its claim, and returns its ref once the node serves it.
func (l lab) create(t *testing.T, node, name string) string {
	t.Helper()
	code, out, errOut := l.supapace(t, "fleet", "project", "create", "--dir", coordDir, "--node", node, "--name", name, "--issuer-jwks", jwks(t))
	var v struct {
		Node, Key string
		Epoch     int
		Project   struct{ Ref string }
	}
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v.Node != node || v.Epoch != 1 || len(v.Project.Ref) != 20 {
		t.Fatalf("fleet project create on %s: %d %s %s", node, code, out, errOut)
	}
	waitState(t, node, v.Project.Ref, "active", time.Minute)
	return v.Project.Ref
}

// A project created through the coordinator is served by its node and owned
// by it in the ledger: the node's claim, as the node handed it over, is the
// object the coordinator published. With the ledger stopped the coordinator
// names no owner (control: started again, it names the node).
func TestLab(t *testing.T) {
	l := setup(t)
	node, other := nodes[1], nodes[0]
	if _, err := os.Stat(filepath.Join(coordDir, "nodes", node+".json")); err != nil {
		t.Fatalf("the fleet's nodes are added by TestFleet, run before this test: %v", err)
	}
	ref := l.create(t, node, "lab")
	owner := func() (int, string) {
		code, out, _ := l.supapace(t, "fleet", "project", "list", "--dir", coordDir)
		var v struct {
			Projects []struct {
				Ref, Owner, State string
				Epoch             int
			}
		}
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			return code, ""
		}
		for _, p := range v.Projects {
			if p.Ref == ref && p.State == "valid" && p.Epoch == 1 {
				return code, p.Owner
			}
		}
		return code, ""
	}
	if code, o := owner(); code != 0 || o != node {
		t.Fatalf("the ledger's owner of %s: exit %d, %q, want %s", ref, code, o, node)
	}
	// The other node does not hold the project.
	if code, out, _ := nodeExec(t, other, nodeBin+"/supapace", "project", "show", ref); code == 0 {
		t.Errorf("%s shows a project created on %s: %s", other, node, out)
	}
	start := l.stopLedger(t)
	if _, o := owner(); o != "" {
		t.Errorf("an owner named with the ledger stopped: %q", o)
	}
	start()
	if code, o := owner(); code != 0 || o != node {
		t.Errorf("control, the ledger started again: exit %d, owner %q", code, o)
	}
	waitState(t, node, ref, "active", time.Minute)
}
