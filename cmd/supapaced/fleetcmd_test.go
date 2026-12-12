package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
)

func fleetNode(t *testing.T) (*osNode, []string) {
	n := newOffsiteNode(t)
	b, _ := json.Marshal(nodecfg.Default("sp.test"))
	n.write("etc/supapace/node.json", string(b), 0o644)
	rk := filepath.Join(t.TempDir(), "ledger-read.keys")
	a, s := randText(), randText()
	n.secrets = append(n.secrets, a, s)
	os.WriteFile(rk, []byte(a+"\n"+s+"\n"), 0o600)
	old := fleetSelfCheck
	fleetSelfCheck = func(context.Context, string) ([]jobio.ProbeRow, error) { return readOnlyRows(true, true), nil }
	t.Cleanup(func() { fleetSelfCheck = old })
	args := []string{"fleet", "init", "--fleet", "f1", "--name", "node-a", "--root-pub", strings.Repeat("ab", 32),
		"--ledger-endpoint", "https://ledger.example.test:9443", "--ledger-bucket", "sp-ledger", "--ledger-read-keys", rk,
		"--public-addr", "192.0.2.10"}
	return n, args
}

// fleet init needs a declared off-site store; it writes the membership once
// and prints the request, which the root can sign as an enrolment; fleet
// identity prints it again. No secret is printed.
func TestFleetInit(t *testing.T) {
	n, args := fleetNode(t)
	if code, _, errs := n.run("", args...); code != 1 || !strings.Contains(errs, "declared first") {
		t.Fatalf("without a declaration: %d %q", code, errs)
	}
	absent(t, n.p.FleetJSON())
	if code, _, errs := n.run("", n.setArgs()...); code != 0 {
		t.Fatalf("offsite set: %s", errs)
	}
	code, out, errs := n.run("", args...)
	if code != 0 {
		t.Fatalf("fleet init: %d %q", code, errs)
	}
	var r fleet.Request
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Fleet != "f1" || r.Node != "node-a" || r.Bucket != "sp-projects" ||
		r.Prefix != "node-a" || r.Domain != "sp.test" || len(r.PublicKey) != 64 || !strings.HasPrefix(r.Image, "sha256:") {
		t.Fatalf("request %q: %v", out, err)
	}
	if _, err := r.Enrolment(); err != nil {
		t.Errorf("the request is not an enrolment: %v", err)
	}
	for _, s := range n.secrets {
		if strings.Contains(out+errs, s) {
			t.Fatal("a secret was printed")
		}
	}
	if code, again, _ := n.run("", "fleet", "identity"); code != 0 || again != out {
		t.Errorf("identity: %d %q", code, again)
	}
	sealed, _ := os.ReadFile(n.p.FleetSealed())
	if code, _, errs := n.run("", args...); code != 1 || !strings.Contains(errs, "exists") {
		t.Errorf("a second init: %d %q", code, errs)
	}
	// The node's key and credential are the first init's: a second writes nothing.
	if again, _ := os.ReadFile(n.p.FleetSealed()); len(sealed) == 0 || !bytes.Equal(again, sealed) {
		t.Error("a second init changed fleet.sealed")
	}
	if m, in, err := offsite.LoadFleetMember(n.p); !in || err != nil || m.Ledger.Bucket != "sp-ledger" || !m.Ledger.PathStyle {
		t.Errorf("%+v %v %v", m, in, err)
	}
	for _, bad := range [][]string{{"--name", "Node A"}, {"--public-addr", "host"}, {"--root-pub", "xy"}} {
		n2, a2 := fleetNode(t)
		n2.run("", n2.setArgs()...)
		for i := 0; i+1 < len(a2); i++ {
			if a2[i] == bad[0] {
				a2[i+1] = bad[1]
			}
		}
		if code, _, _ := n2.run("", a2...); code != 1 {
			t.Errorf("%q: exit %d", bad, code)
		}
		absent(t, n2.p.FleetJSON())
	}
}

// A valid enrolment at the node's key is its own only while it names the
// node's key and its projects location: after the off-site store is declared
// again the node says its enrolment names another place. Control: the
// request it was signed from, and one that differs only in its image.
func TestOwnEnrolment(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	r := fleet.Request{Fleet: "f1", Node: "node-a", PublicKey: hex.EncodeToString(pub), Endpoint: "https://s3.example.test:9443",
		Bucket: "sp-projects", Prefix: "node-a", Domain: "sp.test", Addrs: []string{"192.0.2.10"},
		Image: "sha256:" + strings.Repeat("ab", 32), Arch: "amd64"}
	o, err := r.Enrolment()
	if err != nil {
		t.Fatal(err)
	}
	v := fleet.Verdict{State: fleet.Valid, Obj: &o}
	if st, why := ownEnrolment(r, v); st != "valid" || why != "" {
		t.Fatalf("control: %s %q", st, why)
	}
	upgraded := r
	upgraded.Image = "sha256:" + strings.Repeat("cd", 32)
	if st, _ := ownEnrolment(upgraded, v); st != "valid" {
		t.Errorf("another image: %s", st)
	}
	redeclared := r
	redeclared.Bucket = "sp-new-store"
	if st, why := ownEnrolment(redeclared, v); st != "invalid" || !strings.Contains(why, "bucket") {
		t.Errorf("another location: %s %q", st, why)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	rekeyed := r
	rekeyed.PublicKey = hex.EncodeToString(other)
	if st, why := ownEnrolment(rekeyed, v); st != "invalid" || !strings.Contains(why, "key") {
		t.Errorf("another key: %s %q", st, why)
	}
	// What the rule did not find valid is answered as it is.
	if st, why := ownEnrolment(r, fleet.Verdict{State: fleet.Unknown, Reason: fleet.ReasonUnreadable}); st != "unknown" || why != "unreadable" {
		t.Errorf("unknown: %s %q", st, why)
	}
}

// readOnlyRows is the daemon's answer with the two rows fleet init reads.
func readOnlyRows(read, refused bool) []jobio.ProbeRow {
	return []jobio.ProbeRow{{Name: "ledger-read", OK: read}, {Name: "ledger-write-refused", OK: refused, Detail: readOnlyLabel + "x"},
		{Name: "ledger-write-refused", OK: true, Detail: "projects-write: x"}}
}

// A node never keeps a ledger credential that can write the ledger: when the
// daemon's checks do not show it refused a write there (it was accepted, the
// row is missing, the credential does not read, the daemon is not reached),
// fleet init removes the membership it wrote and exits 1. Control: shown
// refused, the membership stays.
func TestFleetInit_LedgerCredentialThatWritesIsNotKept(t *testing.T) {
	for name, c := range map[string]struct {
		rows []jobio.ProbeRow
		err  error
		want string
	}{
		"writes":       {readOnlyRows(true, false), nil, "not shown to be refused"},
		"no row":       {readOnlyRows(true, true)[:1], nil, "no ledger-read rows"},
		"only another": {readOnlyRows(true, true)[2:], nil, "no ledger-read rows"},
		"cannot read":  {readOnlyRows(false, true), nil, "does not read"},
		"no daemon":    {nil, errors.New("the daemon could not be reached"), "did not run"},
		"control":      {readOnlyRows(true, true), nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			n, args := fleetNode(t)
			fleetSelfCheck = func(context.Context, string) ([]jobio.ProbeRow, error) { return c.rows, c.err }
			if code, _, errs := n.run("", n.setArgs()...); code != 0 {
				t.Fatalf("offsite set: %s", errs)
			}
			code, out, errs := n.run("", args...)
			if c.want == "" {
				if code != 0 || !strings.Contains(out, `"node": "node-a"`) {
					t.Fatalf("control: %d %q %q", code, out, errs)
				}
				if _, err := os.Stat(n.p.FleetSealed()); err != nil {
					t.Error(err)
				}
				return
			}
			if code != 1 || !strings.Contains(errs, c.want) || !strings.Contains(errs, "not kept") || out != "" {
				t.Errorf("%d %q %q", code, out, errs)
			}
			absent(t, n.p.FleetJSON())
			absent(t, n.p.FleetSealed())
		})
	}
}

// adminProbe asks the daemon's probe route over the admin socket, with no
// peer, and reads its rows; any other answer is an error.
func TestAdminProbe(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "admin.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	status, body := 200, `{"ok":false,"rows":[{"name":"ledger-read","ok":true,"detail":"d"}]}`
	var got string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 64)
		k, _ := r.Body.Read(b)
		got = r.Method + " " + r.URL.Path + " " + string(b[:k])
		w.WriteHeader(status)
		w.Write([]byte(body))
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	rows, err := adminProbe(t.Context(), sock)
	if err != nil || len(rows) != 1 || rows[0].Name != "ledger-read" || !rows[0].OK {
		t.Fatalf("%+v %v", rows, err)
	}
	if got != `POST /v1/fleet/probe {"peers":[]}` {
		t.Errorf("asked %q", got)
	}
	status, body = 409, "{\"code\":\"not_in_fleet\",\"message\":\"\x1b[2Kno\"}"
	if _, err := adminProbe(t.Context(), sock); err == nil || !strings.Contains(err.Error(), "409") || strings.Contains(err.Error(), "\x1b") {
		t.Errorf("409: %v", err)
	}
	if _, err := adminProbe(t.Context(), filepath.Join(t.TempDir(), "none.sock")); err == nil || !strings.Contains(err.Error(), "could not be reached") {
		t.Errorf("no daemon: %v", err)
	}
}
