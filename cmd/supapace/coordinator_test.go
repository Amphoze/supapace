package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
)

// The channel carries the identity and probe requests and nothing else; a
// refused request never reaches the daemon. Control: an allowed one does,
// and its status and body come back as the daemon answered.
func TestFleetRPC_AllowList(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "admin.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		w.WriteHeader(409)
		w.Write([]byte(`{"code":"not_in_fleet"}`))
	})}
	go srv.Serve(ln)
	defer srv.Close()
	run := func(req string) (int, string) {
		var out, errOut bytes.Buffer
		code := fleetRPC(nil, client{sock: sock}, strings.NewReader(req), &out, &errOut)
		return code, out.String()
	}
	for _, req := range []string{
		`{"method":"POST","path":"/v1/projects/abcdefghij0123456789/restore","body":{}}`, `{"method":"DELETE","path":"/v1/projects/abcdefghij0123456789"}`,
		`{"method":"GET","path":"/v1/projects/abcdefghij0123456789/keys"}`, `{"method":"GET","path":"/v1/fleet/identity/../../projects"}`,
		`{"method":"get","path":"/v1/fleet/identity"}`, `{"method":"GET","path":"/v1/fleet/identity","x":1}`, `not json`,
		`{"method":"POST","path":"/v1/fleet/probe"}{"method":"POST","path":"/v1/projects"}`,
	} {
		if code, out := run(req); code != 2 || out != "" {
			t.Errorf("%s: %d %q", req, code, out)
		}
	}
	if len(got) != 0 {
		t.Fatalf("refused requests reached the daemon: %q", got)
	}
	code, out := run(`{"method":"POST","path":"/v1/fleet/probe","body":{"peers":[]}}`)
	var a rpcAnswer
	if code != 0 || json.Unmarshal([]byte(out), &a) != nil || a.Status != 409 || string(a.Body) != `{"code":"not_in_fleet"}` {
		t.Errorf("control: %d %q", code, out)
	}
	if len(got) != 1 || got[0] != "POST /v1/fleet/probe" {
		t.Errorf("%q", got)
	}
	// An unreachable daemon: exit 1.
	if code := fleetRPC(nil, client{sock: sock + ".none"}, strings.NewReader(`{"method":"GET","path":"/v1/fleet/identity"}`), &bytes.Buffer{}, &bytes.Buffer{}); code != 1 {
		t.Errorf("unreachable: %d", code)
	}
}

func TestFleetCoordinator_Usage(t *testing.T) {
	for _, v := range []string{"fleet root init", "fleet root enrol", "fleet node add", "fleet node list", "fleet-rpc"} {
		if commandUsage(v) == "" {
			t.Errorf("%s has no usage", v)
		}
	}
	for _, args := range [][]string{
		{"fleet", "root", "init"}, {"fleet", "root", "init", "--dir", "d", "--fleet", "F", "--endpoint", "https://x.example.test", "--bucket", "b", "--write-keys", "w", "--read-keys", "r"},
		{"fleet", "root", "enrol"}, {"fleet", "node", "add", "--dir", "d"}, {"fleet", "node", "list"},
		{"fleet", "node", "add", "--dir", "d", "--enrolment", "e", "--exec", "x", "--rounds", "0"},
	} {
		if out, errOut, code := runCLI(args...); code != 2 || out != "" || !strings.Contains(errOut, "usage:") {
			t.Errorf("%q: %d %q %q", args, code, out, errOut)
		}
	}
	// A directory without a fleet: exit 1.
	if _, errOut, code := runCLI("fleet", "node", "list", "--dir", t.TempDir()); code != 1 || !strings.Contains(errOut, "directory") {
		t.Errorf("no fleet: %d %q", code, errOut)
	}
}

// An enrolment signed by another key than the root is refused before
// anything is asked of the node or the store; control: the root's passes
// that step (and stops at a channel that does not answer).
func TestFleetNodeAdd_EnrolmentNotByTheRootRefused(t *testing.T) {
	dir := t.TempDir()
	root, other := genKey(t), genKey(t)
	f := coordFile{Fleet: "f1", RootPub: hex.EncodeToString(root.Public().(ed25519.PublicKey)),
		Ledger: ledgerLoc{Endpoint: "https://ledger.example.test:9443", Region: "us-east-1", PathStyle: true, Bucket: "sp-ledger", Addrs: []string{"127.0.0.1:1"}}}
	b, _ := json.Marshal(f)
	for n, v := range map[string]string{"fleet.json": string(b), writeKeyFile: "AKW\nsecret-w\n", readKeyFile: "AKR\nsecret-r\n"} {
		os.WriteFile(filepath.Join(dir, n), []byte(v), 0o600)
	}
	req := fleet.Request{Fleet: "f1", Node: "node-a", PublicKey: hex.EncodeToString(genKey(t).Public().(ed25519.PublicKey)),
		Endpoint: "https://s3.example.test:9443", Bucket: "sp-projects", Domain: "sp.test", Addrs: []string{"192.0.2.10"},
		Image: "sha256:" + strings.Repeat("ab", 32), Arch: "amd64"}
	o, err := req.Enrolment()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		key  ed25519.PrivateKey
		says string
	}{{other, "not-root"}, {root, "channel"}} {
		signed, err := fleet.Sign(c.key, o)
		if err != nil {
			t.Fatal(err)
		}
		ef := filepath.Join(t.TempDir(), "enrol")
		os.WriteFile(ef, signed, 0o644)
		_, errOut, code := runCLI("fleet", "node", "add", "--dir", dir, "--enrolment", ef, "--exec", "false")
		if code != 1 || !strings.Contains(errOut, c.says) {
			t.Errorf("%s: %d %q", c.says, code, errOut)
		}
	}
}

func genKey(t *testing.T) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// node add publishes an enrolment only as what the node behind the channel
// asks for now: a request changed on its way to the root (its location, its
// addresses) is refused although the name, the fleet and the key are the
// node's. Control: the node's own request passes that step (and stops at a
// store that does not answer).
func TestFleetNodeAdd_EnrolmentNotTheNodesRequestRefused(t *testing.T) {
	dir := t.TempDir()
	root := genKey(t)
	f := coordFile{Fleet: "f1", RootPub: hex.EncodeToString(root.Public().(ed25519.PublicKey)),
		Ledger: ledgerLoc{Endpoint: "https://ledger.example.test:9443", Region: "us-east-1", PathStyle: true, Bucket: "sp-ledger", Addrs: []string{"127.0.0.1:1"}}}
	b, _ := json.Marshal(f)
	for n, v := range map[string]string{"fleet.json": string(b), writeKeyFile: "AKW\nsecret-w\n", readKeyFile: "AKR\nsecret-r\n"} {
		os.WriteFile(filepath.Join(dir, n), []byte(v), 0o600)
	}
	node := fleet.Request{Fleet: "f1", Node: "node-a", PublicKey: hex.EncodeToString(genKey(t).Public().(ed25519.PublicKey)),
		Endpoint: "https://s3.example.test:9443", Bucket: "sp-projects", Prefix: "node-a", Domain: "sp.test", Addrs: []string{"192.0.2.10"},
		Image: "sha256:" + strings.Repeat("ab", 32), Arch: "amd64"}
	// The channel: a program that answers the node's identity, whatever it is asked.
	id := adminapi.FleetIdentity{Request: node, Enrolment: "absent",
		Location: adminapi.FleetLocation{Endpoint: node.Endpoint, Region: "us-east-1", PathStyle: true, Bucket: node.Bucket, Prefix: node.Prefix}}
	body, _ := json.Marshal(id)
	answer, _ := json.Marshal(rpcAnswer{Status: 200, Body: body})
	af := filepath.Join(dir, "answer.json")
	os.WriteFile(af, answer, 0o600)
	channel := filepath.Join(dir, "channel.sh")
	os.WriteFile(channel, []byte("#!/bin/sh\ncat >/dev/null\ncat "+af+"\n"), 0o700)

	add := func(signedFor fleet.Request) (int, string) {
		o, err := signedFor.Enrolment()
		if err != nil {
			t.Fatal(err)
		}
		signed, err := fleet.Sign(root, o)
		if err != nil {
			t.Fatal(err)
		}
		ef := filepath.Join(t.TempDir(), "enrol")
		os.WriteFile(ef, signed, 0o644)
		_, errOut, code := runCLI("fleet", "node", "add", "--dir", dir, "--enrolment", ef, "--exec", channel, "--rounds", "1")
		return code, errOut
	}
	for field, change := range map[string]func(*fleet.Request){
		"bucket":    func(r *fleet.Request) { r.Bucket = "sp-someone-elses" },
		"endpoint":  func(r *fleet.Request) { r.Endpoint = "https://elsewhere.example.test" },
		"prefix":    func(r *fleet.Request) { r.Prefix = "node-b" },
		"addresses": func(r *fleet.Request) { r.Addrs = []string{"198.51.100.1"} },
		"domain":    func(r *fleet.Request) { r.Domain = "other.test" },
	} {
		changed := node
		change(&changed)
		if code, errOut := add(changed); code != 1 || !strings.Contains(errOut, "not the enrolment's: its "+field+" differs") {
			t.Errorf("%s changed before the root signed: %d %q", field, code, errOut)
		}
	}
	if code, errOut := add(node); code != 1 || strings.Contains(errOut, "not the enrolment's") || !strings.Contains(errOut, "ledger") {
		t.Errorf("control: %d %q", code, errOut)
	}
	if ents, _ := os.ReadDir(filepath.Join(dir, "nodes")); len(ents) != 0 {
		t.Errorf("a channel was kept: %v", ents)
	}
}

// A node added earlier stays its enrolment's while its name, key and projects
// location do: a later image or address is not a difference, another
// location is, and so is a location answered beside a request that names the
// enrolment's.
func TestIdentityIs(t *testing.T) {
	req := fleet.Request{Fleet: "f1", Node: "node-a", PublicKey: hex.EncodeToString(genKey(t).Public().(ed25519.PublicKey)),
		Endpoint: "https://s3.example.test:9443", Bucket: "sp-projects", Prefix: "node-a", Domain: "sp.test", Addrs: []string{"192.0.2.10"},
		Image: "sha256:" + strings.Repeat("ab", 32), Arch: "amd64"}
	o, err := req.Enrolment()
	if err != nil {
		t.Fatal(err)
	}
	loc := adminapi.FleetLocation{Endpoint: req.Endpoint, Region: "us-east-1", PathStyle: true, Bucket: req.Bucket, Prefix: req.Prefix}
	if err := identityIs(&o, adminapi.FleetIdentity{Request: req, Location: loc}, false); err != nil {
		t.Fatalf("control: %v", err)
	}
	later := req
	later.Image, later.Addrs = "sha256:"+strings.Repeat("cd", 32), []string{"192.0.2.99"}
	if err := identityIs(&o, adminapi.FleetIdentity{Request: later, Location: loc}, true); err != nil {
		t.Errorf("a node upgraded since its enrolment: %v", err)
	}
	if err := identityIs(&o, adminapi.FleetIdentity{Request: later, Location: loc}, false); err == nil {
		t.Error("a new node with another image than its enrolment's passed")
	}
	moved := req
	moved.Bucket = "sp-new-store"
	if err := identityIs(&o, adminapi.FleetIdentity{Request: moved, Location: loc}, true); err == nil || !strings.Contains(err.Error(), "bucket") {
		t.Errorf("a node whose location changed: %v", err)
	}
	elsewhere := loc
	elsewhere.Bucket = "sp-probed-instead"
	if err := identityIs(&o, adminapi.FleetIdentity{Request: req, Location: elsewhere}, true); err == nil || !strings.Contains(err.Error(), "another projects location") {
		t.Errorf("a location beside the request's: %v", err)
	}
}

// The channel's table: every route of the table, by its pattern; a path
// outside it, a project route that is not listed (delete, restore, keys), a
// malformed ref or id, a query or a trailing "/" are refused.
func TestRPCAllow_Table(t *testing.T) {
	const ref = "abcdefghij0123456789"
	for _, r := range rpcRoutes {
		p := strings.NewReplacer("{ref}", ref, "{id}", "42").Replace(r.pattern)
		if !rpcAllow(r.method, p) {
			t.Errorf("%s %s refused", r.method, p)
		}
	}
	for _, c := range [][2]string{
		{"DELETE", "/v1/projects/" + ref}, {"POST", "/v1/projects/" + ref + "/restore"}, {"GET", "/v1/projects/" + ref + "/keys"},
		{"GET", "/v1/projects/" + ref + "/connection"}, {"POST", "/v1/projects/" + ref + "/purge"}, {"GET", "/v1/fleet/identity/"},
		{"GET", "/v1/projects/ABCDEFGHIJ0123456789"}, {"GET", "/v1/projects/" + ref + "x"}, {"GET", "/v1/operations/0"},
		{"GET", "/v1/operations/1x"}, {"GET", "/v1/projects?state=active"}, {"PUT", "/v1/projects/" + ref + "/move/bundle"},
		{"GET", "/v1/fleet/import/" + ref + "/bundle"}, {"POST", "/v1/fleet/import/" + ref + "/../../projects"}, {"get", "/v1/fleet/self"},
		{"POST", "/v1/fleet/resume/" + ref}, // the root socket's alone, never the channel's
	} {
		if rpcAllow(c[0], c[1]) {
			t.Errorf("%s %s allowed", c[0], c[1])
		}
	}
}

// A blob goes both ways through fleet-rpc in-process: a PUT of exactly its
// bound arrives whole; one byte over is refused before the daemon; a GET's
// answer is read back byte for byte; an answer over the caller's bound is an
// error; a JSON request on a blob route, and a blob on a JSON route, are refused.
func TestRPCBlob_RoundTrip(t *testing.T) {
	const ref = "abcdefghij0123456789"
	sock := filepath.Join(t.TempDir(), "admin.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var put []byte
	blob := bytes.Repeat([]byte{0, 1, 2, 0xff, '\n'}, 1000)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "PUT":
			put, _ = io.ReadAll(r.Body)
			w.WriteHeader(204)
		case "GET":
			w.Write(blob)
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	old := runChannel
	defer func() { runChannel = old }()
	runChannel = func(_ context.Context, _ nodeFile, stdin io.Reader, stdout io.Writer) error {
		if code := fleetRPC(nil, client{sock: sock}, stdin, stdout, io.Discard); code != 0 {
			return fmt.Errorf("fleet-rpc exit %d", code)
		}
		return nil
	}
	ctx, n := context.Background(), nodeFile{Exec: []string{"x"}}
	if err := rpcPutBlob(ctx, n, "/v1/fleet/import/"+ref+"/bundle", bytes.NewReader(make([]byte, fleet.MaxBundle)), fleet.MaxBundle); err != nil || len(put) != fleet.MaxBundle {
		t.Fatalf("a bundle at its bound: %v, %d bytes arrived", err, len(put))
	}
	put = nil
	if err := rpcPutBlob(ctx, n, "/v1/fleet/import/"+ref+"/bundle", bytes.NewReader(make([]byte, fleet.MaxBundle+1)), fleet.MaxBundle+1); err == nil || put != nil {
		t.Errorf("a bundle over its bound: %v", err)
	}
	// Over the bound past the caller's check: fleet-rpc itself refuses.
	var out bytes.Buffer
	req := fmt.Sprintf(`{"method":"PUT","path":"/v1/fleet/import/%s/bundle","body_bytes":%d}`+"\n", ref, fleet.MaxBundle+1)
	if code := fleetRPC(nil, client{sock: sock}, io.MultiReader(strings.NewReader(req), bytes.NewReader(make([]byte, fleet.MaxBundle+1))), &out, io.Discard); code != 2 || put != nil {
		t.Errorf("fleet-rpc took a bundle over its bound: %d", code)
	}
	var got bytes.Buffer
	if err := rpcGetBlob(ctx, n, "/v1/projects/"+ref+"/move/record", &got, fleet.MaxRecord); err != nil || !bytes.Equal(got.Bytes(), blob) {
		t.Errorf("get: %v, %d bytes", err, got.Len())
	}
	if err := rpcGetBlob(ctx, n, "/v1/projects/"+ref+"/move/record", io.Discard, int64(len(blob)-1)); err == nil {
		t.Error("an answer over the caller's bound was taken")
	}
	for _, req := range []string{
		`{"method":"GET","path":"/v1/projects/` + ref + `/move/bundle"}`,
		`{"method":"GET","path":"/v1/fleet/self","body_bytes":0}`,
		`{"method":"GET","path":"/v1/projects/` + ref + `/move/bundle","body_bytes":5}` + "\nhello",
	} {
		if code := fleetRPC(nil, client{sock: sock}, strings.NewReader(req), io.Discard, io.Discard); code != 2 {
			t.Errorf("%s: %d", req, code)
		}
	}
}
