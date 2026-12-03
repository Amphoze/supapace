package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
)

// fleetDaemon is a node in a fleet whose daemon runs its ledger jobs on a
// fake agent: each job is answered from what the fake ledger holds and from
// which credentials (by access key) can write where.
type fleetDaemon struct {
	n      *osNode
	w      *resolverWorld
	ag     *jobAgent
	o      ops
	root   ed25519.PrivateKey
	ledger map[string][]byte // key → the one version it holds

	mu       sync.Mutex
	writes   map[string]bool // "<access key> <endpoint>/<bucket>": a write there is accepted
	unread   bool            // every read answers its key as unknown
	asMode   string          // when set, a readonly job answers this mode
	jobsSeen []agent.JobSpec
}

func newFleetDaemon(t *testing.T) *fleetDaemon {
	t.Helper()
	n, args := fleetNode(t)
	_, root, _ := ed25519.GenerateKey(nil)
	for i := range args {
		if args[i] == "--root-pub" {
			args[i+1] = hex.EncodeToString(root.Public().(ed25519.PublicKey))
		}
	}
	if code, _, errs := n.run("", n.setArgs()...); code != 0 {
		t.Fatalf("offsite set: %s", errs)
	}
	if code, _, errs := n.run("", args...); code != 0 {
		t.Fatalf("fleet init: %s", errs)
	}
	w, _, _ := fleetWorld(t)
	w.set(func(w *resolverWorld) { w.decl.Endpoint = "https://s3.example.test:9443" })
	w.r.round(t.Context())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.r.run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	w.r.roundNow(ctx)
	f := &fleetDaemon{n: n, w: w, root: root, ag: &jobAgent{script: map[string]func(context.Context, agent.JobSpec) (agent.JobResult, error){}},
		ledger: map[string][]byte{}, writes: map[string]bool{}}
	f.ag.script["ledger/ledger"] = f.job(t)
	f.o = ops{d: &daemon{p: n.p, be: &backend{fleet: &ledgerJobs{ag: f.ag, res: w.r}}}}
	return f
}

// key is the access key of a keys file of the node ("projects-write-keys", …)
// or, for "ledger-read", of its ledger credential.
func (f *fleetDaemon) key(t *testing.T, name string) string {
	t.Helper()
	if name == "ledger-read" {
		return f.n.secrets[len(f.n.secrets)-2]
	}
	b, err := os.ReadFile(f.n.keys[name])
	if err != nil {
		t.Fatal(err)
	}
	return strings.SplitN(string(b), "\n", 2)[0]
}

func (f *fleetDaemon) canWrite(ak, endpoint, bucket string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes[ak+" "+endpoint+"/"+bucket] = true
}

func (f *fleetDaemon) job(t *testing.T) func(context.Context, agent.JobSpec) (agent.JobResult, error) {
	return func(_ context.Context, j agent.JobSpec) (agent.JobResult, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.jobsSeen = append(f.jobsSeen, j)
		in, err := jobio.ParseInput(j.Input)
		if err != nil {
			return agent.JobResult{}, err
		}
		ak := strings.SplitN(string(j.Cred), "\n", 2)[0]
		at := j.Env["SUPAPACE_S3_ENDPOINT"] + "/" + j.Env["SUPAPACE_S3_BUCKET"]
		r := jobio.LedgerResult{OK: true, Mode: in.Repl.Mode}
		if in.Repl.Mode == "readonly" && f.asMode != "" {
			r.Mode = f.asMode
		}
		switch in.Repl.Mode {
		case "read":
			for _, k := range in.LedgerKeys {
				lk := jobio.LedgerKey{Key: k}
				switch b, ok := f.ledger[k]; {
				case f.unread:
					lk.Unknown = "unreadable"
				case ok:
					lk.Versions = []jobio.LedgerVersion{{VersionID: "v1", Size: int64(len(b)), Body: b}}
				}
				r.Keys = append(r.Keys, lk)
			}
		case "readonly", "refused":
			row := jobio.ProbeRow{Name: "write-refused", OK: !f.writes[ak+" "+at], Detail: "refused"}
			if !row.OK {
				row.Detail = "the location accepted a write with this credential"
			}
			r.Rows = []jobio.ProbeRow{row}
		}
		return agent.JobResult{Result: resultLine(t, r)}, nil
	}
}

func (f *fleetDaemon) jobs() []agent.JobSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.jobsSeen)
}

func rowCounts(rows []jobio.ProbeRow) map[string]int {
	c := map[string]int{}
	for _, r := range rows {
		c[r.Name]++
	}
	return c
}

const ledgerAt = "https://ledger.example.test:9443/sp-ledger"

// The probe route proves the node's ledger-read credential cannot write the
// ledger: a readonly job, with that credential alone, at the ledger alone
// (no own location, the ledger's addresses only). A credential that can write
// there fails that row and only that row. Control: refused, every row passes.
func TestFleetProbe_LedgerReadCredentialRefusedAWrite(t *testing.T) {
	f := newFleetDaemon(t)
	rows, err := f.o.FleetProbe(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := rowCounts(rows); c["ledger-read"] != 1 || c["ledger-write-refused"] != 3 || len(rows) != 4 {
		t.Fatalf("rows %+v", rows)
	}
	for _, r := range rows {
		if !r.OK {
			t.Errorf("control: %+v", r)
		}
	}
	var ro []agent.JobSpec
	for _, j := range f.jobs() {
		if strings.Contains(string(j.Input), `"mode":"readonly"`) {
			ro = append(ro, j)
		}
	}
	if len(ro) != 1 {
		t.Fatalf("%d readonly jobs", len(ro))
	}
	j := ro[0]
	if ak := strings.SplitN(string(j.Cred), "\n", 2)[0]; ak != f.key(t, "ledger-read") {
		t.Errorf("the readonly job holds another credential than the ledger-read one")
	}
	if at := j.Env["SUPAPACE_S3_ENDPOINT"] + "/" + j.Env["SUPAPACE_S3_BUCKET"]; at != ledgerAt || fmt.Sprint(j.Addrs) != "["+addrL+"]" {
		t.Errorf("the readonly job runs at %s with %v", at, j.Addrs)
	}
	for k := range j.Env {
		if strings.HasPrefix(k, "SUPAPACE_S3_OWN_") {
			t.Errorf("the readonly job has an own location: %s", k)
		}
	}

	f.canWrite(f.key(t, "ledger-read"), "https://ledger.example.test:9443", "sp-ledger")
	rows, err = f.o.FleetProbe(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	bad := 0
	for _, r := range rows {
		if !r.OK {
			bad++
			if r.Name != "ledger-write-refused" || !strings.HasPrefix(r.Detail, readOnlyLabel) {
				t.Errorf("failed row %+v", r)
			}
		}
	}
	if bad != 1 {
		t.Errorf("%d rows failed, want 1: %+v", bad, rows)
	}
	if err := readOnlyShown(rows, nil); err == nil {
		t.Error("fleet init would keep a ledger credential that writes")
	}
}

// A ledger job that answers another mode than it was asked is not believed:
// a readonly job answering as a write probe with a passing row fails the
// ledger-read credential's row, and fleet init would keep nothing. Control:
// TestFleetProbe_LedgerReadCredentialRefusedAWrite, the mode answered.
func TestFleetProbe_JobAnsweringAnotherModeNotBelieved(t *testing.T) {
	f := newFleetDaemon(t)
	f.asMode = "refused"
	rows, err := f.o.FleetProbe(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		ro := r.Name == "ledger-write-refused" && strings.HasPrefix(r.Detail, readOnlyLabel)
		if ro && (r.OK || !strings.Contains(r.Detail, "answered another mode")) || !ro && !r.OK {
			t.Errorf("%+v", r)
		}
	}
	if err := readOnlyShown(rows, nil); err == nil {
		t.Error("fleet init would keep a credential no job was shown to have probed")
	}
}

// Each of the node's two write credentials is refused at the ledger with its
// own location as the control: the job holds that credential, runs at the
// ledger and carries the credential's own bucket as SUPAPACE_S3_OWN_*. A
// write credential that can write the ledger fails its row.
func TestFleetProbe_WriteCredentialsAtTheLedger(t *testing.T) {
	f := newFleetDaemon(t)
	f.canWrite(f.key(t, "cp-write-keys"), "https://ledger.example.test:9443", "sp-ledger")
	rows, err := f.o.FleetProbe(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"projects-write: refused": true, "cp-write: the location accepted a write with this credential": false}
	for _, r := range rows {
		if ok, in := want[r.Detail]; in {
			if r.OK != ok {
				t.Errorf("%+v", r)
			}
			delete(want, r.Detail)
		}
	}
	if len(want) != 0 {
		t.Errorf("rows missing: %v in %+v", want, rows)
	}
	own := map[string]string{}
	for _, j := range f.jobs() {
		if !strings.Contains(string(j.Input), `"mode":"refused"`) {
			continue
		}
		ak := strings.SplitN(string(j.Cred), "\n", 2)[0]
		own[ak] = j.Env["SUPAPACE_S3_OWN_BUCKET"] + "/" + j.Env["SUPAPACE_S3_OWN_PREFIX"] + " at " +
			j.Env["SUPAPACE_S3_ENDPOINT"] + "/" + j.Env["SUPAPACE_S3_BUCKET"]
	}
	if own[f.key(t, "projects-write-keys")] != "sp-projects/node-a at "+ledgerAt || own[f.key(t, "cp-write-keys")] != "sp-cp/node-a at "+ledgerAt ||
		len(own) != 2 {
		t.Errorf("refused jobs: %v", own)
	}
}

// The ledger-read row: a key read (absent counts) passes; a read the ledger
// did not answer fails; the daemon's files without a fleet: not in a fleet.
func TestFleetProbe_LedgerRead(t *testing.T) {
	f := newFleetDaemon(t)
	f.unread = true
	rows, err := f.o.FleetProbe(t.Context(), nil)
	if err != nil || len(rows) == 0 || rows[0].Name != "ledger-read" || rows[0].OK {
		t.Errorf("an unanswered read: %+v %v", rows, err)
	}
	os.Remove(f.n.p.FleetJSON())
	if _, err := f.o.FleetProbe(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "no fleet") {
		t.Errorf("not in a fleet: %v", err)
	}
}

// enrolment is node's enrolment signed by key, for fleet, at the location
// https://s3b.example.test:9443/sp-projects-b, prefix node.
func enrolment(t *testing.T, key ed25519.PrivateKey, fleetName, node string) []byte {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(nil)
	r := fleet.Request{Fleet: fleetName, Node: node, PublicKey: hex.EncodeToString(pub), Endpoint: "https://s3b.example.test:9443",
		Bucket: "sp-projects-b", Prefix: node, Domain: "sp.test", Addrs: []string{"192.0.2.20"}, Image: "sha256:" + strings.Repeat("ab", 32), Arch: "amd64"}
	o, err := r.Enrolment()
	if err != nil {
		t.Fatal(err)
	}
	b, err := fleet.Sign(key, o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The probe reaches a peer only where an enrolment its root signed for
// another node of its fleet says that node is: an enrolment signed by
// another key, of another fleet, of the node itself, an object of another
// type and bytes that are no object are refused before any job runs or any
// address is added. Control: the root's enrolment of node-b is probed, at
// the enrolment's endpoint, bucket and prefix, with the region and CA given.
func TestFleetProbe_PeerOnlyAsEnrolledByTheRoot(t *testing.T) {
	f := newFleetDaemon(t)
	_, other, _ := ed25519.GenerateKey(nil)
	lost, err := fleet.Sign(f.root, fleet.Object{Type: fleet.TypeLost, Fleet: "f1", Node: "node-b", Enrol: fleet.HashOf([]byte("x"))})
	if err != nil {
		t.Fatal(err)
	}
	installs, _ := f.w.counts()
	for name, b := range map[string][]byte{
		"another key":   enrolment(t, other, "f1", "node-b"),
		"another fleet": enrolment(t, f.root, "f2", "node-b"),
		"this node":     enrolment(t, f.root, "f1", "node-a"),
		"a declaration": lost,
		"no object":     []byte("https://203.0.113.9:8200"),
	} {
		_, err := f.o.FleetProbe(t.Context(), []adminapi.FleetPeer{{Enrolment: enrolment(t, f.root, "f1", "node-c"), Region: "r"}, {Enrolment: b, Region: "r"}})
		if !errors.Is(err, adminapi.ErrPeerRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n, _ := f.w.counts(); len(f.jobs()) != 0 || n != installs {
		t.Fatalf("a refused probe ran %d jobs, %d installs", len(f.jobs()), n-installs)
	}
	rows, err := f.o.FleetProbe(t.Context(), []adminapi.FleetPeer{{Enrolment: enrolment(t, f.root, "f1", "node-b"), Region: "eu-1", CAPEM: "PEM"}})
	if err != nil {
		t.Fatal(err)
	}
	if c := rowCounts(rows); c["peer-write-refused"] != 2 || len(rows) != 6 {
		t.Fatalf("rows %+v", rows)
	}
	at := 0
	for _, j := range f.jobs() {
		if j.Env["SUPAPACE_S3_ENDPOINT"] != "https://s3b.example.test:9443" {
			continue
		}
		at++
		if j.Env["SUPAPACE_S3_BUCKET"] != "sp-projects-b" || j.Env["SUPAPACE_S3_PREFIX"] != "node-b" || j.Env["SUPAPACE_S3_REGION"] != "eu-1" ||
			string(j.Files["ca.pem"]) != "PEM" {
			t.Errorf("the peer's job: %v", j.Env)
		}
	}
	if at != 2 {
		t.Errorf("%d jobs at the peer, want 2", at)
	}
}
