package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
)

// createOn makes node n accept a create of ref as operation 7, hold its
// claim beside another create claim it holds (refB's), and end the operation
// done once its own claim reads valid in the ledger, as the create's step does.
func (f *testFleet) createOn(n, ref string) (body *json.RawMessage, keyOther string) {
	node := f.nodes[n]
	keyOther = f.hold(n, f.claim(n, refB))
	body = new(json.RawMessage)
	node.routes["POST /v1/projects"] = func(b json.RawMessage) (int, any) {
		*body = b
		f.hold(n, f.claim(n, ref))
		return 202, map[string]any{"ref": ref, "operation_id": 7}
	}
	node.routes["GET /v1/operations/7"] = func(json.RawMessage) (int, any) {
		st := "running"
		if v := f.read(fleet.ProjectKey(fleet.TypeClaim, ref, 1)); v.State == fleet.Valid {
			st = "done"
		}
		return 200, operation{ID: 7, Ref: ref, Kind: "create", State: st, Step: "10f"}
	}
	node.routes["GET /v1/projects/"+ref] = func(json.RawMessage) (int, any) {
		return 200, map[string]any{"ref": ref, "state": "active", "services": []string{}}
	}
	return body, keyOther
}

func fleetJWKS(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "jwks.json")
	os.WriteFile(p, []byte(`{"keys":[]}`), 0o600)
	return p
}

// The create publishes the claim of its own ref and no other token the node
// holds, tells the node, waits for the operation and prints the project with
// its key; the create flags reach the node as project create sends them.
func TestFleetProjectCreate_PublishesItsRefOnly(t *testing.T) {
	f := newTestFleet(t, "n1")
	body, keyOther := f.createOn("n1", refA)
	key := fleet.ProjectKey(fleet.TypeClaim, refA, 1)
	out, errOut, code := runCLI("fleet", "project", "create", "--dir", f.dir, "--name", "shop", "--node=n1",
		"--issuer-jwks", fleetJWKS(t), "--disk-quota", "2g")
	if code != 0 {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if f.read(key).State != fleet.Valid {
		t.Error("its claim is not valid")
	}
	if f.put(keyOther) || f.read(keyOther).State != fleet.Absent {
		t.Error("another ref's claim was published")
	}
	if got := f.nodes["n1"].published; len(got) != 1 || !slices.Equal(got[0], []string{key}) {
		t.Errorf("told of %q", got)
	}
	var sent struct {
		Name        string `json:"name"`
		DiskQuotaMB int    `json:"disk_quota_mb"`
	}
	if json.Unmarshal(*body, &sent) != nil || sent.Name != "shop" || sent.DiskQuotaMB != 2048 {
		t.Errorf("sent %s", *body)
	}
	var doc struct {
		Node, Key string
		Epoch     int
		Project   struct{ Ref string }
	}
	if json.Unmarshal([]byte(out), &doc) != nil || doc.Node != "n1" || doc.Key != key || doc.Epoch != 1 || doc.Project.Ref != refA {
		t.Errorf("%s", out)
	}
}

// --node of a node not in the directory, of one declared lost, or of one
// whose declaration cannot be read: refused before the node is asked
// anything. Control: the same node not declared creates (above).
func TestFleetProjectCreate_RefusesUnknownOrLostNode(t *testing.T) {
	for _, c := range []struct{ name, node, says string }{
		{"not in the directory", "n9", "not one of this fleet's nodes"},
		{"declared lost", "n1", "declared lost"},
		{"unreadable", "n1", "could not be read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newTestFleet(t, "n1")
			f.createOn("n1", refA)
			switch c.name {
			case "declared lost":
				f.at(f.sign(f.root, fleet.Object{Type: fleet.TypeLost, Fleet: testFleetName, Node: "n1", Enrol: fleet.HashOf(f.enrol["n1"])}))
			case "unreadable":
				f.b.fail = errors.New("connection refused")
			}
			_, errOut, code := runCLI("fleet", "project", "create", "--dir", f.dir, "--node", c.node, "--name", "shop", "--issuer-jwks", fleetJWKS(t))
			if code != 1 || !strings.Contains(errOut, c.says) {
				t.Fatalf("%d %q", code, errOut)
			}
			if len(f.nodes["n1"].asked) != 0 {
				t.Errorf("the node was asked %q", f.nodes["n1"].asked)
			}
		})
	}
}

// Another node's claim at the ref (the ref is taken): the create's claim is
// not published, the node's operation aborts and the command says so.
func TestFleetProjectCreate_RefTaken(t *testing.T) {
	f := newTestFleet(t, "n1", "n2")
	f.createOn("n1", refA)
	f.at(f.claim("n2", refA))
	f.nodes["n1"].routes["GET /v1/operations/7"] = func(json.RawMessage) (int, any) {
		return 200, operation{ID: 7, Ref: refA, Kind: "create", State: "aborted", Step: "10f", LastError: "ref_taken"}
	}
	_, errOut, code := runCLI("fleet", "project", "create", "--dir", f.dir, "--node", "n1", "--name", "shop", "--issuer-jwks", fleetJWKS(t))
	if code != 1 || !strings.Contains(errOut, "the create aborts") || !strings.Contains(errOut, "aborted") {
		t.Fatalf("%d %q", code, errOut)
	}
	if v := f.read(fleet.ProjectKey(fleet.TypeClaim, refA, 1)); v.Obj.Signer != "n2" {
		t.Error("the key changed hands")
	}
	if len(f.nodes["n1"].published) != 0 {
		t.Error("the node was told its claim is published")
	}
}

func TestFleetProjectCreate_NoWaitRefused(t *testing.T) {
	f := newTestFleet(t, "n1")
	f.createOn("n1", refA)
	_, errOut, code := runCLI("fleet", "project", "create", "--dir", f.dir, "--node", "n1", "--name", "shop", "--issuer-jwks", fleetJWKS(t), "--no-wait")
	if code != 2 || !strings.Contains(errOut, "--no-wait") || len(f.nodes["n1"].asked) != 0 {
		t.Fatalf("%d %q", code, errOut)
	}
}

// list reads owners from the ledger, also of a node that does not answer;
// a deleted project is marked; movable is the owner's word on Storage, or
// unknown when the owner does not answer; the name is the owner's answer.
func TestFleetProjectList_OwnersFromTheLedger(t *testing.T) {
	f := newTestFleet(t, "n1", "n2")
	f.at(f.claim("n1", refA))
	f.at(f.tomb("n1", refB, f.at(f.claim("n1", refB))))
	f.at(f.claim("n1", refC))
	f.at(f.claim("n2", refD))
	f.b.raw(fleet.ProjectKey(fleet.TypeClaim, "eeeeeeeeeeeeeeeeeee5", 1), []byte("squatted"))
	f.nodes["n2"].down = true
	f.nodes["n1"].routes["GET /v1/fleet/self"] = func(json.RawMessage) (int, any) {
		return 200, map[string]any{"node": "n1", "admission": map[string]int{"free_slices": 3}}
	}
	for ref, svc := range map[string][]string{refA: {"realtime"}, refC: {"storage"}} {
		f.nodes["n1"].routes["GET /v1/projects/"+ref] = func(json.RawMessage) (int, any) { return 200, map[string]any{"name": "p1", "services": svc} }
	}
	out, errOut, code := runCLI("fleet", "project", "list", "--dir", f.dir)
	if code != 0 {
		t.Fatalf("%d %q", code, errOut)
	}
	var doc struct {
		Projects []listedProject
		Nodes    []listedNodeCap
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	want := []listedProject{
		{Ref: refA, State: "valid", Owner: "n1", Epoch: 1, Movable: "yes", Name: "p1"},
		{Ref: refB, State: "valid", Owner: "n1", Epoch: 1, Deleted: true},
		{Ref: refC, State: "valid", Owner: "n1", Epoch: 1, Movable: "no (storage)", Name: "p1"},
		{Ref: refD, State: "valid", Owner: "n2", Epoch: 1, Movable: "unknown"},
		{Ref: "eeeeeeeeeeeeeeeeeee5", State: "invalid", Reason: "malformed"},
	}
	if !slices.Equal(doc.Projects, want) {
		t.Errorf("%+v", doc.Projects)
	}
	if len(doc.Nodes) != 2 || string(doc.Nodes[0].Admission) != `{"free_slices":3}` || doc.Nodes[1].Error == "" {
		t.Errorf("%+v", doc.Nodes)
	}
}

// An unanswered read names no owner: a later claim (refA) or the tombstone
// (refB) that cannot be read leaves the project unknown, without the owner of
// the epoch before. A delete marker over a valid claim (refC) hides nothing.
func TestFleetProjectList_UnknownNamesNoOwner(t *testing.T) {
	f := newTestFleet(t, "n1", "n2")
	claimA := f.at(f.claim("n1", refA))
	rel := f.at(f.token("n1", fleet.Object{Type: fleet.TypeRelease, Ref: refA, Epoch: 1, Target: "n2", Auth: fleet.HashOf(claimA), LSN: "0/16B3748"}))
	f.at(f.token("n2", fleet.Object{Type: fleet.TypeClaim, Ref: refA, Epoch: 2, Kind: fleet.KindMove, Auth: fleet.HashOf(rel)}))
	f.b.failGet = fleet.ProjectKey(fleet.TypeClaim, refA, 2)
	f.at(f.claim("n1", refC))
	f.b.del(fleet.ProjectKey(fleet.TypeClaim, refC, 1))
	f.nodes["n1"].down, f.nodes["n2"].down = true, true
	out, errOut, code := runCLI("fleet", "project", "list", "--dir", f.dir)
	if code != 0 {
		t.Fatalf("%d %q", code, errOut)
	}
	var doc struct{ Projects []listedProject }
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	want := []listedProject{
		{Ref: refA, State: "unknown", Reason: "unreadable"},
		{Ref: refC, State: "valid", Owner: "n1", Epoch: 1, Movable: "unknown"},
	}
	if !slices.Equal(doc.Projects, want) {
		t.Errorf("%+v", doc.Projects)
	}

	g := newTestFleet(t, "n1")
	g.at(g.claim("n1", refB))
	g.b.raw(fleet.ProjectKey(fleet.TypeTomb, refB, 1), []byte("x"))
	g.b.failGet = fleet.ProjectKey(fleet.TypeTomb, refB, 1)
	out, _, _ = runCLI("fleet", "project", "list", "--dir", g.dir)
	json.Unmarshal([]byte(out), &doc)
	if want := []listedProject{{Ref: refB, State: "unknown", Reason: "unreadable"}}; !slices.Equal(doc.Projects, want) {
		t.Errorf("%+v", doc.Projects)
	}
}

// A node that stops answering ends the wait after the outage bound, with the
// way to follow the operation (control: the create above, which answers).
func TestFleetProjectCreate_NodeOutageEndsTheWait(t *testing.T) {
	f := newTestFleet(t, "n1")
	f.createOn("n1", refA)
	post := f.nodes["n1"].routes["POST /v1/projects"]
	f.nodes["n1"].routes["POST /v1/projects"] = func(b json.RawMessage) (int, any) {
		f.nodes["n1"].down = true
		return post(b)
	}
	old := fleetOutage
	t.Cleanup(func() { fleetOutage = old })
	fleetOutage = 0
	type res struct {
		errOut string
		code   int
	}
	done := make(chan res, 1)
	go func() {
		_, errOut, code := runCLI("fleet", "project", "create", "--dir", f.dir, "--node", "n1", "--name", "shop", "--issuer-jwks", fleetJWKS(t))
		done <- res{errOut, code}
	}()
	select {
	case r := <-done:
		if r.code != 1 || !strings.Contains(r.errOut, "unreachable") || !strings.Contains(r.errOut, "fleet ledger sync") {
			t.Fatalf("%d %q", r.code, r.errOut)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the wait has no end while the node does not answer")
	}
}
