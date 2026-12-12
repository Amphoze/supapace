package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
)

func init() {
	fleetVerbs["fleet project create"] = fleetProjectCreate
	fleetVerbs["fleet project list"] = fleetProjectList
}

// cutFlag takes --name VALUE (or --name=VALUE, one dash too) out of args.
func cutFlag(args []string, name string) (val string, rest []string, err error) {
	seen := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		f := strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
		switch {
		case f == name && strings.HasPrefix(a, "-"):
			if i+1 == len(args) {
				return "", nil, fmt.Errorf("flag needs an argument: -%s", name)
			}
			val, i = args[i+1], i+1
		case strings.HasPrefix(f, name+"=") && strings.HasPrefix(a, "-"):
			val = f[len(name)+1:]
		default:
			rest = append(rest, a)
			continue
		}
		if seen {
			return "", nil, fmt.Errorf("-%s given twice", name)
		}
		seen = true
	}
	return val, rest, nil
}

// fleetProjectCreate creates a project on the node named, publishes that
// project's create claim (and no other token of the node) once the node
// holds it, and waits for the create to end. The node routes the project only
// after it reads its own claim back valid.
func fleetProjectCreate(c fleetCall) int {
	dir, rest, err := cutFlag(c.args, "dir")
	if err != nil {
		return c.usage("%v", err)
	}
	node, rest, err := cutFlag(rest, "node")
	if err != nil {
		return c.usage("%v", err)
	}
	cl, err := parse(append([]string{"project", "create"}, rest...))
	var ue usageError
	switch {
	case errors.Is(err, errHelp):
		io.WriteString(c.stdout, "usage:\n"+commandUsage(c.verb))
		return 0
	case errors.As(err, &ue):
		return c.usage("%v", strings.TrimPrefix(err.Error(), "project create: "))
	case err != nil:
		return c.usage("%v", err)
	case dir == "" || node == "":
		return c.usage("--dir and --node are required")
	case cl.wait == "":
		return c.usage("--no-wait is not taken: the command publishes the project's claim while the create runs")
	}
	co, err := loadCoord(dir)
	if err != nil {
		return c.fail(err)
	}
	nodes, err := co.nodes()
	if err != nil {
		return c.fail(err)
	}
	n, ok := nodes[node]
	if !ok {
		return c.fail(fmt.Errorf("node %s is not one of this fleet's nodes (%s/nodes/)", node, dir))
	}
	l, _, err := openLedger(co)
	if err != nil {
		return c.fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch v := l.Read(ctx, fleet.LostKey(node)); v.State {
	case fleet.Valid:
		return c.fail(fmt.Errorf("node %s is declared lost: nothing is created on it", node))
	case fleet.Unknown:
		return c.fail(fmt.Errorf("whether node %s is declared lost could not be read (%s); try again", node, v.Reason))
	}
	var acc struct {
		Ref         string `json:"ref"`
		OperationID int64  `json:"operation_id"`
	}
	if err := rpc(ctx, n, "POST", "/v1/projects", cl.body, &acc); err != nil {
		return c.fail(err)
	}
	if !rpcRefRE.MatchString(acc.Ref) || acc.OperationID <= 0 {
		return c.fail(errors.New("the node's answer names no project and operation"))
	}
	key := fleet.ProjectKey(fleet.TypeClaim, acc.Ref, 1)
	follow := fmt.Sprintf("operation %d continues on node %s; run this command's publication with 'supapace fleet ledger sync --dir %s'",
		acc.OperationID, node, dir)
	say(c.stderr, "project %s: operation %d on node %s; its claim is %s", acc.Ref, acc.OperationID, node, key)
	settled := false // the claim's key holds an object: this one or another's
	var op operation
	var down time.Time // start of the node's current outage
	for {
		if !settled {
			if settled, err = publishOwn(ctx, c, l, n, node, key); err != nil {
				say(c.stderr, "%v; %s", err, follow)
				return 1
			}
		}
		var b json.RawMessage
		if err := rpc(ctx, n, "GET", "/v1/operations/"+strconv.FormatInt(acc.OperationID, 10), nil, &b); err != nil {
			if ctx.Err() != nil {
				say(c.stderr, "interrupted; %s", follow)
				return 130
			}
			if down.IsZero() {
				down = time.Now()
				say(c.stderr, "%v; still waiting", err)
			}
			if time.Since(down) > fleetOutage {
				say(c.stderr, "node %s unreachable for %v; %s", node, fleetOutage, follow)
				return 1
			}
		} else if err := json.Unmarshal(b, &op); err != nil {
			return c.fail(fmt.Errorf("the node's operation: %w", err))
		} else {
			down = time.Time{}
		}
		if slices.Contains([]string{"done", "failed", "aborted", "superseded"}, op.State) {
			break
		}
		select {
		case <-ctx.Done():
			say(c.stderr, "interrupted; %s", follow)
			return 130
		case <-time.After(fleetPoll):
		}
	}
	if op.State != "done" {
		summary(c.stderr, op)
		return 1
	}
	// Done: the node read its claim valid; the coordinator reads it too.
	if v := l.Read(ctx, key); v.State != fleet.Valid || v.Obj.Signer != node {
		return c.fail(fmt.Errorf("project %s was created on node %s, but its claim %s is %s (%s)", acc.Ref, node, key, v.State, v.Reason))
	}
	var p json.RawMessage
	if err := rpc(ctx, n, "GET", "/v1/projects/"+acc.Ref, nil, &p); err != nil {
		return c.fail(err)
	}
	c.json(map[string]any{"node": node, "key": key, "epoch": 1, "project": p})
	return 0
}

// publishOwn publishes the create claim at key if node holds it pending, and
// tells the node. settled: the key now holds an object (this claim, or
// another node's, in which case the node's create aborts). A refusal of the
// rule ends the command; an unanswered read waits for the next round.
func publishOwn(ctx context.Context, c fleetCall, l *fleet.Ledger, n nodeFile, node, key string) (settled bool, err error) {
	toks, err := fetchPending(ctx, n)
	if err != nil {
		return false, nil // the operation's poll reports the node's outage
	}
	for _, t := range toks {
		o, derr := decodeToken(node, t.Body)
		if derr != nil || o.Key != key {
			continue // another project's token, or not a token of this node: not this command's
		}
		if o.Type != fleet.TypeClaim || o.Kind != fleet.KindCreate {
			return false, fmt.Errorf("the node holds a %s %s at %s, not a create claim", o.Kind, o.Type, key)
		}
		out, v, err := publish(ctx, l, t.Body)
		switch {
		case out == fleet.Lost:
			say(c.stderr, "the ref is another node's (%s holds an object that is %s): the create aborts", key, v.State)
			return true, nil
		case err != nil && v.State == fleet.Unknown:
			say(c.stderr, "%s not published yet: %v; still waiting", key, err)
			return false, nil
		case err != nil:
			return false, fmt.Errorf("%s not published: %w", key, err)
		}
		if _, err := markPublished(ctx, n, []string{key}); err != nil {
			say(c.stderr, "node %s not told (it reads its key itself): %v", node, err)
		}
		say(c.stderr, "published %s", key)
		return true, nil
	}
	return false, nil
}

type listedProject struct {
	Ref        string `json:"ref"`
	State      string `json:"state"` // of the owner's claim: valid, or why there is no owner
	Reason     string `json:"reason,omitempty"`
	Owner      string `json:"owner,omitempty"`
	Epoch      uint64 `json:"epoch,omitempty"`
	Deleted    bool   `json:"deleted"`
	ReleasedTo string `json:"released_to,omitempty"`
	Movable    string `json:"movable,omitempty"` // yes, no (storage), or unknown (the owner did not answer)
	Name       string `json:"name,omitempty"`    // as the owner answers it; names are not unique, the ref is the identity
}

type listedNodeCap struct {
	Node      string          `json:"node"`
	Admission json.RawMessage `json:"admission,omitempty"` // as the node answers it
	Error     string          `json:"error,omitempty"`
}

// maxEpochWalk bounds the claims one project's walk reads.
const maxEpochWalk = 1 << 16

// fleetProjectList lists every project of the ledger: a listing of owners/
// finds the refs (names only); each project's claims are then read exactly,
// epoch by epoch, to its last valid one. The owner is that claim's signer,
// also while its node is down. Each node of the directory answers its free
// capacity, and each owner whether its project can be moved.
func fleetProjectList(c fleetCall) int {
	dir := c.fs.String("dir", "", "")
	if code, done := c.parse(); done {
		return code
	}
	if *dir == "" {
		return c.usage("--dir is required")
	}
	ctx := context.Background()
	co, err := loadCoord(*dir)
	if err != nil {
		return c.fail(err)
	}
	nodes, err := co.nodes()
	if err != nil {
		return c.fail(err)
	}
	l, st, err := openLedger(co)
	if err != nil {
		return c.fail(err)
	}
	var refs []string
	tok, vtok := "", ""
	for i := 0; ; i++ {
		if i == maxCheckPages {
			return c.fail(errors.New("the ledger's listing has no end"))
		}
		// Versions, not current keys: a delete marker over a claim hides it
		// from a listing of keys, never from the ledger's reads.
		page, nk, nv, err := st.ListVersions(ctx, "owners/", tok, vtok)
		if err != nil {
			return c.fail(unanswered(err))
		}
		for _, o := range page {
			ref, _, ok := strings.Cut(strings.TrimPrefix(o.Key, "owners/"), "/")
			if ok && rpcRefRE.MatchString(ref) && !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
		if nk == "" {
			break
		}
		tok, vtok = nk, nv
	}
	caps := []listedNodeCap{}
	up := map[string]bool{}
	for _, name := range slices.Sorted(mapKeys(nodes)) {
		var self struct {
			Admission json.RawMessage `json:"admission"`
		}
		if err := rpc(ctx, nodes[name], "GET", "/v1/fleet/self", nil, &self); err != nil {
			caps = append(caps, listedNodeCap{Node: name, Error: err.Error()})
			continue
		}
		up[name] = true
		caps = append(caps, listedNodeCap{Node: name, Admission: self.Admission})
	}
	projects := []listedProject{}
	for _, ref := range refs {
		p := listedProject{Ref: ref}
		for e := uint64(1); e <= maxEpochWalk; e++ {
			v := l.Read(ctx, fleet.ProjectKey(fleet.TypeClaim, ref, e))
			if v.State != fleet.Valid {
				if e == 1 || v.State == fleet.Unknown {
					p.State, p.Reason = v.State.String(), string(v.Reason)
				}
				break
			}
			p.State, p.Owner, p.Epoch = "valid", v.Obj.Signer, e
		}
		if p.State == "valid" {
			t := l.Read(ctx, fleet.ProjectKey(fleet.TypeTomb, ref, p.Epoch))
			r := l.Read(ctx, fleet.ProjectKey(fleet.TypeRelease, ref, p.Epoch))
			p.Deleted = t.State == fleet.Valid
			if r.State == fleet.Valid {
				p.ReleasedTo = r.Obj.Target
			}
			for _, u := range []fleet.Verdict{t, r} {
				if u.State == fleet.Unknown {
					p.State, p.Reason = "unknown", string(u.Reason)
				}
			}
		}
		if p.State != "valid" { // an unanswered read names no owner
			p = listedProject{Ref: ref, State: p.State, Reason: p.Reason}
		}
		if p.State == "valid" && !p.Deleted {
			p.Movable = "unknown"
			var show struct {
				Name     string   `json:"name"`
				Services []string `json:"services"`
			}
			if up[p.Owner] && rpc(ctx, nodes[p.Owner], "GET", "/v1/projects/"+ref, nil, &show) == nil {
				p.Movable, p.Name = "yes", show.Name
				if slices.Contains(show.Services, "storage") {
					p.Movable = "no (storage)"
				}
			}
		}
		projects = append(projects, p)
	}
	c.json(map[string]any{"fleet": co.f.Fleet, "projects": projects, "nodes": caps})
	return 0
}
