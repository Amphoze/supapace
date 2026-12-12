package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/s3x"
)

func init() {
	fleetVerbs["fleet ledger sync"] = ledgerSync
	fleetVerbs["fleet ledger check"] = ledgerCheck
}

// ledgerStore is the ledger bucket as the coordinator reads it; its version
// listings give names only, never an answer.
type ledgerStore = fleet.Store

// openLedger is the ledger under the coordinator's write credential and its
// bucket; a seam for the tests.
var openLedger = func(co *coord) (*fleet.Ledger, ledgerStore, error) {
	l, cl, err := co.ledger()
	if err != nil {
		return nil, nil, err
	}
	return l, cl, nil
}

// fleetPoll is the pause between the rounds of a command that waits on a node.
var fleetPoll = 2 * time.Second

// fleetOutage is how long a wait tolerates a node that does not answer, as
// project create tolerates its daemon; the ledger's outage has no bound.
var fleetOutage = 2 * time.Minute

// pendingToken is one token of GET /v1/fleet/pending. Only Body is used for a
// decision; the other fields are the node's word.
type pendingToken struct {
	Ref   string `json:"ref"`
	Epoch uint64 `json:"epoch"`
	Kind  string `json:"kind"`
	Key   string `json:"key"`
	Hash  string `json:"hash"`
	Body  []byte `json:"body"`
}

func fetchPending(ctx context.Context, n nodeFile) ([]pendingToken, error) {
	var a struct {
		Tokens []pendingToken `json:"tokens"`
	}
	if err := rpc(ctx, n, "GET", "/v1/fleet/pending", nil, &a); err != nil {
		return nil, err
	}
	return a.Tokens, nil
}

// keyRead is one row of POST /v1/fleet/published: the node's own read.
type keyRead struct {
	Key    string `json:"key"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// markPublished tells a node it may read keys now (64 a request). Only a
// hint: the node's waiting step reads its key itself anyway.
func markPublished(ctx context.Context, n nodeFile, keys []string) ([]keyRead, error) {
	var out []keyRead
	for chunk := range slices.Chunk(keys, 64) {
		var a struct {
			Read []keyRead `json:"read"`
		}
		if err := rpc(ctx, n, "POST", "/v1/fleet/published", map[string][]string{"keys": chunk}, &a); err != nil {
			return out, err
		}
		out = append(out, a.Read...)
	}
	return out, nil
}

// decodeToken decodes a token handed over by node: a claim, release or
// tombstone that names node as its signer. What it means is Publish's.
func decodeToken(node string, body []byte) (*fleet.Object, error) {
	o, err := fleet.Decode(body)
	if err != nil {
		return nil, err
	}
	switch {
	case o.Type != fleet.TypeClaim && o.Type != fleet.TypeRelease && o.Type != fleet.TypeTomb:
		return nil, fmt.Errorf("a %s is not a project's token", o.Type)
	case o.Signer != node:
		return nil, fmt.Errorf("signed by %s, not by node %s", o.Signer, node)
	}
	return o, nil
}

// publish writes a token through the publication rule. err is nil only when
// the object at its key is this body (Won); v says what the key holds.
func publish(ctx context.Context, l *fleet.Ledger, body []byte) (fleet.Outcome, fleet.Verdict, error) {
	out, v, err := l.Publish(ctx, body)
	switch {
	case err != nil:
		return out, v, err
	case out == fleet.Lost:
		return out, v, fmt.Errorf("the key holds another object, which is %s", v.State)
	case out == fleet.Undecided:
		return out, v, fmt.Errorf("undecided: the store did not answer (%s); run the command again", v.Reason)
	}
	return out, v, nil
}

// confirm asks the operator to type yes to do what is said; --yes answers
// for a script.
func confirm(c fleetCall, yes bool, what, do string) bool {
	if yes {
		return true
	}
	fmt.Fprintf(c.stderr, "supapace: %s; type yes to %s: ", what, do)
	line, _ := bufio.NewReader(stdin).ReadString('\n')
	return strings.TrimSpace(line) == "yes"
}

type syncRow struct {
	Node   string `json:"node"`
	Key    string `json:"key"`
	Reason string `json:"reason,omitempty"` // not published: why
}

// ledgerSync publishes, for every node, the create claims and tombstones it
// holds unpublished, in the order the node lists them (a claim before its
// tombstone). Every other token (a move, adoption or return claim, a release)
// is the move's or the adoption's command's: listed, never published here.
// Create claims are published only after the operator confirms the refs.
// Exit 1 when a node did not answer, a token was refused, or create claims
// were left unpublished for want of the confirmation.
func ledgerSync(c fleetCall) int {
	dir, yes := c.fs.String("dir", "", ""), c.fs.Bool("yes", false, "")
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
	l, _, err := openLedger(co)
	if err != nil {
		return c.fail(err)
	}
	type held struct {
		node string
		toks []pendingToken
	}
	var all []held
	out := struct {
		Published    []syncRow `json:"published"`
		NotPublished []syncRow `json:"not_published"`
		Unreachable  []syncRow `json:"unreachable"`
	}{[]syncRow{}, []syncRow{}, []syncRow{}}
	var refs []string
	for _, name := range slices.Sorted(mapKeys(nodes)) {
		toks, err := fetchPending(ctx, nodes[name])
		if err != nil {
			out.Unreachable = append(out.Unreachable, syncRow{Node: name, Reason: err.Error()})
			say(c.stderr, "node %s: %v", name, err)
			continue
		}
		all = append(all, held{name, toks})
		for _, t := range toks {
			if o, err := decodeToken(name, t.Body); err == nil && o.Type == fleet.TypeClaim && o.Kind == fleet.KindCreate {
				refs = append(refs, name+" "+o.Ref)
			}
		}
	}
	claims := true
	if len(refs) > 0 {
		for _, r := range refs {
			say(c.stderr, "create claim held: node %s, project %s", strings.Fields(r)[0], strings.Fields(r)[1])
		}
		if claims = confirm(c, *yes, fmt.Sprintf("%d create claims are held unpublished", len(refs)), "publish them"); !claims {
			say(c.stderr, "not confirmed: no create claim is published")
		}
	}
	failed := len(out.Unreachable) > 0
	for _, h := range all {
		var won []string
		for _, t := range h.toks {
			o, err := decodeToken(h.node, t.Body)
			if err != nil {
				out.NotPublished = append(out.NotPublished, syncRow{h.node, t.Key, err.Error()})
				say(c.stderr, "not published: %s (node %s: %v)", t.Key, h.node, err)
				failed = true
				continue
			}
			why := ""
			switch {
			case o.Type == fleet.TypeClaim && o.Kind == fleet.KindCreate && !claims:
				why = "not confirmed"
			case o.Type == fleet.TypeClaim && o.Kind != fleet.KindCreate:
				why = "a " + o.Kind + " claim: only its own command publishes it"
			case o.Type == fleet.TypeRelease:
				why = "a release: only the move command publishes it"
			}
			if why != "" {
				out.NotPublished = append(out.NotPublished, syncRow{h.node, o.Key, why})
				say(c.stderr, "not published: %s (%s)", o.Key, why)
				continue
			}
			if _, _, err := publish(ctx, l, t.Body); err != nil {
				out.NotPublished = append(out.NotPublished, syncRow{h.node, o.Key, err.Error()})
				say(c.stderr, "not published: %s (%v)", o.Key, err)
				failed = true
				continue
			}
			out.Published = append(out.Published, syncRow{Node: h.node, Key: o.Key})
			won = append(won, o.Key)
		}
		if len(won) > 0 {
			if _, err := markPublished(ctx, nodes[h.node], won); err != nil {
				say(c.stderr, "node %s: not told of its published keys (it reads them itself): %v", h.node, err)
			}
		}
	}
	c.json(out)
	if !claims {
		say(c.stderr, "%d create claims are left unpublished: their creates wait; run this command again and confirm", len(refs))
		failed = true
	}
	if failed {
		return 1
	}
	return 0
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

type checkedVersion struct {
	VersionID string `json:"version_id"`
	Index     int    `json:"index"` // 0: the oldest
	State     string `json:"state"` // valid, invalid, unknown or delete-marker
	Reason    string `json:"reason,omitempty"`
	Object    bool   `json:"object,omitempty"` // the key reads, or may read (state unknown), as this version: never remove it
}

// maxCheckPages bounds the bucket listing of a check.
const maxCheckPages = 100000

// ledgerCheck lists every version of every key of the ledger bucket and names,
// per key, each version that is not valid and each beyond the first, with its
// version id, for the bucket's administrator to remove. It removes nothing.
// Exit 0 only when every version was read and none is reported.
func ledgerCheck(c fleetCall) int {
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
	l, st, err := openLedger(co)
	if err != nil {
		return c.fail(err)
	}
	var keys []string
	versions := map[string][]s3x.Object{}
	km, vm, done := "", "", false
	for range maxCheckPages {
		page, nk, nv, err := st.ListVersions(ctx, "", km, vm)
		if err != nil {
			return c.fail(unanswered(err))
		}
		for _, o := range page {
			if _, ok := versions[o.Key]; !ok {
				keys = append(keys, o.Key)
			}
			versions[o.Key] = append(versions[o.Key], o)
		}
		if nk == "" {
			done = true
			break
		}
		km, vm = nk, nv
	}
	if !done {
		return c.fail(errors.New("the ledger's listing has no end"))
	}
	memo := map[string]fleet.Verdict{}
	look := func(k string) fleet.Verdict {
		if v, ok := memo[k]; ok {
			return v
		}
		v := l.Read(ctx, k)
		memo[k] = v
		return v
	}
	type checkedKey struct {
		Key      string           `json:"key"`
		Versions []checkedVersion `json:"versions"`
	}
	out := struct {
		Fleet    string       `json:"fleet"`
		Keys     []checkedKey `json:"keys"`
		Reported int          `json:"reported"`
		Probe    int          `json:"probe_versions"` // the store probe's own leftovers: not reported
	}{Fleet: co.f.Fleet, Keys: []checkedKey{}}
	for _, k := range keys {
		if fleet.IsProbeKey(k) {
			out.Probe += len(versions[k])
			continue
		}
		vs := slices.Clone(versions[k])
		slices.Reverse(vs) // the store lists a key's versions newest first
		var rows []checkedVersion
		i := 0
		for _, o := range vs {
			if o.DeleteMarker {
				rows = append(rows, checkedVersion{VersionID: o.VersionID, Index: -1, State: "delete-marker"})
				continue
			}
			v := judgeVersion(ctx, st, co, k, o, look)
			if i > 0 || v.State != fleet.Valid {
				obj := i == 0 // Oldest: the first version is the object, valid or not
				if fleet.RuleOf(k) == fleet.AnyValid {
					// An unread version may be the object: never named removable.
					obj = v.State != fleet.Invalid
				}
				if v.State == fleet.Unknown {
					say(c.stderr, "%s version %s: unread (%s); it may be the key's object: do not remove it, run the check again", k, o.VersionID, v.Reason)
				}
				rows = append(rows, checkedVersion{VersionID: o.VersionID, Index: i, State: v.State.String(), Reason: string(v.Reason), Object: obj})
			}
			i++
		}
		if len(rows) > 0 {
			out.Keys = append(out.Keys, checkedKey{k, rows})
			out.Reported += len(rows)
		}
	}
	if out.Probe > 0 {
		say(c.stderr, "%d versions below .probe/ are the store probe's own (they stay by design): not reported", out.Probe)
	}
	c.json(out)
	if out.Reported > 0 {
		say(c.stderr, "the ledger is not clean: %d versions reported (a version not read is one of them)", out.Reported)
		return 1
	}
	return 0
}

// judgeVersion judges one listed version of key by the rule, its
// dependencies read as the ledger reads them.
func judgeVersion(ctx context.Context, st ledgerStore, co *coord, key string, o s3x.Object, look fleet.Lookup) fleet.Verdict {
	if o.Size > fleet.MaxObject {
		return fleet.Verdict{State: fleet.Invalid, Reason: fleet.ReasonTooLarge}
	}
	var buf bytes.Buffer
	got, err := st.Get(ctx, key, o.VersionID, &buf, fleet.MaxObject)
	if err != nil || got.VersionID != o.VersionID || int64(buf.Len()) != o.Size {
		return fleet.Verdict{State: fleet.Unknown, Reason: fleet.ReasonUnreadable}
	}
	return fleet.Check(co.rootPub(), co.f.Fleet, key, buf.Bytes(), look)
}
