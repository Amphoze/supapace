package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/s3x"
)

func init() { fleetVerbs["fleet dns list"] = dnsList }

// dnsTTL is the TTL of a record the operator is told to write.
const dnsTTL = 60

type dnsRow struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   int    `json:"ttl"`
	Node  string `json:"node"`
}

// dnsList prints the records a project needs because the base domain's
// wildcard does not point at its owner: per project, its host and the
// owner's enrolled addresses. A project whose owner could not be read is
// listed under "unread" (exit 1).
func dnsList(c fleetCall) int {
	dir, wild := c.fs.String("dir", "", ""), c.fs.String("wildcard", "", "")
	if code, done := c.parse(); done {
		return code
	}
	if *dir == "" {
		return c.usage("--dir is required")
	}
	if *wild != "" && !fleet.ValidName(*wild) {
		return c.usage("--wildcard is a node's name")
	}
	co, err := loadCoord(*dir)
	if err != nil {
		return c.fail(err)
	}
	l, err := openMoveLedger(co)
	if err != nil {
		return c.fail(err)
	}
	stop := c.step("reading the ledger")
	w, rows, unread, err := dnsRows(context.Background(), l, *wild, "")
	stop()
	if err != nil {
		return c.fail(err)
	}
	c.json(map[string]any{"wildcard": w, "records": rows, "unread": unread})
	if len(unread) > 0 {
		return 1
	}
	return 0
}

// dnsRows lists the records of every project (or of only) not owned by the
// wildcard's node: wildcard, or the first enrolled node when it is "". The
// listings only find the keys; every answer is an exact read.
func dnsRows(ctx context.Context, l moveLedger, wildcard, only string) (string, []dnsRow, []string, error) {
	ents, err := l.List(ctx, "nodes/")
	if err != nil {
		return "", nil, nil, unanswered(err)
	}
	slices.SortFunc(ents, func(a, b s3x.Object) int {
		return cmp.Or(a.Modified.Compare(b.Modified), strings.Compare(a.Key, b.Key))
	})
	enrol := map[string]*fleet.Object{}
	first := ""
	for _, e := range ents {
		name, ok := strings.CutSuffix(strings.TrimPrefix(e.Key, "nodes/"), ".enrol")
		if !ok || !fleet.ValidName(name) || enrol[name] != nil {
			continue
		}
		switch v := l.Read(ctx, fleet.EnrolKey(name)); {
		case v.State == fleet.Valid:
			enrol[name] = v.Obj
			if first == "" {
				first = name
			}
		case v.State == fleet.Unknown && first == "" && wildcard == "":
			// It may be the first enrolled: the next one is not taken for it.
			return "", nil, nil, fmt.Errorf("%s could not be read (%s): try again, or name the wildcard's node with --wildcard", fleet.EnrolKey(name), v.Reason)
		}
	}
	if wildcard == "" {
		wildcard = first
	}
	if enrol[wildcard] == nil {
		return "", nil, nil, fmt.Errorf("the wildcard's node %q has no valid enrolment", wildcard)
	}
	refs := []string{only}
	if only == "" {
		refs = nil
		keys, err := l.List(ctx, "owners/")
		if err != nil {
			return "", nil, nil, unanswered(err)
		}
		for _, k := range keys {
			ref, _, _ := strings.Cut(strings.TrimPrefix(k.Key, "owners/"), "/")
			if rpcRefRE.MatchString(ref) && !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
		slices.Sort(refs)
	}
	rows, unread := []dnsRow{}, []string{}
	for _, ref := range refs {
		_, o, _, err := ownerOf(ctx, l, ref)
		switch {
		case errors.Is(err, errDeleted) || errors.Is(err, errNoClaim):
			continue
		case err != nil:
			unread = append(unread, ref)
			continue
		case o.Signer == wildcard:
			continue
		}
		e := enrol[o.Signer]
		if e == nil {
			unread = append(unread, ref)
			continue
		}
		for _, a := range e.Addrs {
			rows = append(rows, dnsRow{Name: ref + "." + e.Domain, Type: map[bool]string{true: "A", false: "AAAA"}[a.Is4()],
				Value: a.String(), TTL: dnsTTL, Node: o.Signer})
		}
	}
	return wildcard, rows, unread, nil
}
