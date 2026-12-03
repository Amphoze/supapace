package fleet

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"

	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/s3x"
)

// Fetch is one read of the ledger: the exact keys asked for, at most
// jobio.LedgerMaxKeys of them, each with its object versions as the store
// listed them (ReadKeys, or the ledger job that runs it).
type Fetch func(ctx context.Context, keys []string) ([]jobio.LedgerKey, error)

// judgeRounds bounds the reads one Judge makes.
const judgeRounds = 16

// MaxClaimEpoch is the highest epoch at which a project's claim is judged
// with nothing known (a node that holds no claim of its own under it): the
// reads of one judgement reach down a chain of that many ownerships and no
// further, so the claim above it is unknown to such a node. A move at owner
// epoch N needs the target's claim at N+1 and, to be given back, the
// source's at N+2: it is refused up front when N+2 is above this.
const MaxClaimEpoch = 35

// Judge gives the verdict of each of keys under the rule, reading through
// fetch the keys themselves and every key their objects depend on, round by
// round: what one round's objects name is read by the next.
//
// known holds verdicts the caller has from an earlier valid read (a node's
// own enrolment, its own claim at the epoch it owns a project at): a lookup
// of such a key by another object's rule is answered from known and reads
// nothing, so a chain of claims is not walked down again. A key asked for by
// name is read all the same: known answers for it only when the ledger holds
// the same bytes there, and else it is judged from the ledger alone.
//
// A key no round read is Unknown, never absent: a read that failed, a key
// the answer left out, a chain deeper than the rounds. A failed read is not
// an error (its keys are unknown and nothing is read after it); the error is
// the context's.
func Judge(ctx context.Context, fetch Fetch, root ed25519.PublicKey, fleetName string, known map[string]Verdict,
	keys ...string) (map[string]Verdict, error) {
	if fetch == nil {
		return nil, errors.New("fleet: no ledger read to judge by")
	}
	snap := Snapshot{}
	for round := 0; ; round++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var ask []string
		out := judgeOnce(ctx, asking{snap, &ask}, root, fleetName, known, keys)
		if len(ask) == 0 || round == judgeRounds {
			return out, nil
		}
		ask = ahead(ask[:min(len(ask), jobio.LedgerMaxKeys)], snap, keys)
		got, err := fetch(ctx, ask)
		for _, k := range ask {
			// Only a key asked for is taken from the answer; one the answer
			// lacks is unknown, and not asked for again.
			snap[k] = jobio.LedgerKey{Key: k, Unknown: string(ReasonUnreadable)}
			if i := slices.IndexFunc(got, func(g jobio.LedgerKey) bool { return g.Key == k }); err == nil && i >= 0 {
				snap[k] = got[i]
			}
		}
		if err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return nil, cerr
			}
			return judgeOnce(ctx, snap, root, fleetName, known, keys), nil
		}
	}
}

// ahead fills a read that has room with the keys the rule asks for next. A
// project's key that an object's rule looked up (not one asked for by name)
// means a chain being walked down: the claim, tombstone and release of each
// epoch under it are read in the same round, and what an earlier round had
// no room for just above it. It changes no verdict, only how deep a chain
// the rounds reach.
func ahead(ask []string, snap Snapshot, named []string) []string {
	for _, k := range ask {
		_, ref, epoch, ok := parseProjectKey(k)
		if !ok || slices.Contains(named, k) {
			continue
		}
		for e := epoch + 1; e >= 1; e-- {
			for _, t := range []Type{TypeClaim, TypeTomb, TypeRelease} {
				c := ProjectKey(t, ref, e)
				if _, read := snap[c]; read || slices.Contains(ask, c) {
					continue
				}
				if len(ask) == jobio.LedgerMaxKeys {
					return ask
				}
				ask = append(ask, c)
			}
		}
	}
	return ask
}

// asking is a snapshot that notes each key it is asked for and has not read.
type asking struct {
	Snapshot
	ask *[]string
}

func (a asking) ListVersions(ctx context.Context, prefix, km, vm string) ([]s3x.Object, string, string, error) {
	if _, ok := a.Snapshot[prefix]; !ok && !slices.Contains(*a.ask, prefix) {
		*a.ask = append(*a.ask, prefix)
	}
	return a.Snapshot.ListVersions(ctx, prefix, km, vm)
}

// judgeOnce judges keys over what st holds, with known as the answers of
// lookups.
func judgeOnce(ctx context.Context, st Store, root ed25519.PublicKey, fleetName string, known map[string]Verdict,
	keys []string) map[string]Verdict {
	l := NewLedger(st, root, fleetName)
	r := &reader{ctx: ctx, l: l, memo: map[string]Verdict{}}
	memoKey := func(k string) string { return fmt.Sprint(RuleOf(k), k) } // as reader.read keys it
	for k, v := range known {
		if v.State == Valid && v.Obj != nil {
			r.memo[memoKey(k)] = v
		}
	}
	// A known key asked for by name first, so that every lookup of it in this
	// round has the answer the ledger gave.
	for _, k := range keys {
		kv, ok := known[k]
		if !ok || kv.State != Valid || kv.Obj == nil {
			continue
		}
		delete(r.memo, memoKey(k))
		vs, lv := l.versions(ctx, k)
		v := Verdict{State: Absent}
		switch {
		case lv.State == Unknown:
			v = lv
		case len(vs) > 0:
			same := false
			for i, o := range vs {
				if RuleOf(k) == Oldest && i > 0 || i == maxAnyValid || same {
					break
				}
				b, err := l.get(ctx, k, o)
				same = err == nil && HashOf(b) == kv.Hash
			}
			if v = kv; !same {
				v = r.read(k, RuleOf(k))
			}
			v.Versions = len(vs)
		}
		r.memo[memoKey(k)] = v
	}
	out := make(map[string]Verdict, len(keys))
	for _, k := range keys {
		out[k] = r.read(k, RuleOf(k))
	}
	return out
}
