package fleet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Amphoze/supapace/internal/s3x"
)

// Store is the part of the object-store client the ledger uses; *s3x.Client
// is the real one.
type Store interface {
	Put(ctx context.Context, key string, body []byte, meta map[string]string, ifAbsent bool) (string, error)
	Get(ctx context.Context, key, versionID string, w io.Writer, max int64) (s3x.Object, error)
	ListVersions(ctx context.Context, prefix, keyMarker, versionMarker string) ([]s3x.Object, string, string, error)
}

// maxPages bounds the version listing of one key: a key with more versions
// than these pages hold is unreadable (its oldest version is past them).
const maxPages = 8

// Rule says which version of a key is its object.
type Rule int

const (
	// Oldest: the key's oldest version that is an object, whatever the
	// conditional create answered. Enrolments, claims and releases.
	Oldest Rule = iota
	// AnyValid: the key holds a valid object when any of its versions is one.
	// Loss declarations and tombstones, which nothing may undo: a version put
	// first by someone else cannot hide one.
	AnyValid
)

// RuleOf is the rule of a key's kind.
func RuleOf(key string) Rule {
	if strings.HasSuffix(key, ".lost") || strings.HasSuffix(key, ".tomb") {
		return AnyValid
	}
	return Oldest
}

// Ledger reads and creates the objects of one fleet in one bucket. Every
// decision reads exact keys; nothing here lists a prefix for an answer.
type Ledger struct {
	st    Store
	root  ed25519.PublicKey
	fleet string
}

func NewLedger(st Store, root ed25519.PublicKey, fleet string) *Ledger {
	return &Ledger{st: st, root: root, fleet: fleet}
}

// Read gives the verdict of key under its kind's rule (RuleOf), as every
// dependency is read: the caller does not choose it.
func (l *Ledger) Read(ctx context.Context, key string) Verdict {
	return l.readRule(ctx, key, RuleOf(key))
}

func (l *Ledger) readRule(ctx context.Context, key string, rule Rule) Verdict {
	r := &reader{ctx: ctx, l: l, memo: map[string]Verdict{}}
	return r.read(key, rule)
}

// maxAnyValid bounds the versions an any-valid read fetches and judges: a
// key flooded past it is unknown unless one of its oldest is valid.
const maxAnyValid = 16

type reader struct {
	ctx  context.Context
	l    *Ledger
	memo map[string]Verdict
}

func unreadable() Verdict { return Verdict{State: Unknown, Reason: ReasonUnreadable} }

func (r *reader) read(key string, rule Rule) Verdict {
	mk := fmt.Sprint(rule, key)
	if v, ok := r.memo[mk]; ok {
		return v
	}
	v := r.judge(key, rule)
	r.memo[mk] = v
	return v
}

func (r *reader) judge(key string, rule Rule) Verdict {
	vs, v := r.l.versions(r.ctx, key)
	if v.State == Unknown {
		return v
	}
	if len(vs) == 0 {
		return Verdict{State: Absent}
	}
	var first, unknownSeen Verdict
	for i, o := range vs {
		if rule == AnyValid && i == maxAnyValid {
			return Verdict{State: Unknown, Reason: ReasonTooManyVersion, Versions: len(vs)}
		}
		got := r.object(key, o)
		got.Versions = len(vs)
		if rule == Oldest || got.State == Valid {
			return got
		}
		if i == 0 {
			first = got
		}
		if got.State == Unknown {
			unknownSeen = got
		}
	}
	// AnyValid and no valid version: unknown when one could not be judged.
	if unknownSeen.Reason != "" {
		unknownSeen.Versions = len(vs)
		return unknownSeen
	}
	return first
}

// object judges one listed version.
func (r *reader) object(key string, o s3x.Object) Verdict {
	if o.Size > MaxObject {
		return invalid(ReasonTooLarge, Hash{})
	}
	b, err := r.l.get(r.ctx, key, o)
	if err != nil {
		return unreadable()
	}
	return Check(r.l.root, r.l.fleet, key, b, func(dep string) Verdict { return r.read(dep, RuleOf(dep)) })
}

func (l *Ledger) get(ctx context.Context, key string, o s3x.Object) ([]byte, error) {
	var buf bytes.Buffer
	got, err := l.st.Get(ctx, key, o.VersionID, &buf, MaxObject)
	if err != nil {
		return nil, err
	}
	if got.VersionID != o.VersionID {
		return nil, errors.New("fleet: the store answered another version than the one asked for")
	}
	if int64(buf.Len()) != o.Size {
		// A body cut short (or grown) is not the version listed: unknown,
		// never judged, so that a cut tombstone never reads as none.
		return nil, errors.New("fleet: the store answered another length than the version listed")
	}
	return buf.Bytes(), nil
}

// versions lists the object versions of exactly key, oldest first; delete
// markers are not versions. A failed or unbounded listing is Unknown. A store
// lists keys in order and every other key under the prefix is longer, so the
// listing ends at the first of them: keys put beside a key do not make it
// unreadable. The key after one of them means a listing out of order: Unknown.
func (l *Ledger) versions(ctx context.Context, key string) ([]s3x.Object, Verdict) {
	return versionsOf(ctx, l.st, key)
}

func versionsOf(ctx context.Context, st Store, key string) ([]s3x.Object, Verdict) {
	var out []s3x.Object
	km, vm := "", ""
	for range maxPages {
		page, nk, nv, err := st.ListVersions(ctx, key, km, vm)
		if err != nil {
			return nil, unreadable()
		}
		longer := false
		for _, o := range page {
			if o.Key != key {
				longer = true
				continue
			}
			if longer {
				return nil, unreadable()
			}
			if o.DeleteMarker {
				continue
			}
			if o.VersionID == "" {
				return nil, unreadable()
			}
			out = append(out, o)
		}
		if nk == "" || longer {
			// The store lists a key's versions newest first.
			for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
				out[i], out[j] = out[j], out[i]
			}
			return out, Verdict{State: Valid}
		}
		km, vm = nk, nv
	}
	return nil, Verdict{State: Unknown, Reason: ReasonTooManyVersion}
}

// Outcome is what a create learned.
type Outcome int

const (
	// Undecided: the store's answer, or the read after it, failed; create again
	// or read the key until it answers.
	Undecided Outcome = iota
	Won               // the key's object is the body created
	Lost              // the key's object is another; the verdict is the winner's
)

func (o Outcome) String() string { return [...]string{"undecided", "won", "lost"}[o] }

// Create is the ledger's one write. For a key whose object is its oldest
// version (enrolments, claims, releases): a conditional create (PutObject
// with If-None-Match: *), then a read of the key's versions whatever the
// store answered; the create won only when the oldest version is body, byte
// for byte. A refusal (412) is a lost race whose winner is read; any other
// answer, and a read that fails, is Undecided. For a key where any valid
// version counts (loss declarations, tombstones): an unconditional put of a
// new version unless one already is body, then the same read; won when a
// version is body, whatever was put before it. The verdict is the key's under
// its kind's rule.
func (l *Ledger) Create(ctx context.Context, key string, body []byte) (Outcome, Verdict) {
	if len(body) == 0 || len(body) > MaxObject {
		return Undecided, Verdict{State: Unknown, Reason: ReasonBadValue}
	}
	if RuleOf(key) == AnyValid {
		return l.publishAny(ctx, key, body)
	}
	l.st.Put(ctx, key, body, nil, true) // the answer is a hint; the read below decides
	vs, v := l.versions(ctx, key)
	if v.State == Unknown {
		return Undecided, v
	}
	if len(vs) == 0 {
		return Undecided, unreadable() // a create the store does not list yet
	}
	r := &reader{ctx: ctx, l: l, memo: map[string]Verdict{}}
	if vs[0].Size > MaxObject {
		got := invalid(ReasonTooLarge, Hash{})
		got.Versions = len(vs)
		return Lost, got
	}
	b, err := l.get(ctx, key, vs[0])
	if err != nil {
		return Undecided, unreadable()
	}
	got := Check(l.root, l.fleet, key, b, func(dep string) Verdict { return r.read(dep, RuleOf(dep)) })
	got.Versions = len(vs)
	if bytes.Equal(b, body) {
		return Won, got
	}
	return Lost, got
}

// publishAny puts body as a new version of key unless a version already is
// body, then reads the key under the AnyValid rule.
func (l *Ledger) publishAny(ctx context.Context, key string, body []byte) (Outcome, Verdict) {
	has := func() (bool, Verdict) {
		vs, v := l.versions(ctx, key)
		if v.State == Unknown {
			return false, v
		}
		for _, o := range vs {
			if o.Size != int64(len(body)) {
				continue
			}
			b, err := l.get(ctx, key, o)
			if err != nil {
				return false, unreadable()
			}
			if bytes.Equal(b, body) {
				return true, Verdict{State: Valid}
			}
		}
		return false, Verdict{State: Absent}
	}
	ok, v := has()
	if v.State == Unknown {
		return Undecided, v
	}
	if !ok {
		l.st.Put(ctx, key, body, nil, false) // the read below decides
		if ok, v = has(); v.State == Unknown {
			return Undecided, v
		}
	}
	got := l.readRule(ctx, key, AnyValid)
	switch {
	case !ok && got.State == Unknown:
		return Undecided, got
	case !ok:
		return Undecided, unreadable() // put, and not listed yet
	}
	return Won, got
}

// ErrNotPublished: Publish refused the object before any write.
var ErrNotPublished = errors.New("fleet: not published")

// Publish is the coordinator's write: Create, after the publication rule.
// Only an object the rule judges valid now is written: one that is not would
// hold its key. A node declared lost acquires nothing: no move, adoption or
// return claim it signed, no release it signed or that names it and no
// enrolment of it is published. What it made before it was lost still is: the
// claim of a project it created and the tombstone of one it deleted. A
// tombstone under a later claim of its project is not published: it would undo
// that claim; nor a release over a valid tombstone of its epoch, which it would
// make invalid; nor any object past MaxClaimEpoch. Whatever of this cannot be read refuses too (the operator tries
// again). Validity never asks any of it (a later declaration undoes nothing):
// the writer is the one place that knows what came first.
func (l *Ledger) Publish(ctx context.Context, body []byte) (Outcome, Verdict, error) {
	o, _, r := decode(body)
	if r != "" {
		return Undecided, Verdict{}, fmt.Errorf("%w: not an object: %s", ErrNotPublished, r)
	}
	rd := &reader{ctx: ctx, l: l, memo: map[string]Verdict{}}
	look := func(key string) Verdict { return rd.read(key, RuleOf(key)) }
	switch v := Check(l.root, l.fleet, o.Key, body, look); v.State {
	case Invalid:
		return Undecided, v, fmt.Errorf("%w: the object is not valid (%s)", ErrNotPublished, v.Reason)
	case Unknown:
		return Undecided, v, fmt.Errorf("%w: the object could not be judged (%s)", ErrNotPublished, v.Reason)
	}
	if o.Epoch > MaxClaimEpoch {
		return Undecided, Verdict{}, fmt.Errorf("%w: epoch %d is past %d, where no claim is judged", ErrNotPublished, o.Epoch, MaxClaimEpoch)
	}
	var nodes []string
	switch o.Type {
	case TypeEnrol:
		nodes = []string{o.Node}
	case TypeClaim:
		if o.Kind != KindCreate {
			nodes = []string{o.Signer}
		}
	case TypeRelease:
		nodes = []string{o.Signer, o.Target}
		// A release makes the tombstone of its epoch invalid (rule.go): over a
		// valid one it would undo the delete.
		switch v := look(ProjectKey(TypeTomb, o.Ref, o.Epoch)); v.State {
		case Valid:
			return Undecided, v, fmt.Errorf("%w: the project is deleted at epoch %d", ErrNotPublished, o.Epoch)
		case Unknown:
			return Undecided, v, fmt.Errorf("%w: whether the project is deleted could not be read (%s)", ErrNotPublished, v.Reason)
		}
	case TypeTomb:
		switch v := look(ProjectKey(TypeClaim, o.Ref, o.Epoch+1)); v.State {
		case Valid:
			return Undecided, v, fmt.Errorf("%w: the project has a claim of a later epoch", ErrNotPublished)
		case Unknown:
			return Undecided, v, fmt.Errorf("%w: whether the project has a later claim could not be read (%s)", ErrNotPublished, v.Reason)
		}
	}
	for _, n := range nodes {
		switch v := look(LostKey(n)); v.State {
		case Valid:
			return Undecided, v, fmt.Errorf("%w: node %s is declared lost", ErrNotPublished, n)
		case Unknown:
			return Undecided, v, fmt.Errorf("%w: whether node %s is declared lost could not be read (%s)", ErrNotPublished, n, v.Reason)
		}
	}
	out, v := l.Create(ctx, o.Key, body)
	return out, v, nil
}
