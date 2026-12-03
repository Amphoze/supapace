package fleet

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/s3x"
)

// hooked is the fake bucket with hooks that rewrite its answers: a store
// that lies, cuts bodies or fails a numbered call.
type hooked struct {
	fakeCred
	mu    sync.Mutex
	calls int
	// put, when set, answers a create instead of the store (the store is
	// not written unless it calls through).
	put func(c fakeCred, ctx context.Context, key string, body []byte, ifAbsent bool) (string, error)
	// body rewrites what a get answers; n is the call's number.
	body func(n int, key string, b []byte) []byte
	// page rewrites a listing page and its markers.
	page func(n int, prefix string, page []s3x.Object, nk, nv string) ([]s3x.Object, string, string)
	// fail answers call n (counting puts, gets and listings) with an error.
	fail func(n int, op, key string) error
}

func (h *hooked) next() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls++
	return h.calls
}

func (h *hooked) Put(ctx context.Context, key string, body []byte, meta map[string]string, ifAbsent bool) (string, error) {
	n := h.next()
	if h.fail != nil {
		if err := h.fail(n, "put", key); err != nil {
			return "", err
		}
	}
	if h.put != nil {
		return h.put(h.fakeCred, ctx, key, body, ifAbsent)
	}
	return h.fakeCred.Put(ctx, key, body, meta, ifAbsent)
}

func (h *hooked) Get(ctx context.Context, key, vid string, w io.Writer, max int64) (s3x.Object, error) {
	n := h.next()
	if h.fail != nil {
		if err := h.fail(n, "get", key); err != nil {
			return s3x.Object{}, err
		}
	}
	var buf bytes.Buffer
	o, err := h.fakeCred.Get(ctx, key, vid, &buf, max)
	if err != nil {
		return o, err
	}
	b := buf.Bytes()
	if h.body != nil {
		b = h.body(n, key, b)
	}
	w.Write(b)
	o.Size = int64(len(b))
	return o, nil
}

func (h *hooked) ListVersions(ctx context.Context, prefix, km, vm string) ([]s3x.Object, string, string, error) {
	n := h.next()
	if h.fail != nil {
		if err := h.fail(n, "list", prefix); err != nil {
			return nil, "", "", err
		}
	}
	p, nk, nv, err := h.fakeCred.ListVersions(ctx, prefix, km, vm)
	if err == nil && h.page != nil {
		p, nk, nv = h.page(n, prefix, p, nk, nv)
	}
	return p, nk, nv, err
}

func (w *world) hooked() (*hooked, *Ledger) {
	h := &hooked{fakeCred: w.f.as(true, false)}
	return h, NewLedger(h, pub(w.root), fleetName)
}

// tombWorld: a created the project and deleted it, then was declared lost.
// The adoption by b at epoch 2 is therefore not valid (tombstoned). (A
// tombstone beside a release is not valid: what an owner released is the
// next owner's.)
func tombWorld(t *testing.T) (*world, []byte) {
	w := newWorld(t)
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	w.at(w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c)}))
	return w, w.at(w.claim("b", 2, KindAdopt, HashOf(w.at(w.lost("a")))))
}

// Every store call of a read, failed one at a time: the claim that a
// tombstone forbids is never valid; it is invalid or unknown.
func TestFailEveryCallPosition(t *testing.T) {
	w, _ := tombWorld(t)
	k := ProjectKey(TypeClaim, ref, 2)
	h, l := w.hooked()
	if v := l.readRule(context.Background(), k, Oldest); v.State != Invalid || v.Reason != ReasonTombstoned {
		t.Fatalf("control: %v %s", v.State, v.Reason)
	}
	total := h.calls
	for i := 1; i <= total; i++ {
		h.calls = 0
		h.fail = func(n int, _, _ string) error {
			if n == i {
				return errors.New("HTTP 500")
			}
			return nil
		}
		if v := l.readRule(context.Background(), k, Oldest); v.State == Valid || v.State == Absent {
			t.Errorf("call %d of %d failed: %v %s", i, total, v.State, v.Reason)
		}
	}
}

// A body cut short by the store (the listing says one size, the get answers
// fewer bytes without an error) is a failed read: never valid, and never a
// cause to treat a tombstone or a declaration as absent. Here each get of
// the read is cut in turn; the tombstoned claim must not become valid.
func TestTruncatedBodyEveryGetPosition(t *testing.T) {
	w, _ := tombWorld(t)
	k := ProjectKey(TypeClaim, ref, 2)
	h, l := w.hooked()
	l.readRule(context.Background(), k, Oldest)
	total := h.calls
	for i := 1; i <= total; i++ {
		h.calls = 0
		h.body = func(n int, key string, b []byte) []byte {
			if n == i {
				return b[:len(b)/2]
			}
			return b
		}
		if v := l.readRule(context.Background(), k, Oldest); v.State == Valid {
			t.Errorf("call %d of %d cut short: the tombstoned claim is %v", i, total, v.State)
		}
	}
}

// The same defect at the level of one key: a tombstone read short is
// reported invalid, not unknown, and the rule then reads it as no tombstone.
func TestTruncatedTombIsUnknown(t *testing.T) {
	w, _ := tombWorld(t)
	tk := ProjectKey(TypeTomb, ref, 1)
	h, l := w.hooked()
	h.body = func(_ int, key string, b []byte) []byte {
		if key == tk {
			return b[:len(b)-20]
		}
		return b
	}
	if v := l.readRule(context.Background(), tk, AnyValid); v.State != Unknown {
		t.Errorf("a tombstone read short: %v %s, want unknown", v.State, v.Reason)
	}
}

// Versions on an ordinary key versus a declaration's or tombstone's key,
// each mix of valid, invalid and unreadable versions, oldest first.
func TestMixedVersions(t *testing.T) {
	type ver int
	const (
		valid ver = iota
		garbage
		unreadable
		oversize
	)
	cases := []struct {
		vs           []ver
		oldest, anyV State
	}{
		{[]ver{valid}, Valid, Valid},
		{[]ver{garbage}, Invalid, Invalid},
		{[]ver{unreadable}, Unknown, Unknown},
		{[]ver{oversize}, Invalid, Invalid},
		{[]ver{valid, garbage}, Valid, Valid},
		{[]ver{garbage, valid}, Invalid, Valid},
		{[]ver{unreadable, valid}, Unknown, Valid},
		{[]ver{garbage, unreadable}, Invalid, Unknown},
		{[]ver{unreadable, garbage}, Unknown, Unknown},
		{[]ver{garbage, garbage, valid}, Invalid, Valid},
		{[]ver{oversize, unreadable, garbage}, Invalid, Unknown},
		{[]ver{oversize, valid}, Invalid, Valid},
	}
	for _, c := range cases {
		for _, rule := range []Rule{Oldest, AnyValid} {
			w := newWorld(t)
			k := LostKey("a")
			good := w.lost("a")
			var bad []string
			for i, v := range c.vs {
				switch v {
				case valid:
					w.f.raw(k, good)
				case garbage:
					w.f.raw(k, []byte("squat"))
				case unreadable:
					w.f.raw(k, []byte("unreadable"))
					bad = append(bad, w.f.keys[k][i].id)
				case oversize:
					w.f.raw(k, bytes.Repeat([]byte("x"), MaxObject+1))
				}
			}
			l := NewLedger(&versionFail{Store: w.f.as(true, false), ids: bad}, pub(w.root), fleetName)
			want := map[Rule]State{Oldest: c.oldest, AnyValid: c.anyV}[rule]
			if v := l.readRule(context.Background(), k, rule); v.State != want || v.State != Unknown && v.Versions != len(c.vs) {
				t.Errorf("%v under rule %d: %v %s (%d versions), want %v", c.vs, rule, v.State, v.Reason, v.Versions, want)
			}
		}
	}
}

// versionFail fails the get of the listed version ids.
type versionFail struct {
	Store
	ids []string
}

func (v *versionFail) Get(ctx context.Context, key, vid string, w io.Writer, max int64) (s3x.Object, error) {
	if slices.Contains(v.ids, vid) {
		return s3x.Object{}, errors.New("HTTP 503")
	}
	return v.Store.Get(ctx, key, vid, w, max)
}

// Listings a store should not give: no answer is ever absent or valid.
func TestLedger_ListingsAStoreShouldNotGive(t *testing.T) {
	cases := map[string]func(n int, prefix string, p []s3x.Object, nk, nv string) ([]s3x.Object, string, string){
		// Always "more", with the same markers: the bound ends it.
		"endless pages": func(_ int, _ string, p []s3x.Object, _, _ string) ([]s3x.Object, string, string) {
			return p, "k", "v"
		},
		// Endless empty pages.
		"empty pages forever": func(int, string, []s3x.Object, string, string) ([]s3x.Object, string, string) {
			return nil, "k", "v"
		},
		// A version without an id.
		"no version id": func(_ int, _ string, p []s3x.Object, nk, nv string) ([]s3x.Object, string, string) {
			for i := range p {
				p[i].VersionID = ""
			}
			return p, nk, nv
		},
	}
	for name, page := range cases {
		w := newWorld(t)
		k := ProjectKey(TypeClaim, ref, 1)
		w.at(w.claim("a", 1, KindCreate, Hash{}))
		h, l := w.hooked()
		h.page = page
		if v := l.readRule(context.Background(), k, Oldest); v.State != Unknown {
			t.Errorf("%s: %v %s", name, v.State, v.Reason)
		}
		if out, v := l.Create(context.Background(), k, w.claim("b", 1, KindCreate, Hash{})); out != Undecided || v.State != Unknown {
			t.Errorf("%s: create %v %v", name, out, v.State)
		}
	}
	// Pages filled by other, longer keys that share the prefix: they list
	// after the key, so the listing ends at the first of them and they do not
	// make the key unreadable (absent here).
	w := newWorld(t)
	w.f.pageSize = 1
	k := ProjectKey(TypeClaim, ref, 1)
	for range maxPages + 1 {
		w.f.raw(k+"x", []byte("flood"))
	}
	if v := w.read(k); v.State != Absent {
		t.Errorf("a key before %d longer keys: %v %s", maxPages+1, v.State, v.Reason)
	}
	// Delete markers between versions are not versions and change nothing.
	w = newWorld(t)
	good := w.claim("a", 1, KindCreate, Hash{})
	w.f.raw(k, good)
	w.f.as(true, true).Send(context.Background(), deleteMarker(k))
	w.f.raw(k, []byte("later"))
	w.f.as(true, true).Send(context.Background(), deleteMarker(k))
	if v := w.read(k); v.State != Valid || v.Hash != HashOf(good) || v.Versions != 2 {
		t.Errorf("markers between versions: %v %d", v.State, v.Versions)
	}
}

// A context already cancelled: a read is unknown, a create undecided.
func TestCancelledContext(t *testing.T) {
	w := newWorld(t)
	k := ProjectKey(TypeClaim, ref, 1)
	w.at(w.claim("a", 1, KindCreate, Hash{}))
	h, l := w.hooked()
	h.fail = func(_ int, _, _ string) error { return nil }
	w.f.fail = func(ctx context.Context, _, _ string) error { return ctx.Err() }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v := l.readRule(ctx, k, Oldest); v.State != Unknown {
		t.Errorf("read: %v", v.State)
	}
	if out, v := l.Create(ctx, ProjectKey(TypeClaim, ref, 2), []byte("x")); out != Undecided || v.State != Unknown {
		t.Errorf("create: %v %v", out, v.State)
	}
}

// Create against stores that answer the put wrongly: the listing decides.
func TestCreateAgainstLyingPuts(t *testing.T) {
	k := ProjectKey(TypeClaim, ref, 1)
	type putFn = func(c fakeCred, ctx context.Context, key string, body []byte, ifAbsent bool) (string, error)
	cases := []struct {
		name string
		put  putFn
		want Outcome
	}{
		{"a 500 after the write", func(c fakeCred, ctx context.Context, key string, body []byte, _ bool) (string, error) {
			c.Put(ctx, key, body, nil, true)
			return "", errors.New("HTTP 500")
		}, Won},
		{"a 2xx without the write", func(fakeCred, context.Context, string, []byte, bool) (string, error) { return "v1", nil }, Undecided},
		{"a 412 on an empty key", func(fakeCred, context.Context, string, []byte, bool) (string, error) { return "", s3x.ErrExists }, Undecided},
		{"a 2xx with the body cut", func(c fakeCred, ctx context.Context, key string, body []byte, _ bool) (string, error) {
			return c.Put(ctx, key, body[:len(body)/2], nil, true)
		}, Lost},
	}
	for _, c := range cases {
		w := newWorld(t)
		h, l := w.hooked()
		h.put = c.put
		body := w.claim("a", 1, KindCreate, Hash{})
		out, v := l.Create(context.Background(), k, body)
		if out != c.want {
			t.Errorf("%s: %v %v %s, want %v", c.name, out, v.State, v.Reason, c.want)
		}
		if out == Won && (v.State != Valid || v.Hash != HashOf(body)) {
			t.Errorf("%s: won with %v", c.name, v.State)
		}
		if out == Lost && v.State == Valid {
			t.Errorf("%s: lost to a valid object", c.name)
		}
	}
	// The store ignores the condition: both creates are written, the second
	// creator learns it lost, and both read the first.
	w := newWorld(t)
	w.f.ignoreCondition = true
	a, b := w.claim("a", 1, KindCreate, Hash{}), w.claim("b", 1, KindCreate, Hash{})
	if out, _ := w.l.Create(context.Background(), k, a); out != Won {
		t.Fatalf("first: %v", out)
	}
	if out, v := w.l.Create(context.Background(), k, b); out != Lost || v.Hash != HashOf(a) || v.Versions != 2 {
		t.Errorf("second: %v %d", out, v.Versions)
	}
	// Repeating one's own create after a lost answer is idempotent: won.
	if out, _ := w.l.Create(context.Background(), k, a); out != Won {
		t.Errorf("repeat: %v", out)
	}
	// Empty and oversized bodies are not written.
	for _, body := range [][]byte{nil, bytes.Repeat([]byte("x"), MaxObject+1)} {
		before := len(w.f.keys)
		if out, _ := w.l.Create(context.Background(), "owners/x/1.claim", body); out != Undecided || len(w.f.keys) != before {
			t.Errorf("a body of %d bytes: %v", len(body), out)
		}
	}
}

// A squatter over MaxObject at a key: a read decides (invalid, too large),
// so a create there has lost; it must not stay undecided for ever.
func TestCreateUnderOversizedSquatter(t *testing.T) {
	w := newWorld(t)
	k := ProjectKey(TypeClaim, ref, 1)
	w.f.raw(k, bytes.Repeat([]byte("x"), MaxObject+1))
	if v := w.read(k); v.State != Invalid || v.Reason != ReasonTooLarge {
		t.Fatalf("read: %v %s", v.State, v.Reason)
	}
	if out, v := w.l.Create(context.Background(), k, w.claim("a", 1, KindCreate, Hash{})); out != Lost || v.State != Invalid {
		t.Errorf("create under an oversized squatter: %v %v %s, want lost, invalid", out, v.State, v.Reason)
	}
}

// For a declaration or a tombstone any valid version counts, so that "a
// version put first by someone else cannot hide one". The ledger's one
// write must then be able to put the valid version after a squatter.
func TestCreateTerminalAfterSquatter(t *testing.T) {
	for _, name := range []string{"declaration", "tombstone"} {
		w := newWorld(t)
		var b []byte
		if name == "declaration" {
			b = w.lost("a")
		} else {
			b = w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(w.at(w.claim("a", 1, KindCreate, Hash{})))})
		}
		o, _, _ := decode(b)
		w.f.raw(o.Key, []byte("squat"))
		w.l.Create(context.Background(), o.Key, b)
		if v := w.read(o.Key); v.State != Valid {
			t.Errorf("%s created after a squatter: the key reads %v %s (%d versions)", name, v.State, v.Reason, v.Versions)
		}
	}
}

// A store that lists a key's versions oldest first (against S3's order)
// makes the ledger take the newest as the object; the probe's
// oldest-version row is what refuses such a store (TestProbeLyingStores).
func TestListingOrderIsTrusted(t *testing.T) {
	w := newWorld(t)
	k := ProjectKey(TypeClaim, ref, 1)
	a, b := w.claim("a", 1, KindCreate, Hash{}), w.claim("b", 1, KindCreate, Hash{})
	w.f.raw(k, a)
	w.f.raw(k, b)
	h, l := w.hooked()
	h.page = func(_ int, _ string, p []s3x.Object, nk, nv string) ([]s3x.Object, string, string) {
		slices.Reverse(p)
		return p, nk, nv
	}
	if v := l.readRule(context.Background(), k, Oldest); v.Hash != HashOf(b) {
		t.Errorf("reversed listing: %v", v.State)
	}
	if v := w.read(k); v.Hash != HashOf(a) {
		t.Errorf("control: %v", v.State)
	}
}

// A version of exactly MaxObject bytes is read and judged (here: not an
// object); only one over the bound is refused unread as too large.
func TestVersionAtTheBound(t *testing.T) {
	w := newWorld(t)
	k := ProjectKey(TypeClaim, ref, 1)
	w.f.raw(k, bytes.Repeat([]byte("x"), MaxObject))
	if v := w.read(k); v.State != Invalid || v.Reason != ReasonMalformed {
		t.Errorf("%d bytes: %v %s", MaxObject, v.State, v.Reason)
	}
}
