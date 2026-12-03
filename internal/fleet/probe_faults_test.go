package fleet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/repl"
	"github.com/Amphoze/supapace/internal/s3x"
)

// liar is the fake bucket with one lie of a kind a store could tell; it is
// used for both credentials, with the rights of fakeCred.
type liar struct {
	fakeCred
	put  func(c fakeCred, ctx context.Context, key string, body []byte, ifAbsent bool) (string, error)
	get  func(c fakeCred, ctx context.Context, key, vid string, w io.Writer, max int64) (s3x.Object, error)
	list func(p []s3x.Object) []s3x.Object
	send func(c fakeCred, ctx context.Context, r repl.RawRequest) (int, string, http.Header, []byte, error)
}

func (l liar) Put(ctx context.Context, key string, body []byte, meta map[string]string, ifAbsent bool) (string, error) {
	if l.put != nil {
		return l.put(l.fakeCred, ctx, key, body, ifAbsent)
	}
	return l.fakeCred.Put(ctx, key, body, meta, ifAbsent)
}

func (l liar) Get(ctx context.Context, key, vid string, w io.Writer, max int64) (s3x.Object, error) {
	if l.get != nil {
		return l.get(l.fakeCred, ctx, key, vid, w, max)
	}
	return l.fakeCred.Get(ctx, key, vid, w, max)
}

func (l liar) ListVersions(ctx context.Context, prefix, km, vm string) ([]s3x.Object, string, string, error) {
	p, nk, nv, err := l.fakeCred.ListVersions(ctx, prefix, km, vm)
	if err == nil && l.list != nil {
		p = l.list(p)
	}
	return p, nk, nv, err
}

func (l liar) Send(ctx context.Context, r repl.RawRequest) (int, string, http.Header, []byte, error) {
	if l.send != nil {
		return l.send(l.fakeCred, ctx, r)
	}
	return l.fakeCred.Send(ctx, r)
}

func (l liar) cred() ProbeCred {
	return ProbeCred{Connect: func() (Store, error) { return l, nil }, Raw: l}
}

// Each lying store fails the row that names its lie; none passes the probe.
func TestProbeLyingStores(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	cases := []struct {
		name  string
		mk    func(l *liar)
		fails string
	}{
		{"lists a key's versions oldest first", func(l *liar) {
			l.list = func(p []s3x.Object) []s3x.Object { slices.Reverse(p); return p }
		}, "oldest-version"},
		{"serves the latest version whatever is asked, under the id asked", func(l *liar) {
			l.get = func(c fakeCred, ctx context.Context, key, vid string, w io.Writer, max int64) (s3x.Object, error) {
				o, err := c.Get(ctx, key, "", w, max)
				o.VersionID = vid
				return o, err
			}
		}, "oldest-version"},
		{"drops an unconditional put and answers 2xx", func(l *liar) {
			l.put = func(c fakeCred, ctx context.Context, key string, body []byte, ifAbsent bool) (string, error) {
				if !ifAbsent {
					return "v9999", nil
				}
				return c.Put(ctx, key, body, nil, ifAbsent)
			}
		}, "oldest-version"},
		{"says versioning is on and overwrites", func(l *liar) {
			l.put = func(c fakeCred, ctx context.Context, key string, body []byte, ifAbsent bool) (string, error) {
				id, err := c.Put(ctx, key, body, nil, ifAbsent)
				if err == nil {
					c.f.mu.Lock()
					c.f.keys[key] = c.f.keys[key][len(c.f.keys[key])-1:]
					c.f.mu.Unlock()
				}
				return id, err
			}
		}, "oldest-version"},
		{"answers 412 to the losers but writes them too", func(l *liar) {
			l.put = func(c fakeCred, ctx context.Context, key string, body []byte, ifAbsent bool) (string, error) {
				mu.Lock()
				first := !seen[key]
				seen[key] = true
				mu.Unlock()
				c.f.mu.Lock()
				c.f.n++
				id := fmt.Sprintf("v%04d", c.f.n)
				c.f.keys[key] = append(c.f.keys[key], fakeVersion{id: id, body: bytes.Clone(body)})
				c.f.mu.Unlock()
				if !first && ifAbsent {
					return "", s3x.ErrExists
				}
				return id, nil
			}
		}, "create-race"},
		{"refuses every create with 412", func(l *liar) {
			l.put = func(fakeCred, context.Context, string, []byte, bool) (string, error) { return "", s3x.ErrExists }
		}, "create-race"},
		{"lists a new key only on the second listing", func(l *liar) {
			listed := map[string]bool{}
			l.list = func(p []s3x.Object) []s3x.Object {
				mu.Lock()
				defer mu.Unlock()
				out := p[:0]
				for _, o := range p {
					if listed[o.Key] {
						out = append(out, o)
					}
					listed[o.Key] = true
				}
				return out
			}
		}, "read-after-create"},
		{"answers 403 to a delete marker and places it", func(l *liar) {
			l.send = func(c fakeCred, ctx context.Context, r repl.RawRequest) (int, string, http.Header, []byte, error) {
				if r.Method == http.MethodDelete {
					c.dele = true
					c.Send(ctx, r)
					return 403, "AccessDenied", http.Header{}, nil, nil
				}
				return c.Send(ctx, r)
			}
		}, "no-version-delete"},
		{"answers 204 to a delete and keeps the version", func(l *liar) {
			l.send = func(c fakeCred, ctx context.Context, r repl.RawRequest) (int, string, http.Header, []byte, error) {
				if r.Method == http.MethodDelete {
					return 204, "", http.Header{}, nil, nil
				}
				return c.Send(ctx, r)
			}
		}, "no-version-delete"},
		{"does not answer the versioning setting", func(l *liar) {
			l.send = func(c fakeCred, ctx context.Context, r repl.RawRequest) (int, string, http.Header, []byte, error) {
				if r.Query.Has("versioning") {
					return 0, "", nil, nil, errors.New("timeout")
				}
				return c.Send(ctx, r)
			}
		}, "versioning"},
		{"answers the versioning setting with garbage", func(l *liar) {
			l.send = func(c fakeCred, ctx context.Context, r repl.RawRequest) (int, string, http.Header, []byte, error) {
				if r.Query.Has("versioning") {
					return 200, "", http.Header{}, []byte("<html>"), nil
				}
				return c.Send(ctx, r)
			}
		}, "versioning"},
	}
	for _, c := range cases {
		f := newFakeStore()
		w := liar{fakeCred: f.as(true, false)}
		r := liar{fakeCred: f.as(false, false)}
		c.mk(&w)
		c.mk(&r)
		rows := Probe(context.Background(), w.cred(), r.cred(), ProbeRounds)
		if row := rowsByName(rows)[c.fails]; row.OK {
			t.Errorf("%s: row %s passed: %s", c.name, c.fails, row.Detail)
		}
		if Refusal(rows) == nil {
			t.Errorf("%s: the probe passed", c.name)
		}
	}
}

// A store whose connections fail: every row but the lock row fails, none
// panics, and the refusal names each.
func TestProbeNoConnection(t *testing.T) {
	f := newFakeStore()
	bad := ProbeCred{Connect: func() (Store, error) { return nil, errors.New("dial: refused") }, Raw: f.as(true, false)}
	rows := rowsByName(Probe(context.Background(), bad, bad, ProbeRounds))
	for _, n := range []string{"create-race", "read-after-create", "oldest-version", "ledger-read", "no-version-delete"} {
		if rows[n].OK {
			t.Errorf("%s passed without a connection", n)
		}
	}
}
