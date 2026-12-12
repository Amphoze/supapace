package fleet

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/Amphoze/supapace/internal/repl"
	"github.com/Amphoze/supapace/internal/s3x"
)

// fakeStore is a versioned bucket in memory. Its knobs make it a store that
// accepts concurrent conditional creates, pages its listings small, fails a
// call, or locks new objects.
type fakeStore struct {
	mu              sync.Mutex
	keys            map[string][]fakeVersion // oldest first
	n               int
	suspended       bool // versioning suspended
	ignoreCondition bool // every conditional create is accepted
	conflict        bool // a refused conditional create answers 409, not 412
	pageSize        int  // 0: 1000
	lockMode        string
	lockSetting     string // "denied": the bucket's lock setting answers 403; "hidden": and HEAD shows no lock either; "enabled": lock enabled, no default
	lifecycle       string // the ?lifecycle document; "": none (404); "denied": 403
	// fail, when set, answers a call instead of the store: op is put, get or list.
	fail func(ctx context.Context, op, key string) error
	// other, when set, makes get answer this version id instead of the one asked for.
	other string
}

type fakeVersion struct {
	id     string
	body   []byte
	marker bool
}

func newFakeStore() *fakeStore { return &fakeStore{keys: map[string][]fakeVersion{}} }

// raw appends a version as a ledger writer with no condition would.
func (f *fakeStore) raw(key string, body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	f.keys[key] = append(f.keys[key], fakeVersion{id: fmt.Sprintf("v%04d", f.n), body: bytes.Clone(body)})
}

// fakeCred is the bucket under one credential's rights.
type fakeCred struct {
	f           *fakeStore
	write, dele bool
}

func (f *fakeStore) as(write, del bool) fakeCred { return fakeCred{f: f, write: write, dele: del} }

func (c fakeCred) cred() ProbeCred {
	return ProbeCred{Connect: func() (Store, error) { return c, nil }, Raw: c}
}

func (c fakeCred) failed(ctx context.Context, op, key string) error {
	if c.f.fail == nil {
		return nil
	}
	return c.f.fail(ctx, op, key)
}

func (c fakeCred) Put(ctx context.Context, key string, body []byte, _ map[string]string, ifAbsent bool) (string, error) {
	if err := c.failed(ctx, "put", key); err != nil {
		return "", err
	}
	if !c.write {
		return "", s3x.ErrDenied
	}
	f := c.f
	f.mu.Lock()
	defer f.mu.Unlock()
	if ifAbsent && !f.ignoreCondition {
		for _, v := range f.keys[key] {
			if !v.marker && f.conflict {
				return "", s3x.ErrConflict
			}
			if !v.marker {
				return "", s3x.ErrExists
			}
		}
	}
	f.n++
	id := fmt.Sprintf("v%04d", f.n)
	if f.suspended {
		f.keys[key] = []fakeVersion{{id: "null", body: bytes.Clone(body)}}
		return "", fmt.Errorf("s3x: write of %q answered without a version id", key)
	}
	f.keys[key] = append(f.keys[key], fakeVersion{id: id, body: bytes.Clone(body)})
	return id, nil
}

func (c fakeCred) Get(ctx context.Context, key, vid string, w io.Writer, max int64) (s3x.Object, error) {
	if err := c.failed(ctx, "get", key); err != nil {
		return s3x.Object{}, err
	}
	f := c.f
	f.mu.Lock()
	defer f.mu.Unlock()
	vs := f.keys[key]
	for i := len(vs) - 1; i >= 0; i-- {
		v := vs[i]
		if v.marker || vid != "" && v.id != vid {
			continue
		}
		if int64(len(v.body)) > max {
			return s3x.Object{}, fmt.Errorf("s3x: GET %q: over %d", key, max)
		}
		w.Write(v.body)
		id := v.id
		if f.other != "" {
			id = f.other
		}
		return s3x.Object{Key: key, VersionID: id, Size: int64(len(v.body))}, nil
	}
	return s3x.Object{}, s3x.ErrNotFound
}

// ListVersions lists by key, a key's versions newest first, paged by the
// last entry's key and version id.
func (c fakeCred) ListVersions(ctx context.Context, prefix, km, vm string) ([]s3x.Object, string, string, error) {
	if err := c.failed(ctx, "list", prefix); err != nil {
		return nil, "", "", err
	}
	f := c.f
	f.mu.Lock()
	defer f.mu.Unlock()
	var all []s3x.Object
	keys := slices.Sorted(func(yield func(string) bool) {
		for k := range f.keys {
			if strings.HasPrefix(k, prefix) && !yield(k) {
				return
			}
		}
	})
	for _, k := range keys {
		vs := f.keys[k]
		for i := len(vs) - 1; i >= 0; i-- {
			all = append(all, s3x.Object{Key: k, VersionID: vs[i].id, Size: int64(len(vs[i].body)), DeleteMarker: vs[i].marker, Latest: i == len(vs)-1})
		}
	}
	start := 0
	if km != "" {
		for i, o := range all {
			if o.Key == km && o.VersionID == vm {
				start = i + 1
			}
		}
	}
	size := f.pageSize
	if size == 0 {
		size = 1000
	}
	all = all[start:]
	if len(all) <= size {
		return all, "", "", nil
	}
	last := all[size-1]
	return all[:size], last.Key, last.VersionID, nil
}

// Send answers the probe's signed requests: the versioning setting, a HEAD
// with the lock headers, a DELETE of a version or a delete marker.
func (c fakeCred) Send(ctx context.Context, r repl.RawRequest) (int, string, http.Header, []byte, error) {
	f := c.f
	switch {
	case r.Method == http.MethodGet && r.Query.Has("versioning"):
		st := "Enabled"
		if f.suspended {
			st = "Suspended"
		}
		doc, _ := xml.Marshal(struct {
			XMLName xml.Name `xml:"VersioningConfiguration"`
			Status  string
		}{Status: st})
		return 200, "", http.Header{}, doc, nil
	case r.Method == http.MethodGet && r.Query.Has("object-lock"):
		switch {
		case f.lockSetting == "enabled":
			return 200, "", http.Header{}, []byte("<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"), nil
		case f.lockSetting != "":
			return 403, "AccessDenied", http.Header{}, nil, nil
		case f.lockMode == "":
			return 404, "ObjectLockConfigurationNotFoundError", http.Header{}, nil, nil
		}
		doc := "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>" +
			f.lockMode + "</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>"
		return 200, "", http.Header{}, []byte(doc), nil
	case r.Method == http.MethodGet && r.Query.Has("lifecycle"):
		switch f.lifecycle {
		case "":
			return 404, "NoSuchLifecycleConfiguration", http.Header{}, nil, nil
		case "denied":
			return 403, "AccessDenied", http.Header{}, nil, nil
		}
		return 200, "", http.Header{}, []byte(f.lifecycle), nil
	case r.Method == http.MethodHead:
		h := http.Header{}
		if f.lockMode != "" && f.lockSetting != "hidden" {
			h.Set("X-Amz-Object-Lock-Mode", f.lockMode)
			h.Set("X-Amz-Object-Lock-Retain-Until-Date", "2099-01-01T00:00:00Z")
		}
		return 200, "", h, nil, nil
	case r.Method == http.MethodDelete:
		if !c.dele {
			return 403, "AccessDenied", http.Header{}, nil, nil
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if vid := r.Query.Get("versionId"); vid != "" {
			f.keys[r.Key] = slices.DeleteFunc(f.keys[r.Key], func(v fakeVersion) bool { return v.id == vid })
		} else {
			f.n++
			f.keys[r.Key] = append(f.keys[r.Key], fakeVersion{id: fmt.Sprintf("v%04d", f.n), marker: true})
		}
		return 204, "", http.Header{}, nil, nil
	}
	return 400, "NotImplemented", http.Header{}, nil, nil
}
