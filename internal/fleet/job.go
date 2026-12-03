package fleet

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/repl"
	"github.com/Amphoze/supapace/internal/s3x"
)

// ReadKeys is a ledger job's read: for each exact key its object versions,
// oldest first, each body read when it is at most MaxObject bytes. It
// judges nothing: the node's daemon does, with the root's key (Snapshot). A
// key whose listing or get fails, or with more versions than a job carries,
// is unknown.
func ReadKeys(ctx context.Context, st Store, keys []string) []jobio.LedgerKey {
	out := make([]jobio.LedgerKey, 0, len(keys))
	for _, key := range keys {
		k := jobio.LedgerKey{Key: key}
		vs, v := versionsOf(ctx, st, key)
		switch {
		case v.State == Unknown:
			k.Unknown = string(v.Reason)
		case len(vs) > jobio.LedgerMaxVersions:
			k.Unknown = string(ReasonTooManyVersion)
		}
		for _, o := range vs {
			if k.Unknown != "" {
				break
			}
			lv := jobio.LedgerVersion{VersionID: o.VersionID, Size: o.Size}
			if o.Size <= MaxObject {
				var buf bytes.Buffer
				got, err := st.Get(ctx, key, o.VersionID, &buf, MaxObject)
				if err != nil || got.VersionID != o.VersionID || int64(buf.Len()) != o.Size {
					k.Unknown, k.Versions = string(ReasonUnreadable), nil
					break
				}
				lv.Body = buf.Bytes()
			}
			k.Versions = append(k.Versions, lv)
		}
		out = append(out, k)
	}
	return out
}

// Snapshot is a Store over what a ledger job read: the keys it read, as the
// store listed them. A key it did not read, or read as unknown, is an error
// (unknown); it takes no write.
type Snapshot map[string]jobio.LedgerKey

func NewSnapshot(keys []jobio.LedgerKey) Snapshot {
	s := Snapshot{}
	for _, k := range keys {
		s[k.Key] = k
	}
	return s
}

var errNotRead = errors.New("fleet: the key was not read")

func (s Snapshot) Put(context.Context, string, []byte, map[string]string, bool) (string, error) {
	return "", errors.New("fleet: a snapshot takes no write")
}

func (s Snapshot) Get(_ context.Context, key, vid string, w io.Writer, max int64) (s3x.Object, error) {
	k, ok := s[key]
	if !ok || k.Unknown != "" {
		return s3x.Object{}, errNotRead
	}
	for _, v := range k.Versions {
		if v.VersionID == vid && v.Body != nil && int64(len(v.Body)) <= max {
			w.Write(v.Body)
			return s3x.Object{Key: key, VersionID: vid, Size: int64(len(v.Body))}, nil
		}
	}
	return s3x.Object{}, errNotRead
}

// ListVersions lists exactly the key it is given, newest first, as a store does.
func (s Snapshot) ListVersions(_ context.Context, prefix, km, _ string) ([]s3x.Object, string, string, error) {
	k, ok := s[prefix]
	if !ok || k.Unknown != "" || km != "" {
		return nil, "", "", errNotRead
	}
	var page []s3x.Object
	for _, v := range k.Versions {
		page = append(page, s3x.Object{Key: prefix, VersionID: v.VersionID, Size: v.Size})
	}
	slices.Reverse(page)
	return page, "", "", nil
}

// Refused is the write probe a node runs at a named location with one of its
// own write credentials: a conditional create below ".probe/" there must be
// refused with 403 (the location is another's, or the ledger), and the same
// at the credential's own location must be accepted (the control: a 403
// alone is also a wrong signature or a skewed clock).
func Refused(ctx context.Context, target Store, targetPrefix string, own Store, ownPrefix string) jobio.ProbeRow {
	const name = "write-refused"
	b := make([]byte, 8)
	rand.Read(b)
	rel := "/fleet-" + hex.EncodeToString(b)
	if _, err := own.Put(ctx, repl.ProbeBase(ownPrefix)+rel, []byte("probe"), nil, true); err != nil {
		return jobio.ProbeRow{Name: name, OK: false, Detail: "control: the credential's own location refused a write: " + err.Error()}
	}
	_, err := target.Put(ctx, repl.ProbeBase(targetPrefix)+rel, []byte("probe"), nil, true)
	switch {
	case errors.Is(err, s3x.ErrDenied):
		return jobio.ProbeRow{Name: name, OK: true, Detail: "a write was refused (403); control: the credential's own location accepted one"}
	case err == nil:
		return jobio.ProbeRow{Name: name, OK: false, Detail: "the location accepted a write with this credential"}
	}
	return jobio.ProbeRow{Name: name, OK: false, Detail: fmt.Sprintf("unknown: the write answered %v", err)}
}

// ReadOnly is the write probe of a credential that only reads (a node's
// ledger credential) at the location it reads: below ".probe/" there, a
// conditional create and a plain put must both be refused with 403, and so
// must a delete-marker request at a new key and a delete of a version already
// there (the store probe leaves versions below ".probe/"), the version kept
// and no marker listed. Its control is the version listing of ".probe/" at
// the same location with the same credential, sent through the same client
// as the puts: the credential signs and is accepted there, so a 403 is a
// refusal of the write, not of the credential or the clock. raw sends the
// deletes with the same credential; it deletes only below ".probe/".
func ReadOnly(ctx context.Context, target Store, raw repl.Raw, prefix string) jobio.ProbeRow {
	const name = "write-refused"
	fail := func(format string, args ...any) jobio.ProbeRow {
		return jobio.ProbeRow{Name: name, OK: false, Detail: fmt.Sprintf(format, args...)}
	}
	b := make([]byte, 8)
	rand.Read(b)
	base := repl.ProbeBase(prefix) + "/"
	key := base + "fleet-" + hex.EncodeToString(b)
	page, _, _, err := target.ListVersions(ctx, base, "", "")
	if err != nil {
		return fail("control: a listing with this credential was not answered: %v", err)
	}
	var old s3x.Object
	for _, o := range page {
		if !o.DeleteMarker && o.VersionID != "" && strings.HasPrefix(o.Key, base) {
			old = o
			break
		}
	}
	for _, ifAbsent := range []bool{true, false} {
		_, err := target.Put(ctx, key, []byte("probe"), nil, ifAbsent)
		switch {
		case errors.Is(err, s3x.ErrDenied):
			continue
		case err == nil:
			return fail("the location accepted a write with this credential")
		}
		return fail("unknown: the write answered %v", err)
	}
	if old.Key == "" {
		return fail("unknown: no version below %s to try a version delete on (the store probe leaves some)", base)
	}
	s1, _, _, _, e1 := raw.Send(ctx, repl.RawRequest{Method: http.MethodDelete, Key: key})
	s2, _, _, _, e2 := raw.Send(ctx, repl.RawRequest{Method: http.MethodDelete, Key: old.Key, Query: url.Values{"versionId": {old.VersionID}}})
	if e1 != nil || e2 != nil {
		return fail("unknown: a delete was not answered: %v", errors.Join(e1, e2))
	}
	kept, marker := false, false
	for _, k := range []string{key, old.Key} {
		page, _, _, err := target.ListVersions(ctx, k, "", "")
		if err != nil {
			return fail("unknown: the versions after the deletes could not be listed: %v", err)
		}
		for _, o := range page {
			kept = kept || o.Key == old.Key && o.VersionID == old.VersionID && !o.DeleteMarker
			marker = marker || o.Key == key && o.DeleteMarker
		}
	}
	if s1 != http.StatusForbidden || s2 != http.StatusForbidden || !kept || marker {
		return fail("a delete with this credential was not refused: delete-marker request answered %d, version delete answered %d, version kept %v, marker listed %v", s1, s2, kept, marker)
	}
	return jobio.ProbeRow{Name: name, OK: true, Detail: "a create, a put, a delete marker and a version delete were refused (403); control: a listing with the same credential was answered"}
}
