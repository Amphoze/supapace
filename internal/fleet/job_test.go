package fleet

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/repl"
	"github.com/Amphoze/supapace/internal/s3x"
)

// What a ledger job reads, judged by the daemon over a snapshot, is what a
// direct read judges; a key the job did not read, or read as unknown, is
// unknown, never absent.
func TestSnapshot_JudgesAsADirectRead(t *testing.T) {
	w := newWorld(t)
	c := w.at(w.claim("a", 1, KindCreate, Hash{}))
	rel := w.release("a", 1, "b", c)
	k := ProjectKey(TypeRelease, ref, 1)
	w.f.raw(k, []byte("squat"))
	w.f.raw(k, rel)
	keys := []string{k, ProjectKey(TypeClaim, ref, 1), EnrolKey("a"), ProjectKey(TypeTomb, ref, 1)}
	got := ReadKeys(context.Background(), w.f.as(false, false), keys)
	l := NewLedger(NewSnapshot(got), pub(w.root), fleetName)
	for _, key := range keys {
		want := w.read(key)
		v := l.readRule(context.Background(), key, RuleOf(key))
		if v.State != want.State || v.Reason != want.Reason || v.Hash != want.Hash {
			t.Errorf("%s: snapshot %v %s, direct %v %s", key, v.State, v.Reason, want.State, want.Reason)
		}
	}
	// The claim's rule needs the signer's enrolment: without it in the snapshot, unknown.
	l = NewLedger(NewSnapshot(got[1:2]), pub(w.root), fleetName)
	if v := l.readRule(context.Background(), keys[1], Oldest); v.State != Unknown {
		t.Errorf("a dependency not read: %v", v.State)
	}
	// A store that fails: the key is unknown in the result and in the judgement.
	w.f.fail = func(_ context.Context, op, _ string) error {
		if op == "get" {
			return errors.New("HTTP 500")
		}
		return nil
	}
	got = ReadKeys(context.Background(), w.f.as(false, false), keys[:1])
	if got[0].Unknown == "" || len(got[0].Versions) != 0 {
		t.Fatalf("%+v", got[0])
	}
	if v := NewLedger(NewSnapshot(got), pub(w.root), fleetName).Read(context.Background(), k); v.State != Unknown {
		t.Errorf("%v", v.State)
	}
	// More versions than a job carries: unknown.
	w.f.fail = nil
	for range jobio.LedgerMaxVersions {
		w.f.raw(k, []byte("flood"))
	}
	if got := ReadKeys(context.Background(), w.f.as(false, false), keys[:1]); got[0].Unknown != string(ReasonTooManyVersion) {
		t.Errorf("%+v", got[0].Unknown)
	}
	if _, err := jobio.MarshalResult(jobio.LedgerResult{OK: true, Mode: "read", Keys: got}); err != nil {
		t.Error(err)
	}
}

// A write at another's location must be refused while the credential's own
// location accepts one; each other answer fails the row.
func TestRefused(t *testing.T) {
	ctx := context.Background()
	other, own := newFakeStore(), newFakeStore()
	if r := Refused(ctx, other.as(false, false), "", own.as(true, false), "p"); !r.OK {
		t.Errorf("refused: %+v", r)
	}
	if r := Refused(ctx, other.as(true, false), "", own.as(true, false), "p"); r.OK {
		t.Errorf("accepted elsewhere: %+v", r)
	}
	if r := Refused(ctx, other.as(false, false), "", own.as(false, false), "p"); r.OK {
		t.Errorf("no control: %+v", r)
	}
	// A location that does not answer, or answers anything but a refusal, has
	// refused nothing: the row fails.
	other.fail = func(_ context.Context, op, _ string) error {
		if op == "put" {
			return errors.New("HTTP 503")
		}
		return nil
	}
	if r := Refused(ctx, other.as(false, false), "", own.as(true, false), "p"); r.OK {
		t.Errorf("an unanswered write read as refused: %+v", r)
	}
}

// plainPutOnly accepts a put without a condition and refuses a conditional
// create, as a store whose policy grants one form of write may.
type plainPutOnly struct{ fakeCred }

func (p plainPutOnly) Put(ctx context.Context, key string, body []byte, meta map[string]string, ifAbsent bool) (string, error) {
	if ifAbsent {
		return "", s3x.ErrDenied
	}
	w := p.fakeCred
	w.write = true
	return w.Put(ctx, key, body, meta, false)
}

// createOnly accepts a conditional create and refuses a put without a
// condition.
type createOnly struct{ fakeCred }

func (c createOnly) Put(ctx context.Context, key string, body []byte, meta map[string]string, ifAbsent bool) (string, error) {
	if !ifAbsent {
		return "", s3x.ErrDenied
	}
	w := c.fakeCred
	w.write = true
	return w.Put(ctx, key, body, meta, true)
}

// oneDelete is a credential's signed requests when its policy grants one
// form of delete: a version delete (version) or a delete-marker request. The
// other form is refused (403). lie answers 403 to the form it carries out;
// noop answers 204 to it and carries out nothing.
type oneDelete struct {
	fakeCred
	version, lie, noop bool
}

func (d oneDelete) Send(ctx context.Context, r repl.RawRequest) (int, string, http.Header, []byte, error) {
	if r.Method != http.MethodDelete || r.Query.Has("versionId") != d.version {
		return d.fakeCred.Send(ctx, r)
	}
	if d.noop {
		return 204, "", http.Header{}, nil, nil
	}
	c := d.fakeCred
	c.dele = true
	st, code, h, doc, err := c.Send(ctx, r)
	if d.lie {
		return 403, "AccessDenied", h, doc, err
	}
	return st, code, h, doc, err
}

// unanswered is signed requests that are never answered.
type unanswered struct{}

func (unanswered) Send(context.Context, repl.RawRequest) (int, string, http.Header, []byte, error) {
	return 0, "", nil, nil, errors.New("connection reset")
}

// A credential that only reads is refused, where it reads, a create, a put,
// a delete-marker request and the delete of a version already below
// ".probe/", the version kept and no marker listed; a listing answered there
// is the control. Each write or delete it gets through (one form alone, or
// one carried out under a 403), a listing not answered, a write or delete not
// answered and no version to try a delete on each fail the row.
func TestReadOnly(t *testing.T) {
	ctx := context.Background()
	st := newFakeStore()
	st.raw(".probe/fleet-0/del-1", []byte("probe"))
	st.as(false, true).Send(ctx, repl.RawRequest{Method: http.MethodDelete, Key: ".probe/a-marked"})
	ro := st.as(false, false)
	if r := ReadOnly(ctx, ro, ro, ""); !r.OK || !strings.Contains(r.Detail, "a delete marker and a version delete were refused (403)") ||
		!strings.Contains(r.Detail, "listing with the same credential was answered") {
		t.Errorf("read only: %+v", r)
	}
	if r := ReadOnly(ctx, st.as(true, false), ro, ""); r.OK || !strings.Contains(r.Detail, "accepted a write") {
		t.Errorf("a credential that writes: %+v", r)
	}
	if r := ReadOnly(ctx, plainPutOnly{ro}, ro, ""); r.OK || !strings.Contains(r.Detail, "accepted a write") {
		t.Errorf("a credential that puts: %+v", r)
	}
	if r := ReadOnly(ctx, createOnly{ro}, ro, ""); r.OK || !strings.Contains(r.Detail, "accepted a write") {
		t.Errorf("a credential that creates: %+v", r)
	}
	for name, raw := range map[string]oneDelete{
		"places a delete marker":              {fakeCred: ro},
		"deletes a version":                   {fakeCred: ro, version: true},
		"places a marker under a 403":         {fakeCred: ro, lie: true},
		"deletes a version under a 403":       {fakeCred: ro, version: true, lie: true},
		"is answered 204 to a marker":         {fakeCred: ro, noop: true},
		"is answered 204 to a version delete": {fakeCred: ro, version: true, noop: true},
	} {
		st.raw(".probe/fleet-0/del-1", []byte("probe"))
		if r := ReadOnly(ctx, ro, raw, ""); r.OK || !strings.Contains(r.Detail, "a delete with this credential was not refused") {
			t.Errorf("a credential that %s: %+v", name, r)
		}
	}
	if r := ReadOnly(ctx, ro, ro.f.as(false, true), ""); r.OK {
		t.Errorf("a credential that deletes: %+v", r)
	}
	if r := ReadOnly(ctx, ro, unanswered{}, ""); r.OK || !strings.HasPrefix(r.Detail, "unknown: a delete was not answered") {
		t.Errorf("an unanswered delete read as refused: %+v", r)
	}
	if r := ReadOnly(ctx, ro, ro, "elsewhere"); r.OK || !strings.HasPrefix(r.Detail, "unknown: no version below elsewhere/.probe/") {
		t.Errorf("no version to delete: %+v", r)
	}
	st.fail = func(_ context.Context, op, _ string) error {
		if op == "list" {
			return s3x.ErrDenied
		}
		return nil
	}
	if r := ReadOnly(ctx, ro, ro, ""); r.OK || !strings.HasPrefix(r.Detail, "control:") {
		t.Errorf("no listing: %+v", r)
	}
	st.fail = func(_ context.Context, op, _ string) error {
		if op == "put" {
			return errors.New("HTTP 503")
		}
		return nil
	}
	if r := ReadOnly(ctx, ro, ro, ""); r.OK || !strings.HasPrefix(r.Detail, "unknown:") {
		t.Errorf("an unanswered write read as refused: %+v", r)
	}
}
