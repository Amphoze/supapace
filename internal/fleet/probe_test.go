package fleet

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func rowsByName(rows []ProbeRow) map[string]ProbeRow {
	m := map[string]ProbeRow{}
	for _, r := range rows {
		m[r.Name] = r
	}
	return m
}

var probeRows = []string{"versioning", "create-race", "read-after-create", "oldest-version", "ledger-read", "no-version-delete", "no-expiry", "default-lock"}

// A store as a ledger needs it passes every row; each store that lacks one
// requirement fails that row alone, with a refusal that names it and what to change.
func TestProbe_Rows(t *testing.T) {
	probe := func(f *fakeStore, wdel, rwrite, rdel bool) []ProbeRow {
		return Probe(context.Background(), f.as(true, wdel).cred(), f.as(rwrite, rdel).cred(), ProbeRounds)
	}
	rows := probe(newFakeStore(), false, false, false)
	if len(rows) != len(probeRows) {
		t.Fatalf("%d rows", len(rows))
	}
	for i, r := range rows {
		if r.Name != probeRows[i] || !r.OK || r.Warn {
			t.Errorf("control: %+v", r)
		}
	}
	if err := Refusal(rows); err != nil {
		t.Errorf("control refused: %v", err)
	}

	cases := []struct {
		name             string
		set              func(*fakeStore)
		wdel, rwr, rdel  bool
		fails, msgSubstr string
	}{
		{"both creates accepted", func(f *fakeStore) { f.ignoreCondition = true }, false, false, false, "create-race",
			`fleet: this object store cannot hold a fleet ledger: row "create-race": 16 of 16 concurrent creates of one key were accepted in round 1 (exactly one must be). Use one bucket at one site, without multi-site replication.`},
		{"versioning suspended", func(f *fakeStore) { f.suspended = true }, false, false, false, "versioning", `status "Suspended". Enable versioning`},
		{"the write credential deletes", nil, true, false, false, "no-version-delete", "the ledger-write credential: version delete answered 204"},
		{"the read credential deletes", nil, false, false, true, "no-version-delete", "the ledger-read credential: version delete answered 204"},
		{"the read credential writes", nil, false, true, false, "ledger-read", "the ledger-read credential wrote an object"},
	}
	for _, c := range cases {
		f := newFakeStore()
		if c.set != nil {
			c.set(f)
		}
		rows := rowsByName(probe(f, c.wdel, c.rwr, c.rdel))
		if rows[c.fails].OK {
			t.Errorf("%s: row %s passed: %s", c.name, c.fails, rows[c.fails].Detail)
		}
		err := Refusal(probe(f, c.wdel, c.rwr, c.rdel))
		if err == nil || !strings.Contains(err.Error(), c.msgSubstr) || !strings.Contains(err.Error(), `row "`+c.fails+`"`) {
			t.Errorf("%s: refusal %v", c.name, err)
		}
	}
}

// A store that fails a listing is refused, never passed.
func TestProbe_UnansweredListingFails(t *testing.T) {
	f := newFakeStore()
	f.fail = func(_ context.Context, op, _ string) error {
		if op == "list" {
			return errors.New("s3x: GET: HTTP 500 InternalError")
		}
		return nil
	}
	rows := rowsByName(Probe(context.Background(), f.as(true, false).cred(), f.as(false, false).cred(), ProbeRounds))
	for _, n := range []string{"create-race", "read-after-create", "oldest-version", "ledger-read", "no-version-delete"} {
		if rows[n].OK {
			t.Errorf("%s passed", n)
		}
	}
}

// A default retention lock is a warning: the row passes, says why, and asks
// for it to be removed; so is a store that does not say. Control: no lock.
func TestProbe_LockIsAWarning(t *testing.T) {
	for _, c := range []struct {
		mode, setting string
		warn          bool
		says          string
	}{
		{"", "", false, "no object lock configuration"},
		{"COMPLIANCE", "", true, "remove its default retention"},
		{"COMPLIANCE", "denied", true, "new objects carry a COMPLIANCE retention lock"},
		{"COMPLIANCE", "hidden", true, "check that the bucket has no default retention"},
		{"", "enabled", true, "object lock enabled, without a default retention"},
	} {
		f := newFakeStore()
		f.lockMode, f.lockSetting = c.mode, c.setting
		rows := Probe(context.Background(), f.as(true, false).cred(), f.as(false, false).cred(), ProbeRounds)
		r := rowsByName(rows)["default-lock"]
		if !r.OK || r.Warn != c.warn || !strings.Contains(r.Detail, c.says) || c.warn && !strings.Contains(r.Detail, "administrator") {
			t.Errorf("%+v: %+v", c, r)
		}
		if Refusal(rows) != nil {
			t.Errorf("%+v: refused", c)
		}
	}
}

// Losers answered 409 instead of 412 still pass: exactly one accepted and the
// read-back returns it. Control: an accepting store fails on the same path.
func TestProbe_ConflictLosersPass(t *testing.T) {
	f := newFakeStore()
	f.conflict = true
	r := rowsByName(Probe(context.Background(), f.as(true, false).cred(), f.as(false, false).cred(), 3))["create-race"]
	if !r.OK || !strings.Contains(r.Detail, "409 45 times") {
		t.Errorf("%+v", r)
	}
	f = newFakeStore()
	f.conflict, f.ignoreCondition = true, true
	if r := rowsByName(Probe(context.Background(), f.as(true, false).cred(), f.as(false, false).cred(), 3))["create-race"]; r.OK {
		t.Errorf("control: %+v", r)
	}
}

// A lifecycle rule that expires objects or noncurrent versions fails the
// store; one that only aborts uploads passes; an unreadable setting warns.
func TestProbe_Lifecycle(t *testing.T) {
	const abort = `<LifecycleConfiguration><Rule><ID>a</ID><Status>Enabled</Status><AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>`
	const nc = `<LifecycleConfiguration><Rule><ID>n</ID><Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>`
	const off = `<LifecycleConfiguration><Rule><ID>n</ID><Status>Disabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`
	for _, c := range []struct {
		doc      string
		ok, warn bool
	}{{"", true, false}, {abort, true, false}, {off, true, false}, {nc, false, false}, {"denied", true, true}} {
		f := newFakeStore()
		f.lifecycle = c.doc
		rows := Probe(context.Background(), f.as(true, false).cred(), f.as(false, false).cred(), 1)
		r := rowsByName(rows)["no-expiry"]
		if r.OK != c.ok || r.Warn != c.warn || (Refusal(rows) == nil) != c.ok {
			t.Errorf("%.40q: %+v", c.doc, r)
		}
	}
}
