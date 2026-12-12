package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/offsite"
)

const srcNode = "node-a"

// foreignParams are a fetch's parameters from srcNode's location.
const foreignParams = `{"set":"` + planSet + `","to":"latest","timeline":0,"extra":0,"loc":"` + srcNode + `"}`

// foreignRow stores one row of ref's record from loc.
func (e *env) foreignRow(ref, loc, key, version string, h byte, size int64) {
	e.t.Helper()
	_, err := e.db.Exec(context.Background(), `insert into foreign_object (subject, loc, key, version_id, sha256, size)
		values ($1, $2, $3, $4, $5, $6)`, ref, loc, key, version, bytes.Repeat([]byte{h}, 32), size)
	must(e.t, err)
}

// importing makes a project in state importing whose import from srcNode is
// sealed on the node.
func (e *env) importing() (ref, stanza string) {
	e.t.Helper()
	ref = e.project("importing")
	e.sealImport(ref, srcNode)
	return ref, ref + "-1"
}

func (e *env) sealImport(ref, source string) {
	e.t.Helper()
	must(e.t, os.MkdirAll(filepath.Dir(e.p.FleetImportDir()), 0o700))
	must(e.t, offsite.SealImport(e.p, e.kek, ref, offsite.ImportSecrets{Key: bytes.Repeat([]byte{7}, 32), Source: source,
		Location: offsite.ForeignLocation{Endpoint: "https://s3.other.test", Region: "r9", PathStyle: true,
			CAPEM: "their-ca", Bucket: "theirs", Prefix: "q"},
		Transfer: offsite.Credential{AccessKey: "TA", SecretKey: "ta-secret"}}))
}

// resolver is a fake of the daemon's resolver: it counts holds and releases
// and runs onRelease at each release.
type resolver struct {
	mu        sync.Mutex
	asked     []string
	released  int
	onRelease func()
}

func (f *resolver) resolve(_ context.Context, endpoint string) ([]netip.AddrPort, func(), error) {
	f.mu.Lock()
	f.asked = append(f.asked, endpoint)
	f.mu.Unlock()
	return []netip.AddrPort{netip.MustParseAddrPort("192.0.2.7:443")}, func() {
		if f.onRelease != nil {
			f.onRelease()
		}
		f.mu.Lock()
		f.released++
		f.mu.Unlock()
	}, nil
}

func (f *resolver) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked), f.released
}

func TestFetchPlan_FromForeignRecord(t *testing.T) {
	e := newEnv(t)
	ref, st := e.importing()
	ctx := context.Background()
	s, err := e.r.subjectOf(ctx, ref)
	must(t, err)
	p := fetchParams{Set: planSet, To: "latest", Loc: srcNode}

	// No row of the location: refused, whatever the local record holds.
	e.object(ref, segKey(st, 1, 4), 1, h32(1), "v", listed)
	if _, err := e.r.fetchPlan(ctx, s, nil, p, target{latest: true}); codeOf(err) != "no_record" {
		t.Fatalf("no row: %v", err)
	}
	// Control: every row of the record, in key order, by its version and hash.
	keys := []string{histKey(st, 2), segKey(st, 1, 5), segKey(st, 2, 6), "archive/" + st + "/archive.info",
		setKey(st, planSet, "backup.manifest")}
	for i, k := range keys {
		e.foreignRow(ref, srcNode, k, "ver"+string(rune('a'+i)), byte(i+1), int64(10+i))
	}
	e.foreignRow(ref, "node-b", segKey(st, 1, 9), "x", 9, 1) // another location's
	pl, err := e.r.fetchPlan(ctx, s, nil, p, target{latest: true})
	must(t, err)
	want := slices.Clone(keys)
	slices.Sort(want)
	if got := keysOf(pl); !slices.Equal(got, want) {
		t.Fatalf("plan %q, want %q", got, want)
	}
	i := slices.IndexFunc(pl.rows, func(r jobio.PlanRow) bool { return r.Key == segKey(st, 1, 5) })
	if r := pl.rows[i]; r.VersionID != "verb" || r.SHA256 != sum(2) || r.Size != 11 {
		t.Fatalf("row %+v", r)
	}
	if !slices.Equal(pl.histories, []string{"00000002.history"}) || pl.bytes != 10+11+12+13+14 {
		t.Fatalf("histories %q, bytes %d", pl.histories, pl.bytes)
	}
	// A row outside the project's stanza is refused whole: another stanza,
	// one sharing the stanza's prefix (ref-1 and ref-10), a traversal, an
	// absolute key, an empty component, another case, an escape.
	for _, k := range []string{"archive/other-1/archive.info", "archive/" + st + "0/archive.info",
		"archive/" + st + "/../" + st + "0/archive.info", "/archive/" + st + "/archive.info", "archive//" + st + "/archive.info",
		"Archive/" + st + "/archive.info", setKey(st, planSet, "pg_data/%2e%2e/x")} {
		e.foreignRow(ref, srcNode, k, "v", 1, 1)
		if _, err := e.r.fetchPlan(ctx, s, nil, p, target{latest: true}); codeOf(err) != "internal" {
			t.Fatalf("%s: %v", k, err)
		}
		_, err := e.db.Exec(ctx, "delete from foreign_object where key = $1", k)
		must(t, err)
	}
}

func TestFetchParams_Loc(t *testing.T) {
	for _, b := range []string{
		strings.Replace(foreignParams, srcNode, "", 1), strings.Replace(foreignParams, srcNode, "Node-A", 1),
		strings.Replace(foreignParams, srcNode, "-a", 1), strings.Replace(foreignParams, `"`+srcNode+`"`, "null", 1),
		strings.Replace(foreignParams, `"`+srcNode+`"`, "1", 1), strings.Replace(foreignParams, srcNode, strings.Repeat("a", 64), 1),
	} {
		if _, _, err := parseFetchParams([]byte(b)); err == nil {
			t.Errorf("%s: taken", b)
		}
	}
	if p, _, err := parseFetchParams([]byte(foreignParams)); err != nil || p.Loc != srcNode {
		t.Fatalf("loc: %+v, %v", p, err)
	}
	if p, _, err := parseFetchParams([]byte(fetchParamsJSON)); err != nil || p.Loc != "" {
		t.Fatalf("without loc: %+v, %v", p, err)
	}
}

func TestNetworked_LocUsesTransferCredential(t *testing.T) {
	e := newEnv(t)
	e.declare()
	f := &resolver{}
	e.r.SetForeign(f.resolve)
	ref := e.project("importing")
	st := ref + "-1"
	e.foreignRow(ref, srcNode, segKey(st, 1, 4), "v", 1, 5)

	// No sealed import of the project: refused, nothing launched or resolved.
	if got := e.fetch(ref, foreignParams); got.Code != "no_import" || len(e.ag.specs) != 0 {
		t.Fatalf("no import: %+v, launches %d", got, len(e.ag.specs))
	}
	// One sealed from another node: refused.
	e.sealImport(ref, "node-c")
	if got := e.fetch(ref, foreignParams); got.Code != "no_import" || len(e.ag.specs) != 0 {
		t.Fatalf("other source: %+v, launches %d", got, len(e.ag.specs))
	}
	if asked, _ := f.counts(); asked != 0 {
		t.Fatalf("resolved %d", asked)
	}
	// Control: the import's location and transfer credential, never this node's.
	e.sealImport(ref, srcNode)
	if got := e.fetch(ref, foreignParams); got.State != "done" || len(e.ag.specs) != 1 {
		t.Fatalf("sealed: %+v, launches %d", got, len(e.ag.specs))
	}
	s := e.ag.specs[0]
	env := s.Env
	if string(s.Cred) != "TA\nta-secret" || env["SUPAPACE_S3_ENDPOINT"] != "https://s3.other.test" || env["SUPAPACE_S3_BUCKET"] != "theirs" ||
		env["SUPAPACE_S3_PREFIX"] != "q" || env["SUPAPACE_S3_REGION"] != "r9" || env["SUPAPACE_S3_PATH_STYLE"] != "1" ||
		env["SUPAPACE_S3_ADDRS"] != "192.0.2.7:443" || string(s.Files["ca.pem"]) != "their-ca" || len(s.Addrs) != 1 {
		t.Fatalf("spec cred %q env %v files %v addrs %v", s.Cred, env, s.Files, s.Addrs)
	}
	var rows []jobio.PlanRow
	must(t, jobio.ReadPlan(bytes.NewReader(s.Files["plan"]), func(r jobio.PlanRow) error { rows = append(rows, r); return nil }))
	if len(rows) != 1 || rows[0].Key != segKey(st, 1, 4) {
		t.Fatalf("plan %+v", rows)
	}
	if asked, _ := f.counts(); asked != 1 || f.asked[0] != "https://s3.other.test" {
		t.Fatalf("resolver asked %q", f.asked)
	}
}

func TestSetForeign_ReleasedWhenRecorded(t *testing.T) {
	e := newEnv(t)
	f := &resolver{}
	e.r.SetForeign(f.resolve)
	ref, st := e.importing()
	e.foreignRow(ref, srcNode, segKey(st, 1, 4), "v", 1, 5)
	var stateAtRelease []string
	var id int64
	f.onRelease = func() { stateAtRelease = append(stateAtRelease, e.job(id).State) }
	op, jid := e.parked(ref, "fetch", foreignParams)
	id = jid
	if !e.turn("backup") {
		t.Fatal("no fetch picked")
	}
	if asked, released := f.counts(); asked != 1 || released != 1 || !slices.Equal(stateAtRelease, []string{"done"}) {
		t.Fatalf("asked %d, released %d, job state at the release %q", asked, released, stateAtRelease)
	}
	_, err := e.db.Exec(context.Background(), "update operation set state = 'done' where id = $1", op)
	must(t, err)
	// A job that fails after its addresses were handed out gives them back too,
	// once its failure is recorded: here its plan is above the quota.
	e.foreignRow(ref, srcNode, segKey(st, 1, 5), "v", 2, 1<<40)
	stateAtRelease = nil
	op, id = e.parked(ref, "fetch", foreignParams)
	if !e.turn("backup") {
		t.Fatal("no fetch picked")
	}
	if got := e.job(id); got.Code != "fetch_too_large" {
		t.Fatalf("job %+v", got)
	}
	if asked, released := f.counts(); asked != 2 || released != 2 || !slices.Equal(stateAtRelease, []string{"failed"}) {
		t.Fatalf("asked %d, released %d, job state at the release %q", asked, released, stateAtRelease)
	}
	_, err = e.db.Exec(context.Background(), "update operation set state = 'done' where id = $1", op)
	must(t, err)
}

// heldAgent is the fake agent whose exited recovery start logged line.
type heldAgent struct {
	*fakeAgent
	line string
}

func (h *heldAgent) RecoveryEnd(_ context.Context, ref string) (string, error) {
	h.call("RecoveryEnd " + ref)
	return h.line, nil
}

const holdParams = `{"target":{"lsn":"0/3000000","timeline":"current"},"hold":true}`

func (e *env) holdJob(params string) (ref string, id int64) {
	e.t.Helper()
	ref = e.project("importing")
	_, id = e.parked(ref, "recover", params)
	if !e.turn("backup") {
		e.t.Fatal("the recover job was not picked")
	}
	return ref, id
}

func TestRecover_HoldEndsAtTheServersShutdown(t *testing.T) {
	for _, c := range []struct {
		name, line string
		promoted   bool
		control    string
		state      string
		code       string
	}{
		{"clean shutdown at the target", "", false, heldState, "done", ""},
		{"a FATAL end", "FATAL: requested recovery stop point is before consistent recovery point", false, heldState, "failed", "recovery_failed"},
		{"promoted under the hold", "", true, heldState, "failed", "recovery_failed"},
		// A server killed mid-replay logs no FATAL: its control data says so.
		{"killed in replay", "", false, "in archive recovery", "failed", "recovery_failed"},
		{"control data unread", "", false, "", "failed", "recovery_failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.ag.control = agent.ControlData{State: c.control}
			if c.control == "" {
				e.ag.controlErr = errors.ErrUnsupported
			}
			e.r.ag = &heldAgent{fakeAgent: e.ag, line: c.line}
			e.serveScript(&jobio.ServeResult{OK: true, None: []string{}})
			e.ag.state = func(n int) (bool, bool, error) { return c.promoted && n >= 2, !c.promoted && n >= 2, nil }
			ref, id := e.holdJob(holdParams)
			got := e.job(id)
			if got.State != c.state || got.Code != c.code {
				t.Fatalf("job %+v", got)
			}
			e.ag.mu.Lock()
			tg := e.ag.target
			e.ag.mu.Unlock()
			if !tg.Hold || tg.LSN != "0/3000000" || !slices.Contains(e.ag.called(), "StopCluster "+ref) {
				t.Fatalf("target %+v, calls %q", tg, e.ag.called())
			}
			if c.state == "done" {
				var rr jobio.RecoverResult
				must(t, json.Unmarshal(got.Result, &rr))
				if !rr.OK || rr.Promoted {
					t.Fatalf("result %s", got.Result)
				}
			}
		})
	}
	// Control: the same exit without a hold is a failure.
	e := newEnv(t)
	e.r.ag = &heldAgent{fakeAgent: e.ag}
	e.serveScript(&jobio.ServeResult{OK: true, None: []string{}})
	e.ag.state = func(n int) (bool, bool, error) { return false, n >= 2, nil }
	if _, id := e.holdJob(strings.Replace(holdParams, `,"hold":true`, "", 1)); e.job(id).Code != "recovery_failed" {
		t.Fatalf("job %+v", e.job(id))
	}
}

func TestRecoverParams_Hold(t *testing.T) {
	rt, err := parseRecoverParams([]byte(holdParams))
	if err != nil || !rt.Hold || rt.LSN != "0/3000000" {
		t.Fatalf("%+v, %v", rt, err)
	}
	if rt, err := parseRecoverParams([]byte(`{"target":{"lsn":"0/3000000","timeline":"current"}}`)); err != nil || rt.Hold {
		t.Fatalf("without hold: %+v, %v", rt, err)
	}
	for _, b := range []string{strings.Replace(holdParams, "true", `"yes"`, 1), strings.Replace(holdParams, `"hold"`, `"Hold"`, 1),
		strings.Replace(holdParams, `"hold":true`, `"hold":true,"hold":true`, 1)} {
		if _, err := parseRecoverParams([]byte(b)); err == nil {
			t.Errorf("%s: taken", b)
		}
	}
}

func TestLanes_SkipParkedMovedImportingFenced(t *testing.T) {
	e := newEnv(t)
	e.declare()
	for _, state := range movingStates {
		ref := e.project(state)
		for _, kind := range []string{"push", "replicate", "check", "verify", "expire"} {
			id := e.submit(ref, kind)
			if !e.turn(laneOf(kind)) {
				t.Fatalf("%s %s: nothing picked", state, kind)
			}
			if got := e.job(id); got.State != "failed" || got.Code != "cancelled" {
				t.Fatalf("%s %s: job %+v", state, kind, got)
			}
		}
		// An operation's job of the same project runs.
		_, id := e.parked(ref, "push", "")
		if !e.turn("push") || e.job(id).State != "done" {
			t.Fatalf("%s: the operation's push %+v", state, e.job(id))
		}
		_, err := e.db.Exec(context.Background(), "update operation set state = 'done' where ref = $1", ref)
		must(t, err)
		// The replication the push leaves due is no operation's: it is refused too.
		for e.turn("push") {
		}
		if n := e.count("select count(*) from backup_job where subject = $1 and op_id is null and code is distinct from 'cancelled'", ref); n != 0 {
			t.Fatalf("%s: %d jobs of no operation not refused", state, n)
		}
	}
	if n := len(e.ag.specs); n != len(movingStates) {
		t.Fatalf("launched %d, want only the operations' %d", n, len(movingStates))
	}
	// Control: an active project's push is launched.
	ref := e.project("active")
	id := e.submit(ref, "push")
	if !e.turn("push") || e.job(id).State != "done" || !slices.ContainsFunc(e.ag.specs, func(s agent.JobSpec) bool { return s.Subject == ref }) {
		t.Fatalf("active: %+v", e.job(id))
	}
}

// A record row must pin its content and its exact version: one without its
// hash or with no version id refuses the whole fetch, nothing launched.
func TestFetchPlan_RefusesUnpinnedRow(t *testing.T) {
	for _, c := range []struct{ name, set string }{
		{"no hash", "sha256 = null"},
		{"no version id", "version_id = ''"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.r.SetForeign((&resolver{}).resolve)
			ref, st := e.importing()
			e.foreignRow(ref, srcNode, segKey(st, 1, 4), "v1", 1, 5)
			e.foreignRow(ref, srcNode, segKey(st, 1, 5), "v2", 2, 5)
			// Control: both rows pinned, the fetch launches.
			if got := e.fetch(ref, foreignParams); got.State != "done" || len(e.ag.specs) != 1 {
				t.Fatalf("pinned: %+v, launches %d", got, len(e.ag.specs))
			}
			_, err := e.db.Exec(context.Background(), "update foreign_object set "+c.set+" where key = $1", segKey(st, 1, 5))
			must(t, err)
			if got := e.fetch(ref, foreignParams); got.State != "failed" || got.Code != "internal" ||
				!strings.Contains(got.Message, "hash or version id") || len(e.ag.specs) != 1 {
				t.Fatalf("unpinned: %+v, launches %d", got, len(e.ag.specs))
			}
		})
	}
}

// A resolver that answers no address refuses the fetch before its launch,
// and its hold is given back.
func TestNetworked_RefusesZeroAddresses(t *testing.T) {
	e := newEnv(t)
	released := 0
	e.r.SetForeign(func(context.Context, string) ([]netip.AddrPort, func(), error) {
		return nil, func() { released++ }, nil
	})
	ref, st := e.importing()
	e.foreignRow(ref, srcNode, segKey(st, 1, 4), "v", 1, 5)
	if got := e.fetch(ref, foreignParams); got.Code != "internal" || !strings.Contains(got.Message, "no address") ||
		len(e.ag.specs) != 0 || released != 1 {
		t.Fatalf("zero addresses: %+v, launches %d, released %d", got, len(e.ag.specs), released)
	}
	// Control: one address, launched.
	e.r.SetForeign((&resolver{}).resolve)
	if got := e.fetch(ref, foreignParams); got.State != "done" || len(e.ag.specs) != 1 {
		t.Fatalf("one address: %+v, launches %d", got, len(e.ag.specs))
	}
}
