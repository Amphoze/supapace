package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/pgconf"
)

// The rows a fetch from another node's location plans from were written by
// that node: every key below is one this node refuses, and one such row refuses the whole
// plan, whatever good rows stand beside it.
func TestForeignPlan_BadKeysRefuseTheWholePlan(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	ref, st := e.importing()
	s, err := e.r.subjectOf(ctx, ref)
	must(t, err)
	for _, mk := range []func(ref, st string) string{
		// traversal
		func(ref, st string) string { return "archive/" + st + "/../" + st + "/archive.info" },
		func(ref, st string) string { return "archive/" + st + "/16-1/../../" + st + "/archive.info" },
		func(ref, st string) string { return "archive/../archive/" + st + "/archive.info" },
		func(ref, st string) string {
			return "backup/" + st + "/" + planSet + "/pg_data/../../../../etc/passwd"
		},
		func(ref, st string) string { return "backup/" + st + "/" + planSet + "/pg_data/./base/1" },
		func(ref, st string) string { return "backup/" + st + "/" + planSet + "/pg_data/base//1" },
		// a stanza sharing a prefix with the project's, either way round
		func(ref, st string) string { return "archive/" + st + "0/archive.info" },
		func(ref, st string) string { return "archive/" + ref + "/archive.info" },
		func(ref, st string) string { return "archive/" + st[:len(st)-1] + "/archive.info" },
		func(ref, st string) string { return segKey(st+"0", 1, 4) },
		func(ref, st string) string { return "archive/bk999999999999999999-1/archive.info" },
		// another node's or the location's prefix put in front
		func(ref, st string) string { return "q/archive/" + st + "/archive.info" },
		func(ref, st string) string { return srcNode + "/archive/" + st + "/archive.info" },
		func(ref, st string) string { return "p/" + segKey(st, 1, 4) },
		// absolute, empty segments, trailing slash
		func(ref, st string) string { return "/archive/" + st + "/archive.info" },
		func(ref, st string) string { return "archive//" + st + "/archive.info" },
		func(ref, st string) string { return "archive/" + st + "//archive.info" },
		func(ref, st string) string { return "archive/" + st + "/archive.info/" },
		func(ref, st string) string { return "" },
		func(ref, st string) string { return "." },
		func(ref, st string) string { return "archive/" + st },
		// encoded
		func(ref, st string) string { return "archive%2F" + st + "%2Farchive.info" },
		func(ref, st string) string { return "archive/" + st + "/%2e%2e/archive.info" },
		func(ref, st string) string { return "archive/" + st + "/archive%2Einfo" },
		func(ref, st string) string { return "archive\\" + st + "\\archive.info" },
		func(ref, st string) string { return "archive／" + st + "／archive.info" },
		// case
		func(ref, st string) string { return "ARCHIVE/" + st + "/archive.info" },
		func(ref, st string) string { return "archive/" + strings.ToUpper(st) + "/archive.info" },
		func(ref, st string) string { return "archive/" + st + "/Archive.info" },
		func(ref, st string) string { return setKey(st, strings.ToLower(planSet), "backup.manifest") },
		func(ref, st string) string { return "backup/" + st + "/" + planSet + "/PG_DATA/base/1" },
		// whitespace that would split a plan line
		func(ref, st string) string { return "archive/" + st + "/archive.info\n" },
		func(ref, st string) string { return "archive/" + st + "/archive.info\t-\t-\t1" },
		func(ref, st string) string { return "archive/" + st + "/archive.info " },
		// a history out of its place
		func(ref, st string) string { return "archive/" + st + "/00000002.history" },
	} {
		_, err := e.db.Exec(ctx, "delete from foreign_object")
		must(t, err)
		bad := mk(ref, st)
		e.foreignRow(ref, srcNode, segKey(st, 1, 4), "v", 1, 5) // a good row beside it
		e.foreignRow(ref, srcNode, bad, "v", 2, 5)
		pl, err := e.r.fetchPlan(ctx, s, nil, fetchParams{Set: planSet, To: "latest", Loc: srcNode}, target{latest: true})
		if codeOf(err) != "internal" {
			t.Errorf("%q: taken (%v), plan %q", bad, err, keysOf(pl))
		}
	}
}

// Such a key through the whole job: refused before any launch, and the
// addresses resolved for it are given back once the refusal is recorded.
func TestForeignFetch_BadRowsLaunchNothing(t *testing.T) {
	for _, c := range []struct {
		name         string
		key, version string
	}{
		{"a key outside the stanza", "archive/other-1/archive.info", "v"},
		{"a version id that splits the plan line", "", "v\tx"},
		{"a version id with a newline", "", "v\nx"},
		{"a version id that reads as none", "", "-"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			f := &resolver{}
			e.r.SetForeign(f.resolve)
			ref, st := e.importing()
			e.foreignRow(ref, srcNode, segKey(st, 1, 4), "v", 1, 5)
			key := c.key
			if key == "" {
				key = segKey(st, 1, 5)
			}
			e.foreignRow(ref, srcNode, key, c.version, 2, 5)
			got := e.fetch(ref, foreignParams)
			if got.State != "failed" || len(e.ag.specs) != 0 {
				t.Fatalf("job %+v, launches %d", got, len(e.ag.specs))
			}
			if asked, released := f.counts(); released != asked {
				t.Fatalf("asked %d, released %d", asked, released)
			}
		})
	}
}

func TestFetchParams_LocBadShapes(t *testing.T) {
	withLoc := func(v string) string { return strings.Replace(foreignParams, `"`+srcNode+`"`, v, 1) }
	for _, b := range []string{
		withLoc(`null`), withLoc(`""`), withLoc(`"."`), withLoc(`".."`), withLoc(`"../a"`), withLoc(`"a/b"`),
		withLoc(`"/a"`), withLoc(`"A"`), withLoc(`"node_a"`), withLoc(`" node-a"`), withLoc(`"node-a "`),
		withLoc(`"node-a\n"`), withLoc(`"node-a\u0000"`), withLoc(`"nóde"`), withLoc(`"-"`), withLoc(`"-a"`),
		withLoc(`"` + strings.Repeat("a", 64) + `"`), withLoc(`["node-a"]`), withLoc(`{"n":1}`), withLoc(`true`),
		withLoc(`"node%2Da"`),
		strings.Replace(foreignParams, `"loc"`, `"LOC"`, 1),
		strings.Replace(foreignParams, `"loc"`, `"Loc"`, 1),
		strings.Replace(foreignParams, `}`, `,"loc":"node-b"}`, 1), // a second loc
	} {
		if p, _, err := parseFetchParams([]byte(b)); err == nil {
			t.Errorf("%s: taken as %q", b, p.Loc)
		}
	}
	for _, v := range []string{`"a"`, `"0"`, `"` + strings.Repeat("a", 63) + `"`, `"node-a"`} {
		if _, _, err := parseFetchParams([]byte(withLoc(v))); err != nil {
			t.Errorf("%s: refused: %v", v, err)
		}
	}
}

// failingResolver fails every resolution.
func failingResolver(context.Context, string) ([]netip.AddrPort, func(), error) {
	return nil, nil, errors.New("no address")
}

func TestForeignFetch_LocRefusals(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(e *env, ref string)
		loc   string
		code  string
	}{
		{"this node's own name, no import", func(*env, string) {}, "sp-test", "no_import"},
		{"a node with no sealed import", func(*env, string) {}, srcNode, "no_import"},
		{"an import sealed from another node", func(e *env, ref string) { e.sealImport(ref, "node-c") }, srcNode, "no_import"},
		{"an import sealed from loc for another project", func(e *env, ref string) {
			e.sealImport(e.project("importing"), srcNode)
		}, srcNode, "no_import"},
		{"the import's source with a prefix", func(e *env, ref string) { e.sealImport(ref, srcNode+"x") }, srcNode, "no_import"},
		{"loc a prefix of the import's source", func(e *env, ref string) { e.sealImport(ref, srcNode) }, "node", "no_import"},
		{"no resolver handed over", func(e *env, ref string) { e.sealImport(ref, srcNode); e.r.SetForeign(nil) }, srcNode, "internal"},
		{"the resolver fails", func(e *env, ref string) { e.sealImport(ref, srcNode); e.r.SetForeign(failingResolver) }, srcNode, "internal"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.declare()
			f := &resolver{}
			e.r.SetForeign(f.resolve)
			ref := e.project("importing")
			st := ref + "-1"
			e.foreignRow(ref, c.loc, segKey(st, 1, 4), "v", 1, 5)
			c.setup(e, ref)
			got := e.fetch(ref, strings.Replace(foreignParams, `"`+srcNode+`"`, `"`+c.loc+`"`, 1))
			if got.State != "failed" || got.Code != c.code || len(e.ag.specs) != 0 {
				t.Fatalf("job %+v, launches %d", got, len(e.ag.specs))
			}
			if asked, released := f.counts(); released != asked {
				t.Fatalf("asked %d, released %d", asked, released)
			}
			if strings.Contains(got.Message, "ta-secret") {
				t.Fatalf("message %q", got.Message)
			}
		})
	}
}

// recordedText is every text the store and the log hold after the job ran.
func (e *env) recordedText() string {
	e.t.Helper()
	e.dbMu.Lock()
	defer e.dbMu.Unlock()
	var b strings.Builder
	rows, err := e.db.Query(context.Background(), `select coalesce(message, '') || ' ' || coalesce(result::text, '') || ' ' || coalesce(params::text, '') from backup_job
		union all select coalesce(last_error, '') || ' ' || coalesce(params::text, '') from operation
		union all select figures::text from alert
		union all select coalesce(detail, '') from backup_notice`)
	must(e.t, err)
	defer rows.Close()
	for rows.Next() {
		var s string
		must(e.t, rows.Scan(&s))
		b.WriteString(s + "\n")
	}
	must(e.t, rows.Err())
	return b.String() + e.logs.String()
}

// A foreign fetch's launch holds the import's location and transfer
// credential only — nothing of this node's own declaration, credentials or
// record — and that credential is written nowhere: not in a job row, an
// operation's error, a result or a log line, on success or failure.
func TestForeignFetch_OwnSecretsAbsent_TransferCredentialNeverRecorded(t *testing.T) {
	for _, c := range []struct {
		name   string
		script func(ctx context.Context, j agent.JobSpec) (agent.JobResult, error)
		state  string
	}{
		{"done", nil, "done"},
		{"the job's failure", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
			return agent.JobResult{ExitCode: 1, Result: failLine("fetch_failed", "the location refused the read")}, nil
		}, "failed"},
		{"the launch fails", func(_ context.Context, j agent.JobSpec) (agent.JobResult, error) {
			return agent.JobResult{}, fmt.Errorf("launch refused (%d bytes of credential)", len(j.Cred))
		}, "failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.declare()
			f := &resolver{}
			e.r.SetForeign(f.resolve)
			ref, st := e.importing()
			e.object(ref, segKey(st, 1, 9), 1, h32(9), "own", listed) // this node's own record
			e.foreignRow(ref, srcNode, segKey(st, 1, 4), "v", 1, 5)
			if c.script != nil {
				e.ag.setScript("fetch", c.script)
			}
			got := e.fetch(ref, foreignParams)
			if got.State != c.state || len(e.ag.specs) != 1 {
				t.Fatalf("job %+v, launches %d", got, len(e.ag.specs))
			}
			s := e.ag.specs[0]
			blob, err := json.Marshal(struct {
				Env, SecretEnv map[string]string
				Files          map[string][]byte
				Input          string
				Addrs          []netip.AddrPort
			}{s.Env, s.SecretEnv, s.Files, string(s.Input), s.Addrs})
			must(t, err)
			text := string(blob) + string(s.Files["plan"]) + string(s.Files["ca.pem"])
			for _, own := range []string{"pw-secret", "pr-secret", "cw-secret", "cr-secret", "s3.example.test", `"projects"`,
				"pass-" + ref, segKey(st, 1, 9)} {
				if strings.Contains(text, own) || strings.Contains(string(s.Cred), own) {
					t.Errorf("the launch holds %q", own)
				}
			}
			if string(s.Cred) != "TA\nta-secret" || len(s.SecretEnv) != 0 {
				t.Errorf("cred %q, secret env %v", s.Cred, s.SecretEnv)
			}
			if strings.Contains(text, "ta-secret") {
				t.Errorf("the transfer secret outside the credential file: %s", text)
			}
			if rec := e.recordedText(); strings.Contains(rec, "ta-secret") || strings.Contains(rec, "TA\n") {
				t.Errorf("the transfer credential is recorded: %s", rec)
			}
		})
	}
}

// releaseProbe counts releases and the job's state at each.
type releaseProbe struct {
	resolver
	mu     sync.Mutex
	states []string
}

func (e *env) probe(id *int64) *releaseProbe {
	p := &releaseProbe{}
	p.onRelease = func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.states = append(p.states, e.job(*id).State)
	}
	e.r.SetForeign(p.resolve)
	return p
}

func (p *releaseProbe) at() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.states)
}

// The foreign addresses are given back exactly once, after the job's end is
// recorded, however it ended.
func TestSetForeign_ReleasedOnceAfterTheRecord_EveryEnd(t *testing.T) {
	type tc struct {
		name   string
		script func(ctx context.Context, j agent.JobSpec) (agent.JobResult, error)
		stop   func(e *env, op int64, ref string) // while the job runs
		code   string
	}
	for _, c := range []tc{
		{"the job reports a failure", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
			return agent.JobResult{ExitCode: 1, Result: failLine("fetch_failed", "x")}, nil
		}, nil, ""},
		{"the launch errs", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
			return agent.JobResult{}, errTest
		}, nil, ""},
		{"a result beyond the plan", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
			return agent.JobResult{Result: line(jobio.FetchResult{OK: true, Files: 99, Bytes: 1})}, nil
		}, nil, ""},
		{"cancelled by its operation", blockUntilStopped, func(e *env, op int64, _ string) {
			_, err := e.db.Exec(context.Background(), "update operation set state = 'running' where id = $1", op)
			must(e.t, err)
			must(e.t, e.r.Cancel(context.Background(), op))
		}, "cancelled"},
		{"cancelled with its project", blockUntilStopped, func(e *env, _ int64, ref string) {
			must(e.t, e.r.CancelSubject(context.Background(), ref))
		}, "cancelled"},
		{"stopped for containment", blockUntilStopped, func(e *env, _ int64, _ string) {
			e.r.stopKinds("interrupted", "fetch")
		}, "interrupted"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			var id int64
			p := e.probe(&id)
			ref, st := e.importing()
			e.foreignRow(ref, srcNode, segKey(st, 1, 4), "v", 1, 5)
			e.ag.setScript("fetch", c.script)
			op, jid := e.parked(ref, "fetch", foreignParams)
			id = jid
			done := make(chan bool, 1)
			go func() { done <- e.turn("backup") }()
			if c.stop != nil {
				e.ag.waitStart(t)
				if _, released := p.counts(); released != 0 {
					t.Fatalf("released %d while running", released)
				}
				c.stop(e, op, ref)
			}
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("the job did not end")
			}
			got := e.job(id)
			if got.State != "failed" || (c.code != "" && got.Code != c.code) {
				t.Fatalf("job %+v", got)
			}
			if asked, released := p.counts(); asked != 1 || released != 1 || !slices.Equal(p.at(), []string{"failed"}) {
				t.Fatalf("asked %d, released %d, states at release %q", asked, released, p.at())
			}
		})
	}
}

// A panic in the job's launch: the hold is given back once on the way out
// (the end is never recorded: the daemon dies with it).
func TestSetForeign_ReleasedOnceOnAPanic(t *testing.T) {
	e := newEnv(t)
	var id int64
	p := e.probe(&id)
	ref, st := e.importing()
	e.foreignRow(ref, srcNode, segKey(st, 1, 4), "v", 1, 5)
	e.ag.setScript("fetch", func(context.Context, agent.JobSpec) (agent.JobResult, error) { panic("boom") })
	_, id = e.parked(ref, "fetch", foreignParams)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("no panic")
			}
		}()
		e.turn("backup")
	}()
	if asked, released := p.counts(); asked != 1 || released != 1 {
		t.Fatalf("asked %d, released %d", asked, released)
	}
	e.r.mu.Lock()
	n := len(e.r.releases)
	e.r.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d holds left", n)
	}
}

// The daemon stops while the fetch runs: nothing is recorded, and the hold
// is given back once, not kept.
func TestSetForeign_ReleasedOnceWhenTheDaemonStops(t *testing.T) {
	e := newEnv(t)
	var id int64
	p := e.probe(&id)
	ref, st := e.importing()
	e.foreignRow(ref, srcNode, segKey(st, 1, 4), "v", 1, 5)
	e.ag.setScript("fetch", blockUntilStopped)
	_, id = e.parked(ref, "fetch", foreignParams)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.r.turn(ctx, "backup", &errLog{}) }()
	e.ag.waitStart(t)
	cancel()
	<-done
	if got := e.job(id); got.State != "running" {
		t.Fatalf("job %+v", got)
	}
	if asked, released := p.counts(); asked != 1 || released != 1 {
		t.Fatalf("asked %d, released %d", asked, released)
	}
}

// Two fetches of two projects at once: each gives back its own hold.
func TestSetForeign_HoldsPerJob(t *testing.T) {
	e := newEnv(t)
	f := &resolver{}
	e.r.SetForeign(f.resolve)
	gate := make(chan struct{})
	e.ag.setScript("fetch", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
		<-gate
		return agent.JobResult{Result: okLine("fetch")}, nil
	})
	var ids []int64
	for range 2 {
		ref, st := e.importing()
		e.foreignRow(ref, srcNode, segKey(st, 1, 4), "v", 1, 5)
		_, id := e.parked(ref, "fetch", foreignParams)
		ids = append(ids, id)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); e.turn("backup") }()
	}
	e.ag.waitStart(t)
	e.ag.waitStart(t)
	if asked, released := f.counts(); asked != 2 || released != 0 {
		t.Fatalf("asked %d, released %d while both run", asked, released)
	}
	close(gate)
	wg.Wait()
	if asked, released := f.counts(); asked != 2 || released != 2 {
		t.Fatalf("asked %d, released %d", asked, released)
	}
	for _, id := range ids {
		if got := e.job(id); got.State != "done" {
			t.Fatalf("job %d %+v", id, got)
		}
	}
}

func TestRecoveryPins_HoldNeedsAPosition(t *testing.T) {
	when := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, c := range []struct {
		name string
		t    pgconf.RecoveryTarget
		ok   bool
	}{
		{"position", pgconf.RecoveryTarget{LSN: "0/3000000", Timeline: "current", Hold: true}, true},
		{"position on a numbered timeline", pgconf.RecoveryTarget{LSN: "0/3000000", Timeline: "2", Hold: true}, true},
		{"time", pgconf.RecoveryTarget{Time: when, Timeline: "current", Hold: true}, false},
		{"the set's consistent point", pgconf.RecoveryTarget{Immediate: true, Timeline: "current", Hold: true}, false},
		{"the end of the archive", pgconf.RecoveryTarget{Timeline: "latest", Hold: true}, false},
		{"the end of a timeline", pgconf.RecoveryTarget{Timeline: "1", Hold: true}, false},
		{"a position and a time", pgconf.RecoveryTarget{LSN: "0/3000000", Time: when, Timeline: "current", Hold: true}, false},
		{"a malformed position", pgconf.RecoveryTarget{LSN: "0/zz", Timeline: "current", Hold: true}, false},
	} {
		pins, err := pgconf.RecoveryPins(c.t)
		if (err == nil) != c.ok {
			t.Errorf("%s: %q, %v", c.name, pins, err)
			continue
		}
		if !c.ok {
			continue
		}
		joined := strings.Join(pins, " ")
		if !strings.Contains(joined, "recovery_target_action=shutdown") || strings.Contains(joined, "promote") ||
			pins[len(pins)-1] != "recovery_target_lsn="+c.t.LSN {
			t.Errorf("%s: %q", c.name, pins)
		}
		c.t.Hold = false
		plain, err := pgconf.RecoveryPins(c.t)
		if err != nil || !slices.Contains(plain, "recovery_target_action=promote") || slices.Contains(plain, "recovery_target_action=shutdown") {
			t.Errorf("%s without hold: %q, %v", c.name, plain, err)
		}
	}
}

func TestRecoverParams_HoldShapes(t *testing.T) {
	for _, b := range []string{
		`{"target":{"lsn":"0/3000000","timeline":"current"},"hold":1}`,
		`{"target":{"lsn":"0/3000000","timeline":"current"},"hold":"true"}`,
		`{"target":{"lsn":"0/3000000","timeline":"current","hold":true}}`,
		`{"target":{"lsn":"0/3000000","timeline":"current"},"HOLD":true}`,
	} {
		if rt, err := parseRecoverParams([]byte(b)); err == nil && rt.Hold {
			t.Errorf("%s: taken as a hold", b)
		}
	}
	if rt, err := parseRecoverParams([]byte(`{"target":{"lsn":"0/3000000","timeline":"current"},"hold":false}`)); err != nil || rt.Hold {
		t.Errorf("hold false: %+v, %v", rt, err)
	}
}

// holdAgent: a recovery start whose end the test writes.
type holdAgent struct {
	*fakeAgent
	line    string
	endErr  error
	stopErr error
}

func (h *holdAgent) RecoveryEnd(_ context.Context, ref string) (string, error) {
	h.call("RecoveryEnd " + ref)
	return h.line, h.endErr
}

func (h *holdAgent) StopCluster(_ context.Context, ref string) error {
	h.call("StopCluster " + ref)
	return h.stopErr
}

// The hold's outcome matrix: only a clean exit with the cluster removed is
// done; every other end is its failure code.
func TestRecover_HoldOutcomes(t *testing.T) {
	for _, c := range []struct {
		name            string
		line            string
		endErr, stopErr error
		ensureErr       error
		promoted        bool
		never           bool // neither promotes nor exits: the deadline
		lastNone        bool
		state, code     string
	}{
		{name: "clean exit", state: "done"},
		{name: "clean exit, the serve job's last answer none", lastNone: true, state: "done"},
		{name: "FATAL", line: "FATAL: could not locate a valid checkpoint record", state: "failed", code: "recovery_failed"},
		{name: "PANIC", line: "PANIC: WAL contains references to invalid pages", state: "failed", code: "recovery_failed"},
		{name: "promotion", promoted: true, state: "failed", code: "recovery_failed"},
		{name: "short replay", line: "FATAL: " + agent.RecoveryShortLine, lastNone: true, state: "failed", code: "target_not_reached"},
		{name: "short replay line, serve not out", line: "FATAL: " + agent.RecoveryShortLine, state: "failed", code: "recovery_failed"},
		{name: "the container is not removed", stopErr: errTest, state: "failed", code: "recovery_failed"},
		{name: "the log cannot be read", endErr: errTest, state: "failed", code: "recovery_failed"},
		{name: "the start fails", ensureErr: errTest, state: "failed", code: "recovery_failed"},
		{name: "the deadline", never: true, state: "failed", code: "deadline"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			h := &holdAgent{fakeAgent: e.ag, line: c.line, endErr: c.endErr, stopErr: c.stopErr}
			e.r.ag = h
			e.ag.ensureErr = c.ensureErr
			e.ag.control = agent.ControlData{State: heldState} // what a clean shutdown in recovery leaves
			e.serveScript(&jobio.ServeResult{OK: true, None: []string{}, LastNone: c.lastNone})
			e.ag.state = func(n int) (bool, bool, error) {
				if c.never {
					e.clock.Add(time.Hour)
					return false, false, nil
				}
				return c.promoted && n >= 2, !c.promoted && n >= 2, nil
			}
			ref, id := e.holdJob(holdParams)
			got := e.job(id)
			if got.State != c.state || got.Code != c.code {
				t.Fatalf("job %+v", got)
			}
			if !slices.Contains(e.ag.called(), "StopCluster "+ref) {
				t.Fatalf("calls %q", e.ag.called())
			}
			if c.state == "done" {
				var rr jobio.RecoverResult
				must(t, json.Unmarshal(got.Result, &rr))
				if !rr.OK || rr.Promoted || rr.Serve == nil {
					t.Fatalf("result %s", got.Result)
				}
			}
		})
	}
}

// Without a hold, the clean exit of every row above is a failure: only a
// promotion is done.
func TestRecover_NoHold_ExitIsNeverDone(t *testing.T) {
	plain := `{"target":{"lsn":"0/3000000","timeline":"current"}}`
	e := newEnv(t)
	e.r.ag = &holdAgent{fakeAgent: e.ag}
	e.serveScript(&jobio.ServeResult{OK: true, None: []string{}})
	e.ag.state = func(n int) (bool, bool, error) { return false, n >= 2, nil }
	if _, id := e.holdJob(plain); e.job(id).State != "failed" {
		t.Fatalf("job %+v", e.job(id))
	}
	e.ag.state = func(n int) (bool, bool, error) { return n >= 2, false, nil }
	if _, id := e.holdJob(plain); e.job(id).State != "done" {
		t.Fatalf("job %+v", e.job(id))
	}
}

var allKinds = []string{"push", "replicate", "stanza-create", "backup", "check", "fetch", "seed", "restore", "recover",
	"expire", "verify", "drop-spool", "offsite-expire"}

// Every job kind of a project in each moving state: refused with no
// operation or one that does not wait for it; taken for the operation that
// waits for it.
func TestLanes_EveryKindEveryMovingState(t *testing.T) {
	e := newEnv(t)
	e.declare()
	e.noSchedule()
	ctx := context.Background()
	for _, k := range allKinds {
		e.ag.setScript(k, func(context.Context, agent.JobSpec) (agent.JobResult, error) {
			return agent.JobResult{ExitCode: 1, Result: failLine("ran", "the fake ran it")}, nil
		})
	}
	clearQueued := func() {
		_, err := e.db.Exec(ctx, "delete from backup_job where state = 'queued'")
		must(t, err)
		_, err = e.db.Exec(ctx, "update operation set state = 'done' where state <> 'done'")
		must(t, err)
	}
	for _, state := range []string{"parked", "moved", "importing", "fenced"} {
		ref := e.project(state)
		for _, kind := range allKinds {
			for _, mode := range []string{"none", "not waiting", "waiting"} {
				var id int64
				switch mode {
				case "none":
					id = e.submit(ref, kind)
				default:
					var op int64
					op, id = e.parked(ref, kind, "")
					if mode == "not waiting" {
						_, err := e.db.Exec(ctx, "update operation set state = 'running' where id = $1", op)
						must(t, err)
					}
				}
				launched := len(e.ag.specs)
				if !e.turn(laneOf(kind)) {
					t.Fatalf("%s %s %s: nothing picked", state, kind, mode)
				}
				got := e.job(id)
				refused := got.State == "failed" && got.Code == "cancelled"
				if want := mode != "waiting"; refused != want {
					t.Errorf("%s %s op %s: job %+v", state, kind, mode, got)
				}
				if mode != "waiting" && len(e.ag.specs) != launched {
					t.Errorf("%s %s op %s: launched", state, kind, mode)
				}
				clearQueued()
			}
		}
	}
}

// The scheduler's tick queues nothing for a project in a moving state,
// whatever its spool holds or a failed push left due.
func TestTick_QueuesNothingForMovingStates(t *testing.T) {
	e := newEnv(t)
	e.declare()
	ctx := context.Background()
	refs := map[string]string{}
	for _, state := range []string{"parked", "moved", "importing", "fenced", "active"} {
		ref := e.project(state)
		refs[state] = ref
		spool := filepath.Join(e.p.ProjectDir(ref), "spool")
		must(t, os.MkdirAll(spool, 0o700))
		must(t, os.WriteFile(filepath.Join(spool, "000000010000000000000004"), []byte("x"), 0o600))
		must(t, e.st.MarkReplDue(ctx, ref, e.clock.Now().Add(-48*time.Hour)))
	}
	e.clock.Add(48 * time.Hour)
	for range 3 {
		_ = e.r.tickOnce(ctx)
		e.clock.Add(2 * time.Hour)
	}
	for state, ref := range refs {
		n := e.count("select count(*) from backup_job where subject = $1", ref)
		if (n == 0) != (state != "active") {
			t.Errorf("%s: %d jobs queued", state, n)
		}
	}
}
