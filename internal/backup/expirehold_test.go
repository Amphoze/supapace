package backup

import (
	"context"
	"testing"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/offsite"
)

// launched inserts a finished job of subject with launch number n.
func (e *env) launched(subject, kind string, n int64, result string) {
	e.t.Helper()
	lane := laneOf(kind)
	_, err := e.db.Exec(context.Background(), `insert into backup_job (subject, lane, kind, state, deadline_s, launch, started_at,
		finished_at, result) values ($1, $2, $3, 'done', 60, $4, now(), now(), $5::jsonb)`, subject, lane, kind, n, result)
	must(e.t, err)
}

func (e *env) expireLaunches() int {
	e.ag.mu.Lock()
	defer e.ag.mu.Unlock()
	n := 0
	for _, s := range e.ag.specs {
		if s.Kind == "expire" {
			n++
		}
	}
	return n
}

// An expire is never launched past a file the off-site store does not hold:
// with the store declared (or partial) it waits for a complete copy launched
// after the newest job that wrote the repository; the job ends failed with
// code unreplicated before any container exists. With the store undeclared
// the rule does not apply.
func TestExpire_NeverPastAnUnreplicatedFile(t *testing.T) {
	e := newEnv(t)
	e.ag.setScript("expire", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
		return agent.JobResult{Result: line(jobio.ExpireResult{OK: true, Remaining: []string{}})}, nil
	})
	ref := e.project("active")
	e.declare()
	e.rebuilt(ref)
	e.launched(ref, "replicate", 1000, `{"ok":true,"mode":"copy","complete":true}`)
	e.launched(ref, "push", 1001, `{"ok":true}`) // a writer after the copy

	held := e.submit(ref, "expire")
	e.turn("backup")
	if j := e.job(held); j.State != "failed" || j.Code != "unreplicated" || e.expireLaunches() != 0 {
		t.Fatalf("a push after the last copy: job %+v, %d launches", j, e.expireLaunches())
	}
	// Partial is held the same.
	e.r.SetOffsite(offsite.Declaration{}, offsite.StatePartial, nil)
	held = e.submit(ref, "expire")
	e.turn("backup")
	if j := e.job(held); j.Code != "unreplicated" || e.expireLaunches() != 0 {
		t.Fatalf("partial: job %+v, %d launches", j, e.expireLaunches())
	}

	// Control on the same path: a complete copy launched after the writer.
	e.declare()
	e.launched(ref, "replicate", 1002, `{"ok":true,"mode":"copy","complete":true}`)
	ok := e.submit(ref, "expire")
	e.turn("backup")
	if j := e.job(ok); j.State != "done" || e.expireLaunches() != 1 {
		t.Fatalf("after a complete copy: job %+v %s, %d launches", j, j.Result, e.expireLaunches())
	}
	e.ag.mu.Lock()
	spec := e.ag.specs[len(e.ag.specs)-1]
	e.ag.mu.Unlock()
	if spec.SecretEnv["PGBACKREST_REPO1_CIPHER_PASS"] == "" || len(spec.Cred) != 0 {
		t.Errorf("the expire's secrets: passphrase %v, credential %d bytes", spec.SecretEnv != nil, len(spec.Cred))
	}

	// Undeclared: nothing can be marked replicated, the rule does not apply.
	e.launched(ref, "push", 1003, `{"ok":true}`)
	e.r.SetOffsite(offsite.Declaration{}, offsite.StateUndeclared, nil)
	free := e.submit(ref, "expire")
	e.turn("backup")
	if j := e.job(free); j.State != "done" || e.expireLaunches() != 2 {
		t.Fatalf("undeclared: job %+v, %d launches", j, e.expireLaunches())
	}
}

// A runner the daemon has handed no declaration state — the declaration or
// the saved address set could not be read at its start — does not know the
// store to be undeclared, though Offsite shows it so: an expire is held as
// with a declared store, and runs once "undeclared" is handed over.
func TestExpire_HeldUntilTheDeclarationStateIsHandedOver(t *testing.T) {
	e := newEnv(t)
	e.ag.setScript("expire", func(context.Context, agent.JobSpec) (agent.JobResult, error) {
		return agent.JobResult{Result: line(jobio.ExpireResult{OK: true, Remaining: []string{}})}, nil
	})
	ref := e.project("active")
	e.rebuilt(ref)
	e.launched(ref, "push", 1001, `{"ok":true}`)
	if got := e.r.Offsite(); got != "undeclared" {
		t.Fatalf("control: before any hand-over Offsite() = %q", got)
	}
	held := e.submit(ref, "expire")
	e.turn("backup")
	if j := e.job(held); j.State != "failed" || j.Code != "unreplicated" || e.expireLaunches() != 0 {
		t.Fatalf("no state handed over: job %+v, %d launches", j, e.expireLaunches())
	}
	e.r.SetOffsite(offsite.Declaration{}, offsite.StateUndeclared, nil)
	free := e.submit(ref, "expire")
	e.turn("backup")
	if j := e.job(free); j.State != "done" || e.expireLaunches() != 1 {
		t.Fatalf("handed over as undeclared: job %+v, %d launches", j, e.expireLaunches())
	}
}
