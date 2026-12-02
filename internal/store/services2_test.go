package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/svccfg"
)

// setMemAlloc sets the node's memory ceiling to the projects' memory plus extra MiB.
func setMemAlloc(t *testing.T, s *Store, extra int) {
	t.Helper()
	_, err := s.pool.Exec(context.Background(), `update node set mem_alloc_mb =
		(select coalesce(sum(mem_mb), 0) from project where uid is not null and state in `+countedStates+`) + $1`, extra)
	must(t, err)
}

// The first project of a node to enable a shared service admits the
// service's container; a second one adds nothing; a new project counts it
// too. Controls: the same calls with room.
func TestAdmitService_FirstOfSharedAddsItsLimit(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	a, b := newActive(t, s, 1), newActive(t, s, 2)
	setMemAlloc(t, s, svccfg.StorageMemMB)
	must(t, s.AdmitService(ctx, a, "storage", 0, 0))
	must(t, s.AdmitService(ctx, b, "storage", 0, 0)) // counted once
	must(t, s.AdmitService(ctx, a, "storage", 0, 0)) // again: nothing changes
	if err := s.AdmitService(ctx, a, "realtime", 0, 0); !errors.Is(err, ErrNodeFull) {
		t.Fatalf("realtime's container past the ceiling: %v", err)
	}
	if n := count(t, s, "select count(*) from project where svc_admit ? 'realtime'"); n != 0 {
		t.Fatalf("a refused admission was recorded (%d)", n)
	}
	c := ref(3)
	mustCreate(t, s, c)
	if _, err := s.Place(ctx, c); !errors.Is(err, ErrNodeFull) {
		t.Fatalf("a new project beside the shared container: %v", err)
	}
	// Controls: with room for each.
	setMemAlloc(t, s, svccfg.StorageMemMB+svccfg.RealtimeMemMB)
	must(t, s.AdmitService(ctx, a, "realtime", 0, 0))
	setMemAlloc(t, s, svccfg.StorageMemMB+svccfg.RealtimeMemMB+1024)
	mustPlace(t, s, c)
}

// Two enables racing for the last room: one is admitted, the other refused.
func TestAdmitService_TwoAtTheLastRoomAdmitOne(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	a, b := newActive(t, s, 1), newActive(t, s, 2)
	mem, pids := ServiceAdmission("functions", ServiceSettings{Functions: &FunctionsSettings{}})
	if mem != svccfg.RuntimeMemMB || pids != svccfg.RuntimePids {
		t.Fatalf("functions admission %d MiB, %d processes", mem, pids)
	}
	setMemAlloc(t, s, mem+mem/2)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, r := range []string{a, b} {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = s.AdmitService(ctx, r, "functions", mem, pids) }()
	}
	wg.Wait()
	ok, full := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrNodeFull):
			full++
		default:
			t.Fatal(err)
		}
	}
	if ok != 1 || full != 1 {
		t.Fatalf("admitted %d, refused %d: %v", ok, full, errs)
	}
	if n := count(t, s, "select count(*) from project where svc_admit ? 'functions'"); n != 1 {
		t.Fatalf("%d admissions recorded", n)
	}
}

// A service operation: one service changes and nothing else; a disable is
// taken when the document already shows the service off; storing the target
// writes the services and releases the admission of a service turned off,
// and the stored document compares equal to what it was read as.
func TestSubmitService_OneServiceAndStore(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	on := ProjectSettings{Services: ServiceSettings{Storage: &StorageSettings{}}}
	for name, target := range map[string]ProjectSettings{
		"another member":  {Aud: []string{"x"}, Services: on.Services},
		"two services":    {Services: ServiceSettings{Storage: &StorageSettings{}, Realtime: &RealtimeSettings{}}},
		"a bound":         {Services: ServiceSettings{Storage: &StorageSettings{FileSizeLimitMB: 5121}}},
		"unknown service": on,
	} {
		svc := "storage"
		if name == "unknown service" {
			svc = "vectors"
		}
		if _, err := s.SubmitService(ctx, r, svc, ProjectSettings{}, target); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
	id, err := s.SubmitService(ctx, r, "storage", ProjectSettings{}, on)
	must(t, err)
	if _, err := s.SubmitService(ctx, r, "realtime", ProjectSettings{}, ProjectSettings{}); !errors.Is(err, ErrConflict) {
		t.Errorf("a second open operation: %v", err)
	}
	must(t, s.AdmitService(ctx, r, "storage", 0, 0))
	must(t, s.StoreServices(ctx, id, on.Services))
	got, err := s.GetSettings(ctx, r)
	must(t, err)
	if got.Services.Storage == nil {
		t.Fatalf("services not stored: %+v", got)
	}
	must(t, s.StartOperation(ctx, id))
	must(t, s.FinishOperation(ctx, id, "done", ""))
	if err := s.StoreServices(ctx, id, ServiceSettings{}); !errors.Is(err, ErrConflict) {
		t.Errorf("a store for an ended operation: %v", err)
	}
	// The disable: stored off, admission released, the key gone (the document
	// equals the empty one again).
	id, err = s.SubmitService(ctx, r, "storage", got, ProjectSettings{})
	must(t, err)
	must(t, s.StoreServices(ctx, id, ServiceSettings{}))
	must(t, s.StartOperation(ctx, id))
	must(t, s.FinishOperation(ctx, id, "done", ""))
	if n := count(t, s, "select count(*) from project where svc_admit <> '{}' or settings ? 'services'"); n != 0 {
		t.Fatalf("admission or services left after the disable")
	}
	// A disable of a service already off is taken.
	if _, err := s.SubmitService(ctx, r, "storage", ProjectSettings{}, ProjectSettings{}); err != nil {
		t.Fatalf("disable of a service already off: %v", err)
	}
}

// Each service fact has its writer and reads back; a bad signing key id is
// refused.
func TestServiceState_Writers(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	st, err := s.GetServiceState(ctx, r)
	if err != nil || st != (ServiceState{}) {
		t.Fatalf("%+v, %v", st, err)
	}
	must(t, s.SetStorageReadOnly(ctx, r, true))
	must(t, s.SetStorageSignKID(ctx, r, "kid-1"))
	must(t, s.SetFunctionsAsleep(ctx, r, true))
	if st, err := s.GetServiceState(ctx, r); err != nil || st != (ServiceState{true, "kid-1", true}) {
		t.Fatalf("%+v, %v", st, err)
	}
	if err := s.SetStorageSignKID(ctx, r, "a\nb"); !errors.Is(err, ErrConflict) {
		t.Errorf("control byte: %v", err)
	}
	if err := s.SetFunctionsAsleep(ctx, ref(9), true); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such project: %v", err)
	}
}

// The wire proxy's ceiling holds 28 projects of each service class; Realtime
// alone fits 47 projects (47 × 17 ≤ 28 × 29), the 48th is refused at
// admission, before the proxy would refuse its whole table. Storage, cheaper
// a project, still fits after (control), and a refusal records nothing.
func TestAdmitService_ProxyCeilingRefusedAtAdmission(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	projects, rtUnit, stUnit := proxyUnits()
	limit := projects * (rtUnit + stUnit) / rtUnit
	var refs []string
	for i := range limit + 1 {
		refs = append(refs, newActive(t, s, i+1))
	}
	for _, r := range refs[:limit] {
		must(t, s.AdmitService(ctx, r, "realtime", 0, 0))
	}
	if err := s.AdmitService(ctx, refs[limit], "realtime", 0, 0); !errors.Is(err, ErrNodeFull) {
		t.Fatalf("project %d with Realtime: %v", limit+1, err)
	}
	if n := count(t, s, "select count(*) from project where svc_admit ? 'realtime'"); n != limit {
		t.Fatalf("%d admissions recorded, want %d", n, limit)
	}
	// 47 × 17 + 1 × 12 = 811 ≤ 812: one Storage still fits; a second does not.
	must(t, s.AdmitService(ctx, refs[limit], "storage", 0, 0))
	if err := s.AdmitService(ctx, refs[0], "storage", 0, 0); !errors.Is(err, ErrNodeFull) {
		t.Fatalf("a second Storage past the ceiling: %v", err)
	}
	// Functions are not proxied: admitted.
	must(t, s.AdmitService(ctx, refs[0], "functions", 512, 256))
}

// One admission decided and not yet committed holds the node: a second one
// waits for it and then sees it (refused at the last room). Without the node
// lock the second would decide on the room the first is taking.
func TestAdmitService_DecidedAdmissionHoldsTheNode(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	a, b := newActive(t, s, 1), newActive(t, s, 2)
	mem, pids := ServiceAdmission("functions", ServiceSettings{Functions: &FunctionsSettings{}})
	setMemAlloc(t, s, mem+mem/2)
	bDone := make(chan error, 1)
	var once sync.Once
	beforeAdmitCommit = func() {
		once.Do(func() {
			go func() { bDone <- s.AdmitService(ctx, b, "functions", mem, pids) }()
			// Until b has ended or waits on a lock.
			for i := 0; i < 1000; i++ {
				select {
				case err := <-bDone:
					bDone <- err
					return
				default:
				}
				if count(t, s, "select count(*) from pg_stat_activity where wait_event_type = 'Lock'") > 0 {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
	t.Cleanup(func() { beforeAdmitCommit = func() {} })
	if err := s.AdmitService(ctx, a, "functions", mem, pids); err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := <-bDone; !errors.Is(err, ErrNodeFull) {
		t.Fatalf("second, decided while the first held the node: %v", err)
	}
}

// An admission needs an active project; the processes count as the memory
// does. Controls: the active project, with room for the processes.
func TestAdmitService_StateAndProcesses(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	a := newActive(t, s, 1)
	must(t, s.SetProjectState(ctx, a, "restarting"))
	if err := s.AdmitService(ctx, a, "storage", 0, 0); !errors.Is(err, ErrConflict) {
		t.Fatalf("a restarting project: %v", err)
	}
	must(t, s.SetProjectState(ctx, a, "active"))
	_, err := s.pool.Exec(ctx, `update node set pids_alloc = (select sum(pids) from project) + $1`, svccfg.RuntimePids-1)
	must(t, err)
	if err := s.AdmitService(ctx, a, "functions", 512, svccfg.RuntimePids); !errors.Is(err, ErrNodeFull) {
		t.Fatalf("processes past the ceiling: %v", err)
	}
	_, err = s.pool.Exec(ctx, `update node set pids_alloc = pids_alloc + 1`)
	must(t, err)
	must(t, s.AdmitService(ctx, a, "functions", 512, svccfg.RuntimePids))
}

// A stopped project takes no enable (nothing queued); its disable is taken.
func TestSubmitService_StoppedProjectTakesNoEnable(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	_, err := s.pool.Exec(ctx, `update project set settings = '{"stopped":true}' where ref = $1`, r)
	must(t, err)
	stopped := ProjectSettings{Stopped: true}
	on := stopped
	on.Services.Storage = &StorageSettings{}
	if _, err := s.SubmitService(ctx, r, "storage", stopped, on); !errors.Is(err, ErrConflict) {
		t.Fatalf("enable on a stopped project: %v", err)
	}
	if n := count(t, s, "select count(*) from operation where kind = 'service'"); n != 0 {
		t.Fatalf("%d queued", n)
	}
	if _, err := s.SubmitService(ctx, r, "storage", stopped, stopped); err != nil {
		t.Fatalf("control: disable on a stopped project: %v", err)
	}
}

// A failed service change is retried only while it is the ref's newest
// operation: its later steps would store its target over what a newer
// operation (a restore that enabled the service again) left. Control: the
// same failed change, still the newest, is retried.
func TestRetryOperation_ServiceChangeOnlyWhileNewest(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	failedChange := func(r string) int64 {
		t.Helper()
		id, err := s.SubmitService(ctx, r, "storage", ProjectSettings{}, ProjectSettings{Services: ServiceSettings{Storage: &StorageSettings{}}})
		must(t, err)
		must(t, s.StartOperation(ctx, id))
		must(t, s.FinishOperation(ctx, id, "failed", "internal: x"))
		return id
	}
	r := newActive(t, s, 1)
	old := failedChange(r)
	newer, err := s.SubmitOperation(ctx, r, "restart", nil, 1, time.Now())
	must(t, err)
	must(t, s.StartOperation(ctx, newer))
	must(t, s.FinishOperation(ctx, newer, "done", ""))
	err = s.RetryOperation(ctx, old)
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), fmt.Sprintf("operation %d", newer)) {
		t.Fatalf("retry of a service change older than operation %d: %v", newer, err)
	}
	wantOpState(t, s, old, "failed")
	r2 := newActive(t, s, 2)
	last := failedChange(r2)
	must(t, s.RetryOperation(ctx, last))
	wantOpState(t, s, last, "pending")
}
