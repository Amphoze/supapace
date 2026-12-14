package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/wakesock"
)

const seenIss = "https://issuer.example.test"

// seenDir stands for the store's directory and invitations.
type seenDir struct {
	refStore
	mu      sync.Mutex
	issuer  string            // "" none set
	persons map[string]string // email -> subject
	records []string          // "sub email" of each RecordPerson
	invites []store.Invite
	holder  func(email string) string // when set, PersonByEmail's answer
}

func (s *seenDir) GetDashboardIssuer(context.Context) (store.DashboardIssuer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.issuer == "" {
		return store.DashboardIssuer{}, store.ErrNotFound
	}
	return store.DashboardIssuer{Issuer: s.issuer}, nil
}

func (s *seenDir) RecordPerson(_ context.Context, iss, sub, email string) (bool, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, sub+" "+email)
	changed := s.persons[email] != sub
	s.persons[email] = sub
	return changed, true, nil
}

func (s *seenDir) PersonByEmail(_ context.Context, iss, email string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.holder != nil {
		return s.holder(email), nil
	}
	if sub, ok := s.persons[email]; ok {
		return sub, nil
	}
	return "", store.ErrNotFound
}

func (s *seenDir) PersonInvites(_ context.Context, iss, email string) ([]store.Invite, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Invite
	for _, in := range s.invites {
		if in.Issuer == iss && in.Email == email {
			out = append(out, in)
		}
	}
	return out, nil
}

func (s *seenDir) remove(in store.Invite) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.invites {
		if x == in {
			s.invites = append(s.invites[:i], s.invites[i+1:]...)
			return
		}
	}
}

func (s *seenDir) left() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.invites)
}

// applier stands for the admin API's member change: each application is
// recorded; one that is not failed deletes the invitation, as ApplyInvite does.
type applier struct {
	memberFunc
	dir      *seenDir
	mu       sync.Mutex
	calls    []string // "ref sub role"
	running  int
	most     int
	fail     map[string]error // by ref
	hold     chan struct{}    // when set, each application waits for a receive
	entered  chan struct{}    // when set, told at each application's start
	finished chan struct{}    // when set, told at each application's end
}

func (a *applier) ApplyInvite(ctx context.Context, in store.Invite, sub string) (string, error) {
	a.mu.Lock()
	a.running++
	a.most = max(a.most, a.running)
	a.calls = append(a.calls, in.Ref+" "+sub+" "+in.Role)
	err := a.fail[in.Ref]
	a.mu.Unlock()
	if a.entered != nil {
		a.entered <- struct{}{}
	}
	if a.hold != nil {
		<-a.hold
	}
	a.mu.Lock()
	a.running--
	a.mu.Unlock()
	if err == nil {
		a.dir.remove(in)
	}
	if a.finished != nil {
		a.finished <- struct{}{}
	}
	return "granted", err
}

func (a *applier) got() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.calls...)
}

func seenEnv(t *testing.T) (*fnWaker, *seenDir, *applier) {
	t.Helper()
	dir := &seenDir{issuer: seenIss, persons: map[string]string{}}
	ap := &applier{dir: dir, fail: map[string]error{}}
	d := &daemon{be: &backend{member: func(adminapi.Ops) wakesock.MemberHandler { return ap }}}
	d.st = dir
	w := newFnWaker(&waker{d: d})
	var bg sync.WaitGroup
	w.bg = &bg
	t.Cleanup(bg.Wait)
	return w, dir, ap
}

func inv(ref, email, role string) store.Invite {
	return store.Invite{Ref: ref, Issuer: seenIss, Email: email, Role: role}
}

// waitRuns waits until no applying run is left.
func waitRuns(t *testing.T, w *fnWaker) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		w.runMu.Lock()
		n := len(w.runs)
		w.runMu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatal("a run did not end")
		}
	}
}

// A report of another issuer, or with no dashboard issuer set, is ignored:
// nothing recorded, nothing applied.
func TestSeen_OtherIssuerIgnored(t *testing.T) {
	w, dir, ap := seenEnv(t)
	dir.invites = []store.Invite{{Ref: "r1", Issuer: "https://other.example.test", Email: "ana@example.test", Role: "owner"}}
	ctx := context.Background()
	if err := w.Seen(ctx, wakesock.Seen{Iss: "https://other.example.test", Sub: "ana", Email: "ana@example.test"}); err != nil {
		t.Fatal(err)
	}
	dir.issuer = ""
	if err := w.Seen(ctx, wakesock.Seen{Iss: seenIss, Sub: "ana", Email: "ana@example.test"}); err != nil {
		t.Fatal(err)
	}
	waitRuns(t, w)
	if len(dir.records) != 0 || len(ap.got()) != 0 {
		t.Fatalf("recorded %q, applied %q", dir.records, ap.got())
	}
}

// A malformed report is refused and nothing is recorded.
func TestSeen_MalformedRefused(t *testing.T) {
	w, dir, _ := seenEnv(t)
	for _, s := range []wakesock.Seen{
		{Iss: seenIss, Sub: "ana", Email: "Ana@example.test"},
		{Iss: seenIss, Sub: "ana", Email: "ana"},
		{Iss: seenIss, Sub: "ana", Email: ""},
		{Iss: seenIss, Sub: "", Email: "ana@example.test"},
		{Iss: seenIss, Sub: "an\na", Email: "ana@example.test"},
		{Iss: seenIss, Sub: strings.Repeat("a", 256), Email: "ana@example.test"},
		{Iss: "", Sub: "ana", Email: "ana@example.test"},
	} {
		if err := w.Seen(context.Background(), s); err == nil {
			t.Errorf("%+v taken", s)
		}
	}
	if len(dir.records) != 0 {
		t.Fatalf("recorded %q", dir.records)
	}
	// Before the backend is there: unavailable.
	if err := newFnWaker(&waker{d: &daemon{}}).Seen(context.Background(), wakesock.Seen{Iss: seenIss, Sub: "a", Email: "a@b.test"}); !errors.Is(err, wakesock.ErrUnavailable) {
		t.Fatalf("no store: %v", err)
	}
}

// Through the wake socket: the person is recorded, then the invitations of
// that address are applied to that subject, oldest first, and only those; a
// failure keeps its invitation with one warning line and the run goes on.
func TestSeen_AppliesInOrder(t *testing.T) {
	var buf bytes.Buffer
	var bufMu sync.Mutex
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(lockedWriter{&bufMu, &buf}, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	w, dir, ap := seenEnv(t)
	dir.invites = []store.Invite{inv("r1", "ana@example.test", "owner"), inv("r2", "ben@example.test", "owner"),
		inv("r3", "ana@example.test", "read_only"), inv("r4", "ana@example.test", "developer")}
	ap.fail["r3"] = errors.New("containment \"failed\"")
	path := filepath.Join(t.TempDir(), wakesock.SocketName)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- wakesock.Serve(ctx, path, os.Getuid(), w) }()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err := wakesock.NewClient(path).Seen(ctx, wakesock.Seen{Iss: seenIss, Sub: "ana-sub", Email: "ana@example.test"}); err != nil {
		t.Fatal(err)
	}
	waitRuns(t, w)
	if got := ap.got(); strings.Join(got, ",") != "r1 ana-sub owner,r3 ana-sub read_only,r4 ana-sub developer" {
		t.Fatalf("applied %q", got)
	}
	if len(dir.records) != 1 || dir.records[0] != "ana-sub ana@example.test" {
		t.Fatalf("recorded %q", dir.records)
	}
	if dir.left() != 2 { // ben's, and the failed one
		t.Fatalf("left %+v", dir.invites)
	}
	bufMu.Lock()
	log := buf.String()
	bufMu.Unlock()
	if n := strings.Count(log, "level=WARN"); n != 1 || !strings.Contains(log, "ref=r3") || !strings.Contains(log, `\"ana-sub\"`) {
		t.Fatalf("log: %s", log)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// Seen returns at once while a change holds the slot; the run waits for the
// slot, never takes it beside the change, and applies once it is free.
func TestSeen_ReturnsWhileAChangeHoldsTheSlot(t *testing.T) {
	w, dir, ap := seenEnv(t)
	dir.invites = []store.Invite{inv("r1", "ana@example.test", "owner")}
	w.memberSlot <- struct{}{} // a change in flight
	start := time.Now()
	if err := w.Seen(context.Background(), wakesock.Seen{Iss: seenIss, Sub: "ana-sub", Email: "ana@example.test"}); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > wakesock.SeenBound/3 {
		t.Fatalf("Seen took %v", el)
	}
	// A dashboard change meanwhile is still answered busy, not queued.
	if _, err := w.ChangeMember(context.Background(), wakesock.MemberChange{}); !errors.Is(err, wakesock.ErrBusy) {
		t.Fatalf("a change while the slot is held: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if len(ap.got()) != 0 {
		t.Fatal("applied while the slot was held")
	}
	<-w.memberSlot
	waitRuns(t, w)
	if len(ap.got()) != 1 || dir.left() != 0 {
		t.Fatalf("applied %q", ap.got())
	}
	// The slot is free again.
	select {
	case w.memberSlot <- struct{}{}:
		<-w.memberSlot
	default:
		t.Fatal("the run kept the slot")
	}
}

// Two reports of one address at once: one run, never two applications at
// a time; the second report's subject is taken up after the first pass, and
// an invitation the first pass applied is not applied again.
func TestSeen_OneRunPerAddress(t *testing.T) {
	w, dir, ap := seenEnv(t)
	dir.invites = []store.Invite{inv("r1", "ana@example.test", "owner"), inv("r2", "ana@example.test", "owner")}
	ap.hold, ap.entered = make(chan struct{}), make(chan struct{}, 8)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(w.Seen(ctx, wakesock.Seen{Iss: seenIss, Sub: "ana-sub", Email: "ana@example.test"}))
	<-ap.entered // the first application runs
	must(w.Seen(ctx, wakesock.Seen{Iss: seenIss, Sub: "ana-sub", Email: "ana@example.test"}))
	must(w.Seen(ctx, wakesock.Seen{Iss: seenIss, Sub: "ana-sub", Email: "ana@example.test"}))
	w.runMu.Lock()
	n := len(w.runs)
	w.runMu.Unlock()
	if n != 1 {
		t.Fatalf("%d runs", n)
	}
	ap.hold <- struct{}{}
	<-ap.entered
	ap.hold <- struct{}{}
	waitRuns(t, w)
	if got := ap.got(); len(got) != 2 || ap.most != 1 {
		t.Fatalf("applied %q, most at once %d", got, ap.most)
	}
}

// The address handed to another subject: the run stops, and nothing is
// applied to the subject whose address it no longer is.
func TestSeen_HandOverStopsTheRun(t *testing.T) {
	w, dir, ap := seenEnv(t)
	dir.invites = []store.Invite{inv("r1", "ana@example.test", "owner"), inv("r2", "ana@example.test", "owner")}
	ap.hold, ap.entered = make(chan struct{}), make(chan struct{}, 8)
	if err := w.Seen(context.Background(), wakesock.Seen{Iss: seenIss, Sub: "old-sub", Email: "ana@example.test"}); err != nil {
		t.Fatal(err)
	}
	<-ap.entered
	dir.mu.Lock()
	dir.holder = func(string) string { return "new-sub" }
	dir.mu.Unlock()
	ap.hold <- struct{}{}
	waitRuns(t, w)
	if got := ap.got(); len(got) != 1 || got[0] != "r1 old-sub owner" || dir.left() != 1 {
		t.Fatalf("applied %q", got)
	}
}

// The daemon stopping while a run waits for the slot: the run ends and the
// invitation is untouched.
func TestSeen_StopWhileWaiting(t *testing.T) {
	w, dir, ap := seenEnv(t)
	dir.invites = []store.Invite{inv("r1", "ana@example.test", "owner")}
	life, stop := context.WithCancel(context.Background())
	w.life = life
	w.memberSlot <- struct{}{}
	if err := w.Seen(context.Background(), wakesock.Seen{Iss: seenIss, Sub: "ana-sub", Email: "ana@example.test"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	stop()
	waitRuns(t, w)
	<-w.memberSlot
	if len(ap.got()) != 0 || dir.left() != 1 {
		t.Fatalf("applied %q, left %d", ap.got(), dir.left())
	}
}

// countPusher counts pushes; each waits for hold while it is set.
type countPusher struct {
	mu   sync.Mutex
	n    int
	hold chan struct{}
}

func (c *countPusher) Push(context.Context) (int64, error) {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	if c.hold != nil {
		<-c.hold
	}
	return 1, nil
}

func (c *countPusher) InForce(context.Context) (int64, bool, error) { return 1, true, nil }

func (c *countPusher) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// Reports of new labels while a push runs queue at most one more push: a
// stream of reports does not pile up pushes.
func TestSeen_LabelPushesDoNotPileUp(t *testing.T) {
	w, _, _ := seenEnv(t)
	p := &countPusher{hold: make(chan struct{})}
	w.d.be.dash, w.d.pushMax = p, time.Minute
	ctx := context.Background()
	for i := range 50 {
		if err := w.Seen(ctx, wakesock.Seen{Iss: seenIss, Sub: fmt.Sprint("s", i), Email: fmt.Sprintf("p%d@example.test", i)}); err != nil {
			t.Fatal(err)
		}
	}
	for end := time.Now().Add(10 * time.Second); p.count() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no push")
		}
	}
	// Every run but the pushing one and the one waiting behind it ends.
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		w.runMu.Lock()
		n := len(w.runs)
		w.runMu.Unlock()
		if n <= 2 {
			break
		}
	}
	close(p.hold)
	waitRuns(t, w)
	if n := p.count(); n > 2 {
		t.Fatalf("%d pushes for 50 reports while one ran, want at most 2", n)
	}
}
