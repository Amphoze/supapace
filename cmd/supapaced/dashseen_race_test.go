package main

import (
	"bytes"
	"context"
	"log/slog"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// readSignal is the directory that tells when a run has read the
// invitations it will apply.
type readSignal struct {
	*seenDir
	read chan struct{}
}

func (r readSignal) PersonInvites(ctx context.Context, iss, email string) ([]store.Invite, error) {
	ins, err := r.seenDir.PersonInvites(ctx, iss, email)
	select {
	case r.read <- struct{}{}:
	default:
	}
	return ins, err
}

func seen(t *testing.T, w *fnWaker, sub, email string) {
	t.Helper()
	if err := w.Seen(context.Background(), wakesock.Seen{Iss: seenIss, Sub: sub, Email: email}); err != nil {
		t.Fatal(err)
	}
}

// taker stands for the store's taking of an invitation (store.TakeInvite
// under adminapi.ApplyInvite): the invitation is read again as it stands; one
// gone is "none"; an address the directory gives to another subject is
// store.ErrHandedOver; otherwise the current role is given and the
// invitation deleted. given records "ref sub role" of what was given; asked
// the daemon's arguments.
type taker struct {
	memberFunc
	dir     *seenDir
	mu      sync.Mutex
	given   []string
	asked   []string
	entered chan struct{}
	hold    chan struct{}
}

func (k *taker) ApplyInvite(ctx context.Context, in store.Invite, sub string) (string, error) {
	k.mu.Lock()
	k.asked = append(k.asked, in.Ref+" "+sub+" "+in.Role)
	k.mu.Unlock()
	if k.entered != nil {
		k.entered <- struct{}{}
	}
	if k.hold != nil {
		<-k.hold
	}
	k.dir.mu.Lock()
	defer k.dir.mu.Unlock()
	if h, ok := k.dir.persons[in.Email]; ok && h != sub {
		return "", store.ErrHandedOver
	}
	for i, cur := range k.dir.invites {
		if cur.Ref == in.Ref && cur.Issuer == in.Issuer && cur.Email == in.Email {
			k.dir.invites = append(k.dir.invites[:i], k.dir.invites[i+1:]...)
			k.mu.Lock()
			k.given = append(k.given, cur.Ref+" "+sub+" "+cur.Role)
			k.mu.Unlock()
			return "granted", nil
		}
	}
	return "none", nil
}

func (k *taker) got() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]string(nil), k.given...)
}

// takerEnv is seenEnv with the taker and the log captured.
func takerEnv(t *testing.T) (*fnWaker, *seenDir, *taker, func() string) {
	t.Helper()
	w, dir, _ := seenEnv(t)
	k := &taker{dir: dir}
	w.d.be.member = func(adminapi.Ops) wakesock.MemberHandler { return k }
	var buf bytes.Buffer
	var mu sync.Mutex
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(lockedWriter{&mu, &buf}, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return w, dir, k, func() string { mu.Lock(); defer mu.Unlock(); return buf.String() }
}

// heldRun starts a run of ana over invs whose invitations are read while a
// long change holds the slot; it returns once the run has read them.
func heldRun(t *testing.T, w *fnWaker, dir *seenDir, invs ...store.Invite) {
	t.Helper()
	dir.invites = invs
	sig := readSignal{dir, make(chan struct{}, 1)}
	w.d.st = sig
	w.memberSlot <- struct{}{}
	seen(t, w, "ana-sub", "ana@example.test")
	select {
	case <-sig.read:
	case <-time.After(10 * time.Second):
		t.Fatal("the run did not read its invitations")
	}
}

// An invitation cancelled while its run waits for the slot: the store finds
// none, nothing is given, nothing is logged as applied or failed, and the
// run goes on to the next invitation.
func TestSeen_CancelledWhileWaitingIsNotApplied(t *testing.T) {
	w, dir, k, log := takerEnv(t)
	heldRun(t, w, dir, inv("r1", "ana@example.test", "owner"), inv("r2", "ana@example.test", "developer"))
	dir.remove(inv("r1", "ana@example.test", "owner")) // the cancellation commits
	<-w.memberSlot
	waitRuns(t, w)
	if got := k.got(); len(got) != 1 || got[0] != "r2 ana-sub developer" {
		t.Fatalf("given %q", got)
	}
	l := log()
	if strings.Contains(l, "level=WARN") || strings.Count(l, "dashboard invitation applied") != 1 || strings.Contains(l, "ref=r1") {
		t.Fatalf("log: %s", l)
	}
}

// An invitation replaced with another role while its run waits for the slot:
// the daemon names the invitation, the store gives its current role, and the
// one line that records the application names the role given.
func TestSeen_ReplacedWhileWaitingAppliesTheNewRole(t *testing.T) {
	w, dir, k, log := takerEnv(t)
	heldRun(t, w, dir, inv("r1", "ana@example.test", "owner"))
	dir.mu.Lock()
	dir.invites = []store.Invite{inv("r1", "ana@example.test", "read_only")}
	dir.mu.Unlock()
	<-w.memberSlot
	waitRuns(t, w)
	if got := k.got(); len(got) != 1 || got[0] != "r1 ana-sub read_only" || dir.left() != 0 {
		t.Fatalf("given %q, left %d", got, dir.left())
	}
	l := log()
	if !strings.Contains(l, "dashboard invitation applied") {
		t.Fatalf("log: %s", l)
	}
	if strings.Contains(l, "role=owner") {
		t.Errorf("the line recording the application names the role read before the wait: %s", l)
	}
}

// The address handed to another subject between the daemon's own check and
// the store's: the store refuses, nothing is given to the old subject, no
// failure is logged, and the new subject's pass is given the invitation.
func TestSeen_HandOverAtTheStore(t *testing.T) {
	w, dir, k, log := takerEnv(t)
	dir.invites = []store.Invite{inv("r1", "ana@example.test", "owner")}
	k.entered, k.hold = make(chan struct{}, 8), make(chan struct{})
	seen(t, w, "old-sub", "ana@example.test")
	<-k.entered
	seen(t, w, "new-sub", "ana@example.test") // the directory now names new-sub
	k.hold <- struct{}{}
	<-k.entered
	k.hold <- struct{}{}
	waitRuns(t, w)
	if got := k.got(); len(got) != 1 || got[0] != "r1 new-sub owner" || dir.left() != 0 {
		t.Fatalf("given %q", got)
	}
	if l := log(); strings.Contains(l, "level=WARN") {
		t.Fatalf("a hand-over logged as a failure: %s", l)
	}
}

// Applied to the subject that held the address, then handed over: that
// application stands, and every later invitation goes to the new holder;
// nothing is given to a subject the directory no longer names.
func TestSeen_HandOverDuringApplication(t *testing.T) {
	w, dir, k, _ := takerEnv(t)
	dir.invites = []store.Invite{inv("r1", "ana@example.test", "owner"), inv("r2", "ana@example.test", "developer")}
	k.entered, k.hold = make(chan struct{}, 8), make(chan struct{})
	seen(t, w, "old-sub", "ana@example.test")
	<-k.entered
	k.hold <- struct{}{} // r1 given to old-sub while it holds the address
	for end := time.Now().Add(10 * time.Second); len(k.got()) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not given")
		}
	}
	seen(t, w, "new-sub", "ana@example.test")
	go func() {
		for range k.entered {
			k.hold <- struct{}{}
		}
	}()
	waitRuns(t, w)
	close(k.entered)
	got := k.got()
	if len(got) != 2 || got[0] != "r1 old-sub owner" || got[1] != "r2 new-sub developer" || dir.left() != 0 {
		t.Fatalf("given %q", got)
	}
}

// Two reports of one address from different subjects at once, many times:
// never two applications at once, at most one application of the
// invitation, and the directory names one of the two.
func TestSeen_TwoSubjectsAtOnce(t *testing.T) {
	for i := range 50 {
		w, dir, ap := seenEnv(t)
		dir.invites = []store.Invite{inv("r1", "ana@example.test", "owner")}
		var wg sync.WaitGroup
		for _, sub := range []string{"sub-a", "sub-b"} {
			wg.Add(1)
			go func() { defer wg.Done(); seen(t, w, sub, "ana@example.test") }()
		}
		wg.Wait()
		waitRuns(t, w)
		holder, _ := dir.PersonByEmail(context.Background(), seenIss, "ana@example.test")
		got := ap.got()
		if holder != "sub-a" && holder != "sub-b" || len(got) != 1 || ap.most != 1 || dir.left() != 0 {
			t.Fatalf("round %d: holder %q, applied %q, most %d, left %d", i, holder, got, ap.most, dir.left())
		}
	}
}

// Fifty reports of one address in a burst while a change holds the slot:
// one run, one goroutine for it, each invitation applied once, one at a time.
func TestSeen_BurstOfOneAddress(t *testing.T) {
	w, dir, ap := seenEnv(t)
	dir.invites = []store.Invite{inv("r1", "ana@example.test", "owner"), inv("r2", "ana@example.test", "developer")}
	w.memberSlot <- struct{}{}
	before := runtime.NumGoroutine()
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() { defer wg.Done(); seen(t, w, "ana-sub", "ana@example.test") }()
	}
	wg.Wait()
	w.runMu.Lock()
	n := len(w.runs)
	w.runMu.Unlock()
	if extra := runtime.NumGoroutine() - before; n != 1 || extra > 2 {
		t.Fatalf("%d runs, %d goroutines more", n, extra)
	}
	<-w.memberSlot
	waitRuns(t, w)
	if got := ap.got(); len(got) != 2 || ap.most != 1 || dir.left() != 0 {
		t.Fatalf("applied %q, most at once %d", got, ap.most)
	}
}

// Fifty addresses in a burst: one run each, never two applications at once,
// and every invitation applied to its own address's subject.
func TestSeen_BurstOfAddresses(t *testing.T) {
	w, dir, ap := seenEnv(t)
	for i := range 50 {
		dir.invites = append(dir.invites, inv("r"+strconv.Itoa(i), "p"+strconv.Itoa(i)+"@example.test", "developer"))
	}
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() { defer wg.Done(); seen(t, w, "s"+strconv.Itoa(i), "p"+strconv.Itoa(i)+"@example.test") }()
	}
	wg.Wait()
	waitRuns(t, w)
	got := ap.got()
	if len(got) != 50 || ap.most != 1 || dir.left() != 0 {
		t.Fatalf("applied %d, most at once %d, left %d", len(got), ap.most, dir.left())
	}
	for _, c := range got {
		f := strings.Fields(c)
		if f[0][1:] != f[1][1:] {
			t.Fatalf("applied %q to another address's subject", c)
		}
	}
}

// The daemon stopping while an application is in flight: that one ends, the
// next is not started, its invitation kept, and the slot is free.
func TestSeen_StopDuringApplication(t *testing.T) {
	w, dir, ap := seenEnv(t)
	dir.invites = []store.Invite{inv("r1", "ana@example.test", "owner"), inv("r2", "ana@example.test", "owner")}
	ap.hold, ap.entered = make(chan struct{}), make(chan struct{}, 8)
	life, stop := context.WithCancel(context.Background())
	w.life = life
	seen(t, w, "ana-sub", "ana@example.test")
	<-ap.entered
	seen(t, w, "ana-sub", "ana@example.test") // asks for another pass
	stop()
	ap.hold <- struct{}{}
	waitRuns(t, w)
	if got := ap.got(); len(got) != 1 || dir.left() != 1 {
		t.Fatalf("applied %q, left %d", got, dir.left())
	}
	select {
	case w.memberSlot <- struct{}{}:
		<-w.memberSlot
	default:
		t.Fatal("the slot is still held")
	}
}

// A label recorded while a push runs gets a push that begins after it: the
// coalescing never drops the last label.
func TestSeen_LabelDuringAPushIsPushed(t *testing.T) {
	w, _, _ := seenEnv(t)
	p := &countPusher{hold: make(chan struct{})}
	w.d.be.dash, w.d.pushMax = p, time.Minute
	seen(t, w, "s0", "p0@example.test")
	for end := time.Now().Add(10 * time.Second); p.count() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no push")
		}
	}
	seen(t, w, "s1", "p1@example.test") // recorded while the first push runs
	time.Sleep(20 * time.Millisecond)
	close(p.hold)
	waitRuns(t, w)
	if n := p.count(); n != 2 {
		t.Fatalf("%d pushes, want the running one and one after the label", n)
	}
	// A report that changes no label pushes nothing.
	seen(t, w, "s1", "p1@example.test")
	waitRuns(t, w)
	if n := p.count(); n != 2 {
		t.Fatalf("%d pushes after an unchanged report", n)
	}
}
