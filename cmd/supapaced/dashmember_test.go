package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// memberFunc stands for the admin API's member change.
type memberFunc func(context.Context, wakesock.MemberChange) (wakesock.MemberResult, error)

func (f memberFunc) ChangeMember(ctx context.Context, m wakesock.MemberChange) (wakesock.MemberResult, error) {
	return f(ctx, m)
}

// The wake socket's member request reaches the backend's change as sent, and
// its answer and its errors come back to the gateway.
func TestChangeMember_ThroughTheWakeSocket(t *testing.T) {
	var got []wakesock.MemberChange
	res, fail := wakesock.MemberResult{Result: "granted", InForce: true}, error(nil)
	d := &daemon{be: &backend{member: func(adminapi.Ops) wakesock.MemberHandler {
		return memberFunc(func(_ context.Context, m wakesock.MemberChange) (wakesock.MemberResult, error) {
			got = append(got, m)
			return res, fail
		})
	}}}
	path := filepath.Join(t.TempDir(), wakesock.SocketName)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- wakesock.Serve(ctx, path, os.Getuid(), newFnWaker(&waker{d: d})) }()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil || time.Now().After(deadline) {
			break
		}
	}
	c := wakesock.NewClient(path)
	m := wakesock.MemberChange{ActorIss: "https://issuer.example.test", ActorSub: "boss", Ref: "abcdefghij0123456789", Sub: "alice", Role: "owner"}
	if r, err := c.ChangeMember(ctx, m); err != nil || r != res || len(got) != 1 || got[0] != m {
		t.Fatalf("%+v %v, told %+v", r, err, got)
	}
	fail = wakesock.ErrNotAdmin
	if _, err := c.ChangeMember(ctx, m); !errors.Is(err, wakesock.ErrNotAdmin) {
		t.Fatalf("not admin: %v", err)
	}
}

// Before the backend is wired there is no change to make.
func TestChangeMember_NoBackend(t *testing.T) {
	for _, w := range []*fnWaker{{waker: &waker{}}, {waker: &waker{d: &daemon{}}}, {waker: &waker{d: &daemon{be: &backend{}}}}} {
		if _, err := w.ChangeMember(context.Background(), wakesock.MemberChange{}); !errors.Is(err, wakesock.ErrUnavailable) {
			t.Fatalf("%v", err)
		}
	}
}

// One dashboard member change at a time: a second, while the first runs, is
// busy at once and never reaches the backend; once the first ends — done,
// failed, cut at its context's end or panicked — the next one runs.
func TestChangeMember_OneAtATime(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	release := make(chan error)
	panicNext := false
	d := &daemon{be: &backend{member: func(adminapi.Ops) wakesock.MemberHandler {
		return memberFunc(func(ctx context.Context, _ wakesock.MemberChange) (wakesock.MemberResult, error) {
			mu.Lock()
			calls++
			p := panicNext
			mu.Unlock()
			if p {
				panic("handler")
			}
			select {
			case err := <-release:
				return wakesock.MemberResult{Result: "granted", InForce: true}, err
			case <-ctx.Done():
				return wakesock.MemberResult{}, ctx.Err()
			}
		})
	}}}
	w := newFnWaker(&waker{d: d})
	count := func() int { mu.Lock(); defer mu.Unlock(); return calls }
	waitCalls := func(n int) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); count() < n; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d calls, want %d", count(), n)
			}
		}
	}
	// first holds; second busy without a call; then the first ends.
	run := func(ctx context.Context, end func()) {
		t.Helper()
		before := count()
		done := make(chan error, 1)
		go func() { _, err := w.ChangeMember(ctx, wakesock.MemberChange{}); done <- err }()
		waitCalls(before + 1)
		if _, err := w.ChangeMember(context.Background(), wakesock.MemberChange{}); !errors.Is(err, wakesock.ErrBusy) {
			t.Fatalf("second: %v", err)
		}
		if count() != before+1 {
			t.Fatalf("the second change reached the backend")
		}
		end()
		<-done
	}
	run(context.Background(), func() { release <- nil })                 // done
	run(context.Background(), func() { release <- errors.New("store") }) // failed
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	run(ctx, func() {}) // cut at the context's end
	mu.Lock()
	panicNext = true
	mu.Unlock()
	func() {
		defer func() { recover() }()
		w.ChangeMember(context.Background(), wakesock.MemberChange{})
	}()
	mu.Lock()
	panicNext = false
	mu.Unlock()
	run(context.Background(), func() { release <- nil }) // the slot is free after each
}
