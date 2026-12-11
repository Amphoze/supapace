package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/wakesock"
)

const bidT = "AAAAAAAAAAAAAAAAAAAAAA"

// logOutRows stands for the store's log-out table: members, rows keyed by
// principal and browser, and the next answers to give instead.
type logOutRows struct {
	refStore
	mu      sync.Mutex
	members map[string]bool
	rows    map[string]time.Time
	folded  bool
	err     error
}

func (s *logOutRows) LogOut(_ context.Context, iss, sub, browser string, nb time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return false, s.err
	}
	if !s.members[iss+" "+sub] {
		return false, store.ErrNotMember
	}
	k := iss + " " + sub + " " + browser
	if nb.After(s.rows[k]) {
		s.rows[k] = nb
	}
	return s.folded, nil
}

// logOutPusher stands for the dashboard file's writer.
type logOutPusher struct {
	mu     sync.Mutex
	pushes int
	err    error
}

func (p *logOutPusher) Push(context.Context) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pushes++
	return 1, p.err
}

func (p *logOutPusher) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pushes
}

func (p *logOutPusher) fail(err error) {
	p.mu.Lock()
	p.err = err
	p.mu.Unlock()
}

func (s *logOutRows) set(err error, folded bool) {
	s.mu.Lock()
	s.err, s.folded = err, folded
	s.mu.Unlock()
}

func (s *logOutRows) snapshot() map[string]time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.rows)
}

func (p *logOutPusher) InForce(context.Context) (int64, bool, error) { return 1, true, nil }

// logOutAsk posts one log-out to the socket and returns the answer's status
// and code.
func logOutAsk(t *testing.T, path, body string) (int, string) {
	t.Helper()
	c := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	r, err := c.Post("http://wake/v1/logout", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var a struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(r.Body).Decode(&a)
	return r.StatusCode, a.Code
}

// The daemon records a member's browser log-out and writes the dashboard
// file before it answers; a failed write is unavailable with the row kept,
// and the next ask is the same row again. A principal with no member row
// is not_member with nothing pushed; a full store is full; every other
// store error (no row included) is unavailable, never not_member. A fold is
// logged with the principal and never the browser id.
func TestLogOut_ThroughTheWakeSocket(t *testing.T) {
	logs := logTo(t)
	st := &logOutRows{members: map[string]bool{"https://issuer.example.test alice": true}, rows: map[string]time.Time{}}
	p := &logOutPusher{}
	d := &daemon{st: st, be: &backend{dash: p}, pushMax: 5 * time.Second}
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
	body := func(sub string) string {
		return fmt.Sprintf(`{"iss":"https://issuer.example.test","sub":%q,"browser":%q,"not_before":1700000000}`, sub, bidT)
	}
	key := "https://issuer.example.test alice " + bidT

	// A member: committed, pushed, 204.
	if s, c := logOutAsk(t, path, body("alice")); s != 204 {
		t.Fatalf("member: %d %q", s, c)
	}
	if !st.snapshot()[key].Equal(time.Unix(1700000000, 0)) || p.count() != 1 {
		t.Fatalf("member: rows %d, pushes %d", len(st.snapshot()), p.count())
	}

	// The write fails: unavailable, the row stays; the next ask succeeds on the same row.
	p.fail(errors.New("disk full"))
	if s, c := logOutAsk(t, path, body("alice")); s != 503 || c != "unavailable" {
		t.Fatalf("push failed: %d %q", s, c)
	}
	if len(st.snapshot()) != 1 || p.count() != 2 {
		t.Fatalf("push failed: rows %d, pushes %d", len(st.snapshot()), p.count())
	}
	p.fail(nil)
	if s, _ := logOutAsk(t, path, body("alice")); s != 204 || len(st.snapshot()) != 1 || p.count() != 3 {
		t.Fatalf("again: %d, rows %d, pushes %d", s, len(st.snapshot()), p.count())
	}

	// Not a member: not_member, no row, no push.
	if s, c := logOutAsk(t, path, body("mallory")); s != 409 || c != "not_member" {
		t.Fatalf("non-member: %d %q", s, c)
	}
	if len(st.snapshot()) != 1 || p.count() != 3 {
		t.Fatalf("non-member: rows %d, pushes %d", len(st.snapshot()), p.count())
	}

	// The store's answers: full, and a no-row error that is not a membership answer.
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{fmt.Errorf("%w: the node has the most live log-outs", store.ErrConflict), 409, "full"},
		{store.ErrNotFound, 503, "unavailable"},
		{errors.New("connection refused"), 503, "unavailable"},
	} {
		st.set(c.err, false)
		if s, code := logOutAsk(t, path, body("alice")); s != c.status || code != c.code {
			t.Errorf("%v: %d %q, want %d %q", c.err, s, code, c.status, c.code)
		}
	}
	st.set(nil, false)
	if p.count() != 3 {
		t.Fatalf("a refused record was pushed: %d", p.count())
	}

	// A fold: one line naming the principal, never the browser.
	if strings.Contains(logs.String(), "folded") {
		t.Fatalf("logged without a fold: %s", logs)
	}
	st.set(nil, true)
	if s, _ := logOutAsk(t, path, body("alice")); s != 204 {
		t.Fatalf("fold: %d", s)
	}
	out := logs.String()
	if strings.Count(out, "folded") != 1 || !strings.Contains(out, "subject=alice") || strings.Contains(out, bidT) {
		t.Fatalf("fold log: %s", out)
	}
}

// Before the backend is wired there is nothing to record into.
func TestLogOut_NoStore(t *testing.T) {
	for _, w := range []*fnWaker{{waker: &waker{}}, {waker: &waker{d: &daemon{}}}} {
		if err := w.LogOut(context.Background(), wakesock.LogOut{Iss: "i", Sub: "s", NotBefore: 1}); !errors.Is(err, wakesock.ErrUnavailable) {
			t.Fatalf("%v", err)
		}
	}
}
