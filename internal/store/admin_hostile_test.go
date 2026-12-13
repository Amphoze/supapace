package store

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/dashfile"
)

// Principal bounds on both fields: 1 and 255 bytes of printable ASCII are
// taken, every byte outside 0x20-0x7e and 0 or 256 bytes are ErrConflict and
// leave no row.
func TestAdminsHostile_PrincipalBounds(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	n255, n256 := strings.Repeat("a", 255), strings.Repeat("a", 256)
	for i, ok := range []string{"x", n255, " ", "~", "a b", "https://issuer.example.test/x?y=1#z"} {
		if err := s.AddAdmin(ctx, ok, "s"+strconv.Itoa(i)); err != nil {
			t.Errorf("issuer %q: %v", ok, err)
		}
		if err := s.AddAdmin(ctx, "i", ok); err != nil {
			t.Errorf("subject %q: %v", ok, err)
		}
	}
	before := count(t, s, "select count(*) from dashboard_admin")
	bad := []string{"", n256, "\x7f", "a\x7f", "\x1f", "\x00", "a\tb", "a\nb", "a\r", "é", "a ", " ", "\xff", strings.Repeat("é", 128)}
	for _, b := range bad {
		for name, pair := range map[string][2]string{"issuer": {b, "ok"}, "subject": {"ok", b}, "both": {b, b}} {
			if err := s.AddAdmin(ctx, pair[0], pair[1]); !errors.Is(err, ErrConflict) {
				t.Errorf("%s %q: %v", name, b, err)
			}
		}
	}
	if after := count(t, s, "select count(*) from dashboard_admin"); after != before {
		t.Errorf("a refused add left rows: %d -> %d", before, after)
	}
	// 255 and 256 are exact: the n255 subject is listed back whole
	as, err := s.ListAdmins(ctx)
	must(t, err)
	found := false
	for _, a := range as {
		found = found || a.Subject == n255 || a.Issuer == n255
	}
	if !found {
		t.Error("the 255-byte principal was not stored whole")
	}
}

// A principal is the pair: case, a trailing space and the issuer separate
// admins; the same pair twice is one; IsAdmin never matches a near-miss.
func TestAdminsHostile_IdentityAndLookups(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	must(t, s.AddAdmin(ctx, "https://i.example.test", "Sub"))
	for _, near := range [][2]string{{"https://i.example.test", "sub"}, {"https://i.example.test", "Sub "}, {"https://i.example.test ", "Sub"},
		{"https://I.example.test", "Sub"}, {"Sub", "https://i.example.test"}, {"", "Sub"}, {"https://i.example.test", ""}, {"https://i.example.test", "S%"}, {"%", "%"}, {"_", "_"}} {
		if is, err := s.IsAdmin(ctx, near[0], near[1]); err != nil || is {
			t.Errorf("IsAdmin%q: %v %v", near, is, err)
		}
		if err := s.RemoveAdmin(ctx, near[0], near[1]); !errors.Is(err, ErrNotFound) {
			t.Errorf("RemoveAdmin%q: %v", near, err)
		}
	}
	// all near-misses are distinct admins that can be added beside it
	must(t, s.AddAdmin(ctx, "https://i.example.test", "sub"))
	must(t, s.AddAdmin(ctx, "https://i.example.test", "Sub "))
	must(t, s.AddAdmin(ctx, "https://I.example.test", "Sub"))
	if n := count(t, s, "select count(*) from dashboard_admin"); n != 4 {
		t.Fatalf("%d rows", n)
	}
	// a removal takes exactly one row
	must(t, s.RemoveAdmin(ctx, "https://i.example.test", "Sub"))
	if n := count(t, s, "select count(*) from dashboard_admin"); n != 3 {
		t.Fatalf("%d rows after a removal", n)
	}
	if is, _ := s.IsAdmin(ctx, "https://i.example.test", "Sub"); is {
		t.Error("still an admin after the removal")
	}
	if is, _ := s.IsAdmin(ctx, "https://i.example.test", "sub"); !is {
		t.Error("the near-miss was removed too")
	}
	// remove, then add again: a new row, and a freed place at the cap
	must(t, s.AddAdmin(ctx, "https://i.example.test", "Sub"))
	if is, _ := s.IsAdmin(ctx, "https://i.example.test", "Sub"); !is {
		t.Error("not an admin after a re-add")
	}
}

// The cap: the 64th is taken, the 65th refused, a removal frees a place, and
// a refused 65th leaves the table at 64.
func TestAdminsHostile_CapAndFreedPlace(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	for i := 0; i < dashfile.MaxAdmins; i++ {
		must(t, s.AddAdmin(ctx, "i", "n"+strconv.Itoa(i)))
	}
	for i := 0; i < 3; i++ {
		if err := s.AddAdmin(ctx, "i", "extra"+strconv.Itoa(i)); !errors.Is(err, ErrConflict) {
			t.Fatalf("over the cap: %v", err)
		}
	}
	// an existing admin re-added at the cap is a conflict too, not a second row
	if err := s.AddAdmin(ctx, "i", "n0"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate at the cap: %v", err)
	}
	must(t, s.RemoveAdmin(ctx, "i", "n0"))
	must(t, s.AddAdmin(ctx, "i", "extra"))
	if err := s.AddAdmin(ctx, "i", "extra2"); !errors.Is(err, ErrConflict) {
		t.Fatalf("again over the cap: %v", err)
	}
	if n := count(t, s, "select count(*) from dashboard_admin"); n != dashfile.MaxAdmins {
		t.Fatalf("%d rows", n)
	}
	as, err := s.ListAdmins(ctx)
	must(t, err)
	if len(as) != dashfile.MaxAdmins {
		t.Fatalf("listed %d", len(as))
	}
	// the dashboard table the file is rendered from carries all of them, in the list's order
	tb, err := s.DashboardTable(ctx)
	must(t, err)
	if len(tb.Admins) != len(as) {
		t.Fatalf("table has %d", len(tb.Admins))
	}
	for i := range as {
		if tb.Admins[i].Issuer != as[i].Issuer || tb.Admins[i].Subject != as[i].Subject {
			t.Fatalf("table order differs at %d: %+v vs %+v", i, tb.Admins[i], as[i])
		}
	}
}

// Adds racing for the last places: the table never holds more than the cap and
// exactly the places left are taken; the same principal added by many at once
// is taken once.
func TestAdminsHostile_ConcurrentAddsRaceTheCap(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	const preload, racers = dashfile.MaxAdmins - 4, 24
	for i := 0; i < preload; i++ {
		must(t, s.AddAdmin(ctx, "i", "pre"+strconv.Itoa(i)))
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for round := 0; round < 10; round++ {
		ok, conflict, other := 0, 0, []error{}
		start := make(chan struct{})
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				err := s.AddAdmin(ctx, "i", "race"+strconv.Itoa(i))
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					ok++
				case errors.Is(err, ErrConflict):
					conflict++
				default:
					other = append(other, err)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		if ok != 4 || conflict != racers-4 || len(other) != 0 {
			t.Errorf("round %d: %d taken, %d conflicts, other %v; want 4, %d", round, ok, conflict, other, racers-4)
		}
		if n := count(t, s, "select count(*) from dashboard_admin"); n != dashfile.MaxAdmins {
			t.Errorf("round %d: %d rows, want %d", round, n, dashfile.MaxAdmins)
		}
		for i := 0; i < racers; i++ {
			if err := s.RemoveAdmin(ctx, "i", "race"+strconv.Itoa(i)); err != nil && !errors.Is(err, ErrNotFound) {
				t.Fatal(err)
			}
		}
	}

	// the same principal from many goroutines
	s2 := newStore(t, testConfig())
	ok, conflict, other := 0, 0, []error(nil)
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			err := s2.AddAdmin(ctx, "i", "same")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrConflict):
				conflict++
			default:
				other = append(other, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if ok != 1 || conflict != racers-1 || len(other) != 0 {
		t.Errorf("same principal: %d taken, %d conflicts, other %v", ok, conflict, other)
	}
}

// Adds and removals racing at the cap keep the count within 0..64 at every
// observation and agree with ListAdmins at the end.
func TestAdminsHostile_ConcurrentAddRemoveKeepsTheCap(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				sub := "w" + strconv.Itoa(w) + "-" + strconv.Itoa(i)
				_ = s.AddAdmin(ctx, "i", sub)
				if i%3 == 0 {
					_ = s.RemoveAdmin(ctx, "i", sub)
				}
				if n := count(t, s, "select count(*) from dashboard_admin"); n > dashfile.MaxAdmins {
					t.Errorf("%d rows", n)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	as, err := s.ListAdmins(ctx)
	must(t, err)
	if len(as) > dashfile.MaxAdmins || len(as) == 0 {
		t.Fatalf("%d admins", len(as))
	}
	for _, a := range as {
		if is, err := s.IsAdmin(ctx, a.Issuer, a.Subject); err != nil || !is {
			t.Errorf("listed but not admin: %+v", a)
		}
	}
}

// Context already ended: nothing is added and the error is not a conflict.
func TestAdminsHostile_EndedContext(t *testing.T) {
	s := newStore(t, testConfig())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.AddAdmin(ctx, "i", "s"); err == nil || errors.Is(err, ErrConflict) {
		t.Errorf("add: %v", err)
	}
	if _, err := s.IsAdmin(ctx, "i", "s"); err == nil {
		t.Error("IsAdmin answered on an ended context")
	}
	if n := count(t, s, "select count(*) from dashboard_admin"); n != 0 {
		t.Errorf("%d rows", n)
	}
}
