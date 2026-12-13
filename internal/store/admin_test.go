package store

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashfile"
)

// The migration adds the table and is the version this build migrates to.
func TestMigrate_DashboardAdmin(t *testing.T) {
	if schemaVersion != 11 || migrations[len(migrations)-1] != "migration_11.sql" {
		t.Fatalf("schemaVersion %d, newest %s", schemaVersion, migrations[len(migrations)-1])
	}
	s := newStore(t, testConfig())
	if v := schemaVer(t, s); v != 11 {
		t.Fatalf("schema version %d", v)
	}
	for _, bad := range [][2]string{{"", "s"}, {"i", ""}, {strings.Repeat("i", 256), "s"}, {"i", strings.Repeat("s", 256)}} {
		if _, err := s.pool.Exec(context.Background(), "insert into dashboard_admin (issuer, subject) values ($1, $2)", bad[0], bad[1]); err == nil {
			t.Errorf("the table took %q", bad)
		}
	}
}

// Admins are added once, listed in order, checked and removed; a bad
// principal, a second add and the 65th are ErrConflict, a removal of none
// ErrNotFound. The dashboard table carries them.
func TestAdmins(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	if is, err := s.IsAdmin(ctx, memberIss, "a"); err != nil || is {
		t.Fatalf("before any: %v %v", is, err)
	}
	if as, err := s.ListAdmins(ctx); err != nil || len(as) != 0 {
		t.Fatalf("empty list: %v %v", as, err)
	}
	must(t, s.AddAdmin(ctx, memberIss, "b"))
	must(t, s.AddAdmin(ctx, memberIss, "a"))
	must(t, s.AddAdmin(ctx, "https://other.test", "a"))
	if err := s.AddAdmin(ctx, memberIss, "a"); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second add: %v", err)
	}
	for _, bad := range [][2]string{{"", "s"}, {"i", ""}, {"i", "s\n"}, {"i", "sé"}, {strings.Repeat("i", 256), "s"}} {
		if err := s.AddAdmin(ctx, bad[0], bad[1]); !errors.Is(err, ErrConflict) {
			t.Errorf("%q: %v", bad, err)
		}
		if err := s.RemoveAdmin(ctx, bad[0], bad[1]); !errors.Is(err, ErrNotFound) {
			t.Errorf("remove %q: %v", bad, err)
		}
	}
	as, err := s.ListAdmins(ctx)
	must(t, err)
	if len(as) != 3 || as[0].Issuer != memberIss || as[0].Subject != "a" || as[1].Subject != "b" || as[2].Issuer != "https://other.test" || as[0].AddedAt.IsZero() {
		t.Fatalf("list: %+v", as)
	}
	if is, err := s.IsAdmin(ctx, memberIss, "a"); err != nil || !is {
		t.Fatalf("an admin: %v %v", is, err)
	}
	if is, err := s.IsAdmin(ctx, "https://other.test", "b"); err != nil || is {
		t.Fatalf("another issuer's subject: %v %v", is, err)
	}
	tb, err := s.DashboardTable(ctx)
	must(t, err)
	if len(tb.Admins) != 3 || tb.Admins[1].Subject != "b" {
		t.Fatalf("table: %+v", tb.Admins)
	}
	must(t, s.RemoveAdmin(ctx, memberIss, "a"))
	if err := s.RemoveAdmin(ctx, memberIss, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a second removal: %v", err)
	}
	if is, err := s.IsAdmin(ctx, memberIss, "a"); err != nil || is {
		t.Fatalf("a removed admin: %v %v", is, err)
	}
	for i := len(as) - 1; i < dashfile.MaxAdmins; i++ {
		must(t, s.AddAdmin(ctx, memberIss, "n"+strconv.Itoa(i)))
	}
	if err := s.AddAdmin(ctx, memberIss, "one-more"); !errors.Is(err, ErrConflict) {
		t.Fatalf("admin %d: %v", dashfile.MaxAdmins+1, err)
	}
	if n := count(t, s, "select count(*) from dashboard_admin"); n != dashfile.MaxAdmins {
		t.Fatalf("%d rows", n)
	}
}
