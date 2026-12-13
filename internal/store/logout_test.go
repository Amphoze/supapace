package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
)

const memberIss = "https://issuer.test"

// logOutBid is the n-th browser id of a test: 22 base64url characters.
func logOutBid(n int) string { return fmt.Sprintf("b%021d", n) }

// logOutRows is the principal's rows: browser → not_before.
func logOutRows(t *testing.T, s *Store, sub string) map[string]time.Time {
	t.Helper()
	rows, err := s.pool.Query(context.Background(), "select browser, not_before from browser_logout where issuer = $1 and subject = $2", memberIss, sub)
	must(t, err)
	defer rows.Close()
	m := map[string]time.Time{}
	for rows.Next() {
		var b string
		var nb time.Time
		must(t, rows.Scan(&b, &nb))
		m[b] = nb
	}
	must(t, rows.Err())
	return m
}

func logOut(t *testing.T, s *Store, sub, browser string, nb time.Time) bool {
	t.Helper()
	folded, err := s.LogOut(context.Background(), memberIss, sub, browser, nb)
	must(t, err)
	return folded
}

// The migration adds the table and is the version this build migrates to.
func TestMigrate_BrowserLogOut(t *testing.T) {
	if migrations[8] != "migration_10.sql" {
		t.Fatalf("migration 10 is %s", migrations[8])
	}
	b, err := migrationFiles.ReadFile("migration_10.sql")
	must(t, err)
	const want = `-- Schema version 10: browser log-outs. A row refuses the dashboard sessions of (issuer, subject)
-- made in one browser ('' : every browser) before not_before. Rows older than the longest session go.
create table browser_logout (
  issuer text not null, subject text not null,
  browser text not null check (browser = '' or browser ~ '^[A-Za-z0-9_-]{22}$'),
  not_before timestamptz not null,
  primary key (issuer, subject, browser)
);
`
	if string(b) != want {
		t.Fatalf("migration_10.sql:\n%s", b)
	}
	s := newStore(t, testConfig())
	if v := schemaVer(t, s); v != schemaVersion {
		t.Fatalf("schema version %d", v)
	}
	for _, bad := range []string{"short", logOutBid(1) + "x", "+" + logOutBid(1)[1:]} {
		if _, err := s.pool.Exec(context.Background(), "insert into browser_logout values ('i', 's', $1, now())", bad); err == nil {
			t.Errorf("the table took browser %q", bad)
		}
	}
	sqlExec(t, s, "insert into browser_logout values ('i', 's', '', now()), ('i', 's', $1, now())", logOutBid(1))
}

// A log-out is recorded once per (principal, browser), keeping the later time;
// a non-member's records nothing and is ErrNotMember, which a member's call
// never is.
func TestLogOut_RecordsAndKeepsTheLater(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	t1 := time.Now().Truncate(time.Second)
	folded, err := s.LogOut(ctx, memberIss, "nobody", logOutBid(1), t1)
	if !errors.Is(err, ErrNotMember) || folded {
		t.Fatalf("a non-member: %v %v", folded, err)
	}
	if n := count(t, s, "select count(*) from browser_logout"); n != 0 {
		t.Fatalf("a non-member's log-out wrote %d rows", n)
	}
	memberAdd(t, s, r, "u", "owner")
	// A member with no prior row, and every later call: nil, never ErrNotMember.
	if folded, err := s.LogOut(ctx, memberIss, "u", logOutBid(1), t1); err != nil || folded {
		t.Fatalf("a member: %v %v", folded, err)
	}
	if got := logOutRows(t, s, "u"); len(got) != 1 || !got[logOutBid(1)].Equal(t1) {
		t.Fatalf("rows %v", got)
	}
	logOut(t, s, "u", logOutBid(1), t1.Add(-time.Minute))
	if got := logOutRows(t, s, "u"); len(got) != 1 || !got[logOutBid(1)].Equal(t1) {
		t.Fatalf("an earlier log-out moved it: %v", got)
	}
	logOut(t, s, "u", logOutBid(1), t1.Add(time.Minute))
	if got := logOutRows(t, s, "u"); len(got) != 1 || !got[logOutBid(1)].Equal(t1.Add(time.Minute)) {
		t.Fatalf("a later log-out left %v", got)
	}
	// Every browser: its own row, never a fold.
	if logOut(t, s, "u", "", t1) {
		t.Fatal(`the "" row folded`)
	}
	if got := logOutRows(t, s, "u"); len(got) != 2 || !got[""].Equal(t1) {
		t.Fatalf("rows %v", got)
	}
	// Removed from every project: nothing more is recorded.
	_, err = s.pool.Exec(ctx, "delete from member where subject = 'u'")
	must(t, err)
	if _, err := s.LogOut(ctx, memberIss, "u", logOutBid(2), t1); !errors.Is(err, ErrNotMember) {
		t.Fatalf("a removed member: %v", err)
	}
	if got := logOutRows(t, s, "u"); len(got) != 2 {
		t.Fatalf("rows %v", got)
	}
	// Bad input is the store's validation error.
	memberAdd(t, s, r, "u", "owner")
	for _, b := range []string{"x", logOutBid(1)[1:], "/" + logOutBid(1)[1:]} {
		if _, err := s.LogOut(ctx, memberIss, "u", b, t1); !errors.Is(err, ErrConflict) {
			t.Errorf("browser %q: %v", b, err)
		}
	}
	if _, err := s.LogOut(ctx, memberIss, "", logOutBid(1), t1); !errors.Is(err, ErrConflict) {
		t.Errorf("empty subject: %v", err)
	}
}

// The 9th distinct browser of a principal folds into its "" row and deletes
// the 8; the 8th does not; another principal is untouched.
func TestLogOut_FoldsPastEight(t *testing.T) {
	s := newStore(t, testConfig())
	r := newActive(t, s, 1)
	memberAdd(t, s, r, "u", "owner")
	memberAdd(t, s, r, "v", "owner")
	t1 := time.Now().Truncate(time.Second)
	logOut(t, s, "v", logOutBid(1), t1)
	for i := range MaxLogOutsPerPrincipal {
		if logOut(t, s, "u", logOutBid(i), t1.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("browser %d folded", i+1)
		}
	}
	if got := logOutRows(t, s, "u"); len(got) != MaxLogOutsPerPrincipal {
		t.Fatalf("%d rows", len(got))
	}
	// A repeat of one of the 8 is an update, not a fold.
	if logOut(t, s, "u", logOutBid(0), t1) {
		t.Fatal("a repeat folded")
	}
	if !logOut(t, s, "u", logOutBid(MaxLogOutsPerPrincipal), t1.Add(-time.Hour)) {
		t.Fatal("the 9th browser did not fold")
	}
	got := logOutRows(t, s, "u")
	// The "" row is at least as late as every row it replaced.
	if len(got) != 1 || !got[""].Equal(t1.Add(time.Duration(MaxLogOutsPerPrincipal-1)*time.Second)) {
		t.Fatalf("after the fold %v", got)
	}
	if v := logOutRows(t, s, "v"); len(v) != 1 || !v[logOutBid(1)].Equal(t1) {
		t.Fatalf("the other principal %v", v)
	}
	// Then 8 browser rows again, beside the "" row.
	for i := range MaxLogOutsPerPrincipal {
		if logOut(t, s, "u", logOutBid(20+i), t1) {
			t.Fatalf("browser %d after the fold folded", i+1)
		}
	}
	if got := logOutRows(t, s, "u"); len(got) != MaxLogOutsPerPrincipal+1 {
		t.Fatalf("%d rows", len(got))
	}
}

// At the node's cap a principal with a "" row folds, one without is
// ErrConflict; one under the cap is recorded. Aged rows are pruned first.
func TestLogOut_NodeCapAndPrune(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	for _, sub := range []string{"u", "v", "w"} {
		memberAdd(t, s, r, sub, "owner")
	}
	sqlExec(t, s, `insert into browser_logout values ('old', 's', '', now() - interval '28861 seconds'),
		('young', 's', '', now() - interval '28800 seconds')`)
	logOut(t, s, "u", logOutBid(1), time.Now())
	if n := count(t, s, "select count(*) from browser_logout where issuer = 'old'"); n != 0 {
		t.Fatal("a row older than the longest session and a minute stayed")
	}
	if n := count(t, s, "select count(*) from browser_logout where issuer = 'young'"); n != 1 {
		t.Fatal("a younger row was removed")
	}
	tbl, err := s.DashboardTable(ctx)
	must(t, err)
	if len(tbl.LoggedOut) != 2 || tbl.LoggedOut[0].Subject != "u" || tbl.LoggedOut[0].Browser != logOutBid(1) || tbl.LoggedOut[1].Issuer != "young" {
		t.Fatalf("table %+v", tbl.LoggedOut)
	}
	sqlExec(t, s, "update browser_logout set not_before = now() - interval '28861 seconds' where issuer = 'young'")
	if tbl, _ := s.DashboardTable(ctx); len(tbl.LoggedOut) != 1 {
		t.Fatalf("an aged row was listed: %+v", tbl.LoggedOut)
	}
	sqlExec(t, s, "delete from browser_logout")
	logOut(t, s, "v", "", time.Now())
	sqlExec(t, s, "insert into browser_logout select 'i', 's' || g, '', now() from generate_series(1, $1) g", dashfile.MaxLogOuts-2)
	logOut(t, s, "u", logOutBid(1), time.Now()) // one under the cap
	if n := count(t, s, "select count(*) from browser_logout"); n != dashfile.MaxLogOuts {
		t.Fatalf("%d rows", n)
	}
	if _, err := s.LogOut(ctx, memberIss, "w", logOutBid(1), time.Now()); !errors.Is(err, ErrConflict) || errors.Is(err, ErrNotMember) {
		t.Fatalf("full, no \"\" row: %v", err)
	}
	if _, err := s.LogOut(ctx, memberIss, "w", "", time.Now()); !errors.Is(err, ErrConflict) {
		t.Fatalf("full, a new \"\" row: %v", err)
	}
	logOut(t, s, "u", logOutBid(1), time.Now()) // an existing row: an update
	if !logOut(t, s, "v", logOutBid(2), time.Now()) {
		t.Fatal(`full, with a "" row: not folded`)
	}
	if n := count(t, s, "select count(*) from browser_logout"); n != dashfile.MaxLogOuts {
		t.Fatalf("%d rows", n)
	}
	// Two log-outs at the last place: one is taken.
	sqlExec(t, s, "delete from browser_logout where subject = 's1'")
	errs := race(2, func(i int) error {
		_, err := s.LogOut(ctx, memberIss, []string{"w", "u"}[i], logOutBid(9), time.Now())
		return err
	})
	if (errs[0] == nil) == (errs[1] == nil) || !errors.Is(errors.Join(errs...), ErrConflict) {
		t.Fatalf("race: %v", errs)
	}
	// Full, no "" row, but MaxLogOutsPerPrincipal browser rows: the next
	// browser folds them, freeing places, and is not refused.
	sqlExec(t, s, "delete from browser_logout")
	for i := range MaxLogOutsPerPrincipal {
		logOut(t, s, "w", logOutBid(30+i), time.Now())
	}
	sqlExec(t, s, "insert into browser_logout select 'i', 's' || g, '', now() from generate_series(1, $1) g", dashfile.MaxLogOuts-MaxLogOutsPerPrincipal)
	if folded, err := s.LogOut(ctx, memberIss, "w", logOutBid(40), time.Now()); err != nil || !folded {
		t.Fatalf("full, 8 browser rows, a 9th: %v %v", folded, err)
	}
	if got := logOutRows(t, s, "w"); len(got) != 1 || got[""].IsZero() {
		t.Fatalf("after the fold on a full node %v", got)
	}
	if n := count(t, s, "select count(*) from browser_logout"); n != dashfile.MaxLogOuts-MaxLogOutsPerPrincipal+1 {
		t.Fatalf("%d rows after the fold", n)
	}
}

// A log-out's time is at most the longest session and a minute ahead: a row
// further ahead would hold a place, never pruned, for ever.
func TestLogOut_NotFarAhead(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	memberAdd(t, s, newActive(t, s, 1), "u", "owner")
	far := time.Now().Add((logOutKeep + 60) * time.Second)
	if _, err := s.LogOut(ctx, memberIss, "u", logOutBid(1), far); !errors.Is(err, ErrConflict) {
		t.Fatalf("far ahead: %v", err)
	}
	if got := logOutRows(t, s, "u"); len(got) != 0 {
		t.Fatalf("far ahead wrote %v", got)
	}
	near := time.Now().Add((logOutKeep - 5) * time.Second).Truncate(time.Second)
	logOut(t, s, "u", logOutBid(1), near)
	if got := logOutRows(t, s, "u"); len(got) != 1 || !got[logOutBid(1)].Equal(near) {
		t.Fatalf("control, within the bound: %v", got)
	}
}

// A dashboard admin's log-out is recorded though the admin is a member of no
// project; once no admin either, nothing more is.
func TestLogOut_AdminWithoutMembership(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	t1 := time.Now().Truncate(time.Second)
	must(t, s.AddAdmin(ctx, memberIss, "adm"))
	if folded, err := s.LogOut(ctx, memberIss, "adm", logOutBid(1), t1); err != nil || folded {
		t.Fatalf("an admin who is no member: %v %v", folded, err)
	}
	if got := logOutRows(t, s, "adm"); len(got) != 1 || !got[logOutBid(1)].Equal(t1) {
		t.Fatalf("rows %v", got)
	}
	// Another issuer's principal of the same subject is no admin.
	if _, err := s.LogOut(ctx, "https://other.test", "adm", logOutBid(1), t1); !errors.Is(err, ErrNotMember) {
		t.Fatalf("the subject under another issuer: %v", err)
	}
	must(t, s.RemoveAdmin(ctx, memberIss, "adm"))
	if _, err := s.LogOut(ctx, memberIss, "adm", logOutBid(2), t1); !errors.Is(err, ErrNotMember) {
		t.Fatalf("a removed admin: %v", err)
	}
	if got := logOutRows(t, s, "adm"); len(got) != 1 {
		t.Fatalf("rows %v", got)
	}
}
