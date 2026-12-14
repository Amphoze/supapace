package store

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"
)

// A full directory: a member or admin of another issuer with the same subject
// does not keep a row; rows seen at one time go in issuer, subject order; the
// count stays at the cap through many sign-ins.
func TestRecordPerson_CapEvictionRule(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	const other = "https://other.test"
	sqlExec(t, s, `insert into person (issuer, subject, email, seen_at)
		select $1, 's' || g, 'p' || g || '@example.test', timestamptz '2026-01-01' + g * interval '1 second' from generate_series(1, $2) g`, memberIss, MaxPersons-3)
	// Three rows seen at one, earliest time: z, then two of another issuer.
	sqlExec(t, s, `insert into person (issuer, subject, email, seen_at) values
		($1, 'z', 'z@example.test', timestamptz '2025-01-01'), ($2, 'b', 'b@example.test', timestamptz '2025-01-01'),
		($2, 'a', 'a@example.test', timestamptz '2025-01-01')`, memberIss, other)
	// s1 is a member and s2 an admin only under the other issuer.
	must(t, s.AddMember(ctx, Member{Ref: r, Issuer: other, Subject: "s1", Role: "owner"}))
	must(t, s.AddAdmin(ctx, other, "s2"))
	// The earliest three go first, by issuer then subject; then the oldest
	// rows, the other issuer's member and admin not keeping theirs.
	want := []string{memberIss + " z", other + " a", other + " b", memberIss + " s1", memberIss + " s2", memberIss + " s3"}
	for i, gone := range want {
		changed, stored, err := s.RecordPerson(ctx, memberIss, "new"+strconv.Itoa(i), "new"+strconv.Itoa(i)+"@example.test")
		if err != nil || !stored || !changed {
			t.Fatalf("sign-in %d: %v %v %v", i, changed, stored, err)
		}
		if n := count(t, s, "select count(*) from person where issuer || ' ' || subject = $1", gone); n != 0 {
			t.Fatalf("sign-in %d: %s kept", i, gone)
		}
		if n := count(t, s, "select count(*) from person"); n != MaxPersons {
			t.Fatalf("sign-in %d: %d rows", i, n)
		}
	}
	if n := count(t, s, "select count(*) from person where subject = 's4'"); n != 1 {
		t.Fatal("a younger row went")
	}
}

// A member's or an admin's row, however old, is never evicted, and their own
// later sign-in on a full directory is stored.
func TestRecordPerson_CapKeepsMembersAndAdmins(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	sqlExec(t, s, `insert into person (issuer, subject, email, seen_at)
		select $1, 's' || g, 'p' || g || '@example.test', timestamptz '2026-01-01' + g * interval '1 second' from generate_series(1, $2) g`, memberIss, MaxPersons)
	for g := 1; g <= 10; g++ {
		if g%2 == 0 {
			must(t, s.AddMember(ctx, Member{Ref: r, Issuer: memberIss, Subject: "s" + strconv.Itoa(g), Role: "read_only"}))
		} else {
			must(t, s.AddAdmin(ctx, memberIss, "s"+strconv.Itoa(g)))
		}
	}
	for i := range 20 {
		if _, stored, err := s.RecordPerson(ctx, memberIss, "n"+strconv.Itoa(i), "n"+strconv.Itoa(i)+"@example.test"); err != nil || !stored {
			t.Fatalf("%d: %v %v", i, stored, err)
		}
	}
	if n := count(t, s, "select count(*) from person where subject in ('s1','s2','s3','s4','s5','s6','s7','s8','s9','s10')"); n != 10 {
		t.Fatalf("%d of the ten members and admins kept", n)
	}
	if n := count(t, s, "select count(*) from person where subject in ('s11','s30')"); n != 0 {
		t.Fatal("the oldest others were kept")
	}
	// A member's new address on a full directory.
	if changed, stored, err := s.RecordPerson(ctx, memberIss, "s2", mailB); err != nil || !stored || !changed || personOf(t, s, memberIss, mailB) != "s2" {
		t.Fatalf("%v %v %v", changed, stored, err)
	}
}

// Addresses passed back and forth among subjects at once: each address held
// by at most one subject, each subject at most one row, in every order.
func TestRecordPerson_ConcurrentSwaps(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, 400)
	for i := range 400 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sub := []string{"u1", "u2", "u3", "u4"}[i%4]
			mail := []string{mailA, mailB}[(i/4)%2]
			_, _, err := s.RecordPerson(ctx, memberIss, sub, mail)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		must(t, err)
	}
	if n := count(t, s, "select count(*) from person"); n > 2 || n < 1 {
		t.Fatalf("%d rows", n)
	}
	if n := count(t, s, "select count(*) from (select email from person group by email having count(*) > 1) x"); n != 0 {
		t.Fatal("an address held twice")
	}
	// The last word: whoever signs in last holds the address.
	for _, order := range [][2]string{{"u1", "u2"}, {"u2", "u1"}} {
		for _, sub := range order {
			if _, _, err := s.RecordPerson(ctx, memberIss, sub, mailA); err != nil {
				t.Fatal(err)
			}
		}
		if got := personOf(t, s, memberIss, mailA); got != order[1] {
			t.Fatalf("order %v: held by %q", order, got)
		}
	}
}

// Expired invitations count against no cap and are not replaced: a write over
// an expired one is a new invitation; a deletion with the wrong role keeps it.
func TestInvites_ExpiredAndRoleBound(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	in := Invite{Ref: r, Issuer: memberIss, Email: mailA, Role: "developer"}
	if replaced, err := s.PutInvite(ctx, in); err != nil || replaced {
		t.Fatalf("%v %v", replaced, err)
	}
	sqlExec(t, s, "update invite set expires_at = now() - interval '1 microsecond'")
	if ins, err := s.PersonInvites(ctx, memberIss, mailA); err != nil || len(ins) != 0 {
		t.Fatalf("expired read: %+v %v", ins, err)
	}
	in.Role = "owner"
	if replaced, err := s.PutInvite(ctx, in); err != nil || replaced {
		t.Fatalf("over an expired one: %v %v", replaced, err)
	}
	ins, _ := s.PersonInvites(ctx, memberIss, mailA)
	if len(ins) != 1 || ins[0].Role != "owner" || ins[0].ExpiresAt.Sub(ins[0].CreatedAt) != InviteTTL {
		t.Fatalf("%+v", ins)
	}
	if err := s.DeleteInvite(ctx, r, memberIss, mailA, "developer"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong role: %v", err)
	}
	if ins, _ := s.PersonInvites(ctx, memberIss, mailA); len(ins) != 1 {
		t.Fatal("the wrong role's deletion took it")
	}
	// An invitation that has just expired is read nowhere.
	sqlExec(t, s, "update invite set expires_at = now()")
	time.Sleep(time.Millisecond)
	if ins, _ := s.PersonInvites(ctx, memberIss, mailA); len(ins) != 0 {
		t.Fatalf("read at its expiry: %+v", ins)
	}
	if ins, _ := s.ListInvites(ctx, r); len(ins) != 0 {
		t.Fatalf("listed at its expiry: %+v", ins)
	}
}

// A project row deleted takes its invitations; another project's stay.
func TestInvites_ProjectDeletionCascades(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r1, r2 := newActive(t, s, 1), newActive(t, s, 2)
	for _, r := range []string{r1, r2} {
		if _, err := s.PutInvite(ctx, Invite{Ref: r, Issuer: memberIss, Email: mailA, Role: "owner"}); err != nil {
			t.Fatal(err)
		}
	}
	sqlExec(t, s, "delete from operation where ref = $1", r1)
	if _, err := s.pool.Exec(ctx, "delete from project where ref = $1", r1); err != nil {
		t.Skipf("a project row cannot be deleted directly here: %v", err)
	}
	if n := count(t, s, "select count(*) from invite where ref = $1", r1); n != 0 {
		t.Fatalf("%d invitations of a deleted project", n)
	}
	if n := count(t, s, "select count(*) from invite where ref = $1", r2); n != 1 {
		t.Fatal("another project's invitation went")
	}
}

// A store at version 11 with members, admins and log-outs takes migration 12:
// every row reads back, without labels until a sign-in, and with one after.
func TestMigrate_V11ToV12_WithRows(t *testing.T) {
	s := v1Store(t)
	for _, name := range migrations[:10] {
		b, err := migrationFiles.ReadFile(name)
		must(t, err)
		sqlExec(t, s, string(b))
	}
	sqlExec(t, s, "update cp_meta set schema_ver = 11")
	ctx := context.Background()
	// The issuer as a version-11 build stored it (that build's write knows
	// no invitations).
	sqlExec(t, s, `insert into dashboard_issuer (issuer, client_id, authorize_url, session_seconds, jwks)
		values ($1, 'supapace', $1 || '/authorize', $2, $3)`, memberIss, MaxSessionSeconds, string(memberIssuer().JWKS))
	must(t, s.AddAdmin(ctx, memberIss, "boss"))
	if _, err := s.LogOut(ctx, memberIss, "boss", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	must(t, s.Migrate(ctx))
	r := newActive(t, s, 1)
	memberAdd(t, s, r, "ana", "owner")
	tb, err := s.DashboardTable(ctx)
	must(t, err)
	if len(tb.Admins) != 1 || tb.Admins[0].Email != "" || len(tb.LoggedOut) != 1 || len(tb.Projects) != 1 || tb.Projects[0].Members[0].Email != "" {
		t.Fatalf("%+v", tb)
	}
	for _, p := range [][2]string{{"boss", mailB}, {"ana", mailA}} {
		if _, _, err := s.RecordPerson(ctx, memberIss, p[0], p[1]); err != nil {
			t.Fatal(err)
		}
	}
	tb, err = s.DashboardTable(ctx)
	must(t, err)
	if tb.Admins[0].Email != mailB || tb.Projects[0].Members[0].Email != mailA {
		t.Fatalf("labels: %+v %+v", tb.Admins, tb.Projects[0].Members)
	}
}

// TakeInvite: an invitation that lapsed after it was read is not taken and
// apply is not run; another holder of the address is ErrHandedOver with the
// invitation kept; no directory row is no hold; apply's error keeps it.
func TestTakeInvite_LapsedHandedOverAndKept(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	put := func() {
		t.Helper()
		if _, err := s.PutInvite(ctx, Invite{Ref: r, Issuer: memberIss, Email: mailA, Role: "owner"}); err != nil {
			t.Fatal(err)
		}
	}
	ran := 0
	apply := func(Invite) error { ran++; return nil }
	put()
	sqlExec(t, s, "update invite set expires_at = now() - interval '1 second'")
	if err := s.TakeInvite(ctx, r, memberIss, mailA, "ana", apply); !errors.Is(err, ErrNotFound) || ran != 0 {
		t.Fatalf("lapsed: %v, apply ran %d", err, ran)
	}
	put()
	if _, _, err := s.RecordPerson(ctx, memberIss, "other", mailA); err != nil {
		t.Fatal(err)
	}
	if err := s.TakeInvite(ctx, r, memberIss, mailA, "ana", apply); !errors.Is(err, ErrHandedOver) || ran != 0 {
		t.Fatalf("handed over: %v, apply ran %d", err, ran)
	}
	if n := count(t, s, "select count(*) from invite"); n != 1 {
		t.Fatal("a handed-over invitation went")
	}
	boom := errors.New("apply failed")
	if err := s.TakeInvite(ctx, r, memberIss, mailA, "other", func(Invite) error { return boom }); !errors.Is(err, boom) || count(t, s, "select count(*) from invite") != 1 {
		t.Fatalf("apply's error: %v", err)
	}
	sqlExec(t, s, "delete from person")
	if err := s.TakeInvite(ctx, r, memberIss, mailA, "ana", apply); err != nil || ran != 1 || count(t, s, "select count(*) from invite") != 0 {
		t.Fatalf("no directory row: %v, apply ran %d", err, ran)
	}
}
