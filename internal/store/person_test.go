package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
)

const (
	mailA = "ana@example.test"
	mailB = "ben@example.test"
)

// The migration adds the two tables and is the version this build migrates
// to; the tables refuse what the store never writes.
func TestMigrate_PersonAndInvite(t *testing.T) {
	if schemaVersion != 12 || migrations[len(migrations)-1] != "migration_12.sql" {
		t.Fatalf("schemaVersion %d, newest %s", schemaVersion, migrations[len(migrations)-1])
	}
	s := newStore(t, testConfig())
	if v := schemaVer(t, s); v != 12 {
		t.Fatalf("schema version %d", v)
	}
	r := newActive(t, s, 1)
	ctx := context.Background()
	for _, bad := range [][3]string{{"", "s", mailA}, {"i", "", mailA}, {"i", "s", "Ana@example.test"}, {"i", "s", "a@"[:1]}, {"i", "s", strings.Repeat("a", 250) + "@x.test"}} {
		if _, err := s.pool.Exec(ctx, "insert into person (issuer, subject, email) values ($1, $2, $3)", bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("person took %q", bad)
		}
	}
	sqlExec(t, s, "insert into person (issuer, subject, email) values ('i', 's', $1)", mailA)
	if _, err := s.pool.Exec(ctx, "insert into person (issuer, subject, email) values ('i', 't', $1)", mailA); err == nil {
		t.Error("two subjects of one issuer took one address")
	}
	for _, bad := range []string{
		"insert into invite values ($1, 'i', 'a@b.test', 'admin', null, null, now(), now())",
		"insert into invite values ($1, 'i', 'A@b.test', 'owner', null, null, now(), now())",
		"insert into invite values ($1, 'i', 'a@b.test', 'owner', 'i', null, now(), now())",
		"insert into invite values ('nosuchproject0000000', 'i', 'a@b.test', 'owner', null, null, now(), now())",
	} {
		if _, err := s.pool.Exec(ctx, bad, r); err == nil {
			t.Errorf("invite took: %s", bad)
		}
	}
	// A project's deletion takes its invitations with it.
	if n := count(t, s, `select count(*) from pg_constraint where conrelid = 'invite'::regclass and contype = 'f' and confdeltype = 'c'`); n != 1 {
		t.Fatalf("invite's reference to project cascades: %d", n)
	}
}

// A database at version 11, as released, takes migration 12 and keeps its
// rows: an admin and a member read back without a label.
func TestMigrate_V11ToV12(t *testing.T) {
	s := v1Store(t)
	for _, name := range migrations[:10] {
		b, err := migrationFiles.ReadFile(name)
		must(t, err)
		sqlExec(t, s, string(b))
	}
	sqlExec(t, s, "update cp_meta set schema_ver = 11")
	if count(t, s, "select count(*) from information_schema.tables where table_name in ('person', 'invite')") != 0 {
		t.Fatal("version 11 already has the tables")
	}
	ctx := context.Background()
	must(t, s.AddAdmin(ctx, memberIss, "boss"))
	must(t, s.Migrate(ctx))
	if v := schemaVer(t, s); v != schemaVersion {
		t.Fatalf("version %d", v)
	}
	as, err := s.ListAdmins(ctx)
	must(t, err)
	if len(as) != 1 || as[0].Subject != "boss" || as[0].Email != "" {
		t.Fatalf("admins %+v", as)
	}
	r := newActive(t, s, 1)
	if _, err := s.PutInvite(ctx, Invite{Ref: r, Issuer: memberIss, Email: mailA, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
}

func personOf(t *testing.T, s *Store, iss, email string) string {
	t.Helper()
	sub, err := s.PersonByEmail(context.Background(), iss, email)
	if errors.Is(err, ErrNotFound) {
		return ""
	}
	must(t, err)
	return sub
}

// A sign-in is recorded; the same again changes nothing but the time; a new
// address replaces the old; an address taken by another subject of the issuer
// moves to it (the older row goes); another issuer's rows are apart.
func TestRecordPerson(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	rec := func(iss, sub, email string, wantChanged bool) {
		t.Helper()
		changed, stored, err := s.RecordPerson(ctx, iss, sub, email)
		if err != nil || !stored || changed != wantChanged {
			t.Fatalf("%s %s %s: changed %v stored %v %v", iss, sub, email, changed, stored, err)
		}
	}
	rec(memberIss, "u1", mailA, true)
	var seen1 time.Time
	must(t, s.pool.QueryRow(ctx, "select seen_at from person where subject = 'u1'").Scan(&seen1))
	time.Sleep(10 * time.Millisecond)
	rec(memberIss, "u1", mailA, false)
	var seen2 time.Time
	must(t, s.pool.QueryRow(ctx, "select seen_at from person where subject = 'u1'").Scan(&seen2))
	if !seen2.After(seen1) {
		t.Fatalf("seen_at %v then %v", seen1, seen2)
	}
	rec(memberIss, "u1", mailB, true)
	if personOf(t, s, memberIss, mailA) != "" || personOf(t, s, memberIss, mailB) != "u1" {
		t.Fatal("the new address did not replace the old")
	}
	// The hand-over: u2 signs in with u1's address.
	rec(memberIss, "u2", mailB, true)
	if personOf(t, s, memberIss, mailB) != "u2" || count(t, s, "select count(*) from person where subject = 'u1'") != 0 {
		t.Fatal("the address did not move to the newer sign-in")
	}
	// u1 back with it: it moves again.
	rec(memberIss, "u1", mailB, true)
	if personOf(t, s, memberIss, mailB) != "u1" || count(t, s, "select count(*) from person") != 1 {
		t.Fatal("the address did not move back")
	}
	// Another issuer: its own row, the first untouched.
	rec("https://other.test", "u2", mailB, true)
	if personOf(t, s, memberIss, mailB) != "u1" || personOf(t, s, "https://other.test", mailB) != "u2" {
		t.Fatal("issuers mixed")
	}
	for _, bad := range [][3]string{{"", "s", mailA}, {"i", "", mailA}, {"i", "s\n", mailA}, {"i", "s", "Ana@example.test"},
		{"i", "s", "ana"}, {"i", "s", "a@b@c"}, {"i", "s", "@b"}, {"i", "s", "a b@c.test"}, {"i", "s", ""}} {
		if _, _, err := s.RecordPerson(ctx, bad[0], bad[1], bad[2]); !errors.Is(err, ErrConflict) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if n := count(t, s, "select count(*) from person"); n != 2 {
		t.Fatalf("%d rows", n)
	}
}

// Two sign-ins at once with one address end with one row holding it.
func TestRecordPerson_ConcurrentHandOver(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	errs := make(chan error, 20)
	for i := range 20 {
		go func() {
			_, _, err := s.RecordPerson(ctx, memberIss, "u"+string(rune('a'+i)), mailA)
			errs <- err
		}()
	}
	for range 20 {
		must(t, <-errs)
	}
	if n := count(t, s, "select count(*) from person"); n != 1 {
		t.Fatalf("%d rows hold the address", n)
	}
}

// A full directory makes room by deleting its oldest-seen row of a principal
// that is neither a member nor an admin; full of those, a new sign-in is not
// stored and nothing else changes.
func TestRecordPerson_Cap(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	sqlExec(t, s, `insert into person (issuer, subject, email, seen_at)
		select $1, 's' || g, 'p' || g || '@example.test', now() - (100000 - g) * interval '1 second' from generate_series(1, $2) g`, memberIss, MaxPersons)
	// The two oldest are a member and an admin: they stay.
	must(t, s.AddMember(ctx, Member{Ref: r, Issuer: memberIss, Subject: "s1", Role: "owner"}))
	must(t, s.AddAdmin(ctx, memberIss, "s2"))
	changed, stored, err := s.RecordPerson(ctx, memberIss, "new", mailA)
	if err != nil || !stored || !changed {
		t.Fatalf("%v %v %v", changed, stored, err)
	}
	for sub, want := range map[string]int{"s1": 1, "s2": 1, "s3": 0, "s4": 1, "new": 1} {
		if n := count(t, s, "select count(*) from person where subject = $1", sub); n != want {
			t.Errorf("%s: %d rows, want %d", sub, n, want)
		}
	}
	if n := count(t, s, "select count(*) from person"); n != MaxPersons {
		t.Fatalf("%d rows", n)
	}
	// A known person's new address takes no room.
	if _, stored, err := s.RecordPerson(ctx, memberIss, "s4", mailB); err != nil || !stored {
		t.Fatalf("%v %v", stored, err)
	}
	if n := count(t, s, "select count(*) from person where subject = 's5'"); n != 1 {
		t.Fatal("a known person's change evicted a row")
	}
	// Every row an admin's: nothing is stored, nothing deleted.
	sqlExec(t, s, "insert into dashboard_admin (issuer, subject) select issuer, subject from person on conflict do nothing")
	changed, stored, err = s.RecordPerson(ctx, memberIss, "late", "late@example.test")
	if err != nil || stored || changed {
		t.Fatalf("full of admins: %v %v %v", changed, stored, err)
	}
	if n := count(t, s, "select count(*) from person"); n != MaxPersons || personOf(t, s, memberIss, "late@example.test") != "" {
		t.Fatalf("%d rows", n)
	}
	// A hand-over frees the holder's row, which makes the room.
	changed, stored, err = s.RecordPerson(ctx, memberIss, "late", mailA)
	if err != nil || !stored || !changed || personOf(t, s, memberIss, mailA) != "late" || count(t, s, "select count(*) from person") != MaxPersons {
		t.Fatalf("hand-over on a full directory: %v %v %v", changed, stored, err)
	}
}

// An invitation is written, replaced (role, author, a new expiry), listed
// per project and per person, and deleted with or without its role.
func TestInvites(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r1, r2 := newActive(t, s, 1), newActive(t, s, 2)
	put := func(in Invite, wantReplaced bool) {
		t.Helper()
		if rep, err := s.PutInvite(ctx, in); err != nil || rep != wantReplaced {
			t.Fatalf("%+v: %v %v", in, rep, err)
		}
	}
	put(Invite{Ref: r2, Issuer: memberIss, Email: mailA, Role: "developer", ByIssuer: memberIss, BySubject: "boss"}, false)
	time.Sleep(10 * time.Millisecond)
	put(Invite{Ref: r1, Issuer: memberIss, Email: mailA, Role: "read_only"}, false)
	put(Invite{Ref: r1, Issuer: memberIss, Email: mailB, Role: "owner"}, false)
	ins, err := s.PersonInvites(ctx, memberIss, mailA)
	must(t, err)
	if len(ins) != 2 || ins[0].Ref != r2 || ins[1].Ref != r1 || ins[0].ByIssuer != memberIss || ins[0].BySubject != "boss" || ins[1].ByIssuer != "" ||
		ins[0].ExpiresAt.Sub(ins[0].CreatedAt) != InviteTTL {
		t.Fatalf("person's invitations, oldest first: %+v", ins)
	}
	first := ins[1]
	time.Sleep(10 * time.Millisecond)
	put(Invite{Ref: r1, Issuer: memberIss, Email: mailA, Role: "owner", ByIssuer: memberIss, BySubject: "boss"}, true)
	ls, err := s.ListInvites(ctx, r1)
	must(t, err)
	if len(ls) != 2 || ls[0].Email != mailA || ls[0].Role != "owner" || ls[0].BySubject != "boss" || !ls[0].ExpiresAt.After(first.ExpiresAt) || ls[1].Email != mailB {
		t.Fatalf("project's invitations: %+v", ls)
	}
	if _, err := s.ListInvites(ctx, "nosuchproject0000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no project: %v", err)
	}
	if _, err := s.PutInvite(ctx, Invite{Ref: "nosuchproject0000000", Issuer: memberIss, Email: mailA, Role: "owner"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no project: %v", err)
	}
	for _, bad := range []Invite{
		{Ref: r1, Issuer: memberIss, Email: "Ana@example.test", Role: "owner"},
		{Ref: r1, Issuer: memberIss, Email: "ana", Role: "owner"},
		{Ref: r1, Issuer: "", Email: mailA, Role: "owner"},
		{Ref: r1, Issuer: memberIss, Email: mailA, Role: "admin"},
		{Ref: r1, Issuer: memberIss, Email: mailA, Role: ""},
		{Ref: r1, Issuer: memberIss, Email: mailA, Role: "owner", ByIssuer: memberIss},
		{Ref: r1, Issuer: memberIss, Email: mailA, Role: "owner", BySubject: "boss"},
	} {
		if _, err := s.PutInvite(ctx, bad); !errors.Is(err, ErrConflict) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if err := s.DeleteInvite(ctx, r1, memberIss, mailA, "developer"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another role: %v", err)
	}
	must(t, s.DeleteInvite(ctx, r1, memberIss, mailA, "owner"))
	must(t, s.DeleteInvite(ctx, r1, memberIss, mailB, ""))
	if err := s.DeleteInvite(ctx, r1, memberIss, mailB, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("again: %v", err)
	}
	if err := s.DeleteInvite(ctx, r2, "https://other.test", mailA, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another issuer: %v", err)
	}
	if n := count(t, s, "select count(*) from invite"); n != 1 {
		t.Fatalf("%d rows", n)
	}
}

// An expired invitation is read nowhere and goes at the next write of the
// table; a deletion of one is ErrNotFound.
func TestInvites_Expiry(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	for _, m := range []string{mailA, mailB} {
		if _, err := s.PutInvite(ctx, Invite{Ref: r, Issuer: memberIss, Email: m, Role: "owner"}); err != nil {
			t.Fatal(err)
		}
	}
	sqlExec(t, s, "update invite set expires_at = now() - interval '1 second' where email = $1", mailA)
	if ins, err := s.PersonInvites(ctx, memberIss, mailA); err != nil || len(ins) != 0 {
		t.Fatalf("person: %+v %v", ins, err)
	}
	if ls, err := s.ListInvites(ctx, r); err != nil || len(ls) != 1 || ls[0].Email != mailB {
		t.Fatalf("project: %+v %v", ls, err)
	}
	tbl, err := s.DashboardTable(ctx)
	must(t, err)
	if len(tbl.Projects) != 1 || len(tbl.Projects[0].Invites) != 1 || tbl.Projects[0].Invites[0].Email != mailB {
		t.Fatalf("table: %+v", tbl.Projects)
	}
	if n := count(t, s, "select count(*) from invite"); n != 2 {
		t.Fatal("an expired row went before a write")
	}
	if err := s.DeleteInvite(ctx, r, memberIss, mailA, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an expired one: %v", err)
	}
	if n := count(t, s, "select count(*) from invite"); n != 1 {
		t.Fatal("the expired row stayed after a write")
	}
	// A write of another kind deletes it too.
	sqlExec(t, s, "update invite set expires_at = now() - interval '1 second'")
	if _, err := s.PutInvite(ctx, Invite{Ref: r, Issuer: memberIss, Email: mailA, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, "select count(*) from invite where email = $1", mailB); n != 0 {
		t.Fatal("the expired row stayed after a put")
	}
}

// At most MaxInvites a project and MaxInviteRows a node, expired ones not
// counted; a replacement is never refused.
func TestInvites_Caps(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r1, r2 := newActive(t, s, 1), newActive(t, s, 2)
	sqlExec(t, s, `insert into invite (ref, issuer, email, role, expires_at)
		select $1, $2, 'p' || g || '@example.test', 'owner', now() + interval '1 day' from generate_series(1, $3) g`, r1, memberIss, dashfile.MaxInvites)
	if _, err := s.PutInvite(ctx, Invite{Ref: r1, Issuer: memberIss, Email: mailA, Role: "owner"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("one over the project's cap: %v", err)
	}
	if rep, err := s.PutInvite(ctx, Invite{Ref: r1, Issuer: memberIss, Email: "p1@example.test", Role: "developer"}); err != nil || !rep {
		t.Fatalf("a replacement at the cap: %v %v", rep, err)
	}
	if _, err := s.PutInvite(ctx, Invite{Ref: r2, Issuer: memberIss, Email: mailA, Role: "owner"}); err != nil {
		t.Fatalf("another project: %v", err)
	}
	sqlExec(t, s, "update invite set expires_at = now() - interval '1 second' where email = 'p2@example.test'")
	if _, err := s.PutInvite(ctx, Invite{Ref: r1, Issuer: memberIss, Email: mailA, Role: "owner"}); err != nil {
		t.Fatalf("an expired one does not count: %v", err)
	}
	// The node's cap.
	sqlExec(t, s, "delete from invite")
	sqlExec(t, s, `insert into invite (ref, issuer, email, role, expires_at)
		select $1, $2, 'p' || g || '@example.test', 'owner', now() + interval '1 day' from generate_series(1, $3) g`, r1, memberIss, dashfile.MaxInviteRows)
	if _, err := s.PutInvite(ctx, Invite{Ref: r2, Issuer: memberIss, Email: mailA, Role: "owner"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("one over the node's cap: %v", err)
	}
	if n := count(t, s, "select count(*) from invite"); n != dashfile.MaxInviteRows {
		t.Fatalf("%d rows", n)
	}
}

// The dashboard table carries the directory's labels of members and admins,
// and each live project's unexpired invitations; a project that is not live
// carries none.
func TestDashboardTable_EmailsAndInvites(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r1, r2 := newActive(t, s, 1), newActive(t, s, 2)
	must(t, s.AddMember(ctx, Member{Ref: r1, Issuer: memberIss, Subject: "u1", Role: "owner"}))
	must(t, s.AddMember(ctx, Member{Ref: r1, Issuer: memberIss, Subject: "u2", Role: "developer"}))
	must(t, s.AddAdmin(ctx, memberIss, "u1"))
	must(t, s.AddAdmin(ctx, memberIss, "u3"))
	if _, _, err := s.RecordPerson(ctx, memberIss, "u1", mailA); err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{r1, r2} {
		if _, err := s.PutInvite(ctx, Invite{Ref: r, Issuer: memberIss, Email: mailB, Role: "read_only"}); err != nil {
			t.Fatal(err)
		}
	}
	sqlExec(t, s, "update project set state = 'deleting' where ref = $1", r2)
	tbl, err := s.DashboardTable(ctx)
	must(t, err)
	if len(tbl.Projects) != 1 || tbl.Projects[0].Ref != r1 {
		t.Fatalf("projects %+v", tbl.Projects)
	}
	p := tbl.Projects[0]
	if len(p.Members) != 2 || p.Members[0].Email != mailA || p.Members[1].Email != "" {
		t.Fatalf("members %+v", p.Members)
	}
	if len(p.Invites) != 1 || p.Invites[0].Email != mailB || p.Invites[0].Role != "read_only" {
		t.Fatalf("invites %+v", p.Invites)
	}
	if len(tbl.Admins) != 2 || tbl.Admins[0].Email != mailA || tbl.Admins[1].Email != "" {
		t.Fatalf("admins %+v", tbl.Admins)
	}
	ms, err := s.ListMembers(ctx, r1)
	must(t, err)
	as, err := s.ListAdmins(ctx)
	must(t, err)
	if ms[0].Email != mailA || ms[1].Email != "" || as[0].Email != mailA {
		t.Fatalf("lists %+v %+v", ms, as)
	}
}

// A new dashboard issuer takes the other issuers' invitations: none could be
// applied or cancelled any more. The same issuer set again keeps them.
func TestInvites_IssuerChange(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	d := memberIssuer()
	must(t, s.SetDashboardIssuer(ctx, d))
	if _, err := s.PutInvite(ctx, Invite{Ref: r, Issuer: memberIss, Email: mailA, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	must(t, s.SetDashboardIssuer(ctx, d))
	if ls, err := s.ListInvites(ctx, r); err != nil || len(ls) != 1 {
		t.Fatalf("the same issuer again: %+v %v", ls, err)
	}
	d.Issuer = "https://other.issuer.test"
	must(t, s.SetDashboardIssuer(ctx, d))
	if ls, err := s.ListInvites(ctx, r); err != nil || len(ls) != 0 {
		t.Fatalf("another issuer: %+v %v", ls, err)
	}
}
