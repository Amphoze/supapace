package store

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/jobio"
)

// A node's store at version 9, or at version 10 (the browser log-out's, the
// newest a node outside a fleet runs), with no fleet tables (a node in no
// fleet, a project active on it and a dashboard issuer of the code flow
// registered; at 10 a browser log-out too) takes the fleet's migrations 11
// and 12 (and 10 from 9): the project keeps its state with owner_epoch 0, the
// new states and kinds are admitted, the two tables exist, the issuer keeps its
// flow, the log-out row stays, and a second run changes nothing.
func TestMigrate_ToFleetSchema(t *testing.T) {
	if schemaVersion != 12 || migrations[9] != "migration_11.sql" || migrations[10] != "migration_12.sql" {
		t.Fatalf("schemaVersion %d, migrations %v", schemaVersion, migrations)
	}
	for _, from := range []int{9, 10} {
		t.Run(fmt.Sprintf("from %d", from), func(t *testing.T) { migrateToFleet(t, from) })
	}
}

func migrateToFleet(t *testing.T, from int) {
	s := v1Store(t)
	ctx := context.Background()
	for _, name := range migrations[:from-1] {
		b, err := migrationFiles.ReadFile(name)
		must(t, err)
		sqlExec(t, s, string(b))
	}
	sqlExec(t, s, "update cp_meta set schema_ver = $1", from)
	newActive(t, s, 1)
	sqlExec(t, s, `insert into dashboard_issuer (issuer, client_id, authorize_url, jwks, flow, token_url)
		values ('https://issuer.test', 'c', 'https://issuer.test/authorize', '{}', 'code', 'https://issuer.test/token')`)
	if from >= 10 {
		sqlExec(t, s, "insert into browser_logout values ('https://issuer.test', 's', '', now())")
	}
	for _, tbl := range []string{"fleet_token", "foreign_object"} {
		if n := count(t, s, "select count(*) from information_schema.tables where table_schema = 'public' and table_name = $1", tbl); n != 0 {
			t.Fatalf("version %d already has %s", from, tbl)
		}
	}
	for _, c := range [][2]string{{"project", "owner_epoch"}, {"project", "moved_to"}} {
		if n := count(t, s, "select count(*) from information_schema.columns where table_name = $1 and column_name = $2", c[0], c[1]); n != 0 {
			t.Fatalf("version %d already has %s.%s", from, c[0], c[1])
		}
	}
	must(t, s.Migrate(ctx))
	if v := schemaVer(t, s); v != schemaVersion {
		t.Fatalf("schema version %d of %d", v, schemaVersion)
	}
	if n := count(t, s, "select count(*) from dashboard_issuer where flow = 'code' and token_url = 'https://issuer.test/token' and not shared_with_projects"); n != 1 {
		t.Fatal("the dashboard issuer did not keep its flow")
	}
	if n := count(t, s, "select count(*) from browser_logout"); n != min(1, from-9) {
		t.Fatalf("%d browser log-outs after the migration", n)
	}
	p := wantState(t, s, ref(1), "active")
	if p.OwnerEpoch != 0 || p.MovedTo != "" || p.KeepUntil != nil {
		t.Fatalf("%+v", p)
	}
	states := checkKinds(t, s, "project", "project_state_check")
	kinds := checkKinds(t, s, "operation", "operation_kind_check")
	for _, w := range []string{"parked", "moved", "importing", "fenced", "active", "aborted"} {
		if !slices.Contains(states, w) {
			t.Errorf("state %s missing: %v", w, states)
		}
	}
	for _, w := range []string{"move-out", "move-resume", "move-cleanup", "import", "import-promote", "import-wipe", "service", "create"} {
		if !slices.Contains(kinds, w) {
			t.Errorf("kind %s missing: %v", w, kinds)
		}
	}
	for _, tbl := range []string{"fleet_token", "foreign_object"} {
		if n := count(t, s, "select count(*) from information_schema.tables where table_schema = 'public' and table_name = $1", tbl); n != 1 {
			t.Fatalf("table %s missing", tbl)
		}
	}
	sqlExec(t, s, "insert into foreign_object (subject, loc, key, size) values ($1, 'node-a', 'k', 1)", ref(1))
	if _, err := s.pool.Exec(ctx, "insert into foreign_object (subject, loc, key, size) values ($1, 'Node A', 'k', 1)", ref(1)); err == nil {
		t.Error("a malformed loc was admitted")
	}
	if _, err := s.pool.Exec(ctx, "update project set owner_epoch = -1 where ref = $1", ref(1)); err == nil {
		t.Error("a negative owner_epoch was admitted")
	}
	must(t, s.Migrate(ctx))
}

func ftoken(r string, epoch int64, kind, body string) FleetToken {
	return FleetToken{Ref: r, Epoch: epoch, Kind: kind, Body: []byte(body)}
}

// A token is stored once: the same body again is done, another body at its
// key is a conflict and changes nothing. Bad shapes are refused.
func TestFleetToken_PutGetConflict(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	must(t, s.PutFleetToken(ctx, ftoken(r, 1, "claim", "one")))
	must(t, s.PutFleetToken(ctx, ftoken(r, 1, "claim", "one")))
	wantErr(t, s.PutFleetToken(ctx, ftoken(r, 1, "claim", "two")), ErrConflict)
	got, err := s.GetFleetToken(ctx, r, 1, "claim")
	must(t, err)
	if string(got.Body) != "one" || got.PublishedAt != nil || got.CreatedAt.IsZero() {
		t.Fatalf("%+v", got)
	}
	_, err = s.GetFleetToken(ctx, r, 2, "claim")
	wantErr(t, err, ErrNotFound)
	// The node's own enrolment: ref "", epoch 0.
	must(t, s.PutFleetToken(ctx, ftoken("", 0, "enrol", "e")))
	for _, bad := range []FleetToken{ftoken("x", 1, "claim", "b"), ftoken(r, -1, "claim", "b"), ftoken(r, 1, "Claim", "b"), ftoken(r, 1, "claim", "")} {
		wantErr(t, s.PutFleetToken(ctx, bad), ErrConflict)
	}
	// Published: marked once, kept.
	must(t, s.MarkFleetTokenPublished(ctx, r, 1, "claim"))
	first, _ := s.GetFleetToken(ctx, r, 1, "claim")
	must(t, s.MarkFleetTokenPublished(ctx, r, 1, "claim"))
	again, _ := s.GetFleetToken(ctx, r, 1, "claim")
	if first.PublishedAt == nil || !first.PublishedAt.Equal(*again.PublishedAt) {
		t.Fatalf("%v %v", first.PublishedAt, again.PublishedAt)
	}
	wantErr(t, s.MarkFleetTokenPublished(ctx, r, 9, "claim"), ErrNotFound)
	// Only an offer or a bundle is ever removed.
	must(t, s.PutFleetToken(ctx, ftoken(r, 2, "offer", "o")))
	must(t, s.DeleteFleetToken(ctx, r, 2, "offer"))
	must(t, s.DeleteFleetToken(ctx, r, 2, "offer"))
	wantErr(t, s.DeleteFleetToken(ctx, r, 1, "claim"), ErrConflict) // published
	if _, err := s.GetFleetToken(ctx, r, 1, "claim"); err != nil {
		t.Fatal("a published claim was removed")
	}
	wantErr(t, s.DeleteFleetToken(ctx, r, 1, "release"), ErrConflict)
	must(t, s.PutFleetToken(ctx, ftoken(r, 3, "claim", "unpublished")))
	must(t, s.DeleteFleetToken(ctx, r, 3, "claim"))
	if _, err := s.GetFleetToken(ctx, r, 3, "claim"); err != ErrNotFound {
		t.Fatalf("an unpublished claim was kept: %v", err)
	}
}

// owner_epoch is raised, never lowered.
func TestFleetToken_OwnerEpochRaisesOnly(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	must(t, s.SetOwnerEpoch(ctx, r, 3))
	must(t, s.SetOwnerEpoch(ctx, r, 2))
	if p := wantState(t, s, r, "active"); p.OwnerEpoch != 3 {
		t.Fatalf("owner_epoch %d", p.OwnerEpoch)
	}
	must(t, s.SetOwnerEpoch(ctx, r, 4))
	if p := wantState(t, s, r, "active"); p.OwnerEpoch != 4 {
		t.Fatalf("owner_epoch %d", p.OwnerEpoch)
	}
	wantErr(t, s.SetOwnerEpoch(ctx, ref(9), 1), ErrNotFound)
}

// Pending: claims and releases; a tombstone only once its project is
// deleted (stored in the transaction that sets deleted); published ones and
// offers never.
func TestPendingFleetTokens_TombOnlyOfDeleted(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	a, b := newActive(t, s, 1), newActive(t, s, 2)
	must(t, s.PutFleetToken(ctx, ftoken(a, 1, "claim", "ca")))
	must(t, s.PutFleetToken(ctx, ftoken(b, 1, "claim", "cb")))
	must(t, s.MarkFleetTokenPublished(ctx, b, 1, "claim"))
	must(t, s.PutFleetToken(ctx, ftoken(b, 1, "offer", "o")))
	// A tombstone of an active project is not pending.
	must(t, s.PutFleetToken(ctx, ftoken(a, 1, "tomb", "ta")))
	pend := func() []string {
		ts, err := s.PendingFleetTokens(ctx)
		must(t, err)
		var out []string
		for _, x := range ts {
			out = append(out, x.Ref[len(x.Ref)-1:]+"/"+x.Kind)
		}
		return out
	}
	if got := pend(); !slices.Equal(got, []string{"1/claim"}) {
		t.Fatalf("%v", got)
	}
	// b deleted with its tombstone in the same transaction: pending.
	_, err := s.SubmitOperation(ctx, b, "delete", nil, 1, time.Now())
	must(t, err)
	sqlExec(t, s, "update project set state = 'deleting' where ref = $1", b)
	tb := ftoken(b, 1, "tomb", "tb")
	if _, err := s.MarkDeletedTomb(ctx, b, time.Hour, &tb); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, b, "deleted")
	if got := pend(); !slices.Equal(got, []string{"1/claim", "2/tomb"}) {
		t.Fatalf("%v", got)
	}
	// Its alert until the tombstone is published.
	alert := "select count(*) from alert where subject = $1 and code = 'fleet-tomb-unpublished' and open"
	if n := count(t, s, alert, b); n != 1 {
		t.Fatalf("%d alerts", n)
	}
	must(t, s.MarkFleetTokenPublished(ctx, b, 1, "tomb"))
	if n := count(t, s, alert, b); n != 0 {
		t.Fatalf("%d alerts after the publication", n)
	}
	// Another ref's tombstone is refused, and the delete does not happen.
	c := newActive(t, s, 3)
	sqlExec(t, s, "update project set state = 'deleting' where ref = $1", c)
	if _, err := s.MarkDeletedTomb(ctx, c, time.Hour, &tb); err == nil {
		t.Fatal("another ref's tombstone accepted")
	}
	wantState(t, s, c, "deleting")
}

// A fence moves an active, restoring or parked project to fenced in one
// transaction with its alert and a queued fence operation; again answers
// that operation; any other state is refused and changes nothing.
func TestSetFenced_QueuesOneFence(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	id, err := s.SetFenced(ctx, r, "owners/x/2.claim")
	must(t, err)
	wantState(t, s, r, "fenced")
	if op := opState(t, s, id); op.Kind != "fence" || op.State != "pending" {
		t.Fatalf("%+v", op)
	}
	again, err := s.SetFenced(ctx, r, "owners/x/2.claim")
	if err != nil || again != id {
		t.Fatalf("again: %d %v, want %d", again, err, id)
	}
	if n := count(t, s, "select count(*) from alert where subject = $1 and code = 'fenced' and open", r); n != 1 {
		t.Errorf("%d fenced alerts", n)
	}
	for _, st := range []string{"restoring", "parked", "importing"} {
		p := newActive(t, s, map[string]int{"restoring": 2, "parked": 3, "importing": 7}[st])
		sqlExec(t, s, "update project set state = $2 where ref = $1", p, st)
		if _, err := s.SetFenced(ctx, p, "lost/node-a.lost"); err != nil {
			t.Errorf("%s: %v", st, err)
		}
	}
	for i, st := range []string{"restarting", "deleted"} {
		p := newActive(t, s, 4+i)
		sqlExec(t, s, "update project set state = $2 where ref = $1", p, st)
		_, err = s.SetFenced(ctx, p, "x")
		wantErr(t, err, ErrConflict)
		wantState(t, s, p, st)
		if n := count(t, s, "select count(*) from operation where ref = $1 and kind = 'fence'", p); n != 0 {
			t.Errorf("a refused fence queued %d operations", n)
		}
	}
}

// A restarting row is fenced only by a step of its own running restart
// (which then fails, so its end cannot make the row active again); any other
// caller, or another operation's id, is refused and changes nothing.
func TestSetFencedBy_OnlyTheRowsOwnRestart(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	p := newActive(t, s, 1)
	sqlExec(t, s, "update project set state = 'restarting' where ref = $1", p)
	var own, other int64
	for _, id := range []*int64{&own, &other} {
		must(t, s.pool.QueryRow(ctx, `insert into operation (ref, kind, state, epoch, generation)
			values ($1, 'restart', 'failed', 1, 1) returning id`, p).Scan(id))
	}
	sqlExec(t, s, "update operation set state = 'running' where id = $1", own)
	for _, by := range []int64{0, other} {
		_, err := s.SetFencedBy(ctx, p, "x", by)
		wantErr(t, err, ErrConflict)
		wantState(t, s, p, "restarting")
	}
	if _, err := s.SetFencedBy(ctx, p, "x", own); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, p, "fenced")
}

// foreign_object's rows of one subject and location, in key order; none is
// ErrNotFound; another location's rows are not given.
func TestForeignRows(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	_, err := s.ForeignRows(ctx, r, "node-a", func(jobio.PlanRow) error { return nil })
	wantErr(t, err, ErrNotFound)
	sqlExec(t, s, `insert into foreign_object (subject, loc, key, version_id, sha256, size) values
		($1, 'node-a', 'b', 'v2', decode('ab', 'hex'), 2), ($1, 'node-a', 'a', 'v1', null, 1), ($1, 'node-b', 'c', '', null, 3)`, r)
	var got []jobio.PlanRow
	n, err := s.ForeignRows(ctx, r, "node-a", func(x jobio.PlanRow) error { got = append(got, x); return nil })
	must(t, err)
	if n != 2 || len(got) != 2 || got[0] != (jobio.PlanRow{Key: "a", VersionID: "v1", Size: 1}) ||
		got[1] != (jobio.PlanRow{Key: "b", VersionID: "v2", SHA256: "ab", Size: 2}) {
		t.Fatalf("%d %+v", n, got)
	}
}

// Pending tokens come by ref, then epoch, then claim, release, tomb,
// whatever order they were stored in.
func TestPendingFleetTokens_Order(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	a, b := newActive(t, s, 1), newActive(t, s, 2)
	sqlExec(t, s, "update project set state = 'deleted' where ref = $1", b)
	for _, x := range []FleetToken{ftoken(b, 2, "tomb", "t"), ftoken(b, 2, "claim", "c2"), ftoken(b, 1, "release", "r1"),
		ftoken(b, 1, "claim", "c1"), ftoken(a, 1, "claim", "ca"), ftoken(b, 2, "recheck", "x")} {
		must(t, s.PutFleetToken(ctx, x))
	}
	ts, err := s.PendingFleetTokens(ctx)
	must(t, err)
	var got []string
	for _, x := range ts {
		got = append(got, fmt.Sprintf("%s/%d/%s", x.Ref[len(x.Ref)-1:], x.Epoch, x.Kind))
	}
	if want := []string{"1/1/claim", "2/1/claim", "2/1/release", "2/2/claim", "2/2/tomb"}; !slices.Equal(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
	// A recheck mark is removed; a claim never is.
	must(t, s.DeleteFleetToken(ctx, b, 2, "recheck"))
	must(t, s.MarkFleetTokenPublished(ctx, b, 2, "claim"))
	wantErr(t, s.DeleteFleetToken(ctx, b, 2, "claim"), ErrConflict)
}
