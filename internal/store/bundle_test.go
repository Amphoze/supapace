package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/secrets"
)

var (
	kekA = secrets.KEK{1, 2, 3}
	kekB = secrets.KEK{9, 8, 7}
)

const (
	recSet   = "20261201-000000F"
	recOld   = "20261130-000000F"
	recIss   = "https://issuer.test"
	recToken = "0123456789abcdef"
)

// targetStore returns a second, empty, migrated store beside the package's
// one: another node's control plane.
func targetStore(t *testing.T, src *Store) *Store {
	t.Helper()
	ctx := context.Background()
	sqlExec(t, src, "drop database if exists sp_import with (force)")
	sqlExec(t, src, "create database sp_import")
	cfg, err := pgxpool.ParseConfig("")
	must(t, err)
	cc := cfg.ConnConfig
	cc.Host, cc.Port, cc.Database, cc.User, cc.Password = sockDir, 5432, "sp_import", "supapaced", ""
	cc.TLSConfig, cc.Fallbacks = nil, nil
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	must(t, err)
	dst := &Store{pool: pool}
	t.Cleanup(dst.Close)
	must(t, dst.Migrate(ctx))
	must(t, dst.EnsureNode(ctx, testConfig()))
	must(t, dst.SetNodeAllocs(ctx, 1<<30, 1<<50))
	return dst
}

func recSeg(tli, n int) string { return fmt.Sprintf("%08X%016X", tli, n) }

func recSegKey(stanza string, tli, n int) string {
	s := recSeg(tli, n)
	return fmt.Sprintf("archive/%s/17-1/%s/%s-%040x.zst", stanza, s[:16], s, n)
}

func recObject(t *testing.T, s *Store, r, key string, h byte) {
	t.Helper()
	sqlExec(t, s, `insert into offsite_object (subject, key, size, sha256, version_id, uploaded_at, launch)
		values ($1, $2, 10, $3, 'v-'||$2, now(), 1)`, r, key, bytes.Repeat([]byte{h}, 32))
}

// recSource makes an active project on s with what a move carries, and
// returns it with its DEK.
func recSource(t *testing.T, s *Store) (r string, dek []byte) {
	t.Helper()
	ctx := context.Background()
	r = newActive(t, s, 1)
	dek = bytes.Repeat([]byte{0x42}, 32)
	n, w, err := secrets.WrapDEK(kekA, r, dek)
	must(t, err)
	must(t, s.PutDEK(ctx, r, dekKEKID, n, w))
	for _, name := range []string{"jwt_secret", "vault_root"} {
		n, ct, err := secrets.Seal(dek, r, name, []byte("value of "+name))
		must(t, err)
		must(t, s.PutSecret(ctx, r, name, n, ct))
	}
	must(t, s.PutKey(ctx, KeyRow{Ref: r, KID: "k1", Class: "anon", JWK: json.RawMessage(`{"kty":"oct","kid":"k1"}`)}))
	must(t, s.PutKey(ctx, KeyRow{Ref: r, KID: "k2", Class: "service_role", JWK: json.RawMessage(`{"kty":"oct","kid":"k2"}`)}))
	sqlExec(t, s, `update project set settings = '{"services":{"realtime":{}}}', svc_admit = '{"realtime":{"mem_mb":64,"pids":32}}',
		conns = 40, owner_epoch = 3 where ref = $1`, r)
	must(t, s.EnsureBackupState(ctx, r))
	must(t, s.MarkStanza(ctx, r))
	sqlExec(t, s, "insert into backup_timeline (subject, tli, state, launch) values ($1, 2, 'recorded', 5), ($1, 3, 'pending', 0)", r)
	sqlExec(t, s, `insert into backup_gap (subject, cause, first_segment, last_segment, detail) values ($1, 'quarantine', $2, $3, 'gap')`,
		r, recSeg(1, 1), recSeg(1, 2))
	sqlExec(t, s, "insert into restore_point (ref, name, lsn, tli) values ($1, 'before-upgrade', '0/3000028', 2)", r)
	now := time.Now().UTC().Truncate(time.Second)
	for i, label := range []string{recOld, recSet} {
		job := opsJob(t, s, r, "backup", "done", int64(10+i), now, "")
		sqlExec(t, s, `insert into backup_set (subject, label, tli, start_segment, stop_segment, start_lsn, stop_lsn,
				start_at, stop_at, job_id, replicated, listed_at)
			values ($1, $2, 2, $3, $4, '0/4000028', '0/5000000', $5, $6, $7, true, $6)`,
			r, label, recSeg(2, 2+2*i), recSeg(2, 3+2*i), now.Add(time.Duration(i)*time.Hour), now.Add(time.Duration(i)*time.Hour+time.Minute), job)
	}
	st := r + "-1"
	for _, k := range []string{
		"backup/" + st + "/" + recSet + "/backup.manifest",
		"backup/" + st + "/" + recSet + "/pg_data/base/1/1.zst",
		"backup/" + st + "/" + recOld + "/backup.manifest",
		"backup/" + st + "/backup.info",
		"archive/" + st + "/17-1/00000002.history",
		recSegKey(st, 2, 3), recSegKey(st, 2, 4), recSegKey(st, 2, 5),
	} {
		recObject(t, s, r, k, 1)
	}
	for i, v := range []string{"a1", "a2"} {
		sqlExec(t, s, `insert into offsite_info_version (subject, name, version_id, sha256, uploaded_at)
			values ($1, 'archive.info', $2, $3, $4)`, r, v, bytes.Repeat([]byte{byte(i)}, 32), now.Add(time.Duration(i)*time.Minute))
	}
	sqlExec(t, s, `insert into offsite_info_version (subject, name, version_id, sha256, uploaded_at) values ($1, 'backup.info', 'b1', $2, now())`,
		r, bytes.Repeat([]byte{7}, 32))
	sqlExec(t, s, "insert into member (ref, issuer, subject, role) values ($1, $2, 'alice', 'owner'), ($1, $2, 'bob', 'developer')", r, recIss)
	sqlExec(t, s, "insert into principal_revocation (issuer, subject, not_before) values ($1, 'alice', $2), ($1, 'bob', $2), ($1, 'carol', $2)",
		recIss, now.Add(-time.Hour))
	sqlExec(t, s, "insert into mcp_project (ref) values ($1)", r)
	sqlExec(t, s, `insert into mcp_token (id, ref, issuer, subject, role, hash, expires_at) values ($1, $2, $3, 'alice', 'owner', $4, now() + interval '1 day')`,
		recToken, r, recIss, bytes.Repeat([]byte{5}, 32))
	return r, dek
}

func recExport(t *testing.T, s *Store, r string) []byte {
	t.Helper()
	b, err := NewRecords(s, kekA).ExportBody(context.Background(), r)
	must(t, err)
	return b
}

func setBody(t *testing.T, raw []byte, f func(map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	must(t, json.Unmarshal(raw, &m))
	f(m)
	out, err := json.Marshal(m)
	must(t, err)
	return out
}

func TestRecords_RoundTripUnderAnotherKEK(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, dek := recSource(t, src)
	dst := targetStore(t, src)
	later := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	sqlExec(t, dst, "insert into principal_revocation (issuer, subject, not_before) values ($1, 'alice', $2)", recIss, later)

	raw := recExport(t, src, r)
	if bytes.Contains(raw, []byte("carol")) {
		t.Fatal("the body carries a revocation of no member of the project")
	}
	rec := NewRecords(dst, kekB)
	must(t, rec.ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"}))

	p, err := dst.GetProject(ctx, r)
	must(t, err)
	if p.State != "importing" || p.OwnerEpoch != 0 || p.Generation != 1 || p.UID != nil || p.Name != "demo" || p.MemMB != 512+postgrestMemMB {
		t.Fatalf("imported row = %+v", p)
	}
	var conns int
	var settings, svc string
	must(t, dst.pool.QueryRow(ctx, "select conns, settings::text, svc_admit::text from project where ref = $1", r).Scan(&conns, &settings, &svc))
	if conns != 40 || !strings.Contains(settings, "realtime") || !strings.Contains(svc, "realtime") {
		t.Fatalf("conns %d settings %s svc_admit %s", conns, settings, svc)
	}

	// Every secret opens under the DEK as the target unwraps it with its own KEK.
	n, w, err := dst.GetDEK(ctx, r)
	must(t, err)
	if _, err := secrets.UnwrapDEK(kekA, r, n, w); err == nil {
		t.Fatal("the imported DEK opens under the source's KEK")
	}
	got, err := secrets.UnwrapDEK(kekB, r, n, w)
	must(t, err)
	if !bytes.Equal(got, dek) {
		t.Fatal("the imported DEK is another key")
	}
	for _, name := range []string{"jwt_secret", "vault_root"} {
		sn, ct, err := dst.GetSecret(ctx, r, name)
		must(t, err)
		plain, err := secrets.Open(got, r, name, sn, ct)
		if err != nil || string(plain) != "value of "+name {
			t.Fatalf("secret %s: %q, %v", name, plain, err)
		}
	}
	// Every key is the source's.
	ka, err := src.ListKeys(ctx, r)
	must(t, err)
	kb, err := dst.ListKeys(ctx, r)
	must(t, err)
	if fmt.Sprint(ka) != fmt.Sprint(kb) || len(kb) != 2 {
		t.Fatalf("keys: source %v, target %v", ka, kb)
	}

	if s := bsTimelines(t, dst, r); s != "1:recorded:0 2:recorded:0 3:abandoned:0" {
		t.Fatalf("timelines = %s", s)
	}
	if n := count(t, dst, "select count(*) from backup_timeline where subject = $1 and tli = 2 and launch > 0", r); n != 1 {
		t.Fatal("the recorded timeline 2 has no launch number")
	}
	sets, err := dst.ListSets(ctx, r)
	must(t, err)
	if len(sets) != 1 || sets[0].Label != recSet || sets[0].ListedAt != nil || sets[0].Replicated {
		t.Fatalf("sets = %+v", sets)
	}
	bs, err := dst.GetBackupState(ctx, r)
	must(t, err)
	if bs.Incarnation != "1" || bs.StanzaCreated {
		t.Fatalf("backup state = %+v", bs)
	}
	for q, want := range map[string]int{
		"select count(*) from backup_gap where subject = $1":                      1,
		"select count(*) from restore_point where ref = $1 and lsn = '0/3000028'": 1,
		"select count(*) from member where ref = $1":                              2,
		"select count(*) from mcp_project where ref = $1":                         1,
		// alice's token predates her revocation already held here: it goes.
		"select count(*) from mcp_token where ref = $1":                         0,
		"select count(*) from offsite_object where subject = $1":                0,
		"select count(*) from backup_job where subject = $1 and state = 'done'": 1,
	} {
		if n := count(t, dst, q, r); n != want {
			t.Errorf("%s = %d, want %d", q, n, want)
		}
	}
	if n := count(t, dst, "select count(*) from principal_revocation where subject = 'carol'"); n != 0 {
		t.Error("a revocation of no member of the project was carried")
	}
	var nb time.Time
	must(t, dst.pool.QueryRow(ctx, "select not_before from principal_revocation where subject = 'alice'").Scan(&nb))
	if !nb.Equal(later) {
		t.Fatalf("alice's revocation = %v, want the later %v", nb, later)
	}
	must(t, dst.pool.QueryRow(ctx, "select not_before from principal_revocation where subject = 'bob'").Scan(&nb))
	if !nb.Before(later) {
		t.Fatalf("bob's revocation = %v: not the carried one", nb)
	}

	// The record: written from the source, loaded under the source's name.
	var buf bytes.Buffer
	h, rows, err := NewRecords(src, kekA).WriteRecord(ctx, r, recSet, &buf)
	must(t, err)
	if h != fleet.Hash(sha256.Sum256(buf.Bytes())) {
		t.Fatal("the record's hash is not the SHA-256 of its bytes")
	}
	n2, err := rec.LoadRecord(ctx, r, "node-a", bytes.NewReader(buf.Bytes()), h)
	must(t, err)
	if n2 != rows {
		t.Fatalf("loaded %d rows of %d", n2, rows)
	}
	var back bytes.Buffer
	var plan []jobio.PlanRow
	_, err = dst.ForeignRows(ctx, r, "node-a", func(p jobio.PlanRow) error { plan = append(plan, p); return nil })
	must(t, err)
	must(t, jobio.WritePlan(&back, plan))
	if back.String() != buf.String() {
		t.Fatalf("foreign rows differ from the record:\n%s\nwant\n%s", back.String(), buf.String())
	}
}

// The rows of the record: the set's files, the archive from its start, the
// histories and the newest version of each info file; nothing else.
func TestWriteRecord_Rows(t *testing.T) {
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	var buf bytes.Buffer
	_, n, err := NewRecords(src, kekA).WriteRecord(context.Background(), r, recSet, &buf)
	must(t, err)
	st := r + "-1"
	var keys []string
	must(t, jobio.ReadPlan(&buf, func(p jobio.PlanRow) error { keys = append(keys, p.Key+"@"+p.VersionID); return nil }))
	want := []string{
		"archive/" + st + "/17-1/00000002.history@v-archive/" + st + "/17-1/00000002.history",
		recSegKey(st, 2, 4) + "@v-" + recSegKey(st, 2, 4),
		recSegKey(st, 2, 5) + "@v-" + recSegKey(st, 2, 5),
		"archive/" + st + "/archive.info@a2",
		"backup/" + st + "/" + recSet + "/backup.manifest@v-backup/" + st + "/" + recSet + "/backup.manifest",
		"backup/" + st + "/" + recSet + "/pg_data/base/1/1.zst@v-backup/" + st + "/" + recSet + "/pg_data/base/1/1.zst",
		"backup/" + st + "/backup.info@b1",
	}
	slices.Sort(want)
	if n != len(want) || !slices.Equal(keys, want) {
		t.Fatalf("record keys =\n%s\nwant\n%s", strings.Join(keys, "\n"), strings.Join(want, "\n"))
	}
	// A set that is not completely off-site has no record.
	if _, _, err := NewRecords(src, kekA).WriteRecord(context.Background(), r, "20991231-000000F", &buf); !errors.Is(err, ErrNotFound) {
		t.Fatalf("record of an unknown set: %v", err)
	}
}

// A row the target's fetch refuses — no hash, or no version id (rebuilt from
// a listing) — refuses the record before a byte is written; CheckRecord
// answers the same without writing. A row outside the record does not.
func TestWriteRecord_UnhashedRowRefused(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	rec := NewRecords(src, kekA)
	st := r + "-1"
	must(t, rec.CheckRecord(ctx, r, recSet))
	sqlExec(t, src, "update offsite_object set sha256 = null where subject = $1 and key = $2", r, "backup/"+st+"/"+recOld+"/backup.manifest")
	must(t, rec.CheckRecord(ctx, r, recSet)) // the older set's file: not in the record
	manifest := "backup/" + st + "/" + recSet + "/backup.manifest"
	for _, q := range []string{
		"update offsite_object set sha256 = null where subject = $1 and key = $2",
		"update offsite_object set version_id = null where subject = $1 and key = $2",
	} {
		sqlExec(t, src, "update offsite_object set sha256 = $3, version_id = 'v-' || key where subject = $1 and key = $2",
			r, manifest, bytes.Repeat([]byte{9}, 32))
		sqlExec(t, src, q, r, manifest)
		var buf bytes.Buffer
		if _, _, err := rec.WriteRecord(ctx, r, recSet, &buf); !errors.Is(err, ErrRecordUnhashed) || buf.Len() != 0 {
			t.Fatalf("%s: err %v, %d bytes written", q, err, buf.Len())
		}
		if err := rec.CheckRecord(ctx, r, recSet); !errors.Is(err, ErrRecordUnhashed) || !strings.Contains(err.Error(), "backup.manifest") {
			t.Fatalf("%s: check %v", q, err)
		}
	}
}

func TestImportBody_OverAnExistingRow(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	for _, c := range []struct {
		state, movedTo string
		ok             bool
	}{
		{"active", "", false},
		{"parked", "", false},
		{"importing", "", false},
		{"deleted", "", false},
		{"purged", "", false}, // a deleted project's tombstone
		{"moved", "node-b", true},
		{"fenced", "", true},
		{"aborted", "", true},
		{"purged", "node-b", true}, // a row that left by a move
	} {
		t.Run(c.state+"/"+c.movedTo, func(t *testing.T) {
			dst := targetStore(t, src)
			op := mustCreate(t, dst, r)
			must(t, dst.StartOperation(ctx, op))
			must(t, dst.FinishOperation(ctx, op, "done", ""))
			n, w, err := secrets.WrapDEK(kekB, r, bytes.Repeat([]byte{1}, 32))
			must(t, err)
			must(t, dst.PutDEK(ctx, r, dekKEKID, n, w))
			must(t, dst.PutSecret(ctx, r, "jwt_secret", []byte("n"), []byte("old")))
			must(t, dst.EnsureBackupState(ctx, r))
			recObject(t, dst, r, "archive/old", 9)
			sqlExec(t, dst, "update project set state = $2, moved_to = nullif($3, '') where ref = $1", r, c.state, c.movedTo)
			err = NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"})
			if !c.ok {
				wantErr(t, err, ErrRefExists)
				if p, _ := dst.GetProject(ctx, r); p.State != c.state {
					t.Fatalf("state = %s after a refused import", p.State)
				}
				return
			}
			must(t, err)
			p, err := dst.GetProject(ctx, r)
			must(t, err)
			if p.State != "importing" || p.MovedTo != "" {
				t.Fatalf("replaced row = %+v", p)
			}
			if n := count(t, dst, "select count(*) from offsite_object where subject = $1", r); n != 0 {
				t.Fatalf("%d rows of the earlier record stay", n)
			}
			sn, ct, err := dst.GetSecret(ctx, r, "jwt_secret")
			must(t, err)
			n2, w2, err := dst.GetDEK(ctx, r)
			must(t, err)
			dek, err := secrets.UnwrapDEK(kekB, r, n2, w2)
			must(t, err)
			if _, err := secrets.Open(dek, r, "jwt_secret", sn, ct); err != nil {
				t.Fatal("the replaced secret does not open")
			}
		})
	}
}

// An open operation on a row that may be replaced refuses the import.
func TestImportBody_OpenOperationRefused(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	dst := targetStore(t, src)
	mustCreate(t, dst, r) // its create operation stays pending
	sqlExec(t, dst, "update project set state = 'fenced' where ref = $1", r)
	wantErr(t, NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"}), ErrConflict)
}

func TestImportBody_Refusals(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	other := ref(2)
	for name, b := range map[string][]byte{
		"newer schema": setBody(t, raw, func(m map[string]any) { m["schema"] = schemaVersion + 1 }),
		"newer format": setBody(t, raw, func(m map[string]any) { m["format"] = bodyFormat + 1 }),
		"another ref inside": setBody(t, raw, func(m map[string]any) {
			m["project"].(map[string]any)["ref"] = other
		}),
		"another ref outside": setBody(t, raw, func(m map[string]any) { // the secrets were sealed to the inside ref
			m["ref"] = other
			m["project"].(map[string]any)["ref"] = other
		}),
		"another set":      setBody(t, raw, func(m map[string]any) { m["set"] = recOld }),
		"a DEK of others":  setBody(t, raw, func(m map[string]any) { m["dek"] = bytes.Repeat([]byte{3}, 32) }),
		"an unknown field": setBody(t, raw, func(m map[string]any) { m["functions"] = []any{} }),
		"not JSON":         []byte("{"),
	} {
		dst := targetStore(t, src)
		if err := NewRecords(dst, kekB).ImportBody(ctx, r, b, ImportOptions{Loc: "node-a"}); err == nil {
			t.Errorf("%s: imported", name)
		}
		if n := count(t, dst, "select count(*) from project"); n != 0 {
			t.Errorf("%s: %d project rows after a refusal", name, n)
		}
	}
	// The control: the untouched body, re-encoded the same way, imports.
	dst := targetStore(t, src)
	must(t, NewRecords(dst, kekB).ImportBody(ctx, r, setBody(t, raw, func(map[string]any) {}), ImportOptions{Loc: "node-a"}))
}

// The body must be of the ref the caller names (the bundle header's): one
// of another ref is refused before anything is written, even over a row
// that an import may replace.
func TestImportBody_RefNamedByTheCaller(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	dst := targetStore(t, src)
	other := ref(2)
	rowState(t, dst, other, "moved", "node-b", false)
	before := tableDigests(t, dst, "")
	wantErr(t, NewRecords(dst, kekB).ImportBody(ctx, other, raw, ImportOptions{Loc: "node-a"}), ErrConflict)
	if d := diffSnap(before, tableDigests(t, dst, "")); len(d) > 0 {
		t.Fatalf("refused, but tables changed: %v", d)
	}
	must(t, NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"}))
}

// A stand-in job never carries a time after now, whatever the body says.
func TestImportBody_FutureSetTimesClamped(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	sqlExec(t, src, "update backup_set set start_at = now() + interval '30 days', stop_at = now() + interval '31 days' where subject = $1", r)
	dst := targetStore(t, src)
	must(t, NewRecords(dst, kekB).ImportBody(ctx, r, recExport(t, src, r), ImportOptions{Loc: "node-a"}))
	if n := count(t, dst, `select count(*) from backup_job where subject = $1 and
		(created_at > now() or started_at > now() or finished_at > now())`, r); n != 0 {
		t.Fatal("the stand-in job is dated after now")
	}
}

// A queued or running backup job of an earlier life refuses the import;
// done ones do not.
func TestImportBody_EarlierJobRefuses(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	dst := targetStore(t, src)
	rowState(t, dst, r, "aborted", "", false)
	id := opsJob(t, dst, r, "offsite-expire", "queued", 0, time.Time{}, "")
	wantErr(t, NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"}), ErrConflict)
	sqlExec(t, dst, "update backup_job set state = 'done', finished_at = now() where id = $1", id)
	must(t, NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"}))
}

// Revocations: only of the body's members, never dated after now, one each;
// none when the members are dropped. A member's token made before its
// revocation goes.
func TestImportBody_Revocations(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	rev := func(sub, at string) map[string]any {
		return map[string]any{"issuer": recIss, "subject": sub, "not_before": at}
	}
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	for name, b := range map[string][]byte{
		"of no member": setBody(t, raw, func(m map[string]any) { m["revocations"] = []any{rev("carol", "2020-01-01T00:00:00Z")} }),
		"after now":    setBody(t, raw, func(m map[string]any) { m["revocations"] = []any{rev("alice", future)} }),
		"twice": setBody(t, raw, func(m map[string]any) {
			m["revocations"] = []any{rev("alice", "2020-01-01T00:00:00Z"), rev("alice", "2021-01-01T00:00:00Z")}
		}),
	} {
		dst := targetStore(t, src)
		if err := NewRecords(dst, kekB).ImportBody(ctx, r, b, ImportOptions{Loc: "node-a"}); err == nil {
			t.Errorf("%s: imported", name)
		}
	}
	dst := targetStore(t, src)
	must(t, NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a", DropMembers: true}))
	if n := count(t, dst, "select count(*) from principal_revocation"); n != 0 {
		t.Fatalf("%d revocations with the members dropped", n)
	}
	// alice's token was made before a revocation now carried: it goes.
	now := time.Now().UTC().Format(time.RFC3339Nano)
	dst = targetStore(t, src)
	must(t, NewRecords(dst, kekB).ImportBody(ctx, r, setBody(t, raw, func(m map[string]any) {
		m["revocations"] = []any{rev("alice", now)}
	}), ImportOptions{Loc: "node-a"}))
	if n := count(t, dst, "select count(*) from mcp_token where ref = $1", r); n != 0 {
		t.Fatal("a token made before its member's revocation stays")
	}
}

// A revocation this node already holds ends a carried token made before it,
// whether or not the body carries a revocation of its own.
func TestImportBody_HeldRevocationEndsACarriedToken(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := setBody(t, recExport(t, src, r), func(m map[string]any) { m["revocations"] = []any{} })
	for _, held := range []bool{true, false} {
		dst := targetStore(t, src)
		if held {
			sqlExec(t, dst, "insert into principal_revocation (issuer, subject, not_before) values ($1, 'alice', now())", recIss)
		}
		must(t, NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"}))
		if n := count(t, dst, "select count(*) from mcp_token where ref = $1", r); (n == 0) != held {
			t.Fatalf("revocation held %v: %d tokens", held, n)
		}
	}
}

func TestImportBody_DropMembers(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	dst := targetStore(t, src)
	must(t, NewRecords(dst, kekB).ImportBody(ctx, r, recExport(t, src, r), ImportOptions{Loc: "node-a", DropMembers: true}))
	for _, q := range []string{"member where ref = $1", "mcp_project where ref = $1", "mcp_token where ref = $1"} {
		if n := count(t, dst, "select count(*) from "+q, r); n != 0 {
			t.Errorf("%s: %d rows with members dropped", q, n)
		}
	}
	if n := count(t, dst, "select count(*) from secret where ref = $1", r); n != 2 {
		t.Fatalf("secrets = %d", n)
	}
}

// A project whose DEK was destroyed has nothing to carry.
func TestExportBody_DestroyedKey(t *testing.T) {
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	must(t, src.DestroyKeys(context.Background(), r))
	if _, err := NewRecords(src, kekA).ExportBody(context.Background(), r); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("export of a destroyed key: %v", err)
	}
}

func TestExportBody_AnotherKEKRefused(t *testing.T) {
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	if _, err := NewRecords(src, kekB).ExportBody(context.Background(), r); err == nil {
		t.Fatal("exported under a KEK that did not wrap the DEK")
	}
}

func TestLoadRecord_Refusals(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	var good bytes.Buffer
	h, rows, err := NewRecords(src, kekA).WriteRecord(ctx, r, recSet, &good)
	must(t, err)
	dst := targetStore(t, src)
	rec := NewRecords(dst, kekB)
	must(t, rec.ImportBody(ctx, r, recExport(t, src, r), ImportOptions{Loc: "node-a"}))
	if _, err := rec.LoadRecord(ctx, r, "node-a", bytes.NewReader(good.Bytes()), h); err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(good.String(), "\n")
	lines = lines[:len(lines)-1]
	swapped := slices.Clone(lines)
	swapped[0], swapped[1] = swapped[1], swapped[0]
	dup := append(slices.Clone(lines), lines[len(lines)-1])
	var big strings.Builder
	for i := range fleet.MaxRecordRows + 1 {
		fmt.Fprintf(&big, "k%07d\t-\t-\t1\n", i)
	}
	hashOf := func(s string) fleet.Hash { return sha256.Sum256([]byte(s)) }
	for name, c := range map[string]struct {
		body string
		want fleet.Hash
	}{
		"out of order":   {strings.Join(swapped, ""), hashOf(strings.Join(swapped, ""))},
		"a repeated key": {strings.Join(dup, ""), hashOf(strings.Join(dup, ""))},
		"another hash":   {good.String(), hashOf("x")},
		"a changed byte": {strings.Replace(good.String(), "\t10\n", "\t11\n", 1), h},
		"too many rows":  {big.String(), hashOf(big.String())},
		"malformed":      {"key only\n", hashOf("key only\n")},
	} {
		if _, err := rec.LoadRecord(ctx, r, "node-a", strings.NewReader(c.body), c.want); err == nil {
			t.Errorf("%s: loaded", name)
		}
		if n := count(t, dst, "select count(*) from foreign_object where subject = $1 and loc = 'node-a'", r); n != rows {
			t.Errorf("%s: %d rows after a refusal, want the %d loaded before", name, n, rows)
		}
	}
	// A record of one row replaces the location's rows; another location's stay.
	one := lines[0]
	must(t, func() error {
		_, err := rec.LoadRecord(ctx, r, "node-c", strings.NewReader(one), hashOf(one))
		return err
	}())
	must(t, func() error {
		_, err := rec.LoadRecord(ctx, r, "node-a", strings.NewReader(one), hashOf(one))
		return err
	}())
	if n := count(t, dst, "select count(*) from foreign_object where subject = $1", r); n != 2 {
		t.Fatalf("foreign rows = %d, want one at each location", n)
	}
}

// opOf inserts an operation of kind in state for r and returns its id.
func opOf(t *testing.T, s *Store, r, kind, state string) int64 {
	t.Helper()
	var id int64
	must(t, s.pool.QueryRow(context.Background(), `insert into operation (ref, kind, state, params, epoch, generation)
		select ref, $2, $3, '{}', (select epoch from cp_meta), generation from project where ref = $1 returning id`, r, kind, state).Scan(&id))
	return id
}

// The open operations an import counts: not a purge of a moved row that
// waits (the import ends it), but one that runs; not the
// caller's own import, over the row that import made (its placement kept),
// but any other; and an importing row is never taken by another caller.
func TestImportBody_OpenOperationsCounted(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	imp := func(dst *Store, o ImportOptions) error {
		o.Loc = "node-a"
		return NewRecords(dst, kekB).ImportBody(ctx, r, raw, o)
	}

	dst := bystanderTarget(t, src)
	rowState(t, dst, r, "moved", "node-b", false)
	purge := opOf(t, dst, r, "purge", "running")
	wantErr(t, imp(dst, ImportOptions{}), ErrConflict)
	sqlExec(t, dst, "update operation set state = 'pending' where id = $1", purge)
	must(t, imp(dst, ImportOptions{}))
	// The purge that waited is ended with the row it was queued for: no open
	// operation is left to hold back the import's own, or to run on the new row.
	wantOpState(t, dst, purge, "superseded")
	must(t, dst.tx(ctx, func(tx pgx.Tx) error { return openOperation(ctx, tx, r, 0, "import") }))

	dst = bystanderTarget(t, src)
	rowState(t, dst, r, "importing", "", false)
	sqlExec(t, dst, "update project set uid = 4242, subnet_index = 7 where ref = $1", r)
	wantErr(t, imp(dst, ImportOptions{}), ErrRefExists)
	own := opOf(t, dst, r, "import", "running")
	wantErr(t, imp(dst, ImportOptions{OpID: own + 1}), ErrRefExists)
	other := opOf(t, dst, r, "restart", "pending")
	wantErr(t, imp(dst, ImportOptions{OpID: own}), ErrConflict)
	sqlExec(t, dst, "update operation set state = 'failed' where id = $1", other)
	must(t, imp(dst, ImportOptions{OpID: own}))
	p, err := dst.GetProject(ctx, r)
	must(t, err)
	if p.State != "importing" || p.UID == nil || *p.UID != 4242 || p.SubnetIndex == nil || *p.SubnetIndex != 7 {
		t.Fatalf("re-imported row = %+v", p)
	}
}
