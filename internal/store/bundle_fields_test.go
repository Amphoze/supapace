package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/nodecfg"
)

// One more variant of each body field the import checks, and what the check
// reads beside the body: the caller's ref, the body's bound and its
// trailing bytes, the image lock, the set's off-site marks.
func TestImportBody_CheckedFieldsMore(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	images, err := nodecfg.PostgresImages()
	must(t, err)
	var pinned, version string
	for k, v := range images {
		pinned, version = k, v
		break
	}
	cfg := func(k string, v any) func(map[string]any) {
		return func(m map[string]any) { sub(sub(m, "project"), "config")[k] = v }
	}
	proj := func(k string, v any) func(map[string]any) {
		return func(m map[string]any) { sub(m, "project")[k] = v }
	}
	set := func(k string, v any) func(map[string]any) {
		return func(m map[string]any) { sub(m, "backup_set")[k] = v }
	}
	refuse := map[string]func(map[string]any){
		// admissions and bounds
		"svc_admit/unknown service": proj("svc_admit", map[string]any{"pooler": map[string]any{"mem_mb": 1, "pids": 1}}),
		"svc_admit/over int32":      proj("svc_admit", map[string]any{"realtime": map[string]any{"mem_mb": 1 << 31, "pids": 1}}),
		"svc_admit/extra member":    proj("svc_admit", map[string]any{"realtime": map[string]any{"mem_mb": 1, "pids": 1, "cpu": 1}}),
		"svc_admit/negative mem":    proj("svc_admit", map[string]any{"realtime": map[string]any{"mem_mb": -1, "pids": 1}}),
		"svc_admit/negative pids":   proj("svc_admit", map[string]any{"realtime": map[string]any{"mem_mb": 1, "pids": -1}}),
		"svc_admit/pids over int32": proj("svc_admit", map[string]any{"realtime": map[string]any{"mem_mb": 1, "pids": 1 << 31}}),
		"svc_admit/null":            proj("svc_admit", nil),
		"conns/over int32":          proj("conns", 1<<31),
		"config/mem zero":           cfg("mem_mb", 0),
		"config/quota under":        cfg("disk_quota_mb", MinDiskQuotaMB-1),
		"config/layout 3":           cfg("layout", 3),
		"config/io under":           cfg("io", map[string]any{"read_bps": 1, "write_bps": MinBPS, "read_iops": MinIOPS, "write_iops": MinIOPS}),
		// the image lock
		"image/unpinned": func(m map[string]any) {
			cfg("image", "x/y@sha256:"+strings.Repeat("ab", 32))(m)
			cfg("image_version", version)(m)
		},
		"image/wrong version": func(m map[string]any) { cfg("image", pinned)(m); cfg("image_version", "0.0.1")(m) },
		"image/no version":    cfg("image", pinned),
		"image/version only":  cfg("image_version", version),
		// segments
		"set/lower-case":  set("start_segment", strings.ToLower("00000002000000000000000A")),
		"set/24 with NUL": set("stop_segment", "00000002000000000000000\x00"),
		"set/replicated":  set("replicated", true),
		"set/listed_at":   set("listed_at", "2026-12-01T00:00:00Z"),
		// names, roles, settings
		"name/65":            proj("name", strings.Repeat("a", 65)),
		"name/leading space": proj("name", " demo"),
		"name/non-ascii":     proj("name", "démo"),
		"roles/17": proj("user_roles", func() []any {
			var l []any
			for i := range 17 {
				l = append(l, "r"+strings.Repeat("x", i))
			}
			return l
		}()),
		"roles/upper":          proj("user_roles", []any{"App"}),
		"roles/hyphen":         proj("user_roles", []any{"app-user"}),
		"roles/digit":          proj("user_roles", []any{"1app"}),
		"roles/64 chars":       proj("user_roles", []any{strings.Repeat("a", 64)}),
		"roles/empty":          proj("user_roles", []any{""}),
		"roles/twice":          proj("user_roles", []any{"app", "app"}),
		"roles/pg_":            proj("user_roles", []any{"pg_monitor"}),
		"roles/supapace_":      proj("user_roles", []any{"supapace_x"}),
		"roles/anon":           proj("user_roles", []any{"anon"}),
		"settings/allow list":  proj("settings", map[string]any{"pooler": map[string]any{"allow_list": []any{"10.0.0.0/8"}}}),
		"settings/unknown":     proj("settings", map[string]any{"debug": true}),
		"settings/rate burst":  proj("settings", map[string]any{"rate": map[string]any{"rps": 10, "burst": 1000}}),
		"settings/sockets":     proj("settings", map[string]any{"services": map[string]any{"realtime": map[string]any{"max_sockets": 1 << 20}}}),
		"settings/null":        proj("settings", nil),
		"settings/backup hour": proj("settings", map[string]any{"backup": map[string]any{"hour": 24}}),
		// principals
		"member/newline subject": func(m map[string]any) { elem(m, "members")["subject"] = "ali\nce" },
		"member/tab issuer":      func(m map[string]any) { elem(m, "members")["issuer"] = "https://iss\tuer" },
		"member/non-ascii":       func(m map[string]any) { elem(m, "members")["subject"] = "alicé" },
		"member/256 bytes":       func(m map[string]any) { elem(m, "members")["subject"] = strings.Repeat("a", 256) },
		// an extra member, with no token or revocation of its own
		"member/extra newline":   extraMember(func(e map[string]any) { e["subject"] = "ze\nd" }),
		"member/extra empty":     extraMember(func(e map[string]any) { e["issuer"] = "" }),
		"member/extra 256 bytes": extraMember(func(e map[string]any) { e["subject"] = strings.Repeat("z", 256) }),
		"member/extra role":      extraMember(func(e map[string]any) { e["role"] = "admin" }),
		"member/extra duplicate": func(m map[string]any) { m["members"] = append(m["members"].([]any), maps.Clone(elem(m, "members"))) },
		"token/of no member": func(m map[string]any) {
			e := maps.Clone(elem(m, "mcp_tokens"))
			e["id"], e["subject"] = "00000000000000ab", "zed"
			m["mcp_tokens"] = append(m["mcp_tokens"].([]any), e)
		},
		// revocations
		"revoke/one second ahead": func(m map[string]any) {
			elem(m, "revocations")["not_before"] = time.Now().Add(2 * time.Second).UTC().Format(time.RFC3339Nano)
		},
		"revoke/same member twice": func(m map[string]any) {
			v := m["revocations"].([]any)
			m["revocations"] = append(v, v[0])
		},
		"revoke/member of another issuer": func(m map[string]any) {
			elem(m, "revocations")["issuer"] = "https://other.test"
		},
	}
	pt := t
	dst := bystanderTarget(pt, src)
	for _, name := range slices.Sorted(func(y func(string) bool) {
		for k := range refuse {
			if !y(k) {
				return
			}
		}
	}) {
		t.Run(name, func(t *testing.T) {
			b := setBody(t, raw, refuse[name])
			before := tableDigests(t, dst, "")
			err := NewRecords(dst, kekB).ImportBody(ctx, r, b, ImportOptions{Loc: "node-a"})
			if err == nil {
				dst = bystanderTarget(pt, src)
				t.Fatal("DEFECT: imported")
			}
			if !errors.Is(err, ErrConflict) && !strings.Contains(err.Error(), "unknown field") {
				t.Errorf("refused, but not by the body check: %v", err)
			}
			if d := diffSnap(before, tableDigests(t, dst, "")); len(d) > 0 {
				t.Fatalf("refused (%v), but tables changed: %v", err, d)
			}
		})
	}
	// The caller's ref: out of shape, or another; the body's bound and trailing bytes.
	for name, c := range map[string]struct {
		ref string
		b   []byte
	}{
		"arg ref dot-dot":   {"../../etc/passwd000", raw},
		"arg ref empty":     {"", raw},
		"arg ref upper":     {strings.ToUpper(r), raw},
		"arg ref other":     {ref(2), raw},
		"one byte over cap": {r, append(slices.Clone(raw), bytes.Repeat([]byte{' '}, maxImportBody-len(raw)+1)...)},
		"trailing value":    {r, append(slices.Clone(raw), "{}"...)},
		"trailing garbage":  {r, append(slices.Clone(raw), " x"...)},
		"trailing null":     {r, append(slices.Clone(raw), "\nnull"...)},
		"two bodies":        {r, append(slices.Clone(raw), raw...)},
	} {
		t.Run(name, func(t *testing.T) {
			before := tableDigests(t, dst, "")
			if err := NewRecords(dst, kekB).ImportBody(ctx, c.ref, c.b, ImportOptions{Loc: "node-a"}); err == nil {
				dst = bystanderTarget(pt, src)
				t.Fatal("DEFECT: imported")
			}
			if d := diffSnap(before, tableDigests(t, dst, "")); len(d) > 0 {
				t.Fatalf("tables changed: %v", d)
			}
		})
	}
	// Controls: exactly the cap (whitespace after the value), the pinned
	// image at its version; the set arrives neither replicated nor listed.
	b := setBody(t, raw, func(m map[string]any) { cfg("image", pinned)(m); cfg("image_version", version)(m) })
	atCap := append(b, bytes.Repeat([]byte{'\n'}, maxImportBody-len(b))...)
	if len(atCap) != maxImportBody {
		t.Fatalf("built %d bytes", len(atCap))
	}
	must(t, NewRecords(dst, kekB).ImportBody(ctx, r, atCap, ImportOptions{Loc: "node-a"}))
	p, err := dst.GetProject(ctx, r)
	must(t, err)
	if p.Config.Image != pinned || p.Config.ImageVersion != version {
		t.Fatalf("image = %q %q", p.Config.Image, p.Config.ImageVersion)
	}
	if n := count(t, dst, "select count(*) from backup_set where subject = $1 and not replicated and listed_at is null", r); n != 1 {
		t.Fatal("the carried set arrived replicated or listed")
	}
	if _, _, err := NewRecords(dst, kekB).WriteRecord(ctx, r, recSet, &bytes.Buffer{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the target writes a record of a set it has not listed: %v", err)
	}
}

// A body may name as its member a principal who is a member only of another
// project here, and revoke him; the revocation never lies after the import.
func TestImportBody_RevocationOfABorrowedMember(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	dst := bystanderTarget(t, src)
	b := setBody(t, recExport(t, src, r), func(m map[string]any) {
		m["members"] = append(m["members"].([]any), map[string]any{"issuer": recIss, "subject": "dave", "role": "read_only", "added_at": "2026-12-01T00:00:00Z"})
		m["revocations"] = append(m["revocations"].([]any), map[string]any{"issuer": recIss, "subject": "dave",
			"not_before": time.Now().UTC().Format(time.RFC3339Nano)})
	})
	must(t, NewRecords(dst, kekB).ImportBody(ctx, r, b, ImportOptions{Loc: "node-a"}))
	if n := count(t, dst, "select count(*) from principal_revocation where subject = 'dave' and not_before > now()"); n != 0 {
		t.Fatal("a revocation dated after the import")
	}
	if n := count(t, dst, "select count(*) from mcp_token where id = $1", byToken); n != 1 {
		t.Fatal("the import removed another project's MCP token")
	}
}

// Over a row: a waiting purge is passed only on a moved row; the caller's
// import operation only when it is open, of kind import and of this ref.
func TestImportBody_OpIDMore(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	imp := func(dst *Store, op int64) error {
		return NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a", OpID: op})
	}
	for _, st := range []string{"fenced", "aborted"} {
		dst := bystanderTarget(t, src)
		rowState(t, dst, r, st, "", false)
		opOf(t, dst, r, "purge", "pending")
		before := tableDigests(t, dst, "")
		wantErr(t, imp(dst, 0), ErrConflict)
		if d := diffSnap(before, tableDigests(t, dst, "")); len(d) > 0 {
			t.Fatalf("%s: tables changed: %v", st, d)
		}
	}
	dst := bystanderTarget(t, src)
	rowState(t, dst, r, "importing", "", false)
	done := opOf(t, dst, r, "import", "done")
	wantErr(t, imp(dst, done), ErrRefExists)
	otherRef := opOf(t, dst, ref(byRef), "import", "running")
	wantErr(t, imp(dst, otherRef), ErrRefExists)
	restart := opOf(t, dst, r, "restart", "running")
	wantErr(t, imp(dst, restart), ErrRefExists)
	// The control: the caller's own open import.
	sqlExec(t, dst, "update operation set state = 'done' where id = $1", restart)
	must(t, imp(dst, opOf(t, dst, r, "import", "waiting_job")))
}

// A create that rolls back leaves the ref free: the waiting import then goes
// through. One that commits a row in a state an import may replace still
// refuses it: a row made meanwhile is never taken over.
func TestImportBody_RacesACreateMore(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	for _, c := range []struct {
		state  string
		commit bool
	}{{"provisioning", false}, {"aborted", true}} {
		t.Run(c.state, func(t *testing.T) {
			dst := bystanderTarget(t, src)
			tx, err := dst.pool.Begin(ctx)
			must(t, err)
			defer tx.Rollback(ctx)
			_, err = tx.Exec(ctx, `insert into project (ref, name, node_id, state, epoch, mem_mb, pids)
				values ($1, 'created', (select min(id) from node), $2, (select epoch from cp_meta), 768, 576)`, r, c.state)
			must(t, err)
			done := make(chan error, 1)
			go func() { done <- NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"}) }()
			deadline := time.Now().Add(20 * time.Second)
			for count(t, dst, `select count(*) from pg_stat_activity where datname = current_database()
					and wait_event_type = 'Lock' and query like 'insert into project %'`) == 0 {
				select {
				case err := <-done:
					t.Fatalf("the import finished (%v) before the create ended", err)
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("the import never waited on the create's row")
				}
				time.Sleep(20 * time.Millisecond)
			}
			if c.commit {
				must(t, tx.Commit(ctx))
				wantErr(t, <-done, ErrRefExists)
				if p, _ := dst.GetProject(ctx, r); p.Name != "created" || p.State != c.state {
					t.Fatalf("row = %+v", p)
				}
				return
			}
			must(t, tx.Rollback(ctx))
			must(t, <-done)
			if p, _ := dst.GetProject(ctx, r); p.State != "importing" {
				t.Fatalf("row = %+v", p)
			}
		})
	}
}

// Info versions and object rows whose hash is not a SHA-256 refuse the
// record, as a missing one does; CheckRecord says so and writes nothing.
func TestWriteRecord_BadHashLengths(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	rec := NewRecords(src, kekA)
	for name, q := range map[string]string{
		"object 31 bytes": "update offsite_object set sha256 = substring(sha256 from 2) where subject = $1 and key like 'archive/%history'",
		"info empty hash": "update offsite_info_version set sha256 = '' where subject = $1 and name = 'backup.info'",
		"info newest empty version": `insert into offsite_info_version (subject, name, version_id, sha256, uploaded_at)
			values ($1, 'archive.info', '', sha256('x'), now() + interval '1 hour')`,
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := src.pool.Begin(ctx)
			must(t, err)
			_, err = tx.Exec(ctx, q, r)
			must(t, err)
			must(t, tx.Commit(ctx))
			defer func() {
				sqlExec(t, src, "delete from offsite_info_version where subject = $1 and version_id = ''", r)
				sqlExec(t, src, "update offsite_info_version set sha256 = $2 where subject = $1 and name = 'backup.info'", r, bytes.Repeat([]byte{7}, 32))
				sqlExec(t, src, "update offsite_object set sha256 = $2 where subject = $1 and key like 'archive/%history'", r, bytes.Repeat([]byte{1}, 32))
			}()
			if err := rec.CheckRecord(ctx, r, recSet); !errors.Is(err, ErrRecordUnhashed) {
				t.Fatalf("CheckRecord = %v", err)
			}
			var buf bytes.Buffer
			if _, _, err := rec.WriteRecord(ctx, r, recSet, &buf); !errors.Is(err, ErrRecordUnhashed) || buf.Len() != 0 {
				t.Fatalf("WriteRecord = %v, %d bytes", err, buf.Len())
			}
		})
	}
	must(t, rec.CheckRecord(ctx, r, recSet))
	for _, s := range []string{"20991231-000000F", "../x", ""} {
		if err := rec.CheckRecord(ctx, r, s); !errors.Is(err, ErrNotFound) {
			t.Errorf("CheckRecord of set %q = %v", s, err)
		}
	}
	if err := rec.CheckRecord(ctx, ref(77), recSet); !errors.Is(err, ErrNotFound) {
		t.Errorf("CheckRecord of an unknown ref = %v", err)
	}
}

// Without secrets nothing opens under the body's ref: the outer ref alone
// must still be the caller's, or the row would be written under another ref.
func TestImportBody_OuterRefWithoutSecrets(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	dst := bystanderTarget(t, src)
	b := setBody(t, recExport(t, src, r), func(m map[string]any) {
		m["ref"] = ref(3)
		m["secrets"] = []any{}
	})
	before := tableDigests(t, dst, "")
	if err := NewRecords(dst, kekB).ImportBody(ctx, r, b, ImportOptions{Loc: "node-a"}); err == nil {
		t.Fatalf("imported; projects: %d", count(t, dst, "select count(*) from project where ref = $1", ref(3)))
	}
	if d := diffSnap(before, tableDigests(t, dst, "")); len(d) > 0 {
		t.Fatalf("tables changed: %v", d)
	}
}

// An expired MCP token is dropped, not written, even one whose member the
// body does not carry.
func TestImportBody_ExpiredTokenDropped(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	dst := bystanderTarget(t, src)
	b := setBody(t, recExport(t, src, r), func(m map[string]any) {
		e := elem(m, "mcp_tokens")
		e["created_at"], e["expires_at"] = "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"
		m["mcp_tokens"] = append(m["mcp_tokens"].([]any), map[string]any{"id": "00000000000000aa", "issuer": recIss, "subject": "nobody",
			"role": "owner", "hash": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "created_at": "2026-01-01T00:00:00Z",
			"expires_at": "2026-01-02T00:00:00Z", "read_only": false})
	})
	must(t, NewRecords(dst, kekB).ImportBody(ctx, r, b, ImportOptions{Loc: "node-a"}))
	if n := count(t, dst, "select count(*) from mcp_token where ref = $1", r); n != 0 {
		t.Fatalf("%d expired MCP tokens written", n)
	}
}

// A store with two node rows is not one node's: the import refuses it.
func TestImportBody_TwoNodeRowsRefused(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	dst := targetStore(t, src)
	sqlExec(t, dst, `insert into node select (jsonb_populate_record(null::node, to_jsonb(n) || jsonb_build_object('id', n.id || '-2'))).* from node n`)
	if err := NewRecords(dst, kekB).ImportBody(ctx, r, recExport(t, src, r), ImportOptions{Loc: "node-a"}); err == nil {
		t.Fatal("imported into a store of two nodes")
	}
	if n := count(t, dst, "select count(*) from project"); n != 0 {
		t.Fatalf("%d project rows", n)
	}
}

// The node's caps of a dashboard file — member rows, MCP token rows, live
// revocations — hold for an import: exactly at a cap it goes through, one
// over it is refused and nothing changes.
func TestImportBody_DashboardCaps(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	by := ref(byRef)
	for _, c := range []struct {
		name string
		fill func(dst *Store, over int)
	}{
		{"members", func(dst *Store, over int) {
			have := count(t, dst, "select count(*) from member")
			sqlExec(t, dst, `insert into member (ref, issuer, subject, role) select $1, 'https://fill.test', 's' || i, 'read_only'
				from generate_series(1, $2) i`, by, dashfile.MaxMemberRows-2-have+over)
		}},
		{"tokens", func(dst *Store, over int) {
			n := dashfile.MaxMCPTokenRows - 1 - count(t, dst, "select count(*) from mcp_token") + over
			sqlExec(t, dst, `insert into member (ref, issuer, subject, role) select $1, 'https://fill.test', 's' || i, 'read_only'
				from generate_series(1, $2) i`, by, n)
			sqlExec(t, dst, `insert into mcp_token (id, ref, issuer, subject, role, hash, expires_at)
				select lpad(to_hex(i), 16, '0'), $1, 'https://fill.test', 's' || i, 'read_only', sha256(i::text::bytea), now() + interval '1 day'
				from generate_series(1, $2) i`, by, n)
		}},
		{"revocations", func(dst *Store, over int) {
			have := count(t, dst, "select count(*) from principal_revocation")
			sqlExec(t, dst, `insert into principal_revocation (issuer, subject, not_before) select 'https://fill.test', 's' || i, now()
				from generate_series(1, $1) i`, dashfile.MaxRevocations-2-have+over)
		}},
	} {
		for _, over := range []int{1, 0} {
			t.Run(fmt.Sprintf("%s/over=%d", c.name, over), func(t *testing.T) {
				dst := bystanderTarget(t, src)
				c.fill(dst, over)
				before := tableDigests(t, dst, "")
				err := NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"})
				if over == 0 {
					must(t, err)
					return
				}
				wantErr(t, err, ErrConflict)
				if d := diffSnap(before, tableDigests(t, dst, "")); len(d) > 0 {
					t.Fatalf("tables changed: %v", d)
				}
			})
		}
	}
}

// A replaced row's placement is not kept: only the row an import itself
// made keeps its uid and slice.
func TestImportBody_ReplacedRowPlacementCleared(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	for _, st := range []string{"moved", "fenced", "aborted"} {
		dst := bystanderTarget(t, src)
		rowState(t, dst, r, st, "node-b", false)
		sqlExec(t, dst, "update project set uid = 4243, subnet_index = 9 where ref = $1", r)
		must(t, NewRecords(dst, kekB).ImportBody(ctx, r, recExport(t, src, r), ImportOptions{Loc: "node-a"}))
		p, err := dst.GetProject(ctx, r)
		must(t, err)
		if p.UID != nil || p.SubnetIndex != nil {
			t.Fatalf("%s: the replaced row keeps uid %v slice %v", st, p.UID, p.SubnetIndex)
		}
	}
}

// WriteRecord's byte bound, at and one over: exactly fleet.MaxRecord bytes
// is written, one more is refused and nothing is written.
func TestWriteRecord_ByteBoundExact(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	rec := NewRecords(src, kekA)
	var base bytes.Buffer
	_, _, err := rec.WriteRecord(ctx, r, recSet, &base)
	must(t, err)
	prefix := "backup/" + r + "-1/" + recSet + "/pg_data/base/4/"
	const keyLen, lineLen = 560, 1600 // a line: key, tab, version, tab, 64 hex, tab, "1", newline
	pad := keyLen - len(prefix) - 7
	fill := func(extra int) {
		sqlExec(t, src, "delete from offsite_object where subject = $1 and key like $2", r, prefix+"%")
		need := fleet.MaxRecord - base.Len() + extra
		n, rest := need/lineLen-1, need%lineLen+lineLen
		ver := func(line int) int { return line - keyLen - 69 }
		sqlExec(t, src, `insert into offsite_object (subject, key, size, sha256, version_id, uploaded_at, launch)
			select $1, $2 || lpad(i::text, 7, '0') || repeat('p', $3::int), 1, sha256('x'), repeat('v', case when i = 0 then $5::int else $4::int end), now(), 1
			from generate_series(0, $6::int) i`, r, prefix, pad, ver(lineLen), ver(rest), n)
	}
	fill(0)
	var buf bytes.Buffer
	if _, _, err := rec.WriteRecord(ctx, r, recSet, &buf); err != nil || buf.Len() != fleet.MaxRecord {
		t.Fatalf("at the bound: %d bytes, %v", buf.Len(), err)
	}
	fill(1)
	buf.Reset()
	if _, _, err := rec.WriteRecord(ctx, r, recSet, &buf); err == nil || buf.Len() != 0 {
		t.Fatalf("one byte over: %d bytes written, %v", buf.Len(), err)
	}
	if err := rec.CheckRecord(ctx, r, recSet); err != nil {
		t.Logf("CheckRecord over the byte bound: %v", err)
	}
}

// A differential's record holds its own files and those of the full it is
// taken against, and no other set's.
func TestWriteRecord_Differential(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	st := r + "-1"
	diff := recSet + "_20261201-010000D"
	other := recOld + "_20261130-010000D"
	now := time.Now().UTC()
	job := opsJob(t, src, r, "backup", "done", 30, now, "")
	sqlExec(t, src, `insert into backup_set (subject, label, tli, start_segment, stop_segment, start_lsn, stop_lsn,
			start_at, stop_at, job_id, replicated, listed_at)
		values ($1, $2, 2, $3, $3, '0/6000028', '0/7000000', $4, $4, $5, true, $4)`, r, diff, recSeg(2, 5), now.Add(2*time.Hour), job)
	recObject(t, src, r, "backup/"+st+"/"+diff+"/backup.manifest", 1)
	recObject(t, src, r, "backup/"+st+"/"+other+"/backup.manifest", 1)
	var buf bytes.Buffer
	_, _, err := NewRecords(src, kekA).WriteRecord(ctx, r, diff, &buf)
	must(t, err)
	s := buf.String()
	for _, want := range []string{"/" + diff + "/backup.manifest", "/" + recSet + "/backup.manifest", "/" + recSet + "/pg_data/base/1/1.zst"} {
		if !strings.Contains(s, want) {
			t.Errorf("the differential's record lacks %s:\n%s", want, s)
		}
	}
	for _, bad := range []string{"/" + other + "/", "/" + recOld + "/"} {
		if strings.Contains(s, bad) {
			t.Errorf("the differential's record holds %s", bad)
		}
	}
}

// A set row whose start segment is out of shape has no record (and no panic).
func TestWriteRecord_BadStartSegment(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	for _, seg := range []string{"", "0000000200", strings.Repeat("0", 25)} {
		sqlExec(t, src, "update backup_set set start_segment = $2 where subject = $1 and label = $3", r, seg, recSet)
		var buf bytes.Buffer
		if _, _, err := NewRecords(src, kekA).WriteRecord(ctx, r, recSet, &buf); err == nil || buf.Len() != 0 {
			t.Errorf("start segment %q: %v, %d bytes", seg, err, buf.Len())
		}
	}
}

// endless yields well-formed rows in key order forever, counting its bytes.
type endless struct {
	i, n int64
	buf  []byte
}

func (e *endless) Read(p []byte) (int, error) {
	if len(e.buf) == 0 {
		e.buf = fmt.Appendf(nil, "k%09d\t%s\t-\t1\n", e.i, strings.Repeat("v", 380))
		e.i++
	}
	n := copy(p, e.buf)
	e.buf = e.buf[n:]
	e.n += int64(n)
	return n, nil
}

// A sender that never stops is read no further than the record's bound.
func TestLoadRecord_EndlessSender(t *testing.T) {
	ctx := context.Background()
	dst, r, _, _ := recordTarget(t)
	e := &endless{}
	before := foreignDigest(t, dst)
	if _, err := NewRecords(dst, kekB).LoadRecord(ctx, r, "node-a", e, fleet.Hash{}); err == nil {
		t.Fatal("loaded an endless record")
	}
	if e.n > fleet.MaxRecord+1 {
		t.Fatalf("read %d bytes of an endless record, bound %d", e.n, fleet.MaxRecord)
	}
	if foreignDigest(t, dst) != before {
		t.Fatal("rows changed")
	}
}

// A bad name refused for what it is, even where the body agrees with it:
// the argument ref is checked on its own, and the set label is checked on
// its own, not only against the other copy the body carries.
func TestImportBody_SelfConsistentBadNames(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	dst := bystanderTarget(t, src)
	before := tableDigests(t, dst, "")
	for _, bad := range []string{"../", strings.ToUpper(r)} {
		b := setBody(t, raw, func(m map[string]any) { m["ref"] = bad; sub(m, "project")["ref"] = bad })
		wantErr(t, NewRecords(dst, kekB).ImportBody(ctx, bad, b, ImportOptions{Loc: "node-a"}), ErrBadRef)
	}
	for _, bad := range []string{"../x", "20261201-000000f", recSet + "_x"} {
		b := setBody(t, raw, func(m map[string]any) { m["set"] = bad; sub(m, "backup_set")["label"] = bad })
		wantErr(t, NewRecords(dst, kekB).ImportBody(ctx, r, b, ImportOptions{Loc: "node-a"}), ErrConflict)
	}
	if d := diffSnap(before, tableDigests(t, dst, "")); len(d) > 0 {
		t.Fatalf("tables changed: %v", d)
	}
}

// extraMember appends a copy of the body's first member, changed by f.
func extraMember(f func(e map[string]any)) func(m map[string]any) {
	return func(m map[string]any) {
		e := maps.Clone(elem(m, "members"))
		e["subject"] = "zed"
		f(e)
		m["members"] = append(m["members"].([]any), e)
	}
}
