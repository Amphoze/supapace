package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
)

// foreignDigest: the digest of every foreign_object row.
func foreignDigest(t *testing.T, s *Store) string {
	t.Helper()
	var d string
	must(t, s.pool.QueryRow(context.Background(), `select count(*)::text || ':' || coalesce(md5(string_agg(x::text, E'\n' order by x::text)), '-')
		from foreign_object x`).Scan(&d))
	return d
}

// recordTarget: a target with r imported and a first record loaded at
// node-a, and one row of r at another location.
func recordTarget(t *testing.T) (dst *Store, r string, good []byte, h fleet.Hash) {
	t.Helper()
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ = recSource(t, src)
	var buf bytes.Buffer
	h, _, err := NewRecords(src, kekA).WriteRecord(ctx, r, recSet, &buf)
	must(t, err)
	dst = targetStore(t, src)
	rec := NewRecords(dst, kekB)
	must(t, rec.ImportBody(ctx, r, recExport(t, src, r), ImportOptions{Loc: "node-a"}))
	_, err = rec.LoadRecord(ctx, r, "node-a", bytes.NewReader(buf.Bytes()), h)
	must(t, err)
	one := "zz-other\t-\t-\t1\n"
	_, err = rec.LoadRecord(ctx, r, "node-c", strings.NewReader(one), sha256.Sum256([]byte(one)))
	must(t, err)
	return dst, r, buf.Bytes(), h
}

type failingReader struct{ r io.Reader }

func (f *failingReader) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if err == io.EOF {
		return n, errors.New("connection reset")
	}
	return n, err
}

func TestLoadRecord_BadRecords(t *testing.T) {
	ctx := context.Background()
	dst, r, good, h := recordTarget(t)
	rec := NewRecords(dst, kekB)
	sum := func(b []byte) fleet.Hash { return sha256.Sum256(b) }
	lines := strings.SplitAfter(string(good), "\n")
	lines = lines[:len(lines)-1]
	last := len(lines) - 1
	swapLast := append(append([]string{}, lines[:last-1]...), lines[last], lines[last-1])
	for name, c := range map[string]struct {
		ref, loc string
		body     []byte
		want     fleet.Hash
		rd       func([]byte) io.Reader
	}{
		"last pair reversed":   {body: []byte(strings.Join(swapLast, ""))},
		"unterminated":         {body: bytes.TrimSuffix(good, []byte("\n"))},
		"blank line":           {body: append([]byte("\n"), good...)},
		"carriage return":      {body: bytes.Replace(good, []byte("\n"), []byte("\r\n"), 1)},
		"negative size":        {body: []byte("a\t-\t-\t-1\n")},
		"upper-case hash":      {body: []byte("a\t-\t" + strings.Repeat("A", 64) + "\t1\n")},
		"five fields":          {body: []byte("a\t-\t-\t1\tx\n")},
		"control in key":       {body: []byte("a\x01b\t-\t-\t1\n")},
		"line over its bound":  {body: []byte(strings.Repeat("k", 5000) + "\t-\t-\t1\n")},
		"hash of the good one": {body: append(append([]byte{}, good...), "zzz\t-\t-\t1\n"...), want: h},
		"read error at end":    {body: good, want: h, rd: func(b []byte) io.Reader { return &failingReader{bytes.NewReader(b)} }},
		"loc with dot-dot":     {loc: "../node-a", body: good, want: h},
		"loc upper-case":       {loc: "Node-a", body: good, want: h},
		"loc empty":            {loc: "-", body: good, want: h},
		"ref not here":         {ref: ref(55), body: good, want: h},
	} {
		t.Run(name, func(t *testing.T) {
			want := c.want
			if want == (fleet.Hash{}) {
				want = sum(c.body)
			}
			loc, rr := "node-a", r
			if c.loc == "-" {
				loc = ""
			} else if c.loc != "" {
				loc = c.loc
			}
			if c.ref != "" {
				rr = c.ref
			}
			var rd io.Reader = bytes.NewReader(c.body)
			if c.rd != nil {
				rd = c.rd(c.body)
			}
			before := foreignDigest(t, dst)
			if n, err := rec.LoadRecord(ctx, rr, loc, rd, want); err == nil {
				t.Fatalf("loaded %d rows", n)
			}
			if after := foreignDigest(t, dst); after != before {
				t.Fatalf("foreign rows changed after a refusal: %s -> %s", before, after)
			}
		})
	}
	// The control: the good record again, under its hash, replaces in place.
	before := foreignDigest(t, dst)
	n, err := rec.LoadRecord(ctx, r, "node-a", bytes.NewReader(good), h)
	must(t, err)
	if n != len(lines) || foreignDigest(t, dst) != before {
		t.Fatalf("reloading the same record: %d rows, digest %s -> %s", n, before, foreignDigest(t, dst))
	}
	// An empty record is taken and empties its location only.
	n, err = rec.LoadRecord(ctx, r, "node-a", bytes.NewReader(nil), sum(nil))
	must(t, err)
	if n != 0 || count(t, dst, "select count(*) from foreign_object where subject = $1 and loc = 'node-a'", r) != 0 ||
		count(t, dst, "select count(*) from foreign_object where subject = $1 and loc = 'node-c'", r) != 1 {
		t.Fatal("an empty record did not replace its location alone")
	}
}

// The record's bounds, at and over: rows and bytes.
func TestLoadRecord_AtAndOverBounds(t *testing.T) {
	ctx := context.Background()
	dst, r, _, _ := recordTarget(t)
	rec := NewRecords(dst, kekB)
	load := func(b []byte) (int, error) {
		return rec.LoadRecord(ctx, r, "node-b", bytes.NewReader(b), sha256.Sum256(b))
	}

	var rows bytes.Buffer
	for i := range fleet.MaxRecordRows {
		fmt.Fprintf(&rows, "k%07d\t-\t-\t1\n", i)
	}
	n, err := load(rows.Bytes())
	if err != nil || n != fleet.MaxRecordRows {
		t.Fatalf("a record of exactly %d rows: %d, %v", fleet.MaxRecordRows, n, err)
	}

	// Exactly MaxRecord bytes: keys of 1,000 bytes, version ids filling the line.
	const tail = "\t-\t1\n"
	line := func(i, size int) string {
		k := fmt.Sprintf("k%07d", i) + strings.Repeat("x", 992)
		return k + "\t" + strings.Repeat("v", size-len(k)-1-len(tail)) + tail
	}
	var big strings.Builder
	i := 0
	for ; big.Len()+2*4000 <= fleet.MaxRecord; i++ {
		big.WriteString(line(i, 4000))
	}
	rest := fleet.MaxRecord - big.Len()
	big.WriteString(line(i, rest-rest/2))
	big.WriteString(line(i+1, rest/2))
	at := []byte(big.String())
	if len(at) != fleet.MaxRecord {
		t.Fatalf("built %d bytes", len(at))
	}
	if _, err := load(at); err != nil {
		t.Fatalf("a record of exactly %d bytes: %v", fleet.MaxRecord, err)
	}
	over := []byte(big.String()[:len(at)-rest/2] + line(i+1, rest/2+1))
	before := foreignDigest(t, dst)
	if _, err := load(over); err == nil {
		t.Fatalf("a record of %d bytes was loaded", len(over))
	}
	if foreignDigest(t, dst) != before {
		t.Fatal("a refused record changed the rows")
	}
}

// WriteRecord's bounds: exactly MaxRecordRows rows is written, one more is
// refused with nothing written; above MaxRecord bytes likewise.
func TestWriteRecord_Bounds(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	rec := NewRecords(src, kekA)
	var base bytes.Buffer
	_, have, err := rec.WriteRecord(ctx, r, recSet, &base)
	must(t, err)
	prefix := "backup/" + r + "-1/" + recSet + "/pg_data/base/2/"
	sqlExec(t, src, `insert into offsite_object (subject, key, size, sha256, version_id, uploaded_at, launch)
		select $1, $2 || lpad(i::text, 7, '0'), 1, sha256('x'), 'v', now(), 1 from generate_series(1, $3) i`, r, prefix, fleet.MaxRecordRows-have)
	var buf bytes.Buffer
	h, n, err := rec.WriteRecord(ctx, r, recSet, &buf)
	if err != nil || n != fleet.MaxRecordRows || h != fleet.Hash(sha256.Sum256(buf.Bytes())) {
		t.Fatalf("at the bound: %d rows, %v", n, err)
	}
	// Byte order, strictly increasing: what LoadRecord takes.
	prev := ""
	must(t, jobio.ReadPlan(bytes.NewReader(buf.Bytes()), func(p jobio.PlanRow) error {
		if p.Key <= prev {
			return fmt.Errorf("%q after %q", p.Key, prev)
		}
		prev = p.Key
		return nil
	}))
	sqlExec(t, src, `insert into offsite_object (subject, key, size, sha256, version_id, uploaded_at, launch) values ($1, $2 || 'z', 1, sha256('x'), 'v', now(), 1)`, r, prefix)
	buf.Reset()
	if _, _, err := rec.WriteRecord(ctx, r, recSet, &buf); err == nil || errors.Is(err, ErrRecordUnhashed) || buf.Len() != 0 {
		t.Fatalf("over the row bound: %v, %d bytes written", err, buf.Len())
	}

	// Bytes: 90,000 rows of a 512-byte path and a version id as long.
	sqlExec(t, src, "delete from offsite_object where subject = $1 and key like $2", r, prefix+"%")
	long := strings.Repeat("a", 512-len("base/3/")-7)
	sqlExec(t, src, `insert into offsite_object (subject, key, size, sha256, version_id, uploaded_at, launch)
		select $1, k, 1, sha256('x'), k, now(), 1 from (select $2 || lpad(i::text, 7, '0') k from generate_series(1, 90000) i) s`,
		r, "backup/"+r+"-1/"+recSet+"/pg_data/base/3/"+long)
	buf.Reset()
	if _, n, err := rec.WriteRecord(ctx, r, recSet, &buf); err == nil || errors.Is(err, ErrRecordUnhashed) || buf.Len() != 0 {
		t.Fatalf("over the byte bound: %d rows, %v, %d bytes written", n, err, buf.Len())
	}
}

// What the record leaves out: another stanza, another project, a set not
// completely off-site; which info version: the newest, the higher id on a tie.
func TestWriteRecord_Selection(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	rec := NewRecords(src, kekA)
	st := r + "-1"
	recObject(t, src, r, "archive/"+r+"-2/17-1/00000002.history", 1)
	recObject(t, src, r, "backup/"+st+"/"+recSet+"/pg_data/../../x", 1)
	sqlExec(t, src, `insert into offsite_info_version (subject, name, version_id, sha256, uploaded_at)
		select subject, 'archive.info', 'a9', sha256, uploaded_at from offsite_info_version where subject = $1 and version_id = 'a2'`, r)
	other := newActive(t, src, 3)
	must(t, src.EnsureBackupState(ctx, other))
	recObject(t, src, other, "backup/"+st+"/"+recSet+"/pg_data/base/1/2.zst", 1)
	var buf bytes.Buffer
	_, _, err := rec.WriteRecord(ctx, r, recSet, &buf)
	must(t, err)
	s := buf.String()
	for _, bad := range []string{r + "-2/", "/../", "base/1/2.zst"} {
		if strings.Contains(s, bad) {
			t.Errorf("the record holds %q:\n%s", bad, s)
		}
	}
	if !strings.Contains(s, "/archive.info\ta9\t") {
		t.Errorf("archive.info is not the newest version, the higher id on a tie:\n%s", s)
	}
	if _, _, err := rec.WriteRecord(ctx, other, recSet, &buf); !errors.Is(err, ErrNotFound) {
		t.Errorf("record of another project's set: %v", err)
	}
	sqlExec(t, src, "update backup_set set offsite_removed_at = now() where subject = $1 and label = $2", r, recSet)
	if _, _, err := rec.WriteRecord(ctx, r, recSet, &buf); !errors.Is(err, ErrNotFound) {
		t.Errorf("record of a removed set: %v", err)
	}
	sqlExec(t, src, "update backup_set set offsite_removed_at = null, listed_at = null where subject = $1 and label = $2", r, recSet)
	if _, _, err := rec.WriteRecord(ctx, r, recSet, &buf); !errors.Is(err, ErrNotFound) {
		t.Errorf("record of an unlisted set: %v", err)
	}
}

// The catalogue guard, run as it is, against a catalogue that has a table
// and a project column more: it must fail and name both. An event trigger
// adds them whenever the guard's own store migrates.
const probeEnv = "STORE_CATALOGUE_PROBE"

func TestCatalogue_GuardFailsOnAddedTableAndColumn(t *testing.T) {
	if os.Getenv(probeEnv) != "" {
		t.Skip("inside the probe")
	}
	if noDocker != "" {
		t.Skip(noDocker)
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^TestCatalogueProbe$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), probeEnv+"=1")
	out, err := cmd.CombinedOutput()
	s := string(out)
	if !strings.Contains(s, "probe armed") {
		t.Fatalf("the probe did not run:\n%s", s)
	}
	if err == nil || !strings.Contains(s, `table "carried_nowhere" is not classified`) ||
		!strings.Contains(s, `project column "smuggled" is not classified`) {
		t.Fatalf("the guard passed a catalogue with an unclassified table and column (%v):\n%s", err, s)
	}
}

func TestCatalogueProbe(t *testing.T) {
	if os.Getenv(probeEnv) == "" {
		t.Skip("run by TestCatalogue_GuardFailsOnAddedTableAndColumn")
	}
	s := newStore(t, testConfig())
	sqlExec(t, s, "create schema if not exists probe")
	sqlExec(t, s, `create or replace function probe.add() returns event_trigger language plpgsql as $$
		begin
			if to_regclass('public.project') is not null and not exists (select 1 from information_schema.columns
					where table_schema = 'public' and table_name = 'project' and column_name = 'smuggled') then
				alter table public.project add column smuggled integer;
			end if;
			if to_regclass('public.cp_meta') is not null and to_regclass('public.carried_nowhere') is null then
				create table public.carried_nowhere (x integer);
			end if;
		end $$`)
	sqlExec(t, s, "create event trigger probe_add on ddl_command_end execute function probe.add()")
	t.Log("probe armed")
	TestCatalogue_EveryTableAndProjectColumnClassified(t)
}
