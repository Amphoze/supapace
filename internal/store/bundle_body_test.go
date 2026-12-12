package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/secrets"
)

// The import body is written by another node: authentic, not honest. Every
// member is mutated in turn; a refused body must leave the target's tables
// as they were, and a body that is taken must touch nothing of any other
// project or principal, nor stop the node from admitting another project.

const (
	byRef   = 7 // a bystander project on the target
	newRef  = 8 // a project created on the target after an import
	byToken = "fedcba9876543210"
)

// snapshot is one digest per public table of its rows; with skip set, the
// rows of that project (ref or subject column) and the revocations of the
// carried members are left out.
func tableDigests(t *testing.T, s *Store, skip string) map[string]string {
	t.Helper()
	ctx := context.Background()
	rows, err := s.pool.Query(ctx, `select t.table_name::text,
			exists (select 1 from information_schema.columns c where c.table_schema = 'public' and c.table_name = t.table_name and c.column_name = 'ref'),
			exists (select 1 from information_schema.columns c where c.table_schema = 'public' and c.table_name = t.table_name and c.column_name = 'subject')
		from information_schema.tables t where t.table_schema = 'public' and t.table_type = 'BASE TABLE' order by 1`)
	must(t, err)
	type tbl struct {
		name     string
		ref, sub bool
	}
	var ts []tbl
	for rows.Next() {
		var x tbl
		must(t, rows.Scan(&x.name, &x.ref, &x.sub))
		ts = append(ts, x)
	}
	must(t, rows.Err())
	out := map[string]string{}
	for _, x := range ts {
		where, args := "", []any{}
		if skip != "" {
			switch {
			case x.name == "principal_revocation":
				where = " where not (x.issuer = $1 and x.subject in ('alice', 'bob'))"
				args = append(args, recIss)
			case x.ref:
				where, args = " where x.ref is distinct from $1", append(args, skip)
			case x.sub:
				where, args = " where x.subject is distinct from $1", append(args, skip)
			}
		}
		var d string
		must(t, s.pool.QueryRow(ctx, `select count(*)::text || ':' || coalesce(md5(string_agg(x::text, E'\n' order by x::text)), '-')
			from `+x.name+` x`+where, args...).Scan(&d))
		out[x.name] = d
	}
	return out
}

func diffSnap(a, b map[string]string) []string {
	var d []string
	for k, v := range a {
		if b[k] != v {
			d = append(d, k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			d = append(d, k)
		}
	}
	slices.Sort(d)
	return d
}

// bystanderTarget is a target store holding a bystander project with a
// secret, members, an MCP token and a revocation of its own.
func bystanderTarget(t *testing.T, src *Store) *Store {
	t.Helper()
	ctx := context.Background()
	dst := targetStore(t, src)
	by := newActive(t, dst, byRef)
	n, w, err := secrets.WrapDEK(kekB, by, bytes.Repeat([]byte{0x11}, 32))
	must(t, err)
	must(t, dst.PutDEK(ctx, by, dekKEKID, n, w))
	must(t, dst.PutSecret(ctx, by, "jwt_secret", []byte("n"), []byte("bystander")))
	must(t, dst.EnsureBackupState(ctx, by))
	sqlExec(t, dst, "insert into member (ref, issuer, subject, role) values ($1, $2, 'dave', 'owner'), ($1, $2, 'alice', 'developer')", by, recIss)
	sqlExec(t, dst, "insert into principal_revocation (issuer, subject, not_before) values ($1, 'dave', now() - interval '2 hours')", recIss)
	sqlExec(t, dst, "insert into mcp_project (ref) values ($1)", by)
	sqlExec(t, dst, `insert into mcp_token (id, ref, issuer, subject, role, hash, expires_at) values ($1, $2, $3, 'dave', 'owner', $4, now() + interval '1 day')`,
		byToken, by, recIss, bytes.Repeat([]byte{6}, 32))
	return dst
}

// nodeHealthy: the imported project is placed, as its import does next;
// then the node still lists its projects and admits a new one.
func nodeHealthy(t *testing.T, s *Store, imported string) error {
	t.Helper()
	ctx := context.Background()
	if imported != "" {
		// Whatever step places an importing project, Place's admission is
		// what it passes.
		if _, err := s.pool.Exec(ctx, "update project set state = 'provisioning' where ref = $1", imported); err != nil {
			return err
		}
		_, err := s.Place(ctx, imported)
		if _, err2 := s.pool.Exec(ctx, "update project set state = 'importing' where ref = $1", imported); err2 != nil {
			return err2
		}
		if err != nil {
			return fmt.Errorf("Place of the imported project: %w", err)
		}
	}
	if _, err := s.ListProjects(ctx); err != nil {
		return fmt.Errorf("ListProjects: %w", err)
	}
	if _, err := s.CreateProject(ctx, NewProject{Ref: ref(newRef), Name: "later", Config: defaultConfig}); err != nil {
		return fmt.Errorf("CreateProject: %w", err)
	}
	if _, err := s.Place(ctx, ref(newRef)); err != nil {
		return fmt.Errorf("Place of a project created after the import: %w", err)
	}
	return nil
}

func sub(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }
func elem(m map[string]any, k string) map[string]any {
	return m[k].([]any)[0].(map[string]any)
}

type mutation struct {
	f      func(m map[string]any)
	raw    func([]byte) []byte
	refuse bool // false: may be taken, if it harms nothing else
}

func TestImportBody_BadBody(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, dek := recSource(t, src)
	raw := recExport(t, src, r)
	other := ref(2)
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	setRef := func(v any) func(map[string]any) {
		return func(m map[string]any) { m["ref"] = v; sub(m, "project")["ref"] = v }
	}
	n2, ct2, err := secrets.Seal(dek, other, "jwt_secret", []byte("value of jwt_secret"))
	must(t, err)
	muts := map[string]mutation{
		// format and schema
		"format/string":   {f: func(m map[string]any) { m["format"] = "1" }, refuse: true},
		"format/missing":  {f: func(m map[string]any) { delete(m, "format") }, refuse: true},
		"format/next":     {f: func(m map[string]any) { m["format"] = bodyFormat + 1 }, refuse: true},
		"format/negative": {f: func(m map[string]any) { m["format"] = -1 }, refuse: true},
		"schema/string":   {f: func(m map[string]any) { m["schema"] = "9" }, refuse: true},
		"schema/missing":  {f: func(m map[string]any) { delete(m, "schema") }, refuse: true},
		"schema/zero":     {f: func(m map[string]any) { m["schema"] = 0 }, refuse: true},
		"schema/negative": {f: func(m map[string]any) { m["schema"] = -1 }, refuse: true},
		"schema/next":     {f: func(m map[string]any) { m["schema"] = schemaVersion + 1 }, refuse: true},
		"schema/huge":     {f: func(m map[string]any) { m["schema"] = 1e300 }, refuse: true},
		"schema/older":    {f: func(m map[string]any) { m["schema"] = schemaVersion - 1 }},
		// 10: the browser log-out's, before the fleet's tables; older, so read.
		"schema/10": {f: func(m map[string]any) { m["schema"] = 10 }},
		// ref, inside and outside
		"ref/missing":        {f: func(m map[string]any) { delete(m, "ref") }, refuse: true},
		"ref/number":         {f: setRef(5), refuse: true},
		"ref/empty":          {f: setRef(""), refuse: true},
		"ref/dotdot":         {f: setRef("../../../../etc/pass"), refuse: true},
		"ref/slash":          {f: setRef("proj/00000000000001"), refuse: true},
		"ref/nul":            {f: setRef(r[:19] + "\x00"), refuse: true},
		"ref/quote":          {f: setRef(r[:19] + "'"), refuse: true},
		"ref/newline":        {f: setRef(r[:19] + "\n"), refuse: true},
		"ref/upper":          {f: setRef(strings.ToUpper(r)), refuse: true},
		"ref/long":           {f: setRef(r + "0"), refuse: true},
		"ref/other-both":     {f: setRef(other), refuse: true}, // the secrets were sealed to r
		"ref/inside-only":    {f: func(m map[string]any) { sub(m, "project")["ref"] = other }, refuse: true},
		"ref/outside-only":   {f: func(m map[string]any) { m["ref"] = other }, refuse: true},
		"project/missing":    {f: func(m map[string]any) { delete(m, "project") }, refuse: true},
		"project/null":       {f: func(m map[string]any) { m["project"] = nil }, refuse: true},
		"project/string":     {f: func(m map[string]any) { m["project"] = "x" }, refuse: true},
		"project/unknown":    {f: func(m map[string]any) { sub(m, "project")["uid"] = 1 }, refuse: true},
		"top/unknown":        {f: func(m map[string]any) { m["functions"] = []any{} }, refuse: true},
		"secret/unknown":     {f: func(m map[string]any) { elem(m, "secrets")["kek_id"] = "x" }, refuse: true},
		"set/missing":        {f: func(m map[string]any) { delete(m, "set") }, refuse: true},
		"set/empty":          {f: func(m map[string]any) { m["set"] = ""; sub(m, "backup_set")["label"] = "" }, refuse: true},
		"set/other":          {f: func(m map[string]any) { m["set"] = recOld }, refuse: true},
		"set/dotdot-both":    {f: func(m map[string]any) { m["set"] = "../x"; sub(m, "backup_set")["label"] = "../x" }, refuse: true},
		"set/newline-both":   {f: func(m map[string]any) { m["set"] = recSet + "\n"; sub(m, "backup_set")["label"] = recSet + "\n" }, refuse: true},
		"backup_set/missing": {f: func(m map[string]any) { delete(m, "backup_set") }, refuse: true},
		// project members
		"name/number":         {f: func(m map[string]any) { sub(m, "project")["name"] = 5 }, refuse: true},
		"name/nul":            {f: func(m map[string]any) { sub(m, "project")["name"] = "a\x00b" }, refuse: true},
		"name/newline":        {f: func(m map[string]any) { sub(m, "project")["name"] = "a\nb" }, refuse: true},
		"name/huge":           {f: func(m map[string]any) { sub(m, "project")["name"] = strings.Repeat("a", 1<<20) }, refuse: true},
		"name/quotes":         {f: func(m map[string]any) { sub(m, "project")["name"] = `a'b"c` }, refuse: true},
		"user_roles/string":   {f: func(m map[string]any) { sub(m, "project")["user_roles"] = "x" }, refuse: true},
		"user_roles/reserved": {f: func(m map[string]any) { sub(m, "project")["user_roles"] = []any{"supabase_admin"} }, refuse: true},
		"user_roles/service":  {f: func(m map[string]any) { sub(m, "project")["user_roles"] = []any{"service_role"} }, refuse: true},
		"created_at/garbage":  {f: func(m map[string]any) { sub(m, "project")["created_at"] = "yesterday" }, refuse: true},
		"conns/string":        {f: func(m map[string]any) { sub(m, "project")["conns"] = "40" }, refuse: true},
		"conns/negative":      {f: func(m map[string]any) { sub(m, "project")["conns"] = -100000 }, refuse: true},
		"conns/huge":          {f: func(m map[string]any) { sub(m, "project")["conns"] = 1 << 40 }, refuse: true},
		"settings/string":     {f: func(m map[string]any) { sub(m, "project")["settings"] = "x" }, refuse: true},
		"settings/array":      {f: func(m map[string]any) { sub(m, "project")["settings"] = []any{1} }, refuse: true},
		"settings/illtyped":   {f: func(m map[string]any) { sub(m, "project")["settings"] = map[string]any{"rate": "fast"} }, refuse: true},
		"svc_admit/string":    {f: func(m map[string]any) { sub(m, "project")["svc_admit"] = "x" }, refuse: true},
		"svc_admit/negative": {f: func(m map[string]any) {
			sub(m, "project")["svc_admit"] = map[string]any{"realtime": map[string]any{"mem_mb": -1 << 20, "pids": -1 << 20}}
		}, refuse: true},
		"svc_admit/illtyped": {f: func(m map[string]any) {
			sub(m, "project")["svc_admit"] = map[string]any{"realtime": map[string]any{"mem_mb": "lots", "pids": 1}}
		}, refuse: true},
		"config/string":         {f: func(m map[string]any) { sub(m, "project")["config"] = "x" }, refuse: true},
		"config/unknown":        {f: func(m map[string]any) { sub(sub(m, "project"), "config")["bogus"] = 1 }, refuse: true},
		"config/mem-negative":   {f: func(m map[string]any) { sub(sub(m, "project"), "config")["mem_mb"] = -100000 }, refuse: true},
		"config/mem-huge":       {f: func(m map[string]any) { sub(sub(m, "project"), "config")["mem_mb"] = 1 << 40 }, refuse: true},
		"config/quota-negative": {f: func(m map[string]any) { sub(sub(m, "project"), "config")["disk_quota_mb"] = -1 }, refuse: true},
		"config/guc-forbidden": {f: func(m map[string]any) {
			sub(sub(m, "project"), "config")["guc"] = map[string]any{"archive_command": "x"}
		}},
		"config/image": {f: func(m map[string]any) {
			sub(sub(m, "project"), "config")["image"] = "x/y@sha256:" + strings.Repeat("ab", 32)
		}},
		"owner_epoch/negative": {f: func(m map[string]any) { sub(m, "project")["owner_epoch"] = -1 }},
		// the DEK and the secrets
		"dek/missing":      {f: func(m map[string]any) { delete(m, "dek") }, refuse: true},
		"dek/short":        {f: func(m map[string]any) { m["dek"] = b64(dek[:16]) }, refuse: true},
		"dek/long":         {f: func(m map[string]any) { m["dek"] = b64(append(slices.Clone(dek), 0)) }, refuse: true},
		"dek/not-base64":   {f: func(m map[string]any) { m["dek"] = "!!!" }, refuse: true},
		"dek/another":      {f: func(m map[string]any) { m["dek"] = b64(bytes.Repeat([]byte{3}, 32)) }, refuse: true},
		"secrets/string":   {f: func(m map[string]any) { m["secrets"] = "x" }, refuse: true},
		"secret/renamed":   {f: func(m map[string]any) { elem(m, "secrets")["name"] = "service_key" }, refuse: true},
		"secret/no-name":   {f: func(m map[string]any) { elem(m, "secrets")["name"] = "" }, refuse: true},
		"secret/nonce":     {f: func(m map[string]any) { elem(m, "secrets")["nonce"] = b64(make([]byte, 12)) }, refuse: true},
		"secret/cipher":    {f: func(m map[string]any) { elem(m, "secrets")["ciphertext"] = b64([]byte("not this")) }, refuse: true},
		"secret/other-ref": {f: func(m map[string]any) { e := elem(m, "secrets"); e["nonce"], e["ciphertext"] = b64(n2), b64(ct2) }, refuse: true},
		"secret/duplicate": {f: func(m map[string]any) { m["secrets"] = append(m["secrets"].([]any), m["secrets"].([]any)[0]) }, refuse: true},
		"secrets/missing":  {f: func(m map[string]any) { delete(m, "secrets") }},
		// keys
		"key/class":     {f: func(m map[string]any) { elem(m, "keys")["class"] = "root" }, refuse: true},
		"key/duplicate": {f: func(m map[string]any) { m["keys"] = append(m["keys"].([]any), m["keys"].([]any)[0]) }, refuse: true},
		"key/jwk-text":  {f: func(m map[string]any) { elem(m, "keys")["jwk"] = "x" }},
		// backup rows
		"timeline/zero":      {f: func(m map[string]any) { elem(m, "timelines")["tli"] = 0 }, refuse: true},
		"timeline/negative":  {f: func(m map[string]any) { elem(m, "timelines")["tli"] = -1 }, refuse: true},
		"timeline/huge":      {f: func(m map[string]any) { elem(m, "timelines")["tli"] = 1 << 40 }, refuse: true},
		"timeline/duplicate": {f: func(m map[string]any) { m["timelines"] = append(m["timelines"].([]any), m["timelines"].([]any)[0]) }, refuse: true},
		"timeline/state":     {f: func(m map[string]any) { elem(m, "timelines")["state"] = "promoted" }, refuse: true},
		"gap/cause":          {f: func(m map[string]any) { elem(m, "gaps")["cause"] = "bogus" }, refuse: true},
		"gap/segment":        {f: func(m map[string]any) { elem(m, "gaps")["first_segment"] = "../../x" }},
		"point/name":         {f: func(m map[string]any) { elem(m, "restore_points")["name"] = "../x" }, refuse: true},
		"point/lsn":          {f: func(m map[string]any) { elem(m, "restore_points")["lsn"] = "zz" }, refuse: true},
		"point/duplicate": {f: func(m map[string]any) {
			m["restore_points"] = append(m["restore_points"].([]any), m["restore_points"].([]any)[0])
		}, refuse: true},
		"set/tli-zero":     {f: func(m map[string]any) { sub(m, "backup_set")["tli"] = 0 }, refuse: true},
		"set/start-empty":  {f: func(m map[string]any) { sub(m, "backup_set")["start_segment"] = "" }, refuse: true},
		"set/start-dotdot": {f: func(m map[string]any) { sub(m, "backup_set")["start_segment"] = "../../../../../../../../x" }, refuse: true},
		"set/stop-short":   {f: func(m map[string]any) { sub(m, "backup_set")["stop_segment"] = "1" }, refuse: true},
		"set/lsn":          {f: func(m map[string]any) { sub(m, "backup_set")["start_lsn"] = "zz" }, refuse: true},
		// members, MCP and revocations
		"member/role":           {f: func(m map[string]any) { elem(m, "members")["role"] = "admin" }, refuse: true},
		"member/issuer-empty":   {f: func(m map[string]any) { elem(m, "members")["issuer"] = "" }, refuse: true},
		"member/duplicate":      {f: func(m map[string]any) { m["members"] = append(m["members"].([]any), m["members"].([]any)[0]) }, refuse: true},
		"token/id-of-another":   {f: func(m map[string]any) { elem(m, "mcp_tokens")["id"] = byToken }, refuse: true},
		"token/hash-of-another": {f: func(m map[string]any) { elem(m, "mcp_tokens")["hash"] = b64(bytes.Repeat([]byte{6}, 32)) }, refuse: true},
		"token/no-member":       {f: func(m map[string]any) { elem(m, "mcp_tokens")["subject"] = "dave" }, refuse: true},
		"token/id-shape":        {f: func(m map[string]any) { elem(m, "mcp_tokens")["id"] = "../x" }, refuse: true},
		"mcp_enabled/garbage":   {f: func(m map[string]any) { m["mcp_enabled_at"] = "soon" }, refuse: true},
		"revoke/bystander": {f: func(m map[string]any) {
			m["revocations"] = append(m["revocations"].([]any), map[string]any{"issuer": recIss, "subject": "dave", "not_before": "2100-01-01T00:00:00Z"})
		}},
		"revoke/stranger": {f: func(m map[string]any) {
			m["revocations"] = append(m["revocations"].([]any), map[string]any{"issuer": "https://other.test", "subject": "mallory", "not_before": "2100-01-01T00:00:00Z"})
		}},
		// the bytes themselves
		"bytes/duplicate-key": {raw: func(b []byte) []byte { return append([]byte(`{"ref":"`+other+`",`), b[1:]...) }},
		"bytes/trailing":      {raw: func(b []byte) []byte { return append(slices.Clone(b), []byte(`{"ref":"x"}`)...) }},
		"bytes/empty":         {raw: func([]byte) []byte { return nil }, refuse: true},
		"bytes/null":          {raw: func([]byte) []byte { return []byte("null") }, refuse: true},
	}
	pt := t
	dst := bystanderTarget(pt, src)
	names := slices.Sorted(func(yield func(string) bool) {
		for k := range muts {
			if !yield(k) {
				return
			}
		}
	})
	for _, name := range names {
		c := muts[name]
		t.Run(name, func(t *testing.T) {
			b := raw
			if c.f != nil {
				b = setBody(t, raw, c.f)
			}
			if c.raw != nil {
				b = c.raw(raw)
			}
			before := tableDigests(t, dst, "")
			err := NewRecords(dst, kekB).ImportBody(ctx, r, b, ImportOptions{Loc: "node-a"})
			if err != nil {
				if d := diffSnap(before, tableDigests(t, dst, "")); len(d) > 0 {
					t.Errorf("refused (%v), but tables changed: %v", err, d)
				}
				return
			}
			defer func() { dst = bystanderTarget(pt, src) }()
			if c.refuse {
				t.Errorf("DEFECT: imported")
			}
			if d := diffSnap(before, tableDigests(t, dst, r)); len(d) > 0 {
				t.Errorf("DEFECT: the import changed rows of another project or principal in %v", d)
			}
			if err := nodeHealthy(t, dst, r); err != nil {
				t.Errorf("DEFECT: after the import the node no longer works: %v", err)
			}
		})
	}
	// The control: the untouched body imports into the same target.
	before := tableDigests(t, dst, r)
	must(t, NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"}))
	if d := diffSnap(before, tableDigests(t, dst, r)); len(d) > 0 {
		t.Fatalf("the honest import changed %v", d)
	}
	must(t, nodeHealthy(t, dst, r))
}

// rowState puts r on dst in state (moved_to set when movedTo is), with
// earlier rows of each table an import clears, and optionally an open
// operation.
func rowState(t *testing.T, dst *Store, r, state, movedTo string, open bool) {
	t.Helper()
	ctx := context.Background()
	op := mustCreate(t, dst, r)
	if !open {
		must(t, dst.StartOperation(ctx, op))
		must(t, dst.FinishOperation(ctx, op, "done", ""))
	}
	n, w, err := secrets.WrapDEK(kekB, r, bytes.Repeat([]byte{1}, 32))
	must(t, err)
	must(t, dst.PutDEK(ctx, r, dekKEKID, n, w))
	must(t, dst.PutSecret(ctx, r, "old_secret", []byte("n"), []byte("old")))
	must(t, dst.EnsureBackupState(ctx, r))
	recObject(t, dst, r, "archive/old", 9)
	sqlExec(t, dst, "insert into offsite_info_version (subject, name, version_id, sha256, uploaded_at) values ($1, 'archive.info', 'old', $2, now())", r, bytes.Repeat([]byte{9}, 32))
	sqlExec(t, dst, "insert into backup_timeline (subject, tli, state, launch) values ($1, 9, 'abandoned', 0)", r)
	sqlExec(t, dst, "insert into backup_gap (subject, cause, first_segment, last_segment) values ($1, 'quarantine', 'a', 'b')", r)
	sqlExec(t, dst, "insert into backup_notice (subject, code) values ($1, 'old')", r)
	sqlExec(t, dst, "insert into restore_point (ref, name, lsn, tli) values ($1, 'old-point', '0/1', 1)", r)
	sqlExec(t, dst, "insert into project_key (ref, kid, class, jwk) values ($1, 'old-kid', 'anon', '{}')", r)
	sqlExec(t, dst, "insert into member (ref, issuer, subject, role) values ($1, $2, 'zed', 'owner')", r, recIss)
	sqlExec(t, dst, "insert into readonly_cleanup (ref, due) values ($1, now())", r)
	sqlExec(t, dst, "insert into mcp_project (ref) values ($1)", r)
	sqlExec(t, dst, `insert into mcp_token (id, ref, issuer, subject, role, hash, expires_at)
		values ('00000000000000ee', $1, $2, 'zed', 'owner', sha256('zed'), now() + interval '1 day')`, r, recIss)
	sqlExec(t, dst, "insert into function (ref, slug, version, verify_jwt, sha256, bytes) values ($1, 'old-fn', 1, true, $2, 1)", r, strings.Repeat("0", 64))
	oldJob := opsJob(t, dst, r, "backup", "done", 999999, time.Now(), "")
	sqlExec(t, dst, `insert into backup_set (subject, label, tli, start_segment, stop_segment, start_lsn, stop_lsn, start_at, stop_at, job_id)
		values ($1, '20250101-000000F', 1, $2, $2, '0/1', '0/2', now(), now(), $3)`, r, recSeg(1, 1), oldJob)
	sqlExec(t, dst, `update project set state = $2, moved_to = nullif($3, ''), owner_epoch = 5, deleted_at = case when $2 in ('deleted', 'purged') then now() end,
		read_only_since = now(), storage_read_only = true where ref = $1`, r, state, movedTo)
}

func TestImportBody_EveryExistingRowState(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	for _, st := range []string{"provisioning", "active", "restarting", "restoring", "deleting", "deleted", "purged", "aborted",
		"parked", "moved", "importing", "fenced"} {
		for _, movedTo := range []string{"", "node-b"} {
			for _, open := range []bool{false, true} {
				replaced := st == "moved" || st == "fenced" || st == "aborted" || st == "purged" && movedTo != ""
				t.Run(fmt.Sprintf("%s/%s/open=%v", st, movedTo, open), func(t *testing.T) {
					dst := bystanderTarget(t, src)
					rowState(t, dst, r, st, movedTo, open)
					before := tableDigests(t, dst, "")
					err := NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"})
					switch {
					case !replaced:
						wantErr(t, err, ErrRefExists)
					case open:
						wantErr(t, err, ErrConflict)
					default:
						must(t, err)
						var leftover int
						must(t, dst.pool.QueryRow(ctx, `select
							(select count(*) from secret where ref = $1 and name = 'old_secret') +
							(select count(*) from offsite_object where subject = $1) +
							(select count(*) from offsite_info_version where subject = $1) +
							(select count(*) from backup_timeline where subject = $1 and tli = 9) +
							(select count(*) from backup_gap where subject = $1 and first_segment = 'a') +
							(select count(*) from backup_notice where subject = $1) +
							(select count(*) from restore_point where ref = $1 and name = 'old-point') +
							(select count(*) from project_key where ref = $1 and kid = 'old-kid') +
							(select count(*) from member where ref = $1 and subject = 'zed') +
							(select count(*) from readonly_cleanup where ref = $1) +
							(select count(*) from backup_job where subject = $1 and state <> 'done') +
							(select count(*) from mcp_token where ref = $1 and id = '00000000000000ee') +
							(select count(*) from function where ref = $1) +
							(select count(*) from backup_set where subject = $1 and label = '20250101-000000F') +
							(select count(*) from backup_job where subject = $1 and launch = 999999)`, r).Scan(&leftover))
						if leftover != 0 {
							t.Fatalf("%d rows of the earlier life stay", leftover)
						}
						p, err := dst.GetProject(ctx, r)
						must(t, err)
						if p.State != "importing" || p.MovedTo != "" || p.OwnerEpoch != 0 || p.Generation != 1 || p.UID != nil ||
							p.SubnetIndex != nil || p.DeletedAt != nil || p.PurgeAfter != nil {
							t.Fatalf("replaced row = %+v", p)
						}
						var ros, sro bool
						must(t, dst.pool.QueryRow(ctx, "select read_only_since is not null, storage_read_only from project where ref = $1", r).Scan(&ros, &sro))
						if ros || sro {
							t.Fatal("an owed duty of the earlier life stays on the replaced row")
						}
						return
					}
					if d := diffSnap(before, tableDigests(t, dst, "")); len(d) > 0 {
						t.Fatalf("refused, but tables changed: %v", d)
					}
				})
			}
		}
	}
}

// failOn makes the next insert into table fail inside the import's
// transaction, after every earlier table is written.
func failOn(t *testing.T, s *Store, table string) {
	t.Helper()
	sqlExec(t, s, `create or replace function injected_fail() returns trigger language plpgsql as $$
		begin raise exception 'injected failure'; end $$`)
	sqlExec(t, s, "create trigger injected_failure before insert or update on "+table+" for each row execute function injected_fail()")
}

// One transaction: a failure in the last table written leaves nothing, over
// an empty target and over a row being replaced.
func TestImportBody_LateFailureLeavesNothing(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	for _, c := range []struct {
		table string
		over  bool
		drop  bool
	}{
		{"principal_revocation", false, false},
		{"principal_revocation", true, false},
		{"mcp_token", false, false},
		{"backup_set", true, true}, // with members dropped, the last table before revocations
	} {
		t.Run(fmt.Sprintf("%s/over=%v", c.table, c.over), func(t *testing.T) {
			dst := bystanderTarget(t, src)
			if c.over {
				rowState(t, dst, r, "moved", "node-b", false)
			}
			failOn(t, dst, c.table)
			before := tableDigests(t, dst, "")
			err := NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a", DropMembers: c.drop})
			if err == nil || !strings.Contains(err.Error(), "injected failure") {
				t.Fatalf("import = %v, want the injected failure", err)
			}
			if d := diffSnap(before, tableDigests(t, dst, "")); len(d) > 0 {
				t.Fatalf("tables changed after a failed import: %v", d)
			}
			// The control: without the failure the same import goes through.
			sqlExec(t, dst, "drop trigger injected_failure on "+c.table)
			must(t, NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a", DropMembers: c.drop}))
		})
	}
}

// A create of the same ref that commits while an import is between its read
// of the row and its insert: the import must not take over the created row.
func TestImportBody_RacesACreate(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	dst := bystanderTarget(t, src)

	tx, err := dst.pool.Begin(ctx)
	must(t, err)
	defer tx.Rollback(ctx)
	var node string
	var epoch int64
	must(t, tx.QueryRow(ctx, "select (select min(id) from node), (select epoch from cp_meta)").Scan(&node, &epoch))
	_, err = tx.Exec(ctx, `insert into project (ref, name, node_id, state, epoch, mem_mb, pids) values ($1, 'created', $2, 'provisioning', $3, 768, 576)`, r, node, epoch)
	must(t, err)
	var op int64
	must(t, tx.QueryRow(ctx, `insert into operation (ref, kind, state, step, params, epoch, generation)
		values ($1, 'create', 'pending', '1', '{}', $2, 1) returning id`, r, epoch).Scan(&op))

	done := make(chan error, 1)
	go func() { done <- NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"}) }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var waiting int
		must(t, dst.pool.QueryRow(ctx, `select count(*) from pg_stat_activity
			where datname = current_database() and wait_event_type = 'Lock' and query like 'insert into project %'`).Scan(&waiting))
		if waiting > 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("the import finished (%v) before the create committed", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the import never waited on the create's row")
		}
		time.Sleep(20 * time.Millisecond)
	}
	must(t, tx.Commit(ctx))
	err = <-done
	p, gerr := dst.GetProject(ctx, r)
	must(t, gerr)
	if err == nil || p.State != "provisioning" || p.Name != "created" {
		t.Fatalf("DEFECT: the import (err %v) took over a row created meanwhile with its create operation %d open: state %s, name %q",
			err, op, p.State, p.Name)
	}
}

// Two imports of one ref at once: one wins, the other changes nothing.
func TestImportBody_Concurrent(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	raw := recExport(t, src, r)
	dst := bystanderTarget(t, src)
	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- NewRecords(dst, kekB).ImportBody(ctx, r, raw, ImportOptions{Loc: "node-a"}) }()
	}
	e1, e2 := <-errs, <-errs
	if (e1 == nil) == (e2 == nil) {
		t.Fatalf("both or neither imported: %v, %v", e1, e2)
	}
	if n := count(t, dst, "select count(*) from secret where ref = $1", r); n != 2 {
		t.Fatalf("secrets = %d", n)
	}
	if n := count(t, dst, "select count(*) from backup_job where subject = $1", r); n != 1 {
		t.Fatalf("backup jobs = %d", n)
	}
}

// The export carries only the rows a move needs and opens under nothing but
// the source's KEK; a later set that is not listed, or removed, is not the
// one carried.
func TestExportBody_SetChoice(t *testing.T) {
	ctx := context.Background()
	src := newStore(t, testConfig())
	r, _ := recSource(t, src)
	now := time.Now().UTC().Add(48 * time.Hour)
	for i, q := range []string{
		"listed_at = null", "offsite_removed_at = now()",
	} {
		label := fmt.Sprintf("2026120%d-000000F", 5+i)
		job := opsJob(t, src, r, "backup", "done", int64(20+i), now, "")
		sqlExec(t, src, `insert into backup_set (subject, label, tli, start_segment, stop_segment, start_lsn, stop_lsn,
				start_at, stop_at, job_id, replicated, listed_at)
			values ($1, $2, 2, $3, $3, '0/6000028', '0/7000000', $4, $4, $5, true, $4)`, r, label, recSeg(2, 9), now, job)
		sqlExec(t, src, "update backup_set set "+q+" where subject = $1 and label = $2", r, label)
	}
	var b map[string]any
	must(t, json.Unmarshal(recExport(t, src, r), &b))
	if b["set"] != recSet {
		t.Fatalf("carried set = %v, want %s", b["set"], recSet)
	}
	// None left: ErrNotFound.
	sqlExec(t, src, "update backup_set set listed_at = null where subject = $1", r)
	if _, err := NewRecords(src, kekA).ExportBody(ctx, r); !errors.Is(err, ErrNotFound) {
		t.Fatalf("export with no set off-site: %v", err)
	}
	if _, err := NewRecords(src, kekA).ExportBody(ctx, "../etc"); !errors.Is(err, ErrBadRef) {
		t.Fatalf("export of a bad ref: %v", err)
	}
	if _, err := NewRecords(src, kekA).ExportBody(ctx, ref(99)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("export of an unknown ref: %v", err)
	}
}
