package store

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// What a move does with each table and each column of project. A table or a
// project column missing here fails the guard: decide whether it travels
// before a migration adds it.
const (
	carried    = "carried"              // in the exported body
	record     = "record"               // in the source's signed record, loaded into foreign_object
	rebuilt    = "rebuilt"              // made again on the target
	nodeLocal  = "node-local"           // stays behind
	notCarried = "not carried"          // the operator is told (Storage refused, functions deployed again)
	owedDuty   = "owed duty"            // the move is refused while it is set
	perColumn  = "by column of project" // project: see catalogueProject
)

var catalogueTables = map[string]string{
	"cp_meta": nodeLocal, "node": nodeLocal, "project": perColumn, "operation": nodeLocal,
	"project_dek": carried, "secret": carried, "project_key": carried,
	"backup_state": rebuilt, "backup_job": nodeLocal, "backup_set": carried, "backup_timeline": carried,
	"backup_gap": carried, "backup_notice": nodeLocal, "restore_point": carried,
	"offsite_object": record, "offsite_info_version": record,
	"member": carried, "principal_revocation": carried, "mcp_project": carried, "mcp_token": carried,
	"dashboard_issuer": nodeLocal, "slice_hold": nodeLocal, "alert": nodeLocal, "issuance": nodeLocal,
	"fleet_token": nodeLocal, "foreign_object": nodeLocal,
	"browser_logout":   nodeLocal, // a person's log-out on this node's dashboard, of no project
	"readonly_cleanup": owedDuty, "function": notCarried,
}

var catalogueProject = map[string]string{
	"ref": carried, "name": carried, "config": carried, "user_roles": carried, "created_at": carried,
	"settings": carried, "conns": carried, "svc_admit": carried, "owner_epoch": carried,
	"node_id": rebuilt, "state": rebuilt, "epoch": rebuilt, "generation": rebuilt, "applied_gen": rebuilt,
	"uid": rebuilt, "subnet_index": rebuilt, "mem_mb": rebuilt, "pids": rebuilt, "slot_op": rebuilt,
	"functions_asleep": rebuilt, "moved_to": rebuilt, "keep_until": rebuilt, "admitted_epoch": rebuilt,
	"storage_read_only": notCarried, "storage_sign_kid": notCarried,
	"read_only_since": owedDuty, "rekey_pending": owedDuty, "deleted_at": owedDuty, "purge_after": owedDuty,
}

func catalogueNames(t *testing.T, s *Store, q string) []string {
	t.Helper()
	rows, err := s.pool.Query(context.Background(), q)
	must(t, err)
	var out []string
	for rows.Next() {
		var n string
		must(t, rows.Scan(&n))
		out = append(out, n)
	}
	must(t, rows.Err())
	return out
}

func checkClassified(t *testing.T, what string, got []string, m map[string]string) {
	t.Helper()
	for _, n := range got {
		if _, ok := m[n]; !ok {
			t.Errorf("%s %q is not classified: decide whether a move carries it", what, n)
		}
	}
	for n := range m {
		if !slices.Contains(got, n) {
			t.Errorf("%s %q is classified but not in the catalogue", what, n)
		}
	}
}

func TestCatalogue_EveryTableAndProjectColumnClassified(t *testing.T) {
	s := newStore(t, testConfig())
	checkClassified(t, "table", catalogueNames(t, s,
		"select table_name::text from information_schema.tables where table_schema = 'public'"), catalogueTables)
	checkClassified(t, "project column", catalogueNames(t, s,
		"select column_name::text from information_schema.columns where table_schema = 'public' and table_name = 'project'"),
		catalogueProject)

	// The body carries exactly the project columns classified as carried.
	var tags, want []string
	ty := reflect.TypeOf(carriedProject{})
	for i := range ty.NumField() {
		tags = append(tags, strings.Split(ty.Field(i).Tag.Get("json"), ",")[0])
	}
	for c, class := range catalogueProject {
		if class == carried {
			want = append(want, c)
		}
	}
	slices.Sort(tags)
	slices.Sort(want)
	if !slices.Equal(tags, want) {
		t.Fatalf("the body's project fields are %v, the carried columns %v", tags, want)
	}
}

// The guard's control: a table it does not know fails it.
func TestCatalogue_UnknownTableFails(t *testing.T) {
	s := newStore(t, testConfig())
	sqlExec(t, s, "create table carried_nowhere (x int)")
	got := catalogueNames(t, s, "select table_name::text from information_schema.tables where table_schema = 'public'")
	var missing []string
	for _, n := range got {
		if _, ok := catalogueTables[n]; !ok {
			missing = append(missing, n)
		}
	}
	if !slices.Equal(missing, []string{"carried_nowhere"}) {
		t.Fatalf("unclassified = %v, want [carried_nowhere]", missing)
	}
}

// catalogueCarriedColumns pins the columns of each carried table besides
// project: a column a migration adds fails the test until the body carries
// it, or it is written down here as not carried, with the reason beside it.
var catalogueCarriedColumns = map[string]string{
	"backup_gap.id": rebuilt, "backup_gap.subject": carried, "backup_gap.cause": carried, "backup_gap.first_segment": carried,
	"backup_gap.last_segment": carried, "backup_gap.detail": carried, "backup_gap.at": carried,
	"backup_set.subject": carried, "backup_set.label": carried, "backup_set.tli": carried,
	"backup_set.start_segment": carried, "backup_set.stop_segment": carried, "backup_set.start_lsn": carried,
	"backup_set.stop_lsn": carried, "backup_set.start_at": carried, "backup_set.stop_at": carried,
	"backup_set.job_id": rebuilt, "backup_set.replicated": rebuilt, "backup_set.listed_at": rebuilt, // this node's own copy sets them
	"backup_set.expired_local_at": nodeLocal, "backup_set.offsite_removed_at": nodeLocal, // only a set not removed is carried
	"backup_timeline.subject": carried, "backup_timeline.tli": carried, "backup_timeline.state": carried,
	"backup_timeline.created_at": carried, "backup_timeline.launch": rebuilt, "backup_timeline.op_id": nodeLocal,
	"mcp_project.ref": carried, "mcp_project.enabled_at": carried,
	"mcp_token.id": carried, "mcp_token.ref": carried, "mcp_token.issuer": carried, "mcp_token.subject": carried,
	"mcp_token.role": carried, "mcp_token.hash": carried, "mcp_token.created_at": carried, "mcp_token.expires_at": carried,
	"mcp_token.read_only": carried,
	"member.ref":          carried, "member.issuer": carried, "member.subject": carried, "member.role": carried, "member.added_at": carried,
	"principal_revocation.issuer": carried, "principal_revocation.subject": carried, "principal_revocation.not_before": carried,
	"project_dek.ref": carried, "project_dek.kek_id": rebuilt, "project_dek.nonce": rebuilt, "project_dek.wrapped": rebuilt, // re-wrapped here
	"project_dek.destroyed_at": notCarried, // a destroyed key refuses the export
	"project_key.ref":          carried, "project_key.kid": carried, "project_key.class": carried, "project_key.jwk": carried,
	"project_key.created_at": carried,
	"restore_point.ref":      carried, "restore_point.name": carried, "restore_point.lsn": carried, "restore_point.tli": carried,
	"restore_point.created_at": carried,
	"secret.ref":               carried, "secret.name": carried, "secret.nonce": carried, "secret.ciphertext": carried, "secret.created_at": carried,
}

func TestCatalogue_CarriedTableColumnsPinned(t *testing.T) {
	s := newStore(t, testConfig())
	var got []string
	for tbl, class := range catalogueTables {
		if class != carried || tbl == "project" {
			continue
		}
		for _, c := range catalogueNames(t, s, "select column_name::text from information_schema.columns where table_schema = 'public' and table_name = '"+tbl+"'") {
			got = append(got, tbl+"."+c)
		}
	}
	slices.Sort(got)
	checkClassified(t, "column", got, catalogueCarriedColumns)
}
