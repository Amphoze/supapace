//go:build reach && dash

package reach

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

// adminPost posts body as JSON to the admin API's path over its socket:
// the status and the answer.
func adminPost(t testing.TB, path string, body any) (int, []byte) {
	t.Helper()
	c := http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", paths.AdminSock())
		}}}
	b, _ := json.Marshal(body)
	r, err := c.Post("http://supapace"+path, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer r.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(r.Body, maxOutput))
	return r.StatusCode, out
}

// TestDash34_RemovalKeepsPassword: a member's removal keeps the shared
// postgres password unless the change asks to rotate it. On a node with a
// pooler: a developer removed by the CLI's default and from the Team page
// leaves the old password connecting through the pooler in both modes, no
// re-key operation is made, and the answer says db_still_valid; an owner
// lowered to developer keeps it without that sentence; asking both to keep
// and to rotate is refused by the CLI and the admin API, and a rotation
// with the role kept by the API, with nothing changed; --rotate-db-password refuses the old password within seconds; a
// read_only member's removal still re-keys the read-only login by default.
// On a node without a pooler no database password is named at all.
func TestDash34_RemovalKeepsPassword(t *testing.T) {
	needDash(t)
	S := fixtureScratch(t)
	newest := func() int64 { return dashNewestOp(t, S.Ref).ID }
	if poolerLabel(t) == "" {
		memberOn(t, S.Ref, "reach-keep-dev-0", dashcfg.RoleDeveloper)
		before := newest()
		d, out, code := memberCLI(t, "member", "remove", S.Ref, "--subject", "reach-keep-dev-0")
		if code != 0 || d.DBPassword != nil || d.DBStillValid != nil || newest() != before {
			t.Errorf("a developer's removal without a pooler: exit %d, a database password named %v, an operation made %v: %s",
				code, d.DBPassword != nil || d.DBStillValid != nil, newest() != before, brief(out))
		}
		return
	}
	needPooler(t)
	old := connection(t, S.Ref, dashcfg.RoleOwner, "session").Password
	roOld := connection(t, S.Ref, dashcfg.RoleReadOnly, "session").Password
	connects := func(what, pw string) {
		t.Helper()
		if s, x := dashPoolLogins(t, S.Ref, pw); s != nil || x != nil {
			t.Errorf("%s: the postgres password no longer connects (session %s, transaction %s)", what,
				dashMask(fmt.Sprint(s), pw), dashMask(fmt.Sprint(x), pw))
		}
	}
	noOperation := func(what string, before int64) {
		t.Helper()
		time.Sleep(5 * time.Second)
		if op := dashNewestOp(t, S.Ref); op.ID != before {
			t.Errorf("%s made operation %d (%s)", what, op.ID, op.Kind)
		}
	}
	kept := func(what string, d memberDoc, out string, code int, stillValid bool) {
		t.Helper()
		if code != 0 || d.DBPassword == nil || !d.DBPassword.Kept || d.DBPassword.Login != "postgres" || d.DBPassword.OperationID != 0 {
			t.Fatalf("%s: exit %d, want the postgres password kept: %s", what, code, brief(out))
		}
		if (d.DBStillValid != nil) != stillValid {
			t.Errorf("%s: db_still_valid present %v, want %v", what, d.DBStillValid != nil, stillValid)
		} else if stillValid && (!strings.Contains(*d.DBStillValid, "stays valid") || !strings.Contains(*d.DBStillValid, dashDBResetHint)) {
			t.Errorf("%s: db_still_valid does not say the password stays valid and how to change it: %s", what, *d.DBStillValid)
		}
	}

	// The CLI's default: kept, said, nothing submitted.
	memberOn(t, S.Ref, "reach-keep-dev-1", dashcfg.RoleDeveloper)
	before := newest()
	d, out, code := memberCLI(t, "member", "remove", S.Ref, "--subject", "reach-keep-dev-1")
	kept("the CLI's removal of a developer", d, out, code, true)
	t.Logf("RECORD the CLI's removal of a developer: db_still_valid %q", *d.DBStillValid)
	noOperation("the CLI's removal of a developer", before)
	connects("after the CLI's removal of a developer", old)

	// An owner lowered to developer still uses the login: kept, not said.
	memberOn(t, S.Ref, "reach-keep-owner", dashcfg.RoleOwner)
	before = newest()
	d, out, code = memberCLI(t, "member", "set-role", S.Ref, "--subject", "reach-keep-owner", "--role", "developer", "--keep-service-key")
	kept("an owner lowered to developer", d, out, code, false)
	noOperation("an owner lowered to developer", before)

	// The Team page: removed_key_db, nothing submitted.
	gatewayHasIssuer(t, "_")
	if out, code := dashAdminCLI(t, "add", dashAdminSub); code != 0 {
		t.Fatalf("dashboard admin add: exit %d: %s", code, brief(out))
	}
	t.Cleanup(func() { dashAdminCLI(t, "remove", dashAdminSub) })
	admin := signIn(t, "_", dashAdminSub)
	dashTeamUntil(t, "the Team page", admin, func(b string) bool { return b != "" })
	memberOn(t, S.Ref, "reach-keep-dev-2", dashcfg.RoleDeveloper)
	before = newest()
	dashChange(t, admin, dashFormToken(admin), S.Ref, "reach-keep-dev-2", "none", "removed_key_db", "")
	noOperation("the Team page's removal of a developer", before)
	connects("after the Team page's removal of a developer", old)

	// Keep and rotate at once: refused by the CLI and the API, nothing changed.
	memberOn(t, S.Ref, "reach-keep-dev-3", dashcfg.RoleDeveloper)
	before = newest()
	if _, out, code := memberCLI(t, "member", "remove", S.Ref, "--subject", "reach-keep-dev-3", "--keep-db-password", "--rotate-db-password"); code != 2 {
		t.Errorf("the CLI with both flags: exit %d, want 2: %s", code, brief(out))
	}
	st, b := adminPost(t, "/v1/projects/"+S.Ref+"/members/remove", map[string]any{
		"issuer": issuer(t).Iss, "subject": "reach-keep-dev-3", "keep_db_password": true, "rotate_db_password": true})
	var refusal struct{ Code, Message string }
	json.Unmarshal(b, &refusal)
	if st != http.StatusBadRequest || refusal.Code != "bad_request" {
		t.Errorf("the admin API with both fields: %d %s %q, want 400 bad_request", st, refusal.Code, refusal.Message)
	}
	t.Logf("RECORD both at once: the API's %d %s %q", st, refusal.Code, refusal.Message)
	// A rotation the change does not owe (the role kept) is refused too.
	_, errOut, code := dashCLIAll(t, "member", "set-role", S.Ref, "--subject", "reach-keep-dev-3", "--role", "developer", "--rotate-db-password")
	if code != 1 || !strings.Contains(errOut, "refused: 400 bad_request: rotate_db_password goes with a removal or a lowered role") {
		t.Errorf("--rotate-db-password with the role kept: exit %d: %s", code, brief(errOut))
	}
	t.Logf("RECORD --rotate-db-password with the role kept: exit %d: %s", code, strings.TrimSpace(errOut))
	if got := dashRole(t, S.Ref, issuer(t).Iss, "reach-keep-dev-3"); got != dashcfg.RoleDeveloper {
		t.Errorf("after the refusals the member is %q, want developer", got)
	}
	noOperation("the refused changes", before)
	connects("after the refused changes", old)

	// --rotate-db-password: the old password is refused within seconds.
	since := time.Now()
	d, out, code = memberCLI(t, "member", "remove", S.Ref, "--subject", "reach-keep-dev-3", "--rotate-db-password")
	if code != 0 || d.DBPassword == nil || d.DBPassword.Kept || d.DBPassword.Login != "postgres" || d.DBStillValid != nil {
		t.Fatalf("member remove --rotate-db-password: exit %d: %s", code, brief(out))
	}
	took := dashOldRefused(t, S.Ref, old, since, 30*time.Second)
	t.Logf("RECORD with --rotate-db-password the old password is refused at the pooler %v after the removal", took.Round(100*time.Millisecond))
	fresh := connection(t, S.Ref, dashcfg.RoleOwner, "session").Password
	if fresh == old {
		t.Errorf("after --rotate-db-password project connection prints the old password")
	}
	connects("the rotated password", fresh)

	// A read_only member's removal re-keys the read-only login by default
	// (queued behind the rotation above while it settles); postgres stays.
	memberOn(t, S.Ref, "reach-keep-ro", dashcfg.RoleReadOnly)
	at := time.Now()
	d, out, code = memberCLI(t, "member", "remove", S.Ref, "--subject", "reach-keep-ro")
	if code != 0 || d.DBPassword == nil || d.DBPassword.Kept || d.DBPassword.Login != dashcfg.LoginRO || d.DBStillValid != nil {
		t.Fatalf("a read_only member's removal: exit %d, want the read-only login re-keyed: %s", code, brief(out))
	}
	t.Logf("RECORD a read_only member's removal: re-key of %s, queued %v", d.DBPassword.Login, d.DBPassword.Queued)
	if !waitUntil(settleBound(t), func() bool {
		time.Sleep(10 * time.Second)
		return pooledLogin(t, S.Ref, dashcfg.LoginRO, roOld, poolcfg.SessionPort) != nil
	}) {
		t.Errorf("the read-only login's old password still connects %v after the removal", settleBound(t))
	} else {
		t.Logf("RECORD the read-only login's old password refused %v after the removal", time.Since(at).Round(time.Second))
	}
	dashUnban(t, S.Ref)
	connects("after the read_only member's removal", fresh)
}
