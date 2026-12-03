package dashpush

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/store"
)

// The file carries a project's MCP member only with both switches on; each
// token points at its member's row, in that member's role, never the text.
func TestPush_MCPOnlyWithBothSwitches(t *testing.T) {
	tbl := pushTable()
	at := time.Unix(1800000000, 0)
	h := bytes.Repeat([]byte{0xab}, 32)
	tbl.Projects[0].MCP = true
	tbl.Projects[0].Tokens = []store.MCPToken{
		{ID: "00000000000000a0", Ref: ref1, Issuer: "https://issuer.test", Subject: "user-2", Role: "read_only", Hash: h,
			CreatedAt: at, ExpiresAt: at.Add(time.Hour), ReadOnly: true},
		{ID: "00000000000000a1", Ref: ref1, Issuer: "https://issuer.test", Subject: "user-1", Role: "developer", // stale role
			Hash: bytes.Repeat([]byte{1}, 32), CreatedAt: at, ExpiresAt: at.Add(time.Hour)},
	}
	src := &fakeSource{tbl: tbl}
	p, path := pushEnv(t, src)
	pushOK(t, p)
	if f := pushRead(t, path); f.Projects[ref1].MCP != nil {
		t.Fatal("node switch off: the file carries the MCP member")
	}
	p.cfg.DashboardMCP = true
	pushOK(t, p)
	f := pushRead(t, path)
	m := f.Projects[ref1].MCP
	if m == nil || len(m.Tokens) != 1 || f.Projects[ref2].MCP != nil {
		t.Fatalf("on: %+v / %+v", m, f.Projects[ref2].MCP)
	}
	tk := m.Tokens[0]
	if tk.ID != "00000000000000a0" || tk.Member != 1 || tk.Role != "read_only" || !tk.ReadOnly || tk.SHA256 != hex.EncodeToString(h) ||
		tk.Iat != at.Unix() || tk.Exp != at.Add(time.Hour).Unix() {
		t.Fatalf("token %+v", tk)
	}
	tbl.Projects[0].MCP, tbl.Projects[0].Tokens = false, nil
	src.set(tbl)
	pushOK(t, p)
	if f := pushRead(t, path); f.Projects[ref1].MCP != nil {
		t.Fatal("project switch off: the file carries the MCP member")
	}
}

// A token made after its principal's revocation, in the same second, is not
// before it in the file: both times are whole seconds, rounded the same way.
func TestPush_MCPTokenAfterARevocationInItsSecond(t *testing.T) {
	tbl := pushTable()
	at := time.Unix(1800000000, 0)
	tbl.Revoked = []store.Revocation{{Issuer: "https://issuer.test", Subject: "user-2", NotBefore: at.Add(300 * time.Millisecond)}}
	tbl.Projects[0].MCP = true
	tbl.Projects[0].Tokens = []store.MCPToken{
		{ID: "00000000000000a0", Ref: ref1, Issuer: "https://issuer.test", Subject: "user-2", Role: "read_only",
			Hash: bytes.Repeat([]byte{0xab}, 32), CreatedAt: at.Add(600 * time.Millisecond), ExpiresAt: at.Add(time.Hour)},
		{ID: "00000000000000a1", Ref: ref1, Issuer: "https://issuer.test", Subject: "user-1", Role: "owner", // on a whole second
			Hash: bytes.Repeat([]byte{1}, 32), CreatedAt: at, ExpiresAt: at.Add(time.Hour)},
	}
	p, path := pushEnv(t, &fakeSource{tbl: tbl})
	p.cfg.DashboardMCP = true
	pushOK(t, p)
	f := pushRead(t, path)
	m := f.Projects[ref1].MCP
	if m == nil || len(m.Tokens) != 2 || len(f.Revoked) != 1 {
		t.Fatalf("file: %+v, %+v", m, f.Revoked)
	}
	if after, whole := m.Tokens[0], m.Tokens[1]; after.Iat < f.Revoked[0].NotBefore || whole.Iat != at.Unix() {
		t.Fatalf("token made after the revocation: iat %d, not_before %d; on a whole second: iat %d, want %d",
			after.Iat, f.Revoked[0].NotBefore, whole.Iat, at.Unix())
	}
}
