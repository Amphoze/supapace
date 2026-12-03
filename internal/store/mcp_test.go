package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"
)

func mcpRow(r, sub string, n int, exp time.Time) MCPToken {
	h := sha256.Sum256([]byte(fmt.Sprint(r, sub, n)))
	return MCPToken{ID: fmt.Sprintf("%016x", n), Ref: r, Issuer: "https://issuer.test", Subject: sub, Hash: h[:], ExpiresAt: exp}
}

// A token needs the switch and a member; it takes the member's role, goes
// with any change of that member, with the switch, and by revocation; the
// dashboard table carries a project's switch and its unexpired tokens.
func TestMCP_TokensFollowSwitchAndMembership(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r, other := newActive(t, s, 1), newActive(t, s, 2)
	memberAdd(t, s, r, "user-1", "owner")
	memberAdd(t, s, r, "user-2", "developer")
	memberAdd(t, s, r, "user-3", "read_only")
	exp := time.Now().Add(time.Hour)

	_, err := s.IssueMCPToken(ctx, mcpRow(r, "user-1", 1, exp))
	wantErr(t, err, ErrConflict) // switch off
	must(t, s.SetMCP(ctx, r, true))
	must(t, s.SetMCP(ctx, r, true)) // twice is once
	if on, err := s.MCPOn(ctx, r); err != nil || !on {
		t.Fatalf("on: %v %v", on, err)
	}
	if on, _ := s.MCPOn(ctx, other); on {
		t.Fatal("other project on")
	}
	_, err = s.IssueMCPToken(ctx, mcpRow(r, "nobody", 1, exp))
	wantErr(t, err, ErrNotFound)
	_, err = s.IssueMCPToken(ctx, mcpRow(other, "user-1", 1, exp))
	wantErr(t, err, ErrConflict) // other's switch is off, whoever asks
	for i, sub := range []string{"user-1", "user-2", "user-3"} {
		role, err := s.IssueMCPToken(ctx, mcpRow(r, sub, i+1, exp))
		must(t, err)
		if want := []string{"owner", "developer", "read_only"}[i]; role != want {
			t.Fatalf("%s: role %s, want %s", sub, role, want)
		}
	}
	_, err = s.IssueMCPToken(ctx, mcpRow(r, "user-1", 9, time.Now().Add(-time.Second))) // expired at once: stored, not carried
	must(t, err)

	table := func() TableProject {
		t.Helper()
		tb, err := s.DashboardTable(ctx)
		must(t, err)
		for _, p := range tb.Projects {
			if p.Ref == r {
				return p
			}
		}
		t.Fatal("project not in the table")
		return TableProject{}
	}
	p := table()
	if !p.MCP || len(p.Tokens) != 3 || p.Tokens[0].Role != "owner" || !bytes.Equal(p.Tokens[0].Hash, mcpRow(r, "user-1", 1, exp).Hash) {
		t.Fatalf("table: %+v", p)
	}
	ts, err := s.ListMCPTokens(ctx, r)
	must(t, err)
	if len(ts) != 4 || len(ts[0].Hash) != 0 {
		t.Fatalf("list: %d rows, hash %x", len(ts), ts[0].Hash)
	}

	must(t, memberChange(s, r, "user-2", "developer", "read_only")) // a role change ends the token
	must(t, memberChange(s, r, "user-3", "read_only", ""))          // so does a removal
	if p := table(); len(p.Tokens) != 1 || p.Tokens[0].Subject != "user-1" {
		t.Fatalf("after changes: %+v", p.Tokens)
	}
	must(t, s.RevokeMCPToken(ctx, r, fmt.Sprintf("%016x", 1)))
	wantErr(t, s.RevokeMCPToken(ctx, r, fmt.Sprintf("%016x", 1)), ErrNotFound)
	wantErr(t, s.RevokeMCPToken(ctx, other, fmt.Sprintf("%016x", 9)), ErrNotFound) // not other's

	_, err = s.IssueMCPToken(ctx, mcpRow(r, "user-1", 5, exp))
	must(t, err)
	must(t, s.SetMCP(ctx, r, false))
	if p := table(); p.MCP || len(p.Tokens) != 0 {
		t.Fatalf("off: %+v", p)
	}
	if ts, _ := s.ListMCPTokens(ctx, r); len(ts) != 0 {
		t.Fatalf("off keeps %d tokens", len(ts))
	}
	wantErr(t, s.SetMCP(ctx, ref(99), true), ErrNotFound)
}

func TestMCP_Caps(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	must(t, s.SetMCP(ctx, r, true))
	exp := time.Now().Add(time.Hour)
	for m := range 8 {
		memberAdd(t, s, r, fmt.Sprint("user-", m), "developer")
	}
	for i := range 4 {
		_, err := s.IssueMCPToken(ctx, mcpRow(r, "user-0", i, exp))
		must(t, err)
	}
	_, err := s.IssueMCPToken(ctx, mcpRow(r, "user-0", 4, exp))
	wantErr(t, err, ErrConflict) // a fifth of one member
	for i := 4; i < 32; i++ {
		_, err := s.IssueMCPToken(ctx, mcpRow(r, fmt.Sprint("user-", i/4), i, exp))
		must(t, err)
	}
	memberAdd(t, s, r, "user-9", "developer")
	_, err = s.IssueMCPToken(ctx, mcpRow(r, "user-9", 99, exp))
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("33rd: %v", err)
	}
}

// A principal revocation ends the principal's tokens made before it, in every
// project, for good: its row leaves the file after the longest session, the
// tokens do not come back then.
func TestMCP_RevocationEndsTokensForGood(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r, r2 := newActive(t, s, 1), newActive(t, s, 2)
	for _, p := range []string{r, r2} {
		memberAdd(t, s, p, "user-1", "owner")
		memberAdd(t, s, p, "user-2", "owner")
		must(t, s.SetMCP(ctx, p, true))
	}
	exp := time.Now().Add(48 * time.Hour)
	for i, p := range []string{r, r2} {
		_, err := s.IssueMCPToken(ctx, mcpRow(p, "user-1", i, exp))
		must(t, err)
	}
	keep := mcpRow(r, "user-2", 7, exp)
	keep.ReadOnly = true
	_, err := s.IssueMCPToken(ctx, keep)
	must(t, err)
	must(t, s.Revoke(ctx, "https://issuer.test", "user-1", memberDBNow(t, s).Add(time.Millisecond)))
	// The revocation's row ages out of the file (as after MaxSessionSeconds).
	sqlExec(t, s, "update principal_revocation set not_before = now() - interval '9 hours'")
	must(t, s.Revoke(ctx, "https://issuer.test", "someone-else", memberDBNow(t, s)))
	tb, err := s.DashboardTable(ctx)
	must(t, err)
	if len(tb.Revoked) != 1 {
		t.Fatalf("revocations in the file: %+v", tb.Revoked)
	}
	for _, p := range tb.Projects {
		for _, tk := range p.Tokens {
			if tk.Subject == "user-1" {
				t.Fatalf("a revoked principal's token is back: %+v", tk)
			}
		}
	}
	row, err := s.MCPTokenRow(ctx, r, keep.ID)
	must(t, err)
	if !row.ReadOnly || row.Role != "owner" || len(row.Hash) != 0 || row.Subject != "user-2" {
		t.Fatalf("row %+v", row)
	}
	_, err = s.MCPTokenRow(ctx, r2, keep.ID) // another project's id
	wantErr(t, err, ErrNotFound)
}
