package jwtx

import (
	"errors"
	"testing"
)

// VerifyOptionalRole accepts a payload without a "role" member, its
// Claims.Role empty, and nothing else that is not a role: a member that is
// present — null, a number, "", a list — is ErrNoRole as in Verify. Verify
// itself still refuses the absent member.
func TestVerifyOptionalRole_OnlyAbsenceIsNoRole(t *testing.T) {
	priv, _ := key(t)
	ks := keys(t, "issuer")
	absent := signRaw(t, priv, hdr(t), `{"exp":1900000000,"sub":"u1"}`)
	k, c, err := VerifyOptionalRole(absent, ks, now)
	if err != nil || c.Role != "" || c.Sub != "u1" || k.Class != "issuer" {
		t.Fatalf("no role member: %+v, %v", c, err)
	}
	wantErr(t, absent, ks, ErrNoRole) // Verify
	for _, r := range []string{`null`, `1`, `""`, `["authenticated"]`, `{"a":1}`, `true`} {
		tok := signRaw(t, priv, hdr(t), `{"exp":1900000000,"role":`+r+`}`)
		if _, _, err := VerifyOptionalRole(tok, ks, now); !errors.Is(err, ErrNoRole) {
			t.Errorf("role %s: %v, want ErrNoRole", r, err)
		}
	}
	// Every other check is Verify's: the dates, the key, the signature.
	for _, p := range []string{`{"sub":"u1"}`, `{"exp":1}`, `{"exp":1900000000,"nbf":9223372036854775807}`, `{"exp":1900000000,"sub":7}`} {
		if _, _, err := VerifyOptionalRole(signRaw(t, priv, hdr(t), p), ks, now); err == nil {
			t.Errorf("payload %s passed", p)
		}
	}
	if _, _, err := VerifyOptionalRole(absent, nil, now); !errors.Is(err, ErrUnknownKID) {
		t.Errorf("no key: %v", err)
	}
	// A claimed role is returned as Verify returns it.
	if _, c, err := VerifyOptionalRole(signRaw(t, priv, hdr(t), `{"exp":1900000000,"role":"editor"}`), ks, now); err != nil || c.Role != "editor" {
		t.Errorf("a claimed role: %+v, %v", c, err)
	}
}

// CheckRoleDefault gives a token without a role the default only when an
// issuer key signed it and the default is itself one of the listed roles and
// not a forbidden one. No other class gets it; a claimed role is never
// replaced by it; without a default it is CheckRole.
func TestCheckRoleDefault(t *testing.T) {
	roles := []string{"authenticated", "editor"}
	for _, c := range []struct {
		name        string
		class       Class
		role        string
		roles       []string
		defaultRole string
		want        error
	}{
		{"issuer, no role, default listed", "issuer", "", roles, "editor", nil},
		{"issuer, no role, no default", "issuer", "", roles, "", ErrNoRole},
		{"issuer, no role, default not listed", "issuer", "", roles, "admin", ErrNoRole},
		{"issuer, no role, no roles at all", "issuer", "", nil, "authenticated", ErrNoRole},
		{"issuer, no role, default forbidden though listed", "issuer", "", []string{"service_role", "anon", "postgres", "supabase_admin", "pg_monitor"}, "service_role", ErrNoRole},
		{"issuer, no role, default anon though listed", "issuer", "", []string{"anon"}, "anon", ErrNoRole},
		{"issuer, no role, default postgres though listed", "issuer", "", []string{"postgres"}, "postgres", ErrNoRole},
		{"anon key, no role", "anon", "", roles, "editor", ErrNoRole},
		{"service_role key, no role", "service_role", "", roles, "editor", ErrNoRole},
		{"dashboard key, no role", ClassDashboard, "", roles, "editor", ErrNoRole},
		{"an unknown class, no role", "other", "", roles, "editor", ErrNoRole},
		{"issuer, a listed role, a default", "issuer", "authenticated", roles, "editor", nil},
		{"issuer, an unlisted role is not replaced", "issuer", "admin", roles, "editor", ErrRole},
		{"issuer, a forbidden role is not replaced", "issuer", "service_role", roles, "editor", ErrRole},
		{"anon key, its role, a default", "anon", "anon", roles, "editor", nil},
		{"anon key, the default role claimed", "anon", "editor", roles, "editor", ErrRole},
		{"service_role key, its role, a default", "service_role", "service_role", roles, "editor", nil},
		{"service_role key, the default role claimed", "service_role", "editor", roles, "editor", ErrRole},
		{"dashboard key, the default role claimed", ClassDashboard, "editor", roles, "editor", ErrRole},
	} {
		got := CheckRoleDefault(Key{KID: "k", Class: c.class}, Claims{Role: c.role}, c.roles, c.defaultRole)
		if !errors.Is(got, c.want) || (c.want == nil) != (got == nil) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		// Without a default the answer is CheckRole's.
		if a, b := CheckRole(Key{KID: "k", Class: c.class}, Claims{Role: c.role}, c.roles), CheckRoleDefault(Key{KID: "k", Class: c.class}, Claims{Role: c.role}, c.roles, ""); !errors.Is(a, b) && a != b {
			t.Errorf("%s: CheckRole %v, CheckRoleDefault without a default %v", c.name, a, b)
		}
	}
}
