package jwtx

import (
	"errors"
	"testing"
)

// A key of class auth signs only "authenticated", whatever the project's
// user roles list (or do not list); every other role is refused, the
// platform's own and the reserved ones included, and a token without a role
// gets no default. Its tokens pass Verify like any project key's.
func TestCheckRole_AuthClass(t *testing.T) {
	k := Key{KID: "k", Class: ClassAuth}
	for _, roles := range [][]string{nil, {"authenticated"}, {"editor"}, {"editor", "admin"}} {
		if err := CheckRole(k, Claims{Role: "authenticated"}, roles); err != nil {
			t.Errorf("authenticated, user roles %v: %v", roles, err)
		}
		for _, role := range []string{"anon", "service_role", "editor", "admin", "Authenticated", "authenticated ", "postgres",
			"supabase_admin", "supabase_auth_admin", "supabase_realtime_admin", "supapace_backup", "authenticator", "dashboard_user",
			"pg_read_all_data", "pg_monitor", "supapace_realtime", "none"} {
			if err := CheckRole(k, Claims{Role: role}, append(roles, role)); !errors.Is(err, ErrRole) {
				t.Errorf("role %q, user roles %v: %v, want ErrRole", role, roles, err)
			}
		}
		if err := CheckRoleDefault(k, Claims{}, []string{"authenticated"}, "authenticated"); !errors.Is(err, ErrNoRole) {
			t.Errorf("no role with a default: %v", err)
		}
	}
	// The other classes do not gain "authenticated" from it.
	for _, c := range []Class{"anon", "service_role", ClassDashboard, "Auth", ""} {
		if CheckRole(Key{KID: "k", Class: c}, Claims{Role: "authenticated"}, nil) == nil {
			t.Errorf("class %q signs authenticated without listing it", c)
		}
	}
	priv, kid := key(t)
	tok := signRaw(t, priv, hdr(t), `{"exp":1900000000,"role":"authenticated","aud":"authenticated","sub":"u1"}`)
	got, c, err := Verify(tok, []Key{{KID: kid, Class: ClassAuth, Pub: &priv.PublicKey}}, now)
	if err != nil || got.Class != ClassAuth || CheckRole(got, c, nil) != nil {
		t.Errorf("an Auth token: %v, %+v", err, c)
	}
}

// KeyFromJWK makes a key of class auth; a key set document is still read
// only as one of the three classes a document can carry.
func TestKeyFromJWK_AuthClass(t *testing.T) {
	priv, kid := key(t)
	n, e := b64.EncodeToString(priv.N.Bytes()), "AQAB"
	k, err := KeyFromJWK(kid, ClassAuth, n, e)
	if err != nil || k.Class != ClassAuth || k.KID != kid {
		t.Fatalf("%+v, %v", k, err)
	}
	for _, c := range []Class{"Auth", "AUTH", "auth ", ClassDashboard, "other"} {
		if _, err := KeyFromJWK(kid, c, n, e); !errors.Is(err, ErrKey) {
			t.Errorf("class %q: %v", c, err)
		}
	}
	set, err := MarshalJWKS([]Key{k})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseJWKS(set, ClassAuth); !errors.Is(err, ErrKey) {
		t.Errorf("ParseJWKS with class auth: %v", err)
	}
}
