package store

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
)

// rotSeed gives r a service_role key "s0", an anon key and the three secrets.
func rotSeed(t *testing.T, s *Store, r string) {
	t.Helper()
	ctx := context.Background()
	for _, k := range []KeyRow{{r, "a0", "anon", rotJWK("a0")}, {r, "s0", "service_role", rotJWK("s0")}} {
		must(t, s.PutKey(ctx, k))
	}
	for _, n := range append([]string{"token.anon"}, RotationSecrets...) {
		must(t, s.PutSecret(ctx, r, n, []byte("old-nonce"), []byte("old-"+n)))
	}
}

func rotJWK(kid string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"kty":"RSA","kid":%q,"n":%q,"e":"AQAB"}`, kid, memberTestN()))
}

func rotation(r, drop, kid string) Rotation {
	rot := Rotation{Ref: r, DropKID: drop, NewKey: KeyRow{r, kid, "service_role", rotJWK(kid)}}
	for _, n := range RotationSecrets {
		rot.Secrets = append(rot.Secrets, SealedSecret{n, []byte("new-nonce"), []byte(kid + "-" + n)})
	}
	return rot
}

// rotSnapshot is everything the store holds of r, keys and secrets apart,
// and every operation, as text.
func rotSnapshot(t *testing.T, s *Store) string {
	t.Helper()
	var out string
	must(t, s.pool.QueryRow(context.Background(), `select
		coalesce((select json_agg(p order by ref)::text from project p), '') ||
		coalesce((select json_agg(o order by id)::text from operation o), '') ||
		coalesce((select json_agg(m order by ref, subject)::text from member m), '') ||
		coalesce((select json_agg(c order by ref)::text from readonly_cleanup c), '')`).Scan(&out))
	return out
}

// rotKeys is r's keys and secrets as "kid/class" and "name=ciphertext".
func rotKeys(t *testing.T, s *Store, r string) string {
	t.Helper()
	var out string
	must(t, s.pool.QueryRow(context.Background(), `select
		(select string_agg(kid || '/' || class, ',' order by kid) from project_key where ref = $1) || ' ' ||
		(select string_agg(name || '=' || convert_from(ciphertext, 'UTF8'), ',' order by name) from secret where ref = $1)`, r).Scan(&out))
	return out
}

func TestChangeMemberRotating_OneTransaction(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	rotSeed(t, s, r)
	memberAdd(t, s, r, "user-1", "owner")
	keys, snap := rotKeys(t, s, r), rotSnapshot(t, s)

	// The member part fails (wrong from-role): the keys stay.
	wantErr(t, s.ChangeMemberRotating(ctx, r, "https://issuer.test", "user-1", "developer", "", rotation(r, "s0", "s1")), ErrConflict)
	// The rotation part fails (a missing secret): the member stays.
	bad := rotation(r, "s0", "s1")
	bad.Secrets = bad.Secrets[:2]
	wantErr(t, s.ChangeMemberRotating(ctx, r, "https://issuer.test", "user-1", "owner", "", bad), ErrConflict)
	// A key id that collides with a stored one: the member stays.
	wantErr(t, s.ChangeMemberRotating(ctx, r, "https://issuer.test", "user-1", "owner", "", rotation(r, "s0", "a0")), ErrConflict)
	// Another project's rotation.
	wantErr(t, s.ChangeMemberRotating(ctx, r, "https://issuer.test", "user-1", "owner", "", rotation(ref(2), "s0", "s1")), ErrConflict)
	if got := rotKeys(t, s, r); got != keys {
		t.Fatalf("keys after failed changes: %s, want %s", got, keys)
	}
	if got := rotSnapshot(t, s); got != snap {
		t.Fatalf("store after failed changes:\n%s\nwant\n%s", got, snap)
	}

	// Control: the same change, well formed, makes both parts.
	must(t, s.ChangeMemberRotating(ctx, r, "https://issuer.test", "user-1", "owner", "", rotation(r, "s0", "s1")))
	if _, err := s.MemberRole(ctx, r, "https://issuer.test", "user-1"); err != ErrNotFound {
		t.Fatalf("member after the change: %v", err)
	}
	want := "a0/anon,s1/service_role jwt.secret=s1-jwt.secret,jwt.service_role.private=s1-jwt.service_role.private,token.anon=old-token.anon,token.service_role=s1-token.service_role"
	if got := rotKeys(t, s, r); got != want {
		t.Fatalf("keys %s, want %s", got, want)
	}
}

func TestRotation_DropMustBeTheCurrentKey(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	rotSeed(t, s, r)
	other := newActive(t, s, 2)
	rotSeed(t, s, other)
	otherKeys := rotKeys(t, s, other)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, kid := range []string{"s1", "s2"} {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = s.RotateServiceKey(ctx, rotation(r, "s0", kid)) }()
	}
	wg.Wait()
	won := -1
	for i, err := range errs {
		switch {
		case err == nil && won == -1:
			won = i
		case err == nil:
			t.Fatal("both racing rotations committed")
		default:
			wantErr(t, err, ErrConflict)
		}
	}
	if won == -1 {
		t.Fatalf("no rotation committed: %v", errs)
	}
	kid := []string{"s1", "s2"}[won]
	want := fmt.Sprintf("a0/anon,%s/service_role jwt.secret=%[1]s-jwt.secret,jwt.service_role.private=%[1]s-jwt.service_role.private,token.anon=old-token.anon,token.service_role=%[1]s-token.service_role", kid)
	if got := rotKeys(t, s, r); got != want {
		t.Fatalf("keys %s, want %s (the loser changed something)", got, want)
	}
	if got := rotKeys(t, s, other); got != otherKeys {
		t.Fatalf("another project's keys changed: %s", got)
	}
	// The next rotation drops the winner's key.
	must(t, s.RotateServiceKey(ctx, rotation(r, kid, "s3")))
	wantErr(t, s.RotateServiceKey(ctx, rotation(ref(99), "s0", "s1")), ErrNotFound)
	for _, state := range []string{"provisioning", "deleting"} {
		sqlExec(t, s, "update project set state = $2 where ref = $1", r, state)
		wantErr(t, s.RotateServiceKey(ctx, rotation(r, "s3", "s4")), ErrConflict)
	}
	sqlExec(t, s, "update project set state = 'restoring' where ref = $1", r)
	must(t, s.RotateServiceKey(ctx, rotation(r, "s3", "s4")))
	// A secret the project does not hold is not created by a rotation.
	sqlExec(t, s, "delete from secret where ref = $1 and name = 'jwt.secret'", r)
	keys := rotKeys(t, s, r)
	wantErr(t, s.RotateServiceKey(ctx, rotation(r, "s4", "s5")), ErrConflict)
	if rotKeys(t, s, r) != keys {
		t.Fatal("a refused rotation changed the keys")
	}
}

func TestRotation_WritesNoMarkerAndNoOperation(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	rotSeed(t, s, r)
	memberAdd(t, s, r, "user-2", "developer")
	before := rotSnapshot(t, s)
	must(t, s.RotateServiceKey(ctx, rotation(r, "s0", "s1")))
	if got := rotSnapshot(t, s); got != before {
		t.Fatalf("a rotation changed more than keys and secrets:\n%s\nwant\n%s", got, before)
	}
	if rotKeys(t, s, r) == "" {
		t.Fatal("no keys")
	}
}

// TestRotation_MalformedRefused: a rotation whose new key is not a new
// service_role key of the project is refused and changes nothing.
func TestRotation_MalformedRefused(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	rotSeed(t, s, r)
	keys := rotKeys(t, s, r)
	bad := map[string]func(*Rotation){
		"another class":    func(x *Rotation) { x.NewKey.Class = "anon" },
		"the dropped kid":  func(x *Rotation) { x.NewKey.KID = "s0"; x.NewKey.JWK = rotJWK("s0") },
		"no key":           func(x *Rotation) { x.NewKey.JWK = nil },
		"another project":  func(x *Rotation) { x.NewKey.Ref = ref(2) },
		"a secret missing": func(x *Rotation) { x.Secrets = x.Secrets[1:] },
	}
	for name, f := range bad {
		rot := rotation(r, "s0", "s1")
		f(&rot)
		wantErr(t, s.RotateServiceKey(ctx, rot), ErrConflict)
		if got := rotKeys(t, s, r); got != keys {
			t.Fatalf("%s: keys %s, want %s", name, got, keys)
		}
	}
	must(t, s.RotateServiceKey(ctx, rotation(r, "s0", "s1"))) // control
}
