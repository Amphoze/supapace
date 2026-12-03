package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
)

func issuerRow(r, kid, n string) KeyRow {
	return KeyRow{Ref: r, KID: kid, Class: "issuer", JWK: json.RawMessage(`{"kty":"RSA","kid":"` + kid + `","n":"` + n + `","e":"AQAB"}`)}
}

func kidsOf(t *testing.T, s *Store, r, class string) []string {
	t.Helper()
	rows, err := s.ListKeys(context.Background(), r)
	must(t, err)
	var kids []string
	for _, k := range rows {
		if k.Class == class {
			kids = append(kids, k.KID)
		}
	}
	slices.Sort(kids)
	return kids
}

// ReplaceIssuerKeys puts the given set in the place of the project's issuer
// keys, whole and in one step: keys that are no longer in it are gone, the
// platform's two keys and every other project's keys stay. A set that is not
// 1 to 16 distinct issuer keys of the project, or that holds one of its
// platform keys by id or by value, is refused and nothing changes; so is any
// set for a project that is not live.
func TestReplaceIssuerKeys(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r, other := newActive(t, s, 1), newActive(t, s, 2)
	for _, k := range []KeyRow{
		{Ref: r, KID: "anon-kid", Class: "anon", JWK: json.RawMessage(`{"kty":"RSA","n":"ANON","e":"AQAB"}`)},
		{Ref: r, KID: "svc-kid", Class: "service_role", JWK: json.RawMessage(`{"kty":"RSA","n":"SVC","e":"AQAB"}`)},
		issuerRow(r, "old-1", "OLD1"), issuerRow(r, "old-2", "OLD2"), issuerRow(other, "old-1", "OLD1"),
	} {
		must(t, s.PutKey(ctx, k))
	}
	must(t, s.ReplaceIssuerKeys(ctx, r, []KeyRow{issuerRow(r, "old-2", "OLD2"), issuerRow(r, "new-1", "NEW1")}))
	if got := kidsOf(t, s, r, "issuer"); !slices.Equal(got, []string{"new-1", "old-2"}) {
		t.Fatalf("issuer keys %v", got)
	}
	if a, v, o := kidsOf(t, s, r, "anon"), kidsOf(t, s, r, "service_role"), kidsOf(t, s, other, "issuer"); !slices.Equal(a, []string{"anon-kid"}) ||
		!slices.Equal(v, []string{"svc-kid"}) || !slices.Equal(o, []string{"old-1"}) {
		t.Fatalf("platform keys %v %v, the other project's %v", a, v, o)
	}
	// The same set again replaces itself; a kid may come back with another key.
	must(t, s.ReplaceIssuerKeys(ctx, r, []KeyRow{issuerRow(r, "old-2", "OLD2"), issuerRow(r, "new-1", "NEW1")}))
	must(t, s.ReplaceIssuerKeys(ctx, r, []KeyRow{issuerRow(r, "new-1", "NEW1B")}))
	rows, err := s.ListKeys(ctx, r)
	must(t, err)
	for _, k := range rows {
		if k.KID == "new-1" && string(k.JWK) == string(issuerRow(r, "new-1", "NEW1").JWK) {
			t.Fatal("a kid given again with another key kept the old key")
		}
	}
	sixteen, seventeen := []KeyRow{}, []KeyRow{}
	for i := 0; i < MaxIssuerKeys+1; i++ {
		k := issuerRow(r, fmt.Sprintf("k%d", i), fmt.Sprintf("N%d", i))
		if i < MaxIssuerKeys {
			sixteen = append(sixteen, k)
		}
		seventeen = append(seventeen, k)
	}
	must(t, s.ReplaceIssuerKeys(ctx, r, sixteen))
	want := kidsOf(t, s, r, "issuer")
	if len(want) != MaxIssuerKeys {
		t.Fatalf("%d keys stored", len(want))
	}
	notLive := newActive(t, s, 3)
	must(t, s.SetProjectState(ctx, notLive, "deleting"))
	for name, c := range map[string]struct {
		ref  string
		rows []KeyRow
		want error
	}{
		"no key":                         {r, nil, ErrConflict},
		"seventeen keys":                 {r, seventeen, ErrConflict},
		"a kid twice":                    {r, []KeyRow{issuerRow(r, "a", "A"), issuerRow(r, "a", "B")}, ErrConflict},
		"no kid":                         {r, []KeyRow{issuerRow(r, "", "A")}, ErrConflict},
		"no modulus":                     {r, []KeyRow{{Ref: r, KID: "a", Class: "issuer", JWK: json.RawMessage(`{"kty":"RSA"}`)}}, ErrConflict},
		"a row of another project":       {r, []KeyRow{issuerRow(other, "a", "A")}, ErrConflict},
		"a row of another class":         {r, []KeyRow{{Ref: r, KID: "a", Class: "service_role", JWK: issuerRow(r, "a", "A").JWK}}, ErrConflict},
		"the anon key's id":              {r, []KeyRow{issuerRow(r, "anon-kid", "A")}, ErrConflict},
		"the service key's id":           {r, []KeyRow{issuerRow(r, "x", "X"), issuerRow(r, "svc-kid", "A")}, ErrConflict},
		"the anon key under a new id":    {r, []KeyRow{issuerRow(r, "x", "ANON")}, ErrConflict},
		"the service key under a new id": {r, []KeyRow{issuerRow(r, "x", "SVC")}, ErrConflict},
		"a project that is not live":     {notLive, []KeyRow{issuerRow(notLive, "a", "A")}, ErrConflict},
		"no such project":                {ref(9), []KeyRow{issuerRow(ref(9), "a", "A")}, ErrNotFound},
	} {
		wantErr(t, s.ReplaceIssuerKeys(ctx, c.ref, c.rows), c.want)
		if got := kidsOf(t, s, r, "issuer"); !slices.Equal(got, want) {
			t.Fatalf("%s: the refused set changed the stored one: %v", name, got)
		}
	}
	if a, v := kidsOf(t, s, r, "anon"), kidsOf(t, s, r, "service_role"); len(a) != 1 || len(v) != 1 {
		t.Fatalf("platform keys after the refusals: %v %v", a, v)
	}
}
