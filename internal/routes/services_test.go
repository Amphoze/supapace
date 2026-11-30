package routes

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/svccfg"
)

// A file without service members encodes byte for byte as before they
// existed, and such bytes parse back to the same file.
func TestRoutes_FileWithoutMembersEncodesAsBefore(t *testing.T) {
	const before = `{"generation":17,"domain":"sp.test","projects":{"abcdefghij0123456789":{"state":"active","rest":"http://10.212.0.30:3000",` +
		`"user_roles":["authenticated"],"keys":[{"kid":"k1","class":"anon","kty":"RSA","n":"nnn","e":"AQAB"},` +
		`{"kid":"k2","class":"service_role","kty":"RSA","n":"nnn","e":"AQAB"},{"kid":"k3","class":"issuer","kty":"RSA","n":"nnn","e":"AQAB"}]}}}`
	b, err := sample().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != before {
		t.Fatalf("encoding changed:\n got %s\nwant %s", b, before)
	}
	got, err := Parse([]byte(before))
	if err != nil || !reflect.DeepEqual(got, sample()) {
		t.Fatalf("%v: %+v", err, got)
	}
}

func withServices() File {
	f := sample()
	f.Storage, f.Realtime = "http://10.212.0.10:5000", "http://10.212.0.9:4000"
	p := f.Projects[refA]
	p.Storage = &StorageRoute{State: "active", SignKID: "sign-1", BodyMB: 50, Resumable: svccfg.ResumableMax}
	p.Realtime = &RealtimeRoute{Sockets: 200, BytesPerS: 1 << 20}
	p.Functions = &FunctionsRoute{State: "active", Addr: "http://10.212.16.16:9000", EnvGen: 3, InFlight: 64,
		Fns: map[string]Fn{"hello": {VerifyJWT: true}, "open-1": {}}}
	f.Projects[refA] = p
	return f
}

// Every member's figure is held to its bounds on both sides: the bound is
// accepted (control), one past it refused, by Parse and by Marshal.
func TestRoutes_ServiceMembersBounds(t *testing.T) {
	f := withServices()
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Parse(b); err != nil || !reflect.DeepEqual(got, f) {
		t.Fatalf("round trip: %v\n%s", err, b)
	}
	if svccfg.ResumableMax > maxResumable || maxResumable != svccfg.StorageMaxConns-4 {
		t.Errorf("resumable bound %d, the service allows %d", maxResumable, svccfg.StorageMaxConns-4)
	}
	if svccfg.FnMax != maxFns {
		t.Errorf("functions bound %d, svccfg %d", maxFns, svccfg.FnMax)
	}
	fns := func(n int) map[string]Fn {
		m := map[string]Fn{}
		for i := range n {
			m[fmt.Sprintf("f%d", i)] = Fn{}
		}
		return m
	}
	for name, tc := range map[string]struct {
		ok, bad func(*File)
	}{
		"body_mb":               {func(f *File) { st(f).BodyMB = maxBodyMB }, func(f *File) { st(f).BodyMB = maxBodyMB + 1 }},
		"body_mb 0":             {func(f *File) { st(f).BodyMB = 1 }, func(f *File) { st(f).BodyMB = 0 }},
		"resumable":             {func(f *File) { st(f).Resumable = maxResumable }, func(f *File) { st(f).Resumable = maxResumable + 1 }},
		"resumable 0":           {func(f *File) { st(f).Resumable = 1 }, func(f *File) { st(f).Resumable = 0 }},
		"storage state":         {func(f *File) { st(f).State = "read_only" }, func(f *File) { st(f).State = "readonly" }},
		"sign_kid":              {func(f *File) { st(f).SignKID = strings.Repeat("k", 255) }, func(f *File) { st(f).SignKID = "" }},
		"sign_kid control byte": {func(f *File) {}, func(f *File) { st(f).SignKID = "a\nb" }},
		"no storage upstream":   {func(f *File) {}, func(f *File) { f.Storage = "" }},
		"storage upstream port": {func(f *File) {}, func(f *File) { f.Storage = "http://10.212.0.10:5001" }},
		"sockets":               {func(f *File) { rt(f).Sockets = maxSockets }, func(f *File) { rt(f).Sockets = maxSockets + 1 }},
		"sockets 0":             {func(f *File) { rt(f).Sockets = 1 }, func(f *File) { rt(f).Sockets = 0 }},
		"bytes_per_s":           {func(f *File) { rt(f).BytesPerS = maxBytesPerS }, func(f *File) { rt(f).BytesPerS = maxBytesPerS + 1 }},
		"bytes_per_s 0":         {func(f *File) { rt(f).BytesPerS = 1 }, func(f *File) { rt(f).BytesPerS = 0 }},
		"no realtime upstream":  {func(f *File) {}, func(f *File) { f.Realtime = "" }},
		"realtime upstream":     {func(f *File) {}, func(f *File) { f.Realtime = "http://[::1]:4000" }},
		"in_flight":             {func(f *File) { fn(f).InFlight = maxInFlight }, func(f *File) { fn(f).InFlight = maxInFlight + 1 }},
		"in_flight 0":           {func(f *File) { fn(f).InFlight = 1 }, func(f *File) { fn(f).InFlight = 0 }},
		"functions":             {func(f *File) { fn(f).Fns = fns(maxFns) }, func(f *File) { fn(f).Fns = fns(maxFns + 1) }},
		"functions state":       {func(f *File) { fn(f).State = "asleep" }, func(f *File) { fn(f).State = "stopped" }},
		"functions addr":        {func(f *File) {}, func(f *File) { fn(f).Addr = "http://10.212.16.16:9001" }},
		"functions addr name":   {func(f *File) {}, func(f *File) { fn(f).Addr = "http://runtime:9000" }},
		"env_gen":               {func(f *File) { fn(f).EnvGen = 0 }, func(f *File) { fn(f).EnvGen = -1 }},
		"slug":                  {func(f *File) { fn(f).Fns = map[string]Fn{"A" + strings.Repeat("b", 63): {}} }, func(f *File) { fn(f).Fns = map[string]Fn{"A" + strings.Repeat("b", 64): {}} }},
		"slug dot":              {func(f *File) {}, func(f *File) { fn(f).Fns = map[string]Fn{"../x": {}} }},
		"slug leading digit":    {func(f *File) {}, func(f *File) { fn(f).Fns = map[string]Fn{"1x": {}} }},
	} {
		good, bad := withServices(), withServices()
		tc.ok(&good)
		tc.bad(&bad)
		gb, err := good.Marshal()
		if err != nil {
			t.Errorf("%s: control refused: %v", name, err)
			continue
		}
		if _, err := Parse(gb); err != nil {
			t.Errorf("%s: control does not parse: %v", name, err)
		}
		if _, err := bad.Marshal(); err == nil {
			t.Errorf("%s: marshalled", name)
		}
		// The same file as bytes is refused by Parse too.
		if bb, _ := jsonOf(bad); bb != nil {
			if _, err := Parse(bb); err == nil {
				t.Errorf("%s: parsed", name)
			}
		}
	}
}

func st(f *File) *StorageRoute   { return f.Projects[refA].Storage }
func rt(f *File) *RealtimeRoute  { return f.Projects[refA].Realtime }
func fn(f *File) *FunctionsRoute { return f.Projects[refA].Functions }

// jsonOf encodes f without validation.
func jsonOf(f File) ([]byte, error) { return json.Marshal(f) }
