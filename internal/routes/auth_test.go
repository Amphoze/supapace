package routes

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/svccfg"
)

func withAuth() File {
	f := sample()
	p := f.Projects[refA]
	p.Auth = &AuthRoute{Addr: "http://10.212.24.16:9999"}
	p.Keys = append(p.Keys, Key{KID: "k4", Class: "auth", Kty: "RSA", N: "nnn", E: "AQAB"})
	f.Projects[refA] = p
	return f
}

// The Auth member and a key of class auth round-trip; the member's address
// must be http://<ipv4>:9999, by Parse and by Marshal.
func TestRoutes_AuthMemberAndKeyClass(t *testing.T) {
	if svccfg.AuthPort != 9999 {
		t.Fatalf("the route's port is 9999, svccfg's %d", svccfg.AuthPort)
	}
	f := withAuth()
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Parse(b); err != nil || !reflect.DeepEqual(got, f) {
		t.Fatalf("round trip: %v\n%s", err, b)
	}
	for _, addr := range []string{"", "http://10.212.24.16:9000", "https://10.212.24.16:9999", "http://[::1]:9999", "http://auth:9999", "http://10.212.24.16:9999/"} {
		g := withAuth()
		p := g.Projects[refA]
		p.Auth = &AuthRoute{Addr: addr}
		g.Projects[refA] = p
		if _, err := g.Marshal(); err == nil || !strings.Contains(err.Error(), "auth: addr") {
			t.Errorf("addr %q: %v", addr, err)
		}
	}
	g := withAuth()
	g.Projects[refA].Keys[3].Class = "Auth"
	if _, err := g.Marshal(); err == nil || !strings.Contains(err.Error(), "bad class") {
		t.Errorf("class Auth: %v", err)
	}
	// A key of class auth does not stand in for the anon or service_role key.
	g = withAuth()
	p := g.Projects[refA]
	p.Keys = []Key{p.Keys[0], {KID: "k4", Class: "auth", Kty: "RSA", N: "nnn", E: "AQAB"}}
	g.Projects[refA] = p
	if _, err := g.Marshal(); err == nil || !strings.Contains(err.Error(), "anon and a service_role") {
		t.Errorf("no service_role key: %v", err)
	}
}

// olderProject is Project as a reader before the Auth member decodes it.
type olderProject struct {
	State       string          `json:"state"`
	Rest        string          `json:"rest"`
	UserRoles   []string        `json:"user_roles"`
	Keys        []Key           `json:"keys"`
	Aud         []string        `json:"aud,omitempty"`
	DefaultRole string          `json:"default_role,omitempty"`
	Rate        *Rate           `json:"rate,omitempty"`
	Storage     *StorageRoute   `json:"storage,omitempty"`
	Realtime    *RealtimeRoute  `json:"realtime,omitempty"`
	Functions   *FunctionsRoute `json:"functions,omitempty"`
}

// An older reader decodes strictly: a table with an Auth member is refused
// whole (an unknown field), so an older gateway keeps serving the table it
// last loaded and reports the read as failed; a table with no project on
// Auth reads as before. (The older reader's key-class list refuses a key of
// class auth the same way.) The gateway and the daemon of a node are of one
// release, so this is the window of an upgrade only.
func TestRoutes_OlderReaderRefusesAnAuthMember(t *testing.T) {
	older := func(b []byte) error {
		var f struct {
			Generation  int64                   `json:"generation"`
			Domain      string                  `json:"domain"`
			Projects    map[string]olderProject `json:"projects"`
			IdleStopS   int                     `json:"idle_stop_s,omitempty"`
			FnIdleStopS int                     `json:"fn_idle_stop_s,omitempty"`
			Storage     string                  `json:"storage,omitempty"`
			Realtime    string                  `json:"realtime,omitempty"`
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		return dec.Decode(&f)
	}
	b, err := withAuth().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := older(b); err == nil || !strings.Contains(err.Error(), `unknown field "auth"`) {
		t.Errorf("an older reader on a table with Auth: %v", err)
	}
	b, err = withServices().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := older(b); err != nil {
		t.Errorf("control: an older reader on a table without Auth: %v", err)
	}
}
