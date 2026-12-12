package offsite

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"strings"
	"testing"
)

func member() FleetMember {
	return FleetMember{Fleet: "f1", Node: "node-a", RootPub: strings.Repeat("ab", 32),
		Ledger: LedgerLocation{Endpoint: "https://ledger.example.test:9443", Region: "us-east-1", PathStyle: true, Bucket: "sp-ledger"},
		Addrs:  []string{"192.0.2.10"}}
}

// The membership round-trips; fleet.json is 0444 and never replaced; the
// secrets open only under the KEK and never print. Control: no file is no fleet.
func TestFleet_CreateLoad(t *testing.T) {
	p, k := etcRoot(t), testKEK(t)
	if _, in, err := LoadFleetMember(p); in || err != nil {
		t.Fatalf("no file: %v %v", in, err)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	s := FleetSecrets{NodeKey: key, LedgerRead: cred(t)}
	if err := CreateFleet(p, k, member(), s); err != nil {
		t.Fatal(err)
	}
	m, in, err := LoadFleetMember(p)
	if err != nil || !in || !reflect.DeepEqual(m, member()) {
		t.Fatalf("%+v %v %v", m, in, err)
	}
	if fi, err := os.Stat(p.FleetJSON()); err != nil || fi.Mode().Perm() != 0o444 {
		t.Errorf("fleet.json: %v %v", fi.Mode(), err)
	}
	got, err := LoadFleetSecrets(p, k)
	if err != nil || !got.NodeKey.Equal(key) || got.LedgerRead != s.LedgerRead {
		t.Fatalf("secrets: %v", err)
	}
	if out := fmt.Sprintf("%v %+v %#v", got, got, got); strings.Contains(out, s.LedgerRead.SecretKey) {
		t.Error("the secrets printed")
	}
	if b, _ := os.ReadFile(p.FleetSealed()); strings.Contains(string(b), s.LedgerRead.SecretKey) {
		t.Error("the sealed file holds the secret in clear")
	}
	if _, err := LoadFleetSecrets(p, testKEK(t)); err == nil {
		t.Error("opened under another KEK")
	}
	if err := CreateFleet(p, k, member(), s); !errors.Is(err, fs.ErrExist) || !strings.HasPrefix(err.Error(), "fleet: ") ||
		!strings.Contains(err.Error(), "in a fleet already") {
		t.Errorf("a second create: %v", err)
	}
	for _, bad := range []func(*FleetMember){
		func(m *FleetMember) { m.Fleet = "F1" }, func(m *FleetMember) { m.Node = "" }, func(m *FleetMember) { m.RootPub = "xy" },
		func(m *FleetMember) { m.Ledger.Endpoint = "http://x" }, func(m *FleetMember) { m.Ledger.Bucket = "B" },
		func(m *FleetMember) { m.Addrs = nil }, func(m *FleetMember) { m.Addrs = []string{"host"} },
	} {
		m := member()
		bad(&m)
		if err := CreateFleet(etcRoot(t), k, m, s); err == nil {
			t.Errorf("created %+v", m)
		}
	}
}
